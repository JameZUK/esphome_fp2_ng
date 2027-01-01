#include "aqara_fp2_people_tracker.h"

#include <algorithm>
#include <cinttypes>
#include <cmath>
#include <cstdio>
#include <string>

#include "esphome/core/hal.h"
#include "esphome/core/helpers.h"
#include "esphome/core/log.h"

namespace esphome {
namespace aqara_fp2_people_tracker {

static const char *const TAG = "aqara_fp2.people";

static constexpr uint32_t MAP_MS = 2000;  // look for a changed map this often

static int cm(float m) { return static_cast<int>(lroundf(m * 100.0f)); }

void AqaraFP2PeopleTracker::setup() {
  this->load_doors_();
  this->counter_.on_radar_lost();
}

uint8_t AqaraFP2PeopleTracker::mount_() const {
  const uint8_t position = this->parent_->get_mounting_position();
  return (position == WALL ? 0 : position) + (this->parent_->get_left_right_reverse() ? 4 : 0);
}

// The doors are cells of the map, and with another mount those are other places
// in the room. So every mount has its own.
void AqaraFP2PeopleTracker::load_doors_() {
  Tracker &tracker = this->counter_.tracker;
  this->doors_mount_ = this->mount_();
  this->doors_pref_ =
      global_preferences->make_preference<decltype(tracker.visits)>(fnv1_hash("fp2_people_doors") + this->doors_mount_);
  if (!this->doors_pref_.load(&tracker.visits))
    std::fill(std::begin(tracker.visits), std::end(tracker.visits), 0);
  tracker.s.has_doors = false;
  tracker.find_doors();
  this->visits_ = tracker.count_visits();
}

void AqaraFP2PeopleTracker::keep_doors_() {
  const Tracker &tracker = this->counter_.tracker;
  const uint16_t visits = tracker.count_visits();
  if (visits == this->visits_)
    return;
  // Writing the flash holds up the radar's reports for a moment. Once the doors
  // are known, every tenth arrival will do.
  if (this->visits_ >= tracker.s.k.learn && visits > this->visits_ && visits - this->visits_ < 10)
    return;
  this->visits_ = visits;
  this->doors_pref_.save(&tracker.visits);
  ESP_LOGD(TAG, "Somebody came in: %u so far, doors %s", visits, tracker.s.has_doors ? "known" : "not known yet");
}

void AqaraFP2PeopleTracker::read_map_() {
  const uint32_t now = millis();
  if (this->map_ms_ != 0 && now - this->map_ms_ < MAP_MS)
    return;
  this->map_ms_ = now | 1;
  Settings &s = this->counter_.tracker.s;
  s.mount = this->parent_->get_mounting_position();
  if (this->doors_mount_ != this->mount_()) {  // changed on the card
    this->load_doors_();
    this->counter_.tracker.reset();
  }
  auto read = [](const aqara_fp2::GridMap *from, Grid &to) {
    if (from == nullptr) {
      std::fill(std::begin(to.b), std::end(to.b), 0);
      return false;
    }
    std::copy(from->begin(), from->end(), to.b);
    return std::any_of(from->begin(), from->end(), [](uint8_t b) { return b != 0; });
  };
  // Excluded cells are drawn, the tracker wants the others.
  s.has_room = read(this->parent_->get_edge_grid(), s.room);
  for (uint8_t &cells : s.room.b)
    cells = ~cells;
  s.has_exits = read(this->parent_->get_entry_exit_grid(), s.exits);
  s.only_doors();
  read(this->parent_->get_interference_grid(), s.noise);
}

void AqaraFP2PeopleTracker::on_points(const aqara_fp2::RadarPointFrame &frame) {
  this->read_map_();
  const uint32_t start = micros();
  this->counter_.on_points(frame, millis());
  const uint32_t took = micros() - start;
  this->longest_us_ = std::max(this->longest_us_, took);
  this->total_us_ += took;
  this->steps_++;
  this->publish_();
}

void AqaraFP2PeopleTracker::on_radar_lost() {
  this->counter_.on_radar_lost();
  this->publish_();
}

void AqaraFP2PeopleTracker::loop() {
  const uint32_t now = millis();
  this->counter_.check(now);
  if (this->counter_.count() == PeopleCounter::UNKNOWN && this->published_ != PeopleCounter::UNKNOWN)
    this->publish_();
  if (now - this->told_ms_ >= 60000 && this->steps_ > 0) {
    ESP_LOGD(TAG, "%" PRIu32 " frames, %" PRIu32 " us each, at most %" PRIu32 " us", this->steps_,
             this->total_us_ / this->steps_, this->longest_us_);
    this->told_ms_ = now;
    this->steps_ = this->total_us_ = this->longest_us_ = 0;
  }
}

void AqaraFP2PeopleTracker::publish_() {
  const Tracker &tracker = this->counter_.tracker;
  const int count = this->counter_.count();
  const bool changed = count != this->published_;
  if (count > 0 || changed)
    this->tell_debug_port_();
  if (changed) {
    this->published_ = count;
    if (count == PeopleCounter::UNKNOWN) {
      ESP_LOGD(TAG, "The radar sends no points: unknown");
    } else {
      this->keep_doors_();
      ESP_LOGD(TAG, "%d in the room", count);
    }
    for (const Track &t : tracker.t) {
      if (tracker.counts(t))
        ESP_LOGD(TAG, "  %u at x %d, y %d cm", t.id, cm(tracker.place(t).x), cm(tracker.place(t).y));
    }
    if (this->count_ != nullptr)
      this->count_->publish_state(count == PeopleCounter::UNKNOWN ? NAN : count);
  }
  const uint32_t now = millis();
  if (this->places_ == nullptr || !(changed || (count > 0 && now - this->places_ms_ >= this->interval_ms_)))
    return;
  this->places_ms_ = now;
  std::string text;
  for (const Track &t : tracker.t) {
    if (!tracker.counts(t))
      continue;
    char one[24];
    snprintf(one, sizeof(one), "%s%d,%d", text.empty() ? "" : ";", cm(tracker.place(t).x), cm(tracker.place(t).y));
    text += one;
  }
  if (!this->places_->has_state() || this->places_->state != text)
    this->places_->publish_state(text);
}

// For every radar frame, and an empty line when the last person has gone.
void AqaraFP2PeopleTracker::tell_debug_port_() {
  if (!this->parent_->debug_port_wants(aqara_fp2::DEBUG_CH_TARGETS))
    return;
  const Tracker &tracker = this->counter_.tracker;
  char one[96];
  snprintf(one, sizeof(one), "{\"t\":%" PRIu32 ",\"type\":\"tracked_people\",\"frame\":%" PRIu32 ",\"people\":[", millis(),
           this->counter_.frame());
  std::string line = one;
  const char *comma = "";
  for (const Track &t : tracker.t) {
    if (!tracker.counts(t))
      continue;
    snprintf(one, sizeof(one), "%s{\"id\":%u,\"x\":%d,\"y\":%d,\"seen\":%" PRIu32, comma, t.id, cm(tracker.place(t).x),
             cm(tracker.place(t).y), t.quiet * PeopleCounter::FRAME_MS);
    line += one;
    if (t.with >= 0 && tracker.counts(tracker.t[t.with])) {
      snprintf(one, sizeof(one), ",\"with\":%u", tracker.t[t.with].id);
      line += one;
    }
    line += "}";
    comma = ",";
  }
  this->parent_->debug_port_send(aqara_fp2::DEBUG_CH_TARGETS, line + "]}\n");
}

void AqaraFP2PeopleTracker::dump_config() {
  ESP_LOGCONFIG(TAG,
                "People tracker (experimental, %u bytes):\n"
                "  Doors: %s (somebody came in %u times)",
                static_cast<unsigned>(sizeof(*this)), this->counter_.tracker.s.has_doors ? "known" : "not known yet",
                this->visits_);
  LOG_SENSOR("  ", "People", this->count_);
  LOG_TEXT_SENSOR("  ", "Places", this->places_);
}

}  // namespace aqara_fp2_people_tracker
}  // namespace esphome
