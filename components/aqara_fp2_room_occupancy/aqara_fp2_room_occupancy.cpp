#include "aqara_fp2_room_occupancy.h"

#include <cinttypes>

#include "esphome/core/hal.h"
#include "esphome/core/log.h"

namespace esphome {
namespace aqara_fp2_room_occupancy {

static const char *const TAG = "aqara_fp2.room";
static constexpr uint32_t TICK_MS = 250;

void AqaraFP2RoomOccupancy::setup() {
  // One line for each decision, to tune the hold times with.
  this->room_.set_listener(
      [](void *, RoomOccupancy::Event event, int16_t x, int16_t y, uint32_t ms) {
        if (ms > 0) {
          ESP_LOGD(TAG, "x %d, y %d cm: %s, counts for another %" PRIu32 " s", x, y, RoomOccupancy::text(event),
                   ms / 1000);
        } else {
          ESP_LOGD(TAG, "x %d, y %d cm: %s", x, y, RoomOccupancy::text(event));
        }
      },
      nullptr);
  this->room_.begin(millis(), this->hold_ms_);
}

void AqaraFP2RoomOccupancy::loop() {
  const uint32_t now = millis();
  if (now - this->last_tick_ < TICK_MS)
    return;
  this->last_tick_ = now;

  const uint8_t mount = this->parent_->get_mounting_position() << 1 | this->parent_->get_left_right_reverse();
  if (mount != this->mount_)
    this->room_.forget_ways();
  this->mount_ = mount;

  this->room_.tick(now, this->parent_->get_radar_heard_ms(), this->parent_->get_presence(), this->hold_ms_,
                   this->parent_->sends_targets());
  this->publish_();
}

void AqaraFP2RoomOccupancy::on_targets(const aqara_fp2::RadarTarget *targets, size_t count) {
  RoomOccupancy::Target people[RoomOccupancy::MAX_SLOTS];
  count = std::min(count, RoomOccupancy::MAX_SLOTS);
  for (size_t i = 0; i < count; i++) {
    const auto &t = targets[i];
    people[i] = {t.slot, t.x, t.y, t.speed, this->hold_ms_in_(t.zone), t.status};
  }
  // The drawn entrance only: one that the radar has learned may cover seats.
  const auto *entrance = this->parent_->get_entry_exit_grid(false);
  this->room_.set_entrance(entrance != nullptr ? entrance->data() : nullptr);
  this->room_.frame(people, count, millis());
  this->publish_();
}

void AqaraFP2RoomOccupancy::on_tracks_deleted() {
  this->room_.tracks_deleted(millis());
  this->publish_();
}

// The card can change the zones and their types at any time.
uint32_t AqaraFP2RoomOccupancy::hold_ms_in_(uint8_t zone_id) const {
  for (const auto *zone : this->parent_->get_zones()) {
    if (zone->id != zone_id)
      continue;
    for (const auto &hold : this->zone_holds_) {
      if (hold.zone == zone || (hold.zone == nullptr && hold.slot == zone->slot))
        return hold.ms;
    }
    return zone_type_hold_ms(zone->type, this->hold_ms_);
  }
  return this->hold_ms_;
}

void AqaraFP2RoomOccupancy::publish_() {
  if (!this->room_.known())
    return;
  auto publish = [](binary_sensor::BinarySensor *sensor, int8_t &published, bool state) {
    if (sensor == nullptr || published == state)
      return;
    published = state;
    sensor->publish_state(state);
  };
  // This one first, also when everybody has left: "occupied, but nobody stays"
  // in between would dim a light that follows both, just before it goes off.
  publish(this->occupied_, this->occupied_published_, this->room_.occupied());
  publish(this->staying_, this->staying_published_, this->room_.staying());
}

void AqaraFP2RoomOccupancy::dump_config() {
  ESP_LOGCONFIG(TAG, "Room Occupancy:");
  LOG_BINARY_SENSOR("  ", "Occupied", this->occupied_);
  LOG_BINARY_SENSOR("  ", "Staying", this->staying_);
  ESP_LOGCONFIG(TAG, "  Hold time: %" PRIu32 " s", this->hold_ms_ / 1000);
  for (const auto *zone : this->parent_->get_zones()) {
    const uint32_t ms = this->hold_ms_in_(zone->id);
    if (ms != this->hold_ms_)
      ESP_LOGCONFIG(TAG, "  Hold time in zone %u: %" PRIu32 " s", zone->id, ms / 1000);
  }
}

}  // namespace aqara_fp2_room_occupancy
}  // namespace esphome
