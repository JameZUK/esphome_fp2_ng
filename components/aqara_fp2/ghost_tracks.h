#pragma once

#include <algorithm>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace esphome {
namespace aqara_fp2 {

// Which of the radar's tracks has nobody in it any more?
//
// In a zone of type bed at sensitivity high the radar keeps whoever walked in
// for ever. When it doesn't see them get up and leave, their track stays, and
// presence with it. So there is a limit for a track without a sign of life.
//
// A fan or a 3D printer gives the radar points for as long as it runs, and that
// can keep the track of somebody who has walked away from it. Either the track
// stays on the thing and seems alive, or it stays where they were last seen
// nearby: 11 frames with a stray point in 5 minutes are enough for the radar.
// Marking the spot as interference doesn't prevent this, it only hides tracks
// that start there. So there is a second limit, for a track that has been only
// in interference cells, or near them without a sign of life. Not in a bed.
//
// The radar forgets a person within seconds when it loses them in a cell of
// the drawn entrance. When it loses them one step before that cell, it keeps
// the track for up to 5 minutes. The same happens when something else comes
// close to them on their way out, such as the door they open: it then puts them
// back to where they last stood (FW1: "Recover Old Position"). So there is a
// third, short limit, for a track whose last sign of life was that of somebody
// walking, at the entrance.
//
// With log_only a limit deletes nothing. It writes down what it would have
// deleted, and what became of that track: when it showed a sign of life again,
// when it ended, and when the next new track began. Who that was it can't tell.
// When somebody comes in while an old track still stands at the door, the radar
// often goes on with that one: then it is "seen again", though they had left.
//
// Times are millis(). They may wrap round, and are right for up to 49 days.
// Places are centimetres as in 0x0117. The tests run this file on a PC, so it
// has no ESPHome includes.
class GhostTracks {
 public:
  struct Target {
    uint8_t slot;
    int16_t x, y;
    int16_t speed;    // 0 in a frame without points of them
    bool bed{false};  // in a zone of type bed: only the interference timeout asks for it
  };

  struct Timeout {
    uint32_t ms{0};  // 0: never
    bool log_only{false};
  };

  static constexpr size_t MAX_SLOTS = 10;          // the radar's: 0 to 9
  static constexpr int32_t REACH_CM = 25;          // a track this close to an entrance or interference cell counts as in it
  static constexpr int32_t STRAY_CM = 150;         // stray points of what moves there get this far
  static constexpr int32_t STOP_CM = 70;           // whoever keeps this near one place has stopped there
  static constexpr uint32_t WALKING_MS = 1600;     // last seen this soon after reaching a new place: they were walking
  static constexpr uint32_t SETTLED_MS = 5000;     // here for this long: where they are now counts as well
  static constexpr uint32_t DOOR_PAUSE_MS = 5000;  // put back after stopping for this long: a door needs opening
  static constexpr int32_t STEP_CM = 30;           // a step this long says which way they walk ...
  static constexpr uint32_t STEP_MS = 1600;        // ... for this long
  static constexpr uint32_t GAP_MS = 2000;         // reports come every 0.75 s: after a gap this long it is another track
  static constexpr uint8_t ATTEMPTS = 3;           // a command can get lost, and another radar build may not know it

  // Without a sign of life for this long there is nobody any more.
  void set_still_timeout(uint32_t ms, bool log_only = false) { this->still_ = {ms, log_only}; }
  const Timeout &still_timeout() const { return this->still_; }
  // For this long there has been nothing but what moves in the interference
  // cells.
  void set_interference_timeout(uint32_t ms, bool log_only = false) { this->interference_ = {ms, log_only}; }
  const Timeout &interference_timeout() const { return this->interference_; }
  // Without a sign of life for this long, whoever walked to the entrance has
  // left.
  void set_ghost_timeout(uint32_t ms, bool log_only = false) { this->ghost_ = {ms, log_only}; }
  const Timeout &ghost_timeout() const { return this->ghost_; }
  // Is there anything to do at all?
  bool enabled() const { return this->still_.ms != 0 || this->interference_.ms != 0 || this->ghost_.ms != 0; }

  // For the log, from the latest report(): what log_only has to say.
  std::vector<std::string> notes;

  // The target records of a 0x0117 report. `entrance`: the drawn one, 40 bytes
  // as in 0x0109. `interference`: the same for 0x0110. Returns the slot of a
  // track to delete, or -1: one at a time, and again with the next report while
  // it is still there.
  int report(const Target *targets, size_t count, const uint8_t *entrance, const uint8_t *interference, uint32_t now) {
    this->notes.clear();
    int ghost = -1, fresh = -1;
    for (size_t slot = 0; slot < MAX_SLOTS; slot++) {
      Track &track = this->tracks_[slot];
      const Target *target = nullptr;
      for (size_t i = 0; i < count; i++) {
        if (targets[i].slot == slot)
          target = &targets[i];
      }
      const uint32_t seen_at = track.seen_at;
      const bool starts = target != nullptr && follow_(track, *target, now);
      if (target == nullptr || starts)
        this->ended_(slot, seen_at);
      if (target == nullptr) {
        track.used = false;
        continue;
      }
      if (starts)
        fresh = slot;
      if (this->interference_.ms != 0 &&
          (target->bed || !near_(interference, target->x, target->y, track.last.at == now ? REACH_CM : STRAY_CM))) {
        track.clear_at = now;
        track.next_clear = {};
      }
      this->watch_(slot, entrance, now);
      track.why = this->why_(track, entrance, false);
      if (track.why != NO && ghost < 0 && track.asked < ATTEMPTS)
        ghost = slot;
    }
    if (fresh >= 0)
      this->begun_(fresh, now);
    return ghost;
  }

  // The command for this slot is on its way.
  void deleting(size_t slot) {
    Track &track = this->tracks_[slot];
    track.asked++;
    // The thing goes on moving, and that would set `asked` back: wait for the
    // whole time again.
    track.clear_at = track.seen_at;
  }

  // Why it is to be deleted, for the log.
  std::string describe(size_t slot) const { return this->describe_(slot, this->tracks_[slot].why); }

 protected:
  enum Why : uint8_t { NO, STILL, INTERFERENCE, LEFT };

  struct Place {
    int16_t x{0}, y{0};
    uint32_t at{0};  // when
  };

  struct Next {
    int8_t slot{-1};
    Place place;
  };

  struct Track {
    bool used{false};
    bool moved{false};             // has gone from where it started
    Why why{NO};                   // which timeout has run out
    uint8_t asked{0};              // how often it was to be deleted
    int16_t x{0}, y{0}, speed{0};  // in the last report
    uint32_t seen_at{0};
    uint32_t clear_at{0};          // when it was last clear of the interference cells
    Place last;                    // the last sign of life
    Place stop;                    // it has kept within STOP_CM of this since then
    Place rest;                    // where it was then; set anew every SETTLED_MS, once it shows a sign of life
    Place from;                    // where it was before its last long step, and when that was
    Next next;                     // the first track that began after the last sign of life ...
    Next next_clear;               // ... and after it was last clear of the interference cells
  };

  // A track that would have been deleted. This outlives the track, until both
  // ends are known.
  struct Watch {
    Why why{NO};           // NO: nothing to watch
    bool ended{false};     // the track has ended
    bool followed{false};  // another one has begun since then
    uint32_t since{0};     // the last sign of life, or when it was last clear of the interference cells
  };

  static uint32_t since_(const Track &track, Why why) { return why == INTERFERENCE ? track.clear_at : track.last.at; }

  // Which timeout has run out, of those that are log_only or of the others?
  Why why_(const Track &track, const uint8_t *entrance, bool log_only) const {
    auto out = [log_only](const Timeout &timeout, uint32_t ms) {
      return timeout.ms != 0 && timeout.log_only == log_only && ms >= timeout.ms;
    };
    const uint32_t silent = track.seen_at - track.last.at;
    if (out(this->interference_, track.seen_at - track.clear_at))
      return INTERFERENCE;
    if (out(this->still_, silent))
      return STILL;
    return out(this->ghost_, silent) && left_(track, entrance) ? LEFT : NO;
  }

  std::string describe_(size_t slot, Why why) const {
    const Track &track = this->tracks_[slot];
    return text_("Track %u: %s for %u s, last %s (x %d, y %d cm)", (unsigned) slot,
                 why == INTERFERENCE ? "nothing but interference" : "nobody seen",
                 (unsigned) ((track.seen_at - since_(track, why)) / 1000), why == LEFT ? "walking at the entrance" : "here",
                 track.last.x, track.last.y);
  }

  __attribute__((format(printf, 1, 2))) static std::string text_(const char *format, ...) {
    char text[128];
    va_list args;
    va_start(args, format);
    vsnprintf(text, sizeof(text), format, args);
    va_end(args);
    return text;
  }

  // log_only: has this track shown a sign of life again, or would it be deleted
  // now?
  void watch_(size_t slot, const uint8_t *entrance, uint32_t now) {
    const Track &track = this->tracks_[slot];
    Watch &watch = this->watches_[slot];
    if (watch.why != NO && !watch.ended && since_(track, watch.why) == now) {
      this->notes.push_back(text_("Track %u: seen again after %u s (x %d, y %d cm)", (unsigned) slot,
                                  (unsigned) ((now - watch.since) / 1000), track.x, track.y));
      watch = {};
    }
    if (watch.why != NO)
      return;
    watch.why = this->why_(track, entrance, true);
    if (watch.why == NO)
      return;
    watch.since = since_(track, watch.why);
    this->notes.push_back(this->describe_(slot, watch.why) + ". Would delete it (log_only)");
    const Next &next = watch.why == INTERFERENCE ? track.next_clear : track.next;
    if (next.slot >= 0)
      this->followed_(slot, next);
  }

  // log_only: the track in this slot has ended. It was last reported at seen_at.
  void ended_(size_t slot, uint32_t seen_at) {
    Watch &watch = this->watches_[slot];
    if (watch.why == NO || watch.ended)
      return;
    this->notes.push_back(text_("Track %u: gone after %u s, not seen again", (unsigned) slot,
                                (unsigned) ((seen_at - watch.since) / 1000)));
    watch.ended = true;
    if (watch.followed)
      watch = {};
  }

  // log_only: a track has begun, the first one since the time of the one in
  // `slot` started to run.
  void followed_(size_t slot, const Next &next) {
    Watch &watch = this->watches_[slot];
    this->notes.push_back(text_("Track %u: next person after %u s: track %u (x %d, y %d cm)", (unsigned) slot,
                                (unsigned) ((next.place.at - watch.since) / 1000), (unsigned) next.slot, next.place.x,
                                next.place.y));
    watch.followed = true;
    if (watch.ended)
      watch = {};
  }

  // A track has begun in this slot.
  void begun_(size_t fresh, uint32_t now) {
    const Next next{static_cast<int8_t>(fresh), this->tracks_[fresh].last};
    for (size_t slot = 0; slot < MAX_SLOTS; slot++) {
      Track &track = this->tracks_[slot];
      if (this->watches_[slot].why != NO && !this->watches_[slot].followed)
        this->followed_(slot, next);
      if (track.next.slot < 0 && track.last.at != now)
        track.next = next;
      if (track.next_clear.slot < 0 && track.clear_at != now)
        track.next_clear = next;
    }
  }

  static bool within_(float ax, float ay, float bx, float by, float cm) {
    return (ax - bx) * (ax - bx) + (ay - by) * (ay - by) <= cm * cm;
  }

  // Returns whether another track has begun in this slot.
  static bool follow_(Track &track, const Target &t, uint32_t now) {
    // In a frame without points the radar repeats the place, with speed 0. In
    // an excluded cell it repeats the last record from outside, speed included.
    const bool changed = t.x != track.x || t.y != track.y;
    const bool points = t.speed != 0 && (changed || t.speed != track.speed);
    // Slots are used again, and nobody covers more than 3 m in a second.
    const uint32_t passed = std::min(now - track.seen_at, GAP_MS);
    const int32_t reach = 100 + static_cast<int32_t>(passed) * 3 / 10;
    const bool far = !within_(t.x, t.y, track.x, track.y, reach);
    const bool another = !track.used || passed == GAP_MS || (far && points);
    // Walking, and now a good way back towards where they came from: few people
    // turn round that fast. The radar has put them back, unless the next report
    // shows them there too.
    const bool back = track.moved && now - track.from.at <= STEP_MS && !within_(t.x, t.y, track.x, track.y, STOP_CM) &&
                      static_cast<float>(t.x - track.x) * (track.x - track.from.x) +
                              static_cast<float>(t.y - track.y) * (track.y - track.from.y) < 0;
    const bool doubted = track.x != track.last.x || track.y != track.last.y;
    if (another) {
      track = Track{};
      track.used = true;
      track.clear_at = now;
      track.last = track.stop = track.rest = track.from = {t.x, t.y, now};
    } else if (doubted || !changed ? points : !far && !back) {
      if (!within_(t.x, t.y, track.last.x, track.last.y, STEP_CM))
        track.from = {track.last.x, track.last.y, now};
      // Whoever sits down is first seen up to STOP_CM before their seat. A shift
      // on the seat can take them that far from there, but not from the seat.
      if (now - track.rest.at >= SETTLED_MS)
        track.rest = {track.last.x, track.last.y, now};
      track.last = {t.x, t.y, now};
      if (!within_(t.x, t.y, track.stop.x, track.stop.y, STOP_CM) &&
          !within_(t.x, t.y, track.rest.x, track.rest.y, STOP_CM)) {
        track.stop = track.rest = track.last;
        track.moved = true;
      }
      track.asked = 0;
      track.next = {};
    }
    track.x = t.x;
    track.y = t.y;
    track.speed = t.speed;
    track.seen_at = now;
    return another;
  }

  // Were they walking, at the entrance, when they last showed a sign of life?
  static bool left_(const Track &track, const uint8_t *entrance) {
    const Place &place = track.last;
    const bool put_back = track.x != place.x || track.y != place.y;
    return track.moved && place.at - track.stop.at <= (put_back ? DOOR_PAUSE_MS : WALKING_MS) &&
           near_(entrance, place.x, place.y, REACH_CM);
  }

  // Is there a cell of this grid that near?
  static bool near_(const uint8_t *grid, int16_t x, int16_t y, int32_t cm) {
    for (int row = 0; row < 20; row++) {
      const uint32_t cells = grid[2 * row] << 8 | grid[2 * row + 1];
      for (int col = 0; col < 16; col++) {
        // Column 0 is at x = +4 m.
        const int32_t right = 400 - 50 * col, near = 50 * row;
        if ((cells >> (15 - col) & 1) != 0 &&
            within_(x, y, std::clamp<int32_t>(x, right - 50, right), std::clamp<int32_t>(y, near, near + 50), cm))
          return true;
      }
    }
    return false;
  }

  Timeout still_;
  Timeout interference_;
  Timeout ghost_;
  Track tracks_[MAX_SLOTS];
  Watch watches_[MAX_SLOTS];
};

}  // namespace aqara_fp2
}  // namespace esphome
