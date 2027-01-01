#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>

namespace esphome {
namespace aqara_fp2 {

// Which of the radar's tracks has nobody in it any more?
//
// In a zone of type bed at sensitivity high the radar keeps whoever walked in
// for ever. When it doesn't see them get up and leave, their track stays, and
// presence with it. So there is a limit for a track without a sign of life.
//
// Times are millis() and may wrap round. Places are centimetres as in 0x0117.
// The tests run this file on a PC, so it has no ESPHome includes.
class GhostTracks {
 public:
  struct Target {
    uint8_t slot;
    int16_t x, y;
    int16_t speed;  // 0 in a frame without points of them
  };

  static constexpr size_t MAX_SLOTS = 10;   // the radar's: 0 to 9
  static constexpr uint32_t GAP_MS = 2000;  // reports come every 0.75 s: after a gap this long it is another track
  static constexpr uint8_t ATTEMPTS = 3;    // a command can get lost, and another radar build may not know it

  // Without a sign of life for this long there is nobody any more. 0: never.
  void set_still_timeout(uint32_t ms) { this->still_ms_ = ms; }
  uint32_t still_timeout() const { return this->still_ms_; }
  // Is there anything to do at all?
  bool enabled() const { return this->still_ms_ != 0; }

  // The target records of a 0x0117 report. Returns the slot of a track to
  // delete, or -1: one at a time, and again with the next report while it is
  // still there.
  int report(const Target *targets, size_t count, uint32_t now) {
    int ghost = -1;
    for (size_t slot = 0; slot < MAX_SLOTS; slot++) {
      Track &track = this->tracks_[slot];
      const Target *target = nullptr;
      for (size_t i = 0; i < count; i++) {
        if (targets[i].slot == slot)
          target = &targets[i];
      }
      if (target == nullptr) {
        track.used = false;
        continue;
      }
      follow_(track, *target, now);
      const bool gone = this->still_ms_ != 0 && now - track.last.at >= this->still_ms_;
      if (gone && ghost < 0 && track.asked < ATTEMPTS)
        ghost = slot;
    }
    return ghost;
  }

  // The command for this slot is on its way.
  void deleting(size_t slot) { this->tracks_[slot].asked++; }

  // Why it is to be deleted, for the log.
  std::string describe(size_t slot) const {
    const Track &track = this->tracks_[slot];
    char text[100];
    snprintf(text, sizeof(text), "Track %u: nobody seen for %u s, last here (x %d, y %d cm)", (unsigned) slot,
             (unsigned) ((track.seen_at - track.last.at) / 1000), track.last.x, track.last.y);
    return text;
  }

 protected:
  struct Place {
    int16_t x{0}, y{0};
    uint32_t at{0};  // when
  };

  struct Track {
    bool used{false};
    uint8_t asked{0};  // how often it was to be deleted
    int16_t speed{0};  // in the last report
    uint32_t seen_at{0};
    Place last;  // the last sign of life
  };

  static void follow_(Track &track, const Target &t, uint32_t now) {
    // Slots are used again.
    const bool another = !track.used || now - track.seen_at >= GAP_MS;
    // In a frame without points the radar repeats the place, with speed 0. In
    // an excluded cell it repeats the last record from outside, speed included.
    const bool alive = t.x != track.last.x || t.y != track.last.y || (t.speed != 0 && t.speed != track.speed);
    if (another || alive) {
      track.used = true;
      track.asked = 0;
      track.last = {t.x, t.y, now};
    }
    track.speed = t.speed;
    track.seen_at = now;
  }

  uint32_t still_ms_{0};
  Track tracks_[MAX_SLOTS];
};

}  // namespace aqara_fp2
}  // namespace esphome
