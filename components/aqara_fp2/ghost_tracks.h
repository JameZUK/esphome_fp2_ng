#pragma once

#include <algorithm>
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
// A fan or a 3D printer gives the radar points for as long as it runs, and that
// can keep the track of somebody who has walked away from it. Either the track
// stays on the thing and seems alive, or it stays where they were last seen
// nearby: 11 frames with a stray point in 5 minutes are enough for the radar.
// Marking the spot as interference doesn't prevent this, it only hides tracks
// that start there. So there is a second limit, for a track that has been only
// in interference cells, or near them without a sign of life. Not in a bed.
//
// Times are millis() and may wrap round. Places are centimetres as in 0x0117.
// The tests run this file on a PC, so it has no ESPHome includes.
class GhostTracks {
 public:
  struct Target {
    uint8_t slot;
    int16_t x, y;
    int16_t speed;    // 0 in a frame without points of them
    bool bed{false};  // in a zone of type bed: only the interference timeout asks for it
  };

  static constexpr size_t MAX_SLOTS = 10;   // the radar's: 0 to 9
  static constexpr int32_t REACH_CM = 25;   // a track this close to an interference cell counts as in it
  static constexpr int32_t STRAY_CM = 150;  // stray points of what moves there get this far
  static constexpr uint32_t GAP_MS = 2000;  // reports come every 0.75 s: after a gap this long it is another track
  static constexpr uint8_t ATTEMPTS = 3;    // a command can get lost, and another radar build may not know it

  // Without a sign of life for this long there is nobody any more. 0: never.
  void set_still_timeout(uint32_t ms) { this->still_ms_ = ms; }
  uint32_t still_timeout() const { return this->still_ms_; }
  // For this long there has been nothing but what moves in the interference
  // cells. 0: never.
  void set_interference_timeout(uint32_t ms) { this->interference_ms_ = ms; }
  uint32_t interference_timeout() const { return this->interference_ms_; }
  // Is there anything to do at all?
  bool enabled() const { return this->still_ms_ != 0 || this->interference_ms_ != 0; }

  // The target records of a 0x0117 report. `interference`: 40 bytes as in
  // 0x0110. Returns the slot of a track to delete, or -1: one at a time, and
  // again with the next report while it is still there.
  int report(const Target *targets, size_t count, const uint8_t *interference, uint32_t now) {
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
      if (this->interference_ms_ != 0 &&
          (target->bed || !near_(interference, target->x, target->y, track.last.at == now ? REACH_CM : STRAY_CM)))
        track.clear_at = now;
      track.why = this->why_(track);
      if (track.why != NO && ghost < 0 && track.asked < ATTEMPTS)
        ghost = slot;
    }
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
  std::string describe(size_t slot) const {
    const Track &track = this->tracks_[slot];
    const uint32_t since = track.why == INTERFERENCE ? track.clear_at : track.last.at;
    char text[100];
    snprintf(text, sizeof(text), "Track %u: %s for %u s, last here (x %d, y %d cm)", (unsigned) slot,
             track.why == INTERFERENCE ? "nothing but interference" : "nobody seen",
             (unsigned) ((track.seen_at - since) / 1000), track.last.x, track.last.y);
    return text;
  }

 protected:
  enum Why : uint8_t { NO, STILL, INTERFERENCE };

  struct Place {
    int16_t x{0}, y{0};
    uint32_t at{0};  // when
  };

  struct Track {
    bool used{false};
    Why why{NO};       // which timeout has run out
    uint8_t asked{0};  // how often it was to be deleted
    int16_t speed{0};  // in the last report
    uint32_t seen_at{0};
    Place last;            // the last sign of life
    uint32_t clear_at{0};  // when it was last clear of the interference cells
  };

  Why why_(const Track &track) const {
    if (this->interference_ms_ != 0 && track.seen_at - track.clear_at >= this->interference_ms_)
      return INTERFERENCE;
    return this->still_ms_ != 0 && track.seen_at - track.last.at >= this->still_ms_ ? STILL : NO;
  }

  static bool within_(float ax, float ay, float bx, float by, float cm) {
    return (ax - bx) * (ax - bx) + (ay - by) * (ay - by) <= cm * cm;
  }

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
    if (another)
      track.clear_at = now;
    track.speed = t.speed;
    track.seen_at = now;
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

  uint32_t still_ms_{0};
  uint32_t interference_ms_{0};
  Track tracks_[MAX_SLOTS];
};

}  // namespace aqara_fp2
}  // namespace esphome
