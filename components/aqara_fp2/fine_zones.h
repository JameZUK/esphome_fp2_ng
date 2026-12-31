#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace esphome {
namespace aqara_fp2 {

// Zones of any shape, for places that the radar's 50 cm cells can't tell apart.
//
// Every 0.75 s the radar reports where it sees each person, in cm. This looks
// up which zones those places are in, and which ones they have crossed since
// the report before: somebody who walks at 1.2 m/s is 90 cm further on.
//
// The radar goes on reporting a person it can't see, with speed 0, at the last
// place or at one where they were before (FW1: "Recover Old Position", at
// first still with the speed they had). So only a sign of life puts somebody
// into a zone, and not a long step back the way they came. A report from
// elsewhere is enough to take them out.
//
// The tests run this file on a PC, so it has no ESPHome includes.
class FineZones {
 public:
  struct Point {
    int16_t x, y;  // cm, as in 0x0117
  };
  struct Target {
    uint8_t slot;
    int16_t x, y;
    int16_t speed;      // 0 in a frame without points of them
    uint8_t status{0};  // the pet filter's class: PERSON, UNDECIDED or 1, an animal. Without the filter PERSON
  };

  static constexpr size_t MAX_SLOTS = 10;   // the radar's: 0 to 9
  static constexpr size_t MAX_ZONES = 32;   // bits of a uint32_t
  static constexpr float MARGIN_CM = 15.0f; // this far outside they are still in it: places jump about
  static constexpr float JUMP_CM = 70.0f;   // a longer step may be the radar putting them back
  static constexpr uint8_t PERSON = 0, UNDECIDED = 0xFF;

  void add(std::vector<Point> corners) { this->zones_.push_back(std::move(corners)); }

  // The target records of a 0x0117 report. Returns the zones that somebody is
  // in, or has crossed since the last report, as bits in the order they were
  // added.
  uint32_t report(const Target *targets, size_t count) {
    uint32_t occupied = 0;
    for (size_t slot = 0; slot < MAX_SLOTS; slot++) {
      Track &track = this->tracks_[slot];
      const Target *target = nullptr;
      for (size_t i = 0; i < count; i++) {
        if (targets[i].slot == slot)
          target = &targets[i];
      }
      if (target == nullptr) {
        track = Track{};
        continue;
      }
      const Target &t = *target;
      // The radar's own rule (FW1 0x20a98): without a class they are still what they were.
      const bool person = t.status == PERSON || (t.status == UNDECIDED && track.person);
      if (!person)
        track.zones = 0;
      // In an excluded cell the radar repeats the last record from outside, speed included.
      const bool alive = t.speed != 0 && (!track.person || t.x != track.x || t.y != track.y || t.speed != track.speed);
      const bool seen = person && alive && !put_back_(track, t);
      uint32_t crossed = 0;
      for (size_t i = 0; i < this->zones_.size(); i++) {
        const std::vector<Point> &zone = this->zones_[i];
        const uint32_t bit = 1UL << i;
        if ((track.zones & bit) != 0) {
          if (!inside_(zone, t.x, t.y) && !near_(zone, t.x, t.y))
            track.zones &= ~bit;
        } else if (seen && inside_(zone, t.x, t.y)) {
          track.zones |= bit;
        } else if (seen && track.used && crosses_(zone, track.x, track.y, t.x, t.y)) {
          crossed |= bit;
        }
      }
      occupied |= track.zones | crossed;
      if (!track.used) {
        track.from_x = t.x;
        track.from_y = t.y;
      } else if (alive) {
        track.from_x = (track.from_x + track.x) / 2;
        track.from_y = (track.from_y + track.y) / 2;
      }
      track.used = true;
      track.person = person;
      track.x = t.x;
      track.y = t.y;
      track.speed = t.speed;
    }
    return occupied;
  }

 protected:
  struct Track {
    bool used{false}, person{false};
    int16_t x{0}, y{0}, speed{0};    // in the last report
    int16_t from_x{0}, from_y{0};    // where they came from: trails behind by half
    uint32_t zones{0};               // those they are in, as bits
  };

  // Is this a place where they were before? Then the step is long and goes
  // back the way they came, give or take 60 degrees.
  static bool put_back_(const Track &track, const Target &t) {
    const float dx = t.x - track.x, dy = t.y - track.y, step = dx * dx + dy * dy;
    const float came_x = track.x - track.from_x, came_y = track.y - track.from_y;
    const float along = dx * came_x + dy * came_y;
    return step > JUMP_CM * JUMP_CM && along < 0 && 4 * along * along > step * (came_x * came_x + came_y * came_y);
  }

  // Does a ray from the place cross the outline an odd number of times?
  static bool inside_(const std::vector<Point> &zone, float x, float y) {
    bool inside = false;
    for (size_t i = 0, j = zone.size() - 1; i < zone.size(); j = i++) {
      const float ax = zone[i].x, ay = zone[i].y, bx = zone[j].x, by = zone[j].y;
      if ((ay > y) != (by > y) && x < (bx - ax) * (y - ay) / (by - ay) + ax)
        inside = !inside;
    }
    return inside;
  }

  // Is the outline within MARGIN_CM of the place?
  static bool near_(const std::vector<Point> &zone, float x, float y) {
    for (size_t i = 0, j = zone.size() - 1; i < zone.size(); j = i++) {
      const float ax = zone[i].x, ay = zone[i].y, bx = zone[j].x - ax, by = zone[j].y - ay;
      const float length = bx * bx + by * by;
      const float along = length == 0 ? 0 : std::clamp(((x - ax) * bx + (y - ay) * by) / length, 0.0f, 1.0f);
      const float dx = x - ax - along * bx, dy = y - ay - along * by;
      if (dx * dx + dy * dy <= MARGIN_CM * MARGIN_CM)
        return true;
    }
    return false;
  }

  // Does the straight way from a to b cross the outline?
  static bool crosses_(const std::vector<Point> &zone, float ax, float ay, float bx, float by) {
    // Is r on the left of the line from p to q?
    auto left = [](float px, float py, float qx, float qy, float rx, float ry) {
      return (qx - px) * (ry - py) > (qy - py) * (rx - px);
    };
    for (size_t i = 0, j = zone.size() - 1; i < zone.size(); j = i++) {
      const float cx = zone[i].x, cy = zone[i].y, dx = zone[j].x, dy = zone[j].y;
      if (left(ax, ay, bx, by, cx, cy) != left(ax, ay, bx, by, dx, dy) &&
          left(cx, cy, dx, dy, ax, ay) != left(cx, cy, dx, dy, bx, by))
        return true;
    }
    return false;
  }

  std::vector<std::vector<Point>> zones_;
  Track tracks_[MAX_SLOTS];
};

}  // namespace aqara_fp2
}  // namespace esphome
