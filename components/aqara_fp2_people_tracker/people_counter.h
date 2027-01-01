#pragma once

#include <algorithm>

#include "people_tracker.h"

namespace esphome {
namespace aqara_fp2_people_tracker {

/// What stands between the radar and the tracker: it knows when nobody can say
/// how many people there are. Nothing of ESPHome is used in here either.
class PeopleCounter {
 public:
  static constexpr int UNKNOWN = -1;
  static constexpr uint32_t FRAME_MS = 150;
  /// The radar sends every frame, also those without points. So silence is not
  /// an empty room.
  static constexpr uint32_t SILENCE_MS = 3000;

  Tracker tracker;

  /// The next radar frame.
  void on_points(const aqara_fp2::RadarPointFrame &frame, uint32_t now) {
    this->check(now);
    this->heard_ms_ = now;
    if (!this->running_ || frame.number <= this->last_ || frame.number - this->last_ > SILENCE_MS / FRAME_MS) {
      this->on_radar_lost();
      this->running_ = true;
      this->last_ = frame.number - 1;
    }
    // Without the frames that got lost on the way, the tracks would stand still
    while (++this->last_ != frame.number)
      this->step_(nullptr, 0, 0, false);
    const int moving = std::min<int>(frame.moving, MAX_POINTS), still = std::min<int>(frame.still, MAX_POINTS - moving);
    this->step_(frame.points, moving, still, frame.number % 10 == 0);
  }

  /// The radar restarts, or is about to do something else.
  void on_radar_lost() {
    this->tracker.reset();
    this->running_ = false;
  }

  /// To be called often.
  void check(uint32_t now) {
    if (this->running_ && now - this->heard_ms_ > SILENCE_MS)
      this->on_radar_lost();
  }

  /// In the room now. UNKNOWN until the radar sends its points.
  int count() const {
    if (!this->running_)
      return UNKNOWN;
    return std::count_if(std::begin(this->tracker.t), std::end(this->tracker.t), [this](const Track &a) { return this->tracker.counts(a); });
  }
  uint32_t frame() const { return this->last_; }

 protected:
  void step_(const Point *points, int moving, int still, bool look) {
    this->tracker.frame = this->last_ - 1;  // the radar's own count: a recording then gives the same on a PC
    this->tracker.step(points, moving, still, look);
  }

  bool running_{false};
  uint32_t last_{0};      // the number of the last frame
  uint32_t heard_ms_{0};  // and when it came
};

}  // namespace aqara_fp2_people_tracker
}  // namespace esphome
