#pragma once

#include <cmath>
#include <cstdint>

namespace esphome {
namespace light_check {

// Does the light come on when somebody walks in?
//
// Somebody arrives when presence comes on after it was off for a while. A
// sensor can lose somebody who sits still, so after a shorter gap they were
// there all along. An unknown presence says nothing: after a start, or after
// a time without a value, it must have been off for as long again.
//
// A check begins with an arrival. It ends for good as soon as it gets brighter,
// or after the last attempt. It also ends when it gets darker: somebody has
// switched the light off, and wants it off. While presence is off it only
// waits.
//
// Times are millis() and may wrap round. The tests run this file on a PC, so it
// has no ESPHome includes.
class Rule {
 public:
  enum class Presence : uint8_t { UNKNOWN, OFF, ON };
  enum class Result : uint8_t {
    NOTHING,
    BRIGHTER,  // the light has come on
    DARKER,    // it was on and has gone off
    DARK,      // it hasn't: switch it on again
    GAVE_UP,   // nor has it after the last attempt
  };

  // The darkest value of the last 5 to 10 s is "dark": the light may be faster than presence.
  static constexpr uint32_t WINDOW_MS = 5000;

  void set_empty_for(uint32_t ms) { this->empty_for_ms_ = ms; }
  void set_rise(float lx) { this->rise_ = lx; }
  void set_bright(float lx) { this->bright_ = lx; }
  void set_wait(uint32_t ms) { this->wait_ms_ = ms; }
  void set_attempts(uint8_t attempts) { this->attempts_ = attempts; }

  // Call it several times a second. `lux` is NAN while the sensor has no value.
  Result update(Presence presence, float lux, uint32_t now) {
    if (now - this->window_since_ >= WINDOW_MS) {
      this->lowest_before_ = this->lowest_;
      this->lowest_ = NAN;
      this->window_since_ = now;
    }
    this->lowest_ = std::fmin(this->lowest_, lux);  // ignores a NAN

    const Presence before = this->presence_;
    this->presence_ = presence;
    if (before == Presence::OFF && now - this->off_since_ >= this->empty_for_ms_)
      this->empty_ = true;
    if (presence == Presence::UNKNOWN) {
      this->empty_ = this->checking_ = false;
    } else if (presence == Presence::OFF) {
      if (before != Presence::OFF)
        this->off_since_ = now;
    } else if (before != Presence::ON) {
      this->waiting_since_ = now;
      this->brightest_ = lux;
      if (this->empty_) {
        this->checking_ = true;
        this->arrived_at_ = now;
        this->attempt_ = 0;
        this->dark_ = std::fmin(this->lowest_, this->lowest_before_);
      }
      this->empty_ = false;
      if (lux >= this->bright_)
        this->checking_ = false;
    }
    if (std::isnan(lux))
      this->checking_ = false;
    if (!this->checking_ || presence != Presence::ON)
      return Result::NOTHING;

    this->dark_ = std::fmin(this->dark_, lux);
    this->brightest_ = std::fmax(this->brightest_, lux);
    this->risen_ = lux - this->dark_;
    this->took_ms_ = now - this->arrived_at_;
    if (this->risen_ >= this->rise_) {
      this->checking_ = false;
      return Result::BRIGHTER;
    }
    if (this->brightest_ - lux >= this->rise_) {
      this->checking_ = false;
      return Result::DARKER;
    }
    if (now - this->waiting_since_ < this->wait_ms_)
      return Result::NOTHING;
    this->waiting_since_ = now;
    if (this->attempt_ >= this->attempts_) {
      this->checking_ = false;
      return Result::GAVE_UP;
    }
    this->attempt_++;
    return Result::DARK;
  }

  // About the last result
  uint8_t attempt() const { return this->attempt_; }        // how often it was to be switched on again
  float risen() const { return this->risen_; }              // lx above the darkest value
  uint32_t took_ms() const { return this->took_ms_; }       // since they came in

 protected:
  uint32_t empty_for_ms_{300000};
  float rise_{5.0f}, bright_{5.0f};
  uint32_t wait_ms_{3000};
  uint8_t attempts_{3};

  float lowest_{NAN}, lowest_before_{NAN};
  uint32_t window_since_{0};

  Presence presence_{Presence::UNKNOWN};
  uint32_t off_since_{0};
  bool empty_{false};  // presence has been off for empty_for_ms_. Kept, as millis() wraps round after 50 days

  bool checking_{false};
  uint8_t attempt_{0};
  float dark_{NAN}, brightest_{NAN}, risen_{0.0f};
  uint32_t arrived_at_{0}, waiting_since_{0}, took_ms_{0};
};

}  // namespace light_check
}  // namespace esphome
