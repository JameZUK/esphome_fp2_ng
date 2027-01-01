#pragma once

// The points the radar's tracker works with. No ESPHome headers here:
// tests/test_radar_points.py builds this file on its own.

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace esphome {
namespace aqara_fp2 {

/// A place that sent an echo, as seen from the sensor. The radar has already
/// turned it by the sensor's tilt and mirror, but not by the 45 degrees of a
/// corner mount.
struct RadarPoint {
  float range;      // m
  float azimuth;    // rad, positive is the track's x
  float elevation;  // rad, positive is up
  float speed;      // m/s, positive is away from the radar
  float strength;   // a ratio, not dB
};

/// All points of one radar frame (150 ms), the moving ones first. Often none.
struct RadarPointFrame {
  uint32_t number;  // counted since the radar's start
  uint16_t moving;
  uint16_t still;
  const RadarPoint *points;
};

/// Picks the points out of what the radar sends between its frames. For other
/// components they become a RadarPointFrame, and for the radar viewer one line
/// of text per radar frame:
///
///   Points <frame> <moving> <still> <base64>
///
/// Six bytes per point, moving points first: range in cm (uint16, low byte
/// first), azimuth and elevation in 1/80 rad and speed in 1/20 m/s (int8),
/// and 32 * log10(strength) (uint8). Positive is the track's x, up, and away
/// from the radar. What the radar sends is in docs/radar-modding.md.
class RadarPoints {
 public:
  enum class Result : uint8_t {
    OTHER,  // not part of the points: the radar's text
    TAKEN,
    FRAME,  // the last byte of a frame's points: line() and frame() have them
  };
  /// More than this many aren't passed on. A busy room has under 100.
  static constexpr uint16_t MAX_POINTS = 200;

  Result feed(uint8_t byte) {
    // Its text never has 0xFF: that is no GBK character.
    if (len_ < 4 && !body_ && byte != 0xFF) {
      len_ = 0;
      return Result::OTHER;
    }
    raw_[len_++] = byte;
    if (len_ < sizeof(raw_))
      return Result::TAKEN;
    len_ = 0;
    if (!body_)
      return header_();
    if (!point_()) {  // bytes got lost
      body_ = false;
      return Result::TAKEN;
    }
    return ++done_ < total_ ? Result::TAKEN : finish_();
  }

  void clear() {
    len_ = 0;
    body_ = false;
  }
  /// What to keep of each frame: its line...
  void want_line(bool want) { want_line_ = want; }
  const std::string &line() const { return line_; }
  /// ...or the points themselves, for which this takes 4 KB.
  void want_frames() { points_.resize(MAX_POINTS); }
  RadarPointFrame frame() const {
    const uint16_t count = std::min<uint32_t>(total_, MAX_POINTS), moving = std::min(moving_, count);
    return {number_, moving, static_cast<uint16_t>(count - moving), points_.data()};
  }

 protected:
  static uint32_t u32_(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | static_cast<uint32_t>(p[3]) << 24; }

  float value_(uint8_t i) const {
    const uint32_t bits = u32_(raw_ + 4 * i);
    float out;
    memcpy(&out, &bits, sizeof(out));
    return out;
  }

  Result header_() {
    const uint16_t still = raw_[10] | raw_[11] << 8;
    moving_ = raw_[8] | raw_[9] << 8;
    number_ = u32_(raw_ + 12);
    total_ = moving_ + still;
    if (u32_(raw_ + 16) != 0xE1E2E3E4 || u32_(raw_ + 4) != total_ || total_ > 1000)
      return Result::TAKEN;
    line_.clear();
    if (want_line_) {
      char text[48];
      snprintf(text, sizeof(text), "Points %lu %u %u ", static_cast<unsigned long>(number_), moving_, still);
      line_ = text;
      line_.reserve(line_.size() + 8 * std::min<size_t>(total_, MAX_POINTS));
    }
    done_ = 0;
    body_ = total_ != 0;
    return body_ ? Result::TAKEN : Result::FRAME;
  }

  bool point_() {
    const float range = value_(0), azimuth = value_(1), elevation = value_(2), speed = value_(3), strength = value_(4);
    // Written so that NaN fails too.
    if (!(range >= 0 && range < 30 && std::fabs(azimuth) < 4 && std::fabs(elevation) < 4 && std::fabs(speed) < 50 &&
          strength >= 0 && strength < 1e9f))
      return false;
    if (done_ >= MAX_POINTS)
      return true;
    if (!points_.empty())
      points_[done_] = {range, azimuth, elevation, speed, strength};
    if (!want_line_)
      return true;
    const auto fit = [](float v) { return static_cast<uint8_t>(static_cast<int8_t>(std::lround(std::clamp(v, -127.0f, 127.0f)))); };
    const uint16_t cm = std::lround(range * 100);
    const uint8_t out[6] = {static_cast<uint8_t>(cm), static_cast<uint8_t>(cm >> 8), fit(azimuth * 80), fit(elevation * 80), fit(speed * 20),
                            static_cast<uint8_t>(std::lround(std::min(255.0f, 32 * std::log10(std::max(1.0f, strength)))))};
    static const char CHARS[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (int i = 0; i < 6; i += 3) {
      const uint32_t three = out[i] << 16 | out[i + 1] << 8 | out[i + 2];
      for (int shift = 18; shift >= 0; shift -= 6)
        line_.push_back(CHARS[three >> shift & 63]);
    }
    return true;
  }

  Result finish_() {
    body_ = false;
    return Result::FRAME;
  }

  uint8_t raw_[20];  // the header and each point are this long
  uint8_t len_{0};
  bool body_{false};
  uint32_t number_{0};
  uint16_t moving_{0};
  uint32_t total_{0};
  uint32_t done_{0};
  bool want_line_{false};
  std::string line_;
  std::vector<RadarPoint> points_;  // empty: nobody wants them
};

}  // namespace aqara_fp2
}  // namespace esphome
