#pragma once

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>

namespace esphome {
namespace aqara_fp2_accel {

// Has the sensor been turned since its map was made? Compares the direction
// of gravity with a stored one. tests/aqara_fp2_accel runs this file on a PC,
// so it has no ESPHome includes.
//
// The limits come from the da218B (1024 counts per g):
// - Noise is 3 to 7 counts a sample, so about 2 in the mean of ten: 0.1
//   degrees on each axis.
// - The zero point drifts by 0.6 mg per kelvin on each axis. In the worst
//   direction that is 0.05 degrees per kelvin, or 2 degrees over 40 K, which
//   covers a cold start in winter against a hot summer day.
// So drift stays well below the default 5 degrees, and a sensor that was put
// back reads less than 3 degrees at any temperature.

// A direction in raw counts. The factory correction is left out on purpose. It
// is a few hundredths of a g and moves both directions alike, but a stored
// reference that contains it would be wrong once fctry is lost or restored.
struct GravityVector {
  float x{0.0f};
  float y{0.0f};
  float z{0.0f};

  float length() const { return std::sqrt(x * x + y * y + z * z); }
};

// 0 to 180 degrees. atan2 keeps its precision near 0, where acos loses it.
inline float angle_between_deg(const GravityVector &a, const GravityVector &b) {
  const GravityVector cross{a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x};
  const float dot = a.x * b.x + a.y * b.y + a.z * b.z;
  return std::atan2(cross.length(), dot) * 57.2957795f;
}

// What one block of samples (ten, about a second) says.
struct AccelBlock {
  GravityVector mean{};
  float spread{0.0f};  // RMS distance of the samples from their mean, in counts
  bool frozen{false};  // an axis read the same in every sample; a live one has noise
};

inline AccelBlock summarise_block(const int16_t *x, const int16_t *y, const int16_t *z, size_t count) {
  AccelBlock block;
  float variance = 0.0f;
  auto axis_mean = [&](const int16_t *samples) {
    int32_t sum = 0;
    bool same = true;
    for (size_t i = 0; i < count; i++) {
      sum += samples[i];
      same = same && samples[i] == samples[0];
    }
    const float mean = static_cast<float>(sum) / count;
    for (size_t i = 0; i < count; i++)
      variance += (samples[i] - mean) * (samples[i] - mean) / count;
    block.frozen = block.frozen || same;
    return mean;
  };
  block.mean = {axis_mean(x), axis_mean(y), axis_mean(z)};
  block.spread = std::sqrt(variance);
  return block;
}

// Kept in flash. Never change its size: ESPHome only loads a record of the
// size it asks for, so every sensor would lose its reference and take the
// position it happens to be in as the right one.
struct PositionRecord {
  uint8_t moved{0};
  uint8_t reserved[3]{};
  GravityVector reference{};
};
static_assert(sizeof(PositionRecord) == 16, "stored in flash");

class PositionWatch {
 public:
  // What update() tells its caller. Several can be set at once.
  enum Event : uint8_t {
    STATE_CHANGED = 0x01,    // known() or moved() changed
    RECORD_CHANGED = 0x02,   // record() must be saved
    REFERENCE_TAKEN = 0x04,  // record() holds a new reference
    CONFIRM_EXPIRED = 0x08,  // confirm() found no steady position; the old reference stays
    READINGS_LOST = 0x10,    // no usable block for about a minute
  };

  // Waits are counted in blocks, so neither a stalled main loop nor the wrap of
  // millis() can shorten them. Only giving up (patience_ms_) goes by the clock.
  void setup(float threshold_deg, uint32_t block_ms, uint32_t now_ms) {
    threshold_deg_ = threshold_deg;
    hold_blocks_ = std::max<uint32_t>(2, (HOLD_MS + block_ms - 1) / block_ms);
    first_reference_blocks_ = std::max(hold_blocks_, (FIRST_REFERENCE_MS + block_ms - 1) / block_ms);
    patience_ms_ = PATIENCE_MS + 5 * block_ms;
    last_usable_ms_ = now_ms;
  }

  // Takes over the stored record. False if it can't be a direction of gravity;
  // then only confirm() makes a new one.
  bool restore(const PositionRecord &record) {
    first_start_ = false;
    if (!is_gravity_(record.reference))
      return false;
    record_ = record;
    has_reference_ = true;
    return true;
  }

  // "This is the right position": the next ten steady seconds become the
  // reference. The block in progress began before the call, so it is left out.
  void confirm(uint32_t now_ms) {
    confirming_ = true;
    confirm_since_ms_ = now_ms;
    skip_block_ = true;
  }

  // Call this on every pass of the main loop, with the new block if there is
  // one and nullptr otherwise. Returns a set of Events.
  uint8_t update(const AccelBlock *block, uint32_t now_ms) {
    uint8_t events = 0;
    if (block != nullptr) {
      if (!block->frozen && is_gravity_(block->mean)) {
        last_usable_ms_ = now_ms;
        readings_lost_ = false;
        const GravityVector direction = follow_(*block);
        events |= reference_due_() ? take_reference_() : compare_(direction);
      } else {
        against_blocks_ = 0;  // not gravity, so no evidence of a move
      }
    }

    if (confirming_ && now_ms - confirm_since_ms_ >= patience_ms_) {
      confirming_ = false;
      events |= CONFIRM_EXPIRED;
    }
    if (!readings_lost_ && now_ms - last_usable_ms_ >= patience_ms_) {
      readings_lost_ = true;
      against_blocks_ = 0;
      events |= READINGS_LOST;
      if (known_)
        events |= STATE_CHANGED;
      known_ = false;
    }
    return events;
  }

  bool has_reference() const { return has_reference_; }
  const PositionRecord &record() const { return record_; }
  // moved() and angle_deg() mean something only while known() is true. It is
  // false without a reference, without readings, and after a start until they
  // agree with the stored state or have contradicted it for ten seconds.
  bool known() const { return known_; }
  bool moved() const { return record_.moved != 0; }
  float angle_deg() const { return angle_deg_; }
  float threshold_deg() const { return threshold_deg_; }
  float back_deg() const { return threshold_deg_ * BACK_FRACTION; }

 protected:
  // How long the angle must stay past a limit. A slam rings for a second or two.
  static constexpr uint32_t HOLD_MS = 10000;
  // How long the sensor must hang still for its first reference. Nobody holds
  // it that long, and after a power-up most of the warming up is over by then.
  static constexpr uint32_t FIRST_REFERENCE_MS = 600000;
  // How long to wait for a steady position after confirm(), and for a usable block.
  static constexpr uint32_t PATIENCE_MS = 60000;
  // "Moved" clears below this share of the threshold.
  static constexpr float BACK_FRACTION = 0.6f;
  // Steady means: each block's samples spread by less than this many counts
  // (noise alone gives about 12 over three axes), and its direction stays this
  // close to the running mean.
  static constexpr float QUIET_SPREAD = 40.0f;
  static constexpr float STEADY_DEG = 2.0f;
  // Weight limit of the running mean, so that it follows drift.
  static constexpr uint32_t AVERAGE_BLOCKS = 16;

  // 0.5 to 1.5 g. A failed bus reads as all zeros or all ones, which is 0 g.
  static bool is_gravity_(const GravityVector &v) { return v.length() >= 512.0f && v.length() <= 1536.0f; }

  // Counts and averages the steady blocks. Returns where gravity points now:
  // that average, or the block itself if it is somewhere else.
  GravityVector follow_(const AccelBlock &block) {
    const bool agrees = steady_blocks_ > 0 && angle_between_deg(block.mean, average_) <= STEADY_DEG;
    const bool quiet = block.spread <= QUIET_SPREAD;
    if (quiet && agrees) {
      steady_blocks_ = std::min(steady_blocks_ + 1, first_reference_blocks_);
      const float weight = std::min(steady_blocks_, AVERAGE_BLOCKS);
      average_.x += (block.mean.x - average_.x) / weight;
      average_.y += (block.mean.y - average_.y) / weight;
      average_.z += (block.mean.z - average_.z) / weight;
    } else if (quiet) {
      average_ = block.mean;
      steady_blocks_ = 1;
    }
    const GravityVector direction = quiet || agrees ? average_ : block.mean;
    // A slam or a bad read only restarts the ten seconds of confirm(). The
    // first reference would wait for ever if it needed ten minutes without one.
    if (confirming_ && (skip_block_ || !quiet))
      steady_blocks_ = 0;
    skip_block_ = false;
    return direction;
  }

  // Without a request, only a sensor that never stored a reference takes one.
  bool reference_due_() const {
    if (confirming_)
      return steady_blocks_ >= hold_blocks_;
    return first_start_ && steady_blocks_ >= first_reference_blocks_;
  }

  uint8_t take_reference_() {
    record_ = PositionRecord{};
    record_.reference = average_;
    first_start_ = false;
    has_reference_ = true;
    known_ = true;
    confirming_ = false;
    against_blocks_ = 0;
    angle_deg_ = 0.0f;
    return REFERENCE_TAKEN | RECORD_CHANGED | STATE_CHANGED;
  }

  // Moved and back both need the same evidence: ten seconds of blocks that all
  // contradict the present state.
  uint8_t compare_(const GravityVector &direction) {
    if (!has_reference_)
      return 0;
    angle_deg_ = angle_between_deg(direction, record_.reference);
    const bool against = moved() ? angle_deg_ < back_deg() : angle_deg_ > threshold_deg_;
    if (against && ++against_blocks_ < hold_blocks_)
      return 0;
    uint8_t events = 0;
    if (against) {
      record_.moved = moved() ? 0 : 1;
      events = STATE_CHANGED | RECORD_CHANGED;
    } else if (!known_) {
      events = STATE_CHANGED;
    }
    known_ = true;
    against_blocks_ = 0;
    return events;
  }

  float threshold_deg_{5.0f};
  uint32_t hold_blocks_{0};
  uint32_t first_reference_blocks_{0};
  uint32_t patience_ms_{0};

  PositionRecord record_{};
  bool first_start_{true};
  bool has_reference_{false};
  bool known_{false};
  float angle_deg_{0.0f};
  uint32_t against_blocks_{0};

  GravityVector average_{};
  uint32_t steady_blocks_{0};

  bool confirming_{false};
  bool skip_block_{false};
  uint32_t confirm_since_ms_{0};

  bool readings_lost_{false};
  uint32_t last_usable_ms_{0};
};

}  // namespace aqara_fp2_accel
}  // namespace esphome
