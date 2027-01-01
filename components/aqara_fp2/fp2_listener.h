#pragma once

#include <cstddef>
#include <cstdint>

#include "esphome/core/defines.h"

#include "radar_points.h"

namespace esphome {
namespace aqara_fp2 {

/// Somebody the radar follows, as in its target report (docs/protocol.md,
/// Target records).
struct RadarTarget {
  uint8_t slot;    // 0 to 9. The same one for as long as the radar follows them, then used again
  int16_t x, y;    // cm
  int16_t speed;   // cm/s; 0 in a frame without points of them
  uint8_t status;  // 0 a person. With the pet filter on also 1 an animal, 0xFF not decided yet
  uint8_t zone;    // the radar's number of the zone they are in, 0: none
};

/// For a component that works with what the radar sends
/// (FP2Component::add_listener(), docs/development.md). All calls come from the
/// main loop.
class FP2Listener {
 public:
  virtual ~FP2Listener() = default;

  /// The points of one radar frame: every 150 ms in Zone Detection, also when
  /// there are none. They are gone after the call. Only for a listener that
  /// asked for them.
  virtual void on_points(const RadarPointFrame & /*frame*/) {}

#ifdef USE_FP2_TARGET_LISTENER
  /// Everybody the radar follows: every 0.75 s while there is anybody, at once
  /// when their number changes, and once with nobody when the last one has gone.
  /// In Fall Detection and Sleep Monitoring it sends none (sends_targets()).
  virtual void on_targets(const RadarTarget * /*targets*/, size_t /*count*/) {}

  /// Delete False Targets or Reset Absence: the radar is about to forget
  /// everybody it follows. Real people are found again when they move.
  virtual void on_tracks_deleted() {}
#endif

  /// The radar restarts or changes its operating mode, or its points stopped
  /// coming: what it said about the room no longer counts.
  virtual void on_radar_lost() {}
};

}  // namespace aqara_fp2
}  // namespace esphome
