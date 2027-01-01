#pragma once

#include "radar_points.h"

namespace esphome {
namespace aqara_fp2 {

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

  /// The radar restarts or changes its operating mode, or its points stopped
  /// coming: what it said about the room no longer counts.
  virtual void on_radar_lost() {}
};

}  // namespace aqara_fp2
}  // namespace esphome
