#pragma once

#include <vector>

#include "esphome/components/binary_sensor/binary_sensor.h"
#include "esphome/core/component.h"

#include "../aqara_fp2/fp2_component.h"
#include "room_occupancy.h"

namespace esphome {
namespace aqara_fp2_room_occupancy {

/// Is somebody in the room, also when the radar no longer sees them
/// (docs/room-occupancy.md)? room_occupancy.h does the thinking. This class
/// tells it what the radar says and publishes the answers. It sends nothing to
/// the radar.
class AqaraFP2RoomOccupancy : public Component, public aqara_fp2::FP2Listener {
 public:
  void setup() override;
  void loop() override;
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::LATE; }

  void set_parent(aqara_fp2::FP2Component *parent) {
    this->parent_ = parent;
    parent->add_listener(this);
  }
  void set_occupied_sensor(binary_sensor::BinarySensor *sensor) { this->occupied_ = sensor; }
  void set_staying_sensor(binary_sensor::BinarySensor *sensor) { this->staying_ = sensor; }
  void set_hold_time(uint32_t ms) { this->hold_ms_ = ms; }
  void set_leave_time(uint32_t ms) { this->room_.set_leave_ms(ms); }
  // For a zone without one, its type decides (zone_type_hold_ms).
  void set_zone_hold_time(const aqara_fp2::FP2Zone *zone, uint32_t ms) { this->zone_holds_.push_back({zone, 0, ms}); }
  void set_slot_hold_time(uint8_t slot, uint32_t ms) { this->zone_holds_.push_back({nullptr, slot, ms}); }

  void on_targets(const aqara_fp2::RadarTarget *targets, size_t count) override;
  void on_tracks_deleted() override;
  void on_radar_lost() override { this->room_.tracks_lost(millis()); }

 protected:
  struct ZoneHold {
    const aqara_fp2::FP2Zone *zone;  // or nullptr, and the slot of one added from the card
    uint8_t slot;
    uint32_t ms;
  };

  uint32_t hold_ms_in_(uint8_t zone_id) const;
  void publish_();

  aqara_fp2::FP2Component *parent_{nullptr};
  binary_sensor::BinarySensor *occupied_{nullptr};
  binary_sensor::BinarySensor *staying_{nullptr};
  RoomOccupancy room_;
  std::vector<ZoneHold> zone_holds_;
  uint32_t hold_ms_{0};
  uint32_t last_tick_{0};
  uint8_t mount_{0};  // mounting position and mirroring, at the last tick
  // Published last, before any filters. -1: nothing yet.
  int8_t occupied_published_{-1}, staying_published_{-1};
};

}  // namespace aqara_fp2_room_occupancy
}  // namespace esphome
