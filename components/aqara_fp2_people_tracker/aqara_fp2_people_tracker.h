#pragma once

#include "esphome/components/sensor/sensor.h"
#include "esphome/components/text_sensor/text_sensor.h"
#include "esphome/core/component.h"
#include "esphome/core/preferences.h"

#include "../aqara_fp2/fp2_component.h"
#include "people_counter.h"

namespace esphome {
namespace aqara_fp2_people_tracker {

/// A second tracker, on the ESP32, which keeps several people apart better than
/// the radar's own (docs/people-tracker.md). people_tracker.h does the work.
/// This class gives it the radar's points and the map, and publishes what it
/// finds. The rest of the component doesn't know about it.
class AqaraFP2PeopleTracker : public Component, public aqara_fp2::FP2Listener {
 public:
  void setup() override;
  void loop() override;
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::LATE; }

  void set_parent(aqara_fp2::FP2Component *parent) {
    this->parent_ = parent;
    parent->add_listener(this, true);
  }
  void set_count_sensor(sensor::Sensor *sensor) { this->count_ = sensor; }
  void set_places_sensor(text_sensor::TextSensor *sensor) { this->places_ = sensor; }
  void set_interval(uint32_t ms) { this->interval_ms_ = ms; }

  void on_points(const aqara_fp2::RadarPointFrame &frame) override;
  void on_radar_lost() override;

 protected:
  void read_map_();
  uint8_t mount_() const;  // a number for each way to mount the sensor; 0: on a wall, not mirrored
  void load_doors_();
  void keep_doors_();
  void publish_();
  void tell_debug_port_();

  aqara_fp2::FP2Component *parent_{nullptr};
  sensor::Sensor *count_{nullptr};
  text_sensor::TextSensor *places_{nullptr};
  uint32_t interval_ms_{1000};

  PeopleCounter counter_;
  int published_{PeopleCounter::UNKNOWN};
  uint32_t places_ms_{0};
  uint32_t map_ms_{0};            // when the map was read
  ESPPreferenceObject doors_pref_;  // where people come in: learned, kept over a restart
  uint8_t doors_mount_{0};          // with the sensor mounted like this
  uint16_t visits_{0};              // how many had come in when they were last saved
  uint32_t longest_us_{0}, total_us_{0}, steps_{0}, told_ms_{0};  // the time it takes
};

}  // namespace aqara_fp2_people_tracker
}  // namespace esphome
