#pragma once

#include "esphome/components/binary_sensor/binary_sensor.h"
#include "esphome/components/sensor/sensor.h"
#include "esphome/core/automation.h"
#include "esphome/core/component.h"

#include "rule.h"

namespace esphome {
namespace light_check {

// Takes the two sensors to the rule, and runs on_dark. rule.h does the thinking.
class LightCheck : public PollingComponent {
 public:
  LightCheck(binary_sensor::BinarySensor *presence_sensor, sensor::Sensor *light_sensor)
      : PollingComponent(100), presence_sensor_(presence_sensor), light_sensor_(light_sensor) {}

  void update() override;
  void dump_config() override;

  // For the log: with several checks it must say which.
  void set_name(const char *name) { this->name_ = name; }
  void set_empty_for(uint32_t ms) { this->rule_.set_empty_for(ms); }
  void set_rise(float lx) { this->rule_.set_rise(lx); }
  void set_bright(float lx) { this->rule_.set_bright(lx); }
  void set_wait(uint32_t ms) { this->rule_.set_wait(ms); }
  void set_attempts(uint8_t attempts) { this->rule_.set_attempts(attempts); }

  // With the number of the attempt, from 1.
  Trigger<uint8_t> *get_dark_trigger() { return &this->dark_trigger_; }

 protected:
  binary_sensor::BinarySensor *presence_sensor_;
  sensor::Sensor *light_sensor_;
  const char *name_{""};
  Rule rule_;
  Trigger<uint8_t> dark_trigger_;
};

}  // namespace light_check
}  // namespace esphome
