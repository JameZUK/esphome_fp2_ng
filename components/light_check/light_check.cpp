#include "light_check.h"

#include "esphome/core/hal.h"
#include "esphome/core/log.h"

namespace esphome {
namespace light_check {

static const char *const TAG = "light_check";

void LightCheck::update() {
  Rule::Presence presence = Rule::Presence::UNKNOWN;
  if (this->presence_sensor_->has_state())
    presence = this->presence_sensor_->state ? Rule::Presence::ON : Rule::Presence::OFF;
  // Without the light sensor's filters, which may be slow.
  const auto result = this->rule_.update(presence, this->light_sensor_->get_raw_state(), millis());
  const float seconds = this->rule_.took_ms() / 1000.0f;
  switch (result) {
    case Rule::Result::NOTHING:
      break;
    case Rule::Result::BRIGHTER:
      ESP_LOGD(TAG, "'%s': %.1f lx brighter %.1f s after somebody came in, attempts: %u", this->name_,
               this->rule_.risen(), seconds, this->rule_.attempt());
      break;
    case Rule::Result::DARKER:
      ESP_LOGD(TAG, "'%s': somebody has switched the light off, %.1f s after they came in. Attempts: %u", this->name_,
               seconds, this->rule_.attempt());
      break;
    case Rule::Result::DARK:
      ESP_LOGW(TAG, "'%s': still dark %.1f s after somebody came in: attempt %u", this->name_, seconds,
               this->rule_.attempt());
      this->dark_trigger_.trigger(this->rule_.attempt());
      break;
    case Rule::Result::GAVE_UP:
      ESP_LOGW(TAG, "'%s': still dark %.1f s after somebody came in, after %u attempts. Giving up", this->name_, seconds,
               this->rule_.attempt());
      break;
  }
}

void LightCheck::dump_config() {
  ESP_LOGCONFIG(TAG, "Light Check:");
  LOG_BINARY_SENSOR("  ", "Presence Sensor", this->presence_sensor_);
  LOG_SENSOR("  ", "Light Sensor", this->light_sensor_);
}

}  // namespace light_check
}  // namespace esphome
