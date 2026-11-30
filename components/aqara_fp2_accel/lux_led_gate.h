#pragma once

#include <cstdint>

namespace esphome {
namespace aqara_fp2_accel {

// OPT3001 runs in continuous mode with an 800 ms integration window (config
// 0xCE10). When an LED turns off mid-conversion, that contaminated conversion
// can finish up to 800 ms later, and the first completely LED-free conversion
// finishes up to 1600 ms later (up to ~1760 ms with +/-10% OPT3001 oscillator
// tolerance). 1800 ms gives a clean margin and also spans ESPHome's status_led
// warning blink cycle (250 ms on / 1250 ms off).
static constexpr uint32_t OPT3001_LED_SETTLE_MS = 1800;

struct LuxLedGate {
  bool blanking_active{false};
  uint32_t last_led_on_ms{0};

  // Update the blanking gate with the current LED state at timestamp `now_ms`.
  // Returns true while lux sampling must be paused (LED on or settling).
  bool update(bool led_on, uint32_t now_ms, uint32_t settle_ms = OPT3001_LED_SETTLE_MS) {
    if (led_on) {
      blanking_active = true;
      last_led_on_ms = now_ms;
      return true;
    }
    if (blanking_active) {
      if (static_cast<uint32_t>(now_ms - last_led_on_ms) < settle_ms) {
        return true;
      }
      // Clear once settled so a 49.7-day uint32_t millis() wrap cannot
      // re-trigger blanking.
      blanking_active = false;
    }
    return false;
  }
};

}  // namespace aqara_fp2_accel
}  // namespace esphome
