#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include "aqara_fp2_accel.h"
#include "esphome/core/log.h"
#include "esphome/core/hal.h"
#include "esphome/core/helpers.h"
#include <cmath>
#include <algorithm>
#include <nvs_flash.h>
#include <nvs.h>
#include <driver/gpio.h>
#include <soc/gpio_sig_map.h>
#include <soc/gpio_struct.h>
#include <soc/ledc_struct.h>

namespace esphome {
namespace aqara_fp2_accel {

// Per-transfer timeout. A 7-byte read at 400 kHz takes about 0.2 ms. On a NACK
// the ESP-IDF 5.x i2c_master driver on the ESP32 busy-waits this long for the
// bus to go idle, which it never does there ("I2C bus is still busy but
// software timeout detected"), then resets its state machine. So the timeout
// is also the CPU time each NACK costs. It was 1000 ms, then 20 ms.
static const int I2C_XFER_TIMEOUT_MS = 5;
// A failed read is tried once more after the bus reset. The da218B NACKs a
// small share of reads; the retry nearly always succeeds, so no sample is lost.
static const int I2C_READ_ATTEMPTS = 2;
// Same SDA/SCL glitch filter (APB cycles) the legacy driver, and so the stock
// firmware, applies by default. Zero-initialised it would be off.
static const uint8_t I2C_GLITCH_IGNORE_CNT = 7;

// Onboard RGB LED pins on the Aqara FP2 (blue, red, green), all active low.
// All three are < 32 so they live in GPIO.out / GPIO.enable.
static constexpr uint8_t FP2_LED_PINS[3] = {14, 26, 27};

// Inspect ESP32 GPIO matrix and LEDC peripheral registers directly so LED
// state is detected regardless of how a user configures the pins (status_led,
// gpio output/switch, or ledc PWM light) and without pulling esp_driver_ledc
// into builds that do not configure LEDC.
static bool is_active_low_led_pin_on(uint8_t pin) {
  if (pin >= 32) {
    return false;
  }
  const uint32_t mask = 1U << pin;
  const uint32_t func_sel = GPIO.func_out_sel_cfg[pin].func_sel;
  const bool inv = GPIO.func_out_sel_cfg[pin].inv_sel != 0;
  const bool oen_sel = GPIO.func_out_sel_cfg[pin].oen_sel != 0;
  const bool oen_inv = GPIO.func_out_sel_cfg[pin].oen_inv_sel != 0;

  // Case 1: Plain GPIO output (e.g. status_led, gpio output/switch).
  if (func_sel == SIG_GPIO_OUT_IDX) {
    const bool output_enabled = ((GPIO.enable & mask) != 0) ^ oen_inv;
    if (!output_enabled) {
      return false;
    }
    const bool high = ((GPIO.out & mask) != 0) ^ inv;
    return !high;
  }

  // Case 2: LEDC PWM output (high-speed or low-speed channel 0..7).
  uint32_t speed_mode = 0;
  uint32_t channel = 0;
  if (func_sel >= LEDC_HS_SIG_OUT0_IDX && func_sel <= LEDC_HS_SIG_OUT7_IDX) {
    speed_mode = 0;
    channel = func_sel - LEDC_HS_SIG_OUT0_IDX;
  } else if (func_sel >= LEDC_LS_SIG_OUT0_IDX && func_sel <= LEDC_LS_SIG_OUT7_IDX) {
    speed_mode = 1;
    channel = func_sel - LEDC_LS_SIG_OUT0_IDX;
  } else {
    return false;
  }

  if (oen_sel) {
    const bool output_enabled = ((GPIO.enable & mask) != 0) ^ oen_inv;
    if (!output_enabled) {
      return false;
    }
  }

  const volatile auto &ch = LEDC.channel_group[speed_mode].channel[channel];
  if (ch.conf0.sig_out_en == 0) {
    // Channel stopped (e.g. ledc_stop): pin is held at idle_lv before inv_sel.
    const bool high = (ch.conf0.idle_lv != 0) ^ inv;
    return !high;
  }

  const uint32_t timer_sel = ch.conf0.timer_sel;
  const uint32_t res_bits = LEDC.timer_group[speed_mode].timer[timer_sel].conf.duty_resolution;
  if (res_bits == 0 || res_bits > 20) {
    return false;
  }

  // ESP32 LEDC stores duty in 25-bit fixed point with 4 fractional dithering
  // bits, so 100% duty is 1 << (res_bits + 4). When a non-fade update is still
  // waiting for the next PWM cycle to latch (duty_start=1, duty_scale=0, e.g.
  // immediately after LEDCOutput::setup()), read the pending duty register;
  // otherwise read the live duty_rd register (which also tracks hardware fades).
  const uint32_t full_duty = 1U << (res_bits + 4);
  const uint32_t duty_raw =
      (ch.conf1.duty_start != 0 && ch.conf1.duty_scale == 0)
          ? ch.duty.duty
          : ch.duty_rd.duty_read;
  return inv ? (duty_raw > 0) : (duty_raw < full_duty);
}

bool AqaraFP2Accel::i2c_init_bus() {
  ESP_LOGI(TAG, "Initializing I2C bus on port %d (SDA=%d, SCL=%d, freq=%" PRIu32 " Hz)",
           i2c_port_, sda_pin_, scl_pin_, frequency_);

  i2c_master_bus_config_t bus_conf = {};
  bus_conf.clk_source = I2C_CLK_SRC_DEFAULT;
  bus_conf.i2c_port = i2c_port_;
  bus_conf.sda_io_num = static_cast<gpio_num_t>(sda_pin_);
  bus_conf.scl_io_num = static_cast<gpio_num_t>(scl_pin_);
  bus_conf.glitch_ignore_cnt = I2C_GLITCH_IGNORE_CNT;
  bus_conf.flags.enable_internal_pullup = true;

  esp_err_t err = i2c_new_master_bus(&bus_conf, &bus_handle_);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "I2C new master bus failed: %s", esp_err_to_name(err));
    return false;
  }

  i2c_device_config_t dev_conf = {};
  dev_conf.dev_addr_length = I2C_ADDR_BIT_LEN_7;
  dev_conf.device_address = ACC_SENSOR_ADDR;
  dev_conf.scl_speed_hz = frequency_;

  err = i2c_master_bus_add_device(bus_handle_, &dev_conf, &device_handle_);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "I2C add device failed: %s", esp_err_to_name(err));
    return false;
  }

  ESP_LOGI(TAG, "I2C bus initialized successfully");
  i2c_initialized_ = true;
  return true;
}

// --- OPT3001 Light Sensor ---

bool AqaraFP2Accel::opt3001_init_() {
  // Add OPT3001 as a second device on the I2C bus
  i2c_device_config_t dev_conf = {};
  dev_conf.dev_addr_length = I2C_ADDR_BIT_LEN_7;
  dev_conf.device_address = OPT3001_ADDR;
  dev_conf.scl_speed_hz = frequency_;

  esp_err_t err = i2c_master_bus_add_device(bus_handle_, &dev_conf, &opt3001_handle_);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "OPT3001: failed to add I2C device: %s", esp_err_to_name(err));
    opt3001_handle_ = nullptr;
    return false;
  }
  return opt3001_configure_();
}

// At setup, and again every OPT3001_RETRY_MS while the sensor doesn't answer.
bool AqaraFP2Accel::opt3001_configure_() {
  // Verify manufacturer ID (should be 0x5449 = "TI")
  uint16_t mfr_id = 0;
  if (!opt3001_read_reg_(OPT3001_REG_MANUFACTURER_ID, &mfr_id)) {
    ESP_LOGE(TAG, "OPT3001: failed to read manufacturer ID");
    return false;
  }
  ESP_LOGI(TAG, "OPT3001: Manufacturer ID = 0x%04X %s", mfr_id,
           mfr_id == 0x5449 ? "(TI - correct)" : "(unexpected!)");

  // Verify device ID (should be 0x3001)
  uint16_t dev_id = 0;
  if (!opt3001_read_reg_(OPT3001_REG_DEVICE_ID, &dev_id)) {
    ESP_LOGE(TAG, "OPT3001: failed to read device ID");
    return false;
  }
  ESP_LOGI(TAG, "OPT3001: Device ID = 0x%04X %s", dev_id,
           dev_id == 0x3001 ? "(OPT3001 - correct)" : "(unexpected!)");

  // Configure: automatic full-scale, 800ms conversion, continuous mode
  // Config = 0xCE10:
  //   [15:12] = 0xC (automatic range)
  //   [11]    = 1 (800ms conversion time)
  //   [10:9]  = 1,1 (continuous conversion)
  //   [8:5]   = 0000
  //   [4]     = 1 (latch interrupt)
  //   [3:0]   = 0000
  uint16_t config = 0xCE10;
  if (!opt3001_write_reg_(OPT3001_REG_CONFIG, config)) {
    ESP_LOGE(TAG, "OPT3001: failed to write config");
    return false;
  }

  ESP_LOGI(TAG, "OPT3001: initialized successfully (continuous mode, 800ms, auto-range)");
  opt3001_initialized_ = true;
  return true;
}

bool AqaraFP2Accel::opt3001_read_reg_(uint8_t reg, uint16_t *value) {
  uint8_t data[2];
  esp_err_t err = ESP_FAIL;
  for (int attempt = 0; attempt < I2C_READ_ATTEMPTS; attempt++) {
    err = i2c_master_transmit_receive(opt3001_handle_, &reg, 1, data, 2, I2C_XFER_TIMEOUT_MS);
    if (err == ESP_OK)
      break;
    i2c_light_errors_++;
    i2c_last_error_ = err;
    if (err == ESP_ERR_INVALID_STATE || err == ESP_ERR_TIMEOUT) {
      i2c_master_bus_reset(bus_handle_);
    }
  }
  if (err != ESP_OK) {
    i2c_light_lost_++;
    return false;
  }
  *value = ((uint16_t)data[0] << 8) | data[1];
  return true;
}

bool AqaraFP2Accel::opt3001_write_reg_(uint8_t reg, uint16_t value) {
  uint8_t buf[3] = {reg, (uint8_t)(value >> 8), (uint8_t)(value & 0xFF)};
  return i2c_transmit_(opt3001_handle_, buf, 3) == ESP_OK;
}

// Both chips get their settings only once, so a write is tried as often as a
// read, with the same bus reset in between.
esp_err_t AqaraFP2Accel::i2c_transmit_(i2c_master_dev_handle_t device, const uint8_t *data, size_t len) {
  esp_err_t err = ESP_FAIL;
  for (int attempt = 0; attempt < I2C_READ_ATTEMPTS; attempt++) {
    err = i2c_master_transmit(device, data, len, I2C_XFER_TIMEOUT_MS);
    if (err == ESP_OK)
      break;
    i2c_last_error_ = err;
    if (err == ESP_ERR_INVALID_STATE || err == ESP_ERR_TIMEOUT)
      i2c_master_bus_reset(bus_handle_);
  }
  return err;
}

bool AqaraFP2Accel::opt3001_read_lux_(float *lux) {
  uint16_t raw = 0;
  if (!opt3001_read_reg_(OPT3001_REG_RESULT, &raw)) {
    return false;
  }

  // Exponent = bits [15:12], Mantissa = bits [11:0]
  // Raw centilux = 2^exponent * mantissa (in 1/100 lux units)
  uint8_t exponent = (raw >> 12) & 0x0F;
  uint16_t mantissa = raw & 0x0FFF;
  // OPT3001 datasheet: lux = 0.01 * 2^E * R
  float raw_lux = (float)(1u << exponent) * (float)mantissa * 0.01f;
  *lux = calibrate_lux_(raw_lux);
  return true;
}

// Calibration exactly as stock fw1 applies it (FUN_400e8238), in whole lux
// units. The sensor sits behind the front window, so even uncalibrated units
// get a ~3.9x built-in gain. Differences from stock: we keep fractional lux
// (stock truncates to an integer before and after calibrating) and leave
// smoothing to YAML filters (stock uses a 10-sample trimmed mean).
float AqaraFP2Accel::calibrate_lux_(float x) const {
  auto default_low = [](float v) { return v * 3.855f + 1.4f; };
  auto default_high = [](float v) { return v * 3.876f + 2.9f; };
  float cal;
  if (lux_low_valid_ && lux_high_valid_) {
    cal = (x > (float) lux_low_max_) ? x * lux_high_k_ + lux_high_b_ : x * lux_low_k_ + lux_low_b_;
  } else if (lux_high_valid_) {
    cal = x * lux_high_k_ + lux_high_b_;
    if (cal < (float) lux_high_min_)
      cal = default_low(x);
  } else if (lux_low_valid_) {
    cal = x * lux_low_k_ + lux_low_b_;
    if (cal > (float) lux_low_max_)
      cal = default_high(x);
  } else {
    cal = default_low(x);
    if (cal > 160.0f)
      cal = default_high(x);
  }
  if (cal < 0.0f)
    cal = 0.0f;
  if (cal > 83000.0f)  // OPT3001 full scale is ~83.8 klux
    cal = 83000.0f;
  return cal;
}

float AqaraFP2Accel::get_lux() const {
  if (mutex_ == nullptr) return 0.0f;
  xSemaphoreTake(mutex_, portMAX_DELAY);
  float value = lux_value_;
  xSemaphoreGive(mutex_);
  return value;
}

bool AqaraFP2Accel::is_any_led_on_() const {
  for (uint8_t pin : FP2_LED_PINS) {
    if (is_active_low_led_pin_on(pin)) {
      return true;
    }
  }
  return false;
}

// A unit migrated over the air (docs/ota-migration.md) reaches ESPHome
// through software restarts from the stock firmware, which dims its LEDs with
// LEDC PWM. A software restart resets neither the GPIO matrix nor LEDC, so an
// LED the stock firmware left on stays faintly lit, and the lux gate pauses
// for it for good. setup() runs at BUS priority, before any light or output
// component, so switch off any LED pin that is lit at boot; a component that
// uses the pin sets it up again afterwards. After a power-up none is lit.
void AqaraFP2Accel::release_stale_leds_() {
  for (uint8_t pin : FP2_LED_PINS) {
    if (is_active_low_led_pin_on(pin)) {
      gpio_reset_pin(static_cast<gpio_num_t>(pin));
      ESP_LOGI(TAG, "LED on GPIO%u was still lit from the previous firmware; switched off", (unsigned) pin);
    }
  }
}

bool AqaraFP2Accel::update_lux_led_gate_() {
  if (!pause_lux_on_led_) {
    return false;
  }
  if (mutex_ != nullptr) {
    xSemaphoreTake(mutex_, portMAX_DELAY);
  }
  // Sample LED hardware and millis() inside the mutex so timestamps across
  // loop() and accel_task_ stay strictly monotonic.
  bool paused = lux_led_gate_.update(is_any_led_on_(), millis());
  if (mutex_ != nullptr) {
    xSemaphoreGive(mutex_);
  }
  return paused;
}

void AqaraFP2Accel::load_factory_calibration_() {
  // Never erase or reformat fctry on error: it also holds the unit's HomeKit
  // identity and serial, which can only come back from the user's backup.
  esp_err_t err = nvs_flash_init_partition("fctry");
  if (err != ESP_OK) {
    ESP_LOGW(TAG, "Factory NVS partition not available (%s) — using stock built-in lux defaults. "
             "Is fctry in the partition table, and was it erased? See docs/factory-data.md", esp_err_to_name(err));
    return;
  }

  nvs_handle_t handle;
  err = nvs_open_from_partition("fctry", "fac", NVS_READONLY, &handle);
  if (err != ESP_OK) {
    ESP_LOGW(TAG, "Failed to open factory NVS namespace 'fac' (0x%x)", err);
    return;
  }

  auto read_i16 = [&](const char *key, int16_t *out) -> bool {
    size_t size = sizeof(int16_t);
    return nvs_get_blob(handle, key, out, &size) == ESP_OK;
  };
  auto read_i32 = [&](const char *key, int32_t *out) -> bool {
    size_t size = sizeof(int32_t);
    return nvs_get_blob(handle, key, out, &size) == ESP_OK;
  };

  // Lux calibration coefficients (stock FUN_400e8f8c): k = int16/1000,
  // b = int16/10, bounds are int32 lux. A missing key leaves its value at 0,
  // which invalidates that range, as in stock.
  int16_t low_k = 0, low_b = 0, high_k = 0, high_b = 0;
  int32_t low_max = 0, high_min = 0, high_max = 0;
  read_i16("lux_low_k", &low_k);
  read_i16("lux_low_b", &low_b);
  read_i16("lux_high_k", &high_k);
  read_i16("lux_high_b", &high_b);
  read_i32("lux_low_max", &low_max);
  read_i32("lux_high_min", &high_min);
  read_i32("lux_high_max", &high_max);

  lux_low_k_ = (float) low_k / 1000.0f;
  lux_low_b_ = (float) low_b / 10.0f;
  lux_high_k_ = (float) high_k / 1000.0f;
  lux_high_b_ = (float) high_b / 10.0f;
  lux_low_max_ = low_max;
  lux_high_min_ = high_min;
  lux_high_max_ = high_max;
  lux_low_valid_ = low_max != 0 && lux_low_k_ > 0.0f;
  lux_high_valid_ = high_max != 0 && lux_high_k_ > 0.0f;
  if (lux_low_valid_ || lux_high_valid_) {
    ESP_LOGI(TAG, "Factory lux calibration: low %s k=%.3f b=%.1f max=%ld, high %s k=%.3f b=%.1f min=%ld max=%ld",
             lux_low_valid_ ? "ok" : "invalid", lux_low_k_, lux_low_b_, (long) lux_low_max_,
             lux_high_valid_ ? "ok" : "invalid", lux_high_k_, lux_high_b_, (long) lux_high_min_,
             (long) lux_high_max_);
  } else {
    ESP_LOGW(TAG, "No factory lux calibration — using stock built-in defaults");
  }

  // Accelerometer corrections
  int16_t cx = 0, cy = 0, cz = 0;
  if (read_i16("corr_x", &cx) && read_i16("corr_y", &cy) && read_i16("corr_z", &cz)) {
    accel_corr_x_ = cx;
    accel_corr_y_ = cy;
    accel_corr_z_ = cz;
    ESP_LOGI(TAG, "Factory accel corrections: x=%d y=%d z=%d", cx, cy, cz);
  }

  nvs_close(handle);
}


void AqaraFP2Accel::setup() {
  ESP_LOGCONFIG(TAG, "Setting up Aqara FP2 Accelerometer...");

  release_stale_leds_();

  // Initialize I2C bus
  if (!i2c_init_bus()) {
    ESP_LOGE(TAG, "Failed to initialize I2C bus");
    this->mark_failed();
    return;
  }

  // Initialize the accelerometer
  i2c_init_acc();

  // Initialize OPT3001 light sensor
  if (!opt3001_init_()) {
    ESP_LOGW(TAG, "OPT3001 light sensor not available");
  }

  // Load factory calibration from NVS (lux coefficients + accel corrections)
  load_factory_calibration_();

  // Create mutex for thread-safe access
  mutex_ = xSemaphoreCreateMutex();
  if (mutex_ == nullptr) {
    ESP_LOGE(TAG, "Failed to create mutex");
    this->mark_failed();
    return;
  }

#ifdef USE_FP2_POSITION_WATCH
  setup_position_watch_();
#endif

  if (sample_queue_wanted_) {
    sample_queue_ = xQueueCreate(SAMPLE_QUEUE_LEN, sizeof(AccelSample));
    if (sample_queue_ == nullptr)
      ESP_LOGW(TAG, "Fast-sampling queue not created; the debug port's accel channel stays empty");
  }

  // Seed LED blanking state before the task starts so an LED lit during boot
  // is already tracked.
  if (opt3001_initialized_) {
    update_lux_led_gate_();
  }

  // Create FreeRTOS task for I2C operations (priority 1, never above Wi-Fi/lwIP/OTA)
  task_running_ = true;
  BaseType_t result = xTaskCreate(
    accel_task_,           // Task function
    "accel_task",          // Task name
    5120,                  // Stack size
    this,                  // Parameter (this pointer)
    1,                     // Priority
    &task_handle_          // Task handle
  );

  if (result != pdPASS) {
    ESP_LOGE(TAG, "Failed to create accelerometer task");
    this->mark_failed();
    task_running_ = false;
  } else {
    ESP_LOGI(TAG, "Accelerometer task created successfully");
  }
}

void AqaraFP2Accel::loop() {
  // Report I2C errors at most once a minute, only when there are new ones. A
  // failed transfer that the retry recovered is a debug message; a lost read
  // (both attempts failed) is a warning.
  uint32_t now = millis();
  if (now - i2c_last_report_ms_ >= 60000 || i2c_last_report_ms_ == 0) {
    i2c_last_report_ms_ = now == 0 ? 1 : now;
    uint32_t acc = i2c_accel_errors_.load();
    uint32_t lux = i2c_light_errors_.load();
    uint32_t acc_lost = i2c_accel_lost_.load();
    uint32_t lux_lost = i2c_light_lost_.load();
    if (acc_lost != i2c_reported_accel_lost_ || lux_lost != i2c_reported_light_lost_) {
      ESP_LOGW(TAG, "I2C reads lost in the last minute: accelerometer %" PRIu32 ", light %" PRIu32
               " (failed transfers %" PRIu32 " / %" PRIu32 "; since boot lost %" PRIu32 " / %" PRIu32
               ", failed %" PRIu32 " / %" PRIu32 ", last: %s)",
               acc_lost - i2c_reported_accel_lost_, lux_lost - i2c_reported_light_lost_,
               acc - i2c_reported_accel_, lux - i2c_reported_light_, acc_lost, lux_lost, acc, lux,
               esp_err_to_name((esp_err_t) i2c_last_error_.load()));
    } else if (acc != i2c_reported_accel_ || lux != i2c_reported_light_) {
      ESP_LOGD(TAG, "I2C transfers retried in the last minute: accelerometer %" PRIu32 ", light %" PRIu32
               ", no reads lost (since boot %" PRIu32 " / %" PRIu32 ", last: %s)",
               acc - i2c_reported_accel_, lux - i2c_reported_light_, acc, lux,
               esp_err_to_name((esp_err_t) i2c_last_error_.load()));
    }
    i2c_reported_accel_ = acc;
    i2c_reported_light_ = lux;
    i2c_reported_accel_lost_ = acc_lost;
    i2c_reported_light_lost_ = lux_lost;
    if (i2c_errors_sensor_ != nullptr) {
      float total = (float) (acc + lux);
      if (std::isnan(i2c_errors_sensor_->get_raw_state()) || i2c_errors_sensor_->get_raw_state() != total)
        i2c_errors_sensor_->publish_state(total);
    }
  }

  // Update LED blanking state at main-loop cadence (~16 ms) so short
  // status_led blinks are caught on the same thread that toggles them.
  if (opt3001_initialized_) {
    bool lux_paused = update_lux_led_gate_();
    if (lux_paused != lux_paused_logged_) {
      lux_paused_logged_ = lux_paused;
      ESP_LOGD(TAG, "OPT3001: %s lux sampling (onboard LED %s)",
               lux_paused ? "pausing" : "resuming",
               lux_paused ? "active/settling" : "clear");
    }
  }

  // Publish lux from main loop (sensor publish is not thread-safe)
  if (light_sensor_ != nullptr) {
    float lux = 0.0f;
    bool valid = false;
    if (mutex_ != nullptr) {
      xSemaphoreTake(mutex_, portMAX_DELAY);
      lux = lux_value_;
      valid = lux_valid_;
      xSemaphoreGive(mutex_);
    }
    if (valid) {
      // Only publish on meaningful change (>5% or crossing zero)
      float last = light_sensor_->get_raw_state();
      if (std::isnan(last) || std::abs(lux - last) > (last * 0.05f + 0.5f)) {
        light_sensor_->publish_state(lux);
      }
    } else if (!std::isnan(light_sensor_->get_raw_state())) {
      light_sensor_->publish_state(NAN);  // the sensor stopped answering: unknown, not the last value
    }
  }

  // Publish vibration state on change
  if (vibration_sensor_ != nullptr) {
    bool vib = is_vibrating();
    if (!vibration_sensor_->has_state() || vibration_sensor_->state != vib) {
      vibration_sensor_->publish_state(vib);
    }
  }

  // Publish tilt angle on change >= 1 degree
  if (tilt_angle_sensor_ != nullptr) {
    int angle = 0;
    bool valid = false;
    if (mutex_ != nullptr) {
      xSemaphoreTake(mutex_, portMAX_DELAY);
      angle = output_angle_z_;
      valid = tilt_valid_;
      xSemaphoreGive(mutex_);
    }
    if (valid) {
      float last = tilt_angle_sensor_->get_raw_state();
      if (std::isnan(last) || std::abs(static_cast<float>(angle) - last) >= 1.0f) {
        tilt_angle_sensor_->publish_state(static_cast<float>(angle));
      }
    }
  }

  // Publish calibrated 3-axis acceleration (in g, ~1024 LSB/g) at most once per
  // second, or sooner on >0.03 g delta (floored at 150 ms to avoid HA spam).
  if (accel_x_sensor_ != nullptr || accel_y_sensor_ != nullptr || accel_z_sensor_ != nullptr) {
    int16_t ax = 0, ay = 0, az = 0;
    bool valid = false;
    if (mutex_ != nullptr) {
      xSemaphoreTake(mutex_, portMAX_DELAY);
      ax = latest_acc_x_;
      ay = latest_acc_y_;
      az = latest_acc_z_;
      valid = latest_acc_valid_;
      xSemaphoreGive(mutex_);
    }
    if (valid) {
      const float gx = static_cast<float>(ax) / 1024.0f;
      const float gy = static_cast<float>(ay) / 1024.0f;
      const float gz = static_cast<float>(az) / 1024.0f;
      auto needs_initial = [](sensor::Sensor *s) {
        return s != nullptr && std::isnan(s->get_raw_state());
      };
      auto delta_over = [](sensor::Sensor *s, float v, float thresh) {
        if (s == nullptr) return false;
        float last = s->get_raw_state();
        return std::isnan(last) || std::abs(v - last) > thresh;
      };
      const bool initial = needs_initial(accel_x_sensor_) || needs_initial(accel_y_sensor_) ||
                           needs_initial(accel_z_sensor_);
      const bool big_delta = delta_over(accel_x_sensor_, gx, 0.03f) ||
                             delta_over(accel_y_sensor_, gy, 0.03f) ||
                             delta_over(accel_z_sensor_, gz, 0.03f);
      const uint32_t elapsed = now - last_accel_publish_ms_;
      if (initial || (big_delta && elapsed >= 150) || elapsed >= 1000) {
        last_accel_publish_ms_ = now;
        auto pub_if = [](sensor::Sensor *s, float v) {
          if (s == nullptr) return;
          float last = s->get_raw_state();
          if (std::isnan(last) || std::abs(v - last) >= 0.005f) {
            s->publish_state(v);
          }
        };
        pub_if(accel_x_sensor_, gx);
        pub_if(accel_y_sensor_, gy);
        pub_if(accel_z_sensor_, gz);
      }
    }
  }

#ifdef USE_FP2_POSITION_WATCH
  loop_position_watch_(now);
#endif
}

#ifdef USE_FP2_POSITION_WATCH
void AqaraFP2Accel::setup_position_watch_() {
  // Ten reads, each followed by the 5 ms yield and update_interval (task_loop_).
  position_watch_.setup(moved_threshold_deg_, ACC_SAMPLE_COUNT * (update_interval_ms_ + 5), millis());
  position_pref_ = global_preferences->make_preference<PositionRecord>(fnv1_hash("fp2_accel_position"));
  PositionRecord record;
  if (!position_pref_.load(&record)) {
    ESP_LOGI(TAG, "No reference position stored; taking one after ten minutes without movement");
  } else if (!position_watch_.restore(record)) {
    ESP_LOGW(TAG, "The stored reference position is not valid. Press Confirm Position to store this one");
  }
}

void AqaraFP2Accel::confirm_position() {
  ESP_LOGI(TAG, "Confirm position: averaging the next ten steady seconds");
  position_watch_.confirm(millis());
}

void AqaraFP2Accel::loop_position_watch_(uint32_t now) {
  AccelBlock block;
  xSemaphoreTake(mutex_, portMAX_DELAY);
  const bool fresh = position_block_fresh_;
  if (fresh) {
    block = position_block_;
    position_block_fresh_ = false;
  }
  xSemaphoreGive(mutex_);

  const uint8_t events = position_watch_.update(fresh ? &block : nullptr, now);

  if (events & PositionWatch::RECORD_CHANGED) {
    position_pref_.save(&position_watch_.record());
    // A reference is written at once. The moved flag can wait for ESPHome's
    // next write: after a power cut the watch finds out again.
    if (events & PositionWatch::REFERENCE_TAKEN)
      global_preferences->sync();
  }

  if (events & PositionWatch::CONFIRM_EXPIRED)
    ESP_LOGW(TAG, "Confirm position: the sensor was not steady for ten seconds; %s",
             position_watch_.has_reference() ? "keeping the old reference" : "no reference taken");
  if (events & PositionWatch::READINGS_LOST)
    ESP_LOGW(TAG, "No usable accelerometer readings for a minute; can't tell whether the sensor was moved");

  const bool known = position_watch_.known();
  if (events & PositionWatch::REFERENCE_TAKEN) {
    ESP_LOGI(TAG, "Stored this position as the reference");
  } else if ((events & PositionWatch::STATE_CHANGED) && known) {
    if (position_watch_.moved()) {
      ESP_LOGW(TAG, "The sensor was turned by %.1f degrees since its position was stored, so its map no longer "
               "fits. Put it back, or press Confirm Position if it is right", position_watch_.angle_deg());
    } else {
      ESP_LOGI(TAG, "The sensor is in its stored position (%.1f degrees off)", position_watch_.angle_deg());
    }
  }

  if (sensor_moved_sensor_ != nullptr && (events & PositionWatch::STATE_CHANGED)) {
    if (known)
      sensor_moved_sensor_->publish_state(position_watch_.moved());
    else
      sensor_moved_sensor_->invalidate_state();
  }

  // The angle on a change of half a degree or more, and with every state
  if (moved_angle_sensor_ != nullptr) {
    const float angle = known ? position_watch_.angle_deg() : NAN;
    if ((events & PositionWatch::STATE_CHANGED) || std::abs(angle - moved_angle_sensor_->get_raw_state()) >= 0.5f)
      moved_angle_sensor_->publish_state(angle);
  }
}
#endif  // USE_FP2_POSITION_WATCH

void AqaraFP2Accel::accel_task_(void *param) {
  AqaraFP2Accel *accel = static_cast<AqaraFP2Accel *>(param);
  accel->task_loop_();
}

size_t AqaraFP2Accel::drain_samples(AccelSample *out, size_t max) {
  if (sample_queue_ == nullptr)
    return 0;
  size_t n = 0;
  while (n < max && xQueueReceive(sample_queue_, &out[n], 0) == pdTRUE)
    n++;
  return n;
}

void AqaraFP2Accel::task_loop_() {
  ESP_LOGI(TAG, "Accelerometer task started (interval: %" PRIu32 " ms)", update_interval_ms_);
  last_opt3001_read_ms_ = millis();
  TickType_t last_wake = xTaskGetTickCount();

  while (task_running_) {
    const bool streaming = fast_sampling_.load();

    // Read accelerometer XYZ in a single I2C transaction
    int16_t x = 0, y = 0, z = 0;
    if (i2c_read_accel_xyz(&x, &y, &z)) {
      const uint32_t sample_ms = millis();
      if (streaming) {
        AccelSample sample{sample_ms, x, y, z};
        xQueueSend(sample_queue_, &sample, 0);  // full: the main loop is behind, drop it
      }
      // Orientation, tilt and vibration run at the update_interval cadence
      // whether or not a stream client is connected.
      if (!streaming || (sample_ms - last_process_ms_) >= update_interval_ms_) {
        last_process_ms_ = sample_ms;
        process_accel_sample_(x, y, z);
      }
    }

    // Yield between I2C devices to let the bus settle on single-core ESP32.
    // Outside streaming this also keeps the read period of earlier releases
    // (update_interval + 5 ms).
    if (!streaming) {
      vTaskDelay(pdMS_TO_TICKS(5));
    }

    // Read the OPT3001 about once a second whatever the accelerometer
    // cadence, pausing while any onboard LED is lit or settling.
    if (opt3001_initialized_) {
      bool lux_paused = update_lux_led_gate_();
      uint32_t now = millis();
      if (!lux_paused && (now - last_opt3001_read_ms_) >= 1000) {
        last_opt3001_read_ms_ = now;
        if (streaming) {
          vTaskDelay(pdMS_TO_TICKS(5));  // the yield above only runs when not streaming
        }
        float lux = 0.0f;
        const bool answered = opt3001_read_lux_(&lux);
        opt3001_misses_ = answered ? 0 : opt3001_misses_ + 1;
        const bool lost = opt3001_misses_ >= OPT3001_MAX_MISSES;
        // Re-check after the I2C read so a sample contaminated mid-read is
        // discarded instead of published.
        if (lost || (answered && !update_lux_led_gate_())) {
          if (mutex_ != nullptr) xSemaphoreTake(mutex_, portMAX_DELAY);
          lux_value_ = lux;
          lux_valid_ = !lost;
          if (mutex_ != nullptr) xSemaphoreGive(mutex_);
        }
        if (lost) {
          ESP_LOGW(TAG, "OPT3001: no answer to %u reads in a row", (unsigned) opt3001_misses_);
          opt3001_misses_ = 0;
          opt3001_initialized_ = false;
        }
      }
    } else if (opt3001_handle_ != nullptr && millis() - last_opt3001_read_ms_ >= OPT3001_RETRY_MS) {
      last_opt3001_read_ms_ = millis();
      opt3001_configure_();
    }

    // While streaming, wake every 10 ms from the last wake-up, so the I2C and
    // socket work doesn't stretch the period. Otherwise sleep update_interval.
    // Always block at least one tick so single-core ESP32 never starves
    // Wi-Fi/lwIP/OTA or the main loop.
    if (streaming) {
      const TickType_t period = pdMS_TO_TICKS(1000 / FAST_SAMPLE_RATE_HZ);
      if (xTaskDelayUntil(&last_wake, period > 0 ? period : 1) == pdFALSE) {
        // Behind schedule: yield anyway and restart the schedule from now.
        vTaskDelay(1);
        last_wake = xTaskGetTickCount();
      }
    } else {
      // The radar asks for the tilt only once, 1.4 s after its reset. Ten
      // samples make a tilt, so take the first ones at least every 100 ms.
      TickType_t ticks = pdMS_TO_TICKS(tilt_valid_ ? update_interval_ms_ : std::min<uint32_t>(update_interval_ms_, 100));
      vTaskDelay(ticks > 0 ? ticks : 1);
      last_wake = xTaskGetTickCount();
    }
  }

  ESP_LOGI(TAG, "Accelerometer task stopped");
  vTaskDelete(nullptr);
}

// Thread-safe public accessors
int AqaraFP2Accel::get_output_angle_z() const {
  // The radar turns everything it sees by 90 degrees minus this angle, so
  // without a reading say 90: turn nothing.
  if (mutex_ == nullptr) return 90;
  xSemaphoreTake(mutex_, portMAX_DELAY);
  int value = tilt_valid_ ? output_angle_z_ : 90;
  xSemaphoreGive(mutex_);
  return value;
}

Orientation AqaraFP2Accel::get_orientation() const {
  if (mutex_ == nullptr) return Orientation::INVALID;
  xSemaphoreTake(mutex_, portMAX_DELAY);
  Orientation value = stable_orientation_;
  xSemaphoreGive(mutex_);
  return value;
}

bool AqaraFP2Accel::is_vibrating() const {
  if (mutex_ == nullptr) return false;
  xSemaphoreTake(mutex_, portMAX_DELAY);
  bool value = acc_state_.is_vibrating;
  xSemaphoreGive(mutex_);
  return value;
}

void AqaraFP2Accel::dump_config() {
  ESP_LOGCONFIG(TAG, "Aqara FP2 Accelerometer:");
  ESP_LOGCONFIG(TAG, "  I2C Port: %d", i2c_port_);
  ESP_LOGCONFIG(TAG, "  SDA Pin: GPIO%d", sda_pin_);
  ESP_LOGCONFIG(TAG, "  SCL Pin: GPIO%d", scl_pin_);
  ESP_LOGCONFIG(TAG, "  Frequency: %" PRIu32 " Hz", frequency_);
  ESP_LOGCONFIG(TAG, "  I2C Address: 0x%02X", ACC_SENSOR_ADDR);
  ESP_LOGCONFIG(TAG, "  Update Interval: %" PRIu32 " ms", update_interval_ms_);
  ESP_LOGCONFIG(TAG, "  Calibration X: %d", accel_corr_x_);
  ESP_LOGCONFIG(TAG, "  Calibration Y: %d", accel_corr_y_);
  ESP_LOGCONFIG(TAG, "  Calibration Z: %d", accel_corr_z_);
  ESP_LOGCONFIG(TAG, "  OPT3001 Light Sensor: %s", opt3001_initialized_ ? "YES" : "NO");
  ESP_LOGCONFIG(TAG, "  Pause Lux on LED: %s", pause_lux_on_led_ ? "YES" : "NO");
  ESP_LOGCONFIG(TAG, "  Lux Calibration: %s",
                (lux_low_valid_ || lux_high_valid_) ? "factory NVS" : "stock built-in defaults");
  if (lux_low_valid_)
    ESP_LOGCONFIG(TAG, "    Low:  k=%.3f b=%.1f (raw <= %ld lux)", lux_low_k_, lux_low_b_, (long) lux_low_max_);
  if (lux_high_valid_)
    ESP_LOGCONFIG(TAG, "    High: k=%.3f b=%.1f (min %ld lux)", lux_high_k_, lux_high_b_, (long) lux_high_min_);
  char regs[3][4];
  for (size_t i = 0; i < 3; i++) {
    if (accel_cfg_regs_[i] < 0)
      snprintf(regs[i], sizeof(regs[i]), "??");
    else
      snprintf(regs[i], sizeof(regs[i]), "%02X", (unsigned) (accel_cfg_regs_[i] & 0xFF));
  }
  ESP_LOGCONFIG(TAG, "  da218B registers: 0x0F=%s 0x10=%s 0x11=%s", regs[0], regs[1], regs[2]);
#ifdef USE_FP2_POSITION_WATCH
  ESP_LOGCONFIG(TAG, "  Sensor Moved: above %.1f degrees, back below %.1f", position_watch_.threshold_deg(),
                position_watch_.back_deg());
  if (position_watch_.has_reference()) {
    const GravityVector &ref = position_watch_.record().reference;
    ESP_LOGCONFIG(TAG, "    Reference: x=%.0f y=%.0f z=%.0f (raw)", ref.x, ref.y, ref.z);
  } else {
    ESP_LOGCONFIG(TAG, "    Reference: none yet");
  }
#endif
  if (sample_queue_ != nullptr)
    ESP_LOGCONFIG(TAG, "  Fast sampling: %u Hz while a debug-port client takes the accel channel",
                  (unsigned) FAST_SAMPLE_RATE_HZ);

}

bool AqaraFP2Accel::i2c_read_accel_xyz(int16_t *x, int16_t *y, int16_t *z) {
  // Read all 6 registers at once (0x02-0x07)
  // X: 0x02, 0x03
  // Y: 0x04, 0x05
  // Z: 0x06, 0x07
  uint8_t data[6];
  uint8_t reg_addr = 0x02;

  esp_err_t err = ESP_FAIL;
  for (int attempt = 0; attempt < I2C_READ_ATTEMPTS; attempt++) {
    err = i2c_master_transmit_receive(device_handle_, &reg_addr, 1, data, 6, I2C_XFER_TIMEOUT_MS);
    if (err == ESP_OK)
      break;
    i2c_accel_errors_++;
    i2c_last_error_ = err;
    // A NACK leaves the ESP32's bus busy until the state machine is reset
    // (ESP_ERR_INVALID_STATE); a timeout needs the same.
    if (err == ESP_ERR_INVALID_STATE || err == ESP_ERR_TIMEOUT) {
      i2c_master_bus_reset(bus_handle_);
    }
  }

  if (err != ESP_OK) {
    i2c_accel_lost_++;
    *x = 0;
    *y = 0;
    *z = 0;
    return false;
  }

  // Parse X axis (registers 0x02, 0x03)
  uint16_t x_raw = (uint16_t)(data[0] >> 4) | ((uint16_t)data[1] << 4);
  if ((x_raw & 0x800) != 0) {
    x_raw |= 0xf000;  // Sign extension
  }
  *x = (int16_t)x_raw;

  // Parse Y axis (registers 0x04, 0x05)
  uint16_t y_raw = (uint16_t)(data[2] >> 4) | ((uint16_t)data[3] << 4);
  if ((y_raw & 0x800) != 0) {
    y_raw |= 0xf000;  // Sign extension
  }
  *y = (int16_t)y_raw;

  // Parse Z axis (registers 0x06, 0x07)
  uint16_t z_raw = (uint16_t)(data[4] >> 4) | ((uint16_t)data[5] << 4);
  if ((z_raw & 0x800) != 0) {
    z_raw |= 0xf000;  // Sign extension
  }
  *z = (int16_t)z_raw;

  return true;
}

bool AqaraFP2Accel::i2c_write_reg(uint8_t reg, uint8_t value) {
  uint8_t write_buf[2] = {reg, value};

  esp_err_t err = i2c_transmit_(device_handle_, write_buf, 2);

  if (err != ESP_OK) {
    ESP_LOGW(TAG, "Failed to write register 0x%02X: %s", reg, esp_err_to_name(err));
    return false;
  }

  return true;
}

void AqaraFP2Accel::i2c_init_acc() {
  ESP_LOGI(TAG, "Initializing accelerometer");

  // Write 0x0E to Reg 0x11, 0x40 to Reg 0x0F
  if (!i2c_write_reg(0x11, 0x0e)) {
    ESP_LOGW(TAG, "Failed to write to register 0x11");
  }

  // 0x0F (DA217 map): bit 6 wdt_en, bit 5 wdt_time (0 = 1 ms, 1 = 50 ms),
  // bits 3:2 resolution (00 = 14 bit), bits 1:0 range (00 = +/-2 g). Stock
  // writes 0x40: its I2C watchdog resets the chip's I2C interface if a
  // transfer stalls for 1 ms. A 6-byte burst read can stall that long while
  // the ESP32 refills the I2C controller, and the chip then NACKs or stops
  // driving SDA mid-read (the rest reads 0xFF). 0x60 keeps the watchdog at
  // 50 ms; on the office FP2 it took the retries from about 2 a minute to 0
  // and the 0xFF reads from about 1 in 2,000 to none in 18,000.
  if (!i2c_write_reg(0x0f, 0x60)) {
    ESP_LOGW(TAG, "Failed to write to register 0x0F");
  }

  // Neither stock nor the component sets the output data rate. Read back the
  // rate-related registers for the config dump (on MiraMEMS' DA217 map: 0x0F
  // resolution and range, 0x10 axes and ODR, 0x11 mode and bandwidth).
  for (size_t i = 0; i < accel_cfg_regs_.size(); i++) {
    uint8_t reg = static_cast<uint8_t>(0x0f + i);
    uint8_t val = 0;
    if (i2c_master_transmit_receive(device_handle_, &reg, 1, &val, 1, I2C_XFER_TIMEOUT_MS) == ESP_OK)
      accel_cfg_regs_[i] = val;
  }
}

bool AqaraFP2Accel::calculate_calibration() {
  ESP_LOGD(TAG, "acc_x=%d y=%d z=%d", acc_x_avg_, acc_y_avg_, acc_z_avg_);

  // Sanity check: If all axes equal, or pairs equal, invalid state
  if (acc_x_avg_ == acc_z_avg_) return false;
  if (acc_z_avg_ == acc_y_avg_) return false;
  if (acc_x_avg_ == acc_y_avg_) return false;

  // Calculate correction
  // Target is 0, 0, -1024 (1G downward)
  accel_corr_x_ = -acc_x_avg_;
  accel_corr_y_ = -acc_y_avg_;
  accel_corr_z_ = -1024 - acc_z_avg_;

  ESP_LOGD(TAG, "correction_x=%d y=%d z=%d", accel_corr_x_, accel_corr_y_, accel_corr_z_);

  return true;
}

const char *AqaraFP2Accel::orientation_to_string(Orientation orient) {
  switch (orient) {
    case Orientation::UP: return "UP";
    case Orientation::UP_TILT: return "UP_TILT";
    case Orientation::UP_TILT_REV: return "UP_TILT_REV";
    case Orientation::SIDE: return "SIDE";
    case Orientation::SIDE_REV: return "SIDE_REV";
    case Orientation::DOWN: return "DOWN";
    case Orientation::DOWN_TILT: return "DOWN_TILT";
    case Orientation::DOWN_TILT_REV: return "DOWN_TILT_REV";
    case Orientation::INVALID: return "INVALID";
    default: return "UNKNOWN";
  }
}

static const double SCALE_FACTOR = 57.2957795;  // 180.0 / PI - radians to degrees

void AqaraFP2Accel::acc_data_deal(int32_t acc_raw_x, int32_t acc_raw_y, int32_t acc_raw_z, int acc_mag_sum) {
    // 1. Calculate Standard Inclination Angles
    // These represent the angle of each axis relative to the horizontal plane.
    // Range: -90 to +90 degrees.
    // atan2(axis, hypot(other_axes)) handles all quadrants and avoids div-by-zero.

    double dx = (double)acc_raw_x;
    double dy = (double)acc_raw_y;
    double dz = (double)acc_raw_z;

    // Angle Y: calculated from X axis (reference: i_angle_y = atan(x / sqrt(y² + z²)))
    int16_t i_angle_y = (int16_t)(atan2(dx, hypot(dy, dz)) * SCALE_FACTOR);

    // Angle X: calculated from Y axis (reference: i_angle_x = atan(y / sqrt(x² + z²)))
    int16_t i_angle_x = (int16_t)(atan2(dy, hypot(dx, dz)) * SCALE_FACTOR);

    // Angle Z: Vertical Tilt
    int16_t i_angle_z = (int16_t)(atan2(dz, hypot(dx, dy)) * SCALE_FACTOR);

    int32_t angle_z_int = (int32_t)i_angle_z;

    // 2. Output Angle Calculation
    // Logic from reference: output_angle_z = 90 - abs(angle_z)
    // Maps vertical (z pointing up/down) to 0 and horizontal to 90.
    int16_t c31 = i_angle_z;
    if (angle_z_int < 1) c31 = -c31; // abs()

    if (mutex_ != nullptr) xSemaphoreTake(mutex_, portMAX_DELAY);
    output_angle_z_ = 90 - c31;
    tilt_valid_ = true;
    if (mutex_ != nullptr) xSemaphoreGive(mutex_);

    //ESP_LOGI(TAG, "Angles: %d Ax:%d Ay:%d Az:%d", output_angle_z_, i_angle_x, i_angle_y, i_angle_z);

    // 3. Orientation State Machine
    // We use the exact logic from decompilation, but with clear variable names.
    // Note: In assembly, 'acc_raw_z' register was repurposed to hold 'i_angle_y'.
    // We use proper variables here.

    Orientation curr_orient = Orientation::INVALID;

    // Pre-calculate windows for unsigned comparisons (standard compiler trick for range checks)
    // (val + offset) < width  <=>  -offset <= val < width - offset
    uint16_t u_angle_z = (uint16_t)angle_z_int;
    uint16_t check_y_window = (uint16_t)(i_angle_y + 19);
    uint16_t check_x_window = (uint16_t)(i_angle_x + 19);

    // --- ORIENT_UP ---
    // Z is effectively -1g (<-69 units is <-35 deg), X and Y are flat (+/- 10 deg)
    if (angle_z_int < -69) {
      if (check_y_window < 39 && check_x_window < 39) {
        curr_orient = Orientation::UP;
      }
    }

    // --- ORIENT_UP_TILT & REV ---
    // Z is between -69 and -20 units. Y is flat. X is tilted > 10 deg.
    // (u_angle_z + 69) < 49  =>  -69 <= Z < -20
    else if (((uint16_t)(u_angle_z + 69)) < 49) {
      if (check_y_window < 39) {
        int abs_angle_x = std::abs(i_angle_x);
        if (abs_angle_x > 20) {
          curr_orient = (i_angle_x < 0) ? Orientation::UP_TILT : Orientation::UP_TILT_REV;
        }
      }
    }

    // --- ORIENT_DOWN ---
    // Z is +1g (>70 units / >35 deg), X and Y are flat
    else if (angle_z_int > 70) {
      if (check_y_window < 39 && check_x_window < 39) {
        curr_orient = Orientation::DOWN;
      }
    }

    // --- ORIENT_SIDE & REV ---
    // Z is flat (+/- 10 deg). Y is flat. X is vertical (> +/- 25 deg).
    // (u_angle_z + 20) < 40  =>  -20 <= Z < 20
    else if (((uint16_t)(u_angle_z + 20)) < 40) {
      if (check_y_window < 39) {
        int abs_angle_x = std::abs(i_angle_x);
        if (abs_angle_x > 50) {
          curr_orient = (i_angle_x < 0) ? Orientation::SIDE : Orientation::SIDE_REV;
        }
      }
    }

    // --- ORIENT_DOWN_TILT & REV ---
    // Z is between 20 and 70. Y is flat. X is within reasonable bounds (<70 deg).
    // (u_angle_z - 20) < 51  =>  20 <= Z < 71
    else if (((uint16_t)(u_angle_z - 20)) < 51) {
      if (check_y_window < 39) {
        // Check X upper bound (approx 70 deg)
        if ((uint16_t)(i_angle_x + 69) < 139) {
           curr_orient = (i_angle_x < 0) ? Orientation::DOWN_TILT : Orientation::DOWN_TILT_REV;
        }
      }
    }

    // 4. Debouncing and State Updates
    // An invalid reading holds the previous orientation for up to 30 samples;
    // any valid sample resets the count (stock acc_data_deal 0x400e85a8).
    // The reset used to sit inside the "< 30" test, so after one long
    // invalid spell every later glitch went straight to INVALID.
    if (curr_orient == Orientation::INVALID) {
      if (acc_state_.deb_invalid < 30) {
        acc_state_.deb_invalid++;
        curr_orient = stable_orientation_;
      }
    } else {
      acc_state_.deb_invalid = 0;
    }

    Orientation stable_orientation = stable_orientation_;
    if (curr_orient != Orientation::INVALID) {
      // Side debounce specific logic
      if (curr_orient == Orientation::SIDE && stable_orientation_ == Orientation::DOWN_TILT) {
        if (acc_state_.deb_side < 10) {
          acc_state_.deb_side++;
          curr_orient = stable_orientation_;
        }
      } else {
        acc_state_.deb_side = 0;
      }
      stable_orientation = curr_orient;

      if (curr_orient == Orientation::SIDE_REV && stable_orientation_ == Orientation::DOWN_TILT_REV) {
        if (acc_state_.deb_side_rev < 10) {
          acc_state_.deb_side_rev++;
          curr_orient = stable_orientation_;
          stable_orientation = stable_orientation_;  // Reset stable_orientation too (per reference)
        }
      } else {
        acc_state_.deb_side_rev = 0;
      }
    }

    // Commit state
    if (mutex_ != nullptr) xSemaphoreTake(mutex_, portMAX_DELAY);
    Orientation prev_raw = raw_orientation_;
    stable_orientation_ = stable_orientation;
    raw_orientation_ = curr_orient;
    if (mutex_ != nullptr) xSemaphoreGive(mutex_);

    // Log change (helpful for debugging "broken" state)
    if (curr_orient != prev_raw) {
      ESP_LOGI(TAG, "Orientation State: %s -> %s (Ax:%d Ay:%d Az:%d)", orientation_to_string(prev_raw), orientation_to_string(curr_orient), i_angle_x, i_angle_y, i_angle_z);
      // Call orientation callback here
    }

  // Vibration Detection
  // Thread-safe update of vibration state
  if (mutex_ != nullptr) {
    xSemaphoreTake(mutex_, portMAX_DELAY);
  }

  // At rest the sum isn't 0: it contains the squares of the factory
  // corrections. So the first one only sets the level.
  if (acc_state_.last_acc_sum < 0)
    acc_state_.last_acc_sum = acc_mag_sum;

  uint32_t delta_sum;
  if (acc_mag_sum < acc_state_.last_acc_sum) {
    delta_sum = acc_state_.last_acc_sum - acc_mag_sum;
  } else {
    delta_sum = acc_mag_sum - acc_state_.last_acc_sum;
  }

  // Vibration counters
  if (delta_sum < 1000) {
    acc_state_.vib_high_cnt = 0;
    acc_state_.vib_low_cnt++;
  } else {
    acc_state_.vib_high_cnt++;
    acc_state_.vib_low_cnt = 0;
  }

  // Vibration Trigger (High delta or sustained high count)
  if (delta_sum > 5000 || acc_state_.vib_high_cnt > 4) {
    acc_state_.is_vibrating = true;
    acc_state_.vib_high_cnt = 0;
  }

  // Vibration Reset (Sustained low count)
  if (acc_state_.vib_low_cnt > 9) {
    acc_state_.is_vibrating = false;
    acc_state_.vib_low_cnt = 0;
  }

  acc_state_.last_acc_sum = acc_mag_sum;

  bool vib_state = acc_state_.is_vibrating;

  if (mutex_ != nullptr) {
    xSemaphoreGive(mutex_);
  }

  // Vibration State Change (logging outside mutex to avoid blocking)
  if (prev_vib_state_ != vib_state) {
    ESP_LOGI(TAG, "vibration=%s", vib_state ? "true" : "false");
    prev_vib_state_ = vib_state;
  }
}

void AqaraFP2Accel::read_process_accel() {
  int16_t rx = 0, ry = 0, rz = 0;
  // Read all accelerometer axes in a single I2C transaction
  if (!i2c_read_accel_xyz(&rx, &ry, &rz)) {
    // Failed to read, skip this sample
    return;
  }
  process_accel_sample_(rx, ry, rz);
}

void AqaraFP2Accel::process_accel_sample_(int16_t rx, int16_t ry, int16_t rz) {
  int z, y, x;
  int x2, y2, z2;
  uint8_t sampleIdx;

  // Store latest factory-calibrated reading for loop() sensor publishing
  if (mutex_ != nullptr) xSemaphoreTake(mutex_, portMAX_DELAY);
  latest_acc_x_ = static_cast<int16_t>(rx + accel_corr_x_);
  latest_acc_y_ = static_cast<int16_t>(ry + accel_corr_y_);
  latest_acc_z_ = static_cast<int16_t>(rz + accel_corr_z_);
  latest_acc_valid_ = true;
  if (mutex_ != nullptr) xSemaphoreGive(mutex_);

  read_acc_x_buf_[accel_samples_read_] = rx;
  read_acc_y_buf_[accel_samples_read_] = ry;
  read_acc_z_buf_[accel_samples_read_] = rz;
  accel_samples_read_++;

  // Once buffer is full (10 samples)
  if (accel_samples_read_ > 9) {
    accel_samples_read_ = 0;

    // 1. Calculate Average
    x = 0; y = 0; z = 0;
    for (sampleIdx = 0; sampleIdx < 10; sampleIdx++) {
      x += read_acc_x_buf_[sampleIdx];
      y += read_acc_y_buf_[sampleIdx];
      z += read_acc_z_buf_[sampleIdx];
    }
    acc_x_avg_ = (int16_t)(x / 10);
    acc_y_avg_ = (int16_t)(y / 10);
    acc_z_avg_ = (int16_t)(z / 10);

    // 2. Calculate Variance / Energy (Sum of squared differences)
    x2 = 0; y2 = 0; z2 = 0;
    for (sampleIdx = 0; sampleIdx < 10; sampleIdx++) {
      z = (int)(read_acc_x_buf_[sampleIdx]) - (int)(accel_corr_x_ + acc_x_avg_);
      x2 += (z * z);

      z = (int)(read_acc_y_buf_[sampleIdx]) - (int)(accel_corr_y_ + acc_y_avg_);
      y2 += (z * z);

      z = (int)(read_acc_z_buf_[sampleIdx]) - (int)(accel_corr_z_ + acc_z_avg_);
      z2 += (z * z);
    }

    int energy_sum = (x2 / 10) + (y2 / 10) + (z2 / 10);

    // 3. Process Data
    acc_data_deal(
      (int32_t)(accel_corr_x_ + acc_x_avg_),
      (int32_t)(accel_corr_y_ + acc_y_avg_),
      (int32_t)(accel_corr_z_ + acc_z_avg_),
      energy_sum
    );

#ifdef USE_FP2_POSITION_WATCH
    // From the samples again: the averages above are whole counts, and
    // energy_sum contains the factory correction.
    const AccelBlock block =
        summarise_block(read_acc_x_buf_.data(), read_acc_y_buf_.data(), read_acc_z_buf_.data(), ACC_SAMPLE_COUNT);
    xSemaphoreTake(mutex_, portMAX_DELAY);
    position_block_ = block;
    position_block_fresh_ = true;
    xSemaphoreGive(mutex_);
#endif

    //ESP_LOGI(TAG, "got samples %d %d %d",
    //    (int32_t)(accel_corr_x_ + acc_x_avg_),
    //    (int32_t)(accel_corr_y_ + acc_y_avg_),
    //    (int32_t)(accel_corr_z_ + acc_z_avg_)
    //);
  }
}

}  // namespace aqara_fp2_accel
}  // namespace esphome
