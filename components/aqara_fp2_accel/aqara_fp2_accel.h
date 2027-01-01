#pragma once

#include "esphome/components/binary_sensor/binary_sensor.h"
#include "esphome/components/button/button.h"
#include "esphome/components/sensor/sensor.h"
#include "esphome/core/component.h"
#include "esphome/core/preferences.h"
#include "lux_led_gate.h"
#include "position_watch.h"
#include <cstdint>
#include <array>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/semphr.h>
#include <freertos/queue.h>
#include <driver/i2c_master.h>
#include <atomic>

namespace esphome {
namespace aqara_fp2_accel {

static const char *const TAG = "aqara_fp2_accel";

// I2C addresses
static const uint8_t ACC_SENSOR_ADDR = 0x27;
static const uint8_t OPT3001_ADDR = 0x44;

// OPT3001 registers
static const uint8_t OPT3001_REG_RESULT = 0x00;
static const uint8_t OPT3001_REG_CONFIG = 0x01;
static const uint8_t OPT3001_REG_MANUFACTURER_ID = 0x7E;
static const uint8_t OPT3001_REG_DEVICE_ID = 0x7F;

// Number of samples to buffer
static const uint8_t ACC_SAMPLE_COUNT = 10;

// Constants for angle calculations
static const double PI = 3.14159265358979;
static const double RAD_TO_SCALED_DEG = 180.0 / PI / 0.5;
static const double EPSILON = 0.00001;

// Orientation enumeration
enum class Orientation : uint8_t {
  UP = 0,
  UP_TILT = 1,
  UP_TILT_REV = 2,
  SIDE = 3,
  SIDE_REV = 4,
  DOWN = 5,
  DOWN_TILT = 6,
  DOWN_TILT_REV = 7,
  INVALID = 8
};

// Accelerometer state tracking
struct AccelState {
  uint8_t deb_invalid{0};
  uint8_t deb_side{0};
  uint8_t deb_side_rev{0};
  int32_t last_acc_sum{-1};  // none yet
  uint8_t vib_high_cnt{0};
  uint8_t vib_low_cnt{0};
  bool is_vibrating{false};
};

// One raw accelerometer sample (factory calibration not applied), for the
// debug port's accel channel.
struct AccelSample {
  uint32_t t_ms;
  int16_t x;
  int16_t y;
  int16_t z;
};

class AqaraFP2Accel : public Component {
 public:
  void setup() override;
  void loop() override;
  void dump_config() override;

  float get_setup_priority() const override { return setup_priority::BUS; }

  // Public accessors for outputs (thread-safe)
  int get_output_angle_z() const;
  Orientation get_orientation() const;
  bool is_vibrating() const;

  // String mapping for logging
  static const char *orientation_to_string(Orientation orient);

  // Calibration
  bool calculate_calibration();

  // Light sensor
  float get_lux() const;
  void set_light_sensor(sensor::Sensor *sensor) { light_sensor_ = sensor; }
  void set_i2c_errors_sensor(sensor::Sensor *sensor) { i2c_errors_sensor_ = sensor; }
  void set_pause_lux_on_led(bool pause) { pause_lux_on_led_ = pause; }

  // Accelerometer telemetry sensors
  void set_vibration_sensor(binary_sensor::BinarySensor *sensor) { vibration_sensor_ = sensor; }
  void set_tilt_angle_sensor(sensor::Sensor *sensor) { tilt_angle_sensor_ = sensor; }
  void set_accel_x_sensor(sensor::Sensor *sensor) { accel_x_sensor_ = sensor; }
  void set_accel_y_sensor(sensor::Sensor *sensor) { accel_y_sensor_ = sensor; }
  void set_accel_z_sensor(sensor::Sensor *sensor) { accel_z_sensor_ = sensor; }

#ifdef USE_FP2_POSITION_WATCH
  // Sensor moved (position_watch.h)
  void set_moved_threshold(float degrees) { moved_threshold_deg_ = degrees; }
  void set_sensor_moved_sensor(binary_sensor::BinarySensor *sensor) { sensor_moved_sensor_ = sensor; }
  void set_moved_angle_sensor(sensor::Sensor *sensor) { moved_angle_sensor_ = sensor; }
  // Makes the present position the reference. Takes about ten seconds; call
  // it from the main loop.
  void confirm_position();
#endif

  // Fast sampling for aqara_fp2's debug port (accel channel). Call
  // enable_sample_queue() before setup(); then, from the main loop only,
  // set_fast_sampling() switches the task to 100 Hz and drain_samples()
  // takes the raw samples it queued.
  void enable_sample_queue() { sample_queue_wanted_ = true; }
  void set_fast_sampling(bool on) { fast_sampling_.store(on && sample_queue_ != nullptr); }
  size_t drain_samples(AccelSample *out, size_t max);

  // Task configuration
  void set_update_interval(uint32_t interval_ms) { update_interval_ms_ = interval_ms; }

 protected:
  // I2C initialization and diagnostics
  bool i2c_init_bus();

  // I2C low level functions (using ESP-IDF driver directly)
  bool i2c_read_accel_xyz(int16_t *x, int16_t *y, int16_t *z);
  bool i2c_write_reg(uint8_t reg, uint8_t value);
  esp_err_t i2c_transmit_(i2c_master_dev_handle_t device, const uint8_t *data, size_t len);
  void i2c_init_acc();

  // OPT3001 light sensor
  bool opt3001_init_();
  bool opt3001_configure_();
  bool opt3001_read_lux_(float *lux);
  bool opt3001_write_reg_(uint8_t reg, uint16_t value);
  bool opt3001_read_reg_(uint8_t reg, uint16_t *value);
  bool is_any_led_on_() const;
  bool update_lux_led_gate_();
  void release_stale_leds_();

  // Data processing
  void read_process_accel();
  void process_accel_sample_(int16_t x, int16_t y, int16_t z);
  void acc_data_deal(int32_t acc_raw_x, int32_t acc_raw_y, int32_t acc_raw_z, int acc_mag_sum);

  // Sample rate while fast sampling (fixed-period wake-ups).
  static constexpr uint32_t FAST_SAMPLE_RATE_HZ = 100;
  static constexpr size_t SAMPLE_QUEUE_LEN = 64;  // 640 ms at 100 Hz

  // Sample buffers
  std::array<int16_t, ACC_SAMPLE_COUNT> read_acc_x_buf_{};
  std::array<int16_t, ACC_SAMPLE_COUNT> read_acc_y_buf_{};
  std::array<int16_t, ACC_SAMPLE_COUNT> read_acc_z_buf_{};
  uint8_t accel_samples_read_{0};

  // Averaged values
  int16_t acc_x_avg_{0};
  int16_t acc_y_avg_{0};
  int16_t acc_z_avg_{0};

  // Factory calibration corrections
  int16_t accel_corr_x_{0};
  int16_t accel_corr_y_{0};
  int16_t accel_corr_z_{0};

  // State tracking
  AccelState acc_state_{};
  Orientation stable_orientation_{Orientation::INVALID};
  Orientation raw_orientation_{Orientation::INVALID};
  bool prev_vib_state_{false};
  int output_angle_z_{0};

  // FreeRTOS task management
  TaskHandle_t task_handle_{nullptr};
  SemaphoreHandle_t mutex_{nullptr};
  uint32_t update_interval_ms_{100};
  bool task_running_{false};

  // ESP-IDF I2C configuration
  i2c_port_t i2c_port_{I2C_NUM_0};
  i2c_master_bus_handle_t bus_handle_{nullptr};
  i2c_master_dev_handle_t device_handle_{nullptr};
  uint8_t sda_pin_{33};
  uint8_t scl_pin_{32};
  uint32_t frequency_{400000};  // 400kHz
  bool i2c_initialized_{false};

  // OPT3001 light sensor
  i2c_master_dev_handle_t opt3001_handle_{nullptr};
  std::atomic<bool> opt3001_initialized_{false};  // configured and answering; the task clears and sets it
  uint8_t opt3001_misses_{0};
  static constexpr uint8_t OPT3001_MAX_MISSES = 30;  // reads, one a second
  static constexpr uint32_t OPT3001_RETRY_MS = 60000;
  float lux_value_{0.0f};
  bool lux_valid_{false};
  bool pause_lux_on_led_{true};
  LuxLedGate lux_led_gate_{};
  bool lux_paused_logged_{false};

  // I2C error counters, written by the accel task and reported from loop().
  // *_errors_ count failed transfers, including ones the retry recovered;
  // *_lost_ count reads that failed on every attempt. A NACK in the ESP-IDF
  // i2c_master driver waits out the whole transfer timeout, so keep the
  // timeout short (see I2C_XFER_TIMEOUT_MS).
  std::atomic<uint32_t> i2c_accel_errors_{0};
  std::atomic<uint32_t> i2c_light_errors_{0};
  std::atomic<uint32_t> i2c_accel_lost_{0};
  std::atomic<uint32_t> i2c_light_lost_{0};
  std::atomic<int32_t> i2c_last_error_{0};
  uint32_t i2c_reported_accel_{0};
  uint32_t i2c_reported_light_{0};
  uint32_t i2c_reported_accel_lost_{0};
  uint32_t i2c_reported_light_lost_{0};
  uint32_t i2c_last_report_ms_{0};
  sensor::Sensor *light_sensor_{nullptr};
  sensor::Sensor *i2c_errors_sensor_{nullptr};  // failed transfers since boot, both devices
  binary_sensor::BinarySensor *vibration_sensor_{nullptr};
  sensor::Sensor *tilt_angle_sensor_{nullptr};
  sensor::Sensor *accel_x_sensor_{nullptr};
  sensor::Sensor *accel_y_sensor_{nullptr};
  sensor::Sensor *accel_z_sensor_{nullptr};

  // Latest calibrated accelerometer snapshot (protected by mutex_) for loop() publishing
  int16_t latest_acc_x_{0};
  int16_t latest_acc_y_{0};
  int16_t latest_acc_z_{0};
  bool latest_acc_valid_{false};
  bool tilt_valid_{false};
  uint32_t last_accel_publish_ms_{0};

  // Fast sampling: raw samples handed from accel_task_ to the main loop.
  bool sample_queue_wanted_{false};
  QueueHandle_t sample_queue_{nullptr};
  std::atomic<bool> fast_sampling_{false};
  uint32_t last_process_ms_{0};
  uint32_t last_opt3001_read_ms_{0};
  // 0x0F, 0x10, 0x11 as read back at init; -1 if the read failed.
  std::array<int16_t, 3> accel_cfg_regs_{-1, -1, -1};

  // Factory NVS lux calibration (two-range piecewise linear), all in lux.
  // Mirrors stock fw1 FUN_400e8238: each range is usable only when its k > 0
  // and its max bound is non-zero.
  bool lux_low_valid_{false};
  bool lux_high_valid_{false};
  float lux_low_k_{0.0f};
  float lux_low_b_{0.0f};
  float lux_high_k_{0.0f};
  float lux_high_b_{0.0f};
  int32_t lux_low_max_{0};   // crossover point (lux, compared against uncalibrated lux)
  int32_t lux_high_min_{0};  // lower bound for the high range (lux)
  int32_t lux_high_max_{0};  // only tested for != 0 by stock
  float calibrate_lux_(float raw_lux) const;

#ifdef USE_FP2_POSITION_WATCH
  // The task leaves each finished block here (protected by mutex_); the rest
  // belongs to the main loop.
  AccelBlock position_block_{};
  bool position_block_fresh_{false};
  PositionWatch position_watch_{};
  ESPPreferenceObject position_pref_;
  float moved_threshold_deg_{5.0f};
  binary_sensor::BinarySensor *sensor_moved_sensor_{nullptr};
  sensor::Sensor *moved_angle_sensor_{nullptr};

  void setup_position_watch_();
  void loop_position_watch_(uint32_t now);
#endif

  // Factory NVS loading
  void load_factory_calibration_();

  // Static task function
  static void accel_task_(void *param);

  // Thread-safe task loop
  void task_loop_();
};

#ifdef USE_FP2_POSITION_WATCH
class ConfirmPositionButton : public button::Button {
 public:
  void set_parent(AqaraFP2Accel *parent) { parent_ = parent; }

 protected:
  void press_action() override { parent_->confirm_position(); }
  AqaraFP2Accel *parent_{nullptr};
};
#endif

}  // namespace aqara_fp2_accel
}  // namespace esphome
