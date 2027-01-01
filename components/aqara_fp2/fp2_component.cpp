#include <algorithm>
#include <cinttypes>
#include "fp2_component.h"
#include "esphome/components/api/api_server.h"
#include "esphome/components/switch/switch.h"
#include "esphome/core/application.h"
#include "esphome/core/helpers.h"
#include "esphome/core/hal.h"
#include "esphome/core/log.h"
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <fcntl.h>
#include <vector>
#include <esp_flash.h>
#include <esp_partition.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <lwip/sockets.h>
#include <lwip/netdb.h>
#include <esp_system.h>
#include <esp_netif.h>
#include <cstring>
#include <string>
#ifdef USE_RADAR_FW_HTTP
#include <esp_http_client.h>
#include <esp_crt_bundle.h>
#include <esp_rom_md5.h>
#endif
#ifdef USE_FP2_RADAR_UPDATE
#include "esphome/components/json/json_util.h"
#endif

namespace esphome {
namespace aqara_fp2 {

// Init diagnostic counters (persist across function calls)
static uint32_t diag_acks = 0;
static uint32_t diag_drops = 0;
static uint32_t diag_init_at = 0;

// CRC16-MODBUS
// Target-tracking payload with zero targets: base64 of the single count byte
// 0x00. Published to clear the card. set_has_state(false) only flips a local
// flag; Home Assistant never hears about it until the API reconnects.
static const char *const EMPTY_TARGET_FRAME = "AA==";

// Radar posture value (0x0117 byte 12, 0x0154). FW1 starts every track at 2
// and switches it to 1 once its classifier sees the person sit down, back to
// 2 when they stand up or walk (classifier b100 0x1d154, state map 0x288a8;
// docs/protocol.md#posture-and-activity). FW1 never sends 3. 0xFF marks a
// non-human track.
static const char *posture_name(uint8_t raw) {
  switch (raw) {
    case 1: return "sitting";
    case 2: return "standing";
    case 3: return "lying";
    default: return "none";
  }
}

// Zone types (0x0152). The stock app sends [zone << 8 | index], the index
// being the position of the Aqara type ID ("1.2" = Sofa Area) in its 40-entry
// table at DROM 0x3f40afa0 (writer 0x400e0ad0; IDs it doesn't know become 0).
// The keys are the YAML / card names. The sensitivity is the zone sensitivity
// Aqara's server recommends for the type (GET /app/tag/bottom/list?tagType=9),
// which the app applies when the type is picked. FW1 builds 99 and 100 act on
// one type only: 39 (Bed) gets a longer keep-alive for a person who walked in
// at zone sensitivity high, and no "still for an hour, so a ghost" deletion
// (b99 0x16d8, b100 0x2884). docs/protocol.md#zone-types-0x0152.
struct ZoneTypeInfo {
  uint8_t index;
  const char *key;
  uint8_t sensitivity;
};
static const uint8_t ZONE_TYPE_BED = 39;
static const ZoneTypeInfo ZONE_TYPES[] = {
    {2, "television_area", 1},   {3, "sofa_area", 3},         {4, "fitness_area", 2},
    {5, "entertainment_area", 2}, {6, "reading_area", 3},     {7, "storage_area", 1},
    {9, "cloth_drying_area", 1}, {10, "green_plant_area", 1}, {11, "leisure_area", 1},
    {13, "dressing_table", 3},   {14, "closet", 1},           {15, "desk", 3},
    {16, "deck_chair", 3},       {17, "wardrobe", 1},         {ZONE_TYPE_BED, "bed", 3},
    {19, "dining_table", 3},     {20, "refrigerator", 2},     {21, "wine_cabinet", 2},
    {23, "shower_area", 2},      {24, "bathtub_area", 3},     {25, "toilet_area", 3},
    {27, "wash_basin", 2},       {28, "cooking_area", 1},     {30, "conference_table", 3},
    {31, "negotiation_area", 3}, {33, "office_cubicle", 2},   {34, "rest_area", 3},
    {36, "stairs", 1},           {37, "corridor", 1},         {38, "intersection", 1},
};

// "" for 0 (no type) or an index the table doesn't name.
static const char *zone_type_key(uint8_t index) {
  for (const auto &t : ZONE_TYPES)
    if (t.index == index) return t.key;
  return "";
}

// 0 for "" or "none", -1 for an unknown name.
static int zone_type_index(const char *key) {
  if (key == nullptr || key[0] == '\0' || strcmp(key, "none") == 0) return 0;
  for (const auto &t : ZONE_TYPES)
    if (strcmp(t.key, key) == 0) return t.index;
  return -1;
}

static std::string proximity_event_name(uint8_t state) {
  switch (state) {
    case 0: return "present";
    case 1: return "none";
    case 2:
    case 4: return "motion";
    case 6: return "approaching";  // nearer than the closing distance (FW1 0x1c234)
    case 7: return "receding";     // farther than that distance + 1 m again
    default: return "code_" + std::to_string(state);
  }
}

// Standard base64 (RFC 4648, with padding). Kept local because ESPHome
// 2026.x removed esphome::base64_encode() from core/helpers.h.
static std::string base64_encode_(const std::vector<uint8_t> &in) {
  static const char ALPHABET[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((in.size() + 2) / 3) * 4);
  size_t i = 0;
  for (; i + 2 < in.size(); i += 3) {
    uint32_t v = (uint32_t(in[i]) << 16) | (uint32_t(in[i + 1]) << 8) | in[i + 2];
    out.push_back(ALPHABET[(v >> 18) & 0x3F]);
    out.push_back(ALPHABET[(v >> 12) & 0x3F]);
    out.push_back(ALPHABET[(v >> 6) & 0x3F]);
    out.push_back(ALPHABET[v & 0x3F]);
  }
  size_t rem = in.size() - i;
  if (rem == 1) {
    uint32_t v = uint32_t(in[i]) << 16;
    out.push_back(ALPHABET[(v >> 18) & 0x3F]);
    out.push_back(ALPHABET[(v >> 12) & 0x3F]);
    out += "==";
  } else if (rem == 2) {
    uint32_t v = (uint32_t(in[i]) << 16) | (uint32_t(in[i + 1]) << 8);
    out.push_back(ALPHABET[(v >> 18) & 0x3F]);
    out.push_back(ALPHABET[(v >> 12) & 0x3F]);
    out.push_back(ALPHABET[(v >> 6) & 0x3F]);
    out.push_back('=');
  }
  return out;
}

// CRC-32 (zlib / IEEE 802.3, reflected 0xEDB88320). Used for the radar
// image trailer: `www.aqara.com` + LE CRC32 of every byte before the CRC.
static uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
  static uint32_t table[256];
  static bool table_ready = false;
  if (!table_ready) {
    for (uint32_t i = 0; i < 256; i++) {
      uint32_t c = i;
      for (int k = 0; k < 8; k++)
        c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
      table[i] = c;
    }
    table_ready = true;
  }
  crc = ~crc;
  for (size_t i = 0; i < len; i++)
    crc = table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
  return ~crc;
}

// CRC-16/MODBUS, continued from crc (start at 0xFFFF), so a frame can be
// checked in parts without copying it.
static uint16_t crc16_update(uint16_t crc, const uint8_t *data, size_t len) {
  for (size_t i = 0; i < len; i++) {
    crc ^= data[i];
    for (int j = 0; j < 8; j++) {
      if ((crc & 0x0001) != 0) {
        crc >>= 1;
        crc ^= 0xA001;
      } else {
        crc >>= 1;
      }
    }
  }
  return crc;
}

static uint16_t crc16(const uint8_t *data, size_t len) { return crc16_update(0xFFFF, data, len); }

void FP2Component::publish_radar_state_(const char *state) {
  if (radar_state_sensor_ != nullptr) {
    radar_state_sensor_->publish_state(state);
  }
}

void FP2Component::publish_mode_scoped_sensor_reset_(uint8_t scene_mode) {
  active_scene_mode_ = scene_mode;
  // Mark sensors N/A (NaN for numeric, false for binary, "none" for
  // text) when they're not applicable to the newly-entered mode.
  // Sensors the new mode DOES emit will be re-populated by the normal
  // handlers within seconds of radar restart + init. Called from
  // set_operating_mode().
  //
  // Mode-to-sensor matrix (based on which radar FW emits which SubIDs):
  //
  //   scene_mode  = 3  (Zone Detection,       FW1)
  //               = 8  (Fall Detection / Fall + Positioning, FW2)
  //               = 9  (Sleep Monitoring,     FW3)
  //
  //   Sleep/vitals sensors — emitted only by FW3 (mode 9):
  //     sleep_presence (0x0167), sleep_state (0x0161),
  //     heart_rate / respiration_rate / heart_rate_deviation (0x0159)
  //
  //   Fall sensors — emitted only by FW2 (mode 8 variants):
  //     fall_detection (0x0121)
  //     fall_overtime (deprecated; never populates regardless of mode)
  //
  //   Zone/motion/tracking/counting/posture — common to FW1/FW2, not FW3.
  //
  // global_presence, radar_temperature, radar_state, radar_software_version
  // are mode-agnostic and never cleared here.
  const bool new_is_sleep = (scene_mode == 9);
  const bool new_is_fall  = (scene_mode == 8);
  const bool new_is_zone  = (scene_mode == 3);

  if (!new_is_sleep) {
    if (sleep_presence_sensor_ != nullptr)   sleep_presence_sensor_->publish_state(false);
    if (sleep_state_sensor_ != nullptr)      sleep_state_sensor_->publish_state("none");
    if (heart_rate_sensor_ != nullptr)       heart_rate_sensor_->publish_state(NAN);
    if (respiration_rate_sensor_ != nullptr) respiration_rate_sensor_->publish_state(NAN);
    if (heart_rate_dev_sensor_ != nullptr)   heart_rate_dev_sensor_->publish_state(NAN);
    if (sleep_event_sensor_ != nullptr)      sleep_event_sensor_->publish_state(NAN);
    hr_window_.clear();
    last_vitals_millis_ = 0;
  }

  if (!new_is_fall) {
    if (fall_detection_sensor_ != nullptr) fall_detection_sensor_->publish_state(false);
    if (fall_overtime_sensor_ != nullptr)  fall_overtime_sensor_->publish_state(false);
  }

  if (!new_is_zone && !new_is_fall) {
    // No presence/motion/counting/posture in Sleep mode — FW3 doesn't
    // emit 0x0103/0x0115/0x0154/0x0155/0x0174/0x0175 for zones.
    for (auto &z : zones_) {
      z->publish_empty();
    }
    if (global_motion_sensor_ != nullptr)     global_motion_sensor_->publish_state(false);
    if (people_count_sensor_ != nullptr)      people_count_sensor_->publish_state(0);
    if (peak_people_count_sensor_ != nullptr) peak_people_count_sensor_->publish_state(0);
    if (new_tracks_count_sensor_ != nullptr)  new_tracks_count_sensor_->publish_state(0);
    if (people_entries_sensor_ != nullptr)    people_entries_sensor_->publish_state(NAN);
    if (dwell_time_sensor_ != nullptr)        dwell_time_sensor_->publish_state(NAN);
    if (walking_distance_sensor_ != nullptr)  walking_distance_sensor_->publish_state(NAN);
    if (max_target_speed_sensor_ != nullptr)  max_target_speed_sensor_->publish_state(NAN);
    if (max_target_snr_sensor_ != nullptr)    max_target_snr_sensor_->publish_state(NAN);
    if (primary_posture_sensor_ != nullptr)   primary_posture_sensor_->publish_state("none");
    if (proximity_event_sensor_ != nullptr)   proximity_event_sensor_->publish_state("none");
    if (target_tracking_sensor_ != nullptr)   target_tracking_sensor_->publish_state(EMPTY_TARGET_FRAME);
  }
}

void FP2Component::setup() {
  // Reset internal state
  waiting_for_ack_attr_id_ = AttrId::INVALID;
  init_done_ = false;
  radar_ready_ = false;
  last_heartbeat_millis_ = 0;

  // Restore last operating mode from flash (state published in loop when API connects)
  operating_mode_pref_ = global_preferences->make_preference<uint8_t>(fnv1_hash("fp2_operating_mode"));
  uint8_t saved_mode = 0;
  if (operating_mode_pref_.load(&saved_mode) && saved_mode < 4) {
    sleep_mode_active_ = (saved_mode == 2);       // Sleep Monitoring
    fall_only_mode_active_ = (saved_mode == 1);   // Fall Detection (no 0x0117 stream)
    active_scene_mode_ = saved_mode == 0 ? 3 : (saved_mode == 2 ? 9 : 8);
    ESP_LOGI(TAG, "Restored operating mode index=%d (sleep=%d fall_only=%d)",
             saved_mode, sleep_mode_active_, fall_only_mode_active_);
  }

  // Map edits made at runtime (card editor, calibration, Clear buttons)
  // replace the YAML grids until the YAML grid itself changes.
  load_map_overrides_();

  // Look up the radar firmware staging partition by name. Pointer may be
  // null if the partition table doesn't include mcu_ota (e.g. running on a
  // stock ESPHome partition layout that hasn't been re-flashed for this
  // component). All OTA entry points must check the pointer and fail
  // gracefully if null.
  mcu_ota_partition_ =
      esp_partition_find_first(ESP_PARTITION_TYPE_ANY, ESP_PARTITION_SUBTYPE_ANY, "mcu_ota");
  if (mcu_ota_partition_ != nullptr) {
    ESP_LOGI(TAG, "mcu_ota partition: offset=0x%06x size=%u bytes",
             (unsigned) mcu_ota_partition_->address,
             (unsigned) mcu_ota_partition_->size);
  } else {
    ESP_LOGW(TAG, "mcu_ota partition not found — radar OTA staging/flash will be disabled");
    ESP_LOGW(TAG, "Custom partition table required. Serial-flash a build with flash_size: 16MB.");
  }

  loop_task_handle_ = xTaskGetCurrentTaskHandle();

#ifdef USE_FP2_RADAR_UPDATE
  if (radar_update_ != nullptr) {
    radar_update_->info().title = "Aqara FP2 radar firmware";
    // First check once Wi-Fi has had time to come up, then on the interval.
    this->set_timeout("fp2_radar_fw_first_check", 60000, [this]() { this->radar_update_check(); });
    this->set_interval("fp2_radar_fw_check", radar_manifest_interval_ms_, [this]() { this->radar_update_check(); });
  }
#endif

  if (radar_debug_switch_ != nullptr) {
    auto initial = radar_debug_switch_->get_initial_state_with_restore_mode();
    radar_debug_ = initial.has_value() && *initial;
    radar_debug_switch_->publish_state(radar_debug_);
  }

  // GPIO Reset
  perform_reset_();
  publish_radar_state_("Booting");

#ifdef USE_FP2_DEBUG_PORT
  // Debug port: off unless its switch says otherwise (ALWAYS_OFF by default).
  debug_server_.set_command_handler(
      [this](const std::string &cmd, const std::string &args) { return this->debug_command_(cmd, args); });
  debug_server_.set_on_idle([this]() {
    if (debug_raw_mode_) {
      debug_raw_mode_ = false;  // never leave the radar gagged with nobody connected
      last_radar_frame_millis_ = millis();
      ESP_LOGW(TAG, "Debug port: last client left, raw mode off");
    }
  });
  bool debug_on = false;
  if (debug_port_switch_ != nullptr) {
    auto initial = debug_port_switch_->get_initial_state_with_restore_mode();
    debug_on = initial.has_value() && *initial;
    debug_port_switch_->publish_state(debug_on);
  }
  set_debug_port_enabled(debug_on);
#endif
  publish_calibration_status_();  // "Idle" from boot, not unknown
}

void FP2Component::perform_reset_() {
  if (reset_pin_ != nullptr) {
    ESP_LOGD(TAG, "Performing radar reset via GPIO13...");
    reset_pin_->setup();
    reset_pin_->digital_write(false);
    delay(500);  // Hold reset LOW for 500ms (was 100ms — too short for reliable reset)
    reset_pin_->digital_write(true);
    delay(1000);  // Wait 1s for radar to start boot sequence

    drop_uart_input_();
  } else {
    ESP_LOGW(TAG, "No Reset Pin configured!");
  }

  if (this->location_report_switch_ != nullptr) {
    // Default to OFF for internal state until we know better, or optimistic?
    // Device usually starts with it OFF.
    this->location_report_switch_->publish_state(false);
  }
  if (this->pet_filter_switch_ != nullptr) {
    // Always OFF at boot so 0x0163 never silently suppresses presence.
    this->pet_filter_enabled_ = false;
    this->pet_filter_switch_->publish_state(false);
  }
}

void FP2Component::set_location_reporting_enabled(bool enabled) {
  this->location_reporting_active_ = enabled;
  // Only toggle the publish flag — do NOT send LOCATION_REPORT_ENABLE=0 to
  // the radar because people counting depends on location tracking internally.
  // The radar always has location reporting enabled (set in init).
  if (!enabled && this->target_tracking_sensor_ != nullptr) {
    this->target_tracking_sensor_->publish_state(EMPTY_TARGET_FRAME);
  }
}

void FP2LocationSwitch::write_state(bool state) {
  if (this->parent_ != nullptr) {
    this->parent_->set_location_reporting_enabled(state);
  }
  this->publish_state(state);
}

void FP2Component::set_pet_filter_enabled(bool enabled) {
  this->pet_filter_enabled_ = enabled;
  if (!init_done_ || disable_extended_reports_)
    return;  // init sends it
  // FW1 0x19164: 0x0163 TRUE saves 0x0111 and forces it to 3; FALSE puts the
  // saved value back. While it is TRUE (mode 3), 0x22770 refuses any 0x0111
  // but 3. So write the sensitivity before turning the filter on, so it is the
  // value saved, and again after turning it off, in case nothing was saved.
  if (enabled) {
    enqueue_command_(OpCode::WRITE, AttrId::PRESENCE_DETECT_SENSITIVITY, global_presence_sensitivity_);
    enqueue_command_(OpCode::WRITE, AttrId::TARGET_TYPE_ENABLE, true);
  } else {
    enqueue_command_(OpCode::WRITE, AttrId::TARGET_TYPE_ENABLE, false);
    enqueue_command_(OpCode::WRITE, AttrId::PRESENCE_DETECT_SENSITIVITY, global_presence_sensitivity_);
  }
}

void FP2PetFilterSwitch::write_state(bool state) {
  if (this->parent_ == nullptr)
    return;
  if (state && this->parent_->extended_reports_disabled()) {
    ESP_LOGW(TAG, "Pet filter: not sent, because disable_extended_reports is true");
    this->publish_state(false);
    return;
  }
  this->parent_->set_pet_filter_enabled(state);
  this->publish_state(state);
}

bool FP2Component::set_radar_debug(bool enabled) {
  if (enabled && radar_update_busy_()) {
    ESP_LOGW(TAG, "Radar debug text: not turned on while the radar's firmware is being updated");
    return false;
  }
  radar_debug_ = enabled;
  radar_points_.want_line(enabled && radar_points_wanted_);
  radar_text_.clear();
  radar_text_batch_.clear();
  radar_text_asked_ms_ = 0;
  return true;  // radar_text_loop_() tells the radar
}

void FP2Component::radar_text_refuse_(const char *why) {
  ESP_LOGW(TAG, "Radar debug text: turned off, %s", why);
  radar_debug_ = false;
  radar_text_asked_ms_ = 0;
  radar_debug_switch_->publish_state(false);
}

void FP2Component::add_listener(FP2Listener *listener, bool points) {
  listeners_.push_back(listener);
  if (points) {
    point_listeners_.push_back(listener);
    radar_points_.want_frames();
  }
}

const char *FP2Component::text_route_obstacle_() const {
  if (reset_pin_ == nullptr)
    return "it needs the radar's reset_pin";
  if (active_scene_mode_ != 3)
    return "it needs the Zone Detection operating mode";
  if (!RadarTextRoute::knows(radar_build_))
    return "it needs radar firmware build 99 or 100";
  return nullptr;
}

// The points a listener needs stopped, or never came. The radar can only start
// them afresh after a restart, and that costs presence a few seconds. So not for
// ever: presence matters more.
void FP2Component::radar_points_failed_(const char *why) {
  const uint32_t now = millis();
  if (radar_points_failures_ == 0 || now - radar_points_failed_ms_ > 3600000UL) {
    radar_points_failures_ = 0;
    radar_points_failed_ms_ = now;
  }
  if (++radar_points_failures_ < 3) {
    ESP_LOGW(TAG, "Radar points: %s. Restarting the radar", why);
  } else {
    radar_points_off_ = true;
    ESP_LOGE(TAG, "Radar points: %s, for the third time within an hour. Off until the ESP32 restarts", why);
  }
  pulse_radar_reset_();
  reset_protocol_state_();
}

// Gets the text and the points started once the radar runs with its settings,
// and again after each radar restart.
void FP2Component::radar_text_loop_() {
  const uint32_t now = millis();
  if (text_route_ == TextRoute::MOVING) {
    if (text_route_step_ < RadarTextRoute::SAVE_BLOCKED &&
        now - text_route_started_ms_ > RadarTextRoute::SAVE_BLOCKED_WITHIN_MS)
      text_route_failed_();
    return;
  }
  if (debug_raw_mode_ || radar_update_busy_()) {
    radar_points_ms_ = now;  // somebody else has the line
    return;
  }
  if (!init_done_ || init_burst_active_ || !radar_running_() || !command_queue_.empty() ||
      waiting_for_ack_attr_id_ != AttrId::INVALID)
    return;
  if (radar_text_asked_ms_ != 0) {
    if (now - radar_text_asked_ms_ > 5000)
      radar_text_refuse_("the radar sent none");
    return;
  }
  const char *obstacle = text_route_obstacle_();
  if (radar_debug_ && obstacle != nullptr)
    radar_text_refuse_(obstacle);
  const RadarOutput wanted = radar_debug_              ? RadarOutput::TEXT
                             : listeners_want_points_() ? RadarOutput::POINTS
                                                        : RadarOutput::NOTHING;
  if (text_route_ == TextRoute::NONE) {
    if (obstacle != nullptr && !point_listeners_.empty() && radar_output_ == RadarOutput::UNKNOWN) {
      ESP_LOGW(TAG, "Radar points: none for the components that want them, %s", obstacle);
      radar_output_ = RadarOutput::NOTHING;  // say it once per radar start
    }
    if (wanted == RadarOutput::NOTHING || now - last_command_sent_millis_ < 1000)
      return;  // the ACK of a command that was sent twice may still come
    // With the route in, the radar no longer saves its settings. After each of
    // its starts it first gets the time to save those from init.
    if (wanted == RadarOutput::POINTS && now - init_burst_done_millis_ < RadarTextRoute::SETTINGS_SAVED_AFTER_MS)
      return;
    text_route_ = TextRoute::MOVING;
    text_route_step_ = 0;
    text_route_started_ms_ = now;
    text_route_send_();
  } else if (radar_output_ != wanted) {
    radar_output_ = wanted;
    radar_points_ms_ = now;
    if (wanted == RadarOutput::TEXT)
      radar_text_asked_ms_ = now | 1;
    enqueue_command_(OpCode::WRITE, AttrId::RADAR_TEXT_OUTPUT, (uint8_t) wanted);
  } else if (listeners_want_points_() && now - radar_points_ms_ > 5000) {
    radar_points_failed_("no more came");
  }
}

// One command at a time, ahead of the queue: a lost one must not leave the
// next to write somewhere else.
void FP2Component::text_route_send_() {
  const auto step = RadarTextRoute::step(radar_build_, text_route_step_);
  FP2Command cmd;
  cmd.type = OpCode::WRITE;
  cmd.attr_id = (AttrId) step.attr;
  cmd.retry_count = 0;
  cmd.text_route = true;
  cmd.data = {(uint8_t) (step.attr >> 8), (uint8_t) step.attr};
  if (step.attr == 0x0152) {
    cmd.data.push_back(0x01);  // UINT16
    cmd.data.push_back(step.value >> 8);
  } else {
    cmd.data.push_back(0x00);  // UINT8
  }
  cmd.data.push_back(step.value & 0xFF);
  command_queue_.push_front(std::move(cmd));
}

void FP2Component::text_route_acked_(bool ok) {
  if (text_route_ != TextRoute::MOVING)
    return;
  if (!ok) {
    text_route_failed_();
  } else if (++text_route_step_ < (text_route_wants_points_() ? RadarTextRoute::STEPS_WITH_POINTS : RadarTextRoute::STEPS)) {
    text_route_send_();
  } else {
    text_route_done_(text_route_wants_points_());
  }
}

void FP2Component::text_route_done_(bool points) {
  ESP_LOGI(TAG, "Radar debug text%s: ready after %" PRIu32 " ms", points ? " and points" : "",
           millis() - text_route_started_ms_);
  text_route_ = TextRoute::READY;
  radar_text_batch_.expect_points(points && radar_points_wanted_);
  // The text runs since step 10. radar_text_loop_() tells the radar what to send.
}

void FP2Component::text_route_failed_() {
  if (listeners_want_points_()) {  // with or without the text
    radar_points_failed_("the radar didn't take the change for them");
    return;
  }
  if (text_route_step_ >= RadarTextRoute::STEPS) {
    // The text is there. The points aren't, or only the last ACK got lost.
    ESP_LOGW(TAG, "Radar debug text: the radar didn't take the change for its points");
    text_route_done_(false);
    return;
  }
  const bool reset = text_route_step_ < RadarTextRoute::SAVE_BLOCKED;
  text_route_ = TextRoute::NONE;
  radar_text_refuse_(reset ? "the radar didn't take the change: resetting it" : "the radar didn't take the change");
  if (reset) {
    pulse_radar_reset_();
    reset_protocol_state_();
  }
}

void FP2RadarDebugSwitch::write_state(bool state) {
  if (this->parent_ != nullptr && this->parent_->set_radar_debug(state))
    this->publish_state(state);
  else
    this->publish_state(false);
}

// For Home Assistant's radar viewer: one state per radar frame (150 ms).
void FP2Component::radar_text_publish_() {
  if (radar_debug_sensor_ == nullptr)
    return;
  auto *server = api::global_api_server;
  if (server == nullptr || !server->is_connected()) {
    radar_text_batch_.clear();
    return;
  }
  std::string text;
  if (radar_text_batch_.take(millis(), server->get_batch_delay() + 20, &text))
    radar_debug_sensor_->publish_state(text);
}

// A byte of the radar's debug text or of its points. Everything goes to the
// debug port and the radar viewer. The log gets what happened, and the tracks of
// one radar frame per second.
void FP2Component::radar_text_byte_(uint8_t byte) {
  if (text_route_wants_points_()) {
    const auto got = radar_points_.feed(byte);
    if (got == RadarPoints::Result::FRAME) {
      radar_points_ms_ = millis();
      if (radar_debug_ && radar_points_wanted_) {
        if (radar_debug_sensor_ != nullptr)
          radar_text_batch_.add_points(radar_points_.line());
        radar_text_emit_(radar_points_.line());
      }
      for (auto *listener : point_listeners_)
        listener->on_points(radar_points_.frame());
    }
    if (got != RadarPoints::Result::OTHER)
      return;
  }
  if (!radar_debug_ || !radar_text_.feed(byte))
    return;
  const std::string &line = radar_text_.line();
  if (radar_debug_sensor_ != nullptr)
    radar_text_batch_.add(radar_text_);
  radar_text_emit_(line);
  switch (radar_text_.kind()) {
    case RadarText::Kind::FRAME:
      radar_text_asked_ms_ = 0;
      radar_text_log_frame_ = millis() - radar_text_logged_ms_ >= 1000;
      if (radar_text_log_frame_)
        radar_text_logged_ms_ = millis();
      break;
    case RadarText::Kind::SAMPLE:
      if (radar_text_log_frame_)
        ESP_LOGD(TAG, "Radar: %s", line.c_str());
      break;
    case RadarText::Kind::EVENT:
      ESP_LOGI(TAG, "Radar: %s", line.c_str());
      break;
    case RadarText::Kind::DETAIL:
      break;
  }
}

void FP2Component::radar_text_emit_(const std::string &line) {
  if (!debug_wants_(DEBUG_CH_TEXT))
    return;
  std::string json = "{\"t\":" + std::to_string(millis()) + ",\"type\":\"text\",\"text\":\"";
  for (char c : line) {
    if (c == '"' || c == '\\')
      json.push_back('\\');
    json.push_back(c);
  }
  json += "\"}\n";
  debug_emit_(DEBUG_CH_TEXT, json.c_str(), json.size());
}

void FP2OperatingModeSelect::control(const std::string &value) {
  if (this->parent_ != nullptr && !this->parent_->set_operating_mode(value)) {
    // Refused (radar update in progress): don't publish, so Home Assistant
    // keeps showing the mode the radar actually has.
    return;
  }
  this->publish_state(value);
}

bool FP2Component::set_operating_mode(const std::string &mode) {
  if (radar_update_busy_()) {
    ESP_LOGW(TAG, "Operating mode change refused: radar firmware staging/OTA in progress");
    return false;
  }
  // Scene modes map to distinct radar firmware images that WORK_MODE selects:
  //   3 = Zone Detection  → FW1 (mcu_ota group 0, stripped build paths)
  //   8 = Fall Detection  → FW2 3d_people_counting (mcu_ota group 1)
  //   9 = Sleep / Vitals  → FW3 vital signs (mcu_ota group 2)
  //
  // 2026-04-20 correction (superseding earlier 2026-04-19 reversal):
  // Full Ghidra re-analysis (aggressive analyzers + gap force-disassembly)
  // recovered 1152 previously-hidden functions in FW3 including the attribute
  // WRITE dispatcher FUN_00009e80. It has a case for SubID 0x0112
  // (LOCATION_REPORT_ENABLE) that calls the handler at 0x2c9c8, which writes
  // config+0xb8 = 1 — opening the HR/BR emit gate in FUN_00006c84.
  //
  // So FW3 IS functional and the standard Aqara activation path works:
  //   WRITE 0x0112 = 1   (sent during init, fp2_component.cpp:427)
  //   WRITE 0x0116 = 9   (triggers radar flash save + restart into FW3)
  //
  // The earlier symptom ("0 HR/BR frames overnight in mode 9") was likely
  // caused by sleep-zone params not being in flash when FW3 booted — DSS had
  // no bed region to track, so target_count stayed 0 and the second emit gate
  // (target_count != 0) suppressed output. Sending SLEEP_MOUNT_POSITION /
  // SLEEP_ZONE_SIZE / SLEEP_BED_HEIGHT / OVERHEAD_HEIGHT before the WORK_MODE
  // write lets them ride along in the flash-save-on-restart.

  uint8_t scene_mode = 3;
  bool sleep = false;

  if (mode == "Zone Detection") {
    scene_mode = 3;
  } else if (mode == "Fall Detection") {
    scene_mode = 8;
  } else if (mode == "Sleep Monitoring") {
    scene_mode = 9;
    sleep = true;
  } else if (mode == "Fall + Positioning") {
    scene_mode = 8;
  } else {
    ESP_LOGW(TAG, "Unknown operating mode: %s", mode.c_str());
    return false;
  }

  // Everything still queued was aimed at the old firmware, and a full queue
  // must not swallow WORK_MODE: start the mode change from an empty queue.
  calibration_cancel_("the operating mode changed");
  command_queue_.clear();
  waiting_for_ack_attr_id_ = AttrId::INVALID;
  if (text_route_ != TextRoute::NONE) {
    // WORK_MODE saves all settings at once, also the pointer RadarTextRoute
    // changed. Restart the radar first; the commands below wait for it.
    ESP_LOGI(TAG, "Restarting the radar first, to undo the change for its debug text");
    heartbeats_this_boot_ = 0;
    forget_radar_reports_();
    pulse_radar_reset_();
  }

  // Track "fall only, no positioning" so the init burst and the
  // pre-WORK_MODE WRITE below can disable 0x0117 target streaming
  // for Fall Detection mode while leaving it on for Fall + Positioning.
  fall_only_mode_active_ = (mode == "Fall Detection");

  ESP_LOGI(TAG, "Operating mode: %s (scene=%d, sleep=%d, fall_only=%d)",
           mode.c_str(), scene_mode, sleep, fall_only_mode_active_);
  sleep_mode_active_ = sleep;

  // Clear sensors that the new mode won't produce, so HA doesn't keep
  // showing stale values from the previous mode. For any sensor the
  // new mode DOES produce, the radar will re-emit and our handlers
  // will re-publish a live value within seconds.
  publish_mode_scoped_sensor_reset_(scene_mode);

  // Save mode index to flash for restore on boot
  uint8_t mode_index = 0;
  if (mode == "Fall Detection") mode_index = 1;
  else if (mode == "Sleep Monitoring") mode_index = 2;
  else if (mode == "Fall + Positioning") mode_index = 3;
  operating_mode_pref_.save(&mode_index);
  global_preferences->sync();  // Flush to flash immediately
  ESP_LOGI(TAG, "Saved operating mode index=%d to flash", mode_index);

  // For sleep mode: send zone params BEFORE WORK_MODE=9 triggers the restart.
  // Each attribute handler writes to radar RAM. The WORK_MODE handler
  // (FUN_00016e18) then calls flash_write functions (FUN_00026b68 etc.) which
  // save the full 3000-byte config blob to flash at 0x31000 — including
  // sleep_mount_position (+0xb94), sleep_zone_size (+0xb98), sleep_bed_height
  // (+0xb92), and overhead_height (+0xbb0) — before the radar restarts.
  //
  // After restart FW3's FUN_00002c50 reads the blob back from flash (CRC
  // checked) and restores these fields into RAM, giving DSS the bed region
  // info it needs. Without these in flash, FW3 would boot with default
  // (zero-width) sleep zone and DSS would never lock onto a target — which
  // is likely what produced the earlier "0 HR/BR frames" symptom.
  //
  // The ESP init also re-sends these params after the restart (see below),
  // giving belt-and-braces coverage.
  if (sleep) {
    if (sleep_mount_position_ > 0) {
      enqueue_command_(OpCode::WRITE, AttrId::SLEEP_MOUNT_POSITION, (uint8_t) sleep_mount_position_);
    }
    if (sleep_zone_size_ > 0) {
      // UINT32 (type 0x02), not BLOB2 — stock cloud handler
      // FUN_400e247c writes as U32. BLOB2 (type 0x06) has a different
      // wire format the radar's attribute dispatcher may not route to the
      // same handler.
      enqueue_command_(OpCode::WRITE, AttrId::SLEEP_ZONE_SIZE, sleep_zone_size_);
    }
    if (sleep_bed_height_ > 0) {
      enqueue_command_(OpCode::WRITE, AttrId::SLEEP_BED_HEIGHT, sleep_bed_height_);
    }
    if (overhead_height_ > 0) {
      enqueue_command_(OpCode::WRITE, AttrId::OVERHEAD_HEIGHT, overhead_height_);
    }
  }

  // Write sleep enable flag to radar RAM.
  //
  // 2026-04-21 CORRECTION (supersedes earlier "value=9" comment):
  // The stock Aqara ESP32 firmware validates SLEEP_REPORT_ENABLE <2 before
  // sending to the radar (verified via Ghidra decompile of the cloud-write
  // handler at fp2_aqara_fw1.bin FUN_400e3399 @ 0x400e3751). Only 0 or 1 are
  // accepted. And the stock heartbeat sync gate at `radar_sw_version`
  // (0x400e4f28) compares `sleep_report_enable == 1` — meaning it uses this
  // flag as a bool, not as a sentinel value 9.
  //
  // The SBL firmware selector does accept `byte[4] == 1` as a FW3 trigger
  // alongside `byte[2] == 9`, so sending SLEEP_REPORT_ENABLE=1 while FW1 is
  // running causes FW1 to flash-save byte[4]=1, and the next radar boot
  // loads FW3. Sending value 9 via this SubID is not what stock does and
  // causes the radar to reject/clamp it.
  // Must encode as BOOL (data_type 0x04), not UINT8 (0x00). Stock's cloud
  // handler writes this with data_type 4 (FUN_400e28f0 @ 0x400e2a0b sets
  // uStack_36 = 4 before FUN_400e7e20 frame-build). Sending as UINT8 gets
  // rejected by the radar's attribute dispatcher with a type mismatch.
  enqueue_command_(OpCode::WRITE, AttrId::SLEEP_REPORT_ENABLE, sleep);  // BOOL

  // Fall-mode differentiation: Fall Detection suppresses the 0x0117
  // target-position stream; Fall + Positioning enables it. Write
  // LOCATION_REPORT_ENABLE (0x0112) before WORK_MODE so it's captured
  // in the flash-save that WORK_MODE triggers. Zone Detection and Sleep
  // Monitoring leave this to the normal init burst.
  if (scene_mode == 8) {
    enqueue_command_(OpCode::WRITE, AttrId::LOCATION_REPORT_ENABLE,
                     !fall_only_mode_active_);  // BOOL: 0 for fall-only, 1 for +positioning
  }

  // WORK_MODE write triggers flash save + radar self-restart, unless the radar
  // runs that mode already. The answer to the READ tells (handle_ack_()).
  enqueue_read_(AttrId::WORK_MODE);
  enqueue_command_(OpCode::WRITE, (AttrId) 0x0116, scene_mode);
  bool work_mode_queued = !command_queue_.empty() && (uint16_t) command_queue_.back().attr_id == 0x0116;
  if (!work_mode_queued) {
    ESP_LOGE(TAG, "Operating mode change failed: WORK_MODE could not be queued");
    return false;
  }

  publish_radar_state_(sleep ? "Sleep" : "Booting");

  // Reset init state — radar will self-restart
  init_done_ = false;
  radar_ready_ = false;
  last_heartbeat_millis_ = 0;
  // The radar restarts once it has accepted WORK_MODE. Until that WRITE is
  // ACKed, heartbeats still come from the old firmware; don't init against it.
  awaiting_mode_restart_ = true;
  init_burst_active_ = false;  // the queue was cleared above
  // heartbeats_this_boot_ stays: the old image is still running and has to
  // get the WRITEs above. The WORK_MODE ACK starts the count again.

  // For Fall + Positioning, location reporting is enabled during init.
  // For other modes it follows the location_report_switch setting.
  // The init sequence already sends LOCATION_REPORT_ENABLE=1 always.
  return true;
}

// The READ of 0x0116 at the end of init says which mode the radar runs. It isn't
// the selected one when WORK_MODE was lost, or when other firmware changed the
// radar's own copy. Then select the mode again, twice at most.
void FP2Component::check_work_mode_(uint8_t work_mode) {
  static const uint8_t MAX_REPAIRS = 2;
  if (awaiting_mode_restart_)
    return;  // a mode change is under way
  if (work_mode == active_scene_mode_ || (work_mode == 5 && active_scene_mode_ == 3)) {  // 5 runs FW1 too
    work_mode_repairs_ = 0;
    return;
  }
  uint8_t saved;
  if (!operating_mode_pref_.load(&saved)) {
    // Nobody has chosen a mode on this ESP32 yet, so it isn't ours to change.
    ESP_LOGW(TAG, "The radar runs work mode %u, not Zone Detection. Pick a mode in Operating Mode", work_mode);
    return;
  }
  if (work_mode_repairs_ >= MAX_REPAIRS) {
    ESP_LOGE(TAG, "The radar still runs work mode %u instead of %u", work_mode, active_scene_mode_);
    return;
  }
  work_mode_repairs_++;
  ESP_LOGW(TAG, "The radar runs work mode %u instead of %u: selecting it again", work_mode, active_scene_mode_);
  set_operating_mode(active_scene_mode_ == 9   ? "Sleep Monitoring"
                     : active_scene_mode_ == 3 ? "Zone Detection"
                     : fall_only_mode_active_  ? "Fall Detection"
                                               : "Fall + Positioning");
}

void FP2Component::trigger_edge_calibration() {
  ESP_LOGI(TAG, "Starting edge auto-calibration...");
  calibration_queued_(CalibKind::EDGE);
  enqueue_command_(OpCode::WRITE, AttrId::EDGE_AUTO_ENABLE, true);
}

void FP2Component::trigger_interference_calibration() {
  ESP_LOGI(TAG, "Starting interference auto-calibration...");
  calibration_queued_(CalibKind::INTERFERENCE);
  enqueue_command_(OpCode::WRITE, AttrId::INTERFERENCE_AUTO_ENABLE, true);
}

// ---------- auto-detection progress ----------

const char *FP2Component::calibration_state_name_(CalibState state) {
  switch (state) {
    case CalibState::QUEUED: return "starting";
    case CalibState::RUNNING: return "running";
    case CalibState::DONE: return "done";
    case CalibState::NO_RESULT: return "no_result";
    default: return "idle";
  }
}

// Heartbeats come every 8 frames in FW1, 10 in FW2 and 15 in FW3.
uint8_t FP2Component::frames_per_heartbeat_() const {
  return active_scene_mode_ == 9 ? 15 : (active_scene_mode_ == 8 ? 10 : 8);
}

// How many frames a run lasts, where the radar code has been read: FW1 (Zone
// Detection) only. 0 = not known; progress is then shown as elapsed time.
uint16_t FP2Component::calibration_frames_(CalibKind kind) const {
  if (active_scene_mode_ != 3) return 0;
  return kind == CalibKind::EDGE ? 180 : 50;
}

void FP2Component::calibration_queued_(CalibKind kind) {
  CalibrationRun &c = calibrations_[(int) kind];
  c = CalibrationRun{};
  c.state = CalibState::QUEUED;
  c.queued_ms = millis();
  publish_calibration_status_();
}

// The radar ACKs the start: its countdown begins with the next frame.
void FP2Component::calibration_acked_(AttrId attr_id) {
  int k = attr_id == AttrId::EDGE_AUTO_ENABLE ? 0 : (attr_id == AttrId::INTERFERENCE_AUTO_ENABLE ? 1 : -1);
  if (k < 0) return;
  CalibrationRun &c = calibrations_[k];
  c.state = CalibState::RUNNING;
  c.started_ms = millis();
  c.frames_done = 0;
  publish_calibration_status_();
}

void FP2Component::calibration_dropped_(AttrId attr_id, const char *reason) {
  int k = attr_id == AttrId::EDGE_AUTO_ENABLE ? 0 : (attr_id == AttrId::INTERFERENCE_AUTO_ENABLE ? 1 : -1);
  if (k < 0 || calibrations_[k].state != CalibState::QUEUED) return;
  calibrations_[k].state = CalibState::NO_RESULT;
  calibrations_[k].finished_ms = millis();
  calibrations_[k].reason = reason;
  ESP_LOGW(TAG, "Auto-detection didn't start: %s", reason);
  publish_calibration_status_();
}

// A radar restart or mode change ends a run without a result.
void FP2Component::calibration_cancel_(const char *reason) {
  bool changed = false;
  for (auto &c : calibrations_) {
    if (c.state == CalibState::QUEUED || c.state == CalibState::RUNNING) {
      c.state = CalibState::NO_RESULT;
      c.finished_ms = millis();
      c.reason = reason;
      changed = true;
    }
  }
  if (changed) {
    ESP_LOGW(TAG, "Auto-detection ended without a result: %s", reason);
    publish_calibration_status_();
  }
}

void FP2Component::calibration_heartbeat_() {
  bool changed = false;
  const uint8_t fph = frames_per_heartbeat_();
  // While interference detection runs, FW1's frame loop skips everything
  // after it, room-boundary counting included (0x7fa8), so that pauses.
  const bool interference_running = calibrations_[1].state == CalibState::RUNNING;
  for (int k = 0; k < 2; k++) {
    CalibrationRun &c = calibrations_[k];
    if (c.state != CalibState::RUNNING) continue;
    if (k == 0 && interference_running) continue;
    c.frames_done = c.frames_done + fph > 0xFFFF ? 0xFFFF : c.frames_done + fph;
    changed = true;
  }
  if (changed) publish_calibration_status_();
}

void FP2Component::calibration_result_(CalibKind kind, const GridMap &grid) {
  CalibrationRun &c = calibrations_[(int) kind];
  // Count the result's cells in the 14 x 14 view (bit layout as 0x0107:
  // row r, column col is bit 7 - (i & 7) of byte i >> 3, i = r * 16 + col).
  const int off = mounting_position_ == 0x02 ? 0 : (mounting_position_ == 0x03 ? 2 : 1);
  uint16_t cells = 0, total = 0;
  for (int i = 0; i < 320; i++) {
    if (!(grid[i >> 3] & (1 << (7 - (i & 7))))) continue;
    total++;
    const int r = i / 16, col = i % 16;
    if (r < 14 && col >= off && col < off + 14) cells++;
  }
  c.state = CalibState::DONE;
  c.finished_ms = millis();
  c.cells = cells;
  c.cells_total = total;
  c.reason = nullptr;
  ESP_LOGI(TAG, "%s auto-detection done: %u cells in view, %u in all", kind == CalibKind::EDGE ? "Room boundary" : "Interference",
           (unsigned) cells, (unsigned) total);
  publish_calibration_status_();
}

// The radar's room-boundary result had no cell set. The furthest row the person
// reached is always excluded (FW1 0x13c44), so the radar followed nobody. Its
// own edge grid (cfg+0xa8) is as before the run: nothing to send back.
void FP2Component::edge_result_empty_() {
  CalibrationRun &c = calibrations_[(int) CalibKind::EDGE];
  c.state = CalibState::NO_RESULT;
  c.finished_ms = millis();
  c.nobody = true;
  c.reason = "the radar followed nobody. The room boundaries were kept";
  ESP_LOGW(TAG, "Room boundary auto-detection: the radar followed nobody. Kept the current boundaries");
  publish_calibration_status_();
}

// The radar's room-boundary result had every cell set. FW1 builds it from the
// cells it followed someone through (b99 0x13c44, b100 0x13734): the leftmost
// one is searched only in columns 0-7, starting from 0x7FFF. With nobody
// followed there, every row before the furthest one gets 0x7FFF columns set,
// so the whole grid comes back set, and the same loop overwrites about 4 KB
// of radar memory past its 320-byte buffer. (Someone followed only in row 0
// also gives a full grid, without the overrun.) Either way the result would
// exclude the whole room: keep the current boundaries, say why, and restart
// the radar to clear what the loop overwrote; init sends every setting again.
void FP2Component::edge_result_rejected_() {
  CalibrationRun &c = calibrations_[(int) CalibKind::EDGE];
  c.state = CalibState::NO_RESULT;
  c.finished_ms = millis();
  c.cells = 0;
  c.cells_total = 0;
  c.rejected = true;
  ESP_LOGW(TAG, "Room boundary auto-detection: the radar marked every cell, which would exclude the whole room. "
                "Kept the current boundaries. This happens when nobody was followed in the left half of the radar's "
                "grid (columns 0-7), as with a corner mount in a narrow room");
  if (reset_pin_ != nullptr) {
    c.reason = "the radar marked every cell as outside the room (it does that when it followed nobody in the left "
               "half of its grid). The room boundaries were kept, and the radar was restarted";
    ESP_LOGW(TAG, "Resetting the radar: building that result overwrote radar memory");
    // After this frame is handled, as the Reset Radar button does.
    this->set_timeout("fp2_edge_overrun_reset", 100, [this]() { this->trigger_reset_radar(); });
  } else {
    c.reason = "the radar marked every cell as outside the room (it does that when it followed nobody in the left "
               "half of its grid). The room boundaries were kept. Restart the sensor: no radar_reset_pin is set";
    ESP_LOGW(TAG, "Building that result overwrote radar memory: restart the sensor (no radar_reset_pin to reset the radar)");
  }
  publish_calibration_status_();
}

// A run whose result is overdue gets no result. With a known length, three
// heartbeats late; otherwise (or if the heartbeats stop) after 2 minutes.
void FP2Component::calibration_check_() {
  const uint32_t now = millis();
  for (int k = 0; k < 2; k++) {
    CalibrationRun &c = calibrations_[k];
    if (c.state == CalibState::QUEUED && now - c.queued_ms > 60000) {
      c.state = CalibState::NO_RESULT;
      c.finished_ms = now;
      c.reason = "the radar didn't take the start";
      publish_calibration_status_();
    } else if (c.state == CalibState::RUNNING) {
      const uint16_t frames = calibration_frames_((CalibKind) k);
      const bool overdue = frames != 0 && c.frames_done >= frames + 3 * frames_per_heartbeat_();
      if (overdue || now - c.started_ms > 120000) {
        c.state = CalibState::NO_RESULT;
        c.finished_ms = now;
        c.reason = "the radar sent no result";
        ESP_LOGW(TAG, "Auto-detection: no result from the radar");
        publish_calibration_status_();
      }
    }
  }
}

// One line for Home Assistant: a run in progress first, else the latest one.
void FP2Component::publish_calibration_status_() {
  if (calibration_status_sensor_ == nullptr) return;
  static const char *const NAMES[2] = {"Room boundaries", "Interference"};
  std::string text = "Idle";
  int show = -1;
  for (int k = 0; k < 2; k++) {
    const auto st = calibrations_[k].state;
    if (st == CalibState::QUEUED || st == CalibState::RUNNING) {
      show = k;
      break;
    }
  }
  if (show < 0) {
    uint32_t latest = 0;
    for (int k = 0; k < 2; k++) {
      const auto &c = calibrations_[k];
      if ((c.state == CalibState::DONE || c.state == CalibState::NO_RESULT) && (show < 0 || c.finished_ms - latest < 0x80000000u)) {
        show = k;
        latest = c.finished_ms;
      }
    }
  }
  if (show >= 0) {
    const CalibrationRun &c = calibrations_[show];
    char buf[96];
    const uint16_t frames = calibration_frames_((CalibKind) show);
    switch (c.state) {
      case CalibState::QUEUED:
        snprintf(buf, sizeof(buf), "%s: starting", NAMES[show]);
        break;
      case CalibState::RUNNING:
        if (frames != 0) {
          const unsigned pct = c.frames_done >= frames ? 99 : (unsigned) c.frames_done * 100 / frames;
          snprintf(buf, sizeof(buf), "%s: %u%%", NAMES[show], pct);
        } else {
          snprintf(buf, sizeof(buf), "%s: running", NAMES[show]);
        }
        break;
      case CalibState::DONE:
        snprintf(buf, sizeof(buf), "%s: done, %u cells", NAMES[show], (unsigned) c.cells);
        break;
      default:
        snprintf(buf, sizeof(buf),
                 c.nobody ? "%s: done, nobody tracked" : (c.rejected ? "%s: no usable result" : "%s: no result"),
                 NAMES[show]);
        break;
    }
    text = buf;
  }
  if (text != calibration_status_last_) {
    calibration_status_last_ = text;
    calibration_status_sensor_->publish_state(text);
  }
}

void FP2CalibrateEdgeButton::press_action() {
  if (this->parent_ != nullptr) {
    this->parent_->trigger_edge_calibration();
  }
}

void FP2ClearEdgeButton::press_action() {
  if (this->parent_ != nullptr) {
    this->parent_->clear_edge_calibration();
  }
}

void FP2ClearInterferenceButton::press_action() {
  if (this->parent_ != nullptr) {
    this->parent_->clear_interference_calibration();
  }
}

void FP2DeleteFalseTargetsButton::press_action() {
  if (this->parent_ != nullptr) {
    this->parent_->tracks_deleted();
    this->parent_->trigger_delete_false_targets();
  }
}

void FP2Component::trigger_delete_false_targets() {
  if (active_scene_mode_ == 8 && radar_mode_ == 8) {  // selected, and the radar says it runs it
    // The fall firmware deletes every track, whatever the value (FW2 0x1c344).
    ESP_LOGI(TAG, "Deleting all radar tracks...");
    enqueue_command_(OpCode::WRITE, AttrId::DELETE_FALSE_TARGETS, (uint8_t) 0);
    return;
  }
  // Zone Detection: 0x0160 deletes ONE track, the one in that slot. Clear all
  // that the radar reports, one with each report (delete_tracks_()); real
  // people are found again when they move. While it tracks anybody, it reports
  // every 0.75 s.
  delete_slots_ = millis() - tracked_millis_ < TRACK_GAP_MS ? tracked_slots_ : 0;
  ESP_LOGI(TAG, "Deleting all radar tracks (%d)...", __builtin_popcount(delete_slots_));
}

// Deletes the track in a slot. Only for a track in the 0x0117 frame that is
// being handled now, because WRITE 0x0160 can hang FW1: for a track it can't
// delete (just found, not confirmed yet) its loop over the tracks never moves
// on (0x14638). The radar then sends nothing until the watchdog resets it. It
// reports only tracks that it can delete, and its next frame is 149 ms away.
// So the command goes out at once or not at all, and is never repeated.
// Returns whether it was sent; the next report is another chance.
bool FP2Component::delete_track_(uint8_t slot) {
  if (!command_queue_.empty() || !radar_running_() || millis() - rx_empty_millis_ > DELETE_WITHIN_MS)
    return false;
  enqueue_command_(OpCode::WRITE, AttrId::DELETE_FALSE_TARGETS, slot);
  if (command_queue_.empty())
    return false;
  command_queue_.back().once = true;
  send_next_command_();
  return true;
}

// For each 0x0117 frame: deletes the next track that the Delete False Targets
// button is to clear.
void FP2Component::delete_tracks_(const std::vector<uint8_t> &payload) {
  const uint32_t now = millis();
  if (now - tracked_millis_ >= TRACK_GAP_MS)
    delete_slots_ = 0;  // the radar has restarted, or a report was lost: these are other tracks
  tracked_millis_ = now;
  tracked_slots_ = 0;
  for (size_t i = 0, off = 6; i < payload[5] && off + 14 <= payload.size(); i++, off += 14) {
    if (payload[off] < 10)
      tracked_slots_ |= 1 << payload[off];
  }
  delete_slots_ &= tracked_slots_;  // the others have gone by themselves
  if (delete_slots_ != 0) {
    const uint8_t slot = __builtin_ctz(delete_slots_);
    if (delete_track_(slot))
      delete_slots_ &= ~(1 << slot);
  }
}

void FP2ResetAbsenceButton::press_action() {
  if (this->parent_ != nullptr) {
    this->parent_->tracks_deleted();
    this->parent_->trigger_reset_absence();
  }
}

void FP2Component::trigger_reset_absence() {
  // 0x0113 RESET_ABSENT_STATUS (BOOL): FW1 FUN_00029180 forces the radar's
  // presence state to "room empty". Only for an empty room: for the next 12 s
  // the radar learns what it sees as background and saves it, and it ignores
  // somebody who was there from then on (docs/firmware.md).
  ESP_LOGI(TAG, "Forcing radar presence state to empty (0x0113)");
  enqueue_command_(OpCode::WRITE, AttrId::RESET_ABSENT_STATUS, true);
}

// Default edge grid: EMPTY. Cells set in the edge grid (0x0107) are cells the
// radar treats as room edge and does not track targets in. Verified on a
// device 2026-11-28: with every cell set (the old "full-coverage" default)
// the radar reported no targets at all while people walked in front of it;
// with an empty grid it tracked them at once and reported presence, motion
// and zone presence. Earlier captures only ever showed targets in the cells
// the edge grid left clear. Sending zeros also clears any stale edge grid the
// radar kept in flash.
GridMap FP2Component::default_edge_grid_() const {
  GridMap grid;
  grid.fill(0);
  return grid;
}

void FP2Component::clear_edge_calibration() {
  // Clear the edge grid (no cells excluded) and keep it cleared across
  // reboots, until the map is reset to the YAML defaults or the YAML
  // edge_grid changes.
  ESP_LOGI(TAG, "Clearing room boundary (empty edge grid)...");
  edge_grid_ = default_edge_grid_();
  has_edge_grid_ = true;
  persist_layer_(MapLayer::EDGE);
  global_preferences->sync();
  send_layer_(MapLayer::EDGE);
}

void FP2Component::clear_interference_calibration() {
  ESP_LOGI(TAG, "Clearing interference calibration (sending empty grid)...");
  interference_grid_.fill(0);
  has_interference_grid_ = true;
  persist_layer_(MapLayer::INTERFERENCE);
  global_preferences->sync();
  send_layer_(MapLayer::INTERFERENCE);
}

void FP2CalibrateInterferenceButton::press_action() {
  if (this->parent_ != nullptr) {
    this->parent_->trigger_interference_calibration();
  }
}

void FP2Component::loop() {
#ifdef USE_FP2_DEBUG_PORT
  // Encrypted debug port: accept, handshake, commands, and send what the
  // last loop queued (no-op while it is off).
  debug_loop_();
#endif

  if (radar_debug_switch_ != nullptr || !point_listeners_.empty())
    radar_text_loop_();
  if (radar_debug_)
    radar_text_publish_();

  // Publish restored operating mode once HA API client is connected
  if (!operating_mode_published_ && operating_mode_select_ != nullptr) {
    auto *server = api::global_api_server;
    if (server != nullptr && server->is_connected()) {
      uint8_t mode = 0;
      static const char *NAMES[] = {"Zone Detection", "Fall Detection", "Sleep Monitoring", "Fall + Positioning"};
      static const uint8_t SCENES[] = {3, 8, 9, 8};
      uint8_t resolved = 0;
      if (operating_mode_pref_.load(&mode) && mode < 4) {
        operating_mode_select_->publish_state(NAMES[mode]);
        ESP_LOGI(TAG, "Published restored operating mode: %s", NAMES[mode]);
        resolved = mode;
      } else {
        operating_mode_select_->publish_state(NAMES[0]);
        ESP_LOGI(TAG, "No saved mode, defaulting to Zone Detection");
        resolved = 0;
      }
      // Gate mode-scoped sensors to the restored mode from the start,
      // so HA doesn't briefly show stale values from whichever mode
      // ESPHome last reported before the restart.
      publish_mode_scoped_sensor_reset_(SCENES[resolved]);
      operating_mode_published_ = true;
    }
  }

#ifdef USE_FP2_RADAR_UPDATE
  // Manifest results, install sequencing and progress. Doesn't touch the UART.
  radar_update_loop_();
#endif

  // During OTA, bypass normal protocol. If the dedicated transfer task is
  // running, keep the main loop completely out of the UART — otherwise drive
  // the recovery state machine from here.
  if (ota_transfer_task_running_) {
    return;
  }
  if (ota_state_ != OtaState::IDLE) {
    ota_loop_();
    return;
  }

  // After a successful radar OTA we let the radar restart by itself. If it
  // hasn't sent a heartbeat within the grace period, reset it.
  if (post_ota_reset_deadline_ != 0) {
    if (last_heartbeat_millis_ != 0) {
      ESP_LOGI(TAG, "Radar is back after OTA (heartbeat received)");
      post_ota_reset_deadline_ = 0;
    } else if ((int32_t) (millis() - post_ota_reset_deadline_) >= 0) {
      ESP_LOGW(TAG, "No radar heartbeat 60 s after OTA — pulsing reset");
      post_ota_reset_deadline_ = 0;
      pulse_radar_reset_();
      reset_protocol_state_();
    }
  }

  check_radar_watchdog_();

  // Close the heat-map window when the radar has gone quiet (it sends no
  // 0x0117 frames once nobody is tracked).
  if (heatmap_sensor_ != nullptr && !heat_entries_.empty() && millis() - heat_window_start_ >= heatmap_interval_ms_)
    heatmap_flush_();

  // A frame that stops arriving mid-way (radar reset, line noise) must not
  // swallow the start of the next one: drop partial frames after 50 ms of
  // silence. At 890 kbaud a whole 4 KB frame takes ~46 ms.
  if (state_ != SYNC && available() == 0 && millis() - last_rx_byte_millis_ > 50) {
    if (state_ > H_CHECK)
      rx_damaged_ = rx_payload_;
    if (state_ == CRC_H)
      rx_damaged_.push_back(rx_crc_);
    state_ = SYNC;
    parse_damaged_();
  }

  int bytes_read = 0;
  while (available()) {
    uint8_t byte;
    read_byte(&byte);
    last_rx_byte_millis_ = millis();
#ifdef USE_FP2_DEBUG_PORT
    debug_observe_rx_(byte);
#endif
    // In raw mode a debug-port client owns the UART: skip the frame decode
    // so no ACKs or commands get injected underneath it.
    if (!debug_raw_mode_) {
      handle_incoming_byte_(byte);
    }
    bytes_read++;
  }
  if (state_ == SYNC)  // no frame half-way
    rx_empty_millis_ = millis();
#ifdef USE_FP2_DEBUG_PORT
  // Send the bytes read in this pass as one raw-channel line.
  debug_flush_rx_burst_();
#endif

#ifdef USE_FP2_FINE_ZONES
  // Only now: after a loop that was blocked the reports were still waiting.
  if (fine_zones_millis_ != 0 && millis() - fine_zones_millis_ > FINE_ZONES_QUIET_MS)
    clear_fine_zones_();
#endif

  if (debug_mode_ && bytes_read > 0) {
    ESP_LOGD(TAG, "[DBG] rd=%d init=%d rdy=%d hb=%" PRIu32 " q=%d ack=%" PRIu32 " drop=%" PRIu32 " init@%" PRIu32,
             bytes_read, init_done_, radar_ready_, last_heartbeat_millis_,
             (int)command_queue_.size(), diag_acks, diag_drops, diag_init_at);
  }

  check_initialization_();
  // In raw mode the send side waits too: queued commands (and a WRITE waiting
  // for its ACK) are held until MODE NORMAL or the last client leaves.
  if (!debug_raw_mode_)
    process_command_queue_();
  calibration_check_();
  check_sleep_quiet_timeout_();
  publish_orientation_if_changed_();
}

void FP2Component::publish_orientation_if_changed_() {
  if (orientation_sensor_ == nullptr || fp2_accel_ == nullptr) return;
  uint8_t now = (uint8_t) fp2_accel_->get_orientation();
  if (now == last_published_orientation_) return;
  last_published_orientation_ = now;
  orientation_sensor_->publish_state(
      aqara_fp2_accel::AqaraFP2Accel::orientation_to_string((aqara_fp2_accel::Orientation) now));
}

void FP2Component::check_sleep_quiet_timeout_() {
  // In Sleep Monitoring mode, FW3 stops emitting anything about presence
  // once GTrack releases the track — no 0x0159, no 0x0167, no 0x0171, no
  // 0x0104. The sensors would otherwise latch at their last-seen ON value
  // indefinitely. If we haven't seen any occupancy signal for this long
  // (comfortably past the 0x0159 ~6 s cadence and well beyond a plausible
  // transient), declare the bed empty and clear the derived sensors.
  //
  // last_vitals_millis_ is stamped by every 0x0159 frame and every
  // 0x0167=1 / 0x0171=1 event (see their handlers). Once it's stale we
  // zero it to avoid re-firing the cascade each loop.
  if (!sleep_mode_active_ || last_vitals_millis_ == 0) {
    return;
  }
  if ((millis() - last_vitals_millis_) < SLEEP_QUIET_TIMEOUT_MS_) {
    return;
  }
  ESP_LOGI(TAG, "Sleep-mode quiet timeout: no occupancy signal for >%" PRIu32 "s, clearing",
           SLEEP_QUIET_TIMEOUT_MS_ / 1000U);
  last_vitals_millis_ = 0;
  if (global_presence_active_) {
    global_presence_active_ = false;
    if (global_presence_sensor_ != nullptr) {
      global_presence_sensor_->publish_state(false);
    }
  }
  if (sleep_presence_sensor_ != nullptr) {
    sleep_presence_sensor_->publish_state(false);
  }
  if (sleep_state_sensor_ != nullptr) {
    sleep_state_sensor_->publish_state("none");
  }
  if (heart_rate_sensor_ != nullptr) {
    heart_rate_sensor_->publish_state(NAN);
  }
  if (respiration_rate_sensor_ != nullptr) {
    respiration_rate_sensor_->publish_state(NAN);
  }
  if (heart_rate_dev_sensor_ != nullptr) {
    heart_rate_dev_sensor_->publish_state(NAN);
  }
  hr_window_.clear();
}

void FP2Component::check_initialization_() {
  // Send init once per RADAR boot, once its frame loop runs (its second
  // heartbeat since it restarted, see the heartbeat handler).
  // reset_protocol_state_() and mode changes re-arm it.
  //
  // There used to be a second burst 45 s after the first heartbeat. It was
  // removed on 2026-12-01 after a test proved the first burst is applied and
  // still holds 45 s later: with the radar's saved 0x0163 made to differ from
  // the burst's (filter switched, radar reset before its 30-frame flash save),
  // FW1 0x19164 answered the first burst's 0x0163 with a READ_RESPONSE 0x0111
  // (it answers only a change) and stayed silent at the second burst, in both
  // directions (docs/protocol.md, Startup).
  if (awaiting_mode_restart_) {
    return;  // WORK_MODE not acknowledged yet: heartbeats are from the old firmware
  }

  if (init_done_)
    return;

  if (heartbeats_this_boot_ < 2)
    return;  // the radar is still booting

  // Full init runs in every mode. FW3 (sleep/vitals) needs the same set of
  // attributes FW1/FW2 need: grids, presence/motion enable, LOCATION_REPORT_ENABLE
  // (this is the attr that opens the HR/BR emit gate — config+0xb8 in FW3
  // via dispatcher FUN_00009e80 → handler 0x2c9c8), plus sleep-zone params for
  // FW3 to locate the bed region. Without these FW3 boots with empty config
  // and DSS never locks onto a target, so vitals frames never emit.

  diag_acks = 0;
  diag_drops = 0;
  diag_init_at = millis();
  ESP_LOGI(TAG, "Init firing: uptime=%" PRIu32 " heartbeat=%" PRIu32 "", millis(), last_heartbeat_millis_);

  // The burst goes ahead of whatever is queued already (a button pressed or a
  // mode change while the radar booted), so those run on a configured radar.
  // A WRITE in flight stays at the front: ACKs are matched against it.
  std::deque<FP2Command> held;
  held.swap(command_queue_);
  if (waiting_for_ack_attr_id_ != AttrId::INVALID && !held.empty()) {
    command_queue_.push_back(std::move(held.front()));
    held.pop_front();
  }
  const size_t burst_start = command_queue_.size();
    init_done_ = true;
    publish_radar_state_("Init sent");

    // 1. Basic Settings
    //
    // emulate_stock=true skips this block ONLY in Sleep Monitoring, so the
    // radar keeps the config it has in flash; grids and zones below always
    // run. It was added on the belief that stock sends no writes at startup.
    // The 2026-11-28 re-review found it does: after_radar_ready_poll
    // (0x400e62b0) writes 17 parameters, the grids and the zones once per ESP
    // boot. Sleep Monitoring should be re-tested without emulate_stock
    // (docs/troubleshooting.md, open issues).
    if (!(emulate_stock_ && sleep_mode_active_)) {
    enqueue_command_(OpCode::WRITE, AttrId::MONITOR_MODE, (uint8_t) 0);
    // 0x0122: 0 = off, 1 = always mirror X, 2 = mirror only when the device
    // direction (0x0143) is SIDE_REV (4) or DOWN_TILT_REV (7). FW1 FUN_000279e8
    // / FW3 FUN_0002dd50. Sending 2 did nothing on a normal SIDE mount.
    enqueue_command_(OpCode::WRITE, AttrId::LEFT_RIGHT_REVERSE,
                     (uint8_t)(left_right_reverse_ ? 1 : 0));
    // 0x0163 and 0x0111 interact (see set_pet_filter_enabled). With the
    // filter off, turn it off first so the radar takes the sensitivity (the
    // radar keeps 0x0163 across a reset). With it on, the radar holds 3 and
    // refuses any other 0x0111 (seen on build 100 as an ACK with status 1),
    // so the sensitivity isn't sent; turning the filter off sends it again.
    const bool want_pet_filter = pet_filter_enabled_ && !disable_extended_reports_;
    if (!want_pet_filter) {
      enqueue_command_(OpCode::WRITE, AttrId::TARGET_TYPE_ENABLE, false);                  // BOOL
      enqueue_command_(OpCode::WRITE, AttrId::PRESENCE_DETECT_SENSITIVITY, global_presence_sensitivity_);
    }
    enqueue_command_(OpCode::WRITE, AttrId::CLOSING_SETTING, (uint8_t) 1);
    enqueue_command_(OpCode::WRITE, AttrId::FALL_SENSITIVITY, fall_detection_sensitivity_);
    // Report-enable BOOLs. In FW1 (write handlers FUN_0002496c/23210/23e68/
    // 190bc, per-frame loop FUN_00007f00) each one switches ON extra reports;
    // none of them gates 0x0103/0x0104, which come from target-count
    // transitions (FUN_00026830/26a10):
    //   0x0157 POSTURE        -> 0x0154 per-track posture
    //   0x0158 PEOPLE_COUNT   -> 0x0166 realtime count, 0x0155 people/dwell
    //   0x0162 PEOPLE_NUMBER  -> 0x0164 / 0x0165 totals, 0x0175 per-zone count
    //   0x0163 TARGET_TYPE    -> pet / non-human filter; forces
    //                            PRESENCE_SENSITIVITY to 3 and re-reports 0x0111.
    //                            FALSE unless pet_filter_switch is on.
    // Each flag is enabled only when an entity consumes its reports. Commit
    // d7e8c9a saw 0x0103/0x0104 go silent with all four TRUE; 0x0163 (the
    // sensitivity override) is the likely cause, so it is off at boot.
    // disable_extended_reports: true restores the all-FALSE behaviour.
    // Zone people counts come from byte 13 (zone ID) of the 0x0117 records,
    // which need no enable. 0x0158 only adds 0x0155 (zone visits/dwell per
    // ~30 min) and 0x0166 (new tracks): neither is a live count, so it stays
    // off. 0x0162 enables 0x0164 (live total) plus the 60 s peaks
    // 0x0165/0x0175, which are logged only.
    bool want_posture = posture_reports_wanted_();
    bool want_totals = (people_count_sensor_ != nullptr || peak_people_count_sensor_ != nullptr);
    bool want_counting = (new_tracks_count_sensor_ != nullptr || people_entries_sensor_ != nullptr);
    if (disable_extended_reports_) {
      want_totals = false;
      want_counting = false;
    }
    enqueue_command_(OpCode::WRITE, AttrId::PEOPLE_COUNT_REPORT_ENABLE, want_counting);  // BOOL
    enqueue_command_(OpCode::WRITE, AttrId::PEOPLE_NUMBER_ENABLE, want_totals);          // BOOL
    if (want_pet_filter)
      enqueue_command_(OpCode::WRITE, AttrId::TARGET_TYPE_ENABLE, true);                    // BOOL
    enqueue_command_(OpCode::WRITE, AttrId::POSTURE_REPORT_ENABLE, want_posture);        // BOOL
    // SLEEP_REPORT_ENABLE isn't part of init; set_operating_mode() sends it.
    //
    // LOCATION_REPORT_ENABLE (0x0112) — gates the 0x0117 target stream.
    //   - Fall Detection mode: 0 (user wants fall events only, no positions)
    //   - Fall + Positioning: 1 (user wants both)
    //   - Zone Detection, Sleep Monitoring, unknown/default: 1 (tracking
    //     is needed for people counting, zone inference, and the internal
    //     state the radar uses for other sensors)
    // BOOL (type 0x04), not UINT8 — matches stock cloud handler at
    // FUN_400e4e7c which sets uStack_36=4. Sending as UINT8 gets rejected.
    enqueue_command_(OpCode::WRITE, AttrId::LOCATION_REPORT_ENABLE,
                     !fall_only_mode_active_);  // BOOL
    enqueue_command_(OpCode::WRITE, AttrId::WALL_CORNER_POS, mounting_position_);
    enqueue_command_(OpCode::WRITE, AttrId::DWELL_TIME_ENABLE,
                     (uint8_t)((dwell_time_enable_ || dwell_time_sensor_ != nullptr) ? 1 : 0));
    enqueue_command_(OpCode::WRITE, AttrId::WALK_DISTANCE_ENABLE,
                     (uint8_t)(walking_distance_sensor_ != nullptr ? 1 : 0));
    // THERMO_EN (0x0138) is the radar's *thermograph* (heat-map) switch, not
    // a temperature enable: 0x0128 temperature is emitted regardless. And
    // 0x0141 is a report-only BLOB2 the FW1 write dispatcher rejects. Neither
    // is written any more.
    // FALL_OVERTIME_PERIOD (0x0134) WRITE removed 2026-04-23: audit of
    // stock FW1 (fp2_aqara_fw1.bin) showed this SubID is not in the
    // cloud-attr dispatch table, so stock never writes it and the radar
    // almost certainly rejects / silently drops our WRITE. The YAML
    // option is retained for backwards compatibility of existing configs
    // but has no effect. See docs/changelog.md.
    if (sleep_mount_position_ > 0) {
      enqueue_command_(OpCode::WRITE, AttrId::SLEEP_MOUNT_POSITION, (uint8_t) sleep_mount_position_);
    }
    if (sleep_zone_size_ > 0) {
      // UINT32, as stock registers it (dt=2, cloud writer 0x400e247c). Sent
      // as BLOB2, the radar's decoder stored length+pointer and the handler
      // (FW3 FUN_00029f48) saved garbage and marked flash dirty.
      enqueue_command_(OpCode::WRITE, AttrId::SLEEP_ZONE_SIZE, (uint32_t) sleep_zone_size_);
    }
    // FALL_DELAY_TIME (0x0179) WRITE — re-instated 2026-04-23 after
    // radar-side Ghidra verification. Stock ESP doesn't emit this via
    // its cloud-attr dispatcher, but FW1 MSS has a real handler at
    // 0x00026200: reads u16 from payload, stores to config offset +0x290,
    // logs "fall_delay_time: %d\n". So the radar DOES accept this WRITE
    // even though the cloud path doesn't route it. U16 dtype matches.
    if (fall_delay_time_ > 0) {
      enqueue_command_(OpCode::WRITE, AttrId::FALL_DELAY_TIME, fall_delay_time_);
    }
    if (sleep_bed_height_ > 0) {
      enqueue_command_(OpCode::WRITE, AttrId::SLEEP_BED_HEIGHT, sleep_bed_height_);
    }
    if (overhead_height_ > 0) {
      enqueue_command_(OpCode::WRITE, AttrId::OVERHEAD_HEIGHT, overhead_height_);
    }
    // FALLDOWN_BLIND_ZONE (0x0180) WRITE — re-instated 2026-04-23 after
    // radar-side Ghidra verification. Stock ESP doesn't emit this, but
    // FW1 MSS handler at 0x0001da24 does real work: memcmp's 40 bytes
    // at config+0x1c, memcpy's if different, sets change flags at
    // +0xa4/+0xa5. So the radar accepts this WRITE independent of
    // stock ESP routing.
    if (has_falldown_blind_zone_) {
      enqueue_command_blob2_(AttrId::FALLDOWN_BLIND_ZONE,
          std::vector<uint8_t>(falldown_blind_zone_.begin(), falldown_blind_zone_.end()));
    }
    }  // end if (!(emulate_stock_ && sleep_mode_active_))

    // 2. Grids — all three must be sent every init for the radar to produce
    //    presence/motion reports.  Send configured grids or empty defaults.
    {
      std::vector<uint8_t> empty_grid(40, 0x00);

      auto interference_data = has_interference_grid_
          ? std::vector<uint8_t>(interference_grid_.begin(), interference_grid_.end())
          : empty_grid;
      auto exit_data = has_exit_grid_
          ? std::vector<uint8_t>(exit_grid_.begin(), exit_grid_.end())
          : empty_grid;

      // Log first 8 bytes of each grid for debugging
      if (debug_mode_) {
        ESP_LOGD(TAG, "GRID interference (has=%d): %02x%02x%02x%02x %02x%02x%02x%02x",
                 has_interference_grid_,
                 interference_data[0], interference_data[1], interference_data[2], interference_data[3],
                 interference_data[4], interference_data[5], interference_data[6], interference_data[7]);
        ESP_LOGD(TAG, "GRID exit (has=%d): %02x%02x%02x%02x %02x%02x%02x%02x",
                 has_exit_grid_,
                 exit_data[0], exit_data[1], exit_data[2], exit_data[3],
                 exit_data[4], exit_data[5], exit_data[6], exit_data[7]);
      }

      // 0x0110 Interference Source
      enqueue_command_blob2_(AttrId::INTERFERENCE_MAP, interference_data);

      // 0x0109 Enter/Exit Label
      enqueue_command_blob2_(AttrId::ENTRY_EXIT_MAP, exit_data);

      // 0x0107 Edge Label — empty when not configured (see default_edge_grid_())
      if (has_edge_grid_) {
        enqueue_command_blob2_(AttrId::EDGE_MAP,
            std::vector<uint8_t>(edge_grid_.begin(), edge_grid_.end()));
      } else {
        GridMap default_edge = default_edge_grid_();
        enqueue_command_blob2_(AttrId::EDGE_MAP,
            std::vector<uint8_t>(default_edge.begin(), default_edge.end()));
        ESP_LOGI(TAG, "No edge_grid configured, sending an empty edge grid");
      }
    }

    // 3. Zones. A spare zone with no area isn't sent, and stays 0 in the zone
    // list, so the radar keeps no empty zones.
    for (const auto &zone : zones_) {
      if (!zone_active_(zone))
        continue;
      // a. Send Zone Detect Setting (0x0114)
      // Structure: [ZoneID] [40 byte Map]
      std::vector<uint8_t> payload;
      payload.push_back(zone->id);
      payload.insert(payload.end(), zone->grid.begin(), zone->grid.end());
      enqueue_command_blob2_(AttrId::ZONE_MAP, payload);

      // b. Send Sensitivity (0x0151)
      // Structure: UINT16 (High=ID, Low=Sens)
      uint16_t sens_val = (zone->id << 8) | (zone->sensitivity & 0xFF);
      enqueue_command_(OpCode::WRITE, AttrId::ZONE_SENSITIVITY, sens_val);

      // c. Zone type (0x0152), 0 for a zone without one: a type saved in the
      // radar's flash by the stock app is cleared.
      send_zone_type_(zone);
    }

    send_zone_activation_();

    // 0x0153 = 0 per zone turns off the radar's approach/away events (0x0115
    // codes 0x10 and 0x20). FW1 FUN_0000f2c0 / FW2 FUN_00009048 send them when
    // a target enters or leaves an area around the zone: the zone plus a
    // margin of 2 x cfg+0xa4 cells (about 2 m by default), built by
    // FUN_0000fefc. So they fire outside the zone and say nothing about
    // occupancy. The handler (FW1 FUN_00022e70) stores value == 0 in
    // cfg+0xb01+id and saves only on a change; new zones start with the
    // events on.
    // 0x0153 per zone: enable (1) only for zones with zone_approach configured;
    // keep 0 for all other zones so 0x0115 approach/away (0x10/0x20) events do
    // not fire outside the zone unnecessarily.
    for (const auto &zone : zones_) {
        if (!zone_active_(zone))
          continue;
        uint16_t val = static_cast<uint16_t>((zone->id << 8) | (zone->approach_sensor != nullptr ? 1 : 0));
        enqueue_command_(OpCode::WRITE, AttrId::ZONE_CLOSE_AWAY_ENABLE, val);
    }


    // SLEEP_REPORT_ENABLE is NOT sent during init — set_operating_mode()
    // sends it together with WORK_MODE (9 = sleep, 3/8 = presence/fall).

    // 5. Publish grid sensors once initialization completes
    ESP_LOGI(TAG, "Publishing grid sensors: has_edge=%d edge_sensor=%p has_exit=%d exit_sensor=%p has_interference=%d interference_sensor=%p",
             has_edge_grid_, edge_label_grid_sensor_, has_exit_grid_, entry_exit_grid_sensor_, has_interference_grid_, interference_grid_sensor_);

    if (has_edge_grid_ && edge_label_grid_sensor_ != nullptr) {
      ESP_LOGI(TAG, "Publishing edge label grid");
      edge_label_grid_sensor_->publish_state(grid_to_hex_card_format(edge_grid_));
    } else {
      ESP_LOGW(TAG, "NOT publishing edge label grid (has_grid=%d, sensor=%p)", has_edge_grid_, edge_label_grid_sensor_);
    }

    if (has_exit_grid_ && entry_exit_grid_sensor_ != nullptr) {
      ESP_LOGI(TAG, "Publishing entry/exit grid");
      entry_exit_grid_sensor_->publish_state(grid_to_hex_card_format(exit_grid_));
    } else {
      ESP_LOGW(TAG, "NOT publishing entry/exit grid (has_grid=%d, sensor=%p)", has_exit_grid_, entry_exit_grid_sensor_);
    }

    if (has_interference_grid_ && interference_grid_sensor_ != nullptr) {
      ESP_LOGI(TAG, "Publishing interference grid");
      interference_grid_sensor_->publish_state(grid_to_hex_card_format(interference_grid_));
    } else {
      ESP_LOGW(TAG, "NOT publishing interference grid (has_grid=%d, sensor=%p)", has_interference_grid_, interference_grid_sensor_);
    }

    // 6. Publish zone map sensors
    for (const auto &zone : zones_) {
      if (zone->map_sensor != nullptr) {
        zone->map_sensor->publish_state(grid_to_hex_card_format(zone->grid));
      }
    }

    // 7. Publish the first states of this radar boot
    // The radar sends presence, motion and counts only when they change, and
    // it can find someone who moves before init runs: init waits for the
    // second heartbeat, about 4 s after an ESP restart. That report never
    // comes again, so publish what the radar has said since it started, and
    // "empty" only for what it hasn't mentioned (issue 80).
    //
    // Sleep Monitoring: if we've already seen a sleep-occupancy signal in the
    // last 30 s (0x0159/0x0167/0x0171), the sleeper is already tracked, so a
    // radar reset in the night doesn't flatten that state.
    if (!boot_states_published_) {
      boot_states_published_ = true;
      const bool have_fresh_vitals =
          sleep_mode_active_ && last_vitals_millis_ != 0 &&
          (millis() - last_vitals_millis_) < 30000U;
      if (sleep_mode_active_ && !have_fresh_vitals)
        global_presence_active_ = false;

      ESP_LOGI(TAG, "Publishing initial states (%s)%s",
               global_presence_active_ ? "somebody is there already" : "no occupancy after reset",
               have_fresh_vitals ? " — sleep occupancy preserved" : "");
      for (const auto &zone : zones_) {
        zone->publish_presence(zone->presence);
        zone->publish_motion(zone->motion);
        zone->publish_approach(zone->approach);
        // Posture and count otherwise come only from 0x0117 frames, which
        // stop while nobody is tracked: an empty room would stay unknown.
        if (!reported_.targets) {
          if (zone->posture_sensor != nullptr) {
            zone->posture_sensor->publish_state("none");
          }
          if (zone->zone_people_count_sensor != nullptr) {
            zone->zone_people_count_sensor->publish_state(0);
          }
        }
      }
#ifdef USE_FP2_FINE_ZONES
      publish_fine_zones_(fine_zones_occupied_);
#endif

      if (global_presence_sensor_ != nullptr) global_presence_sensor_->publish_state(global_presence_active_);
      if (global_motion_sensor_ != nullptr) global_motion_sensor_->publish_state(reported_.motion);
      if (people_count_sensor_ != nullptr) people_count_sensor_->publish_state((float) reported_.people);
      // 0x0165 and 0x0166 are sent on change, so a room empty since the
      // reset never reports them.
      if (peak_people_count_sensor_ != nullptr) peak_people_count_sensor_->publish_state((float) reported_.peak_people);
      if (new_tracks_count_sensor_ != nullptr) new_tracks_count_sensor_->publish_state((float) reported_.new_tracks);
      if (proximity_event_sensor_ != nullptr)
        proximity_event_sensor_->publish_state(proximity_event_name(reported_.motion_code));
      if (!reported_.targets) {
        if (max_target_speed_sensor_ != nullptr) max_target_speed_sensor_->publish_state(0.0f);
        if (max_target_snr_sensor_ != nullptr) max_target_snr_sensor_->publish_state(0.0f);
        if (primary_posture_sensor_ != nullptr) primary_posture_sensor_->publish_state("none");
        if (target_tracking_sensor_ != nullptr) target_tracking_sensor_->publish_state(EMPTY_TARGET_FRAME);
      }
      if (fall_detection_sensor_ != nullptr) fall_detection_sensor_->publish_state(false);
      if (!have_fresh_vitals) {
        if (sleep_state_sensor_ != nullptr) sleep_state_sensor_->publish_state("none");
        if (sleep_presence_sensor_ != nullptr) sleep_presence_sensor_->publish_state(false);
      }
    }

  // No 0x0203 here: it is the radar's sleep-STAGE setter (FW1 FUN_0002790c /
  // FW3 FUN_0002dc74 log "Sleep Stage:%d" and store it), not a config sync.
  // Stock writes it once, only after three consecutive cloud-write failures.
  if (sleep_mode_active_) {
    publish_radar_state_("Sleep");
  }

  // Stock ESP's lazy-read sequence: on first cloud-channel activation after
  // a radar restart, stock issues READs for 0x0102/0x0116/0x0128 if its
  // cached values are zero (FUN_400ded60/deda4/dedec @ fp2_aqara_fw1.bin).
  // On a fresh FW3 boot the caches are zero so all three fire. In TI mmwave
  // SDK protocols, READing a report SubID can register the ESP as a
  // subscriber for that periodic report — without it, the radar may never
  // emit 0x0128 temperature, and (hypothesis) the same gating may apply to
  // the 0x0117 target/vitals stream. Our driver has never issued a READ;
  // this is the single biggest protocol-level difference vs stock found in
  // the 2026-04-21 deep-trace agent analysis.
  //
  // Send these AFTER all WRITE-based config commands so the radar has its
  // state set up before we ask for status.
  enqueue_read_(AttrId::RADAR_SW_VERSION);  // 0x0102
  enqueue_read_((AttrId) 0x0116);           // WORK_MODE
  enqueue_read_((AttrId) 0x0128);           // RADAR_TEMPERATURE
  // HW_VERSION: the FW1/FW3 READ handlers (FUN_0001044c / FUN_000110d8)
  // answer 0x0101. They don't support 0x0112 or 0x0156, so the read-backs of
  // those that used to be queued here could never be answered.
  enqueue_read_(AttrId::HW_VERSION);        // 0x0101

  for (size_t i = burst_start; i < command_queue_.size(); i++)
    command_queue_[i].init_burst = true;
  init_burst_active_ = command_queue_.size() > burst_start;
  init_burst_started_millis_ = millis();
  init_burst_dropped_.clear();
  ESP_LOGI(TAG, "Init complete: %d commands queued (uptime=%" PRIu32 " ms)",
           (int)command_queue_.size(), millis());
  if (!init_burst_active_)
    init_burst_done_();  // nothing could be queued
  if (!held.empty()) {
    ESP_LOGI(TAG, "%d commands queued while the radar booted follow the init burst", (int) held.size());
    for (auto &cmd : held)
      push_command_(std::move(cmd));
  }
}

void FP2Component::process_command_queue_() {
  uint32_t now = millis();

  // If waiting for ACK
  if (waiting_for_ack_attr_id_ != AttrId::INVALID) {
    if (now - last_command_sent_millis_ > ACK_TIMEOUT_MS) {
      // Timeout
      if (!command_queue_.empty()) {
        auto &cmd = command_queue_.front();
        if (cmd.text_route) {
          // Its ACK gets lost when the radar is printing just then. Doing the
          // step again does no harm, but a second ACK would count for the
          // next one: wait until the first can't come any more.
          if (now - last_command_sent_millis_ <= TEXT_ROUTE_ACK_MS)
            return;
          if (++cmd.retry_count >= MAX_RETRIES) {
            waiting_for_ack_attr_id_ = AttrId::INVALID;
            pop_command_();
            text_route_acked_(false);
            return;
          }
          ESP_LOGD(TAG, "Radar debug text: no answer to step %u, sending it again", text_route_step_);
          resend_command_();
          return;
        }
        cmd.retry_count++;
        if (cmd.once || cmd.retry_count >= MAX_RETRIES) {
          diag_drops++;
          ESP_LOGE(TAG, "### TIMEOUT DROP: 0x%04X after %d tries, queue=%d",
                   (uint16_t) cmd.attr_id, cmd.retry_count, (int)command_queue_.size());
          if ((uint16_t) cmd.attr_id == 0x0116) {
            awaiting_mode_restart_ = false;  // never ACKed: stop waiting, init on next heartbeat
          }
          calibration_dropped_(cmd.attr_id, "the radar didn't take the start");
          if (cmd.init_burst)
            init_burst_dropped_.push_back((uint16_t) cmd.attr_id);
          waiting_for_ack_attr_id_ = AttrId::INVALID;
          pop_command_();
        } else {
          ESP_LOGE(TAG, "### TIMEOUT RETRY: 0x%04X retry %d/%d",
                   (uint16_t) cmd.attr_id, cmd.retry_count, MAX_RETRIES);
          resend_command_();
        }
      } else {
        // Queue empty but waiting state mismatch?
        waiting_for_ack_attr_id_ = AttrId::INVALID;
      }
    }
    return; // Still waiting
  }

  // Not waiting, send next, but only to a running radar: while it boots it
  // can ignore frames for a second or so, and it hasn't loaded its settings
  // yet (see the heartbeat handler). Commands wait in the queue meanwhile.
  // ACKs and answers to the radar's own reads don't go through the queue.
  if (!command_queue_.empty() && radar_running_()) {
    send_next_command_();
  }
}

// The radar can stop reading for 100-200 ms (after its boot reads, around
// frame 8). A WRITE sent then may arrive in part, and the radar's parser would
// finish that frame with the retry's bytes, losing the retry too. The zeros
// finish it instead; the parser skips the rest while it looks for 0x55
// (docs/protocol.md, Startup).
void FP2Component::resend_command_() {
  static const uint8_t ZEROS[RESYNC_ZERO_BYTES] = {};
  write_array(ZEROS, sizeof(ZEROS));
  send_next_command_();
}

void FP2Component::send_next_command_() {
  if (command_queue_.empty())
    return;

  auto &cmd = command_queue_.front();

  if (debug_mode_) {
    ESP_LOGD(TAG, "TX: op=%d SubID=0x%04X len=%d retry=%d queue=%d",
             (int)cmd.type, (uint16_t)cmd.attr_id, cmd.data.size(),
             cmd.retry_count, (int)command_queue_.size());
  }

  cmd.seq = next_tx_seq_++;
  write_frame_(cmd.type, cmd.seq, cmd.data);
  last_command_sent_millis_ = millis();

  // Only WRITE commands expect an ACK from the radar. READ requests are
  // fire-and-forget (the answer arrives as an op-0x04 frame).
  if (cmd.type == OpCode::WRITE) {
    waiting_for_ack_attr_id_ = cmd.attr_id;
  } else {
    pop_command_();
  }
}

void FP2Component::pop_command_() {
  if (command_queue_.empty())
    return;
  const bool was_burst = command_queue_.front().init_burst;
  command_queue_.pop_front();
  if (!was_burst || !init_burst_active_)
    return;
  for (const auto &c : command_queue_) {
    if (c.init_burst)
      return;  // more of the burst to go
  }
  init_burst_done_();
}

// Every command of the init burst is done: each WRITE ACKed (or dropped after
// its retries) and each READ sent.
void FP2Component::init_burst_done_() {
  init_burst_active_ = false;
  init_burst_done_millis_ = millis();
  const uint32_t took = init_burst_done_millis_ - init_burst_started_millis_;
  if (init_burst_dropped_.empty()) {
    ESP_LOGI(TAG, "Init burst done in %" PRIu32 " ms: the radar took every setting", took);
  } else {
    std::string ids;
    for (uint16_t id : init_burst_dropped_) {
      char buf[8];
      snprintf(buf, sizeof(buf), "%s0x%04X", ids.empty() ? "" : " ", id);
      ids += buf;
    }
    ESP_LOGW(TAG, "Init burst done in %" PRIu32 " ms, but the radar never ACKed %u setting(s): %s. "
             "It keeps its saved values for those; Reset Radar sends them again",
             took, (unsigned) init_burst_dropped_.size(), ids.c_str());
  }
  // "Presence" (a 0x0104 report) or "Sleep" may have replaced it already.
  if (radar_state_sensor_ != nullptr && radar_state_sensor_->state == "Init sent")
    publish_radar_state_(global_presence_active_ ? "Presence" : "Ready");
}

void FP2Component::write_frame_(OpCode op, uint8_t seq, const std::vector<uint8_t> &payload) {
  // Frame: [Sync][Ver][Ver][Seq][Op][Len][Len][Check][Payload][CRC][CRC]
  std::vector<uint8_t> frame;
  frame.reserve(10 + payload.size());
  frame.push_back(0x55);  // Sync
  frame.push_back(0x00);  // Version High
  frame.push_back(0x01);  // Version Low
  frame.push_back(seq);
  frame.push_back((uint8_t) op);
  uint16_t len = payload.size();
  frame.push_back((len >> 8) & 0xFF);
  frame.push_back(len & 0xFF);

  // Header checksum: NOT((Sum(bytes 0-6) - 1))
  uint8_t sum = 0;
  for (int i = 0; i < 7; i++)
    sum += frame[i];
  frame.push_back((uint8_t) (~((sum - 1))));

  frame.insert(frame.end(), payload.begin(), payload.end());

  // CRC16-MODBUS over header + payload, low byte first
  uint16_t crc = crc16(frame.data(), frame.size());
  frame.push_back(crc & 0xFF);
  frame.push_back((crc >> 8) & 0xFF);

  write_array(frame);
#ifdef USE_FP2_DEBUG_PORT
  // Raw-channel clients see the frames the component sends too.
  debug_emit_tx_(frame);
#endif
}

// ACK a radar REPORT immediately, in stock format: payload
// [SubID H][SubID L][0x00][status 0x00], sequence number echoed from the
// report (stock send_ack 0x400de7f4 / uart_send_frame 0x400e7e20). ACKs used
// to be queued in front of the command queue, where an ACK for an in-flight
// WRITE would pop the queued report-ACK instead of the WRITE. They also used
// a 3-byte [SubID][VOID] payload, which the radar's decoder rejects.
void FP2Component::send_ack_(AttrId attr_id) {
  std::vector<uint8_t> payload = {
      (uint8_t) ((((uint16_t) attr_id) >> 8) & 0xFF),
      (uint8_t) (((uint16_t) attr_id) & 0xFF),
      0x00,  // stock: fixed 0x00
      0x00,  // status: OK
  };
  write_frame_(OpCode::ACK, rx_seq_, payload);
}

// Answer a radar "reverse" READ request (op 0x01) immediately, echoing its
// sequence number: [SubID][dtype UINT8][value].
void FP2Component::send_reverse_response_(AttrId attr_id, uint8_t byte_val) {
  std::vector<uint8_t> payload = {
      (uint8_t) ((((uint16_t) attr_id) >> 8) & 0xFF),
      (uint8_t) (((uint16_t) attr_id) & 0xFF),
      0x00,  // DataType: UINT8
      byte_val,
  };
  write_frame_(OpCode::READ_RESPONSE, rx_seq_, payload);
}

void FP2Component::handle_incoming_byte_(uint8_t byte) {
  if (text_route_ != TextRoute::NONE) {
    // The radar sends its text and points between whole frames. 0x55 in them (a
    // 'U') looks like the start of a frame, and so does 0x55 0x00 in the
    // points, until the next byte.
    if ((state_ == VER_H && byte != 0x00) || (state_ == VER_L && byte != 0x01)) {
      radar_text_byte_(0x55);
      if (state_ == VER_L)
        radar_text_byte_(0x00);
      if (byte != 0x55)
        radar_text_byte_(byte);
    } else if (state_ == SYNC && byte != 0x55) {
      radar_text_byte_(byte);
    }
  }
  parse_byte_(byte);
  if (!rx_damaged_.empty())
    parse_damaged_();
}

// A damaged frame has mostly lost some bytes, and then the start of the next
// frame was taken for its end. The radar never repeats a report, so parse
// everything behind the damaged header again. Every round is shorter.
void FP2Component::parse_damaged_() {
  while (!rx_damaged_.empty()) {
    std::vector<uint8_t> bytes = std::move(rx_damaged_);
    rx_damaged_.clear();
    for (size_t i = 0; i < bytes.size(); i++) {
      parse_byte_(bytes[i]);
      if (!rx_damaged_.empty()) {  // damaged as well: its bytes first, then the rest
        rx_damaged_.insert(rx_damaged_.end(), bytes.begin() + i + 1, bytes.end());
        break;
      }
    }
  }
}

void FP2Component::parse_byte_(uint8_t byte) {
  if (state_ == SYNC) {
    if (byte == 0x55) {
      state_ = VER_H;
      rx_payload_.clear();
      header_sum_ = byte; // Start sum
    }
    return;
  }

  // Update sum for header fields (0..6)
  if (state_ < H_CHECK) {
    header_sum_ += byte;
  }

  switch (state_) {
  case VER_H:
  case VER_L:
    if (byte == (state_ == VER_H ? 0x00 : 0x01)) {
      state_ = (state_ == VER_H) ? VER_L : SEQ;
    } else if (byte == 0x55) {
      // False start: this byte may be the real sync of the next frame
      // (e.g. "55 55 00 01 ..."), so restart from it instead of dropping it.
      state_ = VER_H;
      rx_payload_.clear();
      header_sum_ = byte;
    } else {
      state_ = SYNC;
    }
    break;
  case SEQ:
    rx_seq_ = byte;
    state_ = OPCODE;
    break;
  case OPCODE:
    rx_opcode_ = byte;
    state_ = LEN_H;
    break;
  case LEN_H:
    rx_len_ = byte << 8;
    state_ = LEN_L;
    break;
  case LEN_L:
    rx_len_ |= byte;
    state_ = H_CHECK;
    break;

  case H_CHECK: {
    uint8_t expected = (uint8_t)(~((header_sum_ - 1)));
    if (byte != expected)
      ESP_LOGW(TAG, "Header Checksum Fail: Exp %02X, Got %02X", expected, byte);
    if (byte != expected || rx_len_ > 4096) {  // sanity limit, with room for BLOBs
      rx_damaged_ = {rx_seq_, rx_opcode_, (uint8_t) (rx_len_ >> 8), (uint8_t) rx_len_, byte};
      state_ = SYNC;
    } else if (rx_len_ == 0) {
      state_ = CRC_L;
    } else {
      rx_payload_.reserve(rx_len_);
      state_ = PAYLOAD;
    }
    break;
  }

  case PAYLOAD:
    rx_payload_.push_back(byte);
    if (rx_payload_.size() == rx_len_) {
      state_ = CRC_L;
    }
    break;

  case CRC_L:
    rx_crc_ = byte;
    state_ = CRC_H;
    break;

  case CRC_H: {
    rx_crc_ |= (byte << 8);
    // Validate the CRC over the header and the payload in place: no copy,
    // no allocation per frame.
    const uint8_t header[8] = {0x55, 0x00, 0x01, rx_seq_, rx_opcode_, (uint8_t) ((rx_len_ >> 8) & 0xFF),
                               (uint8_t) (rx_len_ & 0xFF), (uint8_t) (~((header_sum_ - 1)))};
    uint16_t calc = crc16_update(crc16(header, sizeof(header)), rx_payload_.data(), rx_payload_.size());
    if (calc == rx_crc_) {
      // Parse Payload
      // Note: rx_len_ >= 2 to allow Reverse Read Requests (RESPONSE with just SubID, no data)
      if (rx_len_ >= 2) {
        uint16_t attr_id_int = (rx_payload_[0] << 8) | rx_payload_[1];
        AttrId attr_id = (AttrId) attr_id_int;
        // DataType = rx_payload_[2] (if present)
        handle_parsed_frame_(rx_opcode_, attr_id, rx_payload_);
      }
    } else {
      ESP_LOGW(TAG, "CRC Fail: Exp %04X, Got %04X", calc, rx_crc_);
      rx_damaged_ = rx_payload_;
      rx_damaged_.push_back(rx_crc_ & 0xFF);
      rx_damaged_.push_back(byte);
    }
    state_ = SYNC;
    break;
  }

  default:
    state_ = SYNC;
  }
}

void FP2Component::handle_parsed_frame_(uint8_t type, AttrId attr_id,
                                        const std::vector<uint8_t> &payload) {
  OpCode op = (OpCode)type;

  last_radar_frame_millis_ = millis();
  watchdog_resets_ = 0;
  if (presence_unknown_)
    publish_nobody_(false);  // the radar is back, and reports whoever it finds

  if (debug_mode_) {
    ESP_LOGI(TAG, "[DBG] RX frame: op=%d SubID=0x%04X len=%d", type, (uint16_t)attr_id, payload.size());
  }

  switch (op) {
    case OpCode::ACK:
      handle_ack_(attr_id, payload);
      break;
    case OpCode::REPORT:
      // Stock ACKs every report except the heartbeat.
      if (attr_id != AttrId::RADAR_SW_VERSION) {
        send_ack_(attr_id);
      }
      handle_report_(attr_id, payload);
      break;
    case OpCode::READ_REQUEST:
      handle_response_(attr_id, payload);
      break;
    case OpCode::READ_RESPONSE:
      if (attr_id == AttrId::PRESENCE_DETECT) {
        handle_presence_answer_(payload);
        break;
      }
      // Wire opcode 0x04 = radar's response to our opcode-0x01 READ request.
      // Payload: [SubID 2B][dtype 1B][value N bytes].
      // Log the read-back value as a diagnostic so we can verify what the
      // radar actually has in its config for critical bytes like
      // LOCATION_REPORT_ENABLE (0x0112) and SLEEP_REPORT_ENABLE (0x0156).
      if (payload.size() >= 4) {
        uint8_t dtype = payload[2];
        std::string val_str;
        char buf[16];
        for (size_t i = 3; i < payload.size() && i < 11; i++) {
          snprintf(buf, sizeof(buf), "%02X ", payload[i]);
          val_str += buf;
        }
        ESP_LOGI(TAG, "[READBACK] SubID=0x%04X dtype=0x%02X value=[ %s]",
                 (uint16_t) attr_id, dtype, val_str.c_str());
      } else {
        ESP_LOGW(TAG, "[READBACK] SubID=0x%04X short payload (len=%d)",
                 (uint16_t) attr_id, (int) payload.size());
      }
      // Also route known SubIDs through the publish handlers so sensors
      // populate from the READ response. FW3 (Sleep) doesn't emit
      // unsolicited 0x0128 REPORTs — the READ reply is the only source.
      // FW1 build 99 sends the entrances it learned this way, unasked.
      switch (attr_id) {
        case AttrId::WORK_MODE:
          if (payload.size() == 4 && payload[2] == 0x00)
            radar_mode_ = payload[3];
          break;
        case AttrId::TEMPERATURE:
          handle_temperature_report_(payload);
          break;
        case AttrId::ENTRY_EXIT_MAP:
          handle_report_(attr_id, payload);
          break;
        default:
          break;
      }
      if (attr_id == AttrId::WORK_MODE && payload.size() == 4 && payload[2] == 0x00)
        check_work_mode_(payload[3]);
      break;
    default:
      ESP_LOGW(TAG, "Unhandled OpCode: %d", type);
      break;
  }
}

// The answer to the READ of 0x0104 that follows every heartbeat. Normally it
// says what the last report said. When it doesn't, that report was lost on the
// UART: do what FW1's reports for this change would have done (it sends 0x0103
// before each 0x0104).
void FP2Component::handle_presence_answer_(const std::vector<uint8_t> &payload) {
  if (payload.size() != 4 || payload[2] != 0x00 || !presence_checkable_())
    return;
  const bool present = payload[3] != 0;
  if (present == global_presence_active_)
    return;
  ESP_LOGW(TAG, "The radar's report that the room is %s was lost; it says so when asked",
           present ? "occupied" : "empty");
  handle_report_(AttrId::MOTION_DETECT, {0x01, 0x03, 0x00, (uint8_t) (present ? 0 : 1)});
  handle_report_(AttrId::PRESENCE_DETECT, payload);
}

// What a target record says about a zone, by the test FW1 makes for 0x0142.
// Byte 13 names only the first of overlapping zones; the position tells about
// the others. MAYBE where the record can't decide it.
enum class InZone : uint8_t { NO, MAYBE, YES };

static InZone target_in_zone(const uint8_t *rec, const FP2Zone &zone) {
  const uint8_t status = rec[11], first_zone = rec[13];
  if (first_zone == 0 || (status != 0 && status != 0xFF))
    return InZone::NO;  // in no zone, or an animal: the pet filter drops it before the zones are tested
  bool in = first_zone == zone.id, also_in = in;
  if (!in) {
    // x is cut to whole cm, so on a column's edge it may belong to either side.
    const int x = (int16_t) (((uint16_t) rec[1] << 8) | rec[2]);
    const int y = (int16_t) (((uint16_t) rec[3] << 8) | rec[4]);
    auto grid_has = [&](int from_left) {
      const int col = from_left / 50, row = y / 50;
      return from_left >= 0 && col < 16 && y >= 0 && row < 20 && ((zone.grid[row * 2 + col / 8] >> (7 - col % 8)) & 1);
    };
    in = grid_has(400 - x);
    also_in = grid_has(399 - x);
  }
  if (!in && !also_in)
    return InZone::NO;
  // 0xFF: no class yet. The filter keeps it if it was a person before.
  return in && also_in && status == 0 ? InZone::YES : InZone::MAYBE;
}

// 0x0142 can't be read back, but the target records show who is in which zone.
// The two may differ for 8 frames (1.2 s) after a short visit; longer means
// that a report was lost.
void FP2Component::check_zone_presence_(FP2Zone *zone, const std::vector<uint8_t> &targets) {
  InZone seen = InZone::NO;
  for (size_t off = 6; off + 14 <= targets.size(); off += 14)
    seen = std::max(seen, target_in_zone(&targets[off], *zone));
  const bool occupied = seen == InZone::YES;
  if (!presence_checkable_() || seen == InZone::MAYBE || occupied == zone->presence) {
    zone->contradicted = false;
    return;
  }
  if (!zone->contradicted) {
    zone->contradicted = true;
    zone->contradicted_since = millis();
  } else if (millis() - zone->contradicted_since > ZONE_CONTRADICTION_MS) {
    ESP_LOGW(TAG, "Zone %u: a presence report was lost; the target records say it is %s", zone->id,
             occupied ? "occupied" : "empty");
    zone->publish_presence(occupied);
    zone->publish_motion(occupied);
  }
}

// For each 0x0117 frame: deletes a track that has nobody in it any more
// (ghost_timeout, still_timeout, interference_timeout). Only in Zone Detection,
// and only when the radar itself says it runs that: the fall firmware would
// delete everybody, also somebody who lies on the floor.
void FP2Component::delete_ghosts_(const std::vector<uint8_t> &payload) {
  const bool zone_detection = radar_mode_ == 3 || radar_mode_ == 5;  // 5 runs FW1 too
  if (!ghosts_.enabled() || active_scene_mode_ != 3 || (radar_mode_ != 0 && !zone_detection))
    return;
  GhostTracks::Target targets[GhostTracks::MAX_SLOTS];
  size_t count = 0;
  for (size_t off = 6; count < payload[5] && count < GhostTracks::MAX_SLOTS && off + 14 <= payload.size(); off += 14) {
    auto word = [&payload, off](size_t i) {
      return static_cast<int16_t>((static_cast<uint16_t>(payload[off + i]) << 8) | payload[off + i + 1]);
    };
    const bool bed = ghosts_.interference_timeout().ms != 0 &&
                     std::any_of(zones_.begin(), zones_.end(), [&payload, off](const FP2Zone *zone) {
                       return zone->type == ZONE_TYPE_BED && target_in_zone(&payload[off], *zone) != InZone::NO;
                     });
    targets[count++] = {payload[off], word(1), word(3), word(7), bed};
  }
  const int ghost = ghosts_.report(targets, count, exit_grid_.data(), interference_grid_.data(), millis());
  for (const std::string &note : ghosts_.notes)
    ESP_LOGI(TAG, "%s", note.c_str());
  if (ghost < 0)
    return;
  if (!zone_detection) {
    enqueue_read_(AttrId::WORK_MODE);  // its answer at the end of init was lost
  } else if (delete_track_(ghost)) {
    ESP_LOGI(TAG, "%s. Deleting it", ghosts_.describe(ghost).c_str());
    ghosts_.deleting(ghost);
  }
}

void FP2Component::handle_ack_(AttrId attr_id, const std::vector<uint8_t> &payload) {
  // ACK payload: [SubID][0x00][status]. Non-zero status has not been decoded
  // yet; log it so rejected WRITEs are visible.
  if (payload.size() >= 4 && payload[3] != 0x00) {
    ESP_LOGW(TAG, "ACK 0x%04X carries non-zero status 0x%02X", (uint16_t) attr_id, payload[3]);
  }
  if (waiting_for_ack_attr_id_ == attr_id) {
    diag_acks++;
    if (debug_mode_) {
      ESP_LOGD(TAG, "ACK OK: 0x%04X (queue=%d)", (uint16_t) attr_id, (int)command_queue_.size());
    }
    waiting_for_ack_attr_id_ = AttrId::INVALID;
    if (awaiting_mode_restart_ && (uint16_t) attr_id == 0x0116 && radar_mode_ == active_scene_mode_) {
      // It runs this mode already (the same option again, or the other Fall
      // mode), so it doesn't restart, and it reports only changes: send it
      // the settings again and leave every state alone.
      ESP_LOGI(TAG, "The radar already runs work mode %u: no restart", radar_mode_);
      awaiting_mode_restart_ = false;
    }
    if (awaiting_mode_restart_ && (uint16_t) attr_id == 0x0116) {
      // The radar accepted WORK_MODE and is restarting into the new image:
      // the next heartbeat starts a fresh boot.
      awaiting_mode_restart_ = false;
      last_heartbeat_millis_ = 0;
      heartbeats_this_boot_ = 0;  // heartbeats from the old firmware don't count
      forget_radar_reports_();
      boot_states_published_ = false;
      init_done_ = false;
    }
    // The in-flight WRITE is always the queue front: ACKs and read responses
    // are written immediately and never enter the queue.
    if (!command_queue_.empty() && command_queue_.front().type == OpCode::WRITE &&
        command_queue_.front().attr_id == attr_id) {
      // Matching is by SubID only. Whether the radar echoes our sequence
      // number in its ACKs isn't confirmed yet; log mismatches to find out
      // before relying on it.
      if (debug_mode_ && rx_seq_ != command_queue_.front().seq) {
        ESP_LOGD(TAG, "ACK 0x%04X seq %u, WRITE was sent with seq %u", (uint16_t) attr_id, rx_seq_,
                 command_queue_.front().seq);
      }
      const bool routed = command_queue_.front().text_route;
      pop_command_();
      calibration_acked_(attr_id);
      if (routed)
        text_route_acked_(payload.size() < 4 || payload[3] == 0x00);
    } else {
      ESP_LOGW(TAG, "ACK 0x%04X matched but queue front is not that WRITE", (uint16_t) attr_id);
    }
  } else {
    ESP_LOGW(TAG, "Unexpected ACK 0x%04X (Waiting for 0x%04X)", (uint16_t) attr_id,
             (uint16_t) waiting_for_ack_attr_id_);
  }
}

// The radar has just started: only its boot code sends 0x0116 as a report, once,
// right after the boot heartbeat (FW1 0x3a54, FW2 0x124e, FW3 0x3e42). It knows
// nobody now, and 0x0112 is off until init runs.
void FP2Component::radar_started_(uint8_t work_mode) {
  if (awaiting_mode_restart_ && waiting_for_ack_attr_id_ == AttrId::WORK_MODE && work_mode == active_scene_mode_) {
    ESP_LOGW(TAG, "The radar took work mode %u, but its ACK was lost", work_mode);
    radar_mode_ = 0;  // it did restart, whatever it ran before
    handle_ack_(AttrId::WORK_MODE, {0x01, 0x16, 0x00, 0x00});
  } else if (init_done_) {
    ESP_LOGW(TAG, "The radar restarted by itself (work mode %u): sending its settings again", work_mode);
    reset_protocol_state_();
  } else {
    ESP_LOGI(TAG, "Radar started in work mode %u", work_mode);
  }
  radar_mode_ = work_mode;
  heartbeats_this_boot_ = 1;  // the boot heartbeat; init follows the next one
  forget_radar_reports_();  // also when it restarted during a mode change, before it got the new mode
  boot_states_published_ = false;
}

void FP2Component::handle_report_(AttrId attr_id, const std::vector<uint8_t> &payload) {
  // ACKs are sent by handle_parsed_frame_ for genuine REPORT frames only.
  // There used to be a sleep-mode exception here, based on reading
  // FUN_00025dfc as a "scene mode mapper"; it is actually TI mmWaveLink's
  // message-class mapper, so the suppression had no basis. Stock ACKs reports
  // in every mode.

  // Process specific report types
  switch (attr_id) {
    case AttrId::RADAR_SW_VERSION:  // Heartbeat
      // After a restart the radar sends one heartbeat from its boot code,
      // about 0.3 s after reset, before its init task has finished (FW1
      // 0x3a4e). From then on heartbeats come only from its per-frame
      // function (every 8 frames in FW1, 10 in FW2, 15 in FW3), so the second
      // one means the frame loop runs and init can go out. Before then the
      // radar hasn't finished starting up; it also pauses reading for
      // 100-200 ms after its boot reads (docs/protocol.md, Startup).
      if (heartbeats_this_boot_ < 255) {
        heartbeats_this_boot_++;
      }
      if (heartbeats_this_boot_ == 1) {
        ESP_LOGI(TAG, "First heartbeat at uptime=%u ms: radar booting", (unsigned) millis());
      } else if (heartbeats_this_boot_ == 2) {
        ESP_LOGI(TAG, "Radar frame loop running at uptime=%u ms", (unsigned) millis());
      }
      // The per-frame heartbeat's interval gives the radar's frame period.
      if (heartbeats_this_boot_ > 2 && last_heartbeat_millis_ != 0) {
        const uint32_t dt = millis() - last_heartbeat_millis_;
        if (dt > 100 && dt < 10000) {
          heartbeat_interval_ms_ = heartbeat_interval_ms_ == 0 ? dt : (heartbeat_interval_ms_ * 3 + dt) / 4;
        }
      }
      last_heartbeat_millis_ = millis();
      if (heartbeats_this_boot_ > 1) {
        calibration_heartbeat_();
      }
      if (presence_checkable_() && command_queue_.empty()) {
        enqueue_read_(AttrId::PRESENCE_DETECT);
      }

      // Stock's heartbeat_config_sync (0x400decd4) sends WRITE 0x0203 only
      // once, on the first heartbeat after a "timeout reset" (three failed
      // cloud writes, FUN_400e5f78 -> FUN_400e5ebc). 0x0203 sets the sleep
      // stage, so the per-heartbeat counter this used to send overwrote FW3's
      // sleep-stage field every heartbeat. Nothing is sent here now.

      if (payload.size() >= 4) {
        if (payload[2] == 0x00) {
          // Version byte is a build number (e.g. 99 = latest known fw)
          radar_build_ = payload[3];
          auto ver_str = std::to_string(payload[3]);
          if (radar_hw_version_ > 0) {
            ver_str += " (HW:" + std::to_string(radar_hw_version_) + ")";
          }
          if (radar_software_sensor_ != nullptr) {
              if (radar_software_sensor_->state != ver_str) {
                  radar_software_sensor_->publish_state(ver_str);
              }
          }
#ifdef USE_FP2_RADAR_UPDATE
          on_radar_version_(payload[3]);
#endif
        }
      }
      break;

    case AttrId::HW_VERSION:
        // 0x0101 — Hardware version byte from radar. Store it; will be
        // appended to the SW version string on the next heartbeat.
        if (payload.size() >= 4 && payload[2] == 0x00) {
            radar_hw_version_ = payload[3];
            ESP_LOGI(TAG, "Radar hardware version: %u", radar_hw_version_);
        }
        break;

    case AttrId::DEBUG_LOG:
        // 0x0201 — Debug log string from radar MCU
        if ((debug_mode_ || debug_log_sensor_ != nullptr || debug_wants_(DEBUG_CH_EVENTS)) &&
            payload.size() >= 5 && payload[2] == 0x05) {
            // STRING type: [SubID 2B] [Type 0x05] [Len_HI] [Len_LO] [chars...]
            uint16_t str_len = (payload[3] << 8) | payload[4];
            if (payload.size() >= 5 + str_len) {
                std::string msg(payload.begin() + 5, payload.begin() + 5 + str_len);
                while (!msg.empty() && msg.back() == '\0') {
                    msg.pop_back();
                }
                if (debug_mode_) {
                    ESP_LOGW(TAG, "[RADAR] %s", msg.c_str());
                }
                if (debug_log_sensor_ != nullptr) {
                    if (msg.size() > 255) {
                        debug_log_sensor_->publish_state(msg.substr(0, 255));
                    } else {
                        debug_log_sensor_->publish_state(msg);
                    }
                }
                if (debug_wants_(DEBUG_CH_EVENTS)) {
                    debug_emit_debug_(msg);
                }
            }
        }
        break;

    case AttrId::WORK_MODE:
        if (payload.size() == 4 && payload[2] == 0x00) {
            radar_started_(payload[3]);
        }
        break;

    case AttrId::DETECT_ZONE_MOTION:
        // Payload: UINT16 [zone_id, state]
        // Stock firmware stores raw value; we map to binary
        if (payload.size() == 5 && payload[2] == 0x01) {
            uint8_t zone_id = payload[3];
            uint8_t state = payload[4];
            if (zone_id == 0) break;  // Zone 0 is invalid (stock rejects it)
            ESP_LOGD(TAG, "Zone Motion Report: Zone %u = %u", zone_id, state);

            // FW1 (FUN_0000f2c0) sends these codes from a .data table at
            // 0x08028b28, decoded from the TI LZSS init image; the same on
            // builds 99 and 100 (docs/protocol.md). FW2 FUN_00009048 is the
            // same code. Entering sends 0x01, zone presence 1, then 0x04;
            // the last person leaving sends 0x02, zone presence 0, then
            // 0x08. 0x10 / 0x20 (approach / move away) fire for targets in a
            // margin around the zone, outside it, so they change nothing;
            // the component turns them off with 0x0153 = 0.
            if (debug_wants_(DEBUG_CH_EVENTS)) {
                char buf[96];
                int n = snprintf(buf, sizeof(buf),
                                 "{\"t\":%" PRIu32 ",\"type\":\"zone_motion\",\"zone\":%u,\"code\":%u}\n",
                                 millis(), (unsigned) zone_id, (unsigned) state);
                if (n > 0) debug_emit_(DEBUG_CH_EVENTS, buf, std::min<size_t>(n, sizeof(buf) - 1));
            }
            bool known = true, active = false;
            switch (state) {
              case 0x01:  // someone entered
              case 0x04:  // zone occupied
                active = true;
                break;
              case 0x02:  // last person leaving
              case 0x08:  // zone empty
                break;
              case 0x10:  // a target came near the zone (approach margin)
              case 0x20:  // a target moved away from the zone
                known = false;
                for (auto &z : zones_) {
                  if (z->id == zone_id) {
                    z->publish_approach(state == 0x10);
                    break;
                  }
                }
                ESP_LOGD(TAG, "Zone %u: approach/away event 0x%02X", zone_id, state);
                break;
              default:
                known = false;
                ESP_LOGW(TAG, "Zone %u: unknown zone motion code 0x%02X, ignored", zone_id, state);
                break;
            }
            for (auto &z : zones_) {
              if (known && z->id == zone_id) {
                z->publish_motion(active);
                // Infer presence from motion — 0x0142 may not fire on boot
                if (active) {
                    z->publish_presence(true);
                }
                break;
              }
            }
        }
        break;

    case AttrId::MOTION_DETECT:
        // FW1 (FUN_0001c18c) emits 0 = targets appeared, 1 = all gone,
        // 6 = a target came within the closing distance, 7 = it is 1 m beyond again.
        // Stock radar_motion_detect (0x400e1ff4) treats {0,2,4,6,7} as
        // active. The old even/odd rule turned motion OFF on 7 (receding).
        if (payload.size() == 4 && payload[2]  == 0x00) {
            uint8_t state = payload[3];
            bool active = state == 0 || state == 2 || state == 4 || state == 6 || state == 7;
            reported_.motion = active;
            reported_.motion_code = state;
            if (global_motion_sensor_ != nullptr) {
                global_motion_sensor_->publish_state(active);
            }
            if (proximity_event_sensor_ != nullptr || debug_wants_(DEBUG_CH_EVENTS)) {
                std::string ev = proximity_event_name(state);
                if (proximity_event_sensor_ != nullptr &&
                    (!proximity_event_sensor_->has_state() || proximity_event_sensor_->state != ev)) {
                    proximity_event_sensor_->publish_state(ev);
                }
                if (debug_wants_(DEBUG_CH_EVENTS)) {
                    char buf[96];
                    int n = snprintf(buf, sizeof(buf),
                                     "{\"t\":%" PRIu32 ",\"type\":\"motion\",\"code\":%u,\"event\":\"%s\"}\n",
                                     millis(), (unsigned) state, ev.c_str());
                    if (n > 0) debug_emit_(DEBUG_CH_EVENTS, buf, std::min<size_t>(n, sizeof(buf) - 1));
                }
            }
            ESP_LOGD(TAG, "Global motion report: state=%u active=%s", state, active ? "yes" : "no");
        }
        break;

    case AttrId::PRESENCE_DETECT:
        if (payload.size() == 4 && payload[2]  == 0x00) {
            uint8_t state = payload[3];
            bool present = (state != 0);

            if (debug_wants_(DEBUG_CH_EVENTS)) {
                char buf[96];
                int n = snprintf(buf, sizeof(buf),
                                 "{\"t\":%" PRIu32 ",\"type\":\"presence\",\"state\":%u,\"present\":%s}\n",
                                 millis(), (unsigned) state, present ? "true" : "false");
                if (n > 0) debug_emit_(DEBUG_CH_EVENTS, buf, std::min<size_t>(n, sizeof(buf) - 1));
            }

            // Sleep-mode guard: FW3 emits 0x0104=0 for a stationary sleeper
            // even while GTrack has an active track and 0x0159 vitals are
            // still streaming. If we've seen a valid HR within the last
            // ~30 s, treat a 0x0104=0 as stale and skip both the publish
            // and the clear cascade — otherwise the cascade would wipe
            // sleep_presence + HR + BR + HR-deviation every few seconds.
            // Non-sleep modes and 0x0104!=0 events are unchanged.
            if (sleep_mode_active_ && !present && last_vitals_millis_ != 0 &&
                (millis() - last_vitals_millis_) < 30000U) {
                ESP_LOGD(TAG, "0x0104=0 suppressed in sleep mode "
                              "(last vitals %ums ago)",
                         (unsigned)(millis() - last_vitals_millis_));
                break;
            }

            publish_radar_state_(present ? "Presence" : "Ready");
            // Stock firmware: 0 = empty, non-zero = occupied
            // (NOT the same as motion which uses even/odd)
            global_presence_active_ = present;
            if (global_presence_sensor_ != nullptr) {
                global_presence_sensor_->publish_state(present);
            }
            ESP_LOGD(TAG, "Global presence report: state=%u present=%s",
                     state, present ? "yes" : "no");
            // Stock firmware: when presence goes OFF, clear all zone states
            if (!present) {
                for (auto &z : zones_) {
                    z->publish_presence(false);
                    z->publish_motion(false);
                    z->publish_approach(false);
                    if (z->zone_people_count_sensor != nullptr) {
                        z->zone_people_count_sensor->publish_state(0);
                    }
                    if (z->posture_sensor != nullptr) {
                        z->posture_sensor->publish_state("none");
                    }
                }
                reported_.people = 0;
#ifdef USE_FP2_FINE_ZONES
                clear_fine_zones_();
#endif
                if (people_count_sensor_ != nullptr) {
                    people_count_sensor_->publish_state(0);
                }
                if (max_target_speed_sensor_ != nullptr) {
                    max_target_speed_sensor_->publish_state(0.0f);
                }
                if (max_target_snr_sensor_ != nullptr) {
                    max_target_snr_sensor_->publish_state(0.0f);
                }
                if (primary_posture_sensor_ != nullptr) {
                    primary_posture_sensor_->publish_state("none");
                }
                if (proximity_event_sensor_ != nullptr) {
                    proximity_event_sensor_->publish_state("none");
                }
                // FW1 sends no 0x0117 frame once the count is 0, so the last
                // target list would stay on the map: clear it here.
                track_zone_.fill(0);
                if (location_reporting_active_ && target_tracking_sensor_ != nullptr) {
                    target_tracking_sensor_->publish_state(EMPTY_TARGET_FRAME);
                }
                // A fall alarm is NOT cleared here: someone lying still after
                // a fall can drop out of presence. Stock only clears it on a
                // 0x0121 report.
                // Clear sleep-related sensors
                if (sleep_state_sensor_ != nullptr) {
                    sleep_state_sensor_->publish_state("none");
                }
                if (sleep_presence_sensor_ != nullptr) {
                    sleep_presence_sensor_->publish_state(false);
                }
                if (heart_rate_sensor_ != nullptr) {
                    heart_rate_sensor_->publish_state(NAN);
                }
                if (respiration_rate_sensor_ != nullptr) {
                    respiration_rate_sensor_->publish_state(NAN);
                }
                if (heart_rate_dev_sensor_ != nullptr) {
                    heart_rate_dev_sensor_->publish_state(NAN);
                }
                hr_window_.clear();
            }
        }
        break;

    case AttrId::ONTIME_PEOPLE_NUMBER:
        if (payload.size() == 7 && payload[2]  == 0x02) {
            uint32_t count = ((uint32_t) payload[3]) << 24
                | ((uint32_t) payload[4]) << 16
                | ((uint32_t) payload[5]) << 8
                | ((uint32_t) payload[6]);
            // The most people seen in the last ~60 s (FW1 keeps a 400-frame
            // window peak), sent on change. Not a live count: 0x0164 is.
            ESP_LOGD(TAG, "People peak over the last minute (0x0165): %u", (unsigned) count);
            reported_.peak_people = count;
            if (peak_people_count_sensor_ != nullptr) {
                peak_people_count_sensor_->publish_state((float) count);
            }
        }
        break;

    case AttrId::REALTIME_PEOPLE:
        if (payload.size() >= 7 && payload[2] == 0x02) {
            uint32_t count = ((uint32_t) payload[3]) << 24
                | ((uint32_t) payload[4]) << 16
                | ((uint32_t) payload[5]) << 8
                | ((uint32_t) payload[6]);
            ESP_LOGD(TAG, "Received realtime people report: %u", (unsigned) count);
            reported_.people = count;
            // Live total (FW1 FUN_000253c0, sent on change at most every 8
            // frames while 0x0112 is on). See check_people_count_().
            if (people_count_sensor_ != nullptr) {
                people_count_sensor_->publish_state((float) count);
            }
            if (debug_wants_(DEBUG_CH_EVENTS)) {
                char buf[80];
                int n = snprintf(buf, sizeof(buf),
                                 "{\"t\":%" PRIu32 ",\"type\":\"people\",\"count\":%" PRIu32 "}\n",
                                 millis(), count);
                if (n > 0) debug_emit_(DEBUG_CH_EVENTS, buf, std::min<size_t>(n, sizeof(buf) - 1));
            }
        }
        break;

    case AttrId::REALTIME_COUNT:
        if (payload.size() >= 7 && payload[2] == 0x02) {
            uint32_t count = ((uint32_t) payload[3]) << 24
                | ((uint32_t) payload[4]) << 16
                | ((uint32_t) payload[5]) << 8
                | ((uint32_t) payload[6]);
            ESP_LOGD(TAG, "Received realtime count report: %" PRIu32 "", count);
            reported_.new_tracks = count;
            if (new_tracks_count_sensor_ != nullptr) {
                new_tracks_count_sensor_->publish_state((float) count);
            }
        }
        break;

    case AttrId::ZONE_PEOPLE_NUMBER:
        // Per-zone peak over the last ~60 s (FW1 FUN_0001f408 sends it on
        // change), not a live count: it stays up for a minute after a zone
        // empties. Zone counts come from the 0x0117 zone bytes instead, and
        // zone presence only from 0x0142.
        if (payload.size() >= 5 && payload[2] == 0x01) {
            ESP_LOGD(TAG, "Zone %u people peak over the last minute (0x0175): %u", payload[3], payload[4]);
        }
        break;

    case AttrId::FALL_DETECTION_RESULT:
        // 0x0121 — fall detection event from FW2's fall ML state machine.
        // Emitted as op=5 UINT8. Stock stores the raw u8 with no bit-level
        // interpretation; we treat it as a boolean (0=clear, non-zero=fall).
        // Confirmed via Ghidra of FW2 MSS (fp2_radar_mss_fw2.bin) at radar
        // offset 0x0001db92 loading `[r0+0x50c]`, and the stock ESP routing
        // table at RAM 0x3ffb13a0 → handler 0x400e5388. Only fires in
        // work_mode=8 on a ballistic upright→horizontal motion pattern —
        // lying down calmly will NOT trigger it.
        if (payload.size() >= 4 && payload[2] == 0x00) {
            uint8_t state = payload[3];
            ESP_LOGI(TAG, "Fall detection (0x0121): %u", state);
            if (fall_detection_sensor_ != nullptr) {
                fall_detection_sensor_->publish_state(state != 0);
            }
        }
        break;

    // 0x0122 is LEFT_RIGHT_REVERSE, not a fall state. A handler here used to
    // publish "fall detected" for any non-zero 0x0122 report (e.g. the mirror
    // setting 2). Not handled.

    case AttrId::PEOPLE_COUNTING:
        // 0x0155 — BLOB2, 7 bytes per report. People counting + dwell time.
        // Format: [ZoneID:1] [Entries:2 BE] [DwellTime:4 BE]. Zone 0 is the
        // whole room, sent first; each zone follows only when its counters
        // are non-zero. DwellTime = round(0.15 * person-frames), i.e. seconds
        // (NOT a fall indicator).
        // This SubID is sent from the radar's people counting function, which
        // also handles the "fall area" debug output — but the ontime/dwell field
        // is NOT fall detection. Fall events use SubID 0x0121 (see
        // AttrId::FALL_DETECTION_RESULT above). A prior comment in this file
        // claimed "SubID 0x0306" was the fall channel — that was fiction; no
        // MSS firmware emits 0x0306.
        if (payload.size() >= 12 && payload[2] == 0x06) {
            uint16_t blob_len = (payload[3] << 8) | payload[4];
            if (blob_len >= 7 && payload.size() >= 5 + blob_len) {
                uint8_t zone_id = payload[5];
                uint16_t people_count = (payload[6] << 8) | payload[7];
                uint32_t dwell_time = ((uint32_t)payload[8] << 24) |
                                      ((uint32_t)payload[9] << 16) |
                                      ((uint32_t)payload[10] << 8) |
                                      ((uint32_t)payload[11]);

                // Not an occupancy count: FW1 FUN_0001670c adds 1 each time a
                // track enters the zone, and FUN_000156cc reports and zeroes
                // the counters about every 30 min.
                if (zone_id == 0) {
                    ESP_LOGD(TAG, "Whole room: %u entries, %u s dwell since the last report (0x0155)",
                             people_count, (unsigned) dwell_time);
                } else {
                    ESP_LOGD(TAG, "Zone %u: %u entries, %u s dwell since the last report (0x0155)",
                             zone_id, people_count, (unsigned) dwell_time);
                }
                // The global sensors are the whole room: zone 0 only. Each
                // zone's own report follows it in the same burst.
                if (zone_id == 0 && people_entries_sensor_ != nullptr) {
                    people_entries_sensor_->publish_state((float) people_count);
                }
                if (zone_id == 0 && dwell_time_sensor_ != nullptr) {
                    dwell_time_sensor_->publish_state((float) dwell_time);
                }
            }
        }
        break;

    case AttrId::FALL_OVERTIME_DETECTION:
    case AttrId::FALL_OVERTIME_REPORT:
        // 0x0135 / 0x0136 — NOT fall overtime. Stock's SubID registration
        // table (0x3ffb1158) gives 0x0135 the handler at 0x400df760 and
        // 0x0136 a null entry (0x400e11ac is 0x0134's handler). Neither is a
        // fall event: FW2 reports falls only through 0x0121, and there is no
        // "fall overtime" stream on the wire. The enum names are historical.
        //
        // Kept as a no-op to avoid accidental publish. The
        // fall_overtime_sensor_ entity is deprecated and will never
        // populate under the current protocol understanding.
        ESP_LOGD(TAG, "Ignoring 0x%04X — not a fall-overtime event (deprecated SubID)",
                 (uint16_t)attr_id);
        break;

    case AttrId::SLEEP_STATE:
        // Sleep state: UINT8 (publishes on change in stock firmware)
        // Values observed: 0=awake, 1=light sleep, 2=deep sleep (TBD)
        if (payload.size() >= 4 && payload[2] == 0x00) {
            uint8_t state = payload[3];
            const char *state_str;
            switch (state) {
                case 0: state_str = "awake"; break;
                case 1: state_str = "light"; break;
                case 2: state_str = "deep"; break;
                default: state_str = "unknown"; break;
            }
            ESP_LOGI(TAG, "Sleep state: %u (%s)", state, state_str);
            if (sleep_state_sensor_ != nullptr) {
                sleep_state_sensor_->publish_state(state_str);
            }
        }
        break;

    case AttrId::SLEEP_PRESENCE:
        // Sleep zone presence: UINT8
        if (payload.size() >= 4 && payload[2] == 0x00) {
            uint8_t state = payload[3];
            ESP_LOGI(TAG, "Sleep presence: %u", state);
            if (sleep_presence_sensor_ != nullptr) {
                sleep_presence_sensor_->publish_state(state != 0);
            }
            // Sleep presence ON → force global presence ON + stamp the
            // vitals watermark so 0x0104=0 is suppressed even before FFT
            // fills. One-way only: never flip global OFF from here.
            if (state != 0) {
                last_vitals_millis_ = millis();
                if (global_presence_sensor_ != nullptr && !global_presence_active_) {
                    global_presence_active_ = true;
                    global_presence_sensor_->publish_state(true);
                }
            }
        }
        break;

    case AttrId::SLEEP_IN_OUT:
        // Sleep zone entry/exit: UINT8
        if (payload.size() >= 4 && payload[2] == 0x00) {
            uint8_t state = payload[3];
            ESP_LOGI(TAG, "Sleep in/out: %u (%s)", state, state != 0 ? "in" : "out");
            // Update sleep presence from in/out events too
            if (sleep_presence_sensor_ != nullptr) {
                sleep_presence_sensor_->publish_state(state != 0);
            }
            // Same global-presence assertion + watermark as SLEEP_PRESENCE.
            if (state != 0) {
                last_vitals_millis_ = millis();
                if (global_presence_sensor_ != nullptr && !global_presence_active_) {
                    global_presence_active_ = true;
                    global_presence_sensor_->publish_state(true);
                }
            }
        }
        break;

    case AttrId::SLEEP_DATA:
        // Sleep vitals: BLOB2 of 12 bytes emitted by FW3 vitalsigns firmware.
        // Decompiled from fp2_radar_vitalsigns.bin vitals_hr_br_emitter @
        // 0x00006c84 (emits via FUN_0001c71c(5, 0x0159, 6, ...) at 0x0000701a).
        // Source struct at ctx+0x85..0x90; field layout:
        //   blob[0]  tid (GTrack track id)
        //   blob[1]  reserved (0)
        //   blob[2]  reserved (0)
        //   blob[3]  HR_bpm   (u8 direct, no scaling)
        //   blob[4]  reserved (0)
        //   blob[5]  HR_confidence (0..100; = 100 when event==0)
        //   blob[6]  BR_bpm   (u8 direct, no scaling)
        //   blob[7]  reserved (0)
        //   blob[8]  BR_confidence (0..100; = 100 when event==0)
        //   blob[9]  sleep_state_flag (from DAT_000023f0[idx])
        //   blob[10] sleep_stage      (from DAT_000023f4)
        //   blob[11] event / param_8
        // 0x0159 is the PRIMARY vitals channel in FW3 — ungated, fires whenever
        // a track is allocated. SubID 0x0117 is a secondary 100x-scaled channel
        // for the Xiaomi app, requires LOCATION_REPORT_ENABLE=1 + target_count>0
        // + a counter>15; it rarely fires for a stationary sleeper.
        if (payload.size() >= 5 && payload[2] == 0x06) {
            uint16_t blob_len = (payload[3] << 8) | payload[4];
            if (blob_len >= 12 && payload.size() >= 17) {
                const uint8_t *b = &payload[5];
                uint8_t tid    = b[0];
                uint8_t hr_bpm = b[3];
                uint8_t hr_cnf = b[5];
                uint8_t br_bpm = b[6];
                uint8_t br_cnf = b[8];
                uint8_t sstate = b[9];
                uint8_t sstage = b[10];
                uint8_t evt    = b[11];
                ESP_LOGI(TAG,
                         "Vitals 0x0159: tid=%u HR=%u bpm (conf=%u) BR=%u br/min (conf=%u) "
                         "state=%u stage=%u evt=%u",
                         tid, hr_bpm, hr_cnf, br_bpm, br_cnf, sstate, sstage, evt);
                if (debug_wants_(DEBUG_CH_EVENTS)) {
                    char buf[192];
                    int n = snprintf(buf, sizeof(buf),
                                     "{\"t\":%" PRIu32 ",\"type\":\"vitals\",\"tid\":%u,"
                                     "\"hr\":%u,\"hr_conf\":%u,\"br\":%u,\"br_conf\":%u,"
                                     "\"state\":%u,\"stage\":%u,\"evt\":%u}\n",
                                     millis(), (unsigned) tid, (unsigned) hr_bpm, (unsigned) hr_cnf,
                                     (unsigned) br_bpm, (unsigned) br_cnf, (unsigned) sstate,
                                     (unsigned) sstage, (unsigned) evt);
                    if (n > 0) debug_emit_(DEBUG_CH_EVENTS, buf, std::min<size_t>(n, sizeof(buf) - 1));
                }
                if (heart_rate_sensor_ != nullptr) {
                    heart_rate_sensor_->publish_state(hr_bpm > 0 ? (float) hr_bpm : NAN);
                }
                if (respiration_rate_sensor_ != nullptr) {
                    respiration_rate_sensor_->publish_state(br_bpm > 0 ? (float) br_bpm : NAN);
                }
                // Any 0x0159 frame implies a GTrack-allocated track in the
                // bed → stamp the watermark so the 0x0104=0 clear cascade
                // is suppressed. This covers the first ~30 s after FW3
                // boot too, when HR is still 0 because the vital-signs
                // FFT windows haven't filled. Also assert global presence
                // (one-way only; clearing stays with the gated 0x0104
                // cascade after the watermark expires).
                last_vitals_millis_ = millis();
                if (global_presence_sensor_ != nullptr && !global_presence_active_) {
                    global_presence_active_ = true;
                    global_presence_sensor_->publish_state(true);
                }

                // Heart rate deviation: rolling population std dev over the
                // last HR_WINDOW_SIZE_ valid HR readings. The radar itself
                // does not emit a deviation value (0x0117's heartDev slot is
                // always zero; 0x0159 has no deviation field), so we derive
                // one here — a reasonable HRV proxy at ~6s sample rate.
                if (hr_bpm > 0) {
                    hr_window_.push_back(hr_bpm);
                    if (hr_window_.size() > HR_WINDOW_SIZE_) {
                        hr_window_.pop_front();
                    }
                    if (heart_rate_dev_sensor_ != nullptr && hr_window_.size() >= 2) {
                        double sum = 0.0;
                        for (uint8_t v : hr_window_) sum += v;
                        double mean = sum / hr_window_.size();
                        double sq = 0.0;
                        for (uint8_t v : hr_window_) {
                            double d = (double) v - mean;
                            sq += d * d;
                        }
                        float stddev = (float) std::sqrt(sq / hr_window_.size());
                        heart_rate_dev_sensor_->publish_state(stddev);
                    }
                }
            } else {
                ESP_LOGW(TAG, "Sleep blob 0x159 unexpected size %d bytes", blob_len);
            }
        }
        break;

    case AttrId::SLEEP_EVENT:
        // Sleep event: UINT8 (type of sleep event)
        if (payload.size() >= 4 && payload[2] == 0x00) {
            uint8_t ev = payload[3];
            ESP_LOGI(TAG, "Sleep event: type=%u", ev);
            if (sleep_event_sensor_ != nullptr) {
                sleep_event_sensor_->publish_state((float) ev);
            }
        }
        break;

    case AttrId::TARGET_POSTURE:
        // [track ID][posture] as UINT16, keyed by the radar's track slot
        // (FW1 FUN_000229d0 keys on target[0]). FW1 sends it only when a
        // track's posture changes, and never for a track that keeps the
        // starting value, so zone posture comes from byte 12 of every 0x0117
        // frame instead (handle_location_tracking_report_). Logged only.
        if (payload.size() >= 5 && payload[2] == 0x01) {
            uint8_t track_id = payload[3];
            uint8_t pos_raw = payload[4];
            uint8_t zone_id = track_id < track_zone_.size() ? track_zone_[track_id] : 0;
            const char *pname = posture_name(pos_raw);
            ESP_LOGD(TAG, "Target Posture: track %u (zone %u) = %s", track_id, zone_id, pname);
            if (debug_wants_(DEBUG_CH_EVENTS)) {
                char buf[128];
                int n = snprintf(buf, sizeof(buf),
                                 "{\"t\":%" PRIu32 ",\"type\":\"posture\",\"slot\":%u,"
                                 "\"zone\":%u,\"pos\":%u,\"name\":\"%s\"}\n",
                                 millis(), (unsigned) track_id, (unsigned) zone_id,
                                 (unsigned) pos_raw, pname);
                if (n > 0) debug_emit_(DEBUG_CH_EVENTS, buf, std::min<size_t>(n, sizeof(buf) - 1));
            }
        }
        break;

    case AttrId::WALK_DISTANCE_ALL:
        // Walking distance: UINT32 raw value, convert to metres
        // Stock firmware reads as uint32, converts to float via math function
        if (payload.size() >= 7 && payload[2] == 0x02) {
            uint32_t raw = ((uint32_t)payload[3] << 24) | ((uint32_t)payload[4] << 16)
                         | ((uint32_t)payload[5] << 8) | payload[6];
            // Stock firmware divides by constant 100.0 (at Ram400d0ff4).
            // Raw value is in centimetres; convert to metres.
            float distance_m = (float)raw / 100.0f;
            ESP_LOGD(TAG, "Walking distance: raw=%" PRIu32 " (%.2f m)", raw, distance_m);
            if (walking_distance_sensor_ != nullptr) {
                walking_distance_sensor_->publish_state(distance_m);
            }
        }
        break;

    case AttrId::ZONE_PRESENCE:  // Zone Presence
        // Payload: [SubID 2B] [Type 0x01(UINT16)] [ZoneID] [State]
        if (payload.size() >= 5 && payload[2] == 0x01) {
            uint8_t zone_id = payload[3];
            uint8_t state = payload[4];
            if (zone_id == 0) break;  // Zone 0 is invalid (stock rejects it)
            ESP_LOGI(TAG, "Zone Presence Report: Zone %d = %s (raw=%u)", zone_id, state ? "ON" : "OFF", state);
            if (debug_wants_(DEBUG_CH_EVENTS)) {
                char buf[96];
                int n = snprintf(buf, sizeof(buf),
                                 "{\"t\":%" PRIu32 ",\"type\":\"zone_presence\",\"zone\":%u,\"present\":%s}\n",
                                 millis(), (unsigned) zone_id, state ? "true" : "false");
                if (n > 0) debug_emit_(DEBUG_CH_EVENTS, buf, std::min<size_t>(n, sizeof(buf) - 1));
            }

            for (auto &z : zones_) {
                if (z->id == zone_id) {
                    z->publish_presence(state != 0);
                    break;
                }
            }
        }
        break;

    case AttrId::LOCATION_TRACKING_DATA:  // Location Tracking Data
      handle_location_tracking_report_(payload);
      break;

    case AttrId::TEMPERATURE:
      // No init trigger here: only FW1 reports 0x0128 early (frame 8). FW2
      // reports it every 300 frames and FW3 only answers READs of it.
      handle_temperature_report_(payload);
      break;

    case AttrId::EDGE_AUTO_SET:
        // Auto-calibration result: edge boundary grid (BLOB2, 40 bytes)
        if (payload.size() >= 5 && payload[2] == 0x06) {
            uint16_t blob_len = (payload[3] << 8) | payload[4];
            if (blob_len == 40 && payload.size() >= 45) {
                ESP_LOGI(TAG, "Received auto-calibrated edge grid (%d bytes)", blob_len);
                // A grid with every cell set would exclude the whole room, so
                // it is never applied (see edge_result_rejected_()).
                if (std::all_of(payload.begin() + 5, payload.begin() + 45, [](uint8_t b) { return b == 0xFF; })) {
                    edge_result_rejected_();
                    break;
                }
                // Nobody was followed: an empty grid would only erase the
                // boundaries (Clear Room Boundaries is for that).
                if (std::all_of(payload.begin() + 5, payload.begin() + 45, [](uint8_t b) { return b == 0; })) {
                    edge_result_empty_();
                    break;
                }
                std::copy(payload.begin() + 5, payload.begin() + 45, edge_grid_.begin());
                has_edge_grid_ = true;
                calibration_result_(CalibKind::EDGE, edge_grid_);
                // Keep it across reboots, apply it, update the card sensor.
                persist_layer_(MapLayer::EDGE);
                global_preferences->sync();
                send_layer_(MapLayer::EDGE);
            }
        }
        break;

    case AttrId::ENTRY_EXIT_MAP:
        // With no user exit grid, FW1 learns entrances by itself
        // (FUN_0000ce58 / FUN_00017a2c) and pushes them as a 0x0109 BLOB2(40).
        // Keep it for the card. Writing it back would mark it user-set on the
        // radar and stop the learning, so it isn't.
        if (payload.size() >= 45 && payload[2] == 0x06 && ((payload[3] << 8) | payload[4]) == 40) {
            std::copy(payload.begin() + 5, payload.begin() + 45, learned_exit_grid_.begin());
            has_learned_exit_grid_ = true;
            ESP_LOGI(TAG, "Radar learned an entrance grid (0x0109)");
        }
        break;

    case AttrId::INTERFERENCE_AUTO_SET:
        // Auto-calibration result: interference grid (BLOB2, 40 bytes)
        if (payload.size() >= 5 && payload[2] == 0x06) {
            uint16_t blob_len = (payload[3] << 8) | payload[4];
            if (blob_len == 40 && payload.size() >= 45) {
                ESP_LOGI(TAG, "Received auto-calibrated interference grid (%d bytes)", blob_len);
                std::copy(payload.begin() + 5, payload.begin() + 45, interference_grid_.begin());
                has_interference_grid_ = true;
                calibration_result_(CalibKind::INTERFERENCE, interference_grid_);
                // Keep it across reboots, apply it, update the card sensor.
                persist_layer_(MapLayer::INTERFERENCE);
                global_preferences->sync();
                send_layer_(MapLayer::INTERFERENCE);
            }
        }
        break;

    default:
      // Unknown report type
      ESP_LOGW(TAG, "Unhandled report 0x%04X", (uint16_t) attr_id);
      break;
  }
}

// FW1 sends the people total (0x0164) once per change, FW2 never. It is the
// number of target records in the same frame, less those the pet filter drops
// (FW1 0x81dc, 0x20a98, 0x834c). So if the records have said something else
// for three seconds, a report was lost, or this is FW2.
void FP2Component::check_people_count_(const std::vector<uint8_t> &targets) {
  static constexpr uint32_t SETTLE_MS = 3000;
  if (people_count_sensor_ == nullptr)
    return;
  uint8_t people = 0;
  bool known = true;
  for (size_t off = 6; off + 14 <= targets.size(); off += 14) {
    const uint8_t status = targets[off + 11];  // pet filter: 1 animal, 0xFF no class yet
    people += status == 0;
    known &= status != 0xFF;
  }
  if (!known || people == people_count_sensor_->get_raw_state()) {
    people_contradicted_ = false;
  } else if (!people_contradicted_) {
    people_contradicted_ = true;
    people_contradicted_since_ = millis();
  } else if (millis() - people_contradicted_since_ > SETTLE_MS) {
    people_contradicted_ = false;
    ESP_LOGD(TAG, "People count from the target records: %u", people);
    people_count_sensor_->publish_state((float) people);
  }
}

#ifdef USE_FP2_TARGET_LISTENER
void FP2Component::tell_targets_(const std::vector<uint8_t> &payload) {
  RadarTarget targets[10];  // the radar follows ten at most
  const size_t count = payload[5];
  if (count > 10 || payload.size() < 6 + count * 14)
    return;
  for (size_t i = 0; i < count; i++) {
    const uint8_t *record = &payload[6 + i * 14];
    auto word = [record](size_t at) { return static_cast<int16_t>(record[at] << 8 | record[at + 1]); };
    targets[i] = {record[0], word(1), word(3), word(7), record[11], record[13]};
  }
  for (auto *listener : listeners_)
    listener->on_targets(targets, count);
}
#endif

void FP2Component::handle_location_tracking_report_(const std::vector<uint8_t> &payload) {
  // Payload: [SubID 2] [Type 0x06(BLOB2)] [Len 2] [data...]
  if (payload.size() < 6 || payload[2] != 0x06) {
    return;
  }
  // SubID 0x0117 has the SAME 14-byte-per-target wire format but DIFFERENT
  // semantics depending on which radar firmware is booted:
  //
  //   FW1 (zone, mode 3) and FW2 (3d_people_counting, mode 8):
  //     blob[0]          target_count
  //     per target, 14 bytes:
  //       [0]            track_id  (u8)
  //       [1..2]         X         (u16 BE, cm)
  //       [3..4]         Y         (u16 BE, cm; clamped >=0 in mode 3)
  //       [5..6]         reserved (0)
  //       [7..8]         velocity  (u16 BE, cm/s)
  //       [9..10]        SNR       (u16 BE)
  //       [11..13]       status flags
  //     Emitter: FUN_0000cdbc in fp2_radar_dsp.bin (FW2) and
  //              FUN_00012f4c in fp2_radar_mss.bin (FW1).
  //
  //   FW3 (vital signs, mode 9) via FUN_00006c84:
  //     blob[0] = 1 (always single-target vitals frame)
  //     per target, 14 bytes:
  //       [0]            track_id  (u8)
  //       [1..2]         HR_bpm * 100  (u16 BE)
  //       [3..4]         BR_bpm * 100  (u16 BE)
  //       [5..13]        zeros
  //     Emitter: FUN_00006c84 @ 0x6c84 in fp2_radar_vitalsigns.bin.
  //     Gated on config+0xb8 == 1 (set by LOCATION_REPORT_ENABLE attr 0x0112).
  //
  // When sleep_mode_active_ we route to the vitals decode; otherwise to the
  // tracking decode.
  // Unthrottled live NDJSON radar stream (zero-cost when no clients connected).
  if (debug_wants_(DEBUG_CH_TARGETS)) {
    debug_emit_targets_(payload);
  }

  if (this->sleep_mode_active_) {
    // 2026-04-22: FW3 canonical vitals channel is SubID 0x0159 (handled in
    // AttrId::SLEEP_DATA) — ungated, fires every ~6s whenever a track is
    // allocated. SubID 0x0117 in mode 9 is a secondary 100x-scaled channel
    // that rarely fires (needs LOCATION_REPORT_ENABLE=1 + target_count>0 +
    // counter>15 + motion flags). To avoid racing the 0x0159 handler and
    // clobbering valid readings with NAN or stale scaled values, the HR/BR
    // sensor publish is disabled here. Keep logging so we can observe if
    // 0x0117 ever does fire.
    if (debug_mode_) {
      char hexbuf[128];
      int n = 0;
      for (size_t i = 0; i < payload.size() && n < 120; i++) {
        n += snprintf(hexbuf + n, sizeof(hexbuf) - n, "%02x ", payload[i]);
      }
      ESP_LOGD(TAG, "0x0117 FW3 frame (size=%zu): %s (diagnostic only; sensors driven by 0x0159)",
               payload.size(), hexbuf);
    }
    if (payload.size() >= 6 + 14) {
      uint8_t vcount = payload[5];
      const int off = 6;
      uint16_t hr_x100 = ((uint16_t) payload[off + 1] << 8) | payload[off + 2];
      uint16_t br_x100 = ((uint16_t) payload[off + 3] << 8) | payload[off + 4];
      ESP_LOGD(TAG, "0x0117 FW3: count=%u tid=%u HR_x100=%u BR_x100=%u (not published)",
               vcount, payload[off], hr_x100, br_x100);
    }
    return;
  }

  delete_tracks_(payload);
  delete_ghosts_(payload);
#ifdef USE_FP2_FINE_ZONES
  if (active_scene_mode_ == 3)
    update_fine_zones_(payload);
#endif

  // Remember which zone the radar placed each track in (byte 13 of each
  // 14-byte target record); 0x0154 log lines use it. The same bytes give the
  // live per-zone people counts (0x0175 is a 60 s peak, 0x0155 a visit
  // count) and, from byte 12, each zone's posture: the first person in the
  // zone with a posture, "none" when nobody in it has one.
  {
    reported_.targets = true;
    track_zone_.fill(0);
    std::array<uint8_t, 31> per_zone{};
    std::array<uint8_t, 31> zone_posture{};  // 0 = no posture seen in the zone
    const bool postures = posture_reports_wanted_();
    uint8_t primary_posture = 0;
    int max_speed_cm_s = 0;
    uint16_t max_snr = 0;
    uint8_t n = payload.size() > 5 ? payload[5] : 0;
    for (int i = 0; i < n; i++) {
      size_t off = 6 + (size_t) i * 14;
      if (off + 14 > payload.size())
        break;
      uint8_t tid = payload[off];
      int16_t spd_raw = static_cast<int16_t>((static_cast<uint16_t>(payload[off + 7]) << 8) | payload[off + 8]);
      int spd_abs = std::abs(static_cast<int>(spd_raw));
      if (spd_abs > max_speed_cm_s)
        max_speed_cm_s = spd_abs;
      uint16_t snr = (static_cast<uint16_t>(payload[off + 9]) << 8) | payload[off + 10];
      if (snr > max_snr)
        max_snr = snr;
      uint8_t raw = payload[off + 12];
      uint8_t zid = payload[off + 13];
      if (postures && primary_posture == 0 && raw >= 1 && raw <= 3)
        primary_posture = raw;
      if (tid < track_zone_.size())
        track_zone_[tid] = zid;
      if (zid > 0 && zid < per_zone.size()) {
        per_zone[zid]++;
        if (postures && zone_posture[zid] == 0 && raw >= 1 && raw <= 3)
          zone_posture[zid] = raw;
      }
    }
    if (postures && primary_posture_sensor_ != nullptr) {
      const char *p = posture_name(primary_posture);
      if (!primary_posture_sensor_->has_state() || primary_posture_sensor_->state != p)
        primary_posture_sensor_->publish_state(p);
    }
    if (max_target_speed_sensor_ != nullptr || max_target_snr_sensor_ != nullptr) {
      const uint32_t now_ms = millis();
      const bool due = (n == 0) || (now_ms - last_speed_snr_publish_millis_ >= target_tracking_interval_ms_);
      if (due) {
        bool published = false;
        if (max_target_speed_sensor_ != nullptr) {
          float spd_m_s = static_cast<float>(max_speed_cm_s) / 100.0f;
          float last = max_target_speed_sensor_->get_raw_state();
          if (std::isnan(last) || std::abs(spd_m_s - last) >= 0.01f) {
            max_target_speed_sensor_->publish_state(spd_m_s);
            published = true;
          }
        }
        if (max_target_snr_sensor_ != nullptr) {
          float snr_f = static_cast<float>(max_snr);
          float last = max_target_snr_sensor_->get_raw_state();
          if (std::isnan(last) || std::abs(snr_f - last) >= 1.0f) {
            max_target_snr_sensor_->publish_state(snr_f);
            published = true;
          }
        }
        if (published || n == 0) {
          last_speed_snr_publish_millis_ = now_ms;
        }
      }
    }
    for (auto *z : zones_) {
      if (z->id >= per_zone.size())
        continue;
      if (n > 0)  // a count-0 frame is followed by 0x0142 and 0x0104
        check_zone_presence_(z, payload);
      if (z->zone_people_count_sensor != nullptr) {
        float current = z->zone_people_count_sensor->get_raw_state();
        if (std::isnan(current) || (int) current != per_zone[z->id])
          z->zone_people_count_sensor->publish_state((float) per_zone[z->id]);
      }
      if (postures && z->posture_sensor != nullptr) {
        const char *p = posture_name(zone_posture[z->id]);
        if (!z->posture_sensor->has_state() || z->posture_sensor->state != p)
          z->posture_sensor->publish_state(p);
      }
    }
  }

  check_people_count_(payload);

  if (heatmap_sensor_ != nullptr)
    heatmap_add_frame_(payload);

#ifdef USE_FP2_TARGET_LISTENER
  tell_targets_(payload);
#endif

  if (!this->location_reporting_active_) {
    return;
  }

  uint8_t count = payload[5];

  // Build binary buffer: [count][target1 14 bytes][target2 14 bytes]...
  // Each target is 14 bytes: id(1), x(2), y(2), z(2), velocity(2), snr(2), classifier(1), posture(1), active(1)
  std::vector<uint8_t> binary_data;
  binary_data.push_back(count);

  for (int i = 0; i < count; i++) {
    int offset = 6 + (i * 14);
    if (offset + 14 > payload.size())
      break;

    // Copy raw 14-byte target data directly (already in correct big-endian format)
    binary_data.insert(binary_data.end(),
                       payload.begin() + offset,
                       payload.begin() + offset + 14);
  }
  // Throttle publishes to avoid flooding HA (radar streams at 10-20Hz). A
  // count-0 frame (FW2 on leave, Reset Absence) goes out at once.
  uint32_t now = millis();
  if (this->target_tracking_sensor_ != nullptr &&
      (count == 0 || now - last_target_publish_millis_ >= target_tracking_interval_ms_)) {
    std::string base64_str = base64_encode_(binary_data);
    this->target_tracking_sensor_->publish_state(base64_str);
    last_target_publish_millis_ = now;
  }

}

#ifdef USE_FP2_FINE_ZONES
void FP2Component::add_fine_zone(binary_sensor::BinarySensor *sensor, const std::vector<int16_t> &corners) {
  std::vector<FineZones::Point> points;
  for (size_t i = 0; i + 1 < corners.size(); i += 2)
    points.push_back({corners[i], corners[i + 1]});
  fine_zones_.add(std::move(points));
  fine_zone_sensors_.push_back(sensor);
}

void FP2Component::update_fine_zones_(const std::vector<uint8_t> &payload) {
  FineZones::Target targets[FineZones::MAX_SLOTS];
  size_t count = 0;
  for (size_t off = 6; count < payload[5] && count < FineZones::MAX_SLOTS && off + 14 <= payload.size(); off += 14) {
    auto word = [&payload, off](size_t i) {
      return static_cast<int16_t>((static_cast<uint16_t>(payload[off + i]) << 8) | payload[off + i + 1]);
    };
    targets[count++] = {payload[off], word(1), word(3), word(7), payload[off + 11]};
  }
  const uint32_t occupied = fine_zones_.report(targets, count);
  if (occupied != fine_zones_occupied_) {
    for (size_t i = 0; i < count; i++)
      ESP_LOGD(TAG, "Fine zones: track %u at x %d, y %d cm", targets[i].slot, targets[i].x, targets[i].y);
  }
  fine_zones_millis_ = millis();
  publish_fine_zones_(occupied);
}

void FP2Component::clear_fine_zones_() {
  fine_zones_millis_ = 0;
  publish_fine_zones_(fine_zones_.report(nullptr, 0));
}

void FP2Component::publish_fine_zones_(uint32_t occupied) {
  fine_zones_occupied_ = occupied;
  for (size_t i = 0; i < fine_zone_sensors_.size(); i++)
    fine_zone_sensors_[i]->publish_state((occupied >> i & 1) != 0);  // drops repeats
}
#endif  // USE_FP2_FINE_ZONES

bool FP2Component::posture_reports_wanted_() const {
  if (disable_extended_reports_)
    return false;
  if (heatmap_sensor_ != nullptr || primary_posture_sensor_ != nullptr)
    return true;
  for (auto *z : zones_)
    if (z->posture_sensor != nullptr)
      return true;
  return false;
}

void FP2Component::heatmap_add_frame_(const std::vector<uint8_t> &payload) {
  const uint32_t now = millis();
  if (heat_entries_.empty() && heat_last_frame_ == 0)
    heat_window_start_ = now;
  // Time since the previous frame, credited to where people are now. Gaps
  // (nobody tracked, so no frames) count as at most HEATMAP_MAX_GAP_MS.
  uint32_t dt = heat_last_frame_ == 0 ? 0 : now - heat_last_frame_;
  heat_last_frame_ = now;
  if (dt > HEATMAP_MAX_GAP_MS)
    dt = HEATMAP_MAX_GAP_MS;
  if (dt == 0)
    return;
  const bool postures = posture_reports_wanted_();
  const uint8_t n = payload[5];
  for (int i = 0; i < n; i++) {
    const size_t off = 6 + (size_t) i * 14;
    if (off + 14 > payload.size())
      break;
    const int16_t x = (int16_t) (((uint16_t) payload[off + 1] << 8) | payload[off + 2]);
    const int16_t y = (int16_t) (((uint16_t) payload[off + 3] << 8) | payload[off + 4]);
    const int col = (400 - (int) x) / 25;
    const int row = (int) y / 25;
    if (400 - (int) x < 0 || (int) y < 0 || col >= 32 || row >= 28)
      continue;  // outside the 8 m x 7 m area the card shows
    const uint8_t raw = payload[off + 12];
    const uint8_t posture = postures && raw >= 1 && raw <= 3 ? raw : 0;
    const uint16_t cell = (uint16_t) (row * 32 + col);
    auto it = std::find_if(heat_entries_.begin(), heat_entries_.end(),
                           [&](const HeatEntry &e) { return e.cell == cell && e.posture == posture; });
    if (it != heat_entries_.end()) {
      it->ms += dt;
      continue;
    }
    if (heat_entries_.size() >= HEATMAP_MAX_ENTRIES)
      heatmap_flush_();  // list full: send what we have and start a new window
    heat_entries_.push_back({cell, posture, dt});
  }
  if (!heat_entries_.empty() && now - heat_window_start_ >= heatmap_interval_ms_)
    heatmap_flush_();
}

void FP2Component::heatmap_flush_() {
  const uint32_t now = millis();
  std::vector<uint8_t> buf;
  buf.reserve(4 + 3 * heat_entries_.size());
  const uint32_t window_s = (now - heat_window_start_ + 500) / 1000;
  buf.push_back(1);  // format version
  buf.push_back(heat_seq_ >> 8);
  buf.push_back(heat_seq_ & 0xFF);
  buf.push_back(window_s > 255 ? 255 : (uint8_t) window_s);
  for (const auto &e : heat_entries_) {
    uint32_t secs = (e.ms + 500) / 1000;
    if (secs == 0)
      continue;
    if (secs > 4095)
      secs = 4095;
    const uint32_t w = ((uint32_t) e.cell << 14) | ((uint32_t) e.posture << 12) | secs;
    buf.push_back((w >> 16) & 0xFF);
    buf.push_back((w >> 8) & 0xFF);
    buf.push_back(w & 0xFF);
  }
  heat_entries_.clear();
  heat_window_start_ = now;
  if (buf.size() > 4) {
    heat_seq_++;
    heatmap_sensor_->publish_state(base64_encode_(buf));
  }
}

void FP2Component::handle_temperature_report_(const std::vector<uint8_t> &payload) {
    if (payload.size() == 5 && payload[2] == 0x01) {
        uint16_t temp = payload[3] << 8 | payload[4];
        if (radar_temperature_sensor_ != nullptr) {
            radar_temperature_sensor_->publish_state(temp);
        }
        if (debug_wants_(DEBUG_CH_EVENTS)) {
            char buf[64];
            int n = snprintf(buf, sizeof(buf),
                             "{\"t\":%" PRIu32 ",\"type\":\"temp\",\"c\":%u}\n",
                             millis(), (unsigned) temp);
            if (n > 0) debug_emit_(DEBUG_CH_EVENTS, buf, std::min<size_t>(n, sizeof(buf) - 1));
        }
        ESP_LOGV(TAG, "Radar temperature report: %d", temp);
    } else {
        ESP_LOGD(TAG, "Unexpected radar temperature report format");
    }
}

void FP2Component::handle_response_(AttrId attr_id, const std::vector<uint8_t> &payload) {
  // Direction/angle queries only arrive after radar finishes booting
  if (!radar_ready_) {
    ESP_LOGI(TAG, "Radar ready (SubID=0x%04X, uptime=%" PRIu32 ")", (uint16_t)attr_id, millis());
    radar_ready_ = true;
  }

  // RESPONSE packets with only 2 bytes (just SubID) are Reverse Read Requests from the radar
  if (payload.size() == 2) {
    handle_reverse_read_request_(attr_id);
  } else {
    // Responses with data — route through report handler since some SubIDs
    // (e.g. zone presence 0x0142) may arrive as RESPONSE instead of REPORT
    ESP_LOGD(TAG, "Response with data for 0x%04X (%d bytes) — routing to report handler",
             (uint16_t) attr_id, payload.size());
    handle_report_(attr_id, payload);
  }
}

void FP2Component::handle_reverse_read_request_(AttrId attr_id) {
  ESP_LOGV(TAG, "Received Reverse Query for SubID 0x%04X", (uint16_t) attr_id);

  switch (attr_id) {
    case AttrId::DEVICE_DIRECTION:  // device_direction
      {
        auto orient = fp2_accel_->get_orientation();
        send_reverse_response_(attr_id, (uint8_t) orient);
        // Promoted to INFO 2026-04-25: this is the value FW1/FW2/FW3
        // use to configure their coordinate system. Wrong orientation
        // can silently break Fall + Positioning's 3D people-counting
        // pipeline (no 0x0117 target frames despite a tracked target).
        ESP_LOGI(TAG, "Device Direction reported: %d (%s)",
                 (int) orient, aqara_fp2_accel::AqaraFP2Accel::orientation_to_string(orient));
      }
      break;

    case AttrId::ANGLE_SENSOR_DATA:  // angle_sensor_data
      {
        uint8_t angle = fp2_accel_->get_output_angle_z();
        send_reverse_response_(attr_id, angle);
        ESP_LOGD(TAG, "Sending Angle Sensor Data: %d", angle);
      }
      break;

    default:
      ESP_LOGW(TAG, "Unknown Reverse Query SubID 0x%04X", (uint16_t) attr_id);
      break;
  }
}

// Command Queue Helpers
void FP2Component::enqueue_command_(OpCode type, AttrId attr_id,
                                    uint8_t byte_val) {
  FP2Command cmd;
  cmd.type = type;
  cmd.attr_id = attr_id;
  cmd.retry_count = 0;

  // Payload: [SubID 2] [Type 1] [Data 1]
  cmd.data.push_back((((uint16_t) attr_id) >> 8) & 0xFF);
  cmd.data.push_back(((uint16_t) attr_id) & 0xFF);
  cmd.data.push_back(0x00); // UINT8
  cmd.data.push_back(byte_val);

  push_command_(std::move(cmd));
}

void FP2Component::enqueue_command_(OpCode type, AttrId attr_id,
                                    uint16_t word_val) {
  FP2Command cmd;
  cmd.type = type;
  cmd.attr_id = attr_id;
  cmd.retry_count = 0;

  // Payload: [SubID 2] [Type 1] [Data 2]
  cmd.data.push_back((((uint16_t) attr_id) >> 8) & 0xFF);
  cmd.data.push_back(((uint16_t) attr_id) & 0xFF);
  cmd.data.push_back(0x01); // UINT16
  cmd.data.push_back((word_val >> 8) & 0xFF);
  cmd.data.push_back(word_val & 0xFF);

  push_command_(std::move(cmd));
}

void FP2Component::enqueue_command_(OpCode type, AttrId attr_id,
                                    uint32_t dword_val) {
  FP2Command cmd;
  cmd.type = type;
  cmd.attr_id = attr_id;
  cmd.retry_count = 0;

  // Payload: [SubID 2] [Type 1 (0x02 UINT32)] [Data 4 BE]
  cmd.data.push_back((((uint16_t) attr_id) >> 8) & 0xFF);
  cmd.data.push_back(((uint16_t) attr_id) & 0xFF);
  cmd.data.push_back(0x02); // UINT32
  cmd.data.push_back((dword_val >> 24) & 0xFF);
  cmd.data.push_back((dword_val >> 16) & 0xFF);
  cmd.data.push_back((dword_val >> 8) & 0xFF);
  cmd.data.push_back(dword_val & 0xFF);

  push_command_(std::move(cmd));
}

void FP2Component::enqueue_command_(OpCode type, AttrId attr_id,
                                    bool bool_val) {
  FP2Command cmd;
  cmd.type = type;
  cmd.attr_id = attr_id;
  cmd.retry_count = 0;

  // Payload: [SubID 2] [Type 1] [Data 1]
  cmd.data.push_back((((uint16_t) attr_id) >> 8) & 0xFF);
  cmd.data.push_back(((uint16_t) attr_id) & 0xFF);
  cmd.data.push_back(0x04); // BOOL
  cmd.data.push_back((uint8_t) bool_val);

  push_command_(std::move(cmd));
}


void FP2Component::enqueue_command_blob2_(
    AttrId attr_id, const std::vector<uint8_t> &blob_content) {
  FP2Command cmd;
  cmd.type = OpCode::WRITE; // Always Write for these configs
  cmd.attr_id = attr_id;
  cmd.retry_count = 0;

  // Payload: [SubID 2] [Type 1 (0x06)] [Len 2] [Content N]
  cmd.data.push_back((((uint16_t) attr_id) >> 8) & 0xFF);
  cmd.data.push_back(((uint16_t) attr_id) & 0xFF);
  cmd.data.push_back(0x06); // BLOB2

  uint16_t len = blob_content.size();
  cmd.data.push_back((len >> 8) & 0xFF);
  cmd.data.push_back(len & 0xFF);

  cmd.data.insert(cmd.data.end(), blob_content.begin(), blob_content.end());

  push_command_(std::move(cmd));
}

// All queued commands go through here. The queue is bounded: a full init with
// 30 zones is ~125 commands, so 160 only overflows if the radar has stopped
// ACKing and something keeps queueing.
void FP2Component::push_command_(FP2Command &&cmd) {
  static const size_t MAX_QUEUE = 160;
  if (ota_state_ != OtaState::IDLE) {
    // The radar is in (or entering) XMODEM; the queue is discarded when the
    // OTA ends, so say so now instead of dropping it silently later.
    ESP_LOGW(TAG, "Radar OTA in progress — command 0x%04X not sent", (uint16_t) cmd.attr_id);
    calibration_dropped_(cmd.attr_id, "a radar update is running");
    return;
  }
  if (command_queue_.size() >= MAX_QUEUE) {
    ESP_LOGW(TAG, "Command queue full (%u) — dropping 0x%04X", (unsigned) command_queue_.size(),
             (uint16_t) cmd.attr_id);
    calibration_dropped_(cmd.attr_id, "the command queue is full");
    return;
  }
  if (!radar_running_()) {
    ESP_LOGD(TAG, "Radar booting: 0x%04X waits in the queue", (uint16_t) cmd.attr_id);
  }
  command_queue_.push_back(std::move(cmd));
}

void FP2Component::enqueue_read_(AttrId attr_id) {
    FP2Command cmd;
    cmd.type = OpCode::READ_REQUEST;
    cmd.attr_id = attr_id;
    cmd.retry_count = 0;

    cmd.data.push_back((((uint16_t) attr_id) >> 8) & 0xFF);
    cmd.data.push_back(((uint16_t) attr_id) & 0xFF);

    push_command_(std::move(cmd));
}

void FP2Component::set_interference_grid(const std::vector<uint8_t> &grid) {
  ESP_LOGI(TAG, "set_interference_grid called with size: %d", grid.size());
  if (grid.size() == 40) {
    std::copy(grid.begin(), grid.end(), interference_grid_.begin());
    has_interference_grid_ = true;
    ESP_LOGI(TAG, "Interference grid configured successfully");
  } else {
    ESP_LOGW(TAG, "Interference grid size mismatch! Expected 40, got %d", grid.size());
  }
}

void FP2Component::set_exit_grid(const std::vector<uint8_t> &grid) {
  ESP_LOGI(TAG, "set_exit_grid called with size: %d", grid.size());
  if (grid.size() == 40) {
    std::copy(grid.begin(), grid.end(), exit_grid_.begin());
    has_exit_grid_ = true;
    ESP_LOGI(TAG, "Exit grid configured successfully");
  } else {
    ESP_LOGW(TAG, "Exit grid size mismatch! Expected 40, got %d", grid.size());
  }
}

void FP2Component::set_edge_grid(const std::vector<uint8_t> &grid) {
  ESP_LOGI(TAG, "set_edge_grid called with size: %d", grid.size());
  if (grid.size() == 40) {
    std::copy(grid.begin(), grid.end(), edge_grid_.begin());
    has_edge_grid_ = true;
    ESP_LOGI(TAG, "Edge grid configured successfully");
  } else {
    ESP_LOGW(TAG, "Edge grid size mismatch! Expected 40, got %d", grid.size());
  }
}

void FP2Component::set_falldown_blind_zone(const std::vector<uint8_t> &grid) {
  ESP_LOGI(TAG, "set_falldown_blind_zone called with size: %d", grid.size());
  if (grid.size() == 40) {
    std::copy(grid.begin(), grid.end(), falldown_blind_zone_.begin());
    has_falldown_blind_zone_ = true;
  } else {
    ESP_LOGW(TAG, "Falldown blind zone size mismatch! Expected 40, got %d", grid.size());
  }
}

void FP2Component::set_zones(const std::vector<FP2Zone*> &zones) {
    zones_ = zones;
}

std::string FP2Component::grid_to_hex_card_format(const GridMap &grid) {
  std::string result;
  result.reserve(56);  // 14 rows * 2 bytes * 2 hex chars

  // For each row R (0-13) in the card format
  for (int R = 0; R < 14; R++) {
    // Map to internal row (rows 3-16 in the 20-row grid)
    int internal_row_idx = R;
    int byte_idx = internal_row_idx * 2;

    // Encode the 2 bytes for this row as 4 hex chars
    char hex[5];
    snprintf(hex, sizeof(hex), "%02x%02x", grid[byte_idx], grid[byte_idx + 1]);
    result += hex;
  }

  return result;
}

std::string FP2Component::grid_to_hex_full_format(const GridMap &grid) {
  std::string result;
  result.reserve(80);  // 20 rows * 2 bytes * 2 hex chars (full 10 m x 8 m radar grid)
  for (int i = 0; i < 40; i++) {
    char hex[3];
    snprintf(hex, sizeof(hex), "%02x", grid[i]);
    result += hex;
  }
  return result;
}

void FP2Component::dump_config() {
  ESP_LOGCONFIG(TAG, "Aqara FP2 (built " __DATE__ " " __TIME__ "):");
  ESP_LOGCONFIG(TAG, "  Debug Mode: %s", debug_mode_ ? "ON" : "OFF");
  ESP_LOGCONFIG(TAG, "  Emulate Stock (skip init burst): %s", emulate_stock_ ? "ON" : "OFF");
  ESP_LOGCONFIG(TAG, "  Mounting Position: %d", mounting_position_);
  ESP_LOGCONFIG(TAG, "  Zones: %d", zones_.size());
  auto log_timeout = [](const char *name, const GhostTracks::Timeout &timeout, const GridMap *grid, const char *missing) {
    const bool drawn = grid == nullptr || std::any_of(grid->begin(), grid->end(), [](uint8_t b) { return b != 0; });
    if (timeout.ms != 0)
      ESP_LOGCONFIG(TAG, "  %s Timeout: %" PRIu32 " s%s%s", name, timeout.ms / 1000, timeout.log_only ? ", log only" : "",
                    drawn ? "" : missing);
  };
  log_timeout("Ghost", ghosts_.ghost_timeout(), &exit_grid_, " (no effect: no entrance is drawn)");
  log_timeout("Still", ghosts_.still_timeout(), nullptr, "");
  log_timeout("Interference", ghosts_.interference_timeout(), &interference_grid_, " (no effect: no interference is drawn)");
#ifdef USE_FP2_FINE_ZONES
  for (auto *sensor : fine_zone_sensors_)
    LOG_BINARY_SENSOR("  ", "Fine Zone", sensor);
#endif
#ifdef USE_FP2_DEBUG_PORT
  {
    ESP_LOGCONFIG(TAG, "  Debug Port: %u (Noise with the pre-shared key; commands %s; %s)",
                  (unsigned) debug_server_.port(), debug_server_.commands_allowed() ? "on" : "off",
                  debug_server_.is_enabled() ? "on" : "off until its switch is turned on");
  }
#endif
  if (reset_pin_ != nullptr) {
    LOG_PIN("  Reset Pin: ", reset_pin_);
  }
  for (auto &z : zones_) {
    if (z->presence_sensor != nullptr) {
      LOG_BINARY_SENSOR("  ", "Zone Presence", z->presence_sensor);
    }
    if (z->motion_sensor != nullptr) {
      LOG_BINARY_SENSOR("  ", "Zone Motion", z->motion_sensor);
    }
  }
  if (radar_ota_button_ != nullptr) {
    ESP_LOGCONFIG(TAG, "  Radar OTA: enabled (one full transfer tested; keep the sensor powered)");
    if (!radar_firmware_url_.empty()) {
      ESP_LOGCONFIG(TAG, "  Firmware URL: %s", radar_firmware_url_.c_str());
    }
  }
  // Deprecation warnings — only for things that actually don't work.
  // fall_delay_time (0x0179) and falldown_blind_zone (0x0180) are
  // accepted by the radar MSS directly (verified via Ghidra against
  // fp2_radar_mss.bin handlers at 0x00026200 and 0x0001da24) even
  // though stock ESP doesn't route them through the cloud-attr path.
  // fall_overtime_period (0x0134) really is dead — FW1 dispatcher
  // routes it to the unknown-SubID error path.
  if (fall_overtime_period_ > 0) {
    ESP_LOGW(TAG, "  fall_overtime_period (%u ms) is configured but NOT sent to radar — "
                  "SubID 0x0134 lands in FW1 MSS unknown-SubID error path. No-op.",
             (unsigned) fall_overtime_period_);
  }
  if (fall_overtime_sensor_ != nullptr) {
    ESP_LOGW(TAG, "  fall_overtime sensor is deprecated — radar does not emit "
                  "a fall-overtime event on SubID 0x0135 or 0x0136. Sensor will "
                  "remain 'unknown'.");
  }
}

JsonDocument FP2Component::get_map_config_json() {
  JsonDocument doc;

  // Deserialize the compile-time JSON
  DeserializationError error = deserializeJson(doc, this->map_config_json_);

  if (error) {
    ESP_LOGE(TAG, "Failed to parse map config JSON: %s", error.c_str());
    return doc;
  }

  // The base structure is already in the JSON, but we can add runtime data if needed
  // For example, current zone states could be added here in the future

  return doc;
}

// Object types on the card map (MapObject::type is the index + 1).
static const char *const MAP_OBJECT_TYPES[] = {"bed", "sofa", "chair", "desk", "table", "tv", "wardrobe",
                                               "door", "window", "fan", "curtain", "plant", "other"};
static const size_t MAP_OBJECT_TYPE_COUNT = sizeof(MAP_OBJECT_TYPES) / sizeof(MAP_OBJECT_TYPES[0]);

const char* FP2Component::get_mounting_position_string_() {
  switch (mounting_position_) {
    case 0x02: return "left_upper_corner";
    case 0x03: return "right_upper_corner";
    default: return "wall";
  }
}

// Map data for the Lovelace card. Grids are 56 hex chars: the radar's row
// words for rows 0-13 (bit 15 = radar column 0); user column c is radar
// column c + grid_col_offset.
// Largest get_map_config payload that still fits ESPHome's 5120-byte JSON
// response limit, with room for set_map_config's {"success":true,"map":…}.
static constexpr size_t MAP_JSON_BUDGET = 4992;

void FP2Component::json_get_map_data(JsonObject root) {
  root["version"] = 2;
  root["mounting_position"] = get_mounting_position_string_();
  // User grid column c is radar grid column c + grid_col_offset, per mount
  // (GRID_COL_OFFSETS in __init__.py). The card needs it to read the grids
  // and place targets.
  root["grid_col_offset"] = mounting_position_ == 0x02 ? 0 : (mounting_position_ == 0x03 ? 2 : 1);
  root["left_right_reverse"] = left_right_reverse_;
  // The card can change the mount (set_map_config); these say what the YAML
  // has and whether a change from the card is in use.
  root["mount_settable"] = true;
  root["mount_overridden"] = mount_overridden_;
  root["yaml_mounting_position"] = yaml_mounting_position_ == 0x02 ? "left_upper_corner" : (yaml_mounting_position_ == 0x03 ? "right_upper_corner" : "wall");
  root["yaml_left_right_reverse"] = yaml_left_right_reverse_;
  // Settings the card can change: values in use, the YAML ones (null = not
  // set: the radar keeps whatever was written last), and which the card set.
  root["objects_settable"] = true;
  root["objects_max"] = MAP_OBJECTS_MAX;
  {
    JsonArray oa = root["objects"].to<JsonArray>();
    for (size_t i = 0; i < objects_.count; i++) {
      const MapObject &m = objects_.items[i];
      if (m.type == 0 || m.type > MAP_OBJECT_TYPE_COUNT) continue;
      JsonObject o = oa.add<JsonObject>();
      o["type"] = MAP_OBJECT_TYPES[m.type - 1];
      o["x"] = m.x;
      o["y"] = m.y;
      o["w"] = m.w;
      o["h"] = m.h;
      o["rot"] = m.rot;
      o["label"] = m.label;
    }
  }
  // Auto-detection runs, for the card's progress and result.
  {
    const uint32_t now = millis();
    const uint32_t frame_ms = heartbeat_interval_ms_ / frames_per_heartbeat_();
    JsonObject cal = root["calibration"].to<JsonObject>();
    for (int k = 0; k < 2; k++) {
      const CalibrationRun &c = calibrations_[k];
      JsonObject o = cal[k == 0 ? "edge" : "interference"].to<JsonObject>();
      o["state"] = calibration_state_name_(c.state);
      const uint16_t frames = calibration_frames_((CalibKind) k);
      if (c.state == CalibState::RUNNING) {
        o["elapsed_ms"] = now - c.started_ms;
        if (frames != 0) {
          o["frames"] = frames;
          o["frames_done"] = c.frames_done > frames ? frames : c.frames_done;
          if (frame_ms != 0) o["remaining_ms"] = (uint32_t) (c.frames_done >= frames ? 0 : frames - c.frames_done) * frame_ms;
        }
      } else if (c.state == CalibState::QUEUED) {
        o["elapsed_ms"] = now - c.queued_ms;
      } else if (c.state == CalibState::DONE || c.state == CalibState::NO_RESULT) {
        o["age_ms"] = now - c.finished_ms;
        if (c.state == CalibState::DONE) {
          o["cells"] = c.cells;
          o["cells_total"] = c.cells_total;
        }
        if (c.reason != nullptr) o["reason"] = c.reason;
      }
    }
    if (frame_ms != 0) cal["frame_ms"] = frame_ms;
  }
  root["settings_settable"] = true;
  {
    JsonObject st = root["settings"].to<JsonObject>();
    JsonObject ys = root["yaml_settings"].to<JsonObject>();
    JsonObject ov = root["settings_overridden"].to<JsonObject>();
    const MapSettingsPref &y = yaml_settings_;
    st["presence_sensitivity"] = global_presence_sensitivity_;
    ys["presence_sensitivity"] = y.presence_sensitivity;
    st["fall_detection_sensitivity"] = fall_detection_sensitivity_;
    ys["fall_detection_sensitivity"] = y.fall_sensitivity;
    st["sleep_mount_position"] = sleep_mount_position_;
    ys["sleep_mount_position"] = y.sleep_mount_position;
    auto opt = [](JsonObject o, const char *k, uint32_t v) {
      if (v) o[k] = v;
      else o[k] = nullptr;
    };
    opt(st, "sleep_bed_height", sleep_bed_height_);
    opt(ys, "sleep_bed_height", y.sleep_bed_height);
    opt(st, "overhead_height", overhead_height_);
    opt(ys, "overhead_height", y.overhead_height);
    auto size = [](JsonObject o, uint32_t v) {
      if (!v) {
        o["sleep_zone_size"] = nullptr;
        return;
      }
      JsonObject z = o["sleep_zone_size"].to<JsonObject>();
      z["width"] = v >> 16;
      z["length"] = v & 0xFFFF;
    };
    size(st, sleep_zone_size_);
    size(ys, y.sleep_zone_size);
    ov["presence_sensitivity"] = (settings_mask_ & SETTING_PRESENCE) != 0;
    ov["fall_detection_sensitivity"] = (settings_mask_ & SETTING_FALL) != 0;
    ov["sleep_mount_position"] = (settings_mask_ & SETTING_SLEEP_POS) != 0;
    ov["sleep_bed_height"] = (settings_mask_ & SETTING_BED) != 0;
    ov["overhead_height"] = (settings_mask_ & SETTING_CEILING) != 0;
    ov["sleep_zone_size"] = (settings_mask_ & SETTING_SLEEP_SIZE) != 0;
    root["pet_filter"] = pet_filter_enabled_ && !disable_extended_reports_;
  }
  // 0x0117 byte 12 only carries a real posture while posture reports
  // (0x0157) are on; otherwise the radar fills in a constant.
  root["posture_reports"] = posture_reports_wanted_();
  root["heatmap"] = heatmap_sensor_ != nullptr;

  // Live grids (an unset grid is reported as empty).
  // Keep 56-char (14-row) fields for existing Lovelace cards, plus 80-char
  // (full 20x16 = 10 m x 8 m) *_full fields for full-grid consumers.
  root["full_rows"] = 20;
  root["full_cols"] = 16;
  static const char *const KEYS[3] = {"edge_grid", "exit_grid", "interference_grid"};
  static const char *const FULL_KEYS[3] = {"edge_grid_full", "exit_grid_full", "interference_grid_full"};
  static const char *const NAMES[3] = {"edge", "exit", "interference"};
  JsonObject overrides = root["overrides"].to<JsonObject>();
  for (int i = 0; i < 3; i++) {
    auto layer = static_cast<MapLayer>(i);
    const GridMap &g = layer_has_(layer) ? layer_grid_(layer) : GridMap{};
    root[KEYS[i]] = grid_to_hex_card_format(g);
    root[FULL_KEYS[i]] = grid_to_hex_full_format(g);
    overrides[NAMES[i]] = layer_state_[i].overridden;
  }
  if (has_learned_exit_grid_) {
    root["learned_exit_grid"] = grid_to_hex_card_format(learned_exit_grid_);
    root["learned_exit_grid_full"] = grid_to_hex_full_format(learned_exit_grid_);
  }

  JsonArray zones_array = root["zones"].to<JsonArray>();
  for (size_t i = 0; i < zones_.size(); i++) {
    FP2Zone *zone = zones_[i];
    JsonObject zone_obj = zones_array.add<JsonObject>();
    zone_obj["index"] = (int) i;
    zone_obj["id"] = zone->id;
    zone_obj["label"] = zone->label;
    zone_obj["yaml_label"] = zone->yaml_label;
    if (zone->slot == 0 && zone->yaml_id != nullptr) zone_obj["yaml_id"] = zone->yaml_id;  // for the card's YAML export
    zone_obj["label_overridden"] = zone->label_overridden;
    zone_obj["color"] = zone->color;
    zone_obj["sensitivity"] = zone->sensitivity;
    // Zone type key ("" = none); the card shows the type picker when present.
    zone_obj["type"] = zone_type_key(zone->type);
    zone_obj["yaml_type"] = zone_type_key(zone->yaml_type);
    zone_obj["grid"] = grid_to_hex_card_format(zone->grid);
    zone_obj["grid_full"] = grid_to_hex_full_format(zone->grid);
    zone_obj["overridden"] = zone->overridden;
    if (zone->slot) zone_obj["slot"] = zone->slot;  // a spare zone (zone_slots); unused while empty and unnamed
    // Friendly names of the zone's entities. "name" (the presence entity)
    // is kept for cards older than v2.
    if (!zone->card_name.empty()) zone_obj["name"] = zone->card_name;
    JsonObject ent = zone_obj["entities"].to<JsonObject>();
    if (zone->presence_sensor != nullptr) ent["presence"] = zone->card_name;
    if (zone->motion_sensor != nullptr) ent["motion"] = zone->motion_name;
    if (zone->zone_people_count_sensor != nullptr) ent["people"] = zone->people_name;
    if (zone->posture_sensor != nullptr) ent["posture"] = zone->posture_name;
  }

  // ESPHome (2026.3 and later) cuts a JSON action response at 5120 bytes,
  // and Home Assistant then fails on the cut-off JSON ("Invalid JSON
  // response"), so the card gets no map at all. The 80-character *_full
  // grids repeat the 56-character ones, with the far rows added, which the card
  // needs for the full 20 x 16 grid of a wall mount. When the map would not fit,
  // leave out what only old cards read first, then those grids, so the response
  // stays valid JSON. The budget leaves room for set_map_config's wrapper.
  if (measureJson(root) > MAP_JSON_BUDGET) {
    for (JsonObject zone_obj : zones_array) {
      if (!zone_obj["entities"]["presence"].isNull()) zone_obj.remove("name");  // the same text
    }
  }
  if (measureJson(root) > MAP_JSON_BUDGET) {
    for (const char *key : FULL_KEYS) root.remove(key);
    root.remove("learned_exit_grid_full");
    for (JsonObject zone_obj : zones_array) zone_obj.remove("grid_full");
    const size_t size = measureJson(root);
    if (size > MAP_JSON_BUDGET) {
      ESP_LOGW(TAG, "Map config is %u bytes even without the *_full grids; ESPHome cuts JSON responses at 5120. "
               "Use fewer zones or zone_slots", (unsigned) size);
    } else {
      ESP_LOGD(TAG, "Map config without the *_full grids: %u bytes", (unsigned) size);
    }
  }
}

// --- Runtime map editing ---

static const char *const MAP_LAYER_PREF_KEYS[3] = {"fp2_map_edge", "fp2_map_exit", "fp2_map_interference"};
static const char *const MAP_LAYER_NAMES[3] = {"edge", "exit", "interference"};

GridMap &FP2Component::layer_grid_(MapLayer layer) {
  switch (layer) {
    case MapLayer::EDGE: return edge_grid_;
    case MapLayer::EXIT: return exit_grid_;
    default: return interference_grid_;
  }
}

bool &FP2Component::layer_has_(MapLayer layer) {
  switch (layer) {
    case MapLayer::EDGE: return has_edge_grid_;
    case MapLayer::EXIT: return has_exit_grid_;
    default: return has_interference_grid_;
  }
}

uint32_t FP2Component::map_hash_(const GridMap &grid, uint8_t extra) {
  uint32_t h = 2166136261UL;  // FNV-1a
  auto mix = [&h](uint8_t b) {
    h ^= b;
    h *= 16777619UL;
  };
  mix(0x02);  // format version
  for (uint8_t b : grid) mix(b);
  mix(extra);
  return h == 0 ? 1 : h;  // 0 means "no saved edit"
}

MapSettingsPref FP2Component::current_settings_() const {
  MapSettingsPref s{};
  s.presence_sensitivity = global_presence_sensitivity_;
  s.fall_sensitivity = fall_detection_sensitivity_;
  s.sleep_mount_position = sleep_mount_position_;
  s.sleep_bed_height = sleep_bed_height_;
  s.overhead_height = overhead_height_;
  s.sleep_zone_size = sleep_zone_size_;
  return s;
}

uint32_t FP2Component::settings_hash_(const MapSettingsPref &s) {
  uint32_t h = 2166136261UL;  // FNV-1a over the values
  auto mix = [&h](uint32_t v, int bytes) {
    for (int i = 0; i < bytes; i++) {
      h ^= (v >> (8 * i)) & 0xFF;
      h *= 16777619UL;
    }
  };
  mix(0x53, 1);  // format
  mix(s.presence_sensitivity, 1);
  mix(s.fall_sensitivity, 1);
  mix(s.sleep_mount_position, 1);
  mix(s.sleep_bed_height, 2);
  mix(s.overhead_height, 2);
  mix(s.sleep_zone_size, 4);
  return h == 0 ? 1 : h;
}

void FP2Component::send_setting_(uint8_t bit) {
  if (!init_done_) return;  // the next init sends it
  switch (bit) {
    case SETTING_PRESENCE:
      // As at init: with the pet filter on the radar holds 3 and refuses
      // others, so it is sent once the filter is off.
      if (!(pet_filter_enabled_ && !disable_extended_reports_))
        enqueue_command_(OpCode::WRITE, AttrId::PRESENCE_DETECT_SENSITIVITY, global_presence_sensitivity_);
      break;
    case SETTING_FALL:
      enqueue_command_(OpCode::WRITE, AttrId::FALL_SENSITIVITY, fall_detection_sensitivity_);
      break;
    case SETTING_SLEEP_POS:
      enqueue_command_(OpCode::WRITE, AttrId::SLEEP_MOUNT_POSITION, (uint8_t) sleep_mount_position_);
      break;
    case SETTING_BED:
      if (sleep_bed_height_ > 0) enqueue_command_(OpCode::WRITE, AttrId::SLEEP_BED_HEIGHT, sleep_bed_height_);
      break;
    case SETTING_CEILING:
      if (overhead_height_ > 0) enqueue_command_(OpCode::WRITE, AttrId::OVERHEAD_HEIGHT, overhead_height_);
      break;
    case SETTING_SLEEP_SIZE:
      if (sleep_zone_size_ > 0) enqueue_command_(OpCode::WRITE, AttrId::SLEEP_ZONE_SIZE, (uint32_t) sleep_zone_size_);
      break;
  }
}

template<typename T> static T load_pref(const std::string &key) {
  T value{};
  auto pref = global_preferences->make_preference<T>(fnv1_hash(key.c_str()));
  return pref.load(&value) ? value : T{};
}

// Until v2.7.1 what the card saved for a zone went by the zone's number (a
// slot's name and map by its slot). The first start with a newer version saves
// it under pref_key(), by the numbers the zones have at that moment. The old
// values stay in the flash, for a downgrade.
void FP2Component::take_over_zone_settings_() {
  auto done_pref = global_preferences->make_preference<bool>(fnv1_hash("fp2_zone_settings_by_id"));
  bool done = false;
  if (done_pref.load(&done)) return;
  const auto types = load_pref<MapZoneTypesPref>("fp2_map_zone_types");
  const auto colors = load_pref<MapZoneColorsPref>("fp2_map_zone_colors");
  for (FP2Zone *z : zones_) {
    const auto label = load_pref<MapZoneLabelPref>(z->slot ? "fp2_zone_slot_label_" + std::to_string(z->slot)
                                                           : "fp2_zone_label_" + std::to_string(z->id));
    MapZoneInfoPref info{};
    memcpy(info.label, label.label, sizeof(info.label));
    info.type = types.type[z->id];
    info.color = colors.color[z->id];
    if (info.label[0] != '\0' || info.type != 0 || info.color != 0) z->info_pref.save(&info);
    if (z->slot != 0) continue;
    const auto map = load_pref<MapZonePref>("fp2_map_zone_" + std::to_string(z->id));
    if (map.yaml_hash != 0) z->map_pref.save(&map);
  }
  // In the flash before the mark is: a power cut in between only repeats this.
  if (!global_preferences->sync()) return;
  done = true;
  done_pref.save(&done);
  global_preferences->sync();
}

void FP2Component::load_map_overrides_() {
  objects_pref_ = global_preferences->make_preference<MapObjectsPref>(fnv1_hash("fp2_map_objects"));
  if (!objects_pref_.load(&objects_) || objects_.count > MAP_OBJECTS_MAX) objects_ = MapObjectsPref{};
  for (size_t i = 0; i < objects_.count; i++) objects_.items[i].label[MAP_OBJECT_LABEL_MAX] = '\0';
  if (objects_.count) ESP_LOGI(TAG, "%u objects on the map (saved from the card)", (unsigned) objects_.count);
  yaml_settings_ = current_settings_();
  settings_pref_ = global_preferences->make_preference<MapSettingsPref>(fnv1_hash("fp2_map_settings"));
  MapSettingsPref saved_settings{};
  if (settings_pref_.load(&saved_settings) && saved_settings.yaml_hash != 0) {
    if (saved_settings.yaml_hash == settings_hash_(yaml_settings_)) {
      const uint8_t m = saved_settings.mask;
      if ((m & SETTING_PRESENCE) && saved_settings.presence_sensitivity >= 1 && saved_settings.presence_sensitivity <= 3)
        global_presence_sensitivity_ = saved_settings.presence_sensitivity;
      if ((m & SETTING_FALL) && saved_settings.fall_sensitivity <= 3) fall_detection_sensitivity_ = saved_settings.fall_sensitivity;
      if ((m & SETTING_SLEEP_POS) && saved_settings.sleep_mount_position <= 3) sleep_mount_position_ = saved_settings.sleep_mount_position;
      if (m & SETTING_BED) sleep_bed_height_ = saved_settings.sleep_bed_height;
      if (m & SETTING_CEILING) overhead_height_ = saved_settings.overhead_height;
      if (m & SETTING_SLEEP_SIZE) sleep_zone_size_ = saved_settings.sleep_zone_size;
      settings_mask_ = m;
      if (m) ESP_LOGI(TAG, "Using settings saved on the device (mask 0x%02X)", m);
    } else {
      ESP_LOGI(TAG, "YAML settings changed: ignoring the ones saved on the device");
    }
  }
  yaml_mounting_position_ = mounting_position_;
  yaml_left_right_reverse_ = left_right_reverse_;
  mount_pref_ = global_preferences->make_preference<MapMountPref>(fnv1_hash("fp2_map_mount"));
  MapMountPref saved_mount{};
  if (mount_pref_.load(&saved_mount) && saved_mount.yaml_hash != 0) {
    if (saved_mount.yaml_hash == mount_yaml_hash_() && saved_mount.mounting_position >= 1 && saved_mount.mounting_position <= 3) {
      mounting_position_ = saved_mount.mounting_position;
      left_right_reverse_ = saved_mount.left_right_reverse != 0;
      mount_overridden_ = true;
      if (mounting_position_sensor_ != nullptr) mounting_position_sensor_->publish_state(get_mounting_position_string_());
      ESP_LOGI(TAG, "Using the mount saved on the device: %s%s", get_mounting_position_string_(),
               left_right_reverse_ ? ", mirrored" : "");
    } else {
      ESP_LOGI(TAG, "YAML mount changed: ignoring the one saved on the device");
    }
  }
  for (int i = 0; i < 3; i++) {
    auto layer = static_cast<MapLayer>(i);
    LayerState &st = layer_state_[i];
    st.yaml_grid = layer_grid_(layer);
    st.yaml_has = layer_has_(layer);
    st.pref = global_preferences->make_preference<MapLayerPref>(fnv1_hash(MAP_LAYER_PREF_KEYS[i]));
    MapLayerPref saved{};
    const uint32_t yaml_hash = map_hash_(st.yaml_has ? st.yaml_grid : GridMap{}, st.yaml_has);
    if (st.pref.load(&saved) && saved.yaml_hash != 0) {
      if (saved.yaml_hash == yaml_hash) {
        layer_grid_(layer) = saved.grid;
        layer_has_(layer) = true;
        st.overridden = true;
        ESP_LOGI(TAG, "Using the %s grid saved on the device", MAP_LAYER_NAMES[i]);
      } else {
        ESP_LOGI(TAG, "YAML %s grid changed: ignoring the one saved on the device", MAP_LAYER_NAMES[i]);
      }
    }
  }
  for (FP2Zone *z : zones_) {
    z->info_pref = global_preferences->make_preference<MapZoneInfoPref>(fnv1_hash(z->pref_key("info").c_str()));
    z->map_pref = global_preferences->make_preference<MapZonePref>(fnv1_hash(z->pref_key("map").c_str()));
  }
  take_over_zone_settings_();
  for (FP2Zone *z : zones_) {
    MapZoneInfoPref info{};
    if (!z->info_pref.load(&info)) continue;
    z->color = info.color;
    info.label[ZONE_LABEL_MAX] = '\0';
    // The YAML has caught up with what was saved: from here it decides.
    const bool same_label = info.label[0] != '\0' && z->yaml_label == info.label;
    const bool same_type = info.type == z->yaml_type + 1;
    if (same_label) info.label[0] = '\0';
    if (same_type) info.type = 0;
    if (same_label || same_type) z->info_pref.save(&info);
    if (info.label[0] != '\0') {
      z->label = info.label;
      z->label_overridden = true;
      ESP_LOGI(TAG, "Zone %u is named '%s' (saved from the card)", z->id, z->label.c_str());
    }
    if (info.type == 1 || (info.type > 1 && zone_type_key(info.type - 1)[0] != '\0')) {
      z->type = info.type - 1;
      ESP_LOGI(TAG, "Zone %u: type %s (saved from the card)", z->id, z->type ? zone_type_key(z->type) : "none");
    }
  }
  for (FP2Zone *z : zones_) {
    MapZonePref saved{};
    if (z->map_pref.load(&saved) && saved.yaml_hash != 0) {
      if (saved.yaml_hash == map_hash_(z->yaml_grid, z->yaml_sensitivity) && saved.sensitivity >= 1 &&
          saved.sensitivity <= 3) {
        z->grid = saved.grid;
        z->sensitivity = saved.sensitivity;
        z->overridden = true;
        ESP_LOGI(TAG, "Using the zone %u map saved on the device", z->id);
      } else {
        ESP_LOGI(TAG, "YAML for zone %u changed: ignoring the map saved on the device", z->id);
      }
    }
  }
}

void FP2Component::persist_layer_(MapLayer layer) {
  LayerState &st = layer_state_[static_cast<int>(layer)];
  MapLayerPref p{};
  p.yaml_hash = map_hash_(st.yaml_has ? st.yaml_grid : GridMap{}, st.yaml_has);
  p.grid = layer_has_(layer) ? layer_grid_(layer) : GridMap{};
  st.overridden = true;
  st.pref.save(&p);
}

void FP2Component::persist_zone_(FP2Zone *zone) {
  MapZonePref p{};
  p.yaml_hash = map_hash_(zone->yaml_grid, zone->yaml_sensitivity);
  p.grid = zone->grid;
  p.sensitivity = zone->sensitivity;
  zone->overridden = true;
  zone->map_pref.save(&p);
}

void FP2Component::persist_zone_info_(FP2Zone *zone) {
  MapZoneInfoPref p{};
  if (zone->label_overridden) memcpy(p.label, zone->label.data(), zone->label.size());
  p.type = zone->type == zone->yaml_type ? 0 : zone->type + 1;  // the YAML type again clears the saved one
  p.color = zone->color;
  zone->info_pref.save(&p);
}

void FP2Component::apply_mount_(uint8_t mounting_position, bool left_right_reverse, bool persist) {
  mounting_position_ = mounting_position;
  left_right_reverse_ = left_right_reverse;
  if (persist) {
    MapMountPref p{};
    const bool is_yaml = mounting_position_ == yaml_mounting_position_ && left_right_reverse_ == yaml_left_right_reverse_;
    if (!is_yaml) {
      p.yaml_hash = mount_yaml_hash_();
      p.mounting_position = mounting_position_;
      p.left_right_reverse = left_right_reverse_ ? 1 : 0;
    }
    mount_overridden_ = !is_yaml;
    mount_pref_.save(&p);
  }
  // As at init: the mirror (0x0122), then the mount (0x0170). The grids keep
  // their cells, which are other places in the room with another mount.
  if (init_done_) {
    enqueue_command_(OpCode::WRITE, AttrId::LEFT_RIGHT_REVERSE, (uint8_t) (left_right_reverse_ ? 1 : 0));
    enqueue_command_(OpCode::WRITE, AttrId::WALL_CORNER_POS, mounting_position_);
  }
  if (mounting_position_sensor_ != nullptr) mounting_position_sensor_->publish_state(get_mounting_position_string_());
}

// Applies a layer to the radar now (if it has been initialised; otherwise the
// next init sends it) and publishes its grid text sensor.
void FP2Component::send_layer_(MapLayer layer) {
  static const AttrId ATTRS[3] = {AttrId::EDGE_MAP, AttrId::ENTRY_EXIT_MAP, AttrId::INTERFERENCE_MAP};
  GridMap grid = layer_has_(layer) ? layer_grid_(layer) : GridMap{};
  if (init_done_) {
    enqueue_command_blob2_(ATTRS[static_cast<int>(layer)], std::vector<uint8_t>(grid.begin(), grid.end()));
  }
  text_sensor::TextSensor *sensor = layer == MapLayer::EDGE   ? edge_label_grid_sensor_
                                    : layer == MapLayer::EXIT ? entry_exit_grid_sensor_
                                                              : interference_grid_sensor_;
  if (sensor != nullptr) sensor->publish_state(grid_to_hex_card_format(grid));
}

// A YAML zone, or a spare zone (zone_slots) that has an area.
bool FP2Component::zone_active_(const FP2Zone *zone) const {
  return zone->slot == 0 || std::any_of(zone->grid.begin(), zone->grid.end(), [](uint8_t b) { return b != 0; });
}

// The zone list (0x0202): byte[ID] = ID for each active zone; a 0 deletes it.
void FP2Component::send_zone_activation_() {
  std::vector<uint8_t> activations(32, 0);
  for (const FP2Zone *z : zones_)
    if (zone_active_(z))
      activations[z->id] = z->id;
  enqueue_command_blob2_(AttrId::ZONE_ACTIVATION_LIST, activations);
}

// 0x0152 [ID << 8 | type index], UINT16 as the stock app sends it. The
// caller checks that the radar runs (init burst, or init_done_).
void FP2Component::send_zone_type_(const FP2Zone *zone) {
  enqueue_command_(OpCode::WRITE, AttrId::DETECT_ZONE_TYPE, static_cast<uint16_t>((zone->id << 8) | zone->type));
}

void FP2Component::send_zone_(FP2Zone *zone, bool send_activation) {
  if (init_done_) {
    const bool active = zone_active_(zone);
    if (active) {
      std::vector<uint8_t> payload;
      payload.push_back(zone->id);
      payload.insert(payload.end(), zone->grid.begin(), zone->grid.end());
      enqueue_command_blob2_(AttrId::ZONE_MAP, payload);
      uint16_t sens_val = (zone->id << 8) | (zone->sensitivity & 0xFF);
      enqueue_command_(OpCode::WRITE, AttrId::ZONE_SENSITIVITY, sens_val);
      send_zone_type_(zone);
    }
    // A spare zone comes and goes with its area: the zone list adds it, or
    // deletes it, before its approach setting (as at init).
    if (zone->slot != 0 && send_activation)
      send_zone_activation_();
    if (active) {
      // A zone that was empty comes back with approach/away events on
      // (FW1 FUN_0000ca10 clears cfg+0xb01+id); restore per-zone setting.
      uint16_t close_away = static_cast<uint16_t>((zone->id << 8) | (zone->approach_sensor != nullptr ? 1 : 0));
      enqueue_command_(OpCode::WRITE, AttrId::ZONE_CLOSE_AWAY_ENABLE, close_away);
    }
  }
  // The radar forgets the zone without a last report (0x0202, or an empty
  // grid: FW1 FUN_0000ca10), also when somebody is in it.
  if (std::all_of(zone->grid.begin(), zone->grid.end(), [](uint8_t b) { return b == 0; }))
    zone->publish_empty();
  zone->publish_map(grid_to_hex_card_format(zone->grid));
}

void FP2Component::reset_map_to_yaml_() {
  ESP_LOGI(TAG, "Resetting the map to the YAML grids");
  for (int i = 0; i < 3; i++) {
    auto layer = static_cast<MapLayer>(i);
    LayerState &st = layer_state_[i];
    layer_grid_(layer) = st.yaml_grid;
    layer_has_(layer) = st.yaml_has;
    st.overridden = false;
    MapLayerPref cleared{};
    st.pref.save(&cleared);
    send_layer_(layer);
  }
  for (FP2Zone *z : zones_) {
    z->grid = z->yaml_grid;
    z->sensitivity = z->yaml_sensitivity;
    z->overridden = false;
    MapZonePref cleared{};
    z->map_pref.save(&cleared);
    z->label = z->yaml_label;
    z->label_overridden = false;
    z->type = z->yaml_type;
    persist_zone_info_(z);  // the color has no YAML version and stays
    send_zone_(z, false);
  }
  if (init_done_ && std::any_of(zones_.begin(), zones_.end(), [](const FP2Zone *z) { return z->slot != 0; }))
    send_zone_activation_();  // the spare zones are empty again: deleted on the radar
  if (mount_overridden_ || mounting_position_ != yaml_mounting_position_ || left_right_reverse_ != yaml_left_right_reverse_)
    apply_mount_(yaml_mounting_position_, yaml_left_right_reverse_, true);
  if (settings_mask_) {
    const uint8_t was = settings_mask_;
    global_presence_sensitivity_ = yaml_settings_.presence_sensitivity;
    fall_detection_sensitivity_ = yaml_settings_.fall_sensitivity;
    sleep_mount_position_ = yaml_settings_.sleep_mount_position;
    sleep_bed_height_ = yaml_settings_.sleep_bed_height;
    overhead_height_ = yaml_settings_.overhead_height;
    sleep_zone_size_ = yaml_settings_.sleep_zone_size;
    settings_mask_ = 0;
    MapSettingsPref cleared{};
    settings_pref_.save(&cleared);
    // A setting the YAML leaves unset (0) isn't sent: the radar keeps the
    // last value written, as at init.
    for (uint8_t bit = 1; bit < 64; bit <<= 1)
      if (was & bit) send_setting_(bit);
  }
  global_preferences->sync();
}

// 56 hex chars (card format, rows 0-13) OR 80 hex chars (full 20x16 radar grid) -> 40-byte radar grid.
static bool parse_card_hex_grid(const char *hex, GridMap &out, bool *is_full_20 = nullptr) {
  if (hex == nullptr) return false;
  const size_t len = strlen(hex);
  if (len != 56 && len != 80) return false;
  const int nbytes = static_cast<int>(len / 2);
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  out.fill(0);
  for (int i = 0; i < nbytes; i++) {
    int hi = nibble(hex[2 * i]), lo = nibble(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = (uint8_t) ((hi << 4) | lo);
  }
  if (is_full_20 != nullptr) *is_full_20 = (len == 80);
  return true;
}

// set_map_config: {"edge_grid": hex, "exit_grid": hex, "interference_grid": hex,
//   "zones": [{"index": 0, "grid": hex, "sensitivity": 1-3, "label": "Desk",
//              "color": 0-10, "type": "sofa_area"}]}
// or {"reset": true}. Grids may be 56 hex chars (14 rows) or 80 hex chars
// (full 20x16 radar grid). Every zone field is optional; an empty label goes
// back to the YAML name, and a type of "" or "none" clears the type.
// Everything is validated before anything changes. Responds with
// {"success": bool, "error": "...", "map": <json_get_map_data>}.
void FP2Component::apply_map_json_(const std::string &config, JsonObject root) {
  auto fail = [&](const char *msg) {
    ESP_LOGW(TAG, "set_map_config rejected: %s", msg);
    root["success"] = false;
    root["error"] = msg;
  };
  if (radar_update_busy_()) return fail("a radar firmware update is in progress");

  JsonDocument doc;
  if (deserializeJson(doc, config) != DeserializationError::Ok) return fail("config is not valid JSON");
  JsonObjectConst in = doc.as<JsonObjectConst>();
  if (in.isNull()) return fail("config must be a JSON object");

  if (in["reset"] | false) {
    reset_map_to_yaml_();
    root["success"] = true;
    json_get_map_data(root["map"].to<JsonObject>());
    return;
  }

  static const char *const KEYS[3] = {"edge_grid", "exit_grid", "interference_grid"};
  bool layer_set[3] = {false, false, false};
  bool layer_full[3] = {false, false, false};
  GridMap layer_new[3]{};
  for (int i = 0; i < 3; i++) {
    JsonVariantConst v = in[KEYS[i]];
    if (v.isNull()) continue;
    if (!v.is<const char *>() || !parse_card_hex_grid(v.as<const char *>(), layer_new[i], &layer_full[i]))
      return fail("grids must be 56- or 80-character hex strings");
    layer_set[i] = true;
  }

  struct ZoneChange {
    FP2Zone *zone;
    bool set_grid;
    bool full_grid;
    GridMap grid;
    uint8_t sensitivity;
    bool set_sensitivity;
    bool set_label;
    std::string label;
    bool set_color;
    uint8_t color;
    bool set_type;
    uint8_t type;
  };
  std::vector<ZoneChange> zone_changes;
  JsonVariantConst zones_v = in["zones"];
  if (!zones_v.isNull()) {
    if (!zones_v.is<JsonArrayConst>()) return fail("zones must be an array");
    for (JsonVariantConst z : zones_v.as<JsonArrayConst>()) {
      int idx = z["index"] | -1;
      if (idx < 0 || idx >= (int) zones_.size()) return fail("zone index out of range");
      ZoneChange c{zones_[idx], false, false, {}, zones_[idx]->sensitivity, false, false, {}, false, 0, false, 0};
      JsonVariantConst g = z["grid"];
      if (!g.isNull()) {
        if (!g.is<const char *>() || !parse_card_hex_grid(g.as<const char *>(), c.grid, &c.full_grid))
          return fail("zone grids must be 56- or 80-character hex strings");
        c.set_grid = true;
      }
      JsonVariantConst s = z["sensitivity"];
      if (!s.isNull()) {
        int sens = s | 0;
        if (sens < 1 || sens > 3) return fail("zone sensitivity must be 1 (low), 2 (medium) or 3 (high)");
        c.sensitivity = (uint8_t) sens;
        c.set_sensitivity = true;
      }
      JsonVariantConst l = z["label"];
      if (!l.isNull()) {
        if (!l.is<const char *>()) return fail("zone labels must be strings");
        std::string label = l.as<const char *>();
        const size_t first = label.find_first_not_of(" \t");
        label = first == std::string::npos ? "" : label.substr(first, label.find_last_not_of(" \t") - first + 1);
        if (label.size() > ZONE_LABEL_MAX) return fail("zone labels can be at most 31 bytes");
        for (char ch : label)
          if ((unsigned char) ch < 0x20) return fail("zone labels can't contain control characters");
        c.label = label;
        c.set_label = true;
      }
      JsonVariantConst col = z["color"];
      if (!col.isNull()) {
        const int v = col | -1;
        if (!col.is<int>() || v < 0 || v > 10) return fail("zone color must be 0 (automatic) to 10");
        c.color = (uint8_t) v;
        c.set_color = true;
      }
      JsonVariantConst ty = z["type"];
      if (!ty.isNull()) {
        const int t = ty.is<const char *>() ? zone_type_index(ty.as<const char *>()) : -1;
        if (t < 0) return fail("unknown zone type");
        c.type = (uint8_t) t;
        c.set_type = true;
      }
      zone_changes.push_back(c);
    }
  }
  // The mount: "wall", "left_corner" or "right_corner" (the map's own
  // "left_upper_corner" / "right_upper_corner" are accepted too).
  bool mount_set = false;
  uint8_t mount_new = mounting_position_;
  bool lr_new = left_right_reverse_;
  JsonVariantConst mv = in["mounting_position"];
  if (!mv.isNull()) {
    const char *m = mv.is<const char *>() ? mv.as<const char *>() : "";
    if (strcmp(m, "wall") == 0) mount_new = 0x01;
    else if (strcmp(m, "left_corner") == 0 || strcmp(m, "left_upper_corner") == 0) mount_new = 0x02;
    else if (strcmp(m, "right_corner") == 0 || strcmp(m, "right_upper_corner") == 0) mount_new = 0x03;
    else return fail("mounting_position must be wall, left_corner or right_corner");
    mount_set = true;
  }
  JsonVariantConst lv = in["left_right_reverse"];
  if (!lv.isNull()) {
    if (!lv.is<bool>()) return fail("left_right_reverse must be true or false");
    lr_new = lv.as<bool>();
    mount_set = true;
  }
  // "objects": the whole list, replacing the saved one: [{"type": "bed",
  //   "x": 0-63, "y": 0-79, "w": 1-64, "h": 1-80 (quarter metres in the radar
  //   grid), "rot": 0-3, "label": "..."}], at most MAP_OBJECTS_MAX.
  bool objects_set = false;
  MapObjectsPref objects_new{};
  JsonVariantConst ov = in["objects"];
  if (!ov.isNull()) {
    if (!ov.is<JsonArrayConst>()) return fail("objects must be an array");
    JsonArrayConst oa = ov.as<JsonArrayConst>();
    if (oa.size() > MAP_OBJECTS_MAX) return fail("at most 16 objects");
    for (JsonVariantConst o : oa) {
      MapObject &m = objects_new.items[objects_new.count];
      const char *type = o["type"] | "";
      size_t t = 0;
      while (t < MAP_OBJECT_TYPE_COUNT && strcmp(type, MAP_OBJECT_TYPES[t]) != 0) t++;
      if (t == MAP_OBJECT_TYPE_COUNT) return fail("unknown object type");
      const int x = o["x"] | -1, y = o["y"] | -1, w = o["w"] | -1, hh = o["h"] | -1, rot = o["rot"] | 0;
      if (x < 0 || x > 63 || y < 0 || y > 79 || w < 1 || w > 64 || hh < 1 || hh > 80 || rot < 0 || rot > 3)
        return fail("object position or size out of range");
      const char *label = o["label"] | "";
      const size_t len = strlen(label);
      if (len > MAP_OBJECT_LABEL_MAX) return fail("object names can be at most 15 bytes");
      for (size_t i = 0; i < len; i++)
        if ((unsigned char) label[i] < 0x20) return fail("object names can't contain control characters");
      m.type = (uint8_t) (t + 1);
      m.x = x;
      m.y = y;
      m.w = w;
      m.h = hh;
      m.rot = rot;
      memcpy(m.label, label, len);
      objects_new.count++;
    }
    objects_set = true;
  }
  // "settings": {"presence_sensitivity": 1-3, "fall_detection_sensitivity": 0-3,
  //   "sleep_mount_position": 0-3, "sleep_bed_height": 1-150 (cm),
  //   "overhead_height": 150-400 (cm), "sleep_zone_size": {"width": cm, "length": cm}}
  MapSettingsPref next = current_settings_();
  uint8_t settings_set = 0;
  JsonVariantConst sv = in["settings"];
  if (!sv.isNull()) {
    if (!sv.is<JsonObjectConst>()) return fail("settings must be an object");
    JsonObjectConst so = sv.as<JsonObjectConst>();
    auto int_in = [&](const char *key, int lo, int hi, int &out) -> int {
      JsonVariantConst v = so[key];
      if (v.isNull()) return 0;
      if (!v.is<int>()) return -1;
      out = v.as<int>();
      return (out < lo || out > hi) ? -1 : 1;
    };
    int v = 0, r;
    if ((r = int_in("presence_sensitivity", 1, 3, v)) < 0) return fail("presence_sensitivity must be 1 (low), 2 (medium) or 3 (high)");
    if (r) { next.presence_sensitivity = v; settings_set |= SETTING_PRESENCE; }
    if ((r = int_in("fall_detection_sensitivity", 0, 3, v)) < 0) return fail("fall_detection_sensitivity must be 0-3");
    if (r) { next.fall_sensitivity = v; settings_set |= SETTING_FALL; }
    if ((r = int_in("sleep_mount_position", 0, 3, v)) < 0) return fail("sleep_mount_position must be 0-3");
    if (r) { next.sleep_mount_position = v; settings_set |= SETTING_SLEEP_POS; }
    if ((r = int_in("sleep_bed_height", 1, 150, v)) < 0) return fail("sleep_bed_height must be 1-150 cm");
    if (r) { next.sleep_bed_height = v; settings_set |= SETTING_BED; }
    if ((r = int_in("overhead_height", 150, 400, v)) < 0) return fail("overhead_height must be 150-400 cm");
    if (r) { next.overhead_height = v; settings_set |= SETTING_CEILING; }
    JsonVariantConst zs = so["sleep_zone_size"];
    if (!zs.isNull()) {
      const int w = zs["width"] | -1, l = zs["length"] | -1;
      if (w < 50 || w > 1000 || l < 50 || l > 1000) return fail("sleep_zone_size needs width and length of 50-1000 cm");
      next.sleep_zone_size = (static_cast<uint32_t>(w) << 16) | static_cast<uint32_t>(l);
      settings_set |= SETTING_SLEEP_SIZE;
    }
  }
  if (!layer_set[0] && !layer_set[1] && !layer_set[2] && zone_changes.empty() && !mount_set && !settings_set && !objects_set)
    return fail("nothing to change");
  if (objects_set) {
    objects_ = objects_new;
    objects_pref_.save(&objects_);
    ESP_LOGI(TAG, "%u objects set from Home Assistant", (unsigned) objects_.count);
  }
  if (settings_set) {
    global_presence_sensitivity_ = next.presence_sensitivity;
    fall_detection_sensitivity_ = next.fall_sensitivity;
    sleep_mount_position_ = next.sleep_mount_position;
    sleep_bed_height_ = next.sleep_bed_height;
    overhead_height_ = next.overhead_height;
    sleep_zone_size_ = next.sleep_zone_size;
    // A setting set back to its YAML value is no longer saved.
    const MapSettingsPref &y = yaml_settings_;
    auto mark = [&](uint8_t bit, bool differs) { settings_mask_ = differs ? (settings_mask_ | bit) : (settings_mask_ & ~bit); };
    if (settings_set & SETTING_PRESENCE) mark(SETTING_PRESENCE, next.presence_sensitivity != y.presence_sensitivity);
    if (settings_set & SETTING_FALL) mark(SETTING_FALL, next.fall_sensitivity != y.fall_sensitivity);
    if (settings_set & SETTING_SLEEP_POS) mark(SETTING_SLEEP_POS, next.sleep_mount_position != y.sleep_mount_position);
    if (settings_set & SETTING_BED) mark(SETTING_BED, next.sleep_bed_height != y.sleep_bed_height);
    if (settings_set & SETTING_CEILING) mark(SETTING_CEILING, next.overhead_height != y.overhead_height);
    if (settings_set & SETTING_SLEEP_SIZE) mark(SETTING_SLEEP_SIZE, next.sleep_zone_size != y.sleep_zone_size);
    MapSettingsPref p = next;
    p.mask = settings_mask_;
    p.yaml_hash = settings_mask_ ? settings_hash_(yaml_settings_) : 0;
    settings_pref_.save(&p);
    for (uint8_t bit = 1; bit < 64; bit <<= 1)
      if (settings_set & bit) send_setting_(bit);
    ESP_LOGI(TAG, "Settings set from Home Assistant (saved mask 0x%02X)", settings_mask_);
  }
  if (mount_set) {
    apply_mount_(mount_new, lr_new, true);
    ESP_LOGI(TAG, "Mount set from Home Assistant: %s%s", get_mounting_position_string_(), left_right_reverse_ ? ", mirrored" : "");
  }

  // Apply, save, send. The 56-char card format covers rows 0-13 (0-7 m); keep
  // rows 14-19 of the current grid unless a full 80-char (20x16) grid was sent.
  auto keep_far_rows = [](GridMap &dst, const GridMap &cur) { std::copy(cur.begin() + 28, cur.end(), dst.begin() + 28); };
  for (int i = 0; i < 3; i++) {
    if (!layer_set[i]) continue;
    auto layer = static_cast<MapLayer>(i);
    if (!layer_full[i] && layer_has_(layer)) keep_far_rows(layer_new[i], layer_grid_(layer));
    layer_grid_(layer) = layer_new[i];
    layer_has_(layer) = true;
    persist_layer_(layer);
    send_layer_(layer);
    ESP_LOGI(TAG, "%s grid set from Home Assistant", MAP_LAYER_NAMES[i]);
  }
  for (auto &c : zone_changes) {
    if (c.set_label) {
      // An empty name, or the YAML one, clears the saved name.
      c.zone->label_overridden = !c.label.empty() && c.label != c.zone->yaml_label;
      c.zone->label = c.zone->label_overridden ? c.label : c.zone->yaml_label;
      ESP_LOGI(TAG, "Zone %u named '%s' from Home Assistant", c.zone->id, c.zone->label.c_str());
    }
    if (c.set_color) c.zone->color = c.color;
    if (c.set_type) {
      c.zone->type = c.type;
      ESP_LOGI(TAG, "Zone %u type set from Home Assistant: %s", c.zone->id, c.type ? zone_type_key(c.type) : "none");
      // send_zone_ below sends it with the map; otherwise only the type.
      if (!c.set_grid && !c.set_sensitivity && init_done_ && zone_active_(c.zone)) send_zone_type_(c.zone);
    }
    if (c.set_label || c.set_color || c.set_type) persist_zone_info_(c.zone);
    if (!c.set_grid && !c.set_sensitivity)
      continue;  // a rename only: the radar's map is unchanged
    if (c.set_grid) {
      if (!c.full_grid) keep_far_rows(c.grid, c.zone->grid);
      c.zone->grid = c.grid;
    }
    c.zone->sensitivity = c.sensitivity;
    persist_zone_(c.zone);
    send_zone_(c.zone);
    ESP_LOGI(TAG, "Zone %u map set from Home Assistant", c.zone->id);
  }
  global_preferences->sync();

  root["success"] = true;
  json_get_map_data(root["map"].to<JsonObject>());
}

// --- Radar OTA (XMODEM-1K) ---

void FP2RadarOtaButton::press_action() {
  if (this->parent_ != nullptr) {
    this->parent_->trigger_radar_ota();
  }
}

void FP2RadarFwStageButton::press_action() {
  if (this->parent_ != nullptr) {
    this->parent_->trigger_radar_fw_stage();
  }
}

void FP2ResetRadarButton::press_action() {
  if (this->parent_ != nullptr) {
    this->parent_->trigger_reset_radar();
  }
}

void FP2RebootSensorButton::press_action() {
  if (this->parent_ != nullptr) {
    this->parent_->trigger_reboot_sensor();
  }
}

#ifdef USE_RADAR_FW_HTTP
// FreeRTOS task entry point. The download can spend 10+ s inside
// esp_http_client_open() (TLS handshake + crypto), which starves the
// idle task if run directly from press_action on the API task. Moving
// it to its own task lets FreeRTOS keep the idle task watchdog fed
// while blocking socket I/O naturally yields via lwIP.
void FP2Component::fw_stage_task_entry_(void *arg) {
  auto *self = static_cast<FP2Component *>(arg);

  ESP_LOGW(TAG, "=== Firmware staging task started ===");
  uint32_t existing = self->ota_detect_firmware_size_();
  if (existing > 0) {
    ESP_LOGI(TAG, "Stage firmware: valid firmware already on flash (%" PRIu32 " bytes). Re-downloading...", existing);
  }

  bool ok = self->ota_download_firmware_();
  if (ok) {
    uint32_t size = self->ota_detect_firmware_size_();
    ESP_LOGW(TAG, "Firmware staged: %" PRIu32 " bytes written to flash. Ready for OTA.", size);
  } else {
    ESP_LOGE(TAG, "Firmware staging failed");
  }

  self->stage_ok_ = ok;
  self->fw_stage_task_running_ = false;
  ESP_LOGI(TAG, "Firmware staging task finished");
  vTaskDelete(nullptr);
}
#endif

void FP2Component::trigger_radar_fw_stage() {
#ifdef USE_RADAR_FW_HTTP
  std::string url = radar_firmware_url_;
  std::string md5;
  uint32_t size = 0;
#ifdef USE_FP2_RADAR_UPDATE
  // Without a fixed radar_firmware_url, stage the manifest's image.
  if (url.empty() && !manifest_fw_url_.empty()) {
    url = manifest_fw_url_;
    md5 = manifest_md5_;
    size = manifest_size_;
  }
#endif
  if (url.empty()) {
    ESP_LOGE(TAG, "Stage firmware: no radar_firmware_url configured and no manifest loaded");
    return;
  }
  start_fw_stage_(url, md5, size);
#else
  ESP_LOGE(TAG, "Stage firmware: HTTP download not available (radar_firmware_url not configured at build time)");
#endif
}

bool FP2Component::start_fw_stage_(const std::string &url, const std::string &md5, uint32_t size) {
#ifdef USE_RADAR_FW_HTTP
  if (fw_stage_task_running_) {
    ESP_LOGW(TAG, "Stage firmware: download already in progress, ignoring press");
    return false;
  }
  if (ota_transfer_task_running_ || ota_state_ != OtaState::IDLE) {
    ESP_LOGW(TAG, "Stage firmware: radar OTA in progress — staging would erase the image being sent; ignoring");
    return false;
  }
#ifdef USE_FP2_RADAR_UPDATE
  if (manifest_task_running_) {
    ESP_LOGW(TAG, "Stage firmware: firmware manifest check in progress, try again in a few seconds");
    return false;
  }
#endif

  stage_url_ = url;
  stage_md5_ = md5;
  stage_size_ = size;
  stage_ok_ = false;
  stage_progress_pct_ = 0;

  // Spawn a background task so the API task returns immediately and the
  // TLS handshake / HTTPS read loop doesn't starve the idle task.
  //   stack=8 KB is enough for mbedTLS + lwIP in a slim caller
  //   priority=tskIDLE_PRIORITY+1 keeps it below the main loop so
  //     sensor publishing stays responsive during download
  fw_stage_task_running_ = true;
  BaseType_t ok = xTaskCreate(
      &FP2Component::fw_stage_task_entry_, "fp2_fw_stage", 8192,
      this, tskIDLE_PRIORITY + 1, nullptr);
  if (ok != pdPASS) {
    ESP_LOGE(TAG, "Stage firmware: failed to create download task");
    fw_stage_task_running_ = false;
    return false;
  }
  ESP_LOGI(TAG, "Stage firmware: download started in background task");
  return true;
#else
  return false;
#endif
}

void FP2Component::ota_send_trigger_frame_() {
  // Send OTA_SET_FLAG (SubID=0x0127 BOOL=true) as a raw frame, bypassing the
  // command queue: the UART belongs to the OTA task by now. The retries and
  // the ACK wait are in ota_trigger_and_handshake_().
  write_frame_(OpCode::WRITE, next_tx_seq_++, {0x01, 0x27, 0x04 /* BOOL */, 0x01 /* true */});
  ESP_LOGD(TAG, "TX: op=2 SubID=0x0127 len=4");
  flush();
}

// The radar's debug text must be off before the trigger: the 'C' in its
// "FrameCount" would pass for the receiver's 'C', and the update would start
// without the reset. Waits for the ACK. False: text may still be coming.
// A radar that is down sends nothing, and one that already waits for an image
// sends only 'C': neither is a reason to stop.
bool FP2Component::ota_stop_radar_text_() {
  if (!ota_radar_text_on_)
    return true;
  for (uint8_t attempt = 1; attempt <= OTA_TRIGGER_TRIES; attempt++) {
    write_frame_(OpCode::WRITE, next_tx_seq_++, {0x09, 0x01, 0x00 /* UINT8 */, 0x00});
    flush();
    uint8_t win[14] = {0};  // last 14 bytes: the size of an ACK frame
    bool running = false;
    const uint32_t start = millis();
    while (millis() - start < 1000) {
      while (available()) {
        uint8_t b;
        read_byte(&b);
        running |= b != 'C';
        memmove(win, win + 1, sizeof(win) - 1);
        win[sizeof(win) - 1] = b;
        const uint16_t crc = crc16(win, 12);
        if (win[0] == 0x55 && win[1] == 0x00 && win[2] == 0x01 && win[4] == (uint8_t) OpCode::ACK && win[8] == 0x09 &&
            win[9] == 0x01 && win[11] == 0x00 && win[12] == (crc & 0xFF) && win[13] == (crc >> 8)) {
          vTaskDelay(pdMS_TO_TICKS(200));  // a line it had already started
          return true;
        }
      }
      vTaskDelay(pdMS_TO_TICKS(5));
    }
    if (!running)
      return true;
  }
  ESP_LOGE(TAG, "[xfer] the radar didn't confirm that its debug text is off");
  return false;
}

// Stock's trigger (CONFIRMED in fp2_aqara_fw1.bin): OtaTrigger_Write_0127
// (0x400e6e8c) sends 0x0127 every 3 s, up to 3 times (0x400e6f04). On the
// radar's status-0 ACK (0x400e6cc4) it clears its TX queue, pulses NRESET low
// for 10 ms (0x400e7694) and starts XMODEM on the 'C' handshake. Earlier
// builds sent 0x0127 once and started on the running app's 'C' instead; if a
// 'C' pair arrives before any ACK, that path is still taken.
bool FP2Component::ota_trigger_and_handshake_() {
  while (available()) {
    uint8_t drop;
    read_byte(&drop);
  }

  uint8_t win[14] = {0};  // last 14 bytes: the size of an ACK frame
  uint32_t c_count = 0, last_c = 0, sof_count = 0;
  bool acked = false;
  uint32_t t_trigger = millis();
  uint32_t t_ack = 0;

  // Returns true when two 'C' bytes >= 500 ms apart have been seen.
  auto feed = [&](uint8_t b) -> bool {
    memmove(win, win + 1, sizeof(win) - 1);
    win[sizeof(win) - 1] = b;
    if (b == 0x55)
      sof_count++;
    if (!acked && win[0] == 0x55 && win[1] == 0x00 && win[2] == 0x01 && win[4] == (uint8_t) OpCode::ACK &&
        win[5] == 0x00 && win[6] == 0x04 && win[8] == 0x01 && win[9] == 0x27 && win[10] == 0x00) {
      uint16_t crc = crc16(win, 12);
      if (win[12] == (crc & 0xFF) && win[13] == (crc >> 8)) {
        if (win[11] == 0) {
          acked = true;
          t_ack = millis();
          ESP_LOGI(TAG, "[xfer] radar ACKed 0x0127 (status 0) after %" PRIu32 " ms", t_ack - t_trigger);
        } else {
          ESP_LOGW(TAG, "[xfer] radar ACKed 0x0127 with status %u", win[11]);
        }
      }
    }
    if (b == 'C') {
      uint32_t now = millis();
      if (c_count == 0 || now - last_c >= 500) {
        c_count++;
        last_c = now;
        ESP_LOGI(TAG, "[xfer] handshake 'C' #%" PRIu32 " at %" PRIu32 " ms after the trigger%s", c_count,
                 now - t_trigger, acked ? "" : " (no ACK yet)");
      }
    }
    return c_count >= 2;
  };

  // 0. A radar that says nothing may be asking for an image: it was reset after
  // 0x0127, and then only the ESP32 restarted, or nobody answered. Its
  // bootloader sends 'C' and has no use for a trigger, so listen first. (After
  // a power cut it runs its factory backup: the bootloader clears the request
  // before it erases the apps.)
  if (last_heartbeat_millis_ == 0 || t_trigger - last_radar_frame_millis_ >= OTA_SILENT_MS) {
    ESP_LOGI(TAG, "[xfer] radar silent: listening for its 'C' before the trigger");
    while (sof_count == 0 && millis() - t_trigger < OTA_HANDSHAKE_TIMEOUT_MS) {
      while (available()) {
        uint8_t b;
        read_byte(&b);
        if (feed(b)) {
          ESP_LOGW(TAG, "[xfer] the radar is waiting for an image: starting without a trigger");
          return true;
        }
      }
      vTaskDelay(pdMS_TO_TICKS(10));
    }
    t_trigger = millis();
  }

  // 1. Trigger, retried like stock until the ACK arrives.
  for (uint8_t attempt = 1; attempt <= OTA_TRIGGER_TRIES && !acked; attempt++) {
    ota_send_trigger_frame_();
    ESP_LOGI(TAG, "[xfer] 0x0127 trigger sent (try %u/%u)", attempt, OTA_TRIGGER_TRIES);
    uint32_t t0 = millis();
    while (!acked && millis() - t0 < OTA_TRIGGER_RETRY_MS) {
      while (available()) {
        uint8_t b;
        read_byte(&b);
        if (feed(b)) {
          ESP_LOGW(TAG, "[xfer] 'C' handshake from the running app before any ACK: starting without a reset");
          return true;
        }
      }
      vTaskDelay(pdMS_TO_TICKS(5));
    }
  }

  // 2. Stock pulses NRESET after the ACK; the radar restarts into its receiver.
  if (acked && reset_pin_ != nullptr) {
    reset_pin_->digital_write(false);
    vTaskDelay(pdMS_TO_TICKS(OTA_TRIGGER_RESET_MS));
    reset_pin_->digital_write(true);
    ESP_LOGI(TAG, "[xfer] NRESET pulsed for %" PRIu32 " ms, waiting for 'C'", OTA_TRIGGER_RESET_MS);
    c_count = 0;  // only count 'C' from the restarted radar
  } else if (!acked) {
    ESP_LOGW(TAG, "[xfer] no ACK for 0x0127 after %u tries; waiting for 'C' without a reset", OTA_TRIGGER_TRIES);
  }

  // 3. Handshake.
  uint32_t t_wait = millis();
  while (millis() - t_wait < OTA_HANDSHAKE_TIMEOUT_MS) {
    while (available()) {
      uint8_t b;
      read_byte(&b);
      if (feed(b)) {
        ESP_LOGI(TAG, "[xfer] handshake confirmed %" PRIu32 " ms after %s", millis() - t_wait,
                 acked ? "the reset" : "the last trigger");
        return true;
      }
    }
    vTaskDelay(pdMS_TO_TICKS(10));
  }
  ESP_LOGE(TAG, "[xfer] no XMODEM handshake within %" PRIu32 " s (ACK: %s, 'C' bytes: %" PRIu32
           ", protocol frames seen: %" PRIu32 ")",
           OTA_HANDSHAKE_TIMEOUT_MS / 1000, acked ? "yes" : "no", c_count, sof_count);
  return false;
}

uint16_t FP2Component::xmodem_crc16_(const uint8_t *data, size_t len) {
  uint16_t crc = 0x0000;
  for (size_t i = 0; i < len; i++) {
    crc ^= (uint16_t)data[i] << 8;
    for (int j = 0; j < 8; j++) {
      if (crc & 0x8000)
        crc = (crc << 1) ^ 0x1021;
      else
        crc = crc << 1;
    }
  }
  return crc;
}

uint32_t FP2Component::ota_detect_firmware_size_() {
  if (mcu_ota_partition_ == nullptr) {
    ESP_LOGE(TAG, "OTA: mcu_ota partition not available (custom partition table required)");
    return 0;
  }

  // Validate the firmware starts with TI MSTR magic header
  uint8_t magic[4];
  esp_err_t err = esp_partition_read(mcu_ota_partition_, 0, magic, 4);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "OTA: cannot read mcu_ota partition (err=0x%x)", err);
    return 0;
  }

  // TI IWR6843 firmware starts with "MSTR" (0x4D535452).
  // Distinguish three cases:
  //   - all 0xFF  -> partition is empty (fresh erase, nothing to stage yet)
  //   - all 0x00  -> partition was wiped but not erased properly
  //   - anything else -> garbage / corrupted / wrong file was written
  bool all_ff = magic[0] == 0xFF && magic[1] == 0xFF && magic[2] == 0xFF && magic[3] == 0xFF;
  bool all_00 = magic[0] == 0x00 && magic[1] == 0x00 && magic[2] == 0x00 && magic[3] == 0x00;
  if (all_ff) {
    ESP_LOGI(TAG, "OTA: mcu_ota partition is empty — no staged firmware");
    return 0;
  }
  if (all_00) {
    ESP_LOGW(TAG, "OTA: mcu_ota partition is all zeros — needs re-erase before use");
    return 0;
  }
  if (magic[0] != 'M' || magic[1] != 'S' || magic[2] != 'T' || magic[3] != 'R') {
    ESP_LOGE(TAG, "OTA: staged data looks corrupted — expected MSTR header, got %02x %02x %02x %02x. Re-stage to recover.",
             magic[0], magic[1], magic[2], magic[3]);
    return 0;
  }

  // Find the end of the data: the last non-0xFF byte in the partition.
  std::vector<uint8_t> buf(4096);
  uint32_t data_end = 0;
  uint32_t offset = mcu_ota_partition_->size;
  while (offset > 0 && data_end == 0) {
    uint32_t chunk = std::min<uint32_t>(buf.size(), offset);
    offset -= chunk;
    err = esp_partition_read(mcu_ota_partition_, offset, buf.data(), chunk);
    if (err != ESP_OK) {
      ESP_LOGE(TAG, "OTA: partition read error at offset %u: %s", (unsigned) offset, esp_err_to_name(err));
      return 0;
    }
    for (int i = (int) chunk - 1; i >= 0; i--) {
      if (buf[i] != 0xFF) {
        data_end = offset + i + 1;
        break;
      }
    }
  }

  // The image must end with the Aqara trailer: "www.aqara.com" + LE CRC32 of
  // all preceding bytes. A truncated download, or a smaller image staged over
  // a larger one, fails this check.
  static const char MARKER[] = "www.aqara.com";
  const uint32_t TRAILER_LEN = 13 + 4;
  if (data_end < TRAILER_LEN + XMODEM_BLOCK_SIZE) {
    ESP_LOGE(TAG, "OTA: staged image too small (%u bytes)", (unsigned) data_end);
    return 0;
  }
  // If the CRC's top byte(s) happen to be 0xFF, the scan above stopped short
  // of them; look up to 3 bytes further for the marker.
  uint8_t trailer[TRAILER_LEN];
  bool found = false;
  for (uint32_t extra = 0; extra < 4 && data_end + extra <= mcu_ota_partition_->size; extra++) {
    err = esp_partition_read(mcu_ota_partition_, data_end + extra - TRAILER_LEN, trailer, TRAILER_LEN);
    if (err == ESP_OK && memcmp(trailer, MARKER, 13) == 0) {
      data_end += extra;
      found = true;
      break;
    }
  }
  if (!found) {
    ESP_LOGE(TAG, "OTA: no 'www.aqara.com' trailer at end of staged data (offset %u) — "
             "image is truncated, stale or not an FP2 radar image. Re-stage it.",
             (unsigned) (data_end - TRAILER_LEN));
    return 0;
  }
  uint32_t stored_crc = (uint32_t) trailer[13] | ((uint32_t) trailer[14] << 8) |
                        ((uint32_t) trailer[15] << 16) | ((uint32_t) trailer[16] << 24);

  uint32_t crc = 0;
  const uint32_t crc_len = data_end - 4;
  for (uint32_t off = 0; off < crc_len; off += buf.size()) {
    uint32_t chunk = std::min<uint32_t>(buf.size(), crc_len - off);
    err = esp_partition_read(mcu_ota_partition_, off, buf.data(), chunk);
    if (err != ESP_OK) {
      ESP_LOGE(TAG, "OTA: partition read error at offset %u: %s", (unsigned) off, esp_err_to_name(err));
      return 0;
    }
    crc = crc32_update(crc, buf.data(), chunk);
    if ((off & 0xFFFF) == 0)
      feed_wdt_if_loop_task_();
  }
  if (crc != stored_crc) {
    ESP_LOGE(TAG, "OTA: staged image CRC32 mismatch (computed %08X, trailer says %08X) — re-stage it",
             (unsigned) crc, (unsigned) stored_crc);
    return 0;
  }

  // Transfer whole XMODEM blocks; the tail of the last block is flash 0xFF,
  // as in stock.
  uint32_t size = ((data_end + XMODEM_BLOCK_SIZE - 1) / XMODEM_BLOCK_SIZE) * XMODEM_BLOCK_SIZE;
  ESP_LOGI(TAG, "OTA: staged image OK: %u bytes, CRC32 %08X", (unsigned) data_end, (unsigned) crc);
  return size;
}

#ifdef USE_RADAR_FW_HTTP
bool FP2Component::ota_download_firmware_() {
  if (mcu_ota_partition_ == nullptr) {
    ESP_LOGE(TAG, "OTA: mcu_ota partition not available (custom partition table required)");
    return false;
  }
  if (stage_url_.empty()) {
    ESP_LOGE(TAG, "OTA: no firmware URL to download");
    return false;
  }

  ESP_LOGI(TAG, "OTA: downloading firmware from %s", stage_url_.c_str());

  esp_http_client_config_t config = {};
  config.url = stage_url_.c_str();
  config.timeout_ms = 30000;
  config.buffer_size = 4096;
  config.crt_bundle_attach = esp_crt_bundle_attach;  // HTTPS via mbedTLS cert bundle

  esp_http_client_handle_t client = esp_http_client_init(&config);
  if (client == nullptr) {
    ESP_LOGE(TAG, "OTA: failed to init HTTP client");
    return false;
  }

  esp_err_t err = esp_http_client_open(client, 0);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "OTA: HTTP open failed (0x%x)", err);
    esp_http_client_cleanup(client);
    return false;
  }

  int content_length = esp_http_client_fetch_headers(client);
  int status = esp_http_client_get_status_code(client);
  if (status != 200) {
    ESP_LOGE(TAG, "OTA: HTTP status %d", status);
    esp_http_client_close(client);
    esp_http_client_cleanup(client);
    return false;
  }

  if (content_length <= 0) {
    ESP_LOGE(TAG, "OTA: unknown content length");
    esp_http_client_close(client);
    esp_http_client_cleanup(client);
    return false;
  }

  if ((uint32_t)content_length > mcu_ota_partition_->size) {
    ESP_LOGE(TAG, "OTA: firmware too large (%d bytes, partition is %u)",
             content_length, (unsigned) mcu_ota_partition_->size);
    esp_http_client_close(client);
    esp_http_client_cleanup(client);
    return false;
  }
  // Checked before anything is erased, so a wrong file leaves the staged image alone.
  if (stage_size_ != 0 && (uint32_t) content_length != stage_size_) {
    ESP_LOGE(TAG, "OTA: server sent %d bytes, the manifest says %" PRIu32 " — not staging it", content_length,
             stage_size_);
    esp_http_client_close(client);
    esp_http_client_cleanup(client);
    return false;
  }

  ESP_LOGI(TAG, "OTA: firmware size %d bytes, erasing the whole mcu_ota partition...", content_length);

  // Erase the WHOLE partition, not just content_length: a smaller image staged
  // over a larger one must not leave the old tail behind. 64 KB chunks with a
  // pause between them: nothing else runs while the flash erases one (100 to
  // 300 ms), and with 1 ms in between the main loop's watchdog struck on a
  // sensor with people in the room.
  uint32_t erase_size = mcu_ota_partition_->size;
  const uint32_t ERASE_CHUNK = 64 * 1024;
  for (uint32_t off = 0; off < erase_size; off += ERASE_CHUNK) {
    uint32_t this_chunk = std::min(ERASE_CHUNK, erase_size - off);
    err = esp_partition_erase_range(mcu_ota_partition_, off, this_chunk);
    if (err != ESP_OK) {
      ESP_LOGE(TAG, "OTA: partition erase failed at offset %" PRIu32 " (0x%x)", off, err);
      esp_http_client_close(client);
      esp_http_client_cleanup(client);
      return false;
    }
    feed_wdt_if_loop_task_();
    delay(50);  // the main loop's turn
    if ((off & 0xfffff) == 0) {
      ESP_LOGI(TAG, "OTA: erased %" PRIu32 "/%" PRIu32 " bytes", off + this_chunk, erase_size);
    }
  }

  // Stream firmware to flash in chunks. Heap buffer: this runs on the 8 KB
  // staging task stack next to mbedTLS.
  std::vector<uint8_t> buf(4096);
  uint32_t written = 0;
  bool header_validated = false;
  int last_pct = -1;
  md5_context_t md5_ctx;
  esp_rom_md5_init(&md5_ctx);

  while (written < (uint32_t)content_length) {
    int to_read = std::min((int) buf.size(), content_length - (int) written);
    int read = esp_http_client_read(client, (char *) buf.data(), to_read);
    if (read <= 0) {
      ESP_LOGE(TAG, "OTA: download stalled at %u/%d bytes", (unsigned) written, content_length);
      esp_http_client_close(client);
      esp_http_client_cleanup(client);
      esp_partition_erase_range(mcu_ota_partition_, 0, 4096);  // leave no partial image
      return false;
    }

    // Validate MSTR header on first chunk
    if (!header_validated) {
      if (read < 4 || buf[0] != 'M' || buf[1] != 'S' || buf[2] != 'T' || buf[3] != 'R') {
        ESP_LOGE(TAG, "OTA: downloaded file has invalid header (expected MSTR)");
        esp_http_client_close(client);
        esp_http_client_cleanup(client);
        esp_partition_erase_range(mcu_ota_partition_, 0, 4096);  // leave no partial image
        return false;
      }
      header_validated = true;
    }

    err = esp_partition_write(mcu_ota_partition_, written, buf.data(), read);
    if (err != ESP_OK) {
      ESP_LOGE(TAG, "OTA: partition write failed at offset %u (%s)", (unsigned) written, esp_err_to_name(err));
      esp_http_client_close(client);
      esp_http_client_cleanup(client);
      esp_partition_erase_range(mcu_ota_partition_, 0, 4096);  // leave no partial image
      return false;
    }

    esp_rom_md5_update(&md5_ctx, buf.data(), read);
    written += read;
    int pct = (int)(written * 100 / content_length);
    stage_progress_pct_ = (uint8_t) pct;
    if (pct / 10 != last_pct / 10) {
      ESP_LOGI(TAG, "OTA: download %d%% (%" PRIu32 "/%d bytes)", pct, written, content_length);
      last_pct = pct;
    }

    // The main loop's turn after every chunk. HTTPS reads + flash writes
    // together can starve it past the 5s task watchdog timeout.
    feed_wdt_if_loop_task_();
    delay(5);
  }

  esp_http_client_close(client);
  esp_http_client_cleanup(client);

  if (!stage_md5_.empty()) {
    uint8_t digest[16];
    esp_rom_md5_final(digest, &md5_ctx);
    char hex[33];
    for (int i = 0; i < 16; i++)
      snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    if (!str_equals_case_insensitive(stage_md5_, std::string(hex))) {
      ESP_LOGE(TAG, "OTA: MD5 mismatch (got %s, expected %s) — erasing the download", hex, stage_md5_.c_str());
      esp_partition_erase_range(mcu_ota_partition_, 0, 4096);
      return false;
    }
    ESP_LOGI(TAG, "OTA: MD5 OK (%s)", hex);
  }

  // Verify the whole image (trailer + CRC32). If it doesn't verify, wipe the
  // first sector so nothing that looks like an image is left behind.
  if (written != (uint32_t) content_length || ota_detect_firmware_size_() == 0) {
    ESP_LOGE(TAG, "OTA: staged image failed verification — erasing it");
    esp_partition_erase_range(mcu_ota_partition_, 0, 4096);
    return false;
  }

  ESP_LOGI(TAG, "OTA: firmware downloaded and verified (%u bytes)", (unsigned) written);
  return true;
}
#endif  // USE_RADAR_FW_HTTP

void FP2Component::trigger_radar_ota() {
  if (radar_update_busy_()) {
    ESP_LOGW(TAG, "Radar OTA refused: firmware staging or OTA already in progress");
    return;
  }

  ESP_LOGW(TAG, "=== Radar OTA: validating staged firmware ===");

  // Full validation (trailer + CRC32). Never download here: that would run a
  // TLS session on the main loop. Staging is its own button/background task.
  ota_firmware_size_ = ota_detect_firmware_size_();

  if (ota_firmware_size_ == 0) {
    ESP_LOGE(TAG, "OTA ABORTED: no complete, verified radar image in mcu_ota.");
    if (radar_firmware_url_.empty()) {
      ESP_LOGE(TAG, "Write radar_firmware.bin to 0x433000 over serial, or configure 'radar_firmware_url' "
               "and press Stage Radar Firmware first (see docs/radar-ota.md).");
    } else {
      ESP_LOGE(TAG, "Press Stage Radar Firmware, wait for 'Firmware staged', then press this again.");
    }
    return;
  }

  // Sanity check firmware size
  if (ota_firmware_size_ < 1024) {
    ESP_LOGE(TAG, "OTA ABORTED: firmware too small (%" PRIu32 " bytes)", ota_firmware_size_);
    return;
  }
  if (mcu_ota_partition_ == nullptr ||
      ota_firmware_size_ > mcu_ota_partition_->size) {
    ESP_LOGE(TAG, "OTA ABORTED: firmware too large or partition missing (%" PRIu32 " bytes)",
             ota_firmware_size_);
    return;
  }

  uint32_t blocks = ota_firmware_size_ / XMODEM_BLOCK_SIZE;
  ESP_LOGW(TAG, "=== Starting Radar OTA: %" PRIu32 " bytes (%" PRIu32 " blocks) ===",
           ota_firmware_size_, blocks);
  ESP_LOGW(TAG, "WARNING: Do not power off the device during transfer!");

  ota_firmware_offset_ = 0;
  ota_block_num_ = 1;
  ota_retry_count_ = 0;
  ota_can_count_ = 0;

  if (ota_transfer_task_running_) {
    ESP_LOGW(TAG, "OTA: transfer task already running, ignoring press");
    return;
  }

  // The OTA task turns the radar's debug text off, also when the command for
  // that is still in the queue.
  if (text_route_ == TextRoute::MOVING) {
    ESP_LOGW(TAG, "OTA: not started, the radar's debug text is being turned on. Try again in a few seconds");
    return;
  }
  ota_radar_text_on_ = text_route_ == TextRoute::READY;
  radar_output_ = RadarOutput::UNKNOWN;
  if (radar_debug_) {
    radar_debug_ = false;
    radar_debug_switch_->publish_state(false);
  }

  ota_spawn_transfer_task_();
}

bool FP2Component::ota_spawn_transfer_task_() {
  // Gate main loop out of UART while the task drives the trigger and transfer.
  ota_state_ = OtaState::TRANSFERRING;
  ota_transfer_ok_ = false;
  ota_transfer_task_running_ = true;

  BaseType_t ok = xTaskCreate(
      &FP2Component::ota_transfer_task_entry_,
      "fp2_ota_xfer",
      8192,
      this,
      tskIDLE_PRIORITY + 2,
      nullptr);
  if (ok != pdPASS) {
    ESP_LOGE(TAG, "OTA: failed to spawn transfer task");
    ota_transfer_task_running_ = false;
    ota_state_ = OtaState::IDLE;
    return false;
  }
  ESP_LOGI(TAG, "OTA: transfer task spawned");
  return true;
}

void FP2Component::ota_transfer_task_entry_(void *arg) {
  auto *self = static_cast<FP2Component *>(arg);
  self->ota_transfer_task_run_();
  // Important: set DONE before clearing the running flag so the main loop
  // never observes TRANSFERRING with the task already gone.
  self->ota_state_ = OtaState::DONE;
  self->ota_transfer_task_running_ = false;
  vTaskDelete(nullptr);
}

#ifdef USE_FP2_RADAR_UPDATE
// ---------------------------------------------------------------------------
// Radar firmware update entity
// ---------------------------------------------------------------------------

void FP2RadarUpdate::perform(bool force) {
  if (this->parent_ != nullptr)
    this->parent_->radar_update_install(force);
}

void FP2RadarUpdate::check() {
  if (this->parent_ != nullptr)
    this->parent_->radar_update_check();
}

// Small HTTP(S) GET into a string (the manifest). Runs in a background task.
bool FP2Component::http_get_small_(const std::string &url, std::string &out, size_t max_len) {
  esp_http_client_config_t config = {};
  config.url = url.c_str();
  config.timeout_ms = 15000;
  config.buffer_size = 2048;
  config.crt_bundle_attach = esp_crt_bundle_attach;
  esp_http_client_handle_t client = esp_http_client_init(&config);
  if (client == nullptr)
    return false;
  bool ok = false;
  out.clear();
  if (esp_http_client_open(client, 0) != ESP_OK) {
    ESP_LOGW(TAG, "Radar firmware check: cannot connect to %s", url.c_str());
  } else {
    int64_t len = esp_http_client_fetch_headers(client);
    int status = esp_http_client_get_status_code(client);
    if (status != 200) {
      ESP_LOGW(TAG, "Radar firmware check: HTTP %d from %s", status, url.c_str());
    } else if (len > (int64_t) max_len) {
      ESP_LOGW(TAG, "Radar firmware check: manifest too large (%lld bytes)", (long long) len);
    } else {
      char buf[512];
      ok = true;
      while (true) {
        int r = esp_http_client_read(client, buf, sizeof(buf));
        if (r < 0 || out.size() + (size_t) r > max_len) {
          ok = false;
          break;
        }
        if (r == 0)
          break;
        out.append(buf, r);
      }
      if (out.empty())
        ok = false;
    }
    esp_http_client_close(client);
  }
  esp_http_client_cleanup(client);
  return ok;
}

void FP2Component::manifest_task_entry_(void *arg) {
  auto *self = static_cast<FP2Component *>(arg);
  std::string body;
  bool ok = http_get_small_(self->radar_manifest_url_, body, 8192);
  if (ok)
    self->manifest_body_ = std::move(body);
  self->manifest_fetch_ok_ = ok;
  self->manifest_fetch_done_ = true;  // after the body: the main loop reads it on this flag
  self->manifest_task_running_ = false;
  vTaskDelete(nullptr);
}

void FP2Component::radar_update_check() {
  if (radar_update_ == nullptr || radar_manifest_url_.empty())
    return;
  if (manifest_task_running_ || fw_stage_task_running_ || radar_install_phase_ != RadarInstallPhase::NONE) {
    ESP_LOGD(TAG, "Radar firmware check skipped: a download or install is running");
    return;
  }
  manifest_fetch_done_ = false;
  manifest_task_running_ = true;
  BaseType_t ok = xTaskCreate(&FP2Component::manifest_task_entry_, "fp2_fw_manifest", 8192, this,
                              tskIDLE_PRIORITY + 1, nullptr);
  if (ok != pdPASS) {
    manifest_task_running_ = false;
    ESP_LOGW(TAG, "Radar firmware check: failed to start the download task");
    return;
  }
  ESP_LOGD(TAG, "Radar firmware check: fetching %s", radar_manifest_url_.c_str());
}

// Manifest format (firmware/radar/manifest.json in the repo):
//   {"radar": {"version": 99, "url": "https://...", "size": 2424849,
//              "md5": "<32 hex>", "title": "...", "summary": "...",
//              "release_url": "https://..."}}
void FP2Component::apply_radar_manifest_() {
  JsonDocument doc = json::parse_json(manifest_body_);
  manifest_body_.clear();
  manifest_body_.shrink_to_fit();
  JsonObjectConst radar = doc["radar"].as<JsonObjectConst>();
  if (radar.isNull()) {
    ESP_LOGW(TAG, "Radar firmware manifest: not JSON, or no \"radar\" object");
    return;
  }
  int version = radar["version"] | -1;
  const char *url = radar["url"] | "";
  const char *md5 = radar["md5"] | "";
  uint32_t size = radar["size"] | 0u;
  bool url_ok = strncmp(url, "https://", 8) == 0 || strncmp(url, "http://", 7) == 0;
  bool size_ok = size >= 1024 && (mcu_ota_partition_ == nullptr || size <= mcu_ota_partition_->size);
  if (version < 0 || version > 255 || !url_ok || strlen(md5) != 32 || !size_ok) {
    ESP_LOGW(TAG, "Radar firmware manifest rejected: it needs radar.version (0-255), an http(s) url, "
             "a 32-character md5 and a size that fits mcu_ota");
    return;
  }
  manifest_version_ = version;
  manifest_fw_url_ = url;
  manifest_md5_ = md5;
  manifest_size_ = size;

  auto &info = radar_update_->info();
  info.latest_version = std::to_string(version);
  info.firmware_url = manifest_fw_url_;
  info.md5 = manifest_md5_;
  info.summary = radar["summary"] | "";
  info.release_url = radar["release_url"] | "";
  const char *title = radar["title"] | "";
  if (title[0] != '\0')
    info.title = title;
  ESP_LOGI(TAG, "Radar firmware manifest: latest build %d (%" PRIu32 " bytes); the radar runs build %d", version,
           size, radar_version_);
  refresh_radar_update_(true);
}

// Recomputes the entity state. Publishes once both versions are known (until
// then Home Assistant shows the entity as unknown, not "up to date").
void FP2Component::refresh_radar_update_(bool force_publish) {
  if (radar_update_ == nullptr)
    return;
  auto &info = radar_update_->info();
  std::string cur = radar_version_ >= 0 ? std::to_string(radar_version_) : "";
  update::UpdateState st;
  if (radar_install_phase_ != RadarInstallPhase::NONE) {
    st = update::UPDATE_STATE_INSTALLING;
  } else if (radar_version_ < 0 || manifest_version_ < 0) {
    st = update::UPDATE_STATE_UNKNOWN;
  } else if (manifest_version_ > radar_version_) {
    st = update::UPDATE_STATE_AVAILABLE;
  } else {
    st = update::UPDATE_STATE_NO_UPDATE;
  }
  bool changed = force_publish || cur != info.current_version || st != radar_update_->state;
  info.current_version = cur;
  if (st != update::UPDATE_STATE_INSTALLING) {
    info.has_progress = false;
    info.progress = 0;
  }
  radar_update_->set_update_state(st);
  if (changed && radar_version_ >= 0 && manifest_version_ >= 0)
    radar_update_->publish_state();
}

void FP2Component::on_radar_version_(uint8_t version) {
  if (radar_version_ == version)
    return;
  if (radar_version_ >= 0)
    ESP_LOGI(TAG, "Radar firmware build changed: %d -> %u", radar_version_, version);
  radar_version_ = version;
  refresh_radar_update_(false);
}

void FP2Component::radar_update_install(bool force) {
  if (radar_update_ == nullptr)
    return;
  if (radar_install_phase_ != RadarInstallPhase::NONE || radar_update_busy_()) {
    ESP_LOGW(TAG, "Radar firmware update: another radar firmware operation is running");
    return;
  }
  if (manifest_version_ < 0) {
    ESP_LOGE(TAG, "Radar firmware update: no manifest loaded yet (check %s)", radar_manifest_url_.c_str());
    return;
  }
  if (!force && radar_update_->state != update::UPDATE_STATE_AVAILABLE) {
    ESP_LOGW(TAG, "Radar firmware update: the radar already runs build %d (latest %d); nothing to install",
             radar_version_, manifest_version_);
    return;
  }
  ESP_LOGW(TAG, "=== Radar firmware update: build %d -> %d. Keep the sensor powered until it finishes ===",
           radar_version_, manifest_version_);
  if (!start_fw_stage_(manifest_fw_url_, manifest_md5_, manifest_size_)) {
    ESP_LOGE(TAG, "Radar firmware update: could not start the download");
    return;
  }
  last_ota_result_ = 0;
  radar_install_phase_ = RadarInstallPhase::STAGING;
  radar_install_phase_start_ = millis();
  radar_update_published_progress_ = -1.0f;
  auto &info = radar_update_->info();
  info.has_progress = true;
  info.progress = 0;
  refresh_radar_update_(true);
}

void FP2Component::radar_install_end_(bool ok, const char *msg) {
  if (ok) {
    ESP_LOGW(TAG, "=== Radar firmware update finished: %s ===", msg);
  } else {
    ESP_LOGE(TAG, "=== Radar firmware update failed: %s ===", msg);
  }
  radar_install_phase_ = RadarInstallPhase::NONE;
  radar_update_published_progress_ = -1.0f;
  refresh_radar_update_(true);
}

// Called every loop, before the OTA early-returns. Never touches the UART.
void FP2Component::radar_update_loop_() {
  if (radar_update_ == nullptr)
    return;

  if (manifest_fetch_done_) {
    manifest_fetch_done_ = false;
    if (manifest_fetch_ok_) {
      apply_radar_manifest_();
    } else {
      ESP_LOGW(TAG, "Radar firmware check failed; retrying in 10 minutes");
      this->set_timeout("fp2_radar_fw_retry", 10 * 60 * 1000, [this]() { this->radar_update_check(); });
    }
  }

  // Progress: download 0-30 %, transfer 30-95 %, radar restart 95 %.
  float progress = -1.0f;
  switch (radar_install_phase_) {
    case RadarInstallPhase::NONE:
      return;

    case RadarInstallPhase::STAGING:
      if (fw_stage_task_running_) {
        progress = stage_progress_pct_ * 0.30f;
        break;
      }
      if (!stage_ok_) {
        radar_install_end_(false, "the download failed or did not verify; the radar was not touched");
        return;
      }
      ESP_LOGI(TAG, "Radar firmware update: image downloaded and verified, starting the transfer");
      last_ota_result_ = 0;
      trigger_radar_ota();
      if (!ota_transfer_task_running_) {
        radar_install_end_(false, "the transfer did not start; the radar was not touched");
        return;
      }
      radar_install_phase_ = RadarInstallPhase::TRANSFERRING;
      radar_install_phase_start_ = millis();
      progress = 30.0f;
      break;

    case RadarInstallPhase::TRANSFERRING:
      if (last_ota_result_ == 0) {
        if (ota_firmware_size_ > 0)
          progress = 30.0f + 65.0f * (float) ota_firmware_offset_ / (float) ota_firmware_size_;
        break;
      }
      if (last_ota_result_ != 1) {
        radar_install_end_(false, "the transfer failed and the radar was reset (see the log above)");
        return;
      }
      radar_install_phase_ = RadarInstallPhase::RESTARTING;
      radar_install_phase_start_ = millis();
      progress = 95.0f;
      break;

    case RadarInstallPhase::RESTARTING:
      // reset_protocol_state_() cleared the heartbeat time at the end of the
      // transfer, so a non-zero value means the radar has restarted.
      if (last_heartbeat_millis_ != 0) {
        if (radar_version_ == manifest_version_) {
          radar_install_end_(true, "the radar restarted on the new build");
        } else {
          char msg[96];
          snprintf(msg, sizeof(msg), "the radar restarted but reports build %d, not %d", radar_version_,
                   manifest_version_);
          radar_install_end_(false, msg);
        }
        return;
      }
      if (millis() - radar_install_phase_start_ > 120000) {
        radar_install_end_(false, "no radar heartbeat within 2 minutes of the transfer");
        return;
      }
      progress = 95.0f;
      break;
  }

  if (progress >= 0.0f && fabsf(progress - radar_update_published_progress_) >= 1.0f) {
    auto &info = radar_update_->info();
    info.has_progress = true;
    info.progress = progress;
    radar_update_published_progress_ = progress;
    radar_update_->publish_state();
  }
}
#endif  // USE_FP2_RADAR_UPDATE

// ---------------------------------------------------------------------------
// Reset / reboot helpers
// ---------------------------------------------------------------------------

void FP2Component::trigger_reset_radar() {
  if (radar_update_busy_()) {
    ESP_LOGW(TAG, "Reset radar refused: radar firmware staging/OTA in progress");
    return;
  }
  ESP_LOGW(TAG, "Reset radar: pulsing reset line");
  pulse_radar_reset_();
  reset_protocol_state_();
}

// Hold the radar in reset for 500 ms without blocking the main loop (100 ms
// was too short for a reliable reset; see perform_reset_()).
void FP2Component::pulse_radar_reset_() {
  if (reset_pin_ == nullptr) {
    ESP_LOGW(TAG, "No radar reset pin configured");
    return;
  }
  reset_pin_->digital_write(false);
  this->set_timeout("fp2_radar_reset", 500, [this]() {
    // Whatever came in up to now is from before the reset.
    if (!this->radar_update_busy_())
      this->drop_uart_input_();
    this->heartbeats_this_boot_ = 0;
    this->forget_radar_reports_();
    this->reset_pin_->digital_write(true);
  });
}

void FP2Component::drop_uart_input_() {
  uint8_t byte;
  int dropped = 0;
  while (available() && read_byte(&byte))
    dropped++;
  state_ = SYNC;
  ESP_LOGD(TAG, "Radar reset: dropped %d UART bytes from before it", dropped);
}

// Clears what the radar reported, without publishing: the entities keep their
// states until init knows better (step 7).
void FP2Component::forget_radar_reports_() {
  if (!sleep_mode_active_)  // the sleeper's presence runs on last_vitals_millis_
    global_presence_active_ = false;
  for (auto *z : zones_)
    z->presence = z->motion = z->approach = z->contradicted = false;
#ifdef USE_FP2_FINE_ZONES
  fine_zones_.report(nullptr, 0);
#endif
  reported_ = {};
  text_route_ = TextRoute::NONE;  // its memory is as new
  radar_output_ = RadarOutput::UNKNOWN;
  radar_text_asked_ms_ = 0;
  radar_text_.clear();
  radar_points_.clear();
  for (auto *listener : listeners_)
    listener->on_radar_lost();
}

// Forget everything the ESP believes about the radar's state, so init runs
// again once the restarted radar is running (check_initialization_()).
void FP2Component::reset_protocol_state_() {
  calibration_cancel_("the radar restarted");
  init_done_ = false;
  radar_ready_ = false;
  last_heartbeat_millis_ = 0;
  state_ = SYNC;
  if (!command_queue_.empty()) {
    ESP_LOGW(TAG, "Radar restarting: %u queued commands dropped", (unsigned) command_queue_.size());
  }
  command_queue_.clear();
  waiting_for_ack_attr_id_ = AttrId::INVALID;
  init_burst_active_ = false;
  heartbeats_this_boot_ = 0;
  forget_radar_reports_();
  awaiting_mode_restart_ = false;
  boot_states_published_ = false;
  last_radar_frame_millis_ = millis();  // give the restarting radar a full watchdog window
}

// If the radar sends nothing at all for 60 s (it normally heartbeats every few
// seconds in every mode), assume it hung or is stuck in its bootloader and
// reset it. After 3 resets without a single frame, stop and report "Lost"; a
// reset is then retried every 10 minutes.
void FP2Component::check_radar_watchdog_() {
  static const uint32_t SILENCE_MS = 60000;
  static const uint32_t LOST_RETRY_MS = 600000;
  // Runs in every mode: FW3 sends the 0x0102 heartbeat every 15 frames at
  // the top of its per-frame function (fw3 0x6d66-0x6d7c), whether or not
  // anyone is in bed, as FW1/FW2 do every 8/10 frames.
  if (debug_raw_mode_ || post_ota_reset_deadline_ != 0)
    return;
  uint32_t now = millis();
  if (last_radar_frame_millis_ == 0) {
    last_radar_frame_millis_ = now;
    return;
  }
  uint32_t limit = watchdog_resets_ >= 3 ? LOST_RETRY_MS : SILENCE_MS;
  if (now - last_radar_frame_millis_ < limit)
    return;
  if (reset_pin_ == nullptr) {
    // Can't reset it; just say so (once per silence window).
    ESP_LOGE(TAG, "No frame from radar for %us and no reset pin configured", (unsigned) (limit / 1000));
    publish_lost_();
    watchdog_resets_ = 3;
    last_radar_frame_millis_ = now;
    return;
  }
  watchdog_resets_++;
  if (watchdog_resets_ >= 3) {
    ESP_LOGE(TAG, "Radar silent after %u resets — reporting Lost, retrying every 10 min", watchdog_resets_);
    publish_lost_();
  } else {
    ESP_LOGW(TAG, "No frame from radar for %" PRIu32 "s — resetting it (attempt %u)", SILENCE_MS / 1000, watchdog_resets_);
    publish_radar_state_("No response");
  }
  pulse_radar_reset_();
  reset_protocol_state_();
}

void FP2Component::publish_lost_() {
  publish_radar_state_("Lost");
  if (presence_when_lost_ != PresenceWhenLost::KEEP)
    publish_nobody_(presence_when_lost_ == PresenceWhenLost::UNKNOWN);
}

// Everything that can say that somebody is there. A fall alarm isn't touched:
// only the radar ends it.
void FP2Component::publish_nobody_(bool unknown) {
  auto binary = [unknown](binary_sensor::BinarySensor *s) {
    if (s == nullptr)
      return;
    if (unknown) {
      s->invalidate_state();
      return;
    }
    s->publish_state(false);
    // Before ESPHome 2026.11 a filter drops this "off" if "off" was also the
    // last state before "unknown".
    if (!s->has_state() && !s->state)
      s->send_state_internal(false);
  };
  auto number = [unknown](sensor::Sensor *s) {
    if (s != nullptr)
      s->publish_state(unknown ? NAN : 0.0f);
  };
  auto text = [](text_sensor::TextSensor *s, const char *state) {
    if (s != nullptr)
      s->publish_state(state);
  };
  presence_unknown_ = unknown;
  global_presence_active_ = false;
  binary(global_presence_sensor_);
  binary(global_motion_sensor_);
  binary(sleep_presence_sensor_);
  for (auto *z : zones_) {
    binary(z->presence_sensor);
    binary(z->motion_sensor);
    binary(z->approach_sensor);
    number(z->zone_people_count_sensor);
    text(z->posture_sensor, "none");
  }
#ifdef USE_FP2_FINE_ZONES
  for (auto *sensor : fine_zone_sensors_)
    binary(sensor);
#endif
  number(people_count_sensor_);
  number(peak_people_count_sensor_);
  number(new_tracks_count_sensor_);
  number(max_target_speed_sensor_);
  number(max_target_snr_sensor_);
  text(primary_posture_sensor_, "none");
  text(proximity_event_sensor_, "none");
  text(target_tracking_sensor_, EMPTY_TARGET_FRAME);
  track_zone_.fill(0);
}

void FP2Component::trigger_reboot_sensor() {
  ESP_LOGW(TAG, "Reboot sensor requested");
  // safe_reboot() runs ESPHome's shutdown hooks (flushes preferences, closes
  // the API cleanly) before restarting; esp_restart() skipped them.
  App.safe_reboot();
}

void FP2Component::ota_transfer_task_run_() {
  ESP_LOGI(TAG, "[xfer] radar OTA: sending the 0x0127 trigger");
  if (!ota_stop_radar_text_() || !ota_trigger_and_handshake_()) {
    ESP_LOGE(TAG, "[xfer] handshake failed — aborting");
    return;
  }

  // On any abort after this point, tell the receiver with CAN x3 so it leaves
  // XMODEM mode instead of waiting for more blocks.
  auto abort_transfer = [this]() {
    uint8_t can_abort[3] = {0x18, 0x18, 0x18};
    write_array(can_abort, 3);
    flush();
  };
  ESP_LOGI(TAG, "[xfer] handshake confirmed, streaming %" PRIu32 " blocks", ota_firmware_size_ / XMODEM_BLOCK_SIZE);

  uint32_t xfer_start = millis();
  uint32_t last_progress_pct = 0;
  uint8_t retry_count = 0;
  uint32_t can_count = 0;

  while (ota_firmware_offset_ < ota_firmware_size_) {
    ota_send_current_block_();

    // Wait tight for ACK/NAK/CAN
    uint32_t block_start = millis();
    bool advanced = false;
    bool retransmit = false;

    while (!advanced && !retransmit) {
      if (available()) {
        uint8_t b;
        read_byte(&b);
        if (b == 0x06) {  // ACK
          ota_firmware_offset_ += XMODEM_BLOCK_SIZE;
          ota_block_num_++;
          retry_count = 0;
          advanced = true;
        } else if (b == 0x15) {  // NAK
          retry_count++;
          if (retry_count >= OTA_MAX_RETRIES) {
            ESP_LOGE(TAG, "[xfer] max NAK retries on block %d, aborting", ota_block_num_);
            abort_transfer();
            return;
          }
          ESP_LOGW(TAG, "[xfer] NAK on block %d, retry %d", ota_block_num_, retry_count);
          retransmit = true;
        } else if (b == 0x18) {  // CAN
          // Stock (0x400e7218) ignores CAN while blocks are flowing; a receiver
          // that has really given up stops ACKing and the per-block timeout
          // below ends the transfer. Count it for the log only.
          can_count++;
          if (can_count == 1 || (can_count % 10) == 0) {
            ESP_LOGW(TAG, "[xfer] CAN byte from radar at block %d (offset %u), %u so far — continuing",
                     ota_block_num_, (unsigned) ota_firmware_offset_, (unsigned) can_count);
          }
        }
        // ignore any other byte
      } else if (millis() - block_start > OTA_TRANSFER_TIMEOUT_MS) {
        retry_count++;
        if (retry_count >= OTA_MAX_RETRIES) {
          ESP_LOGE(TAG, "[xfer] timeout max retries on block %d", ota_block_num_);
          abort_transfer();
          return;
        }
        ESP_LOGW(TAG, "[xfer] timeout on block %d, retry %d", ota_block_num_, retry_count);
        retransmit = true;
      } else {
        // Short sleep — task yield, keeps watchdog happy, doesn't burn CPU
        vTaskDelay(1);  // 1 tick ≈ 10 ms; ACK inter-arrival is much longer than that
      }
    }

    uint32_t pct = (uint64_t) ota_firmware_offset_ * 100 / ota_firmware_size_;
    if (pct >= last_progress_pct + 5) {
      last_progress_pct = pct;
      uint32_t elapsed_s = (millis() - xfer_start) / 1000;
      uint32_t rate_bps = elapsed_s ? (ota_firmware_offset_ / elapsed_s) : 0;
      ESP_LOGI(TAG, "[xfer] %" PRIu32 "%% (%" PRIu32 "/%" PRIu32 " bytes, %" PRIu32 "s elapsed, %" PRIu32 " B/s)",
               pct, ota_firmware_offset_, ota_firmware_size_, elapsed_s, rate_bps);
    }
  }

  // End of transfer, as stock (0x400e7218): send EOT up to 5 times, 3 s each.
  // ACK ends it; so does CAN after EOT. A NAK (normal for the first EOT in
  // many XMODEM receivers) just triggers the next EOT.
  for (uint8_t attempt = 1; attempt <= OTA_MAX_RETRIES; attempt++) {
    ESP_LOGI(TAG, "[xfer] all blocks ACK'd, sending EOT (%u/%u)", attempt, OTA_MAX_RETRIES);
    ota_send_eot_();
    uint32_t eot_start = millis();
    while (millis() - eot_start < OTA_TRANSFER_TIMEOUT_MS) {
      if (available()) {
        uint8_t b;
        read_byte(&b);
        if (b == 0x06 || b == 0x18) {
          uint32_t total_s = (millis() - xfer_start) / 1000;
          ESP_LOGW(TAG, "[xfer] === OTA COMPLETE (%s after EOT): %u bytes in %u seconds ===",
                   b == 0x06 ? "ACK" : "CAN", (unsigned) ota_firmware_size_, (unsigned) total_s);
          ota_transfer_ok_ = true;
          return;
        }
        if (b == 0x15)
          break;  // NAK: resend EOT now
      }
      vTaskDelay(1);
    }
  }
  ESP_LOGE(TAG, "[xfer] radar never confirmed end-of-transfer after %u EOTs", OTA_MAX_RETRIES);
}

void FP2Component::ota_send_current_block_() {
  // Read 1024 bytes from flash via mcu_ota partition
  uint8_t *data = &ota_packet_buf_[3];  // Skip STX, blk, ~blk
  uint32_t remaining = ota_firmware_size_ - ota_firmware_offset_;
  uint32_t to_read = (remaining >= XMODEM_BLOCK_SIZE) ? XMODEM_BLOCK_SIZE : remaining;

  esp_err_t err = esp_partition_read(mcu_ota_partition_, ota_firmware_offset_, data, to_read);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Flash read error at offset %" PRIu32 " (err=0x%x)", ota_firmware_offset_, err);
    ota_state_ = OtaState::DONE;
    return;
  }

  // Pad with 0xFF if last block is short
  if (to_read < XMODEM_BLOCK_SIZE) {
    memset(data + to_read, 0xFF, XMODEM_BLOCK_SIZE - to_read);
  }

  // Build XMODEM-1K packet
  ota_packet_buf_[0] = 0x02;  // STX
  ota_packet_buf_[1] = ota_block_num_;
  ota_packet_buf_[2] = ~ota_block_num_;

  // CRC-16/XMODEM over the 1024 data bytes only
  uint16_t crc = xmodem_crc16_(data, XMODEM_BLOCK_SIZE);
  ota_packet_buf_[1027] = (crc >> 8) & 0xFF;  // CRC high
  ota_packet_buf_[1028] = crc & 0xFF;          // CRC low

  write_array(ota_packet_buf_, 1029);
  // flush() blocks until the UART ring buffer has drained onto the wire.
  // Without this, ESPHome dribbles bytes out over many loop iterations and
  // the radar's internal XMODEM timeout can fire mid-block, triggering a
  // NAK or CAN. Observed ~640 ms/block without flush vs ~15 ms expected.
  flush();

  ESP_LOGD(TAG, "OTA: sent block %d (offset %" PRIu32 "/%" PRIu32 ", %d%%)",
           ota_block_num_, ota_firmware_offset_,
           ota_firmware_size_,
           (int)(ota_firmware_offset_ * 100 / ota_firmware_size_));
}

void FP2Component::ota_send_eot_() {
  uint8_t eot = 0x04;
  write_array(&eot, 1);
  flush();
}

void FP2Component::ota_loop_() {
  uint32_t now = millis();

  switch (ota_state_) {
    case OtaState::TRANSFERRING: {
      while (available()) {
        uint8_t byte;
        read_byte(&byte);
        if (byte == 0x06) {  // ACK
          ota_retry_count_ = 0;
          ota_firmware_offset_ += XMODEM_BLOCK_SIZE;
          ota_block_num_++;

          // Log progress every 10%
          if ((ota_firmware_offset_ * 10 / ota_firmware_size_) !=
              ((ota_firmware_offset_ - XMODEM_BLOCK_SIZE) * 10 / ota_firmware_size_)) {
            ESP_LOGI(TAG, "OTA: %d%% (%" PRIu32 "/%" PRIu32 " bytes)",
                     (int)(ota_firmware_offset_ * 100 / ota_firmware_size_),
                     ota_firmware_offset_, ota_firmware_size_);
          }

          if (ota_firmware_offset_ >= ota_firmware_size_) {
            // All data sent, transition to ending
            ESP_LOGI(TAG, "OTA: all data sent, sending EOT");
            ota_state_ = OtaState::ENDING;
            ota_state_start_millis_ = now;
            ota_retry_count_ = 0;
            ota_send_eot_();
          } else {
            ota_state_start_millis_ = now;
            ota_send_current_block_();
          }
          return;
        } else if (byte == 0x15) {  // NAK — resend
          ota_retry_count_++;
          if (ota_retry_count_ >= OTA_MAX_RETRIES) {
            ESP_LOGE(TAG, "OTA: max retries on block %d, aborting", ota_block_num_);
            ota_state_ = OtaState::DONE;
            return;
          }
          ESP_LOGW(TAG, "OTA: NAK on block %d, retry %d", ota_block_num_, ota_retry_count_);
          ota_state_start_millis_ = now;
          ota_send_current_block_();
          return;
        } else if (byte == 0x18) {  // CAN
          ota_can_count_++;
          if (ota_can_count_ > 10) {
            ESP_LOGE(TAG, "OTA: cancelled by radar");
            ota_state_ = OtaState::DONE;
            return;
          }
        }
      }
      // Timeout — retransmit
      if (now - ota_state_start_millis_ > OTA_TRANSFER_TIMEOUT_MS) {
        ota_retry_count_++;
        if (ota_retry_count_ >= OTA_MAX_RETRIES) {
          ESP_LOGE(TAG, "OTA: timeout, max retries on block %d", ota_block_num_);
          ota_state_ = OtaState::DONE;
          return;
        }
        ESP_LOGW(TAG, "OTA: timeout on block %d, retry %d", ota_block_num_, ota_retry_count_);
        ota_state_start_millis_ = now;
        ota_send_current_block_();
      }
      break;
    }

    case OtaState::ENDING: {
      while (available()) {
        uint8_t byte;
        read_byte(&byte);
        if (byte == 0x06) {  // ACK
          ESP_LOGW(TAG, "=== Radar OTA complete! Radar will restart. ===");
          ota_state_ = OtaState::DONE;
          return;
        } else if (byte == 0x18) {  // CAN
          ESP_LOGW(TAG, "OTA: CAN during EOT — treating as success");
          ota_state_ = OtaState::DONE;
          return;
        }
      }
      if (now - ota_state_start_millis_ > OTA_TRANSFER_TIMEOUT_MS) {
        ota_retry_count_++;
        if (ota_retry_count_ >= OTA_MAX_RETRIES) {
          ESP_LOGE(TAG, "OTA: EOT timeout, giving up");
          ota_state_ = OtaState::DONE;
          return;
        }
        ota_state_start_millis_ = now;
        ota_send_eot_();
      }
      break;
    }

    case OtaState::DONE: {
      bool success = ota_transfer_ok_;
      last_ota_result_ = success ? 1 : 2;
      if (success) {
        // Don't yank reset right after the EOT ACK: the radar may still be
        // finishing its last flash write or the www.aqara.com marker. Let it
        // restart on its own; reset only if no heartbeat arrives in 60 s.
        ESP_LOGW(TAG, "=== Radar OTA complete — waiting up to 60 s for the radar to restart ===");
        post_ota_reset_deadline_ = millis() + 60000;
        if (post_ota_reset_deadline_ == 0)
          post_ota_reset_deadline_ = 1;
      } else {
        ESP_LOGE(TAG, "Radar OTA failed — resetting radar. If its images were partly overwritten, "
                 "its bootloader falls back to the factory backup image.");
        pulse_radar_reset_();
      }
      reset_protocol_state_();
      ota_transfer_ok_ = false;
      ota_state_ = OtaState::IDLE;
      break;
    }

    default:
      break;
  }
}

// --- Debug port: JSON lines for the targets and events channels ---

void FP2Component::debug_emit_targets_(const std::vector<uint8_t> &payload) {
  if (payload.size() < 6) return;
  char buf[1024];
  size_t pos = 0;
  auto append = [&](int n) {
    if (n > 0) {
      size_t u = static_cast<size_t>(n);
      if (pos + u >= sizeof(buf)) {
        pos = sizeof(buf) - 1;
      } else {
        pos += u;
      }
    }
  };

  uint8_t count = payload[5];
  if (sleep_mode_active_) {
    if (payload.size() >= 6 + 14) {
      const size_t off = 6;
      uint8_t slot = payload[off];
      int16_t x = static_cast<int16_t>((static_cast<uint16_t>(payload[off + 1]) << 8) | payload[off + 2]);
      int16_t y = static_cast<int16_t>((static_cast<uint16_t>(payload[off + 3]) << 8) | payload[off + 4]);
      append(snprintf(buf, sizeof(buf),
                      "{\"t\":%" PRIu32 ",\"type\":\"targets\",\"mode\":\"sleep\",\"targets\":["
                      "{\"slot\":%u,\"x\":%d,\"y\":%d}]}\n",
                      millis(), (unsigned) slot, (int) x, (int) y));
    } else {
      append(snprintf(buf, sizeof(buf),
                      "{\"t\":%" PRIu32 ",\"type\":\"targets\",\"mode\":\"sleep\",\"targets\":[]}\n",
                      millis()));
    }
    debug_emit_(DEBUG_CH_TARGETS, buf, pos);
    return;
  }

  append(snprintf(buf, sizeof(buf), "{\"t\":%" PRIu32 ",\"type\":\"targets\",\"targets\":[", millis()));
  bool first = true;
  for (int i = 0; i < count; i++) {
    size_t off = 6 + static_cast<size_t>(i) * 14;
    if (off + 14 > payload.size()) break;
    uint8_t slot = payload[off];
    int16_t x = static_cast<int16_t>((static_cast<uint16_t>(payload[off + 1]) << 8) | payload[off + 2]);
    int16_t y = static_cast<int16_t>((static_cast<uint16_t>(payload[off + 3]) << 8) | payload[off + 4]);
    int16_t z = static_cast<int16_t>((static_cast<uint16_t>(payload[off + 5]) << 8) | payload[off + 6]);
    int16_t spd = static_cast<int16_t>((static_cast<uint16_t>(payload[off + 7]) << 8) | payload[off + 8]);
    uint16_t snr = (static_cast<uint16_t>(payload[off + 9]) << 8) | payload[off + 10];
    uint8_t st = payload[off + 11];
    uint8_t posture = payload[off + 12];
    uint8_t z_id = payload[off + 13];
    if (sizeof(buf) - pos < 110) break;
    append(snprintf(buf + pos, sizeof(buf) - pos,
                    "%s{\"slot\":%u,\"x\":%d,\"y\":%d,\"z\":%d,\"spd\":%d,\"snr\":%u,\"st\":%u,\"pos\":%u,\"z_id\":%u}",
                    first ? "" : ",",
                    (unsigned) slot, (int) x, (int) y, (int) z, (int) spd,
                    (unsigned) snr, (unsigned) st, (unsigned) posture, (unsigned) z_id));
    first = false;
  }
  if (sizeof(buf) - pos >= 4) {
    append(snprintf(buf + pos, sizeof(buf) - pos, "]}\n"));
    debug_emit_(DEBUG_CH_TARGETS, buf, pos);
  }
}

void FP2Component::debug_emit_debug_(const std::string &msg) {
  char buf[384];
  int n = snprintf(buf, sizeof(buf), "{\"t\":%" PRIu32 ",\"type\":\"debug\",\"msg\":\"", millis());
  if (n <= 0) return;
  size_t pos = static_cast<size_t>(n);
  for (unsigned char c : msg) {
    if (pos + 8 >= sizeof(buf)) break;
    if (c == '"' || c == '\\') {
      buf[pos++] = '\\';
      buf[pos++] = static_cast<char>(c);
    } else if (c == '\n') {
      buf[pos++] = '\\';
      buf[pos++] = 'n';
    } else if (c == '\r') {
      buf[pos++] = '\\';
      buf[pos++] = 'r';
    } else if (c == '\t') {
      buf[pos++] = '\\';
      buf[pos++] = 't';
    } else if (c < 0x20 || c >= 0x7f) {
      int k = snprintf(buf + pos, sizeof(buf) - pos, "\\u%04x", (unsigned) c);
      if (k > 0) pos += static_cast<size_t>(k);
    } else {
      buf[pos++] = static_cast<char>(c);
    }
  }
  if (pos + 3 < sizeof(buf)) {
    buf[pos++] = '"';
    buf[pos++] = '}';
    buf[pos++] = '\n';
    debug_emit_(DEBUG_CH_EVENTS, buf, pos);
  }
}

void FP2DebugPortSwitch::write_state(bool state) {
#ifdef USE_FP2_DEBUG_PORT
  if (this->parent_ != nullptr)
    this->parent_->set_debug_port_enabled(state);
#endif
  this->publish_state(state);
}

#ifdef USE_FP2_DEBUG_PORT
// --- Debug port glue: commands, raw channel, accelerometer channel ---

void FP2Component::set_debug_port(uint16_t port, bool commands, std::array<uint8_t, 32> psk) {
  debug_server_.configure(port, psk, commands);
}

void FP2Component::set_debug_port_enabled(bool enabled) {
  debug_server_.set_enabled(enabled);
  if (!enabled && debug_raw_mode_) {
    debug_raw_mode_ = false;
    last_radar_frame_millis_ = millis();
  }
}

void FP2Component::debug_loop_() {
  debug_server_.loop();
  if (fp2_accel_ == nullptr)
    return;
  const bool want_accel = debug_server_.wants(DEBUG_CH_ACCEL);
  fp2_accel_->set_fast_sampling(want_accel);
  if (!want_accel)
    return;
  aqara_fp2_accel::AccelSample samples[16];
  for (int round = 0; round < 8; round++) {
    size_t n = fp2_accel_->drain_samples(samples, 16);
    for (size_t i = 0; i < n; i++) {
      char line[80];
      int len = snprintf(line, sizeof(line), "{\"t\":%" PRIu32 ",\"type\":\"accel\",\"x\":%d,\"y\":%d,\"z\":%d}\n",
                         samples[i].t_ms, (int) samples[i].x, (int) samples[i].y, (int) samples[i].z);
      if (len > 0)
        debug_server_.emit(DEBUG_CH_ACCEL, line, std::min<size_t>(static_cast<size_t>(len), sizeof(line) - 1));
    }
    if (n < 16)
      break;
  }
}

void FP2Component::debug_observe_rx_(uint8_t byte) {
  if (!debug_server_.wants(DEBUG_CH_RAW))
    return;
  if (debug_rx_burst_len_ == 0)
    debug_rx_burst_start_ms_ = millis();
  debug_rx_burst_[debug_rx_burst_len_++] = byte;
  // Full: send this part now. A long frame, or what waited while the loop was
  // blocked, is then several lines instead of one that lacks its end.
  if (debug_rx_burst_len_ == sizeof(debug_rx_burst_))
    debug_flush_rx_burst_();
}

static void append_hex_(char *out, size_t cap, size_t &pos, const uint8_t *data, size_t len) {
  static const char HEX[] = "0123456789ABCDEF";
  for (size_t i = 0; i < len && pos + 3 < cap; i++) {
    out[pos++] = HEX[data[i] >> 4];
    out[pos++] = HEX[data[i] & 0x0f];
  }
}

void FP2Component::debug_flush_rx_burst_() {
  if (debug_rx_burst_len_ == 0)
    return;
  char out[48 + 2 * sizeof(debug_rx_burst_)];
  int n = snprintf(out, sizeof(out), "{\"t\":%" PRIu32 ",\"type\":\"rx\",\"hex\":\"", debug_rx_burst_start_ms_);
  size_t pos = n > 0 ? static_cast<size_t>(n) : 0;
  append_hex_(out, sizeof(out), pos, debug_rx_burst_, debug_rx_burst_len_);
  if (pos + 3 < sizeof(out)) {
    out[pos++] = '"';
    out[pos++] = '}';
    out[pos++] = '\n';
    debug_server_.emit(DEBUG_CH_RAW, out, pos);
  }
  debug_rx_burst_len_ = 0;
}

void FP2Component::debug_emit_tx_(const std::vector<uint8_t> &frame) {
  if (!debug_server_.wants(DEBUG_CH_RAW))
    return;
  char out[48 + 2 * 256];
  int n = snprintf(out, sizeof(out), "{\"t\":%" PRIu32 ",\"type\":\"tx\",\"hex\":\"", millis());
  size_t pos = n > 0 ? static_cast<size_t>(n) : 0;
  append_hex_(out, sizeof(out), pos, frame.data(), std::min<size_t>(frame.size(), 256));
  if (pos + 3 < sizeof(out)) {
    out[pos++] = '"';
    out[pos++] = '}';
    out[pos++] = '\n';
    debug_server_.emit(DEBUG_CH_RAW, out, pos);
  }
}

static int hex_nibble_(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return 10 + c - 'a';
  if (c >= 'A' && c <= 'F')
    return 10 + c - 'A';
  return -1;
}

// Runs on the main loop. `cmd` is upper-cased. Only STATUS reaches here
// unless debug_port has commands: true.
std::string FP2Component::debug_command_(const std::string &cmd, const std::string &args_in) {
  std::string args = args_in;
  for (auto &c : args)
    c = (c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : c;

  if (cmd == "STATUS") {
    char reply[256];
    snprintf(reply, sizeof(reply),
             "{\"type\":\"status\",\"mode\":\"%s\",\"uptime_ms\":%" PRIu32 ",\"heartbeat_ms\":%" PRIu32
             ",\"init\":%s,\"ready\":%s,\"queue\":%u,\"acks\":%" PRIu32 ",\"drops\":%" PRIu32 ",\"clients\":%u}\n",
             debug_raw_mode_ ? "RAW" : "NORMAL", millis(), last_heartbeat_millis_, init_done_ ? "true" : "false",
             radar_ready_ ? "true" : "false", (unsigned) command_queue_.size(), (uint32_t) diag_acks,
             (uint32_t) diag_drops, (unsigned) debug_server_.client_count());
    return reply;
  }
  // Nothing else while a radar firmware update owns the UART.
  if (radar_update_busy_())
    return "{\"type\":\"error\",\"msg\":\"radar firmware staging or OTA in progress\"}\n";

  if (cmd == "TX") {
    std::vector<uint8_t> bytes;
    int hi = -1;
    for (char c : args_in) {
      if (c == ' ' || c == '\t')
        continue;
      int n = hex_nibble_(c);
      if (n < 0)
        return "{\"type\":\"error\",\"msg\":\"TX: bad hex digit\"}\n";
      if (hi < 0) {
        hi = n;
      } else {
        bytes.push_back(static_cast<uint8_t>((hi << 4) | n));
        hi = -1;
      }
    }
    if (hi >= 0)
      return "{\"type\":\"error\",\"msg\":\"TX: odd number of hex digits\"}\n";
    if (bytes.empty())
      return "{\"type\":\"error\",\"msg\":\"TX needs hex bytes\"}\n";
    write_array(bytes.data(), bytes.size());
    flush();
    char reply[64];
    snprintf(reply, sizeof(reply), "{\"type\":\"ok\",\"cmd\":\"TX\",\"bytes\":%u}\n", (unsigned) bytes.size());
    return reply;
  }
  if (cmd == "MODE") {
    if (args == "RAW") {
      debug_raw_mode_ = true;
      ESP_LOGW(TAG, "Debug port: raw mode on, the component stops decoding the radar UART");
      return "{\"type\":\"ok\",\"cmd\":\"MODE\",\"mode\":\"RAW\"}\n";
    }
    if (args == "NORMAL") {
      debug_raw_mode_ = false;
      last_radar_frame_millis_ = millis();  // frames weren't decoded in raw mode
      return "{\"type\":\"ok\",\"cmd\":\"MODE\",\"mode\":\"NORMAL\"}\n";
    }
    return "{\"type\":\"error\",\"msg\":\"MODE needs RAW or NORMAL\"}\n";
  }
  if (cmd == "RESET" && args == "RADAR") {
    trigger_reset_radar();
    return "{\"type\":\"ok\",\"cmd\":\"RESET RADAR\"}\n";
  }
  if (cmd == "REBOOT" && args == "ESP") {
    // Reboot after the reply has gone out.
    this->set_timeout("fp2_debug_reboot", 300, [this]() { this->trigger_reboot_sensor(); });
    return "{\"type\":\"ok\",\"cmd\":\"REBOOT ESP\"}\n";
  }
  return "{\"type\":\"error\",\"msg\":\"unknown command; try HELP\"}\n";
}
#endif  // USE_FP2_DEBUG_PORT


} // namespace aqara_fp2
} // namespace esphome
