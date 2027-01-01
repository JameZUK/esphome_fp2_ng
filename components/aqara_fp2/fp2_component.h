#pragma once

#include "esphome/components/binary_sensor/binary_sensor.h"
#include "esphome/components/button/button.h"
#include "esphome/components/select/select.h"
#include "esphome/components/switch/switch.h"
#include "esphome/components/sensor/sensor.h"
#include "esphome/components/text_sensor/text_sensor.h"
#include "esphome/components/uart/uart.h"
#include "esphome/core/application.h"
#include "esphome/core/defines.h"
#include "esphome/core/component.h"
#include "esphome/core/gpio.h"
#include "esphome/core/preferences.h"

#include "../aqara_fp2_accel/aqara_fp2_accel.h"
#include "debug_server.h"
#include "fp2_listener.h"
#include "ghost_tracks.h"
#include "radar_points.h"
#include "radar_text.h"

#ifdef USE_FP2_FINE_ZONES
#include "fine_zones.h"
#endif
#ifdef USE_FP2_RADAR_UPDATE
#include "esphome/components/update/update_entity.h"
#endif

#include <ArduinoJson.h>
#include <array>
#include <atomic>
#include <cstdint>
#include <deque>
#include <string>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <vector>

#include <esp_partition.h>

namespace esphome {
namespace aqara_fp2 {

static const char *const TAG = "aqara_fp2";
// Build marker: 20260414-v2 — forces recompilation

// 40-byte Grid Map
using GridMap = std::array<uint8_t, 40>;

struct FP2Zone : public Component {
  FP2Zone(uint8_t zone_id, const GridMap grid, uint8_t sensitivity)
      : id(zone_id), grid(grid), sensitivity(sensitivity), yaml_grid(grid), yaml_sensitivity(sensitivity) {}

  // Names for the Lovelace card: the zone's label (e.g. "Bed") and the
  // friendly names of its entities, so the card can find them in HA.
  void set_names(const std::string &label, const std::string &presence, const std::string &motion,
                 const std::string &people, const std::string &posture) {
    this->label = label;
    this->yaml_label = label;
    this->card_name = presence;
    this->motion_name = motion;
    this->people_name = people;
    this->posture_name = posture;
  }

  void set_presence_sensor(binary_sensor::BinarySensor *sensor) {
    this->presence_sensor = sensor;
  }

  void set_motion_sensor(binary_sensor::BinarySensor *sensor) {
    this->motion_sensor = sensor;
  }

  void set_map_sensor(text_sensor::TextSensor *sensor) {
    this->map_sensor = sensor;
  }

  void set_zone_people_count_sensor(sensor::Sensor *sensor) {
    this->zone_people_count_sensor = sensor;
  }

  void set_card_name(const std::string &name) { this->card_name = name; }
  // A spare zone from zone_slots (1..N), filled in from the card; 0 for a YAML zone.
  void set_slot(uint8_t slot) { this->slot = slot; }
  // The zone's `id:`, when the YAML gives it one.
  void set_yaml_id(const char *yaml_id) { this->yaml_id = yaml_id; }
  // The key for what the card saves for this zone. The slot and the YAML id
  // stay with the zone when zones are added or removed; its number doesn't,
  // and is used only without an id. (No id starts with a digit.)
  std::string pref_key(const std::string &what) const {
    if (this->slot != 0)
      return "fp2_zone_slot_" + what + "_" + std::to_string(this->slot);
    return "fp2_zone_" + what + "_" + (this->yaml_id != nullptr ? this->yaml_id : std::to_string(this->id));
  }
  // Zone type (0x0152): the YAML default, an index into the stock app's type
  // table (see ZONE_TYPES in fp2_component.cpp); 0 = none.
  void set_type(uint8_t type) {
    this->type = type;
    this->yaml_type = type;
  }
  void set_posture_sensor(text_sensor::TextSensor *sensor) {
    this->posture_sensor = sensor;
  }
  void set_approach_sensor(binary_sensor::BinarySensor *sensor) {
    this->approach_sensor = sensor;
  }

  void publish_presence(bool state) {
    this->presence = state;
    this->contradicted = false;
    if (this->presence_sensor != nullptr) {
      this->presence_sensor->publish_state(state);
    }
  }

  void publish_motion(bool state) {
    this->motion = state;
    if (this->motion_sensor != nullptr) {
      this->motion_sensor->publish_state(state);
    }
  }

  void publish_approach(bool state) {
    this->approach = state;
    if (this->approach_sensor != nullptr) {
      this->approach_sensor->publish_state(state);
    }
  }

  // Nobody is in the zone, and the radar doesn't say so by itself.
  void publish_empty() {
    this->publish_presence(false);
    this->publish_motion(false);
    this->publish_approach(false);
    if (this->posture_sensor != nullptr)
      this->posture_sensor->publish_state("none");
    if (this->zone_people_count_sensor != nullptr)
      this->zone_people_count_sensor->publish_state(0);
  }

  void publish_map(const std::string &map_hex) {
    if (this->map_sensor != nullptr) {
      this->map_sensor->publish_state(map_hex);
    }
  }

  uint8_t id;
  uint8_t slot{0};
  // The radar's last word on this zone since it started; false until then.
  bool presence{false};
  bool motion{false};
  bool approach{false};
  bool contradicted{false};        // the target records say otherwise than `presence`,
  uint32_t contradicted_since{0};  // since this millis()
  esphome::binary_sensor::BinarySensor *presence_sensor{nullptr};
  esphome::binary_sensor::BinarySensor *motion_sensor{nullptr};
  esphome::binary_sensor::BinarySensor *approach_sensor{nullptr};
  esphome::text_sensor::TextSensor *map_sensor{nullptr};
  esphome::sensor::Sensor *zone_people_count_sensor{nullptr};
  esphome::text_sensor::TextSensor *posture_sensor{nullptr};
  std::string card_name;  // presence entity's friendly name, for the Lovelace card
  std::string label;           // shown on the card: yaml_label, or the name saved from the card
  std::string yaml_label;
  bool label_overridden{false};
  uint8_t color{0};            // 0 = automatic, 1-10 = the card's palette
  const char *yaml_id{nullptr};
  ESPPreferenceObject info_pref;
  std::string motion_name;
  std::string people_name;
  std::string posture_name;
  GridMap grid;        // live grid (YAML default, or the saved override)
  uint8_t sensitivity; // 1=Low, 2=Med, 3=High
  GridMap yaml_grid;           // as compiled from YAML
  uint8_t yaml_sensitivity;
  uint8_t type{0};             // zone type index sent as 0x0152 (0 = none)
  uint8_t yaml_type{0};
  bool overridden{false};      // grid/sensitivity set at runtime and saved on the device
  ESPPreferenceObject map_pref;
};

// Saved runtime map edits. yaml_hash is a hash of the YAML default the edit
// replaced: when the YAML changes, the hash no longer matches and the saved
// edit is ignored, so whichever was changed last wins. 0 = no saved edit.
struct MapLayerPref {
  uint32_t yaml_hash;
  GridMap grid;
};
struct MapZonePref {
  uint32_t yaml_hash;
  GridMap grid;
  uint8_t sensitivity;
};
// A zone's name, type and color set from the card. Kept separately from the
// grid (and when the YAML grid changes).
static const size_t ZONE_LABEL_MAX = 31;  // bytes of UTF-8
struct MapZoneInfoPref {
  char label[ZONE_LABEL_MAX + 1];  // empty = the YAML name
  uint8_t type;                    // 0 = the YAML type, otherwise the type index + 1
  uint8_t color;                   // as FP2Zone::color
};
// The same until v2.7.1, types and colors by radar zone ID: read once, by
// take_over_zone_settings_().
struct MapZoneLabelPref {
  char label[ZONE_LABEL_MAX + 1];
};
struct MapZoneColorsPref {
  uint8_t color[32];
};
struct MapZoneTypesPref {
  uint8_t type[32];
};
// The mount and left/right mirror set from the card. yaml_hash covers the
// YAML values, as for the grids: a YAML change wins. 0 = nothing saved.
// Objects drawn on the card's map (furniture, doors, windows...), saved on the
// device. Positions and sizes are in quarter metres in the radar's grid
// (x from radar column 0's left edge, y from row 0's top), so they stay put
// in the room whatever the mount. They have no YAML version.
static const size_t MAP_OBJECTS_MAX = 16;
static const size_t MAP_OBJECT_LABEL_MAX = 15;  // bytes of UTF-8
struct MapObject {
  uint8_t type;  // MAP_OBJECT_TYPES index + 1; 0 = unused slot
  uint8_t x, y, w, h;
  uint8_t rot;   // quarter turns, 0-3
  char label[MAP_OBJECT_LABEL_MAX + 1];
};
struct MapObjectsPref {
  uint8_t count;
  MapObject items[MAP_OBJECTS_MAX];
};

// Settings changed from the card (bits in mask say which). Tied to the YAML
// values like the grids: a YAML change wins.
struct MapSettingsPref {
  uint32_t yaml_hash;
  uint8_t mask;
  uint8_t presence_sensitivity;   // 0x0111, 1-3
  uint8_t fall_sensitivity;       // 0x0123, 0-3
  uint8_t sleep_mount_position;   // 0x0168, 0-3
  uint16_t sleep_bed_height;      // 0x0177, cm
  uint16_t overhead_height;       // 0x0178, cm
  uint32_t sleep_zone_size;       // 0x0169, (width_cm << 16) | length_cm
};
struct MapMountPref {
  uint32_t yaml_hash;
  uint8_t mounting_position;  // 1 wall, 2 left corner, 3 right corner
  uint8_t left_right_reverse;
};

enum class MapLayer : uint8_t { EDGE = 0, EXIT = 1, INTERFERENCE = 2 };

// The YAML option presence_when_lost.
enum class PresenceWhenLost : uint8_t { KEEP, UNKNOWN, OFF };

class FP2Component;

enum class DataType : uint8_t {
    UINT8 = 0x00,
    UINT16 = 0x01,
    UINT32 = 0x02,
    VOID = 0x03,
    BOOL = 0x04,
    STRING = 0x05,
    BINARY = 0x06,
};

enum class OpCode : uint8_t {
  // Either direction: read request, payload is the SubID only (exactly 2
  // bytes; stock RX at 0x400e7c80 rejects any other length). The radar sends
  // these "reverse" reads to ask the ESP for DEVICE_DIRECTION etc.
  READ_REQUEST = 0x01,

  // Host -> Device: Write Attribute (Values). The radar ACKs each one.
  WRITE = 0x02,

  // Both: Acknowledge. Payload [SubID][0x00][status], same sequence number as
  // the frame being acknowledged (stock send_ack 0x400de7f4).
  ACK = 0x03,

  // Either direction: read response, [SubID][dtype][value]. Echoes the
  // sequence number of the request.
  READ_RESPONSE = 0x04,

  // Device -> Host: Async Report.
  REPORT = 0x05,
};

enum class AttrId : uint16_t {
    // --- System / Info ---
    HW_VERSION                      = 0x0101, // Hardware version (uint8, appended to SW version)
    RADAR_SW_VERSION                = 0x0102, // Software version / heartbeat (~1Hz)
    OTA_SET_FLAG                    = 0x0127, // OTA update flag
    DEBUG_LOG                       = 0x0201, // Radar MCU debug log (string, gated by debug_mode)

    // --- Detection Reports ---
    MOTION_DETECT                   = 0x0103, // Global motion: {0,2,4,6,7} active, 1 = all gone
    PRESENCE_DETECT                 = 0x0104, // Global presence (0=empty, non-zero=occupied)
    DETECT_ZONE_MOTION              = 0x0115, // Zone motion event [zone_id, state]
    ZONE_PRESENCE                   = 0x0142, // Zone presence [zone_id, state]
    WORK_MODE                       = 0x0116, // Work mode report

    // --- Configuration ---
    MONITOR_MODE                    = 0x0105, // Detection direction (0=default, 1=L/R)
    CLOSING_SETTING                 = 0x0106, // Proximity (0=far, 1=med, 2=close)
    PRESENCE_DETECT_SENSITIVITY     = 0x0111, // Sensitivity (1-3)
    LEFT_RIGHT_REVERSE              = 0x0122, // L/R swap (0/1/2)
    WALL_CORNER_POS                 = 0x0170, // Mount position (1=wall, 2=left, 3=right)

    // --- Grid Maps ---
    EDGE_MAP                        = 0x0107, // Detection boundary (40B grid)
    ENTRY_EXIT_MAP                  = 0x0109, // Enter/exit zones (40B grid)
    INTERFERENCE_MAP                = 0x0110, // Interference sources (40B grid)
    ZONE_MAP                        = 0x0114, // Zone N area map [ID(1) + grid(40)]
    ZONE_SENSITIVITY                = 0x0151, // Zone N sensitivity [ID << 8 | sens]
    ZONE_ACTIVATION_LIST            = 0x0202, // Zone activation bitmap (32B)
    DETECT_ZONE_TYPE                = 0x0152, // Zone N type
    ZONE_CLOSE_AWAY_ENABLE          = 0x0153, // Zone N close/away enable

    // --- Auto-Calibration ---
    INTERFERENCE_AUTO_SET           = 0x0125, // Auto-detected interference grid (BLOB2)
    INTERFERENCE_AUTO_ENABLE        = 0x0139, // Enable interference auto-detection (BOOL)
    EDGE_AUTO_SET                   = 0x0149, // Auto-detected edge grid (BLOB2)
    EDGE_AUTO_ENABLE                = 0x0150, // Enable edge auto-detection (BOOL)
    DELETE_FALSE_TARGETS            = 0x0160, // Delete one track: UINT8 slot 0..9. Can hang FW1, see delete_track_()
    RESET_ABSENT_STATUS             = 0x0113, // BOOL: force "room empty" (FW1 FUN_00029180)

    // --- Location Tracking ---
    LOCATION_REPORT_ENABLE          = 0x0112, // Enable target streaming (0/1)
    LOCATION_TRACKING_DATA          = 0x0117, // Per-target position data (BLOB2)
    ANGLE_SENSOR_DATA               = 0x0120, // Accelerometer angle (reverse-read)
    DEVICE_DIRECTION                = 0x0143, // Device orientation (reverse-read)

    // --- People Counting ---
    PEOPLE_COUNTING                 = 0x0155, // People counting data
    PEOPLE_COUNT_REPORT_ENABLE      = 0x0158, // Enable people count reports (BOOL)
    PEOPLE_NUMBER_ENABLE            = 0x0162, // Enable people number tracking (BOOL)
    TARGET_TYPE_ENABLE              = 0x0163, // AI person detection (BOOL)
    REALTIME_PEOPLE                 = 0x0164, // Real-time people data
    ONTIME_PEOPLE_NUMBER            = 0x0165, // Periodic total person count (UINT32)
    REALTIME_COUNT                  = 0x0166, // Real-time count
    ZONE_PEOPLE_NUMBER              = 0x0175, // Native per-zone count [zone_id<<8|count]

    // --- Posture / Activity ---
    TARGET_POSTURE                  = 0x0154, // Target posture reports
    POSTURE_REPORT_ENABLE           = 0x0157, // Enable posture reporting (BOOL)
    DWELL_TIME_ENABLE               = 0x0172, // Enable dwell tracking
    WALK_DISTANCE_ENABLE            = 0x0173, // Enable walking distance
    WALK_DISTANCE_ALL               = 0x0174, // Walking distance data

    // --- Fall Detection ---
    // FALL_DETECTION_RESULT is the event the radar emits when it detects a fall.
    // Confirmed via Ghidra of FW2 MSS (mode 8) 2026-04-18: FUN_0001db70 emits
    // op=5 SubID=0x0121 with 1-byte payload (0=clear, 1=fall type A, 2=fall type B).
    // Identity confirmed by the debug string "fall_detection:%d" at the emit site
    // AND by the stock ESP dispatch table at 0x3ffb13b8 binding 0x0121 →
    // radar_fall_detection. The prior label "ANGLE_SENSOR_REV" on this SubID was
    // incorrect. The prior value 0x0306 for FALL_DETECTION_RESULT was fiction —
    // no MSS firmware emits 0x0306.
    FALL_DETECTION_RESULT           = 0x0121, // Fall detection event (uint8: 0=clear, 1=fall type A, 2=fall type B)
    FALL_SENSITIVITY                = 0x0123, // Fall detection sensitivity
    FALL_OVERTIME_PERIOD            = 0x0134, // Fall overtime period
    FALL_OVERTIME_DETECTION         = 0x0135, // Historical name: not fall overtime (stock handler 0x400df760)
    FALL_OVERTIME_REPORT            = 0x0136, // Historical name: null entry in stock's registration table
    FALL_DELAY_TIME                 = 0x0179, // Delay before confirming fall (uint16)
    FALLDOWN_BLIND_ZONE             = 0x0180, // Fall detection exclusion zones (40B grid)
    RADAR_TEXT_OUTPUT               = 0x0901, // Its debug text: 0 nowhere, 1 to us but without reports, 2 second UART (at boot)

    // --- Sleep Monitoring ---
    SLEEP_REPORT_ENABLE             = 0x0156, // Enable sleep reporting (BOOL)
    SLEEP_DATA                      = 0x0159, // Sleep tracking data
    SLEEP_STATE                     = 0x0161, // Current sleep state
    SLEEP_PRESENCE                  = 0x0167, // Sleep zone presence
    SLEEP_MOUNT_POSITION            = 0x0168, // Sleep zone mount position
    SLEEP_ZONE_SIZE                 = 0x0169, // Sleep zone dimensions
    SLEEP_IN_OUT                    = 0x0171, // Sleep zone entry/exit
    SLEEP_EVENT                     = 0x0176, // Sleep events
    SLEEP_BED_HEIGHT                = 0x0177, // Bed/mattress height (uint16)
    OVERHEAD_HEIGHT                 = 0x0178, // Ceiling height (uint16)

    // (HW_VERSION = 0x0101 and DEBUG_LOG = 0x0201 defined in System/Info section above)

    // --- Temperature ---
    TEMPERATURE                     = 0x0128, // Radar chip temperature
    THERMO_EN                       = 0x0138, // Enable temperature reporting (BOOL)
    THERMO_DATA                     = 0x0141, // Temperature data mode

    INVALID                         = 0xFFFF,
};

struct FP2Command {
  OpCode type;
  AttrId attr_id;
  std::vector<uint8_t> data;
  uint32_t last_send_time;
  uint8_t retry_count;
  uint8_t seq{0};  // sequence number of the last transmission
  bool init_burst{false};  // part of the init burst (see init_burst_done_())
  bool text_route{false};  // a step of RadarTextRoute
  bool once{false};  // dropped, not sent again, when the radar doesn't ACK it
};

class FP2LocationSwitch : public switch_::Switch {
public:
  void set_parent(FP2Component *parent) { parent_ = parent; }

protected:
  void write_state(bool state) override;
  FP2Component *parent_{nullptr};
};

class FP2PetFilterSwitch : public switch_::Switch {
public:
  void set_parent(FP2Component *parent) { parent_ = parent; }

protected:
  void write_state(bool state) override;
  FP2Component *parent_{nullptr};
};

// Has the radar send its own debug text (0x0901). Off at every boot by default.
class FP2RadarDebugSwitch : public switch_::Switch {
public:
  void set_parent(FP2Component *parent) { parent_ = parent; }

protected:
  void write_state(bool state) override;
  FP2Component *parent_{nullptr};
};

// Turns the encrypted debug port on and off. Off at every boot by default
// (restore_mode ALWAYS_OFF).
class FP2DebugPortSwitch : public switch_::Switch {
public:
  void set_parent(FP2Component *parent) { parent_ = parent; }

protected:
  void write_state(bool state) override;
  FP2Component *parent_{nullptr};
};

class FP2OperatingModeSelect : public select::Select {
public:
  void set_parent(FP2Component *parent) { parent_ = parent; }

protected:
  void control(const std::string &value) override;
  FP2Component *parent_{nullptr};
};

class FP2CalibrateEdgeButton : public button::Button {
public:
  void set_parent(FP2Component *parent) { parent_ = parent; }

protected:
  void press_action() override;
  FP2Component *parent_{nullptr};
};

class FP2CalibrateInterferenceButton : public button::Button {
public:
  void set_parent(FP2Component *parent) { parent_ = parent; }

protected:
  void press_action() override;
  FP2Component *parent_{nullptr};
};

class FP2ClearEdgeButton : public button::Button {
public:
  void set_parent(FP2Component *parent) { parent_ = parent; }

protected:
  void press_action() override;
  FP2Component *parent_{nullptr};
};

class FP2ClearInterferenceButton : public button::Button {
public:
  void set_parent(FP2Component *parent) { parent_ = parent; }

protected:
  void press_action() override;
  FP2Component *parent_{nullptr};
};

class FP2DeleteFalseTargetsButton : public button::Button {
public:
  void set_parent(FP2Component *parent) { parent_ = parent; }

protected:
  void press_action() override;
  FP2Component *parent_{nullptr};
};

class FP2ResetAbsenceButton : public button::Button {
public:
  void set_parent(FP2Component *parent) { parent_ = parent; }

protected:
  void press_action() override;
  FP2Component *parent_{nullptr};
};

class FP2RadarOtaButton : public button::Button {
public:
  void set_parent(FP2Component *parent) { parent_ = parent; }

protected:
  void press_action() override;
  FP2Component *parent_{nullptr};
};

class FP2RadarFwStageButton : public button::Button {
public:
  void set_parent(FP2Component *parent) { parent_ = parent; }

protected:
  void press_action() override;
  FP2Component *parent_{nullptr};
};

#ifdef USE_FP2_RADAR_UPDATE
// Home Assistant update entity for the radar firmware. Installed version: the
// build number in the radar's 0x0102 heartbeat. Latest version: the project's
// manifest (manifest_url). Install stages the image (size + MD5 checked) and
// runs the same XMODEM transfer as the Trigger Radar OTA button.
class FP2RadarUpdate : public update::UpdateEntity {
public:
  void set_parent(FP2Component *parent) { parent_ = parent; }
  void perform(bool force) override;
  void check() override;
  update::UpdateInfo &info() { return this->update_info_; }
  void set_update_state(update::UpdateState state) { this->state_ = state; }

protected:
  FP2Component *parent_{nullptr};
};
#endif

class FP2ResetRadarButton : public button::Button {
public:
  void set_parent(FP2Component *parent) { parent_ = parent; }

protected:
  void press_action() override;
  FP2Component *parent_{nullptr};
};

class FP2RebootSensorButton : public button::Button {
public:
  void set_parent(FP2Component *parent) { parent_ = parent; }

protected:
  void press_action() override;
  FP2Component *parent_{nullptr};
};

class FP2Component : public Component, public uart::UARTDevice {
public:
  void setup() override;
  void loop() override;
  void dump_config() override;

  // Configuration setters
  void set_debug_mode(bool val) { debug_mode_ = val; }
  void set_emulate_stock(bool val) { emulate_stock_ = val; }
  void set_disable_extended_reports(bool val) { disable_extended_reports_ = val; }
  bool extended_reports_disabled() const { return disable_extended_reports_; }
  void set_radar_reset_pin(GPIOPin *pin) { reset_pin_ = pin; }
  void set_presence_when_lost(PresenceWhenLost val) { presence_when_lost_ = val; }
  void set_mounting_position(uint8_t pos) { mounting_position_ = pos; }
  void set_left_right_reverse(bool val) { left_right_reverse_ = val; }

  void set_fall_detection_sensitivity(uint8_t val) {
    // Stock radar clamps FALL_SENSITIVITY to 0..3 in the cloud-write
    // handler (verified via Ghidra: `bltui a10, 0x4, …` in
    // HandleCloud_Write_Dispatcher). Values >= 4 are silently dropped
    // by the radar. Clamp here so the YAML value matches the radar's
    // accepted range and we never waste a WRITE on a value that will
    // be rejected.
    fall_detection_sensitivity_ = val > 3 ? 3 : val;
  }
  void set_fall_overtime_period(uint32_t val) {
    fall_overtime_period_ = val;
  }
  void set_fall_overtime_sensor(binary_sensor::BinarySensor *sensor) {
    fall_overtime_sensor_ = sensor;
  }
  void set_dwell_time_enable(bool val) {
    dwell_time_enable_ = val;
  }
  void set_sleep_mount_position(uint8_t val) {
    sleep_mount_position_ = val;
  }
  void set_sleep_zone_size(uint32_t val) {
    sleep_zone_size_ = val;
  }
  void set_fall_delay_time(uint16_t val) {
    fall_delay_time_ = val;
  }
  void set_sleep_bed_height(uint16_t val) {
    sleep_bed_height_ = val;
  }
  void set_overhead_height(uint16_t val) {
    overhead_height_ = val;
  }
  void set_falldown_blind_zone(const std::vector<uint8_t> &grid);

  void set_interference_grid(const std::vector<uint8_t> &grid);
  void set_exit_grid(const std::vector<uint8_t> &grid);
  void set_edge_grid(const std::vector<uint8_t> &grid);

  void set_presence_sensitivity(uint8_t val) { global_presence_sensitivity_ = val; }
  void set_motion_sensor(binary_sensor::BinarySensor *sensor) { global_motion_sensor_ = sensor; }
  void set_presence_sensor(binary_sensor::BinarySensor *sensor) { global_presence_sensor_ = sensor; }

  //void add_zone(uint8_t id, binary_sensor::BinarySensor *sens,
  //              const std::vector<uint8_t> &grid, uint8_t sensitivity);
  void set_zones(const std::vector<FP2Zone*> &zones);
#ifdef USE_FP2_FINE_ZONES
  // A zone of any shape. `corners`: x, y, x, y, ... in cm, as in 0x0117.
  void add_fine_zone(binary_sensor::BinarySensor *sensor, const std::vector<int16_t> &corners);
#endif

  void set_occupancy_heatmap_sensor(text_sensor::TextSensor *sensor) { heatmap_sensor_ = sensor; }
  void set_heatmap_interval(uint32_t ms) { heatmap_interval_ms_ = ms; }
  // Deletes a track after this long without a sign of life (0 = never). Zone
  // Detection only. log_only deletes nothing and logs what it would delete.
  void set_still_timeout(uint32_t ms, bool log_only = false) { ghosts_.set_still_timeout(ms, log_only); }
  // The same for a track that has been in interference cells, or near them
  // without a sign of life, for this long.
  void set_interference_timeout(uint32_t ms, bool log_only = false) { ghosts_.set_interference_timeout(ms, log_only); }
  // The same for somebody who was last seen walking at a drawn entrance.
  void set_ghost_timeout(uint32_t ms, bool log_only = false) { ghosts_.set_ghost_timeout(ms, log_only); }
  void set_target_tracking_sensor(text_sensor::TextSensor *sensor) {
    target_tracking_sensor_ = sensor;
  }
  void set_target_tracking_interval(uint32_t ms) {
    target_tracking_interval_ms_ = ms;
  }
  void set_location_report_switch(FP2LocationSwitch *sw) {
    location_report_switch_ = sw;
    sw->set_parent(this);
  }
  void set_pet_filter_switch(FP2PetFilterSwitch *sw) {
    pet_filter_switch_ = sw;
    sw->set_parent(this);
  }
  void set_radar_debug_switch(FP2RadarDebugSwitch *sw) {
    radar_debug_switch_ = sw;
    sw->set_parent(this);
  }
  void set_radar_debug_sensor(text_sensor::TextSensor *sensor) { radar_debug_sensor_ = sensor; }
  void set_radar_debug_points(bool points) { radar_points_wanted_ = points; }

  // For other components (fp2_listener.h).
  // points: call its on_points() too, for which the radar has to send them.
  void add_listener(FP2Listener *listener, bool points = false);
  uint8_t get_mounting_position() const { return mounting_position_; }  // 1 wall, 2 left corner, 3 right corner
  bool get_left_right_reverse() const { return left_right_reverse_; }
  // As in the map: 16 x 20 cells. nullptr: there is none.
  const GridMap *get_edge_grid() const { return has_edge_grid_ ? &edge_grid_ : nullptr; }
  const GridMap *get_interference_grid() const { return has_interference_grid_ ? &interference_grid_ : nullptr; }
  // The user's, or else (learned) those the radar learned
  const GridMap *get_entry_exit_grid(bool learned = true) const {
    return has_exit_grid_ ? &exit_grid_ : learned && has_learned_exit_grid_ ? &learned_exit_grid_ : nullptr;
  }
  const std::vector<FP2Zone *> &get_zones() const { return zones_; }
  bool get_presence() const { return global_presence_active_; }  // what the radar says, false after it restarted
  uint32_t get_radar_heard_ms() const { return last_radar_frame_millis_; }  // millis() when it last sent anything
  bool sends_targets() const { return !fall_only_mode_active_ && !sleep_mode_active_; }  // in this operating mode
  // A line of JSON for the debug port (DEBUG_CH_*). Ask first: building it takes time.
  bool debug_port_wants(uint8_t channel) const { return debug_wants_(channel); }
  void debug_port_send(uint8_t channel, const std::string &line) { debug_emit_(channel, line.c_str(), line.size()); }

  void set_operating_mode_select(FP2OperatingModeSelect *sel) {
    operating_mode_select_ = sel;
    sel->set_parent(this);
  }
  // Returns false if the change was refused.
  bool set_operating_mode(const std::string &mode);

  void set_calibrate_edge_button(FP2CalibrateEdgeButton *btn) {
    calibrate_edge_button_ = btn;
    btn->set_parent(this);
  }
  void set_calibrate_interference_button(FP2CalibrateInterferenceButton *btn) {
    calibrate_interference_button_ = btn;
    btn->set_parent(this);
  }
  void set_clear_edge_button(FP2ClearEdgeButton *btn) {
    clear_edge_button_ = btn;
    btn->set_parent(this);
  }
  void set_clear_interference_button(FP2ClearInterferenceButton *btn) {
    clear_interference_button_ = btn;
    btn->set_parent(this);
  }
  void set_delete_false_targets_button(FP2DeleteFalseTargetsButton *btn) {
    delete_false_targets_button_ = btn;
    btn->set_parent(this);
  }
  void set_radar_ota_button(FP2RadarOtaButton *btn) {
    radar_ota_button_ = btn;
    btn->set_parent(this);
  }
  void set_reset_radar_button(FP2ResetRadarButton *btn) {
    reset_radar_button_ = btn;
    btn->set_parent(this);
  }
  void set_reset_absence_button(FP2ResetAbsenceButton *btn) { btn->set_parent(this); }
  void set_reboot_sensor_button(FP2RebootSensorButton *btn) {
    reboot_sensor_button_ = btn;
    btn->set_parent(this);
  }
#ifdef USE_FP2_DEBUG_PORT
  // Encrypted debug port (debug_server.h). Off until its switch turns it on.
  void set_debug_port(uint16_t port, bool commands, std::array<uint8_t, 32> psk);
  void set_debug_port_switch(FP2DebugPortSwitch *sw) { debug_port_switch_ = sw; }
  void set_debug_port_enabled(bool enabled);
#endif

  void trigger_edge_calibration();
  void trigger_interference_calibration();
  void clear_edge_calibration();
  GridMap default_edge_grid_() const;
  void tracks_deleted() {  // tells the listeners
#ifdef USE_FP2_TARGET_LISTENER
    for (auto *listener : listeners_)
      listener->on_tracks_deleted();
#endif
  }
  void trigger_delete_false_targets();
  void trigger_reset_absence();
  void clear_interference_calibration();
  void trigger_radar_ota();
  void trigger_radar_fw_stage();
  void trigger_reset_radar();
  void trigger_reboot_sensor();
  void set_radar_firmware_url(const std::string &url) { radar_firmware_url_ = url; }
#ifdef USE_FP2_RADAR_UPDATE
  void set_radar_update(FP2RadarUpdate *upd, const std::string &manifest_url, uint32_t check_interval_ms) {
    radar_update_ = upd;
    radar_manifest_url_ = manifest_url;
    radar_manifest_interval_ms_ = check_interval_ms;
    upd->set_parent(this);
  }
  void radar_update_check();
  void radar_update_install(bool force);
#endif
  void set_radar_fw_stage_button(FP2RadarFwStageButton *btn) {
    radar_fw_stage_button_ = btn;
    btn->set_parent(this);
  }

  void set_edge_label_grid_sensor(text_sensor::TextSensor *sensor) {
    ESP_LOGI(TAG, "set_edge_label_grid_sensor called (has_edge_grid_=%d)", has_edge_grid_);
    edge_label_grid_sensor_ = sensor;
    if (has_edge_grid_ && edge_label_grid_sensor_ != nullptr) {
      ESP_LOGI(TAG, "Publishing edge label grid from setter");
      edge_label_grid_sensor_->publish_state(grid_to_hex_card_format(edge_grid_));
    } else {
      ESP_LOGW(TAG, "NOT publishing edge label grid from setter (has_grid=%d, sensor=%p)", has_edge_grid_, edge_label_grid_sensor_);
    }
  }
  void set_entry_exit_grid_sensor(text_sensor::TextSensor *sensor) {
    ESP_LOGI(TAG, "set_entry_exit_grid_sensor called (has_exit_grid_=%d)", has_exit_grid_);
    entry_exit_grid_sensor_ = sensor;
    if (has_exit_grid_ && entry_exit_grid_sensor_ != nullptr) {
      ESP_LOGI(TAG, "Publishing entry/exit grid from setter");
      entry_exit_grid_sensor_->publish_state(grid_to_hex_card_format(exit_grid_));
    } else {
      ESP_LOGW(TAG, "NOT publishing entry/exit grid from setter (has_grid=%d, sensor=%p)", has_exit_grid_, entry_exit_grid_sensor_);
    }
  }
  void set_interference_grid_sensor(text_sensor::TextSensor *sensor) {
    ESP_LOGI(TAG, "set_interference_grid_sensor called (has_interference_grid_=%d)", has_interference_grid_);
    interference_grid_sensor_ = sensor;
    if (has_interference_grid_ && interference_grid_sensor_ != nullptr) {
      ESP_LOGI(TAG, "Publishing interference grid from setter");
      interference_grid_sensor_->publish_state(grid_to_hex_card_format(interference_grid_));
    } else {
      ESP_LOGW(TAG, "NOT publishing interference grid from setter (has_grid=%d, sensor=%p)", has_interference_grid_, interference_grid_sensor_);
    }
  }
  void set_mounting_position_sensor(text_sensor::TextSensor *sensor) {
    mounting_position_sensor_ = sensor;
    if (mounting_position_sensor_ != nullptr)
      mounting_position_sensor_->publish_state(get_mounting_position_string_());
  }
  // Live accel-derived orientation (independent of YAML mounting_position).
  // This is the value we send to the radar in response to its 0x0143
  // DEVICE_DIRECTION reverse-read query. Wrong orientation can break Fall +
  // Positioning's 3D people-counting pipeline. Updated on change in loop().
  void set_orientation_sensor(text_sensor::TextSensor *sensor) {
    orientation_sensor_ = sensor;
  }
  void set_radar_state_sensor(text_sensor::TextSensor *sensor) {
      radar_state_sensor_ = sensor;
  }
  // What Calibrate Room Boundaries / Calibrate Interference are doing.
  void set_calibration_status_sensor(text_sensor::TextSensor *sensor) {
      calibration_status_sensor_ = sensor;
  }
  void set_radar_temperature_sensor(sensor::Sensor *sensor) {
      radar_temperature_sensor_ = sensor;
  }
  void set_people_count_sensor(sensor::Sensor *sensor) {
      people_count_sensor_ = sensor;
  }
  void set_radar_software_sensor(text_sensor::TextSensor *sensor) {
      radar_software_sensor_ = sensor;
  }
  void set_fall_detection_sensor(binary_sensor::BinarySensor *sensor) {
      fall_detection_sensor_ = sensor;
  }
  void set_sleep_state_sensor(text_sensor::TextSensor *sensor) {
      sleep_state_sensor_ = sensor;
  }
  void set_sleep_presence_sensor(binary_sensor::BinarySensor *sensor) {
      sleep_presence_sensor_ = sensor;
  }
  void set_heart_rate_sensor(sensor::Sensor *sensor) {
      heart_rate_sensor_ = sensor;
  }
  void set_respiration_rate_sensor(sensor::Sensor *sensor) {
      respiration_rate_sensor_ = sensor;
  }
  void set_heart_rate_dev_sensor(sensor::Sensor *sensor) {
      heart_rate_dev_sensor_ = sensor;
  }
  void set_walking_distance_sensor(sensor::Sensor *sensor) {
      walking_distance_sensor_ = sensor;
  }
  void set_max_target_speed_sensor(sensor::Sensor *sensor) {
      max_target_speed_sensor_ = sensor;
  }
  void set_max_target_snr_sensor(sensor::Sensor *sensor) {
      max_target_snr_sensor_ = sensor;
  }
  void set_primary_posture_sensor(text_sensor::TextSensor *sensor) {
      primary_posture_sensor_ = sensor;
  }
  void set_peak_people_count_sensor(sensor::Sensor *sensor) {
      peak_people_count_sensor_ = sensor;
  }
  void set_new_tracks_count_sensor(sensor::Sensor *sensor) {
      new_tracks_count_sensor_ = sensor;
  }
  void set_people_entries_sensor(sensor::Sensor *sensor) {
      people_entries_sensor_ = sensor;
  }
  void set_dwell_time_sensor(sensor::Sensor *sensor) {
      dwell_time_sensor_ = sensor;
  }
  void set_proximity_event_sensor(text_sensor::TextSensor *sensor) {
      proximity_event_sensor_ = sensor;
  }
  void set_sleep_event_sensor(sensor::Sensor *sensor) {
      sleep_event_sensor_ = sensor;
  }
  void set_debug_log_sensor(text_sensor::TextSensor *sensor) {
      debug_log_sensor_ = sensor;
  }

  void set_fp2_accel(aqara_fp2_accel::AqaraFP2Accel *accel) {
      fp2_accel_ = accel;
  }

  void set_location_reporting_enabled(bool enabled);
  void set_pet_filter_enabled(bool enabled);
  // Returns false if it was refused.
  bool set_radar_debug(bool enabled);

  // Grid format conversion
  std::string grid_to_hex_card_format(const GridMap &grid);
  std::string grid_to_hex_full_format(const GridMap &grid);

  // Map configuration
  void set_map_config_json(const std::string &json) { map_config_json_ = json; }
  JsonDocument get_map_config_json();
  void json_get_map_data(JsonObject root);
  // Runtime map editing, for an API action with a `config` string variable:
  //   - action: set_map_config
  //     supports_response: only
  //     variables: { config: string }
  //     then:
  //       - api.respond:
  //           data: !lambda 'id(fp2).json_set_map_data(config, root);'
  // Takes std::string or StringRef (ESPHome 2026.x passes the latter).
  template<typename S> void json_set_map_data(const S &config, JsonObject root) {
    this->apply_map_json_(std::string(config.c_str(), config.size()), root);
  }

protected:
  // Internal logic
  void process_command_queue_();
  void send_next_command_();
  void resend_command_();
  void push_command_(FP2Command &&cmd);
  void handle_incoming_byte_(uint8_t byte);
  void parse_byte_(uint8_t byte);
  void parse_damaged_();
  const char* get_mounting_position_string_();
  void handle_parsed_frame_(uint8_t type, AttrId attr_id,
                            const std::vector<uint8_t> &payload);
  void handle_ack_(AttrId attr_id, const std::vector<uint8_t> &payload);
  void handle_report_(AttrId attr_id, const std::vector<uint8_t> &payload);
  void handle_location_tracking_report_(const std::vector<uint8_t> &payload);
  void check_people_count_(const std::vector<uint8_t> &targets);
#ifdef USE_FP2_TARGET_LISTENER
  void tell_targets_(const std::vector<uint8_t> &payload);  // the listeners
#endif
  void handle_temperature_report_(const std::vector<uint8_t> &payload);
  void handle_response_(AttrId attr_id, const std::vector<uint8_t> &payload);
  void handle_reverse_read_request_(AttrId attr_id);
  void send_ack_(AttrId attr_id);
  // Builds and writes one frame immediately (bypasses the command queue).
  void write_frame_(OpCode op, uint8_t seq, const std::vector<uint8_t> &payload);
  uint8_t next_tx_seq_{0};

  // Initialization
  void perform_reset_();
  void check_initialization_();
  void publish_radar_state_(const char *state);

  // Mark sensors N/A (NaN/false/"none") for entities the new mode
  // won't produce. Called from set_operating_mode() on every mode
  // change so HA never shows stale values from the previous mode.
  void publish_mode_scoped_sensor_reset_(uint8_t scene_mode);

  // Quiet-timeout auto-clear for Sleep Monitoring. FW3 stops emitting
  // state entirely once GTrack releases the track, so we need to infer
  // "room empty" from radar silence.
  void check_sleep_quiet_timeout_();
  void somebody_in_bed_();
  void publish_orientation_if_changed_();
  static constexpr uint32_t SLEEP_QUIET_TIMEOUT_MS_ = 60000U;   // 60 s

  aqara_fp2_accel::AqaraFP2Accel *fp2_accel_{nullptr};

  GPIOPin *reset_pin_{nullptr};
  bool init_done_{false};
  bool radar_ready_{false};  // Set when radar finishes booting (non-heartbeat frame received)
  bool debug_mode_{false};   // Verbose protocol logging
  bool disable_extended_reports_{false};  // force 0x0157/0158/0162 FALSE (pre-2026-11 behaviour)
  bool emulate_stock_{false}; // Sleep Monitoring only: skip the init WRITE burst (see check_initialization_)
  bool global_presence_active_{false};
  uint32_t last_heartbeat_millis_{0};
  // millis() of last sleep-occupancy signal (any 0x0159 frame, 0x0167 ON,
  // or 0x0171 ON). Used to suppress 0x0104=0 clear cascade while a sleeper
  // is being tracked — including the first ~30 s after FW3 boot when HR is
  // still 0 because FFT windows haven't filled.
  uint32_t last_vitals_millis_{0};

  // Configuration State
  uint8_t mounting_position_{0x01}; // Default Wall
  bool left_right_reverse_{false};
  // As compiled from YAML; mounting_position_ / left_right_reverse_ may have
  // been changed from the card since (mount_overridden_).
  uint8_t yaml_mounting_position_{0x01};
  bool yaml_left_right_reverse_{false};
  bool mount_overridden_{false};
  ESPPreferenceObject mount_pref_;
  // Settings the card can change, as compiled from YAML, and which of them
  // the card has changed (MapSettingsPref::mask bits, SETTING_*).
  MapObjectsPref objects_{};
  ESPPreferenceObject objects_pref_;
  MapSettingsPref yaml_settings_{};
  uint8_t settings_mask_{0};
  ESPPreferenceObject settings_pref_;
  static constexpr uint8_t SETTING_PRESENCE = 1, SETTING_FALL = 2, SETTING_SLEEP_POS = 4, SETTING_BED = 8,
                           SETTING_CEILING = 16, SETTING_SLEEP_SIZE = 32;
  uint8_t fall_detection_sensitivity_{1};
  uint32_t fall_overtime_period_{0};    // 0 = not configured (ms)
  uint16_t fall_delay_time_{0};         // 0 = not configured
  bool dwell_time_enable_{false};
  uint8_t sleep_mount_position_{0};     // 0 = not configured
  uint32_t sleep_zone_size_{0};         // 0 = not configured
  uint16_t sleep_bed_height_{0};        // 0 = not configured
  uint16_t overhead_height_{0};         // 0 = not configured
  uint8_t radar_hw_version_{0};         // Captured from 0x0101 during boot
  GridMap falldown_blind_zone_{};
  bool has_falldown_blind_zone_{false};

  // Grids (Optional)
  GridMap interference_grid_{};
  bool has_interference_grid_{false};
  GridMap exit_grid_{};
  bool has_exit_grid_{false};
  GridMap edge_grid_{};
  bool has_edge_grid_{false};
  // Entrances the radar learned by itself (0x0109 sent by the radar while no
  // user exit grid is set). Shown on the card; never written back.
  GridMap learned_exit_grid_{};
  bool has_learned_exit_grid_{false};

  // Runtime map editing (set_map_config, calibrate/clear buttons). The YAML
  // values are kept so a saved edit can be checked against them and undone.
  struct LayerState {
    GridMap yaml_grid{};
    bool yaml_has{false};
    bool overridden{false};
    ESPPreferenceObject pref;
  };
  LayerState layer_state_[3];
  GridMap &layer_grid_(MapLayer layer);
  bool &layer_has_(MapLayer layer);
  void load_map_overrides_();
  void take_over_zone_settings_();
  void persist_layer_(MapLayer layer);
  void persist_zone_(FP2Zone *zone);
  void persist_zone_info_(FP2Zone *zone);
  void send_layer_(MapLayer layer);
  // send_activation: also resend the zone list (0x0202) when a spare zone
  // changes; reset_map_to_yaml_ sends it once for all of them instead.
  void send_zone_(FP2Zone *zone, bool send_activation = true);
  void send_zone_type_(const FP2Zone *zone);
  void send_zone_activation_();
  bool zone_active_(const FP2Zone *zone) const;
  void reset_map_to_yaml_();
  void apply_map_json_(const std::string &config, JsonObject root);
  // Sets the mount and mirror, sends them to the radar if it is set up, and
  // publishes the mounting text sensor. persist: save them on the device.
  void apply_mount_(uint8_t mounting_position, bool left_right_reverse, bool persist);
  // The settings as they are now, and their hash for MapSettingsPref.
  MapSettingsPref current_settings_() const;
  static uint32_t settings_hash_(const MapSettingsPref &s);
  // Sends one setting (SETTING_* bit) to the radar, if it is set up.
  void send_setting_(uint8_t bit);
  uint32_t mount_yaml_hash_() const {
    return 0x4D300000UL | (static_cast<uint32_t>(yaml_mounting_position_) << 8) | (yaml_left_right_reverse_ ? 1 : 0);
  }
  static uint32_t map_hash_(const GridMap &grid, uint8_t extra);

  // Global zone
  uint8_t global_presence_sensitivity_{2}; // Default Medium
  binary_sensor::BinarySensor *global_presence_sensor_{nullptr};
  binary_sensor::BinarySensor *global_motion_sensor_{nullptr};

  // Zones
  std::vector<FP2Zone*> zones_;
  text_sensor::TextSensor *target_tracking_sensor_{nullptr};
  FP2LocationSwitch *location_report_switch_{nullptr};
  FP2PetFilterSwitch *pet_filter_switch_{nullptr};
  bool pet_filter_enabled_{false};
  // The radar's debug text. Only bytes outside frames go to it.
  FP2RadarDebugSwitch *radar_debug_switch_{nullptr};
  bool radar_debug_{false};
  RadarText radar_text_;
  text_sensor::TextSensor *radar_debug_sensor_{nullptr};  // every line, for the card's radar viewer
  RadarTextBatch radar_text_batch_;
  void radar_text_publish_();
  bool radar_points_wanted_{false};  // radar_debug_points
  RadarPoints radar_points_;
  std::vector<FP2Listener *> listeners_;
  std::vector<FP2Listener *> point_listeners_;  // those of them that want the points
  bool radar_points_off_{false};                // given up: no more points until the ESP32 restarts
  uint8_t radar_points_failures_{0};            // within an hour...
  uint32_t radar_points_failed_ms_{0};          // ...of this one
  uint32_t radar_points_ms_{0};                 // the last frame's, or when they were asked for
  bool listeners_want_points_() const {
    return !point_listeners_.empty() && !radar_points_off_ && text_route_obstacle_() == nullptr;
  }
  void radar_points_failed_(const char *why);
  void radar_text_emit_(const std::string &line);  // to the debug port
  enum class TextRoute : uint8_t { NONE, MOVING, READY };
  TextRoute text_route_{TextRoute::NONE};  // since the radar's last start
  uint8_t text_route_step_{0};             // steps it has confirmed
  uint32_t text_route_started_ms_{0};
  // 0x0901, which says what the radar sends: 2 its text, and the points if the
  // route has them, 3 only the points, 0 nothing
  enum class RadarOutput : uint8_t { NOTHING = 0, TEXT = 2, POINTS = 3, UNKNOWN = 0xFF };
  RadarOutput radar_output_{RadarOutput::UNKNOWN};  // as last told, since its last start
  uint32_t radar_text_asked_ms_{0};        // waiting for the first line since
  uint8_t radar_build_{0};                 // from its heartbeat
  const char *text_route_obstacle_() const;  // why this radar can't send them; nullptr: it can
  void radar_text_loop_();
  void radar_text_refuse_(const char *why);
  void text_route_send_();
  void text_route_acked_(bool ok);
  void text_route_done_(bool points);
  bool text_route_wants_points_() const { return radar_points_wanted_ || listeners_want_points_(); }
  void text_route_failed_();
  bool radar_text_log_frame_{false};     // this radar frame's tracks go to the log
  uint32_t radar_text_logged_ms_{0};
  void radar_text_byte_(uint8_t byte);
  bool ota_radar_text_on_{false};        // the OTA task must turn it off first
  bool ota_stop_radar_text_();           // OTA task only
  FP2OperatingModeSelect *operating_mode_select_{nullptr};
  bool sleep_mode_active_{false};
  // True when the saved mode is "Fall Detection" (index 1). False for
  // everything else, including "Fall + Positioning" (index 3). Gates
  // LOCATION_REPORT_ENABLE — Fall Detection suppresses 0x0117 target
  // streaming, Fall + Positioning enables it.
  bool fall_only_mode_active_{false};
  // Incrementing u8 counter sent as the value of WRITE 0x0203 on every
  // heartbeat while in sleep mode. Mirrors stock ESP32 behavior at
  // heartbeat_config_sync (fp2_aqara_fw1.bin @ 0x400decd4).
  ESPPreferenceObject operating_mode_pref_;
  bool operating_mode_published_{false};
  FP2CalibrateEdgeButton *calibrate_edge_button_{nullptr};
  FP2CalibrateInterferenceButton *calibrate_interference_button_{nullptr};
  FP2ClearEdgeButton *clear_edge_button_{nullptr};
  FP2ClearInterferenceButton *clear_interference_button_{nullptr};
  FP2DeleteFalseTargetsButton *delete_false_targets_button_{nullptr};
  FP2RadarOtaButton *radar_ota_button_{nullptr};
  FP2RadarFwStageButton *radar_fw_stage_button_{nullptr};
  FP2ResetRadarButton *reset_radar_button_{nullptr};
  FP2RebootSensorButton *reboot_sensor_button_{nullptr};

  // Debug port (debug_server.h): raw mode lets a client own the radar UART.
  // debug_wants_() and debug_emit_() are no-ops without the debug port, so
  // the emit points need no #ifdefs.
  volatile bool debug_raw_mode_{false};
  bool debug_wants_(uint8_t channel) const {
#ifdef USE_FP2_DEBUG_PORT
    return debug_server_.wants(channel);
#else
    (void) channel;
    return false;
#endif
  }
  void debug_emit_(uint8_t channel, const char *line, size_t len) {
#ifdef USE_FP2_DEBUG_PORT
    debug_server_.emit(channel, line, len);
#else
    (void) channel;
    (void) line;
    (void) len;
#endif
  }
  void debug_emit_targets_(const std::vector<uint8_t> &payload);
  void debug_emit_debug_(const std::string &msg);
#ifdef USE_FP2_DEBUG_PORT
  DebugServer debug_server_;
  FP2DebugPortSwitch *debug_port_switch_{nullptr};
  uint8_t debug_rx_burst_[256];
  size_t debug_rx_burst_len_{0};
  uint32_t debug_rx_burst_start_ms_{0};
  void debug_loop_();
  std::string debug_command_(const std::string &cmd, const std::string &args);
  void debug_observe_rx_(uint8_t byte);
  void debug_flush_rx_burst_();
  void debug_emit_tx_(const std::vector<uint8_t> &frame);
#endif
  bool location_reporting_active_{false};
  uint32_t target_tracking_interval_ms_{500};
  uint32_t last_target_publish_millis_{0};
  uint32_t last_speed_snr_publish_millis_{0};

  // Occupancy heat map. Each 0x0117 frame adds the time since the previous
  // frame to every target's 25 cm cell and posture; the totals go out on
  // heatmap_sensor_ every heatmap_interval_ms_ (sooner if the list fills), as
  // base64 of [version 1][seq u16][window s u8] then 3 bytes per entry:
  // cell (10 bits) << 14 | posture (2 bits) << 12 | seconds (12 bits).
  // Cell = row * 32 + col: col = (400 - x_cm) / 25 (0-31), row = y_cm / 25
  // (0-27, the 7 m the card shows). Posture is the radar's value: 0 unknown,
  // 1 sitting, 2 standing, 3 lying (FW1 never sends 3). The sequence number keeps every summary a new state, so the
  // recorder never merges two identical minutes.
  struct HeatEntry {
    uint16_t cell;
    uint8_t posture;
    uint32_t ms;
  };
  static const size_t HEATMAP_MAX_ENTRIES = 61;  // keeps the base64 within HA's 255-character state
  static const uint32_t HEATMAP_MAX_GAP_MS = 1000;
  text_sensor::TextSensor *heatmap_sensor_{nullptr};
  uint32_t heatmap_interval_ms_{60000};
  std::vector<HeatEntry> heat_entries_;
  uint32_t heat_window_start_{0};
  uint32_t heat_last_frame_{0};
  uint16_t heat_seq_{0};
  void heatmap_add_frame_(const std::vector<uint8_t> &payload);
  void heatmap_flush_();
  // Posture reports (0x0157) are on when a zone has a posture entity or the
  // heat map is configured (it splits time by posture).
  bool posture_reports_wanted_() const;

  // Grid text sensors
  text_sensor::TextSensor *edge_label_grid_sensor_{nullptr};
  text_sensor::TextSensor *entry_exit_grid_sensor_{nullptr};
  text_sensor::TextSensor *interference_grid_sensor_{nullptr};
  text_sensor::TextSensor *mounting_position_sensor_{nullptr};
  text_sensor::TextSensor *orientation_sensor_{nullptr};
  uint8_t last_published_orientation_{0xFF};  // sentinel ≠ any valid value

  text_sensor::TextSensor *radar_state_sensor_{nullptr};
  text_sensor::TextSensor *calibration_status_sensor_{nullptr};

  // Auto-detection runs. The radar reports no progress, only its result
  // (0x0149, 0x0125). FW1 runs room boundaries for 180 frames and
  // interference for 50 (0x0150 -> FUN_00025d64, 0x0139 -> FUN_00026210,
  // counted down in the frame loop 0x7fa8), and heartbeats every 8 frames,
  // so heartbeats since the start measure progress in radar frames.
  enum class CalibKind : uint8_t { EDGE = 0, INTERFERENCE = 1 };
  enum class CalibState : uint8_t { IDLE = 0, QUEUED, RUNNING, DONE, NO_RESULT };
  struct CalibrationRun {
    CalibState state{CalibState::IDLE};
    uint32_t queued_ms{0};
    uint32_t started_ms{0};   // the radar's ACK of the start
    uint32_t finished_ms{0};
    uint16_t frames_done{0};  // radar frames since the start, from heartbeats
    uint16_t cells{0};        // cells set in the result, in the 14 x 14 view
    uint16_t cells_total{0};  // in the whole 20 x 16 grid
    const char *reason{nullptr};  // why there was no result
    bool rejected{false};         // the radar answered, with a grid that can't be a room
    bool nobody{false};           // the radar answered: it followed nobody (room boundaries)
  };
  CalibrationRun calibrations_[2];
  uint8_t active_scene_mode_{3};     // 3 FW1, 8 FW2, 9 FW3
  uint32_t heartbeat_interval_ms_{0};  // smoothed, for the time left
  std::string calibration_status_last_;
  void calibration_queued_(CalibKind kind);
  void calibration_acked_(AttrId attr_id);
  void calibration_dropped_(AttrId attr_id, const char *reason);
  void calibration_cancel_(const char *reason);
  void calibration_heartbeat_();
  void calibration_result_(CalibKind kind, const GridMap &grid);
  void edge_result_empty_();
  void edge_result_rejected_();
  void calibration_check_();
  void publish_calibration_status_();
  uint16_t calibration_frames_(CalibKind kind) const;
  uint8_t frames_per_heartbeat_() const;
  static const char *calibration_state_name_(CalibState state);
  sensor::Sensor *radar_temperature_sensor_{nullptr};
  sensor::Sensor *people_count_sensor_{nullptr};
  bool people_contradicted_{false};        // the target records say another number,
  uint32_t people_contradicted_since_{0};  // since this millis()
  std::array<uint8_t, 10> track_zone_{};  // track ID -> zone ID from the latest 0x0117 frame (0 = none)
  // Deleting tracks (0x0160): see delete_track_().
  static constexpr uint32_t DELETE_WITHIN_MS = 60;
  static constexpr uint32_t TRACK_GAP_MS = 2000;  // no 0x0117 frame for this long: the next one shows other tracks
  bool delete_track_(uint8_t slot);
  void delete_tracks_(const std::vector<uint8_t> &payload);
  void delete_ghosts_(const std::vector<uint8_t> &payload);
  GhostTracks ghosts_;
  uint32_t rx_empty_millis_{0};       // when everything the radar had sent was read, to the end of a frame
  uint32_t tracked_millis_{0};        // of the latest 0x0117 frame
  uint16_t tracked_slots_{0};         // ... and its track slots, as bits
  uint16_t delete_slots_{0};          // those the button still has to delete
#ifdef USE_FP2_FINE_ZONES
  // 0x0117 comes every 0.75 s while the radar tracks anybody. Without it for
  // this long nobody is there, or the radar has restarted.
  static constexpr uint32_t FINE_ZONES_QUIET_MS = 3000;
  void update_fine_zones_(const std::vector<uint8_t> &payload);
  void clear_fine_zones_();
  void publish_fine_zones_(uint32_t occupied);
  FineZones fine_zones_;
  std::vector<binary_sensor::BinarySensor *> fine_zone_sensors_;  // in the same order
  uint32_t fine_zones_occupied_{0};  // as bits
  uint32_t fine_zones_millis_{0};    // of the latest 0x0117 frame; 0: cleared since
#endif
  text_sensor::TextSensor *radar_software_sensor_{nullptr};
  binary_sensor::BinarySensor *fall_detection_sensor_{nullptr};
  binary_sensor::BinarySensor *fall_overtime_sensor_{nullptr};
  text_sensor::TextSensor *sleep_state_sensor_{nullptr};
  binary_sensor::BinarySensor *sleep_presence_sensor_{nullptr};
  sensor::Sensor *heart_rate_sensor_{nullptr};
  sensor::Sensor *respiration_rate_sensor_{nullptr};
  sensor::Sensor *heart_rate_dev_sensor_{nullptr};
  sensor::Sensor *walking_distance_sensor_{nullptr};
  sensor::Sensor *max_target_speed_sensor_{nullptr};
  sensor::Sensor *max_target_snr_sensor_{nullptr};
  text_sensor::TextSensor *primary_posture_sensor_{nullptr};
  sensor::Sensor *peak_people_count_sensor_{nullptr};
  sensor::Sensor *new_tracks_count_sensor_{nullptr};
  sensor::Sensor *people_entries_sensor_{nullptr};
  sensor::Sensor *dwell_time_sensor_{nullptr};
  text_sensor::TextSensor *proximity_event_sensor_{nullptr};
  sensor::Sensor *sleep_event_sensor_{nullptr};
  text_sensor::TextSensor *debug_log_sensor_{nullptr};

  // Rolling HR window for deviation (std dev) calculation. The radar emits
  // HR every ~6s via SubID 0x0159; 10 samples ≈ 60s of data.
  static constexpr size_t HR_WINDOW_SIZE_ = 10;
  std::deque<uint8_t> hr_window_;

  // Map Configuration (compile-time generated)
  std::string map_config_json_;

  // Communication State
  std::deque<FP2Command> command_queue_;

  // Frame Decoder State
  enum DecoderState {
    SYNC,
    VER_H,
    VER_L,
    SEQ,
    OPCODE,
    LEN_H,
    LEN_L,
    H_CHECK,
    PAYLOAD,
    CRC_L,
    CRC_H
  } state_{SYNC};

  uint8_t rx_seq_;
  uint8_t rx_opcode_;
  uint16_t rx_len_;
  std::vector<uint8_t> rx_payload_;
  uint16_t rx_crc_;
  std::vector<uint8_t> rx_damaged_;  // what followed the header of a damaged frame, to be parsed again

  // Rolling checksum for header
  uint16_t header_sum_{0};

  // Ack Manager
  // We track the SubID of tAttrId::INVALID command we are currently waiting for an ACK for.
  // 0xFFFF = Not waiting.
  AttrId waiting_for_ack_attr_id_{AttrId::INVALID};
  uint32_t last_command_sent_millis_{0};
  static const uint32_t ACK_TIMEOUT_MS = 500;
  static const uint32_t TEXT_ROUTE_ACK_MS = 1000;  // the longest seen took 14 ms
  static const uint8_t MAX_RETRIES = 3;
  static const uint32_t ZONE_CONTRADICTION_MS = 3000;  // see check_zone_presence_()
  // Zero bytes sent before a retry, so a WRITE the radar got only part of
  // can't swallow the retry: its parser finishes a frame with whatever bytes
  // follow (from the header's length), then hunts for the next 0x55. 64 is
  // more than the rest of the longest frame we send (0x0114, 56 bytes).
  static const size_t RESYNC_ZERO_BYTES = 64;

  void enqueue_command_(OpCode type, AttrId attr_id, uint8_t byte_val);
  void enqueue_command_(OpCode type, AttrId attr_id, uint16_t word_val);
  void enqueue_command_(OpCode type, AttrId attr_id, uint32_t dword_val);
  void enqueue_command_(OpCode type, AttrId attr_id, bool bool_val);
  // Zero-payload READ request (wire opcode 0x01, OpCode::READ_REQUEST —
  // it's what stock sends to the
  // radar as "give me the current value of SubID X"). Stock ESP uses this
  // as a "subscribe" pattern: lazy-read helpers FUN_400ded60/deda4/dedec
  // in fp2_aqara_fw1.bin fire READ 0x0102/0x0116/0x0128 when the cloud-
  // channel cached value is zero. Required to kick the radar's report
  // emitter into "subscribed" mode on 0x0128 temperature and possibly
  // 0x0117 vitals/targets.
  void enqueue_read_(AttrId attr_id);
  void enqueue_command_blob2_(AttrId attr_id,
                              const std::vector<uint8_t> &blob_content);
  void send_reverse_response_(AttrId attr_id, uint8_t byte_val);

  // Radar OTA (XMODEM-1K)
  enum class OtaState : uint8_t {
    IDLE,
    TRANSFERRING,       // Sending XMODEM-1K blocks
    ENDING,             // Sending EOT, waiting for ACK
    DONE
  };
  OtaState ota_state_{OtaState::IDLE};
  uint32_t ota_state_start_millis_{0};
  uint32_t ota_firmware_size_{0};
  uint32_t ota_firmware_offset_{0};  // Current read offset
  uint8_t ota_block_num_{1};
  uint8_t ota_retry_count_{0};
  uint8_t ota_can_count_{0};
  uint8_t ota_packet_buf_[1029];     // STX + blk + ~blk + 1024 data + CRC16

  // Background HTTPS-staging task coordination. The HTTP handshake is one
  // blocking call that can starve the idle task WDT if run on the API task;
  // we move the whole staging flow to its own FreeRTOS task.
  volatile bool fw_stage_task_running_{false};
#ifdef USE_RADAR_FW_HTTP
  static void fw_stage_task_entry_(void *arg);
#endif

  // mcu_ota partition looked up at runtime by name (see setup()).
  // Avoids hardcoding an offset — works with any partition layout.
  const esp_partition_t *mcu_ota_partition_{nullptr};

  static const uint32_t XMODEM_BLOCK_SIZE = 1024;
  static const uint32_t OTA_HANDSHAKE_TIMEOUT_MS = 20000;
  static const uint32_t OTA_TRANSFER_TIMEOUT_MS = 3000;
  static const uint8_t OTA_MAX_RETRIES = 5;

  void ota_loop_();
  void ota_send_current_block_();
  void ota_send_eot_();
  void ota_send_trigger_frame_();
  // Runs in the transfer task: the stock trigger sequence, then the XMODEM 'C'
  // handshake. Returns true once two 'C' bytes >= 500 ms apart have arrived.
  bool ota_trigger_and_handshake_();
  bool ota_spawn_transfer_task_();
  static const uint8_t OTA_TRIGGER_TRIES = 3;
  static const uint32_t OTA_TRIGGER_RETRY_MS = 3000;
  static const uint32_t OTA_TRIGGER_RESET_MS = 10;
  static const uint32_t OTA_SILENT_MS = 5000;  // a running radar sends its heartbeat every 1-2 s
  // Validates the image in mcu_ota (MSTR header, `www.aqara.com` trailer at
  // the end of the data, trailer CRC32 over everything before it) and returns
  // the XMODEM transfer size, or 0 if there is no complete, intact image.
  uint32_t ota_detect_firmware_size_();
  // True while any radar-firmware operation (staging, transfer) runs.
  // Everything else that touches the radar UART or reset line refuses then.
  bool radar_update_busy_() const {
    return fw_stage_task_running_ || ota_transfer_task_running_ || ota_state_ != OtaState::IDLE;
  }
  volatile bool ota_transfer_ok_{false};   // set by the transfer task on a confirmed EOT
  uint32_t last_rx_byte_millis_{0};       // for the partial-frame timeout
  uint32_t post_ota_reset_deadline_{0};    // after a good OTA: reset only if no heartbeat by then
  // Per-radar-boot init bookkeeping (reset whenever the radar restarts).
  uint8_t heartbeats_this_boot_{0};        // heartbeats since the radar restarted (init waits for 2)
  // The radar's frame loop runs: its second heartbeat since it restarted (the
  // first comes from its boot code). Until then the command queue holds.
  bool radar_running_() const { return heartbeats_this_boot_ >= 2; }
  // The init burst's commands carry FP2Command::init_burst. Once none is left
  // in the queue (ACKed, sent, or dropped), init_burst_done_() says Ready.
  bool init_burst_active_{false};
  uint8_t work_mode_repairs_{0};           // times in a row the selected mode was sent again
  void check_work_mode_(uint8_t work_mode);
  uint32_t init_burst_started_millis_{0};
  uint32_t init_burst_done_millis_{0};
  std::vector<uint16_t> init_burst_dropped_;  // SubIDs the radar never ACKed
  void pop_command_();                     // pop the queue front; notices the end of the burst
  void init_burst_done_();
  uint8_t radar_mode_{0};                  // the mode the radar says it runs; 0 = it hasn't said yet
  void radar_started_(uint8_t work_mode);  // the radar's own word that it has just started
  bool awaiting_mode_restart_{false};      // WORK_MODE queued; ignore old-firmware heartbeats
  bool boot_states_published_{false};      // the first states of this boot are published
  // What the radar has reported since it started, with global_presence_active_
  // and each zone's presence, motion and approach. It sends these only when
  // they change, so init publishes them instead of assuming an empty room.
  struct RadarReports {
    bool motion{false};
    bool targets{false};                   // a 0x0117 frame came: positions, zone counts and postures are live
    uint8_t motion_code{1};                // last 0x0103; 1 = nobody
    uint32_t people{0};
    uint32_t peak_people{0};
    uint32_t new_tracks{0};
  } reported_;
  void forget_radar_reports_();            // the radar restarts and knows nobody
  // A presence report is sent once. Ask for the room's state, and compare each
  // zone's with the target records, so that a lost frame can't leave them wrong.
  bool presence_checkable_() const { return init_done_ && active_scene_mode_ == 3; }  // FW1
  void handle_presence_answer_(const std::vector<uint8_t> &payload);
  void check_zone_presence_(FP2Zone *zone, const std::vector<uint8_t> &targets);
  void drop_uart_input_();                 // throw away what the radar sent so far
  // Radar watchdog: any valid frame counts as life.
  uint32_t last_radar_frame_millis_{0};
  uint8_t watchdog_resets_{0};             // consecutive resets without hearing back
  void check_radar_watchdog_();
  PresenceWhenLost presence_when_lost_{PresenceWhenLost::UNKNOWN};
  bool presence_unknown_{false};           // until the radar answers again
  void publish_lost_();                    // radar_state Lost, and presence_when_lost
  void publish_nobody_(bool unknown);      // nobody is there, or nobody knows
  void pulse_radar_reset_();               // non-blocking 500 ms reset pulse
  // App.feed_wdt() is only meaningful on the main loop task; the staging task
  // isn't subscribed to the task watchdog and yields with delay() instead.
  TaskHandle_t loop_task_handle_{nullptr};
  void feed_wdt_if_loop_task_() {
    if (xTaskGetCurrentTaskHandle() == loop_task_handle_) App.feed_wdt();
  }
  void reset_protocol_state_();            // forget init/queue state; re-init on next heartbeat
  // What the staging task downloads. Set before the task starts; md5 and size
  // are checked when given (the update entity always gives both).
  std::string stage_url_;
  std::string stage_md5_;
  uint32_t stage_size_{0};
  volatile bool stage_ok_{false};
  volatile uint8_t stage_progress_pct_{0};
  bool start_fw_stage_(const std::string &url, const std::string &md5, uint32_t size);
  bool ota_download_firmware_();
#ifdef USE_RADAR_FW_HTTP
  static bool http_get_small_(const std::string &url, std::string &out, size_t max_len);
#endif
  static uint16_t xmodem_crc16_(const uint8_t *data, size_t len);
  // Result of the last transfer: 0 none, 1 ok, 2 failed.
  volatile uint8_t last_ota_result_{0};

#ifdef USE_FP2_RADAR_UPDATE
  FP2RadarUpdate *radar_update_{nullptr};
  std::string radar_manifest_url_;
  uint32_t radar_manifest_interval_ms_{6 * 60 * 60 * 1000};
  int radar_version_{-1};                  // build number from the 0x0102 heartbeat
  // Manifest fetch (background task; parsed on the main loop).
  volatile bool manifest_task_running_{false};
  std::atomic<bool> manifest_fetch_done_{false};  // set after manifest_body_ is written
  std::atomic<bool> manifest_fetch_ok_{false};
  std::string manifest_body_;
  int manifest_version_{-1};
  std::string manifest_fw_url_;
  std::string manifest_md5_;
  uint32_t manifest_size_{0};
  // Install sequence driven from the main loop.
  enum class RadarInstallPhase : uint8_t { NONE, STAGING, TRANSFERRING, RESTARTING };
  RadarInstallPhase radar_install_phase_{RadarInstallPhase::NONE};
  uint32_t radar_install_phase_start_{0};
  float radar_update_published_progress_{-1.0f};
  static void manifest_task_entry_(void *arg);
  void radar_update_loop_();
  void apply_radar_manifest_();
  void refresh_radar_update_(bool force_publish);
  void radar_install_end_(bool ok, const char *msg);
  void on_radar_version_(uint8_t version);
#endif

  // Dedicated FreeRTOS task for the XMODEM transfer. Running in a task instead
  // of the cooperative main loop keeps the ACK→next-block round-trip as tight
  // as possible, matching what the stock firmware does.
  volatile bool ota_transfer_task_running_{false};
  static void ota_transfer_task_entry_(void *arg);
  void ota_transfer_task_run_();

  // Raw UART trace window — when set_operating_mode() fires this, every TX and
  // RX byte is logged in hex with timestamps for diagnostic purposes. Armed
  // for 15 s after a mode switch is requested.
  std::string radar_firmware_url_;
};

} // namespace aqara_fp2
} // namespace esphome
