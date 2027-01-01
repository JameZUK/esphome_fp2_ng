import binascii
import json

import esphome.codegen as cg
import esphome.config_validation as cv
from esphome import pins
from esphome.components import binary_sensor, button, esp32, select, sensor, switch, uart, update
from esphome.components import text_sensor as text_sensor_
try:
    from esphome.components import socket as esphome_socket
except ImportError:
    esphome_socket = None
from esphome.const import (
    CONF_DEVICE_CLASS,
    DEVICE_CLASS_FIRMWARE,
    CONF_DEVICE_ID,
    CONF_DISABLED_BY_DEFAULT,
    CONF_ENTITY_CATEGORY,
    CONF_ICON,
    CONF_ID,
    CONF_NAME,
    CONF_PORT,
    CONF_SECOND,
    CONF_TIME,
    CONF_MOTION,
    DEVICE_CLASS_TEMPERATURE,
    DEVICE_CLASS_OCCUPANCY,
    DEVICE_CLASS_MOTION,
    STATE_CLASS_MEASUREMENT,
    ENTITY_CATEGORY_CONFIG,
    ENTITY_CATEGORY_DIAGNOSTIC,
    UNIT_CELSIUS,
    ICON_THERMOMETER,
    ICON_MOTION_SENSOR,
)
import esphome.final_validate as fv
from esphome.core import CORE
from esphome.util import Registry

from ..aqara_fp2_accel import AqaraFP2Accel

DEPENDENCIES = ["uart", "api"]
AUTO_LOAD = ["binary_sensor", "button", "select", "text_sensor", "sensor", "switch", "json", "update"]
# esp_http_client is needed for radar firmware OTA download
CODEOWNERS = ["@JameZUK"]

aqara_fp2_ns = cg.esphome_ns.namespace("aqara_fp2")
FP2Component = aqara_fp2_ns.class_("FP2Component", cg.Component, uart.UARTDevice)
FP2LocationSwitch = aqara_fp2_ns.class_("FP2LocationSwitch", switch.Switch)
FP2PetFilterSwitch = aqara_fp2_ns.class_("FP2PetFilterSwitch", switch.Switch)
FP2RadarDebugSwitch = aqara_fp2_ns.class_("FP2RadarDebugSwitch", switch.Switch)
FP2DebugPortSwitch = aqara_fp2_ns.class_("FP2DebugPortSwitch", switch.Switch)
FP2RadarUpdate = aqara_fp2_ns.class_("FP2RadarUpdate", update.UpdateEntity)
FP2OperatingModeSelect = aqara_fp2_ns.class_("FP2OperatingModeSelect", select.Select)
FP2CalibrateEdgeButton = aqara_fp2_ns.class_("FP2CalibrateEdgeButton", button.Button)
FP2CalibrateInterferenceButton = aqara_fp2_ns.class_("FP2CalibrateInterferenceButton", button.Button)
FP2ClearEdgeButton = aqara_fp2_ns.class_("FP2ClearEdgeButton", button.Button)
FP2ClearInterferenceButton = aqara_fp2_ns.class_("FP2ClearInterferenceButton", button.Button)
FP2DeleteFalseTargetsButton = aqara_fp2_ns.class_("FP2DeleteFalseTargetsButton", button.Button)
FP2RadarOtaButton = aqara_fp2_ns.class_("FP2RadarOtaButton", button.Button)
FP2RadarFwStageButton = aqara_fp2_ns.class_("FP2RadarFwStageButton", button.Button)
FP2ResetRadarButton = aqara_fp2_ns.class_("FP2ResetRadarButton", button.Button)
FP2ResetAbsenceButton = aqara_fp2_ns.class_("FP2ResetAbsenceButton", button.Button)
FP2RebootSensorButton = aqara_fp2_ns.class_("FP2RebootSensorButton", button.Button)
FP2Zone = aqara_fp2_ns.class_("FP2Zone", cg.Component)

CONF_FP2_ID = "fp2_id"

CONF_MOUNTING_POSITION = "mounting_position"
CONF_LEFT_RIGHT_REVERSE = "left_right_reverse"
CONF_INTERFERENCE_GRID = "interference_grid"
CONF_EXIT_GRID = "exit_grid"
CONF_GHOST_TIMEOUT = "ghost_timeout"
CONF_STILL_TIMEOUT = "still_timeout"
CONF_INTERFERENCE_TIMEOUT = "interference_timeout"
CONF_LOG_ONLY = "log_only"
CONF_EDGE_GRID = "edge_grid"
CONF_ZONES = "zones"
CONF_ZONE_SLOTS = "zone_slots"
CONF_FINE_ZONES = "fine_zones"
CONF_CORNERS = "corners"
CONF_SLOT = "slot"
DEFAULT_ZONE_SLOTS = 4
MAX_ZONES = 30  # zone IDs are 1..N and the radar accepts IDs up to 30 (0x0114)
MAX_FINE_ZONES = 32  # FineZones::MAX_ZONES in fine_zones.h
CONF_GRID = "grid"
CONF_SENSITIVITY = "sensitivity"

# New Options
CONF_DEBUG_MODE = "debug_mode"
CONF_EMULATE_STOCK = "emulate_stock"
CONF_RADAR_RESET_PIN = "radar_reset_pin"
CONF_PRESENCE_WHEN_LOST = "presence_when_lost"
CONF_RADAR_FIRMWARE_URL = "radar_firmware_url"
CONF_RADAR_FIRMWARE_UPDATE = "radar_firmware_update"
CONF_MANIFEST_URL = "manifest_url"
CONF_CHECK_INTERVAL = "check_interval"
# Radar firmware manifest: the latest image this project has verified, with
# its version, URL, size and MD5 (docs/radar-ota.md#update-entity).
DEFAULT_RADAR_MANIFEST_URL = (
    "https://raw.githubusercontent.com/JameZUK/esphome_fp2_ng/main/firmware/radar/manifest.json"
)
CONF_PRESENCE_SENSITIVITY = "presence_sensitivity"
CONF_FALL_DETECTION_SENSITIVITY = "fall_detection_sensitivity"
CONF_PEOPLE_COUNTING_REPORT_ENABLE = "people_counting_report_enable"
CONF_PEOPLE_NUMBER_ENABLE = "people_number_enable"
CONF_TARGET_TYPE_ENABLE = "target_type_enable"
CONF_DWELL_TIME_ENABLE = "dwell_time_enable"
CONF_WALKING_DISTANCE_ENABLE = "walking_distance_enable"
CONF_TARGET_TRACKING = "target_tracking"
CONF_TARGET_TRACKING_INTERVAL = "target_tracking_interval"
CONF_OCCUPANCY_HEATMAP = "occupancy_heatmap"
CONF_HEATMAP_INTERVAL = "heatmap_interval"
CONF_LOCATION_REPORT_SWITCH = "location_report_switch"
CONF_RADAR_TEMPERATURE = "radar_temperature"
CONF_PRESENCE = "presence"
CONF_GLOBAL_ZONE = "global_zone"
CONF_RADAR_SOFTWARE_VERSION = "radar_software_version"
CONF_RADAR_STATE = "radar_state"
CONF_CALIBRATION_STATUS = "calibration_status"
CONF_PEOPLE_COUNT = "people_count"
CONF_ZONE_PEOPLE_COUNT = "zone_people_count"
CONF_CALIBRATE_EDGE = "calibrate_edge"
CONF_CALIBRATE_INTERFERENCE = "calibrate_interference"
CONF_CLEAR_EDGE = "clear_edge"
CONF_CLEAR_INTERFERENCE = "clear_interference"
CONF_RADAR_OTA = "radar_ota"
CONF_RADAR_FW_STAGE = "radar_fw_stage"
CONF_RADAR_OTA_PROBE = "radar_ota_probe"
CONF_RESET_RADAR = "reset_radar"
CONF_RESET_ABSENCE = "reset_absence"
CONF_DISABLE_EXTENDED_REPORTS = "disable_extended_reports"
CONF_REBOOT_SENSOR = "reboot_sensor"
CONF_TELNET_PORT = "telnet_port"
CONF_FALL_DETECTION = "fall_detection"
CONF_FALL_OVERTIME = "fall_overtime"
CONF_FALL_OVERTIME_PERIOD = "fall_overtime_period"
CONF_DELETE_FALSE_TARGETS = "delete_false_targets"
CONF_SLEEP_MOUNT_POSITION = "sleep_mount_position"
CONF_SLEEP_ZONE_SIZE = "sleep_zone_size"
CONF_SLEEP_BED_HEIGHT = "sleep_bed_height"
CONF_OVERHEAD_HEIGHT = "overhead_height"
CONF_FALL_DELAY_TIME = "fall_delay_time"
CONF_FALLDOWN_BLIND_ZONE = "falldown_blind_zone"
CONF_OPERATING_MODE = "operating_mode"
CONF_POSTURE = "posture"
CONF_SLEEP_STATE = "sleep_state"
CONF_SLEEP_PRESENCE = "sleep_presence"
CONF_HEART_RATE = "heart_rate"
CONF_RESPIRATION_RATE = "respiration_rate"
CONF_HEART_RATE_DEV = "heart_rate_deviation"
CONF_WALKING_DISTANCE = "walking_distance"
CONF_MAX_TARGET_SPEED = "max_target_speed"
CONF_MAX_TARGET_SNR = "max_target_snr"
CONF_PRIMARY_POSTURE = "primary_posture"
CONF_PEAK_PEOPLE_COUNT = "peak_people_count"
CONF_NEW_TRACKS_COUNT = "new_tracks_count"
CONF_PEOPLE_ENTRIES = "people_entries"
CONF_DWELL_TIME = "dwell_time"
CONF_PROXIMITY_EVENT = "proximity_event"
CONF_ZONE_APPROACH = "zone_approach"
CONF_SLEEP_EVENT = "sleep_event"
CONF_DEBUG_LOG = "debug_log"
CONF_PET_FILTER_SWITCH = "pet_filter_switch"
CONF_RADAR_DEBUG_SWITCH = "radar_debug_switch"
CONF_RADAR_DEBUG_SENSOR = "radar_debug_sensor"
CONF_RADAR_DEBUG_POINTS = "radar_debug_points"
CONF_RADAR_STREAM_PORT = "radar_stream_port"
CONF_DEBUG_PORT = "debug_port"
CONF_DEBUG_COMMANDS = "commands"
CONF_DEBUG_KEY = "key"
CONF_DEBUG_SWITCH = "switch"
DEBUG_PORT_DEFAULT = 6060

MOUNTING_POSITIONS = {
    "wall": 0x01,
    "left_corner": 0x02,
    "right_corner": 0x03,
}

SENSITIVITY_LEVELS = {
    "low": 1,
    "medium": 2,
    "high": 3,
}

PresenceWhenLost = aqara_fp2_ns.enum("PresenceWhenLost", is_class=True)
PRESENCE_WHEN_LOST = {
    "keep": PresenceWhenLost.KEEP,
    "unknown": PresenceWhenLost.UNKNOWN,
    "off": PresenceWhenLost.OFF,
}


def _presence_when_lost(value):
    # YAML reads a bare `off` as false.
    return cv.enum(PRESENCE_WHEN_LOST, lower=True)("off" if value is False else value)


def _track_timeout(**minimum):
    """After how long without a sign of life a track is deleted, or only logged.

    Either the time alone, or `time` and `log_only`. A day at most: longer has no
    use, and from 50 days on the milliseconds don't fit into 32 bits.
    """
    time = cv.All(
        cv.positive_time_period_milliseconds,
        cv.Range(min=cv.TimePeriod(**minimum), max=cv.TimePeriod(hours=24)),
    )
    return cv.maybe_simple_value(
        cv.Schema({cv.Required(CONF_TIME): time, cv.Optional(CONF_LOG_ONLY, default=False): cv.boolean}),
        key=CONF_TIME,
    )


# The radar's grid is 20 rows x 16 columns of 0.5 m cells, and a target at
# x/y metres falls in column floor(2*(4-x)) and row floor(2*y) (FW1
# FUN_0001e494). Which 14 of the 16 columns hold valid positions depends on
# the mount (FW1 FUN_00028da0/289c8/289a8):
#   left corner  x in (-3, 4) -> columns 0-13
#   right corner x in (-4, 3) -> columns 2-15
#   wall         x in (-4, 4) -> columns 0-15 (the 14x14 grid uses 1-14)
# The user's 14x14 grid column c is radar column c + GRID_COL_OFFSETS[mount].
# Rows map 1:1 (user rows 0-13 = 0-7 m). Before 2026-11 the offset was 2 for
# every mount, which only fitted right-corner mounts.
GRID_COL_OFFSETS = {
    "wall": 1,
    "left_corner": 0,
    "right_corner": 2,
}


def parse_ascii_grid(value):
    """
    Validates either:
      - a 14x14 ASCII grid (14 row bitmasks, bit 13 = user column 0; shifted by
        GRID_COL_OFFSETS[mount] at codegen into rows 0..13), OR
      - a full native 20x16 ASCII grid (20 row bitmasks, bit 15 = radar column 0;
        mapped 1:1 to the radar's 40-byte 10m x 8m bitmap with no offset shift).

    Chars: 'x', 'X' = Active. '.', ' ' = Inactive.
    """
    lines = value.strip().splitlines()
    lines = [li.strip() for li in lines if li.strip()]

    if len(lines) == 14:
        expected_cols = 14
    elif len(lines) == 20:
        expected_cols = 16
    else:
        raise cv.Invalid(
            f"Grid must have 14 rows (14x14) or 20 rows (20x16), got {len(lines)}"
        )

    rows = []
    for i, line in enumerate(lines):
        clean_line = line.replace(" ", "")
        if len(clean_line) != expected_cols:
            raise cv.Invalid(
                f"Row {i + 1} must have {expected_cols} characters (excluding spaces), "
                f"got {len(clean_line)}: '{clean_line}'"
            )
        row = 0
        for c, char in enumerate(clean_line):
            if char in ("x", "X"):
                row |= 1 << ((expected_cols - 1) - c)
        rows.append(row)
    return rows


def user_grid_to_radar(rows, col_offset):
    """
    User row bitmasks -> 40-byte radar grid (20 rows x 16 cols, each row a
    big-endian u16, bit 15 = radar column 0).
    - 20 rows (20x16): mapped 1:1 directly with no column offset shift.
    - 14 rows (14x14): shifted by col_offset into rows 0..13 (rows 14..19 = 0).
    """
    grid_data = bytearray(40)
    if len(rows) == 20:
        for r, row_val in enumerate(rows):
            grid_data[r * 2] = (row_val >> 8) & 0xFF
            grid_data[r * 2 + 1] = row_val & 0xFF
        return list(grid_data)

    for r, row in enumerate(rows):
        row_val = 0
        for c in range(14):
            if row & (1 << (13 - c)):
                row_val |= 1 << (15 - (c + col_offset))
        grid_data[r * 2] = (row_val >> 8) & 0xFF
        grid_data[r * 2 + 1] = row_val & 0xFF
    return list(grid_data)


def zone_card_names(zone_conf, index):
    """(label, presence, motion, people, posture) names for the Lovelace card."""

    def entity_name(key):
        conf = zone_conf.get(key)
        return str(conf.get(CONF_NAME) or "") if conf else ""

    presence = entity_name(CONF_PRESENCE)
    label = zone_conf.get(CONF_NAME)
    if not label:
        for suffix in (" Presence", " Occupancy"):
            if presence.endswith(suffix) and len(presence) > len(suffix):
                label = presence[: -len(suffix)]
                break
    if not label:
        zone_id = zone_conf[CONF_ID]
        if getattr(zone_id, "is_manual", False) and zone_id.id:
            label = str(zone_id.id).replace("_", " ").strip().capitalize()
        else:
            label = f"Zone {index + 1}"
    return (
        str(label),
        presence,
        entity_name(CONF_MOTION),
        entity_name(CONF_ZONE_PEOPLE_COUNT),
        entity_name(CONF_POSTURE),
    )


def grid_to_hex_string(grid_data):
    """Convert a 40-byte grid to a compact hex string for storage."""
    return "".join(f"{b:02x}" for b in grid_data)

# Zone types (0x0152): the Aqara app's zone types, as {YAML name: (the index
# the stock app sends, the zone sensitivity Aqara recommends)}. The radar
# itself only acts on bed (docs/protocol.md#zone-types-0x0152).
ZONE_TYPES = {
    "none": (0, None),
    "television_area": (2, 1), "sofa_area": (3, 3), "fitness_area": (4, 2),
    "entertainment_area": (5, 2), "reading_area": (6, 3), "storage_area": (7, 1),
    "cloth_drying_area": (9, 1), "green_plant_area": (10, 1), "leisure_area": (11, 1),
    "dressing_table": (13, 3), "closet": (14, 1), "desk": (15, 3), "deck_chair": (16, 3),
    "wardrobe": (17, 1), "bed": (39, 3),
    "dining_table": (19, 3), "refrigerator": (20, 2), "wine_cabinet": (21, 2),
    "shower_area": (23, 2), "bathtub_area": (24, 3), "toilet_area": (25, 3),
    "wash_basin": (27, 2), "cooking_area": (28, 1),
    "conference_table": (30, 3), "negotiation_area": (31, 3),
    "office_cubicle": (33, 2), "rest_area": (34, 3),
    "stairs": (36, 1), "corridor": (37, 1), "intersection": (38, 1),
}
CONF_ZONE_TYPE = "type"
_SENSITIVITY_NAMES = {v: k for k, v in SENSITIVITY_LEVELS.items()}


def _zone_type_sensitivity(config):
    """A zone with a type and no sensitivity gets Aqara's recommended one."""
    if CONF_PRESENCE_SENSITIVITY in config:
        return config
    config = dict(config)
    level = ZONE_TYPES[config.get(CONF_ZONE_TYPE, "none")][1] or SENSITIVITY_LEVELS["medium"]
    config[CONF_PRESENCE_SENSITIVITY] = cv.enum(SENSITIVITY_LEVELS)(_SENSITIVITY_NAMES[level])
    return config


ZONE_ENTITIES_SCHEMA = cv.Schema(
    {
        cv.Optional(CONF_PRESENCE): binary_sensor.binary_sensor_schema(
            device_class=DEVICE_CLASS_OCCUPANCY,
            filters=[{"settle": cv.TimePeriod(milliseconds=1000)}],
        ),
        cv.Optional(CONF_MOTION): binary_sensor.binary_sensor_schema(
            device_class=DEVICE_CLASS_MOTION,
            icon=ICON_MOTION_SENSOR,
        ),
    }
)
ZONE_BASE_SCHEMA = ZONE_ENTITIES_SCHEMA.extend(
    {cv.Optional(CONF_PRESENCE_SENSITIVITY, default="medium"): cv.enum(SENSITIVITY_LEVELS)}
)

# Zones of any shape (docs/configuration.md#fine-zones). A corner is [x, y] in
# cm, as in the radar's target reports (0x0117).
def _corner(value):
    x, y = cv.All(cv.ensure_list(cv.int_), cv.Length(min=2, max=2, msg="a corner is [x, y] in cm"))(value)
    return [cv.int_range(min=-400, max=400)(x), cv.int_range(min=0, max=1000)(y)]


FINE_ZONE_SCHEMA = binary_sensor.binary_sensor_schema(device_class=DEVICE_CLASS_OCCUPANCY).extend(
    {cv.Required(CONF_CORNERS): cv.All([_corner], cv.Length(min=3, max=32))}
)

ZONE_SCHEMA = cv.All(
    cv.Schema(
        {
            cv.GenerateID(CONF_ID): cv.declare_id(FP2Zone),
            # Set by _expand_zone_slots for the spare zones; not for YAML zones.
            cv.Optional(CONF_SLOT): cv.int_range(min=1, max=MAX_ZONES),
            # Label the Lovelace card shows for this zone (e.g. "Bed").
            # Defaults to the presence entity's name minus " Presence".
            cv.Optional(CONF_NAME): cv.string_strict,
            cv.Required(CONF_GRID): parse_ascii_grid,
            cv.Optional("zone_map_sensor"): text_sensor_.text_sensor_schema(entity_category=ENTITY_CATEGORY_DIAGNOSTIC),
            cv.Optional(CONF_ZONE_PEOPLE_COUNT): sensor.sensor_schema(
                icon="mdi:account-group",
                accuracy_decimals=0,
                state_class=STATE_CLASS_MEASUREMENT,
            ),
            cv.Optional(CONF_POSTURE): text_sensor_.text_sensor_schema(
                icon="mdi:human",
            ),
            cv.Optional(CONF_ZONE_APPROACH): binary_sensor.binary_sensor_schema(
                icon="mdi:radar",
            ),
            # Default: the type's recommended sensitivity, else medium.
            cv.Optional(CONF_PRESENCE_SENSITIVITY): cv.enum(SENSITIVITY_LEVELS),
            # What the zone is (sofa_area, bed, desk, ...), as in the Aqara app.
            cv.Optional(CONF_ZONE_TYPE): cv.one_of(*ZONE_TYPES, lower=True),
        }
    ).extend(ZONE_ENTITIES_SCHEMA),
    _zone_type_sensitivity,
)

def _consume_fp2_sockets(config):
    # The debug port: one listener and up to two clients.
    if (
        config.get(CONF_DEBUG_PORT)
        and esphome_socket is not None
        and hasattr(esphome_socket, "consume_sockets")
    ):
        if hasattr(esphome_socket, "SocketType"):
            esphome_socket.consume_sockets(
                1, "aqara_fp2_debug", esphome_socket.SocketType.TCP_LISTEN
            )(config)
            esphome_socket.consume_sockets(
                2, "aqara_fp2_debug", esphome_socket.SocketType.TCP
            )(config)
        else:
            esphome_socket.consume_sockets(3, "aqara_fp2_debug")(config)
    return config


def _debug_key(value):
    """A base64 32-byte key, as api: encryption: key: takes."""
    value = cv.string_strict(value)
    try:
        decoded = binascii.a2b_base64(value)
    except (ValueError, binascii.Error) as err:
        raise cv.Invalid("debug_port key must be base64") from err
    if len(decoded) != 32:
        raise cv.Invalid("debug_port key must be 32 bytes, base64-encoded (like api: encryption: key:)")
    if not any(decoded):
        raise cv.Invalid("debug_port key must not be all zeros")
    return value


# cv.sensitive (hides the value in config dumps) is newer than ESPHome 2025.12.
_sensitive = getattr(cv, "sensitive", lambda validator: validator)

DEBUG_PORT_SCHEMA = cv.Schema(
    {
        cv.Optional(CONF_PORT, default=DEBUG_PORT_DEFAULT): cv.port,
        # TX, MODE RAW|NORMAL, RESET RADAR, REBOOT ESP. Off: read-only.
        cv.Optional(CONF_DEBUG_COMMANDS, default=False): cv.boolean,
        # Pre-shared key; defaults to api: encryption: key:.
        cv.Optional(CONF_DEBUG_KEY): _sensitive(_debug_key),
        cv.Optional(CONF_DEBUG_SWITCH, default={CONF_NAME: "Debug Port"}): switch.switch_schema(
            FP2DebugPortSwitch,
            icon="mdi:console-network",
            entity_category=ENTITY_CATEGORY_CONFIG,
            default_restore_mode="ALWAYS_OFF",
        ),
    }
)

_REPLACED_BY_DEBUG_PORT = (
    "{} was replaced by debug_port, which is encrypted and authenticated with the "
    "API encryption key and off until its switch is turned on. See "
    "docs/configuration.md#debugging"
)


def _expand_zone_slots(config):
    """Spare zones the card can name and draw at runtime (zone_slots).

    ESPHome creates a device's entities at build time, so a zone added from
    the card needs one built in advance. Each slot is a zone with an empty
    grid, after the YAML zones, whose entities start disabled in Home
    Assistant; the card fills it in (set_map_config) and the Aqara FP2
    integration enables and renames its entities.
    """
    if not isinstance(config, dict):
        return config
    config = dict(config)
    zones = list(cv.ensure_list(lambda v: v)(config.get(CONF_ZONES) or []))
    if any(isinstance(z, dict) and CONF_SLOT in z for z in zones):
        raise cv.Invalid(f"'{CONF_SLOT}' is set by {CONF_ZONE_SLOTS}; remove it from the zone", [CONF_ZONES])
    if CONF_ZONE_SLOTS in config:
        count = cv.int_range(min=0, max=MAX_ZONES)(config[CONF_ZONE_SLOTS])
    else:
        # The default never makes a config that validated before invalid.
        count = max(0, min(DEFAULT_ZONE_SLOTS, MAX_ZONES - len(zones)))
    config[CONF_ZONE_SLOTS] = count
    if len(zones) + count > MAX_ZONES:
        raise cv.Invalid(
            f"{len(zones)} YAML zone(s) plus {CONF_ZONE_SLOTS}: {count} make {len(zones) + count}, more than the "
            f"radar's {MAX_ZONES}; lower {CONF_ZONE_SLOTS}", [CONF_ZONE_SLOTS])
    # Posture only if something already turns posture reports on (0x0157),
    # so the slots don't change what the radar sends.
    posture = (CONF_OCCUPANCY_HEATMAP in config or CONF_PRIMARY_POSTURE in config
               or any(isinstance(z, dict) and CONF_POSTURE in z for z in zones))
    empty = "\n".join(["." * 14] * 14)
    for k in range(1, count + 1):
        name = f"Zone Slot {k}"

        def ent(suffix, name=name):
            return {CONF_NAME: f"{name} {suffix}", "disabled_by_default": True}

        slot = {
            CONF_SLOT: k,
            CONF_NAME: name,
            CONF_GRID: empty,
            CONF_PRESENCE: ent("Presence"),
            CONF_MOTION: ent("Motion"),
            CONF_ZONE_PEOPLE_COUNT: ent("People Count"),
        }
        if posture:
            slot[CONF_POSTURE] = ent("Posture")
        zones.append(slot)
    if zones:
        config[CONF_ZONES] = zones
    return config


def _radar_debug_sensor_needs_switch(config):
    if CONF_RADAR_DEBUG_SENSOR in config and CONF_RADAR_DEBUG_SWITCH not in config:
        raise cv.Invalid(
            f"'{CONF_RADAR_DEBUG_SENSOR}' needs '{CONF_RADAR_DEBUG_SWITCH}', which turns the text on",
            [CONF_RADAR_DEBUG_SENSOR],
        )
    if config.get(CONF_RADAR_DEBUG_POINTS) and CONF_RADAR_DEBUG_SENSOR not in config:
        raise cv.Invalid(
            f"'{CONF_RADAR_DEBUG_POINTS}' needs '{CONF_RADAR_DEBUG_SENSOR}', which passes the points on",
            [CONF_RADAR_DEBUG_POINTS],
        )
    return config


CONFIG_SCHEMA = cv.All(
    _expand_zone_slots,
    cv.Schema(
        {
            cv.GenerateID(): cv.declare_id(FP2Component),
            cv.Required("accel"): cv.use_id(AqaraFP2Accel),

            cv.Optional(CONF_DEBUG_MODE, default=False): cv.boolean,
            cv.Optional(CONF_EMULATE_STOCK, default=False): cv.boolean,
            # Escape hatch: send the posture / people-count report-enable
            # SubIDs (0x0157/0x0158/0x0162) as FALSE, as before 2026-11.
            cv.Optional(CONF_DISABLE_EXTENDED_REPORTS, default=False): cv.boolean,
            # FALL_SENSITIVITY (0x0123); the radar accepts 0..3.
            cv.Optional(CONF_FALL_DETECTION_SENSITIVITY): cv.int_range(min=0, max=3),
            cv.Optional(CONF_RADAR_RESET_PIN): pins.gpio_output_pin_schema,
            # What presence, motion and the counts say while radar_state is Lost.
            cv.Optional(CONF_PRESENCE_WHEN_LOST, default="unknown"): _presence_when_lost,
            cv.Optional(CONF_RADAR_FIRMWARE_URL): cv.url,
            cv.Optional(CONF_RADAR_FIRMWARE_UPDATE): update.update_schema(
                FP2RadarUpdate,
                device_class=DEVICE_CLASS_FIRMWARE,
                entity_category=ENTITY_CATEGORY_CONFIG,
            ).extend(
                {
                    cv.Optional(CONF_MANIFEST_URL, default=DEFAULT_RADAR_MANIFEST_URL): cv.url,
                    cv.Optional(
                        CONF_CHECK_INTERVAL, default="6h"
                    ): cv.All(
                        cv.positive_time_period_milliseconds,
                        cv.Range(min=cv.TimePeriod(minutes=10)),
                    ),
                }
            ),
            cv.Optional(CONF_MOUNTING_POSITION, default="left_corner"): cv.enum(
                MOUNTING_POSITIONS
            ),

            cv.Optional(CONF_LEFT_RIGHT_REVERSE, default=False): cv.boolean,
            cv.Optional(CONF_INTERFERENCE_GRID): parse_ascii_grid,
            cv.Optional(CONF_EXIT_GRID): parse_ascii_grid,
            cv.Optional(CONF_EDGE_GRID): parse_ascii_grid,
            # Deletes the track of somebody who was last seen walking at the drawn
            # entrance (exit_grid), once the radar has seen nothing of them for this
            # long. Shorter, and it would delete people who stop in the door.
            cv.Optional(CONF_GHOST_TIMEOUT): _track_timeout(seconds=10),
            # Deletes any track the radar has seen nothing of for this long. In a
            # zone of type bed the radar keeps somebody for ever.
            cv.Optional(CONF_STILL_TIMEOUT): _track_timeout(minutes=1),
            # Deletes a track that only what moves in the interference cells, such
            # as a fan, has kept for this long. Shorter, and it would delete people
            # who do something to it.
            cv.Optional(CONF_INTERFERENCE_TIMEOUT): _track_timeout(minutes=1),

            cv.Optional(CONF_TARGET_TRACKING): text_sensor_.text_sensor_schema(
                icon="mdi:target-account", entity_category=ENTITY_CATEGORY_DIAGNOSTIC
            ),
            cv.Optional(CONF_TARGET_TRACKING_INTERVAL, default="500ms"): cv.positive_time_period_milliseconds,
            # Per-minute summaries of where people were and in which posture,
            # recorded by Home Assistant for the card's heat map.
            cv.Optional(CONF_OCCUPANCY_HEATMAP): text_sensor_.text_sensor_schema(
                icon="mdi:blur",
                entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
            ),
            cv.Optional(CONF_HEATMAP_INTERVAL, default="60s"): cv.All(
                cv.positive_time_period_milliseconds,
                cv.Range(min=cv.TimePeriod(seconds=10), max=cv.TimePeriod(minutes=10)),
            ),
            cv.Optional(CONF_LOCATION_REPORT_SWITCH): switch.switch_schema(
                FP2LocationSwitch,
                icon="mdi:crosshairs-gps",
                entity_category=ENTITY_CATEGORY_CONFIG,
            ),
            cv.Optional(CONF_OPERATING_MODE): select.select_schema(
                FP2OperatingModeSelect,
                icon="mdi:radar",
            ),
            cv.Optional(CONF_CALIBRATE_EDGE): button.button_schema(
                FP2CalibrateEdgeButton,
                icon="mdi:border-all-variant",
                entity_category=ENTITY_CATEGORY_CONFIG,
            ),
            cv.Optional(CONF_CALIBRATE_INTERFERENCE): button.button_schema(
                FP2CalibrateInterferenceButton,
                icon="mdi:signal-off",
                entity_category=ENTITY_CATEGORY_CONFIG,
            ),
            cv.Optional(CONF_CLEAR_EDGE): button.button_schema(
                FP2ClearEdgeButton,
                icon="mdi:border-none-variant",
                entity_category=ENTITY_CATEGORY_CONFIG,
            ),
            cv.Optional(CONF_CLEAR_INTERFERENCE): button.button_schema(
                FP2ClearInterferenceButton,
                icon="mdi:signal-off",
                entity_category=ENTITY_CATEGORY_CONFIG,
            ),
            cv.Optional(CONF_DELETE_FALSE_TARGETS): button.button_schema(
                FP2DeleteFalseTargetsButton,
                icon="mdi:target-account",
                entity_category=ENTITY_CATEGORY_CONFIG,
            ),
            # Forces the radar's presence state to "empty" (SubID 0x0113).
            cv.Optional(CONF_RESET_ABSENCE): button.button_schema(
                FP2ResetAbsenceButton,
                icon="mdi:account-off",
                entity_category=ENTITY_CATEGORY_CONFIG,
            ),
            cv.Optional(CONF_FALL_OVERTIME): binary_sensor.binary_sensor_schema(
                icon="mdi:alert-octagon",
            ),
            cv.Optional(CONF_FALL_OVERTIME_PERIOD): cv.positive_time_period_milliseconds,
            cv.Optional(CONF_DWELL_TIME_ENABLE): cv.boolean,
            cv.Optional(CONF_SLEEP_MOUNT_POSITION): cv.int_range(min=0, max=3),
            cv.Optional(CONF_SLEEP_ZONE_SIZE): cv.uint32_t,
            cv.Optional(CONF_SLEEP_BED_HEIGHT): cv.uint16_t,
            cv.Optional(CONF_OVERHEAD_HEIGHT): cv.uint16_t,
            cv.Optional(CONF_FALL_DELAY_TIME): cv.uint16_t,
            cv.Optional(CONF_FALLDOWN_BLIND_ZONE): parse_ascii_grid,
            cv.Optional(CONF_RADAR_OTA): button.button_schema(
                FP2RadarOtaButton,
                icon="mdi:chip",
                entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
            ),
            cv.Optional(CONF_RADAR_FW_STAGE): button.button_schema(
                FP2RadarFwStageButton,
                icon="mdi:download",
                entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
            ),
            cv.Optional(CONF_RADAR_OTA_PROBE): cv.invalid(
                "radar_ota_probe was removed: the radar erases its firmware before it answers the "
                "handshake, so the test left it on its factory backup. Delete the option. radar_ota "
                "does the same handshake and then sends the image. See docs/radar-ota.md#configuration"
            ),
            cv.Optional(CONF_RESET_RADAR): button.button_schema(
                FP2ResetRadarButton,
                icon="mdi:restart",
                entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
            ),
            cv.Optional(CONF_REBOOT_SENSOR): button.button_schema(
                FP2RebootSensorButton,
                icon="mdi:restart-alert",
                entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
            ),
            # Encrypted debug port (docs/configuration.md#debugging). Absent:
            # not built. Present: off until its switch is turned on.
            cv.Optional(CONF_DEBUG_PORT): DEBUG_PORT_SCHEMA,
            cv.Optional(CONF_TELNET_PORT): cv.invalid(_REPLACED_BY_DEBUG_PORT.format("telnet_port")),
            cv.Optional(CONF_RADAR_STREAM_PORT): cv.invalid(
                _REPLACED_BY_DEBUG_PORT.format("radar_stream_port")
            ),

            cv.Optional("edge_label_grid_sensor"): text_sensor_.text_sensor_schema(entity_category=ENTITY_CATEGORY_DIAGNOSTIC),
            cv.Optional("entry_exit_grid_sensor"): text_sensor_.text_sensor_schema(entity_category=ENTITY_CATEGORY_DIAGNOSTIC),
            cv.Optional("interference_grid_sensor"): text_sensor_.text_sensor_schema(entity_category=ENTITY_CATEGORY_DIAGNOSTIC),
            cv.Optional("mounting_position_sensor"): text_sensor_.text_sensor_schema(entity_category=ENTITY_CATEGORY_DIAGNOSTIC),
            cv.Optional("orientation_sensor"): text_sensor_.text_sensor_schema(entity_category=ENTITY_CATEGORY_DIAGNOSTIC),

            cv.Optional(CONF_GLOBAL_ZONE): ZONE_BASE_SCHEMA,
            # Zone IDs are 1..N and the radar accepts IDs up to 30 (0x0114).
            cv.Optional(CONF_ZONES): cv.All(cv.ensure_list(ZONE_SCHEMA), cv.Length(max=MAX_ZONES)),
            # Spare zones for the card's Add zone (see _expand_zone_slots).
            cv.Optional(CONF_ZONE_SLOTS, default=DEFAULT_ZONE_SLOTS): cv.int_range(min=0, max=MAX_ZONES),
            cv.Optional(CONF_FINE_ZONES): cv.All(cv.ensure_list(FINE_ZONE_SCHEMA), cv.Length(max=MAX_FINE_ZONES)),

            cv.Optional(CONF_RADAR_SOFTWARE_VERSION): text_sensor_.text_sensor_schema(
                entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
            ),
            cv.Optional(CONF_RADAR_STATE): text_sensor_.text_sensor_schema(
                icon="mdi:radar",
                entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
            ),
            # What Calibrate Room Boundaries / Calibrate Interference are
            # doing: "Room boundaries: 40%", "... done, 52 cells".
            cv.Optional(CONF_CALIBRATION_STATUS): text_sensor_.text_sensor_schema(
                icon="mdi:auto-fix",
                entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
            ),
            cv.Optional(CONF_RADAR_TEMPERATURE): sensor.sensor_schema(
                unit_of_measurement=UNIT_CELSIUS,
                icon=ICON_THERMOMETER,
                accuracy_decimals=0,
                device_class=DEVICE_CLASS_TEMPERATURE,
                state_class=STATE_CLASS_MEASUREMENT,
                entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
            ),
            cv.Optional(CONF_PEOPLE_COUNT): sensor.sensor_schema(
                icon="mdi:account-group",
                accuracy_decimals=0,
                state_class=STATE_CLASS_MEASUREMENT,
            ),
            cv.Optional(CONF_FALL_DETECTION): binary_sensor.binary_sensor_schema(
                icon="mdi:slip-and-fall",
            ),
            cv.Optional(CONF_SLEEP_STATE): text_sensor_.text_sensor_schema(
                icon="mdi:sleep",
            ),
            cv.Optional(CONF_SLEEP_PRESENCE): binary_sensor.binary_sensor_schema(
                icon="mdi:bed",
                device_class=DEVICE_CLASS_OCCUPANCY,
            ),
            cv.Optional(CONF_HEART_RATE): sensor.sensor_schema(
                icon="mdi:heart-pulse",
                unit_of_measurement="bpm",
                accuracy_decimals=0,
                state_class=STATE_CLASS_MEASUREMENT,
            ),
            cv.Optional(CONF_RESPIRATION_RATE): sensor.sensor_schema(
                icon="mdi:lungs",
                unit_of_measurement="br/min",
                accuracy_decimals=0,
                state_class=STATE_CLASS_MEASUREMENT,
            ),
            cv.Optional(CONF_HEART_RATE_DEV): sensor.sensor_schema(
                icon="mdi:heart-pulse",
                unit_of_measurement="bpm",
                accuracy_decimals=1,
                state_class=STATE_CLASS_MEASUREMENT,
            ),
            cv.Optional(CONF_WALKING_DISTANCE): sensor.sensor_schema(
                icon="mdi:walk",
                unit_of_measurement="m",
                accuracy_decimals=2,
                state_class=STATE_CLASS_MEASUREMENT,
            ),
            cv.Optional(CONF_MAX_TARGET_SPEED): sensor.sensor_schema(
                icon="mdi:speedometer",
                unit_of_measurement="m/s",
                accuracy_decimals=2,
                state_class=STATE_CLASS_MEASUREMENT,
            ),
            cv.Optional(CONF_MAX_TARGET_SNR): sensor.sensor_schema(
                icon="mdi:signal-variant",
                accuracy_decimals=0,
                state_class=STATE_CLASS_MEASUREMENT,
            ),
            cv.Optional(CONF_PRIMARY_POSTURE): text_sensor_.text_sensor_schema(
                icon="mdi:human",
            ),
            cv.Optional(CONF_PEAK_PEOPLE_COUNT): sensor.sensor_schema(
                icon="mdi:account-multiple-plus",
                accuracy_decimals=0,
                state_class=STATE_CLASS_MEASUREMENT,
            ),
            cv.Optional(CONF_NEW_TRACKS_COUNT): sensor.sensor_schema(
                icon="mdi:account-plus",
                accuracy_decimals=0,
                state_class=STATE_CLASS_MEASUREMENT,
            ),
            cv.Optional(CONF_PEOPLE_ENTRIES): sensor.sensor_schema(
                icon="mdi:door-open",
                accuracy_decimals=0,
                state_class=STATE_CLASS_MEASUREMENT,
            ),
            cv.Optional(CONF_DWELL_TIME): sensor.sensor_schema(
                icon="mdi:timer-outline",
                unit_of_measurement="s",
                accuracy_decimals=0,
                state_class=STATE_CLASS_MEASUREMENT,
            ),
            cv.Optional(CONF_PROXIMITY_EVENT): text_sensor_.text_sensor_schema(
                icon="mdi:motion-sensor",
            ),
            cv.Optional(CONF_SLEEP_EVENT): sensor.sensor_schema(
                icon="mdi:bed-clock",
                accuracy_decimals=0,
            ),
            cv.Optional(CONF_DEBUG_LOG): text_sensor_.text_sensor_schema(
                icon="mdi:console",
                entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
            ),
            cv.Optional(CONF_PET_FILTER_SWITCH): switch.switch_schema(
                FP2PetFilterSwitch,
                icon="mdi:paw",
                entity_category=ENTITY_CATEGORY_CONFIG,
            ),
            # The radar's own debug text, in the log and on the debug port.
            cv.Optional(CONF_RADAR_DEBUG_SWITCH): switch.switch_schema(
                FP2RadarDebugSwitch,
                icon="mdi:text-long",
                entity_category=ENTITY_CATEGORY_CONFIG,
                default_restore_mode="ALWAYS_OFF",
            ),
            # Every line of it, for the radar viewer card. Disabled in Home
            # Assistant: the integration reads it without recording it, and a
            # state can't be that long.
            cv.Optional(CONF_RADAR_DEBUG_SENSOR): text_sensor_.text_sensor_schema(
                icon="mdi:text-long",
                entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
            ).extend({cv.Optional(CONF_DISABLED_BY_DEFAULT, default=True): cv.boolean}),
            # Experimental: every radar frame's points with the text.
            cv.Optional(CONF_RADAR_DEBUG_POINTS, default=False): cv.boolean,
        }
    )
    .extend(uart.UART_DEVICE_SCHEMA)
    .extend(cv.COMPONENT_SCHEMA),
    _consume_fp2_sockets,
    _radar_debug_sensor_needs_switch,
)

SENSOR_MAP = {
    CONF_RADAR_TEMPERATURE: (sensor.new_sensor, "set_radar_temperature_sensor"),
    CONF_PEOPLE_COUNT: (sensor.new_sensor, "set_people_count_sensor"),
    CONF_FALL_DETECTION: (binary_sensor.new_binary_sensor, "set_fall_detection_sensor"),
    CONF_SLEEP_STATE: (text_sensor_.new_text_sensor, "set_sleep_state_sensor"),
    CONF_SLEEP_PRESENCE: (binary_sensor.new_binary_sensor, "set_sleep_presence_sensor"),
    CONF_HEART_RATE: (sensor.new_sensor, "set_heart_rate_sensor"),
    CONF_RESPIRATION_RATE: (sensor.new_sensor, "set_respiration_rate_sensor"),
    CONF_HEART_RATE_DEV: (sensor.new_sensor, "set_heart_rate_dev_sensor"),
    CONF_WALKING_DISTANCE: (sensor.new_sensor, "set_walking_distance_sensor"),
    CONF_MAX_TARGET_SPEED: (sensor.new_sensor, "set_max_target_speed_sensor"),
    CONF_MAX_TARGET_SNR: (sensor.new_sensor, "set_max_target_snr_sensor"),
    CONF_PRIMARY_POSTURE: (text_sensor_.new_text_sensor, "set_primary_posture_sensor"),
    CONF_PEAK_PEOPLE_COUNT: (sensor.new_sensor, "set_peak_people_count_sensor"),
    CONF_NEW_TRACKS_COUNT: (sensor.new_sensor, "set_new_tracks_count_sensor"),
    CONF_PEOPLE_ENTRIES: (sensor.new_sensor, "set_people_entries_sensor"),
    CONF_DWELL_TIME: (sensor.new_sensor, "set_dwell_time_sensor"),
    CONF_PROXIMITY_EVENT: (text_sensor_.new_text_sensor, "set_proximity_event_sensor"),
    CONF_SLEEP_EVENT: (sensor.new_sensor, "set_sleep_event_sensor"),
    CONF_DEBUG_LOG: (text_sensor_.new_text_sensor, "set_debug_log_sensor"),
    CONF_PET_FILTER_SWITCH: (switch.new_switch, "set_pet_filter_switch"),
    CONF_RADAR_DEBUG_SWITCH: (switch.new_switch, "set_radar_debug_switch"),
    CONF_RADAR_DEBUG_SENSOR: (text_sensor_.new_text_sensor, "set_radar_debug_sensor"),
    CONF_RADAR_SOFTWARE_VERSION: (text_sensor_.new_text_sensor, "set_radar_software_sensor"),
    CONF_RADAR_STATE: (text_sensor_.new_text_sensor, "set_radar_state_sensor"),
    CONF_CALIBRATION_STATUS: (text_sensor_.new_text_sensor, "set_calibration_status_sensor"),
    CONF_LOCATION_REPORT_SWITCH: (switch.new_switch, "set_location_report_switch"),
    # CONF_OPERATING_MODE handled separately below (needs options kwarg)
    CONF_CALIBRATE_EDGE: (button.new_button, "set_calibrate_edge_button"),
    CONF_CALIBRATE_INTERFERENCE: (button.new_button, "set_calibrate_interference_button"),
    CONF_CLEAR_EDGE: (button.new_button, "set_clear_edge_button"),
    CONF_CLEAR_INTERFERENCE: (button.new_button, "set_clear_interference_button"),
    CONF_DELETE_FALSE_TARGETS: (button.new_button, "set_delete_false_targets_button"),
    CONF_FALL_OVERTIME: (binary_sensor.new_binary_sensor, "set_fall_overtime_sensor"),
    CONF_RADAR_OTA: (button.new_button, "set_radar_ota_button"),
    CONF_RADAR_FW_STAGE: (button.new_button, "set_radar_fw_stage_button"),
    CONF_RESET_RADAR: (button.new_button, "set_reset_radar_button"),
    CONF_RESET_ABSENCE: (button.new_button, "set_reset_absence_button"),
    CONF_REBOOT_SENSOR: (button.new_button, "set_reboot_sensor_button"),
    CONF_TARGET_TRACKING: (text_sensor_.new_text_sensor, "set_target_tracking_sensor"),
    CONF_OCCUPANCY_HEATMAP: (text_sensor_.new_text_sensor, "set_occupancy_heatmap_sensor"),

    # Text config sensors
    "edge_label_grid_sensor": (text_sensor_.new_text_sensor, "set_edge_label_grid_sensor"),
    "entry_exit_grid_sensor": (text_sensor_.new_text_sensor, "set_entry_exit_grid_sensor"),
    "interference_grid_sensor": (text_sensor_.new_text_sensor, "set_interference_grid_sensor"),
    "mounting_position_sensor": (text_sensor_.new_text_sensor, "set_mounting_position_sensor"),
    "orientation_sensor": (text_sensor_.new_text_sensor, "set_orientation_sensor"),
}

ZONE_SENSOR_MAP = {
    CONF_PRESENCE: (binary_sensor.new_binary_sensor, "set_presence_sensor"),
    CONF_MOTION: (binary_sensor.new_binary_sensor, "set_motion_sensor"),
    CONF_ZONE_PEOPLE_COUNT: (sensor.new_sensor, "set_zone_people_count_sensor"),
    CONF_POSTURE: (text_sensor_.new_text_sensor, "set_posture_sensor"),
    CONF_ZONE_APPROACH: (binary_sensor.new_binary_sensor, "set_approach_sensor"),

    # Text config sensors
    "zone_map_sensor": (text_sensor_.new_text_sensor, "set_map_sensor"),
}

def _api_encryption_key(fv_config=None):
    """The static api: encryption: key:, or None."""
    full = fv_config if fv_config is not None else CORE.config
    api = (full or {}).get("api") or {}
    return (api.get("encryption") or {}).get("key") or None


def _final_validate(config):
    dp = config.get(CONF_DEBUG_PORT)
    if not dp:
        return config
    full = fv.full_config.get()
    api = full.get("api")
    # The Noise library is linked by the API's encryption, so it must be on.
    if not api or not api.get("encryption"):
        raise cv.Invalid(
            "debug_port needs the native API with encryption (api: encryption: key:): "
            "the port uses the same Noise encryption, and by default the same key",
            path=[CONF_DEBUG_PORT],
        )
    if CONF_DEBUG_KEY not in dp and not _api_encryption_key(full):
        raise cv.Invalid(
            "debug_port has no key: set api: encryption: key:, or give debug_port its own key:",
            path=[CONF_DEBUG_PORT],
        )
    return config


FINAL_VALIDATE_SCHEMA = _final_validate


async def to_code(config):
    # All user grids (zones, edge, exit, interference, fall blind zone) share
    # one coordinate system; place them on the radar grid for this mount.
    col_offset = GRID_COL_OFFSETS[str(config[CONF_MOUNTING_POSITION])]

    def radar_grid(rows):
        return user_grid_to_radar(rows, col_offset)

    zones = []
    if CONF_ZONES in config:
        for i, zone_conf in enumerate(config[CONF_ZONES]):
            var = cg.new_Pvariable(
                zone_conf[CONF_ID],
                i + 1,
                radar_grid(zone_conf[CONF_GRID]),
                zone_conf[CONF_PRESENCE_SENSITIVITY],
            )
            await cg.register_component(var, zone_conf)

            # Create sensors if provided
            for key, (new, funcName) in ZONE_SENSOR_MAP.items():
                if key in zone_conf:
                    sens = await new(zone_conf[key])
                    cg.add(getattr(var, funcName)(sens))

            # The Lovelace card needs the zone's label and its entities'
            # friendly names (to find them in HA). Pass them at codegen:
            # EntityBase::get_name() differs across ESPHome releases.
            cg.add(var.set_names(*zone_card_names(zone_conf, i)))
            if CONF_SLOT in zone_conf:
                cg.add(var.set_slot(zone_conf[CONF_SLOT]))
            elif getattr(zone_conf[CONF_ID], "is_manual", False):
                cg.add(var.set_yaml_id(zone_conf[CONF_ID].id))
            if ZONE_TYPES[zone_conf.get(CONF_ZONE_TYPE, "none")][0]:
                cg.add(var.set_type(ZONE_TYPES[zone_conf[CONF_ZONE_TYPE]][0]))

            zones.append(var)

    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    await uart.register_uart_device(var, config)

    cg.add(var.set_debug_mode(config[CONF_DEBUG_MODE]))
    cg.add(var.set_emulate_stock(config[CONF_EMULATE_STOCK]))
    cg.add(var.set_radar_debug_points(config[CONF_RADAR_DEBUG_POINTS]))
    cg.add(var.set_disable_extended_reports(config[CONF_DISABLE_EXTENDED_REPORTS]))
    if CONF_FALL_DETECTION_SENSITIVITY in config:
        cg.add(var.set_fall_detection_sensitivity(config[CONF_FALL_DETECTION_SENSITIVITY]))
    if CONF_DEBUG_PORT in config:
        dp = config[CONF_DEBUG_PORT]
        key = dp.get(CONF_DEBUG_KEY) or _api_encryption_key(fv_config=None)
        psk = list(binascii.a2b_base64(key))
        cg.add_define("USE_FP2_DEBUG_PORT")
        cg.add(var.set_debug_port(dp[CONF_PORT], dp[CONF_DEBUG_COMMANDS], psk))
        sw = await switch.new_switch(dp[CONF_DEBUG_SWITCH])
        cg.add(sw.set_parent(var))
        cg.add(var.set_debug_port_switch(sw))

    if CONF_RADAR_FIRMWARE_URL in config or CONF_RADAR_FIRMWARE_UPDATE in config:
        cg.add_define("USE_RADAR_FW_HTTP")
        # ESPHome 2026.x leaves out esp_http_client, TLS and the certificate
        # bundle unless a component asks; older releases always build them.
        if hasattr(esp32, "request_http_client"):
            esp32.request_http_client()
        elif hasattr(esp32, "include_builtin_idf_component"):
            esp32.include_builtin_idf_component("esp_http_client")
        # HTTPS (e.g. GitHub raw) verifies the server with the mbedTLS bundle.
        if hasattr(esp32, "require_certificate_bundle"):
            esp32.require_certificate_bundle()
        else:
            esp32.add_idf_sdkconfig_option("CONFIG_MBEDTLS_CERTIFICATE_BUNDLE", True)
    if CONF_RADAR_FIRMWARE_URL in config:
        cg.add(var.set_radar_firmware_url(config[CONF_RADAR_FIRMWARE_URL]))
    if update_conf := config.get(CONF_RADAR_FIRMWARE_UPDATE):
        cg.add_define("USE_FP2_RADAR_UPDATE")
        upd = await update.new_update(update_conf)
        cg.add(
            var.set_radar_update(
                upd, update_conf[CONF_MANIFEST_URL], update_conf[CONF_CHECK_INTERVAL]
            )
        )

    if CONF_RADAR_RESET_PIN in config:
        reset_pin = await cg.gpio_pin_expression(config[CONF_RADAR_RESET_PIN])
        cg.add(var.set_radar_reset_pin(reset_pin))
    cg.add(var.set_presence_when_lost(config[CONF_PRESENCE_WHEN_LOST]))

    cg.add(var.set_mounting_position(config[CONF_MOUNTING_POSITION]))
    cg.add(var.set_left_right_reverse(config[CONF_LEFT_RIGHT_REVERSE]))

    if CONF_FALL_OVERTIME_PERIOD in config:
        cg.add(var.set_fall_overtime_period(config[CONF_FALL_OVERTIME_PERIOD]))
    if CONF_DWELL_TIME_ENABLE in config:
        cg.add(var.set_dwell_time_enable(config[CONF_DWELL_TIME_ENABLE]))
    if CONF_SLEEP_MOUNT_POSITION in config:
        cg.add(var.set_sleep_mount_position(config[CONF_SLEEP_MOUNT_POSITION]))
    if CONF_SLEEP_ZONE_SIZE in config:
        cg.add(var.set_sleep_zone_size(config[CONF_SLEEP_ZONE_SIZE]))
    if CONF_SLEEP_BED_HEIGHT in config:
        cg.add(var.set_sleep_bed_height(config[CONF_SLEEP_BED_HEIGHT]))
    if CONF_OVERHEAD_HEIGHT in config:
        cg.add(var.set_overhead_height(config[CONF_OVERHEAD_HEIGHT]))
    if CONF_FALL_DELAY_TIME in config:
        cg.add(var.set_fall_delay_time(config[CONF_FALL_DELAY_TIME]))
    if CONF_FALLDOWN_BLIND_ZONE in config:
        cg.add(var.set_falldown_blind_zone(radar_grid(config[CONF_FALLDOWN_BLIND_ZONE])))

    if CONF_GLOBAL_ZONE in config:
        global_zone_conf = config[CONF_GLOBAL_ZONE]

        cg.add(var.set_presence_sensitivity(global_zone_conf[CONF_PRESENCE_SENSITIVITY]))

        for key, (new, funcName) in ZONE_SENSOR_MAP.items():
            if key in global_zone_conf:
                sens = await new(global_zone_conf[key])
                cg.add(getattr(var, funcName)(sens))


    if CONF_INTERFERENCE_GRID in config:
        cg.add(var.set_interference_grid(radar_grid(config[CONF_INTERFERENCE_GRID])))

    if CONF_EXIT_GRID in config:
        cg.add(var.set_exit_grid(radar_grid(config[CONF_EXIT_GRID])))

    if CONF_EDGE_GRID in config:
        cg.add(var.set_edge_grid(radar_grid(config[CONF_EDGE_GRID])))

    for key, setter in (
        (CONF_GHOST_TIMEOUT, var.set_ghost_timeout),
        (CONF_STILL_TIMEOUT, var.set_still_timeout),
        (CONF_INTERFERENCE_TIMEOUT, var.set_interference_timeout),
    ):
        if key in config:
            cg.add(setter(config[key][CONF_TIME], config[key][CONF_LOG_ONLY]))

    cg.add(var.set_zones(zones))
    if fine_zones := config.get(CONF_FINE_ZONES):
        cg.add_define("USE_FP2_FINE_ZONES")
        for zone_conf in fine_zones:
            sens = await binary_sensor.new_binary_sensor(zone_conf)
            cg.add(var.add_fine_zone(sens, [cm for corner in zone_conf[CONF_CORNERS] for cm in corner]))

    for key, (new, funcName) in SENSOR_MAP.items():
        if key in config:
            sens = await new(config[key])
            cg.add(getattr(var, funcName)(sens))

    if CONF_OPERATING_MODE in config:
        operating_mode_options = [
            "Zone Detection",
            "Fall Detection",
            "Sleep Monitoring",
            "Fall + Positioning",
        ]
        sel = await select.new_select(config[CONF_OPERATING_MODE], options=operating_mode_options)
        cg.add(var.set_operating_mode_select(sel))

    if CONF_TARGET_TRACKING_INTERVAL in config:
        cg.add(var.set_target_tracking_interval(config[CONF_TARGET_TRACKING_INTERVAL]))
    cg.add(var.set_heatmap_interval(config[CONF_HEATMAP_INTERVAL]))

    # Generate map config JSON data at compile time
    map_config_data = {
        "mounting_position": config[CONF_MOUNTING_POSITION],
        "grid_col_offset": col_offset,
        "left_right_reverse": config[CONF_LEFT_RIGHT_REVERSE],
    }

    # Add grids if present
    if CONF_INTERFERENCE_GRID in config:
        map_config_data["interference_grid"] = grid_to_hex_string(
            radar_grid(config[CONF_INTERFERENCE_GRID])
        )

    if CONF_EXIT_GRID in config:
        map_config_data["exit_grid"] = grid_to_hex_string(radar_grid(config[CONF_EXIT_GRID]))

    if CONF_EDGE_GRID in config:
        map_config_data["edge_grid"] = grid_to_hex_string(radar_grid(config[CONF_EDGE_GRID]))

    # Add zones
    if CONF_ZONES in config:
        zones_data = []
        for zone_conf in config[CONF_ZONES]:
            zone_data = {
                "sensitivity": zone_conf[CONF_PRESENCE_SENSITIVITY],
                "grid": grid_to_hex_string(radar_grid(zone_conf[CONF_GRID])),
                "type": zone_conf.get(CONF_ZONE_TYPE, "none"),
            }
            zones_data.append(zone_data)
        map_config_data["zones"] = zones_data

    # Store as JSON string constant
    map_config_json = json.dumps(map_config_data, separators=(",", ":"))
    cg.add(var.set_map_config_json(map_config_json))

    accel = await cg.get_variable(config["accel"])
    cg.add(var.set_fp2_accel(accel))
    if CONF_DEBUG_PORT in config:
        cg.add(accel.enable_sample_queue())  # the debug port's accel channel
