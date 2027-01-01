"""Is somebody in the room (experimental), also when the radar no longer sees them?

docs/room-occupancy.md says what it does and where it is wrong.
"""

import esphome.codegen as cg
import esphome.config_validation as cv
import esphome.final_validate as fv
from esphome.components import binary_sensor
from esphome.const import CONF_ID, DEVICE_CLASS_OCCUPANCY

from ..aqara_fp2 import (
    CONF_SLOT,
    CONF_ZONE_SLOTS,
    CONF_ZONES,
    FP2Component,
    FP2Zone,
    MAX_ZONES,
    aqara_fp2_ns,
)

DEPENDENCIES = ["aqara_fp2"]
AUTO_LOAD = ["binary_sensor"]

CONF_AQARA_FP2_ID = "aqara_fp2_id"
CONF_HOLD_TIME = "hold_time"
CONF_LEAVE_TIME = "leave_time"
CONF_OCCUPIED = "occupied"
CONF_STAYING = "staying"
CONF_ZONE_ID = "zone_id"

AqaraFP2RoomOccupancy = cg.esphome_ns.namespace("aqara_fp2_room_occupancy").class_(
    "AqaraFP2RoomOccupancy", cg.Component, aqara_fp2_ns.class_("FP2Listener")
)

# The limit keeps the sums in room_occupancy.h within half a millis() cycle.
HOLD_TIME = cv.All(cv.positive_time_period_milliseconds, cv.Range(max=cv.TimePeriod(hours=24)))

CONFIG_SCHEMA = cv.Schema(
    {
        cv.GenerateID(): cv.declare_id(AqaraFP2RoomOccupancy),
        cv.GenerateID(CONF_AQARA_FP2_ID): cv.use_id(FP2Component),
        cv.Required(CONF_OCCUPIED): binary_sensor.binary_sensor_schema(device_class=DEVICE_CLASS_OCCUPANCY),
        cv.Optional(CONF_STAYING): binary_sensor.binary_sensor_schema(icon="mdi:sofa"),
        # Somebody the radar no longer sees counts for this much longer ...
        cv.Optional(CONF_HOLD_TIME, default="10min"): HOLD_TIME,
        # ... or for this long, if they have walked out.
        cv.Optional(CONF_LEAVE_TIME, default="1min"): HOLD_TIME,
        # Another hold_time for a zone. Without one its type decides, see zone_type_hold_ms().
        cv.Optional(CONF_ZONES): cv.ensure_list(
            cv.All(
                cv.Schema(
                    {
                        cv.Optional(CONF_ZONE_ID): cv.use_id(FP2Zone),
                        cv.Optional(CONF_SLOT): cv.int_range(min=1, max=MAX_ZONES),  # a zone added from the card
                        cv.Required(CONF_HOLD_TIME): HOLD_TIME,
                    }
                ),
                cv.has_exactly_one_key(CONF_ZONE_ID, CONF_SLOT),
            )
        ),
    }
).extend(cv.COMPONENT_SCHEMA)


def _final_validate(config):
    """Refuse a hold time for a zone slot that doesn't exist."""
    slots = fv.full_config.get()["aqara_fp2"][CONF_ZONE_SLOTS]
    for i, zone in enumerate(config.get(CONF_ZONES, [])):
        if zone.get(CONF_SLOT, 0) > slots:
            raise cv.Invalid(
                f"there is no zone slot {zone[CONF_SLOT]}: {CONF_ZONE_SLOTS} is {slots}", [CONF_ZONES, i, CONF_SLOT]
            )
    return config


FINAL_VALIDATE_SCHEMA = _final_validate


async def to_code(config):
    cg.add_define("USE_FP2_TARGET_LISTENER")
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    cg.add(var.set_parent(await cg.get_variable(config[CONF_AQARA_FP2_ID])))
    cg.add(var.set_occupied_sensor(await binary_sensor.new_binary_sensor(config[CONF_OCCUPIED])))
    if CONF_STAYING in config:
        cg.add(var.set_staying_sensor(await binary_sensor.new_binary_sensor(config[CONF_STAYING])))
    cg.add(var.set_hold_time(config[CONF_HOLD_TIME]))
    cg.add(var.set_leave_time(config[CONF_LEAVE_TIME]))
    for zone in config.get(CONF_ZONES, []):
        if CONF_ZONE_ID in zone:
            cg.add(var.set_zone_hold_time(await cg.get_variable(zone[CONF_ZONE_ID]), zone[CONF_HOLD_TIME]))
        else:
            cg.add(var.set_slot_hold_time(zone[CONF_SLOT], zone[CONF_HOLD_TIME]))
