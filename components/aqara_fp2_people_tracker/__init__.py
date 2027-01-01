"""Several people at once (experimental): a second tracker, on the ESP32, for the radar's points.

docs/people-tracker.md says what it does and where it is wrong.
"""

import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import sensor, text_sensor
from esphome.const import (
    CONF_COUNT,
    CONF_ID,
    CONF_INTERVAL,
    STATE_CLASS_MEASUREMENT,
)

from ..aqara_fp2 import FP2Component, aqara_fp2_ns

DEPENDENCIES = ["aqara_fp2"]
AUTO_LOAD = ["sensor", "text_sensor"]

CONF_AQARA_FP2_ID = "aqara_fp2_id"
CONF_PLACES = "places"

AqaraFP2PeopleTracker = cg.esphome_ns.namespace("aqara_fp2_people_tracker").class_(
    "AqaraFP2PeopleTracker", cg.Component, aqara_fp2_ns.class_("FP2Listener")
)

CONFIG_SCHEMA = cv.Schema(
    {
        cv.GenerateID(): cv.declare_id(AqaraFP2PeopleTracker),
        cv.GenerateID(CONF_AQARA_FP2_ID): cv.use_id(FP2Component),
        cv.Optional(CONF_COUNT): sensor.sensor_schema(
            icon="mdi:account-multiple",
            accuracy_decimals=0,
            state_class=STATE_CLASS_MEASUREMENT,
        ),
        # "x,y;x,y" in cm, at most once per interval.
        cv.Optional(CONF_PLACES): text_sensor.text_sensor_schema(
            icon="mdi:map-marker-multiple"
        ),
        cv.Optional(CONF_INTERVAL, default="1s"): cv.positive_time_period_milliseconds,
    }
).extend(cv.COMPONENT_SCHEMA)


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    cg.add(var.set_parent(await cg.get_variable(config[CONF_AQARA_FP2_ID])))
    cg.add(var.set_interval(config[CONF_INTERVAL]))
    if CONF_COUNT in config:
        cg.add(var.set_count_sensor(await sensor.new_sensor(config[CONF_COUNT])))
    if CONF_PLACES in config:
        cg.add(
            var.set_places_sensor(
                await text_sensor.new_text_sensor(config[CONF_PLACES])
            )
        )
