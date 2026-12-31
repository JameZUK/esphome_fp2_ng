"""Does the light come on when somebody walks in? (docs/light-check.md)"""

import esphome.codegen as cg
import esphome.config_validation as cv
from esphome import automation
from esphome.components import binary_sensor, sensor
from esphome.const import CONF_ID

MULTI_CONF = True

CONF_PRESENCE_SENSOR = "presence_sensor"
CONF_LIGHT_SENSOR = "light_sensor"
CONF_EMPTY_FOR = "empty_for"
CONF_RISE = "rise"
CONF_BRIGHT = "bright"
CONF_WAIT = "wait"
CONF_ATTEMPTS = "attempts"
CONF_ON_DARK = "on_dark"

light_check_ns = cg.esphome_ns.namespace("light_check")
LightCheck = light_check_ns.class_("LightCheck", cg.PollingComponent)

CONFIG_SCHEMA = cv.Schema(
    {
        cv.GenerateID(): cv.declare_id(LightCheck),
        cv.Required(CONF_PRESENCE_SENSOR): cv.use_id(binary_sensor.BinarySensor),
        cv.Required(CONF_LIGHT_SENSOR): cv.use_id(sensor.Sensor),
        # Presence must have been off for this long before somebody can arrive.
        cv.Optional(CONF_EMPTY_FOR, default="5min"): cv.All(
            cv.positive_time_period_milliseconds,
            cv.Range(max=cv.TimePeriod(hours=24)),
        ),
        # The light makes the room brighter by this many lx.
        cv.Optional(CONF_RISE, default=5): cv.positive_not_null_float,
        # The light is on already if it is this bright when they come in. Default: rise.
        cv.Optional(CONF_BRIGHT): cv.positive_not_null_float,
        cv.Optional(CONF_WAIT, default="3s"): cv.All(
            cv.positive_time_period_milliseconds,
            cv.Range(min=cv.TimePeriod(seconds=1), max=cv.TimePeriod(minutes=10)),
        ),
        cv.Optional(CONF_ATTEMPTS, default=3): cv.int_range(min=1, max=100),
        cv.Required(CONF_ON_DARK): automation.validate_automation(single=True),
    }
).extend(cv.COMPONENT_SCHEMA)


async def to_code(config):
    presence_sensor = await cg.get_variable(config[CONF_PRESENCE_SENSOR])
    light_sensor = await cg.get_variable(config[CONF_LIGHT_SENSOR])
    var = cg.new_Pvariable(config[CONF_ID], presence_sensor, light_sensor)
    await cg.register_component(var, config)
    cg.add(var.set_name(config[CONF_PRESENCE_SENSOR].id))
    cg.add(var.set_empty_for(config[CONF_EMPTY_FOR]))
    cg.add(var.set_rise(config[CONF_RISE]))
    cg.add(var.set_bright(config.get(CONF_BRIGHT, config[CONF_RISE])))
    cg.add(var.set_wait(config[CONF_WAIT]))
    cg.add(var.set_attempts(config[CONF_ATTEMPTS]))
    await automation.build_automation(var.get_dark_trigger(), [(cg.uint8, "attempt")], config[CONF_ON_DARK])
