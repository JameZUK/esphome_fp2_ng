import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import esp32, sensor
from esphome.const import (
    CONF_ID,
    DEVICE_CLASS_ILLUMINANCE,
    ENTITY_CATEGORY_DIAGNOSTIC,
    STATE_CLASS_MEASUREMENT,
    STATE_CLASS_TOTAL_INCREASING,
    UNIT_LUX,
    ICON_BRIGHTNESS_5,
)

CONF_UPDATE_INTERVAL = "update_interval"
CONF_LIGHT_SENSOR = "light_sensor"
CONF_I2C_ERRORS = "i2c_errors"
CONF_PAUSE_LUX_ON_LED = "pause_lux_on_led"

AUTO_LOAD = ["sensor"]

aqara_fp2_accel_ns = cg.esphome_ns.namespace("aqara_fp2_accel")
AqaraFP2Accel = aqara_fp2_accel_ns.class_(
    "AqaraFP2Accel", cg.Component
)

CONFIG_SCHEMA = cv.Schema(
    {
        cv.GenerateID(): cv.declare_id(AqaraFP2Accel),
        cv.Optional(CONF_UPDATE_INTERVAL, default="100ms"): cv.positive_time_period_milliseconds,
        cv.Optional(CONF_PAUSE_LUX_ON_LED, default=True): cv.boolean,
        cv.Optional(CONF_LIGHT_SENSOR): sensor.sensor_schema(
            unit_of_measurement=UNIT_LUX,
            icon=ICON_BRIGHTNESS_5,
            accuracy_decimals=1,
            device_class=DEVICE_CLASS_ILLUMINANCE,
            state_class=STATE_CLASS_MEASUREMENT,
        ),
        # Failed I2C transfers since boot (accelerometer and light sensor),
        # including ones the retry recovered. Updated at most once a minute.
        cv.Optional(CONF_I2C_ERRORS): sensor.sensor_schema(
            icon="mdi:alert-circle-outline",
            accuracy_decimals=0,
            state_class=STATE_CLASS_TOTAL_INCREASING,
            entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
        ),
    }
).extend(cv.COMPONENT_SCHEMA)


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)

    # ESPHome 2026.x leaves esp_driver_i2c out of the build unless a component
    # asks for it (DEFAULT_EXCLUDED_IDF_COMPONENTS). This component drives the
    # I2C bus itself through driver/i2c_master.h, so request it. Older ESPHome
    # releases have no such helper and always build the driver.
    if hasattr(esp32, "include_builtin_idf_component"):
        esp32.include_builtin_idf_component("esp_driver_i2c")

    # Set update interval in milliseconds
    cg.add(var.set_update_interval(config[CONF_UPDATE_INTERVAL].total_milliseconds))
    cg.add(var.set_pause_lux_on_led(config[CONF_PAUSE_LUX_ON_LED]))

    if CONF_LIGHT_SENSOR in config:
        sens = await sensor.new_sensor(config[CONF_LIGHT_SENSOR])
        cg.add(var.set_light_sensor(sens))

    if CONF_I2C_ERRORS in config:
        sens = await sensor.new_sensor(config[CONF_I2C_ERRORS])
        cg.add(var.set_i2c_errors_sensor(sens))
