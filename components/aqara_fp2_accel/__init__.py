import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import binary_sensor, esp32, sensor
try:
    from esphome.components import socket as esphome_socket
except ImportError:
    esphome_socket = None
from esphome.const import (
    CONF_ID,
    DEVICE_CLASS_ILLUMINANCE,
    DEVICE_CLASS_VIBRATION,
    ENTITY_CATEGORY_DIAGNOSTIC,
    STATE_CLASS_MEASUREMENT,
    STATE_CLASS_TOTAL_INCREASING,
    UNIT_DEGREES,
    UNIT_LUX,
    ICON_BRIGHTNESS_5,
)

CONF_UPDATE_INTERVAL = "update_interval"
CONF_LIGHT_SENSOR = "light_sensor"
CONF_I2C_ERRORS = "i2c_errors"
CONF_PAUSE_LUX_ON_LED = "pause_lux_on_led"
CONF_VIBRATION_SENSOR = "vibration_sensor"
CONF_TILT_ANGLE_SENSOR = "tilt_angle_sensor"
CONF_ACCEL_X = "accel_x"
CONF_ACCEL_Y = "accel_y"
CONF_ACCEL_Z = "accel_z"
CONF_ACCEL_STREAM_PORT = "accel_stream_port"

AUTO_LOAD = ["sensor", "binary_sensor"]

aqara_fp2_accel_ns = cg.esphome_ns.namespace("aqara_fp2_accel")
AqaraFP2Accel = aqara_fp2_accel_ns.class_(
    "AqaraFP2Accel", cg.Component
)


def _consume_accel_stream_sockets(config):
    if (
        config.get(CONF_ACCEL_STREAM_PORT)
        and esphome_socket is not None
        and hasattr(esphome_socket, "consume_sockets")
    ):
        if hasattr(esphome_socket, "SocketType"):
            esphome_socket.consume_sockets(
                1, "aqara_fp2_accel", esphome_socket.SocketType.TCP_LISTEN
            )(config)
            esphome_socket.consume_sockets(
                2, "aqara_fp2_accel", esphome_socket.SocketType.TCP
            )(config)
        else:
            esphome_socket.consume_sockets(3, "aqara_fp2_accel")(config)
    return config


CONFIG_SCHEMA = cv.All(
    cv.Schema(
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
            cv.Optional(CONF_VIBRATION_SENSOR): binary_sensor.binary_sensor_schema(
                device_class=DEVICE_CLASS_VIBRATION,
                icon="mdi:vibrate",
            ),
            cv.Optional(CONF_TILT_ANGLE_SENSOR): sensor.sensor_schema(
                unit_of_measurement=UNIT_DEGREES,
                icon="mdi:angle-acute",
                accuracy_decimals=0,
                state_class=STATE_CLASS_MEASUREMENT,
            ),
            # da218B 12-bit +/-2g is ~1024 LSB/g; published in g (calibrated / 1024.0).
            cv.Optional(CONF_ACCEL_X): sensor.sensor_schema(
                unit_of_measurement="g",
                icon="mdi:axis-x-arrow",
                accuracy_decimals=3,
                state_class=STATE_CLASS_MEASUREMENT,
            ),
            cv.Optional(CONF_ACCEL_Y): sensor.sensor_schema(
                unit_of_measurement="g",
                icon="mdi:axis-y-arrow",
                accuracy_decimals=3,
                state_class=STATE_CLASS_MEASUREMENT,
            ),
            cv.Optional(CONF_ACCEL_Z): sensor.sensor_schema(
                unit_of_measurement="g",
                icon="mdi:axis-z-arrow",
                accuracy_decimals=3,
                state_class=STATE_CLASS_MEASUREMENT,
            ),
            # Optional non-blocking TCP CSV stream (ms,x,y,z) at 100 Hz when >=1 client
            # is connected; 0 = disabled (default).
            cv.Optional(CONF_ACCEL_STREAM_PORT, default=0): cv.Any(0, cv.port),
        }
    ).extend(cv.COMPONENT_SCHEMA),
    _consume_accel_stream_sockets,
)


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
    if config[CONF_ACCEL_STREAM_PORT]:
        cg.add(var.set_accel_stream_port(config[CONF_ACCEL_STREAM_PORT]))

    if CONF_LIGHT_SENSOR in config:
        sens = await sensor.new_sensor(config[CONF_LIGHT_SENSOR])
        cg.add(var.set_light_sensor(sens))

    if CONF_I2C_ERRORS in config:
        sens = await sensor.new_sensor(config[CONF_I2C_ERRORS])
        cg.add(var.set_i2c_errors_sensor(sens))

    if CONF_VIBRATION_SENSOR in config:
        sens = await binary_sensor.new_binary_sensor(config[CONF_VIBRATION_SENSOR])
        cg.add(var.set_vibration_sensor(sens))

    if CONF_TILT_ANGLE_SENSOR in config:
        sens = await sensor.new_sensor(config[CONF_TILT_ANGLE_SENSOR])
        cg.add(var.set_tilt_angle_sensor(sens))

    if CONF_ACCEL_X in config:
        sens = await sensor.new_sensor(config[CONF_ACCEL_X])
        cg.add(var.set_accel_x_sensor(sens))

    if CONF_ACCEL_Y in config:
        sens = await sensor.new_sensor(config[CONF_ACCEL_Y])
        cg.add(var.set_accel_y_sensor(sens))

    if CONF_ACCEL_Z in config:
        sens = await sensor.new_sensor(config[CONF_ACCEL_Z])
        cg.add(var.set_accel_z_sensor(sens))
