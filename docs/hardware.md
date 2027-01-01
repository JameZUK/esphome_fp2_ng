# Hardware

The Aqara FP2 board: its chips, GPIO map, flash layout, test points, power
and sensor details. For anyone flashing, wiring or writing drivers for the
device. How to open it and flash it is in [install.md](install.md).

## Overview

The FP2 (model `lumi.motion.agl001`) is a USB-C powered Wi-Fi mmWave presence
sensor. An ESP32 runs the application. A TI IWR6843AOP radar does all the
radar processing and sends finished results (targets, zones, presence) to the
ESP32 over UART.

```
USB-C 5 V ─► ESP32-SOLO1 (WROOM-32U module, 16 MB flash, U.FL antenna)
              ├─ UART  GPIO19 TX, GPIO18 RX ──► TI IWR6843AOP radar ── Winbond W25Q64JV (8 MB QSPI)
              ├─ GPIO13 ──────────────────────► radar NRESET
              ├─ I2C   GPIO32 SCL, GPIO33 SDA ─► da218B accelerometer (0x27), OPT3001 light sensor (0x44)
              ├─ GPIO14, 26, 27 ──────────────► RGB LED (active low)
              └─ GPIO36 ◄──────────────────── button
```

## Components

| Part | Role | Notes |
|------|------|-------|
| ESP32-SOLO1 in a WROOM-32U module, rev v1.1 | Main processor | **Single core**, so ESPHome needs `board: esp32-solo1` and the unicore sdkconfig options ([install.md](install.md)). 16 MB SPI flash (part number unknown). Wi-Fi through an external U.FL antenna. |
| AP Memory 1604M-3SQR | PSRAM | CS on GPIO16. The stock app makes no SPIRAM calls, so it is unused. |
| TI IWR6843AOP | 60 GHz FMCW radar, antenna on package | Runs Aqara's firmware: signal processing, tracking, zones, posture. Speaks Aqara's own UART protocol ([protocol.md](protocol.md)). Holds three firmware images ([firmware.md](firmware.md)). |
| Winbond W25Q64JVIQ (64 Mbit) | Radar QSPI flash | Bootloader, config and the three images ([radar-ota.md](radar-ota.md#radar-flash-layout)). |
| MiraMEMS da218B | Accelerometer | I2C 0x27. Gives the orientation and tilt the radar asks for. |
| TI OPT3001 | Ambient light sensor | I2C 0x44. |
| RGB LED | Status light | Three channels, active low. |

## GPIO map

| GPIO | Function | Dir | Notes |
|------|----------|-----|-------|
| 0 | Boot mode | in | TP28, pulled up. Hold low at power-on for download mode. |
| 1 | UART0 TX | out | Console, 115,200 baud (TP8) |
| 3 | UART0 RX | in | Console (TP9) |
| 13 | Radar NRESET | out | Active low |
| 14 | LED blue | out | LEDC PWM, active low |
| 16 | PSRAM CS | out | Unused by the app |
| 18 | UART RX from radar | in | |
| 19 | UART TX to radar | out | 890,000 baud in the component, 921,600 in stock |
| 26 | LED red | out | LEDC PWM, active low |
| 27 | LED green | out | LEDC PWM, active low; the example config's `status_led` |
| 32 | I2C SCL | bidir | da218B and OPT3001, 400 kHz |
| 33 | I2C SDA | bidir | da218B and OPT3001, 400 kHz |
| 34 | Accelerometer INT | in | da218B interrupt |
| 35 | Light sensor INT | in | OPT3001 interrupt; input-only pin |
| 36 (VP) | Button | in | Active low, on the bottom of the device |

GPIOs 2, 4, 5, 12, 15, 17, 21, 22, 23 and 25 aren't mapped. The stock app never
sets them up (CONFIRMED in three builds, from July 2025 to April 2026), so they
are probably unused or test points (UNVERIFIED; needs probing).

## ESP32 flash layout

The partition table is at 0x8000.

### ESPHome

From [`components/aqara_fp2/partitions_fp2.csv`](../components/aqara_fp2/partitions_fp2.csv),
with `flash_size: 16MB`:

| Partition | Type / subtype | Offset | Size |
|-----------|----------------|--------|------|
| otadata | data / ota | 0x009000 | 8 KB |
| phy_init | data / phy | 0x00B000 | 4 KB |
| app0 | app / ota_0 | 0x010000 | 1792 KB |
| app1 | app / ota_1 | 0x1D0000 | 1792 KB |
| nvs | data / nvs | 0x390000 | 436 KB |
| mcu_ota | data / 0xFE | 0x433000 | 4 MB |
| fctry | data / nvs | 0x833000 | 24 KB |

About 7.8 MB after `fctry` (0x839000–0x1000000) is free. `mcu_ota` and `fctry`
sit at the stock offsets, so their contents carry over. Never erase them:
`mcu_ota` holds the radar firmware ([radar-ota.md](radar-ota.md)) and `fctry`
the unit's calibration and HomeKit identity ([factory-data.md](factory-data.md)).

### Stock

| Partition | Type / subtype | Offset | Size | Contents |
|-----------|----------------|--------|------|----------|
| nvs | data / nvs | 0x009000 | 32 KB | Wi-Fi credentials, settings |
| otadata | data / ota | 0x011000 | 8 KB | OTA slot state |
| phy_init | data / phy | 0x013000 | 4 KB | Wi-Fi PHY calibration |
| aqara_fw1 | app / ota_0 | 0x020000 | 2 MB | Application v1.3.3 |
| aqara_fw2 | app / ota_1 | 0x220000 | 2 MB | Application v1.3.2 |
| test | app / test | 0x420000 | 76 KB | Test image |
| mcu_ota | data / 0xFE | 0x433000 | 4 MB | Radar firmware for XMODEM transfer |
| fctry | data / nvs | 0x833000 | 24 KB | Factory data: light and accelerometer calibration, HomeKit setup code and MFi token, serial number, MAC |

The stock app is built on ESP-IDF v4.4.6 from a private commit (`idf_ver`
`b48ac7fc-dirty`). Strings such as `4.66.85` are Aqara cloud resource IDs, not
versions ([protocol.md](protocol.md#stock-esp32-registration-table)).

## Test points

| Test point | Signal |
|------------|--------|
| TP8 | ESP32 UART0 TX |
| TP9 | ESP32 UART0 RX |
| TP28 | GPIO0 (hold low for download mode) |

Flashing also needs GND, power (3.3 V, or 5 V through the USB daughterboard)
and EN. See [install.md](install.md).

## Radar programming interface

- **Over the ESP32's UART** (normal path). WRITE 0x0127 puts the radar into
  update mode; the ESP32 then sends the `mcu_ota` image over XMODEM-1K. No SOP
  pin toggling. See [radar-ota.md](radar-ota.md).
- **P2, an 8-pin test header**, gives direct QSPI access to the radar's
  Winbond flash.
- **TI's ROM bootloader** listens on a UART if SOP2 is high at reset. Where SOP2
  can be reached isn't known. See
  [radar-modding.md](radar-modding.md#getting-the-radar-back).
- **An unpopulated 10-pin FFC** carries LVDS raw radar data.

## Accelerometer (da218B)

- I2C address 0x27 at 400 kHz; interrupt on GPIO34.
- 12-bit ±2 g output (~1024 LSB/g).
- Stock init (`0x400e8d5c`): writes 0x0E to register 0x11 and 0x40 to
  register 0x0F. On MiraMEMS' DA217 register map, 0x0F = 0x40 is 14-bit
  resolution, ±2 g and the I2C watchdog on at 1 ms; the component writes 0x60
  (watchdog at 50 ms), because the 1 ms watchdog caused NACKs and corrupt
  burst reads ([troubleshooting.md](troubleshooting.md#i2c-bus-is-still-busy-in-the-log)).
  Neither sets the output data rate (0x10 reads 0x0F, an unused code on the
  DA217 map); the chip delivers new samples at 100 Hz or faster.
- Gives the orientation (0x0143) and tilt angle (0x0120) the radar asks for;
  values are in [protocol.md](protocol.md#reverse-reads). Per-unit corrections
  are in `fctry`.
- `aqara_fp2_accel` can also publish vibration, tilt angle and calibrated
  3-axis acceleration to Home Assistant
  ([configuration.md](configuration.md#presence-people-and-tracking)), and
  raw 100 Hz samples go out on the debug port's `accel` channel
  ([configuration.md](configuration.md#debug-port)).

## Light sensor (OPT3001)

- I2C address 0x44, sharing the bus with the accelerometer. Interrupt on
  GPIO35.
- Range 0.01 to 83,000 lux. Result register 0x00 holds a 4-bit exponent
  (bits 15–12) and 12-bit mantissa: `lux = 0.01 × 2^exponent × mantissa`.
- Device ID registers: 0x7E = 0x5449 (TI), 0x7F = 0x3001.
- Configuration register 0x01:

  | Who | Value | Range | Mode | Conversion time |
  |-----|-------|-------|------|-----------------|
  | Stock (`0x400e8d24`) | 0xC610 | automatic | continuous | 100 ms |
  | Component | 0xCE10 | automatic | continuous | 800 ms |

- Calibration: stock applies a linear correction per range, with
  coefficients from the `fac` namespace in `fctry`. The component does the same
  ([factory-data.md](factory-data.md)).
- **LED cross-talk.** The sensor and the LED share the front window, so a lit
  LED raises the reading, most of all in a dark room. Stock pauses lux
  sampling while the LED is on and for about 2 s after it goes off (led.c
  callback `0x400de620` → `0x400e80c0` clears the sampling flag;
  [firmware.md](firmware.md#light-sensor-opt3001)). By default
  (`pause_lux_on_led: true`), the component pauses OPT3001 reads whenever
  GPIO14, GPIO26 or GPIO27 is active (plain GPIO or LEDC PWM) and waits 1.8 s
  after all three are off so a full 800 ms conversion finishes without LED
  light.

## RGB LED, I2C bus and power

- **LED:** GPIO14 blue, GPIO26 red, GPIO27 green, all active low; stock drives
  them with LEDC PWM. The example config uses GPIO27 as `status_led`; GPIO14
  and GPIO26 are free.
- **I2C:** both sensors share GPIO32/33 at 400 kHz with the ESP32's internal
  pull-ups, as in stock (`i2c_param_config` at `0x400e8cac`). The component
  waits 5 ms between the two devices. After a timeout or invalid-state error
  it calls `i2c_master_bus_reset` and tries the read once more
  ([troubleshooting](troubleshooting.md#i2c-bus-is-still-busy-in-the-log)).
- **Power:** USB-C, 5 V, about 1 A, no battery. Wi-Fi transmit bursts can
  brown out the ESP32 on a weak supply: use a good cable and charger, not a
  PC port.

## Construction

The two-piece shell is closed by 4 screws under rubber plugs on the back.
USB-C sits on a power-only daughterboard on an internal header; the back
panel unplugs from it. The Wi-Fi antenna is a U.FL lead: reattach it before
closing the case. Plastic clips hold the PCB, so it can be propped up without
removing it. The stock firmware is described in [firmware.md](firmware.md).
