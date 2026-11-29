# esphome_fp2_ng

ESPHome firmware and a Lovelace card for the Aqara FP2 mmWave presence sensor.
It replaces the stock ESP32 firmware and talks to the FP2's own TI IWR6843AOP
radar, so you get per-zone presence, people counting, sleep vitals, fall
detection and a live map in Home Assistant. Everything stays on your network:
no Aqara cloud, no HomeKit.

Forked from [hansihe/esphome_fp2](https://github.com/hansihe/esphome_fp2).

![The card's live map: two people with trails, a Bed and a Desk zone, an interference cell, an entrance and an excluded strip](images/card-map.png)

| Heat map | Map editor | Sleep Monitoring (light theme) |
|---|---|---|
| ![The heat map: where people spent time over 24 hours, with a time-per-zone table, the busiest spots and a day-by-hour chart](images/card-heatmap.png) | ![The map editor: renaming the Desk zone to Main desk, with sensitivity buttons and Save 1 change](images/card-editor.png) | ![The card in Sleep Monitoring mode showing in bed, light sleep, heart rate and breathing](images/card-sleep-light.png) |

## Features

**Presence and zones**
- Presence and motion for the whole room and for each zone (up to 30 zones).
- Zones drawn on a 14 × 14 grid of 0.5 m cells, covering 7 m × 7 m.
- Live people count, in total and per zone.
- Posture per zone (standing, sitting, lying) and walking distance.
- Excluded cells, interference spots and entrances. Excluded cells and
  interference can be auto-detected.
- Four operating modes: Zone Detection, Fall Detection, Sleep Monitoring and
  Fall + Positioning. Switching needs no radar reflash.

**Map and editor**
- A Lovelace card with a live map: people with trails, zones that fill when
  occupied, the sensor's field of view and 1 m distance rings.
- Status chips and a panel that follows the mode (zone list or sleep vitals).
- A map editor that paints and names zones and grids and saves them to the
  sensor. No reflash and no YAML edit needed.
- Fits its column, from half a phone screen to a double-width column.

**History and patterns**
- An occupancy heat map: where people spent time, standing, sitting or
  lying, over any range from the last hour to years.
- Time-of-day and weekday filters, time per zone and a day-by-hour "when"
  chart, so desks, doorways, seating and bed times stand out.
- The Aqara FP2 Home Assistant integration keeps that history as long as you
  choose and installs the card for you.

**Sleep and fall**
- Heart rate, breathing rate, sleep state and in-bed presence (Sleep
  Monitoring).
- Heart-rate deviation, worked out on the ESP32 from recent heart-rate
  readings.
- Fall detection (Fall Detection and Fall + Positioning modes).

**Hardware sensors**
- Ambient light (OPT3001) with the unit's factory calibration.
- Accelerometer orientation, which the radar uses for its geometry.
- Radar temperature, radar firmware version, radar state and a radar watchdog.
- The device button and the status LED.

**Local only**
- ESPHome native API and OTA updates over Wi-Fi after the first serial flash.
- [Radar firmware updates](docs/radar-ota.md) from Home Assistant, with an
  update entity, and a repair tool for a radar whose firmware is damaged.

## Quick start

> **No soldering?** A stock FP2 can move to ESPHome over the air with
> `fp2-migrate` (Linux, a Wi-Fi adapter with hotspot mode; **lightly
> tested**): it backs up the whole flash, then installs ESPHome for you to
> adopt. See [docs/ota-migration.md](docs/ota-migration.md); then continue
> at step 4.

1. **Back up the stock flash** over serial, twice, and compare the copies.
   Keep the backup private. See [docs/install.md](docs/install.md).
2. **Flash ESPHome** over serial with the bundled 16 MB partition table.
   Erase with `erase_region 0x0 0x433000`. Never use `erase_flash`.
   See [docs/install.md](docs/install.md).
3. **Write your config.** Start from the minimal config in
   [docs/install.md](docs/install.md) or from
   [example_config.yaml](example_config.yaml), and set `mounting_position`.
   Every option is in [docs/configuration.md](docs/configuration.md).
4. **Add the device** in Home Assistant through the ESPHome integration.
   Later updates go over Wi-Fi.
5. **Install the Aqara FP2 integration** from Settings → Marketplace (HACS
   before Home Assistant 2026.11), category **Integration**. It includes the
   card. Add the card to a dashboard; it needs the `get_map_config` and
   `set_map_config` API actions from the minimal config. See
   [docs/home-assistant.md](docs/home-assistant.md) and
   [docs/dashboard.md](docs/dashboard.md).
6. **Draw your zones** in the card's map editor and press Save.

Something wrong? See [docs/troubleshooting.md](docs/troubleshooting.md).

## Documentation

| File | Contents |
|------|----------|
| [docs/install.md](docs/install.md) | Back up, flash, partition table, first config, card install, recovery |
| [docs/ota-migration.md](docs/ota-migration.md) | Stock to ESPHome over the air with `fp2-migrate`, no case opening |
| [docs/configuration.md](docs/configuration.md) | Every YAML option and entity, zones and grids, mounting, modes, sleep setup |
| [docs/dashboard.md](docs/dashboard.md) | The Lovelace card, the map editor, an example dashboard, the map API |
| [docs/factory-data.md](docs/factory-data.md) | The `fctry` partition: check it and restore it from your backup |
| [docs/home-assistant.md](docs/home-assistant.md) | The Aqara FP2 integration: install, heat-map history, Aqara account |
| [docs/radar-ota.md](docs/radar-ota.md) | Radar firmware updates: the update entity, staging, probe, OTA and its risks |
| [docs/radar-firmware-versions.md](docs/radar-firmware-versions.md) | Aqara versions, radar builds and their release notes |
| [docs/troubleshooting.md](docs/troubleshooting.md) | Symptom, cause and fix; known limitations and open issues |
| [docs/hardware.md](docs/hardware.md) | ESP32, radar, accelerometer, light sensor, GPIO map |
| [docs/protocol.md](docs/protocol.md) | The ESP32 ↔ radar UART protocol and its SubIDs |
| [docs/firmware.md](docs/firmware.md) | How the component and the radar firmware images work |
| [docs/reverse-engineering.md](docs/reverse-engineering.md) | Ghidra setup and reverse-engineering notes |
| [docs/development.md](docs/development.md) | Building, testing and extending the component |
| [docs/radar-address-map.md](docs/radar-address-map.md) | Radar Ghidra addresses: old imports to real load addresses |
| [docs/changelog.md](docs/changelog.md) | Every change since the fork |
| [docs/README.md](docs/README.md) | Index of the docs |

Examples: [example_config.yaml](example_config.yaml),
[examples/fp2-dashboard.yaml](examples/fp2-dashboard.yaml) and
[examples/fctry_restore.yaml](examples/fctry_restore.yaml). Helper scripts
are described in [scripts/README.md](scripts/README.md).

## Requirements

- An Aqara FP2, a 3.3 V USB-serial adapter and a soldering iron, for the
  one-off serial flash; or, for the over-the-air migration, Linux with
  NetworkManager and a Wi-Fi adapter that can run a hotspot.
- ESPHome 2025.12 or newer with the ESP-IDF framework (tested with 2025.12.4
  and 2026.11.1). Changing the partition table over Wi-Fi needs 2026.11 or
  newer.
- Home Assistant 2025.3 or newer with the ESPHome integration. The Aqara FP2
  integration (with the card) installs from Settings → Marketplace, or from
  HACS before Home Assistant 2026.11.

## Credits

A massive thank you to [Hans Elias J. (hansihe)](https://github.com/hansihe)
for the original [esphome_fp2](https://github.com/hansihe/esphome_fp2)
component and the extraordinary
[protocol reverse engineering](https://github.com/hansihe/AqaraPresenceSensorFP2ReverseEngineering)
that made all of this possible. The UART protocol analysis, frame decoding and
initial SubID discovery were well outside my own skill set, and this project
simply would not exist without that foundational work.

- [niceboygithub](https://github.com/niceboygithub):
  [hardware documentation](https://github.com/niceboygithub/AqaraPresenceSensorFP2)
- [simmsb](https://github.com/simmsb): ESP-IDF 5.5+ I2C migration patch

## Licence

esphome_fp2_ng is released under the [MIT License](LICENSE). The code it
inherits from [hansihe/esphome_fp2](https://github.com/hansihe/esphome_fp2)
has no licence upstream yet
([hansihe/esphome_fp2#5](https://github.com/hansihe/esphome_fp2/issues/5)),
so those parts remain under their author's terms.

## Disclaimer

This project is not affiliated with or endorsed by Aqara, Texas Instruments or
Apple. Use it at your own risk. Flashing custom firmware voids your warranty
and can brick the device if done wrongly. Always back up the stock firmware
first.
