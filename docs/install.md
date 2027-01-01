# Install

This page takes an Aqara FP2 from the stock firmware to ESPHome, then adds the
Lovelace card. You open the case and flash over serial once; later updates go
over Wi-Fi. It also covers recovering a bricked unit and going back to stock.

You need a 3.3 V USB-serial adapter (CP2102, FT232 or similar), a soldering
iron, thin wire, `esptool` (`pip install esptool`) and ESPHome 2025.12 or newer.

To avoid opening the case, a stock unit can be migrated over the air
instead, with just a spare ESP32 board or a Linux machine
([ota-migration.md](ota-migration.md)). This page still covers recovery and
going back to stock, which need serial.

> **Read this first.**
> - Back up the stock flash before you write anything (step 1).
> - Never run `esptool erase_flash` (step 6 explains why).
> - Keep the device powered while flash is being written.

## 1. Back up the stock flash

Read the whole 16 MB flash **twice** and compare the copies: a marginal serial
connection can corrupt a read silently. Name the file after the serial number
on the QR code (calibration is per-unit) and keep it while you own the unit.
It is the only source of the unit's factory data and radar firmware.

```bash
esptool --chip esp32 --port /dev/ttyUSB0 read_flash 0x0 0x1000000 aqara_fp2_<serial>.bin
esptool --chip esp32 --port /dev/ttyUSB0 read_flash 0x0 0x1000000 aqara_fp2_<serial>_check.bin
sha256sum aqara_fp2_<serial>.bin aqara_fp2_<serial>_check.bin   # must match
```

> **The backup is private.** It contains your Wi-Fi password, cloud tokens and
> HomeKit keys. Run `scripts/sanitize_flash_backup.py` on a copy before you
> share it with anyone.

**Radar firmware.** `scripts/extract_radar_firmware.py` pulls
`radar_firmware.bin` (about 2.4 MB) out of the backup and checks it. You only
need it if `mcu_ota` is ever erased; see [radar-ota.md](radar-ota.md).

## 2. Open the case

Remove the 4 rubber plugs on the back and undo the 4 screws. Pull the front
and back firmly apart; the back panel unplugs from the USB daughterboard.

![The four screws under the rubber plugs on the back](../images/back_screws.jpg)

## 3. Connect to the test points

Solder wires to GND, TX, RX, RST (EN, reset) and GPIO0 (boot mode). Powering
the board from USB through the daughterboard is easier than soldering a 3V3
wire. Prop the board up with a toothpick if you'd rather not take it out of
the case. If you do take it out, unplug the antenna first.

![The test points: GND, 5V, GPIO0, RST, TX and RX](../images/flashing_connections.jpg)

![Wires soldered to the test points](../images/wires_connected.jpg)
![Wires and the USB daughterboard connected](../images/wires_and_usb_connected.jpg)

## 4. Add the partition table

Copy the bundled table into your ESPHome config directory (step 5 uses it):

```bash
cp components/aqara_fp2/partitions_fp2.csv /config/esphome/
```

| Partition | Offset | Size | Notes |
|-----------|--------|------|-------|
| otadata | `0x009000` | 8 KB | |
| phy_init | `0x00B000` | 4 KB | |
| app0, app1 | `0x010000`, `0x1D0000` | 1792 KB each | ESPHome app slots |
| nvs | `0x390000` | 436 KB | ESPHome settings, saved map edits |
| **mcu_ota** | **`0x433000`** | **4 MB** | Stock radar firmware copy, used only by the [repair tool](radar-ota.md) |
| **fctry** | **`0x833000`** | **24 KB** | Factory data: calibration, HomeKit identity, serial (see [factory-data.md](factory-data.md)) |

`mcu_ota` and `fctry` sit at the stock offsets, so their contents carry over.
Step 6 writes this table and OTA updates never change it. To change it without
serial (ESPHome 2026.11+), see
[factory-data.md](factory-data.md#step-1-add-fctry-to-the-partition-table).

## 5. Write a first config

This config works as it is: presence, motion, people count, the live map and
the mode select. Add zones, sleep and fall entities from
[configuration.md](configuration.md), or start from [example_config.yaml](../example_config.yaml).

```yaml
esphome:
  name: fp2-bedroom
esp32:
  board: esp32-solo1
  flash_size: 16MB                  # the FP2 has 16 MB
  partitions: partitions_fp2.csv    # from step 4
  framework:
    type: esp-idf
    sdkconfig_options:
      CONFIG_FREERTOS_UNICORE: "y"
      CONFIG_ESP_SYSTEM_SINGLE_CORE_MODE: "y"
    advanced:
      ignore_efuse_mac_crc: true
      ignore_efuse_custom_mac: true

wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password
  power_save_mode: none             # answer in a few ms
api:
  encryption:
    key: !secret api_encryption_key
  batch_delay: 0ms                  # send each state at once
  reboot_timeout: 0s                # don't restart while Home Assistant is away
  actions:                          # the card needs both
    - action: get_map_config
      supports_response: only
      then:
        - api.respond:
            data: !lambda |-
              id(fp2).json_get_map_data(root);
    - action: set_map_config
      supports_response: only
      variables:
        config: string
      then:
        - api.respond:
            data: !lambda |-
              id(fp2).json_set_map_data(config, root);
ota:
  - platform: esphome
    password: !secret ota_password
logger:

uart:
  id: uart_bus
  tx_pin: GPIO19
  rx_pin: GPIO18
  baud_rate: 890000
  rx_buffer_size: 2048
external_components:
  - source: github://JameZUK/esphome_fp2_ng@main
    components: [ aqara_fp2, aqara_fp2_accel ]

aqara_fp2_accel:
  id: fp2_accel
  light_sensor: { name: "Ambient Light" }
aqara_fp2:
  id: fp2
  accel: fp2_accel
  uart_id: uart_bus
  radar_reset_pin: GPIO13
  mounting_position: left_corner    # wall | left_corner | right_corner
  operating_mode: { name: "Operating Mode" }
  radar_state: { name: "Radar State" }
  people_count: { name: "Total People" }
  target_tracking: { name: "Targets" }
  location_report_switch: { name: "Report Targets" }
  occupancy_heatmap: { name: "Occupancy Heatmap" }   # the heat map, and step 8's entry
  global_zone:
    presence: { name: "Global Presence" }
    motion: { name: "Global Motion" }
```

Keep the entity names as shown: the card finds the entities by them. `@main`
follows the latest code; older tags such as `v1.2.0` lack `set_map_config`.

## 6. Compile and flash

1. Build `firmware.factory.bin` (Device Builder: **Install → Manual
   download**; CLI: `esphome compile fp2.yaml`). ESPHome prints its path:
   `.esphome/build/<name>/build/` on 2026.x, `.esphome/build/<name>/.pioenvs/<name>/`
   on older PlatformIO builds. Copy it to the `esptool` machine.
2. Put the ESP32 in download mode. An adapter wired RTS→EN and DTR→GPIO0 does
   this by itself. Otherwise hold GPIO0 to GND and tap RST.
3. Erase everything **below** `mcu_ota`, then write the image (bootloader,
   partition table, otadata and app in one file). `--flash_mode dio` is
   correct for the FP2 module.

```bash
esptool --chip esp32 --port /dev/ttyUSB0 --baud 460800 erase_region 0x0 0x433000
esptool --chip esp32 --port /dev/ttyUSB0 --baud 460800 \
    write_flash --flash_mode dio --flash_size 16MB 0x0 firmware.factory.bin
```

> **Do not use `erase_flash`.** It wipes the whole chip, including `fctry`
> (factory calibration and HomeKit identity) and `mcu_ota` (the radar
> firmware copy). The only way back is to write them from your own backup.
> `erase_region 0x0 0x433000` clears the stock bootloader, partition table,
> Wi-Fi settings and both app slots, and leaves `mcu_ota` and `fctry` alone.

## 7. Reassemble and first boot

1. Remove the test-point wires and reconnect the USB daughterboard.
2. Clip the board back into the case. **Reattach the antenna before the back
   panel goes on.**
3. Screw the case shut and power it up. Home Assistant discovers the sensor:
   add it through the ESPHome integration with your API key.

- **Radar State** goes Booting → Init sent → Ready within a few seconds.
  Presence reports can take 2–5 minutes after a flash.
- Open the device logs and check the config dump for
  `Lux Calibration: factory NVS`. If it says `stock built-in defaults`, see
  [factory-data.md](factory-data.md).

## 8. Install the Home Assistant integration and card

1. In Home Assistant, go to **Settings → Marketplace → Add from link**. Before
   Home Assistant 2026.11, use HACS: **Custom repositories**.
2. Add `https://github.com/JameZUK/esphome_fp2_ng` with the category
   **Integration**, install **Aqara FP2**, and restart Home Assistant. It
   includes the Lovelace card.
3. Under **Settings → Devices & services → Add integration → Aqara FP2**, add
   **Heat-map history for an FP2** (it needs the sensor's `occupancy_heatmap`
   entity, as in the config above). The integration does nothing, card
   included, until it has an entry ([home-assistant.md](home-assistant.md)).
4. Add the **Aqara FP2** card to a dashboard and pick the FP2 in its editor.
   The card and its map editor are described in [dashboard.md](dashboard.md).
5. Decide if Home Assistant should record where people are. It does unless you
   turn it off; the card works either way
   ([dashboard.md](dashboard.md#what-it-stores-in-home-assistant)).

## Recovery from a bricked device

If the sensor stops booting (a failed flash, a corrupt partition table, or
power lost while the partition table was being rewritten), open the case,
connect to the test points (steps 2–3) and flash the factory image again:

```bash
esptool --chip esp32 --port /dev/ttyUSB0 --baud 460800 erase_region 0x0 0x433000
esptool --chip esp32 --port /dev/ttyUSB0 --baud 460800 \
    write_flash --flash_mode dio --flash_size 16MB 0x0 firmware.factory.bin
```

As in step 6, never use `erase_flash`. If `fctry` was erased or is missing
from the partition table, see [factory-data.md](factory-data.md). If `mcu_ota`
was erased, see [radar-ota.md](radar-ota.md).

## Going back to stock

Write your full backup back over serial (a unit migrated over the air, which
kept Aqara's partition table, can also go back over Wi-Fi:
[ota-migration.md](ota-migration.md#over-wi-fi)):

```bash
esptool --chip esp32 --port /dev/ttyUSB0 --baud 460800 \
    write_flash --flash_mode dio --flash_size 16MB 0x0 aqara_fp2_<serial>.bin
```

This restores everything on the ESP32, including `fctry` and HomeKit pairing.
It doesn't touch the radar's flash: the radar keeps the mode and zones ESPHome
last gave it, and the stock firmware sends its own settings when it starts.
