# esphome_fp2_ng

> **TL;DR:** Full-featured ESPHome firmware for the Aqara FP2 presence sensor — unlocks per-zone people counting, sleep monitoring, fall detection, posture tracking, and real-time target visualisation. All local, no cloud.

The Aqara FP2 is a remarkable piece of hardware — an ESP32 paired with a TI IWR6843AOP 60GHz mmWave radar capable of tracking individual people through walls, monitoring heart rate and respiration during sleep, and detecting falls. Unfortunately, Aqara locks most of this behind HomeKit and their cloud.

This project replaces the stock ESP32 firmware with ESPHome, giving you local-only access to everything the radar can do: per-zone presence and motion detection, native people counting, sleep state monitoring with heart rate and respiration, fall detection, posture tracking (standing/sitting/lying), walking distance, and real-time target position streaming.

Most features have been validated against the stock ESP32 firmware and the three per-mode TI radar firmwares (FW1 Zone / FW2 Fall / FW3 Sleep) through Ghidra reverse engineering, with 50+ SubIDs documented. A custom Lovelace card provides live radar visualisation with zone overlays and posture-aware target tracking. Sleep Monitoring (heart rate, respiration, sleep state, derived HR variability) now works end-to-end — see *Sleep Monitoring setup* below. Full-image radar OTA is still experimental; see [docs/06-changelog.md](docs/06-changelog.md) for the full history.

Forked from [hansihe/esphome_fp2](https://github.com/hansihe/esphome_fp2).

![Radar Map](images/card_radar_map.png)

| | |
|---|---|
| ![Presence & Motion](images/card_presence_motion.png) | ![Sleep & Vitals](images/card_sleep_vitals.png) |
| ![Environment](images/card_environment.png) | ![Controls](images/card_controls.png) |
| ![Diagnostics](images/card_diagnostics.png) | |

## What This Does

Replaces the stock ESP32 firmware on the Aqara FP2 with ESPHome, while keeping the TI IWR6843AOP radar firmware intact. This gives you **local-only** access to data that Aqara normally locks behind HomeKit and their cloud:

- **Per-zone people counting** from the radar's own zone assignment of each tracked person (0x0117), live
- **Global people count** — total detected persons
- **Fall detection** — binary sensor on SubID 0x0121 (fires only on ballistic upright→horizontal transitions, not calm lying down)
- **Posture tracking** — per-zone standing/sitting/lying detection
- **Walking distance** — cumulative distance sensor
- **Real-time target tracking** — individual target positions with configurable publish rate
- **Zone presence and motion** — per-zone binary sensors with presence inference
- **Sleep monitoring (heart rate, respiration, HR variability, sleep state)** — works on stock radar firmware once the driver's init burst is disabled (`emulate_stock: true`) and the user climbs into bed with motion after mode switch. HR and BR decoded from SubID 0x0159 (primary FW3 vitals channel, direct u8 bpm at bytes [3] and [6]). Heart-rate-deviation is derived ESP-side as the rolling standard deviation of the last 10 HR samples (~60 s window) — the radar itself doesn't emit a deviation field. See *Sleep Monitoring setup* below.
- **Factory-calibrated light sensor** — OPT3001 with per-unit NVS calibration
- **Accelerometer corrections** — factory calibration from NVS
- **Auto-calibration** — room boundary and interference detection buttons

### Experimental / in progress

- **Radar firmware OTA (XMODEM-1K)** — a repair tool; switching modes doesn't need it. The handshake works and blocks transfer at ~720 ms each. Earlier builds aborted at ~18-22% when the radar emitted CAN bytes; stock ignores CAN during the transfer, and the component now does too (untested on hardware). Aqara's stock OTA completes in under a minute; the speed difference is still being investigated. **Aborted transfers are not harmless:** the radar writes the stream straight over its live images (QSPI `0x2C0000` onwards), and its bootloader then falls back to a factory backup image. See *OTA Safety Notes*.

All data stays local. No Aqara cloud dependency.

## Changes from Upstream

See [docs/06-changelog.md](docs/06-changelog.md) for the original changelog.

**Bug fixes:**
- Switch fall-through in report handler (malformed packets misinterpreted)
- Null pointer crashes when global zone sensors not configured
- ESP-IDF 5.5+ compilation error (`driver/i2c.h` removed)
- Wall mounting mode broken in Lovelace card
- PI constant typo in accelerometer
- Presence detection state interpretation (0=empty, non-zero=occupied)
- Zone presence inference from motion/people count (0x0142 may not fire on boot)
- Stale sensor states cleared on presence-off cascade (sleep, people count, posture)
- Location reporting always enabled at radar level (people counting dependency)
- **All three grids (edge, interference, exit) always sent during init** — radar silently suppresses presence/motion reports if any grid is missing
- Double-init at 45 seconds — radar ACKs commands during boot but doesn't apply them
- **Init burst was disrupting FW3 DSS track allocation** — stock ESP firmware sends zero UART WRITEs on radar-ready (verified via Ghidra); our 15+ WRITE init burst had no stock analog and prevented vitals from ever emitting. Fixed by gating the burst on non-sleep modes via the `emulate_stock` flag.
- **Vitals parsed from wrong SubID** — driver expected HR/BR on 0x0117 (100×-scaled, rarely fires); correct primary channel is 0x0159 with direct u8 bpm at bytes [3] and [6]. Confirmed via decompile of `vitals_hr_br_emitter @ 0x00006c84`.

**New features:**
- `emulate_stock: true` YAML flag — skip the driver's init burst in Sleep Monitoring mode so FW3 GTrack can allocate a track
- Global people count sensor
- Per-zone live people counting (from the zone byte of each 0x0117 target record)
- Per-zone posture tracking (standing/sitting/lying)
- Fall detection via SubID 0x0121 (FW2, Fall Detection / Fall + Positioning modes)
- Sleep monitoring: state, presence, heart rate, respiration, derived heart rate deviation
- Walking distance sensor
- Radar state diagnostic sensor (Booting/Init sent/Re-init/Ready/Presence)
- OPT3001 ambient light with factory NVS calibration
- Accelerometer factory NVS corrections
- Configurable target tracking publish rate (default 500ms)
- Radar firmware OTA via XMODEM-1K (endpoint verified via handshake probe; requires the canonical 16 MB flash layout — see [FLASHING.md](FLASHING.md))
- Data-bearing RESPONSE frame routing (fixes missing zone reports)
- Improved Lovelace card: throttled updates, posture-aware targets, auto-tracking

**Reverse engineering:**
- Complete UART protocol spec with 43+ SubIDs documented
- SubID 0x0203 traced: it is the radar's sleep-stage setter, written once by stock after cloud-write failures (an earlier "zone config sync" reading was wrong)
- SubID 0x0155 PEOPLE_COUNTING blob structure (7 bytes: zone, count, dwell time)
- Fall events: FW2 emits SubID 0x0121 (an earlier note attributing falls to 0x0155 was wrong)
- Radar OTA XMODEM-1K protocol (all parameters, function addresses)
- NVS lux calibration algorithm (two-range piecewise linear)
- Handler registration table (139 entries, 32 bytes each)
- Stock firmware init sequence and radar boot timing

## Quick Start

### 1. Flash the FP2

See [FLASHING.md](FLASHING.md) for hardware disassembly, wiring, and backup instructions.

> **Important:** Back up the full flash before flashing ESPHome. The stock flash
> contains factory calibration data AND the three TI radar firmware images that
> cannot be recovered otherwise. Use [scripts/extract_radar_firmware.py](scripts/)
> to pull the radar firmware out of your backup for later use.

### 2. ESPHome Configuration

```yaml
esphome:
  name: fp2-bedroom
  on_boot:
    priority: 600
    then:
      - delay: 2s

esp32:
  board: esp32-solo1
  flash_size: 16MB                  # the FP2 has 16 MB; required for the layout below
  partitions: partitions_fp2.csv    # copy from components/aqara_fp2/ — keeps mcu_ota + fctry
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
  power_save_mode: light

api:
  encryption:
    key: !secret api_encryption_key
  actions:
    - action: get_map_config
      supports_response: only
      then:
        - api.respond:
            data: !lambda |-
              id(fp2).json_get_map_data(root);
    # Lets the card's map editor save zones and boundaries to the sensor.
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
  - source: github://JameZUK/esphome_fp2_ng@v1.2.0
    refresh: 0s
    components: [ aqara_fp2, aqara_fp2_accel ]

aqara_fp2_accel:
  id: fp2_accel
  light_sensor:
    name: "Ambient Light"

aqara_fp2:
  id: fp2
  accel: fp2_accel
  uart_id: uart_bus
  radar_reset_pin: GPIO13
  mounting_position: left_corner  # wall | left_corner | right_corner

  # Skip the driver's init WRITE burst in Sleep Monitoring mode. Required
  # for vitals to work — our init burst disrupts FW3's GTrack track
  # allocation. Zone/Fall modes still get the full init unchanged.
  emulate_stock: true

  # Global sensors
  people_count:
    name: "Total People"
  fall_detection:
    name: "Fall Detected"
  radar_temperature:
    name: "Radar Temperature"
  radar_software_version:
    name: "Radar Version"
  radar_state:
    name: "Radar State"

  # Sleep monitoring
  sleep_state:
    name: "Sleep State"
  sleep_presence:
    name: "Sleep Presence"
  heart_rate:
    name: "Heart Rate"
  respiration_rate:
    name: "Respiration Rate"
  heart_rate_deviation:
    name: "Heart Rate Deviation"
  # sleep_mount_position: 2         # Optional: sleep-specific mount (0-3)
  # sleep_zone_size: 1000           # Optional: sleep zone dimensions

  # Walking distance
  walking_distance:
    name: "Walking Distance"
  dwell_time_enable: true            # Optional: enable dwell time tracking

  # Target tracking (throttled to 2Hz by default)
  target_tracking:
    name: "Targets"
  target_tracking_interval: 500ms
  location_report_switch:
    name: "Report Targets"

  # Operating mode (all 4 modes, mutually exclusive)
  operating_mode:
    name: "Operating Mode"

  # Auto-calibration / maintenance
  calibrate_edge:
    name: "Calibrate Room Boundaries"
  calibrate_interference:
    name: "Calibrate Interference"
  clear_edge:
    name: "Clear Room Boundaries"
  clear_interference:
    name: "Clear Interference"
  delete_false_targets:
    name: "Delete False Targets"

  # Global presence/motion
  global_zone:
    presence_sensitivity: medium  # low | medium | high
    presence:
      name: "Global Presence"
    motion:
      name: "Global Motion"

  # Detection zones
  zones:
    - id: bed_zone
      grid: |-
        ..............
        ..............
        ..............
        ..XXXXXXXX....
        ..XXXXXXXX....
        ..XXXXXXXX....
        ..XXXXXXXX....
        ..XXXXXXXX....
        ..............
        ..............
        ..............
        ..............
        ..............
        ..............
      presence_sensitivity: high
      presence:
        name: "Bed Presence"
      motion:
        name: "Bed Motion"
      zone_people_count:
        name: "Bed People Count"
      posture:
        name: "Bed Posture"

binary_sensor:
  - platform: gpio
    pin:
      number: GPIO36
      inverted: true
    name: "Device Button"

light:
  - platform: status_led
    name: "Status LED"
    pin:
      number: GPIO27
      inverted: true
```

### 3. Lovelace Card (Optional)

Install it from the Marketplace (HACS before Home Assistant 2026.11):
1. Settings > Marketplace > Add from link (HACS: Frontend > Custom repositories)
2. Add `https://github.com/JameZUK/esphome_fp2_ng`, category: Dashboard
3. Install, then reload the browser

Then add the **Aqara FP2** card to a dashboard and pick the FP2 in its
editor. The card shows:
- **The live map:** people moving with short trails, zones that fill when
  occupied, excluded cells, interference spots and entrances, the sensor's
  field of view and 1 m distance rings. Tap a person for distance, posture,
  zone and speed. Tap a legend item to hide that layer.
- **Status chips** for presence, people count, motion, falls, light level and
  operating mode. Tap one to open the entity.
- **A panel that follows the mode:** a zone list in Zone Detection, or heart
  rate, breathing and sleep stage in Sleep Monitoring.
- **The map editor:** tap the pencil to paint zones, excluded cells,
  interference spots and entrances by dragging on the map. Set a zone's
  sensitivity, run auto-detect, and press **Save** to store the map on the
  sensor. No reflash is needed (see [Zone Grid](#zone-grid)). **YAML** shows
  the grid in YAML form, for copying into your config.

Saving needs the `set_map_config` API action from the config above. Without
it the editor still works for copying grids into YAML.

```yaml
type: custom:aqara-fp2-card
device: 1a2b3c...          # set by the card editor
title: Bedroom             # default: the device name
auto_tracking: true        # turn on Report Targets while the card is visible
show_trails: true
show_zone_list: true
show_zone_labels: true
show_grid: true
display_mode: full         # full | zoomed (crop to the cells that aren't excluded)
```

Older configs with `entity_prefix: sensor.fp2_bedroom` instead of `device`
still work. The card finds the device's entities and actions on its own. If it
can't, set `service_prefix` (the ESPHome node name, e.g. `fp2_bedroom`) or
point it at entities with `entities: {targets: sensor.x_targets, ...}`.

For a ready-made dashboard view that shows sleep or fall sections only in
those modes, see [examples/fp2-dashboard.yaml](examples/fp2-dashboard.yaml).

## Exposed Entities

### Global

| Config Key | Type | Description |
|------------|------|-------------|
| `people_count` | sensor | Total detected person count |
| `fall_detection` | binary_sensor | Fall detected (SubID 0x0121 from FW2; Fall Detection / Fall + Positioning modes only) |
| `fall_overtime` | binary_sensor | **Deprecated, never triggers** (stays off). No fall-overtime event exists on the wire |
| `fall_overtime_period` | config (ms) | **Deprecated, no effect** (0x0134 is rejected by the radar) |
| `fall_delay_time` | config (uint16) | Delay before confirming a fall event |
| `falldown_blind_zone` | config (grid) | 14x14 ASCII grid for fall detection exclusion zones |
| `radar_state` | text_sensor | Booting / Init sent / Re-init / Ready / Presence / Sleep / No response / Lost (radar watchdog) |
| `operating_mode` | select | Operating mode: Zone Detection / Fall Detection / Sleep Monitoring / Fall + Positioning |
| `sleep_state` | text_sensor | none / awake / light / deep (requires sleep mode ON) |
| `sleep_presence` | binary_sensor | Sleep zone occupancy (requires sleep mode ON) |
| `heart_rate` | sensor (bpm) | Heart rate (SubID 0x0159 byte[3], direct u8 bpm. Requires sleep mode ON + `emulate_stock: true`) |
| `respiration_rate` | sensor (br/min) | Respiration rate (SubID 0x0159 byte[6], direct u8. Requires sleep mode ON + `emulate_stock: true`) |
| `heart_rate_deviation` | sensor (bpm) | Derived ESP-side: population std-dev of last 10 HR readings (~60 s window). Radar does not emit a deviation field. |
| `walking_distance` | sensor (m) | Cumulative walking distance |
| `dwell_time_enable` | config (bool) | Enable dwell time tracking (default: false) |
| `sleep_mount_position` | config (0-3) | Sleep-specific mounting position (0=ceiling, 1=wall-side, 2=wall-head, 3=wall-foot) |
| `sleep_zone_size` | config (uint32) | Sleep zone dimensions (`width_cm << 16 \| length_cm`) |
| `sleep_bed_height` | config (uint16) | Bed/mattress height in cm |
| `overhead_height` | config (uint16) | Ceiling height in cm |
| `global_zone.presence` | binary_sensor | Overall presence (0=empty, non-zero=occupied) |
| `global_zone.motion` | binary_sensor | Overall motion (even=active, odd=inactive) |
| `target_tracking` | text_sensor | Base64 target data (diagnostic) |
| `target_tracking_interval` | config | Publish rate, default 500ms |
| `location_report_switch` | switch | Show/hide target data in HA |
| `calibrate_edge` | button | Trigger room boundary auto-calibration |
| `calibrate_interference` | button | Trigger interference auto-calibration |
| `clear_edge` | button | Clear/reset room boundary calibration |
| `clear_interference` | button | Clear/reset interference calibration |
| `delete_false_targets` | button | Remove phantom/false targets from radar tracking |
| `radar_temperature` | sensor | Radar chip temperature (diagnostic) |
| `radar_software_version` | text_sensor | Radar firmware build number |

### Per Zone

| Config Key | Type | Description |
|------------|------|-------------|
| `presence` | binary_sensor | Zone occupancy (inferred from motion + people count) |
| `motion` | binary_sensor | Zone motion (even=active, odd=inactive) |
| `zone_people_count` | sensor | Native per-zone people count from radar |
| `posture` | text_sensor | none / standing / sitting / lying |

### Accelerometer / Light Sensor

| Config Key | Type | Description |
|------------|------|-------------|
| `light_sensor` | sensor (lux) | OPT3001 ambient light with factory NVS calibration |

### Radar Firmware OTA (EXPERIMENTAL, repair only)

> **WARNING: overwrites the radar's live firmware in place. Only for repairing
> a radar whose own images are damaged.** See *OTA Safety Notes* below and
> [docs/04-esphome-component.md](docs/04-esphome-component.md).

| Config Key | Type | Description |
|------------|------|-------------|
| `radar_firmware_url` | config | URL of `radar_firmware.bin` (MSTR containers + `www.aqara.com` trailer) |
| `radar_fw_stage` | button | Erase `mcu_ota`, download the file there and verify its CRC32 (background task) |
| `radar_ota` | button | Verify the staged image, then send it to the radar via XMODEM-1K |
| `radar_ota_probe` | button | Check the radar's XMODEM handshake without sending image data |

## Zone Grid

Zones are defined as 14x14 ASCII grids. Each cell is 0.5 m x 0.5 m, so the grid covers 7 m x 7 m. Row 0 is nearest the sensor.

- `.` or space = inactive
- `X` or `x` = active detection cell

The grid is placed on the radar's field of view according to `mounting_position`:
- **Corner mounts:** the 14 columns are exactly the area the radar covers.
- **Wall mount:** the grid is centred (±3.5 m).

**Drawing zones in the card instead.** With the `set_map_config` action, the
card's map editor saves grids and zone sensitivities to the sensor, and the
radar uses them at once. Those saved grids replace the YAML ones, which
become the defaults:
- The auto-detect buttons and the Clear buttons save their result the same way.
- **Reset to YAML** in the editor forgets every saved grid.
- Changing a grid (or a zone's sensitivity) in the YAML discards the saved
  copy of that grid at the next boot, so the newer edit always wins.
- Zone names and entities still come from the YAML. Give a zone a `name:`
  (e.g. `name: Bed`) to label it on the map; otherwise the card uses the
  presence entity's name without " Presence".

> **Changed 2026-11-28:** grids used to be placed as if every mount were a right corner. If you drew zones for a `left_corner` (the default) or `wall` mount under the old mapping, check them against the Lovelace card. On a left-corner mount the old grid sat two columns off, and its right-hand two columns could never trigger.

```yaml
grid: |-
  ..............
  ..XXXX........
  ..XXXX........
  ..XXXX........
  ..............
  ..............
  ..............
  ..............
  ..............
  ..............
  ..............
  ..............
  ..............
  ..............
```

## Radar Init Behaviour

The radar requires **all three grids** to be sent during init for presence/motion reports (SubID 0x0103/0x0104) to work:

1. **Edge grid** (0x0107) — cells the radar treats as room edge and ignores
2. **Entry/exit grid** (0x0109) — Entry/exit zones
3. **Interference grid** (0x0110) — Interference sources

The component sends empty defaults for any grid not configured in YAML: no edge cells, no interference, no entry/exit zones. **Don't fill `edge_grid` with `X`.** Set cells are excluded, so an all-`X` edge grid stops the radar tracking anyone. Mark only areas you want ignored, such as space beyond a wall.

**Boot timing:** The radar ACKs commands sent during its ~38-second boot sequence but does not apply them. The component handles this with a double-init: commands are sent on first heartbeat, then re-sent at 45 seconds after boot.

**Presence delay after OTA:** After an OTA flash, the radar may take 2-5 minutes before it begins producing presence/motion reports. The `radar_state` sensor tracks progress: Booting → Init sent → Re-init → Ready → Presence. Target tracking (0x0117) starts immediately, but presence reports are delayed. This is normal radar behaviour — a full power cycle may produce faster results.

## Operating Modes

![Aqara App Modes](images/aqara_app_modes.jpeg)

The stock Aqara app presents four operating modes. Each mode uses a **different radar firmware image** stored in the ESP32's `mcu_ota` partition (4MB). The stock app flashes the appropriate firmware to the radar when switching modes via the "Install Now" button.

### Radar Firmware Images

The `mcu_ota` partition holds the radar firmware as a sequence of TI `MSTR`
multicore containers, plus a trailer. In each `MSTR` header, word 1 is the
number of files and word 2 is the device ID (0x37). Each container ends in its
own CRC32:

| Firmware | Offset in `mcu_ota` | Containers | Source Path |
|----------|--------|-----------|-------------|
| **FW1** | 0x000000 | SBL (1 file) at 0x0; app (MSS + BSS + DSS) at 0x12000 | `../mss/` `../dss/Peoplecount.c` |
| **FW2** | 0x0C0000 | SBL (1 file) at 0xC0000; app (MSS + BSS + DSS) at 0xD2000 | `E:/workspace/update12/3d_people_counting_*/` |
| **FW3** | 0x1A0000 | App (MSS + BSS + DSS) only | `C:/ti/mmwave_industrial_toolbox_4_11_0/Vital_Signs/` |
| Trailer | 0x250000 | `www.aqara.com` + CRC32 of everything before it | — |

**Notes:**
- MSS is the Cortex-R4F application, BSS is TI's RF/radar-subsystem firmware,
  and DSS is the C674x DSP code.
- FW1's SBL contains `SBL_WORK_MODE_OFFSET` and `SBL_SLEEP_ENABLE_OFFSET` for
  multi-firmware switching; FW2's SBL doesn't. FW3 has no SBL.
- The identical 247 KB block in all three apps is the **BSS RF firmware**
  (0x3C678 bytes, 12 sections), not a shared TI-RTOS runtime.

### Capabilities by Firmware (Confirmed via String Analysis)

| Capability | FW1 | FW2 | FW3 |
|---|---|---|---|
| Aqara UART protocol (`communication.c`) | Yes | Yes | Yes |
| Presence detection | Yes | Yes | Yes |
| Zone / edge / interference configuration | Yes | Yes | Yes |
| Bed height / overhead height config | Yes | Yes | Yes |
| Basic people counting (`Peoplecount.c`) | Yes | --- | --- |
| Fall area reporting (`Fall area: %d`) | Yes | --- | --- |
| Background learning | Yes | --- | --- |
| Fall detection with shallow classifier | --- | Yes | --- |
| DSP-based fall scoring (`score: %f`) | --- | Yes | --- |
| Height estimation (`median_height`) | --- | Yes | --- |
| Fall recognition timing (`fallRecognize`) | --- | Yes | --- |
| 3D people counting | --- | Yes | Yes |
| Vital signs chain (`Running Vital Signs Chain`) | --- | --- | Yes |
| Heart rate / breath rate measurement | --- | --- | Yes |
| Sleep stage tracking (`sleep tid:%d`) | --- | --- | Yes |
| Capon3D beamforming + HWA acceleration | --- | --- | Yes |

**Note on FW2's "deep learning":** The string `"Deep learning layer L3 data"` is present and there is evidence of a small custom neural network (~9 layers, `mylayer[].output_data`, `wide`, `high`, `outchannels`). However, no standard ML framework (TensorFlow Lite, etc.) is used. This appears to be a shallow custom classifier for fall/posture recognition, not modern deep learning. The ~27KB of weight-like float data exists in the gap region beyond the MSTR boundary.

### Mode to Firmware Mapping

| App Mode | Firmware | Mounting | Persons | Description |
|----------|----------|----------|---------|-------------|
| **Zone Detection** | FW1 | Wall | Multi | Presence, motion, zones, basic people counting |
| **Fall Detection** | FW2 | Ceiling | Single | Fall detection with DSP scoring and height estimation |
| **Sleep Monitoring** | FW3 | Bedside | Single | Vital signs: heart rate, respiration, sleep state |
| **Fall + Positioning** | FW2 | Ceiling | Single | Same FW2 image as Fall Detection, but the driver also writes `LOCATION_REPORT_ENABLE=1` so the radar streams 0x0117 target positions. Fall Detection alone writes `LOCATION_REPORT_ENABLE=0` to suppress that stream. Written before WORK_MODE so the flash-save captures the correct value atomically. |

**Note:** The mapping is confirmed in the radar's SBL (main at `0x850`, at its
real load address). It boots QSPI `0x2D2000` (FW1) by default, `0x392000` (FW2)
for work mode 8, and `0x460000` (FW3) for work mode 9.

### How Mode Switching Works

All three firmware images are **resident in the radar's own QSPI flash**. The
`operating_mode` select writes WORK_MODE (0x0116 = 3, 8 or 9); the radar saves it
in its boot-parameter table and restarts, and its SBL boots the matching image.
No radar OTA is needed to switch modes. All three images speak the same Aqara
UART protocol, so the component's SubID handlers work with any of them.

### Radar Firmware OTA (repair tool)

Radar OTA rewrites the radar's firmware from the ESP32's `mcu_ota` partition
over XMODEM-1K, triggered by SubID 0x0127. You only need it if the radar's own
images are damaged. It requires the 16 MB partition layout (see
[FLASHING.md](FLASHING.md)).

If you flashed as FLASHING.md describes, `mcu_ota` still holds the stock radar
firmware and nothing needs staging. To stage it over Wi-Fi instead (e.g. after
an older guide erased it), add:
```yaml
aqara_fp2:
  radar_firmware_url: https://raw.githubusercontent.com/JameZUK/esphome_fp2_ng/main/backup/radar_firmware.bin
  radar_fw_stage:
    name: "Stage Radar Firmware"
  radar_ota:
    name: "Trigger Radar OTA"
  radar_ota_probe:
    name: "Radar OTA Probe"
```

Flow:
1. **Radar OTA Probe** sends SubID 0x0127, waits for the XMODEM 'C'
   handshake, aborts with CAN and resets the radar. It sends no image data.
   Entering update mode may rewrite the radar's boot-parameter record, so treat
   it as low-risk rather than zero-risk.
2. **Stage Radar Firmware** (only if needed) runs as a background task:
   - it erases the whole `mcu_ota` partition;
   - it downloads `radar_firmware.bin` (2.4 MB), taking about 15–60 s;
   - it verifies the image. A download that fails or doesn't verify is wiped.
3. **Trigger Radar OTA** re-verifies the staged image, then streams it to the
   radar. Takes about 3 minutes.

Before anything is sent, both staging and OTA check the image: it must start
with `MSTR` and end with the `www.aqara.com` trailer, and the trailer CRC32
must match. While staging, probe or OTA is running, the component refuses:
- the other radar-update buttons;
- **Reset Radar**;
- operating-mode changes;
- telnet radar commands.

Don't start an ESPHome OTA at the same time.

### What gets sent during radar OTA

The shipped `backup/radar_firmware.bin` is a byte-identical copy of the stock
Aqara `mcu_ota` content (layout in the table above), with no stripping or
transformation. Total 2,424,849 bytes (2,369 XMODEM blocks),
SHA256 `964d1fc24a78b1dcb1b8c18e3b4167ef475bb4b7cb87c68485909407ba31d2c2`.

As in stock, the **whole 2.4 MB file is streamed**. The radar writes it raw
into its QSPI flash starting at `0x2C0000`, so each image lands at
`0x2C0000` + its offset in the file:

| Image | QSPI address |
|-------|--------------|
| FW1 app | `0x2D2000` |
| FW2 app | `0x392000` |
| FW3 app | `0x460000` |
| `www.aqara.com` marker | `0x510000` |

### OTA Safety Notes

Radar OTA **overwrites the radar's live firmware images in place**. There is no
separate staging area on the radar.

- **Interrupted transfer:** power loss or an abort mid-transfer leaves the live
  images partly overwritten.
- **Bootloader fallback:** if an image fails to load, the SBL falls back to a
  factory backup image at `0x40000` (or `0x100000` for mode 8). So the radar
  normally comes back, but on the factory image rather than the one it had.
- **SBL is safe:** the SBL itself at QSPI `0x0` and the backups lie outside the
  OTA write range (`0x2C0000`–`0x510011`).
- **"Verification" is only a marker check:** the SBL compares 13 bytes at
  `0x510000` against `www.aqara.com`. It checks neither the CRC32 nor any
  signature, so the ESP-side CRC check above is the only integrity check.
- **SBL has no XMODEM receiver:** the receiver is believed to be the running
  radar app.
- **After a successful transfer**, the component lets the radar restart by
  itself and only pulses reset if no heartbeat arrives within 60 s, so it can't
  cut off the radar's final flash write.

**Recommended test sequence:** run the probe first. Run a real OTA only on a
radar that actually needs repair, with stable power. See
[07-firmware-analysis.md](docs/07-firmware-analysis.md) for the SBL analysis.

### AI Learning

The stock app's "AI Learning" feature triggers both edge and interference auto-calibration simultaneously while the room is empty. Use the `calibrate_edge` and `calibrate_interference` buttons together to replicate this — ensure the room is clear first.

## Sleep Monitoring setup

The full sequence to get HR / BR / HR-variability flowing:

1. **In YAML, set `emulate_stock: true`** inside the `aqara_fp2:` block. Without this, the driver sends a 15+ WRITE init burst after every radar boot, and the burst disrupts FW3's DSS GTrack track allocation. Zone/Fall modes still receive the full init — the flag only changes behaviour in Sleep Monitoring.
2. Flash the firmware (OTA is fine).
3. In HA, set **Operating Mode → Zone Detection**. Wait ~15 s for the radar to flash-save and restart in FW1.
4. Set **Operating Mode → Sleep Monitoring**. Wait ~15 s for the flash-save + FW3 boot. `radar_state` will transition Booting → Ready → Sleep.
5. **Walk over to the bed and climb in with deliberate motion.** GTrack requires centroid radial velocity > 0.1 m/s to allocate a track. A person who just lies still from a distance will not be tracked. Once allocated, `stateParam sleep2free=9000` keeps the track alive for ~10.5 min of stillness, so you can sleep normally after initial entry.
6. Within ~6-12 s of track allocation, the `heart_rate` and `respiration_rate` sensors start publishing; `heart_rate_deviation` becomes available after 2+ HR samples (~12 s).

Vitals arrive on SubID `0x0159` (the primary FW3 vitals channel, ungated once a track exists — decoded from `vitals_hr_br_emitter @ 0x00006c84` in `fp2_radar_vitalsigns.bin`). The driver's old `0x0117` 100×-scaled path is retained as diagnostic-only logging because stock FW3 rarely fires it (it additionally gates on a frame counter + target_count + location_report_enable).

If HR/BR stay unknown after the above:
- Check `radar_state` is `Ready` or `Sleep`
- Confirm `operating_mode` reads `Sleep Monitoring`
- Check ESPHome logs for `Vitals 0x0159: ...` lines — if they appear, the sensor publish is fine and the remaining issue is whether HA is receiving them (API connected? friendly name correct?)
- If there are no `Vitals 0x0159` lines for 60+ s, GTrack has probably not allocated a track — get out of bed, walk away, wait 15 s, re-enter with motion

## Known Limitations

- **Sleep monitoring requires workflow discipline** — see the setup section above. The radar firmware is unchanged, but GTrack's velocity-allocation gate means a person who drops into bed from a resting state outside the FOV won't get tracked. Walk in with motion.

- **Advanced fall detection requires radar firmware swap** — Fall Detection mode selects FW2 at boot via `WORK_MODE=8` (SubID 0x0116). FW2 has a DSP-based fall detection algorithm with scoring and height estimation, distinct from FW1. The radar emits fall events on **SubID 0x0121** (U8, 0=clear, non-zero=fall) — this is the only fall channel on the wire.

- **Fall detection — mixed protocol surface** — A 2026-04-23 Ghidra audit cross-checked stock ESP FW1 and the radar MSS firmware. Three of the five fall-related protocol points work, two don't:
  - `FALL_SENSITIVITY` (0x0123, U8, clamped 0..3 by stock) — **works**. Stock writes 1 during normal setup; driver default is 1.
  - `FALL_DELAY_TIME` (0x0179, U16) — **works** at the radar side. FW1 MSS has a real handler at `0x00026200` that decodes u16 and stores it, even though stock ESP never emits this SubID through its cloud-attr path.
  - `FALLDOWN_BLIND_ZONE` (0x0180, 40-byte BLOB2) — **works** at the radar side. FW1 MSS handler at `0x0001da24` memcmp's/memcpy's into its config.
  - `FALL_OVERTIME_PERIOD` (0x0134, U32) — **dead**. FW1 MSS dispatcher routes it to the unknown-SubID error path. YAML option retained for backwards-compat but no WRITE is sent; a warning is logged at setup if configured.
  - `fall_overtime` binary sensor wired to SubIDs 0x0135/0x0136 — **dead**. Neither SubID carries a fall-overtime event in stock firmware; the sensor is published as off and never changes.

- **Sleep state** — Only values 0 (awake), 1 (light sleep), 2 (deep sleep) exist in the vital signs firmware. No REM detection.

- **Heart rate deviation** — Derived ESP-side as population std-dev over the last 10 HR samples (~60 s). The radar does not emit a deviation field on any SubID — the `heartDev`/`breathDev` slots in the 0x0117 payload are always zero. The derived value is a reasonable HRV proxy at 6 s sample rate, not clinical-grade HRV.

- **Sleep-sensor clear delay (empty room)** — When you get out of bed in Sleep mode, FW3 stops emitting any presence signal at all — no `0x0159` vitals, no `0x0167` sleep_presence, no `0x0104` global_presence. The driver infers "room empty" from radar silence via a 60-second quiet-timeout: after that long with zero occupancy signals, `global_presence`, `sleep_presence`, `sleep_state`, `heart_rate`, `respiration_rate`, and `heart_rate_deviation` all clear in one shot (look for `Sleep-mode quiet timeout` in the logs). Consequence: automations that consume these sensors see a ~60 s lag after you leave the bed.

- **Radar temperature is boot-time-only in Sleep mode** — FW3 does not emit unsolicited `0x0128` temperature reports. The driver's init-time READ returns one value that populates `radar_temperature`, after which it stays fixed until the next radar reset or mode cycle. Zone/Fall modes (FW1/FW2) do push periodic temperature reports.

- **Presence delay after OTA** — The radar may take 2-5 minutes after an OTA flash before it starts producing presence reports. Target tracking works immediately. Use the `radar_state` sensor to monitor boot progress.

- **Extracted binary naming** — the radar `.bin` names used during RE don't match their contents. Each of `fp2_radar_mss.bin` (FW1), `fp2_radar_dsp.bin` (FW2) and `fp2_radar_vitalsigns.bin` (FW3) is a whole application container (MSS + BSS RF firmware + DSS), not a single core's image. See [docs/07-firmware-analysis.md](docs/07-firmware-analysis.md).

## Factory Calibration

The component reads per-unit calibration data from the factory NVS partition (`fctry`, 24 KB at `0x833000`, namespace `fac`):

- **Lux calibration**: two-range piecewise linear correction for the OPT3001
- **Accelerometer corrections**: per-axis offset compensation

This data is written during Aqara manufacturing and is unique to each unit. Two things are needed for it to load:

1. **Your partition table must include `fctry`.** The bundled `partitions_fp2.csv` does.
2. **The partition must not have been erased.** Follow [FLASHING.md](FLASHING.md), which erases only up to `0x433000`. `esptool erase_flash` destroys it.

The same partition holds the unit's HomeKit identity (setup code, MFi token) and serial number, so keep your full flash backup even after switching to ESPHome. If `fctry` is missing from your partition table or was erased, [Restoring factory data](FLASHING.md#restoring-factory-data-fctry) shows how to put it back from your backup, over serial or over Wi-Fi. To check, look at the config dump in the device logs: `Lux Calibration: factory NVS` means it loaded, and `stock built-in defaults` means it didn't.

## Documentation

Comprehensive technical documentation is in the [`docs/`](docs/) directory:

| Document | Contents |
|----------|----------|
| [01-hardware.md](docs/01-hardware.md) | Hardware reference — ESP32, radar, accelerometer, light sensor, GPIO map |
| [02-uart-protocol.md](docs/02-uart-protocol.md) | Complete UART protocol spec — frames, opcodes, ACKs, SubIDs, grid geometry |
| [03-firmware.md](docs/03-firmware.md) | Firmware architecture — stock vs ESPHome, flash layout, data flow |
| [04-esphome-component.md](docs/04-esphome-component.md) | ESPHome component reference — all entities, config, radar OTA, examples |
| [05-development.md](docs/05-development.md) | Development guide — building, adding attributes, known limitations |
| [06-changelog.md](docs/06-changelog.md) | All changes from upstream |
| [07-firmware-analysis.md](docs/07-firmware-analysis.md) | Ghidra RE workflow — OTA protocol, NVS calibration, handler tables |
| [08-radar-address-map.md](docs/08-radar-address-map.md) | Translates radar Ghidra addresses cited in the docs (old base-0 imports) to real load addresses |

## Requirements

- ESPHome 2024.6+ (ESP-IDF framework)
- Home Assistant 2024.x+ (for card)
- HACS (recommended for card installation)

## Hardware

The FP2 contains:
- **ESP32-SOLO1** (single-core) — runs this firmware
- **TI IWR6843AOP** — 60GHz mmWave radar (firmware untouched by default)
- **MiraMEMS da218B** — accelerometer for orientation (I2C 0x27)
- **TI OPT3001** — ambient light sensor (I2C 0x44), factory-calibrated via NVS

Flashing requires soldering to UART test points. See [FLASHING.md](FLASHING.md).

## Credits

A massive thank you to [Hans Elias J. (hansihe)](https://github.com/hansihe) for the original [esphome_fp2](https://github.com/hansihe/esphome_fp2) component and the extraordinary [protocol reverse engineering](https://github.com/hansihe/AqaraPresenceSensorFP2ReverseEngineering) that made all of this possible. The UART protocol analysis, frame decoding, and initial SubID discovery were well outside my own skill set, and this project simply would not exist without that foundational work.

- [niceboygithub](https://github.com/niceboygithub) — [hardware documentation](https://github.com/niceboygithub/AqaraPresenceSensorFP2)
- [simmsb](https://github.com/simmsb) — ESP-IDF 5.5+ I2C migration patch

## Disclaimer

This project is not affiliated with or endorsed by Aqara, Texas Instruments, or Apple. Use at your own risk. Flashing custom firmware will void your warranty and may brick the device if done incorrectly. Always back up the stock firmware first.
