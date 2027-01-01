# Configuration

This page is the YAML reference for the `aqara_fp2` and `aqara_fp2_accel`
ESPHome components: every option and entity, zones and grids, the operating
modes, Sleep Monitoring setup, and how presence and people counts behave. To
flash the sensor first, see [install.md](install.md); for the Lovelace card,
see [dashboard.md](dashboard.md).

## Minimal config

[install.md, step 5](install.md#5-write-a-first-config) has a complete first
config with Wi-Fi, OTA and the card's API actions; [example_config.yaml](../example_config.yaml)
has more features. The smallest working component setup is:

```yaml
uart:
  id: uart_bus
  tx_pin: GPIO19
  rx_pin: GPIO18
  baud_rate: 890000
  rx_buffer_size: 2048          # the radar streams 10–20 frames a second

external_components:
  - source: github://JameZUK/esphome_fp2_ng@main
    components: [ aqara_fp2, aqara_fp2_accel ]

aqara_fp2_accel:
  id: fp2_accel

aqara_fp2:
  id: fp2
  accel: fp2_accel
  uart_id: uart_bus
  radar_reset_pin: GPIO13
  global_zone:
    presence:
      name: "Global Presence"
```

`aqara_fp2` needs the `api:` component. The status LED (GPIO27) and button
(GPIO36) are plain ESPHome entities ([hardware.md](hardware.md)).

### Required `esp32:` settings

The full block is in [install.md](install.md#5-write-a-first-config).

| Setting | Value | Why |
|---------|-------|-----|
| `board` | `esp32-solo1` | The FP2's ESP32 has one core |
| `framework.type` | `esp-idf` | |
| `framework.sdkconfig_options` | `CONFIG_FREERTOS_UNICORE: "y"`, `CONFIG_ESP_SYSTEM_SINGLE_CORE_MODE: "y"` | Single core |
| `framework.advanced` | `ignore_efuse_mac_crc: true`, `ignore_efuse_custom_mac: true` | Required on the FP2 |
| `flash_size` | `16MB` | The FP2 has 16 MB |
| `partitions` | `partitions_fp2.csv`, copied from `components/aqara_fp2/` | Keeps `mcu_ota` (radar firmware) and `fctry` ([factory-data.md](factory-data.md)). Without it you get a 4 MB layout with neither |

## Component options

| Option | Type | Default | What it does |
|--------|------|---------|--------------|
| `accel` | ID | required | The `aqara_fp2_accel` component |
| `uart_id` | ID | — | The radar UART (890000 baud) |
| `radar_reset_pin` | pin | none | GPIO13. Needed by the watchdog, **Reset Radar** and radar OTA recovery |
| `presence_when_lost` | `unknown`, `off`, `keep` | `unknown` | What presence says while the radar is `Lost`. See [When the radar is lost](#when-the-radar-is-lost) |
| `mounting_position` | `wall`, `left_corner`, `right_corner` | `left_corner` | Tells the radar how it is mounted (0x0170) and places the grids. See [Mounting](#mounting) |
| `left_right_reverse` | bool | `false` | Mirror the map left to right (0x0122 = 1) |
| `global_zone` | block | — | `presence_sensitivity` (`low`, `medium`, `high`; default `medium`; 0x0111) and the `presence` and `motion` entities |
| `zones` | list, max 30 | — | Detection zones. See [Zones and grids](#zones-and-grids) |
| `zone_slots` | 0–30 | 4 | Spare zones for the card's **Add zone**: zones added, named and deleted from the card with no YAML. See [Zones added from the card](#zones-added-from-the-card) |
| `fine_zones` | list, max 32 | — | Zones of any shape, for places that 50 cm cells can't tell apart. See [Fine zones](#fine-zones) |
| `edge_grid` | grid | empty | Cells the radar ignores |
| `interference_grid` | grid | empty | Spots with moving objects |
| `exit_grid` | grid | empty | Entrances. Empty lets the radar learn them. A grid it has learned stays in force until you draw one |
| `ghost_timeout` | time, 10 s–24 h | — (off) | Experimental. Deletes the track of somebody who has walked out by a drawn entrance, once the radar has seen nothing of them for this long. See [People who have left](#people-who-have-left) |
| `still_timeout` | time, 1 min–24 h | — (off) | Experimental. Deletes any track the radar has seen nothing of for this long. For zones of type `bed`. See [People who have left](#people-who-have-left) |
| `interference_timeout` | time, 1 min–24 h | — (off) | Experimental. Deletes a track that only what moves in the interference cells, such as a fan, has kept for this long. See [People who have left](#people-who-have-left) |
| `target_tracking_interval` | time | `500ms` | Minimum time between `target_tracking` publishes |
| `heatmap_interval` | time | `60s` | How often `occupancy_heatmap` publishes a summary (10 s–10 min) |
| `emulate_stock` | bool | `false` | Skip the init write burst in Sleep Monitoring. See [Sleep Monitoring setup](#sleep-monitoring-setup) |
| `fall_detection_sensitivity` | int 0–3 | `1` | Fall sensitivity (0x0123) |
| `fall_delay_time` | uint16 | not sent | Delay before the radar confirms a fall (0x0179). Unit not known; the fall firmware replaces values above 600 with 20 |
| `falldown_blind_zone` | grid | not sent | Cells where falls are ignored (0x0180) |
| `sleep_mount_position` | int 0–3 | not sent | 1 or 2 shifts the bed region a quarter of its width to one side (0x0168). 0 (centred) is the radar default |
| `sleep_zone_size` | uint32 | radar: 200 × 200 cm | Bed region, `(width_cm << 16) \| length_cm` (0x0169). 160 × 200 cm is `10485960` |
| `sleep_bed_height` | uint16 (cm) | not sent | Mattress height (0x0177). The sleep firmware uses 40 if above 150 |
| `overhead_height` | uint16 (cm) | not sent | Ceiling height (0x0178). The sleep firmware uses 220 outside 150–400. The fall firmware measures it itself; this overrides it. Zone Detection ignores it |
| `dwell_time_enable` | bool | `false` | Turns on the dwell field of 0x0155 (also enabled automatically when `dwell_time` is configured) |
| `disable_extended_reports` | bool | `false` | Send the report-enables 0x0157/0x0158/0x0162/0x0163 as FALSE whatever entities exist. See [Report enables](#report-enables) |
| `debug_mode` | bool | `false` | Verbose protocol logging. See [Debugging](#debugging) |
| `debug_port` | block | — (not built) | Encrypted TCP port for live data and, if allowed, raw radar access; off until its switch is turned on. See [Debug port](#debug-port) |
| `radar_firmware_url` | URL | — | Radar OTA repair: where to download `radar_firmware.bin`. See [radar-ota.md](radar-ota.md) |
| `fall_overtime_period` | time | — | Deprecated. No effect; a warning is logged |

Options marked "not sent" are written to the radar only when set; zero counts
as unset. `aqara_fp2_accel` takes `update_interval` (default `100ms`, the
accelerometer sample period; until the first tilt is known it samples at least
every 100 ms, because the radar asks for it early), `pause_lux_on_led` (default `true`, pause
OPT3001 sampling while any onboard LED on GPIO14/26/27 is lit and for 1.8 s
afterwards), and the `light_sensor`, `i2c_errors`, `vibration_sensor`,
`tilt_angle_sensor`, `accel_x`, `accel_y`, `accel_z`, `sensor_moved`,
`moved_angle` and `confirm_position` entities.

## Entities

Every entity is optional; give it a `name:` to create it. The card finds
entities by entity ID, which ESPHome builds from the name, so keep the names
in the **Name** column ([dashboard.md](dashboard.md#entity-discovery)). Zone
entities can have any names.

### Presence, people and tracking

| Key | Type | Source | Reports | Name |
|-----|------|--------|---------|------|
| `global_zone.presence` | binary_sensor (occupancy) | 0x0104 | Anyone in the room. 1 s settle filter | Global Presence |
| `global_zone.motion` | binary_sensor (motion) | 0x0103 | Motion in the room (states 0, 2, 4, 6, 7 are active) | Global Motion |
| `people_count` | sensor | 0x0164, 0x0117 | People in the room now | Total People |
| `peak_people_count` | sensor | 0x0165 | Highest people count seen in the last ~60 s. Configuring it turns on 0x0162 | — |
| `new_tracks_count` | sensor | 0x0166 | New tracks since the radar's last 0x0166. The radar never sends 0, so the value stays at the last report. Configuring it turns on 0x0158 | — |
| `people_entries` | sensor | 0x0155 | New tracks in the whole room (zone 0) over the radar's ~30-minute period. Sent only when not zero, so it holds the last report. Configuring it turns on 0x0158 | — |
| `dwell_time` | sensor (s) | 0x0155 | Person-seconds in the whole room (zone 0) over the radar's ~30-minute period; time outside every zone counts twice ([protocol.md](protocol.md#people-counting)). Holds the last report. Configuring it turns on 0x0172 | — |
| `walking_distance` | sensor (m) | 0x0174 | Cumulative walking distance. Configuring it turns on 0x0173 | Walking Distance |
| `max_target_speed` | sensor (m/s) | 0x0117 bytes 7–8 | Highest speed magnitude across active targets, throttled by `target_tracking_interval` | — |
| `max_target_snr` | sensor | 0x0117 bytes 9–10 | Highest SNR sum across active targets, throttled by `target_tracking_interval` | — |
| `primary_posture` | text_sensor | 0x0117 byte 12 | Posture of the first active target (`standing`, `sitting`, `lying`, or `none`). Configuring it turns on 0x0157 | — |
| `proximity_event` | text_sensor | 0x0103 | Decoded global movement/proximity event (`present`, `none`, `motion`, `approaching`, `receding`) | — |
| `target_tracking` | text_sensor (diagnostic) | 0x0117 | Base64 target list for the card, while **Report Targets** is on. Up to 170,000 recorder rows a day if it is left on and people keep moving; see [how to keep it out of the database](dashboard.md#what-it-stores-in-home-assistant) | Targets |
| `location_report_switch` | switch (configuration) | — | **Report Targets**: publish `target_tracking`. Off at boot. Doesn't affect counting. The card or the Aqara FP2 integration can turn it on just while someone is watching ([Live tracking](dashboard.md#live-tracking)) | Report Targets |
| `pet_filter_switch` | switch (configuration) | 0x0163 | Pet and non-human target filter. Off at boot. While it is on, someone first seen sitting or lying may not count as present, and presence sensitivity is high whatever `presence_sensitivity` says ([Report enables](#report-enables)) | — |
| `radar_debug_switch` | switch (configuration) | 0x0901 | The radar's own debug text, in the log and on the debug port. Off at boot ([Radar debug text](#radar-debug-text)) | — |
| `radar_debug_sensor` | text_sensor (diagnostic) | 0x0901 | The same text for the [radar viewer](dashboard.md#radar-viewer), one state per radar frame. Needs `radar_debug_switch`. Disabled in Home Assistant, and it should stay so | — |
| `radar_debug_points` | boolean | — | Experimental: adds the radar's raw points to that text, for the viewer's [Echoes](dashboard.md#echoes) view. Needs `radar_debug_sensor` | `false` |
| `occupancy_heatmap` | text_sensor (diagnostic) | 0x0117 | Per-minute summary of where people were and in which posture, for the card's [heat map](#occupancy-heat-map) | Occupancy Heatmap |
| `operating_mode` | select | 0x0116 | Zone Detection, Fall Detection, Sleep Monitoring, Fall + Positioning | Operating Mode |
| `aqara_fp2_accel.light_sensor` | sensor (lx) | OPT3001 | Ambient light, read about once a second, published on a change over 5%. Unknown after 30 reads in a row without an answer | Ambient Light |
| `aqara_fp2_accel.i2c_errors` | sensor (diagnostic) | I2C bus | Failed I2C transfers since boot, accelerometer and light sensor together, including ones the retry recovered. Updated at most once a minute ([troubleshooting](troubleshooting.md#i2c-bus-is-still-busy-in-the-log)) | I2C Errors |
| `aqara_fp2_accel.vibration_sensor` | binary_sensor (vibration) | da218B | On while the accelerometer sees vibration, published on change. | — |
| `aqara_fp2_accel.tilt_angle_sensor` | sensor (°) | da218B | Mounting tilt angle (0° vertical, 90° horizontal), published on a change of 1° or more | — |
| `aqara_fp2_accel.accel_x`, `accel_y`, `accel_z` | sensor (g) | da218B | Factory-calibrated 3-axis acceleration (~1024 LSB/g), published at most once a second or after 150 ms on a change over 0.03 g. Up to about 260,000 recorder rows a day for the three (about 150,000 on the test unit); exclude them from the recorder if you don't need the history. | — |
| `aqara_fp2_accel.sensor_moved` | binary_sensor (problem, diagnostic) | da218B | On while the sensor no longer hangs as it did when its map was made. See [Sensor moved](#sensor-moved) | — |
| `aqara_fp2_accel.moved_angle` | sensor (°, diagnostic) | da218B | How far it is turned from its stored position, published on a change of 0.5° or more | — |
| `aqara_fp2_accel.confirm_position` | button (configuration) | — | Makes the present position the stored one | — |
| `orientation_sensor` | text_sensor (diagnostic) | accelerometer | `UP`, `SIDE`, `DOWN` and tilted variants, as reported to the radar (0x0143) | Sensor Orientation |

Raw accelerometer samples at 100 Hz are on the [debug port](#debug-port)'s
`accel` channel. The accelerometer reads every 10 ms only while a client takes
that channel, and still feeds orientation and vibration at `update_interval`.

Light uses the unit's factory calibration when `fctry` is intact
([factory-data.md](factory-data.md)). Because the onboard LED shares the front
window with the OPT3001, `pause_lux_on_led` (on by default) pauses lux
sampling while GPIO14, GPIO26 or GPIO27 is lit and for 1.8 s afterwards,
holding the last clean value until a fresh 800 ms conversion finishes. With
[`light_check`](light-check.md) the sensor can tell that the light didn't come
on when somebody walked in.

### Sensor moved

Zones, entrances and masks fit one position of the sensor. After a knock they
are silently wrong. `sensor_moved` compares the direction of gravity with a
stored reference and turns on when the sensor hangs differently:

```yaml
aqara_fp2_accel:
  sensor_moved:
    name: "Sensor Moved"
    threshold: 5°        # default; 3° to 45°
  moved_angle:
    name: "Moved Angle"
  confirm_position:
    name: "Confirm Position"
```

- **On** after ten seconds above `threshold`, **off** after ten seconds below
  0.6 times that (3°). A slammed door, or a knock after which the sensor hangs
  as before, doesn't count.
- **The first reference** is taken without asking, after ten minutes without
  movement. If the sensor lay on a desk that long before you mounted it, press
  **Confirm Position** once it is in place.
- **After that, only Confirm Position changes it.** Restarts, power cuts and
  updates don't. (Erasing ESPHome's saved settings starts over.) Press it when
  you have drawn the map for a new position; saving a map doesn't do it for
  you. It averages ten steady seconds. If there are none within a minute, it
  keeps the old reference and logs a warning. Automations use `button.press`.
  The card's [Suggest zones](dashboard.md#suggest-zones) leaves out the days
  before the last press.
- **Unknown** means that there is no reference yet, or that the accelerometer
  has given no usable reading for a minute.

**What gravity can't show.** A turn to the left or right about the vertical
axis and a slide along the wall leave the sensor just as upright. Both spoil
the map just as much, and Sensor Moved stays off. On a ceiling, that includes
every turn that rotates the map.

`vibration_sensor` can hint at such a move: it came on and Sensor Moved stayed
off, so something shook the sensor and it still hangs level. Then check where
the card shows people. It proves nothing: a slammed door looks the same, a
slow push leaves no trace, and at ten samples a second it misses most short
knocks.

**Why 5°.** The accelerometer's zero point drifts by 0.6 mg/K on each axis
(da218B datasheet, typical). In the worst direction that is 0.05° per kelvin,
or 2° over 40 K. Noise adds 0.2° in the one-second averages. So a sensor that
is back in place reads below 3° at any temperature, and 5° leaves room for a
part that drifts twice as much.

**The other outputs don't replace it.** This is what they say after a turn
from upright on a wall:

| Turned by | Sensor Orientation | Tilt angle |
|-----------|--------------------|------------|
| 5° up or down | `SIDE` | 85–86° |
| 20° down | `DOWN_TILT` | 70–71° |
| 20° up | `SIDE`; `UP_TILT` from 21° | 70–71° |
| 90° down or up | `DOWN` or `UP` | 0–1° |
| 5° sideways, like a crooked picture | `SIDE` | 90° |
| 20° or 90° sideways | keeps `SIDE` | 90° |
| Any angle to the left or right | `SIDE` | 90° |

Vibration comes on when the turn is quick, about a second for 20°, but not
for 5°. The radar gets the same orientation and tilt angle. It asks for the
tilt angle only when it starts ([protocol.md](protocol.md#reverse-reads)), so
it corrects for a new tilt after its next restart. Sensor Moved changes none
of this: it uses the samples that are read anyway and sends the radar nothing.

### Occupancy heat map

```yaml
aqara_fp2:
  occupancy_heatmap:
    name: "Occupancy Heatmap"
  # heatmap_interval: 60s
```

- **What it measures:** while someone is tracked in Zone Detection or Fall +
  Positioning, the sensor adds up how long each person spends in each 25 cm
  square (8 m × 7 m in front of the sensor), split by posture.
- **When it publishes:** every `heatmap_interval`, or sooner when the list
  fills. Nothing is published while the room is empty. Each state is base64:
  `[1][sequence u16][window seconds]`, then 3 bytes per entry,
  `cell << 14 | posture << 12 | seconds`.
- **Where it goes:** Home Assistant's recorder keeps the states, and the card
  draws them as a heat map ([dashboard.md](dashboard.md#heat-map)). To keep
  them beyond the recorder's `purge_keep_days`, add the Aqara FP2 integration's
  [heat-map history](home-assistant.md#heat-map-history).
- **Posture:** configuring it turns posture reports (0x0157) on.
- **Load:** at most one state a minute while the room is occupied, about
  0.4 MB a day in the recorder.

### Per zone

| Key | Type | Source | Reports |
|-----|------|--------|---------|
| `presence` | binary_sensor (occupancy) | 0x0142, 0x0115 | Someone in the zone. 1 s settle filter |
| `motion` | binary_sensor (motion) | 0x0115 | On when someone enters the zone, off when it empties ([protocol.md](protocol.md#presence-and-motion-reports)) |
| `zone_people_count` | sensor | 0x0117 zone byte | People in the zone now |
| `posture` | text_sensor | 0x0117 posture byte | `standing`, `sitting` or `none` (`lying` is unused in Zone Detection): the first person in the zone. In Zone Detection the radar often returns to standing a few seconds after someone sits ([protocol.md](protocol.md#posture-classifier-fw1)). Configuring it turns on 0x0157 |
| `zone_approach` | binary_sensor | 0x0115 (0x10 / 0x20) | On when a target enters the zone's ~2 m approach margin, off when it moves away. Opt-in per zone: sends 0x0153 = 1 only for zones that configure it |
| `zone_map_sensor` | text_sensor (diagnostic) | — | The zone grid as hex |

### Sleep and fall

| Key | Type | Source | Reports | Name |
|-----|------|--------|---------|------|
| `sleep_presence` | binary_sensor (occupancy) | 0x0167, 0x0171, 0x0117 | Someone in bed | Sleep Presence |
| `sleep_state` | text_sensor | 0x0161 | `none`, `awake`, `light`, `deep` (no REM), or `unknown` for an unexpected value | Sleep State |
| `heart_rate` | sensor (bpm) | 0x0159 | Heart rate, about every 6 s | Heart Rate |
| `respiration_rate` | sensor (br/min) | 0x0159 | Breathing rate, about every 6 s | Respiration Rate |
| `heart_rate_deviation` | sensor (bpm) | derived | Standard deviation of the last 10 heart rates (about 60 s). The radar sends none. A rough guide, not clinical HRV | Heart Rate Deviation |
| `sleep_event` | sensor | 0x0176 | Raw numeric sleep event code from the sleep firmware | — |
| `fall_detection` | binary_sensor | 0x0121 | A fall, in the two fall modes. Fires on a fast upright-to-lying fall, not on lying down calmly. Presence-off doesn't clear it | Fall Detected |
| `fall_overtime` | binary_sensor | — | Deprecated. Always off | — |

### Room setup buttons and auto-calibration

| Key | SubID | What it does | Name |
|-----|-------|--------------|------|
| `calibrate_edge` | 0x0150 → 0x0149 | Auto-detects the room boundary into the edge grid (below). About 27 s | Calibrate Room Boundaries |
| `calibrate_interference` | 0x0139 → 0x0125 | Auto-detects interference into the interference grid. **Leave the room empty for 25 s:** the grid comes after 8 s, then the radar learns the room's background for 12 s and saves it | Calibrate Interference |
| `clear_edge` | 0x0107 | Sends an empty edge grid | Clear Room Boundaries |
| `clear_interference` | 0x0110 | Sends an empty interference grid | Clear Interference |
| `delete_false_targets` | 0x0160 | Deletes every current track, one after the other, real people included. They come back within a second or two; with entrances drawn or learned, or while someone else is tracked, only after they move 0.5 to 1 m | Delete False Targets |
| `reset_absence` | 0x0113 | **Press it only when the room is empty.** Forces the radar's presence state to empty; for the next 12 s the radar then learns what it sees as background, and ignores it from then on, also after a restart. If someone was there, press it again with the room empty, and leave it empty for 17 s. In Sleep Monitoring the radar also saves and restarts | Reset Absence |

How the two auto-detections work (FW1, the Zone Detection radar image):

- **Room boundaries** run for 180 radar frames, about 27 s.
  - The radar follows one person and records the cells they walk through. If
    it sees a second person, it drops its tracks and starts following again.
  - The result excludes everything beyond the furthest points that person
    reached: past their furthest row from the sensor, and past their leftmost
    and rightmost columns.
  - So one person walks to the far wall and along both side walls, into the
    corners, and everyone else stays out.
  - An empty result means the radar followed nobody. The sensor keeps the
    current boundaries and reports `Room boundaries: done, nobody tracked`.
  - **A result that excludes the whole room is never applied.** The radar
    looks for the leftmost point only in the left half of its grid (columns
    0–7). If the person never goes there, it marks every cell, and the same
    loop overwrites part of the radar's memory. The sensor keeps the current
    boundaries, reports `Room boundaries: no usable result` and restarts the
    radar. On the card's map that half is the 8 leftmost columns with
    `left_corner`, 7 with `wall` and 6 with `right_corner`. With a corner
    mount in a narrow room it can be hard to reach: walk into those columns
    along the far side wall, or draw the room in the map editor instead
    ([troubleshooting.md](troubleshooting.md#room-boundaries-no-usable-result)).
- **Interference** runs for 50 frames, about 8 s. The radar reports no
  people while it runs. Then it learns what it sees as background for 80
  frames, about 12 s, so leave the room empty for 25 s
  ([firmware.md](firmware.md#still-for-an-hour-the-background-map)).
- **No progress from the radar:** it sends only the result.
  - The component counts the radar's frames from its heartbeats (every 8
    frames), so it knows how far a run is and how long it has left.
  - It gives up on a run whose result is overdue, or that a radar restart or
    mode change cut short.
  - In the other modes, where the lengths aren't known, it shows the run until
    the result arrives, for up to 2 minutes.
- **Showing it:**
  - `calibration_status` (optional text sensor) says what Auto-detect is doing:
    `Idle`, `Room boundaries: 40%`, `Room boundaries: done, 52 cells`,
    `Room boundaries: done, nobody tracked`,
    `Room boundaries: no usable result`, `Interference: done, 3 cells`,
    `Interference: no result`.
  - The card's editor shows the same with instructions, a progress bar and
    the time left ([dashboard.md](dashboard.md#map-editor)).

These buttons, and **Report Targets**, are in Home Assistant's
**Configuration** entity category. A calibration result or a cleared grid is
applied at once and saved like a card edit: it replaces the YAML grid until
that YAML grid changes or you press **Reset to YAML** ([Editing grids from
the card](#editing-grids-from-the-card)). To keep a result in your config,
copy it with the card editor's **YAML** button.

### Diagnostics

| Key | Type | Reports | Name |
|-----|------|---------|------|
| `radar_state` | text_sensor | `Booting`, `Init sent`, `Ready`, `Presence`, `Sleep`, `No response`, `Lost` | Radar State |
| `calibration_status` | text_sensor | What Auto-detect is doing: `Idle`, `Room boundaries: 40%`, `… done, 52 cells`, `… no result` ([Room setup buttons](#room-setup-buttons-and-auto-calibration)) | Calibration |
| `radar_temperature` | sensor (°C) | Radar chip temperature (0x0128) | Radar Temperature |
| `radar_software_version` | text_sensor | Radar firmware build (0x0102) | Radar Version |
| `debug_log` | text_sensor | Latest radar debug string (0x0201), truncated to 255 characters | — |
| `mounting_position_sensor` | text_sensor | `wall`, `left_upper_corner` or `right_upper_corner` | — |
| `edge_label_grid_sensor`, `entry_exit_grid_sensor`, `interference_grid_sensor` | text_sensor | The live grids as hex | — |
| `reset_radar` | button | Pulses the radar reset line (500 ms) and re-runs init | Reset Radar |
| `reboot_sensor` | button | Clean ESPHome reboot | — |
| `radar_fw_stage` | button | Radar OTA repair: downloads `radar_firmware_url` (else the manifest's image) into `mcu_ota` and verifies it | — |
| `radar_ota` | button | Radar OTA repair: sends the staged image to the radar | — |
| `radar_firmware_update` | update | Radar firmware update entity: the radar's build against the project's manifest; Install downloads, verifies and sends it. Options `manifest_url`, `check_interval` | Radar Firmware |

`radar_ota` and the update entity's Install overwrite the radar's own
firmware; switching modes never needs them. Read [radar-ota.md](radar-ota.md)
before adding any of them.

## Zones and grids

### Grid format

A grid is either **14 lines of 14 cells** (7 m × 7 m) or **20 lines of 16
cells** (10 m × 8 m, the radar's full native bitmap). Each cell is 0.5 m and
row 0 is nearest the sensor. `X` or `x` sets a cell, `.` leaves it clear, and
spaces are ignored (`. . X X` equals `..XX`).

```yaml
zones:
  - id: bed_zone                   # keep it: what the card saves for the zone goes by it
    name: Bed                      # label on the card's map
    type: bed                      # what the zone is, as in the Aqara app (optional)
    presence_sensitivity: high     # low | medium | high (default: the type's, else medium)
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
    presence: { name: "Bed Presence" }
    motion: { name: "Bed Motion" }
    zone_people_count: { name: "Bed People Count" }
    posture: { name: "Bed Posture" }
```

A zone's radar ID is its position in the list, from 1. `presence_sensitivity`
is sent as 0x0151. `name` defaults to the presence entity's name without
" Presence", then to the `id`, then to "Zone N".

**Zone sensitivity decides how long a still person stays tracked in the
zone.** The radar keeps a track that stops giving it points only inside a
zone, and the higher the zone's sensitivity, the longer
([Counting more than one person](#counting-more-than-one-person)). Use `high`
for seats and beds, and `low` where moving things (curtains, a fan, a pet
bed) make ghosts.

`type` is what the zone is, from the Aqara app's list, sent as 0x0152. A zone
with a `type` and no `presence_sensitivity` gets the sensitivity Aqara
recommends for that type, as the app does. The radar itself acts only on
`bed`: a person who walked into a Bed zone at `high` is kept longer, and the
radar never deletes someone lying still in it as a ghost. The other types are
labels, and the radar treats them as no type.

| Sensitivity Aqara recommends | Types |
|------------------------------|-------|
| `high` | `sofa_area`, `bed`, `reading_area`, `desk`, `deck_chair`, `dressing_table`, `dining_table`, `bathtub_area`, `toilet_area`, `conference_table`, `negotiation_area`, `rest_area` |
| `medium` | `fitness_area`, `entertainment_area`, `shower_area`, `wash_basin`, `refrigerator`, `wine_cabinet`, `office_cubicle` |
| `low` | `television_area`, `storage_area`, `closet`, `wardrobe`, `cooking_area`, `cloth_drying_area`, `green_plant_area`, `leisure_area`, `stairs`, `corridor`, `intersection` |

`none` (the default) sends no type, which also clears a type the stock app
left in the radar. The card sets a zone's type too, and picking one there
sets the recommended sensitivity.

### Zones added from the card

ESPHome creates a device's entities when the firmware is built, so a zone
added in the card needs one built in advance. `zone_slots` adds that many
spare zones after the YAML zones: 4 by default, or fewer when the YAML zones
leave less room under 30.

- **Each slot is a zone with no area.** Its presence, motion and people-count
  entities, plus posture when posture reports are on, start **disabled** in
  Home Assistant, so unused slots show nowhere. The radar isn't sent an
  unused slot at all: it stays deleted in the radar's zone list (0x0202)
  until it gets an area, and is deleted again when it loses it.
- **Add zone** in the card's map editor takes a free slot: name it, paint it
  and press **Save** ([dashboard.md](dashboard.md#map-editor)).
  - The sensor stores the area and the name; they survive reboots.
  - The Aqara FP2 integration enables the slot's entities and names them
    after the zone ("Standing Desk Presence", with entity IDs to match).
    Home Assistant reloads the device about 30 s later and the entities
    start reporting.
- **Delete zone** frees the slot: its area and name are cleared on the
  sensor and its entities are disabled again.
- **Renaming** any zone in the card (YAML zones too) renames its entities
  in Home Assistant. Entity IDs stay, so automations keep working.
- **Entity names.** A slot's entities are named "Zone Slot 1 Presence" and
  so on in the firmware. Home Assistant keeps that name as the entity's
  original name, which is how the card and the integration find them after
  any rename.
- **Saved by slot number.** What the card saves for a slot follows the slot,
  not its position, so adding a YAML zone later doesn't move it.
- **Reset to YAML** in the editor empties the slots too; the card disables
  their entities and puts every zone entity's name back.
- **Limits.** YAML zones plus slots can be at most 30. Without the Aqara FP2
  integration the sensor still stores the zone, but you enable and name its
  entities in Home Assistant yourself. `zone_slots: 0` turns the feature off;
  **Add zone** then gives YAML to add instead.

### Fine zones

The radar's zones are made of cells half a metre wide. In a small room that
is too coarse: a toilet and a sink can share a cell. But the radar also
reports in cm where each person is, and `fine_zones` compares those places
with shapes of your own:

```yaml
aqara_fp2:
  fine_zones:
    - name: "At the Sink"
      corners: [[100, 80], [180, 80], [180, 150], [100, 150]]
    - name: "At the Toilet"
      corners: [[100, 155], [150, 155], [180, 190], [180, 240], [100, 240]]
```

Each one is an occupancy sensor and takes the options of any ESPHome binary
sensor, such as `filters`. `corners` lists 3 to 32 corners in order around
the zone, each as `[x, y]` in cm: y is the distance out from the sensor, and
x runs across it, from 400 at column 0 of a 20 × 16 grid to −400.

**Measure the places, don't take them from a floor plan.** Stand, or sit,
where people do and read x and y with
[`fp2_debug.py`](../scripts/README.md#fp2_debugpy), which prints them live.
The radar sees the upper body and is 10–30 cm off, for a child not by the same
amount as for a grown-up, and a person who keeps still stays at one place to
the cm. Places less than about 30 cm apart can't be told apart.

- **On** with the first report from inside. Places come every 0.75 s, and a
  person who walks is about a metre further on by then. So a zone that lies
  between two places counts too: it is on for the second report, usually
  0.75 s, when they have just left it. To leave out people who only walk
  through, add the filter `delayed_on: 2s`.
- **Off** when it reports them more than 15 cm outside, when it stops
  tracking them, or 3 s after its last report. How long it keeps somebody who
  sits still is up to the radar's own zones, so draw one at `high` over the
  whole area ([Counting more than one person](#counting-more-than-one-person)).
- **Only a sign of life puts somebody into a zone.** The radar goes on reporting
  people it has lost, now and then at a place where they were before. So a
  report with speed 0 doesn't count, nor does a step of more than 70 cm back
  the way they came. Somebody who turns round and walks back that fast is in
  again one report later.
- **Animals don't count** while `pet_filter_switch` is on. A person who is new
  counts once the radar has decided about them, at least 1.3 s after its first
  report.
- **What it gets wrong.** The radar reports somebody new after about a second
  of walking, so a zone right at the door may lie behind them by then. When
  two people meet, it sometimes takes one for the other, and a zone between
  them comes on for 0.75 s.
- Each time a fine zone changes, the log (level `DEBUG`) says where everybody
  is.

Fine zones work in Zone Detection. They don't count towards the radar's 30
zones, and the card doesn't show them.

### Grid types

| Grid | Key | SubID | Set cells mean | If unset |
|------|-----|-------|----------------|----------|
| Zone | `zones[].grid` | 0x0114 | The zone's area | Required |
| Excluded | `edge_grid` | 0x0107 | **Excluded**: the radar doesn't track anyone there | Empty: track everywhere |
| Interference | `interference_grid` | 0x0110 | Spots with moving objects (fans, curtains, plants) that cause false targets | Empty |
| Entrances | `exit_grid` | 0x0109 | Doorways. The radar creates and drops tracks there first | Empty: the radar learns entrances itself; the card shows them dashed |
| Fall blind zone | `falldown_blind_zone` | 0x0180 | Areas where falls are ignored | Not sent |

**Don't fill `edge_grid` with `X`:** that hides the whole room. Mark only
areas to ignore, such as space beyond a wall. The edge, interference and
entrance grids are sent at every init, empty if not configured.

**If a door leads into an Excluded area, draw an entrance over it:** over the
last row of cells in the room and the first row of excluded cells beyond it (the
grids may overlap). The row in the room is the one that counts. Without it, a
zone that reaches up to the door keeps whoever has walked out for a minute or
more. Make an entrance at least 2 m wide, to both sides of the door, and two
cells (1 m) deep, and in a small room so wide that every place is near it: people
who are first seen elsewhere have to move up to 1 m before they count
([firmware.md](firmware.md#a-new-track)).

### People who have left

In a zone of type `bed` at sensitivity `high` the radar keeps somebody who
walked in for ever, even if it gets no points of them
([firmware.md](firmware.md#when-a-track-is-dropped)). A bed needs that. It also
helps at a desk right under the sensor, where the radar can see nothing of
somebody for ten minutes. But when it doesn't notice them getting up and
leaving, presence stays on. `still_timeout` ends that:

```yaml
aqara_fp2:
  still_timeout: 2h
```

It deletes any track, wherever it is, once the radar has seen nothing of it for
this long. Every sign of life starts the time again.

- **Experimental,** and off by default: it can delete somebody who is still
  there.
- **Choose hours, not minutes.** Somebody asleep, or at such a desk, can go
  without a sign of life for longer than you think. In a simulation with the
  radar's own code, somebody worked at a desk almost under the sensor, in a
  zone of type `bed`. `30min` removed them while they were still there in 10 of
  24 stays of 40 minutes, `2h` in 3 of 24 stays of 4 hours.
- **Whoever is deleted while still there** may have to move 0.5 to 1 m before the
  radar takes them for a person again
  ([firmware.md](firmware.md#delete-false-targets)). At a seat that it hardly sees,
  that can last until they get up.
- **Zone Detection only.** The other modes ignore it.

**Fans, 3D printers and other things that keep moving.** Interference cells stop
such a thing from becoming a person by itself. But when somebody has been near it
and walks away, their track can stay behind, either on the thing or where they
were last seen beside it. It then keeps the track, and presence, for as long as
it runs. `interference_timeout` ends that:

```yaml
aqara_fp2:
  interference_timeout: 1h
```

It deletes a track that for this long has been nowhere but in interference cells,
or within 1.5 m of them without a sign of life.

- **Experimental,** off by default, and for Zone Detection only, as above.
- **Mark only the thing that moves.** The component can't tell somebody who works
  on the printer from the printer. Up to 25 cm beside a marked cell counts as in
  it.
- **What `1h` means for people.** Somebody 40 cm from a fan with a sign of life
  every 5 minutes, or 1 m from it with one every 13 minutes, was never deleted in
  8 simulated hours. Only somebody in the marked cells for the whole hour, or
  within 1.5 m of them without any sign of life, was. Whoever is deleted there is
  mostly found again only when they walk away.
- **It needs interference cells.** Press **Calibrate Interference** while the
  thing is running and the room is empty, or paint them in the card.
- **A zone of type `bed` is left alone:** somebody may sleep beside a fan. There
  `still_timeout` is the limit.

**Doors.** The radar forgets a person within seconds when it loses them in an
entrance cell. When it loses them one step before that, inside a zone, it waits up
to 5 minutes for them, as it does for somebody who sits still. And when something
else moves close to them on their way out, such as the door they open, it can put
them back to where they last stood. `ghost_timeout` ends that:

```yaml
aqara_fp2:
  ghost_timeout: 30s
```

It deletes the track of somebody who was last seen walking, within 25 cm of an
entrance, once the radar has seen nothing of them for this long.

- **Experimental,** off by default, and for Zone Detection only, as above. It has
  to guess more than the other two, so try it with `log_only` first (below).
- **It needs a drawn entrance:** `exit_grid`, or the card's map editor. The
  entrances the radar learns by itself don't count. Draw every door, at least 2 m
  wide and 1 m deep ([Grid types](#grid-types)).
- **Keep entrance cells a metre away from seats.** Somebody who comes to a desk
  right beside one, and then sits still, looks like somebody who walks out.
- **30 s is a good start.** The radar sees somebody in the room again after a few
  seconds, but it can take half a minute. The shorter the time, the more often it
  is wrong.
- **People who stay are mostly left alone,** at the door as well: they stop, and
  are still seen moving for a moment after that.
- **Where it can be wrong:** somebody walks to the door and stands there without
  the slightest movement, from the first moment and for the whole time. Or they
  turn round there, hurry back into the room and then don't move at all. In a
  simulation with the radar's own code, 144 people stopped in the doorway and
  hardly moved for 5 minutes. Presence was off for more than a minute over 14 of
  them, and over 4 without the option.
- **How often it was right:** on ten sensors in one home, with `30s` for two days,
  in 26 of the 29 cases that could be checked. Two of the other three people sat
  at a desk beside an entrance cell, and one stood still at the door.

Each time one of the three deletes a track, the log says so (tag `aqara_fp2`):

```
Track 1: nobody seen for 7200 s, last here (x 110, y 240 cm). Deleting it
Track 0: nothing but interference for 3600 s, last here (x 30, y 280 cm). Deleting it
Track 2: nobody seen for 30 s, last walking at the entrance (x 20, y 310 cm). Deleting it
```

**Try it out first: `log_only`.** Each of the three can delete nothing, and only
write down what it would delete and when somebody was next seen:

```yaml
aqara_fp2:
  ghost_timeout:
    time: 30s
    log_only: true
```

```
Track 0: nobody seen for 30 s, last walking at the entrance (x 20, y 310 cm). Would delete it (log_only)
Track 0: seen again after 155 s (x 30, y 180 cm)
```

The second line says when this track moved again, and where. In the middle of the
room they had been there all the time, and the option would have been wrong. At
the door it can also be somebody who comes in: the radar then often goes on with
the old track.

When the radar has dropped the track by itself, there are two other lines. The
next person can be the same one or somebody else:

```
Track 0: gone after 300 s, not seen again
Track 0: next person after 930 s: track 2 (x 10, y 330 cm)
```

- **The log can't tell who it was.** Compare the times with a door sensor, or with
  what you remember.
- **The seconds** count from the last sign of life. For `interference_timeout`
  they count from when the track was last clear of the marked cells.
- **To collect this for days,** let Home Assistant keep the log: turn on
  **Subscribe to logs from the device** in the options of the sensor's ESPHome
  entry, and set `homeassistant.components.esphome: info` under `logger: logs:` in
  Home Assistant's configuration.

### Mounting

For 14 × 14 grids, the 14 columns are placed on the radar's 16-column field
according to `mounting_position`. User column `c` is radar column `c + offset`:

| `mounting_position` | Offset | Coverage (14 × 14 grid) |
|---------------------|--------|-------------------------|
| `left_corner` (default) | 0 | The whole area the radar covers |
| `wall` | 1 | Centred, ±3.5 m. Use a 20 × 16 grid to draw the outer 0.5 m on each side and 7–10 m |
| `right_corner` | 2 | The whole area the radar covers |

A 20 × 16 grid maps 1:1 onto the radar's 20 × 16 bitmap (columns 0–15,
rows 0–19) with no offset shift, covering the full 8 m × 10 m wall-mount
field. It helps only on a wall mount: a corner mount's valid area is columns
0–13 (left) or 2–15 (right) and rows 0–13, which a 14 × 14 grid already
covers, and the radar ignores cells outside it
([protocol.md](protocol.md#coordinates)). In Fall Detection the radar's rows
are LIKELY 10 rows (5 m) off, so far rows land somewhere else again.

On a wall mount the card shows and edits the whole 20 × 16 grid, and its
YAML export is then 20 × 16. Otherwise (a corner mount, or a sensor that
doesn't report the full grids) it shows its 14 × 14 window: it keeps the
cells outside the window when it saves, but doesn't draw them, and the
**YAML** button gives 14 × 14, without them. **Whole map as YAML** keeps them:
it writes such a grid as 20 × 16.
`get_map_config` returns each grid also as 80 hex characters (`*_full`,
`grid_full`), about 3 KB more with 30 zones. ESPHome 2026.3 and later cuts a
JSON action response at 5120 bytes, so the sensor leaves the `*_full` grids
out when the map would not fit, and the card then shows the 14 × 14 window
on a wall mount too. If the map is still too big, the log says so: use fewer
zones or `zone_slots`.

**On a corner mount the radar turns its positions by 45°**
([protocol.md](protocol.md#coordinates)). The two walls beside the sensor then
run along the grid's edges: row 0 and column 0 with `left_corner`, row 0 and
column 13 with `right_corner`. The sensor is in that corner of the grid. So a
grid drawn for one mount doesn't fit another. A sensor on a wall needs
`mounting_position: wall`: without it the radar takes it for a corner mount, and
the whole room is turned by 45°.

The offset applies to every 14 × 14 grid. The card draws the sensor and its field of
view, so check YAML zones there. Zones written for builds before 2026-11-28
may sit up to two columns off ([changelog.md](changelog.md)). A wall mount
should read `SIDE` in **Sensor Orientation**; face down (`DOWN`) confuses the
radar. [Sensor Moved](#sensor-moved) tells you when the sensor no longer hangs
as it did when you drew the map.

### One source of truth

ESPHome builds the YAML into the firmware, and the sensor can't change the
file. An edit in the card is therefore a second copy, kept on the sensor. Pick
the one you want to rely on:

- **The card.** Add zones with **Add zone** instead of under `zones:`. They
  live only on the sensor, so there is nothing to keep in step. Use **Export**
  for a backup ([Zones added from the card](#zones-added-from-the-card)).
- **The YAML.** Draw in the card, then bring the result home:
  1. On the **Sensor** tab, press **Whole map as YAML**.
  2. Put it in your config under `aqara_fp2:`, in place of your own lines.
     Keep options it doesn't show, such as `filters`.
  3. Install. The YAML now says what you drew, and from here it decides.

  Zones you added in the card are in there too, commented out, because they
  already exist on the sensor.

### Editing grids from the card

With the `set_map_config` API action, the card's map editor saves grids and
zone sensitivities on the sensor ([dashboard.md](dashboard.md#map-editor)).

- The radar uses a saved grid at once, and it survives reboots. It replaces
  the YAML grid.
- When you change that grid (or that zone's sensitivity) in the YAML, the
  sensor uses the YAML from the next install, so the newest edit wins. The
  saved copy is kept but not used: it counts again if you change the YAML
  back.
- What the card saves for a YAML zone (area, sensitivity, name, type and
  colour) goes by the zone's `id`. You can add, move and remove other zones in
  the YAML, and a zone that comes back with its old `id` has its settings
  again. With a new `id` it starts as in the YAML. A zone without an `id` goes
  by its place in the list, so give every zone one.
- A zone's saved name and type win over the YAML until the YAML says the same.
  From then on the YAML decides.
- **Reset to YAML** in the editor forgets every saved grid.
- The auto-detect and Clear buttons save their result the same way.
- Zones come from the YAML and from `zone_slots`; zones added in the card
  use the slots ([Zones added from the card](#zones-added-from-the-card)).
- The editor's **YAML** button shows one grid in YAML form for your config,
  and **Whole map as YAML** on the **Sensor** tab shows everything.
- `get_map_config` keeps the 56-character (14-row) hex fields for the card
  and adds `full_rows: 20`, `full_cols: 16` and 80-character `*_full` hex
  fields for full 20 × 16 consumers, unless they would push the response
  past ESPHome's 5120-byte JSON limit. `set_map_config` accepts either 56- or
  80-character hex strings (56-character updates preserve rows 14–19).

## Operating modes

![Aqara app modes](../images/aqara_app_modes.jpeg)

Each mode runs one of three radar firmware images. All three live in the
radar's own flash, so switching never needs a radar firmware update.

| Mode | Radar firmware | Mount | What works |
|------|----------------|-------|------------|
| Zone Detection | FW1 | Wall or corner | Presence, motion, zones, people counts, posture, targets, walking distance |
| Fall Detection | FW2 | Ceiling | Fall detection, presence. Location reports are off, so no targets, per-zone counts or posture |
| Fall + Positioning | FW2 | Ceiling | Fall detection plus the target stream and people counts |
| Sleep Monitoring | FW3 | Bedside | Global and sleep presence, sleep state, heart rate, breathing. No zones, motion, counts, posture, targets or walking distance |

In the fall modes, zones and `falldown_blind_zone` may sit 10 rows (5 m)
off, because the fall firmware shifts rows; this is not yet confirmed on a
device. In Sleep Monitoring, `radar_temperature` is read once per radar boot.

To switch, pick a mode in **Operating Mode** (0x0116). The radar saves its
settings and restarts into the matching image in about 5–10 s; `radar_state`
goes `Booting` → `Init sent` → `Ready` (`Sleep` in Sleep
Monitoring). Entities the new mode doesn't produce are cleared: sleep
entities outside Sleep Monitoring, `fall_detection` outside the fall modes,
and zone, motion, count, posture and target entities in Sleep Monitoring.
Picking the active mode again, or the other fall mode, doesn't restart the
radar: presence and zones keep their states.

The ESP32 saves the mode and restores it at boot; the radar keeps its own
copy. If they disagree (for example after a spell on stock firmware), the
component selects the saved mode again, at the latest after the next restart.
If no mode has been picked since ESPHome was installed, it only logs which one
the radar runs. Mode changes are refused while a radar firmware update runs.

## Sleep Monitoring setup

The sleep firmware starts tracking someone only when they move at 0.1 m/s or
more towards or away from the sensor; someone already lying still is never
picked up. A tracked person stays tracked through about 63 s of stillness, or
about 10.5 minutes once asleep. It tracks up to 2 m to each side and 3 m out.

1. Set `emulate_stock: true` under `aqara_fp2:`. Optionally set
   `sleep_zone_size`, `sleep_bed_height`, `sleep_mount_position` and
   `overhead_height`. Flash.
2. Get out of bed.
3. Select **Zone Detection** and wait about 15 s. The full init runs and the
   radar saves it.
4. Select **Sleep Monitoring** and wait about 15 s, until `radar_state`
   reads `Sleep`.
5. Walk to the bed and climb in with clear movement.
6. Lie still. Heart rate and breathing appear within 6–12 s.
   `heart_rate_deviation` appears after two heart-rate readings and settles
   after about 60 s.

`emulate_stock: true` skips the component's init write burst in Sleep
Monitoring, so the radar keeps the settings it saved before the switch.
0x0112, grids and zones are still sent. It is under re-test: the stock firmware does
send a startup burst, so it may not be needed.

When you get up, the sleep firmware goes silent. After 60 s with no sleep
signal, global presence, sleep presence, sleep state, heart rate, breathing
and deviation clear together, so automations see a 60 s delay. If vitals
never appear, see [troubleshooting.md](troubleshooting.md).

## Presence and people counting

- **`people_count`** is the radar's live total (0x0164). If the target records
  have said another number for 3 s, it takes theirs: after a lost report, and
  in Fall + Positioning, whose firmware never sends the total. In Fall
  Detection there are no records, so it stays 0.
- **`zone_people_count`** counts the target records the radar places in
  each zone (0x0117 zone byte), published on change. It needs the target
  stream, so it works in Zone Detection and Fall + Positioning.
- **Zone presence** turns on from the zone presence report (0x0142) or zone
  motion, and off from the zone presence report or global presence off.
  0x0142 comes only on a change; zone motion catches a zone occupied at boot.
- The radar's 60 s peak counts (0x0165) and 30-minute zone entry and dwell
  counts (0x0155) are optional entities (`peak_people_count`, `people_entries`,
  `dwell_time`); per-zone 60 s peaks (0x0175) are logged only.

When global presence goes off, the component clears every zone's presence,
motion, approach, people count and posture; sets `people_count`,
`max_target_speed` and `max_target_snr` to 0; sets `primary_posture` and
`proximity_event` to `none`; empties the
target list; and clears sleep state, sleep presence, heart rate, breathing
and deviation. It doesn't clear `fall_detection`: someone lying still after
a fall can drop out of presence. In Sleep Monitoring, a presence-off report
is ignored if a sleep signal arrived in the last 30 s.

After each radar start nobody is tracked yet, so the component publishes
the empty states: presence, motion and posture off or `none`, and
`people_count`, every `zone_people_count`, `peak_people_count` and
`new_tracks_count` at 0. The radar sends those counts only on a change,
so a room empty since the start would otherwise never get a value.

Some values have no reading for a while, and Home Assistant shows them as
Unknown:

- `heart_rate`, `respiration_rate`, `heart_rate_deviation` and
  `sleep_event` outside Sleep Monitoring, and the vitals while nobody is in
  bed;
- `walking_distance` until its first report, about 30 minutes after the
  radar starts (every 12,000 frames);
- `people_entries` and `dwell_time` until the radar's first 30-minute
  report.

[examples/fp2-dashboard.yaml](../examples/fp2-dashboard.yaml) shows these
tiles without the Unknown line.

Outside a zone the radar loses a person who sits still after 7 to 28 seconds,
and presence goes off. The experimental [Room Occupancy](room-occupancy.md) is a
component of its own that remembers them, and notices when they walk out.

### Counting more than one person

Every count comes from the radar's own tracker: up to 10 people, and the
component passes on every target the radar reports. When two people read as
one, the radar didn't track the second. Its rules are fixed in its firmware
and no setting changes them
([firmware.md](firmware.md#fw1-tracking-zone-detection)), but the setup makes
a big difference:

- **Draw a zone over every seat and bed, at `high` sensitivity** (or with a
  `type` such as `sofa_area` or `bed`). Outside every zone, a still person
  who gives the radar no points for about 7.5 s (12 s when alone, up to 28 s
  with entrances) is dropped. In a zone at `high` they stay tracked while they
  move now and then (points in 1% of the last minute).
- **Arrive one at a time, and apart.** A second person is picked up only
  more than about 1.2 m from someone already tracked, and only once they
  have moved 0.5 m within about 2 s. Two people walking in together, or
  side by side, often read as one. Someone who sits down right next to a
  tracked person and loses their track isn't picked up again until they
  get up and move away.
- **Near the sensor, people at the same distance merge.** While a tracked
  person is within 2 m to either side and 3 m out, the radar also gives that
  person moving points at the same distance from the sensor (±0.5 m), even
  well to the side.
- **Someone behind another person,** as seen from the sensor, is hidden until
  they step out of that line of sight and move 1 m. Radar build 100 doesn't
  report a hidden person at all; build 99 did.
- **After about an hour of sitting perfectly still** with nobody within
  1 m, the radar treats the person as a ghost: it drops the track and learns
  that spot as background. Points weaker than what it learned there can then
  no longer start a track. A `bed` zone is exempt. Calibrate Interference
  relearns that background, so run it with the room empty.

The experimental [people tracker](people-tracker.md) is a component of its own
that counts people by itself, from every single point the radar sees. It keeps
people apart who stand or sit near each other.

### Report enables

The radar sends some reports only when asked. The component asks only for
those an entity uses:

| Configured | Enabled | Reports |
|------------|---------|---------|
| `people_count` or `peak_people_count` | 0x0162 | 0x0164, 0x0165 (and 0x0175, logged) |
| `new_tracks_count` or `people_entries` | 0x0158 | 0x0166 and 0x0155 entries |
| `dwell_time` (or `dwell_time_enable: true`) | 0x0172 | 0x0155 dwell time |
| any zone `posture`, `primary_posture`, or `occupancy_heatmap` | 0x0157 | 0x0154, and real posture values in 0x0117 |
| `pet_filter_switch` turned on | 0x0163 | Pet and non-human filtering; off at boot |

While 0x0163 is on, the radar holds presence sensitivity at high and refuses
any other value. Turning `pet_filter_switch` on, the component sends
`presence_sensitivity` (0x0111) first, so the radar saves it; turning it off,
it sends 0x0111 again after 0x0163, so your setting comes back. Presence and
motion once stopped reporting with all four report-enables on, and 0x0163 is
the suspected cause. If that happens on your unit, turn the filter off or set
`disable_extended_reports: true`, which forces 0x0157, 0x0158, 0x0162 and
0x0163 FALSE (the switch then stays off). The card shows posture icons only while
posture reports are on. The radar's location tracking (0x0112) is on in every
mode except Fall Detection, whatever **Report Targets** says.

## Radar init and watchdog

- **Init.** The radar's first heartbeat after a reset comes from its boot
  code, before it is ready. The component sends its settings once, at the
  next heartbeat, once the radar is running (about 3 s after a reset).
  `radar_state` shows `Ready` when the radar has acknowledged them all, under
  a second later. Once per radar boot it publishes the first states: what the
  radar has reported by then, and "no occupancy" for the rest
  ([protocol.md](protocol.md#component)).
- **Watchdog.** If no radar frame arrives for 60 s, the component resets the
  radar (needs `radar_reset_pin`) and re-runs init. After three tries it
  reports `Lost` and retries every 10 minutes. Without a reset pin it only
  reports `Lost`. It runs in every mode and pauses while a debug-port client
  has raw mode on.
- **Somebody who keeps still** is away after every start of the radar: a power
  cut, **Reset Radar**, a mode change or the watchdog. The radar starts with an
  empty memory and finds only people who move, so presence goes off and comes
  back at their next movement.

### When the radar is lost

While `radar_state` is `Lost`, nobody can tell whether the room is empty, so
presence reads *unknown*. `presence_when_lost` changes that:

| Value | Presence, motion and approach | People counts, target speed and SNR |
|-------|-------------------------------|-------------------------------------|
| `unknown` (default) | Unknown | Unknown |
| `off` | Off | 0 |
| `keep` | Last state: a room where somebody was stays occupied | Last value |

- `unknown` and `off` also empty the target list and set the postures to
  `none`. A fall alarm stays: only the radar ends it.
- When the radar answers again, presence is off until it reports somebody.
- In Sleep Monitoring presence goes off sooner, after 60 s without a signal.
- [Fine zones](#fine-zones) go off 3 s after the last report, also with `keep`.
  With `unknown` they are unknown too while it is `Lost`.
- **`unknown` reaches only Home Assistant,** where the card says Unknown. MQTT,
  the sensor's own web page and automations on the sensor keep the last state.
  In Home Assistant, an automation that waits for `off` doesn't run: to switch
  something off then, or to get a message, trigger on Radar State changing to
  `Lost`. The HomeKit bridge shows the room as empty.
- **`off` works everywhere,** but the lights also go out over somebody who is
  still there.

## Debugging

Leave these off on a working device.

| Option | Effect |
|--------|--------|
| `debug_mode: true` | Logs each frame sent and received, ACKs, the grids sent, the command queue and the radar's own debug strings (0x0201) |
| `radar_debug_switch:` | A switch that has the radar explain what its tracker does, such as why it dropped somebody. See [Radar debug text](#radar-debug-text) |
| `debug_port:` | An encrypted TCP port with live targets and events, raw radar traffic and raw accelerometer samples, and, if allowed, radar commands. See [Debug port](#debug-port) |

### Radar debug text

```yaml
aqara_fp2:
  radar_debug_switch:
    name: "Radar Debug Text"  # off after every boot (restore_mode: ALWAYS_OFF)
  radar_debug_sensor:         # optional: for the radar viewer card
    name: "Radar Debug Data"
  radar_debug_points: true    # optional, experimental: every single echo
```

To watch it in Home Assistant, as a map and as a log, add the
[radar viewer](dashboard.md#radar-viewer) card. It turns the switch on while it
is open and off when it goes. The rest of this section is about reading the
text without the card.

The switch needs the **Zone Detection** operating mode on radar firmware build
99 or 100, and `radar_reset_pin`. Anywhere else it turns itself off again, and
the log says why.

While it is on, the radar sends its own debug text next to its normal reports:
presence, zones and people counts keep working. The ESPHome log then shows:

- **Why tracks come and go** (level INFO), as it happens. A new track has six
  lines, from its first points to `Pose`. When the radar deletes a track it
  says why, in Chinese, and the component translates it, for example:

  ```
  Radar: Deleted a new track: it moved too few times
  Radar: Deleted a target at an entrance
  ```

- **What the radar sees** (level DEBUG), once a second: the number of moving
  (`dynamic`) and still (`static`) points, then two lines for each track. `x`
  and `y` are in metres from the sensor, `snr` is the signal strength. A track
  without points for a while is dropped.

  ```
  Radar: dynamic point num=4 static point num=24
  Radar: TID:  3 UID:2 x:-0.68 y:2.26 snr=  1612,zone= 1
  Radar: TID:  3 UID:2 Dynamic:  4 Static:  3 State:255
  ```

For every line of every radar frame (one each 150 ms), use the radar viewer or
the [debug port's](#debug-port) `text` channel. While the viewer is open,
ESPHome's log also shows each frame as a state of **Radar Debug Data**.

**Raw points** (`radar_debug_points`, experimental). The radar also sends every
echo it picks out of a frame, with its place, speed and strength, for the
viewer's [Echoes](dashboard.md#echoes) view. In the text each frame then has a
line `Points <frame> <moving> <still> <data>`. It takes eight more changed bytes
in the radar's memory, and presence, zones and people counts go on with it. So
far it has been tried on two sensors, one with each of the two builds, for
minutes at a time.

The switch doesn't change what the radar detects, and it writes nothing to the
radar's flash. The radar can send its text to the ESP32 or its reports, but not
both, so the component changes two bytes in the radar's working memory (ten
with the raw points). A restart of the radar undoes that. Until then the radar doesn't save its
settings, which changes nothing for you: the component sends them again at every
start. The component also turns the text on again when the radar restarts, and
off before it updates the radar's firmware.
([How it works](protocol.md#radar-debug-text-0x0901))

### Debug port

```yaml
aqara_fp2:
  debug_port:
    port: 6060            # default
    commands: false       # default; true allows TX, MODE RAW|NORMAL, RESET RADAR, REBOOT ESP
    # key: "…"            # default: the api: encryption: key:
    switch:
      name: "Debug Port"  # off after every boot (restore_mode: ALWAYS_OFF)
```

- **Off by default, twice.** Without a `debug_port:` block nothing is built.
  With one, the **Debug Port** switch (a Configuration entity) opens and
  closes the listener, and it is off after every boot. Turning it off drops
  every client. To keep it on across reboots, set the switch's
  `restore_mode`.
- **Authentication and encryption.** The port uses the same Noise handshake
  as the ESPHome native API (`Noise_NNpsk0_25519_ChaChaPoly_SHA256`), keyed
  with the API encryption key unless `key:` gives it its own. A client without
  the key is disconnected and gets nothing; everything after the handshake is
  encrypted. The build refuses a `debug_port` without `api: encryption:`. Up
  to two clients; each must finish the handshake within 5 s. One that
  disappears without closing the connection, such as a laptop that goes to
  sleep, is dropped after about a minute.
- **Read-only unless you allow commands.** `STATUS`, `HELP`, `SUB` and `UNSUB`
  always work. `commands: true` adds `TX <hex>` (raw bytes to the radar),
  `MODE RAW` / `MODE NORMAL` (the client takes over the radar UART: the
  component stops decoding it, sends nothing of its own and the watchdog
  pauses, until `MODE NORMAL` or the last client leaves), `RESET RADAR` and
  `REBOOT ESP`. Commands made meanwhile, from Home Assistant or the card, wait
  in the queue and go to the radar when raw mode ends.
- **Channels.** A client starts with `targets` and `events`; `SUB raw,accel`
  and `UNSUB all` change that.
  - `targets`: every 0x0117 target frame, unthrottled.
  - `events`: presence, motion, zone presence and motion, people counts,
    posture, vitals, radar temperature and the radar's debug strings.
  - `raw`: every byte from the radar (`{"type":"rx","hex":"…"}`) and every
    frame the component sends (`"tx"`).
  - `accel`: raw accelerometer samples at 100 Hz. The accelerometer reads at
    that rate only while a client takes this channel.
  - `text`: every line of the radar's debug text, while
    [`radar_debug_switch`](#radar-debug-text) is on.
- **Client.** `scripts/fp2_debug.py` needs the `noiseprotocol` package, which
  ESPHome installs:

  ```bash
  # targets and events as JSON lines, key from your ESPHome secrets
  scripts/fp2_debug.py fp2-office.local --secrets secrets.yaml
  # raw radar bytes in the old telnet text format, plus a status line
  scripts/fp2_debug.py fp2-office.local --key-file key.txt --channels raw --text --cmd STATUS
  # tools written for the old telnet bridge: point them at 127.0.0.1:6666
  scripts/fp2_debug.py fp2-office.local --key-file key.txt --bridge 127.0.0.1:6666
  ```

  The protocol, for writing your own client, is in
  [development.md](development.md#debug-port-protocol).

`telnet_port` (until v2.2.0) is replaced by `debug_port`, as are
`radar_stream_port` and `accel_stream_port`, which were never released. A
config that still has any of them fails to validate with a pointer here.

