# Stock firmware internals

How Aqara's stock firmware works on both chips of the FP2: the ESP32 app and
the three radar images. It is a reference for contributors who need to check
the component's behaviour against stock. Wire formats are in
[protocol.md](protocol.md), radar updates in [radar-ota.md](radar-ota.md), and
the methods behind these findings in
[reverse-engineering.md](reverse-engineering.md).

Status labels: **CONFIRMED** = read in the code; **LIKELY** = strong
inference, not yet seen on a device; **UNVERIFIED** = from strings or older
notes; **OPEN** = unknown. ESP32 addresses refer to app v1.3.3 (`aqara_fw1`).
Radar addresses are real load addresses in the `/radar/` Ghidra programs; old
base-0 addresses are converted in [radar-address-map.md](radar-address-map.md).

## Overview

The FP2 runs two independent firmwares. This project replaces only the ESP32
app; the radar keeps Aqara's stock firmware.

```
 IWR6843AOP radar                       ESP32                        Home Assistant
 ────────────────                       ─────                        ──────────────
 mmWave front end                       frame decoder
 → FFT, CFAR, GTrack                    (CRC, ACK, dispatch)
   0x0117 target records  ──┐                 ├──► targets, per-zone people counts
   0x0104 / 0x0103        ──┤                 ├──► presence / motion
   0x0142 / 0x0115        ──┤  UART           ├──► zone presence / zone motion
   0x0164 live total      ──┼─ 890 kbaud ───► ├──► people count
   0x0121 fall (FW2)      ──┤                 ├──► fall
   0x0159, 0x0161… (FW3)  ──┤                 ├──► vitals, sleep state
   0x0128, 0x0102         ──┘                 └──► temperature, version, watchdog
        ◄── reverse reads 0x0143 / 0x0120 (orientation, tilt)
 OPT3001  (I2C 0x44) ─────────────────► lux
 da218B   (I2C 0x27) ─────────────────► orientation (answers 0x0143 / 0x0120)
```

## ESP32 stock app

### Build

| Item | Value |
|------|-------|
| Active slot | `aqara_fw1` (ota_0, 0x20000): app **v1.3.3** |
| Other slot | `aqara_fw2` (ota_1): **v1.3.2**, byte-identical code; DROM strings sit 0x2DE0 lower |
| SDK | **ESP-IDF v4.4.6** (Wi-Fi/PHY blob versions match; PHY `Aug 16 2023`). `idf_ver` is a private commit, `b48ac7fc-dirty` |
| Build | idf.py, `-Og`, PSRAM with the memw cache workaround and the `esp32-psram` newlib; built Jul 8 2025 |
| Other | Apple HomeKit ADK (`apple-homekit-adk/`); model `lumi.motion.agl001` |

Source paths from strings: `apps/master/master.c`,
`apps/user/hal/acceleration_ambinent_light.c` (accelerometer and OPT3001),
`apps/user/hal/radar.c`, `apps/user/ota/ota.c`, `apps/user/ota/radar_ota.c`,
`apps/user/ota/xmodem.c`, `led.c`. The partition table is in
[hardware.md](hardware.md); the `fctry` factory partition is described in
[factory-data.md](factory-data.md).

### What stock exposes

HomeKit gets binary `Occupancy Detected` per zone and a light level. The
Aqara cloud (`rpc-ger.aqara.com`, `aiot-rpc-usa.aqara.com`) gets person
counts and per-zone statistics. mDNS advertises `_hap._tcp` and
`_aqara-setup._tcp`. Counts never reach HomeKit, which is why this project
exists.

### Cloud link and firmware updates

- **Transport:**
  - TCP, with a 2-byte big-endian length before an RFC 7252 CoAP message
    (8-byte token). There is no TLS.
  - Payloads are AES-128-CBC encrypted with the unit's `fctry` `key`. The
    Uri-Query option uses a firmware-wide constant key (DROM `0x3f42c4fc`).
  - The first connection goes to NVS `aiot/country_domain`, port 5050. Its
    reply names the broker IP and port; port 11111 has been seen
    (`0x4012dd34`, `0x4012ee6c`).
  - (CONFIRMED, from a read-only review.)
- **Identity:**
  - The model is `lumi.motion.agl001`. The DID is `lumi1.` plus the `fctry`
    `mac` in lower case (`0x400db2f0`).
  - The token comes from binding through the phone app
    (`/v1.0/lumi/dev/connect/gateway`, `0x40130b44`) and is refreshed once
    per boot.
  - The query's `sign` is an MD5 of the payload, not a keyed MAC.
- **Version report:** on connect, `/lumi/dev/info/upload` (`0x401306f8`)
  sends the `%s_%04d.%04d` version string, including the radar build
  ([radar-firmware-versions.md](radar-firmware-versions.md)).
- **Leaving the account:** holding the button for 10 s (`0x400dc4bc`) sends
  `/lumi/dev/unbind/gateway` with the DID, if the unit is bound
  (`0x400dc444` → `0x4012dcd0` → `0x40130768`).
  - It goes out once, and only if the broker connection is up. The unit then
    forgets its token and restarts 1 s later, without waiting for an answer.
  - So a unit that is offline at that moment should stay on the account
    (LIKELY: read in the firmware, not tried).
- **Updates are push-only (CONFIRMED):**
  - The unit never asks for firmware. The cloud sends
    `/v1.0/lumi/dev/ota/upgrade/firmware` (handler `0x4012fff8`) with one
    `sDev` entry whose `firmware[]` lists `firmwareType`, `filePath`,
    `firmwareVersion`, `fileSize` and `firmwareMd5`.
  - Only two types are accepted:
    - `main` is the ESP32 app, installed first through esp_ota;
    - `zigbee` is the radar image, written raw to `mcu_ota` from offset 0 and
      then sent to the radar over XMODEM.
  - `filePath` is fetched as-is with esp_http_client, with no extra headers.
    Certificate verification is LIKELY off.
  - The download is repeated, up to 10 times, until the *recorded* progress is
    exactly 100 (`0x400e9918`). Progress is recorded per 10 KB written, and
    only when it is at least 10 points above the last record (`0x400e9504`),
    so an image whose last record falls between 91 and 99 is downloaded ten
    times. Later downloads only add bytes past those already written.
  - Then the image is verified and the boot slot set, before size and MD5 are
    compared (`0x400e68f4`). The size compared is the one at the last progress
    record. The unit reboots either way.
- **Where the files live:** the Aqara app's API returns the same files' URLs
  on `cdn.aqara.com`, with MD5 and release notes, for devices on your account
  ([radar-firmware-versions.md](radar-firmware-versions.md#getting-official-images)).

### Protocol handling

- **Registration table** at DRAM `0x3FFB1158`: 139 entries of 32 bytes, each
  with a SubID, data type, allowed opcodes, a `radar_*` handler and a
  `cloud_*` relay (names at DROM `0x3f409d00`–`0x3f40a6c0`). The opcode
  dispatch table is at DROM `0x3f40a6cc`. Both are in
  [protocol.md](protocol.md).
- **Cloud write dispatcher** `HandleCloud_Write_Dispatcher` (`0x400e335c`):
  every WRITE the Aqara app asks for passes through it, with range checks
  (0x0123 clamped to 0–3, 0x0156 rejected when ≥ 2).
- **Resource IDs:** the `3.x.85` strings at DROM `0x3f40a6f4` and the
  registration `user_data` strings (`4.66.85`, `13.25.85`, …) are Aqara
  cloud resource IDs, not firmware versions.

### Startup (CONFIRMED)

Once per ESP boot, when the radar is ready, `after_radar_ready_poll`
(`0x400e62b0`) sends a configuration burst: 17 parameters through the cloud
write dispatcher, then the grids, the zones (0x0114 / 0x0151), 0x0152 and
0x0153 per zone, and the zone activation list 0x0202.
`lazy_read_and_publish_state` (`0x400e5c50`) also READs 0x0102, 0x0116 and
0x0128 while its cached copies are zero. It flags work mode 3 on a face-down
unit and mode 5 on anything else (mode 5 is probably a ceiling mount,
LIKELY).

The component's `emulate_stock` option skips the component's own burst in
Sleep Monitoring; stock's burst undercuts the reason for it (see
[Open questions](#open-questions)). The component's init sequence is in
[protocol.md](protocol.md).

### Runtime behaviour

All CONFIRMED:

- **Watchdog** (`FUN_400e6078`): if no 0x0102 heartbeat arrived during a 5 s
  tick, stock resets the radar, in every mode. The component waits 60 s.
- **Location reports time out:** the 0x0112 writer (`FUN_400e4e7c`) arms a
  150 s timer (`FUN_400df9e8` → `FUN_400de978` writes FALSE), so tracking
  only runs while the Aqara app is watching.
- **0x0152 zone type:** stock sends `(zone<<8)|index` into a 40-entry string
  table at `0x3f40afa0`. The component doesn't send it.
- **0x0203 sleep stage:** written once, only after three consecutive
  cloud-write failures (`FUN_400e5f78` counts, `FUN_400e5ebc` resets state),
  by `heartbeat_config_sync` (`0x400decd4`) on the next heartbeat if
  `sleep_report_enable == 1` or work mode is 9. The component never sends it.
- **Fall result:** 0x0121 goes through registration entry `0x3ffb13b8` to
  `radar_fall_detection` (`0x400e1e10`), which stores the raw byte. Only a
  new 0x0121 clears it; presence-off does not.

### Light sensor (OPT3001)

- **Init** (`FUN_400e8d24`): config `0xC610` (auto-range, 100 ms,
  continuous). The component uses `0xCE10` (800 ms, continuous).
- **LED interlock** (CONFIRMED): the lux task (`FUN_400e8c78`) runs every
  100 ms and reads the sensor (`FUN_400e8c60`) only while the status LED is
  off. On every LED change, `led.c` callback `FUN_400de620` →
  `FUN_400e8e74` → `FUN_400e80f0` → `FUN_400e80c0` restarts the count of
  samples to discard, and when the LED comes on it also empties the
  10-sample buffer. The lux value holds while the LED is lit. After the LED
  goes off, it changes only once 10 samples have been discarded and the
  buffer has refilled, about 2 s. The component does the same by default
  (`pause_lux_on_led: true`): it checks GPIO14, GPIO26 and GPIO27 in
  hardware, holds the value while any is lit and reads again 1.8 s after
  they turn off.
- **Per-sample processing** (`FUN_400e8238`, CONFIRMED, all in whole lux):

```
raw = (uint)(2^E * R) * 0.01                      // reg 0, truncated to whole lux
// the first 10 samples after boot or an LED change are discarded; then a 10-entry
// ring buffer, emptied when the LED comes on, must fill before x changes:
x = (>= 3 non-zero) ? (sum - max - min) / (n - 2) : sum / n
low_ok  = lux_low_max  != 0 && low_k  > 0          // k = int16 / 1000.0, b = int16 / 10.0
high_ok = lux_high_max != 0 && high_k > 0
if low_ok && high_ok: cal = (x > lux_low_max) ? x*high_k + high_b : x*low_k + low_b
elif high_ok:         cal = x*high_k + high_b;  if cal < lux_high_min: cal = x*3.855 + 1.4
elif low_ok:          cal = x*low_k + low_b;    if cal > lux_low_max:  cal = x*3.876 + 2.9
else:                 cal = x*3.855 + 1.4;      if cal > 160:          cal = x*3.876 + 2.9
cal = clamp(trunc(cal), 0, 83000)
```

- **Calibration** comes from `fctry` (`FUN_400e8f8c` reads the keys and
  starts k and b at 0.0). The built-in defaults (doubles at
  `0x400d1974`–`0x400d1980`) give uncalibrated units about 3.9× gain for the
  front window. `lux_low_min` is only logged. Keys and recovery:
  [factory-data.md](factory-data.md).
- **Output:** state+8 (struct `0x3ffb79a0`), getter `0x400e8d84`;
  `FUN_400e5de8` sends it to the cloud as `"%u"` (resource `0.4.85`), and
  HomeKit gets it as a float. The component's `aqara_fp2_accel` uses the
  same calibration, keeps fractional lux and doesn't filter.

### Accelerometer, button and LED

- **da218B:** init (`FUN_400e8d5c`) writes `0x0E` to register `0x11` and
  `0x40` to `0x0F`; per-axis offsets come from `fctry`. In `acc_data_deal`
  (`0x400e85a8`, CONFIRMED) an invalid reading holds the last orientation
  for up to 30 samples, and any valid reading resets the count. Stock answers
  the radar's reverse reads for 0x0143 DEVICE_DIRECTION (UINT8, `0x400e5318`)
  and 0x0120 tilt (UINT16, `0x400e5388`).
- **Button** (GPIO36, active-low): the factory-reset path (`FUN_400dc468` →
  `HandleWrite_0307_Gated` `0x400e6244`) sends 0x0307 = 1, most likely after
  10 presses (LIKELY).
- **LED:** RGB on GPIO14/26/27 (blue/red/green), active-low, LEDC PWM
  (`led_rgb`, `led_scene`, `led_scene_deal`, `led_onoff_callback`).
  `lux_acc_led_onoff` links LED brightness to ambient light.

## Radar images and modes

`mcu_ota` holds three TI `MSTR` multicore application containers, two SBL
containers and a `www.aqara.com` + CRC32 trailer. Every container's CRC32
checks out. In each `MSTR` header, word 1 is the file count and word 2 the
device ID (0x37). The byte layout is in [radar-ota.md](radar-ota.md).

| Image | Work mode | App in `mcu_ota` | Runs from QSPI | Built from |
|-------|-----------|------------------|----------------|------------|
| **FW1** Zone Detection | 3 (default) | 0x012000 (SBL at 0x000000) | 0x2D2000 | `../mss/`, `../dss/Peoplecount.c` |
| **FW2** Fall Detection | 8 | 0x0D2000 (SBL at 0x0C0000) | 0x392000 | `E:/workspace/update12/3d_people_counting_*/` |
| **FW3** Sleep Monitoring | 9 | 0x1A0000 (no SBL) | 0x460000 | TI mmWave Industrial Toolbox 4.11.0, `Vital_Signs_With_People_Tracking` lab |

Each app container holds an **MSS** (the Cortex-R4F application), a
**BSS** (TI's RF firmware: the identical 247,416-byte block, 0x3C678 bytes in
12 sections, in all three apps) and a **DSS** (C674x DSP code). Only FW1's
SBL has `SBL_WORK_MODE_OFFSET` and `SBL_SLEEP_ENABLE_OFFSET`. All three
images speak the same Aqara UART protocol (`communication.c`).

### Capabilities by image (from strings)

| Capability | FW1 | FW2 | FW3 |
|---|---|---|---|
| Aqara UART protocol, presence, zone / edge / interference, bed and overhead height config | Yes | Yes | Yes |
| Basic people counting (`Peoplecount.c`), fall area, background learning | Yes | — | — |
| Fall detection with DSP scoring (`score: %f`), height estimation (`median_height`), `fallRecognize` | — | Yes | — |
| 3D people counting | — | Yes | Yes |
| Vital signs chain, heart and breath rate, sleep stages (`sleep tid:%d`) | — | — | Yes |
| Capon3D beamforming with HWA acceleration | — | — | Yes |

FW2's "Deep learning layer L3 data" is a small custom network (about nine
layers; `mylayer[].output_data`, `wide`, `high`, `outchannels`) with no ML
framework. It looks like a shallow fall/posture classifier.

### Modes

| App mode | Work mode | Image | Mount | People | Notes |
|----------|-----------|-------|-------|--------|-------|
| Zone Detection | 3 | FW1 | Wall or corner | Many | Presence, motion, zones, counts |
| Fall Detection | 8 | FW2 | Ceiling | One | Fall events; the component writes 0x0112 = 0 (no targets) |
| Fall + Positioning | 8 | FW2 | Ceiling | One | Fall events plus targets; the component writes 0x0112 = 1 |
| Sleep Monitoring | 9 | FW3 | Bedside | One | Heart rate, respiration, sleep state |
| (ceiling mount) | 5 | FW1 | Ceiling | — | Set by stock for a unit that isn't face-down (LIKELY) |

Sleep and presence modes are mutually exclusive: they use different chirp
configurations and different DSP code. The user-facing view of the modes is
in [configuration.md](configuration.md).

## Mode switching

All three images are resident in the radar's QSPI flash, so switching modes
never needs a radar OTA.

1. The ESP writes WORK_MODE (0x0116) = 3, 8 or 9.
2. The radar's handler (FW1 `0x13e44`, FW3 `0x16ec0`) saves the mode to the
   boot-parameter table at QSPI 0x30000 and restarts. In FW1, modes 3 and 5
   also clear `sleep_report_enable`; mode 9 does not.
3. The first bootloader starts the update file's SBL. That SBL (main at
   `0x850`) reads byte 2 of the table and boots 0x460000
   for mode 9, 0x392000 for mode 8, and 0x2D2000 otherwise. If an image fails
   to load, it boots a backup (see [radar-ota.md](radar-ota.md)).

- **Only work mode 9 reaches FW3.** The SBL's other FW3 branch (byte 4,
  sleep enable, = 1) is dead: nothing writes its source `cfg+0xb6c`
  non-zero. 0x0156 SLEEP_REPORT_ENABLE is a no-op in FW3 (logger-only
  handler `0x1fca0`). FW1's boot check `0x2587c` forces mode 9 when
  `sleep_report_enable` is 1 (UNVERIFIED at the real address).
- **ACKs don't change the mode.** FW1 `FUN_00025ea4` is TI mmWaveLink's
  message-class mapper, not a SubID-to-mode mapper.

## Radar boot and persistence (CONFIRMED)

- **Boot** (FW1 init task `FUN_0000a500`): the radar loads its RX phase
  calibration, pushes sensitivity to the DSS, sends one reverse read each
  for 0x0120 and 0x0143, then starts. It needs nothing from the ESP to
  report. It asks for 0x0143 again every 240 frames (450 in FW3) but never
  asks for 0x0120 again, so tilt compensation stays 0 if that first read
  goes unanswered.
- **Persistence:** every config handler compares the new value with the
  stored one and saves only on a change, 30 frames later. The whole
  3000-byte block goes to QSPI 0x31000 (FW1 `0x21310`); grids have their own
  save flags; 0x0112 is saved with the block. Re-sending identical values at
  each boot causes no flash wear.
- **Factory reset** (0x0307, FW1 `0x13424`): erases the config sectors
  0x31000–0x35000, sets the boot parameters to mode 3 with sleep disabled,
  then soft-resets.
- **Production-test reads.** Never READ 0x0302–0x0306 on a working unit.
  Their FW1 handlers (`0x25d14` and others) set `cfg+0x587` = 1, which stops
  the 0x0102 heartbeat and 0x0128 temperature. 0x0306 also sets test mode 2
  and forces DSS sensitivity 3. `cfg+0x587` is in the saved config block, but
  the boot code clears it (`0x2924`), so a radar restart ends test mode.
- **Frames and heartbeat:** FW3 runs 70 ms frames (CONFIRMED,
  `frameCfg 0 2 48 0 70.00` at FW3 MSS `0x3033c`) and FW1 150 ms (LIKELY,
  from a `frameCfg` string and the 0.15 s dwell factor). Every image sends
  0x0102 every few frames; FW3 every 15 frames at the top of its per-frame
  function (`0x6d66`–`0x6d7c`), whether or not anyone is in bed.

## FW1 tracking (Zone Detection)

Why two people can read as one. Read from FW1 build 99 (`fw1_mode3_mss`) on
2026-12-01, with the changed functions checked in build 100: allocation
(`0x4b4c`), association (`0x6834`) and the track update (`0x100`) are the
same code in both; the track state machine (b99 `0x16d8`, b100 `0x2884`) and
the report (b99 `0xb6e4`, b100 `0xbb24`) differ as noted. CONFIRMED in the
code unless marked; the living-room history below fits it.

FW1 runs Aqara's own build of TI's GTrack (`../mss/gtrack/src/gtrack.c`),
created at boot by `0xc0c4` with fixed values: 10 tracks, 130 points. No
SubID writes the tracker's values. 0x0111 goes only to the DSS
(`0x22668`, message `0xfeed0006`), so it changes how many points are
detected, not how they are tracked. Each frame `0x5b60` filters the points
against the background map, then associates, updates, allocates and manages
the tracks, and `0x7fa8` sends what comes out. 0x0117 is built (`0x12ff4`)
from the tracker's full output, before the target filter (`0x20a98`), so a
0x0117 with one record means the tracker had one track.

### A new track

- **Free points only.** Every point within 1.2 m of a track's predicted
  position (tracker +0x64) is marked as taken and can't seed a new track,
  and so are the points a track claims (below) and the points in a full
  background cell.
- **Not next to a confirmed person.** No track starts within 1.0 m of a
  confirmed track (`0x215f4`).
- **Enough points.** The seed needs, within 1 m, at least 2 moving and 4
  still points (6 still when someone is already tracked and the seed is
  within 2 m to the side and 7 m out, outside entrance and interference
  cells). A frame with no still points allocates nothing.
- **One per frame,** and none on every 10th frame.
- **The first person in an empty room needs no proof:** the next frame with a
  point confirms them (`0x774`), unless they are in an excluded cell, or an
  entrance grid is in force and they weren't first seen at an entrance.
  Everyone else does:
- **Proof in 15 frames (about 2.2 s, `0x14250`):** points in at least 3
  frames (7 once it is 8 frames old), and a move of at least 0.5 m from where
  it started, unless it starts at a spot remembered from an earlier track.
  A new track that fails is deleted at frame 15.
- **An entrance grid, drawn or learned, sets the proof:** 2 points (3 if
  someone is tracked) for a track that starts at an entrance, but 5 in 7 frames
  and a move of 1 m, or 12 and 0.5 m, for one that starts elsewhere.
- **"At an entrance"** means: the cell where the track starts is an entrance,
  or one of the four places 1 m to the side **and** 1 m nearer or further is.
  So an entrance reaches 1 m into the room, but one drawn 1 m wide misses the
  1 m straight in front of the door, and one that is a single cell (0.5 m) deep
  misses the 0.5 m right behind it, however wide it is. Drawn 2 m wide and 1 m
  deep it has no gap.

Frames with points until a person is reported, from running build 99 in an
emulator with made-up points (a frame is 149 ms):

| Entrance grid | First seen | Walking speed | Alone | Someone else is tracked |
|---------------|------------|---------------|-------|-------------------------|
| none | anywhere | 1.2 / 0.7 / 0.3 m/s | 2 | 5–6 / 7–8 / 12–15 |
| none | anywhere | stands still | 2 | never |
| set | at an entrance | any | 2 | 4 |
| set | elsewhere | 1.2 / 0.7 / 0.3 m/s | 7 / 12 / 12–15 | 8 / 13 / 13–15 |
| set | elsewhere | stands still | never | never |

So entrances that miss the place where people come into view make them appear
up to 2 s later. Draw them at least 2 m wide, to both sides of the door, and two
cells (1 m) deep, the doorway and the cell beyond it: cells outside the room
cost nothing.

### Which points a track takes (`0x6834`)

Points are first grouped into clusters of neighbouring 0.5 m cells. A track
takes a point that is within its 1 m gate, or in the same cluster as the
track, or, **while the track is within 2 m to either side and 3 m out from
the sensor, any moving point at the same range from the sensor (±0.5 m)**.
Each point then goes to the track it fits best, scored against the track's
covariance (a χ² gate of 36). So while one person is tracked near the sensor,
a second person moving at the same distance from it feeds the first track
and never gets free points of their own.

### Hidden behind someone (`0x1cd44`)

A new track whose line of sight to the sensor passes within 0.5 m of a
closer, confirmed and moving person is marked hidden (t+0x287 = 0). It
becomes visible once its line of sight is clear of every confirmed person by
1.0 m and it has moved 1 m since. **Build 100 never reports a hidden track;**
build 99 still reported one in the normal track state. That is the
"dying tracks need an extra flag" change noted in
[radar-firmware-versions.md](radar-firmware-versions.md#build-100-compared-with-99).

### When a track is dropped

A track that gets no points (dynamic or still) for 50 frames, about 7.5 s,
is due for deletion when two or more people are tracked, or after 80 frames,
about 12 s, when it is alone. In an entrance cell it goes after 21 frames
(3.1 s), whatever the zone. What saves it elsewhere:

- **Inside a zone,** a keep-alive based on how often it had points over a
  long window, set by the zone's sensitivity (0x0151, cfg+0x5bc). The
  windows and the share of frames that must have had points, for a person
  who walked into the zone:

  | Zone sensitivity | Window | Needs points in |
  |------------------|--------|-----------------|
  | 1 low | 80 frames (12 s) | 10% |
  | 2 medium | 200 frames (30 s) | 5% |
  | 3 high | 400 frames (60 s) | 1% |

  A track born in the zone uses its own window (80 frames at the start,
  growing with movement toward 200, 400 or 2,000 frames by the zone's
  sensitivity) and 10%. With an entrance grid, a person first seen at an
  entrance gets 200, 400 or 2,000 frames and 5%, 1% or 0.5%. A window that
  isn't full yet counts as good, so a young track lasts longer than this. In an
  emulator, someone who fell silent after 20 s in a zone at high sensitivity
  was dropped after 86 s, after 70 s in it after 261 s.
- **Zone type 39 (Bed, 0x0152)** at zone sensitivity 3 keeps a person who
  walked in, whatever the window says.
- **Outside every zone** nothing saves it, unless another confirmed person
  in the same zone (zone 0 counts) is within 2 m, or an entrance grid is in
  force and it had points in 5% of the last 200 frames.

**Walking out into an excluded area** doesn't end a track. The radar goes on
reporting the last place in front of the excluded cells (`0xb6e4`), usually
with the speed it had there, and if that
is in a zone, the zone's keep-alive applies: 60 s at high sensitivity in the
emulator, and 74 s on a device after someone had left through a door at the end
of the zone. An entrance ends the track there too, because the two grids may
overlap: with entrances over the doorway and the first metre of excluded cells
beyond it, 5 s in the emulator.

**Put back to an old place.** The radar can also move someone who is leaving
back to where they last stood (`0x10aac`, debug text `Recover Old Position`).
It takes three things: they had stayed within 0.5 m of that place for a while,
they are on their way from it but no more than 1.5 m away, and another track
comes within 0.3 m of them for 3 frames. A track that was never reported will
do, such as a door that opens. Farther away, or after 40 frames (6 s), the radar
lets the old place go.
If no points follow, the records repeat the old place with speed 0 for as long
as the zone keeps it alive: in the emulator 58 s at high sensitivity, and nearly
5 minutes with an entrance grid. Seen on a device: someone who had left through
a door stood 1.5 m back in the room for 74 s. A long step back straight after a
long step, then speed 0, gives it away.

So a person who sits still outside every zone is gone after 12 s when they are
alone, after 7.5 s when someone else is tracked too, and after up to 28 s with an
entrance grid in force. Seen on a device on 2026-12-30, in a room without zones
or entrances: all four tracks ended 13 to 15 s after their last record with a
speed (records come every 0.75 s). A zone over the whole room prevents it.

On 2026-12-01 every track lost in the living room was outside its one zone
(Sofa, then at medium) when it went, 7–12 s after the person settled. The
person tracked in the Sofa zone stayed tracked all evening.

### Still for an hour (the background map)

The tracker keeps a background map of 320 cells (`0x5b60`). It is learned
for 80 frames after Calibrate Interference **and after Reset Absence**
(`0x26a74`) and saved to flash. Each cell keeps the largest number of points
it had in a frame, and their SNR; one with points in more than 64 of the frames
is full. From then on that many points, if no stronger, are dropped there in
every frame, and a point in a full cell can't seed a track.

A track that stays within 0.15 m for 24,000 frames (about an hour) is treated
as a ghost: it is deleted, unless another confirmed person in the same zone
is within 2 m, and, when nobody is within 1 m of it, its cell is added to the
background map until the radar restarts. A Bed zone (type 39) is exempt. So
expect a person who sat perfectly still for an hour to drop out.

**Run Calibrate Interference and Reset Absence only with the room empty.** A
person who is there is learned as background, and the radar doesn't see them on
that spot any more, also after a restart. In an emulator, someone who stayed on
their chair was lost for good 24 s after Reset Absence. No WRITE clears the map.
Learning it again does, with the room empty for 12 s and no radar restart for
17 s.

### Delete False Targets

0x0160 with a track slot deletes that track if it is a confirmed, visible
person (`0x14638`). If it was the only one, the radar reports an empty room
with its next frame.

**For any other track, one just found for instance, FW1 hangs** (CONFIRMED in
the code of builds 99 and 100). Its loop over the tracks goes back to the
start without moving on (`0x147ec`), in the task that receives commands
(`0x1f2b1`, priority 4), which the tracker (`0x1a2bd`, priority 3) can't
interrupt. The radar sends nothing more until it is reset; the component's
watchdog does that after 60 s. A slot without a track does no harm.

So the component deletes a track only in the moment after a target report
(0x0117) that shows it. The radar reports only tracks it can delete, 2–36 ms
into its 149 ms frame, and the tracker doesn't run again before the next one.
Its debug text and raw points, while they are on, come before the report. At
89 bytes per ms and with 100 points that makes the report about 30 ms later. A
command that can't go out within 60 ms is dropped, and none is repeated: half a
second later the slot may belong to a new track. The **Delete False Targets**
button deletes everybody in this way, one with each report, real people
included. Without an entrance grid, drawn or learned, they are back as soon as
one frame has enough points of them, sitting or not. With one, or while someone
else is tracked, they must move 0.5 to 1 m first.

FW2 deletes every track, whatever the value (`0x1eed0` → `0x1c344`). FW3 only
logs the command (`0x2e52c`).

## FW3 sleep and vital signs

### Pipeline

FW3 comes from TI's `Vital_Signs_With_People_Tracking` lab (source paths
include `capon3d_vitalsigns/src/objectdetection.c`,
`objdetrangehwa_vitalsigns/src/objdetrangehwa.c`, `dss_main.c`, `mss_main.c`,
`pcount3D_cli.c`). The pipeline:

1. **DSS:** range FFT (HWA), 2D Capon beamforming
   (`RADARDEMO_aoaEst2DCaponBF`), dynamic and static CFAR, point cloud
   (range, angle, Doppler, SNR).
2. **MSS:** GTrack (`src/gtrack_module.c`, FW3 MSS `0x298ac`; allocation
   `FUN_00008f9c`).
3. **MSS:** the task loop `0x2adc4` reads the vital-sign results from the
   `VS_Data_MSS2DSS` shared struct and calls the emitter `0x6d2c` every
   frame.

The DSS is C674x code, which Ghidra can only load as data (entry
`0x7F5FE0`). TI's older `oddemo_heatmap` vital-signs code, with row-noise
self-calibration, is not the lineage Aqara used. The MSS runs these
hard-coded CLI commands at boot (from strings):

```
sensorPosition 2 0 0                       # 2 m high, az 0°, el 0°
staticBoundaryBox -1.5 1.5 0 2.5 -3 3
presenceBoundaryBox -1.5 1.5 0 2.5 -3 3
boundaryBox -2 2 0 3 -3 3                  # tracking box: x ±2 m, y 0–3 m
fovCfg -1 70.0 20.0
dynamicRACfarCfg -1 3 4 2 2 8 12 4 12 5.00 8.00 0.40 1 1
staticRACfarCfg  -1 6 2 2 2 8 8 6 4 8.00 15.00 0.30 0 0
dynamic2DAngleCfg -1 1.5 0.0300 1 0 1 0.30 0.85 8.00
dynamicRangeAngleCfg -1 0.75 0.0010 1 0
allocationParam 20 100 0.1 10 0.5 20       # snrThre snrThrObscured velocityThre pointsThre maxDistThre maxVelThre
stateParam 2 50 50 900 50 9000             # det2active det2free active2free static2free exit2free sleep2free
gatingParam 3 2 2 3 4
trackingCfg 1 2 800 1 46 96 70
vitalsign 15 300
fineMotionCfg -1 1
```

### Track allocation gate (CONFIRMED)

Only points with non-zero Doppler count towards a new track. A track needs:

- at least `pointsThre` (10) such points;
- |centroid Doppler| ≥ 0.1 m/s;
- SNR above `snrThre` × (6/r)⁴, so the threshold scales with range.

A person lying still has a radial velocity of about 0, so FW3 never
allocates a track for someone who is already still in bed. Once a track
exists, the timers keep it: `static2free` = 900 frames ≈ 63 s and
`sleep2free` = 9000 frames ≈ 10.5 min, at 70 ms per frame. So the sleeper
must move into the bed after FW3 has booted. The setup steps are in
[configuration.md](configuration.md). No SubID is known that changes
`allocationParam` at run time (OPEN).

### What FW3 sends

| Report | Condition |
|--------|-----------|
| 0x0102 heartbeat | Every 15 frames, always |
| 0x0159 vitals | A 12-byte record with HR and BR as direct bpm bytes, ungated once a track exists (about every 6 s) |
| 0x0117 targets | One 14-byte target record when `cfg+0xb8` = 1 (0x0112), a rate-limit counter > 15 (reset on each send, so about every 1.1 s) and the target count (`0x0802ba24`) ≠ 0. **No HR/BR.** A count-0 frame (`0x2dce8`) when the sleeper leaves |
| 0x0161 / 0x0167 / 0x0171 / 0x0176 | Sleep state (0 awake, 1 light, 2 deep; no REM), sleep presence, in/out, sleep event |
| 0x0104 / 0x0103 / 0x0128 | **Only in reply to a READ** (`0x2c960`, `0x1f9e8`, reached only from READ handler `0x11180`) |

So sleep-mode presence has to come from 0x0159 / 0x0167 / 0x0171 / 0x0117,
temperature has to be READ, and FW3 goes quiet apart from the heartbeat when
GTrack drops the track. Field layouts are in [protocol.md](protocol.md).

- **0x0171** is 1 for "out" and 0 for "in" (CONFIRMED in the code,
  [protocol.md](protocol.md)). It is forced to 1 when the target count is 0 or
  Reset Absence is running (`0x6d2c`).
- **Got up while awake.** If somebody leaves before falling asleep, no
  0x0167 = 0 follows, and a flag (`0x0802c374`+7) stays set. The next person
  is announced by 0x0171 = 0 and 0x0117 only, until they sleep (`0x6f82`).
- **0x0113 Reset Absence** (`0x2fc60`) mutes reports for 200 frames, saves
  flash, then soft-restarts the radar (`0x2b8a8`).

### FW3 write handlers

The dispatcher is at `0x9f28`.

| SubID | Handler | Writes | Notes |
|-------|---------|--------|-------|
| 0x0112 | `0x2ca70` | `cfg+0xb8` (u8) | LOCATION_REPORT_ENABLE: opens the 0x0117 gate |
| 0x0116 | `0x16ec0` | boot parameters | Saves flash and restarts |
| 0x0122 | `0x2a8d8` | `cfg+0x510` (u8) | LEFT_RIGHT_REVERSE |
| 0x0143 | `0x2d110` | `cfg+0x5b8` (u8) | DEVICE_DIRECTION (reverse-read answer) |
| 0x0156 | `0x1fca0` | — | Logs flash parameters only |
| 0x0168 | `0x2b2d0` | `cfg+0xb94` (u8) | SLEEP_MOUNT_POSITION, clamped 0–3 |
| 0x0169 | `0x29ff0` | `cfg+0xb98` (u32) | SLEEP_ZONE_SIZE, `(width_cm<<16)\|length_cm` |
| 0x0170 | `0x2b324` | `cfg+0xb9c` (u8) | WALL_CORNER_POS |
| 0x0173 | `0x2aecc` | `cfg+0xba1` (u8) | WALK_DISTANCE_ENABLE; clears the cached distance on change |
| 0x0177 | `0x2c048` | `cfg+0xb92` (u16) | SLEEP_BED_HEIGHT |
| 0x0178 | `0x2c54c` | `cfg+0xbb0` (u16) | OVERHEAD_HEIGHT, range 150–400, default 220 |

- **Mirror** (CONFIRMED): `0x2dd50` mirrors X when `cfg+0x510` is 1, or
  when it is 2 and `cfg+0x5b8` is 4 or 7; `0x2b808` negates X. It does not
  switch the bed region on or off.
- **Bed region** (UNVERIFIED at real addresses): width `0x2e810` =
  `(zone_size>>16)/100` m, length `0x2e7e8` = `(zone_size & 0xFFFF)/100` m,
  mount angle `0x2b6c8` = π × (90 − `cfg+0x508`) / 180.
- **Learning routine:** `0x6438`, with the string `learn complete!!!` at
  `0x6824`, accumulates a learned threshold and saves it via `0x2cfd0`. What
  starts it is OPEN. Vitals work without it.

## FW2 fall detection

- **Fall result** (CONFIRMED): the per-frame function `0x420c` keeps a fall
  state in `cfg+0x50c` (0 clear, 1 or 2 fall). `0x1dc08` sends it as 0x0121
  UINT8 (`movw r1,#0x121` at `0x1dc20`, send at `0x1dc2a`).
- **State machine** (UNVERIFIED at the real address): `0x2350` fires on a
  fast upright-to-horizontal transition followed by little motion, not on
  calmly lying down. The same function measures the ceiling height
  (`0x1c230`) and reports it as 0x0178, saving it to flash.
- **Target stream:** in mode 8, `0x420c` sends 0x0117 (`0xce64`) only when
  `cfg+0xb8` = 1: every 5 frames, and at once when the target count
  changes.
- **5 m row offset** (CONFIRMED in code; effect LIKELY): in mode 8, `0x420c`
  adds 5.0 to each target's y before the zone lookup (`0x9048`, `0x1c838`)
  and the blind-zone test (`0x1ad0c`), then subtracts it again. So grid row
  r covers y = r/2 − 5 m (a ceiling mount centred on the sensor), and 0x0117
  y can be negative. With a corner value in 0x0170 the valid area shrinks to
  y < 2 m. Zones, `falldown_blind_zone` and the card's map are therefore 10
  rows off in fall modes.
- **Parameters:** stock clamps 0x0123 FALL_SENSITIVITY to 0–3. 0x0179
  FALL_DELAY_TIME (FW1 `0x262a8`, FW2 `0x1d4d0`) and 0x0180
  FALLDOWN_BLIND_ZONE (FW1 `0x1dacc`, FW2 `0x15788`) have real handlers.
  The FW1 and FW2 write dispatchers reject 0x0134, and no image emits
  0x0135. Details: [protocol.md](protocol.md).

## Radar OTA

Stock updates the radar over the same UART (`radar_ota.c`, `xmodem.c`). Its
trigger `OtaTrigger_Write_0127` (`0x400e6e8c`) is a handshake (CONFIRMED):
send 0x0127 every 3 s, up to three times (`FUN_400e6f04`); wait for its ACK
with status 0 (`FUN_400e6cc4`); then start XMODEM and pulse NRESET for 10 ms
(`FUN_400e7694`). FW1's 0x0127 handler (`0x1dd18`) only sets boot-parameter
bytes 1 and 5; the radar doesn't restart by itself. Stock then streams the
whole `mcu_ota` content as XMODEM-1K with CRC-16, and the radar writes it raw
to QSPI 0x2C0000, over its live images. The transfer, flash layout, SBL
fallback and the component's repair tool are in [radar-ota.md](radar-ota.md).

## Open questions

| Item | Status | What is known |
|------|--------|---------------|
| Fall-mode 5 m row offset | CONFIRMED in code, LIKELY in effect | Zones and the card are 10 rows off in mode 8; needs a device test before the component changes |
| The radar's update receiver | OPEN | Not in any program of the update file; LIKELY in the flash below it ([radar-ota.md](radar-ota.md#transfer)) |
| `emulate_stock` | OPEN | Stock sends a startup burst too; re-test Sleep Monitoring without the option |
| 0x0163 and silent presence | LIKELY | With the pet filter on, people first seen sitting or lying don't count for presence ([protocol.md](protocol.md#report-enables)); the component keeps it FALSE at boot |
| Report-enable gating in FW2/FW3 | OPEN | Traced in FW1 only |
| Work mode 5 | LIKELY | Ceiling-mount variant of FW1 |
| FW3 learning trigger | OPEN | Not needed for vitals |

## Other ways to get the data

- **Aqara cloud API** ([ha-aqara-devices](https://github.com/Darkdragon14/ha-aqara-devices)):
  needs the FP2 bound to the cloud; polls every 2–30 s for `people_counting`,
  `all_zone_statistics` and per-zone statistics.
- **HomeKit (stock):** binary occupancy per zone and calibrated lux only.
- **[fp2-proxy](https://github.com/ebaauw/fp2-proxy):** mirrors the HomeKit data to deCONZ. No counts.
