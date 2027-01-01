# Radar firmware versions

Which radar build a unit runs, how that relates to Aqara's version strings, and
what is known about each release. The update entity's release-notes link
points here ([radar-ota.md](radar-ota.md#update-entity)).

## Reading a version

Aqara's app shows versions like `1.3.6_0003.0100`:

| Part | Meaning |
|------|---------|
| `1.3.6` | ESP32 app version |
| `0003` | A number fixed in each ESP32 build: 2 in app 1.3.3, 3 in 1.3.6. It changes between re-releases of one app version (1.2.3 shipped as `0002` and `0005`), so it is probably a package revision (LIKELY) |
| `0100` | Radar build: the number the radar sends in its 0x0102 heartbeat |

Stock builds the string in `configure_for_radar_version` (`0x400daaa0`,
`"%s_%04d.%04d"`). Whenever the radar's build changes, `0x400db398` saves it
in NVS as `mcu_ver` (CONFIRMED). On ESPHome, the **Radar Version** sensor
and the **Radar Firmware** update entity show the radar build.

The radar app sets its build at start-up: the 1.3.3 image's FW1 writes 99 to
config byte 0x19 (`0x38c2`). Its 0x0102 report sends that byte (FW1
`0x26b84`, FW3 `0x2ca2c`).

## Known builds

Seen directly by this project (CONFIRMED):

| Radar build | Aqara version | Where it was seen |
|-------------|---------------|-------------------|
| 86 | — | First value in the April 2026 stock dump's `mcu_ver` history. The project's test unit (ESPHome) reported it until its update to 100 |
| 98 | — | Second value in that history. One stock unit still had it in December 2026: its image is the same as 99's except for the number itself (6 bytes) and the checksums |
| 99 | `1.3.3_0002.0099` | The April 2026 stock dump: app 1.3.3, `mcu_ver` 99. `backup/radar_firmware.bin` is this image |
| 100 | `1.3.6_0003.0100` | The Aqara app, November 2026, on two stock units; the image fetched by the Aqara FP2 integration (below). The test unit runs it since 2026-11-29 |

**A unit reporting an old build (OPEN).** Build 86 matches release 1.2.8
(October 2024, below). The radar also keeps factory backup images at QSPI
0x40000 and 0x100000, and its bootloader boots them when the main images fail
their CRC checks ([radar-ota.md](radar-ota.md#radar-flash-layout)). The test
unit reports 86, while the stock dump's radar had reached 99. So either the
dump came from another unit, or this radar runs a backup or never got past
1.2.8. That isn't settled. On 2026-11-29 the unit was updated to build 100
with the update entity ([radar-ota.md](radar-ota.md#tested)) and has
reported 100 since.

## Getting official images

Aqara doesn't publish firmware files. The routes, best first:

1. **The Aqara app's API, with your own account.**
   - `GET /app/v1.0/lumi/ota/query/firmware?did=<DID>` returns each offered
     file's `downloadUrl` (on `cdn.aqara.com`), `firmwareMD5`, `fileSize` and
     release notes. The FP2's radar image is a separate `zigbee` entry.
   - This project's **Aqara FP2** integration uses it from Home
     Assistant ([radar-ota.md](radar-ota.md#firmware-from-your-aqara-account)).
     [Aqara-Firmware-Query](https://github.com/absent42/Aqara-Firmware-Query)
     is a command-line tool for it.
   - It only offers files to a device on your account whose reported version
     is older than the latest.
   - It signs requests with the Aqara app's embedded keys, which Aqara's terms
     may not allow; use it only with your own account.
2. **Capture a stock unit's update.**
   - The unit downloads `filePath` itself, with no extra headers
     ([firmware.md](firmware.md#cloud-link-and-firmware-updates)).
   - A capture at the router shows the host, and the full URL if the link is
     plain HTTP.
3. **Dead ends:**
   - The official Open API's `query.ota.firmware` returns versions and notes,
     but no URLs.
   - The Aqara Home app (6.1.5) has no endpoint that lists firmware by model
     or returns version history. Its firmware queries take a DID, a home or
     the whole account, and the server decides the offer from the version it
     has stored.
   - The unit never asks the cloud for firmware, so emulating it only helps
     while the cloud is pushing an update.

## Release notes

Aqara publishes notes per release, not per radar build, and only some
releases have any. The table summarises what users and Aqara posted. It is
REPORTED, not checked against the images: each row links its source. "Radar
change" means the last field moved; whether a note describes radar or ESP32
behaviour is usually an inference.

| Version | Date | Radar change | Notes | Source |
|---------|------|--------------|-------|--------|
| `1.1.6_0005.0025` | Apr 2023 | — | Works locally without internet after setup | [HA forum](https://community.home-assistant.io/t/aqara-fp2-presence-sensor/564481) |
| `1.1.7_0002.0028` | May 2023 | 25 → 28 | Fixes enter/leave reports; removes the 1 m multi-target limit; whole-zone sensitivity; fewer restarts | [HA forum p10](https://community.home-assistant.io/t/aqara-new-people-presence-sensor-fp2/545374?page=10) |
| `1.1.9_0001.0034` | Jul 2023 | 28 → 34 | General fixes, more accurate person detection | [iphone-ticker.de](https://www.iphone-ticker.de/aqara-anwesenheitssensor-fp2-neue-firmware-verspricht-weitere-verbesserungen-216571/) |
| `1.2.0_0002.0037` | Oct 2023 | 34 → 37 | No notes; users reported heavy ghosting | [HA forum p20](https://community.home-assistant.io/t/aqara-new-people-presence-sensor-fp2/545374?page=20) |
| `1.2.2_0002.0056` | Oct 2023 | 37 → 56 | Less ghosting than 1.2.0 | [HA forum p22](https://community.home-assistant.io/t/aqara-new-people-presence-sensor-fp2/545374?page=22) |
| `1.2.3_0002.0059` | Oct–Dec 2023 | 56 → 59 | Adds Sleep Monitoring mode; better precision and stability | [HomeKit News](https://homekitnews.com/2023/10/17/aqara-fp2-update-adds-sleep-monitoring-functionality/) |
| `1.2.3_0005.0066` | Dec 2023 | 59 → 66 | Same notes; radar-only re-release | [HA forum p22](https://community.home-assistant.io/t/aqara-new-people-presence-sensor-fp2/545374?page=22) |
| `1.2.4_0002.0066` | Dec 2023 | none | People count and visit count | [HA forum p23](https://community.home-assistant.io/t/aqara-new-people-presence-sensor-fp2/545374?page=23) |
| `1.2.5_0003.0072` | Feb 2024 | 66 → 72 | Corner mounting; vacuums and pets marked as interference; better sleep monitoring | [HA forum p23](https://community.home-assistant.io/t/aqara-new-people-presence-sensor-fp2/545374?page=23) |
| `1.2.5_0003.0074` | Mar 2024 | 72 → 74 | No notes | [HA forum](https://community.home-assistant.io/t/has-anyone-updated-their-aqara-fp2-to-the-latest-firmware-version-yet/704808) |
| `1.2.6_0001.0077` | Apr–May 2024 | 74 → 77 | Less ghosting | [HA forum p7](https://community.home-assistant.io/t/aqara-fp2-presence-sensor/564481?page=7) |
| `1.2.7_0010.0080` | Jun 2024 | 77 → 80 | No notes | [SmartThings forum p8](https://community.smartthings.com/t/aqara-fp2-tested-with-smartthings/270688?page=8) |
| `1.2.8_0006.0086` | Oct 2024 | 80 → 86 | SmartThings support; HomeKit fixes | [SmartThings forum p9](https://community.smartthings.com/t/aqara-fp2-tested-with-smartthings/270688?page=9) |
| `1.3.1_0001.0096` | Apr–May 2025 | 86 → 96 | Users reported no ghosting | [HA forum p24](https://community.home-assistant.io/t/aqara-new-people-presence-sensor-fp2/545374?page=24) |
| `1.3.3_0002.0099` | by Sep 2025 | 96 → 99 (98 in between) | Entrance/exit self-learning; ceiling "Fall Detection + Target Positioning" mode | [Aqara forum](https://forum.aqara.com/t/fp2-fw-1-3-3-detection-mode-fall-detection-target-positioning/84480) |
| `1.3.6_0003.0099` | Jun 2026 | none | "Fix known issues". Users reported ghosts inside interference zones | [Aqara forum](https://forum.aqara.com/t/ghost-presence-inside-interference-zone-after-firmware-1-3-6-0003-0099/307218) |
| `1.3.6_0003.0100` | radar file dated Sep 2025; app 1.3.6 offered from May 2026 | 99 → 100 | No notes found. A separate radar-only file; the zone and fall apps changed, sleep didn't ([below](#build-100-compared-with-99)) | [Aqara-Firmware-Query](https://github.com/absent42/Aqara-Firmware-Query) |

Build 99 is the one analysed throughout [firmware.md](firmware.md).

### Build 100 compared with 99

Fetched on 2026-11-29: `20250923130946_lumi.motion.agl001_radar_V0100_20250920_445ED8.bin`,
2,424,849 bytes, MD5 `002013d205f0826f434e6bca7f445ed8`. It is on Aqara's CDN
next to the ESP32 app 1.3.6 (`…/prd/lumi.motion.agl001/`).

- **Layout:** the same as 99. It has the same size, the same three `MSTR`
  regions and a valid trailer CRC. The two SBLs are byte-identical.
- **Build number:** every app writes 100 to config byte 0x19 at start-up,
  where 99 wrote 99 (FW1 at file offsets 0x146a4/0x147c2, FW2 0xd30ba, FW3
  0x1a3cae).
- **FW1 (Zone Detection):** rebuilt; 687 KB of 712 KB differ. Two debug
  strings about entrance/exit learning are gone ("Import and export labeling
  haved set by user", "Learn Import and export labeling:"), so the 1.3.3
  entrance/exit self-learning was probably reworked (LIKELY).
- **FW2 (Fall Detection):** rebuilt from a newer source tree (`update12` →
  `update13`); 572 KB of 844 KB differ. The fall algorithm's debug output
  gained point-cloud counts (`pcNums`, `orgNums`) and lost the height
  estimate (`tmp_high`, `median_height`, `max_meanhigh`), so fall detection
  was reworked (LIKELY).
- **FW3 (Sleep Monitoring):** 28 bytes differ: the build number and
  checksums. The sleep code is unchanged.

**Protocol (CONFIRMED, static comparison):** build 100 speaks the same UART
protocol as 99 for everything the component uses.

- **Unchanged:** the frame format, ACKs, CRC, 921600 baud, the write and read
  handlers (case values and type checks), every report SubID, the report
  cadence and the 0x0117 record layout.
- **Byte-identical:** the BSS and all three DSS images.

What does change:

| Change | Effect |
|--------|--------|
| FW1 no longer learns entrances (the learner `0xce58` and its 0x0109 report `0x17a2c` are gone) | The card's dashed "learned" entrances never appear. A grid learned under an older build stays in the radar's flash; an all-zero write doesn't clear it, a non-zero write then zeros does |
| FW1 tracking: the edge-dependent smoothing factor is fixed at 0.1, and a track marked hidden (behind a closer person, as seen from the sensor) is no longer reported at all (report b99 `0xb6e4`, b100 `0xbb24`) | Fewer ghost targets, but a real second person standing or sitting behind another one isn't counted until they step out of that line of sight and move 1 m ([firmware.md](firmware.md#hidden-behind-someone-0x1cd44)) |
| FW2 no longer measures the ceiling height or reports 0x0178 | Set `overhead_height` for the fall modes; otherwise 220 cm. Heights over 4 m stop counting |
| FW2 bed-height floor is 31 cm (was 55) | The default 40 is unaffected |
| FW2 fall scoring retuned, plus one extra 0x0201 debug string per fall | Fall accuracy needs a device test |
