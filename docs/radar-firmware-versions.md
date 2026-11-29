# Radar firmware versions

Which radar build a unit runs, how that relates to Aqara's version strings, and
what is known about each release. The update entity's release-notes link
points here ([radar-ota.md](radar-ota.md#update-entity)).

## Reading a version

Aqara's app shows versions like `1.3.6_0003.0100`:

| Part | Meaning |
|------|---------|
| `1.3.6` | ESP32 app version |
| `0003` | A number fixed in each ESP32 build: 2 in app 1.3.3, 3 in 1.3.6. Meaning unknown |
| `0100` | Radar build: the number the radar sends in its 0x0102 heartbeat |

Stock builds the string in `configure_for_radar_version` (`0x400daaa0`,
`"%s_%04d.%04d"`). Whenever the radar's build changes, `0x400db398` saves it
in NVS as `mcu_ver` (CONFIRMED). On ESPHome, the **Radar Version** sensor
and the **Radar Firmware** update entity show the radar build.

The radar app sets its build at start-up: the 1.3.3 image's FW1 writes 99 to
config byte 0x19 (`0x38c2`). Its 0x0102 report sends that byte (FW1
`0x26b84`, FW3 `0x2ca2c`).

## Known builds

| Radar build | Aqara version | Where it was seen |
|-------------|---------------|-------------------|
| 86 | — | First value in the April 2026 stock dump's `mcu_ver` history. The project's test unit (ESPHome) reports it |
| 98 | — | Second value in that history |
| 99 | `1.3.3_0002.0099` | The April 2026 stock dump: app 1.3.3, `mcu_ver` 99. `backup/radar_firmware.bin` is this image |
| 100 | `1.3.6_0003.0100` | The Aqara app, November 2026 |

**A unit reporting an old build (OPEN).** The radar keeps factory backup
images at QSPI 0x40000 and 0x100000. Its bootloader boots them when the main
images fail their CRC checks ([radar-ota.md](radar-ota.md#radar-flash-layout)).
The test unit reports 86, while the stock dump's radar had reached 99. Either
the dump came from another unit, or this radar is running a factory backup.
That isn't settled.

## Release notes

Aqara publishes release notes per app version, not per radar build. Notes
gathered so far are below; an image this project hasn't analysed is listed
as such.

| Version | Notes | Source |
|---------|-------|--------|
| `1.3.6_0003.0100` | Not yet collected. The image hasn't been captured or analysed | — |
| `1.3.3_0002.0099` | The image analysed throughout these docs ([firmware.md](firmware.md)) | Stock dump |
