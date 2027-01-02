# Radar firmware OTA

How to rewrite the radar's own firmware from the ESP32's `mcu_ota` partition,
and how that works: to update the radar to a newer Aqara build with the
[update entity](#update-entity), or to repair damaged firmware. You don't need
it to switch operating modes.

It has run end to end on four units, with no failures: on 2026-11-29 the
update entity took one radar from build 86 to 100 in about 90 seconds
([Tested](#tested)), and by 2026-11-30 three more from 99 to 100. Treat it as
young: four successes are not a track record.

> **Warning.** Radar OTA overwrites the radar's live firmware in place. If the
> transfer is interrupted, the radar's bootloader falls back to a factory
> backup image. Keep the sensor powered, and don't start an ESPHome OTA, until
> it finishes.

## When to use it

- **To update the radar** to a build Aqara has released, with the
  [update entity](#update-entity).
- **To repair the radar**, after ruling out wiring, power and configuration
  ([troubleshooting.md](troubleshooting.md)). Mode changes don't need it: all
  three images are already on the radar.
- **There is no undo.** There is no rollback beyond the bootloader's factory
  backup, which is an old build, and nothing checks that an image suits the
  radar's hardware revision. Nothing in the component can read the radar's
  firmware back; it has been done once, with a developer's tool
  ([radar-modding.md](radar-modding.md#reading-the-radars-flash)). Use Aqara's own
  images: a stock flash dump, or the image the
  [Aqara FP2 integration](#firmware-from-your-aqara-account) fetches from your
  account.

You need the 16 MB layout with `mcu_ota` at 0x433000
([hardware.md](hardware.md#esp32-flash-layout)), a verified image there and
stable power. Flashed as [install.md](install.md) describes, `mcu_ota` still
holds the stock image and nothing needs staging.

## Configuration

```yaml
aqara_fp2:
  radar_firmware_url: http://homeassistant.local:8123/local/radar_firmware.bin  # Wi-Fi staging only
  radar_fw_stage:
    name: "Stage Radar Firmware"
  radar_ota:
    name: "Trigger Radar OTA"
```

`radar_firmware_url` (HTTP or HTTPS) is only needed for Wi-Fi staging; it also
builds the HTTP client in. Both buttons are diagnostic entities:

- **Stage Radar Firmware** runs in the background for about 15–60 s and
  doesn't touch the radar. It erases the whole 4 MB partition, downloads the
  file (refusing a non-200 status, unknown or oversize length, or no `MSTR`
  header) and verifies it. On failure it erases the first sector.
- **Trigger Radar OTA** verifies the image again and streams it to the radar
  from its own task ([Transfer](#transfer)). A full transfer took about 35 s
  (about 15 ms per block) with the stock trigger. The old trigger managed
  about 720 ms per block, close to 30 minutes.

**Image check**, before staging reports success and before any transfer: the
data must start with `MSTR` and end with `www.aqara.com` plus a 4-byte CRC32
(zlib, little-endian) that matches every byte before it. This catches
truncated downloads and stale tails, and is the only whole-image integrity
check in the chain.

**No test of the handshake alone.** The radar erases its live apps before it
sends its first `C`. If no image follows, it runs its factory backup, an older
build, until the next full transfer (seen on one unit). `radar_ota_probe`
(until v2.7.1) was such a test and has been removed. A config that still has it
fails to validate with a pointer here.

**Exclusion.** While staging or an OTA runs, the component refuses the other
button, **Reset Radar**, mode changes and debug-port radar commands. Don't
start an ESPHome OTA or power off during a transfer.

## Update entity

`radar_firmware_update` adds a Home Assistant firmware update entity for the
radar. It compares the radar's build with the project's manifest and installs
through the same path as the buttons.

```yaml
aqara_fp2:
  radar_firmware_update:
    name: "Radar Firmware"
    # Defaults:
    # manifest_url: https://raw.githubusercontent.com/JameZUK/esphome_fp2_ng/main/firmware/radar/manifest.json
    # check_interval: 6h   # 10 min minimum
```

- **Installed version:** the build number in the radar's 0x0102 heartbeat. It
  is the last field of Aqara's version string: `1.3.6_0003.0100` is ESP32 app
  1.3.6 with radar build 100 ([radar-firmware-versions.md](radar-firmware-versions.md)).
- **Latest version:** the manifest's `version`. It is fetched 60 s after boot,
  then every `check_interval`, and when Home Assistant checks for updates. A
  failed fetch is retried after 10 minutes. Until both versions are known the
  entity shows as unknown, not up to date.
- **Install:**
  1. Downloads the manifest's image into `mcu_ota`. It refuses the file unless
     its size and MD5 match the manifest and the [image check](#configuration)
     passes. A failed download never touches the radar.
  2. Runs the same transfer as **Trigger Radar OTA**.
  3. Waits up to 2 minutes for the radar to restart and report the new build.

  Progress shows in Home Assistant: download 0–30 %, transfer 30–95 %.
- **Staging without installing:** with the entity configured and no
  `radar_firmware_url`, **Stage Radar Firmware** stages the manifest's image
  (with the MD5 check) and stops there.
- **The warning above still applies:** Install overwrites the radar's live
  firmware. Home Assistant only installs when someone presses Install or an
  automation calls `update.install`.

The manifest is a small JSON file. `version` (0–255), `url` (HTTP or HTTPS),
`size` and `md5` are required. The other fields fill in the entity's title,
summary and release notes link.

```json
{"radar": {"version": 99, "url": "https://…/radar_firmware.bin", "size": 2424849,
           "md5": "70e066be4788e08e18fcf531e9022f6f", "title": "Aqara FP2 radar firmware",
           "summary": "…", "release_url": "https://…"}}
```

The project's manifest, [`firmware/radar/manifest.json`](../firmware/radar/manifest.json),
offers build 99: the stock image in `backup/radar_firmware.bin`. To offer a
different image, point `manifest_url` at your own file.

### Tested

On 2026-11-29 the update entity updated the test unit's radar from build 86 to
100 (Aqara 1.3.6), with the image the Aqara FP2 integration had fetched. Times
come from the entity's progress in Home Assistant's history:

| Step | Took |
|------|------|
| Erase `mcu_ota` (4 MB) | 27 s |
| Download 2.4 MB from Home Assistant, check size, MD5 and CRC | 12 s |
| Trigger: 0x0127 ACK, reset, radar's `C` | 14 s |
| Transfer, 2,369 blocks | 35 s |
| Radar restarts and reports build 100 | 1 s |

That is about 90 s from Install to the new build, and the ESP32 didn't reboot.
The radar reached Ready 45 s later, after the component's second init, which
was removed on 2026-12-01: Ready now follows the first init within a second.

Since then the same update, from build 99 to 100, has run on the three units
migrated over the air (2026-11-29 and 2026-11-30), including one that was
never on an Aqara account. Each reported build 100 without the ESP32
rebooting. The log below is one of them.

#### An update in the log

The update of a unit migrated over the air, from build 99 to 100, on
2026-11-30 (ESPHome's log, lines picked; the Home Assistant address is
replaced). The image came from the Aqara FP2 integration's manifest.

```text
[13:49:54.532][D][aqara_fp2:3986]: Radar firmware check: fetching http://homeassistant.local:8123/aqara_fp2/firmware/radar_manifest.json
[13:49:54.605][I][aqara_fp2:4027]: Radar firmware manifest: latest build 100 (2424849 bytes); the radar runs build 99
[13:49:54.606][S][update]: 'Radar Firmware' >>
[13:49:54.606][S][update]:   Current Version: 99
[13:49:54.606][S][update]:   Latest Version: 100
    (Install pressed in Home Assistant at 13:50:02)
[13:50:15.791][I][aqara_fp2:3702][fp2_fw_stage]: OTA: erased 2162688/4194304 bytes
[13:50:21.585][I][aqara_fp2:3702][fp2_fw_stage]: OTA: erased 3211264/4194304 bytes
[13:50:42.190][I][aqara_fp2:3776][fp2_fw_stage]: OTA: MD5 OK (002013d205f0826f434e6bca7f445ed8)
[13:50:43.227][I][aqara_fp2:3615][fp2_fw_stage]: OTA: staged image OK: 2424849 bytes, CRC32 392D9D26
[13:50:43.260][I][aqara_fp2:3787][fp2_fw_stage]: OTA: firmware downloaded and verified (2424849 bytes)
[13:50:44.255][I][aqara_fp2:4142]: Radar firmware update: image downloaded and verified, starting the transfer
[13:50:44.265][W][aqara_fp2:3820]: === Radar OTA: validating staged firmware ===
[13:51:01.889][I][aqara_fp2:4379][fp2_ota_xfer]: [xfer] 15% (364544/2425856 bytes, 5s elapsed, 72908 B/s)
[13:51:36.000][I][aqara_fp2:1176]: Init complete: 21 commands queued (uptime=161645 ms)
[13:51:36.041][I][aqara_fp2:1464]: [READBACK] SubID=0x0102 dtype=0x00 value=[ 64 ]
[13:51:36.055][S][text_sensor]: 'Radar State' >> 'Init sent'
[13:52:18.488][I][aqara_fp2:846]: Init firing: uptime=204124 reinit=1 heartbeat=203604
[13:52:18.586][S][text_sensor]: 'Radar State' >> 'Ready'
```

- **0x0102 = 0x64:** the radar reports build 100 after its restart.
- **Radar State:** "Init sent" after the first settings burst. Here it
  showed "Ready" only after the component's second burst, 45 s later. Since
  2026-12-01 there is no second burst: "Ready" follows once the radar has
  acknowledged the first one.
- **Uptime:** 161 s at the new build, so the ESP32 kept running throughout.

### Firmware from your Aqara account

The **Aqara FP2** integration's **Aqara account** entry
([home-assistant.md](home-assistant.md)) gets Aqara's current radar image for you, using your own Aqara account:

1. You log in under **Settings → Devices & services → Add integration → Aqara
   FP2 Firmware** (region, email or phone, password), then pick your FP2s.
2. Every 6 hours it asks the Aqara cloud, as the Aqara Home app does, which
   firmware it offers those FP2s.
3. When the cloud offers a radar image (`zigbee` type) newer than the one it
   has, it downloads the file from `cdn.aqara.com`. It keeps it only if the
   size, MD5 and [image check](#configuration) all pass.
4. It saves the file and a manifest in `<config>/aqara_fp2/`. Home
   Assistant serves them on your LAN at `/aqara_fp2/firmware/`.

> **You need at least one FP2 on your Aqara account.** Aqara's cloud offers
> firmware only for devices on the account, so without one the integration
> has nothing to ask about, and it won't set up ("There are no Aqara FP2
> sensors on this account"). One is enough: an FP2 still on the account
> counts even if it now runs ESPHome.
>
> **Migrating over the air normally removes an FP2 from the account**, because
> you hold its button. Before you migrate your last one, read
> [Keep it on your Aqara account](ota-migration.md#keep-it-on-your-aqara-account).
>
> The image it fetches is offered to **every** FP2 whose update entity points
> at the manifest, not only the ones on the account. That includes units
> migrated over the air ([ota-migration.md](ota-migration.md)) that were
> never added to the Aqara app: on 2026-11-30 one such unit took Aqara's
> build 100 this way.
>
> **Which build:** the newest one the integration has fetched for the FP2s
> on your account. It checks every 6 hours, but a newer build reaches your
> other sensors only after Aqara offers it to one of those FP2s (the first
> bullet below says when). Once fetched, it stays offered.
>
> With no FP2 on your account, the update entity's default manifest offers
> build 99, the stock image in this repository.

Point the update entity at that manifest. The **Latest FP2 radar firmware**
sensor shows the exact URL in its `manifest_url` attribute:

```yaml
aqara_fp2:
  radar_firmware_update:
    name: "Radar Firmware"
    manifest_url: http://192.168.1.10:8123/aqara_fp2/firmware/radar_manifest.json
```

The FP2 then downloads only from Home Assistant, so it needs no internet
access.

- **The cloud only offers an update to a device whose stored version is older
  than the latest, and the radar file only once the ESP32 app is current.**
  - An FP2 on an older app is offered the app (`main`) alone. Its stored
    version only changes when it installs the app.
  - When the app's release has a radar build listed in the integration's
    known files, the integration looks for that radar file in the app's CDN
    folder.
  - Once fetched, the image is kept, even after the offer disappears.
- **With every FP2 on ESPHome:** an FP2 that runs ESPHome never installs
  Aqara's ESP32 app, so on its own it is offered only that app, without the
  radar file. The integration can report it as up to date:
  - Under the integration's **Configure**, tick it in the second list,
    **Offline FP2s to report as up to date**.
  - When Aqara then offers it only a new app, the integration reports it as
    already on that app, with a radar one build behind. Aqara answers with the
    radar file, and the integration fetches it for all your sensors.
  - Tried with a real account on 2027-01-02: an FP2 that Aqara had stored as
    1.3.3 was offered radar build 100 right after the report.
  - The integration checks that the radar file is really offered. If it isn't,
    the device's `report_error` says so.
  - It changes only what Aqara has stored for that device. Online FP2s are
    never reported.
- **Import radar image:** the `aqara_fp2.import_radar_image` action
  keeps a radar file from any Aqara URL, after the same checks.
  - The build comes from the file name (`…_radar_V0100_…` is 100) or the
    `build` field.
  - Aqara's file names end with the MD5's last six hex digits, and that is
    checked when present.
- **What's stored:**
  - the email or phone number;
  - the password's MD5 (what the Aqara app sends when it logs in);
  - the login token.

  They sit in Home Assistant's config entry. If the login expires, the
  integration logs in again; if that fails, Home Assistant asks for the
  password.
- **What's public on your network:** the files under `/aqara_fp2/firmware/`
  need no login, because the FP2 can't log in. They are Aqara's firmware
  files and a manifest with their checksums.
- **Terms:** the integration signs its requests with the Aqara Home app's
  embedded keys, like the public
  [Aqara-Firmware-Query](https://github.com/absent42/Aqara-Firmware-Query)
  tool. Aqara's terms may not allow that, and Aqara can change or block it at
  any time. Use it only with your own account.

## Getting an image into `mcu_ota`

Extract it from your own backup, then write it over serial. On some units
`mcu_ota` is blank in the stock backup (the stock app erases it before writing
a new radar image); the script then says so. That doesn't stop you flashing
ESPHome: the radar keeps its own firmware, and only this repair tool needs a
copy.

```bash
python scripts/extract_radar_firmware.py aqara_fp2_<serial>.bin   # writes radar_firmware.bin
esptool --chip esp32 --port /dev/ttyUSB0 write_flash 0x433000 radar_firmware.bin
```

Or stage it over Wi-Fi: serve `radar_firmware.bin` where the FP2 can reach it
(Home Assistant's `/config/www/` is `http://<ha-ip>:8123/local/radar_firmware.bin`),
set `radar_firmware_url`, install the build, press **Stage Radar Firmware**
and wait for `Firmware staged` in the log. The repo's
`backup/radar_firmware.bin` is a byte-identical stock copy; your own extract
means you don't have to trust it.

`extract_radar_firmware.py` (Python 3.9+, standard library only) checks the
partition table's MD5, finds `mcu_ota` (by label, else subtype 0xFE), trims
trailing 0xFF, and checks the `MSTR` containers at 0x0, 0xC0000 and 0x1A0000
and the trailer CRC32. Options: `--verify-only`, `-o PATH`,
`--list-partitions`. Exit codes: 0 OK, 1 input file, 2 partition table,
3 image; [scripts/README.md](../scripts/README.md) explains the messages.

## Safety

- The stream overwrites the three live apps in place; the radar has no staging
  area. The first bootloader, boot parameters, config block and factory backups
  lie outside the erased range (0x2C0000–0x53FFFF).
- **The apps are gone before the transfer starts.** Once the radar has accepted
  0x0127, its next reset erases all three, and only then does it ask for the
  first block ([Transfer](#transfer)).
- The SBL's "verify" only compares 13 bytes at 0x510000 with `www.aqara.com`;
  no CRC32 or signature covers the whole image. A corrupt app fails its
  segment CRCs at load and the SBL boots a factory backup instead.
- After a good transfer the component lets the radar restart by itself and
  resets it only if no heartbeat arrives within 60 s, so it can't cut off the
  final flash writes. After a failed one it sends CAN three times and resets
  the radar.

| Scenario | Result | Risk |
|----------|--------|------|
| 0x0127 never accepted | Nothing has changed, the radar runs on | Safe |
| 0x0127 accepted, radar reset, no transfer | The apps are erased. After its `C`s and NAKs go unanswered, the radar boots the factory backup | Medium: needs a full update |
| Transfer aborted or power lost | No marker at the end, so the radar boots the factory backup | Medium: needs a full update |
| Transfer complete, marker missing | SBL boots the backup | Medium |
| Transfer complete, marker present | SBL boots the image for the current work mode | Safe |
| Image intact, but it crashes at start | The SBL starts it again every time; may need [recovery by hand](radar-modding.md#getting-the-radar-back) | Only with modified images |
| SBL corrupted | Needs [recovery by hand](radar-modding.md#getting-the-radar-back) | Very unlikely: OTA never writes there |

## How it works

### What's in radar_firmware.bin

The stock `mcu_ota` content: five TI `MSTR` multicore containers in three
regions, then a trailer. `MSTR` header word 1 is the file count and word 2 the
device ID (0x37); each container ends in its own CRC32.

| Region | Offset | Size | Contents | Mode |
|--------|--------|------|----------|------|
| FW1 | 0x000000 | 768 KB | SBL (1 file); app (MSS, BSS, DSS) at 0x12000 | Zone Detection, 3 |
| FW2 | 0x0C0000 | 896 KB | SBL (1 file); app at 0xD2000 | Fall Detection, 8 |
| FW3 | 0x1A0000 | 704 KB | App only | Sleep Monitoring, 9 |
| Trailer | 0x250000 | 17 B | `www.aqara.com` + CRC32 (LE) of all preceding bytes | |

Total 2,424,849 bytes (0x250011), SHA256
`964d1fc24a78b1dcb1b8c18e3b4167ef475bb4b7cb87c68485909407ba31d2c2` ([firmware.md](firmware.md) describes the images).

### Transfer

The component's side:

1. Rounds the image up to whole 1 KB blocks (2,425,856 bytes, 2,369 blocks;
   the last block's tail is flash 0xFF).
2. Drains the UART. If the radar has been silent for 5 s, it may already be
   asking for an image: it was reset after 0x0127, and then only the ESP32
   restarted, or nobody answered. Listens up to 20 s for its `C` (0x43) bytes
   and starts without a trigger when two arrive 500 ms apart. A frame from a
   radar that runs ends the wait.
3. Sends WRITE 0x0127 = BOOL 1 as stock does: up to 3 times, 3 s apart, until
   the radar ACKs it with status 0. It then pulses NRESET low for 10 ms and
   waits up to 20 s for two `C` bytes. If they arrive before any ACK, it starts
   without the reset.
4. Sends 1029-byte blocks `[STX 0x02][n][~n][1024 data][CRC hi][CRC lo]`, n
   from 1, wrapping after 255. The CRC is CRC-16/XMODEM (poly 0x1021, init 0)
   over the data, not the MODBUS CRC of normal frames. ACK (0x06) moves on; NAK
   (0x15) or 3 s of silence resends, up to 5 tries; CAN (0x18) is logged and
   ignored, as in stock.
5. Sends EOT (0x04) up to 5 times, 3 s apart. ACK or CAN means success; NAK
   resends EOT.

Stock (CONFIRMED): `radar_ota_start` (`0x400e6f60`) opens `mcu_ota`;
`OtaTrigger_Write_0127` (`0x400e6e8c`) sends 0x0127 every 3 s, up to 3 times
(`0x400e6f04`). On the radar's status-0 ACK (`0x400e6cc4`) it creates the
XMODEM context (`0x400e7440`), clears its TX queue, pulses NRESET low for
10 ms (`0x400e7694`) and hooks raw UART receive. Its state machine
(`0x400e7218`) starts on `C` or NAK, aborts on more than 10 CAN while waiting,
ignores NAK and CAN during blocks and resends on timeout (5 tries,
`0x400e7128`). EOT (`0x400e7084`) also gets 5 tries; ACK or CAN then means
success. Packets come from `0x400e702c`, the CRC from `0x400e6fe4`.

On the radar, FW1's 0x0127 handler (`0x1dd18`) sets boot-parameter bytes 1
and 5 to 1, whatever value it is sent, and doesn't restart. At the next reset
the radar's first bootloader takes over. It lies at address 0 of the radar's
flash, which no update covers, and was read from a radar on 2027-01-01
(CONFIRMED in its code, main at `0x18d0`). With byte 1 set, it:

1. clears byte 1, so each request is good for one try
2. erases 40 blocks of 64 KB from 0x2C0000, which is all three live apps
   (`0x881c`)
3. sends `C` up to 20 times, then NAK up to 20 times, and after that CAN three
   times and gives up (`0x3080`, 921,600 baud)
4. writes what it receives at QSPI 0x2C0000 + offset
5. boots: the new image if the marker at 0x510000 is there, otherwise a factory
   backup

s0meguy1 had worked this out first, from one update on their own sensor that
ended before its first block: about 8 s of silence after the reset (the erase),
then `C`, and afterwards the factory backup
([#107](https://github.com/JameZUK/esphome_fp2_ng/issues/107)). That backup was
build 15, on a radar that had run 99. It answers 0x0127 like any other build,
and a full transfer from there succeeded.

One note from April 2026 doesn't fit: a radar on an older build answered with
`C` about 360 ms after 0x0127, without a reset. No program of builds 99 and 100
has a receiver, so that is still OPEN.

### Radar flash layout

| QSPI address | Contents |
|--------------|----------|
| 0x000000 | First bootloader, with the update receiver; no update touches it |
| 0x030000 | Boot parameters, 16 bytes |
| 0x031000 | Config block (3000 bytes; sectors 0x31000–0x35000) |
| 0x040000 | Factory backup, Zone Detection (up to 0x0FFFFF) |
| 0x100000 | Factory backup, Fall Detection (up to 0x1DFFFF) |
| 0x1E0000 | Factory backup, Sleep Monitoring (up to 0x2BFFFF) |
| 0x2C0000 | OTA window start: the window is the file shifted by 0x2C0000. The file's own SBL is here, and the first bootloader starts it |
| 0x2D2000, 0x392000, 0x460000 | FW1, FW2, FW3 apps |
| 0x510000 | `www.aqara.com` marker; the window ends at 0x510011 |

The factory backups on the sensor that was read are all build 86. s0meguy1's
sensor came back on build 15, so they differ between units.

Boot parameter bytes: 0 magic 0xAA; 1 set by 0x0127, asks the first bootloader
for an update; 2 work mode (`SBL_WORK_MODE_OFFSET`); 3 retry count, used only by
the [first bootloader](radar-modding.md#what-the-first-bootloader-does); 4 sleep
enable
(`SBL_SLEEP_ENABLE_OFFSET`, never set by FW3, so only mode 9 selects FW3); 5 OTA
pending (`SBL_OTA_VERIFY_OFFSET`); 15 end marker 0x55. FW1 clears bytes 1 and 5
early in each start (`0x2ad6`).

A normal start goes through two bootloaders. The first one checks the marker at
0x510000 and starts the SBL of the update file at 0x2C0000, or a factory backup
if the marker is missing or that SBL doesn't load.

That SBL (main at `0x850`) checks the marker again if byte 5 is 1
(`0xa728`), booting the backup at 0x40000 on a mismatch. It then boots FW3
for sleep enable or mode 9, FW2 for mode 8, otherwise FW1. It checks each RPRC
segment's CRC with the TI CRC engine against the image header (`0xd4c`:
`verify success!` / `verify failure!`) and boots the backup if loading fails:
0x100000 for FW2, 0x40000 otherwise. This is integrity checking, not signing:
a modified image passes too once its checksums are worked out again
([radar-modding.md](radar-modding.md)). Neither bootloader counts failed starts, so
an intact image that crashes is started again every time.

## Known issues

- **Four full transfers so far,** all to build 100: from 86 on the test
  unit and from 99 on three migrated units ([Tested](#tested)). With the
  stock trigger (0x0127 repeated until the status-0 ACK, a 10 ms NRESET
  pulse, then the restarted radar's `C`) the logged transfers ran at about
  15 ms per block, against about 720 ms with the old trigger. Why the old
  trigger was so slow wasn't traced. Earlier builds aborted at about 18–22 %
  when the radar sent CAN. CAN is now ignored as in stock, and every transfer
  since has completed. The component still resends at once on NAK, where
  stock waits for its timeout.
- **Unknown (OPEN):** whether stock sends the whole partition or a sub-range
  (the size passed to `0x400e7440` wasn't traced).
