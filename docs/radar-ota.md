# Radar firmware OTA (experimental)

How to rewrite the radar's own firmware from the ESP32's `mcu_ota` partition,
and how that works. It is a barely tested repair tool for a radar whose
firmware is damaged. You don't need it to switch operating modes.

> **Warning.** Radar OTA overwrites the radar's live firmware in place. If the
> transfer is interrupted, the radar's bootloader falls back to a factory
> backup image. Don't run it on a healthy radar.

## When to use it

- **Only to repair the radar**, after ruling out wiring, power and
  configuration ([troubleshooting.md](troubleshooting.md)). Mode changes don't
  need it: all three images are already on the radar.
- **There is no undo.** The radar's firmware can't be read back (XMODEM is
  one-way), there is no rollback beyond the bootloader's backup, and nothing
  checks that an image suits the radar's hardware revision. The only image
  source is a stock flash dump: Aqara ships radar firmware only via its cloud.

You need the 16 MB layout with `mcu_ota` at 0x433000
([hardware.md](hardware.md#esp32-flash-layout)), a verified image there and
stable power. Flashed as [install.md](install.md) describes, `mcu_ota` still
holds the stock image and nothing needs staging.

## Configuration

```yaml
aqara_fp2:
  radar_firmware_url: http://homeassistant.local:8123/local/radar_firmware.bin  # Wi-Fi staging only
  radar_ota_probe:
    name: "Radar OTA Probe"
  radar_fw_stage:
    name: "Stage Radar Firmware"
  radar_ota:
    name: "Trigger Radar OTA"
```

`radar_firmware_url` (HTTP or HTTPS) is only needed for Wi-Fi staging; it also
builds the HTTP client in. The three buttons are diagnostic entities:

- **Radar OTA Probe** sends WRITE 0x0127, waits up to 20 s for the XMODEM
  handshake (two `C` bytes 500 ms apart), then sends CAN three times and
  resets the radar. It sends no image data and logs `PROBE SUCCESS` or
  `NO XMODEM HANDSHAKE`. Low risk, not zero: 0x0127 sets the "OTA pending"
  boot parameter, so the next boot runs the bootloader's marker check.
- **Stage Radar Firmware** runs in the background for about 15–60 s and
  doesn't touch the radar. It erases the whole 4 MB partition, downloads the
  file (refusing a non-200 status, unknown or oversize length, or no `MSTR`
  header) and verifies it. On failure it erases the first sector.
- **Trigger Radar OTA** verifies the image again and streams it to the radar
  from its own task ([Transfer](#transfer)). It is slow: about 720 ms per
  block was measured, close to 30 minutes for 2,369 blocks.

**Image check**, before staging reports success and before any transfer: the
data must start with `MSTR` and end with `www.aqara.com` plus a 4-byte CRC32
(zlib, little-endian) that matches every byte before it. This catches
truncated downloads and stale tails, and is the only whole-image integrity
check in the chain.

**Exclusion.** While staging, the probe or an OTA runs, the component refuses
the other two buttons, **Reset Radar**, mode changes and telnet radar
commands. Don't start an ESPHome OTA or power off during a transfer.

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
  area. The SBL, boot parameters, config block and factory backups lie outside
  the write window (0x2C0000–0x510011).
- The SBL's "verify" only compares 13 bytes at 0x510000 with `www.aqara.com`;
  no CRC32 or signature covers the whole image. A corrupt app fails its
  segment CRCs at load and the SBL boots a factory backup instead.
- After a good transfer the component lets the radar restart by itself and
  resets it only if no heartbeat arrives within 60 s, so it can't cut off the
  final flash writes. After a failed one it sends CAN three times and resets
  the radar. Run the probe first, and a real OTA only on a radar that needs it.

| Scenario | Result | Risk |
|----------|--------|------|
| Probe (0x0127, then CAN) | Reset boots the existing app | Low: boot parameters are rewritten |
| Transfer aborted or power lost | Apps partly overwritten, load fails, SBL boots the factory backup | Medium |
| Transfer complete, marker missing | SBL boots the backup | Medium |
| Transfer complete, marker present | SBL boots the image for the current work mode | Safe |
| SBL corrupted | Bricked; needs SOP-pin recovery | Very unlikely: OTA never writes there |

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
2. Sends WRITE 0x0127 = BOOL 1 once, without waiting for an ACK, and drains
   the UART. Then waits up to 20 s for two `C` (0x43) bytes 500 ms apart.
3. Sends 1029-byte blocks `[STX 0x02][n][~n][1024 data][CRC hi][CRC lo]`, n
   from 1, wrapping after 255. The CRC is CRC-16/XMODEM (poly 0x1021, init 0)
   over the data, not the MODBUS CRC of normal frames. ACK (0x06) moves on; NAK
   (0x15) or 3 s of silence resends, up to 5 tries; CAN (0x18) is logged and
   ignored, as in stock.
4. Sends EOT (0x04) up to 5 times, 3 s apart. ACK or CAN means success; NAK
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
and 5 to 1 without restarting; the running app answers with `C` within about
360 ms. The SBL has no XMODEM receiver (its parser `0x429c` serves only the
QSPI loader), so the receiver is LIKELY the app. It writes the stream raw at
QSPI 0x2C0000 + offset.

### Radar flash layout

| QSPI address | Contents |
|--------------|----------|
| 0x000000 | SBL (the one that boots) |
| 0x030000 | Boot parameters, 16 bytes |
| 0x031000 | Config block (3000 bytes; sectors 0x31000–0x35000) |
| 0x040000 | Factory backup (modes 3 and 9) |
| 0x100000 | Factory backup (mode 8) |
| 0x2C0000 | OTA window start: the window is the file shifted by 0x2C0000 |
| 0x2D2000, 0x392000, 0x460000 | FW1, FW2, FW3 apps |
| 0x510000 | `www.aqara.com` marker; the window ends at 0x510011 |

Boot parameter bytes: 0 magic 0xAA; 1 set by 0x0127, meaning unknown; 2 work
mode (`SBL_WORK_MODE_OFFSET`); 4 sleep enable (`SBL_SLEEP_ENABLE_OFFSET`,
never set by FW3, so only mode 9 selects FW3); 5 OTA pending
(`SBL_OTA_VERIFY_OFFSET`); 15 end marker 0x55.

The SBL (main at `0x850`) first checks the marker at 0x510000 if byte 5 is 1
(`0xa728`), booting the backup at 0x40000 on a mismatch. It then boots FW3
for sleep enable or mode 9, FW2 for mode 8, otherwise FW1. It checks each RPRC
segment's CRC with the TI CRC engine against the image header (`0xd4c`:
`verify success!` / `verify failure!`) and boots the backup if loading fails:
0x100000 for FW2, 0x40000 otherwise. This is integrity checking, not signing:
stock images pass, modified ones fail.

## Known issues

- **The trigger handshake differs from stock (OPEN).** Stock repeats 0x0127,
  waits for the radar's status-0 ACK, then pulses NRESET for 10 ms before
  XMODEM. The component sends it once, ignores the ACK (its code assumes none
  comes) and never pulses reset; it starts on the running app's `C`. Whether
  stock's reset matters, or explains the slow transfer, needs a device test.
- **Slow and barely tested.** About 720 ms per block; stock is reported to be
  far faster (UNVERIFIED). Earlier builds aborted at about 18–22 % when the
  radar sent CAN. CAN is now ignored as in stock, but a full transfer hasn't
  been re-tested. The component also resends at once on NAK, where stock
  waits for its timeout.
- **Unknown (OPEN):** where the radar's receiver and QSPI erase routine live;
  what boot-parameter byte 1 does; whether stock sends the whole partition or
  a sub-range (the size passed to `0x400e7440` wasn't traced).
