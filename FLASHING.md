# Flashing ESPHome on the Aqara FP2

> **This guide replaces the stock Aqara firmware with ESPHome.** After the initial
> serial flash, all subsequent updates happen over Wi-Fi. You'll need physical
> access to the device **once** — to solder test-point connections for serial.

See the official ESPHome flashing guide for general tooling:
<https://esphome.io/guides/physical_device_connection/>

The canonical layout is **16 MB, with the 4 MB `mcu_ota` partition at
`0x433000` and the `fctry` partition at `0x833000`**, both matching stock Aqara
exactly. Flashed as described below, both keep their stock contents:

- `fctry` holds the per-unit factory data (light-sensor and accelerometer
  calibration, HomeKit identity, serial number), which the component reads.
- `mcu_ota` holds the stock radar firmware, so radar OTA (a repair tool) works
  without staging anything.

Switching between FW1 (zone detection), FW2 (fall detection) and FW3 (sleep /
vital signs) does **not** need radar OTA. All three images are already resident
in the radar's own flash, and the radar boots the one selected by the
operating mode.

---

## 1. Back up stock firmware

**Do this before flashing anything else.** The stock flash contains things
that can't be recovered if lost:

- per-unit calibration data (accelerometer, OPT3001 light sensor);
- the unit's HomeKit identity (setup code, MFi token) in `fctry`;
- the three radar firmware images in `mcu_ota`.

Read the flash **twice** and check that the two copies are identical. A
marginal serial connection can silently corrupt a read.

```bash
pip install esptool
esptool --chip esp32 --port /dev/ttyUSB0 \
    read_flash 0x0 0x1000000 aqara_fp2_<serial>.bin
esptool --chip esp32 --port /dev/ttyUSB0 \
    read_flash 0x0 0x1000000 aqara_fp2_<serial>_check.bin
sha256sum aqara_fp2_<serial>.bin aqara_fp2_<serial>_check.bin   # must match
```

Name the file with the unit's serial number (from the QR code on the device),
because calibration is per-unit. The backup contains your Wi-Fi password, cloud
tokens and HomeKit keys, so keep it private. Use
`scripts/sanitize_flash_backup.py` before sharing one.

### Extract the radar firmware from your backup

The stock flash contains an `mcu_ota` data partition (4 MB at `0x433000`) that
holds the three TI IWR6843 MSTR container images needed for radar OTA. A
Python script is included to pull this out:

```bash
python scripts/extract_radar_firmware.py aqara_fp2_<serial>.bin
# → writes radar_firmware.bin (~2.4 MB) next to the input
```

The script parses the partition table, locates `mcu_ota`, trims trailing
`0xFF` padding, and verifies all three MSTR headers (FW1/FW2/FW3). See
[scripts/README.md](scripts/README.md) for full details.

Keep the resulting `radar_firmware.bin` somewhere safe. You only need it if
`mcu_ota` ever gets erased (for example by an older version of this guide that
used `erase_flash`). See §6 below.

---

## 2. Disassemble the device

1. Remove the 4 rubber plugs on the rear and unscrew the 4 screws.
2. Firmly pull the front and rear of the device apart — the rear panel
   unplugs from the USB daughterboard.

![back_screws.jpg](images/back_screws.jpg)

![flashing_connections.jpg](images/flashing_connections.jpg)

## 3. Connect to test points

You need: GND, 3V3 (or USB 5V via the daughterboard), TX, RX, EN (reset),
GPIO0 (boot mode).

![wires_connected.jpg](images/wires_connected.jpg)

- Prop the PCB up with a toothpick if you don't want to remove it fully from
  the case.
- If you do remove it, unplug the antenna first.
- Powering from the USB daughterboard is easier than soldering a 3V3 wire.

## 4. Place the partition table in the ESPHome config directory

Copy the canonical partition layout from this repo into your ESPHome config:

```bash
cp components/aqara_fp2/partitions_fp2.csv /config/esphome/
```

Or create `/config/esphome/partitions_fp2.csv` by hand with the contents of
[`components/aqara_fp2/partitions_fp2.csv`](components/aqara_fp2/partitions_fp2.csv).

Your YAML's `esp32:` block must then include:

```yaml
esp32:
  board: esp32-solo1
  flash_size: 16MB                    # unlocks upper 12 MB
  partitions: partitions_fp2.csv      # custom layout with mcu_ota
  framework:
    type: esp-idf
    sdkconfig_options:
      CONFIG_FREERTOS_UNICORE: "y"
      CONFIG_ESP_SYSTEM_SINGLE_CORE_MODE: "y"
    advanced:
      ignore_efuse_mac_crc: true
      ignore_efuse_custom_mac: true
```

Layout (verified byte-for-byte against ESP-IDF's `gen_esp32part.py`):

| Partition | Offset      | Size     |
|-----------|-------------|----------|
| otadata   | `0x009000`  | 8 KB     |
| phy_init  | `0x00B000`  | 4 KB     |
| app0      | `0x010000`  | 1792 KB  |
| app1      | `0x1D0000`  | 1792 KB  |
| nvs       | `0x390000`  | 436 KB   |
| **mcu_ota** | **`0x433000`** | **4 MB** |
| **fctry** | **`0x833000`** | **24 KB** |

`mcu_ota` and `fctry` sit at the same offsets as on stock, so their contents
carry over untouched.

---

## 5. Compile and flash

1. In the ESPHome addon, **Install → Manual download** to build
   `firmware.factory.bin`. It lands at
   `.esphome/build/<name>/.pioenvs/<name>/firmware.factory.bin`.
   Copy this file to wherever your `esptool` will run.

2. Put the ESP32 into download mode:
   - Easiest: a USB-serial adapter (CP2102, FT232) with RTS→EN and DTR→GPIO0
     auto-resets. esptool handles it automatically.
   - Otherwise: hold GPIO0 to GND and tap EN to reset.

3. Erase everything **below** `mcu_ota`, then flash the factory image
   (bootloader + partition table + otadata + app, all in one):

```bash
esptool --chip esp32 --port /dev/ttyUSB0 --baud 460800 \
    erase_region 0x0 0x433000

esptool --chip esp32 --port /dev/ttyUSB0 --baud 460800 \
    write_flash --flash_mode dio --flash_size 16MB \
    0x0 firmware.factory.bin
```

> **Do not use `erase_flash`.** It wipes the whole chip, including `fctry`
> (factory calibration and the HomeKit identity) and `mcu_ota` (the radar
> firmware). The only way back from that is to write those partitions from your
> own backup.
>
> `erase_region 0x0 0x433000` clears the stock bootloader, partition table,
> Wi-Fi NVS and both app slots, which is everything ESPHome's layout reuses,
> and leaves `mcu_ota` and `fctry` alone.
>
> `--flash_mode dio` is correct for the FP2 module. The bootloader in the image
> already declares 16 MB (from `flash_size: 16MB` in your YAML);
> `--flash_size 16MB` keeps esptool consistent with that.

## 6. Reassemble + stage radar firmware

Desolder test-point wires, reconnect the USB daughterboard, put the PCB back
into the case (plastic clips), **reattach the antenna before the rear panel
goes on**, screw it shut.

Device boots, connects to Wi-Fi, shows up in Home Assistant.

If you followed §5, `mcu_ota` still holds the stock radar firmware and radar
OTA can use it directly; no staging is needed. Radar OTA is a **repair tool**
for a radar whose own flash is damaged. You don't need it to switch operating
modes.

> **Radar OTA overwrites the radar's live firmware images in place.** There is
> no separate staging area on the radar. If the transfer is interrupted, the
> radar's bootloader falls back to a factory backup image. Don't run radar OTA
> on a healthy radar unless you have a reason to.

If `mcu_ota` was erased, restore it from your own backup over serial:

```bash
python scripts/extract_radar_firmware.py aqara_fp2_<serial>.bin   # → radar_firmware.bin
esptool --chip esp32 --port /dev/ttyUSB0 write_flash 0x433000 radar_firmware.bin
```

Or stage it over Wi-Fi: point your YAML at an HTTP(S) URL that serves your
extracted `radar_firmware.bin`:

```yaml
aqara_fp2:
  radar_firmware_url: https://example.com/radar_firmware.bin
  radar_fw_stage:
    name: "Stage Radar Firmware"
  radar_ota:
    name: "Trigger Radar OTA"
  radar_ota_probe:
    name: "Radar OTA Probe (safe test)"
```

Hosting options for `radar_firmware.bin`:
- Upload to `/config/www/` on Home Assistant → URL
  `http://<ha-ip>:8123/local/radar_firmware.bin`
- Host on a GitHub repo and reference the raw URL
- Any static web server reachable by the FP2

Once the URL is reachable, in Home Assistant:

1. Press **Radar OTA Probe**. It puts the radar into its update mode, checks
   that it answers with the XMODEM-1K handshake, then resets it without
   sending any image data. Takes about 20 seconds. Entering update mode may
   rewrite the radar's small boot-parameter record, so treat it as low-risk,
   not zero-risk.
2. Press **Stage Radar Firmware** (only if `mcu_ota` was erased). It downloads
   the 2.4 MB file and writes it to `mcu_ota`, then checks every CRC in the
   file. A download that fails or doesn't verify leaves nothing that radar OTA
   will accept. Takes about 15–60 s depending on Wi-Fi.
3. Press **Trigger Radar OTA**. It re-checks the image's CRCs, then streams it
   to the radar over UART XMODEM-1K. Takes about 3 minutes.

### What's in radar_firmware.bin

The shipped `backup/radar_firmware.bin` and the one you'd extract from your
own backup are byte-identical to the stock Aqara `mcu_ota` contents. The file
is a sequence of TI `MSTR` multicore containers, followed by a trailer:

| Region | Offset | Size | Contents | Used for |
|--------|--------|------|----------|----------|
| FW1 | `0x000000` | 768 KB | SBL container (1 file) at `0x0`, app container (MSS + BSS + DSS) at `0x12000` | Zone Detection, mode 3 (default) |
| FW2 | `0x0C0000` | 896 KB | SBL container (1 file) at `0xC0000`, app container (MSS + BSS + DSS) at `0xD2000` | Fall Detection, mode 8 |
| FW3 | `0x1A0000` | 704 KB | App container (MSS + BSS + DSS) | Sleep Monitoring, mode 9 |
| Trailer | `0x250000` | 17 B | `www.aqara.com` + CRC32 of everything before it | Completion marker |

Each `MSTR` container ends in its own CRC32, and the trailer CRC32 covers the
whole file. Total: 2,424,849 bytes, SHA256
`964d1fc24a78b1dcb1b8c18e3b4167ef475bb4b7cb87c68485909407ba31d2c2`.

When radar OTA runs, the whole 2.4 MB file is streamed, as the stock Aqara
firmware does. The radar writes it raw into its own QSPI flash starting at
`0x2C0000`, directly over its live images: FW1's app at `0x2D2000`, FW2's at
`0x392000`, FW3's at `0x460000`, and the `www.aqara.com` marker at
`0x510000`. On boot, the radar's bootloader picks the image for the current
operating mode. If an image fails to load, it falls back to a factory backup
copy at `0x40000` (or `0x100000` for mode 8).

---

## Recovery from a bricked device

If the device becomes unresponsive (corrupted partition table, failed flash,
etc.), reflash the factory image over serial:

```bash
esptool --chip esp32 --port /dev/ttyUSB0 --baud 460800 erase_region 0x0 0x433000
esptool --chip esp32 --port /dev/ttyUSB0 --baud 460800 \
    write_flash --flash_mode dio --flash_size 16MB \
    0x0 firmware.factory.bin
```

As in §5, don't use `erase_flash`: it destroys `fctry` and `mcu_ota`.

If you need to revert to stock Aqara firmware entirely, write your full backup
back:

```bash
esptool --chip esp32 --port /dev/ttyUSB0 --baud 460800 \
    write_flash --flash_mode dio --flash_size 16MB \
    0x0 aqara_fp2_<serial>.bin
```

This restores everything on the ESP32 side, including `fctry` and HomeKit
pairing data. It doesn't touch the radar's own flash. The radar keeps the
operating mode and zone settings ESPHome last gave it, and the stock firmware
re-sends its own configuration when it starts.

If a previous flash wiped `fctry`, put just that partition back from your
backup:

```bash
dd if=aqara_fp2_<serial>.bin of=fctry.bin bs=4096 skip=$((0x833)) count=6
esptool --chip esp32 --port /dev/ttyUSB0 write_flash 0x833000 fctry.bin
```
