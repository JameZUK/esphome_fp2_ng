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

If a previous flash wiped `fctry`, see the next section.

---

## Restoring factory data (`fctry`)

`fctry` (24 KB at `0x833000`) holds the unit's light-sensor and accelerometer
calibration, written at the Aqara factory. It also holds the unit's HomeKit
identity and serial number. ESPHome only reads it. Without it the sensor
still works, but Ambient Light uses the stock built-in curve and the
accelerometer gets no per-unit correction.

The data only exists in **your own backup of this unit** (§1). Calibration is
per-unit, so don't use another unit's backup.

### Check whether it loaded

Open the device's logs (Device Builder → **Logs**, or `esphome logs`). The
config dump printed when the log viewer connects shows:

```
[C][aqara_fp2_accel]:   Calibration X: -19
[C][aqara_fp2_accel]:   Calibration Y: 2
[C][aqara_fp2_accel]:   Calibration Z: -22
[C][aqara_fp2_accel]:   OPT3001 Light Sensor: YES
[C][aqara_fp2_accel]:   Lux Calibration: factory NVS
[C][aqara_fp2_accel]:     Low:  k=4.143 b=0.9 (raw <= 150 lux)
[C][aqara_fp2_accel]:     High: k=4.868 b=-24.9 (min 160 lux)
```

Your numbers will differ. `Lux Calibration: stock built-in defaults` with
`Calibration X/Y/Z: 0` means it didn't load. The boot-time messages
(`Factory lux calibration: …`, `Factory NVS partition not available`) are
printed before the log stream connects, so normally only a serial console
shows them.

There are two possible causes, and each has its own fix:

1. **`fctry` isn't in the device's partition table**, for example on installs
   made with an older `partitions_fp2.csv`. Fix it with
   [step 1](#1-add-fctry-to-the-partition-table-without-serial), then do
   step 2.
2. **The partition is there but empty**, erased by `erase_flash` or an older
   version of this guide. Fix it with
   [step 2](#2-write-the-data-back).

To see which, temporarily add `allow_partition_access: true` (step 1 shows
where). The config dump then also lists the device's partition table.

### 1. Add `fctry` to the partition table without serial

This needs an ESPHome version that supports `allow_partition_access` (tested
with 2026.11.1). It rewrites only the 4 KB partition table at `0x8000`;
nothing else in flash moves.

1. Copy the current
   [`components/aqara_fp2/partitions_fp2.csv`](components/aqara_fp2/partitions_fp2.csv)
   to `/config/esphome/partitions_fp2.csv`.
2. Add `allow_partition_access: true` to your OTA entry and install as usual:

   ```yaml
   ota:
     - platform: esphome
       password: !secret ota_password
       allow_partition_access: true
   ```

   This build also produces the new partition table image.
3. Check the config dump's partition table. Every entry except `fctry` must
   already be at the offset and size in the CSV. If anything else differs,
   stop: this procedure only adds `fctry`.
4. Upload the table from the command line. The Device Builder has no button
   for this. Run it where the last compile happened, because the command
   sends the table from that build:

   ```bash
   esphome upload fp2.yaml --partition-table
   ```

   - **Inside the ESPHome add-on**, if you have Docker access on the HA host:
     `docker exec -it addon_5c53de3b_esphome esphome upload /config/esphome/fp2.yaml --partition-table`
     (check the container name with `docker ps`).
   - **On a PC**: `pip install esphome==<your add-on's version>`, copy your
     config directory (YAML, `secrets.yaml`, `partitions_fp2.csv`), run
     `esphome compile fp2.yaml`, then
     `esphome upload fp2.yaml --partition-table --device <sensor-ip>`.

   The sensor checks the new table before writing it: it must still contain
   `otadata`, `nvs` and an app slot at the running app's address. Then it
   rewrites the table and reboots. Expect `OTA successful`.

   > Keep the sensor powered while the table is rewritten. It takes well
   > under a second, but if power drops during it, the sensor needs a serial
   > reflash (see [Recovery](#recovery-from-a-bricked-device)).
5. Check that the config dump now lists `fctry` at `0x833000`, size `0x6000`.
6. Remove `allow_partition_access` and install again.

### 2. Write the data back

Cut `fctry` out of your full backup, and check it isn't blank:

```bash
dd if=aqara_fp2_<serial>.bin of=fctry.bin bs=4096 skip=$((0x833)) count=6
xxd -l 4 fctry.bin   # fe ff ff ff or fc ff ff ff = NVS data; ff ff ff ff = blank
```

> `fctry.bin` contains the unit's HomeKit setup code and keys, and the stock
> firmware's Wi-Fi credentials. Keep it private. Don't put it in Home
> Assistant's `/config/www` (served without login at `/local/`), in a git
> repo, or on any public host. Delete your working copy when you're done.

#### Over serial

```bash
esptool --chip esp32 --port /dev/ttyUSB0 write_flash 0x833000 fctry.bin
```

#### Over Wi-Fi

A temporary block in your YAML makes the sensor download `fctry.bin` from a
machine on your network and write it. The sensor writes only if all of these
hold:
- `fctry` is in its partition table at `0x833000` with 24 KB (otherwise do
  step 1 first);
- exactly 24,576 bytes arrived;
- their SHA-256 matches the hash you put in the YAML.

After writing, it reads the partition back and checks the hash again.

1. Print the file's SHA-256 as C bytes:

   ```bash
   python3 -c "import hashlib; h=hashlib.sha256(open('fctry.bin','rb').read()).hexdigest(); print(', '.join('0x'+h[i:i+2] for i in range(0,64,2)))"
   ```

2. Add this to your `esphome:` block, filling in the URL and the bytes. If you
   already have an `on_boot`, make it a list and keep your entry, as the
   `priority: 600` entry here shows.

   ```yaml
   esphome:
     name: fp2-bedroom
     # TEMPORARY: one-off fctry restore. Remove after it reports SUCCESS.
     includes:
       - <esp_partition.h>
       - <esp_http_client.h>
       - <mbedtls/sha256.h>
       - <nvs_flash.h>
     on_boot:
       - priority: 600      # your existing on_boot entry, if any
         then:
           - delay: 2s
       - priority: -100
         then:
           - lambda: |-
               xTaskCreate([](void *) {
                 static const char *const TAG = "fctry_restore";
                 static const char *const URL = "http://SERVER_IP:PORT/fctry.bin";
                 static const uint8_t EXPECTED[32] = {PASTE_THE_32_SHA256_BYTES_HERE};
                 const size_t N = 0x6000;
                 auto sha_ok = [&](const uint8_t *data) {
                   uint8_t h[32];
                   if (mbedtls_sha256(data, N, h, 0) != 0)
                     return false;
                   return memcmp(h, EXPECTED, sizeof(h)) == 0;
                 };

                 const char *result = "not run";
                 bool ok = false;
                 const esp_partition_t *p =
                     esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_NVS, "fctry");
                 uint8_t *buf = nullptr;
                 if (p == nullptr || p->address != 0x833000 || p->size != N) {
                   result = "ABORT: no fctry partition at 0x833000 with size 0x6000";
                 } else if ((buf = (uint8_t *) malloc(N)) == nullptr) {
                   result = "ABORT: could not allocate 24 KB";
                 } else if (esp_partition_read(p, 0, buf, N) == ESP_OK && sha_ok(buf)) {
                   result = "ALREADY RESTORED: fctry already matches the backup, nothing written";
                   ok = true;
                 } else {
                   bool got = false;
                   for (int attempt = 1; attempt <= 90 && !got; attempt++) {
                     vTaskDelay(pdMS_TO_TICKS(20000));
                     esp_http_client_config_t cfg = {};
                     cfg.url = URL;
                     cfg.timeout_ms = 10000;
                     esp_http_client_handle_t c = esp_http_client_init(&cfg);
                     if (c == nullptr)
                       continue;
                     size_t total = 0;
                     int status = -1;
                     if (esp_http_client_open(c, 0) == ESP_OK) {
                       esp_http_client_fetch_headers(c);
                       status = esp_http_client_get_status_code(c);
                       if (status == 200) {
                         while (total < N) {
                           int r = esp_http_client_read(c, (char *) buf + total, N - total);
                           if (r <= 0)
                             break;
                           total += r;
                         }
                         char extra;
                         if (total == N && esp_http_client_read(c, &extra, 1) > 0)
                           total = N + 1;  // longer than expected: reject
                       }
                     }
                     esp_http_client_close(c);
                     esp_http_client_cleanup(c);
                     if (status == 200 && total == N && sha_ok(buf)) {
                       got = true;
                       ESP_LOGI(TAG, "attempt %d: downloaded %u bytes, SHA-256 matches", attempt, (unsigned) total);
                     } else {
                       ESP_LOGW(TAG, "attempt %d: status=%d bytes=%u, not usable, retrying in 20 s", attempt, status,
                                (unsigned) total);
                     }
                   }
                   if (!got) {
                     result = "FAILED: no matching image downloaded in 30 min, nothing written";
                   } else {
                     nvs_flash_deinit_partition("fctry");
                     if (esp_partition_erase_range(p, 0, N) != ESP_OK || esp_partition_write(p, 0, buf, N) != ESP_OK) {
                       result = "WRITE FAILED (fctry may be partly written; safe to retry)";
                     } else {
                       memset(buf, 0, N);
                       if (esp_partition_read(p, 0, buf, N) == ESP_OK && sha_ok(buf)) {
                         result = "SUCCESS: fctry restored and verified; reboot to load it";
                         ok = true;
                       } else {
                         result = "VERIFY FAILED: read-back does not match";
                       }
                     }
                   }
                 }
                 free(buf);
                 for (int i = 0; i < 60; i++) {
                   if (ok)
                     ESP_LOGI(TAG, "%s", result);
                   else
                     ESP_LOGE(TAG, "%s", result);
                   vTaskDelay(pdMS_TO_TICKS(30000));
                 }
                 vTaskDelete(nullptr);
               }, "fctry_rst", 8192, nullptr, 1, nullptr);
   ```

3. Install. Once the sensor has booted, it tries the URL every 20 s for up to
   30 minutes. Each failed try logs
   `attempt N: status=… bytes=…, not usable, retrying in 20 s`.
4. Serve the file from a machine the sensor can reach. Often an IoT network
   can't reach your PC. If so, use a host it can reach, such as the Home
   Assistant host on a port your firewall allows. `serve_once.py` gives the
   file to the sensor's IP only, once, then exits:

   ```bash
   python3 scripts/serve_once.py <server-ip> <port> <sensor-ip> /fctry.bin fctry.bin 1800
   ```

5. Within about 20 s the sensor logs
   `[fctry_restore]: SUCCESS: fctry restored and verified; reboot to load it`,
   repeated every 30 s. On a hash or size mismatch it writes nothing.
6. Remove the block (and the `includes`) and install again. This also reboots
   the sensor, which then loads the calibration. Check the config dump for
   `Lux Calibration: factory NVS` and non-zero `Calibration X/Y/Z`.
