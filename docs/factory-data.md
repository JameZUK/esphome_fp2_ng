# Factory data (`fctry`)

The `fctry` partition (24 KB at `0x833000`, NVS namespace `fac`) holds data
written at the Aqara factory for one unit only. This page shows how to check
that ESPHome loaded it, and how to put it back from your backup if it is
missing or was erased, over serial or Wi-Fi.

## What it holds

| Data | Used by ESPHome |
|------|-----------------|
| Light-sensor calibration: a two-range linear correction for the OPT3001 | Yes, for Ambient Light |
| Accelerometer corrections: an offset per axis | Yes |
| HomeKit identity (setup code, MFi token) | No |
| Serial number | No |

ESPHome only reads `fctry`. Without it the sensor still works, but Ambient
Light uses the stock built-in curve and the accelerometer gets no per-unit
correction. The data exists only in **your own backup of this unit**
([install step 1](install.md#1-back-up-the-stock-flash)). Calibration is
per-unit, so never use another unit's backup. `esptool erase_flash` destroys
the partition; the [install guide](install.md) erases only below `0x433000`.

## Check whether it loaded

Open the device logs (Device Builder → **Logs**, or `esphome logs`). The
config dump, printed when the log viewer connects, shows:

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
`Calibration X/Y/Z: 0` means it didn't load. (The boot-time messages, such as
`Factory NVS partition not available`, appear before the log stream connects,
so normally only a serial console shows them.) There are two possible causes:

| Cause | Fix |
|-------|-----|
| `fctry` isn't in the partition table (an install made with an older `partitions_fp2.csv`) | [Step 1](#step-1-add-fctry-to-the-partition-table), then [step 2](#step-2-write-the-data-back) |
| The partition is there but empty (erased by `erase_flash` or an older guide) | [Step 2](#step-2-write-the-data-back) |

To see which, add `allow_partition_access: true` for a while (step 1 shows
where). The config dump then also lists the device's partition table.

## Step 1: add `fctry` to the partition table

This needs ESPHome 2026.11 or newer (tested with 2026.11.1) and no serial. It
rewrites only the 4 KB partition table at `0x8000`; nothing else moves.

1. Copy [`components/aqara_fp2/partitions_fp2.csv`](../components/aqara_fp2/partitions_fp2.csv)
   to `/config/esphome/partitions_fp2.csv`.
2. Add `allow_partition_access: true` to your OTA entry and install as usual.
   This build also produces the new partition table image.

   ```yaml
   ota:
     - platform: esphome
       password: !secret ota_password
       allow_partition_access: true
   ```

3. Check the partition table in the config dump. Every entry except `fctry`
   must already be at the offset and size in the CSV. If anything else
   differs, stop: this procedure only adds `fctry`.
4. Upload the table from the command line where the last compile ran: the
   command sends that build's table. The Device Builder has no button for it.

   ```bash
   esphome upload fp2.yaml --partition-table
   ```

   - **Inside the ESPHome add-on**, with Docker access on the HA host:
     `docker exec -it addon_5c53de3b_esphome esphome upload /config/esphome/fp2.yaml --partition-table`
     (check the container name with `docker ps`).
   - **On a PC**: `pip install esphome==<your add-on's version>`, copy your
     config directory (YAML, `secrets.yaml`, `partitions_fp2.csv`), run
     `esphome compile fp2.yaml`, then `esphome upload fp2.yaml --partition-table --device <sensor-ip>`.

   The sensor checks the new table first: it must still contain `otadata`,
   `nvs` and an app slot at the running app's address. Then it rewrites the
   table and reboots. Expect `OTA successful`.

   > **Keep the sensor powered while the table is rewritten.** It takes well
   > under a second, but a power cut during it needs a serial reflash (see
   > [recovery](install.md#recovery-from-a-bricked-device)).

5. Check that the config dump now lists `fctry` at `0x833000`, size `0x6000`.
6. Remove `allow_partition_access` and install again.

## Step 2: write the data back

Cut `fctry` out of your full backup and check that it isn't blank.

```bash
dd if=aqara_fp2_<serial>.bin of=fctry.bin bs=4096 skip=$((0x833)) count=6
xxd -l 4 fctry.bin   # fe ff ff ff or fc ff ff ff = NVS data; ff ff ff ff = blank
```

> **`fctry.bin` is private.** It contains the unit's HomeKit setup code and
> keys, and the stock firmware's Wi-Fi credentials. Don't put it in Home
> Assistant's `/config/www` (served without login at `/local/`), in a git
> repo or on any public host. Delete your working copy when you're done.

### Over serial

```bash
esptool --chip esp32 --port /dev/ttyUSB0 write_flash 0x833000 fctry.bin
```

### Over Wi-Fi

A temporary block in your YAML makes the sensor download `fctry.bin` from your
network and write it. It writes only if `fctry` is in its partition table at
`0x833000` with 24 KB (otherwise do step 1 first), exactly 24,576 bytes
arrived, and their SHA-256 matches the YAML. It then reads the partition back
and checks the hash again.

1. Print the file's SHA-256 as C bytes:

   ```bash
   python3 -c "import hashlib; h=hashlib.sha256(open('fctry.bin','rb').read()).hexdigest(); print(', '.join('0x'+h[i:i+2] for i in range(0,64,2)))"
   ```

2. Merge [examples/fctry_restore.yaml](../examples/fctry_restore.yaml) into
   your `esphome:` block, filling in `SERVER_IP:PORT` and the bytes. If you
   already have an `on_boot`, make it a list and keep your entry.
3. Install. Once the sensor has booted, it tries the URL every 20 s for up to
   30 minutes. Each failed try logs
   `attempt N: status=… bytes=…, not usable, retrying in 20 s`.
4. Serve the file from a machine the sensor can reach (an IoT network often
   can't reach your PC; the Home Assistant host on a port your firewall allows
   may work). `serve_once.py` serves it to the sensor's IP only, once:

   ```bash
   python3 scripts/serve_once.py <server-ip> <port> <sensor-ip> /fctry.bin fctry.bin 1800
   ```

5. Within about 20 s the sensor logs
   `[fctry_restore]: SUCCESS: fctry restored and verified; reboot to load it`,
   repeated every 30 s. On a hash or size mismatch it writes nothing.
6. Remove the block (and the `includes`) and install again. This reboots the
   sensor, which then loads the calibration. Check the config dump for
   `Lux Calibration: factory NVS` and non-zero `Calibration X/Y/Z`.
