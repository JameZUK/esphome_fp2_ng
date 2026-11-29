# Over-the-air migration (fp2-migrate)

`fp2-migrate` moves a stock Aqara FP2 to ESPHome without opening the case or
soldering. It backs up the whole flash first, then installs a small ESPHome
firmware. You then adopt that firmware in the ESPHome Device Builder, which
installs the full esphome_fp2_ng config. The factory partition (`fctry`:
calibration and HomeKit identity) is never touched.

It is for experienced users. It runs on Linux and drives your Wi-Fi adapter.
Read [What changes](#what-changes) before you start.

Status: the method was proven on 2026-11-29 on one unit (stock app 1.3.3,
radar build 99) with this tool's prototype: full backup, migration to ESPHome,
and afterwards a radar update to build 100. The packaged tool's own run,
including its Wi-Fi step and adoption, is still to be tested on a unit (OPEN).

## What you need

- **Linux with NetworkManager**, Python 3.10 or newer, and `sudo`. The tool
  checks the rest (`fp2-migrate doctor`): `nmcli`, `iw`, `busctl`, `dnsmasq`.
- **A Wi-Fi adapter that can run a hotspot** (AP mode). A USB dongle is best,
  because the tool takes the adapter over for the run. If you use the one that
  connects your computer, that connection drops for a few minutes. Tested with
  a Realtek RTL8814AU dongle (`rtw88_8814au`).
- **The FP2 within a few metres**, and its power lead.
- **Your Wi-Fi name and password**, for the FP2. They go only to the FP2.
- **An ESPHome Device Builder** (the Home Assistant add-on or standalone), to
  adopt the unit afterwards.

Nothing of Aqara's ships with the tool. It needs Aqara's firmware-wide pairing
key, and reads it from a stock FP2 app image. By default it downloads Aqara's
own public copy of app 1.3.6 from Aqara's CDN. You can instead give it a stock
image (`--stock-image`, an app image or a stock flash backup), or let it fetch
the app your Aqara account is offered (`--aqara-login`). The key is found by
its SHA-256, so any stock build works.

## What changes

- **The stock firmware is replaced.** The tool's backup is the way back, and
  restoring it needs a serial connection ([below](#going-back-to-stock)).
- **The FP2 leaves the Aqara app and HomeKit.** Setup mode needs a unit that
  isn't set up, so a unit in use is reset first.
- **The stock bootloader stays.** ESPHome runs on it (tested), but it has no
  OTA rollback: ESPHome logs `Bootloader too old for OTA rollback`. A failed
  ESPHome update still falls back to ESPHome's safe mode, as usual.
- **The stock partition table stays.** It has `fctry` and `mcu_ota` at the
  offsets the component looks for, and app slots of 2 MB. App OTA never writes
  the table, so normal ESPHome updates are fine. Don't serial-flash a migrated
  unit with a factory image built from a config without `partitions:`; that
  writes ESPHome's default table, which has no `fctry` or `mcu_ota`.

## Install

```bash
pipx install "git+https://github.com/JameZUK/esphome_fp2_ng#subdirectory=tools/fp2-migrate"
fp2-migrate doctor
```

The tool asks `sudo` for root itself (it drives NetworkManager and the
firewall). It keeps the same interpreter, so a pipx install keeps working.

## Migrate

```bash
fp2-migrate
```

It asks for your Wi-Fi details and confirms the plan, then:

1. **Put the FP2 in setup mode** when it tells you. A unit never added to the
   Aqara app: unplug it and plug it back in. A unit in use: hold its button
   for about 10 s. It then shows a hotspot `lumi-motion-agl001_miapXXXX` for
   10 minutes. The tool finds it within a few seconds.
2. **Backup.** The tool pairs the FP2 to its own private hotspot and installs
   the backup canary with the stock updater. The canary first points the boot
   back at the stock firmware, so any reset returns the unit to stock. It then
   joins the tool's hotspot and serves the whole 16 MB flash. The tool checks
   the download against the canary's SHA-256, saves it, and reboots the FP2
   into stock. About 2 minutes.
3. **The FP2 returns to setup mode** by itself a minute or two later (or
   unplug it and plug it back in).
4. **Migration.** The tool pairs it again and installs the ESPHome bootstrap.
   The bootstrap opens a hotspot, `fp2-migrate-setup`. The tool joins it and
   gives the FP2 your Wi-Fi details through its captive portal, then checks
   that the hotspot closes, which means the FP2 is on your network.

Everything goes in a new folder, `fp2-migrate-<date>-<time>`: `run.log`,
`canary.log` and `backup/`. The backup holds the unit's keys and pairing data:
keep it private.

Useful options:

| Option | What it does |
|--------|--------------|
| `--interface wlan1` | The adapter to use (default: the only free one with AP mode) |
| `--stock-image FILE` | Read Aqara's key from this stock app image or flash backup |
| `--aqara-login` | Get the stock app from your Aqara account (`--region EU`, `US`, …) |
| `run --no-backup` | Skip the backup |
| `run --image FILE` | Install your own ESPHome build (`.ota.bin`) instead of the bootstrap |
| `run --wifi-ssid NAME` | Your Wi-Fi name (the password is asked for) |
| `run --no-wifi` | Leave Wi-Fi to the bootstrap's hotspot; join it from a phone |
| `backup` | Only back up, and leave the FP2 on stock |
| `key` | Only check that Aqara's key can be found |
| `--payload-dir DIR` | Use local payload builds (`tools/fp2-migrate/payloads/build.sh`) |

## After the migration

The FP2 is on your Wi-Fi as `fp2-migrated-xxxxxx`, running the bootstrap.

1. In the ESPHome Device Builder it shows as discovered. Choose **Adopt**. The
   Device Builder writes a config that pulls in
   [examples/fp2-migrated.yaml](../examples/fp2-migrated.yaml) and adds your
   Wi-Fi secrets and a new API encryption key. Install it wirelessly.
   If it isn't discovered (mDNS often doesn't cross VLANs), create a config
   from [examples/fp2-migrated.yaml](../examples/fp2-migrated.yaml), add
   `wifi:` and `api: encryption:`, set `wifi: use_address:` to the unit's
   address, and install wirelessly. The bootstrap accepts the first install
   without a password.
2. Add the device in Home Assistant (ESPHome integration), then set
   `mounting_position` and draw zones in the card
   ([configuration.md](configuration.md), [dashboard.md](dashboard.md)).
3. Optional: update the radar firmware ([radar-ota.md](radar-ota.md)).

## How it works

The stock firmware, read in Ghidra (stock app 1.3.3; 1.3.6 the same):

- **Setup mode.** An FP2 that isn't set up opens an open hotspot at
  192.168.4.1 for 10 minutes after power-up (CONFIRMED). One UDP datagram to
  port 10008, JSON encrypted with Aqara's firmware-wide AES-128 key, gives it
  Wi-Fi details and a `country_domain` (CONFIRMED). It replies, joins that
  Wi-Fi about 2 s later and connects to `country_domain`:5050. If nothing binds
  it within about 120 s it forgets them (CONFIRMED on a unit).
- **Dispatcher link.** On that connection the unit decrypts incoming payloads
  with the same firmware-wide key, and routes CON requests by path alone. A
  request to `/v1.0/lumi/dev/ota/upgrade/firmware` with a firmware URL, size and
  MD5 starts the stock updater. There is no signature check and no version
  check (CONFIRMED).
- **Stock updater.** It downloads the image over plain HTTP, writes it to the
  spare app slot, checks size and MD5, sets the boot slot and reboots
  (CONFIRMED). The network has to stay up until it reboots: when the tool's
  hotspot went down 3 s after the download, the unit kept stock.
- **Stock bootloader** (ESP-IDF 4.4.6, no secure boot, no rollback): boots
  ESP-IDF 5.5 apps, including Wi-Fi (CONFIRMED in QEMU and on the unit).

The tool's parts (`tools/fp2-migrate`):

- **Pairing** points the unit at a WPA2 hotspot the tool runs with
  NetworkManager (a new name and password each run), with a dispatcher on
  TCP 5050 and an image server on TCP 8080. The tool opens those two ports
  on the hotspot's firewall zone only, runtime-only, and closes them again.
- **The backup canary** (`payloads/canary`, ESP-IDF) copies `otadata` to RAM
  and points the boot back at stock before anything else, so a crash or power
  cut returns the unit to stock. It holds its LED on for 3 s, joins the
  hotspot, sends its log, hashes the flash as found and serves it. It never
  starts NVS, so the boot-slot update is its only flash write (CONFIRMED in
  QEMU: one 4 KB sector changes). The tool writes the hotspot's name and
  password into the canary image before each run, and re-signs it.
- **The bootstrap** (`payloads/bootstrap`, ESPHome) has no secrets: a setup
  hotspot with a captive portal, the API and OTA without a password, and an
  adoption link. CI builds both images for each release.

## Troubleshooting

- **The setup hotspot never shows.** A unit set up in the Aqara app doesn't
  open it on power-up: hold the button about 10 s. The window lasts 10 minutes
  after power-up; unplug and replug for a new one.
- **"Paired", then "the FP2 joined no dispatcher".** The hotspot's firewall
  is closed. The tool handles firewalld and ufw; with plain nftables, allow TCP
  5050 and 8080 in on the hotspot adapter for the run.
- **"The scan didn't refresh".** NetworkManager refused the rescan. The tool
  needs root for real scans; without it NetworkManager returns a cache that can
  be minutes old.
- **The canary never reports in.** It pointed the boot back at stock before
  anything else, so the FP2 runs stock again: run the tool again. `canary.log`
  has what it sent.
- **`fp2-migrate-setup` stays after the Wi-Fi step.** The Wi-Fi name or
  password was wrong, or the network is out of range. Join that hotspot from a
  phone and enter them there.
- **Home Assistant can't resolve the new name** right after the migration.
  Its DNS cache can keep a "not found" answer from a lookup made before the
  DHCP lease was registered. Use the address for the first install, or restart
  HA's DNS plugin.

## Going back to stock

Restoring needs serial (the bootloader can't be written over the air).
Connect as in [install.md](install.md#3-connect-to-the-test-points), then
write the backup's `flash.bin` back whole:

```bash
esptool --chip esp32 --port /dev/ttyUSB0 write_flash 0x0 backup/flash.bin
```

It is the unit's own flash, so the calibration, HomeKit identity and radar
firmware copy come back with it.
