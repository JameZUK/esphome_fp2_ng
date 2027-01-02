# Over-the-air migration (fp2-migrate)

`fp2-migrate` moves a stock Aqara FP2 to ESPHome over Wi-Fi. You don't open
the case or solder anything.

In about four minutes it:

1. backs up the FP2's whole flash to your computer,
2. installs a small ESPHome firmware (the *bootstrap*), and
3. puts the FP2 on your Wi-Fi.

You then **Adopt** the FP2 in the ESPHome Device Builder, which installs the
full esphome_fp2_ng firmware. The FP2's factory calibration and HomeKit
identity (the `fctry` partition) and its radar firmware are never touched.

**Changed your mind?** `fp2-migrate restore-stock` puts Aqara's firmware
back, over Wi-Fi as well ([Going back to stock](#going-back-to-stock)).

> [!WARNING]
> **Still new.** Units have migrated from Fedora with a USB Wi-Fi dongle,
> from Arch Linux with an Intel Wi-Fi card, and from macOS with an ESP32-C3
> board. Other computers, adapters and boards are untried
> ([Test status](#test-status)). Use it only if you could recover a unit
> over serial if something went wrong.

**On this page:** [Choose how to run it](#choose-how-to-run-it) ·
[Keep it on your Aqara account](#keep-it-on-your-aqara-account) ·
[Quick start](#quick-start) · [During the run](#during-the-run) ·
[After the migration](#after-the-migration) ·
[Going back to stock](#going-back-to-stock) ·
[Troubleshooting](#troubleshooting) · [Reference](#reference)

## Choose how to run it

The tool needs a 2.4 GHz radio that it controls, to talk to the FP2 while
the FP2 is in setup mode. There are two ways to give it one:

| | **A spare ESP32 board** | **Linux with a Wi-Fi adapter** |
|---|---|---|
| **Your computer** | macOS, Windows or Linux | Linux with NetworkManager |
| **Extra hardware** | Any ESP32 dev board (ESP32, S2, S3, C3 or C6) and a USB data cable | A Wi-Fi adapter that can run a 2.4 GHz hotspot (AP mode). A USB dongle is best |
| **Admin rights** | Not needed | Needed: the tool asks for `sudo` itself |
| **Your own Wi-Fi** | Stays connected | Drops for the run, unless the adapter is a second one |
| **Tested with** | An ESP32-C3 board, from macOS | Fedora with a USB dongle; Arch Linux with an Intel card |

**Have a spare ESP32 board? Use it.** It's all you need: no special Wi-Fi
adapter, no admin rights, and nothing changes on your computer. The Linux
way has had more runs so far.

Either way you also need:

- **The FP2 within a few metres** of the board or adapter, and its power
  lead.
- **The name and password of the Wi-Fi** the FP2 should join. They go only
  to the FP2.
- **An ESPHome Device Builder** (the Home Assistant add-on, or standalone).
- **Python 3.10 or newer**, and internet access on the first run, to
  download Aqara's stock app and the tool's two firmware images.

**Is this FP2 on your Aqara account?** Read
[Keep it on your Aqara account](#keep-it-on-your-aqara-account) before you
start. Home Assistant can only fetch new radar firmware while at least one
FP2 is on the account, and the migration normally removes it.

## Keep it on your Aqara account

To migrate an FP2 that is in use, you hold its button for about 10 seconds.
If it is online at that moment, it also removes itself from your Aqara
account. One FP2 on the account is enough for all your sensors, so you need
this only for the last one.

1. **Cut the FP2 off from the internet.** Block it at your router, unplug the
   router's internet connection, or switch off the Wi-Fi it uses.
2. **Wait until the Aqara app shows it as offline.** Check on a phone that
   still has internet. With a block at the router, unplug the FP2 and plug it
   back in first: a router often lets connections that are already open
   carry on.
3. **Hold the button and migrate it** as described below. The tool needs
   internet only for its downloads at the start.
4. **Don't delete it in the Aqara app.** It stays there as offline. Lift the
   block when the FP2 runs ESPHome.
5. **Tell Home Assistant to report it as up to date,** or Aqara offers it no
   radar file: **Settings → Devices & services → Aqara FP2 → your account →
   Configure**, second list
   ([why](radar-ota.md#firmware-from-your-aqara-account)).

**Why this should work:** the stock app sends the message that removes it
once, and restarts a second later. It never sends it again
([firmware.md](firmware.md#cloud-link-and-firmware-updates)). This comes from
reading the firmware; nobody has tried it on a migration yet. Two FP2s that
were online when their button was held did disappear from the account. One
that was flashed over serial, without the button, is still there.

**Already migrated your last one?** Put Aqara's firmware back on one FP2
([Going back to stock](#going-back-to-stock)), add it to the Aqara app, then
migrate it again with the steps above.

## Quick start

### With a spare ESP32 board

You need Python 3.10 or newer and [pipx](https://pipx.pypa.io/).

**1. Install fp2-migrate** with the two extras the board needs: `pyserial`
talks to the board and `esptool` flashes it.

```bash
pipx install "git+https://github.com/JameZUK/esphome_fp2_ng#subdirectory=tools/fp2-migrate"
pipx inject fp2-migrate pyserial esptool
```

**2. Download the bridge firmware** for your board from the
[latest release](https://github.com/JameZUK/esphome_fp2_ng/releases/latest).
The files are named `fp2-bridge-<chip>-<variant>.bin`.
[Which bridge image](#which-bridge-image) helps you pick one.

**3. Plug the board in and flash it:**

```bash
fp2-migrate ports       # lists serial ports; your board shows as [likely ESP32]
fp2-migrate flash-bridge fp2-bridge-esp32c3-usb_jtag.bin --esp32-port auto
```

`auto` picks the board when it is the only port marked `[likely ESP32]`.
Otherwise give the port from the list: `/dev/cu.usbmodem…` or
`/dev/cu.usbserial…` on macOS, `COM5` (or similar) on Windows,
`/dev/ttyACM0` or `/dev/ttyUSB0` on Linux. Use the same port in the next
steps.

**4. Check the board:**

```bash
fp2-migrate doctor --esp32-port auto
```

It talks to the board, scans for Wi-Fi networks and starts a short test
hotspot. No line should say `FAIL`.

**5. Run the migration**, with the board within a few metres of the FP2:

```bash
fp2-migrate --esp32-port auto
```

Then follow the prompts ([During the run](#during-the-run)).

### On Linux with a Wi-Fi adapter

You need NetworkManager, Python 3.10 or newer, [pipx](https://pipx.pypa.io/),
`sudo`, and a Wi-Fi adapter that can run a hotspot
([Choosing a Wi-Fi adapter](#choosing-a-wi-fi-adapter)).

**1. Install fp2-migrate:**

```bash
pipx install "git+https://github.com/JameZUK/esphome_fp2_ng#subdirectory=tools/fp2-migrate"
```

**2. Check the machine:** root, the tools it uses, and which adapters can
run a hotspot.

```bash
fp2-migrate doctor
```

**3. Run the migration.** Name the adapter if you have more than one:

```bash
fp2-migrate --interface wlan1
```

The tool asks for `sudo` itself. Then follow the prompts
([During the run](#during-the-run)).

## During the run

It's the same both ways.

1. **Your Wi-Fi.** Type the name and password of the Wi-Fi the FP2 should
   join, then confirm. The tool never writes the password down.
2. **Setup mode.** When the tool asks, put the FP2 in setup mode:
   - **Never added to the Aqara app:** unplug it and plug it back in.
   - **In use:** hold its button for about 10 s. This removes it from
     HomeKit and, if it is online, from your Aqara account
     ([how to keep it there](#keep-it-on-your-aqara-account)).
3. **Wait 3 to 4 minutes.** You don't need to do anything. The tool:
   - backs up the flash (about a minute),
   - waits a few seconds while the FP2 goes back into setup mode by itself,
   - installs the ESPHome bootstrap, and gives it your Wi-Fi.

   [Example run](#example-run) shows every line it prints.
4. **"Done".** The FP2 is on your Wi-Fi as `fp2-migrated-xxxxxx`. Carry on
   with [After the migration](#after-the-migration).

**Keep the run folder** the tool made (`fp2-migrate-<date>-<time>`). Its
`backup/` folder is the unit's exact flash, the way back over serial. It
also holds the unit's Wi-Fi details and HomeKit keys, so keep it private.

**If the run stops before the bootstrap is installed**, the FP2 is still
on its stock firmware: unplug it, plug it back in and run the tool again.
[Troubleshooting](#troubleshooting) lists the messages and what to do.

## After the migration

The FP2 is on your Wi-Fi as `fp2-migrated-xxxxxx`, running the bootstrap.
The six hex digits are the end of the ESP32's own MAC, which your router's
DHCP leases show. It isn't the MAC the tool prints when pairing: that one
comes from the stock firmware, and differs.

1. **Adopt it.** It shows as discovered in the ESPHome Device Builder.
   Before you choose **Adopt**, check that `wifi_ssid` and `wifi_password`
   in the Device Builder's `secrets.yaml` are right: with old ones, the unit
   comes up as its `<name> fallback` hotspot instead, whose captive portal
   (192.168.4.1) takes the right ones. Adopt writes a config that pulls in
   [examples/fp2-migrated.yaml](../examples/fp2-migrated.yaml), adds your
   Wi-Fi secrets and a new API encryption key, and installs it over Wi-Fi.
2. **Not discovered?** Discovery uses mDNS, which often doesn't cross VLANs.
   Copy [examples/fp2-migrated.yaml](../examples/fp2-migrated.yaml) into a
   new config and add:
   - `wifi:` with `ssid`, `password`, and `use_address:` set to the unit's
     address from your router,
   - `api: encryption: key:`,
   - an OTA password, if you like.

   Then install it over Wi-Fi. The bootstrap accepts this first install
   without a password.
3. **Home Assistant.** Add the device with the ESPHome integration. Then set
   `mounting_position` and draw your zones in the card
   ([configuration.md](configuration.md), [dashboard.md](dashboard.md)).
4. **Optional: update the radar firmware** ([radar-ota.md](radar-ota.md)).
   A unit that was never added to the Aqara app can still get Aqara's latest
   radar image through the Aqara FP2 integration, as long as at least one FP2
   is on your Aqara account
   ([Firmware from your Aqara account](radar-ota.md#firmware-from-your-aqara-account)).

## Going back to stock

### Over Wi-Fi

A migrated unit still has Aqara's bootloader, partition table and `fctry`.
Only its app slots hold ESPHome. So Aqara's app can go back the same way
ESPHome updates arrive, with one command from any machine that can reach the
FP2. It needs no root, no hotspot and no ESP32 board:

```bash
fp2-migrate restore-stock 192.168.1.50        # the FP2's address under ESPHome
```

1. **Before you start**, set **Operating Mode** to Zone Detection. The radar
   keeps its mode across restarts.
2. **The tool gets Aqara's app:** its CDN copy of 1.3.6 by default, the app
   in `--stock-image` (a stock app image, or your backup's `flash.bin`, from
   which it takes the slot holding the stock app), or the app from
   `--aqara-login`. It refuses anything that isn't the FP2's stock app
   (project `aqara`, with Aqara's FP2 key inside) or doesn't pass the image
   check.
3. **It sends the app** over ESPHome's native OTA (port 3232). It asks for
   the OTA password if the device has one. The FP2 checks the image before it
   switches; if it refuses, it stays on ESPHome.
4. **The FP2 restarts into the stock app, in setup mode**, and its hotspot
   `lumi-motion-agl001_miap…` appears. If it doesn't within a few minutes,
   hold the button for about 10 s. Add it in the Aqara Home app, or migrate
   it again with `fp2-migrate`. Remove the old device from Home Assistant's
   ESPHome integration.

**What comes back:** the stock app (1.3.6 unless you give another), with the
unit's own `fctry` (calibration, HomeKit identity, serial), so it can be
added to the Aqara app and HomeKit again. The radar keeps the build it has,
which is Aqara's own.

**Migrating it again** works as the first time, with one difference. The
Wi-Fi that ESPHome saved outlives the stock app, so the bootstrap joins that
network at once and never shows `fp2-migrate-setup`. The tool stops at that
step after 120 s, while the bootstrap is already on your network as
`fp2-migrated-xxxxxx`: install your config to it as usual. ESPHome stays in
the other app slot until the stock app's next update overwrites it.

**Limits:**
- It's only for units migrated over the air. A unit flashed over serial has
  ESPHome's own partition table and bootloader: go back over serial.
- A device with `ota: encryption:` refuses the plain protocol the tool
  speaks. Send the stock app with
  `esphome upload --file <app>.bin --device <address>` instead.

### Over serial: the exact flash

The backup restores the unit's flash exactly as it was before the migration.
Connect as in [install.md](install.md#3-connect-to-the-test-points), then
write `flash.bin` back whole:

```bash
esptool --chip esp32 --port /dev/ttyUSB0 write_flash 0x0 backup/flash.bin
```

It is the unit's own flash, so the calibration, HomeKit identity and radar
firmware copy come back with it.

## Troubleshooting

**Finding and pairing the FP2**

- **The setup hotspot never shows.** A unit set up in the Aqara app doesn't
  open it on power-up: hold the button for about 10 s. The window lasts 10
  minutes after power-up; unplug and replug for a new one.
- **"Paired", then "the FP2 joined no dispatcher".** On Linux, the hotspot's
  firewall is closed. The tool handles firewalld and ufw; with plain
  nftables, allow TCP 5050 and 8080 in on the hotspot adapter for the run.
  With 2.5.7 and earlier, a gap of a minute or more between "Paired" and
  "Hotspot … is up" has a different cause: the tool waited on a DNS lookup
  of the hotspot address (issue #63). Update the tool, or add
  `10.42.0.1 fp2migrate` to `/etc/hosts` for the run.
- **"release vX has no fp2-migrate payloads".** That release doesn't carry
  the two images the tool installs: it isn't published yet, or it is older
  than the tool (releases before v2.2.0 never had them). A new release gets
  them a few minutes after it is published, once CI has built them. Pass
  `--release` with a release whose assets list `payloads.json`, or build them
  yourself ([Building the payloads](#building-the-payloads)) and pass
  `--payload-dir`. The tool checks this before it downloads anything else or
  touches the network, and `doctor` checks it too.

**The ESP32 board**

- **"no USB serial ports found", or the board isn't listed.** Use a USB
  data cable: some cables only charge. On Windows, a board with a CP210x or
  CH340 USB-to-serial chip may need that chip's driver.
- **Permission denied on the port (Linux).** Add yourself to the group that
  owns it (`dialout` on Debian, Ubuntu and Fedora; `uucp` on Arch), then log
  out and back in.
- **Flashing can't connect.** Hold the board's BOOT button while you plug it
  in (or press RESET while holding BOOT), then flash again. If the board
  doesn't restart by itself after flashing, press RESET or replug it.
- **`doctor` can't talk to the bridge.** Check the image matches the chip
  and the USB port you're using: a `usb_jtag` or `usb_cdc` image needs the
  chip's own USB port, and a `uart0` image needs the board's USB-to-serial
  port ([Which bridge image](#which-bridge-image)).
- **"ESP32 serial CRC error" warnings.** The serial link is losing bytes.
  With a `uart0` image, try a lower `--esp32-baud` (230400 or 115200) and a
  shorter cable. Don't go below 115200: the FP2 allows about 2 minutes for
  the download, and at 115200 it takes over 70 s. Native USB images don't use a baud rate: try a shorter USB
  data cable, or another USB port without a hub.

**Linux with a Wi-Fi adapter**

- **"The scan didn't refresh".** NetworkManager refused the rescan. The tool
  needs root for real scans; without it NetworkManager returns a cache that
  can be minutes old.
- **"choose the adapter with --interface".** More than one adapter could be
  used, or the one that can run a hotspot is your active connection. `doctor`
  lists them.
- **"no Wi-Fi adapter with AP mode".** None of your adapters can run a
  hotspot. See [Choosing a Wi-Fi adapter](#choosing-a-wi-fi-adapter), or use
  an ESP32 board.

**During and after the run**

- **The FP2 downloads the bootstrap over and over, then its setup hotspot is
  back.** With 2.7.0 and earlier the FP2 downloads the bootstrap ten times
  before it installs it ([why](#how-it-works)). It gives up about 2 minutes
  after pairing, which is too soon for ten downloads through a `uart0`
  image. Nothing was installed, and the FP2 still runs stock. Update the
  tool: newer versions need one download.
- **"the FP2 left during download N", or "is back in setup mode".** The FP2
  gave up before it had the whole image, and still runs its old firmware.
  Run the tool again with the FP2 close to the adapter or board. If "it is
  downloading it again" shows up each time, data is getting lost on the way:
  try a shorter USB cable or another USB port.
- **The canary never reports in.** The backup firmware points the boot back
  at stock before it does anything else, so the FP2 runs stock again: run
  the tool again. `canary.log` has what it sent.
- **"could not join 'fp2-migrate-setup'".** Only the Wi-Fi step is left:
  ESPHome is running on the FP2. Join that hotspot from a phone and pick your
  Wi-Fi there. 2.7.1 and earlier tried this once; newer versions try five
  times.
- **`fp2-migrate-setup` stays after the Wi-Fi step.** The Wi-Fi name or
  password was wrong, or the network is out of range. Join that hotspot from
  a phone and enter them there.
- **Ambient Light stays unknown and an LED glows faintly** after a
  migration with 2.3.0. The stock firmware dims its LEDs with PWM, which
  survives the software restarts of the migration, and the light sensor
  pauses while an LED is lit. Unplug the FP2 and plug it back in once. Later
  releases switch such an LED off at boot.
- **Home Assistant can't resolve the new name** just after the migration.
  Its DNS cache can keep a "not found" answer from a lookup made before the
  DHCP lease was registered. Use the address for the first install, or
  restart HA's DNS plugin.

## Reference

The rest of this page is detail: which hardware to pick, every command and
option, what the tool changes, how it works, and what has been tested.

### Which bridge image

Each [release](https://github.com/JameZUK/esphome_fp2_ng/releases/latest)
has nine bridge images, with their checksums in `SHA256SUMS.txt`. Pick by
the chip on your board and the USB port you plug into:

| Your board | Plugged into | Image |
|------------|--------------|-------|
| ESP32-C3, C6 or S3 | The chip's own USB port. It shows as "USB JTAG/serial debug unit" | `fp2-bridge-esp32c3-usb_jtag.bin` (or `esp32c6`, `esp32s3`) |
| ESP32-S2 | The chip's own USB port | `fp2-bridge-esp32s2-usb_cdc.bin` |
| Any of them, including the classic ESP32 | A USB-to-serial chip on the board (CP2102, CH340, FTDI); often labelled UART or COM | `fp2-bridge-<chip>-uart0.bin`, for example `fp2-bridge-esp32-uart0.bin` |

- **Not sure which chip?** It is printed on the module, and `esptool`
  prints it (`Chip is …`) when `fp2-migrate flash-bridge` connects.
- **Flash and memory:** 2 MB of flash or more. No PSRAM needed.
- **What has been tested:** whole migrations through an ESP32-C3 on its own
  USB port, and through a classic ESP32 (ESP32-WROOM-32). The classic one
  needs fp2-migrate 2.7.1 or newer
  ([issue #77](https://github.com/JameZUK/esphome_fp2_ng/issues/77)). The S2,
  S3 and C6 images build in CI but haven't done a migration yet; please
  report how it goes.
- **Speed:** the 16 MB backup takes about a minute over the C3's USB port
  (0.30 to 0.36 MB/s). A `uart0` image runs at 460800 baud by default
  (`--esp32-baud`).

To build an image yourself, see
[The ESP32 bridge firmware](#the-esp32-bridge-firmware).

### Choosing a Wi-Fi adapter

For the Linux way only. The adapter joins the FP2's setup hotspot, then runs
the tool's own hotspot for the FP2 to join. So it needs:

- **AP (access point) mode on 2.4 GHz.** The FP2's ESP32 has 2.4 GHz only,
  and the tool's hotspot runs on channel 6. 5 GHz doesn't matter.
- **A driver in the Linux kernel**, so NetworkManager can run a hotspot with
  it. Drivers built from outside the kernel are where most AP mode trouble
  comes from.

**Check what you have.** `fp2-migrate doctor` lists every adapter with
`hotspot OK` or `no AP mode`. By hand, `iw list` shows `* AP` under
"Supported interface modes" for an adapter that can do it.

**Which kind:**
- **A USB dongle is best:** your computer stays on its own Wi-Fi.
- **A laptop's built-in card** works if it has AP mode, but your Wi-Fi drops
  for the run (about 10 minutes). Many Intel cards (`iwlwifi`) do; a user
  migrated a unit with one as the only adapter.

Adapters with in-kernel drivers and AP mode:

| Adapter (examples) | Chipset, driver | Status |
|--------------------|-----------------|--------|
| A USB dongle with Realtek RTL8814AU | RTL8814AU, `rtw88_8814au` | CONFIRMED: the runs of 2026-11-30 and 2026-12-01, Fedora 44 (kernel 7.3 on 2026-12-01). AP mode needs a recent kernel; older advice warns against this chip because of its out-of-kernel drivers |
| ALFA AWUS036ACHM, Panda PAU0B, Asus USB-AC51 | MediaTek MT7610U, `mt76x0u` | Expected to work: listed as "outstanding for 2.4 GHz AP mode" |
| ALFA AWUS036ACM, Panda PAU0D | MediaTek MT7612U, `mt76x2u` | Expected to work: in-kernel since Linux 4.19, with AP mode |
| Brostrend AX9L, EDUP EP-AX1672, Panda PAU0F, ALFA AWUS036AXM | MediaTek MT7921AU, `mt7921u` | Expected to work: AP mode from Linux 5.19 (6.6 or later recommended) |
| Panda PAU03, PAU04 (2.4 GHz only) | Ralink RT5370, `rt2800usb` | Expected to work: AP mode in the kernel's driver table |
| ALFA AWUS036NHA (2.4 GHz only) | Atheros AR9271, `ath9k_htc` | Expected to work: AP mode in the kernel's driver table |

"Expected to work" means the chipset's in-kernel driver supports AP mode,
but no fp2-migrate run has used it yet. Please report how it went in an
issue. The source for most of this is
[morrownr's USB-WiFi list](https://github.com/morrownr/USB-WiFi), which keeps
these adapters current, and the kernel's
[driver table](https://wireless.docs.kernel.org/en/latest/en/users/drivers.html).

Avoid:
- **MediaTek MT7601U** sticks: client mode only, no AP mode.
- **Adapters that need a driver from outside the kernel.**
- **Listings that don't name the chipset.** Look-alike products often use
  another one.

A Raspberry Pi's built-in Wi-Fi (`brcmfmac`) has AP mode, and Raspberry Pi
OS uses NetworkManager, so a Pi may do as the migration machine. That is
untried.

### Install

From GitHub with pipx (recommended):

```bash
pipx install "git+https://github.com/JameZUK/esphome_fp2_ng#subdirectory=tools/fp2-migrate"
pipx inject fp2-migrate pyserial esptool      # only for an ESP32 board
```

Or from a checkout: `pipx install ./tools/fp2-migrate`, or into any venv
with `pip install ./tools/fp2-migrate`. The only required dependency is
`cryptography`; `pyserial` and `esptool` are needed only for an ESP32 board.

To update, run the same `pipx install` line with `--force`.

**Root (Linux way only).** Run the tool as yourself: it re-runs itself
through `sudo` with the same Python, so a pipx or venv install keeps its
packages. Set `FP2MIGRATE_NO_SUDO=1` to make it stop instead of calling
`sudo`. With `--esp32-port` it never needs root.

### Commands and options

```
fp2-migrate [global options] [run | backup | restore-stock HOST | doctor | key | ports | flash-bridge FILE] [command options]
```

| Command | What it does |
|---------|--------------|
| `run` (default) | Back up, then install the ESPHome bootstrap (or your image) |
| `backup` | Back up the full flash, then return the FP2 to stock |
| `restore-stock HOST` | Put Aqara's stock app back on a migrated FP2 that runs ESPHome at HOST, over Wi-Fi (no root needed) |
| `doctor` | Check this machine (or, with `--esp32-port`, the ESP32 board) and that the payloads can be found |
| `key` | Only find Aqara's key (no root needed) |
| `ports` | List USB serial ports, marking the likely ESP32 boards |
| `flash-bridge FILE` | Flash a bridge image to the board with `esptool` (`--chip`, default `auto`; `--flash-baud`, default 460800) |

Global options. They go before or after the command: `fp2-migrate
--stock-image FILE restore-stock HOST` and `fp2-migrate restore-stock HOST
--stock-image FILE` are the same.

| Option | Default | What it does |
|--------|---------|--------------|
| `--esp32-port DEVICE` | | Use an ESP32 board on this serial port as the radio, or `auto` to find it |
| `--esp32-baud RATE` | 460800 | Serial speed for a `uart0` image (ignored on native USB) |
| `--interface`, `-i` IFACE | the only free adapter with AP mode | The Wi-Fi adapter to use (Linux way) |
| `--stock-image FILE` | Aqara's CDN copy of app 1.3.6 | A stock app image or a stock 16 MB flash backup: Aqara's key is read from it, and `restore-stock` installs its app |
| `--aqara-login` | | Get the stock app from your Aqara account (asks for the login; used once, not stored) |
| `--region` | `EU` | Aqara account region: `AU`, `CN`, `EU`, `KR`, `RU`, `US` |
| `--release TAG` | `v` + the tool's version | The esphome_fp2_ng release to download the payloads from |
| `--payload-dir DIR` | | Use local payload builds instead (`fp2-backup-canary.bin`, `fp2-bootstrap.bin`) |
| `--workdir DIR` | `./fp2-migrate-<date>-<time>` | Where the logs and the backup go |
| `--yes`, `-y` | | Don't ask for confirmation |
| `--verbose`, `-v` | | Print diagnostic logs |
| `--version` | | Print the version |

`run` options:

| Option | What it does |
|--------|--------------|
| `--no-backup` | Skip the backup. Not recommended: the backup is the only way back to the exact flash |
| `--image FILE` | Install this ESPHome app image (`firmware.ota.bin`) instead of the bootstrap. It must be an ESP32 app for 16 MB flash, at most 2 MB; DIO 40 MHz matches the stock bootloader |
| `--wifi-ssid NAME` | The FP2's Wi-Fi name (asked for if not given; the password is always asked for) |
| `--no-wifi` | Skip the Wi-Fi step: join `fp2-migrate-setup` from a phone and pick the network in its captive portal |

Exit codes: 0 done, 1 stopped with an error, 130 interrupted.

Where the key comes from: nothing of Aqara's ships with the tool. It needs
Aqara's firmware-wide pairing key and reads it from a stock FP2 app image. By
default that is Aqara's own public copy of app 1.3.6, from Aqara's CDN. You
can give a stock image instead (`--stock-image`; app images and flash
backups are on GitHub), or use the app your Aqara account is offered
(`--aqara-login`). The key is found by its SHA-256, so any stock build works.

### What it does, step by step

`fp2-migrate` with no command is `fp2-migrate run`. What happens, and what it
prints:

1. **Checks.** It picks the radio, finds Aqara's key ("Stock key found in
   …") and loads the payloads (from the release, checked against its
   `payloads.json`, or from `--payload-dir`). It asks for the FP2's Wi-Fi and
   confirms the plan.
2. **Setup mode.** "Put the FP2 in setup mode now". It scans every few
   seconds, for up to 20 minutes, for `lumi-motion-agl001_miapXXXX`.
3. **Pairing.** It joins that hotspot and sends the pairing message, which
   points the FP2 at the tool's own WPA2 hotspot (`fp2-migrate-xxxx`, a new
   name and password each run). "Paired (model lumi.motion.agl001, mac …)".
4. **Backup.** The FP2 joins the tool's hotspot and connects to the tool's
   stand-in for Aqara's server (the *dispatcher*), which pushes the backup
   canary ("Pushed fp2-backup-canary.bin"). The FP2's own updater downloads
   it, installs it in the spare slot and reboots. The tool keeps its hotspot
   up until the FP2 has left it, because a unit that loses the network before
   it commits the image keeps stock. The canary points the boot back at
   stock, holds the LED on for 3 s, joins the hotspot and reports in ("Backup
   canary is online"). The tool downloads the 16 MB flash, checks it against
   the canary's SHA-256, splits it into partitions and tells the canary to
   reboot. The FP2 is on stock again.
5. **Setup mode again.** The stock firmware returns to setup mode by itself.
   On the units migrated with the tool, that took 5 to 12 s. If it hasn't
   after a few minutes, unplug it and plug it back in.
6. **Migration.** Pairing and push again, this time the ESPHome bootstrap
   ("Pushed fp2-bootstrap.bin"). After its reboot the bootstrap opens
   `fp2-migrate-setup`. The tool joins it, gives the FP2 your Wi-Fi details
   through the captive portal, and checks that `fp2-migrate-setup` goes away,
   which means the FP2 joined your network.
7. "Done".

Each wait has a limit, and the message says what went wrong:

| Wait | Limit |
|------|-------|
| The FP2's setup hotspot | 20 min |
| The FP2 reaching the dispatcher after pairing | 150 s (the FP2 gives up after about 120 s and returns to setup mode) |
| The image download | 180 s |
| The FP2 leaving the hotspot (installing and rebooting) | 180 s |
| The canary reporting in | 120 s |
| The bootstrap's hotspot appearing | 120 s |
| The bootstrap moving to your Wi-Fi | 90 s |

If anything fails while the canary runs, the FP2 is on stock: the canary
points the boot back at stock before anything else, and reboots into it
after 30 idle minutes (or when you unplug it). Run the tool again.

### What changes

On the FP2:

- **The stock firmware is replaced.** `fp2-migrate restore-stock` puts
  Aqara's app back over Wi-Fi. The backup restores the exact flash, over
  serial ([Going back to stock](#going-back-to-stock)).
- **It leaves HomeKit and the Aqara app.** Setup mode needs a unit that isn't
  set up, so a unit in use is reset. It can stay on the Aqara account if it is
  offline when its button is held
  ([Keep it on your Aqara account](#keep-it-on-your-aqara-account)).
- **The stock bootloader stays.** ESPHome runs on it, but it has no OTA
  rollback: ESPHome logs `Bootloader too old for OTA rollback`. A bad ESPHome
  build still ends in ESPHome's safe mode, as usual.
- **The stock partition table stays.** It has `fctry` and `mcu_ota` where the
  component looks for them, and two 2 MB app slots. App OTA never writes the
  table, so normal ESPHome updates are fine. Never serial-flash a migrated
  unit with a factory image built from a config without `partitions:`: that
  writes ESPHome's default table, which has no `fctry` or `mcu_ota`.
- **The radar firmware and `fctry` are untouched.**

On your computer, **with an ESP32 board**: nothing but the files below. The
board runs the hotspots, and the tool's two servers reach the FP2 through it.

On your computer, **the Linux way**, for the run only. All of it is undone
at the end, also after an error, Ctrl-C, `kill` or a closed terminal:

- NetworkManager profiles named `fp2migrate-*` (the FP2's setup hotspot, the
  tool's own hotspot, the bootstrap's hotspot).
- The adapter's autoconnect is off, so NetworkManager can't move it to a
  saved network mid-run.
- TCP 5050 and 8080 are opened on the hotspot's firewall zone (firewalld) or
  interface (ufw), runtime-only.
- Two servers on those ports, bound to the hotspot's address (10.42.0.1) so
  nothing on your other networks can reach them: the stand-in dispatcher and
  an HTTP server for the images and the canary's log.

Files it keeps: the run folder, and a cache in `~/.cache/fp2-migrate` (the
stock app, and payloads per release).

### Files it writes

In the run folder (mode 0700, owned by you):

| File | Contents |
|------|----------|
| `run.log` | Everything the tool printed |
| `canary.log` | The canary's own log, sent over the hotspot |
| `backup/flash.bin` | The whole 16 MB flash as the stock updater left it |
| `backup/partitions/<offset>-<label>.bin` | The same, split per partition (bootloader, table, nvs, otadata, both app slots, mcu_ota, fctry) |
| `backup/manifest.json` | SHA-256 of the flash and of each partition, and the canary's report |
| `backup/status.json` | The canary's report: chip, flash, slots, the boot revert, the as-found boot data |

The backup holds the unit's Wi-Fi details, HomeKit keys and cloud
certificates. Keep it private; never post it.

### Example run

A real run from 2026-11-30, the Linux way: the third unit migrated, and the
first with the tool's own Wi-Fi step. The unit had never been added to the
Aqara app. This is its `run.log`, with the MACs, hotspot names, hashes, home
folder and Wi-Fi name replaced and the download's progress lines shortened.
The times are as recorded. The two prompts aren't in `run.log`; they're shown
where they appear. The password doesn't echo, and the tool never writes it
down.

![The reference run in a terminal, rendered from its run.log](../images/migration-run.png)

<details>
<summary>The same log as text</summary>

```text
$ fp2-migrate -i wlp0s20f0u1u4 --workdir ~/fp2-migrate-run run --wifi-ssid MyWiFi
[13:57:35] fp2-migrate 2.3.0; files go to /home/you/fp2-migrate-run
[13:57:36] Stock key found in Aqara CDN app 1.3.6 (cached)
Password for MyWiFi (given to the FP2 only):
This will back up the full flash, then install the ESPHome bootstrap. The stock firmware is replaced (the backup is the way back, by serial). Continue? [y/N] y
[13:57:45] Put the FP2 in setup mode now: if it has never been added to the Aqara app, unplug it and plug it back in; otherwise hold its button for about 10 s (this removes it from the Aqara app and HomeKit). It then shows a hotspot named lumi-motion-agl001_miap… for 10 minutes.
[13:57:45] Waiting for the FP2's setup hotspot (scanning every few seconds)...
[13:57:49]   still waiting (19 min left)
[13:58:01] Found lumi-motion-agl001_miapXXXX (channel 6)
[13:58:05] Joined it as 192.168.4.2; sending the pairing message
[13:58:06] Paired (model lumi.motion.agl001, mac 54EF44XXXXXX)
[13:58:08]   firewalld: opened TCP 5050, 8080 in zone nm-shared (runtime only)
[13:58:08] Hotspot fp2-migrate-xxxx is up; waiting for the FP2 to join it
[13:58:12] Pushed fp2-backup-canary.bin; the FP2 is downloading it
[13:58:23] Downloaded. Keeping the hotspot up while the FP2 installs it...
[13:58:29] The FP2 left the hotspot: it is rebooting into the new image
[13:58:44] Backup canary is online at 10.42.0.25
[13:58:45] Canary 0.3 (v5.5.6) running from aqara_fw2; stock slot aqara_fw1
[13:58:45] Boot revert: ok: next boot is aqara_fw1
[13:58:45]   slot aqara_fw1: aqara b48ac7fc-dirty (IDF b48ac7fc-dirty)
[13:58:45]   slot aqara_fw2: fp2_backup_canary 0.3 (IDF v5.5.6)
[13:58:45] Downloading 16777216 bytes to /home/you/fp2-migrate-run/backup/flash.bin
[13:58:45]     0.1 / 16.0 MB  (0.45 MB/s)
[13:58:47]     1.0 / 16.0 MB  (0.52 MB/s)
    [... one line per MB ...]
[13:59:18]    16.0 / 16.0 MB  (0.50 MB/s)
[13:59:18] Received 16777216 bytes, sha256 <64 hex digits>: MATCHES the canary
[13:59:18]   0x0001000 0x0007000 bootloader       <sha256 prefix>
[13:59:18]   0x0008000 0x0001000 partition-table  <sha256 prefix>
[13:59:18]   0x0009000 0x0008000 nvs              <sha256 prefix>
[13:59:18]   0x0011000 0x0002000 otadata          <sha256 prefix>
[13:59:18]   0x0013000 0x0001000 phy_init         <sha256 prefix>
[13:59:18]   0x0020000 0x0200000 aqara_fw1        <sha256 prefix>
[13:59:18]   0x0220000 0x0200000 aqara_fw2        <sha256 prefix>
[13:59:18]   0x0420000 0x0013000 test             <sha256 prefix>
[13:59:18]   0x0433000 0x0400000 mcu_ota          blank
[13:59:18]   0x0833000 0x0006000 fctry            <sha256 prefix>
[13:59:18] Backup verified and saved in /home/you/fp2-migrate-run/backup
[13:59:18] Reboot: rebooting; boot revert ok: next boot is aqara_fw1
[13:59:18] Backup verified. The FP2 is on stock again; it returns to setup mode by itself in a minute or two (or unplug it and plug it back in).
[13:59:19] Waiting for the FP2's setup hotspot (scanning every few seconds)...
[13:59:23] Found lumi-motion-agl001_miapXXXX (channel 6)
[13:59:28] Joined it as 192.168.4.2; sending the pairing message
[13:59:28] Paired (model lumi.motion.agl001, mac 54EF44XXXXXX)
[13:59:29] Hotspot fp2-migrate-xxxx is up; waiting for the FP2 to join it
[13:59:31] Pushed fp2-bootstrap.bin; the FP2 is downloading it
[13:59:41] Downloaded. Keeping the hotspot up while the FP2 installs it...
[14:00:19] The FP2 left the hotspot: it is rebooting into the new image
[14:00:35] Waiting for the ESPHome bootstrap's hotspot fp2-migrate-setup...
[14:00:40] Gave the FP2 your Wi-Fi (MyWiFi); checking it moves over...
[14:01:19] The FP2 joined MyWiFi (its setup hotspot closed).
[14:01:19] Next: in the ESPHome Device Builder, adopt the discovered fp2-migrated-xxxxxx (or create a config from the guide and install it wirelessly). See docs/ota-migration.md#after-the-migration.
[14:01:19] Done. Logs and backup are in /home/you/fp2-migrate-run
```

</details>

Where the time went:

| Step | Times | Took |
|------|-------|------|
| Waiting for setup mode | 13:57:45 – 13:58:01 | 16 s |
| Pairing; the backup canary downloaded, installed and online | 13:58:01 – 13:58:44 | 43 s |
| 16 MB backup downloaded and checked (0.5 MB/s) | 13:58:45 – 13:59:18 | 33 s |
| Back in setup mode by itself | 13:59:18 – 13:59:23 | 5 s |
| Pairing; the bootstrap downloaded and installed | 13:59:23 – 14:00:19 | 56 s |
| The bootstrap booting, and the Wi-Fi step | 14:00:19 – 14:01:19 | 60 s |
| **Total** | 13:57:45 – 14:01:19 | **3 min 34 s** |

The earlier run with `--no-wifi` took 3 min 10 s, with the same steps up to
the bootstrap's hotspot. Over an ESP32-C3 board the whole run took about
3 min 16 s, with the backup at 0.30 to 0.36 MB/s.

All of these ran 2.7.0 or earlier, where the FP2 downloaded the bootstrap ten
times ([why](#how-it-works)). Newer versions need one download, so that step
should be about 30 s shorter.

What followed on that unit, from Home Assistant's history:

![That unit's history in Home Assistant, 14:04 to 14:09, recreated from the recorded states: the radar update entity offers 99 → 100, installs, and reports 100; Radar Version goes from 99 to 100; Radar State goes Init sent, Ready, Init sent after the radar's restart, Ready, Presence; Ambient Light reads 782 lx from the first boot](../images/migration-ha-history.png)

| Time | |
|------|---|
| 14:04:23 | Full config installed over Wi-Fi ([After the migration](#after-the-migration), step 2) and added to Home Assistant. Ambient Light reads 782 lx (the config was built with the stale-LED fix, see [Troubleshooting](#troubleshooting)); the radar runs build 99. |
| 14:05:09 | Its radar update entity, pointed at the Aqara FP2 integration's manifest, offers build 100, although the unit isn't on the Aqara account ([radar-ota.md](radar-ota.md#firmware-from-your-aqara-account)). |
| 14:06:53 | Install pressed about 1.5 minutes earlier: the radar reports build 100. The ESP32 didn't restart. |
| 14:07:38 | Radar State: Ready. |

The ESPHome log of such an update is in
[radar-ota.md](radar-ota.md#an-update-in-the-log).

### How it works

The stock firmware, read in Ghidra (stock app 1.3.3; 1.3.6 the same):

- **Setup mode.** An FP2 that isn't set up opens an open hotspot at
  192.168.4.1 for 10 minutes after power-up (CONFIRMED). One UDP datagram to
  port 10008, JSON encrypted with Aqara's firmware-wide AES-128 key, gives it
  Wi-Fi details and a `country_domain` (CONFIRMED). It replies, joins that
  Wi-Fi about 2 s later and connects to `country_domain`:5050. If nothing
  binds it within about 120 s it forgets them (CONFIRMED on a unit).
- **Dispatcher link.** On that connection the unit decrypts incoming payloads
  with the same key and routes CON requests by path alone. A request to
  `/v1.0/lumi/dev/ota/upgrade/firmware` with a firmware URL, size and MD5
  starts the stock updater. There is no signature check and no version check
  (CONFIRMED).
- **Stock updater.** It downloads the image over plain HTTP, writes it to the
  spare app slot, checks it, sets the boot slot and reboots (CONFIRMED). The
  network has to stay up until it reboots: when the prototype's hotspot went
  down 3 s after the download, the unit kept stock.
- **One download, not ten.** The updater repeats a download, up to ten times,
  until the progress it *recorded* is exactly 100%. It only records a value
  at least 10 points above the last one, so many image sizes stick in the
  90s: our 799,728-byte bootstrap at 92. It installs such an image after the
  tenth download, if the FP2 hasn't given up on the pairing by then. The tool
  therefore pads images with `0xFF`, which is what the erased slot holds
  anyway, to a size that reaches 100. The updater's behaviour is from its
  code, the same in stock 1.3.2, 1.3.3 and 1.3.6, and matches our runs: 42 to
  48 s from the push to the reboot for the bootstrap, 16 to 18 s for the
  larger canary, whose size reaches 100. With padding (2.7.1), users have
  migrated eleven FP2s, one of them through a classic ESP32, where the ten
  downloads used to take too long.
- **Stock bootloader** (ESP-IDF 4.4.6, no secure boot, no rollback): boots
  ESP-IDF 5.5 apps, Wi-Fi included (CONFIRMED in QEMU and on a unit).

The tool (`tools/fp2-migrate/fp2migrate`):

| Module | Job |
|--------|-----|
| `keys.py` | Finds Aqara's key and IV in a stock image by SHA-256; the CDN download and cache |
| `stock.py` | `restore-stock`: finds the stock app in an image or a flash backup (partition table, otadata), trims and checks it |
| `esphome_ota.py` | `restore-stock`: sends an image over ESPHome's native OTA (TCP 3232, the plain protocol) |
| `aqara.py` | `--aqara-login`: logs in as the Aqara Home app and downloads the app offered to one of your FP2s |
| `pairing.py` | The pairing datagram (UDP 10008) |
| `server.py`, `coap.py`, `crypto.py` | The stand-in dispatcher (TCP 5050, CoAP framing, AES-CBC) and the image/log HTTP server (TCP 8080) |
| `espimage.py` | Checks an ESP32 app image (chip, revisions, size, checksum, SHA-256, flash settings); writes the hotspot details into the canary and re-signs it |
| `net.py` | The Linux way: NetworkManager adapters, fresh scans, joins, the hotspot, firewall ports, cleanup |
| `bridge_*.py` | The ESP32 way: the serial protocol to the board, its Wi-Fi commands, and the servers' connections carried over it |
| `flows.py` | The steps: setup mode, pairing, delivery, backup, migration |
| `backup.py` | Downloads, verifies and splits the backup |
| `cli.py` | Commands, prompts, logging, sudo, signals |

The ESP32 bridge firmware (`tools/fp2-migrate/bridge`, ESP-IDF 5.5) turns
the board into a USB Wi-Fi radio for the tool. It joins networks and runs
hotspots on command (10.42.0.1 on channel 6, as on Linux), and carries TCP
and UDP connections between the FP2 and the tool's servers over the serial
link. Frames are CRC-checked and each connection has its own flow control.
Its transmit power is capped at 11 dBm, which is why the board should be
near the FP2.

The payloads (`tools/fp2-migrate/payloads`):

- **Backup canary** (`canary/`, ESP-IDF 5.5.6, single core, DIO 40 MHz). It
  copies `otadata` to RAM and points the boot back at stock before anything
  else, so a crash or power cut returns the unit to stock. It holds the LED on
  for 3 s, joins the hotspot and posts its log, hashes the flash as found
  (boot data from its RAM copy), and serves `GET /status.json`,
  `GET /flash.bin` and `POST /reboot`. It never starts NVS, so the boot-slot
  update is its only flash write (CONFIRMED in QEMU: one 4 KB sector changes).
  It reboots into stock after 30 idle minutes. Its hotspot name and password
  sit in a settings block (`FP2MIGRATE-CFG-1`, 33-byte SSID, 65-byte password)
  that the tool fills in and re-signs for each run.
- **Bootstrap** (`bootstrap/fp2-bootstrap.yaml`, ESPHome, stock partition
  table). No secrets: the setup hotspot `fp2-migrate-setup` with a captive
  portal, the native API and OTA without a password, and a `dashboard_import`
  link to [examples/fp2-migrated.yaml](../examples/fp2-migrated.yaml).

### Test status

| Part | Status |
|------|--------|
| The method: pairing, the dispatcher push, the stock updater, the stock bootloader booting ESP-IDF 5.5 with Wi-Fi | CONFIRMED on three units (ESP32 rev 1.1, radar build 99): the first (stock app 1.3.3) on 2026-11-29 with the tool's prototype, two more on 2026-11-30 with the packaged tool |
| Backup canary: boot revert first, full 16 MB backup verified by SHA-256, reboot to stock | CONFIRMED on all three units: the prototype's canary on the first, the packaged tool's patched canary on the other two. All three backups checked again afterwards: the whole image and each of its 10 partitions match its manifest. Also CONFIRMED in QEMU |
| ESPHome on the stock bootloader, ESPHome OTA, radar update 99 → 100 afterwards | CONFIRMED on all three units |
| Key sources: stock app image, stock flash backup, Aqara's CDN | CONFIRMED (real files) |
| Wi-Fi layer: adapter detection, fresh scans, hotspot, firewalld ports, servers bound to the hotspot, cleanup (also after Ctrl-C and kill) | CONFIRMED on one machine (Fedora 44, NetworkManager, Realtek RTL8814AU USB dongle) |
| The packaged tool migrating a unit end to end | CONFIRMED on two units (radar build 99, ESP32 rev 1.1), 2026-11-30: `fp2-migrate` 2.3.0 from the release, Fedora 44 with the RTL8814AU dongle. 3 min 10 s from the first scan to "Done" with `--no-wifi`; 3 min 34 s with the Wi-Fi step (below) |
| The bootstrap on a unit, and its Wi-Fi step through the captive portal | CONFIRMED both ways, 2026-11-30: from a phone (`--no-wifi`), and by the tool itself (`--wifi-ssid`, password at its prompt), first time. The tool's step took 44 s, from starting to look for the bootstrap's hotspot to "The FP2 joined …" |
| `restore-stock`: Aqara's app back over ESPHome's OTA | CONFIRMED on one unit (ESP32 rev 1.1, radar build 100), 2026-12-01: Aqara's CDN app 1.3.6 sent in 15 s, checked by the FP2 and booted; the unit came up on stock in setup mode, its hotspot visible without a button press. Finding the app in a 16 MB backup CONFIRMED on that unit's backup (offline). The round trip CONFIRMED the same day: `fp2-migrate run` then backed the restored unit up and installed the bootstrap, which joined the Wi-Fi ESPHome had saved, and the full config went on as usual (radar Ready, build 100). Not yet tried: adding a restored unit to the Aqara app; units with an OTA password |
| Adoption in the ESPHome Device Builder | CONFIRMED by a user (issue #63), 2026-12-18: on the same LAN the Device Builder (Home Assistant add-on, ESPHome 2026.12.1) discovered the unit over mDNS, adopted it and installed the full firmware from `examples/fp2-migrated.yaml@v2.5.7` wirelessly. Not discovered on our own runs, where the units were on another VLAN; the hand-written config ([After the migration](#after-the-migration), step 2) CONFIRMED there, and Home Assistant's ESPHome integration then took the API key from the Device Builder |
| Another machine and stock version | CONFIRMED by a user (issue #63), 2026-12-18: Arch Linux, Python 3.14, one Intel adapter (iwlwifi) running the hotspot, NetworkManager with dnsmasq and systemd-resolved; stock app 1.3.6, radar build 100; `fp2-migrate` 2.5.7. Backup and bootstrap went through once the hotspot address resolved locally; the two runs before stalled on the DNS lookup fixed in v2.6.0 |
| `--aqara-login`: Aqara's key from the app your account is offered, instead of the CDN copy | CONFIRMED with a real Aqara account (EU), 2026-11-30, `fp2-migrate key`: the login, the account's FP2 list, the download of the app offered to one of them, and the key search, in about 1 s. The offered file was app 1.3.6, the same file as the CDN copy. It finds nothing when all your FP2s are on the latest app. The first try stopped after the key was found, on a cache left owned by root by an earlier run under sudo; fixed in the next release |
| `--esp32-port`: USB ESP32 radio bridge (macOS, Windows, rootless Linux) | CONFIRMED on three units (ESP32-C3 USB-Serial-JTAG bridge, macOS host, 2026-12-19): `doctor`, full 16 MB flash backup verified by SHA-256 (46–57 s at ~0.30–0.36 MB/s), bootstrap install, and captive-portal Wi-Fi setup (~3 min 16 s end-to-end). Classic ESP32 CP2102 UART0 verified for `doctor` and pairing/canary. The bootstrap failed over a classic ESP32 on Windows with 2.7.0 (issue #77, 2026-12-29). Fixed in 2.7.1 and CONFIRMED by users since: a whole migration through a classic ESP32-WROOM-32 (issue #81), and ten FP2s through an ESP32-C3 (PR #94). Other ESP32 chips (S2, S3, C6) are OPEN (covered by host C ASan/UBSan and Python `fake_bridge.py` simulated 16 MB end-to-end tests) |
| ufw, other distributions, other adapters | ufw: the tool opened its ports on a user's run (issue #63), but that run stopped on the DNS stall, so a migration through ufw is OPEN. The rest OPEN |

Unit tests cover the image checks and patching, the key search, the protocol,
the servers, the ESP32 bridge protocol and the signal handling
(`python -m unittest discover -s tests`).

### Building the payloads

CI builds both payloads for every release and attaches them with
`payloads.json` (their SHA-256), which the tool checks. To build them
yourself (ESPHome 2026.11.1 on PATH; it also installs the ESP-IDF 5.5.6 that
builds the canary):

```bash
pip install esphome==2026.11.1
tools/fp2-migrate/payloads/build.sh          # add "qemu" for the QEMU test canary
fp2-migrate --payload-dir tools/fp2-migrate/payloads/out
```

#### The ESP32 bridge firmware

CI builds all nine bridge images for every release
([.github/workflows/fp2-migrate-esp32.yml](../.github/workflows/fp2-migrate-esp32.yml)).
To build one yourself with ESP-IDF 5.5, for example the C3 on its own USB
port:

```bash
cd tools/fp2-migrate/bridge
idf.py -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.usb_jtag" set-target esp32c3
idf.py -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.usb_jtag" build
cd build && python -m esptool --chip esp32c3 merge_bin -o fp2-bridge.bin @flash_args
```

Use `sdkconfig.defaults` alone for a `uart0` image, and add
`sdkconfig.usb_cdc` instead of `sdkconfig.usb_jtag` for the S2's own USB
port.

### Development and tests

```bash
cd tools/fp2-migrate
python -m unittest discover -s tests
```

The bridge's protocol code also has C tests, built with the sanitizers as in
CI:

```bash
cd tools/fp2-migrate
cc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -Ibridge/main \
  bridge/main/bridge_proto.c bridge/main/bridge_flow.c bridge/host_tests/test_proto.c \
  -o /tmp/test_proto && /tmp/test_proto
```

The QEMU check used during development (not in CI, it needs a stock flash
dump): Espressif's QEMU (`qemu-system-xtensa -machine esp32 -m 4M`) with the
stock bootloader and partition table, the stock app in slot 0 and the QEMU
canary build (`build.sh qemu`, OpenCores Ethernet instead of Wi-Fi) patched
into slot 1. The canary must boot, revert, serve a backup identical to the
flash before boot, and reboot into stock.
