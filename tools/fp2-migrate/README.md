# fp2-migrate

Moves a stock Aqara FP2 to ESPHome (esphome_fp2_ng) over the air: a full
flash backup first, then an ESPHome bootstrap that you adopt in the ESPHome
Device Builder. No case opening, no soldering.

Two radio backends are supported:

- **Linux (NetworkManager + root):** any Wi-Fi adapter with 2.4 GHz hotspot
  (AP) mode ([which adapters work](../../docs/ota-migration.md#choosing-a-wi-fi-adapter)).
- **macOS, Windows, or rootless Linux (`--esp32-port`):** any spare
  USB-connected ESP32 board (ESP32, S2, S3, C3, C6) flashed with the
  `bridge/` firmware, acting as a 2.4 GHz radio bridge.

> **⚠ New.** Three units migrated so far, each at the first attempt: one
> with the tool's prototype, two with the released tool. All three were
> ESP32 rev 1.1 units on radar build 99, and the released tool ran from one
> Fedora machine with one USB Wi-Fi adapter; other setups are untried.
> Use it only if you could recover a unit over serial if something went
> wrong. Going back to stock works over Wi-Fi (`restore-stock`). Status per
> part:
> [docs/ota-migration.md#test-status](../../docs/ota-migration.md#test-status).

## Quick start (Linux)

```bash
pipx install "git+https://github.com/JameZUK/esphome_fp2_ng#subdirectory=tools/fp2-migrate"
fp2-migrate doctor               # root, tools, an adapter with AP mode
fp2-migrate --interface wlan1    # back up, then install ESPHome
fp2-migrate restore-stock <ip>   # later: put Aqara's stock firmware back, over Wi-Fi
```

## Quick start (macOS, Windows, or rootless Linux with an ESP32 bridge)

Download the prebuilt `fp2-bridge-<chip>-<variant>.bin` image for your board
from the [GitHub Releases](https://github.com/JameZUK/esphome_fp2_ng/releases)
page (or build it from `bridge/` with ESP-IDF 5.5), then:

```bash
pipx install "git+https://github.com/JameZUK/esphome_fp2_ng#subdirectory=tools/fp2-migrate"
pipx inject fp2-migrate pyserial esptool
fp2-migrate ports                                       # find your ESP32 board
fp2-migrate flash-bridge fp2-bridge-esp32c3-usb_jtag.bin --esp32-port auto
fp2-migrate doctor --esp32-port auto                    # handshake, scan, SoftAP test
fp2-migrate --esp32-port auto                           # back up, then install ESPHome
```

Follow the prompts: give the FP2's Wi-Fi, put the FP2 in setup mode when
asked (unplug and replug a new unit; hold the button about 10 s on one in
use), wait, then **Adopt** `fp2-migrated-xxxxxx` in the ESPHome Device
Builder. Keep the run folder: its `backup/` is the unit's exact flash, the
way back over serial.

Full guide, every option, what it changes and how it works:
[docs/ota-migration.md](../../docs/ota-migration.md).

## Layout

| Path | What it is |
|------|------------|
| `fp2migrate/` | The tool (`python -m fp2migrate`, or the `fp2-migrate` script) |
| `bridge/` | ESP-IDF 5.5 USB Wi-Fi radio bridge firmware and host C protocol tests |
| `payloads/canary/` | The backup canary (ESP-IDF 5.5.6) |
| `payloads/bootstrap/` | The ESPHome bootstrap |
| `payloads/build.sh` | Builds both into `payloads/out/` with `payloads.json` |
| `tests/` | Unit tests: `python -m unittest discover -s tests` |
