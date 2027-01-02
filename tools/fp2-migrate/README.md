# fp2-migrate

Moves a stock Aqara FP2 to ESPHome (esphome_fp2_ng) over the air: a full
flash backup first, then an ESPHome bootstrap that you adopt in the ESPHome
Device Builder. No case opening, no soldering.

It needs a 2.4 GHz radio it can control. Two ways to give it one:

- **A spare ESP32 board** (ESP32, S2, S3, C3 or C6), from macOS, Windows or
  Linux. The board runs the [`bridge/`](bridge/) firmware and acts as the
  tool's radio over USB. No special Wi-Fi adapter and no admin rights.
- **Linux with a Wi-Fi adapter** that can run a 2.4 GHz hotspot, with
  NetworkManager and root
  ([which adapters work](../../docs/ota-migration.md#choosing-a-wi-fi-adapter)).

> **⚠ Still new.** Units have migrated from Fedora with a USB Wi-Fi dongle,
> from Arch Linux with an Intel Wi-Fi card, and from macOS with an ESP32-C3
> board. Other setups are untried
> ([test status](../../docs/ota-migration.md#test-status)). Use it only if
> you could recover a unit over serial if something went wrong. Going back
> to stock works over Wi-Fi (`restore-stock`).

## Quick start with a spare ESP32 board

Download the bridge image for your board, `fp2-bridge-<chip>-<variant>.bin`,
from the [latest release](https://github.com/JameZUK/esphome_fp2_ng/releases/latest)
([which image](../../docs/ota-migration.md#which-bridge-image)), then:

```bash
pipx install "git+https://github.com/JameZUK/esphome_fp2_ng#subdirectory=tools/fp2-migrate"
pipx inject fp2-migrate pyserial esptool
fp2-migrate ports                                        # find the board
fp2-migrate flash-bridge fp2-bridge-esp32c3-usb_jtag.bin --esp32-port auto
fp2-migrate doctor --esp32-port auto                     # check the board
fp2-migrate --esp32-port auto                            # back up, then install ESPHome
```

## Quick start on Linux with a Wi-Fi adapter

```bash
pipx install "git+https://github.com/JameZUK/esphome_fp2_ng#subdirectory=tools/fp2-migrate"
fp2-migrate doctor               # root, tools, an adapter with AP mode
fp2-migrate --interface wlan1    # back up, then install ESPHome
```

## Then

Follow the prompts: give the FP2's Wi-Fi, put the FP2 in setup mode when
asked (unplug and replug a new unit; hold the button for about 10 s on one
in use), and wait 3 to 4 minutes. Holding the button also takes the FP2 off
your Aqara account; if it's your last one there,
[keep it on the account](../../docs/ota-migration.md#keep-it-on-your-aqara-account)
so Home Assistant can still fetch radar updates. Then **Adopt** `fp2-migrated-xxxxxx` in
the ESPHome Device Builder. Keep the run folder: its `backup/` is the unit's
exact flash, the way back over serial.

To go back to Aqara's firmware later, over Wi-Fi:

```bash
fp2-migrate restore-stock <ip>
```

Step-by-step guide, every option, what it changes and how it works:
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
