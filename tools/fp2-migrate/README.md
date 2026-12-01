# fp2-migrate

Moves a stock Aqara FP2 to ESPHome (esphome_fp2_ng) over the air: a full
flash backup first, then an ESPHome bootstrap that you adopt in the ESPHome
Device Builder. No case opening, no soldering. Linux, NetworkManager, root,
and a Wi-Fi adapter with 2.4 GHz hotspot (AP) mode
([which adapters work](../../docs/ota-migration.md#choosing-a-wi-fi-adapter)).

> **⚠ New.** Three units migrated so far, each at the first attempt: one
> with the tool's prototype, two with the released tool. All three were
> ESP32 rev 1.1 units on radar build 99, and the released tool ran from one
> Fedora machine with one USB Wi-Fi adapter; other setups are untried.
> Use it only if you could recover a unit over serial if something went
> wrong. Going back to stock works over Wi-Fi (`restore-stock`). Status per
> part:
> [docs/ota-migration.md#test-status](../../docs/ota-migration.md#test-status).

## Quick start

```bash
pipx install "git+https://github.com/JameZUK/esphome_fp2_ng#subdirectory=tools/fp2-migrate"
fp2-migrate doctor               # root, tools, an adapter with AP mode
fp2-migrate --interface wlan1    # back up, then install ESPHome
fp2-migrate restore-stock <ip>   # later: put Aqara's stock firmware back, over Wi-Fi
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
| `payloads/canary/` | The backup canary (ESP-IDF 5.5.6) |
| `payloads/bootstrap/` | The ESPHome bootstrap |
| `payloads/build.sh` | Builds both into `payloads/out/` with `payloads.json` |
| `tests/` | Unit tests: `python -m unittest discover -s tests` |
