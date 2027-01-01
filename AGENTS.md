# Notes for AI coding agents

esphome_fp2_ng is an ESPHome external component and a Lovelace card for the
Aqara FP2 presence sensor (ESP32 + TI IWR6843AOP radar on a custom UART
protocol). Human docs start at [README.md](README.md); the full index is
[docs/README.md](docs/README.md).

## Layout

| Path | What it is |
|------|------------|
| `components/aqara_fp2/` | Main component: `__init__.py` (YAML schema, codegen), `fp2_component.cpp/.h` (UART protocol, init, reports, map API, radar OTA), `partitions_fp2.csv` |
| `components/aqara_fp2_accel/` | Accelerometer, OPT3001 light sensor, factory calibration from `fctry` |
| `components/light_check/` | Switches the light on again when the room stays dark. Any presence and light sensor, nothing of the FP2 |
| `card.js` | Lovelace card (single file, no build step, installed from the Marketplace/HACS) |
| `fp2-card-test.html` | Browser test page for the card: fake HA and sensor |
| `example_config.yaml`, `examples/` | Device config, example dashboard, fctry restore fragment |
| `scripts/` | Radar-firmware extraction, backup sanitiser, one-shot file server, tests |
| `backup/` | Stock radar firmware and a sanitised stock flash image |
| `docs/` | One file per topic (see the index) |

## Facts that are easy to get wrong

- **Grids:** 14 × 14 user cells of 0.5 m, row 0 nearest the sensor. User
  column c = radar column c + offset (left corner 0, wall 1, right corner 2).
  On a corner mount the radar turns positions by 45°: the sensor is in the
  grid's corner and the walls run along its edges.
  The radar stores 20 rows of 16-bit words (40 bytes), bit 15 = radar column 0.
  The card and the map API use 56 hex characters: row words 0–13.
- **Edge grid cells are excluded.** An all-set edge grid hides the whole room.
  The default is empty.
- **Saved maps beat YAML.** `set_map_config`, the auto-detect results and the
  Clear buttons are saved in ESPHome preferences. They replace the YAML grids
  until that YAML grid changes (hash check) or the map is reset.
- **People counts:** the total comes from 0x0164 (live). Zone counts come from
  the zone byte of each 0x0117 target record. 0x0155/0x0165/0x0175 are not
  live counts.
- **ACKs:** the radar doesn't echo our sequence number, and ACK status 0 does
  not mean a SubID was understood.
- **Flash:** never suggest `erase_flash`. `fctry` (0x833000, 24 KB) holds
  per-unit calibration and the HomeKit identity; `mcu_ota` (0x433000, 4 MB)
  holds the radar firmware.
- **Secrets:** flash dumps contain Wi-Fi credentials, HomeKit keys and cloud
  certificates. Never print or commit values from them.

## Build and test

```bash
# Component: compile a device config whose external_components entry is
#   - source: {type: local, path: <this repo>/components}
esphome compile my-fp2.yaml                # needs a secrets.yaml next to it

# Card: serve the repo and open the test page
python3 -m http.server 8799 --bind 127.0.0.1   # then /fp2-card-test.html
node --check card.js

# Scripts: all tests (the real-backup ones skip without a private backup)
python3 -m unittest discover -s scripts -p 'test_*.py'
```

The component builds with ESPHome 2025.12 and 2026.11. Keep both working:
guard newer APIs (see the `hasattr` checks in `__init__.py`).

## Working rules

- Check a firmware claim in the code before writing it down. Mark it
  CONFIRMED, LIKELY or OPEN (see [docs/reverse-engineering.md](docs/reverse-engineering.md)).
- `card.js` builds its DOM with `createElement`/`textContent`. Don't add
  `innerHTML`.
- Docs: British English, short sentences, one topic per file. History goes in
  [docs/changelog.md](docs/changelog.md), not in the reference pages.
