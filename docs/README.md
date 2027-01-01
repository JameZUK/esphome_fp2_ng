# Documentation

Everything about esphome_fp2_ng, one topic per file. Start with **Install**,
then **Configuration** and **Dashboard**. The rest is reference.

## Using it

| File | Read it when you want to… |
|------|---------------------------|
| [install.md](install.md) | Back up the stock firmware, flash ESPHome, install the card, recover a bricked unit |
| [ota-migration.md](ota-migration.md) | Move a stock FP2 to ESPHome over the air, without opening the case, and back to stock the same way (`fp2-migrate`, with a spare ESP32 board from macOS, Windows or Linux, or a Linux Wi-Fi adapter) |
| [configuration.md](configuration.md) | Look up a YAML option or entity, set up zones and grids, pick an operating mode, set up sleep monitoring |
| [room-occupancy.md](room-occupancy.md) | Keep the light on over somebody who sits still, and turn it off soon after they have left (experimental) |
| [light-check.md](light-check.md) | Switch the light on again when the room stays dark although somebody has come in, with an FP2 or other sensors |
| [dashboard.md](dashboard.md) | Use the Lovelace card and its map editor, set up live tracking and choose if positions are recorded, see what the radar sees in the radar viewer, build a dashboard, call the map API |
| [people-tracker.md](people-tracker.md) | Count several people who are near each other (experimental) |
| [naming.md](naming.md) | Choose a unit's names, have Home Assistant connect by name rather than IP, rename a unit that is in use |
| [factory-data.md](factory-data.md) | Check or restore the per-unit calibration (`fctry` partition) |
| [home-assistant.md](home-assistant.md) | Install the Aqara FP2 integration (it includes the card), have a light follow the room, keep long heat-map history, keep live positions out of the database, fetch radar firmware from your Aqara account |
| [radar-ota.md](radar-ota.md) | Update or repair the radar's own firmware |
| [troubleshooting.md](troubleshooting.md) | Fix a symptom, or check the known limitations |

## How it works

| File | Contents |
|------|----------|
| [hardware.md](hardware.md) | Board, chips, GPIO map, flash layout, test points |
| [protocol.md](protocol.md) | UART framing between the ESP32 and the radar, and the full SubID reference |
| [firmware.md](firmware.md) | How the stock ESP32 app and the three radar images behave, and open questions |
| [radar-firmware-versions.md](radar-firmware-versions.md) | Aqara version strings, known radar builds and their release notes |
| [radar-modding.md](radar-modding.md) | Changing the radar's firmware, with or without flashing, and getting a radar back |
| [reverse-engineering.md](reverse-engineering.md) | Ghidra / pyghidra setup and method for checking claims against the firmware |
| [radar-address-map.md](radar-address-map.md) | Converting old radar `FUN_` addresses to the current Ghidra programs |
| [development.md](development.md) | Repo layout, building, adding an attribute, the card test page, scripts |
| [changelog.md](changelog.md) | What changed, newest first |

## Conventions

- **Grids** are 14 × 14 cells of 0.5 m (7 m × 7 m), or 20 × 16 (10 m deep,
  8 m wide) on a wall mount, row 0 nearest the sensor. In YAML, `X` marks a
  cell and `.` leaves it clear.
- **SubIDs** are the radar's attribute IDs, written `0x0117`. Their meanings
  are in [protocol.md](protocol.md).
- **Status labels** in the reference docs: CONFIRMED (read in the firmware
  code or seen on a device), LIKELY, UNVERIFIED, OPEN (known question, not
  yet tested).
- **Addresses** for radar functions are the real load addresses in the
  current Ghidra programs. Older `FUN_` names from base-0 imports are
  converted in [radar-address-map.md](radar-address-map.md).
