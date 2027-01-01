<p align="center">
  <img src="images/logo.svg" width="128" alt="">
</p>

<h1 align="center">esphome_fp2_ng</h1>

<p align="center">
  <strong>Your Aqara FP2, unlocked.</strong><br>
  Local mmWave presence in ESPHome: live maps, zones, people counting,<br>
  heat-map history and sleep tracking. No cloud, no app.
</p>

<p align="center">
  <a href="#quick-start"><strong>Quick start</strong></a> ·
  <a href="docs/ota-migration.md#quick-start"><strong>Migrate without opening it</strong></a> ·
  <a href="docs/README.md">Docs</a> ·
  <a href="docs/changelog.md">Changelog</a>
</p>

> [!TIP]
> **No screwdriver. No soldering.** A stock FP2 can now move to ESPHome over
> Wi-Fi. [`fp2-migrate`](docs/ota-migration.md) backs up the unit's whole
> flash, installs ESPHome, and hands it to the ESPHome Device Builder to
> adopt. The case stays shut and the factory calibration stays intact.
>
> **All you need is a spare ESP32 board.** Plug any ESP32 dev board into a
> Mac, Windows PC or Linux machine and it becomes the radio for the
> migration. No special Wi-Fi adapter, no admin rights. A Linux machine with
> a Wi-Fi adapter that can run a hotspot works too.
>
> **Easy to try: going back is one command.** Not for you?
> `fp2-migrate restore-stock` puts Aqara's firmware back, over Wi-Fi as well
> ([how](#try-it-keep-it-or-go-back)).
>
> *Still new: units have migrated from Linux and from macOS so far
> ([test status](docs/ota-migration.md#test-status)).*
> [Quick start →](docs/ota-migration.md#quick-start)

esphome_fp2_ng replaces the FP2's stock ESP32 firmware with ESPHome and talks
straight to the sensor's TI IWR6843AOP radar. In Home Assistant you get
presence for the room and for up to 30 zones you draw yourself, live people
counts, posture, sleep vitals, fall detection, and a card with a live map and
an occupancy heat map. Everything stays on your network: no Aqara cloud, no
HomeKit, no app.

Forked from [hansihe/esphome_fp2](https://github.com/hansihe/esphome_fp2).

<table>
  <tr>
    <th width="50%">Live map</th>
    <th width="50%">Sleep Monitoring (light theme)</th>
  </tr>
  <tr>
    <td valign="top"><img src="images/card-map.png" alt="The card's live map: one person sitting in the Bed zone, another walking in from the entrance with a trail, a Desk zone, an interference cell and an excluded strip"></td>
    <td valign="top"><img src="images/card-sleep-light.png" alt="The card in Sleep Monitoring mode: one person lying in bed, light sleep, heart rate and breathing"></td>
  </tr>
  <tr>
    <th>Heat map (last 7 days)</th>
    <th>Map editor</th>
  </tr>
  <tr>
    <td valign="top"><img src="images/card-heatmap.png" alt="The heat map over a week: the bed and the desk glow brightest, an armchair by the door, walking routes between them, time per zone, the busiest spots and a day-by-hour chart"></td>
    <td valign="top"><img src="images/card-editor.png" alt="The map editor: renaming the Desk zone to Main desk, with sensitivity buttons and Save 1 change"></td>
  </tr>
  <tr>
    <th>Radar viewer: what the radar sees</th>
    <th>Radar viewer: where it sees well</th>
  </tr>
  <tr>
    <td valign="top"><img src="images/card-radar-follow-small.png" alt="The radar viewer following one person: their path on the map, and their echoes, signal, distance and speed over the last minute"></td>
    <td valign="top"><img src="images/card-radar-coverage-small.png" alt="The radar viewer's coverage map after a walk around the room: a strong signal near the sensor, a weaker one further away, and a corner that often gives no echoes"></td>
  </tr>
  <tr>
    <th>Radar viewer: every single echo</th>
    <th>Radar viewer: Doppler</th>
  </tr>
  <tr>
    <td valign="top"><img src="images/card-radar-echoes-small.png" alt="The radar viewer's radar screen: two people as clouds of echoes inside their rings, a fan, and single dots from furniture"></td>
    <td valign="top"><img src="images/card-radar-doppler-small.png" alt="The radar viewer's Doppler view: somebody walking away from the sensor and then back towards it, and a fan as a band on both sides that doesn't end"></td>
  </tr>
  <tr>
    <th>Radar viewer: why the light went off</th>
    <th>Radar viewer: the radar's own log</th>
  </tr>
  <tr>
    <td valign="top"><img src="images/card-radar-timeline-small.png" alt="The radar viewer's timeline: a bar for each person with the gaps in their echoes, and under them the room, the people count and the zones"></td>
    <td valign="top"><img src="images/card-radar-log-small.png" alt="The radar viewer's log: the radar's lines with time and frame, with a dropped track and a new one highlighted"></td>
  </tr>
</table>

More pictures, and what each view tells you:
[Radar viewer](docs/dashboard.md#radar-viewer).

## Features

**Presence and zones**
- Presence and motion for the whole room and for each zone (up to 30 zones).
- Zones drawn on a grid of 0.5 m cells: 20 × 16 cells (10 m deep, 8 m wide)
  on a wall mount, 14 × 14 (7 m × 7 m) in a corner.
- Live people count, in total and per zone.
- A [people tracker](docs/people-tracker.md) of its own on the ESP32
  (experimental), for several people who are near each other.
- Posture per zone (standing, sitting, lying) and walking distance.
- [Room Occupancy](docs/room-occupancy.md) (experimental): on while somebody is
  in the room, also when the radar has lost them because they sit still.
- [Timeouts](docs/configuration.md#people-who-have-left) (experimental) for
  people who have left but whom the radar still shows.
- [Fine zones](docs/configuration.md#fine-zones) of any shape, for places that
  the 0.5 m cells can't tell apart.
- A [light check](docs/light-check.md): switches the light on again when the
  room stays dark after somebody has come in.
- [Sensor Moved](docs/configuration.md#sensor-moved): tells you when the sensor
  was knocked and its map no longer fits.
- Excluded cells, interference spots and entrances. Excluded cells and
  interference can be auto-detected.
- Four operating modes: Zone Detection, Fall Detection, Sleep Monitoring and
  Fall + Positioning. Switching needs no radar reflash.

**Map and editor**
- A Lovelace card with a live map: people with trails, zones that fill when
  occupied, the sensor's field of view and 1 m distance rings.
- Status chips and a panel that follows the mode (zone list or sleep vitals).
- A map editor that paints and names zones and grids and saves them to the
  sensor. No reflash and no YAML edit needed.
- Live positions that Home Assistant needn't record: turn recording off and
  people still show on the card, with
  [nothing stored](docs/dashboard.md#what-it-stores-in-home-assistant).
- [Zone suggestions](docs/dashboard.md#suggest-zones) from the heat map: where
  people really stay, each with the reason.
- The whole map as YAML, to keep in your device config.
- Fits its column, from half a phone screen to a double-width column.

**Radar viewer**
- A second card that shows what the radar itself sees, live. It is there for
  when the radar misses somebody or loses them, and for the curious.
- **Map:** everybody the radar follows, what it is still unsure about, and why
  it let somebody go. Tap a person to follow their signal, distance and speed.
- **Timeline:** why the light went off, or stayed on.
- **Steps:** from echoes to presence, and the step where you got lost.
- **Coverage:** walk around, and the map shows where the sensor sees well.
- **Echoes** (experimental): a radar screen with every single echo, Doppler, a
  side view, and the things that keep echoing when nobody is there.
- **Log:** every line the radar prints, to filter, search and save.
- Nothing is recorded, and the radar only sends this while the card is open. It
  needs radar build 99 or 100
  ([set it up](docs/dashboard.md#set-up-the-viewer)).

**History and patterns**
- An occupancy heat map: where people spent time, standing, sitting or
  lying, over any range from the last hour to years.
- Time-of-day and weekday filters, time per zone and a day-by-hour "when"
  chart, so desks, doorways, seating and bed times stand out.
- The Aqara FP2 Home Assistant integration keeps that history as long as you
  choose and installs the card for you.

**Sleep and fall**
- Heart rate, breathing rate, sleep state and in-bed presence (Sleep
  Monitoring).
- Heart-rate deviation, worked out on the ESP32 from recent heart-rate
  readings.
- Fall detection (Fall Detection and Fall + Positioning modes).

**Hardware sensors**
- Ambient light (OPT3001) with the unit's factory calibration.
- Accelerometer orientation, which the radar uses for its geometry.
- Radar temperature, radar firmware version, radar state and a radar watchdog.
- The device button and the status LED.

**Local only**
- ESPHome native API and OTA updates over Wi-Fi after the first install,
  whether that was over the air or over serial.
- [Radar firmware updates](docs/radar-ota.md) from Home Assistant, with an
  update entity, and a repair tool for a radar whose firmware is damaged.

## Quick start

**1. Put ESPHome on the FP2.** Pick one:

- **Over the air, no disassembly**
  ([test status](docs/ota-migration.md#test-status)). With a spare ESP32
  board, from macOS, Windows or Linux. Download the
  [bridge image](docs/ota-migration.md#which-bridge-image) for your board
  from the [latest release](https://github.com/JameZUK/esphome_fp2_ng/releases/latest),
  then:

  ```bash
  pipx install "git+https://github.com/JameZUK/esphome_fp2_ng#subdirectory=tools/fp2-migrate"
  pipx inject fp2-migrate pyserial esptool
  fp2-migrate flash-bridge fp2-bridge-esp32c3-usb_jtag.bin --esp32-port auto   # once, with your board's image
  fp2-migrate --esp32-port auto   # backs up the flash, then installs ESPHome
  ```

  No ESP32 board? On Linux, a Wi-Fi adapter that can run a hotspot does the
  same job ([which adapters](docs/ota-migration.md#choosing-a-wi-fi-adapter)):
  run `fp2-migrate doctor`, then `fp2-migrate`.

  Then adopt the unit in the ESPHome Device Builder: it writes your config
  from [examples/fp2-migrated.yaml](examples/fp2-migrated.yaml). The
  step-by-step guide is in [docs/ota-migration.md](docs/ota-migration.md).
  Going back to stock is one command, explained
  [below](#try-it-keep-it-or-go-back).
- **Over serial.** Open the case, back up the stock flash twice and compare
  the copies, then flash ESPHome with the bundled 16 MB partition table.
  Erase with `erase_region 0x0 0x433000`; never use `erase_flash`. Then
  write your config from the minimal one in [docs/install.md](docs/install.md)
  or from [example_config.yaml](example_config.yaml). See
  [docs/install.md](docs/install.md).

**2. Set `mounting_position`** in the config. Every option is in
[docs/configuration.md](docs/configuration.md).

**3. Add the device** in Home Assistant through the ESPHome integration.
Later updates go over Wi-Fi.

**4. Install the Aqara FP2 integration** from Settings → Marketplace (HACS
before Home Assistant 2026.11), category **Integration**, and restart. Then
add it under Settings → Devices & services: pick **Heat-map history for an
FP2**. It brings the card, looks after live tracking and keeps the heat map's
history. Add the card to a dashboard; it needs the `get_map_config` and
`set_map_config` API actions from the example configs. See
[docs/home-assistant.md](docs/home-assistant.md) and
[docs/dashboard.md](docs/dashboard.md).

**5. Draw your zones** in the card's map editor and press Save.

Something wrong? See [docs/troubleshooting.md](docs/troubleshooting.md).

## Try it, keep it, or go back

An FP2 migrated over the air can go back to Aqara's stock firmware the same
way: no case opening, and no backup needed. One command, from any machine
that can reach the FP2 (no root, no hotspot):

```bash
fp2-migrate restore-stock 192.168.1.50   # the FP2's address while it runs ESPHome
```

- **What it does.** A migrated FP2 keeps Aqara's bootloader, partition table
  and factory data; only the app changed. The tool fetches Aqara's own copy
  of the stock app (1.3.6, from Aqara's CDN), or takes the app from your
  backup with `--stock-image`. It checks that it is the FP2's stock app, then
  sends it through ESPHome's normal update. The FP2 checks the image itself
  before it switches: if it refuses, it stays on ESPHome.
- **What you get back.** Aqara's firmware, with the unit's own calibration,
  HomeKit identity and serial. It starts in setup mode, ready to add in the
  Aqara Home app. The radar keeps its firmware build, Aqara's own.
- **Changed your mind again?** Run `fp2-migrate` once more and the unit
  goes back to ESPHome. It joins the Wi-Fi that ESPHome saved, so there's no
  Wi-Fi step.
- **Tested** on one unit on 2026-12-01, the whole round trip: ESPHome to
  stock in about a minute (15 s to send the app), then back to ESPHome.
  Not tried yet: adding a restored unit to Aqara Home, and units with an
  OTA password.
- **Limits.** It is for units migrated over the air. A unit flashed over
  serial has ESPHome's own partition table: it goes back over serial, with
  its backup ([docs/install.md](docs/install.md#going-back-to-stock)). The
  backup that `fp2-migrate` takes still restores the exact original flash,
  over serial.

The full guide is in
[docs/ota-migration.md](docs/ota-migration.md#going-back-to-stock).

## Documentation

| File | Contents |
|------|----------|
| [docs/install.md](docs/install.md) | Back up, flash, partition table, first config, card install, recovery |
| [docs/ota-migration.md](docs/ota-migration.md) | Stock to ESPHome over the air with `fp2-migrate`, no case opening, and back to stock the same way |
| [docs/configuration.md](docs/configuration.md) | Every YAML option and entity, zones and grids, mounting, modes, sleep setup |
| [docs/room-occupancy.md](docs/room-occupancy.md) | Is somebody in the room, also when they sit still and the radar has lost them (experimental) |
| [docs/light-check.md](docs/light-check.md) | Switching the light on again when the room stays dark, with an FP2 or other sensors |
| [docs/dashboard.md](docs/dashboard.md) | The Lovelace card, live tracking and what it stores, the map editor, the radar viewer, an example dashboard, the map API |
| [docs/people-tracker.md](docs/people-tracker.md) | Counting several people who are near each other (experimental) |
| [docs/naming.md](docs/naming.md) | Naming a unit, connecting Home Assistant by name rather than IP, renaming a unit in use |
| [docs/factory-data.md](docs/factory-data.md) | The `fctry` partition: check it and restore it from your backup |
| [docs/home-assistant.md](docs/home-assistant.md) | The Aqara FP2 integration: install, heat-map history, live positions, Aqara account |
| [docs/radar-ota.md](docs/radar-ota.md) | Radar firmware updates: the update entity, staging, OTA and its risks |
| [docs/radar-firmware-versions.md](docs/radar-firmware-versions.md) | Aqara versions, radar builds and their release notes |
| [docs/radar-modding.md](docs/radar-modding.md) | For developers: changing the radar's firmware, with or without flashing, and getting a radar back |
| [docs/troubleshooting.md](docs/troubleshooting.md) | Symptom, cause and fix; known limitations and open issues |
| [docs/hardware.md](docs/hardware.md) | ESP32, radar, accelerometer, light sensor, GPIO map |
| [docs/protocol.md](docs/protocol.md) | The ESP32 ↔ radar UART protocol and its SubIDs |
| [docs/firmware.md](docs/firmware.md) | How the component and the radar firmware images work |
| [docs/reverse-engineering.md](docs/reverse-engineering.md) | Ghidra setup and reverse-engineering notes |
| [docs/development.md](docs/development.md) | Building, testing and extending the component |
| [docs/radar-address-map.md](docs/radar-address-map.md) | Radar Ghidra addresses: old imports to real load addresses |
| [docs/changelog.md](docs/changelog.md) | Every change since the fork |
| [docs/README.md](docs/README.md) | Index of the docs |

Examples: [example_config.yaml](example_config.yaml),
[examples/fp2-dashboard.yaml](examples/fp2-dashboard.yaml) and
[examples/fctry_restore.yaml](examples/fctry_restore.yaml). Helper scripts
are described in [scripts/README.md](scripts/README.md).

## Requirements

- An Aqara FP2, and one of:
  - **for the over-the-air migration:** a spare ESP32 dev board (ESP32, S2,
    S3, C3 or C6) and Python 3.10+ on macOS, Windows or Linux; or Linux with
    NetworkManager and a Wi-Fi adapter that can run a 2.4 GHz hotspot
    ([which adapters work](docs/ota-migration.md#choosing-a-wi-fi-adapter));
  - **for the one-off serial flash:** a 3.3 V USB-serial adapter and a
    soldering iron.

  Going back to stock (`fp2-migrate restore-stock`) needs only Python 3.10+
  on a machine that can reach the FP2.
- ESPHome 2025.12 or newer with the ESP-IDF framework (tested with 2025.12.4
  and 2026.11.1). Changing the partition table over Wi-Fi needs 2026.11 or
  newer.
- Home Assistant 2025.3 or newer with the ESPHome integration. The Aqara FP2
  integration (with the card) installs from Settings → Marketplace, or from
  HACS before Home Assistant 2026.11.

## Spread the word

If esphome_fp2_ng is useful to you, please
[star it on GitHub](https://github.com/JameZUK/esphome_fp2_ng). Stars help
other FP2 owners find it. Telling people helps too: a post on the Home
Assistant forum or Reddit, or a word to a friend with an FP2 in a drawer.

## Credits

A massive thank you to [Hans Elias J. (hansihe)](https://github.com/hansihe)
for the original [esphome_fp2](https://github.com/hansihe/esphome_fp2)
component and the extraordinary
[protocol reverse engineering](https://github.com/hansihe/AqaraPresenceSensorFP2ReverseEngineering)
that made all of this possible. The UART protocol analysis, frame decoding and
initial SubID discovery were well outside my own skill set, and this project
simply would not exist without that foundational work.

- [niceboygithub](https://github.com/niceboygithub):
  [hardware documentation](https://github.com/niceboygithub/AqaraPresenceSensorFP2)
- [simmsb](https://github.com/simmsb): ESP-IDF 5.5+ I2C migration patch

Thank you as well to everyone who has sent code or a good bug report here.
Each of these made the project better:

- [mcuelenaere](https://github.com/mcuelenaere): the ESP32 USB bridge that
  lets `fp2-migrate` run from macOS, Windows and Linux without root
  ([#64](https://github.com/JameZUK/esphome_fp2_ng/pull/64)), the card's
  full 20 × 16 wall grid
  ([#65](https://github.com/JameZUK/esphome_fp2_ng/pull/65)), and the idea
  for live positions that Home Assistant doesn't record
  ([#71](https://github.com/JameZUK/esphome_fp2_ng/issues/71))
- [s0meguy1](https://github.com/s0meguy1): most of v2.8.0 and nearly all of
  v2.10.0. Presence that recovers from lost radar reports and from radar
  restarts, zone edits that stay with their zone, corner mounts on the map,
  entrances that are large enough, the right way round for approaching and
  receding, and the cause of the Delete False Targets hang. Room Occupancy, the
  people tracker, the light check, fine zones, the timeouts, Sensor Moved and
  zone suggestions. The idea for the radar's
  [raw points](docs/dashboard.md#echoes), and sharp bug reports
  ([#82](https://github.com/JameZUK/esphome_fp2_ng/pull/82)–[#117](https://github.com/JameZUK/esphome_fp2_ng/pull/117),
  [#126](https://github.com/JameZUK/esphome_fp2_ng/pull/126),
  [#129](https://github.com/JameZUK/esphome_fp2_ng/pull/129))
- [Syazvinski](https://github.com/Syazvinski): accelerometer and radar
  telemetry and their streams, per-zone approach, the pet filter switch, the
  light sensor pausing while the LEDs are lit, and full 20 × 16 grids in YAML
  and the map API
  ([#23](https://github.com/JameZUK/esphome_fp2_ng/pull/23)–[#27](https://github.com/JameZUK/esphome_fp2_ng/pull/27))
- [tomwellnitz](https://github.com/tomwellnitz): keeping the map under
  ESPHome's 5120-byte JSON limit
  ([#54](https://github.com/JameZUK/esphome_fp2_ng/pull/54)) and Auto-detect
  after a view change
  ([#58](https://github.com/JameZUK/esphome_fp2_ng/pull/58)), plus sharp bug
  reports ([#53](https://github.com/JameZUK/esphome_fp2_ng/issues/53),
  [#55](https://github.com/JameZUK/esphome_fp2_ng/issues/55),
  [#59](https://github.com/JameZUK/esphome_fp2_ng/issues/59),
  [#60](https://github.com/JameZUK/esphome_fp2_ng/issues/60))
- [jan-kiszka](https://github.com/jan-kiszka): a code clean-up
  ([#14](https://github.com/JameZUK/esphome_fp2_ng/pull/14)) and early
  reports on radar firmware extraction, zone detection and card scaling
  ([#2](https://github.com/JameZUK/esphome_fp2_ng/issues/2),
  [#12](https://github.com/JameZUK/esphome_fp2_ng/issues/12),
  [#13](https://github.com/JameZUK/esphome_fp2_ng/issues/13))
- [chrisby4563](https://github.com/chrisby4563): the `fp2-migrate` hotspot
  stall, traced to the exact call
  ([#63](https://github.com/JameZUK/esphome_fp2_ng/issues/63)), and the
  first user-confirmed Adopt in the ESPHome Device Builder
- [nobodypb](https://github.com/nobodypb): radar UART command findings
  ([#1](https://github.com/JameZUK/esphome_fp2_ng/issues/1))
- [virtualben89](https://github.com/virtualben89): the Marketplace install
  that failed without `card.js`
  ([#42](https://github.com/JameZUK/esphome_fp2_ng/issues/42))
- [h3n3b0sch](https://github.com/h3n3b0sch): `fp2-migrate` asking for a
  release that didn't exist yet
  ([#28](https://github.com/JameZUK/esphome_fp2_ng/issues/28))
- [propi62](https://github.com/propi62): the `fp2-migrate` download loop, with
  the log that gave the cause away
  ([#77](https://github.com/JameZUK/esphome_fp2_ng/issues/77))
- [l0rdsami](https://github.com/l0rdsami): presence that stayed off after a
  restart ([#80](https://github.com/JameZUK/esphome_fp2_ng/issues/80))
- [bpepino](https://github.com/bpepino): the corner mount drawn in the wrong
  place ([#81](https://github.com/JameZUK/esphome_fp2_ng/issues/81))

## Licence

esphome_fp2_ng's own work is released under the [MIT License](LICENSE). It
started as a fork of [hansihe/esphome_fp2](https://github.com/hansihe/esphome_fp2),
which has no licence yet ([hansihe/esphome_fp2#5](https://github.com/hansihe/esphome_fp2/issues/5)).
The parts that still come from that project aren't covered by the MIT
License and stay under their author's copyright. They are about a fifth of
the code in the two ESPHome components, some of `example_config.yaml`, and
four installation photos; [NOTICE](NOTICE) lists them. The Home Assistant
integration, the card, `fp2-migrate` and the docs are all MIT. This changes
when upstream adds a licence.

## Disclaimer

This project is not affiliated with or endorsed by Aqara, Texas Instruments or
Apple. Use it at your own risk. Flashing custom firmware voids your warranty
and can brick the device if done wrongly. Always back up the stock firmware
first.
