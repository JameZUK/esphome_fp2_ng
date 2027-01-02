# Changelog

Changes in esphome_fp2_ng, newest first. It records what changed for users
and anything that alters behaviour or breaks a config; git history holds the
detail. ⚠ marks changes that may need a config update.

## Changes from upstream

esphome_fp2_ng is a fork of [hansihe/esphome_fp2](https://github.com/hansihe/esphome_fp2).
Compared with upstream it:

- **Fixes** a report-switch fall-through that misparsed short frames, null
  pointers when global zone sensors are absent, the ESP-IDF 5.5+ I2C build,
  wall mounting in the card, the accelerometer PI constant, the ACK format,
  and the zone grid offset per mount.
- **Adds** an operating mode select for all three radar images (Zone
  Detection, Fall Detection, Fall + Positioning, Sleep Monitoring).
- **Adds sensors:** live global and per-zone people counts, per-zone posture,
  fall detection (0x0121), sleep monitoring (heart rate, respiration, derived
  heart-rate deviation, sleep state and presence), walking distance, a radar
  state sensor and an orientation sensor.
- **Adds sensor support:** the OPT3001 light sensor and accelerometer with
  their factory calibration from `fctry`.
- **Adds tools:** auto-calibration and clear buttons, Reset Absence, Delete
  False Targets, and a radar firmware repair tool (XMODEM-1K).
- **Adds a map:** a rewritten Lovelace card with a map editor that saves
  zones to the sensor.
- **Documents** the UART protocol, the three radar images and the Ghidra
  setup used to check them.

## 2027-01-02: v2.10.2

Release v2.10.2.

The experimental people tracker counts one person alone as one, by s0meguy1.
Nothing else changes: only sensors with `aqara_fp2_people_tracker` in their
config need an update.

**Fixed**

- **People tracker:** one person alone was often counted as two or three, above
  all in bed, where chest and legs look like two people. The tracker keeps an
  account of who came in and went out to tell the two apart, but it also counted
  people who only walked past the open door, reflections and false tracks. It
  doesn't any more. Draw the walls in the edge map: a reflection from behind one
  is then nobody ([people-tracker.md](people-tracker.md),
  [#134](https://github.com/JameZUK/esphome_fp2_ng/pull/134)).

## 2027-01-02: v2.10.1

Release v2.10.1.

Home Assistant can keep fetching Aqara's radar updates when every FP2 runs
ESPHome. Only the integration and `fp2-migrate` change: sensors already on
v2.10.0 don't need flashing.

**Fixed**

- **Radar updates with every FP2 on ESPHome.** Aqara offers the radar file only
  to an FP2 on its newest ESP32 app, which a migrated one never installs. The
  Aqara account's option to report such an FP2 as up to date sent a format that
  Aqara answered with "OK" and ignored. It now sends the one that works, and
  checks that the radar file is really offered
  ([radar-ota.md](radar-ota.md#firmware-from-your-aqara-account)).

**Docs**

- How to [keep an FP2 on your Aqara account](ota-migration.md#keep-it-on-your-aqara-account)
  when you migrate it, so that Home Assistant can still fetch radar updates.
  Holding the button normally removes it. `fp2-migrate` now says so before it
  starts.

## 2027-01-01: v2.10.0

Release v2.10.0.

Delete False Targets no longer hangs the radar, deleted zones turn off, and
Sleep Monitoring reads the bed's in/out flag the right way round. New and
optional: Room Occupancy, a second people tracker, a light check, fine zones,
timeouts for people who have left, a sensor that notices it was moved, and zone
suggestions in the map editor. Without them in your config, nothing changes.

**Added**

- **Sensor Moved:** the opt-in `sensor_moved` (under `aqara_fp2_accel`) turns
  on when the sensor has hung more than 5° from its stored position for ten
  seconds, so its map no longer fits. `moved_angle` shows how far it is turned,
  and the `confirm_position` button stores the present position. It can't see a
  turn to the left or right ([configuration.md](configuration.md#sensor-moved)).
- The radar's [debug text](configuration.md#radar-debug-text), the
  [radar viewer](dashboard.md#radar-viewer) and its
  [Echoes](dashboard.md#echoes) also work with radar build 99.
- `still_timeout` (experimental, off by default): deletes any track the radar
  has seen nothing of for this long, for example 2 h. In a zone of type `bed`
  at sensitivity high the radar keeps somebody for ever, also when they have
  left unseen ([configuration.md](configuration.md#people-who-have-left)).
- `interference_timeout` (experimental, off by default): deletes a track that for
  this long only something in the interference cells has kept, such as a fan or a
  3D printer, after somebody has walked away from it
  ([configuration.md](configuration.md#people-who-have-left)).
- `ghost_timeout` (experimental, off by default): the radar can keep presence on
  for up to 5 minutes after somebody has walked out. This deletes the track of
  somebody last seen walking at a drawn entrance, once the radar has seen nothing
  of them for this long, for example 30 s
  ([configuration.md](configuration.md#people-who-have-left)).
- `log_only: true` for each of these three: it deletes nothing, and the log says
  what it would have deleted and when somebody was next seen.
- `light_check`, a component of its own: notices that the light didn't come on
  when somebody walked in, and switches it on again. It works with any presence
  sensor and light sensor ([light-check.md](light-check.md)).
- **Room Occupancy** (experimental): `aqara_fp2_room_occupancy` says whether
  somebody is in the room, also when the radar has lost them because they sit
  still. Whoever walks out counts for one minute more, whoever fades inside for
  the hold time of that place. `staying` tells who has stopped from who only
  passes through. It is a component of its own, and nothing changes without it
  ([room-occupancy.md](room-occupancy.md)).
- `fine_zones`: zones of any shape, given by their corners in cm, for places
  that the radar's 50 cm cells can't tell apart, such as a toilet and the sink
  beside it ([configuration.md](configuration.md#fine-zones)).
- **People tracker** (experimental): `aqara_fp2_people_tracker` is a second
  tracker, on the ESP32, which keeps several people apart better than the
  radar's own. It reports how many are in the room and where, next to the
  radar's values. It is a component of its own, and nothing changes without it
  ([people-tracker.md](people-tracker.md)).
- Card: **Suggest zones** in the map editor adds draft zones where the heat map
  shows that people stay, each with a name, a sensitivity and the reason. Check
  them, then save. It needs `occupancy_heatmap` and 3 days of data. Days from
  before the sensor's mount, mirror or position changed don't count; the
  integration's heat-map history notes the first two
  ([dashboard.md](dashboard.md#suggest-zones)).
- For developers: a component of its own can
  [follow the radar](development.md#a-component-that-follows-the-radar). It
  gets every single point and everybody the radar follows, and learns when the
  radar restarts.

**Fixed**

- A zone that is deleted or emptied while somebody is in it turns off. The
  radar forgets such a zone without a last report, so it stayed occupied until
  the whole room was empty.
- **Calibrate Room Boundaries** keeps the current boundaries when the radar
  followed nobody. It used to replace them with an empty grid.
- Card: the map editor no longer goes blank when you open it within a second
  of saving a zone or loading the page, or when the card's own settings change
  while it is open. A name you are typing keeps its focus. When the card is set
  to another sensor, the edit ends: it would have been saved to that one.
- **Trigger Radar OTA** no longer sends its trigger into a radar that is
  already asking for an image, as when only the ESP32 has restarted after a
  reset. It listens first and starts when the radar asks.
- Fetching a radar image (the radar update entity, or **Stage Radar
  Firmware**) could restart the ESP32 on a busy sensor. Nothing else runs
  while the flash is being erased, and the pauses in between were too short
  for the main loop. They are longer now, which takes about 6 seconds more.
- **Delete False Targets**, and the card's **Clear ghost targets**, could hang
  the radar until the watchdog reset it a minute later: in Zone Detection it
  can't delete a track it has only just found. The component now deletes only
  what the radar reports, one track with each report
  ([firmware.md](firmware.md#delete-false-targets)).
- Sleep Monitoring: the bed's in/out flag (0x0171) was read upside down, so
  **Sleep Presence** could go off when somebody moved back to the middle of the
  bed, and stay off until they got up. Somebody who comes back to bed and lies
  awake is noticed too. The flag was checked on a real FP2 with people walking
  in and out of the bed area; not yet tried with a sleeper.

**Docs**

- ⚠ **Press Reset Absence only when the room is empty.** The docs said it
  doesn't start noise learning. It does: for 12 s the radar learns what it sees
  as background, and a person who is there isn't seen on that spot afterwards,
  also after a restart. The same goes for Calibrate Interference, which needs
  the room empty for 25 s, not 8 ([configuration.md](configuration.md),
  [firmware.md](firmware.md#still-for-an-hour-the-background-map)).
- **Draw entrances at least 2 m wide and 1 m deep.** One drawn 1 m wide doesn't
  count for people who are first seen straight in front of the door, and one
  that is a single cell deep doesn't for the half metre right behind it, so they
  appear up to 2 s later. And where a door leads into an Excluded area, an
  entrance has to cover it, or a zone that reaches up to the door keeps whoever
  has left for a minute or more ([configuration.md](configuration.md#grid-types)).
- Troubleshooting has "Presence goes off while someone sits still".
- FW1 build 99 was read again, and parts of it were run in an emulator: when a
  person is first reported and what an entrance grid changes, what ends a
  track, what the pet filter does to presence, which READs are harmful
  (0x0143), the meaning of every byte of a target record, how the radar takes
  its tilt out of a position, and why someone who has left can seem to stand in
  the room for minutes
  ([firmware.md](firmware.md#fw1-tracking-zone-detection),
  [protocol.md](protocol.md)).
- [Changing the radar's firmware](radar-modding.md): the raw points need no
  changed radar firmware any more. The page no longer points to a pull request
  that had one.

## 2027-01-01: v2.9.0

Release v2.9.0.

The radar viewer shows every single echo: on a radar screen, as Doppler, from
the side, and as a list of the things that keep echoing. It is experimental
and off by default. Nothing else changes for you if you leave it off.

**Added**

- **Radar viewer: Echoes.** Every single echo the radar picks up, as a radar
  screen with an afterglow, as Doppler, from the side, and as a list of the
  things that keep echoing. It needs the new option `radar_debug_points`, which
  is experimental and off by default ([Echoes](dashboard.md#echoes)). The idea
  comes from s0meguy1's raw points
  ([#105](https://github.com/JameZUK/esphome_fp2_ng/pull/105)).

**Fixed**

- Radar debug text: after a radar restart it could stay off, if one of the
  radar's answers got lost during the setup. The component now sends such a step
  again.
- Radar viewer: the distance of the person you follow no longer breaks over two
  lines.

**Documentation**

- The [radar viewer](dashboard.md#radar-viewer) has pictures of every view, and a
  place among the features in the README.
- [Changing the radar's firmware](radar-modding.md), a new page for developers:
  how s0meguy1 added raw points to the radar, the same addresses for build 100,
  how to try a change in the radar's memory without flashing it, and how to get
  a radar back after a bad flash.
- [Radar firmware OTA](radar-ota.md) explains what the radar's first bootloader
  does: it erases the three programs before it asks for the new ones.

## 2027-01-01: v2.8.0

Release v2.8.0.

Presence that recovers from lost reports and radar restarts, zone edits that
stay with their zone, a corner mount drawn in its corner, and a radar viewer
that shows what the radar sees. Most of the fixes are by s0meguy1. ⚠ Check
three things before you update the sensor: `proximity_event`,
`radar_ota_probe` and automations that wait for presence to go `off`, all
below.

**Added**

- **Radar debug text** (`radar_debug_switch`, off by default): the ESPHome log
  shows what the radar's tracker sees and, in English, why it deletes a track.
  The debug port has every line on its new `text` channel.
  Presence, zones and people counts go on as usual. It needs radar build 100 in
  Zone Detection ([Radar debug text](configuration.md#radar-debug-text)).
- **Radar viewer**, a second card (`custom:aqara-fp2-radar-card`) that shows
  what the radar's tracker does, live: a map with each track, where and why it
  ended and the points per frame, and a log you can filter, search and save.
  It needs the Aqara FP2 integration, `radar_debug_switch` and the new
  `radar_debug_sensor`. Nothing is recorded
  ([Radar viewer](dashboard.md#radar-viewer)).
- **Radar viewer: Timeline, Steps and Coverage.** A bar for each track above
  the room, the people count and the zones shows why a light went off. The
  steps from echoes to presence show where somebody is missed. A map that
  fills in as you walk shows where the sensor sees well. Tap a track to follow
  its signal, distance and speed.
- **Whole map as YAML** on the map editor's **Sensor** tab: every zone and
  area, the mount and the changed settings, ready for your device config
  ([One source of truth](configuration.md#one-source-of-truth)).
- `presence_when_lost`: what presence says while the radar is `Lost`:
  `unknown` (the new default), `off`, or its last state (`keep`, as before)
  ([configuration.md](configuration.md#when-the-radar-is-lost)).

**Changed**

- ⚠ When the radar is gone for good (`radar_state` reads `Lost`), presence,
  motion and the people counts read *unknown*, for the room and for every zone,
  until it is back. They used to keep their last state, so a room could stay
  occupied for ever. An automation that waits for `off` doesn't run on
  *unknown*: trigger on Radar State changing to `Lost` for that, or set
  `presence_when_lost`
  ([#111](https://github.com/JameZUK/esphome_fp2_ng/issues/111)).
- The card says **Unknown**, not **Clear**, for a room or a zone whose
  presence is unknown or unavailable.

**Removed**

- ⚠ **Radar OTA Probe** (`radar_ota_probe`). The radar erases its firmware before
  it answers the update handshake, so a successful probe left it on its factory
  backup until a full update. Delete the option from your YAML.
  **Trigger Radar OTA** starts with the same handshake
  ([#107](https://github.com/JameZUK/esphome_fp2_ng/issues/107)).

**Fixed**

- Presence no longer stays off when someone is moving while the sensor
  starts. The radar can report them up to two seconds before the component
  sends its settings, and it reports a state only when it changes. The
  component then published "empty" over it, for the whole room, for zones,
  for motion and for the people count, until the room had been empty once. It
  now publishes what the radar has said since it started
  ([#80](https://github.com/JameZUK/esphome_fp2_ng/issues/80)).
- Reset Radar and the radar watchdog drop what is left of the old radar's
  output, so a report from before the reset can't be taken for a new one.
- `radar_state` reads `Presence`, not `Ready`, when someone is there as the
  settings go out.
- A radar frame that lost bytes on the wire no longer takes the next one with
  it. The radar sends each presence change only once, so the second loss could
  leave presence or a zone wrong until the next visit.
- A presence report lost on the UART no longer leaves presence stuck on or off
  until the next visit. The radar sends each change once. In Zone Detection the
  component now asks it for the room's state after every heartbeat (1.2 s), and
  checks each zone against the target records. It logs a warning when it finds
  a lost report.
- **Total People** corrects itself within a few seconds when a report was lost,
  and works in **Fall + Positioning**, whose radar firmware never sends the
  total.
- Picking the **Operating Mode** that is already active, or going from one fall
  mode to the other, no longer marks an occupied room as empty. The radar does
  not restart then, and reports presence only when it changes.
- A radar that restarts by itself is noticed at once and gets its settings
  again. Until now presence kept its old state and the target stream stayed
  off.
- When the radar runs another mode than the one selected (after a spell on
  stock firmware, or three lost messages in a row), the component selects it
  again, at the latest after the next restart. It only logged the difference.
- The light sensor is set up again after a failed start, and reads unknown
  instead of its last value when it stops answering. One failed transfer at
  boot used to leave it without readings until the next restart.
- With a slow `update_interval` (200 ms or more), or an accelerometer that does
  not answer, the radar was told a tilt of 0° when it asked, and turned
  everything it sees by 90° until its next reset. It is now told 90°, which
  turns nothing, and the first samples come faster.
- **Vibration** no longer comes on for 10 seconds after every start on units
  with larger factory corrections of the accelerometer.
- The entrances that radar build 99 learns by itself show on the card, dashed,
  while you have drawn none. The radar sends that grid as a read response,
  and the component only logged those.
- ⚠ `proximity_event` had `approaching` and `receding` the wrong way round. The
  radar sends 6 when someone comes nearer than the closing distance and 7 when
  they are 1 m beyond it again. Swap the two in automations that use them.
- The debug port's `raw` channel no longer drops what follows the first 256
  bytes read in one loop, as with long frames or after a blocked loop.
- `fp2-migrate` tries up to five times to join the FP2's hotspots. One failed
  try stopped the run, although ESPHome was already on the FP2 and only its
  Wi-Fi was missing.
- The name, type and color that the card saves for a zone went by the zone's
  number, so adding or removing a YAML zone gave them to another one. They now
  go by the zone's `id`, or by the slot number, and so do its area and
  sensitivity. Flash this version before you change the zones: its first start
  takes over what is saved, by the numbers the zones have then
  ([#108](https://github.com/JameZUK/esphome_fp2_ng/issues/108)).
- Once the YAML has the same zone name or type as the one saved from the card,
  the YAML decides again. Until now the saved one won for good.
- A debug client that vanished in raw mode without closing its connection, such
  as a laptop that goes to sleep, left the sensor without presence. The sensor
  now drops a client after about a minute without an answer, and raw mode ends
  with the last client ([#109](https://github.com/JameZUK/esphome_fp2_ng/issues/109)).
- Card: a corner mount is drawn in the corner. The sensor was at the top edge,
  looking straight down the map; it is now in the upper left or right corner,
  facing into the room, with the distance rings around it. A person's distance
  from the sensor was up to 4 m wrong, and so were the places the heat map
  names. People and zones were in the right cells all along: for a corner
  mount the radar turns its positions by 45°, so the walls run along the map's
  edges ([#81](https://github.com/JameZUK/esphome_fp2_ng/issues/81)).
  If your sensor is on a wall and the card now shows it in a corner, set
  `mounting_position: wall`. The default is `left_corner`, and the radar takes
  the room as turned by 45° until you do.
- The card and the docs no longer say that zones stay where they are in the
  room when the mount changes. They keep their cells, which are then other
  places in the room: draw them again
  ([dashboard.md](dashboard.md#sensor-tab)).
- **Mark it as an entrance** made an entrance that is too small for the radar:
  people who came in appeared up to 2 s late. It now marks at least 4 cells
  along the wall and 2 across it, one row on each side. For entrances made
  earlier, press the button on the door again
  ([#110](https://github.com/JameZUK/esphome_fp2_ng/issues/110)).
- Card: the map editor's toolbar goes away after **Cancel** and **Save**. Its
  buttons stayed on screen and did nothing.

**Docs**

- The example configs send states at once (`batch_delay: 0ms`), keep the Wi-Fi
  radio awake (`power_save_mode: none`), and don't restart while Home Assistant
  is away (`reboot_timeout: 0s`). Add the lines to your own config: a light
  comes on about 0.1 s sooner
  ([troubleshooting.md](troubleshooting.md#the-light-comes-on-late)).
- Why Calibrate Room Boundaries can't work with a right corner mount in a room
  under 4 m wide
  ([troubleshooting.md](troubleshooting.md#room-boundaries-no-usable-result)).
- v2.7.1's download fix for fp2-migrate now has real migrations behind it:
  eleven FP2s, one of them through a classic ESP32 board
  ([ota-migration.md](ota-migration.md#which-bridge-image)).

## 2026-12-29: v2.7.1

Release v2.7.1.

A fix for fp2-migrate, and documentation. Update fp2-migrate before you
migrate an FP2, above all through an ESP32 board. Nothing changes on the
sensor, in the integration or in the card.

**Fixed**

- fp2-migrate: the FP2 downloads the ESPHome bootstrap once instead of ten
  times. Aqara's updater repeats a download until its recorded progress is
  exactly 100%, which it never is for some image sizes, our bootstrap's among
  them. Through an ESP32 board with a USB-to-serial chip, ten downloads took
  longer than the FP2 waits, so the bootstrap was never installed
  ([#77](https://github.com/JameZUK/esphome_fp2_ng/issues/77)). The tool now
  pads images to a size that works, your own included. Other migrations
  should be about 30 s quicker. Not tried on a real FP2 yet.
- fp2-migrate says when the FP2 downloads an image again, and when it gave up
  and still runs its old firmware. It used to say "it is rebooting into the
  new image".

**Docs**

- Live positions are covered throughout: how to turn recording off step by
  step, how to delete positions already stored, more troubleshooting, and a
  new picture of the **Sensor** tab
  ([dashboard.md](dashboard.md#what-it-stores-in-home-assistant)).
- The install guides say that the integration needs an entry before the card
  works; it read as if that were only for the heat map. The minimal config in
  [install.md](install.md) now has the `occupancy_heatmap` sensor which that
  entry needs.
- The card's test page also simulates live tracking and the recording setting
  ([development.md](development.md#testing-the-card)).

## 2026-12-22: v2.7.0

Release v2.7.0.

Live positions can now show on the card without Home Assistant recording
them, and `auto_tracking` no longer leaves live tracking on after the card is
closed. Update the Aqara FP2 integration, or the card if you use it on its
own. The sensor needs no new firmware, and fp2-migrate hasn't changed.

**Added**

- **Live positions that Home Assistant doesn't record**
  ([#71](https://github.com/JameZUK/esphome_fp2_ng/issues/71), suggested by
  mcuelenaere). Set **Record in Home Assistant** to **Off** in the map
  editor's **Sensor** tab, and people still show on the card with no states,
  events or database rows. It disables the sensor's **Targets** entity; the
  integration then passes the positions from the ESPHome connection to the
  open cards only. Recording stays on unless you turn it off
  ([dashboard.md](dashboard.md#what-it-stores-in-home-assistant)).

**Fixed**

- **`auto_tracking` could leave Report Targets on for good**, recording
  positions around the clock. Closing or reloading the browser tab left it
  on, and later visits took it for a switch someone had turned on. With the
  integration, Home Assistant now counts the cards that are watching and turns
  it off about 10 seconds after the last one goes. A card used on its own
  turns it off when the page goes away, and tidies up after a crash the next
  time it is used.
- With several cards open, the first to close no longer stops live tracking
  for the others (with the integration).
- Live tracking started by opening the map editor stops when the editor
  closes, unless `auto_tracking` is on.
- On a wall mount, everyone on the map had a false half-metre trail beside
  them just after the card loaded (since v2.6.0).

**Changed**

- With `auto_tracking`, live tracking pauses while the browser tab is hidden.

**Docs**

- How much live positions store in Home Assistant, and two ways to avoid it
  ([dashboard.md](dashboard.md#live-tracking)).

## 2026-12-20: v2.6.1

Release v2.6.1.

fp2-migrate fixes and a rewritten migration guide. fp2-migrate's hints now
name options that work as typed, it points macOS and Windows users to a
spare ESP32 board, and it no longer misreads a quick canary as the FP2
never leaving the hotspot. The migration guide is easier to follow and
says up front that a spare ESP32 board is all you need. Reinstall
fp2-migrate for the fixes. Nothing changes on the sensor, in the
integration or in the card.

**Fixed**

- **fp2-migrate's hints name options that work as typed.**
  - The ESP32 bridge's CRC warning suggested `--baud`, which doesn't exist.
    It now suggests a lower `--esp32-baud` with a `uart0` image, and a
    shorter cable or another USB port on native USB, where the baud rate
    doesn't apply.
  - Global options such as `--stock-image`, `--interface` and `--yes` also
    work after the command, as the tool's hints suggest them:
    `fp2-migrate restore-stock HOST --stock-image FILE` used to stop with
    "unrecognized arguments".
  - Without `--esp32-port` on macOS or Windows, the tool said it needed root
    for NetworkManager and asked for `sudo` (on Windows it would crash). It
    now says to use a spare ESP32 board with `--esp32-port auto`.
  - With no Wi-Fi adapter that can run a hotspot, `run` asked to choose one
    with `--interface`. It now says none can, and suggests an ESP32 board,
    as `doctor` does. When the bridge doesn't answer, the message says how
    to check the port, the firmware and the image.
- **fp2-migrate could report that the FP2 never left the hotspot when it
  had.** After the image download the tool waits for the FP2 to leave the
  hotspot, then asked once more. If the backup canary had already rejoined
  by then, the tool stopped with "still on the hotspot 3 minutes after the
  download". On hardware the canary is away for seconds, so this was
  unlikely; it now keeps the answer that saw the FP2 go. The bridge's
  simulated FP2 in the tests also stays away until the tool has seen it go,
  which fixes an intermittent CI failure on macOS.

**Docs**

- The over-the-air migration guide
  ([ota-migration.md](ota-migration.md)) is rewritten to be easier to
  follow. It starts with a choice between a spare ESP32 board (macOS,
  Windows or Linux) and a Linux Wi-Fi adapter, then a quick start for each,
  what happens during the run, and what to do after. Reference material
  moved to the end, and it now covers the ESP32 bridge: which image to
  flash, the `ports` and `flash-bridge` commands, `--esp32-port` and
  `--esp32-baud`, and troubleshooting.
- The README says a spare ESP32 board is all the migration needs, and its
  quick start uses one. The feature list gives the wall mount's 20 × 16 zone
  grid.

## 2026-12-20: v2.6.0

Release v2.6.0.

Two new features from mcuelenaere and one fp2-migrate fix. fp2-migrate can
now run from macOS, Windows or Linux without root, with a spare ESP32 board
as its radio. The card shows and edits the sensor's full 20 × 16 grid on a
wall mount. The hotspot step no longer stalls on a DNS lookup. Update the
integration (or the card) for the full grid, and fp2-migrate for the bridge
and the fix. Nothing changes on the sensor, so a rebuild is optional.

**Added**

- **The card shows and edits the full 20 × 16 grid on a wall mount** (PR
  #65 by mcuelenaere). The map used to stop at 7 m (a 14 × 14 window), so
  the far end of a deeper room couldn't be seen or painted. On a
  wall-mounted sensor the map now covers all 10 m × 8 m, and zones and the
  other layers can be painted out to 10 m. Corner mounts keep the 14 × 14
  window, and so does a sensor whose map is too large to include the full
  grids. The heat map still covers the first 7 m. Update the integration
  (or the card); sensors have sent the full grids since v2.3.0.
- **fp2-migrate: run it from macOS, Windows or Linux without root, with a
  spare ESP32 as the radio** (PR #64 by mcuelenaere). `--esp32-port` uses a
  USB-connected ESP32 board, flashed with the new bridge firmware in
  `tools/fp2-migrate/bridge/`, to run the hotspot and carry the FP2's
  connections over USB. No AP-mode Wi-Fi adapter, NetworkManager, firewall
  rules or `sudo` are needed. `fp2-migrate ports` lists the boards it sees,
  and `fp2-migrate flash-bridge` flashes one. Prebuilt images for the
  ESP32, S2, S3, C3 and C6 are attached to releases from this one on.
  Migrations have run end to end with an ESP32-C3 from macOS; the other
  chips build but haven't done a full migration yet. The Linux
  `--interface` path is unchanged.

**Fixed**

- **fp2-migrate: the hotspot step could stall for about 2 minutes, so the
  FP2 gave up** (issue #63, reported by chrisby4563). Starting the image
  server did a reverse DNS lookup of the hotspot address. With the only
  Wi-Fi adapter running the hotspot, the host's DNS servers can be out of
  reach, and the lookup waited for the resolver to give up. The FP2 joined
  in seconds, found no dispatcher, and went back to setup mode, and the run
  stopped with "the FP2 joined no dispatcher within 150 s". The servers now
  start without any lookup.

## 2026-12-14: v2.5.7

Release v2.5.7.

Three card fixes and one sensor fix. Auto-detect keeps following a run
after a view change and shows when the sensor refuses an Undo, the heat map
no longer asks again on every update after a failed load, and the debug
port's raw mode now holds the sensor's own commands. Update the integration
(or the card) for the card fixes; rebuild the sensor only if you use the
debug port's raw mode.

**Fixed**

- **Auto-detect stayed on "running" after a view change.** Leaving the
  dashboard view while a run was going stopped the card's polling, and
  coming back didn't start it again, so the panel showed the run as
  running until the page was reloaded. The card now picks the run up
  again when it is shown, with one polling loop even if the card is moved
  while a poll is out (PR #58 by tomwellnitz).
- **Undo after Auto-detect reported success when the sensor refused it.**
  The card didn't read the `set_map_config` response, so a refusal (for
  example during a radar firmware update) still showed "The previous grid
  is back on the sensor". It now shows the sensor's reason (PR #58).
- **Debug port raw mode: the sensor still sent its own commands to the
  radar** (issue #59). `MODE RAW` stopped the decoding but not the command
  queue, so a button, switch or select changed in Home Assistant, or a write
  from the card, went out in the middle of the client's traffic. Its ACK was
  never decoded, so the sensor sent it three times in all, then dropped it
  and counted it as lost. Queued commands now wait until `MODE NORMAL` or
  the last client leaves (turning the Debug Port switch off drops every
  client), and then go out as usual.
- **The card asked for the heat-map history again on every update after a
  failed load** (issue #60), several times a second while the heat-map view
  was open, and the error banner flickered. After a failed load the card now
  waits 60 s before it tries again, as it does after a good one. Changing the
  view or a filter still tries at once.

## 2026-12-13: v2.5.6

Release v2.5.6.

Two fixes in the sensor: the card works again with a larger map, and
Calibrate Room Boundaries no longer excludes the whole room. Rebuild the
sensor to get them. The integration and card are unchanged apart from their
version.

**Fixed**

- **The card showed no zones or boundaries with a larger map** (several
  zones, `zone_slots`, long entity names), and Home Assistant logged
  "Invalid JSON response" for `get_map_config`. ESPHome 2026.3 and later cuts
  a JSON action response at 5120 bytes. The sensor now leaves out the
  80-character `*_full` grids when the map would not fit; the card reads
  only the 56-character grids. A map that is still too big is logged as a
  warning ([configuration.md](configuration.md#mounting)). Issue #53, fixed
  by tomwellnitz in PR #54.

- **Calibrate Room Boundaries could exclude the whole room** (issue #55). If
  the radar followed nobody in the left half of its grid, it returned a grid
  with every cell set. That half is the 8, 7 or 6 leftmost columns of the
  card's map with `left_corner`, `wall` or `right_corner`. The sensor applied
  that grid, so nobody was detected until the boundaries were cleared. The
  radar's own loop also overwrites about 4 KB of its memory when this
  happens. The sensor now never applies a grid with every cell set. It keeps
  the boundaries it had, reports `Room boundaries: no usable result` (the
  card shows the reason) and restarts the radar to clear its memory. Without
  `radar_reset_pin` it asks for a restart instead
  ([troubleshooting.md](troubleshooting.md#room-boundaries-no-usable-result)).

**Changed**

- Release builds: the fp2-migrate images are built without write access and
  without the shared toolchain cache, and a separate release-only job attaches
  them. Every GitHub Action is pinned to a commit (PR #52).

## 2026-12-01: v2.5.5

Release v2.5.5.

Zone types as in the Aqara app, why two people can read as one, and a name
for every icon in the card. Rebuild the sensor to get zone types, and update
the integration for the new card.

**Added**

- **Zone types,** as in the Aqara app (Sofa area, Bed, Desk and 27 more):
  `type:` on a YAML zone, and a **Type** picker in the card's zone settings
  ([configuration.md](configuration.md#zones-and-grids)).
  - Sent to the radar as 0x0152, as the stock app sends it, at start-up and
    when changed; a zone without a type sends 0, which clears a type the stock
    app left in the radar.
  - Picking a type sets the zone sensitivity Aqara recommends for it (High for
    seats and beds), in the card and in the YAML when the zone sets no
    `presence_sensitivity`. The types and their sensitivities come from the
    Aqara app's own list.
  - The radar acts only on Bed: it keeps a person who walked into a Bed zone
    at High, and never drops someone lying still there as a ghost.
  - `get_map_config` reports each zone's `type` and `yaml_type`, and
    `set_map_config` takes `type`. Export and import carry it.

- **Card tooltips:** every icon button names what it does on hover, on
  keyboard focus, or when pressed and held on a phone or tablet, where the
  browser's own tooltips never show. Pressing and holding doesn't count as a
  tap. The object palette has a name under each icon, objects on the map show
  their names while the Objects tab is open and on hover elsewhere, and the
  zone colours are named.

**Fixed**

- The card's Add a TV and Add another object tooltips ("Add a tv", "Add a
  other"). Clear ghost targets now says it clears real people too.

**Docs**

- How the radar's tracker decides how many people there are, from the FW1
  firmware ([firmware.md](firmware.md#fw1-tracking-zone-detection)), and what
  to do about it ([configuration.md](configuration.md#counting-more-than-one-person),
  [troubleshooting.md](troubleshooting.md#two-people-count-as-one)). In short:
  - A still person outside every zone is dropped after about 7.5 s without
    radar points; inside a zone, the zone's sensitivity decides how long they
    are kept, a minute or more at High. Zone sensitivity does nothing else in
    the radar.
  - A second person is picked up only more than about 1.2 m from someone
    tracked, after moving 0.5 m; near the sensor, people at the same distance
    from it merge.
  - Radar build 100 no longer reports a person hidden behind another one (as
    seen from the sensor), where build 99 did.
  - A person still for about an hour is dropped as a ghost and their spot
    learned as background; Calibrate Interference relearns that background.
- 0x0111 changes only how many points the radar detects; 0x0160 (Delete
  False Targets) deletes confirmed people, not only ghosts; the 0x0152 type
  table ([protocol.md](protocol.md#zone-types-0x0152)).

## 2026-12-01: v2.5.4

Release v2.5.4.

You can now go back to stock: `fp2-migrate restore-stock` puts Aqara's
firmware back on a migrated FP2 over Wi-Fi. Radar State reaches Ready under a
second after the radar starts. Rebuild the sensor to get the faster start.

**Added**

- **`fp2-migrate restore-stock HOST`** puts Aqara's stock firmware back on a
  migrated FP2, over Wi-Fi ([ota-migration.md](ota-migration.md#over-wi-fi)).
  - A migrated unit keeps Aqara's bootloader, partition table and `fctry`,
    so only the app has to go back. The tool sends Aqara's app (the CDN copy
    of 1.3.6, or the app from your backup) through ESPHome's own OTA. The FP2
    checks it before it switches, and a refused image leaves it on ESPHome.
  - It refuses anything but the FP2's stock app.
  - Tested on one unit on 2026-12-01: sent in 15 s, and the unit came up on
    stock in setup mode. Migrating it again afterwards worked too.
  - Serial is still the way back for units flashed over serial, and to
    restore a backup's exact flash.
- **fp2-migrate explains a missing bootstrap hotspot.** A unit that ran
  ESPHome before joins the Wi-Fi ESPHome saved, instead of showing
  `fp2-migrate-setup`. The message now says so, and where to find the unit.

**Changed**

- **Radar State shows Ready under a second after the radar starts** (it took
  about 45 s). The component sends its settings once per radar start: the
  second burst, 45 s later, is gone.
  - A test on 2026-12-01 proved the first burst is applied and still holds
    45 s later. The pet filter setting the radar had saved was made to differ
    from the component's. The radar reported the change at the first burst
    and had nothing to change at the second, in both directions
    ([protocol.md](protocol.md#radar), Startup).
  - Ready now follows once the radar has acknowledged every setting. A
    setting it never acknowledges is logged by SubID, and the radar keeps its
    saved value for it.
  - `radar_state` no longer reports `Re-init`.

## 2026-12-01: v2.5.3

Release v2.5.3.

The card installs on its own again (Marketplace category Dashboard), and CI
now checks every release for it. The sensor firmware is unchanged.

**Fixed**

- **The card on its own didn't install** from the Marketplace (category
  Dashboard) or HACS: "The installed content has no card.js" (#42).
  - Once a release has assets, both take a Dashboard download from them, not
    from the repository. Since v2.2.0 every release carries the fp2-migrate
    images, and card.js wasn't among them.
  - Each published release now gets card.js attached as well, and CI then
    checks the release (`scripts/check_release_assets.py`). Tests on every
    pull request keep the workflows to it (`tests/test_release_packaging.py`).
  - v2.2.0 to v2.5.2 had their own tag's card.js attached on 2026-12-01, so
    every release installs.
  - The integration, which includes the card, was never affected.

## 2026-11-30: v2.5.2

Release v2.5.2.

`fp2-migrate` no longer stops on a cache it can't write, and `--aqara-login`
is tested with a real Aqara account. The sensor firmware is unchanged.

**Fixed**

- **`fp2-migrate key` could stop after finding the key.** A run under sudo
  left `~/.cache/fp2-migrate` owned by root, and the cache write then failed
  for a run as the user (`--aqara-login key` stopped with "Permission
  denied").
  - The cache is now only a convenience. A write that fails no longer stops
    a run, and an identical cached file isn't written again.
  - After a run under sudo the cache is given back to the user, as the run
    folder already was.
- **`--aqara-login` is now tested** with a real Aqara account: the login,
  the FP2 list, the offered app (1.3.6, the same file as the CDN copy) and
  the key search.

## 2026-11-30: v2.5.1

Release v2.5.1.

Tap a zone on the map for its details. The setup offer stays hidden once
hidden. Counts start at 0, and the example dashboard has no "Unknown" lines.

**Added**

- **Tap a zone on the live map** to open its presence entity's details in
  Home Assistant, as its row in the zone list does.

**Fixed**

- **Zone people counts, `peak_people_count` and `new_tracks_count` start at
  0.** In a room empty since the radar started they stayed Unknown: the
  zone counts come from target frames, which stop while nobody is tracked,
  and the radar sends the other two only on a change.
- **No "Unknown" lines on the example dashboard.**
  - Button tiles hide their state, which is only the time of the last
    press.
  - A sensor with no value yet gets the same tile without a state line.
    That covers heart rate and breathing outside Sleep Monitoring, and
    walking distance before its first report.
  - The Sleep section says when its values report.
  - Raw-data rows stay hidden until they have a value.
  - The Auto-detect prompts give the measured durations, and an
    Auto-detect status tile shows the progress.
- **The "New sensor? Set it up" offer came back** after it was dismissed:
  the card only remembered it until the next reload.
  - **Hide** (was "Not now") now keeps it hidden for that sensor, in the
    Home Assistant user's frontend settings, so every browser they use
    agrees.
  - The card waits for those settings before offering it, so it doesn't
    flash up.

## 2026-11-30: v2.5.0

Release v2.5.0.

Auto-detect (Calibrate Room Boundaries, Calibrate Interference) shows its
progress and result in Home Assistant and on the card. Its instructions
now match what the radar does.

**Added**

- **Auto-detect shows its progress** ([configuration.md](configuration.md#room-setup-buttons-and-auto-calibration),
  [dashboard.md](dashboard.md#map-editor)). The radar reports no progress,
  only the result, so Calibrate Room Boundaries and Calibrate Interference
  gave no sign of running or finishing.
  - The component counts the radar's frames from its heartbeats.
  - It knows when a run ends without a result: overdue, cut short by a radar
    restart or mode change, or never started.
  - New optional `calibration_status` text sensor: `Room boundaries: 40%`,
    `… done, 52 cells`, `… done, nobody tracked`, `… no result`.
  - The map (`get_map_config`) reports each run's state, progress, time
    left, result and the radar's frame period.
  - **Card:** a panel above the map tells you what to do, shows a progress
    bar and the time left, then the result. The new cells are highlighted,
    with Undo. It also follows a press made in Home Assistant.

**Fixed**

- **Auto-detect instructions.** The radar code (FW1) shows that room
  boundaries run for 180 frames, about 27 s, not "about a minute".
  - The radar follows one person, so one person walks the room.
  - It excludes everything beyond the furthest points they reach.
  - Interference runs for 50 frames, about 8 s.
  - Both measured on a device: 27.0 s and 7.4 s.

## 2026-11-30: v2.4.0

Release v2.4.0.

The card's map editor becomes a setup tool: zones added from the card with no
YAML, the mount, mirror and detection settings, furniture, walls and a zoom to
the room, a guided setup, and map export and import. The radar's boot timing
is fixed, and renamed sensors work with the card and the heat-map setup.

**Check your config** ⚠

- **`zone_slots`, 4 by default**, builds four spare zones into the firmware,
  for **Add zone** in the card. Their entities stay disabled in Home
  Assistant until a zone is added. `zone_slots: 0` leaves them out.

**Added**

- **Guided setup in the card** ([dashboard.md](dashboard.md#guided-setup)):
  seven steps for a new sensor: its name in Home Assistant, the mount, the
  room, entrances, furniture, zones, then Save. Offered on a sensor with
  nothing drawn, and from the editor.
- **Export and import the map** ([dashboard.md](dashboard.md#export-and-import)):
  the Sensor tab saves the sensor's map (zones, areas, objects, mount and
  settings) as a file, for a backup or another sensor, and loads one into
  the editor.
- **Clear ghost targets:** a header button on the live map presses the
  sensor's **Delete False Targets**.
- **Objects on the card's map** ([dashboard.md](dashboard.md#objects-tab)):
  - Furniture, doors and windows (13 types, up to 16), saved on the sensor.
  - In the editor's Objects tab: add, drag, resize, rotate, name and
    delete.
  - Shortcuts: turn a bed, sofa, chair, desk or table into a zone covering
    it, a door into an entrance, a fan, curtain or plant into interference.
- **Zone colours:** pick a zone's colour on the Zones tab. It is saved on
  the sensor, so every dashboard shows it.
- **The room in the card:**
  - **Walls:** drawn where the room meets the Excluded area, whether
    Auto-detect found it or it was drawn.
  - **Zoom button:** in the header, it crops the map to the room. Each
    browser remembers the choice per sensor; `display_mode` is the starting
    point. The card points to it once Auto-detect has found a boundary.
  - **Room tool** on the Excluded tab: drag the room's outline, and
    everything outside it is excluded.
- **Sensor tab in the card's map editor** ([dashboard.md](dashboard.md#sensor-tab)):
  - The mount (wall, left or right corner) and the left/right mirror. Zones
    keep their place in the room, and cells the new mount doesn't cover are
    listed.
  - Room and fall sensitivity.
  - The Sleep Monitoring bed (size, position, mattress height) and the
    ceiling height.
  - Changes are undoable and saved with the rest of the edit.
- **Settings from Home Assistant** ([dashboard.md](dashboard.md#set_map_config-request)):
  - `set_map_config` takes `settings`: room sensitivity, fall sensitivity,
    and for Sleep Monitoring the bed's size, position and height, and the
    ceiling height.
  - Each is validated, sent to the radar at once and saved on the sensor
    until its YAML value changes. Reset to YAML clears them.
  - The map reports them with their YAML values, and which were set from
    the card.
- **Mount and mirror from Home Assistant** ([dashboard.md](dashboard.md#set_map_config-request)):
  - `set_map_config` takes `mounting_position` (`wall`, `left_corner`,
    `right_corner`) and `left_right_reverse`. They are sent to the radar at
    once and saved on the sensor until the YAML ones change, and Reset to
    YAML clears them.
  - The map reports `mount_settable`, `mount_overridden` and the YAML values.
  - Grids stay in the radar's own columns, so zones stay where they are in
    the room.
- **Map editor tools** ([dashboard.md](dashboard.md#map-editor)):
  - **Brush**, **Box** (fill the rectangle you drag) and **Move** (drag the
    whole zone or layer).
  - A stroke that starts on a painted cell erases, as before; Shift does
    the opposite.
  - **Undo** / **Redo**, also as Ctrl+Z and Ctrl+Shift+Z.
  - The tabs, tools, undo, redo and **Save** are above the map, so they
    don't scroll away while drawing. On the Objects tab the palette is there
    too, and the selected object has **Rotate**, its shortcut and **Delete**
    on the map beside it.
  - **Keyboard:** with the map focused, arrows move a cursor and Space
    paints or erases there (Box: at each corner); on Objects, arrows move
    the selected object, Shift+arrows resize it, R rotates and Delete
    removes it.
  - **Add zone** shows how many spare zones are left.
- **The editor keeps your work:**
  - **Cancel** asks before it discards changes.
  - **Save** first checks whether what it would write changed on the sensor
    since the editor opened (Auto-detect, another dashboard, a new install).
    It then offers to save anyway or to start again from the sensor's map.
  - An unsaved edit is kept for the browser tab when the card goes away, for
    a view change or a reload, and can be restored.
- **People while editing and on the heat map:**
  - In the editor, zones with someone in them stay highlighted, and each
    zone's button shows who is there.
  - The heat map now shows the people in the room too (**People** in its
    legend hides them).
- **Add zones from the card** ([dashboard.md](dashboard.md#map-editor),
  [configuration.md](configuration.md#zones-added-from-the-card)). Before this,
  the Zones tab showed only the zones in the YAML, with nothing saying so, and
  a second desk painted there became part of the first desk's zone.
  - **Add zone** takes one of the sensor's spare zones: name it, paint it,
    **Save**. The sensor stores it. With the Aqara FP2 integration, its
    entities are enabled and named after the zone in Home Assistant. No YAML.
  - **Spare zones:** new `zone_slots` option, 4 by default. Each spare zone
    is built into the firmware with its entities disabled until used,
    because ESPHome can't create entities at runtime.
  - **Delete zone** frees a spare zone and disables its entities again.
  - **Renaming** a zone in the card renames its entities in Home Assistant;
    entity IDs stay. Zone entities are found by their YAML names, so a zone
    still highlights after its entities are renamed.
  - New integration commands `aqara_fp2/zone_entities` and
    `aqara_fp2/name_zone` (admin) do the Home Assistant side.
  - With no spare zone left, **Add zone** draws the zone and gives its YAML.
  - The Zones tab now shows even with no zones yet, and its hint says each
    zone is one area.

**Changed**

- **Each radar frame's CRC is checked in place**, without copying the frame
  into a new buffer: one heap allocation and copy less per frame, 10–20 times
  a second while targets are tracked.

**Fixed**

- **The first click after typing a zone name did nothing** in the card's
  map editor, so a rename needed **Save** pressed twice. Finishing the name
  rebuilt the editor under the button being clicked. Now only the map and the
  zone's button update.
- **The card's heat map listed unused spare zones** ("Zone Slot 1", "Zone
  Slot 2") in its time-per-zone table, always empty. They are left out now,
  as on the map, in the zone list and in the "When" menu.
- **A unit migrated over the air reported no Ambient Light**, and one of its
  LEDs glowed faintly. The stock firmware dims its LEDs with PWM, and the
  migration reaches ESPHome through software restarts, which keep that PWM
  running. The light sensor pauses while an LED is lit, so it never read.
  The component now switches off an LED still lit at boot, before any light
  is set up; an LED configured in ESPHome works as before. Unplugging the
  unit once also clears it. Seen on a unit migrated with `fp2-migrate` 2.3.0.
- **Init waits until the radar is running.** After a radar reset the
  component sent its settings on the first heartbeat, which the radar sends
  from its boot code about 0.3 s in, and again on the first temperature report.
  - In 3 of 5 resets the radar then ignored every frame for about a second,
    and WRITEs needed retries (`### TIMEOUT RETRY`).
  - The settings now go out on the second heartbeat, the first from the
    radar's running frame loop (about 3 s after a reset), and again 45 s later
    as before. 6 resets in a row needed no retries.
  - **Why the radar seemed deaf for a second:** it stops reading for
    100–200 ms at two points of every boot, and a WRITE that arrived in part
    then swallowed its own retry, because the radar's parser finished the
    broken frame with the retry's bytes. The component now sends 64 zero
    bytes before every retry, so the first retry gets through
    ([protocol.md](protocol.md#startup)).
  - The burst on the first temperature report is gone. Only Zone Detection's
    radar image sends that report early; Fall Detection's sends it every 300
    frames and Sleep Monitoring's never sends it on its own.
  - Nothing else reaches a booting radar either. The Operating Mode select
    and the Calibrate Room Boundaries, Calibrate Interference, Delete False
    Targets and Reset Absence buttons used to send at once, so within about
    3 s of a reset or mode change they could be lost. A mode change lost that
    way left the select showing a mode the radar wasn't in. Their commands now
    wait until the radar runs, after the init burst.
- **The card finds a renamed device's map actions.** ESPHome names them after
  the node name, which the card used to guess from the device name. After a
  rename that guess found nothing and the card showed the `get_map_config`
  banner, or, with two or more FP2s, it could pick another unit's actions, so
  the editor would save to the wrong sensor.
  - The Aqara FP2 integration has a new command, `aqara_fp2/map_actions`. It
    answers with the device's node name, read from its ESPHome entry, and the
    card uses only that answer.
  - When the actions go away, for example after a node rename while the card
    is open, it asks again within a minute.
  - The card on its own, without the integration, still guesses;
    `service_prefix` remains the fix there.
- **Heat-map history counted a summary twice after a reconnect.** The
  current summary comes back when the FP2's ESPHome connection drops and
  returns, the ESPHome entry reloads, or Home Assistant restarts. It came
  with a new timestamp, so it was counted again, and so were such repeats in
  the recorder during the first backfill. Summaries are now matched by their
  content, which is kept with the history so a restart doesn't count the
  current one again.
- **A first backfill over more than two years of recorder history** could
  save some months empty: they were evicted from memory before being saved.
- **An Aqara token refresh reloaded the account entry** in the middle of its
  update, which could start a second download of the radar image. Only
  changed options reload it now.
- **`scripts/fp2_debug.py`:** `--duration` no longer hangs on a frame that
  never finishes arriving, `--bridge` survives a local client resetting its
  connection, and an unknown or unreachable host is an error message instead
  of a traceback.
- **An Aqara account with a device it no longer has keeps working.** A
  device the account no longer has, such as an FP2 moved to ESPHome, answers
  Aqara error 706. That stopped the firmware check for every device, and the
  entry stayed in retry.
  - Such a device is now skipped and listed under the sensor's `gone`
    attribute, and a repair names it. The other FP2s are still checked.
  - Its **Configure** form shows the device labelled and unticked, so saving
    removes it and clears the repair.
- **The Aqara account's Configure form saves.** It has failed since the
  integration was restructured in v2.1.0: the form's step had no handler. It
  also opened only once the entry had loaded; now it says so instead of
  failing.
- **Heat-map history setup no longer offers a sensor whose history is
  already kept** once that sensor has been renamed. It matches the entity
  registry's IDs instead of the entity ID saved at setup. A renamed sensor
  without history is still offered: it is found by its YAML name, which the
  entity registry and the ESPHome unique ID keep.

**Docs**

- [dashboard.md](dashboard.md#entity-discovery),
  [naming.md](naming.md#rename-a-unit) and
  [troubleshooting.md](troubleshooting.md): `service_prefix` is needed after
  a rename only without the integration.

## 2026-11-30

Release v2.3.0.

New opt-in radar and accelerometer entities, full 20 × 16 grids and a light
sensor that ignores the LEDs, from
[#23](https://github.com/JameZUK/esphome_fp2_ng/pull/23)–[#27](https://github.com/JameZUK/esphome_fp2_ng/pull/27)
by Syazvinski, merged with review fixes, and one encrypted debug port in place
of the telnet bridge and the streams those PRs proposed. Existing configs and
dashboards keep working, except a config with `telnet_port` ⚠. The one
default that changed is `pause_lux_on_led`.

**Added**

- **Radar telemetry entities** on `aqara_fp2`, all optional
  ([#25](https://github.com/JameZUK/esphome_fp2_ng/pull/25);
  [configuration.md](configuration.md#presence-people-and-tracking)):
  `max_target_speed`, `max_target_snr` and `primary_posture` (from 0x0117),
  `peak_people_count` (0x0165), `new_tracks_count` (0x0166),
  `people_entries` and `dwell_time` (the whole-room 0x0155 report),
  `proximity_event` (0x0103), `sleep_event` (0x0176) and `debug_log` (0x0201).
  The radar sends 0x0155 and 0x0166 only when they aren't zero, so these hold
  their last report.
- **Zone approach** (`zones[].zone_approach`, #25): a binary sensor for the
  radar's approach and move-away events (0x0115 0x10/0x20) about 2 m around a
  zone. Only zones with it get 0x0153 = 1; the rest stay off, as in v2.1.2.
- **Pet filter switch** (`pet_filter_switch`, 0x0163, #25): off at boot.
  While it is on, the radar holds presence sensitivity at high; turning it
  off puts your `presence_sensitivity` back. Not yet tested for the presence
  dropouts once seen with 0x0163 on.
- **Accelerometer entities** on `aqara_fp2_accel`
  ([#24](https://github.com/JameZUK/esphome_fp2_ng/pull/24)):
  `vibration_sensor`, `tilt_angle_sensor` and calibrated `accel_x` /
  `accel_y` / `accel_z` in g. The boot log prints the da218B's rate
  registers.
- **Encrypted debug port** (`debug_port`;
  [configuration.md](configuration.md#debug-port)). One TCP port for live
  targets and events (the NDJSON stream from
  [#26](https://github.com/JameZUK/esphome_fp2_ng/pull/26)), raw radar
  traffic (the old telnet bridge) and raw 100 Hz accelerometer samples (the
  stream from #24), each a channel a client subscribes to.
  - It uses the native API's Noise handshake and, by default, its encryption
    key, so only a client with the key connects and everything is encrypted.
  - It isn't built without a `debug_port:` block, and its **Debug Port**
    switch keeps it off until you turn it on, after every boot.
  - It is read-only unless `commands: true` allows `TX`, `MODE RAW`,
    `RESET RADAR` and `REBOOT ESP`.
  - `scripts/fp2_debug.py` is the client. Its `--bridge` mode lets tools
    written for the telnet bridge keep working.
- **Radar traffic tools** in `scripts/`
  ([scripts/README.md](../scripts/README.md#radar-traffic-tools)), on the
  debug port's `raw` channel. They reassemble the radar's frames across reads
  and check each CRC.
  - `overnight_logger.py` logs every frame with its SubID name and
    reconnects when the connection drops; it only reads.
  - `probe_subids.py` writes SubIDs one by one and reports the ACKs and side
    effects. It skips SubIDs the docs already name, and never writes the ones
    that restart, update or wipe the radar.
  - `validate_sleep_subids.py` checks the Sleep Monitoring settings against
    what the radar does.
  - The two that write list their writes and ask first.
- **20 × 16 grids** ([#27](https://github.com/JameZUK/esphome_fp2_ng/pull/27);
  [configuration.md](configuration.md#mounting)): YAML grids can be 14 × 14
  or the radar's full 20 × 16, which reaches the outer columns and 7–10 m on a
  wall mount. `get_map_config` adds 80-character `*_full` grids, and
  `set_map_config` takes either size; the card still edits 14 × 14 and keeps
  the rest.

**Changed**

- **Ambient Light ignores the onboard LEDs**
  ([#23](https://github.com/JameZUK/esphome_fp2_ng/pull/23)). Like stock,
  the component stops reading the OPT3001 while GPIO14, GPIO26 or GPIO27 is
  lit and for 1.8 s after, so the value holds instead of jumping. It no
  longer publishes 0 lx at boot before the first reading. Set
  `pause_lux_on_led: false` for the old behaviour.
- ⚠ **`telnet_port` is gone; use `debug_port`.** The telnet bridge had no
  authentication. A config that still sets it fails to validate with a pointer
  to the debug port. For scripts that spoke telnet,
  `scripts/fp2_debug.py --bridge 127.0.0.1:6666` serves the same text lines
  locally and talks to the device encrypted.

- **`example_config.yaml`** adds the optional entities it lacked: I2C
  Errors, Occupancy Heatmap, Reset Absence, the mounting and grid text
  sensors, a zone grid sensor, and ESPHome's Wi-Fi, uptime and version
  diagnostics. Comments say what the node name sets and show `use_address:`
  for uploading by name. The radar update and repair entities stay opt-in
  ([radar-ota.md](radar-ota.md)).
- **`examples/fp2-migrated.yaml`** gets the same entities, without the zone
  grid sensor (it has no zones), and the five sleep entities. It now takes
  the v2.3.0 component. A unit adopted with the v2.2.0 bootstrap uses the
  v2.2.0 copy of this file until its `packages:` line points at `@v2.3.0`.
- **`examples/fp2-dashboard.yaml`** is rewritten as one sections view with
  every entity of `example_config.yaml`, and new **Last 24 hours**,
  **Radar and firmware**, **Network** and **Device** sections. Sleep and Fall
  now always show, each with a note on when it reports; the file's header
  says how to hide them again. The calibrate, clear, Reset Absence, restart
  and reboot buttons ask for confirmation.
- `LICENSE` is the standard MIT text again, so GitHub and HACS identify it.
  The note on the parts still from upstream moved to `NOTICE`
  ([#30](https://github.com/JameZUK/esphome_fp2_ng/pull/30)).
- The 0x0155 debug log gives dwell in seconds, and labels zone 0 as the
  whole room. It used to call the value frames.
- **`fp2-migrate` 2.3.0** takes v2.3.0's payloads, whose bootstrap adopts
  the unit with the v2.3.0 `examples/fp2-migrated.yaml`. The tool itself is
  unchanged.

**Fixed**

- **Accelerometer I2C errors.** The da218B's I2C watchdog was set to 1 ms
  (stock's register 0x0F = 0x40), short enough to fire during a 6-byte read.
  The chip then NACKed (`I2C bus is still busy` in the log, retried since
  v2.1.1) or stopped mid-read, so the last bytes read as 0xFF. The component
  now sets the watchdog to 50 ms. On the test unit, retries went from about 2
  a minute to none in 11 minutes, and 0xFF reads from about 1 in 2,000 to none
  in 18,000 samples. `i2c_errors` should now stay near 0.

**Docs**

- **New [naming.md](naming.md):** what the node name and friendly name set,
  connecting Home Assistant by name rather than IP address, and renaming a
  unit in use, step by step.
- [dashboard.md](dashboard.md) and [troubleshooting.md](troubleshooting.md):
  when the card needs `service_prefix` after a rename.
- [troubleshooting.md](troubleshooting.md#known-limitations-and-open-issues):
  two open problems found while renaming units. With several FP2s, the card
  can't find a renamed unit's map actions. Heat-map history setup offers an
  already-configured sensor again.
- [protocol.md](protocol.md#people-counting), checked against the FW1 code:
  0x0155 dwell is in seconds, zone 0 is the whole room (its dwell counts time
  outside zones twice), and a zone is reported only when its counts aren't
  zero; 0x0166 is sent only when it isn't zero. While the pet filter (0x0163)
  is on in Zone Detection, the radar refuses any presence sensitivity but
  high; send 0x0111 first and the radar restores it when the filter goes off.
- [firmware.md](firmware.md#light-sensor-opt3001): stock's lux value holds
  while the LED is lit and moves about 2 s after it goes off.

## 2026-11-29

Releases v2.1.0, v2.1.1, v2.1.2, v2.1.3 and v2.2.0.

**Added**

- **Over-the-air migration from stock: `fp2-migrate`** (v2.2.0;
  `tools/fp2-migrate`, [ota-migration.md](ota-migration.md)). **Lightly
  tested.** A Linux tool that moves a stock FP2 to ESPHome without opening
  the case. It pairs the unit to its own hotspot, backs up the whole flash with a canary firmware
  that points the boot back at stock first, then installs an ESPHome
  bootstrap and gives it your Wi-Fi. You adopt the unit in the ESPHome
  Device Builder. Aqara's pairing key is read from a stock app image (by
  default Aqara's public copy of 1.3.6); the tool ships only its hash. The
  method was proven on a unit with stock app 1.3.3; the packaged tool's own
  live run is still to come.
- **`examples/fp2-migrated.yaml`** (v2.2.0): the config the migrated unit
  is adopted with (no `partitions:`; it keeps the stock table).
- **`i2c_errors` sensor** (v2.1.1) on `aqara_fp2_accel` (diagnostic,
  optional): failed I2C transfers since boot, updated at most once a minute.
- **Radar firmware update entity** (v2.1.0; `radar_firmware_update`). It shows the
  radar's build (from the 0x0102 heartbeat) against the project's manifest,
  `firmware/radar/manifest.json`. Install downloads the image, checks its
  size, MD5 and trailer CRC, then runs the radar transfer with progress
  ([radar-ota.md](radar-ota.md#update-entity)). Experimental, like the
  transfer itself.
- **Aqara FP2 integration** (v2.1.0; `custom_components/aqara_fp2`), installable from
  HACS as an **Integration** ([home-assistant.md](home-assistant.md)). It
  ships the card and adds it to every dashboard, and has two kinds of entry:
  - **Heat-map history** per FP2: keeps the sensor's occupancy summaries as
    hourly totals for as long as you choose. It copies in the recorder's
    history when added, and the card queries it over a WebSocket API.
  - **Aqara account**: fetches the radar image the Aqara cloud offers your
    FP2s and keeps it on Home Assistant, checked by size, MD5 and CRC, with a
    manifest the update entity reads
    ([radar-ota.md](radar-ota.md#firmware-from-your-aqara-account)).
- **Occupancy heat map** (v2.1.0; `occupancy_heatmap`): the sensor publishes, once a
  minute, how long people spent in each 25 cm square and posture
  ([configuration.md](configuration.md#occupancy-heat-map)).
- **Card 2.1** (v2.1.0; [dashboard.md](dashboard.md#heat-map)):
  - a heat-map view with ranges up to all history, time-of-day, weekday and
    posture filters, a time-per-zone table, the busiest spots and a
    day-by-hour "when" chart;
  - zone names that can be changed in the editor and are saved on the sensor;
  - a **Radar 86 → 100** chip when the radar firmware is out of date.
- [radar-firmware-versions.md](radar-firmware-versions.md) (v2.1.0): Aqara version
  strings, known radar builds, and release notes from 1.1.6 to 1.3.6.

**Fixed**

- ⚠ **Posture labels were swapped** (v2.1.3). The radar's 2 is standing
  (every person starts there) and 1 is sitting, set once the radar sees
  someone sit down. The component and card showed them the other way round.
  Read from the FW1 posture classifier on builds 99 and 100
  ([protocol.md](protocol.md#posture-classifier-fw1)). The heat-map history
  keeps the radar's raw values, so the card now labels past data correctly
  too.
- **Zone posture updates every frame** (v2.1.3). It came from 0x0154, which
  the radar sends only when a posture changes, so a zone entered by someone
  standing stayed at `none`. It now comes from byte 12 of each 0x0117 frame,
  the first person in the zone, and returns to `none` when nobody in it has
  a posture.
- ⚠ **A zone no longer turns occupied before anyone is in it** (v2.1.2)
  ([#12](https://github.com/JameZUK/esphome_fp2_ng/issues/12)). v2.1.1 also
  read the radar's 0x0115 codes 0x10 and 0x20 as zone motion. They are
  approach and move-away events for an area about 2 m around the zone, so
  walking towards a zone switched on its motion and presence. Zone motion now
  follows only the entered (0x01, 0x04) and emptied (0x02, 0x08) codes, and
  the component turns the approach/away events off (0x0153 = 0 per zone)
  ([protocol.md](protocol.md#presence-and-motion-reports)). Checked on a
  wall-mounted unit with radar build 100: the zone stays clear while someone
  stands just outside it, and the radar no longer sends 0x10 or 0x20.

**Changed**

- ⚠ **Zone motion follows the radar's zone codes** (v2.1.1). The radar sends
  0x01 and 0x04 when someone enters a zone and 0x02 and 0x08 when it empties
  (decoded from FW1 on builds 99 and 100; [protocol.md](protocol.md)). The
  old even-is-active rule turned zone motion, and with it zone presence, back
  on at 0x08 after the zone emptied. Zone motion now turns off when the zone
  empties, and zone presence no longer sticks on. Reported in
  [#12](https://github.com/JameZUK/esphome_fp2_ng/issues/12).
- **Card 2.1.1 fits its column** (v2.1.1). In a wide column, a map limited
  by screen height left people and zone tags off the map; the map is now
  centred at its own shape and the overlay lines up. People and zone tags
  scale with the map, and cards narrower than 300 px get a compact header,
  chips, legend and zone list. The stray "null" at the start of the legend is
  gone. Reported in
  [#13](https://github.com/JameZUK/esphome_fp2_ng/issues/13).
- **I2C reads are retried once** (v2.1.1). The accelerometer occasionally
  NACKs a read, which ESP-IDF's driver turns into `I2C bus is still busy but
  software timeout detected` and a bus reset. The component now reads again
  after the reset, so the sample is kept. The transfer timeout drops from
  20 ms to 5 ms, which is also the CPU time each NACK costs. Retried reads log
  at debug level; only lost reads warn
  ([troubleshooting.md](troubleshooting.md#i2c-bus-is-still-busy-in-the-log)).
- **Radar OTA has run end to end** (v2.1.1). On 2026-11-29 the update entity
  updated a radar from build 86 to 100 in about 90 s. The transfer took about
  35 s, about 15 ms per block, where the old trigger took about 720 ms per
  block ([radar-ota.md](radar-ota.md#tested)). The docs no longer call it
  untested, and the boot log says `Radar OTA: enabled` instead of
  `EXPERIMENTAL (untested)`.
- ⚠ **`hacs.json` is set up for the Integration category** (v2.1.0). To get the
  integration, add the repository as an **Integration**. If you installed the
  card alone (Dashboard), remove that copy, because the integration ships the
  card. The card-only install still works. While both are installed, Home
  Assistant shows a repair naming the extra copy, and the browser console
  warns if an older copy loaded first.
- **Radar build 100** (Aqara 1.3.6; v2.1.0) is protocol-compatible with the component.
  It no longer learns entrances or measures the ceiling height in Fall
  Detection
  ([radar-firmware-versions.md](radar-firmware-versions.md#build-100-compared-with-99)).
- **The radar OTA trigger matches stock** (v2.1.0). 0x0127 is repeated up to three
  times until the radar ACKs it, NRESET is pulsed for 10 ms, and XMODEM starts
  on the restarted radar's `C`. Probe-tested: the radar ACKed within about
  70 ms and sent `C` about 9 s after the reset.
- **Stage Radar Firmware** (v2.1.0) stages the manifest's image (MD5-checked) when the
  update entity is configured and `radar_firmware_url` isn't. Staging now
  checks the download's size before it erases `mcu_ota`.
- **I2C (light sensor and accelerometer)** (v2.1.0): 20 ms transfer timeout instead
  of 1 s, glitch filter 7 as in stock, and a once-a-minute warning with
  read-error counts when there were any.

**Docs**

- **Posture in Zone Detection is unreliable for sitting, by radar design**
  (v2.1.3). FW1 detects a sit-down, but its stand-up test runs on the raw
  point centroid, which jumps for a seated person, so it often returns to
  standing within seconds and stays there until the person moves or about 5
  minutes pass ([protocol.md](protocol.md#posture-classifier-fw1)). The
  thresholds are fixed in the radar image; stock behaves the same. Raising
  `presence_sensitivity` to high made it worse in a test.
- `overhead_height` has no effect in Zone Detection (v2.1.3): FW1 stores it
  but never reads it.
- The TI LZSS decoder description (v2.1.3) now covers two-byte extended lengths; the
  earlier description corrupted FW1 `.data` after offset 0xaca5 (the 0x0115
  code table at 0xab28 was unaffected).
- **README** (v2.2.0; [#20](https://github.com/JameZUK/esphome_fp2_ng/pull/20)):
  a logo, a tagline, the no-disassembly route first in the quick start, and
  new screenshots.
- [dashboard.md](dashboard.md) (v2.2.0): setting the card's width with
  `grid_options` in a sections dashboard
  ([#21](https://github.com/JameZUK/esphome_fp2_ng/pull/21)).
- The licence notice (v2.2.0) says which parts the MIT License doesn't cover:
  those still from upstream, which has no licence
  ([#22](https://github.com/JameZUK/esphome_fp2_ng/pull/22)).

## 2026-11-28

**Check your config** ⚠

- **Zone grids follow `mounting_position`.** The 14×14 grid is offset by
  0 columns (left corner), 1 (wall, centred) or 2 (right corner). It used to
  be +2 for every mount, which put left-corner zones two columns off and made
  their two right-hand columns unreachable. Check zones drawn for
  `left_corner` (the default) or `wall` against the card.
- **Edge grid cells are excluded areas.** An all-set edge grid stops the
  radar tracking anyone. The default edge grid is now empty, and **Clear Room
  Boundaries** sends an empty grid. Remove any all-`X` `edge_grid`.
- **`left_right_reverse: true` now mirrors.** It sends 1; it used to send 2,
  which the radar applies only to an upside-down unit.
- **Report enables** 0x0157 / 0x0162 are turned on only when an entity uses
  their reports; 0x0158 and 0x0163 stay off. `disable_extended_reports: true`
  restores all-off.
- **The telnet bridge is off by default.** `telnet_port` has no default; it
  used to listen, unauthenticated, on port 6666.
- **The config needs the 16 MB layout.** Set `flash_size: 16MB` and
  `partitions: partitions_fp2.csv`. The partition table now includes `fctry`,
  so factory calibration loads.

**Added**

- Lovelace card v2:
  - Shadow DOM and SVG, following the HA theme, with a visual editor and
    device picker (`entity_prefix` still works);
  - a live map with field of view, distance rings, people with trails, zone
    outlines that fill when occupied, and layer toggles;
  - status chips and a mode-aware panel (zone list or vitals);
  - a map editor for zones, excluded cells, interference spots, entrances
    and zone sensitivity, with auto-detect, YAML export, save to the sensor
    and reset to YAML.
- `set_map_config` API action: validates the request, applies it to the
  radar at once and saves it. Saved grids replace the YAML grids until the
  YAML grid changes or the map is reset. Auto-calibration results and the
  Clear buttons persist the same way.
- `get_map_config` version 2: all grids with override flags, zone `index`,
  `id`, `label`, `overridden` and entity names, and `posture_reports`.
- Optional zone `name:` (the map label).
- `reset_absence` button (0x0113).
- Example dashboard [examples/fp2-dashboard.yaml](../examples/fp2-dashboard.yaml).
- `scripts/serve_once.py`, and restoring `fctry` over Wi-Fi, including adding
  it to the partition table by OTA (`allow_partition_access`,
  `esphome upload --partition-table`, tested with 2026.11.1).
- The radar's self-learned entrance grid (0x0109) shows on the card while no
  entrances are drawn.

**Changed**

- People counts are live. `people_count` comes only from 0x0164, and
  `zone_people_count` from the zone byte of each 0x0117 target record.
  0x0165 and 0x0175 (60 s peaks) and 0x0155 (zone entries per ~30 min) no
  longer set counts or zone presence.
- Presence-off publishes an empty target list, so the map clears when the
  room empties. It no longer clears a fall alarm; only 0x0121 does.
- Init runs per radar boot, and after a mode change it waits for the
  WORK_MODE ACK. "No occupancy" states are published only on the first init
  of each radar boot.
- Radar watchdog: a radar silent for 60 s is reset; after 3 tries
  `radar_state` shows `Lost`. It runs in every mode, Sleep Monitoring
  included.
- Light sensor calibration matches stock: whole lux, the right range, and
  stock's built-in defaults for uncalibrated units. It used to cap at
  830 lux.
- ACKs are sent at once, outside the command queue, in stock's 4-byte format.
- 0x0203 is never sent; it is the radar's sleep-stage setter. THERMO_EN
  (0x0138) and 0x0141 are no longer written. 0x0169 is sent as UINT32.
- 0x0103 motion values {0,2,4,6,7} count as active; posture (0x0154) maps to
  zones through the 0x0117 zone byte.
- Radar OTA:
  - images must end with a valid `www.aqara.com` trailer and CRC32;
  - staging erases the whole partition and wipes it on failure;
  - staging, OTA, probe, radar reset, mode changes and telnet radar commands
    exclude each other;
  - CAN during a transfer is ignored and EOT is retried up to 5 times;
  - after success the component waits up to 60 s for the radar to restart.
- Entity categories: Report Targets and the calibrate, clear, delete-false-
  targets and reset-absence buttons are Configuration.
- Zones are limited to 30. `fall_detection_sensitivity` is accepted. Builds
  on ESPHome 2025.12.4 and 2026.11.1.

**Fixed**

- ACKs could displace an in-flight WRITE, so it was sent twice.
- The parser resyncs on 0x55 after a version mismatch and drops partial
  frames after 50 ms.
- Delete False Targets deletes track IDs 0–9 (it deleted only track 1).
- The 0x0122 "fall" handler is gone; 0x0122 is LEFT_RIGHT_REVERSE.
- Out-of-bounds reads in the 0x0164 / 0x0166 handlers.
- Orientation debounce no longer stops after a long run of invalid readings.
- Clear Edge and Clear Interference stick.
- The command queue is bounded; Reboot uses `App.safe_reboot()`.
- The card places targets with the radar's real geometry, highlights
  occupied zones and HTML-escapes names.
- `extract_radar_firmware.py` checks the trailer CRC32 and reports MSTR
  words 1 and 2 as file count and device ID.
- `extract_radar_firmware.py` says plainly when `mcu_ota` is blank (some
  stock units have no radar firmware copy) instead of "radar blob too short".
- The component builds without `-Wformat` warnings, including the radar
  firmware download code that `radar_firmware_url` adds (fixed after v2.0.0).
- The card no longer shows "Radar: Presence" or "Radar: Sleep" as a
  warning, and it re-reads the map after an auto-detect or Clear, every
  2 minutes, and after a failed read, so changes made outside it appear
  without a reload.

**Docs**

- FLASHING no longer uses `erase_flash` (which destroyed `fctry` and
  `mcu_ota`) and verifies the backup by reading it twice.
- Radar OTA writes over the live images; the SBL check is a 13-byte marker
  compare; switching modes never needs OTA.
- New: the stock firmware re-review, the corrected Ghidra setup and the radar
  address map.
- Documentation reorganised into one file per topic (index in
  [docs/README.md](README.md)); `FLASHING.md` now points to
  [install.md](install.md). New screenshots, and `AGENTS.md` for AI agents.
- Released under the MIT License (`LICENSE`); code inherited from upstream
  keeps its author's terms until upstream adds a licence.
- protocol.md: the 0x0301–0x030A production-test writes (0x0304 can
  overwrite the radar's phase calibration), 0x0901 trace output, and the
  0x0168 / 0x0179 fallbacks, checked against the radar code (issue #1).
- `example_config.yaml` is now a user config (GitHub source, the entity
  names the card expects) instead of a local test build.

Still open: see [firmware.md](firmware.md#open-questions).

## 2026-04-25

- Added `orientation_sensor`, the live accelerometer orientation. A wall
  mount should read `SIDE`, and a ceiling mount `DOWN`.

## 2026-04-23

- **Fall Detection and Fall + Positioning differ.** Fall Detection writes
  LOCATION_REPORT_ENABLE = 0 (no target stream); Fall + Positioning writes 1.
  The value is written before WORK_MODE, so the radar saves it with the mode.
- **Mode-scoped reset.** On a mode change and at boot, sensors the new mode
  doesn't produce are cleared, e.g. vitals when leaving Sleep Monitoring.
  Presence, temperature, radar state and version are never cleared.
- **Fall SubIDs** ⚠:
  - `fall_overtime_period` (0x0134) is a no-op; the radar rejects it.
  - `fall_overtime` never changes; 0x0135 / 0x0136 carry no fall events.
  - Both YAML options remain for compatibility and log a warning.
  - `fall_delay_time` (0x0179) and `falldown_blind_zone` (0x0180) are sent.
  - `fall_detection_sensitivity` is clamped to 0–3, default 1.

## 2026-04-22

- **Sleep Monitoring works end to end.**
  - Heart rate and respiration come from 0x0159 as direct bpm bytes.
  - `heart_rate_deviation` is the standard deviation of the last 10 heart-rate
    samples (about 60 s), computed on the ESP.
  - New `emulate_stock: true` skips the component's init burst in Sleep
    Monitoring.
  - The sleeper must get into bed with some movement after the mode switch.
- **Sleep-mode presence:**
  - any 0x0159, 0x0167 = 1 or 0x0171 = 1 sets global presence;
  - 0x0104 = 0 is ignored while vitals are under 30 s old;
  - the 45 s re-init keeps fresh occupancy;
  - all sleep sensors clear after 60 s of radar silence.
- Radar temperature is also taken from READ responses, because FW3 sends no
  unsolicited 0x0128.

## 2026-04-20 to 2026-04-21

- Sleep Monitoring selects work mode 9 (FW3, the vital-signs image).
- Sleep-zone parameters are sent before WORK_MODE = 9.
- Intermediate changes from these days were later removed: SLEEP_REPORT_ENABLE
  values (a no-op in FW3) and a per-heartbeat 0x0203 write (it overwrote the
  sleep stage).

## 2026-04-18

- Fall detection reads SubID 0x0121 from FW2.
- Radar OTA: UART flushed after every block and EOT; the transfer and the
  staging download run in their own FreeRTOS tasks.
- Telnet bridge for scripted radar access: raw TX, a raw mode, radar reset
  and status. It is off by default since 2026-11-28.
- New `reset_radar` and `reboot_sensor` buttons.

## 2026-04-17

- **The 16 MB partition layout is the only supported layout** ⚠.
  `partitions_fp2.csv` keeps `mcu_ota` at 0x433000, and the example config
  sets `flash_size: 16MB`. The 4 MB fallback is gone.
- New `radar_ota_probe` button: checks the radar's XMODEM handshake without
  sending image data.
- New scripts: `extract_radar_firmware.py` and `sanitize_flash_backup.py`.
  `backup/` holds the stock `radar_firmware.bin` and a sanitised stock flash
  image.
- `.gitignore` blocks full-flash backups, which contain Wi-Fi credentials and
  HomeKit keys.

## 2026-04-16

- The three radar images in `mcu_ota` identified and validated.

## 2026-04-15

- New `operating_mode` select for the four app modes; it replaces the sleep
  mode switch ⚠. The mode is saved and restored at boot.

## 2026-04-14

- The edge, entrance and interference grids are always sent at init (empty
  if not configured).
- Init is sent twice: on the first heartbeat and 45 s later.
- New options: `fall_delay_time`, `falldown_blind_zone`, `sleep_bed_height`,
  `overhead_height`, `sleep_mount_position`, `sleep_zone_size`,
  `dwell_time_enable`, `delete_false_targets`.
- New `radar_state` sensor (Booting → Init sent → Re-init → Ready →
  Presence).
- Radar hardware version (0x0101) appended to the version string; radar
  debug strings (0x0201) logged in `debug_mode`.
- Card: 250 ms update throttle, posture-aware targets, `auto_tracking`, info
  overlay.
- Verbose logging only in `debug_mode`.

## 2026-04-13

- Factory calibration from `fctry` for lux and the accelerometer.
- Radar OTA over XMODEM-1K (experimental), with HTTP staging into `mcu_ota`
  (`radar_fw_stage`, `radar_firmware_url`).
- New `walking_distance` sensor (0x0174) and `target_tracking_interval`
  (default 500 ms).
- Location reporting always on at the radar; the switch only controls
  publishing.
- Zone presence inferred from motion and counts; data-bearing responses are
  routed to the report handlers; stale states clear on presence-off.
- Presence reads 0 as empty and non-zero as occupied.

## 2026-04-12

- OPT3001 ambient light sensor (I2C 0x44) under `aqara_fp2_accel`.
- I2C contention fixed: a 5 ms gap between devices and a bus reset on error.

## 2026-04-11: fork

- Fixed the report-switch fall-through, null pointers with partial
  `global_zone` configs, the PI typo, the dead accelerometer calibration, the
  ESP-IDF 5.5+ I2C build and wall mounting in the card.
- New `people_count` and per-zone `zone_people_count` sensors; zone motion
  re-enabled.
- New `calibrate_edge` and `calibrate_interference` buttons; the complete
  SubID enum.
