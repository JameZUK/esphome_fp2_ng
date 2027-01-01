# Troubleshooting

Symptoms, likely causes and fixes, grouped by area, then the known limitations
and open issues. Every option is described in [configuration.md](configuration.md).

## Presence and tracking

### Nobody is tracked, or presence never turns on
- **`edge_grid` is all `X`.** Edge cells are *excluded*, so an all-`X` grid
  hides the whole room. Remove `edge_grid` (the default is empty) or mark only
  areas to ignore, such as space beyond a wall. If the grid was saved from the
  card, press **Clear Room Boundaries**, or clear the Excluded layer in the
  map editor and save.
- **You have been sitting still since the sensor started.** Every start, also
  the one after an update, restarts the radar, and it takes up only somebody
  who moves about 0.5 m. Get up and move. Until then the
  [radar viewer](dashboard.md#radar-viewer) shows a dashed circle where you sit
  and repeats `Deleted a new track: it moved too few times`.
- **The sensor faces down.** Add `orientation_sensor` to your YAML. On a wall
  it should read `SIDE`; `DOWN` confuses the radar's geometry. Remount it.
- **Wrong `mounting_position`.** The radar's valid area and the zone columns
  depend on it. Set `left_corner` (default), `right_corner` or `wall` to match
  the mount.
- **The radar hasn't finished starting.** Radar State should reach `Ready` or
  `Presence`. After a flash or OTA, presence reports can take 2–5 minutes;
  a power cycle can be faster.

### Someone who sits down right away isn't noticed
With an entrance grid, drawn or learned, the radar believes in somebody at once
only if it first sees them at an entrance. Anywhere else they have to walk
about 1 m first ([firmware.md](firmware.md#a-new-track)). At a
desk under a wall-mounted sensor, or behind furniture, people can come into view
only at their seat, and then nobody is there until they get up.

Draw entrance cells 1 m to the side **and** 1 m further from the sensor than
the seat, beyond the wall or where nobody stands: from there the seat counts as
"at an entrance". Don't draw the seat itself as one: in an entrance the radar
forgets somebody who keeps still after 3 s.

### Presence goes off while someone sits still
- **They sit outside every zone.** There the radar forgets a person 12 s after
  the last movement it saw, 7.5 s when someone else is in the room, and up to
  28 s when it has entrances, drawn or learned. Draw a zone over the seats, or
  one over the whole room, at `high` sensitivity: in it they are kept for minutes
  ([zones and grids](configuration.md#zones-and-grids)). After everyone has
  left, presence then also stays on longer, unless the entrances are drawn.
- **The radar has learned them as background.** That happens when Reset
  Absence or Calibrate Interference runs while someone is in the room. Press
  **Reset Absence** again with the room empty, and leave it empty for 17 s.
- **A light can follow [Room Occupancy](room-occupancy.md) instead**
  (experimental). It goes on counting people whom the radar has lost, and
  notices when they walk out.

### Room boundaries: "no usable result"
Calibrate Room Boundaries (the editor's **Auto-detect** for Excluded) ended
with the radar marking every cell as outside the room. That happens when the
person it followed never entered the left half of the radar's grid (columns
0–7, or only within 0.5 m of the sensor): the radar's leftmost-column search
then overruns, sets the whole grid and overwrites part of its own memory
([protocol.md](protocol.md#calibration-and-clean-up)).
- **What the sensor does:** it keeps the room boundaries it had, says
  `Room boundaries: no usable result`, and restarts the radar to clear the
  overwritten memory. Before v2.5.6 it applied the result, so the whole room
  was excluded: press **Clear Room Boundaries**.
- **Where to walk:** that half is the 8 leftmost columns of the card's map
  with `left_corner`, 7 with `wall` and 6 with `right_corner`. Walk into them
  as well. In a left corner mount they are the 4 m next to the sensor's side
  wall.
- **A right corner mount in a room under 4 m wide** has none of those columns
  inside the room (read in the radar's code, not tried). Draw the room in the
  map editor instead (Excluded tab, Room tool).

### A zone stays occupied after everyone left
Before v2.1.1 the component read the radar's zone codes wrongly: the "zone
empty" code (0x08) switched zone motion, and with it zone presence, back on.
Update to v2.1.1 ([protocol.md](protocol.md#presence-and-motion-reports)).

### A zone turns occupied before anyone is in it
v2.1.1 also counted the radar's approach and move-away codes (0x10, 0x20) as
zone motion. The radar sends them for an area about 2 m around each zone, so
walking towards a zone switched it on. Update to v2.1.2, which ignores them
and turns them off on the radar
([protocol.md](protocol.md#presence-and-motion-reports)).

### The light comes on late
Most of the wait is the radar's: it needs up to about 2 s of movement before it
is sure of a person
([firmware.md](firmware.md#fw1-tracking-zone-detection)). Two ESPHome defaults add to it. The
example configs turn both off; a config from before needs these lines:

```yaml
wifi:
  power_save_mode: none
api:
  batch_delay: 0ms
```

- **`batch_delay`:** ESPHome collects states for up to 100 ms before it sends
  them. From the radar's report to the state at an API client took 114 ms with
  the default and 3.5 ms with `0ms` (median of 25, the firmware in QEMU).
- **`power_save_mode`:** the Wi-Fi radio sleeps between beacons, so commands and
  acknowledgements wait. Pings to one FP2 took 72 ms on average with the default
  and 5 ms with `none`.

### Presence is gone after Home Assistant was away
Without a client, ESPHome restarts the device every 15 minutes, and the radar
with it. A restarted radar finds somebody who sits still only when they move.
Set `reboot_timeout: 0s` under `api:`, as in the example configs. The Wi-Fi's
own `reboot_timeout` still restarts a device that has lost the network.

### Presence stays on in an empty room
- **Something moves** (fan, curtain, plant, 3D printer). While it moves and the
  room is empty, press **Calibrate Interference**, or paint interference cells in
  the map editor. If presence still stays on after somebody has been near it, set
  [`interference_timeout`](configuration.md#people-who-have-left) (experimental).
- **Targets beyond a wall or window.** Mark those cells as excluded.
- **A ghost target.** Press **Delete False Targets**, or, **with the room
  empty**, **Reset Absence**: the radar then also learns the ghost as
  background. If it is always somebody who has just walked out, draw the
  entrance and try [`ghost_timeout`](configuration.md#people-who-have-left)
  (experimental).
- **A zone of type `bed`.** There the radar keeps whoever walked in for ever, also
  when it didn't see them leave. Set
  [`still_timeout`](configuration.md#people-who-have-left) (experimental).
- **Sensitivity too high.** Lower `presence_sensitivity` for the room or zone.
- **The radar is gone.** Radar State says `Lost`. Presence then reads unknown,
  unless you set `presence_when_lost: keep`
  ([below](#radar-state-shows-no-response-or-lost)).

### People are missing from the card's map
- **Report Targets is off.** Tap the card's live tracking button (crosshair), or set
  `auto_tracking: true`. The switch only affects the map; presence and counts
  work either way.
- **The Targets entity is disabled**, and the card runs without the Aqara FP2
  integration, or with one older than v2.7.0. Enable the entity, or install
  or update the integration ([live positions](home-assistant.md#live-positions)).
- **Recording was just turned back on.** Home Assistant takes about 30 seconds
  to bring the Targets entity back.
- **A Home Assistant update changed something.** With recording off, look in
  the log for "This Home Assistant version doesn't hand over … while it is
  disabled". Turn **Record in Home Assistant** back on to see people again,
  and please [open an issue](https://github.com/JameZUK/esphome_fp2_ng/issues).
- **Fall Detection mode** turns the radar's target stream off. Use **Fall +
  Positioning** to keep targets.

### Home Assistant's database grows fast
Live positions are recorded up to twice a second while someone moves.

- **Report Targets stays on with no card open.** Before v2.7.0, a card with
  `auto_tracking` could leave it on when its browser tab was closed. Update,
  then turn the switch off once.
- **Stop recording positions** altogether:
  [turn recording off in the card](dashboard.md#turn-recording-off-in-the-card).
- **Delete the ones already stored:** see
  [Delete what is already stored](dashboard.md#delete-what-is-already-stored).

The accelerometer axes (`accel_x`, `accel_y`, `accel_z`), if you added them,
are the other big one.

## Zones and people counts

### Two people count as one
The radar's tracker decides how many people there are, and the component
passes on every one it reports. A count of 1 with two people in the room
means the radar tracks only one of them
([configuration.md](configuration.md#counting-more-than-one-person)).
- **One of you is sitting outside every zone.** A still person outside zones
  is dropped after about 7.5 s without radar points. Draw a zone over every
  seat and set it to High, or pick a type such as Sofa area or Bed in the
  card, which sets High.
- **You came in together, or sat down next to each other.** A new person is
  picked up only more than about 1.2 m from someone tracked, and after moving
  0.5 m. Have the one who isn't counted get up, walk a couple of metres away
  and sit down again.
- **You are at the same distance from the sensor, close to it,** or one of
  you is behind the other as seen from the sensor. The radar merges or
  hides the second person until you separate.
- **None of these?** The [radar viewer](dashboard.md#radar-viewer) shows which
  tracks the radar starts, where, and why it deletes them.

### A zone count is wrong or stays at 0
- **How counts work.** The total comes from the radar's live count. Zone
  counts come from the zone the radar puts each tracked person in. Both go to
  0 when presence goes off. People outside every zone count only in the total.
- **Fall Detection mode** sends no target records, so zone counts don't
  update. Use Fall + Positioning.
- **Excluded cells.** Nobody is tracked there, so nobody is counted there.

### Zones or people are in the wrong place
- **Wrong `mounting_position`** (see above). People then cross the map at 45°
  to the way they walk in the room. The card shows the mount in use: the
  sensor is in a corner of the map, or in the middle of its top edge. The
  default is `left_corner`.
- **The map is mirrored left to right.** Set `left_right_reverse: true`.
- **Zones from a config made before 2026-11-28.** Grids were then placed as
  for a right corner on every mount. On `left_corner` and `wall` mounts, check
  your zones on the card and redraw them.
- **The sensor was knocked.** Add `sensor_moved` to hear of it next time
  ([configuration.md](configuration.md#sensor-moved)). It can't see a turn to
  the left or right: if everybody is shifted to one side on the card, check
  where the sensor points.

### Map edits from the card disappeared
Changing a grid (or a zone's sensitivity) in YAML discards the saved copy of
that grid at the next boot, so the newer edit wins. A zone with a new `id`
starts as in the YAML. **Reset to YAML** in the editor forgets every saved
grid.

## Sleep Monitoring

### No heart rate or breathing
1. Check that **Operating Mode** reads `Sleep Monitoring` and **Radar State**
   reads `Ready` or `Sleep`.
2. Set `emulate_stock: true` and install again. Vitals were confirmed working
   with it (see the open issue below).
3. Switch to Zone Detection, wait about 15 s, then to Sleep Monitoring, and
   wait another 15 s.
4. **Walk to the bed and climb in with clear motion.** The radar only starts
   tracking someone moving at 0.1 m/s or more. A person already lying still
   is never picked up.
5. Lie still once in place. The track survives about 63 s of stillness, or
   about 10.5 minutes once the radar has marked it as sleeping.

Vitals start 6–12 s after the radar picks you up; heart-rate deviation
follows after two readings. The bed must lie within the radar's tracking box:
2 m either side of the sensor and up to 3 m out.

If the logs show `Vitals 0x0159:` lines, the sensor side works; check the
Home Assistant connection. If there are none for 60 s, the radar hasn't picked
you up: get out, walk away, wait 15 s and climb in again with motion.

### Sleep sensors clear a minute after leaving the bed
By design. The radar goes silent when the bed empties, so the component clears
presence, sleep state and vitals after 60 s without a signal.

## Radar

### Radar State shows `No response` or `Lost`
The radar watchdog runs in every mode. If the radar is silent for 60 s, the
component resets it (`No response`). After three resets it reports `Lost` and
retries every 10 minutes.
- Without `radar_reset_pin: GPIO13` it can't reset the radar and only reports
  `Lost`. Add the pin.
- The watchdog pauses while a debug-port client has raw mode on.
- While it is `Lost`, presence, motion and the people counts read *unknown*.
  [`presence_when_lost`](configuration.md#when-the-radar-is-lost) can make that
  `off`, or keep the last state.
- If it stays `Lost`, power-cycle the sensor. Only if that fails, see
  [radar-ota.md](radar-ota.md).

### Operating Mode doesn't match what the radar does
The mode is saved on both the ESP32 and the radar, and they can disagree (for
example after a spell on stock firmware). The component asks the radar after
every radar start and selects the saved mode again, twice at most. If the log
says `The radar still runs work mode …`, or `Pick a mode in Operating Mode`,
select another mode, then the one you want.

### Presence or motion stopped reporting after an update
Set `disable_extended_reports: true`. It sends the posture and people-count
report switches as off, as older versions did.

### Fall Detected stays on
Only the radar's own "clear" ends a fall alarm, as in stock. Presence going
off doesn't: someone lying still after a fall can drop out of presence.

## Light sensor and accelerometer

### Ambient Light stays unknown at boot, or pauses while the LED is on
The onboard RGB LED (GPIO14, GPIO26, GPIO27) shares the front window with the
OPT3001 light sensor, so a lit LED raises the reading. By default
(`pause_lux_on_led: true`), the component pauses lux sampling while any of
those LEDs is active — including `status_led` blinks during boot — and waits
1.8 s after they turn off before reading again. At boot, the sensor waits for
the first clean reading rather than publishing `0.0 lx`; once running, it holds
the last clean value until the LED turns off and settles. Set
`pause_lux_on_led: false` under `aqara_fp2_accel` if you prefer unfiltered
readings while the LED is on.

### Lux uses `stock built-in defaults`, or `Calibration X/Y/Z: 0`
The factory calibration didn't load. See [factory-data.md](factory-data.md).

### Sensor Moved is on, or stays unknown
- **On:** the sensor is turned from its stored position. **Moved Angle** and
  the log say how far. Put it back: ten seconds below 3° turn it off. If the
  new position is the right one, check the zones on the card, then press
  **Confirm Position**.
- **On right after mounting:** the reference was taken before, for example on
  your desk. Press **Confirm Position**.
- **Unknown:** there is no reference yet (`Reference: none yet` in the config
  dump). It takes ten minutes without movement; **Confirm Position** needs ten
  seconds. If it was known before, the log says `No usable accelerometer
  readings`: check for lost I2C reads (below).
- **Confirm Position changed nothing:** the sensor was not steady for ten
  seconds within a minute. The log says so. Press it again.

### `I2C bus is still busy` in the log
`i2c.master: I2C bus is still busy but software timeout detected` means one
read wasn't acknowledged (a NACK), almost always from the accelerometer. On
the ESP32, ESP-IDF's I2C driver leaves the bus busy after a NACK. It waits out
the 5 ms transfer timeout, logs this line and resets the bus.

The cause was the accelerometer's own I2C watchdog. Stock sets it to 1 ms
(register 0x0F = 0x40), and a 6-byte read can stall that long, so the chip
reset its I2C side mid-read. That gave the NACKs, and also reads whose last
bytes came back as 0xFF with no error, which showed as spikes and false
Vibration. Since v2.3.0 the component sets 50 ms (0x60). On
the test unit that took the retries from about 2 a minute to none. If the
line still shows up now and then, the rest below applies.

- **Retried:** the component tries the read once more, so the sample is
  normally kept. Retried reads are a debug message, once a minute: `I2C
  transfers retried in the last minute`.
- **Lost:** only reads that failed twice are a warning (`I2C reads lost`). A
  lost accelerometer sample is skipped, not averaged in as zero.
- **Stock** uses the same bus settings and ignores read errors altogether
  (`0x400e8558` never checks the result), so it hides the same NACKs.
- **To watch the rate,** add the `i2c_errors` diagnostic sensor under
  `aqara_fp2_accel` ([configuration.md](configuration.md)).

A rate that keeps climbing, or lost reads every minute, points at the
hardware: the I2C lines or the 3.3 V supply.

## Card

| Symptom | Cause and fix |
|---------|---------------|
| No zones or boundaries, with a banner about `get_map_config` | The `get_map_config` API action is missing. Add it ([install.md](install.md#5-write-a-first-config)). |
| The editor can't save | The `set_map_config` action is missing. Add it; until then, use **YAML** to copy grids into your config. |
| The card can't find the device or its actions | Set `service_prefix` or `entities` ([dashboard.md](dashboard.md)). |
| The `get_map_config` banner after renaming a unit | After a node rename, reload the ESPHome entry once more so Home Assistant renames the actions ([naming.md](naming.md#rename-a-unit)); with the Aqara FP2 integration the card finds them within a minute. Without the integration, the card guesses the node name from the device name, which no longer matches: set `service_prefix` to the node name. |
| A zone never highlights | The card matches zone entities by their YAML names. An entity renamed in Home Assistant may not match. |

## Flashing and updates

- **Doesn't boot after a flash:** [recovery](install.md#recovery-from-a-bricked-device).
- **`fctry` missing or erased:** [factory-data.md](factory-data.md).
- **`mcu_ota` erased** (only the radar repair tool needs it): [radar-ota.md](radar-ota.md).

## Known limitations and open issues

Open items need a device test before the behaviour changes.

- **Fall-mode zones may be 10 rows off (open).** The fall firmware (FW2)
  adds 5 m to each target's forward distance before its zone and blind-zone
  checks, so zones and `falldown_blind_zone` are probably 10 rows out in both
  fall modes. Found in the firmware code; not yet tested on a device.
- **FW3's sleep in/out flag (0x0171) may be inverted (open).** It probably
  means "out" when 1. The component treats 1 as occupied.
- **`emulate_stock` rests on a wrong premise (open).** It skips the init burst
  in Sleep Monitoring on the premise that the stock firmware sends none. Stock
  does send one, once per ESP32 boot. Sleep Monitoring needs a re-test without
  the flag.
- **Without the Aqara FP2 integration, the card can miss a renamed device's
  map actions.** It then guesses the node name from the device name. With two
  or more FP2s and a device name that differs from the node name, the guess
  fails and the card shows the `get_map_config` banner. Set `service_prefix`,
  or install the integration, which tells the card the node name.
- **`fall_overtime` is deprecated:** it never triggers. `fall_overtime_period`
  has no effect: the radar rejects it, and a warning is logged.
- **Radar temperature updates only at boot in Sleep Monitoring.** FW3 sends
  temperature only when asked, and the component asks during init.
- **Sleep Monitoring clears the zone sensors.** Zone presence, motion, counts
  and posture, global motion, the people count, walking distance and the
  target list are cleared when the mode starts, because FW3 doesn't send them.
- **Sleep state** is `awake`, `light` or `deep`. There is no REM stage.
- **Heart-rate deviation** is the standard deviation of the last 10
  heart-rate readings (about 60 s). It is a rough guide, not clinical HRV.
- **Falls** trigger only on a fast fall from upright. Lying down calmly
  doesn't.
- **Posture** shows only when a zone `posture` entity or the heat map is
  configured. It is the radar's own classifier, and in Zone Detection it is
  unreliable for sitting: it notices you sit down (after about 5 s), but
  often returns to standing within seconds while you stay seated, and then
  reads standing until you move or stay still for about 5 minutes. The same
  happens if you're already seated when it first picks you up. This is
  fixed in the radar firmware, which stock units run too
  ([protocol.md](protocol.md#posture-classifier-fw1)). Setting
  `presence_sensitivity` to high made it worse in a test. Before v2.1.3 the
  component showed standing as sitting and sitting as standing.
