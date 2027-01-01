# Dashboard

This page covers the **Aqara FP2** Lovelace card: installing it, its options,
what it shows, the map editor, the example dashboard and the map API behind
them. It's for anyone putting an FP2 on a dashboard or scripting its map. A
second card, the [radar viewer](#radar-viewer), shows why the radar does or
doesn't see somebody.

## Install the card

The card comes with the **Aqara FP2** integration. Install that (category
**Integration**) and add its first entry, and every dashboard has the card
([home-assistant.md](home-assistant.md#install)). The integration also keeps
the long heat-map history, and lets you
[keep live positions out of the database](#what-it-stores-in-home-assistant).

To install only the card, add `https://github.com/JameZUK/esphome_fp2_ng`
under **Settings → Marketplace → Add from link** with the category
**Dashboard** (before Home Assistant 2026.11: HACS → **Frontend → Custom
repositories**), then reload the browser. Don't install both: the first copy
the browser loads wins.

Every release has `card.js` attached, which a Dashboard install needs. For
v2.2.0 to v2.5.2 it was added on 2026-12-01; before that they failed with
"The installed content has no card.js". The Marketplace downloads every file
attached to a release, so the two `fp2-migrate` images (about 1.6 MB) come
along into `www/community/esphome_fp2_ng/`. The card doesn't use them.

The sensor also needs the two [API actions](#required-api-actions).

## Add the card

Edit a dashboard, add the **Aqara FP2** card and pick the FP2 in its visual
editor. The YAML options are:

| Option | Default | What it does |
|--------|---------|--------------|
| `type` | — | `custom:aqara-fp2-card` |
| `device` | — | The FP2's Home Assistant device ID. The visual editor sets it |
| `entity_prefix` | — | Older alternative to `device`, e.g. `sensor.fp2_bedroom` |
| `title` | the device name | Card title |
| `auto_tracking` | `false` | Live tracking while the card is on screen, off when it goes. See [Live tracking](#live-tracking) |
| `show_trails` | `true` | Show movement trails |
| `show_grid` | `true` | Grid lines |
| `show_zone_labels` | `true` | Zone name tags on the map |
| `show_zone_list` | `true` | Zone list under the map |
| `display_mode` | `full` | How the map starts: `full`, the whole grid (7 m × 7 m, or 8 m × 10 m on a wall mount, see Map below); `zoomed`, cropped to the cells that aren't excluded. The zoom button in the header changes it, and each browser remembers that per sensor |
| `heatmap_range` | `24h` | The heat map's first range: `1h`, `24h`, `7d`, `30d`, `90d`, `1y` or `all` |
| `service_prefix` | found automatically | ESPHome node name for the map actions, e.g. `fp2_bedroom` |
| `entities` | found automatically | Entity IDs by role, e.g. `{targets: sensor.x_targets}` |

The card needs one of `device`, `entity_prefix` or `entities.targets`.

**Width in a sections dashboard.** The card asks for the full section width
(12 columns). If it comes out narrower, for example because the dashboard
saved a smaller size earlier, set the width in the card's **Layout** tab, or
in its YAML:

```yaml
type: custom:aqara-fp2-card
device: <device id>
grid_options:
  columns: 12   # full width; 6 (half) is the narrowest the card allows
```

Tip from [#13](https://github.com/JameZUK/esphome_fp2_ng/issues/13).

### Entity discovery

The card finds the device's entities by these entity ID endings, which come
from the names in [configuration.md](configuration.md#entities). Override
any with `entities: {<role>: <entity_id>}`.

| Role | Entity ID ends in | Used for |
|------|-------------------|----------|
| `targets`, `report` | `sensor…_targets`, `switch…_report_targets` | People on the map, live tracking button |
| `presence`, `motion`, `people` | `binary_sensor…_global_presence`, `binary_sensor…_global_motion`, `sensor…_total_people` | Chips |
| `fall`, `light` | `binary_sensor…_fall_detected`, `sensor…_ambient_light` | Chips |
| `mode`, `radar_state` | `select…_operating_mode`, `sensor…_radar_state` | Mode chip and panel, radar warning |
| `heart_rate`, `respiration` | `sensor…_heart_rate`, `sensor…_respiration_rate` | Sleep panel |
| `sleep_state`, `sleep_presence` | `sensor…_sleep_state`, `binary_sensor…_sleep_presence` | Sleep panel |
| `calibrate_edge`, `calibrate_interference` | `button…_calibrate_room_boundaries`, `button…_calibrate_interference` | Editor's Auto-detect |
| `mounting_position`, `confirm_position` | `sensor…_mounting_position`, `button…_confirm_position` | [Suggest zones](#suggest-zones): when the sensor was last moved |
| `clear_edge`, `clear_interference` | `button…_clear_room_boundaries`, `button…_clear_interference` | Re-reading the map after a Clear |

Zone entities are matched by the friendly names `get_map_config` reports, so
zones can have any names. The map actions are named after the node name,
`esphome.<node name>_get_map_config`.
- **With the Aqara FP2 integration** (since v2.4.0), the
  card asks it for the device's node name, which it reads from the device's
  ESPHome entry. Renaming the device or its entities doesn't matter.
- **Without it**, the card guesses the node name from the device name and the
  entity IDs. If that fails and there is more than one FP2, set
  `service_prefix`. That happens whenever the device name doesn't match the
  node name, for example after the device was renamed in Home Assistant or
  its `friendly_name` changed ([naming.md](naming.md#rename-a-unit)).

`service_prefix` is the node name with `_` for `-`.

## What the card shows

![Live map, dark theme](../images/card-map.png)

- **Header:** the title, a warning line when the radar is booting or not
  responding, the **zoom** button (once there is an Excluded area: it crops
  the map to the room), **Clear ghost targets** (it presses the sensor's
  **Delete False Targets**, for people shown where nobody is; it clears
  everyone tracked, real people too, and someone who sits still may not come
  back until they move), the **live tracking** button, the **heat map** button
  and the **pencil** (map editor).
- **What an icon does:** hover over it, or press and hold on a phone or
  tablet, and the card names it. Pressing and holding doesn't count as a tap.
  Furniture on the map shows its name the same way.
- **Objects:** furniture, doors and windows added in the map editor, with
  their icon and name ([Objects tab](#objects-tab)). **Objects** in the
  legend hides them.
- **Walls:** where the room meets an Excluded area, from **Auto-detect** or
  drawn, the map draws a wall. The edge of the grid isn't drawn as one. After
  **Auto-detect** finds a boundary, the card points to the zoom button.
- **Live tracking:** people appear only while it is on, and a banner says so
  when it is off and `auto_tracking` isn't set
  ([Live tracking](#live-tracking)).
- **Chips:** Occupied, Clear or Unknown, people count, Motion and Fall detected
  (only while on), light level and mode. Tap a chip to open its entity.
  - An amber **Radar 86 → 100** chip appears when the sensor's
    [radar firmware update entity](radar-ota.md#update-entity) has a newer
    build; during an update it shows the progress. Tapping it opens Home
    Assistant's update dialog.
- **Map:** 14 × 14 cells of 0.5 m (7 m × 7 m), with the sensor at the top, or
  in the upper left or right corner for a corner mount, its field of view and
  1 m distance rings. On a wall mount the card shows
  the radar's whole field instead, 16 × 20 cells (8 m wide, 10 m deep), when
  the sensor reports the full grids (`*_full` in `get_map_config`); the heat
  map still covers the first 7 m. Tap a legend item to hide or show a layer.
  - **Zones** are outlined, fill when occupied and show their people count.
    Tap a zone to open its presence entity's details in Home Assistant, as
    its row in the zone list does.
  - **Excluded** cells are hatched, **interference** cells crossed and
    **entrances** outlined; with none drawn, entrances the radar learned
    are shown dashed.
  - **People** move with a 12 s trail. With posture reports on, the icon
    shows standing, sitting or lying. Tap a person for distance, posture,
    zone and speed.
- **Panel:** in Sleep Monitoring, in bed, sleep stage, heart rate and
  breathing; in the other modes, the zone list.
- **Size:** the card fills its column (12 grid columns by default, 6 at
  least). The map keeps its shape and is at most 70% of the screen high, so
  in a wide column it is centred. People and zone tags scale with the map.
  Below 300 px the header, chips, legend and zone list switch to a compact
  layout.

![Sleep Monitoring, light theme](../images/card-sleep-light.png)

## Live tracking

People show on the map while the sensor's **Report Targets** switch is on.
Turn it on with the **live tracking** button, or set `auto_tracking: true` to
have it on only while the card is on screen. The map editor turns it on while
it is open.

- **With the [Aqara FP2 integration](home-assistant.md#live-positions)**
  (v2.7.0 or newer), Home Assistant keeps count of the cards that are
  watching. `auto_tracking` turns off about 10 seconds after the last one
  goes, also when a tab is closed, reloaded or hidden.
- **Without it**, each card works the switch itself and turns it off when it
  goes. If the browser is cut off first (a crash, a killed app), tracking
  stays on until a card with `auto_tracking` is next opened and closed in
  that browser.
- **Turned on by hand**, with the button or the switch, it stays on until you
  turn it off.

### What it stores in Home Assistant

Each new position is a state of the sensor's **Targets** entity, up to two a
second, and Home Assistant's recorder keeps every one. That is roughly
1–2 MB an hour per sensor while someone moves; someone sitting still adds
nothing. There are two ways to keep positions out of the database. Neither
affects presence, people counts or the heat map.

#### Turn recording off in the card

This needs the integration (v2.7.0 or newer) and an admin user. The sensor
needs no new firmware.

1. Tap the pencil and open the **Sensor** tab.
2. Under **Live positions**, set **Record in Home Assistant** to **Off**. It
   applies at once, for that sensor only.

People still show on the card, but Home Assistant has no state for them, so
nothing is stored. What else changes:

- It disables the sensor's **Targets** entity (you can also do that in the
  entity's own settings). Automations and templates can't use the entity while
  it is off.
- The live tracking button then applies to that card only.
- To record again, set it back to **On**. People come back on the map after
  about 30 seconds.

#### Exclude the entity from the recorder

This works without the integration and keeps the entity usable in automations:

```yaml
# configuration.yaml
recorder:
  exclude:
    entity_globs:
      - sensor.*_targets
```

The glob matches any sensor whose name ends in `_targets`. Restart Home
Assistant afterwards.

#### Delete what is already stored

Both ways only stop new positions. The recorder deletes old ones after its
`purge_keep_days` (10 unless you changed it). To delete them now, run this in
**Developer tools → Actions**, in YAML mode, with your sensor's entity ID. It
works while the entity is disabled too, and can't be undone:

```yaml
action: recorder.purge_entities
data:
  entity_id:
    - sensor.fp2_bedroom_targets
  keep_days: 0
```

With SQLite, Home Assistant's default, the database file itself shrinks only
when it is repacked: once a month by itself, or with the `recorder.purge`
action and `repack: true`.

## Heat map

![Heat map over the last 7 days, with the people in the room now: time per cell, the time-per-zone table, busiest spots and the day-by-hour chart](../images/card-heatmap.png)

The **heat map** button (next to the pencil) switches the map to where people
spent time. It needs the sensor's `occupancy_heatmap` entity
([configuration.md](configuration.md#occupancy-heat-map)).

- **Filters**, in one row above the map:
  - the range, from the last hour to all history;
  - the time of day (mornings, afternoons, evenings, nights) and days
    (weekdays or weekends), in Home Assistant's time zone;
  - posture: all, standing, sitting or lying.
- **Map:** 25 cm squares coloured by time spent, on a log scale so a desk used
  all day and a doorway crossed in seconds both show. The scale under the map
  gives the shortest and longest times.
  - Zones, excluded areas, interference and entrances (drawn or learned) are
    drawn as outlines over it, and their legend toggles still work.
  - With live tracking on, the people in the room are shown on it too
    (**People** in the legend hides them).
  - Hover over or tap a square for its time, where it is, its zone and the
    split by posture.
- **Table:** time per zone, and outside every zone, split by posture, plus
  the three busiest spots.
- **When:** a day-by-hour grid of time spent in the whole room or one zone,
  with the busiest hour.

Times are person-time: two people for an hour count as two hours.

With the [Aqara FP2 integration's heat-map history](home-assistant.md#heat-map-history)
the card asks the integration, and any range works. Without it, the card reads
the recorder history of `occupancy_heatmap`, so it goes back only as far as
the recorder keeps (its `purge_keep_days`), and says where the history starts.

The map editor can [suggest zones](#suggest-zones) from it.

## Map editor

![Map editor, renaming the Desk zone: the tabs, tools and Save above the map](../images/card-editor.png)

1. Tap the pencil. Live tracking turns on so you can see where people are:
   zones with someone in them stay highlighted, and each zone's button says
   who is there ("Bed · 1 person").
2. Pick a tab: **Zones**, **Excluded**, **Interference**, **Entrances**,
   **Objects** or **Sensor** (see below). The tabs, the drawing tools,
   **Undo**, **Redo** and **Save** are above the map; what the tab sets is
   below it.
3. On **Zones**, pick the zone, its **Name**, its **Type**, its
   **Sensitivity** (Low, Medium, High) and its **Colour** (Auto, or one of
   ten). The name and the colour are saved on the sensor and shown on every
   dashboard. Clear the name to go back to the YAML one; entity names don't
   change.
   - **Type** is what the zone is, from the Aqara app's list (Sofa area, Bed,
     Desk and so on), grouped by room. Picking one sets the sensitivity Aqara
     recommends for it, which you can change after. The radar acts only on
     Bed ([configuration.md](configuration.md#zones-and-grids)).
   - **Sensitivity** is how long the radar keeps tracking someone who sits
     still in the zone: use High for seats and beds, Low where moving things
     cause ghosts.
4. Draw on the map with a tool:
   - **Brush** paints cell by cell, **Box** fills the rectangle you drag, and
     **Move** drags the whole zone or layer (it stops at the grid's edge).
   - **Room** (on **Excluded**): drag the room's outline, and everything
     outside it is excluded.
   - A stroke that starts on an empty cell paints; one that starts on a
     painted cell erases. Hold Shift to do the opposite.
   - **Undo** and **Redo** (Ctrl+Z, Ctrl+Shift+Z) step back and forward
     through the edit.

   Each zone is one area with its own entities: painting a second desk into
   the same zone makes it part of that zone.
5. Press **Save** (it shows the number of changes), or **Cancel**, which asks
   before it discards changes.

- **Keyboard:** click the map or Tab to it. Arrows move a cursor, and Space
  or Enter paints an empty cell or erases a painted one. Shift+arrows carry
  on painting (Brush). With **Box** or **Room**, press Space at one corner
  and again at the other; Escape cancels. With **Move**, arrows move the
  whole zone or layer. Each key is one undo step.
- **Changed elsewhere:** if what you are saving changed on the sensor since
  you opened the editor (Auto-detect, another dashboard, a new install),
  **Save** says what changed. **Save anyway** replaces it with yours; **Use
  the sensor's map** starts again from the sensor's.
- **Unsaved edits are kept** when the card goes away, for a dashboard view
  change or a reload. Open the editor again and **Restore them**. They are
  kept for the browser tab, and only while the sensor's map is unchanged.

![Add zone: a new Sofa zone, named and drawn with the Box tool, with Save showing the change](../images/card-editor-add-zone.png)

**Add zone** (on **Zones**) adds a zone, for example a second desk: name it,
paint its area and press **Save**. The button shows how many spare zones are
left. It uses one of the sensor's spare zones
([`zone_slots`](configuration.md#zones-added-from-the-card), 4 by default).
- The sensor stores the zone.
- With the Aqara FP2 integration, its presence, motion and people-count
  entities appear in Home Assistant under the zone's name within about a
  minute.
- **Delete zone** removes a zone added this way and disables its entities.
- Renaming a zone renames its entities too; their entity IDs stay.

**Suggest zones**, next to it, adds zones where people stay
([below](#suggest-zones)).

With no spare zone left (or `zone_slots: 0`, or firmware older than this
feature), **Add zone** draws the zone and **YAML** gives it, with its entities,
to add under `zones:` after the existing zones and install. The radar takes at
most 30 zones.

![YAML: the new zone's grid as YAML](../images/card-editor-yaml.png)

- **Clear** empties the current zone or layer in the editor.
- **YAML** shows the grid as YAML for your config, and copies it when Home
  Assistant is served over HTTPS. For everything at once, use **Whole map as
  YAML** on the **Sensor** tab ([below](#export-and-import)).
- **Auto-detect** (Excluded and Interference tabs) presses **Calibrate Room
  Boundaries** or **Calibrate Interference**. A panel above the map says what
  to do and shows the progress and the time left.
  - **Room boundaries,** about 27 s: one person walks to the far wall and
    along both side walls, into the corners. Everyone else stays out: the
    sensor follows one person.
  - **Interference,** about 8 s: leave the room empty, also for 15 s after it
    ends, because the radar then learns what it sees as background. People
    aren't shown while it runs.
  - **The result:** the panel says how many cells were found, highlights the
    new ones on the map, and offers **Undo**. In the editor, Undo puts the
    previous grid back as an unsaved change; elsewhere it puts it back on the
    sensor.
  - **Nobody tracked:** if the sensor followed nobody, the panel says so and
    the room boundaries stay as they were.
  - **No usable result:** if the radar marks every cell, the panel says so
    and the room boundaries stay as they were; the sensor restarts the radar.
    The radar does that when the person stays out of the left half of its
    grid: the 6 to 8 leftmost columns of the map, depending on the mount.
    Walk into those columns too, or draw the room with the Room tool
    ([troubleshooting.md](troubleshooting.md#room-boundaries-no-usable-result)).
  - **Pressed elsewhere:** a press from Home Assistant shows the same panel
    on the card.
  - **Older firmware:** without progress reports, the panel waits for the
    new grid.
  - The result is saved on the sensor, and the card picks it up within about a
  minute and a half. It also re-reads the map every 2 minutes, so changes made
  elsewhere appear without a reload.
- **Reset to YAML** (confirmed) forgets every grid saved on the sensor, and
  the mount.

![The Excluded tab: a strip by the window boxed out, with Auto-detect](../images/card-editor-excluded.png)

### Suggest zones

**Suggest zones** (on **Zones**) adds new zones where the
[heat map](#heat-map) shows that people stay, because a zone is what keeps
someone who sits still tracked
([firmware.md](firmware.md#when-a-track-is-dropped)). Rename, repaint or
delete them like zones you added yourself; **Undo** takes them all back.
Nothing reaches the sensor until you press **Save**.

- **What counts as a place:** somebody was in the same 25 cm square for 10
  minutes in a day, or for one minute sitting or lying, on 3 different days of
  the last 30. The range and filters picked in the heat map don't matter.
- **How far:** the heat map covers the first 7 m from the sensor. Nothing is
  suggested beyond that.
- **What doesn't count:** walking through now and then, and one evening with
  guests. Days count more than hours, so a desk used all day doesn't hide a
  sofa used once a week.
- **A busy walkway can show up.** The radar sometimes says that somebody who
  passes is sitting, and where people walk a lot, that adds up to the minute.
  Delete such a zone before you save.
- **Area:** the cells where people were, with a margin of 25 cm. It keeps
  clear of other zones, excluded cells, interference and the entrances you
  drew.
- **Name, type and sensitivity:** **Bed**, with the type Bed, where people
  mostly lie; **Seat** where they stay for 15 minutes or more on a day of use,
  or sit or lie at least half of the time; otherwise **Place**. Beds and seats
  get High sensitivity, places Medium. In Zone Detection the radar never
  reports lying, so set the type of a bed yourself.
- **Why the length of the stay:** the radar can say "standing" nearly all the
  time somebody sits at a desk. But the heat map can't tell 15 minutes at a
  stove from 15 minutes on a chair, so a stove, a counter or a busy walkway can
  be called Seat too. That is the smaller mistake: High keeps somebody who gives
  no echo for up to a minute instead of half a minute
  ([firmware.md](firmware.md#when-a-track-is-dropped)), while Medium can lose
  somebody who sits still. Rename it and pick Medium if you like.
- **Reason:** shown under each new zone, for example "36 h on 21 days, mostly
  sitting". Two people for an hour count as two hours.
- **Skipped spots:** nobody sits in exactly the same spot every day. Where
  nearly all the time falls within half a metre, the card says where that is
  and adds no zone: it is more likely a fan or a plant. If somebody does sit
  there, add the zone yourself.
- **Spare zones:** each suggestion takes one. The places used on the most days
  come first, and the card says how many are left out.

A curtain, a pet's bed or a reflection behind a wall can look like a person.
Draw the room on **Excluded** first, and check every suggestion. Delete the
ones that aren't places, and paint what moves there on **Interference**.

**After the sensor was moved,** the same square of the heat map is another
place in the room. Days from before the change don't count, and the card says
from which date they do. This is how it knows:

- **Mount and mirror:** the Aqara FP2 integration's
  [heat-map history](home-assistant.md#heat-map-history) asks the sensor for
  them once an hour. Without it, the card looks in the recorder's history of
  the **Mounting Position** entity, which doesn't show a changed mirror.
- **Position:** press **Confirm Position**
  ([configuration.md](configuration.md#sensor-moved)) once the sensor is in its
  new place. Days from before the last press don't count.

Nothing else shows that a sensor was moved, for example to another room with
the same mount. For up to 30 days, the card can then suggest zones where things
used to be. Delete those.

Without the Aqara FP2 integration's heat-map history, suggestions go back only
as far as the recorder does.

### Objects tab

![The Objects tab: the palette above the map, the objects on it, and the selected sofa with its resize handle and its Rotate, Make a zone and Delete buttons](../images/card-editor-objects.png)

**Objects** adds furniture, doors and windows to the map, so it is easier to
read: bed, sofa, chair, desk, table, TV, wardrobe, door, window, fan, curtain,
plant or other, up to 16.

- **Add** one from the palette above the map, each button named under its
  icon: it appears in the middle of the map. While the Objects tab is open,
  every object on the map shows its name (its type until you give it one).
- **Drag** an object to move it, and the handle at its corner to resize it.
  They move in 25 cm steps.
- **Rotate** (a quarter turn), its shortcut and **Delete** are on the map,
  beside the selected object. Its **Name** and the same buttons are below
  the map.
- **Keyboard:** with the map focused, arrows move the selected object,
  Shift+arrows resize it, R rotates it and Delete removes it.
- **Shortcuts:**
  - A bed, sofa, chair, desk or table: **Make a zone from it** adds a zone
    covering it, named after it.
  - A door: **Mark it as an entrance** marks at least 4 cells along the wall
    and 2 across it: one row on each side of the wall, which is where the
    Excluded area begins. At a smaller entrance the radar notices some people up
    to 2 s late. Erase the cells where somebody sits: in an entrance the radar
    forgets people who keep still for 3 s.
  - A fan, curtain or plant: **Mark it as interference**.
- **Saving:** objects are saved on the sensor and shown on every dashboard.
  They have no YAML version, so **Reset to YAML** keeps them. They stay where
  they are in the room if the mount changes.

![The live map with objects drawn as a floor plan: bed, desk, chair, wardrobe, door, window, curtain, plant, sofa, table and fan](../images/card-objects.png)

### Sensor tab

![The Sensor tab: Left corner picked, so the sensor is in the map's upper left corner, with the cells it doesn't cover listed, the detection and Sleep Monitoring settings, Record in Home Assistant, and Export and Import](../images/card-editor-sensor.png)

**Sensor** sets how the sensor is mounted (**Wall**, **Left corner**, **Right
corner**) and **Mirror left and right**, for when people move the wrong way
across the map. Below them:

- **Detection:** **Room sensitivity** (the global zone's) and **Fall
  sensitivity**. While the pet filter is on, the radar holds the room
  sensitivity at High; a new one applies once the filter is off.
- **Sleep Monitoring:** the bed's size and position (centred, or shifted a
  quarter of its width to one side), the mattress height and the ceiling
  height, which Fall Detection uses too. A blank field is not set: the radar
  keeps the last value it was given.
- **Live positions:** **Record in Home Assistant**, shown to admin users with
  the Aqara FP2 integration. **Off** keeps people's positions out of the
  database ([how it works](#turn-recording-off-in-the-card)). It is Home
  Assistant's setting, not the sensor's: it changes at once, without **Save**.
- **Saving:** each change to the other settings counts as one. It is sent to
  the sensor and saved there, and replaces the YAML value (`mounting_position`,
  `left_right_reverse`, `presence_sensitivity`, `fall_detection_sensitivity`,
  `sleep_zone_size`, `sleep_mount_position`, `sleep_bed_height`,
  `overhead_height`) until that changes. The hint under the settings shows the
  YAML values.
- **Set the mount before you draw.** On a corner mount, the two walls beside
  the sensor are the map's edges; on a wall mount, its wall is the top edge.
  When the mount changes, zones, areas and objects keep their cells, but those
  are then other places in the room: draw them again. Cells outside the part
  the radar covers for the new mount are listed, because the radar ignores
  them.
- **Older firmware:** the mount, detection and sleep settings need firmware
  that can take them from Home Assistant (`mount_settable`,
  `settings_settable` in the map), and aren't shown without it. **Live
  positions** works with any firmware.

### Export and import

On the **Sensor** tab, under **Copy the map**:

- **Export** downloads the map saved on the sensor as a file
  (`fp2-map-<name>.json`): zones with their names, sensitivity and colours,
  the excluded, interference and entrance areas, objects, the mount and the
  settings. Unsaved edits aren't in it.
- **Import** loads such a file into the editor, as one change you can undo.
  Nothing changes on the sensor until you **Save**.
  - Grids keep their cells. Those are the same places in the room only if the
    new sensor is mounted in the same way.
  - A zone goes to the zone with the same number. Zones the sensor has no
    room for are skipped, and the message says how many.
  - The mount and settings are applied only if the sensor's firmware takes
    them from Home Assistant.
- **Whole map as YAML** shows the map saved on the sensor as YAML for your
  device config, and copies it when Home Assistant is served over HTTPS: the
  mount, the areas, the settings you changed, and every zone with its entities.
  Unsaved edits aren't in it.
  - Put it under `aqara_fp2:` in place of your own lines and install
    ([One source of truth](configuration.md#one-source-of-truth)).
  - Zones added in the card are commented out: they stay on the sensor.
  - Colours and objects have no YAML version.

### Guided setup

![Guided setup, step 1: naming the sensor](../images/card-guide.png)

**Guided setup** steps through setting up a sensor, one tab at a time, with
a bar above the map:

1. **Name:** the device's name in Home Assistant (needs an admin user).
2. **Mounting:** the Sensor tab.
3. **Room:** the Excluded tab with the Room tool, or Auto-detect.
4. **Entrances:** doorways, with the Box tool: at least 4 cells wide and 2
   deep, one row of them beyond the wall.
5. **Furniture:** the Objects tab.
6. **Zones:** draw them, or make them from the furniture.
7. **Done:** **Save and finish**.

**Back** and **Next** move between steps; **Leave the setup** keeps the edit
open. On a sensor with nothing drawn (no excluded area, objects or zones),
the card offers it in a banner. **Hide** stops the offer for that sensor:
the choice is kept in your Home Assistant user's settings, so it stays
hidden in every browser you use. **Guided setup** at the bottom of the
editor starts it any time.

Saved grids replace the YAML ones until that YAML grid changes
([details](configuration.md#editing-grids-from-the-card)). How many zones
there are come from the YAML and `zone_slots`. Without
`set_map_config`, **Save** and **Reset to YAML** are disabled; **YAML** works.

## Radar viewer

![The radar viewer's map: two people with their trails, something by the window that the radar keeps dropping, the tracks as a table, the points per radar frame and what happened](../images/card-radar.png)

The **Aqara FP2 radar viewer** is a card of its own for finding out why the
radar misses somebody, sees somebody who isn't there or lets go of somebody.
It shows the radar's [debug text](configuration.md#radar-debug-text) live.
Nothing is recorded, and the radar only sends the text while a viewer is open.

| You want to know | Open |
|------------------|------|
| What does the radar see right now? | [Map](#map-view) |
| Why did the light go off, or stay on? | [Timeline](#timeline) |
| Why doesn't it detect me? | [Steps](#steps) |
| Is the sensor in the right place? | [Coverage](#coverage) |
| What is it that the radar takes for a person? | [Echoes](#echoes) |
| What exactly does the radar print? | [Log](#log-view) |

### Set up the viewer

You need:

- the [Aqara FP2 integration](home-assistant.md#install) with an entry added
- radar firmware build 99 or 100 (the **Radar Version** entity;
  [how to update](radar-ota.md))
- the **Zone Detection** operating mode

1. Add both options to the FP2's YAML and flash it. Keep the two names: the
   integration finds the entities by them.

   ```yaml
   aqara_fp2:
     radar_debug_switch:
       name: "Radar Debug Text"
     radar_debug_sensor:
       name: "Radar Debug Data"
   ```

2. Leave the **Radar Debug Data** entity disabled, as it comes. Home Assistant
   would try to store each radar frame, and a frame is too long for a state.
3. Edit a dashboard, add the **Aqara FP2 radar viewer** card and pick the FP2.

| Option | Default | What it does |
|--------|---------|--------------|
| `type` | — | `custom:aqara-fp2-radar-card` |
| `device` | — | The FP2's Home Assistant device ID. The visual editor sets it |
| `title` | the device name and "radar" | Card title |
| `view` | `map` | The view it opens with: `map`, `time` (Timeline), `steps`, `cover` (Coverage), `echo` (Echoes) or `log` |

`entity_prefix`, `show_trails`, `show_grid`, `show_zone_labels`,
`display_mode`, `service_prefix` and `entities` work as in
[Add the card](#add-the-card).

### Map view

- **Tracks on the map.** A track is what the radar follows, usually a person.
  - A filled circle is a track the radar has accepted, with its trail. It is
    pale while the radar holds on to it without any points.
  - A dashed circle is a track on trial. The radar watches it for about two
    seconds and keeps it only if it moves enough. Presence and the people
    count leave it out.
  - A cross is where a track ended. It fades after 8 seconds.
- **Tracks:** where each one is, its moving + still points, its signal
  strength, its zone and how long it has been there.
- **Points the radar sees:** how many moving and still points each radar frame
  had over the last minute, in the whole room. This is only their number. To
  see where they are, open [Echoes](#echoes).
- **What happened:** the last tracks that started or ended, with the radar's
  reason and what to make of it.

**Follow one person.** Tap a track on the map or in the table. You get its
points, signal strength, distance and speed over the last minute. A bar shows
how much of its two seconds a new track has used, or how close somebody
without points is to being dropped. Tap the track again to stop.

![Following one person: their path on the map, and their echoes, signal, distance and speed over the last minute](../images/card-radar-follow.png)

### Timeline

![The timeline: a bar for each track with its gaps, the tracks that weren't accepted, and under them the room, the people count and the zones](../images/card-radar-timeline.png)

One bar for each person over the last 1, 5 or 15 minutes. Point at a bar, or
tap it, to read what happened there.

- **Dashed** is a track on trial, **filled** one the radar follows. **Pale**
  is a stretch without any points, and a cross is where the track ended.
- **Not accepted** collects everything the radar tried and gave up on.
- **What the sensor reports** has the room, the people count and each zone as
  Home Assistant got them, on the same time scale.

It covers the time since you opened the card.

### Steps

![The steps from echoes to presence, each with its number and the last minute](../images/card-radar-steps.png)

How the radar gets from echoes to a presence, one step at a time, each with
its number and the last minute:

1. **Echoes:** the points the radar picks out of a frame.
2. **After the background filter:** what is left once the points that match
   the empty room are thrown away.
3. **Tracks on trial:** new spots, and how far they have got.
4. **People:** the tracks it accepted.
5. **Zones:** which zone each person is in.
6. **Room:** what the sensor tells Home Assistant.

The line at the top says what it comes to, and what you can do about it. If
you sat down before the radar had accepted you, for example, it tells you to
get up and move about half a metre.

### Coverage

![The coverage map after a walk around the room: a strong signal near the sensor, a weaker one further away, and a corner with strokes where there were often no echoes](../images/card-radar-coverage.png)

Walk slowly around the room with this view open, on your phone for example.
The map fills in with the signal strength at every place the radar followed you
to, and marks where it found and lost people. A stroke through a cell means you
often gave no echoes there.

- **Lost in the middle of the room?** Try another place or angle for the
  sensor.
- **Lost at a door?** Mark the door as an [entrance](#map-editor).

**Start again** clears it. It is also gone when you close the card.

### Echoes

![The radar screen: two people as clouds of echoes inside their rings, a fan, and single dots from furniture](../images/card-radar-echoes.png)

Every single echo, before the radar decides what is a person. This needs one
more line in the FP2's YAML:

```yaml
aqara_fp2:
  radar_debug_points: true
```

It is experimental. Presence and zones go on as usual
([what it does](configuration.md#radar-debug-text)).

**Blue** comes towards the sensor, **red** goes away from it, **grey** doesn't
move. Point at an echo, or tap it, for its place, speed and strength.

- **Radar screen:** the room from above, as on the map. Old echoes fade after
  1, 5 or 30 seconds, so somebody walking leaves a trail. The rings show where
  the radar says a person is.
- **Doppler:** how fast things move. At the top is speed against distance,
  below it the last half minute. Somebody walking makes a cloud, because arms
  and legs are faster or slower than the body. A fan makes a band that doesn't
  end. The radar measures only speed towards it or away from it, so walking
  across the room hardly shows.
- **From the side:** height against distance. Height is what this radar measures
  worst, so expect a cloud and not an outline.
- **Sources:** where echoes keep coming from. Leave the room for a minute, and
  what is left are things: furniture, a fan, a curtain, a screen. If one of them
  is taken for a person, mark its place as [interference](#map-editor).

![Doppler: somebody walking as a cloud around zero, first away from the sensor and then towards it, and a fan as a band on both sides that doesn't end](../images/card-radar-doppler.png)

![From the side: one person as a cloud close to the sensor, another one walking further away, both below the height of the sensor](../images/card-radar-side.png)

![Sources: the places with the most echoes, numbered, with how often there was one and whether it moved](../images/card-radar-sources.png)

### Log view

![The log: the radar's lines with time and frame, with a dropped track and a new one highlighted](../images/card-radar-log.png)

Every line the radar prints, with its time and radar frame.

- **What happened, Tracks, Points, Raw points** and **Details** choose the kinds
  of lines;
  **Find** shows only lines with your text.
- The buttons copy the lines shown, save everything to a file, or clear the
  log. The card keeps the last 20,000 lines, about five minutes with one
  person in the room, and only in that browser tab.
- Scroll up to read; **Newest** takes you back to the end.

**Pause** holds every view as it is. The card goes on collecting meanwhile.

A saved log shows when people were in the room, so look through it before you
post it in an issue.

## Required API actions

Add both to the device's `api:` block and flash. Home Assistant shows them
as `esphome.<node>_get_map_config` and `esphome.<node>_set_map_config`.
Without `get_map_config`, the card shows a banner, draws no zones or
boundaries and hides the pencil.

```yaml
api:
  encryption:
    key: !secret api_encryption_key
  actions:
    - action: get_map_config        # the card reads the map
      supports_response: only
      then:
        - api.respond:
            data: !lambda 'id(fp2).json_get_map_data(root);'
    - action: set_map_config        # the editor saves to the sensor
      supports_response: only
      variables:
        config: string
      then:
        - api.respond:
            data: !lambda 'id(fp2).json_set_map_data(config, root);'
```

## Example dashboard

[examples/fp2-dashboard.yaml](../examples/fp2-dashboard.yaml) is a sections
view for one FP2 that shows every entity of
[example_config.yaml](../example_config.yaml):

- the live map, with presence, people, motion and radar state badges;
- presence tiles and a block per zone;
- **Last 24 hours:** occupancy and people-count history;
- **Sleep** (vitals with 12-hour trends) and **Fall**, each with a note
  saying in which modes they report;
- sensor settings: mode, live tracking, status LED, light level, device
  button;
- room setup buttons, with confirmations;
- radar and firmware: radar state, build and temperature, the ESPHome and
  radar update entities, the heat-map history. The radar one needs
  `radar_firmware_update` ([radar-ota.md](radar-ota.md#update-entity)), the
  ESPHome one the ESPHome Device Builder, and the heat-map history the
  integration;
- network: Wi-Fi signal, IP and MAC address, SSID and access point;
- device: uptime, ESPHome version, orientation, mounting, I2C errors,
  restart and reboot, and the raw text the card decodes (targets, heat map,
  grids).

1. Replace every `fp2_bedroom` with your device's entity prefix. It expects
   the entity names from [configuration.md](configuration.md#entities);
   delete any tile whose entity you don't have.
2. In the map card, pick your device (or keep `entity_prefix`). Without the
   Aqara FP2 integration, also set `service_prefix` to the node name if the
   device has been renamed.
3. Open the dashboard's **Raw configuration editor** and paste the file as
   one entry under `views:`. With several FP2s, paste one view per unit.

To hide Sleep or Fall outside their modes, give the section a `visibility:`
condition on the `operating_mode` select.

## Map API reference

**Grid format.** A grid is 56 hex characters: 14 big-endian 16-bit words
for rows 0–13 (0–7 m), row 0 first. Bit 15 of each word is radar column 0,
and user column `c` is radar column `c + grid_col_offset`. With offset 0, a
row with user columns 2–5 set is `3c00`. The card keeps bits outside the
user's 14 columns as they were. A full grid (`*_full`, `grid_full`) is 80
hex characters: all 20 rows (0–10 m), every radar column, no offset. The card
sends full grids when it shows the whole field (a wall mount).

### `get_map_config` response

| Key | Meaning |
|-----|---------|
| `version` | `2` |
| `mounting_position` | `wall`, `left_upper_corner` or `right_upper_corner`: the mount in use |
| `grid_col_offset` | `0` left corner, `1` wall, `2` right corner |
| `left_right_reverse` | The mirror in use |
| `mount_settable` | `true` when `set_map_config` can change the mount and mirror |
| `mount_overridden` | `true` when a mount or mirror saved from the card replaces the YAML one |
| `yaml_mounting_position`, `yaml_left_right_reverse` | The YAML settings |
| `objects_settable`, `objects_max` | `true` when `set_map_config` takes `objects`; at most `objects_max` (16) |
| `objects` | Objects on the map: `type` (`bed`, `sofa`, `chair`, `desk`, `table`, `tv`, `wardrobe`, `door`, `window`, `fan`, `curtain`, `plant`, `other`), `x`, `y`, `w`, `h` in quarter metres in the radar's grid (x from radar column 0's left edge, y from the sensor), `rot` (quarter turns) and `label` |
| `settings_settable` | `true` when `set_map_config` takes `settings` |
| `settings` | The settings in use: `presence_sensitivity` (1–3), `fall_detection_sensitivity` (0–3), `sleep_mount_position` (0–3), `sleep_bed_height` and `overhead_height` (cm, `null` when never set), `sleep_zone_size` (`{width, length}` in cm, or `null`) |
| `yaml_settings` | The same from the YAML; `null` where the YAML leaves it unset and the radar keeps the last value written |
| `settings_overridden` | Per setting, `true` when a value saved from the card replaces the YAML one |
| `pet_filter` | `true` while the pet filter is on: the radar then holds the room sensitivity at high, and a new one applies once the filter is off |
| `posture_reports` | `true` when posture reports (0x0157) are on, so target records carry real postures |
| `heatmap` | `true` when `occupancy_heatmap` is configured |
| `edge_grid`, `exit_grid`, `interference_grid` | The live grids (all zeros if unset) |
| `learned_exit_grid` | Entrances the radar learned itself, once it has sent them |
| `overrides` | `{edge, exit, interference}`: `true` where a saved edit replaces the YAML grid |
| `zones[]` | `index` (YAML position, from 0), `id` (radar zone ID), `label` (the name shown), `yaml_label`, `yaml_id` (the zone's `id:`, if it has one), `label_overridden` (a name saved from the card), `color` (0 automatic, 1–10 the card's palette), `sensitivity` (1–3), `type` and `yaml_type` (zone type keys, `""` for none; firmware with zone types only), `grid`, `overridden`, `name` (presence entity name, for older cards), `entities` (`presence`, `motion`, `people`, `posture` friendly names) |

### `set_map_config` request

One string variable, `config`, holding JSON. Every key is optional, but the
request must change something. In a zone entry, `index` is required;
`grid`, `sensitivity` (1 low, 2 medium, 3 high), `label` and `type` are
optional. A `label` of at most 31 bytes renames the zone; an empty one goes
back to the YAML name. A rename alone doesn't resend the zone to the radar.
`type` is a zone type key such as `"sofa_area"` or `"bed"`, or `""` for none
([configuration.md](configuration.md#zones-and-grids)); it is saved on the
sensor and sent to the radar as 0x0152, and **Reset to YAML** puts the YAML
type back. It doesn't change the sensitivity: the card sends that too.

`objects` replaces the list of objects (up to 16; names up to 15 bytes). A
zone entry's `color` (0–10) sets its colour on every dashboard. Neither has a
YAML version, so **Reset to YAML** keeps them.

`settings` changes any of: `presence_sensitivity` (1–3, the room
sensitivity), `fall_detection_sensitivity` (0–3), `sleep_mount_position`
(0–3), `sleep_bed_height` (1–150 cm), `overhead_height` (150–400 cm) and
`sleep_zone_size` (`{"width": cm, "length": cm}`, 50–1000 each). They are
sent to the radar at once, saved on the sensor until the YAML ones change,
and a value set back to the YAML one is no longer saved.

`mounting_position` (`wall`, `left_corner` or `right_corner`) and
`left_right_reverse` (`true` or `false`) change the mount and mirror. They
are sent to the radar at once and saved on the sensor until the YAML ones
change; setting them back to the YAML values drops the saved ones. The grids
keep their cells in the radar's grid, but with another mount those are other
places in the room ([protocol.md](protocol.md#coordinates)). The 14 columns then
show another part of that grid (`grid_col_offset`).

```json
{
  "edge_grid": "<56 hex>",
  "exit_grid": "<56 hex>",
  "interference_grid": "<56 hex>",
  "zones": [{ "index": 0, "grid": "<56 hex>", "sensitivity": 3, "label": "Reading chair" }],
  "mounting_position": "left_corner",
  "left_right_reverse": false,
  "settings": { "presence_sensitivity": 3, "sleep_bed_height": 45, "sleep_zone_size": { "width": 160, "length": 200 } }
}
```

`{"reset": true}` drops every saved edit, zone names, the mount and the
settings included. From **Developer tools → Actions**:

```yaml
action: esphome.fp2_bedroom_set_map_config
data:
  config: '{"zones": [{"index": 0, "sensitivity": 3}]}'
```

The response is `{"success": true, "map": {...}}`, with `map` as in
`get_map_config`, or `{"success": false, "error": "..."}`.

### Behaviour

- **All or nothing:** the whole request is checked before anything changes.
  It is refused while a radar firmware update runs.
- **Far rows kept:** with a 56-character grid, rows 14–19 (7–10 m) of the
  current grid survive. An 80-character grid replaces all 20 rows.
- **Applied and saved at once:** grids go to the radar (0x0107, 0x0109,
  0x0110; 0x0114 and 0x0151 for zones), or at the next init if it isn't
  initialised yet. They are saved in ESPHome preferences and replace the
  YAML grids at boot.
- **Zones are known by their `id`:** what is saved for a zone goes by its `id`
  in the YAML or by its slot, not by `index`
  ([configuration.md](configuration.md#editing-grids-from-the-card)).
- **YAML changes win:** each saved grid is tagged with a hash of the YAML
  grid (and zone sensitivity) it replaced. If that YAML changes, the saved
  copy is ignored. Auto-calibration and Clear buttons save the same way.

## Card problems

| Symptom | Fix |
|---------|-----|
| Banner: the sensor has no `get_map_config` action | Add the [API actions](#required-api-actions) and flash. With several FP2s, set `service_prefix` |
| The same banner after renaming the device, with the actions present | After a node rename, reload the ESPHome entry once more so Home Assistant renames the actions ([naming.md](naming.md#rename-a-unit)); with the Aqara FP2 integration the card finds them within a minute. Without the integration, also set `service_prefix` to the node name |
| "Pick the FP2 device (or set entity_prefix)" | Set `device` in the visual editor |
| A chip or the sleep panel is missing | The entity name differs from [Entity discovery](#entity-discovery). Rename it or set `entities:` |
| No people on the map | Tap the live tracking button or set `auto_tracking`. Fall Detection and Sleep Monitoring send no targets. More causes in [troubleshooting.md](troubleshooting.md#people-are-missing-from-the-cards-map) |
| **Record in Home Assistant** isn't in the **Sensor** tab | It needs the Aqara FP2 integration at v2.7.0 or newer with an entry added, and an admin user. After an update, restart Home Assistant and reload the page |
| Everyone has a short trail beside them just after the card loads | Update to v2.7.0. It was only drawn wrong, on wall mounts, from v2.6.0 |
| "Couldn't save: …" | The sensor's reason, e.g. a radar firmware update is running |
| No posture icons | No zone has a `posture` entity, or `disable_extended_reports` is on |
| Zones look shifted | Check `mounting_position` ([configuration.md](configuration.md#mounting)) |
| "Configuration error" in place of the card, after a Home Assistant restart | Reload the page. The integration serves the card; a page opened while Home Assistant was still starting doesn't have it |
| **Suggest zones** finds nothing, or says what is missing | It needs `occupancy_heatmap` and 3 different days on which people stayed in the same place ([Suggest zones](#suggest-zones)) |
| **Suggest zones** adds a zone where nobody sits | A busy walkway, a curtain, a pet's bed, a reflection, or a place from before the sensor was moved. Delete the zone, exclude what lies outside the room, and paint what moves on **Interference** |
| People or zone tags off the map in a wide column | Update to card 2.1.1; earlier cards misplaced them when the map was limited by screen height |

| The radar viewer shows no data | The card says why: an option is missing from the YAML, the integration is too old, **Radar Debug Data** is enabled, the switch was turned off, or the sensor is offline. See [Set up the viewer](#set-up-the-viewer) |

For sensor problems, see [troubleshooting.md](troubleshooting.md).
