# Dashboard

This page covers the **Aqara FP2** Lovelace card: installing it, its options,
what it shows, the map editor, the example dashboard and the map API behind
them. It's for anyone putting an FP2 on a dashboard or scripting its map.

## Install the card

1. Go to **Settings → Marketplace → Add from link** (before Home Assistant
   2026.11: HACS → **Frontend → Custom repositories**).
2. Add `https://github.com/JameZUK/esphome_fp2_ng`, category **Dashboard**.
3. Install it, then reload the browser.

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
| `auto_tracking` | `false` | Turn **Report Targets** on while the card is visible, and off when it goes (if the card turned it on) |
| `show_trails` | `true` | Show movement trails |
| `show_grid` | `true` | Grid lines |
| `show_zone_labels` | `true` | Zone name tags on the map |
| `show_zone_list` | `true` | Zone list under the map |
| `display_mode` | `full` | `full`: the whole 7 m × 7 m grid. `zoomed`: crop to the cells that aren't excluded |
| `service_prefix` | found automatically | ESPHome node name for the map actions, e.g. `fp2_bedroom` |
| `entities` | found automatically | Entity IDs by role, e.g. `{targets: sensor.x_targets}` |

The card needs one of `device`, `entity_prefix` or `entities.targets`.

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
| `clear_edge`, `clear_interference` | `button…_clear_room_boundaries`, `button…_clear_interference` | Re-reading the map after a Clear |

Zone entities are matched by the friendly names `get_map_config` reports, so
zones can have any names. The map actions are found by the device name; if
that fails and there is more than one FP2, set `service_prefix`.

## What the card shows

![Live map, dark theme](../images/card-map.png)

- **Header:** the title, a warning line when the radar is booting or not
  responding, the **live tracking** button and the **pencil** (map editor).
  Live tracking switches **Report Targets**; people appear only while it is
  on, and a banner says so when it is off and `auto_tracking` isn't set.
- **Chips:** Occupied or Clear, people count, Motion and Fall detected (only
  while on), light level and mode. Tap a chip to open its entity.
- **Map:** 14 × 14 cells of 0.5 m, with the sensor at the top, its field of
  view and 1 m distance rings. Tap a legend item to hide or show a layer.
  - **Zones** are outlined, fill when occupied and show their people count.
  - **Excluded** cells are hatched, **interference** cells crossed and
    **entrances** outlined; with none drawn, entrances the radar learned
    are shown dashed.
  - **People** move with a 12 s trail. With posture reports on, the icon
    shows standing, sitting or lying. Tap a person for distance, posture,
    zone and speed.
- **Panel:** in Sleep Monitoring, in bed, sleep stage, heart rate and
  breathing; in the other modes, the zone list.

![Sleep Monitoring, light theme](../images/card-sleep-light.png)

## Map editor

![Map editor](../images/card-editor.png)

1. Tap the pencil. Live tracking turns on so you can see where people are.
2. Pick a tab: **Zones**, **Excluded**, **Interference** or **Entrances**.
3. On **Zones**, pick the zone and its **Sensitivity** (Low, Medium, High).
4. Drag on the map to paint. Starting on a painted cell erases.
5. Press **Save** (it shows the number of changes), or **Cancel**.

- **Clear** empties the current zone or layer in the editor.
- **YAML** shows the grid as YAML for your config, and copies it when Home
  Assistant is served over HTTPS.
- **Auto-detect** (Excluded and Interference tabs) presses **Calibrate Room
  Boundaries** or **Calibrate Interference**. For boundaries, walk along the
  walls for about a minute; for interference, leave the room empty. The
  result is saved on the sensor, and the card picks it up within about a
  minute and a half. It also re-reads the map every 2 minutes, so changes made
  elsewhere appear without a reload.
- **Reset to YAML** (confirmed) forgets every grid saved on the sensor.

Saved grids replace the YAML ones until that YAML grid changes
([details](configuration.md#editing-grids-from-the-card)). Zones themselves
(how many, their names and entities) come from the YAML. Without
`set_map_config`, **Save** and **Reset to YAML** are disabled; **YAML** works.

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
view for one FP2: the live map; presence tiles and a block per zone; a
**Sleep** section (vitals with 12-hour trends) shown only in Sleep
Monitoring; a **Fall** section shown only in the fall modes; sensor
settings; room setup buttons with confirmations; and diagnostics.

1. Replace every `fp2_bedroom` with your device's entity prefix. It expects
   the entity names from [configuration.md](configuration.md#entities);
   delete any tile whose entity you don't have.
2. In the map card, pick your device (or keep `entity_prefix`).
3. Open the dashboard's **Raw configuration editor** and paste the file as
   one entry under `views:`.

## Map API reference

**Grid format.** Every grid is 56 hex characters: 14 big-endian 16-bit words
for rows 0–13 (0–7 m), row 0 first. Bit 15 of each word is radar column 0,
and user column `c` is radar column `c + grid_col_offset`. With offset 0, a
row with user columns 2–5 set is `3c00`. The card keeps bits outside the
user's 14 columns as they were.

### `get_map_config` response

| Key | Meaning |
|-----|---------|
| `version` | `2` |
| `mounting_position` | `wall`, `left_upper_corner` or `right_upper_corner` |
| `grid_col_offset` | `0` left corner, `1` wall, `2` right corner |
| `left_right_reverse` | The YAML setting |
| `posture_reports` | `true` when posture reports (0x0157) are on, so target records carry real postures |
| `edge_grid`, `exit_grid`, `interference_grid` | The live grids (all zeros if unset) |
| `learned_exit_grid` | Entrances the radar learned itself, once it has sent them |
| `overrides` | `{edge, exit, interference}`: `true` where a saved edit replaces the YAML grid |
| `zones[]` | `index` (YAML position, from 0), `id` (radar zone ID), `label`, `sensitivity` (1–3), `grid`, `overridden`, `name` (presence entity name, for older cards), `entities` (`presence`, `motion`, `people`, `posture` friendly names) |

### `set_map_config` request

One string variable, `config`, holding JSON. Every key is optional, but the
request must change something. In a zone entry, `index` is required;
`grid` and `sensitivity` (1 low, 2 medium, 3 high) are optional.

```json
{
  "edge_grid": "<56 hex>",
  "exit_grid": "<56 hex>",
  "interference_grid": "<56 hex>",
  "zones": [{ "index": 0, "grid": "<56 hex>", "sensitivity": 3 }]
}
```

`{"reset": true}` drops every saved edit. From **Developer tools → Actions**:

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
- **Far rows kept:** rows 14–19 (7–10 m) of the current grid survive.
- **Applied and saved at once:** grids go to the radar (0x0107, 0x0109,
  0x0110; 0x0114 and 0x0151 for zones), or at the next init if it isn't
  initialised yet. They are saved in ESPHome preferences and replace the
  YAML grids at boot.
- **YAML changes win:** each saved grid is tagged with a hash of the YAML
  grid (and zone sensitivity) it replaced. If that YAML changes, the saved
  copy is ignored. Auto-calibration and Clear buttons save the same way.

## Card problems

| Symptom | Fix |
|---------|-----|
| Banner: the sensor has no `get_map_config` action | Add the [API actions](#required-api-actions) and flash. With several FP2s, set `service_prefix` |
| "Pick the FP2 device (or set entity_prefix)" | Set `device` in the visual editor |
| A chip or the sleep panel is missing | The entity name differs from [Entity discovery](#entity-discovery). Rename it or set `entities:` |
| No people on the map | Tap the live tracking button or set `auto_tracking`. Fall Detection and Sleep Monitoring send no targets |
| "Couldn't save: …" | The sensor's reason, e.g. a radar firmware update is running |
| No posture icons | No zone has a `posture` entity, or `disable_extended_reports` is on |
| Zones look shifted | Check `mounting_position` ([configuration.md](configuration.md#mounting)) |

For sensor problems, see [troubleshooting.md](troubleshooting.md).
