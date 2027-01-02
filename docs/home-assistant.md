# Home Assistant integration (Aqara FP2)

The **Aqara FP2** integration is the Home Assistant side of esphome_fp2_ng. It
installs from HACS, ships the [Lovelace card](dashboard.md), looks after
[live tracking](#live-positions) for it, and has two kinds of entry:

- **Heat-map history** (one per FP2): keeps the sensor's occupancy summaries
  for as long as you choose, so the card's heat map can cover months or years.
  It also allows filtering by time of day and day of the week.
- **Aqara account** (optional): fetches the radar firmware the Aqara cloud
  offers your FP2s and publishes it for the sensor's update entity
  ([radar-ota.md](radar-ota.md#firmware-from-your-aqara-account)).

## Install

1. In Home Assistant, go to **Settings → Marketplace → Add from link**
   (before 2026.11: HACS → **Custom repositories**).
2. Add `https://github.com/JameZUK/esphome_fp2_ng` with the category
   **Integration**, install **Aqara FP2**, and restart Home Assistant.
3. Go to **Settings → Devices & services → Add integration → Aqara FP2**.
   Pick **Heat-map history for an FP2** or **Aqara account (radar
   firmware)**. Add it again for each FP2, or for the other kind.

Step 3 isn't optional: Home Assistant doesn't start the integration until it
has an entry, so there is no card before that. One entry of either kind is
enough for the card and for [live positions](#live-positions) on every FP2.
If the heat-map entry finds no sensor, add
[`occupancy_heatmap`](configuration.md#occupancy-heat-map) to the FP2's YAML
and flash it first.

The integration serves the card and adds it to every dashboard, so there is
nothing else to install. If you installed the card on its own before
(category **Dashboard**), remove that download from the Marketplace: with
both, the first copy the browser loads wins.

- **Repair:** while a dashboard resource still loads a separate copy (for
  example `/local/community/esphome_fp2_ng/card.js`), Home Assistant shows
  **The FP2 card is installed twice**, naming it. It clears once the
  resource is gone.
- **Console:** if an older copy loaded first, the card logs a warning in the
  browser console saying which version is in use.
- **Updates:** update it in the Marketplace, then restart Home Assistant and
  reload any dashboard that is open. Until then the page keeps the old card.

Requires Home Assistant 2025.3 or newer.

## Heat-map history

The sensor's `occupancy_heatmap` text sensor
([configuration.md](configuration.md#occupancy-heat-map)) publishes a summary
about once a minute while someone is in the room. It records how long people
spent in each 25 cm square, split by posture. The recorder keeps those states
only for its `purge_keep_days`: 10 days unless you changed it.

The heat-map history entry keeps them longer:

- **Storage:** totals per hour, per 25 cm square and per posture, in
  Home Assistant's `.storage` folder, one file per month
  (`aqara_fp2.heatmap.<entry>.<YYYY-MM>`). A room in daily use takes a few
  MB a year.
- **History:** when the entry is added, it copies in everything the recorder
  still has for the sensor, so nothing already collected is lost.
- **Retention:** **Keep history for** (days) is set when adding the entry and
  under **Configure**. `0` keeps everything. Older hours are dropped daily.
  Deleting the entry deletes its files.
- **Sensor:** **Heat-map history**, on the FP2's device page, shows how many
  days are kept. Its attributes give the first and last hour, the size on disk
  and the state of the recorder copy.
- **Mount:** once an hour it asks the sensor for its mounting position and
  mirror, and notes when they changed, so that the card's
  [Suggest zones](dashboard.md#suggest-zones) leaves out the days before. The
  totals themselves stay.

With the entry, the card's heat map offers ranges up to all history, and its
time-of-day, weekday and "when" views use the stored hours. Without it, the
card reads the recorder and covers only what the recorder keeps
([dashboard.md](dashboard.md#heat-map)).

### WebSocket API

The card asks for the heat map with the `aqara_fp2/heatmap` WebSocket command.

| Field | Required | Meaning |
|-------|----------|---------|
| `entity_id` | yes | The FP2's `occupancy_heatmap` sensor |
| `start`, `end` | no | ISO times. Default: everything kept, up to now |
| `hours` | no | Hours of the day to include, `0`–`23`, in Home Assistant's time zone |
| `weekdays` | no | Days to include, `0` = Monday … `6` = Sunday |
| `cells` | no | Restricts the `profile` to these cells (a zone) |

The reply:

```json
{"entity_id": "sensor.fp2_bedroom_occupancy_heatmap",
 "cells": [[cell, posture, seconds], ...],
 "profile": [[weekday, hour, posture, seconds], ...],
 "first": "2026-11-01T09:00:00+00:00", "last": "2026-11-29T10:00:00+00:00",
 "keep_days": 0, "backfilled": true}
```

- **Cells** are 25 cm squares: `cell = row * 32 + col`, with
  `col = (400 - x_cm) / 25` and `row = y_cm / 25`, in the radar's
  coordinates.
- **Postures:** the radar's values: `0` unknown, `1` sitting, `2` standing,
  `3` lying.
- **Times** are person-time in seconds.
- **Errors:** `not_found` means no heat-map history entry exists for that
  sensor.

`aqara_fp2/mount_since`, with the same `entity_id`, asks the sensor for its
mount and answers since when it has had it:

```json
{"entity_id": "sensor.fp2_bedroom_occupancy_heatmap",
 "since": "2026-11-20T18:00:00+00:00"}
```

The time is the first full hour after the change was noticed. `null` means that
no change is known: the integration notices changes from its first check on.

## Live positions

From v2.7.0, the integration also looks after the card's live tracking. Once
it has an entry of either kind, that covers every FP2 with the
`target_tracking` and `location_report_switch` entities:

- **On only while someone is watching.** It turns **Report Targets** on for the
  first card and off about 10 seconds after the last one goes. If the switch
  was already on, it leaves it on. If you turn the switch off yourself, it
  stays off until another card asks. After a restart of the sensor it is
  turned on again for the cards still watching.
- **Not recorded, if you like.** With the **Targets** entity disabled, the
  positions go from the ESPHome integration straight to the cards: no states,
  no events and no database rows
  ([dashboard.md](dashboard.md#what-it-stores-in-home-assistant)). No new
  firmware is needed. This uses a part of Home Assistant's ESPHome
  integration that isn't a public API. If a Home Assistant update changes it,
  a warning in the log says so, and enabling the entity brings people back.
  Tested with Home Assistant 2026.2.3 and 2026.12.3.

The [radar viewer](dashboard.md#radar-viewer) works the same way with
**Radar Debug Text** and **Radar Debug Data**: on for the first viewer, off
about 10 seconds after the last, and never recorded.

### Live positions WebSocket API

| Command | Fields | Does |
|---------|--------|------|
| `aqara_fp2/subscribe_targets` | `device_id` | Keeps live tracking on while subscribed. Each event is `{"targets": "<base64>"}`, in the format of the `target_tracking` entity (empty when the sensor is offline), or `{"targets": null}` while the entity is enabled: read its state instead |
| `aqara_fp2/subscribe_radar_text` | `device_id` | Keeps the radar's debug text on while subscribed. Each event is `{"text": "<lines>"}`, usually one radar frame (empty when the sensor is offline), or `{"text": null}` while the **Radar Debug Data** entity is enabled |
| `aqara_fp2/record_targets` | `device_id`, `record` | Enables (`true`) or disables (`false`) the **Targets** entity. Admin only |

### Logging positions somewhere else

To keep positions in a database of your own, read them from the sensor rather
than through Home Assistant: the [debug port](configuration.md#debug-port)
sends every target frame as JSON, encrypted.

## Lights

With [Room Occupancy](room-occupancy.md) (experimental), a light needs no
waiting time in its automation: it remembers people who sit still and notices
when they walk out. This automation gives a low light to whoever passes through
and a full one to whoever stays. It doesn't need the Aqara FP2 integration.

```yaml
alias: Living room light
mode: restart
triggers:
  - trigger: state
    entity_id:
      - binary_sensor.fp2_living_room_room_occupied
      - binary_sensor.fp2_living_room_staying
    not_from: unavailable
    to: "on"
  - trigger: state
    entity_id: binary_sensor.fp2_living_room_room_occupied
    to: "off"
actions:
  - if:
      - condition: state
        entity_id: binary_sensor.fp2_living_room_room_occupied
        state: "on"
    then:
      - action: light.turn_on
        target:
          entity_id: light.living_room
        data:
          brightness_pct: "{{ 80 if is_state('binary_sensor.fp2_living_room_staying', 'on') else 25 }}"
    else:
      - action: light.turn_off
        target:
          entity_id: light.living_room
```

- **Don't add `for:`.** Room Occupied turns off about a minute after the last
  person has walked out. If the radar lost them inside the room, it turns off
  after the hold time of the place where they were last seen, 10 minutes by
  default.
- **Keep `not_from: unavailable`.** When the sensor was offline for a moment,
  its entities come back with the states they had. Without this line, that turns
  on a light which you have turned off. "Off" has no such line: if the last
  person leaves while the sensor is offline, the light goes off when it is back.
- **Staying** comes on about 6 seconds after somebody has stopped walking. It
  stays on while they count, so the light doesn't dim over somebody who sits
  still.
- **After a restart of the sensor** both are unknown until it sees somebody,
  or for three hold times. The automation leaves the light alone until then.
- **For heating,** use Room Occupied alone.

## Aqara account

The account entry logs in to the Aqara cloud as the Aqara Home app does and
keeps Aqara's latest FP2 radar image on Home Assistant. Setup, what is stored
and the terms caveat are in
[radar-ota.md](radar-ota.md#firmware-from-your-aqara-account). The kept image
and its manifest are served on your LAN at `/aqara_fp2/firmware/`.

It needs at least one FP2 on your Aqara account: the cloud only offers
firmware for devices on the account, and the entry won't set up without one.
Migrating an FP2 over the air normally removes it from the account; see
[how to keep it there](ota-migration.md#keep-it-on-your-aqara-account).
The image it keeps is then offered to **every** FP2 whose update entity points
at the manifest, including units migrated over the air that were never added
to the Aqara app.

## Coming from the older integrations

- **Aqara FP2 Firmware (`aqara_fp2_firmware`)** was this integration's first
  name. Its Aqara account is imported, with no new login, as soon as Aqara FP2
  loads: when you add its first entry (for example the heat-map history), or
  at the next restart once it has one. Home Assistant then raises a repair
  saying to delete the old entry and the `custom_components/aqara_fp2_firmware`
  folder.
  - The firmware manifest moved from `/aqara_fp2_firmware/radar_manifest.json`
    to `/aqara_fp2/firmware/radar_manifest.json`. Update `manifest_url` in the
    FP2's YAML.
- **The card on its own (category Dashboard):** see [Install](#install).
