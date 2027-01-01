# Light check

A light command can get lost, and then somebody stands in the dark.
`light_check` notices: it compares the light before and after somebody comes
in. If the room doesn't get brighter, it runs `on_dark`, and again after each
`wait`, up to `attempts` times.

It is a component of its own and works with any sensors: a presence
`binary_sensor` and a light `sensor`. An FP2 has both.

## On an FP2

Add `light_check` to the list of components, and give both sensors an `id`:

```yaml
external_components:
  - source: github://JameZUK/esphome_fp2_ng@main
    components: [ aqara_fp2, aqara_fp2_accel, light_check ]

aqara_fp2_accel:
  light_sensor:
    id: ambient_light
    name: "Ambient Light"

aqara_fp2:
  global_zone:
    presence:
      id: global_presence
      name: "Global Presence"

light_check:
  presence_sensor: global_presence
  light_sensor: ambient_light
  on_dark:
    - homeassistant.action:
        action: light.turn_on
        data:
          entity_id: light.bathroom
```

`homeassistant.action` needs **Allow the device to perform Home Assistant
actions** in the device's ESPHome options. Any other action will do, such as
`mqtt.publish`, which also works while Home Assistant is away. `attempt` in a
lambda is the number of the attempt, from 1.

While an onboard LED is lit, the FP2's light sensor is paused
(`pause_lux_on_led`), and the check would find no light.

## With other sensors

Another device needs only `light_check`. ESPHome reads most light sensors once
a minute, which is too slow, so set their `update_interval`. For several rooms
make a list:

```yaml
external_components:
  - source: github://JameZUK/esphome_fp2_ng@main
    components: [ light_check ]

sensor:
  - platform: bh1750
    id: hallway_light
    update_interval: 1s

light_check:
  - presence_sensor: hallway_presence
    light_sensor: hallway_light
    empty_for: 1min
    on_dark:
      - light.turn_on: hallway_lamp
  - presence_sensor: kitchen_presence
    # ...
```

## Options

| Option | Default | What it does |
|--------|---------|--------------|
| `presence_sensor` | required | ID of a `binary_sensor` that is on while somebody is there |
| `light_sensor` | required | ID of a light `sensor`, in lx. Its filters are left out, as they may be slow. If they turn another unit into lx, use a `copy` sensor of it |
| `on_dark` | required | What to do when it is still dark |
| `empty_for` | `5min` | How long presence must have been off before somebody can arrive (0 s–24 h) |
| `rise` | `5` | The room must get brighter by this many lx |
| `bright` | as `rise` | Don't check if it is this bright (lx) when they come in: the light is on already |
| `wait` | `3s` | How long the light has to come on, before each attempt (1 s–10 min) |
| `attempts` | `3` | How often to run `on_dark` (1–100) |

To choose the values, look at the light sensor's history. `rise` belongs
between what an opening door adds and what the light adds at its dimmest.
`wait` must cover the light's fade and the time between two readings. In a room
with daylight nothing is checked by day; set `bright` to the level from which
nobody needs the light.

## When a check begins

When somebody arrives: presence comes on after it was off for `empty_for`. A
presence sensor can lose somebody who sits still, and finds them again when
they move. After a shorter gap they were there all along, perhaps in the dark
on purpose.

- **Why 5 minutes.** An FP2's radar gives up on somebody it can't see within a
  minute, or within 5 at high sensitivity
  ([firmware.md](firmware.md#when-a-track-is-dropped)). Presence then stays off
  until they move. The default takes it that somebody who is awake does so
  within 5 minutes more.
- **What it costs.** Somebody who comes back sooner gets no check. If your
  sensor doesn't lose people, choose a shorter time.
- **Somebody asleep** can lie still for longer, and turning over then counts as
  an arrival. In a bedroom put a condition into `on_dark`, such as the time.
- **After a start** it is the same: presence must have been off for
  `empty_for` since then. Whoever is found sooner may have been there before.
- **While presence is unknown,** nobody has arrived and nobody has left. The
  sensor has just started, or [its radar is lost](configuration.md#when-the-radar-is-lost).
  A check ends, and `empty_for` begins again once presence is off. With
  `presence_when_lost: off` a lost radar looks like an empty room.

"Dark" is the darkest value of the last seconds before they came in, so it
doesn't matter if the light is faster than the presence sensor.

## When it ends

For good as soon as it gets brighter by `rise`, when it gets darker by `rise`,
or after the last attempt. So it doesn't argue with somebody who switches the
light off, unless they do it within a second or two, before the sensor has
seen the light.

While presence is off nothing is switched on. A check that hasn't ended waits,
and goes on if they are back before `empty_for` is over.

The log shows each check (`light_check`): how much brighter it got and how fast,
or `'global_presence': still dark 3.0 s after somebody came in: attempt 1`.
