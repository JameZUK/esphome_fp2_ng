# Is somebody in the room? Room Occupancy

**Experimental.** Global Presence says whether the radar sees somebody now.
Outside a zone it loses a person who sits still after 7 to 28 seconds, and a
light that follows it goes out over them.

`aqara_fp2_room_occupancy` says whether somebody is **in the room**. It
remembers people the radar has lost, and notices when they walk out. It is a
component of its own.

**It changes nothing else.** It sends nothing to the radar, and every other
entity stays as it is.

It was tuned in a [simulator](#how-well-it-works) with invented people. It stays
experimental until recordings from real rooms, in several homes, show the same.
You can [check it in your room](#check-it-in-your-room).

## Setting it up

1. **Add the component** to your `external_components`, and its block:

   ```yaml
   external_components:
     - source: github://JameZUK/esphome_fp2_ng@main
       components: [ aqara_fp2, aqara_fp2_accel, aqara_fp2_room_occupancy ]

   aqara_fp2_room_occupancy:
     occupied:
       name: "Room Occupied"
     staying:               # optional
       name: "Staying"
     # hold_time: 10min
     # leave_time: 1min
     # zones:               # another hold time for one zone
     #   - zone_id: shower  # the id of a zone under aqara_fp2
     #     hold_time: 30min
     #   - slot: 1          # a zone added from the card
     #     hold_time: 45min
   ```

2. **Draw a zone with a [type](configuration.md#grid-format) over every seat and
   bed.** This helps most: the hold time is longer there, and the radar itself
   loses people in a zone much later.
3. **Draw the [entrances](configuration.md#grid-types),** at least 2 m wide, and
   let them reach half a metre into the room: whoever walks out is often last
   seen just before the door. The light then goes off sooner after the last
   person has left. Keep every entrance cell at least half a metre away from
   seats and toilets, even if there is a wall between them: whoever is lost in
   an entrance counts for 2 minutes at most.

   The price: entrances make the radar stricter about people who appear
   anywhere else, so somebody it has lost has to move further before it finds
   them. If you draw entrances without zones, set `hold_time` to 20 or 30
   minutes. It costs little light, because whoever walks out still counts for
   only a minute.
4. **If the sensor sees through open doors,** exclude the area beyond them
   (`edge_grid`), and draw the entrance over the doorway and over the first 1 to
   1.5 m of the excluded cells behind it. The two may overlap. In a small room,
   draw more entrance in the excluded cells outside the walls, until every
   place in the room is within 1 m of one: else the radar can miss people there.
   Room Occupancy itself needs no entrance in a small room with one door: it
   learns the door.

[home-assistant.md](home-assistant.md#lights) has an automation for a light.

## What it reports

| Key | Type | Reports |
|-----|------|---------|
| `occupied` | binary_sensor (occupancy) | Somebody is in the room, whether the radar sees them now or not |
| `staying` | binary_sensor | One of them has stopped walking, so they are not just passing through |

Both are unknown after a restart of the sensor, until somebody is seen or three
hold times are over.

`staying` is on while somebody counts who has stopped: they kept within 70 cm of
one place for about 4 s. Use it for a low light and a full one.

## How long somebody counts

It follows each person in the radar's
[target reports](protocol.md#target-records-0x0117). When the radar drops one,
the way they last moved decides for how much longer they count:

| Last seen | Counts for another |
|-----------|--------------------|
| Walking, at an entrance | `leave_time`, 1 minute by default |
| Standing in an entrance for more than 5 s | The hold time, but at most 2 minutes |
| Anywhere else, still or walking | The hold time of that place |

The room is occupied while anybody counts. Somebody who walks out doesn't empty
the room for somebody else.

**The hold time** is the first of these that exists: the one under `zones`, the
one the zone's type gives, and `hold_time`, which also applies outside every
zone. The maximum is 24 h.

| Zone type | Hold time |
|-----------|-----------|
| `bed` | At least 60 min |
| `sofa_area`, `television_area`, `entertainment_area`, `reading_area`, `rest_area`, `deck_chair`, `desk`, `office_cubicle`, `dressing_table`, `dining_table`, `conference_table`, `negotiation_area`, `shower_area`, `bathtub_area`, `toilet_area` | At least 20 min |
| `stairs`, `corridor`, `intersection` | At most 2 min |

- **Entrances.** Draw every door. A way out that isn't drawn is learned: a place
  where two people have walked out of sight, each time with nobody seen for a
  whole hold time afterwards. Somebody who has come less than 1 m into the room
  hasn't left by it: they may have sat down next to the door. The sensor forgets
  a way out when people turn out to be sitting there, and forgets all of them
  when it restarts. The entrances the radar learns by itself aren't used.
- **Off before Global Presence.** The radar sometimes
  [puts somebody who walks out back](firmware.md#fw1-tracking-zone-detection) to
  where they last stood, and reports them there for up to 5 minutes. An opening
  door can cause it. Room Occupancy goes by the last place where they really
  were.
- **Things that move by themselves.** With an entrance drawn, and nobody in
  the room for 15 minutes, a target that appears more than 2 m from the
  entrance counts only once it has moved 1 m. Whatever stays on one spot for
  12 hours stops counting until it moves on.
- **Fall Detection and Sleep Monitoring** send no targets. There it follows
  Global Presence and adds `hold_time`.

## The same person, or somebody else?

The radar doesn't know people. When it starts to follow somebody, they may have
come in just now, or be somebody it had lost. Room Occupancy goes by the place:

| The person it remembers was | They are found again |
|-----------------------------|----------------------|
| Still | Within 70 cm of that place |
| Walking | Within 1.5 m |

Farther away, or nearer to a drawn entrance than to that place, it is somebody
else, and both count.

- **A visitor** who goes up to somebody the radar has lost is a second person.
  When they leave, the room stays occupied. There are two exceptions. If the
  radar first sees the visitor within 70 cm of the other person, the visitor
  takes their place. (Within 1.5 m if that one was lost while walking, or by a
  restart of the radar.) And two people close together can be one track for the
  radar. In both cases the room is empty a minute after the visitor has left,
  until the other one moves.
- **Somebody who gets up** and is found more than 70 cm away counts twice, until
  the hold time of their seat is over. Then the light stays on for too long
  instead.

## When the radar restarts

It forgets everybody, and sees nothing for 3 to 4 seconds. They all go on
counting:

- **Who was still,** for three hold times. A radar that has restarted finds
  still people late.
- **Who was walking,** for one. They are found at once, or have left.

Whoever the radar finds in the 10 seconds after it is back is taken for one of
them, wherever they are, and first for one who was walking. Later it is whoever
turns up within 1.5 m of where one of them was, also near an entrance.

So somebody who walks about during the restart counts once, and the room is
empty a minute after they have walked out. Two things it can't see:

- **Somebody leaves** while the radar sees nothing. They count for the whole
  time.
- **Somebody comes in** during those 10 seconds. They take the place of one who
  was there, as a visitor can.

In Fall Detection and Sleep Monitoring it is three hold times as well.

## Deleting false targets

**Delete False Targets** and **Reset Absence** clear Room Occupancy, too.
Somebody it only remembers stops counting at once, and somebody the radar still
shows as soon as their target is gone.

The buttons can't tell who is real. Somebody who sits there is forgotten like
everybody else, until they move. So press them only when the room is empty.

## Pets

With the [pet filter](configuration.md#report-enables) on, an animal is nobody.
Somebody who comes in counts as soon as the radar has decided that they are a
person. If it takes somebody for an animal later, they count for the hold time,
like somebody it has lost.

Without the filter the radar doesn't tell animals from people, and they count.

## If the light goes out over somebody, or stays on

Read the log. Every decision is a line at level `DEBUG`, tag `aqara_fp2.room`:

```
x 130, y 280 cm: faded while still, counts for another 600 s
x 145, y 260 cm: found again
x -210, y 340 cm: walked out, counts for another 57 s
```

| The light | The log said before | What helps |
|-----------|---------------------|------------|
| Went out over somebody | `faded while still` | A zone with a type there, or a longer `hold_time` |
| | `lost standing in the entrance` | An entrance at least half a metre away from that place |
| | `walked out` | The same if there is a seat, else a longer `leave_time` |
| Stays on | `lost while walking`, near a door | An entrance there, or one that reaches further into the room |
| | `faded while still`, where nobody sits | Something moves there: paint it as [interference](configuration.md#grid-types) |

## Where it is wrong

- **Dark over somebody:** they were still for longer than the hold time; or
  they stopped at a door for a few seconds and stayed there without moving
  (in a hall, `leave_time: 2min` makes this rarer); or a visitor took their
  place, as above. The next movement the radar sees turns it on again.
- **On in an empty room:** for a hold time after each visit until the ways out
  are drawn or learned; when somebody leaves through a door that is neither, or
  while the radar restarts; and when one person counts twice. It always ends by
  itself.

## How well it works

The [simulator](../tests/room_occupancy/README.md#the-simulator) lets invented
people walk, sit and sleep in five pretend rooms. Room Occupancy gets the same
radar data as an automation that waits for some minutes after Global Presence
has gone off:

| | Nothing drawn | Zones | Entrance and zones |
|---|---|---|---|
| Global Presence, 1 minute | 1486 / 1.1 | 171 / 1.1 | 153 / 1.0 |
| Global Presence, 10 minutes | 399 / 6.6 | 2 / 6.6 | 29 / 6.6 |
| **Room Occupancy** | **400 / 1.8** | **3 / 1.8** | **27 / 1.2** |

First number: minutes without light over somebody, per 100 hours with somebody
there. Second: minutes of light in the empty room, per visit.

So it leaves people in the dark as rarely as a wait of 10 minutes, and turns the
light off almost as soon as a wait of 1 minute. Compare the rows, and don't take
the numbers for your room.

## Check it in your room

[Record what the radar reports](../tests/room_occupancy/README.md#replay-a-recording)
for a day, and run it through the same logic with any hold times. Compare what
it says with when you were there.
