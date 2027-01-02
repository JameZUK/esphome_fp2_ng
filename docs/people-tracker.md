# Several people: the people tracker

**Experimental.** The radar follows people itself, and all counts and positions
come from that. It often misses a second person who is near the first one, or
who came in behind them
([why](configuration.md#counting-more-than-one-person)). No setting changes
that.

`aqara_fp2_people_tracker` is a second tracker, on the ESP32, in a component of
its own. It works on every single point the radar sees and tells how many
people are in the room and where they are.

**It changes nothing else.** Presence, zones, `people_count`, the heat map and
the card go on using the radar's own tracker. A light that comes on when
somebody enters doesn't need this component.

## Setting it up

1. **Add the component** to your `external_components`, and its block:

   ```yaml
   external_components:
     - source: github://JameZUK/esphome_fp2_ng@main
       components: [ aqara_fp2, aqara_fp2_accel, aqara_fp2_people_tracker ]

   uart:
     # as in example_config.yaml, but for messages of up to 2.6 kB:
     rx_buffer_size: 4096
     rx_full_threshold: 48  # empties the ESP32's own 128 bytes in time

   aqara_fp2_people_tracker:
     count:
       name: "Tracked People"
     places:                # optional
       name: "Tracked Places"
   ```

2. **Exclude what isn't the room** ([excluded cells](configuration.md#grid-types)).
   Walls and mirrors throw people back, and those reflections lie behind the
   wall. In an excluded cell they don't count.

It needs Zone Detection, radar firmware build 99 or 100 as Aqara ships it, and
`radar_reset_pin`. Anywhere else the count stays Unknown, and the log says why.

**How it gets the points.** The component asks the radar for them, in the same
way as for [`radar_debug_points`](configuration.md#radar-debug-text). Nothing is
written to the radar's flash, and a restart of the radar undoes it. The points
start about 8 s after the radar has got its settings, and then the count is
known. If they ever stop, the component restarts the radar, which costs
presence a few seconds. The third time within an hour it gives up: that restart
brings the radar back without the points, and the count stays Unknown until the
ESP32 restarts.

**Is it better than the radar in your room?** It has been tried in one home.
Configure [`people_count`](configuration.md#presence-people-and-tracking) as
well, which is the radar's own count, and compare the two in Home Assistant's
history.

## What it reports

| Key | Type | Reports |
|-----|------|---------|
| `count` | sensor | People in the room now, published on change. Unknown while the radar sends no points |
| `places` | text_sensor | Where they are, `x,y;x,y` in cm. The coordinates are those of the [target records](protocol.md#coordinates). Empty when nobody is there |
| `interval` | time, default `1s` | Minimum time between two `places` |

`places` changes as long as somebody moves. Exclude it from Home Assistant's
recorder unless you need the history. It says where people are: treat it as
private.

On the [debug port](configuration.md#debug-port), the channel `targets` gets a
line more for every frame of the radar, 6.7 a second, while somebody is there:

```json
{"t":81234,"type":"tracked_people","frame":5230,"people":[{"id":3,"x":-120,"y":310,"seen":0},{"id":4,"x":95,"y":240,"seen":900}]}
```

- `id` belongs to a person for as long as the tracker follows them.
- `seen` is how many ms ago the radar last had points of them. Somebody who
  keeps still has points in every tenth frame only, so up to 1350 is normal.
- `with` is there when two people are so close together that only one of them
  can be seen. It is the `id` of that one. The person who has it stands beside
  them as far as the tracker knows, and gets the same place.
- When the last person has gone, one line with an empty list follows, then
  nothing until somebody comes.

## What it uses of the map

- **Excluded cells:** nobody counts there, but people in them are followed. So
  somebody who comes in through a door is known before they are in the room.
- **Entrances:** somebody who walks towards one and gives no more points has
  left. Somebody who turns up anywhere else while others are there counts only
  after 2 s, as it may be a reflection. After 12 people have come in, the
  tracker knows by itself where the doors are. It then uses those instead of
  the entrances in the map, and keeps them when the ESP32 restarts.
- **Which entrances are doors:** those that reach into the room. So it does no
  harm to draw more of them beyond the walls, where they help the radar let go
  of people. Somebody who turns up beyond a wall, more than 1.8 m from every
  door, hasn't come in. A mirror opposite a door shows whoever comes in like
  that. Such an echo is dropped as soon as somebody has come in.
- **The same doors tell how many people can be there.** Whoever comes in adds
  one, whoever leaves takes one away. The legs of somebody who lies down look
  like a second person, but only one came in, so it stays at one. And somebody
  who is hidden by another person isn't given up while there are no more than
  that. It knows the number once the room has been empty for two minutes. People
  who walk past outside an open door don't change it. So draw the walls: without
  excluded cells, the tracker doesn't know what is outside.
- **Interference:** points there are ignored, so it is blind there. Mark no
  more than the thing that moves. Within 50 cm of it, only people who walk are
  found, as machines reach further than they look.
- **The mount:** `mounting_position` and `left_right_reverse`, from the YAML or as
  set on the card. In a corner the map is turned by 45° against what the sensor
  sees. The doors it has learned belong to one mount. With another it learns
  them anew.
- **Zones and sensitivities** aren't used.

## What to expect

- **Somebody who comes in** counts within half a second, also behind or beside
  another person if they are about 1 m apart. At 70 cm it mostly works too.
- **Somebody who leaves** through an entrance is gone after 1.5 s without
  points. Anywhere else it takes 6 to 7 s.
- **Somebody who keeps still** goes on counting. Every tenth frame of the radar
  looks for people who keep still. At a desk below the sensor and standing up
  to 7 m away, that showed them nearly every time.
- **What a fan or a heater moves** doesn't count. A curtain or a lamp that sways
  gives points like somebody who keeps still, but it does so all the time and
  never stirs. Mark it as interference only if it counts all the same.
- **A machine that moves by itself,** such as a 3D printer, looks like somebody
  who keeps still and stirs. In a room that has been empty for two minutes it
  doesn't count, as nobody comes in without walking. Mark it as interference
  all the same: next to somebody, or right after the sensor has started, it can
  count as a person.
- **Somebody who lies down** still counts as one, if the tracker knows that only
  one came in.
- **Somebody asleep** goes on counting, and two in one bed go on counting as two,
  if the tracker knows that they came in. That holds also when somebody passes
  them, or sits with them for a while and leaves.
- **Somebody under a thick blanket** gives next to no points, and for half a
  minute at a time none. Once they have settled there for 30 s, a weak point
  from their place now and then is enough.

Where it is wrong:

- **Two people less than 60 cm apart** give the points of one. If they have
  been apart before, the tracker knows that they are two and goes on counting
  both. When it isn't known how many came in, it does so for ten minutes at
  most, or for one minute after the one it still sees has moved away.
- **So somebody can count too long** who leaves unseen from beside another
  person: until that one leaves as well. It happens most at a door and right
  below the sensor.
- **Somebody who climbs into bed** or tosses about can count as two for a minute.
- **Two who come in side by side,** or sat side by side before the sensor
  started, count as one until both have stirred a few times. On a sofa, half of
  our tries took less than two minutes, and a quarter more than four. It works
  for one such pair at a time.
- **Two who come in less than half a metre apart** into an empty room can count
  as one until they have been apart. To the tracker only one came in.
- **Somebody in a doorway** between two rooms with a sensor each can count in
  both.
- **Somebody who wasn't seen coming in** and keeps to a place less than 1.4 m from
  another person counts as a part of that one until they walk about.
- **One who lies down can count as two** when it isn't known how many came in:
  without doors, drawn or learned, or when the sensor started while somebody
  was there.
- **Numbers can change hands** when two people walk through the same place at
  the same time.
- **Somebody on a staircase** can count as two for some seconds. In a hallway
  that looks down a flight of stairs, it said two for 7 to 9 s both times
  somebody came up. Going down was right. We don't know the reason yet.
- **People who were in the room before the sensor started** count once they
  stir. That took less than 10 s in most of our tries, and at most a minute.
- **Not tried enough yet:** people who sleep (one night so far), pets, and more
  than four people.
  It follows at most ten.

## How well it works

Share of the time with the right number of people. Coming and going may be
noticed up to 2 s late.

**In recordings of real people,** from four rooms. Each recording has one
person; for scenes with several, two or three were laid over each other. The
radar's own tracker got the same points, in an emulator.

| | Nobody or one | Two or more |
|---|---|---|
| Radar's own tracker | 78–92 % | 80–100 % |
| The people tracker | 95–100 % | 87–100 % |

With one person or none, the radar's own tracker is wrong mostly because it goes
on counting people who have left, or counts one person twice. The settings of
the people tracker were found with most of these recordings. On the others it
did as well.

**Two real people** in a small bathroom, who kept changing places and stood
close together at times: for the 44 s that both were there, the radar's own
tracker had the right number 63 % of the time, the people tracker 100 %. This
recording was used to find the settings too.

**Two real people on a sofa,** 60 to 85 cm apart, for an hour and a half in
all: the radar's own tracker counted two a third of the time, the people
tracker 97 %. This one was used as well.

**Two people at home, with a sensor in each of ten rooms,** for an evening and a
night. The ten numbers should add up to two at every moment. They did so for
98 % of the time. With the radar's own tracker it was 23 %: in most of the
rest some room had somebody who wasn't there. This one was used to find the
settings as well. In the morning after it, which wasn't used, it was 92 % and
18 %.

All of these were recorded before the radar's own firmware could send its points
to the ESP32. A changed one sent them then, the same points in a shorter form.

**One person alone at home,** with the same ten sensors, for seven and a half
hours: the ten numbers added up to one for 97 % of the time, and with the
radar's own tracker for 61 %. This one was used too.

**With invented people,** in the tests that come with it
([tests/people_tracker](../tests/people_tracker/README.md)):

| People who walk and stand where they like | Right |
|---|---|
| Two | 99 % |
| Three | 98 % |
| Four | 96 % |

That is for a sensor on a wall. From a corner of the same rooms it is within 1 %
of that. Other situations are harder from there: somebody who comes in across the
sensor's view looks wider, and can be taken for two. The corner mounts haven't
been tried with a real sensor.

## How it works

Every person is a track with a place, a speed and a number. For each frame
(150 ms):

1. Each track moves on by its speed.
2. Every point is shared out between the tracks it could belong to, by
   distance and speed. Points that fit no track belong to nobody. A person
   has a tail of false points behind them, seen from the sensor, and weak
   copies at the same distance to the left and right. The tracker expects
   those, and they don't pull a track along.
3. Moving points that belong to nobody start a new track. It counts once it has
   had enough points and doesn't look like a reflection. Those are weaker and
   farther away than their source, and move only while it does. Two kinds are
   known by their place. Behind somebody close to the sensor there can be an
   echo, in the same direction and deeper than the floor. And somebody who walks
   can show once more for a moment, up to a metre to the side, at the same
   distance and just as fast.
4. In every tenth frame, the still points tell who is still there. Many of them
   in one spot are running water, not a person. But the chest of somebody asleep
   looks the same, so that holds only for more people than came in. They also
   find people who keep still and have no track. Those count once they stir. If
   others are in the room, or somebody has just been lost, more points than the
   place usually gives are enough. If the room has been empty for two minutes,
   only points that move count as stirring.
5. Two people who stand together give one heap of points. One track takes
   nearly all of them, and the other one vanishes or is thrown off on the few
   that are left. If the two have been seen apart before, that one is taken to
   be still there, hidden by the other. It is found again where the two met or
   where somebody new turns up.
6. Two who keep still side by side can have one track between them from the
   start. Then two places give points in the same tenth frames, again and again,
   and somebody stirs at both of them in the frames between. One person who
   leans over gives points at one place or the other, and false points hardly
   ever stir. So such places are two people, if they are at least 55 cm apart
   and at the same height, and if there can be two.
7. How many there can be is counted at the doors. Nobody appears in the middle
   of a room. A track that comes in adds one, or two if its moving points lie so
   wide across its way that it may be two people side by side. One that leaves
   through a door takes one away, and so does one that is lost within 30 s of
   coming in without having settled anywhere: that was nobody. When everybody
   who came in is accounted for, somebody who turns up beside one of them, less
   than 1.4 m away, is a part of that one, unless they walk more than a metre,
   or somebody has just come in or left. If more people than have come in are
   seen in places of their own for 15 s, somebody was missed at the door, and the
   number goes up.

The numbers it goes by are in `struct Numbers` in
`components/aqara_fp2_people_tracker/people_tracker.h`, each with what it
means. The tracker takes 15 KB of RAM. A frame takes it 0.2 to 0.6 ms when
nobody is there and mostly 1 to 4 ms with people; the longest so far took 31 ms.
It uses nothing of ESPHome, so you can try changes on a PC
([tests/people_tracker](../tests/people_tracker/README.md)).

At level `DEBUG`, the log (tag `aqara_fp2.people`) has a line for every change
of the number, with everybody's place, and once a minute how long the tracker
takes for a frame.
