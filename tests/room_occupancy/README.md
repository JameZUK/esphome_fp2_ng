# Tests of Room Occupancy

`components/aqara_fp2_room_occupancy/room_occupancy.h` decides whether somebody
is in the room ([room-occupancy.md](../../docs/room-occupancy.md)). It has no
ESPHome includes, so everything here runs on a PC. It needs g++ and Python.

| File | What it is |
|------|------------|
| `test_room_occupancy.cpp` | Situations, one by one. Each runs with eight start values of `millis()`, so that it wraps round in the middle |
| `simulate.cpp`, `pretend_radar.h`, `pretend_people.h` | The [simulator](#the-simulator) |
| `replay.py`, `replay.cpp` | Runs a [recording](#replay-a-recording) from a sensor through the logic |
| `test_room_occupancy.py` | Starts all of them |

```bash
python3 -m unittest tests.room_occupancy.test_room_occupancy
```

## Replay a recording

What would Room Occupied have said? Record the target frames with the
[debug port](../../docs/configuration.md#debug-port), then run them through the
logic with any hold times:

```bash
python3 scripts/fp2_debug.py fp2-office.local --secrets secrets.yaml > office.ndjson
python3 tests/room_occupancy/replay.py office.ndjson --map office-map.json --hold 10min
```

`--map` is the answer of the action `esphome.<device>_get_map_config`, saved as
JSON. The entrance and the types of the zones come from there. `--zone-hold
2=30min` sets the hold time of one zone, by its ID. The output has a line for
every decision, and totals for Global Presence and Room Occupancy:

```
  0:00:00.7  OCCUPIED
  0:00:15.2  STAYING
  0:01:02.4      +1.2, 2.8 m: faded while still, counted for 600 s more
  0:01:02.4  Global Presence off
```

Start a new recording when the sensor has restarted. Its clock starts again at
zero then, and the replay only notices that if the clock goes back. The
recording has no heartbeats either, so what the sensor does while the radar is
silent isn't replayed.

A recording shows when people come and go. Don't publish one from your home.

## The simulator

```bash
g++ -std=c++20 -O2 -pthread -I components/aqara_fp2_room_occupancy -o /tmp/simulate tests/room_occupancy/simulate.cpp
/tmp/simulate --days 10 --seeds 12 --rooms --rules     # a minute on 16 cores
```

People who never existed walk through five rooms in front of a pretend radar:
a living room, a bathroom, a hall, a kitchen with a table, and a study with a
bed. Every candidate gets the same frames. Since the people are known, so are
its mistakes:

- **dark:** minutes without light over somebody, per 100 hours with somebody
  there. The first 5 seconds of a visit don't count.
- **times:** how often the light went out over somebody, per 100 hours.
- **lit:** minutes of light in the empty room, per visit.

Results of the command above (10 days, 12 runs, all rooms), as
dark / times / lit. With fewer runs, the small numbers of dark minutes vary a
lot:

| | Nothing drawn | Entrance | Zones | Entrance and zones |
|---|---|---|---|---|
| Global Presence | 2872 / 3472 / 0.19 | 3039 / 2886 / 0.08 | 577 / 925 / 0.19 | 403 / 715 / 0.08 |
| Global Presence + 1 min | 1486 / 566 / 1.14 | 1783 / 558 / 1.03 | 171 / 168 / 1.14 | 153 / 101 / 1.03 |
| Global Presence + 3 min | 910 / 157 / 2.76 | 1219 / 150 / 2.67 | 37 / 22 / 2.76 | 65 / 18 / 2.68 |
| Global Presence + 10 min | 399 / 37 / 6.63 | 756 / 31 / 6.56 | 2 / 1 / 6.63 | 29 / 2 / 6.56 |
| One timer, 1 min, 5 min in zones | 1485 / 566 / 1.14 | 2955 / 165 / 1.03 | 71 / 77 / 1.14 | 318 / 46 / 1.04 |
| One timer, 2 min, 10 min in zones | 1110 / 255 / 1.99 | 2315 / 75 / 1.90 | 23 / 21 / 2.00 | 209 / 20 / 1.91 |
| **Room Occupancy** | **400 / 38 / 1.80** | **762 / 39 / 1.20** | **3 / 3 / 1.83** | **27 / 10 / 1.24** |
| `hold_time: 20min` | 186 / 14 / 2.87 | 582 / 17 / 1.52 | 2 / 2 / 2.73 | 24 / 10 / 1.40 |
| `hold_time: 30min` | 100 / 7 / 4.05 | 506 / 12 / 1.90 | 2 / 2 / 3.84 | 19 / 9 / 1.67 |
| `leave_time: 30s` | 402 / 43 / 1.41 | 765 / 44 / 0.78 | 5 / 7 / 1.44 | 32 / 17 / 0.83 |
| `leave_time: 2min` | 399 / 37 / 2.53 | 760 / 36 / 1.97 | 2 / 1 / 2.56 | 23 / 6 / 2.02 |
| Global Presence + 10 min, `--beside 0.5` | 342 / 34 / 6.61 | 783 / 25 / 6.59 | 30 / 3 / 7.76 | 416 / 10 / 7.34 |
| **Room Occupancy, `--beside 0.5`** | 345 / 38 / 2.27 | 796 / 33 / 1.56 | 21 / 4 / 2.95 | 329 / 12 / 2.23 |

"+ 1 min" is an automation that waits for so long after Global Presence goes
off. "One timer" is the simplest logic that uses the targets: a single timer
from when the last track ends, longer if it ended in a zone.

`--rules` leaves out one rule at a time. `--rooms` shows each room. `--fans`,
`--view-out`, `--walls` and `--thin` make the rooms harder, `--beyond` draws
the entrance further out; `--help` explains them.

`--beside 0.5` is the last two rows: half of the times somebody walks off,
there is a second track on their way, such as a door that opens. The radar may
then put them back to where they stood and report them there for minutes. How
often that happens in a real room isn't known.

### Visitors

`--visitors 20` is a small room in which somebody sits still, and 20 visitors a
day come up to them and leave again. How often does the light go out over the
one who stays, within 90 seconds after the visitor has left? In % of the
visitors, from `--days 15 --seeds 6 --visitors 20 --rules`:

| | Nothing drawn | Entrance | Zones | Entrance and zones |
|---|---|---|---|---|
| Global Presence + 1 min | 21.6 | 26.1 | 12.4 | 19.3 |
| **Room Occupancy** | **2.1** | **3.0** | **2.6** | **5.1** |
| Everybody is found again within 1.5 m | 3.2 | 3.0 | 3.1 | 5.1 |
| Nobody is found again | 0.9 | 2.4 | 1.5 | 4.9 |

Somebody who sat still is only found again within 70 cm, because a visitor who
stops beside them would take their place otherwise. It is 1.5 m for somebody who
was walking. The price: somebody who gets up counts as two people more often,
which is up to 5 seconds of light more per visit. In two thirds of the cases in
the last row the radar has taken the two people for one, and no rule can help.

### Radar restarts

`--restarts 2000 --walking` restarts the radar while somebody walks, in about
every third visit. How often is the light still on 11 minutes after such a
visit? In % of these visits, from
`--days 6 --seeds 8 --restarts 2000 --walking --rules`:

| | Nothing drawn | Entrance | Zones | Entrance and zones |
|---|---|---|---|---|
| **Room Occupancy** | **16** | **17** | **20** | **21** |
| No rule for restarts | 53 | 63 | 55 | 68 |

Without the rule, somebody who walks on during the restart counts as two people,
and the one who isn't there counts for three hold times. What is left are people
who leave while the radar sees nothing, or who had only just got up.

The price, in the same runs: whoever comes in right after a restart can take the
place of somebody who sits still. With an entrance drawn it is dark for 843
minutes in 100 hours instead of 806, with an entrance and zones for 169 instead
of 127. With as few restarts as in the first table it makes no difference.

### What was assumed

- **The radar** follows [firmware.md](../../docs/firmware.md) in its rules:
  when a track starts, when it is confirmed, which points it takes, how long
  each zone sensitivity keeps it, when frames are sent and what they repeat.
  When it puts somebody back to an old place follows the radar's own code, run
  in an emulator. The filter and the clustering are simplified.
- **The people are invented:** how often they come, how long they stay, how
  often they move on a chair, and how many points the radar gets from that. The
  numbers were chosen so that somebody who settles outside a zone fades within
  7 to 12 seconds. Somebody asleep moves about every 7 minutes.
- **Faults:** 0.2% of the target frames are lost. For every 20 days there are
  10 gaps of 1 to 12 seconds, 2 radar restarts and one restart of the sensor.
- **No pets,** and nobody who crawls or stays on the floor.

So compare the rows with each other. Don't take the numbers for your room.

### Where Room Occupancy does worse than a wait of 10 minutes

- People stop at a door for a few seconds, don't move and stay in the room. It
  takes them for gone after a minute. In the hall that makes 18 to 109 minutes
  in the dark against 0 to 1. `leave_time: 2min` cuts it to 5 to 71.
- The radar takes two people for one, at a table for example, and one of them
  leaves. The other is in the dark a minute later, until they move.
- With zones drawn, the light goes out 3 to 10 times in 100 hours against once
  or twice, though for a shorter time.
- With nothing drawn, for the first visits, until the ways out are learned: it
  is as slow as waiting for 10 minutes.

And where nothing here helps: with an entrance and no zones, the radar finds a
sleeper again so late that every candidate leaves them in the dark for hours.
A `bed` zone cures it.
