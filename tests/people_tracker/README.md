# Tests of the people tracker

`components/aqara_fp2_people_tracker/people_tracker.cpp` finds and follows people
in the radar's points ([people-tracker.md](../../docs/people-tracker.md)), and
`people_counter.h` knows when nobody can say how many there are. They have no
ESPHome includes, so they run on a PC. The tests need g++ and Python.

| File | What it is |
|------|------------|
| `pretend_people.h` | Invented people in an invented room, and the points a radar would send of them |
| `test_people_tracker.cpp` | Situations, each in 12 or more such rooms, and what the tracker has to make of them. All of them for a sensor on a wall, in the left corner and in the right one |
| `test_people_rules.cpp` | Small exact scenes, each for one rule, for all three mounts |
| `test_people_counter.cpp` | The radar restarts, its points stop or some frames get lost: when the number is unknown, and when it is there again |
| `test_people_tracker.py` | Compiles and starts them, with the address and undefined-behaviour sanitizers too |
| `numbers.py`, `change_number.h` | Say which of the tracker's numbers the tests protect |

```bash
python3 -m unittest tests.people_tracker.test_people_tracker
```

## Small scenes for individual rules

`test_people_rules.cpp` asks questions such as “When two people stop giving
separate points, how long do both count?” and “Did the reader who leaned
out of view keep the same number?” Every run has exactly the same points.
These tests put much narrower limits on a change than the invented rooms
below. They check all three mounts.

```bash
g++ -std=c++20 -O2 -Icomponents/aqara_fp2_people_tracker \
  components/aqara_fp2_people_tracker/people_tracker.cpp \
  tests/people_tracker/test_people_rules.cpp -o /tmp/rules
/tmp/rules table
```

The table gives the scene, mount, elapsed seconds, count, numbers and
positions on the map in metres at every check. Without `table` only
failures print.

### Adding a scene

1. Write a small function with a comment explaining what someone in the room
   would expect. Give it a fresh `Stage s("...")`. Call it in the mount loop
   in `main`.
2. `s.play(n, {...})` plays **frames**, each 150 ms long. Every tenth frame
   is a look, even across calls. `sits` gives points only in looks. `still`
   and `stirs` give still or moving points on every frame. `walks(p, vy, vx)`
   starts at `p` and moves in metres per second. With no sources, `play`
   sends empty frames. A silent radar that sends no frames is a different
   case, tested in `test_people_counter.cpp`.
3. Put points in the sensor's view, in metres. `{0, 3}` is straight ahead.
   `s.at(p)` looks up the number near that place on the map, or returns zero.
   `s.door(p)` marks a map cell. For a known empty room, draw the door
   first and call `s.empty()`, which plays one empty frame.
4. Check the count, place or number with `CHECK(...)`. Give the tracker
   some leeway, especially when a change could move a decision by one frame
   or one look. Check both a near miss and a clear case when possible.

To see how many have come in as far as the tracker knows, let somebody lie down:
`lies_down(s)` gives two places that could just as well be two people side by
side, and the count says 2 only if so many can be there. `door_in_far_wall(s)`
and `comes_in(s, frames)` make the room for it.

For example, a reader who was already there at startup might turn a page
between two looks.

```cpp
Stage s("a reader turns a page");
s.play(10, {sits({0, 3}, 16)});
CHECK(s.count() == 0);
s.play(7, {still({0, 3}, 4)});
s.play(3, {sits({0, 3}, 16)});
CHECK(s.count() == 1 && s.at({0, 3}));
```

### Checking the limits

```bash
python3 tests/people_tracker/numbers.py --small
python3 tests/people_tracker/numbers.py --rules still_n still_c
nice python3 tests/people_tracker/numbers.py
```

The first command runs the exact scenes with each number 2% lower and
2% higher, one change at a time. It fails if a scene is too sensitive.
The second tries larger changes in just the exact scenes. The last runs
both sets of rooms on every number at ×0.7 and ×1.333. It takes a few
minutes. Names after the options restrict any run to those numbers.
Each entry gives how many different scenes noticed and names the first.
A dash means none did. A passing test with a different setting does not
prove that the setting is safe in a real room.

## Trying a change in the invented rooms

Compile it yourself and ask for the table:

```bash
C=components/aqara_fp2_people_tracker
g++ -std=c++20 -O2 -I$C $C/people_tracker.cpp \
  tests/people_tracker/test_people_tracker.cpp -o /tmp/people
/tmp/people table
```

```
The sensor hangs on a wall:
two stand 1 m apart                right  99.5 %, too many  0.5 %, too few  0.0 %, numbers given 2.0, off by 0.07 m, left over 0
two pass each other                right  99.1 %, too many  0.9 %, too few  0.0 %, numbers given 2.0, off by 0.03 m, left over 0
```

- **right:** share of the time with the right number of people. Coming and
  going may be noticed up to 2 s late.
- **numbers given:** how many different people the tracker thinks it has seen,
  per room.
- **off by:** the median distance between a track and the nearest person, in the
  worst room.
- **left over:** people it still sees at the end, when everybody has gone.

From a corner some situations are harder, because the same people are elsewhere
in the sensor's view. `CHECK_ON_WALL` in the code marks those: the limit there
holds on a wall only.

To see what happens in one of the rooms, give the situation and the number of
the room, from 0 on. It is played for all three mounts, and places are always
those in the room:

```bash
/tmp/people "two stand 1 m apart" 3
```

```
  12.9 s  there 2 seen 2  there: (-0.3, 2.5) (-1.9, 3.0)  tracks: 1 (-0.3, 2.4) 2 (-1.9, 3.0)
  15.0 s  there 2 seen 2  there: (-0.3, 2.5) (-0.0, 2.6)  tracks: 1 (-0.3, 2.5) 2 (0.0, 2.7) 3 not sure (-1.3, 3.6)
```

## The invented people

The points follow what ten sensors in one home sent:

- Somebody who walks gives about 25 points per frame, each with a speed of its
  own, a tail of false ones behind them and weak copies at the same distance.
- Somebody who keeps still gives almost none, but about 15 in every tenth
  frame. Every 8 s or so they move on the spot.
- Furniture gives up to 3 still points in one place in the tenth frames.
- Two people less than 50 cm apart give little more than the points of one.
- Some move so slowly on the spot that the radar takes it all for still points,
  give fewer points than others, or lean back and give next to none.
- Close to the sensor, somebody at rest can be shown twice: left and right, at
  the same distance.
- Somebody who lies gives points in two places 70 cm apart, and neither depends
  on the other. Somebody who tosses about moves in both.
- Somebody asleep gives about 18 points in every tenth frame. For half a minute
  at a time nearly all of them lie in one spot of a few centimetres, like those
  of running water. Under a thick blanket it is one weak point on average, and
  for half a minute at a time none.
- Tiles can show somebody once more: as somebody who comes out of a wall when
  they walk in, and then stands a metre behind them with very few points.
- In some situations a wall reflects people, a tap runs, or a heater blows: its
  fan gives a few points that move, and a lamp and a curtain sway in its air. In
  others a machine runs: points like somebody who keeps still and stirs, up to
  half a metre from the cell that is marked as interference, and a shelf behind
  it.

It is a simple model. It has no arms or legs and nobody hides anybody else, and
people don't walk around each other. A change that does better here can still do
worse in a real room: try it on a real sensor as well.

## What the tests can't hold

With a number 30 % smaller or a third larger, some test fails for all but six of
them. Those six:

- **`stir_n`, `rest_n`:** they count points in a frame and frames between looks,
  and mean "at least 3". 30 % less is still 3, and anything above 3 is 4. A test
  that noticed the 4 would already fail at 2 % more. Both have a real effect.
- **`seat_stir`:** the same, downwards.
- **`spd`:** has no effect below 0.7, because the speed never falls by more than
  30 % at once.
- **`again`:** lower makes no difference, because the first good frame already
  counts as one.
- **`fade_v`:** a third more changes next to nothing. At 1.8 times as much, people
  under a blanket are lost.

`fade` and `fades` are held, but a third more takes them above 1, and then old
evidence grows. Those failures say little about a smaller increase.

## Known oddities

Seen while these scenes were written. No test holds them, so that they can be
mended.

- **A number can change hands across the room.** Somebody who was first seen
  sitting still, with others there, explains one who vanishes within the next
  30 s, wherever that one was: it was probably the same person. Play
  `third_seat()` with 170 frames instead of 260: when the one at the desk
  vanishes, the third seat, 2.5 m away, takes over their number, and two are
  left.
- **A place can jump and come back.** In `stayed(0.25f, 1.4f, 2)` number 2 goes
  over to number 1, more than 2 m away, for 4 s. The count stays 2.
- **Who comes back after 3 s without a point** keeps their number if they sit
  still, and gets a new one if they move.
- **Away from a door** somebody who gives no more points counts for another 5 to
  6 s, and only 1.5 s if nothing else in the room gives any. Somebody who has
  settled counts much longer.
