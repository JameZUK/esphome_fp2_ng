// Small rooms for one rule at a time. Run with "table" to see what was counted
// at each check. numbers.py uses "change INDEX FACTOR" to try one setting.
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>

#include "change_number.h"
#include "people_tracker.h"

namespace people = esphome::aqara_fp2_people_tracker;
static int failures = 0;
static bool table = false;
static Change change;
static people::Mount mount;

struct Place {
  float x, y, z = 0;  // metres to the side, ahead and above the sensor
};

struct Cloud {
  Place at;
  int points;
  float strength;
  bool looks_only = false, moving = false;
  float vx = 0, vy = 0;
  float spread = 1;
};

// Somebody sitting still, stirring on the spot or walking. A walker starts
// at p on the first frame and takes a step on each frame after that.
static Cloud sits(Place p, int n = 14, float strength = 300) { return {p, n, strength, true}; }
static Cloud still(Place p, int n = 3, float strength = 100) { return {p, n, strength}; }
static Cloud stirs(Place p, int n = 12, float strength = 650) { return {p, n, strength, false, true}; }
static Cloud walks(Place p, float vy, float vx = 0) { return {p, 12, 600, false, true, vx, vy}; }

struct Stage {
  const char *name;
  people::Tracker radar{};
  explicit Stage(const char *title) : name(title) {
    radar.s.mount = mount;
    change.apply(radar.s.k);
    radar.reset();
  }

  // Mark one cell on the room map. A corner sees the same points at a turn.
  void mark(people::Grid &grid, Place p) {
    const auto m = radar.s.on_map(p.x, p.y);
    const int c = int(floorf((4 - m.x) * 2)), r = int(floorf(m.y * 2));
    if (c < 0 || c >= 16 || r < 0 || r >= 20)
      std::abort();
    grid.b[r * 2 + (c >> 3)] |= 0x80 >> (c & 7);
  }
  void door(Place p) {
    radar.s.has_exits = true;
    mark(radar.s.exits, p);
  }
  void empty() {
    radar.was_empty(1200);
    play(1);
  }

  // Fixed pairs on opposite sides of the body, at different heights. The
  // moving points have speeds of their own even when the body stays put.
  void play(int frames, std::initializer_list<Cloud> sources = {}) {
    static constexpr Place offsets[] = {
        {0.04f, 0.03f, 0.08f}, {0.13f, -0.06f, -0.10f}, {-0.08f, 0.11f, 0.22f}, {0.03f, 0.08f, -0.30f},
        {0.16f, 0.09f, 0.32f}, {-0.10f, 0.04f, -0.45f}, {0.07f, -0.15f, 0.45f}, {0.21f, -0.04f, -0.25f}};
    for (int f = 0; f < frames; f++) {
      const bool look = (radar.frame + 1) % 10 == 0;
      people::Point points[people::MAX_POINTS];
      int n = 0, moving = 0;
      for (bool moves : {true, false}) {
        for (const Cloud &a : sources) {
          if (moves != a.moving || (a.looks_only && !look))
            continue;
          const float x = a.at.x + f * people::FRAME * a.vx, y = a.at.y + f * people::FRAME * a.vy;
          const float speed = (x * a.vx + y * a.vy) / hypotf(x, y);
          for (int i = 0; i < a.points; i++) {
            const auto &d = offsets[i / 2 % 8];
            const float sign = i % 2 ? -1 : 1, scale = sign * a.spread;
            const float u = x + scale * d.x, v = y + scale * d.y, z = a.at.z + scale * d.z;
            const float flat = hypotf(u, v);
            float velocity = speed + sign * (i % 4 < 2 ? 0.15f : 0.35f);
            if (fabsf(velocity) < 0.10f)
              velocity = 0.10f * sign;
            if (n == people::MAX_POINTS)
              std::abort();
            points[n++] = {hypotf(flat, z), atan2f(u, v), atan2f(z, flat), moves ? velocity : 0, a.strength};
          }
        }
        if (moves)
          moving = n;
      }
      radar.step(points, moving, n - moving, look);
    }
  }

  int count() const {
    int n = 0;
    for (const auto &a : radar.t)
      n += radar.counts(a);
    return n;
  }

  // A number on the map near p, or zero if nobody is there.
  int at(Place p, float within = 0.30f) const {
    const auto there = radar.s.on_map(p.x, p.y);
    for (const auto &a : radar.t) {
      if (!radar.counts(a))
        continue;
      const auto m = radar.place(a);
      if (hypotf(m.x - there.x, m.y - there.y) < within)
        return a.id;
    }
    return 0;
  }

  bool together() const {
    if (count() != 2)
      return false;
    people::OnMap first{};
    bool seen = false;
    for (const auto &a : radar.t) {
      if (!radar.counts(a))
        continue;
      const auto m = radar.place(a);
      if (seen)
        return hypotf(first.x - m.x, first.y - m.y) < 0.03f;
      first = m;
      seen = true;
    }
    return false;
  }

  void check(bool ok, const char *what, int line) const {
    if (!ok)
      failures++;
    if (ok && !table)
      return;
    if (!ok)
      printf("%s:%d: failed: ", __FILE__, line);
    printf("%-42s [%s, %6.2f s] %d seen", name, mount == people::WALL ? "wall" : mount == people::LEFT_CORNER ? "left" : "right",
           radar.frame * people::FRAME, count());
    for (const auto &a : radar.t) {
      if (radar.counts(a))
        printf("  #%d (%.2f, %.2f)", a.id, radar.place(a).x, radar.place(a).y);
    }
    printf("  %s\n", what);
  }
};
#define CHECK(condition) s.check((condition), #condition, __LINE__)

static void coming_and_going() {
  // A short gust moves the curtains. A person keeps moving for longer.
  Stage s("a brief flutter, then someone walks in");
  s.play(3, {stirs({0, 2})});
  CHECK(s.count() == 0);
  s.play(20);
  s.play(5, {walks({0, 2}, 1)});
  CHECK(s.count() == 1 && s.at({0, 2.6f}));
  s.play(8);
  CHECK(s.count() == 1);
  s.play(3);
  CHECK(s.count() == 0);
}

// A chair still gives points on the other side of the room. Those do not
// say whether the person has left. How far away were they walking?
static void last_step(float y, float speed, bool gone, const char *name) {
  Stage s(name);
  s.play(10, {walks({0, y - 9 * people::FRAME * speed}, speed)});
  CHECK(s.count() == 1);
  s.play(12, {sits({-1.5f, 2.8f}, 2)});
  CHECK(s.count() == (gone ? 0 : 1));
}

static void reach() {
  last_step(2.55f, 1, true, "walks out of reach");
  last_step(1.9f, 1, false, "stops well within reach");
  last_step(3.6f, 0.27f, false, "shuffles at the far end");
  last_step(3.6f, 0.36f, true, "walks at the far end");
  last_step(0.77f, -1, true, "walks under the radar");
  last_step(1.21f, -1, false, "stops short of the radar");
}

// At a door a pause is different from walking away. A chair elsewhere
// still shows up when the radar looks for people.
static void doorway(int pause, bool gone) {
  Stage s(gone ? "slows down at the door" : "stops at the door");
  s.door({0, 2});
  s.play(9, {walks({0, 1.04f}, 0.8f)});
  s.play(pause, {still({0, 2}, 8)});
  s.play(12, {sits({1.5f, 2.8f}, 2)});
  CHECK(s.count() == (gone ? 0 : 1));
}

// A visitor comes through a door missing from the map. Once enough people
// have used it, leaving by it should be as quick as by a drawn door.
static void learned_door(int visits, bool known) {
  Stage s(known ? "the new door is known" : "too few visits to change the map");
  s.door({1.6f, 3});
  people::Grid entrance;
  s.mark(entrance, {0, 2});
  for (int i = 0; i < 320; i++)
    if (entrance.cell(i % 16, i / 16))
      s.radar.visits[i] = visits;
  s.radar.find_doors();
  s.play(9, {walks({0, 1.28f}, 0.6f)});
  s.play(12, {sits({-1.5f, 2.8f}, 2)});
  CHECK(s.count() == (known ? 0 : 1));
}

// Twelve people came in, each somewhere else. That teaches the radar no door,
// so the one drawn in the map still counts.
static void scattered_visits() {
  Stage s("nobody came in where somebody else did");
  s.door({0, 2});
  for (int row : {2, 5, 8})
    for (int col : {2, 5, 8, 11})
      s.radar.visits[row * 16 + col] = 1;
  s.radar.find_doors();
  s.play(9, {walks({0, 1.28f}, 0.6f)});
  s.play(12, {sits({-1.5f, 2.8f}, 2)});
  CHECK(s.count() == 0);
}

// Two people move in different parts of the room. One did not pass
// the door. Give a reflection time to fade before counting the second.
static void no_door() {
  Stage s("someone appears away from the door");
  s.door({-1, 2});
  s.play(30, {stirs({-1, 2})});
  s.play(14, {sits({-1, 2}), stirs({1, 2.5f})});
  CHECK(s.count() == 1);
  s.play(4, {sits({-1, 2}), stirs({1, 2.5f})});
  CHECK(s.count() == 2);
}

// A reader was there when the radar started. They need to stir first.
// A few points from a swaying curtain should not be enough on their own.
static void reader() {
  Stage s("a reader turns a page");
  s.play(20, {sits({0, 3}, 10)});
  CHECK(s.count() == 0);
  s.play(4, {still({0, 3}, 4)});
  s.play(6, {sits({0, 3}, 10)});
  CHECK(s.count() == 0);
  s.play(3, {still({0, 3}, 4)});
  s.play(7, {sits({0, 3}, 10)});
  CHECK(s.count() == 1);
}

// The machine gives the same points as a reader turning a page slowly.
// After a long empty spell there has to be somebody walking in first.
static void machine(int empty_frames, bool counts) {
  Stage s(counts ? "slow movement after a short absence" : "the machine starts in an empty room");
  s.radar.was_empty(empty_frames);
  s.play(10, {sits({0, 3}, 16)});
  s.play(7, {still({0, 3}, 4)});
  s.play(3, {sits({0, 3}, 16)});
  CHECK(s.count() == (counts ? 1 : 0));
}

// The wall flashes once when someone walks past. Only a second look
// can tell us there really is somebody there.
static void flash() {
  Stage s("one wall flash, then a second look");
  s.play(10, {sits({0, 3}, 30)});
  CHECK(s.count() == 0);
  s.play(7, {still({0, 3}, 4)});
  s.play(3, {sits({0, 3}, 8)});
  CHECK(s.count() == 1);
}

// Someone leans out of sight. If the same person reappears nearby,
// they should keep their number even if they have hardly moved.
static void lost(float away, int wait, bool same) {
  Stage s(same ? "leans back into view" : "a different place or a later visit");
  s.play(10, {stirs({0, 2.5f})});
  const int id = s.at({0, 2.5f});
  CHECK(id != 0);
  s.play(10 + wait);
  CHECK(s.count() == 0);
  s.play(10, {sits({away, 2.5f}, 8)});
  CHECK(s.count() == 0);
  s.play(10, {sits({away, 2.5f}, 6)});
  CHECK(s.count() == (same ? 1 : 0));
  if (same)
    CHECK(s.at({away, 2.5f}) == id);
}

// Two people sit down together. The radar can see both seats at once
// and each person stirs between looks. Legs and echoes can look similar.
static void sofa(float across, float depth, float height, float strength, bool two, const char *why) {
  Stage s(why);
  const Place a{-across / 2, 3.2f - depth / 2}, b{across / 2, 3.2f + depth / 2, height};
  s.play(8, {stirs({0, 3.2f})});
  s.play(42, {sits(a, 8, strength), sits(b, 8, strength), still(a, 2), still(b, 2)});
  CHECK(s.count() == 1);
  s.play(20, {sits(a, 8, strength), sits(b, 8, strength), still(a, 2), still(b, 2)});
  CHECK(s.count() == (two ? 2 : 1));
}

static void chairs() {
  sofa(0.65f, 0, 0.20f, 165, true, "two sit on the same sofa");
  sofa(0.66f, 0, 0.29f, 300, false, "one puts their feet up");
  sofa(0.65f, 0, 0, 115, false, "a weak copy on the next cushion");
  sofa(0.50f, 0, 0, 300, false, "one leans across the cushion");
  sofa(0.50f, 0.45f, 0, 300, true, "one sits a little farther back");
  sofa(0.36f, 0.55f, 0, 300, false, "a reflection behind the chair");
}

// A book hides most of the reader. Turning a page is enough movement,
// but it still takes more than two faint looks to find them.
static void book() {
  Stage s("a reader behind a book");
  s.play(10, {sits({0, 3}, 10)});
  s.play(7, {still({0, 3}, 4)});
  s.play(3, {sits({0, 3}, 10)});
  CHECK(s.count() == 0);
  s.play(10, {sits({0, 3}, 10)});
  CHECK(s.count() == 1);
}

// A person at the far end can throw a bright reflection on a wall.
// Wait for repeated looks before counting a second person there.
static void other_end() {
  Stage s("another person across the room");
  s.play(10, {stirs({-1.2f, 2.8f})});
  s.play(20, {sits({-1.2f, 2.8f}), sits({1.2f, 2.8f}, 24)});
  CHECK(s.count() == 1);
  s.play(10, {sits({-1.2f, 2.8f}), sits({1.2f, 2.8f}, 24)});
  CHECK(s.count() == 2);
}

// A curtain has swayed since the radar started. It takes longer to
// notice someone sitting in front of it than in an empty corner.
static void curtain() {
  Stage s("a seat in front of a swaying curtain");
  s.play(600, {sits({1.2f, 2.8f}, 6, 100)});
  s.play(10, {stirs({-1.2f, 2.8f})});
  s.play(50, {sits({-1.2f, 2.8f}), sits({1.2f, 2.8f}, 13)});
  CHECK(s.count() == 1);
  s.play(10, {sits({-1.2f, 2.8f}), sits({1.2f, 2.8f}, 13)});
  CHECK(s.count() == 2);
}

// Small movements close to somebody may be their own. Farther away,
// a faint but regular stirring belongs to somebody else.
static void stirring(float gap, int people) {
  Stage s(people == 2 ? "a second reader stirs" : "something moves by a reader");
  const Place a{-gap / 2, 2.8f}, b{gap / 2, 2.8f};
  s.play(10, {stirs(a)});
  for (int i = 0; i < 12; i++) {
    s.play(4, {still(b, 4)});
    s.play(6, {sits(a), sits(b, 7)});
  }
  CHECK(s.count() == people);
}

// A tap is left running. A tight bunch of points can also be a chest
// moving under a blanket. Count it unless many points almost coincide.
static void tap(int points, float spread, int people) {
  Stage s(people ? "a chest rises and falls" : "water runs after someone leaves");
  s.play(10, {stirs({0, 2.5f})});
  Cloud spot = sits({0, 2.5f}, points);
  spot.spread = spread;
  s.play(60, {spot});
  CHECK(s.count() == people);
}

// At first both places move. The weaker one stops. Only drop it if
// it looks like a faint copy of the other person in the tiles.
static void tiles(Place p, int points, bool moving, int people, const char *why) {
  Stage s(why);
  const Place a{0, 2.5f};
  if (moving) {
    s.door(a);
    s.empty();
  }
  s.play(30, {stirs(a, 18), stirs(p, 14)});
  CHECK(s.count() == 2);
  s.play(moving ? 90 : 70, {moving ? stirs(a, 32) : sits(a, 24), sits(p, points)});
  CHECK(s.count() == people && s.at(a));
}

static void reflections() {
  tiles({0.40f, 3.55f}, 4, false, 1, "a dim copy behind the chair");
  tiles({0.40f, 3.55f}, 7, false, 2, "a second reader behind the first");
  tiles({0.59f, 3.50f}, 4, false, 2, "to the side of the chair");
  tiles({0.40f, 3.90f}, 4, false, 2, "well behind the chair");
  tiles({1.15f, 2.04f}, 4, false, 1, "a copy at about the same range");
  tiles({1.15f, 1.91f}, 4, false, 2, "a reader a little nearer the radar");
  tiles({0.64f, 3.35f}, 3, true, 1, "a weak copy while washing hands");
  tiles({0.64f, 3.35f}, 4, true, 2, "a quiet person by the sink");
  tiles({0.91f, 3.25f}, 3, true, 2, "a quiet person away from the sink");
}

static void rest(Stage &s, int frames) {
  const Place bed{0, 2.5f};
  s.door(bed);
  s.empty();
  s.play(9, {stirs(bed)});
  s.play(frames, {still(bed), sits(bed)});
}

// One person comes in and lies down. A short visit should end with the
// last points. Someone settled for the night can go quiet for longer.
static void bedtime() {
  Stage s("a short visit");
  rest(s, 160);
  s.play(15);
  CHECK(s.count() == 0);
}

// Once the sleeper goes quiet, allow for several missed looks, even if
// the room is completely silent. Eventually the room must clear.
static void silence() {
  Stage s("silence after settling down");
  rest(s, 230);
  s.play(80);
  CHECK(s.count() == 1);
  s.play(30);
  CHECK(s.count() == 0);
}

// Just one faint point every nine seconds. It buys time under the
// covers, but cannot keep an empty bed occupied all night.
static void blanket() {
  Stage s("very faint points under a blanket");
  rest(s, 230);
  const int id = s.at({0, 2.5f});
  CHECK(id != 0);
  bool stayed = true;
  for (int i = 1; i <= 28; i++) {
    s.play(50);
    s.play(10, {sits({0, 2.5f}, 1, 75)});
    if (i <= 23)
      stayed &= s.count() == 1 && s.at({0, 2.5f}) == id;
    if (i == 23)
      CHECK(stayed);
  }
  CHECK(s.count() == 0);
}

// Two people approach each other across the room, equally fast.
static void approach(Stage &s, float start, float end, int frames) {
  const float step = (start - end) / (2 * frames), speed = step / people::FRAME;
  s.play(frames, {walks({-start / 2 + step, 2.5f}, 0, speed), walks({start / 2 - step, 2.5f}, 0, -speed)});
}

static void meet(Stage &s, float end, int frames = 15) {
  s.play(frames, {stirs({-0.8f, 2.5f}), stirs({0.8f, 2.5f})});
  CHECK(s.count() == 2);
  approach(s, 1.6f, end, 7);
}

static void embrace(Stage &s, int frames = 15) {
  meet(s, 0.2f, frames);
  s.play(22, {stirs({-0.1f, 2.5f}, 6), stirs({0.1f, 2.5f}, 6)});
  CHECK(s.together());
}

// A hug can put two people at the same spot on the map. It should take
// a moment for their places to run together, and both must still count.
static void hug() {
  Stage s("two people embrace");
  meet(s, 0.2f);
  const auto a = stirs({-0.1f, 2.5f}, 6), b = stirs({0.1f, 2.5f}, 6);
  s.play(13, {a, b});
  CHECK(s.count() == 2 && !s.together());
  s.play(3, {a, b});
  CHECK(s.together());
}

// They stop short of each other. Keep two places on the map.
static void stop_short() {
  Stage s("two stop side by side");
  meet(s, 0.3f);
  s.play(20, {stirs({-0.15f, 2.5f}, 6), stirs({0.15f, 2.5f}, 6)});
  CHECK(s.count() == 2 && !s.together());
}

// Nobody knows how many came in. One disappears beside the other. Allow
// about ten minutes if they stay there, about a minute if they move on.
static void hidden(bool away) {
  Stage s(away ? "one walks on after a hug" : "one stays where they met");
  embrace(s);
  if (away)
    s.play(15, {walks({0, 2.5f}, 1)});
  const auto one = sits({0, away ? 4.6f : 2.5f});
  s.play(away ? 330 : 3300, {one});
  CHECK(s.count() == 2);
  s.play(away ? 110 : 1100, {one});
  CHECK(s.count() == 1);
}

// Both entered. After resting together one walks off. Allow six seconds
// for points from the old seat before giving up the one left behind.
static void left_behind() {
  Stage s("one leaves a shared seat");
  s.door({-0.8f, 2.5f});
  s.door({0.8f, 2.5f});
  s.empty();
  embrace(s);
  s.play(240, {still({0, 2.5f}), sits({0, 2.5f})});
  s.play(15, {walks({0, 2.5f}, 1)});
  s.play(34, {sits({0, 4.6f})});
  CHECK(s.count() == 2 && s.at({0, 2.5f}));
  s.play(16, {sits({0, 4.6f})});
  CHECK(s.count() == 1 && s.at({0, 4.6f}));
}

// When one walks away, a few points where they met put the other
// back there on the map. No need to wait for the next look.
static void back_in_view() {
  Stage s("someone stayed where they met");
  embrace(s);
  s.play(15, {walks({0, 2.5f}, 1)});
  s.play(1, {still({-0.40f, 2.5f}, 4)});
  CHECK(s.count() == 2 && s.at({0, 2.5f}) && s.at({0, 4.6f}));
}

// They may both have left. Give the other one just a moment. A later
// look can still find them near the meeting place, with their old number.
static void last_to_go(float distance, bool back) {
  Stage s(back ? "one turns up beside the seat" : "points well away from the seat");
  embrace(s);
  s.play(15, {walks({0, 2.5f}, 1)});
  s.play(14);
  const int id = s.at({0, 2.5f});
  CHECK(s.count() == 1 && id != 0);
  s.play(2);
  CHECK(s.count() == 0);
  s.play(14, {sits({distance, 2.5f}, 12)});
  CHECK(s.count() == (back ? 1 : 0));
  if (back)
    CHECK(s.at({distance, 2.5f}) == id);
}

// A second place appears only briefly. When it stays close to the first,
// correct the double count. Two distinct places should stay separate.
static void double_image(float apart, bool two) {
  Stage s(two ? "two keep moving separately" : "a double image comes together");
  s.play(5, {stirs({-0.8f, 2.5f}), stirs({0.8f, 2.5f})});
  approach(s, 1.6f, 0.5f, 5);
  const auto a = stirs({-apart / 2, 2.5f}, 8), b = stirs({apart / 2, 2.5f}, 8);
  s.play(30, {a, b});
  CHECK(s.count() == 2);
  s.play(18, {a, b});
  CHECK(s.count() == (two ? 2 : 1));
}

// Two people seen apart should still count as two when they sit down.
// A few stray points on their own should not be enough to tell them apart.
static void distinct(float start, int points, int people) {
  Stage s(people == 2 ? "both were seen apart" : "only a few stray points");
  s.play(5, {stirs({-start / 2, 2.5f}), stirs({start / 2, 2.5f})});
  s.play(15, {stirs({-start / 2, 2.5f}, points), stirs({start / 2, 2.5f}, points)});
  approach(s, start, 0.5f, 5);
  s.play(55, {stirs({-0.25f, 2.5f}, 6), stirs({0.25f, 2.5f}, 6)});
  CHECK(s.count() == people);
}

// One sits by the door. Someone coming through it well away from them
// is a different person, even if they sit down beside them at once.
static void by_the_door(float apart, int people) {
  Stage s(people == 2 ? "a visitor comes through the door" : "a brief reflection in the door");
  const Place a{-apart / 2, 2.5f}, b{apart / 2, 2.5f};
  s.door(b);
  s.play(30, {stirs(a)});
  s.play(6, {sits(a), stirs(b)});
  approach(s, apart, 0.5f, 5);
  s.play(56, {stirs({-0.25f, 2.5f}, 6), stirs({0.25f, 2.5f}, 6)});
  CHECK(s.count() == people);
}

// A visitor approaches a reader. A good recent look at the reader
// is enough to tell them apart even between looks.
static void recent(int points, int frames, int people) {
  Stage s(people == 2 ? "a visitor joins a reader" : "too little to tell them apart");
  const Place a{-0.8f, 2.5f};
  s.play(30, {stirs(a, points)});
  s.play(42, {sits(a, points)});
  s.play(frames, {sits(a, points), stirs({0.8f, 2.5f})});
  s.play(7, {sits(a, points), walks({0.65f, 2.5f}, 0, -1)});
  s.play(52, {stirs(a, 6), stirs({-0.25f, 2.5f}, 6)});
  CHECK(s.count() == people);
}

// A line down the map through the middle of a column. Choose a column
// in front of the sensor in each mounting position.
static Place on_line(float y) {
  if (mount == people::WALL)
    return {0.25f, y};
  const float side = mount == people::LEFT_CORNER ? 1 : -1;
  return {side * (y - 2.25f) * 0.70710678f, (y + 2.25f) * 0.70710678f};
}

static void far_wall(Stage &s) {
  s.radar.s.has_room = true;
  for (int row = 0; row < 6; row++)
    for (int byte = 0; byte < 2; byte++)
      s.radar.s.room.b[row * 2 + byte] = 255;
}

// There is some leeway on the room boundary. It takes a little more
// to stop counting someone who was already inside than to keep them out.
static void boundary(bool inside, float outside, int people) {
  Stage s(inside ? "leans out through the doorway" : "stands in the passage");
  far_wall(s);
  if (inside) {
    s.play(20, {stirs(on_line(2.82f))});
    CHECK(s.count() == 1);
  }
  s.play(22, {stirs(on_line(3 + outside))});
  CHECK(s.count() == people);
}

// A person can first be seen outside the room. Only a start close to
// the door should make the radar trust faint signs of sleep later on.
static void outside(float from, int people) {
  Stage s(people ? "first seen through the door" : "first seen beyond a wall");
  far_wall(s);
  s.door(on_line(2.25f));
  s.empty();
  for (float y = from; y > 2.5f; y -= 0.12f)
    s.play(1, {stirs(on_line(y))});
  s.play(12, {stirs(on_line(2.5f))});
  CHECK(s.count() == 1);
  auto chest = sits(on_line(2.5f), 16);
  chest.spread = 0.12f;
  s.play(50, {chest});
  CHECK(s.count() == people);
}

// A printer shakes the shelf next to its mark. Ignore the shelf but
// still find the reader just beyond it when they stir.
static void shelf(float distance, int people) {
  Stage s(people ? "a reader beyond the shelf" : "a shelf beside the printer");
  s.mark(s.radar.s.noise, on_line(2.25f));
  const auto p = on_line(2.25f + distance);
  auto spot = sits(p, 16);
  spot.spread = 0.55f;
  s.play(10, {spot});
  s.play(7, {still(p, 4)});
  s.play(13, {spot});
  CHECK(s.count() == people);
}

static void map() {
  boundary(false, 0.12f, 1);
  boundary(false, 0.17f, 0);
  boundary(true, 0.21f, 1);
  boundary(true, 0.29f, 0);
  outside(3.75f, 1);
  outside(4.25f, 0);
  shelf(0.67f, 0);
  shelf(0.85f, 1);
}

// One came through the door. If a second place keeps giving more than
// stray points for long enough, trust it too, even once it looks like a tap.
static void missed_entry(int points, int frames, int people) {
  Stage s(people == 2 ? "someone was missed at the door" : "stray points do not prove an entry");
  const Place a{-1, 2.5f}, b{1, 2.5f};
  s.door(a);
  s.empty();
  s.play(29, {stirs(a)});
  s.play(20, {sits(a), stirs(b)});
  for (int i = 0; i < frames; i += 10)
    s.play(10, {sits(a), sits(b, points + (i / 10) % 2)});
  CHECK(s.count() == 2);
  auto chest = sits(b, 16);
  chest.spread = 0.12f;
  s.play(60, {sits(a), chest});
  CHECK(s.count() == people);
}

// Someone moves along the sofa. A few points linger at their old
// place. Only follow the new place if it is much clearer.
static void changes_seats(int left, bool moved) {
  Stage s(moved ? "changes seats" : "a reflection on the next seat");
  const Place a{0, 2.5f}, b{1.3f, 2.5f};
  s.play(30, {stirs(a)});
  const int id = s.at(a);
  CHECK(id != 0);
  s.play(80, {sits(a, left)});
  s.play(10, {sits(a, left), sits(b, 16)});
  CHECK(s.count() == 1 && s.at(moved ? b : a) == id);
}

// Someone stops just inside the door. A short pause should not make
// the radar assume they carried on out of the room.
static void pauses() {
  Stage s("comes to rest inside the door");
  s.door({0, 2.5f});
  s.play(8, {walks({0, 2.03f}, 0.45f)});
  s.play(6, {still({0, 2.5f}, 8)});
  s.play(11, {sits({1.5f, 3}, 2)});
  CHECK(s.count() == 1);
}

// After a walker vanishes, a few points from a chair should not
// keep them there. A clearer glimpse nearby should buy time.
static void last_glimpse(float x, int points, int people) {
  Stage s(people ? "a last glimpse of the walker" : "just a chair left behind");
  const auto chair = sits({-1.8f, 2.8f}, 2);
  s.play(10, {walks({0, 1.825f}, 0.5f)});
  s.play(20, {chair});
  s.play(10, {sits({x, 2.5f}, points)});
  s.play(20, {chair});
  CHECK(s.count() == people);
}

// A visitor is partly hidden in the doorway. A dim reflection is also
// possible at first. A steady walk into the room should settle it.
static void visitor(int points, float strength, int wait, int by) {
  Stage s("a visitor partly hidden by the door");
  const Place a{-1, 1.8f}, b{1, 1.8f};
  s.door(b);
  s.play(60, {stirs(a)});
  auto person = walks(b, 1);
  person.points = points;
  person.strength = strength;
  s.play(wait, {sits(a), person});
  CHECK(s.count() == 1);
  person.at.y += wait * people::FRAME;
  s.play(by - wait, {sits(a), person});
  CHECK(s.count() == 2);
}

// A few bursts separated by gaps. Someone passing behind a screen
// can disappear briefly. Widely spaced flashes should not add up.
static void glimpses(int gap, int people) {
  Stage s(people ? "glimpses behind a screen" : "widely spaced flashes");
  const Place p{0, 2.5f};
  s.play(3, {stirs(p)});
  s.play(gap);
  s.play(1, {stirs(p, 3)});
  s.play(gap);
  s.play(1, {stirs(p)});
  CHECK(s.count() == people);
}

// A reflection in the tiles moves only twice. Still points between
// the flashes should not turn it into a second person.
static void two_flashes() {
  Stage s("two flashes with still points between");
  const Place p{1, 2.5f};
  s.play(30, {stirs({-1, 2.5f})});
  s.play(2, {stirs(p, 18)});
  s.play(2, {still(p, 16)});
  s.play(1, {stirs(p, 18)});
  CHECK(s.count() == 1);
}

// One disappears below the sensor. They may be with the other person
// now. Farther out there is no reason to move their place on the map.
static void under_sensor(float distance, bool together) {
  Stage s(together ? "two by a desk under the radar" : "a desk away from the radar");
  const Place a{0, distance}, b{0, distance + 1.25f};
  s.play(20, {stirs(a), stirs(b)});
  s.play(18, {stirs(b)});
  CHECK(s.count() == 2 && s.together() == together);
}

// A third seat has been occupied for a while. When one of the two
// people at the desk vanishes, the third must keep their own number.
static void third_seat() {
  Stage s("a long occupied third seat");
  const Place a{0, 0.85f}, b{0, 2.1f}, c{-1.8f, 2.7f};
  s.play(20, {stirs(a), stirs(b)});
  s.play(260, {sits(a), sits(b), sits(c, 22)});
  const int id = s.at(c);
  CHECK(s.count() == 3 && id != 0);
  s.play(18, {stirs(b), sits(c, 22)});
  CHECK(s.count() == 3 && s.at(c) == id);
}

// A second reader turns up beside a settled one. A recent disappearance
// explains a single look here. An old one does not.
static void beside_reader(int wait, bool back) {
  Stage s(back ? "a reader recently lost from view" : "an old sighting by a reader");
  const Place a{-0.8f, 2.5f}, b{0.8f, 2.5f};
  s.play(20, {stirs(a), stirs(b)});
  const int id = s.at(a);
  s.play(240, {still(b), sits(b), sits(a)});
  s.play(40 + wait, {still(b), sits(b)});
  CHECK(s.count() == 1 && s.at(b));
  s.play(10, {sits(a, 12), sits(b)});
  CHECK(s.count() == (back ? 2 : 1));
  if (back)
    CHECK(id && s.at(a) == id);
}

// One sits with hands moving in front of them. The hands should shift
// the place a little, without pulling it right off the seat.
static void hands() {
  Stage s("hands moving in front of a sitter");
  s.play(12, {stirs({0, 2.5f})});
  s.play(12, {stirs({0, 3}, 5), still({0, 2.5f}, 10, 500)});
  CHECK(s.count() == 1 && s.at({0, 2.5f}) && s.at({0, 3}));
}

// Someone stops and swings an arm back. After two blank frames they
// should still be at the turn, neither well past it nor on the way back.
static void turn() {
  Stage s("a sudden stop and a swing back");
  s.play(8, {walks({0, 2.16f}, 0.8f)});
  s.play(1, {walks({0, 3}, -0.8f)});
  s.play(2);
  CHECK(s.count() == 1 && s.at({0, 3}, 0.06f));
}

// Two places on a sofa. Count movements close to the cushions, but
// ignore those well behind them, on the wall.
static void cushions(float offset, int people) {
  Stage s(people == 2 ? "stirring near two cushions" : "movement behind the sofa");
  s.play(10, {stirs({0, 3.2f})});
  for (int i = 0; i < 8; i++) {
    s.play(2, {still({-0.29f, 3.2f + offset}, 2), still({0.29f, 3.2f + offset}, 2)});
    s.play(8, {sits({-0.29f, 3.2f}, 8), sits({0.29f, 3.2f}, 8)});
  }
  CHECK(s.count() == people);
}

// One walks slowly past a shiny door. The reflection appears to come
// in and soon rejoins them. It should not be counted for good.
static void shiny_door() {
  Stage s("a moving reflection in a door");
  s.door({0.9f, 2.5f});
  s.play(20, {walks({-0.9f, 1.45f}, 0.35f)});
  s.play(5, {walks({-0.9f, 2.5f}, 0.35f), stirs({0.9f, 2.5f})});
  approach(s, 1.8f, 0.5f, 5);
  s.play(56, {stirs({-0.25f, 2.5f}, 6), stirs({0.25f, 2.5f}, 6)});
  CHECK(s.count() == 1);
}

// They stood together. A few points drifting away could be an arm.
// Someone stepping away gives more. A small shift alone is harmless.
static void drift(float x, int points, bool together) {
  Stage s(together ? "an arm moves away" : "two stay in their own places");
  meet(s, 0.5f);
  const Place a{-0.25f, 2.5f};
  s.play(10, {stirs(a, 7), stirs({0.25f, 2.5f}, 7)});
  s.play(5, {stirs(a), stirs({x, 2.5f}, points)});
  CHECK(s.count() == 2 && s.together() == together);
}

// Both people are quite clear, but most points are still. Look for
// movement before deciding one of them is walking away.
static void steps_away(int moving, bool together) {
  Stage s(together ? "too little movement to walk away" : "one steps away");
  meet(s, 0.5f);
  const Place a{-0.25f, 2.5f}, b{0.25f, 2.5f}, c{0.60f, 2.5f};
  s.play(18, {still(a, 8), stirs(b, 1), still(b, 12)});
  s.play(5, {still(a, 8), stirs(c, moving), still(c, 9)});
  CHECK(s.count() == 2 && s.together() == together);
}

// The same weak movement should no longer pull two people back
// together if they have sat apart for more than twenty seconds.
static void sat_apart(int frames, bool together) {
  Stage s(together ? "just parted" : "sat apart for a while");
  meet(s, 0.5f);
  const Place a{-0.25f, 2.5f}, b{0.25f, 2.5f}, c{0.8f, 2.5f};
  s.play(10, {stirs(a, 7), stirs(b, 7)});
  s.play(frames, {sits(a), sits({0.45f, 2.5f})});
  s.play(5, {stirs(a), stirs(c, 2), still(c, 1)});
  CHECK(s.count() == 2 && s.together() == together);
}

// Two numbers go on together. A sitter near their meeting place
// can explain one of them, unless both are clearly seen apart again.
static void stayed(float x, float seat, int people) {
  Stage s(people == 2 ? "one stayed where they met" : "a third person in a chair");
  meet(s, 0.5f);
  s.play(7, {walks({-0.25f, 2.65f}, 1), walks({0.25f, 2.65f}, 1)});
  const Place chair{0, seat};
  s.play(60, {sits({-x, 3.55f}), sits({x, 3.55f}), sits(chair, 20)});
  CHECK(s.count() == people && s.at(chair));
}

// One person lying down can give two places just like two on a sofa.
// Only let both count if the walk through the door was wide enough for two.
static void side_by_side(float half_width, int people) {
  Stage s(people == 2 ? "two come in shoulder to shoulder" : "one comes in and lies down");
  s.door({0, 1.6f});
  s.empty();
  auto tail = walks({0, 2}, 1);
  tail.points = 4;
  tail.strength = 150;
  s.play(14, {walks({-half_width, 1.6f}, 1), walks({half_width, 1.6f}, 1), tail});
  CHECK(s.count() == 1);
  const Place a{-0.33f, 3.55f}, b{0.33f, 3.55f};
  for (int i = 0; i < 8; i++) {
    s.play(2, {still(a, 2), still(b, 2)});
    s.play(8, {sits(a, 8), sits(b, 8)});
  }
  CHECK(s.count() == people);
}

// Two visitors missed the marked door and went quiet together. Someone
// new arrives by that door. Their entry must still count when they sleep.
static void next_guest() {
  Stage s("a new arrival after two go quiet");
  const Place door{0, 4.3f};
  s.door(door);
  s.empty();
  embrace(s, 20);
  s.play(20);
  CHECK(s.count() == 0);
  const Place bed{0, 2.65f};
  s.play(12, {walks(door, -1)});
  s.play(12, {stirs(bed)});
  CHECK(s.count() == 1 && s.at(bed));
  auto chest = sits(bed, 16);
  chest.spread = 0.12f;
  s.play(60, {chest});
  CHECK(s.count() == 1 && s.at(bed));
}

int main(int argc, char **argv) {
  table = argc == 2;
  if (argc == 4 && !change.read(argv[2], argv[3]))
    return 2;
  for (const auto m : {people::WALL, people::LEFT_CORNER, people::RIGHT_CORNER}) {
    mount = m;
    coming_and_going();
    reach();
    doorway(8, true);
    doorway(9, false);
    learned_door(10, false);
    learned_door(14, true);
    scattered_visits();
    no_door();
    reader();
    machine(650, true);
    machine(900, false);
    flash();
    lost(1.4f, 650, true);
    lost(1.8f, 20, false);
    lost(1.2f, 900, false);
    chairs();
    book();
    other_end();
    curtain();
    stirring(1.7f, 1);
    stirring(2.3f, 2);
    tap(8, 0.12f, 1);
    tap(12, 0.12f, 0);
    tap(16, 0.26f, 0);
    tap(16, 0.37f, 1);
    reflections();
    bedtime();
    silence();
    blanket();
    hug();
    stop_short();
    hidden(true);
    hidden(false);
    left_behind();
    back_in_view();
    last_to_go(1.3f, true);
    last_to_go(1.8f, false);
    double_image(0.50f, false);
    double_image(0.69f, true);
    distinct(1.6f, 3, 1);
    distinct(1.6f, 5, 2);
    distinct(1.0f, 12, 2);
    by_the_door(1.3f, 1);
    by_the_door(1.8f, 2);
    recent(10, 18, 2);
    recent(10, 12, 1);
    recent(6, 18, 1);
    map();
    missed_entry(2, 80, 1);
    missed_entry(3, 80, 2);
    changes_seats(4, true);
    changes_seats(7, false);
    pauses();
    last_glimpse(0, 3, 0);
    last_glimpse(0.4f, 4, 1);
    visitor(3, 200, 8, 10);
    visitor(2, 50, 14, 15);
    visitor(6, 160, 5, 8);
    glimpses(4, 1);
    glimpses(6, 0);
    two_flashes();
    under_sensor(0.85f, true);
    under_sensor(1.15f, false);
    third_seat();
    beside_reader(150, true);
    beside_reader(230, false);
    hands();
    turn();
    cushions(0.30f, 2);
    cushions(0.41f, 1);
    shiny_door();
    drift(0.55f, 4, false);
    drift(0.65f, 5, true);
    drift(0.65f, 8, false);
    steps_away(2, true);
    steps_away(4, false);
    sat_apart(100, true);
    sat_apart(140, false);
    stayed(0.25f, 1.5f, 2);
    stayed(0.25f, 1.15f, 3);
    stayed(0.40f, 1.6f, 3);
    side_by_side(0.20f, 1);
    side_by_side(0.29f, 2);
    next_guest();
  }
  if (failures)
    printf("%d failed\n", failures);
  return failures ? 1 : 0;
}
