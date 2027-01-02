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
  tail.strength = 160;
  s.play(12, {walks({-half_width, 1.6f}, 1), walks({half_width, 1.6f}, 1), tail});
  CHECK(s.count() == 1);
  const Place a{-0.33f, 3.25f}, b{0.33f, 3.25f};
  for (int i = 0; i < 8; i++) {
    s.play(2, {still(a, 2), still(b, 2)});
    s.play(8, {sits(a, 8), sits(b, 8)});
  }
  CHECK(s.count() == people);
}

// Whoever walks in throws weak false points to both sides. They are no second person.
static void weak_sides() {
  Stage s("false points on both sides of a visitor");
  s.door({0, 1.6f});
  s.empty();
  auto left = walks({-0.45f, 1.6f}, 1), right = walks({0.45f, 1.6f}, 1);
  left.points = right.points = 6;
  left.strength = right.strength = 120;
  s.play(14, {walks({0, 1.6f}, 1), left, right});
  const Place a{-0.33f, 3.55f}, b{0.33f, 3.55f};
  for (int i = 0; i < 8; i++) {
    s.play(2, {still(a, 2), still(b, 2)});
    s.play(8, {sits(a, 8), sits(b, 8)});
  }
  CHECK(s.count() == 1);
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

// A place on the map, so far to the side of on_line(), towards the middle.
static Place beside_line(float side, float y) {
  if (mount == people::WALL)
    return {0.25f - side, y};
  const float sign = mount == people::LEFT_CORNER ? 1 : -1, x = sign * (1.75f - side);
  return {(x - 4 * sign + sign * y) * 0.70710678f, (y - sign * (x - 4 * sign)) * 0.70710678f};
}

// Somebody walks along a line on the map, in so many frames.
static Cloud along(Place from, Place to, int frames) {
  const float time = (frames - 1) * people::FRAME;
  return walks(from, (to.y - from.y) / time, (to.x - from.x) / time);
}

// The room ends at 3 m. Its door is there, in the column of on_line().
static void door_in_far_wall(Stage &s) {
  far_wall(s);
  s.door(on_line(2.75f));
  s.empty();
}

// One comes in by that door and sits down there. Weak points, so that lies_down() is
// not measured against a place they had before.
static Cloud sitter() { return sits(on_line(1.5f), 14, 120); }
static void comes_in(Stage &s, int frames) {
  s.play(14, {along(on_line(3.2f), on_line(1.6f), 14)});
  s.play(frames, {still(on_line(1.5f)), sitter()});
}

// They lie down: two places that could just as well be two people side by side.
static void lies_down(Stage &s) {
  const Place p = on_line(1.5f);
  const float r = hypotf(p.x, p.y), x = 0.33f * p.y / r, y = -0.33f * p.x / r, strength = 300 * powf(3 / r, 4);
  const Place a{p.x - x, p.y - y}, b{p.x + x, p.y + y};
  for (int i = 0; i < 12; i++) {
    s.play(2, {still(a, 2), still(b, 2), sits(a, 8, strength), sits(b, 8, strength)});
    s.play(8, {sits(a, 8, strength), sits(b, 8, strength)});
  }
}

// The door of the empty room is open, and somebody walks past outside. They
// have not come in, so the next one to do so is alone when they lie down.
static void passer_by() {
  Stage s("somebody walks past the open door");
  door_in_far_wall(s);
  const Place door = on_line(3.5f);
  const float r = hypotf(door.x, door.y), x = door.y / r, y = -door.x / r;
  s.play(18, {along({door.x - 0.6f * x, door.y - 0.6f * y}, {door.x + 1.7f * x, door.y + 1.7f * y}, 18)});
  s.play(60);
  CHECK(s.count() == 0);
  comes_in(s, 60);
  lies_down(s);
  CHECK(s.count() == 1);
}

// A visitor looks in and goes again. Whoever lies there is one person, as before.
static void looks_in() {
  Stage s("a visitor looks in and goes again");
  door_in_far_wall(s);
  comes_in(s, 60);
  const auto a = sitter();
  s.play(10, {a, along(on_line(3.4f), on_line(2.3f), 10)});
  CHECK(s.count() == 2);
  s.play(10, {a, along(on_line(2.3f), on_line(3.4f), 10)});
  s.play(20, {a});
  lies_down(s);
  CHECK(s.count() == 1);
}

// Somebody, or a reflection, comes in by the door, goes to and fro and is not
// seen any more. Who was there for a while is somebody, and may still be there.
static void comes_and_vanishes(int turns, int people) {
  Stage s(people == 2 ? "a visitor is hidden from view" : "a reflection comes in by the door");
  door_in_far_wall(s);
  comes_in(s, 60);
  const auto a = sitter();
  const Place b = beside_line(1.2f, 2), c = beside_line(2, 2);
  s.play(14, {a, along(on_line(3.4f), b, 14)});
  for (int i = 0; i < turns; i++)
    s.play(10, {a, i % 2 ? along(c, b, 10) : along(b, c, 10)});
  s.play(12, {a, stirs(c)});
  CHECK(s.count() == 2);
  s.play(50, {a});
  CHECK(s.count() == 1);
  lies_down(s);
  CHECK(s.count() == people);
}

// A visitor comes in, sits down and keeps so still that the radar soon loses them. They
// are still there. Whoever gave only a few points before that was nobody.
static void sits_down(int frames, int people) {
  Stage s(people == 2 ? "a visitor sits down and keeps very still" : "gone as soon as they have come in");
  door_in_far_wall(s);
  comes_in(s, 60);
  const auto a = sitter();
  const Place chair = beside_line(1.6f, 2);
  s.play(14, {a, along(on_line(3.4f), chair, 14)});
  s.play(frames, {a, still(chair), sits(chair)});
  CHECK(s.count() == 2);
  s.play(60, {a});
  CHECK(s.count() == 1);
  lies_down(s);
  CHECK(s.count() == people);
}

// A visitor is lost from view soon after coming in, is seen again and goes. That is one
// visitor less, not two: the one who has settled down may go quiet and is still there.
static void seen_again() {
  Stage s("a visitor is lost, seen again and goes");
  door_in_far_wall(s);
  comes_in(s, 260);
  const auto a = still(on_line(1.5f)), b = sitter();
  const Place c = beside_line(1.6f, 2), d = beside_line(2.2f, 2);
  s.play(14, {a, b, along(on_line(3.4f), c, 14)});
  for (int i = 0; i < 4; i++)
    s.play(8, {a, b, i % 2 ? along(d, c, 8) : along(c, d, 8)});
  CHECK(s.count() == 2);
  s.play(50, {a, b});
  CHECK(s.count() == 1);
  s.play(20, {a, b, stirs(c)});
  s.play(14, {a, b, along(c, on_line(3.5f), 14)});
  s.play(12, {a, b});
  CHECK(s.count() == 1);
  s.play(80);
  CHECK(s.count() == 1);
}

// Two come in arm in arm, as one for the radar, and part. That is soon after
// they came. Later on it is the arm of somebody who came in alone.
static void part_soon(int wait, int people) {
  Stage s(people == 2 ? "two come in close together and part" : "an arm moves beside a sitter");
  door_in_far_wall(s);
  comes_in(s, wait);
  s.play(20, {still(on_line(1.5f)), sitter(), stirs(beside_line(1.1f, 1.5f))});
  CHECK(s.count() == people);
}

// Nobody else has come in by the door. But whoever walks past somebody is seen
// to do so, and then they are somebody else all the same.
static void walks_past(float way, int people) {
  Stage s(people == 2 ? "somebody missed at the door walks past" : "something moves beside a sitter");
  door_in_far_wall(s);
  comes_in(s, 110);
  s.play(18, {still(on_line(1.5f)), sitter(), along(beside_line(0.85f, 1.5f - way / 2), beside_line(0.85f, 1.5f + way / 2), 18)});
  CHECK(s.count() == people);
}

// Somebody close to the radar moves. Their echo from the floor behind them
// lies farther away in the same direction, and deeper than the floor.
static void echo_behind(float y, float times, float aside, float slope, float deeper, int people, const char *why) {
  Stage s(why);
  const float far = y * times;
  s.play(20, {stirs({0, y, slope * y}), stirs({far * sinf(aside), far * cosf(aside), (slope - deeper) * far})});
  CHECK(s.count() == people);
}

static void echoes_behind() {
  echo_behind(1.5f, 2, 0, -0.8f, 0, 1, "an echo from the floor behind");
  echo_behind(2.1f, 2, 0, -0.8f, 0, 2, "farther from the radar");
  echo_behind(1.75f, 1.7f, 0, -0.9f, 0, 2, "somebody right behind another one");
  echo_behind(1.5f, 2, 0.14f, -0.8f, 0, 1, "an echo a little to the side");
  echo_behind(1.5f, 2, 0.22f, -0.8f, 0, 2, "somebody to the side");
  echo_behind(1.5f, 2, 0, -0.8f, -0.04f, 1, "an echo from a little higher up");
  echo_behind(1.5f, 2, 0, -0.8f, -0.06f, 2, "somebody higher up");
  echo_behind(1.0f, 2, 0, -0.85f, 0, 1, "an echo below the floor");
  echo_behind(1.0f, 2, 0, -0.65f, 0, 2, "somebody on the floor");
}

// A wall beside somebody who walks shows them a second time for a moment: as far
// from the radar, and as fast. A real neighbour is soon ahead or behind.
static void copy_beside(float farther, float aside, float slower, int frames, int people, const char *why) {
  Stage s(why);
  const float v = -0.6f, y = 4 + 10 * people::FRAME * v;
  s.play(10, {walks({0, 4}, v)});
  s.play(frames, {walks({0, y}, v), walks({aside, sqrtf((y + farther) * (y + farther) - aside * aside)}, v + slower)});
  CHECK(s.count() == people);
}

static void copies_beside() {
  copy_beside(0, 0.85f, 0, 15, 1, "the same one again in a wall");
  copy_beside(0, 0.85f, 0, 24, 2, "still there after three seconds");
  copy_beside(0.18f, 0.85f, 0, 15, 1, "a copy a little farther away");
  copy_beside(0.32f, 0.85f, 0, 15, 2, "somebody one step behind");
  copy_beside(0, 1.15f, 0, 15, 2, "somebody at arm's length");
  copy_beside(-0.2f, 0.85f, 0.33f, 7, 1, "a copy, a little slower");
  copy_beside(-0.2f, 0.85f, 0.48f, 7, 2, "somebody slower");
}

// The mirror on the wall opposite the door shows whoever comes in before the
// radar sees them: as somebody who comes towards it from behind that wall.
static void mirror() {
  Stage s("a mirror opposite the door");
  far_wall(s);
  s.door(on_line(0.75f));
  s.empty();
  s.play(8, {along(on_line(4.6f), on_line(3.8f), 8)});
  const auto image = along(on_line(3.7f), on_line(3.1f), 8), person = along(on_line(0.6f), on_line(1.5f), 8);
  s.play(8, {image, person});
  CHECK(s.count() == 1 && s.at(on_line(1.5f)));
}

// Somebody stands outside the open door for half a minute. They don't come in.
static void waits_outside() {
  Stage s("somebody waits outside the open door");
  door_in_far_wall(s);
  s.play(8, {stirs(on_line(3.5f))});
  s.play(200, {still(on_line(3.5f), 8), sits(on_line(3.5f))});
  s.play(60);
  comes_in(s, 60);
  lies_down(s);
  CHECK(s.count() == 1);
}

// Somebody leans against the wall, and the radar sees them behind it for a
// moment. They have neither left nor come in, so an arm is still an arm.
static void leans_on_wall() {
  Stage s("somebody leans against the wall");
  far_wall(s);
  s.door(on_line(0.75f));
  s.empty();
  const auto a = still(on_line(2.7f)), b = sits(on_line(2.7f));
  s.play(16, {along(on_line(0.6f), on_line(2.7f), 16)});
  s.play(110, {a, b});
  s.play(12, {stirs(on_line(3.4f))});
  s.play(10, {stirs(on_line(2.7f))});
  s.play(20, {a, b, stirs(beside_line(1.1f, 2.7f))});
  CHECK(s.count() == 1);
}

// One person comes in as two places, which soon run together.
static void double_entry() {
  Stage s("a double image comes in by the door");
  s.door({-0.7f, 2.5f});
  s.door({0.7f, 2.5f});
  s.empty();
  s.play(5, {stirs({-0.7f, 2.5f}), stirs({0.7f, 2.5f})});
  approach(s, 1.4f, 0.5f, 5);
  s.play(50, {stirs({-0.25f, 2.5f}, 8), stirs({0.25f, 2.5f}, 8)});
  CHECK(s.count() == 1);
  const Place a{-0.33f, 2.5f}, b{0.33f, 2.5f};
  for (int i = 0; i < 12; i++) {
    s.play(2, {still(a, 2), still(b, 2), sits(a, 8), sits(b, 8)});
    s.play(8, {sits(a, 8), sits(b, 8)});
  }
  CHECK(s.count() == 1);
}

// The same in the doorway: one place inside, one outside.
static void in_the_doorway() {
  Stage s("a double image in the doorway");
  door_in_far_wall(s);
  s.play(6, {stirs(on_line(3.7f))});
  s.play(6, {stirs(on_line(3.7f)), stirs(on_line(2.4f))});
  s.play(5, {along(on_line(3.6f), on_line(3.3f), 5), along(on_line(2.5f), on_line(2.8f), 5)});
  s.play(55, {stirs(on_line(3.3f), 8), stirs(on_line(2.8f), 8)});
  CHECK(s.count() <= 1);
  s.play(12, {along(on_line(3.2f), on_line(1.6f), 12)});
  s.play(60, {still(on_line(1.5f)), sitter()});
  lies_down(s);
  CHECK(s.count() == 1);
}

// First seen behind a wall, but they stay: no echo. So they leave as anybody else.
static void no_echo() {
  Stage s("first seen beyond a wall, then goes");
  far_wall(s);
  s.door(on_line(0.75f));
  s.empty();
  for (float y = 4.25f; y > 2; y -= 0.12f)
    s.play(1, {stirs(on_line(y))});
  s.play(97, {still(on_line(1.9f)), sits(on_line(1.9f))});
  CHECK(s.count() == 1);                 // the account has just been corrected: nobody is an echo any more
  s.play(53, {still(on_line(1.9f)), sits(on_line(1.9f))});
  CHECK(s.count() == 1);
  s.play(12, {along(on_line(1.9f), on_line(0.6f), 12)});
  s.play(30);
  CHECK(s.count() == 0);
  s.play(10, {along(on_line(0.7f), on_line(1.5f), 10)});
  s.play(60, {still(on_line(1.5f)), sitter()});
  lies_down(s);
  CHECK(s.count() == 1);
}

// Out of view for a moment, then seen in another place. The chair they had can
// still give a few points: nobody is missing.
static void old_chair() {
  Stage s("the chair somebody had before");
  door_in_far_wall(s);
  comes_in(s, 20);
  for (int i = 0; i < 18; i++)
    s.play(10, {i % 2 ? along(beside_line(0.8f, 1.5f), on_line(1.5f), 10) : along(on_line(1.5f), beside_line(0.8f, 1.5f), 10)});
  s.play(20, {still(on_line(1.5f)), sitter()});
  s.play(60);
  CHECK(s.count() == 0);
  const auto a = stirs(beside_line(2.1f, 2));
  s.play(20, {a});
  s.play(20, {a, still(on_line(1.5f)), sitter()});
  CHECK(s.count() == 1);
}

// Everybody who has come in is there. Then points beside somebody are a part of
// them. Farther away somebody was missed at the door.
static void beside_sitter(float side, int people) {
  Stage s(people == 2 ? "somebody missed at the door sits down" : "a leg beside a sitter");
  door_in_far_wall(s);
  comes_in(s, 60);
  const Place b = beside_line(side, 1.5f);
  s.play(90, {still(on_line(1.5f)), sitter(), still(b, 4), sits(b, 14, 120)});
  CHECK(s.count() == people);
}

// Somebody walks about. What gives still points near them all the while is no
// second person, as nobody else has come in.
static void walks_about() {
  Stage s("something gives points where somebody walks about");
  door_in_far_wall(s);
  comes_in(s, 20);
  const Place a = on_line(1.5f), b = beside_line(0.7f, 1.5f);
  for (int i = 0; i < 12; i++)
    s.play(10, {i % 2 ? along(b, a, 10) : along(a, b, 10), sits(beside_line(1.6f, 1.5f), 14, 120)});
  CHECK(s.count() == 1);
}

// Somebody stands still in front of the door for so long that they are let go. When
// they stir again there, nobody has come in.
static void by_the_coats() {
  Stage s("somebody stops in front of the door");
  door_in_far_wall(s);
  comes_in(s, 20);
  const Place a = on_line(1.5f), b = beside_line(0.8f, 1.5f), door = on_line(2.6f);
  for (int i = 0; i < 18; i++)
    s.play(10, {i % 2 ? along(b, a, 10) : along(a, b, 10)});
  s.play(10, {along(a, door, 10)});
  s.play(12, {stirs(door)});
  s.play(60);
  CHECK(s.count() == 0);
  s.play(12, {stirs(door)});
  s.play(10, {along(door, a, 10)});
  s.play(60, {still(a), sitter()});
  lies_down(s);
  CHECK(s.count() == 1);
}

// No walls are drawn in this map, only a door. A visitor comes and goes by it.
static void no_walls() {
  Stage s("a visitor goes again, no walls in the map");
  const Place door{0, 2}, a{-1.5f, 2.8f};
  s.door(door);
  s.empty();
  s.play(14, {along(door, a, 14)});
  s.play(60, {still(a), sits(a, 14, 120)});
  s.play(10, {sits(a, 14, 120), along(door, {1.2f, 2.5f}, 10)});
  s.play(30, {sits(a, 14, 120), stirs({1.2f, 2.5f})});
  CHECK(s.count() == 2);
  s.play(10, {sits(a, 14, 120), along({1.2f, 2.5f}, door, 10)});
  s.play(30, {sits(a, 14, 120)});
  CHECK(s.count() == 1);
  const float r = hypotf(a.x, a.y), x = 0.33f * a.y / r, y = -0.33f * a.x / r;
  for (int i = 0; i < 12; i++) {
    s.play(2, {still({a.x - x, a.y - y}, 2), still({a.x + x, a.y + y}, 2), sits({a.x - x, a.y - y}, 8), sits({a.x + x, a.y + y}, 8)});
    s.play(8, {sits({a.x - x, a.y - y}, 8), sits({a.x + x, a.y + y}, 8)});
  }
  CHECK(s.count() == 1);
}

// One of two who are close together goes, and the wrong track goes with them. The
// one who stayed is not the same as somebody's arm.
static void wrong_track() {
  Stage s("one goes, the other one is seen again");
  door_in_far_wall(s);
  comes_in(s, 60);
  const auto a = still(on_line(1.5f)), b = sitter();
  s.play(10, {a, b, along(on_line(3.4f), on_line(2.4f), 10)});
  s.play(120, {a, b, stirs(on_line(2.4f))});
  s.play(10, {a, b, along(on_line(2.4f), on_line(3.6f), 10)});
  s.play(12, {a, b});
  CHECK(s.count() == 1);
  s.play(24, {a, b, stirs(beside_line(1.1f, 1.5f))});
  CHECK(s.count() == 2);
}

// Two share a seat, and one of them goes out by the door. One is left, and that
// is one person when they lie down.
static void one_of_two_leaves() {
  Stage s("one of two on a shared seat leaves by the door");
  door_in_far_wall(s);
  comes_in(s, 60);
  const auto a = still(on_line(1.5f)), b = sitter();
  s.play(14, {a, b, along(on_line(3.4f), beside_line(0.9f, 1.5f), 14)});
  s.play(30, {a, b, stirs(beside_line(0.9f, 1.5f))});
  s.play(7, {stirs(on_line(1.5f), 6), along(beside_line(0.9f, 1.5f), beside_line(0.15f, 1.5f), 7)});
  s.play(30, {stirs(on_line(1.5f), 6), stirs(beside_line(0.15f, 1.5f), 6)});
  s.play(240, {a, b});
  CHECK(s.count() == 2);
  s.play(14, {a, b, along(on_line(1.5f), on_line(3.6f), 14)});
  s.play(40, {a, b});
  CHECK(s.count() == 1 && s.at(on_line(1.5f)));
  lies_down(s);
  CHECK(s.count() == 1);
}

// The same on a sofa, where the two have only one track from the beginning.
static void one_of_two_on_the_sofa() {
  Stage s("one of two on a sofa leaves by the door");
  s.door({0, 1.6f});
  s.empty();
  s.play(14, {walks({-0.29f, 1.6f}, 1), walks({0.29f, 1.6f}, 1)});
  const Place a{-0.33f, 3.55f}, b{0.33f, 3.55f};
  const auto sofa = [&] {
    for (int i = 0; i < 12; i++) {
      s.play(2, {still(a, 2), still(b, 2), sits(a, 8), sits(b, 8)});
      s.play(8, {sits(a, 8), sits(b, 8)});
    }
  };
  sofa();
  CHECK(s.count() == 2);
  s.play(14, {still(b, 2), sits(b, 8), along(a, {0, 1.6f}, 14)});
  s.play(60, {still(b, 2), sits(b, 8)});
  CHECK(s.count() == 1);
  sofa();
  CHECK(s.count() == 1);
}

// Two come to the door shoulder to shoulder, as one track. One walks on, the other
// one stops in the door and follows, or is a step behind from the beginning. That is
// two people, not two and one more. And it is certain: if one is lost from view at
// once, they are still there.
static void part_at_the_door(bool stops, bool lost) {
  Stage s(stops ? (lost ? "one of two stops in the door and is lost" : "one of two stops in the door")
                : (lost ? "one of two comes a step behind and is lost" : "one of two comes a step behind"));
  door_in_far_wall(s);
  const Place a = on_line(1.5f), chair = beside_line(1.6f, 2);
  const auto way = [](float side, float y, float to_side, float to_y, int frames) { return along(beside_line(side, y), beside_line(to_side, to_y), frames); };
  if (stops) {
    const Place door = beside_line(-0.2f, 2.7f);
    s.play(6, {way(0.4f, 3.5f, 0.4f, 2.8f, 6), way(-0.4f, 3.5f, -0.4f, 2.8f, 6)});
    s.play(10, {way(0.4f, 2.65f, 0, 1.5f, 10), stirs(door)});
    s.play(12, {still(a), sitter(), along(door, chair, 12)});
  } else {
    s.play(4, {way(-0.29f, 3.5f, -0.29f, 3.14f, 4)});
    s.play(14, {way(-0.29f, 3.02f, -0.94f, 1.46f, 14), way(0.29f, 3.5f, 0.94f, 1.94f, 14)});
    s.play(7, {way(-0.84f, 1.46f, -0.1f, 1.5f, 7), way(1, 1.95f, 1.5f, 2, 7)});
  }
  s.play(20, {still(a), sitter(), stirs(chair)});
  CHECK(s.count() == 2);
  if (!lost)
    s.play(12, {still(a), sitter(), along(chair, on_line(3.4f), 12)});
  s.play(60, {still(a), sitter()});
  CHECK(s.count() == 1);
  lies_down(s);
  CHECK(s.count() == (lost ? 2 : 1));
}

// A visitor keeps still at the door for so long that they count as gone, is seen
// there again, and goes. That is one visitor less, not two: the sleeper is still there.
static void seen_again_at_the_door() {
  Stage s("a visitor is seen again at the door and goes");
  door_in_far_wall(s);
  const Place bed = beside_line(1.9f, 1.5f), door = on_line(2.65f), there = on_line(1.4f);
  const auto a = still(bed), b = sits(bed, 14, 120);
  s.play(18, {along(on_line(3.3f), bed, 18)});
  s.play(240, {a, b});
  s.play(12, {a, b, along(on_line(3.4f), there, 12)});
  s.play(20, {a, b, stirs(there)});
  s.play(10, {a, b, along(there, door, 10)});
  s.play(12, {a, b});
  CHECK(s.count() == 1);
  s.play(30, {a, b, still(door), sits(door)});
  CHECK(s.count() == 2);
  s.play(6, {a, b, along(door, on_line(3.5f), 6)});
  s.play(60);
  CHECK(s.count() == 1);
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
    weak_sides();
    next_guest();
    passer_by();
    looks_in();
    comes_and_vanishes(9, 1);
    comes_and_vanishes(17, 2);
    sits_down(16, 1);
    sits_down(20, 2);
    seen_again();
    part_soon(59, 2);
    part_soon(100, 1);
    walks_past(0.95f, 1);
    walks_past(1.3f, 2);
    echoes_behind();
    copies_beside();
    mirror();
    waits_outside();
    leans_on_wall();
    double_entry();
    in_the_doorway();
    no_echo();
    old_chair();
    walks_about();
    by_the_coats();
    no_walls();
    wrong_track();
    one_of_two_leaves();
    one_of_two_on_the_sofa();
    part_at_the_door(true, false);
    part_at_the_door(true, true);
    part_at_the_door(false, false);
    if (m == people::WALL)               // from a corner they are seen apart too soon for that to be certain
      part_at_the_door(false, true);
    seen_again_at_the_door();
    beside_sitter(1.1f, 1);
    beside_sitter(1.5f, 2);
    beside_sitter(2, 2);
  }
  if (failures)
    printf("%d failed\n", failures);
  return failures ? 1 : 0;
}
