// Tests components/aqara_fp2_people_tracker/people_tracker.h, one situation at a
// time, each with several rooms of invented people, and all of it for a sensor
// on a wall and in either corner. test_people_tracker.py compiles and starts it.
// With "table" it prints how well each situation went, with the name of a
// situation and the number of a room what happens in that room. numbers.py
// starts it with "change", the place of one of the tracker's numbers and a
// factor for it.

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <set>
#include <string>
#include <vector>

#include "change_number.h"
#include "people_tracker.h"
#include "pretend_people.h"

using namespace pretend;

static int failures = 0;
static bool table = false;
static const char *shown = "";  // the situation and the room to print
static int shown_room = -1;
static uint8_t mount = people::WALL;  // where the sensor hangs, in every room
static Change change;
#define CHECK(condition) \
  do { \
    if (shown_room < 0 && !(condition)) { \
      printf("  %s:%d: failed: %s\n", __FILE__, __LINE__, #condition); \
      failures++; \
    } \
  } while (0)
// The same people are elsewhere in the sensor's view when it hangs in a corner. Where that makes it harder, the limit
// holds on a wall only.
#define CHECK_ON_WALL(condition) CHECK(mount != people::WALL || (condition))

constexpr float SLOW = 2.0f;  // seconds in which the number may still be the one from before

constexpr float EMPTY = 130;  // seconds after which the tracker is sure that nobody is in the room

// The room's floor as the map has it, and the doorways: A in the wall on the left, B in the far one.
static people::Settings settings(bool drawn_doors, bool machine, bool ring = false) {
  people::Settings s;
  s.mount = mount;
  s.has_room = true;
  auto mark = [](people::Grid &g, float x, float y) {
    const int c = static_cast<int>(floorf((4 - x - to_map(mount)) * 2)), r = static_cast<int>(floorf(y * 2));
    g.b[r * 2 + (c >> 3)] |= 0x80 >> (c & 7);
  };
  for (float x = LEFT + 0.25f; x < RIGHT; x += 0.5f) {
    for (float y = 0.25f; y < FAR; y += 0.5f)
      mark(s.room, x, y);
  }
  s.has_exits = drawn_doors;
  for (float d = -0.25f; drawn_doors && d < 0.5f; d += 0.5f) {
    mark(s.exits, LEFT + 0.25f, 3 + d);
    mark(s.exits, 1 + d, FAR - 0.25f);
  }
  for (float d = 0.25f; ring && d < 1; d += 0.5f) {  // for the radar, which lets go of people there
    for (float y = 0.25f; y < FAR + 1; y += 0.5f)
      mark(s.exits, LEFT - d, y), mark(s.exits, RIGHT + d, y);
    for (float x = LEFT + 0.25f; x < RIGHT; x += 0.5f)
      mark(s.exits, x, FAR + d);
  }
  if (machine)  // what moves by itself is marked as interference
    mark(s.noise, MACHINE.x, MACHINE.y);
  change.apply(s.k);
  return s;
}
static const Stop A_OUT{LEFT - 0.7f, 3}, A{LEFT + 0.2f, 3}, B_OUT{1, FAR + 0.7f}, B{1, FAR - 0.2f};

struct Result {
  int all{0}, right{0}, too_many{0}, too_few{0};  // frames, by the number of people the tracker saw in them
  std::set<int> ids;                              // the numbers it gave them
  float off{0};                                   // m from a track to the nearest person: the median
  int last{0};                                    // how many it saw in the last frame
};

struct Watch {
  people::Tracker tracker;

  // Run a room for so long, from the radar's first frame on.
  Result run(Room &room, float seconds, const people::Settings &s, bool print = false) {
    this->tracker.s = s;
    this->tracker.reset();
    this->tracker.was_empty(static_cast<uint32_t>(room.empty / people::FRAME));
    memset(this->tracker.visits, 0, sizeof(this->tracker.visits));
    this->tracker.find_doors();
    std::vector<float> off;
    Result out;
    const uint32_t frames = static_cast<uint32_t>(seconds / people::FRAME);
    const int slow = static_cast<int>(SLOW / people::FRAME);
    std::vector<int> there(frames + 1);
    for (uint32_t f = 1; f <= frames; f++) {
      Frame p = room.frame(f);
      const int moving = static_cast<int>(p.moving.size()), still = static_cast<int>(p.still.size());
      p.moving.insert(p.moving.end(), p.still.begin(), p.still.end());
      this->tracker.step(p.moving.data(), moving, still, f % 10 == 0);
      const float t = f * people::FRAME;
      there[f] = room.count(t);
      int n = 0;
      for (const people::Track &a : this->tracker.t) {
        if (!this->tracker.counts(a))
          continue;
        n++;
        out.ids.insert(a.id);
        float nearest = 9;
        const Place seen = this->in_room_(a);
        for (const Person &q : room.persons) {
          const Place at = q.at(t);
          if (q.there(t))
            nearest = std::min(nearest, hypotf(seen.x - at.x, seen.y - at.y));
        }
        if (nearest < 9)
          off.push_back(nearest);
      }
      const uint32_t from = f > static_cast<uint32_t>(slow) ? f - slow : 0;
      bool ok = false;
      for (uint32_t i = from; i <= f; i++)
        ok |= there[i] == n;
      out.all++;
      out.right += ok;
      out.too_many += !ok && n > there[f];
      out.too_few += !ok && n < there[f];
      if (print && (n != out.last || there[f] != there[f - 1] || f % 50 == 0))
        this->print_(room, t, there[f], n);
      out.last = n;
    }
    if (!off.empty()) {
      std::nth_element(off.begin(), off.begin() + off.size() / 2, off.end());
      out.off = off[off.size() / 2];
    }
    return out;
  }

 private:
  Place in_room_(const people::Track &a) const {
    const people::OnMap at = this->tracker.place(a);
    return {at.x - to_map(mount), at.y};
  }
  void print_(const Room &room, float t, int there, int seen) const {
    printf("%6.1f s  there %d seen %d  there:", t, there, seen);
    for (const Person &q : room.persons) {
      if (q.there(t))
        printf(" (%.1f, %.1f)", q.at(t).x, q.at(t).y);
    }
    printf("  tracks:");
    for (const people::Track &a : this->tracker.t) {
      if (a.used)
        printf(" %d%s(%.1f, %.1f)", a.id, a.with >= 0 ? " hidden " : this->tracker.counts(a) ? " " : " not sure ", this->in_room_(a).x,
               this->in_room_(a).y);
    }
    printf("\n");
  }
};

struct Sum {
  int rooms{0};
  double all{0}, right{0}, too_many{0}, too_few{0};
  int ids{0};       // numbers given, in all rooms together
  float off{0};     // of the worst room
  int left{0};      // people it still saw when everybody had gone
  double share() const { return 100 * this->right / this->all; }
};

// seconds: 0 is until everybody has gone.
static Sum over(const char *name, const std::function<Room(uint32_t)> &make, float seconds, bool doors = true, int rooms = 12) {
  static Watch watch;
  Sum sum;
  for (int seed = 0; seed < rooms; seed++) {
    if (shown_room >= 0 && (seed != shown_room || strcmp(name, shown) != 0))
      continue;
    Room room = make(seed);
    room.mount = mount;
    float until = seconds;
    for (const Person &q : room.persons)
      until = seconds > 0 ? seconds : std::max(until, q.ends() + 8);
    const Result r = watch.run(room, until, settings(doors, room.machine, room.ring), shown_room >= 0);
    sum.rooms++;
    sum.all += r.all, sum.right += r.right, sum.too_many += r.too_many, sum.too_few += r.too_few;
    sum.ids += static_cast<int>(r.ids.size());
    sum.off = std::max(sum.off, r.off);
    sum.left += r.last;
  }
  if (table || (shown_room >= 0 && sum.rooms > 0)) {
    printf("%-34s right %5.1f %%, too many %4.1f %%, too few %4.1f %%, numbers given %.1f, off by %.2f m, left over %d\n", name,
           sum.share(), 100 * sum.too_many / sum.all, 100 * sum.too_few / sum.all, double(sum.ids) / sum.rooms, sum.off, sum.left);
  }
  return sum;
}

static void nobody() {
  const Sum s = over("nobody, 10 minutes", [](uint32_t seed) { return Room(seed, {}); }, 600);
  CHECK(s.ids == 0);
  const Sum water = over("nobody, but a tap runs", [](uint32_t seed) {
    Room r(seed, {});
    r.tap = true;
    return r;
  }, 300);
  CHECK(water.ids == 0);
  const Sum air = over("nobody, but a heater blows", [](uint32_t seed) {
    Room r(seed, {});
    r.heater = true;
    return r;
  }, 300);
  CHECK(air.share() > 99.5);
  CHECK(air.left == 0);
  const Sum machine = over("nobody, but a machine runs", [](uint32_t seed) {
    Room r(seed, {});
    r.machine = true;
    return r;
  }, 600);
  CHECK(machine.share() > 99);
  CHECK(machine.left == 0);
}

static void one() {
  const Sum walks = over("one walks about", [](uint32_t seed) {
    return Room(seed, {Person(2, {A_OUT, A, {0, 2, 3}, {-1, 4, 3}, {1, 1.5f, 3}, {0, 3.5f, 0}, B, B_OUT})});
  }, 45);
  CHECK(walks.share() > 98);
  CHECK(walks.ids == walks.rooms);
  CHECK(walks.off < 0.25f);
  CHECK(walks.left == 0);
  const Sum sits = over("one sits for 20 minutes", [](uint32_t seed) {
    return Room(seed, {Person(2, {A_OUT, A, {0.5f, 2.5f, 1200}, A, A_OUT})});
  }, 1240, true, 4);
  CHECK(sits.share() > 99);
  CHECK(sits.ids == sits.rooms);
  CHECK(sits.left == 0);
  const Sum before = over("one was there before the sensor", [](uint32_t seed) {
    return Room(seed, {Person(-60, {{0.5f, 2.5f, 180}, B, B_OUT})});
  }, 130);
  CHECK(before.share() > 92);  // they have to stir first
  CHECK(before.left == 0);
  const Sum close = over("one close to the sensor, shown twice", [](uint32_t seed) {
    Room room(seed, {Person(2, {A_OUT, A, {0.6f, 0.9f, 150}, A, A_OUT})});
    room.persons[0].slow = room.copy = true;
    return room;
  }, 175);
  CHECK_ON_WALL(close.share() > 99);
  CHECK(close.left == 0);
  const Sum mirror = over("one, and a wall that reflects", [](uint32_t seed) {
    Room r(seed, {Person(2, {A_OUT, A, {0, 2, 3}, {-1, 4, 3}, {1, 1.5f, 3}, {0, 3.5f, 2}, {-1, 2, 0}, {1, 3, 0}, B, B_OUT})});
    r.mirror = true;
    return r;
  }, 45);
  CHECK(mirror.share() > 97);
  const Sum tiles = over("one, and tiles that show them again", [](uint32_t seed) {
    Room r(seed, {Person(EMPTY, {A_OUT, A, {-0.3f, 1.2f, 90}, A, A_OUT}), Person(EMPTY + 1, {{RIGHT + 0.6f, 3}, {0.1f, 2.1f, 88}, {RIGHT + 0.6f, 3}})});
    r.persons[1].echo = r.ring = true;
    return r;
  }, EMPTY + 110);
  CHECK(tiles.share() > 97);
  CHECK(tiles.left == 0);
  const Sum flash = over("one, and a wall that flashes", [](uint32_t seed) {
    Room r(seed, {Person(2, {A_OUT, A, {0.3f, 1.8f, 100}, A, A_OUT})});
    r.flash = true;
    return r;
  }, 115);
  CHECK(flash.share() > 99);
  CHECK(flash.ids == flash.rooms);
  const Sum air = over("one, and a heater blows", [](uint32_t seed) {
    Room r(seed, {Person(40, {A_OUT, A, {-0.7f, 3.2f, 60}, {0.2f, 2.2f, 20}, B, B_OUT})});
    r.heater = true;
    return r;
  }, 180);
  CHECK(air.share() > 98);
  CHECK(air.left == 0);
  const Sum machine = over("one looks after a machine", [](uint32_t seed) {
    Room r(seed, {Person(EMPTY, {A_OUT, A, {MACHINE.x + 0.8f, MACHINE.y - 0.3f, 60}, A, A_OUT})});
    r.machine = true;
    return r;
  }, EMPTY + 180);
  CHECK(machine.share() > 98);
  CHECK(machine.left == 0);
  const Sum lies = over("one sits down, then lies down", [](uint32_t seed) {
    Room r(seed, {Person(2, {A_OUT, A, {-0.3f, 2.9f, 300}, A, A_OUT})});
    r.persons[0].lies = 30;
    r.empty = EMPTY;
    return r;
  }, 340);
  CHECK_ON_WALL(lies.share() > 90);  // the legs are not a second person, for only one came in
  CHECK_ON_WALL(lies.left == 0);
  const Sum sleeps = over("one sleeps for an hour", [](uint32_t seed) {
    Room r(seed, {Person(2, {A_OUT, A, {-0.3f, 2.9f, 3600}, A, A_OUT})});
    r.persons[0].sleeps = 30;
    r.empty = EMPTY;
    return r;
  }, 3630, true, 4);
  CHECK(sleeps.share() > 99.5);  // all points in one spot are not water, for somebody came in
  CHECK(sleeps.left == 0);
  const Sum tosses = over("one tosses about, then sleeps", [](uint32_t seed) {
    Room r(seed, {Person(2, {A_OUT, A, {-0.3f, 2.9f, 600}, A, A_OUT})});
    r.persons[0].tosses = r.persons[0].sleeps = 60;
    r.empty = EMPTY;
    return r;
  }, 630);
  CHECK_ON_WALL(tosses.share() > 85);  // seen twice for a while, but not for the rest of the night
  CHECK(tosses.left == 0);
}

static void two() {
  const Sum pair = over("two stand 1 m apart", [](uint32_t seed) {
    return Room(seed, {Person(2, {A_OUT, A, {-0.3f, 2.5f, 40}, A, A_OUT}), Person(12, {A_OUT, A, {0.7f, 2.5f, 20}, B, B_OUT})});
  }, 60);
  CHECK(pair.share() > 96);
  CHECK(pair.left == 0);
  const Sum close = over("two stand 30 cm apart", [](uint32_t seed) {
    Room room(seed, {Person(2, {A_OUT, A, {-0.3f, 2.5f, 50}, A, A_OUT}),
                     Person(12, {B_OUT, B, {0, 2.5f, 15}, {1.2f, 3.2f, 5}, {-0.3f, 2.2f, 10}, B, B_OUT})});
    room.merge = true;
    return room;
  }, 75);
  CHECK(close.share() > 96);
  CHECK(close.left == 0);
  const Sum sofa = over("two on a sofa, one goes for a while", [](uint32_t seed) {
    Room room(seed, {Person(2, {A_OUT, A, {-0.3f, 2.9f, 40}, A, A_OUT}), Person(12, {A_OUT, A, {0.45f, 3.3f, 150}, B, B_OUT}),
                     Person(70, {A_OUT, A, {-0.3f, 2.9f, 60}, A, A_OUT})});
    room.persons[1].faint = true;
    return room;
  }, 175);
  CHECK_ON_WALL(sofa.share() > 90);  // the radar sees next to nothing of the other one
  CHECK(sofa.left == 0);
  const Sum before = over("two sat there before the sensor", [](uint32_t seed) {
    Room room(seed, {Person(-60, {{-0.35f, 2.9f, 180}, A, A_OUT}), Person(-60, {{0.35f, 3.1f, 210}, B, B_OUT})});
    room.persons[0].slow = room.persons[1].slow = true;
    room.persons[1].share = 0.4f;
    return room;
  }, 165);
  CHECK_ON_WALL(before.share() > 80);  // both have to stir a few times first
  CHECK(before.too_many == 0);
  CHECK(before.left == 0);
  // The second one hardly shows beside the first: both have to stir a few times.
  const auto abreast = [](uint32_t seed, float apart, float empty) {
    Room room(seed, {Person(2, {{LEFT - 0.7f, 3 - apart / 2}, {LEFT + 0.2f, 3 - apart / 2}, {-0.35f, 2.9f, 120}, A, A_OUT}),
                     Person(2, {{LEFT - 0.7f, 3 + apart / 2}, {LEFT + 0.2f, 3 + apart / 2}, {0.35f, 3.1f, 150}, B, B_OUT})});
    room.persons[0].slow = room.persons[1].slow = room.merge = true;
    room.persons[1].share = 0.4f;
    room.empty = empty;
    return room;
  };
  const Sum together = over("two come in side by side", [&](uint32_t seed) { return abreast(seed, 0.4f, 0); }, 170);
  CHECK_ON_WALL(together.share() > 80);
  CHECK(together.left == 0);
  // Nobody was there, and one track came in. It was wide enough for two.
  const Sum wide = over("side by side into an empty room", [&](uint32_t seed) { return abreast(seed, 0.6f, EMPTY); }, 170);
  CHECK_ON_WALL(wide.share() > 80);
  CHECK(wide.left == 0);
  const Sum night = over("one goes, the other one lies down", [](uint32_t seed) {
    Room room(seed, {Person(2, {A_OUT, A, {-0.3f, 2.9f, 300}, A, A_OUT}), Person(12, {A_OUT, A, {1, 2.2f, 20}, B, B_OUT})});
    room.persons[0].lies = 60;
    room.empty = EMPTY;
    return room;
  }, 330);
  CHECK_ON_WALL(night.share() > 90);  // who has gone is taken off the account, or the legs would be somebody
  CHECK_ON_WALL(night.left == 0);
  const Sum bed = over("two asleep, one gets up for a while", [](uint32_t seed) {
    Room room(seed, {Person(2, {A_OUT, A, {-0.3f, 2.9f, 1800}, A, A_OUT}), Person(40, {A_OUT, A, {0.15f, 3.1f, 1300}, B, B_OUT}),
                     Person(1500, {B_OUT, B, {0.15f, 3.1f, 400}, B, B_OUT})});
    room.persons[0].sleeps = 30, room.persons[1].sleeps = 70, room.persons[2].sleeps = 1530;
    room.empty = EMPTY;
    return room;
  }, 1930, true, 6);
  CHECK(bed.share() > 97);
  CHECK(bed.left == 0);
  const Sum third = over("two asleep, a third sits with them", [](uint32_t seed) {
    Room room(seed, {Person(2, {A_OUT, A, {-0.3f, 2.9f, 1500}, A, A_OUT}), Person(20, {A_OUT, A, {0.15f, 3.1f, 1400}, B, B_OUT}),
                     Person(200, {B_OUT, B, {0.5f, 2.9f, 600}, B, B_OUT})});
    room.persons[0].sleeps = 60, room.persons[1].sleeps = 80;
    room.empty = EMPTY;
    return room;
  }, 1520);
  CHECK(third.share() > 90);  // whoever is hidden behind one is soon hidden behind another
  CHECK(third.left == 0);
  const Sum visit = over("one asleep, somebody looks after them", [](uint32_t seed) {
    Room room(seed, {Person(2, {A_OUT, A, {-0.3f, 2.9f, 600}, A, A_OUT}), Person(200, {B_OUT, B, {0, 2.7f, 20}, B, B_OUT}),
                     Person(400, {B_OUT, B, {0.2f, 3.1f, 60}, B, B_OUT})});
    room.persons[0].sleeps = 30;
    room.empty = EMPTY;
    return room;
  }, 630);
  CHECK(visit.share() > 97);
  CHECK(visit.left == 0);
  const Sum covered = over("one under a blanket, one comes and goes", [](uint32_t seed) {
    Room room(seed, {Person(2, {A_OUT, A, {-0.3f, 2.9f, 1000}, A, A_OUT}), Person(200, {A_OUT, A, {0.1f, 2.6f, 5}, A, A_OUT}),
                     Person(400, {A_OUT, A, {0, 2.4f, 0}, B, B_OUT}), Person(600, {B_OUT, B, {0.3f, 3.1f, 120}, B, B_OUT})});
    room.persons[0].sleeps = 30, room.persons[0].covered = 100;
    room.empty = EMPTY;
    return room;
  }, 1030);
  CHECK(covered.share() > 90);
  CHECK(covered.left == 0);
  const Sum both = over("two sit together and leave together", [](uint32_t seed) {
    return Room(seed, {Person(2, {A_OUT, A, {-0.3f, 2.9f, 150}, B, B_OUT}), Person(5, {A_OUT, A, {0.2f, 2.9f, 147}, B, B_OUT})});
  }, 200);
  CHECK(both.share() > 90);
  CHECK(both.left == 0);  // nobody is still there
  const Sum small = over("two walk up and down, then leave", [](uint32_t seed) {
    std::vector<Stop> one{A_OUT, A}, other{A_OUT, A};
    for (int i = 0; i < 12; i++) {
      one.push_back({-0.9f, 2.3f, 1}), one.push_back({-0.1f, 2.5f, 1});
      other.push_back({-0.2f, 3.2f, 1}), other.push_back({-0.8f, 3.4f, 1.5f});
    }
    one.push_back(A), one.push_back(A_OUT), other.push_back(A), other.push_back(A_OUT);
    Room room(seed, {Person(2, one), Person(7, other)});
    room.empty = EMPTY;
    return room;
  }, 75);
  CHECK(small.share() > 90);  // who walks about has not settled there
  CHECK(small.left == 0);
  const Sum behind = over("one comes in behind another's back", [](uint32_t seed) {
    Room room(seed, {Person(2, {A_OUT, A, {0.5f, 2, 12}, {-0.4f, 1.8f, 1}, {0.5f, 2, 1}, {-0.4f, 1.8f, 1}, {0.5f, 2, 35}, A, A_OUT}, 0.5f),
                     Person(18, {B_OUT, B, {0.6f, 3.4f, 50}, B, B_OUT}, 0.5f)});
    room.persons[1].share = 0.35f;
    return room;
  }, 90);
  CHECK_ON_WALL(behind.share() > 97);
  CHECK(behind.left == 0);
  const Sum passing = over("two pass each other", [](uint32_t seed) {
    return Room(seed, {Person(2, {A_OUT, A, {0, 3.4f, 0}, B, B_OUT}, 0.7f), Person(2, {B_OUT, B, {0.3f, 2.7f, 0}, A, A_OUT}, 0.7f)});
  }, 16);
  CHECK(passing.share() > 96);
  const Sum desk = over("one at a desk, one walks past", [](uint32_t seed) {
    return Room(seed, {Person(2, {B_OUT, B, {0.4f, 0.6f, 60}, B, B_OUT}), Person(25, {A_OUT, A, {0, 1.7f, 2}, {1, 3, 0}, B, B_OUT})});
  }, 90);
  CHECK(desk.share() > 97);
  CHECK(desk.left == 0);
}

static void three() {
  const Sum s = over("three, who come one after another", [](uint32_t seed) {
    return Room(seed, {Person(2, {A_OUT, A, {-0.8f, 1.8f, 45}, A, A_OUT}), Person(9, {A_OUT, A, {1, 2, 45}, B, B_OUT}),
                       Person(16, {B_OUT, B, {0.2f, 3.6f, 20}, B, B_OUT})});
  }, 75);
  CHECK(s.share() > 97);
  CHECK(s.left == 0);
}

// So many people who go where they like, but don't stand closer together than 0.8 m.
static Room anybody(uint32_t seed, int people) {
  Random r(seed * 7919 + people);
  std::vector<Stop> taken;
  auto stop = [&](float stay) {
    for (int i = 0; i < 40; i++) {
      const Stop a{r.between(LEFT + 0.4f, RIGHT - 0.4f), r.between(0.6f, FAR - 0.4f), stay};
      if (std::none_of(taken.begin(), taken.end(), [&a](const Stop &b) { return hypotf(a.x - b.x, a.y - b.y) < 0.8f; })) {
        if (stay > 0)
          taken.push_back(a);
        return a;
      }
    }
    return Stop{0, 2};
  };
  std::vector<Person> persons;
  for (int i = 0; i < people; i++) {
    const bool in = r.uniform() < 0.5f, out = r.uniform() < 0.5f;
    std::vector<Stop> way{in ? A_OUT : B_OUT, in ? A : B};
    for (int n = 1 + static_cast<int>(4 * r.uniform()); n > 0; n--) {
      const bool long_stay = r.uniform() < 0.5f;
      way.push_back(stop(r.uniform() < 0.3f ? 0 : r.between(1, long_stay ? 30 : 6)));
    }
    way.push_back(out ? A : B);
    way.push_back(out ? A_OUT : B_OUT);
    persons.emplace_back(r.between(2, 25), way, r.between(0.6f, 1.3f));
  }
  return Room(seed, persons);
}

static void many() {
  const char *const names[] = {"two, anywhere", "three, anywhere", "four, anywhere"};
  const double least[] = {97, 95, 92};
  for (int i = 0; i < 3; i++) {
    const Sum s = over(names[i], [i](uint32_t seed) { return anybody(seed, i + 2); }, 0, true, 60);
    CHECK(s.share() > least[i]);
    CHECK(s.left == 0);
  }
}

// Doors nobody has drawn: after a dozen visits the tracker knows them, and what
// it has learned survives a restart. People are seen before they come in, so
// what it knows lies up to a metre outside.
static void doors() {
  Watch w;
  Room room(7, {});
  room.mount = mount;
  for (int i = 0; i < 16; i++) {
    const float t = 2 + 25 * i;
    room.persons.push_back(i % 2 ? Person(t, {A_OUT, A, {0, 2, 5}, B, B_OUT}) : Person(t, {B_OUT, B, {0, 2, 5}, A, A_OUT}));
  }
  w.run(room, 25 * 16 + 10, settings(false, false));
  CHECK(w.tracker.s.has_doors);
  CHECK(w.tracker.count_visits() >= 12 && w.tracker.count_visits() <= 16);
  int a = 0, b = 0, elsewhere = 0;
  for (int c = 0; c < 16; c++) {
    for (int r = 0; r < 20; r++) {
      const float x = 4 - 0.5f * c - 0.25f - to_map(mount), y = 0.5f * r + 0.25f;
      if (!w.tracker.s.doors.cell(c, r))
        continue;
      const bool at_a = hypotf(x - LEFT, y - 3) < 1.2f, at_b = hypotf(x - 1, y - FAR) < 1.2f;
      a += at_a, b += at_b, elsewhere += !at_a && !at_b;
    }
  }
  CHECK(a > 0 && b > 0 && elsewhere == 0);
  people::Tracker next;
  memcpy(next.visits, w.tracker.visits, sizeof(next.visits));
  next.find_doors();
  CHECK(next.s.has_doors && memcmp(next.s.doors.b, w.tracker.s.doors.b, sizeof(next.s.doors.b)) == 0);
}

// Nonsense from the radar must not break anything.
static void rubbish() {
  Random r(3);
  people::Tracker t;
  t.reset();
  people::Point p[people::MAX_POINTS];
  for (int f = 1; f < 4000; f++) {
    const int n = static_cast<int>(r.uniform() * (people::MAX_POINTS + 1)), moving = static_cast<int>(r.uniform() * (n + 1));
    for (int i = 0; i < n; i++)
      p[i] = {r.between(0, 16.4f), r.between(-1.64f, 1.64f), r.between(-1.64f, 1.64f), r.between(-5.1f, 5.1f), r.uniform() < 0.1f ? 0 : r.between(0, 60000)};
    t.step(p, moving, n - moving, f % 10 == 0);
    for (const people::Track &a : t.t)
      CHECK(!a.used || (std::isfinite(a.x) && std::isfinite(a.y) && std::isfinite(a.vx) && std::isfinite(a.vy)));
  }
}

int main(int count, char **words) {
  table = count == 2;
  if (count == 4) {
    if (!change.read(words[2], words[3]))
      return 2;
  } else if (count == 3) {
    shown = words[1];
    shown_room = atoi(words[2]);
  }
  for (const uint8_t m : {people::WALL, people::LEFT_CORNER, people::RIGHT_CORNER}) {
    mount = m;
    if (table || shown_room >= 0)
      printf("The sensor hangs %s:\n", m == people::WALL ? "on a wall" : m == people::LEFT_CORNER ? "in the left corner" : "in the right corner");
    nobody();
    one();
    two();
    three();
    many();
    if (shown_room < 0)
      doors();
  }
  if (shown_room >= 0)
    return 0;
  rubbish();
  if (failures)
    printf("%d failed\n", failures);
  return failures ? 1 : 0;
}
