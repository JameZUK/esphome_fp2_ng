// Runs components/light_check/rule.h against made-up visits.
// test_light_check.py compiles and starts it.

#include <cstdio>
#include <random>
#include <string>
#include <vector>

#include "rule.h"

using esphome::light_check::Rule;
using Presence = Rule::Presence;
using Result = Rule::Result;

static int failures = 0;
#define CHECK(condition) \
  do { \
    if (!(condition)) { \
      printf("  %s:%d: failed: %s\n", __FILE__, __LINE__, #condition); \
      failures++; \
    } \
  } while (0)

static constexpr uint32_t MINUTE = 60000;

// A room with a lamp. The light sensor shows a change up to 1.8 s late.
struct Room {
  Rule check;
  uint32_t now;
  bool somebody{false};
  bool known{true};  // does the presence sensor have a value?
  float daylight{2}, lamp{0}, shown{2};
  uint32_t shown_at{0};
  std::vector<uint32_t> dark;  // when the light was to be switched on again
  std::vector<uint32_t> brighter, darker, gave_up;

  // Empty for long enough
  explicit Room(uint32_t start = 100000) : now(start) {
    this->check.set_empty_for(10000);
    this->check.set_rise(7);
    this->check.set_bright(12);
    this->run(15000);
  }
  void run(uint32_t ms) {
    for (uint32_t t = 0; t < ms; t += 100) {
      this->now += 100;
      if (this->now - this->shown_at >= 1800) {
        this->shown = this->daylight + this->lamp;
        this->shown_at = this->now;
      }
      const Presence presence = !this->known ? Presence::UNKNOWN : this->somebody ? Presence::ON : Presence::OFF;
      switch (this->check.update(presence, this->shown, this->now)) {
        case Result::DARK:
          this->dark.push_back(this->now);
          break;
        case Result::BRIGHTER:
          this->brighter.push_back(this->now);
          break;
        case Result::GAVE_UP:
          this->gave_up.push_back(this->now);
          break;
        case Result::DARKER:
          this->darker.push_back(this->now);
          break;
        default:
          break;
      }
    }
  }
  void nothing_happened() {
    CHECK(this->dark.empty() && this->brighter.empty() && this->darker.empty() && this->gave_up.empty());
  }
};

// The default options. The sensor has just started.
struct NewRoom : Room {
  NewRoom() { this->check = Rule{}; }
};

static void light_comes_on() {
  Room room;
  room.somebody = true;
  room.run(500);
  room.lamp = 9;
  room.run(60000);
  CHECK(room.dark.empty() && room.gave_up.empty());
  CHECK(room.brighter.size() == 1);
  CHECK(room.check.took_ms() <= 2400 && room.check.risen() == 9);
}

static void light_stays_off() {
  Room room;
  const uint32_t came = room.now;
  room.somebody = true;
  room.run(120000);
  CHECK(room.dark.size() == 3);
  for (size_t i = 0; i < room.dark.size(); i++)
    CHECK(room.dark[i] - came == 3100 + 3000 * i);
  CHECK(room.gave_up.size() == 1 && room.gave_up[0] - came == 12100);
  CHECK(room.brighter.empty());
}

static void second_attempt_works() {
  Room room;
  room.somebody = true;
  room.run(6200);
  CHECK(room.dark.size() == 2);
  room.lamp = 25;
  room.run(60000);
  CHECK(room.dark.size() == 2 && room.brighter.size() == 1 && room.gave_up.empty());
  CHECK(room.check.attempt() == 2);
}

// Once the light has been on, whoever switches it off is left in the dark.
static void switched_off_by_hand() {
  Room room;
  room.somebody = true;
  room.lamp = 25;
  room.run(5000);
  CHECK(room.brighter.size() == 1);
  room.lamp = 0;
  room.run(600000);
  CHECK(room.dark.empty() && room.brighter.size() == 1);
}

// The radar loses somebody who sits still. They get up, presence comes back,
// and they switch the light off on their way out.
static void switched_off_on_the_way_out() {
  for (const bool is_bright : {true, false}) {
    for (uint32_t after = 1000; after <= 14000; after += 100) {
      Room room;
      room.check.set_bright(is_bright ? 7 : 12);  // the light is on at 11 lx
      room.lamp = 9;
      room.run(20000);
      room.somebody = true;
      room.run(after);
      const uint32_t off = room.now;
      room.lamp = 0;
      room.run(120000);
      if (is_bright) {
        room.nothing_happened();
        continue;
      }
      // Until the sensor has seen it: 1.8 s
      CHECK(room.dark.empty() || room.dark.back() <= off + 1800);
      CHECK(room.darker.size() + room.gave_up.size() == 1 && room.brighter.empty());
    }
  }
}

// The switch at the door is faster than the radar.
static void light_was_first() {
  Room room;
  room.check.set_bright(NAN);
  room.lamp = 25;
  room.run(3000);
  room.somebody = true;
  room.run(60000);
  CHECK(room.dark.empty() && room.brighter.size() == 1 && room.check.took_ms() == 0);
}

static void bright_already() {
  {  // the light is still on from the visit before
    Room room;
    room.lamp = 25;
    room.run(30000);
    room.somebody = true;
    room.run(60000);
    room.nothing_happened();
  }
  {  // by day no light is needed
    Room room;
    room.daylight = 150;
    room.run(30000);
    room.somebody = true;
    room.run(60000);
    room.nothing_happened();
  }
  {  // without `bright` it is wanted by day as well
    Room room;
    room.check.set_bright(NAN);
    room.daylight = 150;
    room.run(30000);
    room.somebody = true;
    room.run(5000);
    CHECK(room.dark.size() == 1);
  }
}

// An open door lets in some light, but less than the lamp gives.
static void door_opens() {
  Room room;
  room.daylight = 0;
  room.run(15000);
  room.somebody = true;
  room.daylight = 5;
  room.run(4000);
  CHECK(room.dark.size() == 1 && room.brighter.empty());
  room.lamp = 9;
  room.run(3000);
  CHECK(room.dark.size() == 1 && room.brighter.size() == 1);
}

static void leaves_again() {
  Room room;
  room.somebody = true;
  room.run(2500);
  room.somebody = false;
  room.run(60000);
  room.nothing_happened();
  room.somebody = true;  // and the next one gets all attempts
  room.run(3500);
  room.somebody = false;
  room.run(20000);
  room.somebody = true;
  room.run(60000);
  CHECK(room.dark.size() == 4 && room.gave_up.size() == 1);
}

// The sensor loses somebody who sits in the dark on purpose, and finds them again when they move.
static void lost_while_they_sit_still() {
  for (const uint32_t lost : {100u, 10000u, 12000u, 60000u, 5 * MINUTE - 100}) {
    NewRoom room;
    room.run(6 * MINUTE);
    room.somebody = true;
    room.lamp = 25;
    room.run(5000);
    room.lamp = 0;
    room.run(MINUTE);
    CHECK(room.brighter.size() == 1);
    room.brighter.clear();
    for (int i = 0; i < 5; i++) {
      room.somebody = false;
      room.run(lost);
      room.somebody = true;
      room.run(MINUTE);
      room.nothing_happened();
    }
  }
}

static void arrives_after_five_minutes() {
  NewRoom room;
  for (size_t visit = 1; visit <= 3; visit++) {
    room.somebody = false;
    room.run(5 * MINUTE);
    room.somebody = true;
    room.run(MINUTE);
    CHECK(room.dark.size() == 3 * visit && room.gave_up.size() == visit);
  }
}

// The sensor loses somebody who has just walked in, and finds them again. The check goes on.
static void lost_at_the_door() {
  for (uint32_t lost = 500; lost < 10000; lost += 500) {
    Room room;
    room.somebody = true;
    room.run(1000);
    room.somebody = false;
    room.run(lost);
    room.nothing_happened();
    const uint32_t back = room.now;
    room.somebody = true;
    room.run(60000);
    CHECK(room.dark.size() == 3 && room.dark[0] - back == 3100 && room.gave_up.size() == 1);
  }
  Room room;  // meanwhile the light has come on
  room.somebody = true;
  room.run(1000);
  room.somebody = false;
  room.lamp = 9;
  room.run(5000);
  room.somebody = true;
  room.run(60000);
  CHECK(room.dark.empty() && room.brighter.size() == 1);
}

// They come in, leave at once, and are back before the room counts as empty.
static void back_before_the_check_has_ended() {
  {  // at dusk: it has got darker meanwhile, but nobody has switched a light off
    NewRoom room;
    room.check.set_bright(20);
    room.daylight = 15;
    room.run(6 * MINUTE);
    room.somebody = true;
    room.run(4000);
    CHECK(room.dark.size() == 1);
    room.somebody = false;
    room.daylight = 5;
    room.run(4 * MINUTE);
    CHECK(room.dark.size() == 1);
    room.somebody = true;
    room.run(MINUTE);
    CHECK(room.dark.size() == 3 && room.darker.empty() && room.gave_up.size() == 1);  // the two that were left
  }
  {  // meanwhile it has got bright enough
    NewRoom room;
    room.check.set_rise(20);
    room.run(6 * MINUTE);
    room.somebody = true;
    room.run(1000);
    room.somebody = false;
    room.daylight = 10;
    room.run(4 * MINUTE);
    room.somebody = true;
    room.run(MINUTE);
    room.nothing_happened();
  }
}

// Somebody may have been there all along, so the room must have been empty since.
static void after_a_restart() {
  for (const uint32_t unknown : {0u, 3000u, 10 * MINUTE}) {  // until the sensor has a value
    for (const uint32_t off : {0u, 5000u, 11000u, 60000u, 5 * MINUTE - 100, 5 * MINUTE}) {
      NewRoom room;
      room.known = false;
      room.run(unknown);
      room.known = true;
      room.run(off);
      room.somebody = true;
      room.run(MINUTE);
      if (off < 5 * MINUTE) {
        room.nothing_happened();
      } else {
        CHECK(room.dark.size() == 3);
      }
    }
  }
}

// While presence has no value, nobody knows: that is no absence, and its end no arrival.
static void presence_unknown() {
  for (const uint32_t unknown : {100u, 20000u, 20 * MINUTE}) {
    for (const bool was_there : {true, false}) {
      for (const uint32_t off : {0u, 5 * MINUTE - 100, 5 * MINUTE}) {
        NewRoom room;
        room.run(6 * MINUTE);
        room.somebody = was_there;
        room.lamp = was_there ? 25 : 0;
        room.run(MINUTE);
        room.lamp = 0;
        room.run(6000);
        room.brighter.clear();
        room.known = false;
        room.run(unknown);
        room.known = true;
        room.somebody = false;
        room.run(off);
        room.somebody = true;
        room.run(MINUTE);
        if (off < 5 * MINUTE) {
          room.nothing_happened();
        } else {
          CHECK(room.dark.size() == 3);
        }
      }
    }
  }
  Room room;  // in the middle of a check
  room.somebody = true;
  room.run(4000);
  CHECK(room.dark.size() == 1);
  room.known = false;
  room.run(20000);
  room.known = true;
  room.run(MINUTE);
  CHECK(room.dark.size() == 1 && room.gave_up.empty());
}

static void no_light_sensor() {
  for (int how = 0; how < 2; how++) {
    Room room;
    room.somebody = true;
    if (how == 1)
      room.run(1000);
    for (int i = 0; i < 1000; i++)
      CHECK(room.check.update(Presence::ON, NAN, room.now += 100) == Result::NOTHING);
    room.run(60000);  // its values come back, in the middle of the visit
    room.nothing_happened();
  }
}

static void options() {
  Room room;
  room.check.set_wait(1000);
  room.check.set_attempts(10);
  room.somebody = true;
  room.run(60000);
  CHECK(room.dark.size() == 10 && room.gave_up.size() == 1);

  NewRoom any;  // every time presence comes on
  any.check.set_empty_for(0);
  any.run(100);
  for (size_t visit = 1; visit <= 3; visit++) {
    any.somebody = true;
    any.run(MINUTE);
    CHECK(any.dark.size() == 3 * visit);
    any.somebody = false;
    any.run(100);
  }
}

static void millis_wraps_round() {
  for (uint32_t before = 0; before < 40000; before += 700) {
    Room room(0u - before);
    room.somebody = true;
    room.run(30000);
    CHECK(room.dark.size() == 3 && room.gave_up.size() == 1);
    room.somebody = false;
    room.run(20000);
    room.somebody = true;
    room.lamp = 20;
    room.run(30000);
    CHECK(room.dark.size() == 3 && room.brighter.size() == 1);
  }
  NewRoom room;  // nobody is there for 50 days: millis() says a minute
  room.run(6 * MINUTE);
  room.now -= 5 * MINUTE;
  room.run(1000);
  room.somebody = true;
  room.run(MINUTE);
  CHECK(room.dark.size() == 3);
}

// Never more than the attempts of one arrival, and none without somebody there.
static void random_days() {
  std::mt19937 random(1);
  Room room;
  uint32_t arrivals = 0, off = 15000;
  for (int i = 0; i < 20000; i++) {
    const bool was_there = room.known && room.somebody;
    if (random() % 4 == 0)
      room.somebody = !room.somebody;
    if (random() % 10 == 0 || !room.known)
      room.known = random() % 2 == 0;
    if (!room.known)
      off = 0;
    if (room.known && room.somebody && !was_there) {
      arrivals += off >= 10000;
      off = 0;
    }
    if (random() % 3 == 0)
      room.lamp = random() % 2 * (random() % 40);
    if (random() % 20 == 0)
      room.daylight = random() % 60;
    const size_t before = room.dark.size();
    const uint32_t ms = 100 * (random() % 200);
    room.run(ms);
    if (room.known && !room.somebody)
      off += ms;
    CHECK((room.known && room.somebody) || room.dark.size() == before);
    CHECK(room.dark.size() <= 3 * arrivals);
    CHECK(room.brighter.size() + room.darker.size() + room.gave_up.size() <= arrivals);
  }
  CHECK(room.dark.size() > 100);
}

int main() {
  const struct {
    const char *name;
    void (*run)();
  } tests[] = {
      {"light comes on", light_comes_on},
      {"light stays off", light_stays_off},
      {"second attempt works", second_attempt_works},
      {"switched off by hand", switched_off_by_hand},
      {"switched off on the way out", switched_off_on_the_way_out},
      {"light was first", light_was_first},
      {"bright already", bright_already},
      {"door opens", door_opens},
      {"leaves again", leaves_again},
      {"lost while they sit still", lost_while_they_sit_still},
      {"arrives after five minutes", arrives_after_five_minutes},
      {"lost at the door", lost_at_the_door},
      {"back before the check has ended", back_before_the_check_has_ended},
      {"after a restart", after_a_restart},
      {"presence unknown", presence_unknown},
      {"no light sensor", no_light_sensor},
      {"options", options},
      {"millis wraps round", millis_wraps_round},
      {"random days", random_days},
  };
  for (const auto &test : tests) {
    const int before = failures;
    test.run();
    printf("%s %s\n", failures == before ? "ok    " : "FAILED", test.name);
  }
  return failures != 0;
}
