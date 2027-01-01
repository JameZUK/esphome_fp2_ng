// Tests components/aqara_fp2_people_tracker/people_counter.h: when the radar
// stops sending, nobody knows how many people there are until it sends points
// again. Silence is not an empty room. test_people_tracker.py compiles and starts
// it.

#include <algorithm>
#include <cstdio>

#include "people_counter.h"
#include "pretend_people.h"

using namespace pretend;
using Counter = people::PeopleCounter;

constexpr float STIRRED = 60;  // s, in which somebody who sits there has surely moved a little

static int failures = 0;
#define CHECK(condition) \
  do { \
    if (!(condition)) { \
      printf("  %s:%d: failed: %s, the count is %d\n", __FILE__, __LINE__, #condition, radar.counter.count()); \
      failures++; \
    } \
  } while (0)

// A radar in front of one person, who sits there until the end.
struct Radar {
  Room room{5, {Person(2, {{LEFT - 0.7f, 3}, {LEFT + 0.2f, 3}, {-0.3f, 2.5f, 900}})}};
  Counter counter;
  uint32_t now{1000};    // ms
  uint32_t number{0};    // of its last frame, counted since its start
  uint32_t started{0};   // so many frames after the person's first one; every tenth of both is a look for people who keep still

  void restarts() {
    this->started = (this->started + this->number + 9) / 10 * 10;
    this->number = 0;
  }
  void sends(float seconds) {
    for (const uint32_t until = this->now + static_cast<uint32_t>(seconds * 1000); this->now < until; this->now += Counter::FRAME_MS) {
      Frame p = this->room.frame(this->started + ++this->number);
      const uint16_t moving = p.moving.size(), still = p.still.size();
      p.moving.insert(p.moving.end(), p.still.begin(), p.still.end());
      this->counter.on_points({this->number, moving, still, p.moving.data()}, this->now);
    }
  }
  // True: it never said that the room is empty.
  bool is_silent(float seconds) {
    bool right = true;
    for (const uint32_t until = this->now + static_cast<uint32_t>(seconds * 1000); this->now < until; this->now += 10) {
      this->counter.check(this->now);
      right &= this->counter.count() != 0;
    }
    this->number += static_cast<uint32_t>(seconds / people::FRAME);
    return right;
  }
  int who() const {
    for (const people::Track &a : this->counter.tracker.t) {
      if (this->counter.tracker.counts(a))
        return a.id;
    }
    return 0;
  }
};

int main() {
  Radar radar;
  CHECK(radar.counter.count() == Counter::UNKNOWN);
  radar.sends(0.3f);
  CHECK(radar.counter.count() == 0);
  radar.sends(20);
  CHECK(radar.counter.count() == 1);

  // It restarts by itself, and the component says so at its first heartbeat.
  CHECK(radar.is_silent(2) && radar.counter.count() == 1);
  radar.counter.on_radar_lost();
  CHECK(radar.counter.count() == Counter::UNKNOWN);
  CHECK(radar.is_silent(60) && radar.counter.count() == Counter::UNKNOWN);
  radar.restarts();
  radar.sends(0.3f);
  CHECK(radar.counter.count() == 0);
  radar.sends(STIRRED);
  CHECK(radar.counter.count() == 1);  // once they have stirred

  // Its points stop, and nobody says why.
  CHECK(radar.is_silent(60) && radar.counter.count() == Counter::UNKNOWN);
  radar.sends(STIRRED);
  CHECK(radar.counter.count() == 1);

  // Some frames get lost on the way: that is still the same person.
  const int who = radar.who();
  for (int i = 1; i <= 15; i++) {
    radar.number += i, radar.now += i * Counter::FRAME_MS;
    radar.sends(1.5f);
    CHECK(radar.counter.count() == 1 && radar.who() == who);
  }

  // It counts its frames from the start again, before anybody could say that it
  // restarted.
  radar.restarts();
  radar.sends(0.3f);
  CHECK(radar.counter.count() == 0);
  radar.sends(STIRRED);
  CHECK(radar.counter.count() == 1);
  return failures ? 1 : 0;
}
