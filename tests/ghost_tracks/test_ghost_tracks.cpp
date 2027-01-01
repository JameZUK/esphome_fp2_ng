// Runs components/aqara_fp2/ghost_tracks.h against made-up target reports.
// test_ghost_tracks.py compiles and starts it.

#include <cstdio>
#include <map>
#include <random>
#include <vector>

#include "ghost_tracks.h"

using esphome::aqara_fp2::GhostTracks;

static int failures = 0;
#define CHECK(condition) \
  do { \
    if (!(condition)) { \
      printf("  %s:%d: failed: %s\n", __FILE__, __LINE__, #condition); \
      failures++; \
    } \
  } while (0)

static const uint32_t REPORT_MS = 745;
static const uint32_t MINUTE = 60 * 1000;

// People as the radar reports them.
struct Room {
  GhostTracks tracks;
  uint32_t now{1000};
  std::map<uint8_t, GhostTracks::Target> people;
  int wiggle{0};

  int report() {
    this->now += REPORT_MS;
    std::vector<GhostTracks::Target> targets;
    for (const auto &person : this->people)
      targets.push_back(person.second);
    return this->tracks.report(targets.data(), targets.size(), this->now);
  }
  void appear(uint8_t slot, int16_t x, int16_t y) {
    this->people[slot] = {slot, x, y, 40};
    this->report();
  }
  // Stays there, and moves a little all the time.
  void stand(uint8_t slot, uint32_t ms) {
    for (uint32_t t = 0; t < ms; t += REPORT_MS) {
      this->people[slot].speed = 10 + ++this->wiggle % 7;
      CHECK(this->report() < 0);
    }
  }
  // The radar gets no points of them.
  void lose(uint8_t slot) { this->people[slot].speed = 0; }

  // Milliseconds until a track is to be deleted, or -1 if none is within `ms`.
  int64_t ghost_after(uint32_t ms, int slot = 0) {
    const uint32_t start = this->now;
    while (this->now - start < ms) {
      const int ghost = this->report();
      if (ghost >= 0) {
        CHECK(ghost == slot);
        return this->now - start;
      }
    }
    return -1;
  }
};

// To within two reports.
static bool about(int64_t ms, int64_t expected) {
  return ms >= expected - 2 * (int64_t) REPORT_MS && ms <= expected + 2 * (int64_t) REPORT_MS;
}

// Somebody the radar would keep for ever. A sign of life every 20 minutes is enough.
static void still_timeout() {
  Room room;
  room.tracks.set_still_timeout(30 * MINUTE);
  room.appear(0, 0, 220);
  for (int i = 0; i < 3; i++) {
    room.stand(0, 2000);
    room.lose(0);
    CHECK(room.ghost_after(20 * MINUTE) < 0);
  }
  room.stand(0, 2000);
  room.lose(0);
  CHECK(about(room.ghost_after(40 * MINUTE), 30 * MINUTE));
  CHECK(room.tracks.describe(0) == "Track 0: nobody seen for 1800 s, last here (x 0, y 220 cm)");
}

static void signs_of_life() {
  const struct {
    int16_t x, y, speed;
    bool alive;
  } cases[] = {{1, 0, 0, true}, {0, -1, 0, true}, {0, 0, 7, true}, {0, 0, 40, false}, {0, 0, 0, false}};
  for (const auto &c : cases) {
    Room room;
    room.tracks.set_still_timeout(10 * MINUTE);
    room.appear(0, 100, 200);  // with speed 40, which an excluded cell repeats
    CHECK(room.ghost_after(6 * MINUTE) < 0);
    room.people[0] = {0, (int16_t) (100 + c.x), (int16_t) (200 + c.y), c.speed};
    CHECK(about(room.ghost_after(20 * MINUTE), (c.alive ? 10 : 4) * MINUTE));
  }
}

static void off_by_default() {
  Room room;
  CHECK(!room.tracks.enabled());
  room.appear(0, 0, 100);
  room.lose(0);
  CHECK(room.ghost_after(60 * MINUTE) < 0);
  room.tracks.set_still_timeout(MINUTE);
  CHECK(room.tracks.enabled());
}

// Somebody else gets the slot, and sits down on the very same spot. The time starts anew for them.
static void slot_used_again() {
  for (int how = 0; how < 2; how++) {
    Room room;
    room.tracks.set_still_timeout(10 * MINUTE);
    room.appear(0, 100, 200);
    room.lose(0);
    CHECK(room.ghost_after(9 * MINUTE) < 0);
    if (how == 0) {  // after a report without the slot
      const GhostTracks::Target same = room.people[0];
      room.people.clear();
      CHECK(room.report() < 0);
      room.people[0] = same;
    } else {  // after a restart of the radar, or a while in which it had nobody to report
      room.now += GhostTracks::GAP_MS;
    }
    CHECK(about(room.ghost_after(20 * MINUTE), 10 * MINUTE));
  }
}

// Asked for again with each report while the track is there, but only three times, and then not before the next sign of life.
static void lost_commands() {
  Room room;
  room.tracks.set_still_timeout(10 * MINUTE);
  room.appear(0, 0, 100);
  for (int i = 0; i < 2; i++) {
    room.stand(0, 2000);
    room.lose(0);
    CHECK(about(room.ghost_after(20 * MINUTE), 10 * MINUTE));
    CHECK(room.report() == 0);  // nothing was sent: it stays due
    for (int k = 0; k < 3; k++) {
      CHECK(room.report() == 0);
      room.tracks.deleting(0);
    }
    CHECK(room.ghost_after(60 * MINUTE) < 0);
  }
}

static void two_people() {
  Room room;
  room.tracks.set_still_timeout(10 * MINUTE);
  room.appear(3, -200, 150);
  room.appear(7, 0, 100);
  room.lose(3);
  room.lose(7);
  CHECK(about(room.ghost_after(20 * MINUTE, 3), 10 * MINUTE));
  CHECK(room.report() == 3);  // one at a time
  for (int i = 0; i < 3; i++)
    room.tracks.deleting(3);
  CHECK(room.report() == 7);  // the first one can't be deleted: it doesn't stand in the way
  room.stand(7, 2000);        // and only the one in this slot shows a sign of life
  room.lose(7);
  CHECK(about(room.ghost_after(20 * MINUTE, 7), 10 * MINUTE));
}

static void millis_wraps_round() {
  for (uint32_t before : {1000u, 5000u, 300000u}) {
    Room room;
    room.now = 0u - before;
    room.tracks.set_still_timeout(10 * MINUTE);
    room.appear(0, 0, 100);
    room.lose(0);
    CHECK(about(room.ghost_after(20 * MINUTE), 10 * MINUTE));
  }
}

// Whatever arrives, it stays within its memory and asks only for a slot in the report.
static void nonsense() {
  std::mt19937 random(1);
  GhostTracks tracks;
  tracks.set_still_timeout(10000);
  uint32_t now = random();
  for (int i = 0; i < 300000; i++) {
    GhostTracks::Target targets[12];
    const size_t count = random() % 13;
    for (auto &t : targets) {
      t.slot = random() % 4 ? random() % 10 : random();
      t.x = random() % 3 ? (int) (random() % 800) - 400 : random();
      t.y = random() % 3 ? random() % 1000 : random();
      t.speed = random() % 3 ? 0 : random();
    }
    now += random() % 5 ? REPORT_MS : random();
    const int slot = tracks.report(targets, count, now);
    bool found = slot == -1;
    for (size_t k = 0; k < count; k++)
      found |= targets[k].slot == slot;
    CHECK(found && slot < 10);
    if (slot >= 0)
      tracks.deleting(slot);
  }
}

int main() {
  const struct {
    const char *name;
    void (*run)();
  } tests[] = {
      {"still timeout", still_timeout},
      {"signs of life", signs_of_life},
      {"off by default", off_by_default},
      {"slot used again", slot_used_again},
      {"lost commands", lost_commands},
      {"two people", two_people},
      {"millis wraps round", millis_wraps_round},
      {"nonsense", nonsense},
  };
  for (const auto &test : tests) {
    const int before = failures;
    test.run();
    printf("%s %s\n", failures == before ? "ok    " : "FAILED", test.name);
  }
  return failures != 0;
}
