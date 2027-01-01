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
  uint8_t interference[40]{};
  uint32_t now{1000};
  std::map<uint8_t, GhostTracks::Target> people;
  int wiggle{0};

  void mark(int col, int row) { this->interference[2 * row + col / 8] |= 0x80 >> (col % 8); }
  // In the cell x -100 to -50, y 200 to 250 cm.
  void switch_on_the_fan(uint32_t timeout = 10 * MINUTE) {
    this->mark(9, 4);
    this->tracks.set_interference_timeout(timeout);
  }

  int report() {
    this->now += REPORT_MS;
    std::vector<GhostTracks::Target> targets;
    for (const auto &person : this->people)
      targets.push_back(person.second);
    return this->tracks.report(targets.data(), targets.size(), this->interference, this->now);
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
  // The same while the radar takes the fan for them: points of it in every other report.
  int64_t ghost_on_the_fan_after(uint32_t ms) {
    const uint32_t start = this->now;
    while (this->now - start < ms) {
      auto &p = this->people[0];
      p = {0, (int16_t) (-75 + this->wiggle % 3 * 10), 225, (int16_t) (this->wiggle % 2 ? 0 : 20), p.bed};
      this->wiggle++;
      if (this->report() >= 0)
        return this->now - start;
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
  room.switch_on_the_fan(0);
  CHECK(!room.tracks.enabled());
  room.appear(0, 0, 225);
  room.lose(0);
  CHECK(room.ghost_after(60 * MINUTE) < 0);
  CHECK(room.ghost_on_the_fan_after(60 * MINUTE) < 0);
  room.tracks.set_still_timeout(MINUTE);
  CHECK(room.tracks.enabled());
  GhostTracks another;
  another.set_interference_timeout(2 * MINUTE);
  CHECK(another.enabled());
  CHECK(room.tracks.still_timeout() == MINUTE && another.interference_timeout() == 2 * MINUTE);
}

// The interference grid is looked at only for its own timeout.
static void grid_not_needed() {
  const GhostTracks::Target target = {0, -75, 225, 0};
  const uint8_t *unreadable = reinterpret_cast<const uint8_t *>(8);
  GhostTracks tracks;
  tracks.set_still_timeout(MINUTE);
  for (uint32_t now = 1000; now < MINUTE; now += REPORT_MS)
    CHECK(tracks.report(&target, 1, unreadable, now) < 0);
}

// Somebody has walked away from a fan, and their track has stayed on it. It never looks still.
static void held_by_a_fan() {
  for (uint32_t before : {0u, 300000u}) {
    Room room;
    room.now = 1000 - before;  // millis() wraps round on the way
    room.switch_on_the_fan();
    room.appear(0, 0, 100);
    room.stand(0, 11 * MINUTE);
    CHECK(about(room.ghost_on_the_fan_after(20 * MINUTE), 10 * MINUTE));
    CHECK(room.report() == 0);  // nothing was sent: it stays due
    // The command was lost: not again with the next report, but after the same time.
    for (int i = 0; i < 5; i++) {
      room.tracks.deleting(0);
      CHECK(about(room.ghost_on_the_fan_after(20 * MINUTE), 10 * MINUTE));
    }
  }
}

// Or it has stayed near the fan, where a stray point now and then is enough for the radar.
static void held_near_a_fan() {
  for (int gap : {150, 151}) {
    Room room;
    room.switch_on_the_fan();
    room.appear(0, -50 + gap, 225);
    room.stand(0, 11 * MINUTE);
    room.lose(0);
    if (gap > 150) {
      CHECK(room.ghost_after(60 * MINUTE) < 0);
      continue;
    }
    for (int i = 0; i < 3; i++) {
      CHECK(about(room.ghost_after(20 * MINUTE), 10 * MINUTE));
      CHECK(room.tracks.describe(0) == "Track 0: nothing but interference for 600 s, last here (x 100, y 225 cm)");
      room.tracks.deleting(0);
    }
    CHECK(room.ghost_after(60 * MINUTE) < 0);
  }
}

// What the documentation says about 1h: these two stay for 8 hours, in one report out of hundreds the radar sees them move.
static void somebody_at_a_fan() {
  const struct {
    int gap;
    uint32_t every;
  } people[] = {{40, 5 * MINUTE}, {100, 13 * MINUTE}};
  for (const auto &person : people) {
    Room room;
    room.switch_on_the_fan(60 * MINUTE);
    room.appear(0, -50 + person.gap, 225);
    for (uint32_t t = 0; t < 8 * 60 * MINUTE; t += person.every) {
      room.lose(0);
      CHECK(room.ghost_after(person.every) < 0);
      room.stand(0, REPORT_MS);
    }
  }
  // Somebody does something to it, and steps back after a while.
  Room room;
  room.switch_on_the_fan(60 * MINUTE);
  room.appear(0, 0, 225);
  for (int i = 0; i < 8; i++) {
    CHECK(room.ghost_on_the_fan_after(55 * MINUTE) < 0);
    room.people[0] = {0, 0, 225, 30};
    CHECK(room.report() < 0);
  }
}

// In a bed they may lie still beside a fan all night: that is what still_timeout is for.
static void in_bed_beside_a_fan() {
  Room room;
  room.switch_on_the_fan();
  room.appear(0, 0, 225);
  room.people[0].bed = true;
  room.lose(0);
  CHECK(room.ghost_after(60 * MINUTE) < 0);
  CHECK(room.ghost_on_the_fan_after(60 * MINUTE) < 0);
  room.people[0].bed = false;
  CHECK(about(room.ghost_on_the_fan_after(20 * MINUTE), 10 * MINUTE));
}

// Both are set: the first one that runs out, and the log says which.
static void two_timeouts() {
  for (uint32_t still : {5 * MINUTE, 30 * MINUTE}) {
    Room room;
    room.switch_on_the_fan();
    room.tracks.set_still_timeout(still);
    room.appear(0, 0, 225);
    room.lose(0);
    CHECK(about(room.ghost_after(40 * MINUTE), std::min(still, 10 * MINUTE)));
    CHECK(room.tracks.describe(0) == (still < 10 * MINUTE
                                          ? "Track 0: nobody seen for 300 s, last here (x 0, y 225 cm)"
                                          : "Track 0: nothing but interference for 600 s, last here (x 0, y 225 cm)"));
  }
}

// Each of the 320 cells, with people who move in it, 25 and 26 cm beside it, and 25.5 cm from its corner.
static void every_cell() {
  for (int row = 0; row < 20; row++) {
    for (int col = 0; col < 16; col++) {
      Room room;
      room.mark(col, row);
      room.tracks.set_interference_timeout(10000);
      const int16_t right = 400 - 50 * col, left = right - 50, near = 50 * row, far = near + 50;  // column 0 is at x = +4 m
      const int16_t x = left + 25, y = near + 25;
      const int16_t places[10][2] = {{x, y},
                                     {(int16_t) (right + 25), y},
                                     {(int16_t) (left - 25), y},
                                     {x, (int16_t) (near - 25)},
                                     {x, (int16_t) (far + 25)},
                                     {(int16_t) (right + 26), y},
                                     {(int16_t) (left - 26), y},
                                     {x, (int16_t) (near - 26)},
                                     {x, (int16_t) (far + 26)},
                                     {(int16_t) (right + 18), (int16_t) (far + 18)}};
      std::vector<int> deleted;
      for (int i = 0; i < 26; i++) {  // 14 until the first one is due, and one report for each
        for (uint8_t slot = 0; slot < 10; slot++)
          room.people[slot] = {slot, places[slot][0], places[slot][1], (int16_t) (10 + i)};
        const int slot = room.report();
        if (slot >= 0) {
          deleted.push_back(slot);
          room.tracks.deleting(slot);
        }
      }
      CHECK(deleted == std::vector<int>({0, 1, 2, 3, 4}));
    }
  }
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
  // The same on a fan, where the time doesn't run from the last sign of life.
  for (int how = 0; how < 2; how++) {
    Room room;
    room.switch_on_the_fan();
    room.appear(0, -75, 225);
    CHECK(room.ghost_on_the_fan_after(9 * MINUTE) < 0);
    if (how == 0) {
      room.people.clear();
      CHECK(room.report() < 0);
    } else {
      room.now += GhostTracks::GAP_MS;
    }
    CHECK(about(room.ghost_on_the_fan_after(20 * MINUTE), 10 * MINUTE));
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
  tracks.set_interference_timeout(5000);
  uint8_t grid[40];
  for (auto &byte : grid)
    byte = random() & random();
  uint32_t now = random();
  for (int i = 0; i < 300000; i++) {
    GhostTracks::Target targets[12];
    const size_t count = random() % 13;
    for (auto &t : targets) {
      t.slot = random() % 4 ? random() % 10 : random();
      t.x = random() % 3 ? (int) (random() % 800) - 400 : random();
      t.y = random() % 3 ? random() % 1000 : random();
      t.speed = random() % 3 ? 0 : random();
      t.bed = random() % 5 == 0;
    }
    now += random() % 5 ? REPORT_MS : random();
    const int slot = tracks.report(targets, count, grid, now);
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
      {"grid not needed", grid_not_needed},
      {"held by a fan", held_by_a_fan},
      {"held near a fan", held_near_a_fan},
      {"somebody at a fan", somebody_at_a_fan},
      {"in bed beside a fan", in_bed_beside_a_fan},
      {"two timeouts", two_timeouts},
      {"every cell", every_cell},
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
