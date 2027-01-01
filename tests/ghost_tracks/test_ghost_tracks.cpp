// Runs components/aqara_fp2/ghost_tracks.h against made-up target reports.
// test_ghost_tracks.py compiles and starts it.

#include <cmath>
#include <cstdio>
#include <map>
#include <random>
#include <string>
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
  uint8_t entrance[40]{}, interference[40]{};
  uint32_t now{1000};
  std::map<uint8_t, GhostTracks::Target> people;
  int wiggle{0};
  std::vector<std::string> log;  // what log_only said

  static void mark(uint8_t *grid, int col, int row) { grid[2 * row + col / 8] |= 0x80 >> (col % 8); }
  // In the cell x -100 to -50, y 200 to 250 cm.
  void switch_on_the_fan(uint32_t timeout = 10 * MINUTE, bool log_only = false) {
    mark(this->interference, 9, 4);
    this->tracks.set_interference_timeout(timeout, log_only);
  }

  int report() {
    this->now += REPORT_MS;
    std::vector<GhostTracks::Target> targets;
    for (const auto &person : this->people)
      targets.push_back(person.second);
    const int ghost = this->tracks.report(targets.data(), targets.size(), this->entrance, this->interference, this->now);
    this->log.insert(this->log.end(), this->tracks.notes.begin(), this->tracks.notes.end());
    return ghost;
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
  // Walks there, at 0.8 m/s unless the step per report is given.
  void walk(uint8_t slot, int16_t x, int16_t y, int step = 60) {
    auto &p = this->people[slot];
    const int x0 = p.x, y0 = p.y;
    const int steps = std::max(1, (int) std::lround(std::hypot(x - x0, y - y0) / step));
    for (int i = 1; i <= steps; i++) {
      p = {slot, (int16_t) (x0 + (x - x0) * i / steps), (int16_t) (y0 + (y - y0) * i / steps), (int16_t) (80 + i)};
      CHECK(this->report() < 0);
    }
  }
  // The radar gets no points of them, and may put them somewhere else.
  void lose(uint8_t slot) { this->people[slot].speed = 0; }
  void lose(uint8_t slot, int16_t x, int16_t y) { this->people[slot] = {slot, x, y, 0}; }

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

// With an entrance: the cell x 0 to 50, y 300 to 350 cm.
struct Hall : Room {
  explicit Hall(uint32_t timeout = 30000, bool log_only = false) {
    mark(this->entrance, 7, 6);
    this->tracks.set_ghost_timeout(timeout, log_only);
  }
  // Somebody gets up, walks out, and is last seen in the door.
  void walk_out(uint8_t slot = 0) {
    this->appear(slot, 0, 100);
    this->stand(slot, 5000);
    this->walk(slot, 20, 310);
    this->lose(slot);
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
  GhostTracks another, third;
  another.set_interference_timeout(2 * MINUTE, true);
  CHECK(another.enabled());
  third.set_ghost_timeout(30000);
  CHECK(third.enabled());
  CHECK(room.tracks.still_timeout().ms == MINUTE && !room.tracks.still_timeout().log_only);
  CHECK(another.interference_timeout().ms == 2 * MINUTE && another.interference_timeout().log_only);
  CHECK(third.ghost_timeout().ms == 30000 && !third.ghost_timeout().log_only);
}

// A grid is looked at only for its own timeout, and the entrance only once that has run out.
static void grids_not_needed() {
  const uint8_t *unreadable = reinterpret_cast<const uint8_t *>(8);
  GhostTracks tracks;
  tracks.set_still_timeout(MINUTE);
  tracks.set_ghost_timeout(MINUTE);
  int16_t x = -275;  // walks to the fan
  for (uint32_t now = 1000; now < MINUTE; now += REPORT_MS) {
    const GhostTracks::Target target = {0, x, 225, (int16_t) (x < -75 ? 80 : 0)};
    CHECK(tracks.report(&target, 1, unreadable, unreadable, now) < 0);
    x = std::min(x + 50, -75);
  }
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
      Room::mark(room.interference, col, row);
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

static void walks_out() {
  Hall room;
  room.walk_out();
  CHECK(about(room.ghost_after(6 * MINUTE), 30000));
  CHECK(room.tracks.describe(0) == "Track 0: nobody seen for 30 s, last walking at the entrance (x 20, y 310 cm)");
  CHECK(room.log.empty());
  for (int step : {80, 105}) {  // and somebody in a hurry, at 1.1 and 1.4 m/s
    Hall another;
    another.appear(0, 0, 0);
    another.walk(0, 20, 315, step);
    another.lose(0);
    CHECK(about(another.ghost_after(6 * MINUTE), 30000));
  }
}

// Within reach of the entrance, and not further away.
static void just_before_the_entrance() {
  for (int gap : {25, 26}) {
    Hall room;
    room.appear(0, 20, 60);
    room.walk(0, 20, 300 - gap);
    room.lose(0);
    CHECK(gap == 25 ? about(room.ghost_after(6 * MINUTE), 30000) : room.ghost_after(6 * MINUTE) < 0);
  }
}

// The radar puts somebody who walks out back to where they last stood.
static void put_back() {
  for (int how = 0; how < 4; how++) {
    Hall room;
    if (how == 0) {
      room.walk_out();
      room.lose(0, 0, 100);
    } else if (how == 1) {  // not all at once
      room.walk_out();
      room.lose(0, 0, 160);
      CHECK(room.report() < 0);
      room.lose(0, 0, 100);
    } else {  // over 4 m, also after a moment at the door
      room.appear(0, -350, 150);
      room.stand(0, 5000);
      room.walk(0, 20, 310);
      room.stand(0, how == 2 ? 0 : 2000);
      room.lose(0, -350, 150);
    }
    CHECK(about(room.ghost_after(6 * MINUTE), 30000));
    CHECK(room.tracks.describe(0) == "Track 0: nobody seen for 30 s, last walking at the entrance (x 20, y 310 cm)");
  }
}

// The same after a few steps on the spot to open the door, but not after more of them.
static void put_back_from_the_door() {
  for (int steps : {4, 10}) {
    Hall room;
    room.appear(0, 0, 100);
    room.stand(0, 5000);
    room.walk(0, 20, 310);
    for (int i = 0; i < steps; i++) {
      room.people[0] = {0, 20, (int16_t) (i % 2 ? 310 : 275), 40};
      CHECK(room.report() < 0);
    }
    room.lose(0, 0, 100);
    CHECK(steps == 4 ? about(room.ghost_after(6 * MINUTE), 30000) : room.ghost_after(6 * MINUTE) < 0);
  }
}

// The radar puts them back in a report that still has a speed.
static void put_back_with_a_speed() {
  Hall room;
  room.appear(0, 0, 100);
  room.stand(0, 5000);
  room.walk(0, 20, 310);
  room.people[0] = {0, 0, 160, 30};
  CHECK(room.report() < 0);
  room.lose(0);
  CHECK(about(room.ghost_after(6 * MINUTE), 30000));
  CHECK(room.tracks.describe(0) == "Track 0: nobody seen for 30 s, last walking at the entrance (x 20, y 310 cm)");
}

// They really turn round: the next report shows them there too. Or they only step back from the door.
static void turns_round() {
  Hall room;
  room.appear(0, 0, 100);
  room.walk(0, 20, 310);
  room.walk(0, 0, 100);
  room.lose(0);
  CHECK(room.ghost_after(6 * MINUTE) < 0);
  Hall another;
  another.appear(0, 0, 100);
  another.walk(0, 20, 310);
  another.walk(0, 20, 250);
  another.lose(0);
  CHECK(another.ghost_after(6 * MINUTE) < 0);
}

// Nobody has been put back who has only just begun to move: the last place counts.
static void first_steps() {
  Room room;
  room.tracks.set_still_timeout(MINUTE);
  room.appear(0, 0, 100);
  room.walk(0, 0, 160);
  room.walk(0, 0, 80, 80);
  room.lose(0);
  CHECK(about(room.ghost_after(2 * MINUTE), MINUTE));
  CHECK(room.tracks.describe(0) == "Track 0: nobody seen for 60 s, last here (x 0, y 80 cm)");
}

// In an excluded cell the radar repeats the last record from outside it, speed included.
static void repeated_with_its_speed() {
  Hall room;
  room.appear(0, 0, 100);
  room.walk(0, 20, 310);
  CHECK(about(room.ghost_after(6 * MINUTE), 30000));
}

static void still_there() {
  {  // sits down in the room
    Hall room;
    room.appear(0, 20, 310);
    room.walk(0, 0, 100);
    room.lose(0);
    CHECK(room.ghost_after(6 * MINUTE) < 0);
  }
  {  // came in and stopped in the door
    Hall room;
    room.appear(0, 20, 310);
    room.lose(0);
    CHECK(room.ghost_after(6 * MINUTE) < 0);
  }
  {  // came to the door, stood there for a while and then kept still
    Hall room;
    room.appear(0, 0, 100);
    room.walk(0, 20, 310);
    room.stand(0, 3000);
    room.lose(0);
    CHECK(room.ghost_after(6 * MINUTE) < 0);
  }
  {  // moves now and then
    Hall room;
    room.appear(0, 0, 100);
    room.walk(0, 20, 310);
    for (int i = 0; i < 50; i++) {
      room.lose(0);
      CHECK(room.ghost_after(20000) < 0);
      room.stand(0, REPORT_MS);
    }
  }
}

// Somebody sits close to the entrance, and after minutes without a sign of life they shift a little towards it.
static void shifts_on_the_seat() {
  for (int shift : {25, 60}) {
    Hall room;
    room.appear(0, -40 - shift - 180, 320);
    room.walk(0, -20 - shift, 320);
    room.stand(0, 2000);
    room.lose(0);
    CHECK(room.ghost_after(4 * MINUTE) < 0);
    room.people[0] = {0, -20, 320, 16};
    CHECK(room.report() < 0);
    room.lose(0);
    CHECK(room.ghost_after(6 * MINUTE) < 0);
  }
  // They stopped at the edge of a couch, sat down at the other end, and shift back to that edge.
  Hall couch;
  couch.appear(0, -120, 320);
  couch.walk(0, -20, 320, 100);
  couch.walk(0, -80, 320);
  couch.stand(0, 7000);
  couch.lose(0);
  CHECK(couch.ghost_after(4 * MINUTE) < 0);
  couch.walk(0, -5, 320, 75);
  couch.lose(0);
  CHECK(couch.ghost_after(6 * MINUTE) < 0);
  // They get up and walk out: the seat is where that begins.
  Hall room;
  room.appear(0, -300, 320);
  room.walk(0, -120, 320);
  room.stand(0, MINUTE);
  room.lose(0);
  CHECK(room.ghost_after(4 * MINUTE) < 0);
  room.walk(0, 20, 320);
  room.lose(0);
  CHECK(about(room.ghost_after(6 * MINUTE), 30000));
}

static void no_entrance() {
  Hall room;
  std::fill(std::begin(room.entrance), std::end(room.entrance), 0);
  room.walk_out();
  CHECK(room.ghost_after(6 * MINUTE) < 0);
}

// Column 0 of the entrance is at x = +4 m, row 0 at the sensor.
static void entrance_cells() {
  for (int col = 0; col < 16; col++) {
    for (int row = 0; row < 20; row++) {
      for (int away : {0, 60}) {
        Hall room;
        std::fill(std::begin(room.entrance), std::end(room.entrance), 0);
        Room::mark(room.entrance, col, row);
        const int16_t x = 375 - 50 * col, y = 25 + 50 * row, to = x > 0 ? x - away : x + away;
        room.appear(0, to > 0 ? to - 150 : to + 150, y);
        room.walk(0, to, y);
        room.lose(0);
        CHECK(away == 0 ? about(room.ghost_after(40000), 30000) : room.ghost_after(40000) < 0);
      }
    }
  }
}

// Another person gets the slot of somebody who has walked out. They come in and stop in the door: what the other one did doesn't count for them.
static void slot_of_somebody_who_left() {
  {  // after a report without the slot
    Hall room;
    room.walk_out();
    room.people.clear();
    CHECK(room.report() < 0);
    room.appear(0, 20, 310);
    room.lose(0);
    CHECK(room.ghost_after(6 * MINUTE) < 0);
  }
  {  // after a restart of the radar, or a while in which it had nobody to report
    Hall room;
    room.appear(0, 0, 100);
    room.walk(0, 20, 235);
    room.now += GhostTracks::GAP_MS;
    room.appear(0, 20, 310);
    room.lose(0);
    CHECK(room.ghost_after(6 * MINUTE) < 0);
  }
  {  // in the very next report: nobody gets that far in so short a time
    Hall room;
    room.appear(0, 0, 100);
    room.walk(0, -300, 500);
    room.appear(0, 20, 310);
    room.stand(0, REPORT_MS);
    room.lose(0);
    CHECK(room.ghost_after(6 * MINUTE) < 0);
  }
}

// What log_only writes down, in the order of the cases: nothing is deleted.
static std::string after(const char *what, uint32_t ms, const char *rest) {
  return what + std::to_string(ms / 1000) + rest;
}
static const char *const LEFT = "Track 0: nobody seen for 30 s, last walking at the entrance (x 20, y 310 cm). Would delete it (log_only)";

static void log_seen_again() {
  Hall room(30000, true);
  room.walk_out();
  const uint32_t last = room.now;
  CHECK(room.ghost_after(155000) < 0);
  CHECK(room.log == std::vector<std::string>({LEFT}));  // once, and not in each report
  room.people[0] = {0, 30, 180, 40};
  CHECK(room.report() < 0);
  CHECK(room.log.size() == 2 && room.log[1] == after("Track 0: seen again after ", room.now - last, " s (x 30, y 180 cm)"));
  room.stand(0, MINUTE);
  CHECK(room.log.size() == 2);
  room.walk(0, 20, 310);  // and then they really leave
  room.lose(0);
  CHECK(room.ghost_after(MINUTE) < 0);
  CHECK(room.log.size() == 3 && room.log[2] == LEFT);
}

// The radar drops the track by itself. Its reports end with the last track, so the log hears of it with the next one.
static void log_gone() {
  for (int others = 0; others < 2; others++) {
    Hall room(30000, true);
    if (others)
      room.appear(5, -200, 100);
    room.walk_out();
    const uint32_t last = room.now;
    CHECK(room.ghost_after(5 * MINUTE) < 0);
    const uint32_t gone = room.now;
    room.people.erase(0);
    if (others) {
      room.stand(5, 11 * MINUTE);
      CHECK(room.log.size() == 2);
    } else {
      room.now += 11 * MINUTE;
      CHECK(room.log.size() == 1);
    }
    room.appear(0, 10, 330);
    const uint32_t next = room.now;
    room.stand(0, MINUTE);
    CHECK(room.log == std::vector<std::string>({LEFT, after("Track 0: gone after ", gone - last, " s, not seen again"),
                                                after("Track 0: next person after ", next - last, " s: track 0 (x 10, y 330 cm)")}));
    room.walk(0, 0, 100);  // that one leaves as well
    room.stand(0, 2000);
    room.walk(0, 20, 310);
    room.lose(0);
    CHECK(room.ghost_after(MINUTE) < 0);
    CHECK(room.log.size() == 4 && room.log[3] == LEFT);
  }
}

// The slot goes to somebody else from one report to the next.
static void log_slot_used_again() {
  Hall room(30000, true);
  room.walk_out();
  const uint32_t last = room.now;
  CHECK(room.ghost_after(MINUTE) < 0);
  const uint32_t gone = room.now;
  room.appear(0, -300, 600);
  const uint32_t next = room.now;
  room.stand(0, MINUTE);
  CHECK(room.log == std::vector<std::string>({LEFT, after("Track 0: gone after ", gone - last, " s, not seen again"),
                                              after("Track 0: next person after ", next - last, " s: track 0 (x -300, y 600 cm)")}));
}

// They come back before the time is over, as a new track, and go round the room. Somebody else comes later.
static void log_back_at_once() {
  Hall room(30000, true);
  room.walk_out();
  const uint32_t last = room.now;
  CHECK(room.ghost_after(10000) < 0);
  room.appear(1, 10, 330);
  const uint32_t next = room.now;
  room.appear(2, 40, 340);
  for (int i = 0; i < 60; i++) {
    room.stand(1, REPORT_MS);
    room.stand(2, REPORT_MS);
  }
  CHECK(room.log == std::vector<std::string>({LEFT, after("Track 0: next person after ", next - last, " s: track 1 (x 10, y 330 cm)")}));
  const uint32_t gone = room.now;
  room.people.erase(0);
  CHECK(room.report() < 0);
  CHECK(room.log.size() == 3 && room.log[2] == after("Track 0: gone after ", gone - last, " s, not seen again"));
  room.appear(3, 10, 330);
  room.stand(3, MINUTE);
  CHECK(room.log.size() == 3);
  room.walk_out();  // somebody with the same slot as the first one
  CHECK(room.ghost_after(MINUTE) < 0);
  CHECK(room.log.size() == 4 && room.log[3] == LEFT);
}

// Somebody new comes while they still stand there without a sign of life: that alone doesn't say whether they had left.
static void log_still_standing() {
  Hall room(30000, true);
  room.walk_out();
  const uint32_t last = room.now;
  CHECK(room.ghost_after(MINUTE) < 0);
  room.appear(1, -200, 330);
  const uint32_t next = room.now;
  CHECK(room.log.size() == 2 && room.log[1] == after("Track 0: next person after ", next - last, " s: track 1 (x -200, y 330 cm)"));
  room.appear(2, -200, 400);
  CHECK(room.ghost_after(MINUTE) < 0);
  CHECK(room.log.size() == 2);
  room.stand(0, REPORT_MS);
  CHECK(room.log.size() == 3 && room.log[2] == after("Track 0: seen again after ", room.now - last, " s (x 20, y 310 cm)"));
}

static void log_two_people() {
  Hall room(30000, true);
  room.appear(1, -200, 100);
  room.walk_out(0);
  const uint32_t first = room.now;
  CHECK(room.ghost_after(MINUTE) < 0);
  room.walk(1, 20, 320);
  room.lose(1);
  const uint32_t second = room.now;
  CHECK(room.ghost_after(MINUTE) < 0);
  CHECK(room.log == std::vector<std::string>(
                        {LEFT, "Track 1: nobody seen for 30 s, last walking at the entrance (x 20, y 320 cm). Would delete it (log_only)"}));
  const uint32_t gone = room.now;
  room.people.clear();
  room.now += 10 * MINUTE;
  room.appear(4, 30, 310);
  CHECK(room.log.size() == 6);
  const std::vector<std::string> end(room.log.begin() + 2, room.log.end());
  CHECK(end == std::vector<std::string>({after("Track 0: gone after ", gone - first, " s, not seen again"),
                                         after("Track 1: gone after ", gone - second, " s, not seen again"),
                                         after("Track 0: next person after ", room.now - first, " s: track 4 (x 30, y 310 cm)"),
                                         after("Track 1: next person after ", room.now - second, " s: track 4 (x 30, y 310 cm)")}));
}

static void log_the_other_timeouts() {
  {
    Room room;
    room.tracks.set_still_timeout(10 * MINUTE, true);
    room.appear(0, 0, 225);
    room.lose(0);
    CHECK(room.ghost_after(60 * MINUTE) < 0);
    CHECK(room.log == std::vector<std::string>({"Track 0: nobody seen for 600 s, last here (x 0, y 225 cm). Would delete it (log_only)"}));
  }
  {  // what moves in the interference cells is no sign of life
    Room room;
    room.switch_on_the_fan(10 * MINUTE, true);
    room.appear(0, 0, 225);
    const uint32_t last = room.now;
    CHECK(room.ghost_on_the_fan_after(30 * MINUTE) < 0);
    CHECK(room.log.size() == 1 && room.log[0].find("Track 0: nothing but interference for 600 s, last here (x -") == 0);
    room.people[0] = {0, 0, 225, 50};
    CHECK(room.report() < 0);
    CHECK(room.log.size() == 2 && room.log[1] == after("Track 0: seen again after ", room.now - last, " s (x 0, y 225 cm)"));
  }
}

// The fan keeps their track alive. Whoever comes in while the time still runs is the next person all the same.
static void log_next_person_and_a_fan() {
  Room room;
  room.switch_on_the_fan(10 * MINUTE, true);
  room.appear(0, 0, 225);
  const uint32_t last = room.now;
  CHECK(room.ghost_on_the_fan_after(3 * MINUTE) < 0);
  room.appear(1, 200, 300);
  const uint32_t next = room.now;
  CHECK(room.ghost_on_the_fan_after(MINUTE) < 0);
  room.appear(2, 200, 400);
  CHECK(room.ghost_on_the_fan_after(20 * MINUTE) < 0);
  CHECK(room.log.size() == 2 && room.log[1] == after("Track 0: next person after ", next - last, " s: track 1 (x 200, y 300 cm)"));
  // They walk away from the fan and come back to it: now it is somebody who comes after that.
  room.people[0] = {0, 0, 225, 50};
  room.appear(3, 200, 100);
  const uint32_t again = room.now;
  CHECK(room.ghost_on_the_fan_after(11 * MINUTE) < 0);
  CHECK(room.log.size() == 4);
  room.appear(4, 200, 300);
  CHECK(room.log.size() == 5 && room.log[4] == after("Track 0: next person after ", room.now - again, " s: track 4 (x 200, y 300 cm)"));
}

// One timeout is only tried out, and another one deletes.
static void log_only_one_of_them() {
  {
    Hall room(30000, true);
    room.tracks.set_still_timeout(10 * MINUTE);
    room.walk_out();
    CHECK(about(room.ghost_after(20 * MINUTE), 10 * MINUTE));
    CHECK(room.tracks.describe(0) == "Track 0: nobody seen for 600 s, last here (x 20, y 310 cm)");
    CHECK(room.log == std::vector<std::string>({LEFT}));
  }
  Hall room;
  room.tracks.set_still_timeout(5000, true);
  room.walk_out();
  CHECK(about(room.ghost_after(6 * MINUTE), 30000));
  CHECK(room.log == std::vector<std::string>({"Track 0: nobody seen for 5 s, last here (x 20, y 310 cm). Would delete it (log_only)"}));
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
  for (uint32_t before : {1000u, 5000u, 20000u, 300000u}) {
    Room room;
    room.now = 0u - before;
    room.tracks.set_still_timeout(10 * MINUTE);
    room.appear(0, 0, 100);
    room.lose(0);
    CHECK(about(room.ghost_after(20 * MINUTE), 10 * MINUTE));
    for (int log_only = 0; log_only < 2; log_only++) {
      Hall hall(30000, log_only);
      hall.now = 0u - before;
      hall.walk_out();
      CHECK(log_only ? hall.ghost_after(6 * MINUTE) < 0 : about(hall.ghost_after(6 * MINUTE), 30000));
      CHECK(hall.log == (log_only ? std::vector<std::string>({LEFT}) : std::vector<std::string>()));
    }
  }
}

// Whatever arrives, it stays within its memory and asks only for a slot in the report.
static void nonsense() {
  std::mt19937 random(1);
  GhostTracks tracks;
  uint8_t entrance[40], interference[40];
  uint32_t now = random();
  for (int i = 0; i < 300000; i++) {
    if (i % 1000 == 0) {
      tracks.set_still_timeout(10000, random() % 2);
      tracks.set_interference_timeout(5000, random() % 2);
      tracks.set_ghost_timeout(3000, random() % 2);
      for (auto &byte : entrance)
        byte = random();
      for (auto &byte : interference)
        byte = random() & random() & random();
    }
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
    const int slot = tracks.report(targets, count, entrance, interference, now);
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
      {"grids not needed", grids_not_needed},
      {"held by a fan", held_by_a_fan},
      {"held near a fan", held_near_a_fan},
      {"somebody at a fan", somebody_at_a_fan},
      {"in bed beside a fan", in_bed_beside_a_fan},
      {"two timeouts", two_timeouts},
      {"every cell", every_cell},
      {"walks out", walks_out},
      {"just before the entrance", just_before_the_entrance},
      {"put back", put_back},
      {"put back from the door", put_back_from_the_door},
      {"put back with a speed", put_back_with_a_speed},
      {"turns round", turns_round},
      {"first steps", first_steps},
      {"repeated with its speed", repeated_with_its_speed},
      {"still there", still_there},
      {"shifts on the seat", shifts_on_the_seat},
      {"no entrance", no_entrance},
      {"entrance cells", entrance_cells},
      {"slot of somebody who left", slot_of_somebody_who_left},
      {"log: seen again", log_seen_again},
      {"log: gone", log_gone},
      {"log: slot used again", log_slot_used_again},
      {"log: back at once", log_back_at_once},
      {"log: still standing", log_still_standing},
      {"log: two people", log_two_people},
      {"log: the other timeouts", log_the_other_timeouts},
      {"log: next person and a fan", log_next_person_and_a_fan},
      {"log: only one of them", log_only_one_of_them},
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
