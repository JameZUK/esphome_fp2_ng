// Tests components/aqara_fp2_room_occupancy/room_occupancy.h, one situation at a time.
// test_room_occupancy.py compiles and starts it.
//
// The frames are what the radar sends (docs/firmware.md, "FW1 tracking"): a
// target frame every 5 radar frames while somebody is tracked and one at every
// change, a repeated place with speed 0 while a track gets no points, a whole
// record repeated while a track is in an excluded cell, and an empty frame when
// the last track goes.

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <functional>
#include <map>
#include <random>
#include <string>
#include <vector>

#include "room_occupancy.h"

using namespace esphome::aqara_fp2_room_occupancy;

static int failures = 0;
static uint32_t start_at = 0;
#define CHECK(condition) \
  do { \
    if (!(condition)) { \
      printf("  %s:%d: failed: %s (started at %u ms)\n", __FILE__, __LINE__, #condition, start_at); \
      failures++; \
    } \
  } while (0)

constexpr uint32_t SECOND = 1000, MINUTE = 60 * SECOND, HOUR = 60 * MINUTE;
constexpr uint32_t FRAME = 149, HOLD = 10 * MINUTE, SOFA = 20 * MINUTE, LEAVE = MINUTE;

// The door is in the wall 4.5 m away: x -0.5 to 0.5 m, y 4.0 to 4.5 m.
struct Grid {
  uint8_t bytes[40]{};
  Grid() { bytes[16] = 0x01, bytes[17] = 0x80; }
};
static const Grid DOOR;

struct Sensor {
  RoomOccupancy room;
  uint32_t now{start_at};
  std::map<uint8_t, RoomOccupancy::Target> tracks;
  bool uart{true};     // false: nothing the radar says arrives
  bool targets{true};  // false: the radar sends no target frames
  bool expected{true};  // false: the component knows that this mode has none
  bool presence{false};
  bool lose_last{false};  // what the radar says when the last track goes does not arrive
  uint32_t heard_at{start_at};
  uint32_t frames{0};
  size_t sent{0};
  std::vector<RoomOccupancy::Event> events;

  explicit Sensor(bool door = true, const RoomOccupancyTuning &tuning = {}) : room(tuning) {
    room.set_listener([](void *me, RoomOccupancy::Event event, int16_t, int16_t, uint32_t) {
      static_cast<Sensor *>(me)->events.push_back(event);
    }, this);
    room.set_entrance(door ? DOOR.bytes : nullptr);
    room.begin(now, HOLD);
  }

  // One radar frame.
  void frame() {
    now += FRAME;
    frames++;
    if (frames % 8 == 0 && uart)
      heard_at = now;  // heartbeat
    if (frames % 5 == 0 || tracks.size() != sent) {
      const bool changed = tracks.size() != sent;
      sent = tracks.size();
      if (uart && targets && (sent > 0 || (changed && !lose_last))) {
        std::vector<RoomOccupancy::Target> records;
        for (const auto &t : tracks)
          records.push_back(t.second);
        room.frame(records.data(), records.size(), now);
        heard_at = now;
      }
    }
    if (uart && !(tracks.empty() && lose_last))
      presence = !tracks.empty();
    room.tick(now, heard_at, presence, HOLD, expected);
    CHECK(room.occupied() == (room.people() > 0));
    CHECK(room.occupied() || !room.staying());
    CHECK(room.known() || !room.occupied());
  }
  void wait(uint32_t ms) {
    for (uint32_t end = now + ms; static_cast<int32_t>(now - end) < 0;)
      frame();
  }

  // The track keeps what the pet filter says of it. A new one is a person.
  void put(uint8_t slot, int x, int y, int speed) {
    tracks[slot] = {slot, static_cast<int16_t>(x), static_cast<int16_t>(y), static_cast<int16_t>(speed),
                    x > 100 && y < 200 ? SOFA : HOLD, tracks[slot].status};
  }
  // Walk in a straight line at 1 m/s, from where they are.
  void walk(uint8_t slot, int x, int y) {
    const RoomOccupancy::Target from = tracks[slot];
    const double length = std::hypot(x - from.x, y - from.y);
    const int steps = std::max(1, static_cast<int>(length / 14.9));
    for (int i = 1; i <= steps; i++) {
      put(slot, from.x + (x - from.x) * i / steps, from.y + (y - from.y) * i / steps, 100);
      frame();
    }
  }
  // Keep to one place, moving a little: the speed is another one in every report. At the end the track has points.
  void fidget(uint8_t slot, uint32_t ms) {
    const RoomOccupancy::Target from = tracks[slot];
    for (uint32_t end = now + ms, i = 0; static_cast<int32_t>(now - end) < 0; i++) {
      put(slot, from.x + (i / 10 % 2 ? 20 : 0), from.y, 5 + i % 4);
      frame();
    }
    put(slot, from.x, from.y, 4);
    frame();
  }
  void silent(uint8_t slot) { tracks[slot].speed = 0; }
  // No points any more: the radar repeats the place, then drops the track.
  void fade(uint8_t slot, uint32_t after = 81 * FRAME) {
    silent(slot);
    wait(after);
    tracks.erase(slot);
    frame();
  }
  // They go on into excluded cells (edge_grid): the radar repeats their last record from outside them, with its
  // speed, then drops the track.
  void go_on_into_excluded_cells(uint8_t slot) {
    tracks[slot].speed = 87;
    wait(81 * FRAME);
    tracks.erase(slot);
    frame();
  }
  // While they walked out, a door that opened was a second track on their way: the radar shows them where they last
  // stood again, and keeps them there.
  void put_back(uint8_t slot, int x, int y, int speed, uint32_t ms) {
    put(slot, x, y, speed);
    wait(ms);
    tracks.erase(slot);
    frame();
  }
  void come_in(uint8_t slot) {
    put(slot, 0, 420, 100);
    frame();
  }
  void sit_down(uint8_t slot, int x, int y) {
    walk(slot, x, y);
    fidget(slot, 3 * SECOND);
  }
  void walk_out(uint8_t slot) {
    walk(slot, 0, 440);
    fade(slot, 21 * FRAME);  // an entrance cell keeps nobody
  }
  // The radar restarts and is blind for 3 s. The component says so several times.
  void restart_radar() {
    uart = presence = false;
    tracks.clear();
    for (int i = 0; i < 3; i++) {
      room.tracks_lost(now);
      wait(SECOND);
    }
    room.tracks_lost(now);
    uart = true;
  }
  bool empty() const { return room.known() && !room.occupied(); }
  int count(RoomOccupancy::Event event) const { return static_cast<int>(std::count(events.begin(), events.end(), event)); }
  // How long until the room is empty? Not longer than `limit`.
  uint32_t until_empty(uint32_t limit) {
    const uint32_t from = now;
    while (!empty() && now - from < limit)
      frame();
    return now - from;
  }
};

static bool about(uint32_t ms, uint32_t expected, uint32_t tolerance = 2 * SECOND) {
  return ms + tolerance >= expected && ms <= expected + tolerance;
}

using Event = RoomOccupancy::Event;

// --- a. the door ----------------------------------------------------------------------------------

static void sitting_still_is_occupied() {
  Sensor s;
  s.come_in(0);
  CHECK(s.room.occupied());
  s.sit_down(0, 0, 200);
  s.fade(0);
  s.wait(HOLD - 5 * SECOND);
  CHECK(s.room.occupied());
  CHECK(about(s.until_empty(HOUR), 5 * SECOND));
}

static void walking_out_empties_the_room() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 0, 200);
  s.fidget(0, 5 * MINUTE);
  s.walk(0, 0, 440);
  const uint32_t out = s.now;
  s.fade(0, 21 * FRAME);
  CHECK(s.count(Event::LEFT) == 1);
  CHECK(s.room.occupied());
  s.until_empty(HOUR);
  CHECK(about(s.now - out, LEAVE));
}

// Everything beyond the door is excluded.
static void walking_out_into_excluded_cells() {
  Sensor s;
  s.come_in(0);
  s.walk(0, 0, 200);
  s.walk(0, 0, 440);
  const uint32_t out = s.now;
  s.go_on_into_excluded_cells(0);
  CHECK(s.count(Event::LEFT) == 1);
  CHECK(s.count(Event::STAYS) == 0);
  s.until_empty(HOUR);
  CHECK(about(s.now - out, LEAVE));
}

static void walking_out_after_opening_the_door() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 0, 200);
  s.walk(0, 0, 420);
  s.fidget(0, 3 * SECOND);
  s.fade(0, 21 * FRAME);
  CHECK(about(s.until_empty(HOUR), LEAVE, 5 * SECOND));
}

static void talking_in_the_doorway_is_not_leaving() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 0, 200);
  s.walk(0, 0, 420);
  s.fidget(0, 20 * SECOND);
  s.fade(0, 21 * FRAME);
  CHECK(s.count(Event::DOORWAY) == 1);
  CHECK(about(s.until_empty(HOUR), 2 * MINUTE));
}

// With few points the radar repeats place and speed. That is no sign of life, but no sign of leaving either.
static void sitting_with_few_points() {
  for (bool leans_back : {false, true}) {  // as the last thing they do
    Sensor s;
    s.come_in(0);
    s.sit_down(0, 0, 200);
    if (leans_back) {
      s.walk(0, 0, 150);
      s.put(0, 0, 190, 0);
    }
    s.wait(30 * MINUTE);
    CHECK(s.room.occupied() && s.room.staying());
    CHECK(s.events == (std::vector<Event>{Event::ARRIVED, Event::STAYS}));
    s.fade(0);
    CHECK(about(s.until_empty(HOUR), HOLD));
  }
}

// Somebody looks in and stays where they are: they have not walked anywhere yet.
static void standing_in_the_door_is_not_leaving() {
  Sensor s;
  s.come_in(0);
  s.fidget(0, 2 * SECOND);
  s.fade(0, 21 * FRAME);
  CHECK(s.count(Event::DOORWAY) == 1);
  CHECK(about(s.until_empty(HOUR), 2 * MINUTE));
}

static void turning_round_in_the_door() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 0, 200);
  s.walk_out(0);
  s.wait(45 * SECOND);
  s.come_in(3);
  s.walk(3, 0, 250);
  CHECK(s.room.occupied());
  CHECK(s.room.people() == 1);
  CHECK(s.count(Event::TIME_UP) == 0);
}

// Lost in the middle of the room, in mid-stride: nobody knows, so the whole hold time.
static void lost_while_walking_is_not_leaving() {
  Sensor s;
  s.come_in(0);
  s.walk(0, 0, 150);
  s.fade(0);
  CHECK(s.count(Event::VANISHED) == 1);
  CHECK(about(s.until_empty(HOUR), HOLD));
}

// One fast frame while somebody shifts on their chair is not walking.
static void a_glitch_in_the_speed_is_not_walking() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 0, 380);  // a chair 20 cm from the entrance
  s.fidget(0, MINUTE);
  s.put(0, 0, 385, 180);
  s.frame();
  s.fade(0);
  CHECK(s.count(Event::LEFT) == 0);
  CHECK(about(s.until_empty(HOUR), 2 * MINUTE));
}

// --- records about nobody -------------------------------------------------------------------------

// The first recorded visit ended like this. The last real place counts, not the old one, for as long as it is shown.
static void put_back_while_walking_out() {
  for (int speed : {0, 25}) {  // in excluded cells the old record often comes with its old speed
    Sensor s;
    s.come_in(0);
    s.walk(0, 0, 300);
    s.fidget(0, MINUTE);
    s.walk(0, 0, 440);
    const uint32_t out = s.now;
    s.put(0, 0, 300, speed);
    s.wait(2 * SECOND);
    CHECK(s.count(Event::LEFT) == 1);
    s.until_empty(HOUR);
    CHECK(about(s.now - out, LEAVE));
    CHECK(s.presence);
    s.put_back(0, 0, 300, speed, 4 * MINUTE);
    CHECK(s.empty() && s.count(Event::ARRIVED) == 1 && s.count(Event::FOUND_AGAIN) == 0);
  }
}

// The way out is learned where they were seen last, not where they had stood. So is the hold time.
static void put_back_before_the_way_out_is_known() {
  Sensor s(false);
  for (uint32_t light : {HOLD, HOLD, LEAVE}) {
    s.come_in(0);
    s.walk(0, 150, 180);
    s.fidget(0, MINUTE);
    s.walk(0, 0, 440);
    const uint32_t out = s.now;
    s.put(0, 150, 180, 0);
    s.until_empty(HOUR);
    CHECK(about(s.now - out, light));
    s.tracks.clear();
    s.wait(MINUTE);
    CHECK(s.empty());
  }
  CHECK(s.count(Event::VANISHED) == 2 && s.count(Event::WAY_LEARNED) == 1 && s.count(Event::LEFT) == 1);
  // Somebody drops on a seat where the others had stood.
  s.come_in(0);
  s.walk(0, 150, 180);
  s.fade(0);
  CHECK(s.count(Event::LEFT) == 1);
  CHECK(about(s.until_empty(HOUR), SOFA));
}

// Farther than the radar's own rule allows, and than anybody can have gone in that time.
static void put_back_across_the_room() {
  Sensor s;
  s.come_in(0);
  s.walk(0, 0, 50);
  s.fidget(0, MINUTE);
  s.walk(0, 0, 440);
  s.put_back(0, 0, 50, 0, 2 * MINUTE);
  CHECK(s.empty());
  CHECK(s.count(Event::ARRIVED) == 1);
}

// Two people, mixed up by the radar: one has walked out, and the other sits at the old place.
static void put_back_to_where_somebody_sits() {
  for (uint32_t later : {20 * SECOND, 3 * MINUTE}) {
    Sensor s;
    s.come_in(0);
    s.sit_down(0, 0, 200);
    s.walk(0, 0, 440);
    s.put(0, 0, 200, 0);
    s.wait(later);
    CHECK(s.room.occupied() == (later < LEAVE));
    s.put(0, 0, 200, 4);
    s.wait(SECOND);
    CHECK(s.room.occupied());
    s.fade(0);
    CHECK(about(s.until_empty(HOUR), HOLD));
  }
}

static void one_is_put_back_and_another_sits_still() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 200, 100);
  s.silent(0);
  s.come_in(1);
  s.walk(1, 0, 300);
  s.fidget(1, MINUTE);
  s.walk(1, 0, 440);
  s.put(1, 0, 300, 0);
  s.wait(2 * MINUTE);
  CHECK(s.room.people() == 1);
  s.fade(0);
  s.wait(SOFA - 5 * SECOND);
  CHECK(s.room.occupied());
  CHECK(about(s.until_empty(HOUR), 5 * SECOND));
  CHECK(s.presence);
}

static void turning_round_is_not_being_put_back() {
  Sensor s;
  s.come_in(0);
  s.walk(0, 0, 200);
  for (int i = 0; i < 5; i++) {
    s.walk(0, 0, 390);
    s.walk(0, 0, 100);
  }
  CHECK(s.room.people() == 1);
  CHECK(s.events == std::vector<Event>{Event::ARRIVED});
  s.fidget(0, 5 * SECOND);
  s.fade(0);
  CHECK(about(s.until_empty(HOUR), HOLD));
}

// One long step with nothing after it: back, soon after another one, it is doubted. Else it is where they are.
static void the_last_step_can_be_a_long_one() {
  Sensor out;
  out.come_in(0);
  out.sit_down(0, 0, 200);
  out.walk(0, 0, 340);
  out.put(0, 0, 420, 0);
  out.fade(0);
  CHECK(out.count(Event::LEFT) == 1);

  Sensor rests;
  rests.come_in(0);
  rests.walk(0, 90, 150);
  rests.walk(0, 10, 150);
  rests.fidget(0, 10 * SECOND);
  rests.put(0, 110, 150, 0);  // on the sofa
  rests.fade(0);
  CHECK(about(rests.until_empty(HOUR), SOFA));

  Sensor wavers;  // the last places before the door are a few centimetres back and forth
  wavers.come_in(0);
  wavers.walk(0, 0, 200);
  wavers.fidget(0, MINUTE);
  wavers.walk(0, 0, 440);
  wavers.put(0, 0, 432, 30);
  wavers.wait(SECOND);
  wavers.put(0, 0, 200, 0);
  wavers.wait(2 * SECOND);
  CHECK(wavers.count(Event::LEFT) == 1);
}

// The next one to get the slot can begin exactly where the old record was.
static void an_old_record_ends_with_its_track() {
  for (int how = 0; how < 4; how++) {
    Sensor s;
    s.come_in(0);
    s.walk(0, 0, 300);
    s.fidget(0, MINUTE);
    s.walk(0, 0, 440);
    s.put(0, 0, 300, 0);
    s.wait(2 * MINUTE);
    CHECK(s.empty());
    if (how == 0) {
      s.tracks.clear();
      s.frame();
    } else if (how == 1) {  // the last, empty frame is lost
      s.lose_last = true;
      s.tracks.clear();
      s.wait(10 * SECOND);
    } else if (how == 2) {
      s.room.tracks_lost(s.now);  // the radar has restarted
    } else {
      s.room.begin(s.now, HOLD);
    }
    s.put(0, 0, 300, 0);
    s.wait(SECOND);
    CHECK(s.room.occupied());
  }
}

// --- b. hold times --------------------------------------------------------------------------------

static void each_place_has_its_hold_time() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 150, 150);
  s.fade(0);
  CHECK(about(s.until_empty(HOUR), SOFA));

  CHECK(zone_type_hold_ms(0, HOLD) == HOLD);
  CHECK(zone_type_hold_ms(39, HOLD) == HOUR);          // bed
  CHECK(zone_type_hold_ms(23, HOLD) == 20 * MINUTE);   // shower
  CHECK(zone_type_hold_ms(37, HOLD) == 2 * MINUTE);    // corridor
  CHECK(zone_type_hold_ms(37, MINUTE) == MINUTE);      // the default is shorter
  CHECK(zone_type_hold_ms(3, 45 * MINUTE) == 45 * MINUTE);  // the default is longer
}

static void a_short_hold_time_is_kept_everywhere() {
  Sensor s;
  s.come_in(0);
  s.walk(0, 0, 200);
  s.walk(0, 0, 440);
  s.tracks[0].hold_ms = 5 * SECOND;
  s.wait(SECOND);
  s.silent(0);
  s.wait(21 * FRAME);
  s.tracks.clear();
  CHECK(s.until_empty(HOUR) <= 5 * SECOND);

  s.come_in(0);
  s.tracks[0].hold_ms = 5 * SECOND;
  s.wait(10 * SECOND);
  s.tracks.clear();
  CHECK(about(s.until_empty(HOUR), 5 * SECOND, SECOND));
}

// --- c. ghosts ------------------------------------------------------------------------------------

static void known_empty(Sensor &s) {
  s.come_in(0);
  s.walk(0, 0, 200);
  s.walk_out(0);
  s.wait(20 * MINUTE);
  CHECK(s.empty());
}

static void a_fan_is_not_somebody() {
  Sensor s;
  known_empty(s);
  s.put(0, 200, 150, 40);
  for (int i = 0; i < 1000; i++) {  // swings by 60 cm
    s.put(0, 200 + 30 * (i / 7 % 3), 150, 40);
    s.frame();
  }
  CHECK(s.presence && s.empty());
  CHECK(s.count(Event::IMPLAUSIBLE) == 1);
  s.walk(0, 90, 150);
  s.wait(SECOND);
  CHECK(s.room.occupied());
}

static void coming_in_is_seen_at_once() {
  Sensor s;
  known_empty(s);
  s.come_in(0);
  CHECK(s.room.occupied());
}

// Somebody who sits there unseen is not taken for a ghost soon after.
static void a_ghost_needs_a_quiet_room() {
  Sensor s;
  s.come_in(0);
  s.walk_out(0);
  s.wait(5 * MINUTE);
  CHECK(s.empty());
  s.put(0, 200, 150, 5);
  s.frame();
  CHECK(s.room.occupied());
}

static void without_an_entrance_every_target_counts() {
  Sensor s(false);
  s.wait(2 * HOUR);
  CHECK(s.empty());
  s.put(0, 200, 150, 5);
  s.frame();
  CHECK(s.room.occupied());
}

static void nobody_stays_on_one_spot_for_ever() {
  for (bool blinks : {false, true}) {
    Sensor s;
    s.come_in(1);
    s.put(0, 200, 150, 40);
    s.walk_out(1);
    const uint32_t from = s.now;
    while (!s.empty() && s.now - from < 24 * HOUR) {
      s.put(0, 200, 150, 40);
      s.wait(MINUTE);
      if (blinks) {
        s.fade(0);
        s.wait(MINUTE);
      }
    }
    CHECK(about(s.now - from, 12 * HOUR, 5 * MINUTE));
    s.put(0, 200, 150, 40);
    s.wait(10 * MINUTE);
    CHECK(blinks || (s.presence && s.empty()));
    s.walk(0, 90, 150);
    s.wait(SECOND);
    CHECK(s.room.occupied());
  }
}

// --- d. passing through or staying ----------------------------------------------------------------

static void passing_through() {
  Sensor s;
  s.come_in(0);
  s.walk(0, 0, 100);
  s.walk(0, 0, 440);
  CHECK(!s.room.staying());
  s.fade(0, 21 * FRAME);
  s.wait(20 * SECOND);
  CHECK(s.room.occupied() && !s.room.staying());
  CHECK(s.count(Event::STAYS) == 0);
}

static void passing_without_an_entrance() {
  Sensor s(false);
  s.come_in(0);
  s.walk(0, 0, 100);
  s.walk(0, 0, 440);
  s.fade(0);  // 12 s without points, after walking
  CHECK(s.room.occupied() && !s.room.staying());
}

static void stopping_is_staying() {
  Sensor s;
  s.come_in(0);
  s.walk(0, 0, 200);
  const uint32_t from = s.now;
  s.fidget(0, 3 * SECOND);
  CHECK(!s.room.staying());
  s.fidget(0, 3 * SECOND);
  CHECK(s.room.staying());
  CHECK(s.now - from < 7 * SECOND);
  s.walk(0, 0, 100);  // and on: they have not left
  CHECK(s.room.staying());
  s.walk_out(0);
  s.until_empty(HOUR);
  CHECK(!s.room.staying());
}

static void sitting_down_and_going_silent_is_staying() {
  Sensor s;
  s.come_in(0);
  s.walk(0, 0, 200);
  s.fidget(0, 2 * SECOND);
  s.silent(0);
  s.wait(5 * SECOND);
  CHECK(s.room.staying());
  s.fade(0);
  s.wait(5 * MINUTE);
  CHECK(s.room.staying());
  s.put(4, 0, 210, 5);  // found again: no low light in between
  s.frame();
  CHECK(s.room.staying());
}

// --- several people -------------------------------------------------------------------------------

static void one_leaves_and_another_sits_still() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 0, 100);
  s.fade(0);
  s.come_in(1);
  s.sit_down(1, 200, 250);
  s.walk_out(1);
  s.wait(5 * MINUTE);
  CHECK(s.room.occupied());
  CHECK(s.room.people() == 1);
}

// Whoever walks past a chair does not take the place of the one who sits there.
static void walking_past_a_still_person() {
  for (bool door : {true, false}) {
    Sensor s(door);
    s.come_in(0);
    s.sit_down(0, 0, 200);
    s.fade(0);
    s.come_in(1);
    s.walk(1, 10, 200);
    s.walk(1, 0, 50);
    s.walk(1, 10, 200);
    s.walk_out(1);
    s.wait(2 * MINUTE);
    CHECK(s.room.occupied());
  }
}

// The same by a chair next to the door: whoever comes in there is somebody else.
static void coming_in_past_a_still_person() {
  for (const auto &[x, y] : {std::pair{100, 350}, {45, 370}}) {
    Sensor s;
    s.come_in(0);
    s.sit_down(0, x, y);
    s.fade(0);
    s.come_in(1);
    CHECK(s.room.people() == 2);
    s.walk(1, 0, 200);
    s.walk_out(1);
    s.wait(3 * MINUTE);
    CHECK(s.room.occupied());
  }
}

// A visitor whom the radar first sees a metre from somebody it has lost is not that person.
static void a_visitor_beside_a_still_person() {
  for (bool door : {true, false}) {
    Sensor s(door);
    s.come_in(0);
    s.sit_down(0, 0, 200);
    s.fade(0);
    s.wait(MINUTE);
    s.put(1, 70, 270, 100);  // nearer to them than to the door
    s.fidget(1, MINUTE);
    CHECK(s.room.people() == 2);
    s.walk_out(1);
    s.wait(2 * MINUTE);
    CHECK(s.room.occupied());
    CHECK(s.room.people() == (door ? 1u : 2u));  // without an entrance the visitor was lost while walking
  }
}

// How far from where they were lost somebody can turn up again depends on what they did there.
static void found_again_farther_on() {
  for (bool walking : {false, true}) {
    for (int cm : {60, 140, 160}) {
      Sensor s(false);
      s.come_in(0);
      s.walk(0, 0, 200);
      if (!walking)
        s.fidget(0, 5 * SECOND);
      s.fade(0);
      CHECK(s.count(walking ? Event::VANISHED : Event::FADED) == 1);
      s.put(1, 0, 200 - cm, 50);
      s.frame();
      CHECK(s.room.people() == (cm <= (walking ? 150 : 70) ? 1u : 2u));
    }
  }
}

// The radar sees two people as one, and that one leaves.
static void two_come_in_as_one() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 0, 200);
  s.fidget(0, MINUTE);
  s.walk_out(0);
  s.wait(45 * SECOND);
  s.put(1, 30, 200, 5);  // the other one shifts in time
  s.frame();
  s.wait(SECOND);
  s.fade(1);
  s.wait(5 * MINUTE);
  CHECK(s.room.occupied());

  Sensor late;
  late.come_in(0);
  late.sit_down(0, 0, 200);
  late.fidget(0, MINUTE);
  late.walk_out(0);
  late.wait(5 * MINUTE);
  CHECK(late.empty());   // nothing says that there is another one,
  late.put(1, 30, 200, 5);
  late.frame();
  CHECK(late.room.occupied());  // but the first sign of them counts
}

static void found_again_under_another_slot() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 0, 200);
  for (uint8_t slot = 0; slot < 9; slot++) {
    s.fade(slot);
    s.wait(3 * MINUTE);
    s.put(slot + 1, 0, 200 + 10 * slot, 5);
    s.fidget(slot + 1, 2 * SECOND);
    CHECK(s.room.people() == 1);
  }
  s.walk_out(9);
  CHECK(about(s.until_empty(HOUR), LEAVE, 5 * SECOND));
}

// The radar uses a slot again in the same frame, so the count does not change.
static void a_slot_used_again() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 200, 50);
  s.silent(0);
  s.wait(10 * SECOND);
  s.put(0, 0, 420, 100);
  s.wait(SECOND);
  CHECK(s.room.people() == 2);
  s.walk(0, 0, 200);
  s.walk_out(0);
  s.wait(5 * MINUTE);
  CHECK(s.room.occupied());
}

static void changing_seats_unseen() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, -200, 100);
  s.fade(0);
  s.wait(MINUTE);
  s.put(0, 200, 100, 5);
  s.fidget(0, 2 * SECOND);
  s.fade(0);
  CHECK(s.room.people() == 2);  // one too many, until the first memory ends
  s.wait(15 * MINUTE);
  CHECK(s.room.occupied());
  CHECK(s.room.people() == 1);
  CHECK(s.until_empty(HOUR) < SOFA);
}

static void two_tracks_swap() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 0, 200);
  s.come_in(1);
  s.walk(1, 20, 230);
  std::swap(s.tracks[0], s.tracks[1]);  // the radar mixes them up as they pass
  s.tracks[0].slot = 0;
  s.tracks[1].slot = 1;
  s.wait(SECOND);
  s.walk_out(0);
  s.fade(1);
  s.wait(5 * MINUTE);
  CHECK(s.room.occupied());
  CHECK(s.room.people() == 1);
}

static void more_people_than_memory() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 150, 50);  // 20 minutes; all others 10
  s.fade(0);
  for (int i = 0; i < 30; i++) {
    s.put(1, 160 * (i % 5) - 320, 250 + 160 * (i / 5), 5);
    s.wait(SECOND);
    s.tracks.clear();
    s.frame();
  }
  CHECK(s.room.people() == RoomOccupancy::MAX_PEOPLE);
  s.wait(15 * MINUTE);
  CHECK(s.room.occupied());  // who is remembered for longest is kept
}

// --- ways out nobody has drawn --------------------------------------------------------------------

static void visit(Sensor &s) {
  s.put(0, -200, 420, 100);
  s.frame();
  s.walk(0, 0, 200);
  s.fidget(0, 10 * SECOND);
  s.walk(0, -200, 420);
  s.fade(0);
}

static void a_way_out_is_learned() {
  for (bool door : {false, true}) {  // also a second door that is missing from the drawing
    Sensor s(door);
    visit(s);
    CHECK(about(s.until_empty(HOUR), HOLD));
    visit(s);
    CHECK(about(s.until_empty(HOUR), HOLD));
    CHECK(s.count(Event::WAY_LEARNED) == 1);
    visit(s);
    CHECK(about(s.until_empty(HOUR), LEAVE - 12 * SECOND));  // seen last 12 s before the track went
    s.room.forget_ways();
    visit(s);
    CHECK(about(s.until_empty(HOUR), HOLD));
  }
}

// Where an entrance is drawn, the drawing decides: nothing is learned from those who leave by it.
static void a_drawn_entrance_is_not_learned() {
  Sensor s;
  for (int i = 0; i < 5; i++) {
    s.come_in(0);
    s.walk(0, 0, 200);
    s.walk_out(0);
    CHECK(about(s.until_empty(HOUR), LEAVE, 5 * SECOND));
  }
  CHECK(s.count(Event::LEFT) == 5 && s.count(Event::WAY_LEARNED) == 0);
}

static void a_way_out_into_excluded_cells_is_learned() {
  Sensor s(false);
  for (uint32_t light : {HOLD, HOLD, LEAVE - 12 * SECOND}) {
    s.put(0, 200, 300, 100);
    s.frame();
    s.walk(0, 0, 300);
    s.walk(0, -200, 200);
    s.go_on_into_excluded_cells(0);
    CHECK(about(s.until_empty(HOUR), light));
  }
  CHECK(s.count(Event::WAY_LEARNED) == 1);
  CHECK(s.count(Event::STAYS) == 0);
}

static void a_seat_is_no_way_out() {
  Sensor s(false);
  // Twice somebody drops on a seat at once and does not move for a whole hold time.
  for (int i = 0; i < 2; i++) {
    s.put(0, -200, 420, 100);
    s.frame();
    s.walk(0, 0, 200);
    s.fade(0);
    s.until_empty(HOUR);
    s.put(0, 0, 200, 5);
    s.fidget(0, 20 * SECOND);
    s.walk(0, -200, 420);
    s.fade(0);
    s.until_empty(HOUR);
  }
  CHECK(s.count(Event::WAY_LEARNED) >= 1);
  // The next time they are found there and stay: a seat.
  s.put(0, 0, 200, 5);
  s.fidget(0, 3 * MINUTE);
  CHECK(s.count(Event::WAY_FORGOTTEN) == 1);
  s.fade(0);
  CHECK(about(s.until_empty(HOUR), HOLD));
}

// A small bathroom: the seat is within reach of the way out. Whoever sits down there has not left.
static void a_seat_beside_a_way_out() {
  Sensor s(false);
  auto pass = [&] {
    s.put(0, 0, 450, 100);
    s.frame();
    s.walk(0, 0, 200);
    s.walk(0, 0, 430);
    s.fade(0);
    s.until_empty(HOUR);
  };
  // They are lost this long after they sat down, found again later, and stay.
  auto sit = [&](uint32_t seen, uint32_t ms) {
    s.put(0, 0, 450, 100);
    s.frame();
    s.walk(0, 0, 370);
    s.fidget(0, seen);
    s.fade(0);
    CHECK(about(s.until_empty(HOUR), HOLD));
    s.put(0, 0, 370, 5);
    s.fidget(0, ms);
    s.fade(0);
    s.until_empty(HOUR);
  };
  pass(), pass();
  CHECK(s.count(Event::WAY_LEARNED) == 1);
  sit(3 * SECOND, MINUTE);
  CHECK(s.count(Event::LEFT) == 0);
  // A way that is often used survives somebody who stays there ...
  pass(), pass();
  sit(3 * SECOND, 10 * MINUTE);
  CHECK(s.count(Event::WAY_FORGOTTEN) == 0);
  for (int i = 0; i < 10; i++)
    pass();
  CHECK(s.count(Event::LEFT) == 12);
  // ... but not two in a row, however often it was used, and even if each of them seemed to walk out of sight there.
  sit(SECOND, 3 * MINUTE), sit(SECOND, 3 * MINUTE);
  CHECK(s.count(Event::WAY_FORGOTTEN) == 1);
  pass();
  CHECK(s.count(Event::LEFT) == 12 && s.count(Event::WAY_LEARNED) == 2);
}

// The other end of its reach, for somebody who has been further in.
static void a_seat_near_a_way_out() {
  Sensor s(false);
  for (int y : {430, 430, 430, 340}) {
    s.put(0, 0, 450, 100);
    s.frame();
    s.walk(0, 0, 100);
    s.walk(0, 0, y);
    s.fade(0);
    s.until_empty(HOUR);
  }
  CHECK(s.count(Event::LEFT) == 1);
}

static void nothing_is_learned_while_somebody_is_seen() {
  Sensor s(false);
  s.put(5, 200, 50, 5);
  for (int i = 0; i < 4; i++) {
    visit(s);
    for (int minute = 0; minute < 11; minute++)
      s.fidget(5, MINUTE);
  }
  CHECK(s.count(Event::WAY_LEARNED) == 0);
}

// --- the pet filter -------------------------------------------------------------------------------

constexpr uint8_t ANIMAL = 1, UNDECIDED = RoomOccupancy::UNDECIDED, PERSON = RoomOccupancy::PERSON;

static void animals_do_not_count() {
  Sensor s;
  known_empty(s);
  s.events.clear();
  s.tracks[0].status = UNDECIDED;
  s.come_in(0);
  s.walk(0, 0, 300);
  CHECK(s.empty());
  s.tracks[0].status = ANIMAL;
  s.sit_down(0, 0, 200);
  CHECK(s.empty());
  s.tracks[0].status = UNDECIDED;  // it has been an animal before
  s.wait(5 * SECOND);
  CHECK(s.empty());
  s.fade(0);
  CHECK(s.empty() && s.events.empty());
}

static void people_count_once_the_filter_has_decided() {
  Sensor s;
  known_empty(s);
  s.tracks[0].status = UNDECIDED;
  s.come_in(0);
  CHECK(s.empty());
  s.tracks[0].status = PERSON;
  s.walk(0, 0, 300);
  CHECK(s.room.people() == 1);
  s.tracks[0].status = UNDECIDED;  // they have been a person before
  s.walk(0, 0, 200);
  s.fidget(0, 5 * SECOND);
  CHECK(s.room.people() == 1 && s.room.staying());
  s.tracks[1].status = ANIMAL;
  s.come_in(1);
  s.walk(1, 0, 230);
  CHECK(s.room.people() == 1);
  s.walk_out(0);
  CHECK(about(s.until_empty(HOUR), LEAVE, 5 * SECOND));  // the animal is still there
}

// The filter can take a still person for an animal. They are remembered, like everybody whom the radar loses.
static void a_still_person_turns_into_an_animal() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 0, 200);
  s.tracks[0].status = ANIMAL;
  CHECK(about(s.until_empty(HOUR), HOLD));
}

// --- the machinery --------------------------------------------------------------------------------

static void an_esp_restart_leaves_the_room_unknown() {
  Sensor s;
  CHECK(!s.room.known());
  s.wait(3 * HOLD - 5 * SECOND);
  CHECK(!s.room.known());
  s.wait(10 * SECOND);
  CHECK(s.empty());

  Sensor other;
  other.wait(5 * MINUTE);
  other.put(0, 200, 150, 5);  // in the middle of the room: they were here all the time
  other.frame();
  CHECK(other.room.known() && other.room.occupied());
}

static void a_radar_restart_does_not_empty_the_room() {
  for (bool faded : {false, true}) {
    Sensor s;
    s.come_in(0);
    s.sit_down(0, 0, 200);
    s.silent(0);
    if (faded) {
      s.fade(0);
      s.wait(5 * MINUTE);
    }
    const uint32_t from = s.now;
    s.uart = false;
    s.tracks.clear();
    s.room.tracks_lost(s.now);
    s.wait(3 * SECOND);
    s.uart = true;
    s.wait(3 * HOLD - 6 * MINUTE);
    CHECK(s.room.occupied());
    s.room.tracks_lost(s.now);  // a radar that restarts again and again must not hold it for ever
    s.until_empty(2 * HOUR);
    CHECK(s.now - from <= 3 * HOLD + SECOND);
  }
}

// Somebody has just left when the radar restarts.
static void a_radar_restart_does_not_bring_them_back() {
  Sensor s;
  s.come_in(0);
  s.walk(0, 0, 200);
  s.walk_out(0);
  s.room.tracks_lost(s.now);
  CHECK(s.until_empty(HOUR) <= LEAVE);
}

// Somebody walks about while the radar restarts. It finds them again nearer to the entrance than to where they were.
static void walking_while_the_radar_restarts() {
  for (const auto &[x, y] : {std::pair{0, 300}, {-140, 290}}) {  // 1 m from there, and 1.7 m
    Sensor s;
    s.come_in(0);
    s.walk(0, 0, 200);
    s.restart_radar();
    s.put(1, x, y, 100);
    s.frame();
    CHECK(s.room.people() == 1 && s.count(Event::FOUND_AGAIN) == 1);
    s.walk_out(1);
    CHECK(about(s.until_empty(HOUR), LEAVE, 5 * SECOND));
  }
}

// The same with somebody else who sits still: it is the one who was walking, also when the other one is nearer.
static void one_walks_and_another_sits_still_while_the_radar_restarts() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 200, 150);
  s.come_in(1);
  s.walk(1, -100, 300);
  s.restart_radar();
  s.put(2, 150, 330, 100);
  s.frame();
  CHECK(s.room.people() == 2);
  s.walk_out(2);
  s.wait(3 * SOFA - MINUTE);
  CHECK(s.room.occupied() && s.room.people() == 1);
}

// Somebody sits near the door, and the radar finds them only when they get up and leave.
static void found_late_after_a_radar_restart() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 0, 250);
  s.restart_radar();
  s.wait(5 * MINUTE);
  s.put(1, 0, 340, 100);  // nearer to the door than to their chair
  s.frame();
  CHECK(s.room.people() == 1);
  s.walk_out(1);
  CHECK(about(s.until_empty(HOUR), LEAVE, 5 * SECOND));
}

// Whoever comes in a little later is somebody new.
static void coming_in_after_a_radar_restart() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 0, 200);
  s.restart_radar();
  s.wait(12 * SECOND);
  s.come_in(1);
  CHECK(s.room.people() == 2);
  s.walk_out(1);
  s.wait(5 * MINUTE);
  CHECK(s.room.occupied());
}

// Nobody sees them leave. Who was walking counts for one hold time, who was still for three.
static void leaving_while_the_radar_restarts() {
  for (bool walking : {false, true}) {
    Sensor s;
    s.come_in(0);
    s.walk(0, 0, 200);
    if (!walking)
      s.fidget(0, 5 * SECOND);
    const uint32_t from = s.now;
    s.restart_radar();
    s.until_empty(HOUR);
    CHECK(about(s.now - from, walking ? HOLD : 3 * HOLD));
  }
  // Without targets there is only presence, and the radar does not say "nobody" after a restart.
  Sensor fall;
  fall.targets = fall.expected = false;
  fall.put(0, 0, 200, 5);
  fall.wait(HOUR);
  const uint32_t from = fall.now;
  fall.restart_radar();
  fall.until_empty(24 * HOUR);
  CHECK(about(fall.now - from, 3 * HOLD));
}

// Delete False Targets and Reset Absence: whom the radar deletes is not remembered.
static void deleting_the_targets_empties_the_room() {
  for (bool seen : {false, true}) {
    Sensor s;
    s.come_in(0);
    s.sit_down(0, 0, 200);
    if (!seen)
      s.fade(0);
    s.room.tracks_deleted(s.now);
    CHECK(s.room.occupied() == seen);
    s.wait(5 * SECOND);
    s.tracks.clear();
    s.frame();
    CHECK(s.empty() && s.count(Event::DELETED) == 1);
    s.put(0, 20, 200, 30);  // somebody real after all: they count as soon as the radar finds them
    s.frame();
    CHECK(s.room.occupied());
    s.fidget(0, 5 * SECOND);
    s.fade(0);
    s.wait(5 * MINUTE);
    CHECK(s.room.occupied());
  }
}

// The radar can hang over it until it is restarted.
static void deleting_the_targets_hangs_the_radar() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 0, 200);
  s.room.tracks_deleted(s.now);
  s.uart = false;
  s.wait(40 * SECOND);
  CHECK(s.empty());
  s.restart_radar();
  s.wait(SECOND);
  CHECK(s.empty());
}

// It still shows them after a minute: they were not deleted.
static void deleting_the_targets_fails() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 0, 200);
  s.room.tracks_deleted(s.now);
  s.fidget(0, 61 * SECOND);
  s.fade(0);
  s.wait(5 * MINUTE);
  CHECK(s.room.occupied() && s.count(Event::DELETED) == 0);
}

static void deleting_in_a_mode_without_targets() {
  Sensor s;
  s.targets = s.expected = false;
  s.put(0, 0, 200, 5);
  s.wait(MINUTE);
  CHECK(s.room.occupied());
  s.room.tracks_deleted(s.now);
  s.wait(5 * SECOND);
  s.tracks.clear();
  s.frame();
  CHECK(s.empty());
}

static void a_changed_map_does_not_empty_the_room() {
  Grid everywhere;
  for (auto &b : everywhere.bytes)
    b = 0xFF;
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 0, 200);
  s.fidget(0, MINUTE);
  s.room.set_entrance(nullptr);
  s.fidget(0, 5 * SECOND);
  s.room.set_entrance(everywhere.bytes);
  s.fidget(0, 5 * SECOND);
  CHECK(s.room.occupied());
  s.room.set_entrance(DOOR.bytes);
  s.fade(0);
  s.room.set_entrance(everywhere.bytes);
  s.wait(5 * MINUTE);
  CHECK(s.room.occupied());
}

static void lost_frames_do_not_empty_the_room() {
  Sensor s;
  s.come_in(0);
  s.sit_down(0, 0, 200);
  s.uart = false;
  s.wait(25 * SECOND);
  CHECK(s.room.people() == 1 && s.count(Event::FADED) == 0);
  s.uart = true;
  s.fidget(0, 5 * SECOND);
  CHECK(s.count(Event::FADED) == 0 && s.count(Event::FOUND_AGAIN) == 0);

  // The radar never speaks again.
  const uint32_t from = s.now;
  s.uart = false;
  s.wait(2 * HOLD);
  CHECK(s.room.occupied());
  s.until_empty(2 * HOUR);
  CHECK(about(s.now - from, 3 * HOLD));
}

// The empty target frame and 0x0104 = 0 are both lost; neither is ever repeated.
static void a_lost_last_frame() {
  Sensor s;
  s.come_in(0);
  s.walk(0, 0, 200);
  s.lose_last = true;
  s.walk_out(0);
  CHECK(about(s.until_empty(HOUR), LEAVE, 5 * SECOND));
}

static void a_mode_without_targets() {
  for (bool expected : {false, true}) {  // true: the component is wrong about the mode
    Sensor s;
    s.targets = false;
    s.expected = expected;
    s.put(0, 0, 200, 5);
    s.wait(4 * SECOND);
    CHECK(!s.room.known());
    s.wait(2 * SECOND);
    CHECK(s.room.occupied() && s.room.staying());
    s.wait(2 * HOUR);
    CHECK(s.room.occupied());
    s.tracks.clear();
    CHECK(about(s.until_empty(HOUR), HOLD));

    // A lost 0x0104 = 0 does not hold the room for ever.
    s.put(0, 0, 200, 5);
    s.wait(10 * SECOND);
    s.lose_last = true;
    s.tracks.clear();
    CHECK(about(s.until_empty(24 * HOUR), 12 * HOUR, MINUTE));
    s.wait(HOUR);
    CHECK(s.presence && s.empty());
  }
}

// From Fall + Positioning to Fall Detection the radar goes on without a restart: no more targets, and presence,
// which it reports only when it changes, stays on.
static void the_targets_end_but_presence_does_not() {
  for (bool restart : {false, true}) {  // true: the component takes it for a restart of the radar
    Sensor s;
    s.come_in(0);
    s.sit_down(0, 0, 200);
    s.expected = false;
    s.fidget(0, SECOND);  // the radar has not heard of it yet
    s.targets = false;
    if (restart)
      s.room.tracks_lost(s.now);
    s.wait(2 * HOUR);
    CHECK(s.room.occupied() && s.room.staying());
    s.tracks.clear();
    CHECK(about(s.until_empty(HOUR), HOLD));
    CHECK(s.count(Event::ARRIVED) == 2);  // the person, and the same one without a place
  }
}

// Presence came first and the targets a little late: one person, not two.
static void targets_after_all() {
  Sensor s;
  s.targets = false;
  s.put(0, 0, 420, 5);
  s.wait(10 * SECOND);
  CHECK(s.room.occupied());
  s.targets = true;
  s.wait(SECOND);
  CHECK(s.room.people() == 1);
  s.walk(0, 0, 200);
  s.walk_out(0);
  CHECK(about(s.until_empty(HOUR), LEAVE, 5 * SECOND));
}

// Whatever arrives, nothing breaks, and a silent radar's room is empty in the end.
static void nonsense() {
  std::mt19937 random(7);
  auto any = [&](int low, int high) { return std::uniform_int_distribution<int>(low, high)(random); };
  for (int round = 0; round < 40; round++) {
    uint8_t grid[40];
    for (auto &b : grid)
      b = static_cast<uint8_t>(any(0, 255) & any(0, 255) & any(0, 255));
    RoomOccupancy room;
    uint32_t now = start_at;
    room.begin(now, HOLD);
    for (int i = 0; i < 3000; i++) {
      now += any(0, 20) == 0 ? any(0, 20 * MINUTE) : any(0, 1000);
      room.set_entrance(any(0, 9) == 0 ? nullptr : grid);
      RoomOccupancy::Target targets[30];
      const size_t count = any(0, 9) == 0 ? any(0, 30) : any(0, 3);
      for (size_t k = 0; k < count; k++) {
        const bool wild = any(0, 9) == 0;
        targets[k] = {static_cast<uint8_t>(wild ? any(0, 255) : any(0, 4)),
                      static_cast<int16_t>(wild ? any(-32768, 32767) : any(-400, 400)),
                      static_cast<int16_t>(wild ? any(-32768, 32767) : any(0, 700)),
                      static_cast<int16_t>(any(0, 1) ? 0 : any(-32768, 32767)),
                      static_cast<uint32_t>(any(0, 60)) * MINUTE, static_cast<uint8_t>(any(0, 4) ? 0 : any(-1, 3))};
      }
      room.frame(targets, count, now);
      room.tick(now, now - any(0, 9) * any(0, 9) * 1000, any(0, 1), HOLD);
      if (any(0, 200) == 0)
        room.tracks_lost(now);
      if (any(0, 200) == 0)
        room.tracks_deleted(now);
      CHECK(room.occupied() == (room.people() > 0));
      CHECK(room.people() <= RoomOccupancy::MAX_PEOPLE);
    }
    room.frame(nullptr, 0, now);
    for (uint32_t end = now + 3 * HOUR + MINUTE; static_cast<int32_t>(now - end) < 0; now += SECOND)
      room.tick(now, now, false, HOLD);
    CHECK(room.known() && !room.occupied());
  }
}

int main() {
  // Nearly the same on the ESP32.
  static_assert(sizeof(RoomOccupancy) < 1600);

  const std::pair<const char *, void (*)()> TESTS[] = {
#define TEST(name) {#name, name}
      TEST(sitting_still_is_occupied), TEST(walking_out_empties_the_room), TEST(walking_out_into_excluded_cells),
      TEST(walking_out_after_opening_the_door), TEST(talking_in_the_doorway_is_not_leaving), TEST(sitting_with_few_points),
      TEST(standing_in_the_door_is_not_leaving), TEST(turning_round_in_the_door),
      TEST(lost_while_walking_is_not_leaving), TEST(a_glitch_in_the_speed_is_not_walking),
      TEST(put_back_while_walking_out), TEST(put_back_before_the_way_out_is_known), TEST(put_back_across_the_room),
      TEST(put_back_to_where_somebody_sits), TEST(one_is_put_back_and_another_sits_still),
      TEST(turning_round_is_not_being_put_back), TEST(the_last_step_can_be_a_long_one),
      TEST(an_old_record_ends_with_its_track),
      TEST(each_place_has_its_hold_time), TEST(a_short_hold_time_is_kept_everywhere),
      TEST(a_fan_is_not_somebody), TEST(coming_in_is_seen_at_once), TEST(a_ghost_needs_a_quiet_room),
      TEST(without_an_entrance_every_target_counts), TEST(nobody_stays_on_one_spot_for_ever),
      TEST(passing_through), TEST(passing_without_an_entrance), TEST(stopping_is_staying),
      TEST(sitting_down_and_going_silent_is_staying),
      TEST(one_leaves_and_another_sits_still), TEST(walking_past_a_still_person), TEST(coming_in_past_a_still_person),
      TEST(a_visitor_beside_a_still_person), TEST(found_again_farther_on), TEST(two_come_in_as_one), TEST(found_again_under_another_slot), TEST(a_slot_used_again),
      TEST(changing_seats_unseen), TEST(two_tracks_swap), TEST(more_people_than_memory),
      TEST(a_way_out_is_learned), TEST(a_drawn_entrance_is_not_learned),
      TEST(a_way_out_into_excluded_cells_is_learned), TEST(a_seat_is_no_way_out),
      TEST(a_seat_beside_a_way_out), TEST(a_seat_near_a_way_out), TEST(nothing_is_learned_while_somebody_is_seen),
      TEST(animals_do_not_count), TEST(people_count_once_the_filter_has_decided), TEST(a_still_person_turns_into_an_animal),
      TEST(an_esp_restart_leaves_the_room_unknown), TEST(a_radar_restart_does_not_empty_the_room),
      TEST(a_radar_restart_does_not_bring_them_back), TEST(walking_while_the_radar_restarts),
      TEST(one_walks_and_another_sits_still_while_the_radar_restarts), TEST(found_late_after_a_radar_restart),
      TEST(coming_in_after_a_radar_restart), TEST(leaving_while_the_radar_restarts),
      TEST(deleting_the_targets_empties_the_room), TEST(deleting_the_targets_hangs_the_radar),
      TEST(deleting_the_targets_fails), TEST(deleting_in_a_mode_without_targets),
      TEST(a_changed_map_does_not_empty_the_room), TEST(lost_frames_do_not_empty_the_room), TEST(a_lost_last_frame),
      TEST(a_mode_without_targets), TEST(the_targets_end_but_presence_does_not), TEST(targets_after_all), TEST(nonsense),
#undef TEST
  };
  // The same with millis() wrapping round at different moments of each test.
  for (uint32_t start : {0u, 1000u, 0x80000000u - 5 * MINUTE, 0u - 5 * SECOND, 0u - 20 * SECOND, 0u - MINUTE,
                         0u - 8 * MINUTE, 0u - 25 * MINUTE}) {
    start_at = start;
    for (const auto &test : TESTS) {
      const int before = failures;
      test.second();
      if (failures != before)
        printf("FAILED %s\n", test.first);
    }
  }
  printf("%zu tests, %d failures, %zu bytes\n", std::size(TESTS), failures, sizeof(RoomOccupancy));
  return failures != 0;
}
