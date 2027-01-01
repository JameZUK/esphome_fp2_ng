// Tests of fine_zones.h with made-up reports. Run by test_fine_zones.py, or by hand:
//   g++ -std=c++20 -I components/aqara_fp2 tests/fine_zones/test_fine_zones.cpp -o /tmp/t && /tmp/t
#include "fine_zones.h"

#include <algorithm>
#include <cstdio>
#include <random>
#include <vector>

using esphome::aqara_fp2::FineZones;
using Target = FineZones::Target;

static int failures = 0;
#define CHECK(what) \
  do { \
    if (!(what)) { \
      printf("line %d: %s\n", __LINE__, #what); \
      failures++; \
    } \
  } while (0)

static constexpr uint32_t SINK = 1, TOILET = 2, CORNER = 4;

// A sink and a toilet side by side, and an L-shaped corner further off.
static FineZones room() {
  FineZones zones;
  zones.add({{-80, 30}, {-15, 30}, {-15, 100}, {-80, 100}});
  zones.add({{-15, 30}, {40, 30}, {40, 100}, {-15, 100}});
  zones.add({{100, 200}, {200, 200}, {200, 300}, {150, 300}, {150, 250}, {100, 250}});
  return zones;
}

static uint32_t one(FineZones &zones, int16_t x, int16_t y, int16_t speed, uint8_t status = FineZones::PERSON) {
  const Target t{0, x, y, speed, status};
  return zones.report(&t, 1);
}

static void test_walks_through() {
  FineZones z = room();
  CHECK(one(z, 0, 250, -60) == 0);
  CHECK(one(z, 0, 180, -70) == 0);
  CHECK(one(z, 0, 115, -50) == 0);
  CHECK(one(z, 0, 90, -50) == TOILET);
  CHECK(one(z, -40, 70, 20) == SINK);
  CHECK(one(z, -40, 71, 3) == SINK);
  CHECK(one(z, -20, 160, 80) == 0);
}

static void test_a_long_step() {
  FineZones z = room();
  CHECK(one(z, 0, 260, -90) == 0);
  CHECK(one(z, 0, 175, -110) == 0);
  CHECK(one(z, 0, 90, -110) == TOILET);
  CHECK(one(z, 0, 90, 0) == TOILET);  // they stand still
  CHECK(one(z, 2, 88, -9) == TOILET);
  CHECK(one(z, 0, 175, 110) == 0);  // a long step takes them out at once
}

static void test_people_who_walk_past_fast() {
  // A report every 0.75 s: at 1.2 m/s they are 90 cm further on in each.
  for (int speed : {50, 80, 100, 120, 140, 200, 250}) {
    for (int16_t edge : {12, 33, 49, 77}) {  // the zone goes from -edge to edge; no place is right on one
      const int16_t left = -edge;
      for (int phase = 0; phase < 5; phase++) {
        FineZones z;
        z.add({{left, 150}, {edge, 150}, {edge, 250}, {left, 250}});
        const int step = speed * 3 / 4;
        std::vector<int> on;  // where they were in the reports that had them in the zone
        for (int x = -400 + phase * step / 5; x < 400; x += step) {
          if (one(z, x, 200, speed + (x & 1)) != 0)
            on.push_back(x);
        }
        CHECK(!on.empty());
        if (on.empty())
          continue;
        // From the first report inside or beyond it to the last one inside or up to 15 cm beyond.
        CHECK(on.front() >= left && on.front() - step < left);
        CHECK(on.back() <= std::max(on.front(), edge + 15));
      }
    }
  }
}

static void test_zones_they_only_walk_through() {
  // Both lie between two places, so they come on together, for this report.
  FineZones z = room();
  CHECK(one(z, 60, 65, -120) == 0);
  CHECK(one(z, -95, 65, -121) == (SINK | TOILET));
  CHECK(one(z, -93, 65, 20) == 0);  // although they stand 13 cm beside the sink

  // A way that cuts a corner, one past it, and one through the notch of the L.
  z = room();
  CHECK(one(z, 30, 110, -50) == 0);
  CHECK(one(z, 50, 80, -51) == TOILET);
  z = room();
  CHECK(one(z, 40, 130, -50) == 0);
  CHECK(one(z, 70, 80, -51) == 0);
  z = room();
  CHECK(one(z, 110, 260, 50) == 0);
  CHECK(one(z, 140, 290, 51) == 0);

  // The first report has no way before it. Nor has one without a sign of life.
  z = room();
  CHECK(one(z, 0, 120, 70) == 0);
  CHECK(one(z, 0, 20, 0) == 0);
}

static void test_the_other_shapes() {
  FineZones z = room();
  CHECK(one(z, 120, 225, 10) == CORNER);
  z = room();
  CHECK(one(z, 175, 290, 10) == CORNER);
  z = room();
  CHECK(one(z, 120, 290, 10) == 0);  // the notch of the L
}

static void test_a_place_that_jumps_about() {
  FineZones z = room();
  CHECK(one(z, -20, 60, 5) == SINK);
  // Up to 15 cm beyond the edge they are still at the sink, and now at the toilet too.
  CHECK(one(z, -10, 60, 6) == (SINK | TOILET));
  CHECK(one(z, -1, 60, 5) == (SINK | TOILET));
  CHECK(one(z, 3, 60, 5) == TOILET);
  CHECK(one(z, -29, 60, 5) == (SINK | TOILET));
  CHECK(one(z, -31, 60, 5) == SINK);
}

static void test_lost_in_the_zone() {
  // They stand still: the place is repeated, with speed 0.
  FineZones z = room();
  CHECK(one(z, -40, 60, 12) == SINK);
  for (int i = 0; i < 100; i++)
    CHECK(one(z, -40, 60, 0) == SINK);
  CHECK(z.report(nullptr, 0) == 0);  // the radar has given them up
}

static void test_put_back_into_a_zone() {
  // They walk from the sink to the door. The radar loses them there and puts them back.
  FineZones z = room();
  CHECK(one(z, -40, 60, 12) == SINK);
  CHECK(one(z, -60, 160, 70) == 0);
  CHECK(one(z, -90, 230, 75) == 0);
  for (int i = 0; i < 100; i++)
    CHECK(one(z, -40, 60, 0) == 0);
  CHECK(one(z, -41, 60, 4) == SINK);  // they are there after all

  // The same, and the report that puts them back still has the speed they had.
  z = room();
  CHECK(one(z, -40, 60, 12) == SINK);
  CHECK(one(z, -60, 120, 70) == 0);
  CHECK(one(z, -90, 180, 75) == 0);
  CHECK(one(z, -40, 60, 76) == 0);
  for (int i = 0; i < 100; i++)
    CHECK(one(z, -40, 60, i < 50 ? 76 : 0) == 0);
}

// As the radar's own code did it in a simulation: one or two small steps at
// the door, and back to where they had stood, with a speed.
static void test_put_back_after_a_small_step() {
  const std::vector<std::vector<Target>> ways = {
      {{0, -40, 60, 13}, {0, 20, 153, 103}, {0, 29, 171, 26}, {0, 28, 165, 13}, {0, -40, 60, 73}},
      {{0, -40, 60, 2}, {0, -44, 126, 84}, {0, -55, 181, 53}, {0, -59, 180, 15}, {0, -59, 180, 29}, {0, -40, 60, 68}},
      {{0, -40, 60, 4}, {0, -39, 90, 28}, {0, -50, 148, 88}, {0, -82, 192, 49}, {0, -86, 188, 9}, {0, -86, 188, 28}, {0, -39, 62, 69}},
      {{0, -40, 60, 6}, {0, -16, 78, 34}, {0, 29, 149, 105}, {0, 29, 184, 38}, {0, 27, 183, 16}, {0, -40, 60, 71}},
  };
  for (const auto &way : ways) {
    FineZones z = room();
    CHECK(z.report(&way[0], 1) == SINK);
    for (size_t i = 2; i < way.size() - 1; i++)
      CHECK((z.report(&way[i], 1) & SINK) == 0);
    for (int i = 0; i < 400; i++)
      CHECK(z.report(&way.back(), 1) == 0);
  }
}

static void test_put_back_and_found_again() {
  // At the door, where they have been all the time: the way there isn't real either.
  FineZones z;
  z.add({{-80, 30}, {-15, 30}, {-15, 100}, {-80, 100}});
  z.add({{-100, 120}, {0, 120}, {0, 160}, {-100, 160}});
  CHECK(one(z, -40, 60, 12) == 1);
  CHECK(one(z, -60, 110, 70) == 1);
  CHECK(one(z, -70, 170, 75) == 2);
  CHECK(one(z, -90, 200, 60) == 0);
  for (int i = 0; i < 10; i++)
    CHECK(one(z, -40, 60, 61) == 0);
  CHECK(one(z, -90, 200, 50) == 0);
  CHECK(one(z, -91, 203, 20) == 0);
}

static void test_people_who_turn_round() {
  // A long step back the way they came may be the radar: it counts from the next sign of life on.
  FineZones z = room();
  CHECK(one(z, 0, 90, 90) == TOILET);
  CHECK(one(z, 0, 170, 110) == 0);
  CHECK(one(z, 0, 255, 112) == 0);
  CHECK(one(z, 0, 175, 110) == 0);
  CHECK(one(z, 0, 95, 111) == TOILET);

  z = room();
  CHECK(one(z, 0, 90, 90) == TOILET);
  CHECK(one(z, 0, 170, 110) == 0);
  CHECK(one(z, 0, 85, 111) == 0);
  CHECK(one(z, 1, 80, 20) == TOILET);

  // Round a corner they count at once.
  z = room();
  CHECK(one(z, 60, 170, 110) == 0);
  CHECK(one(z, -40, 170, 110) == 0);
  CHECK(one(z, -40, 85, 111) == SINK);
}

static void test_put_back_out_of_a_zone() {
  FineZones z = room();
  CHECK(one(z, -40, 60, 12) == SINK);
  CHECK(one(z, 0, 200, 0) == 0);
  CHECK(one(z, -40, 60, 0) == 0);
  CHECK(one(z, -40, 60, 5) == SINK);
}

static void test_in_an_excluded_cell() {
  // The radar repeats the last record from outside, speed included.
  FineZones z = room();
  one(z, 0, 160, -70);
  FineZones y;
  y.add({{-20, 140}, {20, 140}, {20, 180}, {-20, 180}});
  CHECK(one(y, 0, 160, -70) == 1);
  FineZones x;
  CHECK(one(x, 0, 160, -70) == 0);  // no zones at all
  x.add({{-20, 140}, {20, 140}, {20, 180}, {-20, 180}});
  CHECK(one(x, 0, 160, -70) == 0);  // the same record again is no sign of life
  CHECK(one(x, 0, 160, -71) == 1);
}

static void test_two_people() {
  FineZones z = room();
  const Target both[] = {{3, -40, 60, 10}, {7, 0, 60, 10}};
  CHECK(z.report(both, 2) == (SINK | TOILET));
  const Target second[] = {{7, 0, 61, 10}};
  CHECK(z.report(second, 1) == TOILET);
  const Target same_zone[] = {{3, 10, 50, 10}, {7, 0, 60, 10}};
  CHECK(z.report(same_zone, 2) == TOILET);
  const Target first[] = {{3, 10, 51, 10}};
  CHECK(z.report(first, 1) == TOILET);
}

static void test_animals() {
  // The pet filter says 1 for an animal, and 0xFF until it has decided.
  FineZones z = room();
  CHECK(one(z, -40, 60, 10, 1) == 0);
  CHECK(one(z, 0, 60, 30, 1) == 0);
  CHECK(one(z, -95, 65, 121, 1) == 0);

  // Not before it says that they are a person, and then at once: it only
  // decides about somebody it sees.
  z = room();
  CHECK(one(z, -40, 60, 10, 0xFF) == 0);
  CHECK(one(z, -42, 61, 12, 0xFF) == 0);
  CHECK(one(z, -42, 61, 12, 0) == SINK);
  CHECK(one(z, -42, 61, 13, 0xFF) == SINK);  // still the same person, as for the radar
  CHECK(one(z, 10, 61, 40, 0xFF) == TOILET);
  CHECK(one(z, 10, 61, 41, 1) == 0);
  CHECK(one(z, 10, 61, 42, 0xFF) == 0);

  z = room();
  CHECK(one(z, 60, 65, 120, 0xFF) == 0);
  CHECK(one(z, -95, 65, 121, 0) == (SINK | TOILET));  // they were the same before

  const Target both[] = {{0, -40, 60, 10, 1}, {1, 0, 60, 10, 0}};
  z = room();
  CHECK(z.report(both, 2) == TOILET);
}

static void test_a_slot_that_is_used_again() {
  FineZones z = room();
  CHECK(one(z, -40, 60, 10) == SINK);
  CHECK(z.report(nullptr, 0) == 0);
  CHECK(one(z, -40, 60, 0) == 0);
  CHECK(one(z, -40, 60, 10) == SINK);

  // Somebody else: there is no way from one to the other.
  z = room();
  CHECK(one(z, 0, 130, 50) == 0);
  CHECK(z.report(nullptr, 0) == 0);
  CHECK(one(z, 0, 20, 50) == 0);
}

static void test_records_that_make_no_sense() {
  FineZones z = room();
  const Target odd[] = {{10, -40, 60, 10}, {255, -40, 60, 10}, {0, 32767, -32768, 32767}, {0, -32768, 32767, -32768}};
  CHECK(z.report(odd, 4) == 0);
  std::mt19937 r(1);
  for (int i = 0; i < 200000; i++) {
    Target t[4];
    for (auto &x : t)
      x = {static_cast<uint8_t>(r()), static_cast<int16_t>(r()), static_cast<int16_t>(r()), static_cast<int16_t>(r()),
           static_cast<uint8_t>(r())};
    CHECK(z.report(t, r() % 5) < 8);
  }
}

static void test_flat_zones() {
  // Points in a line, or twice the same: never on, and no division by zero.
  FineZones z;
  z.add({{0, 100}, {50, 100}, {100, 100}});
  z.add({{0, 100}, {0, 100}, {0, 100}});
  CHECK(one(z, 50, 100, 10) == 0);
  CHECK(one(z, 0, 100, 10) == 0);
}

static void test_all_zones() {
  FineZones z;
  for (size_t i = 0; i < FineZones::MAX_ZONES; i++)
    z.add({{0, 0}, {100, 0}, {100, 100}, {0, 100}});
  CHECK(one(z, 50, 50, 10) == 0xFFFFFFFF);
  CHECK(one(z, 50, 150, 10) == 0);
}

int main() {
  test_walks_through();
  test_a_long_step();
  test_people_who_walk_past_fast();
  test_zones_they_only_walk_through();
  test_the_other_shapes();
  test_a_place_that_jumps_about();
  test_lost_in_the_zone();
  test_put_back_into_a_zone();
  test_put_back_after_a_small_step();
  test_put_back_and_found_again();
  test_people_who_turn_round();
  test_put_back_out_of_a_zone();
  test_in_an_excluded_cell();
  test_two_people();
  test_animals();
  test_a_slot_that_is_used_again();
  test_records_that_make_no_sense();
  test_flat_zones();
  test_all_zones();
  printf(failures ? "%d failed\n" : "all passed\n", failures);
  return failures != 0;
}
