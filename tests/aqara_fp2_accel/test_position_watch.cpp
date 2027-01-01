// Runs components/aqara_fp2_accel/position_watch.h against a simulated
// accelerometer. test_position_watch.py compiles and starts it.

#include <cstdio>
#include <cstring>
#include <functional>
#include <limits>
#include <random>
#include <vector>

#include "position_watch.h"

using namespace esphome::aqara_fp2_accel;

static int failures = 0;
#define CHECK(condition) \
  do { \
    if (!(condition)) { \
      printf("  %s:%d: failed: %s\n", __FILE__, __LINE__, #condition); \
      failures++; \
    } \
  } while (0)

// Normally distributed numbers. A table, because the runs below read hundreds
// of millions of samples.
static double gauss(uint32_t &at) {
  static const std::vector<double> table = [] {
    std::mt19937 random(1);
    std::normal_distribution<double> normal;
    std::vector<double> values(1 << 16);
    for (double &value : values)
      value = normal(random);
    return values;
  }();
  at = at * 1664525u + 1013904223u;
  return table[at >> 16];
}

enum State { UNKNOWN, IN_PLACE, MOVED };
enum Readings { GOOD, NONE, ZEROS, ONES, FULL_SCALE, FROZEN, ONLY_NOISE };

// A sensor on a wall with a da218B, and what aqara_fp2_accel.cpp does around
// the watch: samples in blocks of ten, saves, publishes.
struct Rig {
  double pitch{0.0}, roll{0.0};       // how it hangs, in degrees; 0/0 is upright
  double offset[3]{-19.0, 2.0, -22.0};  // the chip's zero point, in counts
  double noise{7.0};                  // counts RMS per sample
  Readings readings{GOOD};
  int corrupt_every{0};               // every nth read ends in 0xFF bytes
  std::function<void(double t, double *xyz)> shake;  // added to each sample, in counts

  uint32_t interval_ms;
  uint32_t now;  // millis()
  double t{0.0};  // seconds since the rig was built
  uint32_t noise_at{0};
  int16_t samples[3][10]{};
  size_t filled{0};
  uint64_t reads{0};

  PositionWatch watch;
  PositionRecord flash{};
  bool stored{false};
  float threshold;

  State state{UNKNOWN};
  struct Change {
    double t;
    State state;
  };
  std::vector<Change> changes;
  int references{0}, expired{0}, lost{0}, saves{0};
  float largest_angle{0.0f};

  explicit Rig(uint32_t start_ms = 5000, uint32_t interval = 100, float threshold_deg = 5.0f)
      : interval_ms(interval), now(start_ms), threshold(threshold_deg) {
    restart();
  }

  void restart() {
    watch = PositionWatch{};
    watch.setup(threshold, 10 * (interval_ms + 5), now);
    if (stored)
      CHECK(watch.restore(flash));
    filled = 0;
    state = UNKNOWN;
    changes.clear();
  }

  void read_sample() {
    const double p = pitch * M_PI / 180.0, r = roll * M_PI / 180.0;
    double xyz[3] = {1024.0 * std::sin(r) * std::cos(p), -1024.0 * std::cos(r) * std::cos(p), 1024.0 * std::sin(p)};
    if (shake)
      shake(t, xyz);
    if (readings == ONLY_NOISE)
      xyz[0] = xyz[1] = xyz[2] = 0.0;
    reads++;
    const bool corrupt = corrupt_every != 0 && reads % corrupt_every == 0;
    for (int axis = 0; axis < 3; axis++) {
      const double value = std::round(xyz[axis] + offset[axis] + noise * gauss(noise_at));
      int16_t raw = static_cast<int16_t>(std::max(-2048.0, std::min(2047.0, value)));
      if (readings == ZEROS)
        raw = 0;
      else if (readings == ONES || (corrupt && axis > 0))
        raw = -1;
      else if (readings == FULL_SCALE)
        raw = 2047;
      else if (readings == FROZEN && reads > 1)
        raw = samples[axis][(filled + 9) % 10];
      samples[axis][filled] = raw;
    }
    filled++;
  }

  void handle(uint8_t events) {
    if (events & PositionWatch::RECORD_CHANGED) {
      flash = watch.record();
      stored = true;
      saves++;
    }
    if (events & PositionWatch::REFERENCE_TAKEN)
      references++;
    if (events & PositionWatch::CONFIRM_EXPIRED)
      expired++;
    if (events & PositionWatch::READINGS_LOST)
      lost++;
    const State after = !watch.known() ? UNKNOWN : watch.moved() ? MOVED : IN_PLACE;
    CHECK(after == state || (events & PositionWatch::STATE_CHANGED));
    if (after != state)
      changes.push_back({t, after});
    state = after;
    if (watch.known())
      largest_angle = std::max(largest_angle, watch.angle_deg());
  }

  // One sample period; the main loop runs in between.
  void step() {
    if (readings != NONE)
      read_sample();
    now += interval_ms + 5;
    t += (interval_ms + 5) / 1000.0;
    if (filled < 10) {
      handle(watch.update(nullptr, now));
      return;
    }
    filled = 0;
    const AccelBlock block = summarise_block(samples[0], samples[1], samples[2], 10);
    handle(watch.update(&block, now));
  }

  void run(double seconds) {
    const double end = t + seconds;
    while (t < end)
      step();
  }

  // Seconds until the state is `wanted`, or a big number.
  double wait_for(State wanted, double limit = 600.0) {
    const double start = t;
    while (state != wanted && t - start < limit)
      step();
    return state == wanted ? t - start : 1e9;
  }

  void hang(double new_pitch, double new_roll) {
    pitch = new_pitch;
    roll = new_roll;
  }

  // A sensor with a reference at 0/0 and a clean slate.
  void mount() {
    run(660.0);
    CHECK(references == 1);
    CHECK(state == IN_PLACE);
    changes.clear();
    largest_angle = 0.0f;
  }

  double reference_error() const {
    const double p = pitch * M_PI / 180.0, r = roll * M_PI / 180.0;
    const GravityVector truth{static_cast<float>(1024.0 * std::sin(r) * std::cos(p) + offset[0]),
                              static_cast<float>(-1024.0 * std::cos(r) * std::cos(p) + offset[1]),
                              static_cast<float>(1024.0 * std::sin(p) + offset[2])};
    return angle_between_deg(flash.reference, truth);
  }
};

// Somebody turns it 17 degrees to and fro.
static void turn_about(double t, double *xyz) { xyz[0] += 1024.0 * std::sin(0.3 * std::sin(t)); }

// Strong vibration, 0.3 g RMS, that leaves the mean direction as it is.
static void shake_in_place(double t, double *xyz) {
  xyz[0] += 300.0 * std::sin(t * 143.0);
  xyz[2] += 300.0 * std::cos(t * 171.0);
}

static bool same_record(const PositionRecord &a, const PositionRecord &b) { return memcmp(&a, &b, sizeof(a)) == 0; }

static void test_angle_and_blocks() {
  const GravityVector down{0.0f, -1024.0f, 0.0f};
  for (float deg : {0.0f, 0.1f, 5.0f, 20.0f, 90.0f, 179.0f}) {
    const float rad = deg * static_cast<float>(M_PI) / 180.0f;
    const GravityVector turned{0.0f, -900.0f * std::cos(rad), 900.0f * std::sin(rad)};
    CHECK(std::fabs(angle_between_deg(down, turned) - deg) < 0.01f);
  }

  const int16_t x[10] = {0, 2, 0, 2, 0, 2, 0, 2, 0, 2};
  const int16_t y[10] = {-1000, -1002, -1000, -1002, -1000, -1002, -1000, -1002, -1000, -1002};
  const int16_t z[10] = {-5, -7, -5, -7, -5, -7, -5, -7, -5, -7};
  const AccelBlock block = summarise_block(x, y, z, 10);
  CHECK(block.mean.x == 1.0f && block.mean.y == -1001.0f && block.mean.z == -6.0f);
  CHECK(std::fabs(block.spread - std::sqrt(3.0f)) < 1e-4f);
  CHECK(!block.frozen);
  const int16_t constant[10] = {7, 7, 7, 7, 7, 7, 7, 7, 7, 7};
  CHECK(summarise_block(x, constant, z, 10).frozen);
}

static void test_stored_record_must_be_gravity() {
  PositionWatch watch;
  PositionRecord record;
  CHECK(!watch.restore(record));
  record.reference = {std::numeric_limits<float>::quiet_NaN(), -1000.0f, 0.0f};
  CHECK(!watch.restore(record));
  record.reference = {3000.0f, -1000.0f, 0.0f};
  CHECK(!watch.restore(record));
  CHECK(!watch.has_reference());
  record.reference = {30.0f, -1000.0f, 0.0f};
  CHECK(watch.restore(record));
  CHECK(watch.has_reference() && !watch.known());

  // A damaged record is not replaced without being asked.
  Rig rig;
  CHECK(!rig.watch.restore(PositionRecord{}));
  rig.run(3600.0);
  CHECK(rig.references == 0 && rig.state == UNKNOWN);
  rig.watch.confirm(rig.now);
  CHECK(rig.wait_for(IN_PLACE) < 13.0);
  CHECK(rig.references == 1);
}

static void test_noise_for_days() {
  for (double noise : {3.4, 7.0, 12.0}) {
    Rig rig;
    rig.noise = noise;
    rig.hang(12.0, -3.0);  // no mount is exactly upright
    rig.run(590.0);
    CHECK(rig.state == UNKNOWN && rig.references == 0);
    rig.run(20.0);
    CHECK(rig.state == IN_PLACE && rig.references == 1);
    CHECK(rig.reference_error() < 0.2);
    rig.run((noise < 7.0 ? 1 : 3) * 86400.0);
    CHECK(rig.changes.size() == 1 && rig.references == 1 && rig.saves == 1 && rig.lost == 0);
    CHECK(rig.largest_angle < 0.6f);
  }
}

static void test_temperature_drift() {
  // 0.6 mg/K on every axis, 40 K a day, in the direction that turns most.
  Rig rig;
  rig.mount();
  const double base[3] = {rig.offset[0], rig.offset[1], rig.offset[2]};
  auto warm = [&](double kelvin) {
    rig.offset[0] = base[0] + 0.6 * 1.024 * kelvin;
    rig.offset[2] = base[2] + 0.6 * 1.024 * kelvin;
  };
  for (int minute = 0; minute < 3 * 1440; minute++) {
    warm(20.0 - 20.0 * std::cos(minute * 2.0 * M_PI / 1440.0));
    rig.run(60.0);
  }
  CHECK(rig.changes.empty() && rig.references == 1);
  CHECK(rig.largest_angle > 1.5f && rig.largest_angle < 2.6f);

  // Put back at the far end of the drift, "moved" still clears.
  warm(40.0);
  rig.hang(9.0, 0.0);
  CHECK(rig.wait_for(MOVED) < 13.0);
  rig.hang(0.0, 0.0);
  CHECK(rig.wait_for(IN_PLACE) < 13.0);
}

static void test_slam() {
  // Rings at 30 Hz with a peak of 0.6 g, gone after two seconds.
  Rig rig;
  rig.mount();
  double hit = 0.0;
  rig.shake = [&](double t, double *xyz) {
    const double since = t - hit;
    if (since >= 0.0 && since < 2.0) {
      const double swing = 600.0 * std::exp(-since / 0.4) * std::cos(since * 2.0 * M_PI * 30.0);
      xyz[2] += swing;
      xyz[0] += 0.4 * swing;
    }
  };
  for (int i = 0; i < 300; i++) {
    hit = rig.t + 0.037 * (i % 30);
    rig.run(23.0);
  }
  CHECK(rig.changes.empty() && rig.references == 1);

  // Swings 25 degrees out for eight seconds and settles back.
  rig.shake = nullptr;
  for (int i = 0; i < 20; i++) {
    rig.hang(25.0, 10.0);
    rig.run(8.0);
    rig.hang(0.0, 0.0);
    rig.run(30.0);
  }
  CHECK(rig.changes.empty() && rig.references == 1);
}

static void test_knock_and_put_back() {
  struct {
    double pitch, roll;
  } const knocks[] = {{6.0, 0.0}, {-6.0, 0.0}, {0.0, 6.0}, {4.5, -4.5}, {20.0, 0.0}, {0.0, -90.0}, {90.0, 0.0}, {0.0, 180.0}};
  for (const auto &knock : knocks) {
    Rig rig;
    rig.mount();
    const PositionRecord before = rig.flash;
    rig.hang(knock.pitch, knock.roll);
    const double on = rig.wait_for(MOVED);
    CHECK(on > 9.0 && on < 13.0);
    rig.run(3600.0);
    CHECK(rig.state == MOVED && rig.changes.size() == 1);

    rig.hang(1.5, -1.0);  // nobody puts it back exactly
    const double off = rig.wait_for(IN_PLACE);
    CHECK(off > 9.0 && off < 13.0);
    rig.run(3600.0);
    CHECK(rig.changes.size() == 2 && rig.references == 1);
    CHECK(same_record(rig.flash, before));
  }

  Rig rig;
  rig.mount();
  rig.hang(4.0, 0.0);  // below the threshold
  rig.run(86400.0);
  CHECK(rig.changes.empty());
  CHECK(std::fabs(rig.watch.angle_deg() - 4.0f) < 0.3f);
  rig.hang(5.7, 0.0);  // and a little further
  CHECK(rig.wait_for(MOVED) < 60.0);
  rig.hang(0.0, 0.0);
  CHECK(rig.wait_for(IN_PLACE) < 13.0);
  rig.changes.clear();

  // Glue that gives way, a degree an hour. The angle follows, the reference
  // doesn't.
  for (int minute = 0; minute < 8 * 60; minute++) {
    rig.pitch = minute / 60.0;
    rig.run(60.0);
    CHECK(std::fabs(rig.watch.angle_deg() - rig.pitch) < 0.3);
    CHECK((rig.state == MOVED) == (rig.pitch > 5.0) || std::fabs(rig.pitch - 5.0) < 0.2);
  }
  CHECK(rig.state == MOVED && rig.changes.size() == 1 && rig.references == 1);

  // Knocked and still shaking, next to a machine: noticed all the same.
  Rig shaken;
  shaken.mount();
  shaken.shake = shake_in_place;
  shaken.run(600.0);
  CHECK(shaken.changes.empty());
  shaken.hang(12.0, 0.0);
  const double on = shaken.wait_for(MOVED);
  CHECK(on > 9.0 && on < 13.0);
}

static void test_restart() {
  Rig rig;
  rig.mount();
  const PositionRecord in_place = rig.flash;

  // In place before and after: known from the first block on.
  rig.restart();
  CHECK(rig.wait_for(IN_PLACE) < 1.2);

  // Knocked, then restarted: on from the first block, and never off.
  rig.hang(8.0, 0.0);
  CHECK(rig.wait_for(MOVED) < 13.0);
  rig.restart();
  CHECK(rig.wait_for(MOVED) < 1.2);
  rig.run(86400.0);
  CHECK(rig.changes.size() == 1);

  // Between the two limits the stored state decides.
  rig.hang(4.0, 0.0);
  rig.run(60.0);
  rig.restart();
  CHECK(rig.wait_for(MOVED) < 1.2);

  // Put back while the power was off: not known until it has held.
  rig.hang(0.0, 0.0);
  rig.restart();
  const double off = rig.wait_for(IN_PLACE);
  CHECK(off > 9.0 && off < 13.0 && rig.changes.size() == 1);

  rig.hang(4.0, 0.0);
  rig.restart();
  CHECK(rig.wait_for(IN_PLACE) < 1.2);

  // Knocked while the power was off, or by what cut it.
  rig.hang(0.0, 30.0);
  rig.restart();
  const double on = rig.wait_for(MOVED);
  CHECK(on > 9.0 && on < 13.0 && rig.changes.size() == 1);
  rig.run(86400.0);
  CHECK(rig.changes.size() == 1);

  // None of this touched the reference.
  CHECK(rig.references == 1);
  CHECK(memcmp(&rig.flash.reference, &in_place.reference, sizeof(GravityVector)) == 0);
}

static void test_first_start_in_a_hand() {
  for (double tremor : {30.0, 8.0}) {  // counts; a tired hand and a very calm one
    Rig rig;
    rig.shake = [&](double t, double *xyz) {
      const double lean = 6.0 * std::sin(t / 7.0) + 4.0 * std::sin(t / 2.3);  // degrees
      xyz[0] += 1024.0 * std::sin(lean * M_PI / 180.0) + tremor * std::sin(t * 2.0 * M_PI * 9.0);
      xyz[2] += tremor * std::cos(t * 2.0 * M_PI * 8.0);
    };
    rig.hang(40.0, 15.0);
    rig.run(20 * 60.0);
    CHECK(rig.references == 0 && rig.state == UNKNOWN);

    // On the wall; a last push after nine minutes starts the wait again.
    rig.shake = nullptr;
    rig.hang(10.0, 0.0);
    rig.run(9 * 60.0);
    rig.hang(14.0, 0.0);
    rig.run(9 * 60.0);
    CHECK(rig.references == 0 && rig.state == UNKNOWN);
    rig.run(2 * 60.0);
    CHECK(rig.references == 1 && rig.state == IN_PLACE);
    CHECK(rig.reference_error() < 0.2);
  }

  // Doors that slam all the time don't hold up the first reference.
  Rig rig;
  rig.shake = [](double t, double *xyz) {
    const double since = std::fmod(t, 45.0);
    xyz[2] += 600.0 * std::exp(-since / 0.4) * std::cos(since * 2.0 * M_PI * 30.0);
  };
  rig.run(700.0);
  CHECK(rig.references == 1 && rig.reference_error() < 0.2);
}

static void test_bad_readings() {
  for (Readings bad : {NONE, ZEROS, ONES, FULL_SCALE, FROZEN, ONLY_NOISE}) {
    // From the start: no reference, no state, one message.
    Rig dead;
    dead.readings = bad;
    dead.run(4 * 3600.0);
    CHECK(dead.references == 0 && dead.changes.empty() && dead.lost == 1);

    // Later: unknown after a minute, and back as it was with the readings.
    for (double pitch : {0.0, 15.0}) {
      Rig rig;
      rig.mount();
      rig.hang(pitch, 0.0);
      rig.run(30.0);
      const State before = rig.state;
      CHECK(before == (pitch > 0.0 ? MOVED : IN_PLACE));
      const PositionRecord record = rig.flash;
      rig.readings = bad;
      rig.run(50.0);
      CHECK(rig.state == before);
      const double unknown = rig.wait_for(UNKNOWN);
      CHECK(unknown > 5.0 && unknown < 25.0);
      rig.run(4 * 3600.0);
      CHECK(rig.state == UNKNOWN && rig.lost == 1);
      rig.readings = GOOD;
      CHECK(rig.wait_for(before) < 2.5);
      CHECK(rig.references == 1 && same_record(rig.flash, record));
    }
  }

  // Bad readings interrupt the ten seconds: they need to be ten in one go.
  for (Readings bad : {FROZEN, NONE}) {
    Rig broken;
    broken.mount();
    broken.hang(20.0, 0.0);
    broken.run(7.0);
    broken.readings = bad;
    broken.run(bad == NONE ? 90.0 : 2.1);
    broken.readings = GOOD;
    const double on = broken.wait_for(MOVED);
    CHECK(on > 9.0 && on < 13.0);
  }

  // Reads that end in 0xFF bytes now and then change nothing. They don't
  // hold up the first reference, and it is not made from them.
  Rig rig;
  rig.hang(35.0, 0.0);
  rig.corrupt_every = 2000;
  rig.run(660.0);
  CHECK(rig.references == 1 && rig.reference_error() < 0.2);
  rig.run(86400.0);
  CHECK(rig.changes.size() == 1);
  rig.corrupt_every = 25;
  rig.run(86400.0);
  CHECK(rig.changes.size() == 1 && rig.references == 1);
}

static void test_confirm() {
  // A new position on purpose.
  Rig rig;
  rig.mount();
  rig.hang(20.0, 0.0);
  CHECK(rig.wait_for(MOVED) < 13.0);
  rig.run(3600.0);
  rig.watch.confirm(rig.now);
  const double off = rig.wait_for(IN_PLACE);
  CHECK(off > 9.0 && off < 13.0);
  CHECK(rig.references == 2 && rig.flash.moved == 0 && rig.reference_error() < 0.2);
  rig.hang(0.0, 0.0);  // the old position is the wrong one now
  CHECK(rig.wait_for(MOVED) < 13.0);

  // Pressed just after the last push, in the middle of a block.
  for (int phase = 0; phase < 10; phase++) {
    Rig pushed;
    pushed.mount();
    while (pushed.filled != static_cast<size_t>(phase))
      pushed.step();
    pushed.hang(1.9, 0.0);  // small enough not to restart the averaging
    pushed.watch.confirm(pushed.now);
    pushed.run(13.0);
    CHECK(pushed.references == 2 && pushed.reference_error() < 0.15);
  }

  // One more push while it is averaging: only the time after it counts.
  Rig again;
  again.mount();
  again.watch.confirm(again.now);
  again.run(7.0);
  again.hang(1.9, 0.0);
  again.shake = shake_in_place;
  again.run(1.0);
  again.shake = nullptr;
  again.run(14.0);
  CHECK(again.references == 2 && again.reference_error() < 0.15);

  // Pressed on a new sensor: no need to wait ten minutes.
  Rig fresh;
  fresh.hang(5.0, 0.0);
  fresh.run(3.0);
  fresh.watch.confirm(fresh.now);
  CHECK(fresh.wait_for(IN_PLACE) < 13.0);
  CHECK(fresh.references == 1 && fresh.reference_error() < 0.2);

  // Still being turned about, or shaken: gives up after a minute and keeps
  // the old reference, also when the sensor is steady later.
  for (auto unrest : {turn_about, shake_in_place}) {
    Rig busy;
    busy.mount();
    const PositionRecord record = busy.flash;
    busy.shake = unrest;
    busy.watch.confirm(busy.now);
    busy.run(60.0);
    CHECK(busy.expired == 0);
    busy.run(10.0);
    CHECK(busy.expired == 1);
    busy.shake = nullptr;
    busy.hang(15.0, 0.0);
    busy.run(3600.0);
    CHECK(busy.references == 1 && busy.expired == 1 && busy.state == MOVED);
    CHECK(memcmp(&busy.flash.reference, &record.reference, sizeof(GravityVector)) == 0);
  }

  // No readings: gives up too.
  Rig silent;
  silent.mount();
  silent.readings = NONE;
  silent.watch.confirm(silent.now);
  silent.run(70.0);
  CHECK(silent.expired == 1 && silent.lost == 1 && silent.references == 1);
}

static void test_slow_update_interval() {
  // Ten samples a second apart, and five seconds apart: at least two blocks.
  for (uint32_t interval : {1000u, 5000u}) {
    const double block_s = 10 * (interval + 5) / 1000.0;
    Rig rig(5000, interval);
    rig.run(660.0 + block_s);
    CHECK(rig.references == 1 && rig.state == IN_PLACE);
    rig.hang(8.0, 0.0);
    const double on = rig.wait_for(MOVED);
    CHECK(on > block_s && on < 3.1 * block_s);
    rig.watch.confirm(rig.now);
    rig.run(4 * block_s);
    CHECK(rig.references == 2 && rig.expired == 0 && rig.state == IN_PLACE);
    rig.run(86400.0);
    CHECK(rig.lost == 0);
  }
}

static void test_millis_wrap() {
  // The same story with the wrap at every point of it.
  for (uint32_t before_wrap = 0; before_wrap < 1000000; before_wrap += 6700) {
    Rig rig(static_cast<uint32_t>(0) - before_wrap);
    rig.run(610.0);
    CHECK(rig.references == 1 && rig.state == IN_PLACE);
    rig.hang(8.0, 0.0);
    double seconds = rig.wait_for(MOVED);
    CHECK(seconds > 9.0 && seconds < 13.0);
    rig.readings = NONE;
    seconds = rig.wait_for(UNKNOWN);
    CHECK(seconds > 60.0 && seconds < 70.0);
    rig.readings = GOOD;
    CHECK(rig.wait_for(MOVED) < 2.5);
    rig.shake = turn_about;
    rig.watch.confirm(rig.now);
    rig.run(60.0);
    CHECK(rig.expired == 0);
    rig.run(10.0);
    CHECK(rig.expired == 1);
    rig.shake = nullptr;
    rig.watch.confirm(rig.now);
    seconds = rig.wait_for(IN_PLACE);
    CHECK(seconds > 9.0 && seconds < 13.0 && rig.references == 2);
  }

  // Four months without readings: one message, and unknown throughout.
  Rig rig;
  rig.mount();
  rig.readings = NONE;
  for (int minute = 0; minute < 120 * 1440; minute++) {
    rig.now += 60000;
    rig.handle(rig.watch.update(nullptr, rig.now));
  }
  CHECK(rig.state == UNKNOWN && rig.lost == 1 && rig.changes.size() == 1);
  rig.readings = GOOD;
  CHECK(rig.wait_for(IN_PLACE) < 1.2);
}

static void test_reference_only_changes_on_request() {
  // Months of abuse in random order.
  Rig rig;
  rig.mount();
  std::mt19937 dice(7);
  auto roll = [&](int sides) { return static_cast<int>(dice() % sides); };
  const PositionRecord first = rig.flash;
  int references = rig.references;
  for (int event = 0; event < 2000; event++) {
    rig.readings = GOOD;
    rig.shake = nullptr;
    switch (roll(6)) {
      case 0:
        rig.hang(roll(180) - 90, roll(360) - 180);
        break;
      case 1:
        rig.hang(roll(11) - 5, roll(11) - 5);
        break;
      case 2:
        rig.readings = static_cast<Readings>(1 + roll(6));
        break;
      case 3:
        rig.restart();
        break;
      case 4: {
        const double size = 100.0 * roll(12);
        rig.shake = [size](double t, double *xyz) { xyz[2] += size * std::sin(t * 57.0); };
        break;
      }
      default:
        rig.now += 86400000u;  // a day of the same, skipped
        break;
    }
    rig.run(roll(4) == 0 ? 900.0 : 20.0);
    CHECK(rig.references == references);
  }
  CHECK(memcmp(&rig.flash.reference, &first.reference, sizeof(GravityVector)) == 0);
  rig.readings = GOOD;
  rig.shake = nullptr;
  rig.hang(0.0, 0.0);
  rig.run(30.0);
  CHECK(rig.state == IN_PLACE);
}

int main() {
  const struct {
    const char *name;
    void (*run)();
  } tests[] = {
      {"angle and blocks", test_angle_and_blocks},
      {"stored record must be gravity", test_stored_record_must_be_gravity},
      {"noise for days", test_noise_for_days},
      {"temperature drift", test_temperature_drift},
      {"slam", test_slam},
      {"knock and put back", test_knock_and_put_back},
      {"restart", test_restart},
      {"first start in a hand", test_first_start_in_a_hand},
      {"bad readings", test_bad_readings},
      {"confirm", test_confirm},
      {"slow update interval", test_slow_update_interval},
      {"millis() wrap", test_millis_wrap},
      {"reference only changes on request", test_reference_only_changes_on_request},
  };
  for (const auto &test : tests) {
    const int before = failures;
    test.run();
    printf("%s: %s\n", failures == before ? "ok" : "FAILED", test.name);
  }
  return failures == 0 ? 0 : 1;
}
