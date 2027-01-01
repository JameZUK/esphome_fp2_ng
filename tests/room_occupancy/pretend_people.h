// Rooms and the people in them for simulate.cpp.
//
// All of this is invented: how long people stay, how often they move on a
// chair, how many points the radar gets from that. The numbers were chosen so
// that a person who settles outside a zone fades within 7 to 12 seconds, as on
// a real sensor.
#pragma once

#include <deque>
#include <string>

#include "pretend_radar.h"

namespace pretend {

// How visible somebody is who stays in one place: short movements ("fidgets") with gaps between them.
struct Style {
  double gap_s;     // median gap between two fidgets; each stay draws its own mean around it
  double spread;    // sigma of that draw
  double fidget_s;  // mean length of a fidget
  double quiet;     // share of the frames in a gap that still have a point or two
  double roam;      // moves about by this much at each fidget, m
};

constexpr Style BUSY{2.0, 0.4, 2.5, 0.05, 0.35};     // cooking, washing, dressing
constexpr Style DESK{12.0, 0.6, 1.3, 0.015, 0.08};
constexpr Style TABLE{8.0, 0.6, 1.3, 0.02, 0.10};
constexpr Style PHONE{20.0, 0.7, 1.0, 0.01, 0.06};   // standing or sitting with a phone or a book
constexpr Style SCREEN{35.0, 0.8, 1.5, 0.008, 0.08}; // in front of the television
constexpr Style ASLEEP{400.0, 0.8, 3.0, 0.004, 0.10};

struct Step {
  enum Kind { WALK, SIT_DOWN, STAY, STAND_UP, HANDLE } kind;  // HANDLE: open or close a door
  double x{0}, y{0};
  double seconds{0};
  Style style{};
};

struct Door {
  double x, y;        // middle of the opening, on the wall
  double out_x, out_y;  // unit vector pointing out of the room
  bool leaf{false};     // has to be opened, and is closed behind
};

struct Body {
  double x, y;
  bool inside{false};
  bool visitor{false};  // has come to see somebody who is sitting here
  double speed;
  std::deque<Step> steps;
  // state of the current step
  bool begun{false};
  double left{0}, gap_mean{0}, until_fidget{0}, fidget_left{0}, sway_left{0};
  double wander_x{0}, wander_y{0};
  double aim_x{0}, aim_y{0};
};

// The radar's view of somebody `range` metres away.
inline double visibility(double range) { return std::clamp(1.25 - range / 12.0, 0.3, 1.0); }

inline void scatter(Random &rnd, double x, double y, double moving, double still, std::vector<Point> &out) {
  double seen = visibility(std::hypot(x, y));
  int m = rnd.poisson(moving * seen), s = rnd.poisson(still * seen);
  for (int i = 0; i < m + s; i++)
    out.push_back({static_cast<float>(x + 0.18 * rnd.normal()), static_cast<float>(y + 0.18 * rnd.normal()), i < m});
}

struct RoomPlan {
  std::string name;
  double width, depth;
  double view_out{0};  // the radar sees this far beyond an open door, m
};

// Move somebody on by one frame and add the points the radar gets from them. False once they are gone.
inline bool advance(Body &b, const RoomPlan &room, Random &rnd, std::vector<Point> &points, double shade) {
  double moving = 0, still = 0;
  if (b.steps.empty()) return false;
  Step &s = b.steps.front();
  bool done = false;
  switch (s.kind) {
    case Step::WALK: {
      double dx = s.x - b.x, dy = s.y - b.y, d = std::hypot(dx, dy), step = b.speed * FRAME_S;
      if (d <= step) {
        b.x = s.x;
        b.y = s.y;
        done = true;
        b.sway_left = rnd.exponential(0.8);
      } else {
        b.x += dx / d * step;
        b.y += dy / d * step;
      }
      if (rnd.chance(0.96)) moving = 6, still = 6;
      break;
    }
    case Step::HANDLE:
    case Step::SIT_DOWN:
    case Step::STAND_UP: {
      if (!b.begun) {
        b.begun = true;
        b.left = s.kind == Step::HANDLE ? s.seconds : rnd.uniform(1.0, 2.2);
      }
      if (rnd.chance(0.92)) moving = 5, still = 6;
      b.wander_x = 0.12 * rnd.normal();
      b.wander_y = 0.12 * rnd.normal();
      b.left -= FRAME_S;
      done = b.left <= 0;
      if (done) b.sway_left = s.kind == Step::SIT_DOWN ? rnd.exponential(1.0) : 0;
      break;
    }
    case Step::STAY: {
      if (!b.begun) {
        b.begun = true;
        b.left = s.seconds;
        b.gap_mean = rnd.lognormal(s.style.gap_s, s.style.spread);
        b.until_fidget = rnd.exponential(b.gap_mean);
        b.fidget_left = 0;
        b.aim_x = b.x;
        b.aim_y = b.y;
      }
      b.left -= FRAME_S;
      if (b.fidget_left > 0) {
        b.fidget_left -= FRAME_S;
        if (rnd.chance(0.75)) moving = 3.2, still = 5;
        b.wander_x += 0.05 * rnd.normal() - 0.1 * b.wander_x;
        b.wander_y += 0.05 * rnd.normal() - 0.1 * b.wander_y;
        double dx = b.aim_x - b.x, dy = b.aim_y - b.y, d = std::hypot(dx, dy);
        if (d > 0.02) {
          double step = std::min(d, 0.5 * FRAME_S);
          b.x += dx / d * step;
          b.y += dy / d * step;
        }
        if (b.fidget_left <= 0) b.until_fidget = rnd.exponential(b.gap_mean);
      } else if (b.sway_left > 0) {
        b.sway_left -= FRAME_S;
        if (rnd.chance(0.6)) moving = 1.5, still = 4;
      } else {
        b.until_fidget -= FRAME_S;
        if (rnd.chance(s.style.quiet)) still = 1.5;
        if (b.until_fidget <= 0) {
          b.fidget_left = rnd.exponential(s.style.fidget_s);
          if (!b.inside) break;
          b.aim_x = std::clamp(s.x + s.style.roam * rnd.normal(), -room.width / 2 + 0.2, room.width / 2 - 0.2);
          b.aim_y = std::clamp(s.y + s.style.roam * rnd.normal(), 0.4, room.depth - 0.2);
        }
      }
      done = b.left <= 0;
      break;
    }
  }
  double beyond = std::max({std::fabs(b.x) - room.width / 2, b.y - room.depth, -b.y});
  b.inside = beyond <= 0;
  if ((moving > 0 || still > 0) && beyond < room.view_out + 1e-6)
    scatter(rnd, b.x + b.wander_x, b.y + b.wander_y, moving * shade, still * shade, points);
  if (done) {
    b.begun = false;
    b.steps.pop_front();
    if (b.steps.empty()) return false;
  }
  return true;
}

// --- what people do in a room --------------------------------------------------------------------

struct Seat {
  double x, y;
  Style style;
};

struct Fan {  // something that moves without going anywhere
  double x, y;
  double per_day;        // times it is switched on
  double min_s, max_s;   // for how long
};

struct Visit {
  std::vector<std::pair<double, Body>> people;  // seconds after the start of the visit
};

struct Scenario {
  RoomPlan plan;
  Setup setup;
  std::vector<Door> doors;
  std::vector<Fan> fans;
  std::vector<uint8_t> zone_types;    // as in 0x0152, by zone: the logic's hold times depend on them
  double gap_median_s{1500}, gap_sigma{1.2};
  Visit (*visit)(const Scenario &, Random &){nullptr};
};

inline void fill(Cells &cells, double x0, double x1, double y0, double y1) {
  for (int row = 0; row < 20; row++)
    for (int col = 0; col < 16; col++) {
      double x = 4.0 - 0.5 * col - 0.25, y = 0.5 * row + 0.25;
      if (x > x0 && x < x1 && y > y0 && y < y1) cells[row] |= 1u << (15 - col);
    }
}

// Whoever draws the entrance on the card marks the cells just inside the door, or only the row in the opening.
inline void draw_entrance(Scenario &s, bool thin) {
  s.setup.has_entrance = true;
  for (const auto &d : s.doors) {
    const double x = d.x - d.out_x * (thin ? 0.1 : 0.3), y = d.y - d.out_y * (thin ? 0.1 : 0.3);
    const double wide = 0.55, deep = thin ? 0.3 : 0.55;
    const bool side = std::fabs(d.out_x) > 0.5;
    fill(s.setup.entrance, x - (side ? deep : wide), x + (side ? deep : wide), y - (side ? wide : deep), y + (side ? wide : deep));
  }
}
// And as far as this beyond it, 1.5 m wide.
inline void draw_entrance_beyond(Scenario &s, double metres) {
  for (const auto &d : s.doors) {
    const double x = d.x + d.out_x * metres / 2, y = d.y + d.out_y * metres / 2;
    const bool side = std::fabs(d.out_x) > 0.5;
    const double half_x = side ? metres / 2 : 0.75, half_y = side ? 0.75 : metres / 2;
    fill(s.setup.entrance, x - half_x, x + half_x, y - half_y, y + half_y);
  }
}

class Plot {  // writes one person's steps
 public:
  Plot(const Scenario &s, Random &rnd) : s_(s), rnd_(rnd) { body_.speed = std::clamp(1.0 + 0.22 * rnd.normal(), 0.5, 1.6); }
  Plot &enter(int door) {
    const auto &d = s_.doors[door];
    body_.x = d.x + d.out_x * 1.8;
    body_.y = d.y + d.out_y * 1.8;
    walk(d.x + 0.15 * rnd_.normal() * std::fabs(d.out_y), d.y + 0.15 * rnd_.normal() * std::fabs(d.out_x));
    return through_(d);
  }
  Plot &enter_again(int door) {
    const auto &d = s_.doors[door];
    walk(d.x, d.y);
    return through_(d);
  }
  Plot &leave(int door) {
    const auto &d = s_.doors[door];
    through_(d);
    return walk(d.x + d.out_x * 1.8, d.y + d.out_y * 1.8);
  }
  Plot &walk(double x, double y) {
    body_.steps.push_back({Step::WALK, x, y, 0, {}});
    x_ = x;
    y_ = y;
    return *this;
  }
  Plot &stay(double seconds, const Style &style) {
    body_.steps.push_back({Step::STAY, x_, y_, seconds, style});
    return *this;
  }
  Plot &sit(double x, double y, double seconds, const Style &style) {
    walk(x, y);
    body_.steps.push_back({Step::SIT_DOWN, x, y, 0, {}});
    stay(seconds, style);
    body_.steps.push_back({Step::STAND_UP, x, y, 0, {}});
    return *this;
  }
  Body done() const { return body_; }

 private:
  // To the inner side of a door, and a moment there when it has to be opened or closed.
  Plot &through_(const Door &d) {
    walk(d.x - d.out_x * 0.5, d.y - d.out_y * 0.5);
    if (d.leaf && rnd_.chance(0.8)) body_.steps.push_back({Step::HANDLE, x_, y_, rnd_.uniform(0.6, 2.2), {}});
    return *this;
  }
  const Scenario &s_;
  Random &rnd_;
  Body body_;
  double x_{0}, y_{0};
};

// A long stay on a seat, with what interrupts it: another seat, something to fetch, out and back.
inline void sit_long(Plot &plot, Random &rnd, const std::vector<Seat> &seats, int seat, double seconds,
                     const std::vector<Seat> &spots, int door, double every_s = 2400) {
  while (seconds > 0) {
    double part = std::min(seconds, std::max(30.0, rnd.exponential(every_s)));
    plot.sit(seats[seat].x, seats[seat].y, part, seats[seat].style);
    seconds -= part;
    if (seconds <= 0) break;
    double what = rnd.uniform();
    if (what < 0.25) {
      seat = rnd.pick(static_cast<int>(seats.size()));
    } else if (what < 0.65) {
      const auto &spot = spots[rnd.pick(static_cast<int>(spots.size()))];
      plot.walk(spot.x, spot.y).stay(rnd.uniform(4, 40), BUSY);
    } else {
      plot.leave(door).stay(rnd.lognormal(90, 0.8), PHONE).enter_again(door);
    }
  }
}

// --- the rooms ------------------------------------------------------------------------------------

inline double minutes(double m) { return 60.0 * m; }

inline Visit living_visit(const Scenario &s, Random &rnd) {
  static const std::vector<Seat> SEATS{{-0.9, 3.4, SCREEN}, {0.0, 3.4, SCREEN}, {0.9, 3.4, SCREEN}, {1.8, 4.8, PHONE}};
  static const std::vector<Seat> SPOTS{{-1.6, 1.6, BUSY}, {-0.8, 5.5, BUSY}, {1.9, 3.0, BUSY}, {0.2, 1.8, BUSY}};
  Visit v;
  double what = rnd.uniform();
  int door = rnd.pick(2), other = rnd.chance(0.7) ? door : 1 - door;
  if (what < 0.35) {
    const auto &spot = SPOTS[rnd.pick(4)];
    Plot p(s, rnd);
    p.enter(door).walk(spot.x, spot.y).stay(rnd.uniform(3, 25), BUSY).leave(other);
    v.people.push_back({0, p.done()});
  } else if (what < 0.50) {
    Plot p(s, rnd);
    p.enter(door).leave(1 - door);
    v.people.push_back({0, p.done()});
  } else {
    int n = what < 0.78 ? 1 : rnd.chance(0.75) ? 2 : 3;
    bool together_in = rnd.chance(0.4), together_out = rnd.chance(0.4);
    double at = 0, length = std::clamp(rnd.lognormal(minutes(30), 0.8), 90.0, minutes(180));
    int first = rnd.pick(4);
    for (int i = 0; i < n; i++) {
      Plot p(s, rnd);
      double mine = together_out ? std::max(60.0, length - at) : std::clamp(rnd.lognormal(minutes(25), 0.8), 60.0, minutes(180));
      p.enter(door);
      sit_long(p, rnd, SEATS, (first + i) % 4, mine, SPOTS, door);
      p.leave(rnd.chance(0.7) ? door : 1 - door);
      v.people.push_back({at, p.done()});
      at += together_in ? rnd.uniform(0.5, 2.5) : rnd.uniform(5, 600);
    }
  }
  return v;
}

inline Visit bath_visit(const Scenario &s, Random &rnd) {
  static const Style SHOWER{4.0, 0.5, 2.0, 0.03, 0.15};
  Visit v;
  Plot p(s, rnd);
  double what = rnd.uniform();
  p.enter(0);
  if (what < 0.45) {
    p.sit(0.7, 1.3, rnd.lognormal(minutes(4), 0.5), PHONE);
    p.walk(-0.6, 0.9).stay(rnd.uniform(15, 45), BUSY);
  } else if (what < 0.80) {
    p.walk(-0.6, 0.9).stay(rnd.uniform(15, 180), BUSY);
  } else if (what < 0.92) {
    p.walk(-0.5, 1.4).stay(rnd.uniform(30, 90), BUSY).walk(0.7, 2.1).stay(rnd.uniform(minutes(4), minutes(15)), SHOWER);
    p.walk(-0.5, 1.4).stay(rnd.uniform(60, 200), BUSY);
  } else {
    p.walk(0.0, 1.6).stay(rnd.uniform(1, 5), BUSY);
  }
  p.leave(0);
  v.people.push_back({0, p.done()});
  return v;
}

inline Visit hall_visit(const Scenario &s, Random &rnd) {
  Visit v;
  double what = rnd.uniform();
  int a = rnd.pick(4), b = (a + 1 + rnd.pick(3)) % 4;
  int n = rnd.chance(0.12) ? 2 : 1;
  double at = 0;
  for (int i = 0; i < n; i++) {
    Plot p(s, rnd);
    p.enter(a);
    if (what < 0.82) {
      if (rnd.chance(0.15)) p.walk(rnd.uniform(-0.6, 0.6), rnd.uniform(1.5, 5.0)).stay(rnd.uniform(1, 8), BUSY);
    } else if (what < 0.92) {
      p.walk(-0.4, 4.4).stay(rnd.uniform(20, 120), BUSY);
    } else if (what < 0.97) {
      const auto &d = s.doors[b];  // a talk in the doorway
      p.walk(d.x - d.out_x * 0.25, d.y - d.out_y * 0.25).stay(rnd.uniform(20, 300), TABLE);
    } else {
      p.walk(rnd.uniform(-0.5, 0.5), rnd.uniform(1.5, 5.0)).stay(rnd.uniform(60, 600), PHONE);
    }
    p.leave(b);
    v.people.push_back({at, p.done()});
    at += rnd.uniform(0.6, 4.0);
  }
  return v;
}

inline Visit kitchen_visit(const Scenario &s, Random &rnd) {
  static const std::vector<Seat> SEATS{{-1.3, 2.6, TABLE}, {0.1, 2.6, TABLE}, {-0.6, 1.9, TABLE}, {-0.6, 3.3, TABLE}};
  static const std::vector<Seat> SPOTS{{1.5, 1.0, BUSY}, {1.5, 2.0, BUSY}, {0.2, 0.8, BUSY}};
  Visit v;
  double what = rnd.uniform();
  int door = rnd.pick(2);
  if (what < 0.40) {
    Plot p(s, rnd);
    const auto &spot = SPOTS[rnd.pick(3)];
    p.enter(door).walk(spot.x, spot.y).stay(rnd.uniform(8, 120), BUSY).leave(rnd.chance(0.7) ? door : 1 - door);
    v.people.push_back({0, p.done()});
  } else if (what < 0.65) {
    Plot p(s, rnd);
    p.enter(door);
    double left = rnd.uniform(minutes(8), minutes(45));
    while (left > 0) {
      const auto &spot = SPOTS[rnd.pick(3)];
      double part = rnd.uniform(15, 150);
      p.walk(spot.x, spot.y).stay(part, BUSY);
      left -= part;
    }
    p.leave(door);
    v.people.push_back({0, p.done()});
  } else {
    int n = 1 + rnd.pick(4), first = rnd.pick(4);
    bool together_out = rnd.chance(0.5);
    double at = 0, length = rnd.uniform(minutes(10), minutes(40));
    for (int i = 0; i < n; i++) {
      Plot p(s, rnd);
      p.enter(door);
      sit_long(p, rnd, SEATS, (first + i) % 4, together_out ? std::max(60.0, length - at) : rnd.uniform(minutes(8), minutes(40)),
               SPOTS, door, 1200);
      p.leave(rnd.chance(0.7) ? door : 1 - door);
      v.people.push_back({at, p.done()});
      at += rnd.chance(0.5) ? rnd.uniform(0.5, 3) : rnd.uniform(5, 240);
    }
  }
  return v;
}

inline Visit study_visit(const Scenario &s, Random &rnd) {
  static const std::vector<Seat> DESKS{{-1.2, 1.4, DESK}};
  static const std::vector<Seat> SPOTS{{1.2, 0.9, BUSY}, {0.0, 1.8, BUSY}};
  Visit v;
  Plot p(s, rnd);
  double what = rnd.uniform();
  p.enter(0);
  if (what < 0.40) {
    const auto &spot = SPOTS[rnd.pick(2)];
    p.walk(spot.x, spot.y).stay(rnd.uniform(4, 90), BUSY);
  } else if (what < 0.80) {
    sit_long(p, rnd, DESKS, 0, std::clamp(rnd.lognormal(minutes(45), 0.8), minutes(3), minutes(240)), SPOTS, 0);
  } else {
    p.walk(1.2, 0.9).stay(rnd.uniform(20, 200), BUSY);
    p.sit(-0.2, 3.2, rnd.uniform(minutes(3), minutes(20)), PHONE);
    p.sit(-0.2, 3.2, rnd.uniform(minutes(20), minutes(480)), ASLEEP);
  }
  p.leave(0);
  v.people.push_back({0, p.done()});
  return v;
}

// A small room with two chairs, one of them 1.3 m from the door: whoever comes in is near whoever sits there.
inline Visit small_visit(const Scenario &s, Random &rnd) {
  static const std::vector<Seat> SEATS{{0.3, 2.1, PHONE}, {-0.8, 1.6, SCREEN}};
  static const std::vector<Seat> SPOTS{{-0.8, 2.6, BUSY}, {0.6, 0.9, BUSY}};
  Visit v;
  Plot p(s, rnd);
  p.enter(0);
  if (rnd.chance(0.3)) {
    const auto &spot = SPOTS[rnd.pick(2)];
    p.walk(spot.x, spot.y).stay(rnd.uniform(4, 60), BUSY);
  } else {
    sit_long(p, rnd, SEATS, rnd.chance(0.7) ? 0 : 1, std::clamp(rnd.lognormal(minutes(30), 0.8), minutes(3), minutes(180)), SPOTS, 0);
  }
  p.leave(0);
  v.people.push_back({0, p.done()});
  return v;
}

// 0 living room, 1 bathroom, 2 hall, 3 kitchen with a table, 4 study with a bed, 5 small room
inline Scenario make_room(int which, bool entrance, bool zones, bool fans, double view_out, bool thin, bool walls,
                          double beyond = 0) {
  Scenario s;
  switch (which) {
    case 0:
      s.plan = {"living room", 5.0, 6.0};
      s.doors = {{-2.5, 4.6, -1, 0}, {2.5, 1.6, 1, 0}};
      s.visit = living_visit;
      s.gap_median_s = minutes(30);
      s.fans = {{2.2, 2.7, 0.3, minutes(30), minutes(240)}};
      if (zones) {
        Setup::Zone sofa;
        fill(sofa.cells, -1.5, 1.5, 3.0, 4.0);
        s.setup.zones = {sofa};
        s.zone_types = {3};  // sofa_area
      }
      break;
    case 1:
      s.plan = {"bathroom", 2.2, 2.6};
      s.doors = {{-0.5, 2.6, 0, 1, true}};
      s.visit = bath_visit;
      s.gap_median_s = minutes(45);
      if (zones) {
        Setup::Zone toilet, shower;
        fill(toilet.cells, 0.0, 1.5, 0.5, 1.5);
        fill(shower.cells, 0.0, 1.5, 1.5, 3.0);
        shower.sensitivity = 2;
        s.setup.zones = {toilet, shower};
        s.zone_types = {25, 23};  // toilet_area, shower_area
      }
      break;
    case 2:
      s.plan = {"hall", 2.0, 6.0};
      s.doors = {{-1.0, 5.2, -1, 0, true}, {1.0, 3.6, 1, 0}, {1.0, 1.2, 1, 0}, {-1.0, 2.4, -1, 0}};
      s.visit = hall_visit;
      s.gap_median_s = minutes(5);
      break;
    case 3:
      s.plan = {"kitchen", 4.0, 4.5};
      s.doors = {{-2.0, 3.8, -1, 0}, {0.9, 4.5, 0, 1}};
      s.visit = kitchen_visit;
      s.gap_median_s = minutes(30);
      if (zones) {
        Setup::Zone table;
        fill(table.cells, -2.0, 0.5, 1.5, 3.5);
        s.setup.zones = {table};
        s.zone_types = {19};  // dining_table
      }
      break;
    case 5:
      s.plan = {"small room", 3.0, 3.2};
      s.doors = {{1.5, 2.6, 1, 0}};
      s.visit = small_visit;
      s.gap_median_s = minutes(30);
      if (zones) {
        Setup::Zone chairs;
        fill(chairs.cells, -1.5, 1.0, 1.0, 2.5);
        s.setup.zones = {chairs};
        s.zone_types = {3};  // sofa_area
      }
      break;
    default:
      s.plan = {"study", 3.6, 4.2};
      s.doors = {{1.8, 3.4, 1, 0, true}};
      s.visit = study_visit;
      s.gap_median_s = minutes(60);
      s.fans = {{-1.5, 3.7, 0.5, minutes(60), minutes(480)}};
      if (zones) {
        Setup::Zone desk, bed;
        fill(desk.cells, -2.0, -0.5, 0.5, 2.0);
        fill(bed.cells, -1.0, 0.5, 2.5, 4.0);
        bed.bed = true;
        s.setup.zones = {desk, bed};
        s.zone_types = {15, 39};  // desk, bed
      }
      break;
  }
  if (entrance) draw_entrance(s, thin);
  if (walls) {  // everything beyond them is excluded
    Cells room{};
    fill(room, -s.plan.width / 2 - 0.25, s.plan.width / 2 + 0.25, 0, s.plan.depth + 0.25);
    for (int row = 0; row < 20; row++) s.setup.edge[row] = ~(room[row] | s.setup.entrance[row]);
  }
  if (entrance && beyond > 0) draw_entrance_beyond(s, beyond);  // over the excluded cells: that is allowed
  if (!fans) s.fans.clear();
  s.plan.view_out = view_out;
  s.setup.lost_frames = 0.002;
  return s;
}

}  // namespace pretend
