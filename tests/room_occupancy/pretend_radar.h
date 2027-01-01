// A pretend FP2 radar in Zone Detection (FW1) for simulate.cpp.
//
// It follows docs/firmware.md, "FW1 tracking": when a track starts, when it is
// confirmed, which points it takes, when it is hidden, how long it is kept
// without points, and when target frames are sent. The Kalman filter is an
// alpha-beta filter here, clusters are circles, and points come from the
// caller, one frame at a time. So it is right about the rules and only roughly
// right about the numbers.
#pragma once

#include <algorithm>
#include <array>
#include <bitset>
#include <cmath>
#include <cstdint>
#include <vector>

namespace pretend {

// xorshift64*: a run draws billions of numbers.
class Random {
 public:
  explicit Random(uint64_t seed) : s_(seed * 0x9E3779B97F4A7C15ull + 0x1234567ull) {
    for (int i = 0; i < 8; i++) next();
  }
  uint64_t next() {
    s_ ^= s_ >> 12;
    s_ ^= s_ << 25;
    s_ ^= s_ >> 27;
    return s_ * 0x2545F4914F6CDD1Dull;
  }
  double uniform() { return (next() >> 11) * (1.0 / 9007199254740992.0); }
  double uniform(double a, double b) { return a + (b - a) * uniform(); }
  bool chance(double p) { return p > 0.0 && uniform() < p; }
  double normal() {  // Box-Muller, one of the pair
    double u = uniform(), v = uniform();
    if (u < 1e-300) u = 1e-300;
    return std::sqrt(-2.0 * std::log(u)) * std::cos(6.283185307179586 * v);
  }
  double exponential(double mean) { return -mean * std::log(1.0 - uniform()); }
  double lognormal(double median, double sigma) { return median * std::exp(sigma * normal()); }
  int poisson(double mean) {
    double limit = std::exp(-mean), product = uniform();
    int n = 0;
    while (product > limit) {
      product *= uniform();
      n++;
    }
    return n;
  }
  int pick(int n) { return static_cast<int>(uniform() * n); }

 private:
  uint64_t s_;
};

constexpr double FRAME_S = 0.149;

struct Point {
  float x, y;
  bool moving;
};

struct Record {
  uint8_t slot;
  int16_t x, y, speed;  // cm, cm/s
  uint8_t zone;
};

using Cells = std::array<uint16_t, 20>;  // bit 15 is column 0 (x = +4 m), as in the radar's grids

inline bool cell(const Cells &cells, double x, double y) {
  int col = static_cast<int>(std::floor((4.0 - x) / 0.5)), row = static_cast<int>(std::floor(y / 0.5));
  return col >= 0 && col < 16 && row >= 0 && row < 20 && ((cells[row] >> (15 - col)) & 1);
}

struct Setup {
  struct Zone {
    Cells cells{};
    int sensitivity{3};  // 1 low, 2 medium, 3 high
    bool bed{false};
  };
  std::vector<Zone> zones;  // zone id = index + 1
  Cells entrance{};
  bool has_entrance{false};
  Cells edge{};
  // How often a second track, which the radar does not report, is on the way of somebody who sets off: a door that
  // opens, a reflection. Then the radar may put them back to where they stood, see mixed_up_().
  double beside{0.0};
  double lost_frames{0.0};  // share of target frames that never arrive
};

class Radar {
 public:
  explicit Radar(const Setup &setup, uint64_t seed) : setup_(setup), rnd_(seed) {}

  // What the last frame() led to.
  bool sends{false};  // a target frame arrived
  std::vector<Record> records;
  bool presence{false};  // Global Presence

  bool idle() const {
    for (const auto &t : tracks_)
      if (t.used) return false;
    return true;
  }

  void restart() {
    for (auto &t : tracks_) t.used = false;
    spots_.clear();
    presence = false;
    sends = false;
    last_count_ = 0;
    since_report_ = 0;
  }

  void frame(const std::vector<Point> &points) {
    frame_++;
    int confirmed = 0;
    for (auto &t : tracks_) {
      if (!t.used) continue;
      t.age++;
      t.px = t.x + t.vx * FRAME_S;
      t.py = t.y + t.vy * FRAME_S;
      t.sum_x = t.sum_y = 0;
      t.n = t.n_moving = 0;
      confirmed += t.confirmed;
    }

    // Every point goes to the track it fits best. What no track takes can start a new one.
    // Points in the outermost excluded cells only keep a track that has no others; further in they are thrown away.
    free_.clear();
    fit_.assign(points.size(), 1e9);
    for (const bool excluded : {false, true}) {
      for (auto &t : tracks_) t.takes = t.used && (!excluded || t.n == 0);
      for (size_t i = 0; i < points.size(); i++) {
        const auto &p = points[i];
        if (p.y < 0 || cell(setup_.edge, p.x, p.y) != excluded || (excluded && inner_edge_(p.x, p.y))) continue;
        Track *best = nullptr;
        double best_score = 1e9;
        bool taken = excluded;
        for (auto &t : tracks_) {
          if (!t.takes) continue;
          double dx = p.x - t.px, dy = p.y - t.py, d2 = dx * dx + dy * dy;
          taken |= d2 < 1.2 * 1.2;
          bool fits = d2 < 1.0;
          if (!fits && p.moving && std::fabs(t.x) < 2.0 && t.y < 3.0 &&
              std::fabs(std::hypot(p.x, p.y) - std::hypot(t.x, t.y)) < 0.5) {
            fits = true;
            d2 = 0.8 + 0.2 * d2;  // a poor fit: any nearer track wins
          }
          if (fits && d2 < best_score) {
            best_score = d2;
            best = &t;
          }
        }
        if (best != nullptr) {
          fit_[i] = best_score;
          best->take(p);
        } else if (!taken) {
          free_.push_back(p);
        }
      }
    }
    for (auto &t : tracks_)
      if (t.used && t.recall > 0) put_back_(t, points);

    for (auto &t : tracks_) {
      if (!t.used) continue;
      t.push(t.n > 0);
      if (t.n_moving >= 2) {
        // An alpha-beta filter stands in for the Kalman filter.
        double rx = t.sum_x / t.n_moving - t.px, ry = t.sum_y / t.n_moving - t.py;
        t.x = t.px + 0.45 * rx;
        t.y = t.py + 0.45 * ry;
        t.vx += 0.13 * rx / FRAME_S;
        t.vy += 0.13 * ry / FRAME_S;
      } else if (t.n == 0) {
        t.vx = t.vy = 0;  // the position stays where it is, and so does it with few points
      }
      if (t.n >= 1 && t.n_moving >= 1 && t.n > t.n_moving) {
        t.hits++;
        if (t.recall == 0) t.kept_speed = std::hypot(t.vx, t.vy);
      }
      t.past_x[frame_ % 10] = static_cast<float>(t.x);
      t.past_y[frame_ % 10] = static_cast<float>(t.y);
      if (t.n == 0) {
        t.empty++;
      } else if ((t.n >= 2 || near_person_(t, 1.2)) && !(frame_ % 10 == 0 && cell(setup_.entrance, t.x, t.y))) {
        t.empty = 0;
      }
      if (std::hypot(t.x - t.still_x, t.y - t.still_y) > 0.15) {
        t.still_x = t.x;
        t.still_y = t.y;
        t.still = 0;
      } else {
        t.still++;
      }
    }

    for (auto &t : tracks_)
      if (t.used) mixed_up_(t);

    for (auto &t : tracks_) {
      if (!t.used) continue;
      if (!t.confirmed) {
        if (confirm_(t, confirmed)) {
          t.confirmed = true;
          confirmed++;
        } else if (t.age >= 15) {
          t.used = false;
          continue;
        }
      }
      if (!show_(t)) {
        t.used = false;
        continue;
      }
      int zone = zone_at_(t.rx, t.ry);
      if (zone != t.zone) {
        t.zone = zone;
        t.changed_zone = true;
        t.score = 100;
        t.empty = 0;
      }
      // Whoever walks out of a zone into an excluded cell has left it, but is remembered for as long as in the zone.
      if (cell(setup_.edge, t.x, t.y) && zone_at_(t.x, t.y) != t.zone) t.changed_zone = true;
      int cx = static_cast<int>(std::floor(t.x * 2)), cy = static_cast<int>(std::floor(t.y * 2));
      if (cx != t.cell_x || cy != t.cell_y) {
        t.cell_x = cx;
        t.cell_y = cy;
        t.cells++;
        t.score = std::min(100, t.score + 10);
      }
      if (t.hidden) {
        bool clear = true;
        for (const auto &o : tracks_)
          if (&o != &t && o.used && o.confirmed && !o.hidden && shadow_(o, t) < 1.0) clear = false;
        if (clear && !t.was_clear) {
          t.clear_x = t.x;
          t.clear_y = t.y;
        }
        t.was_clear = clear;
        if (clear && std::hypot(t.x - t.clear_x, t.y - t.clear_y) >= 1.0) t.hidden = false;
      }
    }

    // Which tracks are due? One that is due itself keeps nobody else.
    for (auto &t : tracks_) {
      t.due = false;
      if (!t.used || !t.confirmed) continue;
      t.at_door = setup_.has_entrance && (cell(setup_.entrance, t.x, t.y) ||
                                          (cell(setup_.edge, t.x, t.y) && cell(setup_.entrance, t.good_x, t.good_y)));
      if (t.at_door && t.empty > 20) {
        t.due = true;
      } else if (t.empty > (confirmed >= 2 ? 50 : 80)) {
        t.due = !kept_(t);
      } else if (t.still >= 24000 && !(t.zone > 0 && setup_.zones[t.zone - 1].bed)) {
        t.due = true;
      }
    }
    for (auto &t : tracks_) {
      if (!t.used || !t.due) continue;
      if (!t.at_door && company_(t)) continue;
      if (t.score >= 80) remember_(t.x, t.y);
      t.used = false;
    }

    allocate_(confirmed);
    report_();
  }

 private:
  struct Track {
    bool used{false}, confirmed{false}, hidden{false}, was_clear{false}, known_spot{false}, changed_zone{false},
        from_door{false}, at_door{false}, due{false};
    int age{0}, empty{0}, hits{0}, zone{0}, still{0};
    int score{50};  // how sure the radar is that it is a person: 80 is enough to keep or remember it
    int cell_x{0}, cell_y{0}, cells{0};
    double x{0}, y{0}, vx{0}, vy{0};   // the filter's state; frozen in a frame with fewer than two moving points
    double px{0}, py{0};               // predicted
    double rx{0}, ry{0}, speed{0};     // reported
    double settled_x{0}, settled_y{0};
    double good_x{0}, good_y{0}, good_speed{0};  // the last one outside excluded cells
    double stood_x{0}, stood_y{0};  // where it last kept within 0.5 m
    int stood{0}, gone{0};          // for how many frames, up to 3; and for how many it has been away from there
    std::bitset<10> near;           // the tracks near it when it set off
    int with{0}, together{0};       // which of them has been at the same place, for how many frames
    double beside{0};               // a second track that is made up, so far from there; 0: none
    int recall{0};                  // for so many frames the radar may put it back
    double kept_x{0}, kept_y{0};    // to here
    double kept_speed{0};           // in the last frame with moving and still points
    bool good{false}, takes{false};
    std::array<float, 10> past_x{}, past_y{};
    double start_x{0}, start_y{0}, clear_x{0}, clear_y{0}, still_x{0}, still_y{0};
    double sum_x{0}, sum_y{0};
    int n{0}, n_moving{0};
    std::bitset<2048> had;
    int at{0};
    std::array<int, 4> in_window{};  // 80, 200, 400, 2000 frames
    void take(const Point &p) {
      n++;
      if (!p.moving) return;
      sum_x += p.x;
      sum_y += p.y;
      n_moving++;
    }
    static constexpr std::array<int, 4> WINDOWS{80, 200, 400, 2000};
    void push(bool points) {
      for (size_t i = 0; i < WINDOWS.size(); i++)
        in_window[i] += static_cast<int>(points) - static_cast<int>(had[(at - WINDOWS[i]) & 2047]);
      had[at] = points;
      at = (at + 1) & 2047;
    }
  };

  // An excluded cell with excluded cells at all four corners.
  bool inner_edge_(double x, double y) const {
    for (int i = 0; i < 4; i++) {
      const double nx = x + (i & 1 ? 0.5 : -0.5), ny = y + (i & 2 ? 0.5 : -0.5);
      if (std::fabs(nx) < 4.0 && ny >= 0 && ny < 10.0 && !cell(setup_.edge, nx, ny)) return false;
    }
    return true;
  }

  // "Recover Old Position" (FW1 0x10aac). The radar keeps in mind where a track last stood. If another track was near when
  // this one set off, and both are at one place before it has gone 1.5 m, it may have mixed them up: for the next 31
  // frames, or until this one stands again, the radar is ready to put it back. Confirmed or not, any track will do.
  void mixed_up_(Track &t) {
    if (t.recall > 0) t.recall = t.still > 6 ? 0 : t.recall - 1;
    const double distance = std::hypot(t.x - t.stood_x, t.y - t.stood_y);
    if (t.stood < 3) {
      t.stood = t.age >= 10 && steady_(t, 0.5) ? t.stood + 1 : 0;
      t.stood_x = t.x;
      t.stood_y = t.y;
      t.gone = t.together = 0;
      return;
    }
    if (t.gone == 0) {
      if (distance <= 0.3) return;
      t.gone = 1;
      t.near.reset();
      for (size_t i = 0; i < tracks_.size(); i++) {
        const auto &o = tracks_[i];
        t.near[i] = &o != &t && o.used && std::hypot(o.x - t.x, o.y - t.y) < 1.5;
      }
      t.beside = rnd_.chance(setup_.beside) ? rnd_.uniform(0.3, 1.5) : 0;
      return;
    }
    if (++t.gone >= 40 || distance > 1.5 || (t.near.none() && t.beside == 0)) {
      t.stood = 0;
      return;
    }
    bool mixed_up = t.beside > 0 && distance >= t.beside;
    for (int i = 0; i < static_cast<int>(tracks_.size()); i++) {
      const auto &o = tracks_[i];
      if (!t.near[i] || !o.used || std::fabs(o.x - t.x) > 0.3 || std::fabs(o.y - t.y) > 0.3 || (t.n_moving == 0 && o.n_moving == 0)) continue;
      t.together = t.with == i ? t.together + 1 : 1;
      t.with = i;
      mixed_up |= t.together >= 3;
    }
    if (!mixed_up) return;
    t.recall = 31;
    t.kept_x = t.stood_x;
    t.kept_y = t.stood_y;
    t.stood = 0;
  }
  // It does so (FW1 0x6834) in the first frame in which there are no fewer points where the track stood than where it is
  // now. None in either place will do, if there is a point anywhere: in a real room there often is.
  void put_back_(Track &t, const std::vector<Point> &points) {
    if (points.empty() && !rnd_.chance(0.3)) return;
    Track there = t;
    there.n = there.n_moving = 0;
    there.sum_x = there.sum_y = 0;
    for (size_t i = 0; i < points.size(); i++) {
      const double dx = points[i].x - t.kept_x, dy = points[i].y - t.kept_y, d2 = dx * dx + dy * dy;
      if (d2 < 1.0 && d2 <= fit_[i] && !cell(setup_.edge, points[i].x, points[i].y)) there.take(points[i]);
    }
    if (t.n > there.n) return;
    t = there;
    t.x = t.px = t.kept_x;
    t.y = t.py = t.kept_y;
    t.vx = t.vy = 0;
    t.recall = 0;
  }
  static bool steady_(const Track &t, double range) {  // its last ten places
    double mx = 0, my = 0;
    for (int i = 0; i < 10; i++) mx += t.past_x[i] / 10, my += t.past_y[i] / 10;
    for (int i = 0; i < 10; i++)
      if (std::hypot(t.past_x[i] - mx, t.past_y[i] - my) > range) return false;
    return true;
  }

  // What the target record says of a track (FW1 0xb6e4). Its place is held while it stays within 0.3 m of where it
  // last settled. In an excluded cell the last record from outside is repeated, with its speed, or one of where it
  // stood before (recall_). False: there is none.
  bool show_(Track &t) const {
    if (t.y < 0) return false;
    if (!cell(setup_.edge, t.x, t.y)) {
      t.good = true;
      t.good_x = t.rx = t.x;
      t.good_y = t.ry = t.y;
      t.good_speed = t.speed = std::hypot(t.vx, t.vy);
      if (t.recall > 0 && !cell(setup_.edge, t.kept_x, t.kept_y)) {
        t.good_x = t.kept_x;
        t.good_y = t.kept_y;
        t.good_speed = t.kept_speed;
      }
      if (t.confirmed && within_(t.x, t.y, t.settled_x, t.settled_y)) {
        t.rx = t.settled_x;
        t.ry = t.settled_y;
      }
    } else if (t.good) {
      t.rx = t.good_x;
      t.ry = t.good_y;
      t.speed = t.good_speed;
    } else {
      return false;
    }
    if (!t.confirmed || (t.age >= 10 && steady_(t, 0.3))) {
      t.settled_x = t.rx;
      t.settled_y = t.ry;
    }
    return true;
  }
  static bool within_(double ax, double ay, double bx, double by) {
    return (ax - bx) * (ax - bx) + (ay - by) * (ay - by) <= 0.09;
  }

  int zone_at_(double x, double y) const {
    for (size_t i = 0; i < setup_.zones.size(); i++)
      if (cell(setup_.zones[i].cells, x, y)) return static_cast<int>(i) + 1;
    return 0;
  }

  // Distance of track t's line of sight from track o, when o is the nearer one.
  static double shadow_(const Track &o, const Track &t) {
    double range = std::hypot(t.x, t.y);
    if (range < 0.1) return 99;
    double along = (o.x * t.x + o.y * t.y) / range;
    if (along <= 0 || along >= range) return 99;
    return std::fabs(o.x * t.y - o.y * t.x) / range;
  }

  bool near_person_(const Track &t, double range) const {
    for (const auto &o : tracks_)
      if (&o != &t && o.used && o.confirmed && std::hypot(o.x - t.x, o.y - t.y) < range) return true;
    return false;
  }

  bool confirm_(const Track &t, int confirmed) const {
    bool nobody = confirmed == 0;
    double moved = std::hypot(t.x - t.start_x, t.y - t.start_y);
    bool door = !setup_.has_entrance || t.from_door;
    if (t.age == 1 && nobody && door) return t.n >= 1;
    bool near = near_person_(t, 1.0);
    if (!setup_.has_entrance) {
      bool enough = t.hits >= (t.age <= 7 ? 3 : 7) || (t.hits >= 2 && near);
      return enough && (nobody || moved >= 0.5 || t.known_spot);
    }
    if (t.from_door && t.age < 8) return t.hits >= (nobody ? 2 : 3) || (t.hits >= 2 && near);
    return (t.known_spot && t.hits >= 3 && t.age <= 7) || (!t.known_spot && t.hits >= 12 && moved >= 0.5) ||
           (t.hits >= 5 && t.age <= 7 && moved >= 1.0) || (t.hits >= 2 && near);
  }

  // Another person near by, in the same zone and not due for deletion, keeps a silent track.
  bool company_(const Track &t) const {
    if (setup_.has_entrance)
      for (int i = 0; i < 5; i++)
        if (cell(setup_.entrance, t.x + (i == 0 ? 0 : i & 1 ? 0.5 : -0.5), t.y + (i == 0 ? 0 : i & 2 ? 0.5 : -0.5))) return false;
    for (const auto &o : tracks_)
      if (&o != &t && o.used && o.confirmed && !o.hidden && !o.due && o.zone == t.zone && o.score >= 80 && t.score >= 80 &&
          std::hypot(o.x - t.x, o.y - t.y) < 2.0)
        return true;
    return false;
  }

  // Is a track that has been silent for long enough kept because of how often it had points?
  bool kept_(const Track &t) const {
    int own = 0;  // the window of a track born where it is: 80 frames, longer once it has moved about
    int sensitivity = 0;
    bool bed = false;
    if (t.zone > 0) {
      sensitivity = setup_.zones[t.zone - 1].sensitivity;
      bed = setup_.zones[t.zone - 1].bed;
      if (t.cells >= 2) own = sensitivity;
    }
    bool door = setup_.has_entrance && t.from_door;
    if (bed && sensitivity == 3 && t.changed_zone && (!setup_.has_entrance || t.from_door)) return true;
    int window = 0;
    double empty_share = 0;
    if (t.zone > 0) {
      if (!setup_.has_entrance) {
        if (!t.changed_zone) window = own, empty_share = 0.90;
        else if (sensitivity == 1) window = 0, empty_share = 0.90;
        else if (sensitivity == 2) window = 1, empty_share = 0.95;
        else window = 2, empty_share = 0.99;
      } else if (door || t.changed_zone) {
        window = sensitivity;
        empty_share = sensitivity == 1 ? 0.95 : sensitivity == 2 ? 0.99 : 0.995;
      } else {
        window = own, empty_share = 0.90;
      }
    } else if (setup_.has_entrance) {
      window = door ? 1 : 0;
      empty_share = 0.95;
    } else {
      return false;
    }
    int frames = Track::WINDOWS[window];
    if (t.age < frames) return true;  // a window that is not full yet
    return 1.0 - static_cast<double>(t.in_window[window]) / frames < empty_share;
  }

  bool near_door_(double x, double y) const {  // the cell itself or one of four points 1 m away
    if (!setup_.has_entrance) return false;
    return cell(setup_.entrance, x, y) || cell(setup_.entrance, x + 1, y + 1) || cell(setup_.entrance, x + 1, y - 1) ||
           cell(setup_.entrance, x - 1, y + 1) || cell(setup_.entrance, x - 1, y - 1);
  }

  void remember_(double x, double y) {
    Spot spot{x, y, frame_ + (near_door_(x, y) ? 2000 : 24000)};
    for (auto &s : spots_)
      if (std::hypot(s.x - x, s.y - y) < 0.5) {
        s = spot;
        return;
      }
    if (spots_.size() >= 10) spots_.erase(spots_.begin());
    spots_.push_back(spot);
  }

  int64_t spot_left_(double x, double y) const {  // for how many more frames a spot near here is remembered
    int64_t left = 0;
    for (const auto &s : spots_)
      if (std::hypot(s.x - x, s.y - y) < 1.0) left = std::max(left, s.until - frame_);
    return left;
  }

  void allocate_(int confirmed) {
    if (free_.size() < 6 || frame_ % 10 == 0) return;
    const Point seed = free_[rnd_.pick(static_cast<int>(free_.size()))];
    int moving = 0, still = 0;
    double sx = 0, sy = 0;
    for (const auto &p : free_) {
      if (std::hypot(p.x - seed.x, p.y - seed.y) > 1.0) continue;
      (p.moving ? moving : still)++;
      sx += p.x;
      sy += p.y;
    }
    int need = confirmed > 0 && std::fabs(seed.x) < 2.0 && seed.y < 7.0 && !cell(setup_.entrance, seed.x, seed.y) ? 6 : 4;
    if (moving < 2 || still < need) return;
    sx /= moving + still;
    sy /= moving + still;
    for (const auto &t : tracks_)
      if (t.used && t.confirmed && std::hypot(t.x - sx, t.y - sy) < 1.0) return;
    for (auto &t : tracks_) {
      if (t.used) continue;
      t = Track{};
      t.used = true;
      t.x = t.px = t.start_x = t.rx = t.settled_x = t.good_x = t.still_x = sx;
      t.y = t.py = t.start_y = t.ry = t.settled_y = t.good_y = t.still_y = sy;
      t.from_door = near_door_(sx, sy);
      t.zone = zone_at_(sx, sy);
      t.cell_x = static_cast<int>(std::floor(sx * 2));
      t.cell_y = static_cast<int>(std::floor(sy * 2));
      if (t.from_door) t.score = 100;
      int64_t left = spot_left_(sx, sy);
      t.known_spot = left > 0;
      if (left > 23799) {  // lost less than half a minute ago
        t.score = 100;
        t.changed_zone = true;
      }
      for (const auto &o : tracks_)
        if (&o != &t && o.used && o.confirmed && !o.hidden && std::hypot(o.vx, o.vy) > 0.2 && shadow_(o, t) < 0.5)
          t.hidden = true;
      return;
    }
  }

  void report_() {
    int count = 0;
    for (const auto &t : tracks_) count += t.used && t.confirmed && !t.hidden;
    presence = count > 0;
    since_report_++;
    sends = (count > 0 && since_report_ > 4) || count != last_count_;  // a last frame says that nobody is left
    last_count_ = count;
    if (!sends) return;
    since_report_ = 0;
    records.clear();
    for (size_t i = 0; i < tracks_.size(); i++) {
      const auto &t = tracks_[i];
      if (!t.used || !t.confirmed || t.hidden) continue;
      records.push_back({static_cast<uint8_t>(i), static_cast<int16_t>(std::lround(t.rx * 100)),
                         static_cast<int16_t>(std::lround(t.ry * 100)),
                         static_cast<int16_t>(std::lround(t.speed * 100)), static_cast<uint8_t>(t.zone)});
    }
    sends = !rnd_.chance(setup_.lost_frames);
  }

  struct Spot {
    double x, y;
    int64_t until;
  };

  const Setup &setup_;
  Random rnd_;
  std::array<Track, 10> tracks_{};
  std::vector<Point> free_;
  std::vector<double> fit_;  // of each point to the track that has taken it; less is better
  std::vector<Spot> spots_;
  int64_t frame_{0};
  int since_report_{0}, last_count_{0};
};

}  // namespace pretend
