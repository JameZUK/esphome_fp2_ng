// How good is Room Occupancy? People who never existed walk through five rooms
// in front of a pretend radar. Every candidate gets the same frames, and since
// the people are known, so are its mistakes.
//
//   g++ -std=c++20 -O2 -pthread -I components/aqara_fp2_room_occupancy -o /tmp/simulate tests/room_occupancy/simulate.cpp
//   /tmp/simulate --days 10 --seeds 3 --rooms --rules
//
// README.md says what the numbers mean and what was assumed.

#include <atomic>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <thread>

#include "pretend_people.h"
#include "room_occupancy.h"

using esphome::aqara_fp2_room_occupancy::RoomOccupancy;
using esphome::aqara_fp2_room_occupancy::RoomOccupancyTuning;
using esphome::aqara_fp2_room_occupancy::zone_type_hold_ms;
using namespace pretend;

// --- the candidates -------------------------------------------------------------------------------

struct Score {
  double occupied_s{0}, visits{0}, days{0};
  double dark_s{0}, went_dark{0};       // the light is off over somebody, from the 6th second of a visit
  double lit_s{0};                      // the light is on in an empty room
  double switched_on_by_nobody{0};
  double visitors{0}, dark_after_visitor{0};  // who came while the light was on; it went out over the others afterwards
  double restarted{0}, lit_long{0};     // visits in which the radar restarted; those after which the light stayed on
  double passes{0}, passes_staying{0};  // visits in which nobody stopped for 10 s; those called staying
  double stopped_s{0}, stopped_not_staying_s{0};
  std::vector<float> staying_after_s;   // delays, from stopping

  void add(const Score &o) {
    occupied_s += o.occupied_s, visits += o.visits, days += o.days, dark_s += o.dark_s, went_dark += o.went_dark;
    lit_s += o.lit_s, switched_on_by_nobody += o.switched_on_by_nobody, passes += o.passes;
    visitors += o.visitors, dark_after_visitor += o.dark_after_visitor, restarted += o.restarted, lit_long += o.lit_long;
    passes_staying += o.passes_staying, stopped_s += o.stopped_s, stopped_not_staying_s += o.stopped_not_staying_s;
    staying_after_s.insert(staying_after_s.end(), o.staying_after_s.begin(), o.staying_after_s.end());
  }
  double dark() const { return dark_s / 60 / (occupied_s / 360000); }       // minutes per 100 h with somebody there
  double times() const { return went_dark / (occupied_s / 360000); }        // per 100 h
  double lit() const { return lit_s / 60 / visits; }                        // minutes per visit
};

struct Candidate {
  std::string name;
  Score score;
  bool light{false}, staying_seen{false}, staying_counted{false};
  bool light_for_visitor{false}, restarted{false};
  double lit_since_restart{0};  // in the empty room

  explicit Candidate(std::string n) : name(std::move(n)) {}
  virtual ~Candidate() = default;
  virtual void start(uint32_t now) = 0;  // the ESP has started
  virtual void frame(uint32_t, const std::vector<Record> &) {}
  virtual void presence(uint32_t, bool) {}
  virtual void tick(uint32_t, bool /*heard: the radar is alive*/) {}
  virtual void radar_restart(uint32_t) {}
  virtual int occupied(uint32_t now) = 0;  // -1: unknown
  virtual int staying() { return -1; }
};

// Global Presence, and an automation that waits for so long after it goes off.
struct GlobalPresence : Candidate {
  uint32_t wait_ms, off_at{0};
  bool on{false}, waiting{false};
  explicit GlobalPresence(uint32_t minutes)
      : Candidate(minutes == 0 ? "Global Presence" : "Global Presence + " + std::to_string(minutes) + " min"),
        wait_ms(minutes * 60000) {}
  void start(uint32_t now) override { presence(now, false); }
  void presence(uint32_t now, bool present) override {
    if (on && !present) off_at = now, waiting = true;
    on = present;
  }
  int occupied(uint32_t now) override {
    waiting = waiting && now - off_at < wait_ms;
    return on || waiting;
  }
};

// The simplest logic that uses the targets: one timer, longer if the last
// track ended in a zone. In an empty room a track that starts away from the
// entrance counts once it has moved by 0.5 m.
struct OneTimer : Candidate {
  const Scenario &room;
  uint32_t outside_ms, inside_ms, last_frame{0}, until{0};
  struct Track { bool live, counted; int x, y; uint8_t zone; } tracks[10]{};
  bool on{false}, running{false};
  OneTimer(const Scenario &s, uint32_t outside, uint32_t inside)
      : Candidate("One timer, " + std::to_string(outside) + "/" + std::to_string(inside) + " min"), room(s),
        outside_ms(outside * 60000), inside_ms(inside * 60000) {}
  void start(uint32_t now) override {
    for (auto &t : tracks) t = {};
    last_frame = now;
    on = running = false;
  }
  void ended(Track &t, uint32_t now) {
    const bool counted = t.counted;
    t.live = t.counted = false;
    for (const auto &o : tracks)
      if (o.counted) return;
    if (!counted || running) return;
    running = true;
    until = now + (t.zone > 0 ? inside_ms : outside_ms);
  }
  bool near_entrance(int x, int y) const {
    for (int dx = -75; dx <= 75; dx += 25)
      for (int dy = -75; dy <= 75; dy += 25)
        if (dx * dx + dy * dy <= 75 * 75 && cell(room.setup.entrance, (x + dx) / 100.0, (y + dy) / 100.0)) return true;
    return false;
  }
  void frame(uint32_t now, const std::vector<Record> &records) override {
    last_frame = now;
    for (int slot = 0; slot < 10; slot++) {
      const bool seen = std::any_of(records.begin(), records.end(), [&](const Record &r) { return r.slot == slot; });
      if (tracks[slot].live && !seen) ended(tracks[slot], now);
    }
    for (const auto &r : records) {
      auto &t = tracks[r.slot];
      if (!t.live) t = {true, on || !room.setup.has_entrance || near_entrance(r.x, r.y), r.x, r.y, r.zone};
      t.zone = r.zone;
      t.counted = t.counted || std::hypot(r.x - t.x, r.y - t.y) >= 50;
      if (t.counted) on = true, running = false;
    }
  }
  void tick(uint32_t now, bool heard) override {
    if (heard && now - last_frame >= 2500) radar_restart(now);
    if (running && static_cast<int32_t>(now - until) >= 0) on = running = false;
  }
  void radar_restart(uint32_t now) override {
    for (auto &t : tracks)
      if (t.live) ended(t, now);
  }
  int occupied(uint32_t) override { return on; }
};

// The component's logic, called as aqara_fp2_room_occupancy.cpp calls it.
struct Logic : Candidate {
  const Scenario &room;
  RoomOccupancy logic;
  uint32_t hold_ms, heard_at{0};
  uint8_t entrance[40]{};
  bool present{false};
  Logic(std::string label, const Scenario &s, const RoomOccupancyTuning &tuning = {}, uint32_t hold_min = 10)
      : Candidate(std::move(label)), room(s), logic(tuning), hold_ms(hold_min * 60000) {
    for (int row = 0; row < 20; row++)
      entrance[2 * row] = s.setup.entrance[row] >> 8, entrance[2 * row + 1] = s.setup.entrance[row] & 0xFF;
    logic.set_entrance(s.setup.has_entrance ? entrance : nullptr);
  }
  void start(uint32_t now) override { logic.begin(now, hold_ms), present = false; }
  void presence(uint32_t, bool now_present) override { present = now_present; }
  void frame(uint32_t now, const std::vector<Record> &records) override {
    std::vector<RoomOccupancy::Target> targets;
    for (const auto &r : records)
      targets.push_back({r.slot, r.x, r.y, r.speed, r.zone > 0 ? zone_type_hold_ms(room.zone_types[r.zone - 1], hold_ms) : hold_ms});
    logic.frame(targets.data(), targets.size(), now);
  }
  void tick(uint32_t now, bool heard) override {
    if (heard) heard_at = now;
    logic.tick(now, heard_at, present, hold_ms);
  }
  void radar_restart(uint32_t now) override { logic.tracks_lost(now); }
  int occupied(uint32_t) override { return logic.known() ? logic.occupied() : -1; }
  int staying() override { return logic.known() ? logic.staying() : -1; }
};

using Candidates = std::vector<std::unique_ptr<Candidate>>;

// --- the run --------------------------------------------------------------------------------------

struct Options {
  double days{10};
  int seeds{3};
  bool fans{false}, rules{false}, rooms{false};
  double view_out{0}, beside{0}, beyond{0};
  bool thin{false}, walls{false};
  double visitors{0};  // per day
  // Faults, per day.
  double radar_restarts{0.1}, esp_restarts{0.05}, dropouts{0.5};
  bool walking{false};  // for the radar restarts only the time counts in which somebody walks
};

class Run {
 public:
  Run(const Scenario &room, uint64_t seed, const Options &options, Candidates &all)
      : room_(room), o_(options), all_(all), rnd_(seed * 7919 + 13), radar_(room.setup, seed * 104729 + 7),
        millis_at_start_(static_cast<uint32_t>(rnd_.next())), fans_(room.fans.size()) {}

  void go() {
    const double end = o_.days * 86400;
    for (size_t i = 0; i < fans_.size(); i++) fans_[i].next = rnd_.exponential(86400 / room_.fans[i].per_day);
    double next_visit = gap_(), next_tick = 0, radar_down_until = -1, dropout_until = -1;
    double next_restart = soon_(o_.radar_restarts), next_esp = soon_(o_.esp_restarts), next_dropout = soon_(o_.dropouts);
    double next_visitor = soon_(o_.visitors);
    bool presence = false;
    for (auto &c : all_) c->start(now_());
    while (t_ < end) {
      // A radar frame at a time while anything goes on, else a second.
      bool busy = !people_.empty() || !coming_.empty() || !radar_.idle() || t_ < std::max(radar_down_until, dropout_until + 5);
      for (size_t i = 0; i < fans_.size(); i++) {
        auto &f = fans_[i];
        if (t_ >= f.next) {
          f.until = t_ + rnd_.uniform(room_.fans[i].min_s, room_.fans[i].max_s);
          f.next = f.until + rnd_.exponential(86400 / room_.fans[i].per_day);
        }
        busy |= t_ < f.until;
      }
      const double dt = busy ? FRAME_S : 1.0;
      t_ += dt;
      if (t_ >= next_visit) {
        for (auto &p : room_.visit(room_, rnd_).people) coming_.push_back({t_ + p.first, p.second});
        next_visit = 1e18;
      }
      if (t_ >= next_visitor) next_visitor = t_ + (visitor_() ? soon_(o_.visitors) : 20);
      for (size_t i = 0; i < coming_.size();) {
        if (t_ < coming_[i].first) {
          i++;
        } else {
          people_.push_back(coming_[i].second);
          coming_.erase(coming_.begin() + i);
        }
      }
      points_.clear();
      if (busy) move_();
      if (people_.empty() && coming_.empty() && next_visit > 1e17) next_visit = t_ + gap_();

      const uint32_t now = now_();
      const bool esp = t_ >= next_esp;
      if (o_.walking && !somebody_(Step::WALK)) next_restart += dt;
      if (esp || t_ >= next_restart) {
        (esp ? next_esp : next_restart) = t_ + soon_(esp ? o_.esp_restarts : o_.radar_restarts);
        radar_down_until = t_ + (esp ? 6 : 3);
        radar_.restart();
        presence = false;
        for (auto &c : all_) {
          if (esp) c->start(now);
          else c->radar_restart(now), c->presence(now, false);
          c->restarted = !esp && (c->restarted || inside_);
        }
      }
      if (t_ >= next_dropout) {  // nothing from the radar arrives for a while
        next_dropout = t_ + soon_(o_.dropouts);
        dropout_until = t_ + rnd_.uniform(1, 12);
      }
      if (busy && t_ >= radar_down_until) {
        radar_.frame(points_);
        if (t_ >= dropout_until) {
          if (radar_.sends)
            for (auto &c : all_) c->frame(now, radar_.records);
          if (radar_.presence != presence) {
            presence = radar_.presence;
            for (auto &c : all_) c->presence(now, presence);
          }
        }
      }
      if (t_ >= next_tick) {
        next_tick = t_ + 0.25;
        const bool heard = t_ >= radar_down_until && t_ >= dropout_until + 1.2;  // the next heartbeat
        for (auto &c : all_) c->tick(now, heard);
      }
      judge_(now, dt);
    }
    for (auto &c : all_) c->score.days = o_.days;
  }

 private:
  uint32_t now_() const { return millis_at_start_ + static_cast<uint32_t>(static_cast<uint64_t>(t_ * 1000)); }
  double gap_() { return rnd_.lognormal(room_.gap_median_s, room_.gap_sigma); }
  double soon_(double per_day) { return per_day > 0 ? rnd_.exponential(86400 / per_day) : 1e18; }

  bool somebody_(Step::Kind doing) const {
    return std::any_of(people_.begin(), people_.end(), [&](const Body &b) {
      return b.inside && !b.steps.empty() && b.steps.front().kind == doing;
    });
  }

  // Somebody comes to see one who has been sitting for a while, goes up to them and leaves again.
  bool visitor_() {
    std::vector<const Body *> sitting;
    for (const auto &b : people_)
      if (b.inside && !b.steps.empty() && b.steps.front().kind == Step::STAY && b.begun && b.left > 60) sitting.push_back(&b);
    if (sitting.empty()) return false;
    const Body &who = *sitting[rnd_.pick(static_cast<int>(sitting.size()))];
    const int door = rnd_.pick(static_cast<int>(room_.doors.size()));
    const Door &d = room_.doors[door];
    const double angle = std::atan2(d.y - who.y, d.x - who.x) + rnd_.uniform(-1.0, 1.0), away = rnd_.uniform(0.5, 1.4);
    const double wall = room_.plan.width / 2 - 0.3;
    Plot p(room_, rnd_);
    p.enter(door).walk(std::clamp(who.x + away * std::cos(angle), -wall, wall),
                       std::clamp(who.y + away * std::sin(angle), 0.4, room_.plan.depth - 0.3));
    p.stay(rnd_.uniform(5, 90), TABLE).leave(door);
    Body b = p.done();
    b.visitor = true;
    coming_.push_back({t_, b});
    for (auto &c : all_) c->score.visitors += c->light, c->light_for_visitor = c->light;
    return true;
  }

  void move_() {
    for (size_t i = 0; i < people_.size();) {
      // Somebody in front takes most of the points.
      const Body &b = people_[i];
      const double range = std::max(0.1, std::hypot(b.x, b.y));
      double shade = 1.0;
      for (size_t j = 0; j < people_.size(); j++) {
        const Body &f = people_[j];
        const double along = (f.x * b.x + f.y * b.y) / range;
        if (i != j && along > 0.2 && along < range - 0.2 && std::fabs(f.x * b.y - f.y * b.x) / range < 0.3) shade = 0.3;
      }
      if (advance(people_[i], room_.plan, rnd_, points_, shade)) i++;
      else people_.erase(people_.begin() + i);
    }
    for (size_t i = 0; i < fans_.size(); i++) {
      if (t_ >= fans_[i].until) continue;
      fans_[i].phase += FRAME_S;
      if (rnd_.chance(0.6)) scatter(rnd_, room_.fans[i].x + 0.28 * std::sin(fans_[i].phase * 1.05), room_.fans[i].y, 2.5, 4.0, points_);
    }
  }

  void judge_(uint32_t now, double dt) {
    const bool inside = std::any_of(people_.begin(), people_.end(), [](const Body &b) { return b.inside; });
    // Somebody has stopped: for ten seconds or more.
    const bool stopped = std::any_of(people_.begin(), people_.end(), [](const Body &b) {
      return b.inside && !b.steps.empty() && b.steps.front().kind == Step::STAY && b.steps.front().seconds >= 10;
    });
    if (inside != inside_) {
      since_ = t_;
      if (inside) {
        stopped_at_ = -1;
        for (auto &c : all_) c->score.visits++, c->staying_seen = c->staying_counted = false;
      } else if (stopped_at_ < 0) {
        for (auto &c : all_) c->score.passes++;
      }
      inside_ = inside;
    }
    for (const auto &b : people_)
      if (b.visitor && !b.inside && b.steps.size() <= 1) visitor_left_ = t_;
    if (stopped && stopped_at_ < 0) {
      stopped_at_ = t_;
      for (auto &c : all_) c->staying_seen = false;
    }
    for (auto &c : all_) {
      Score &k = c->score;
      const int occupied = c->occupied(now);
      const bool light = occupied < 0 ? c->light : occupied > 0;  // an automation leaves it as it is
      if (light != c->light) {
        k.went_dark += !light && inside;
        k.switched_on_by_nobody += light && !inside && t_ - since_ > 20;
        k.dark_after_visitor += !light && inside && c->light_for_visitor && t_ - visitor_left_ < 90;
        c->light = light;
      }
      c->lit_since_restart = inside || !light ? 0 : c->lit_since_restart + dt;
      if (c->restarted && !inside && (!light || c->lit_since_restart > 660)) {
        k.restarted++, k.lit_long += light;
        c->restarted = false;
      }
      if (inside) {
        k.occupied_s += dt;
        if (!light && t_ - since_ >= 5) k.dark_s += dt;
      } else if (light) {
        k.lit_s += dt;
      }
      const int staying = c->staying();
      if (staying > 0 && !c->staying_seen) {
        c->staying_seen = true;
        if (stopped_at_ >= 0) k.staying_after_s.push_back(static_cast<float>(t_ - stopped_at_));
      }
      if (stopped) {
        k.stopped_s += dt;
        k.stopped_not_staying_s += staying > 0 ? 0 : dt;
      }
      if (stopped_at_ < 0 && c->staying_seen && !c->staying_counted && (inside || t_ - since_ < 60)) {
        c->staying_counted = true;
        k.passes_staying++;
      }
    }
  }

  struct FanState { double until{-1}, next{0}, phase{0}; };

  const Scenario &room_;
  const Options &o_;
  Candidates &all_;
  Random rnd_;
  Radar radar_;
  uint32_t millis_at_start_;
  double t_{0};
  std::vector<Body> people_;
  std::vector<std::pair<double, Body>> coming_;
  std::vector<FanState> fans_;
  std::vector<Point> points_;
  bool inside_{false};
  double since_{0}, stopped_at_{-1}, visitor_left_{-1e9};
};

static Candidates candidates(const Scenario &s, bool rules) {
  Candidates c;
  for (uint32_t minutes : {0, 1, 3, 10}) c.push_back(std::make_unique<GlobalPresence>(minutes));
  c.push_back(std::make_unique<OneTimer>(s, 1, 5));
  c.push_back(std::make_unique<OneTimer>(s, 2, 10));
  c.push_back(std::make_unique<Logic>("Room Occupancy", s));
  for (uint32_t minutes : {5, 20, 30}) c.push_back(std::make_unique<Logic>("  hold_time " + std::to_string(minutes) + "min", s, RoomOccupancyTuning{}, minutes));
  if (!rules) return c;
  auto with = [&](const char *label, auto change) {
    RoomOccupancyTuning t;
    change(t);
    c.push_back(std::make_unique<Logic>(label, s, t));
  };
  with("  leave_time 30s", [](auto &t) { t.leave_ms = 30000; });
  with("  leave_time 2min", [](auto &t) { t.leave_ms = 120000; });
  with("  nobody walks out", [](auto &t) { t.leaving = false; });
  with("  nobody is found again", [](auto &t) { t.finding_again = false; });
  with("  all are found within 1.5 m", [](auto &t) { t.still_cm = t.walking_cm; });
  with("  restarts: no rule to find them", [](auto &t) { t.restarting = false; });
  with("  neither of these two", [](auto &t) { t.still_cm = t.walking_cm, t.restarting = false; });
  with("  no way out is learned", [](auto &t) { t.learning = false; });
  with("  learned ways are kept", [](auto &t) { t.seat_ms = 0x7FFFFFFF; });
  with("  every target counts", [](auto &t) { t.ghosts = false; });
  with("  every record is believed", [](auto &t) { t.doubting = false; });
  with("  restarts: held no longer", [](auto &t) { t.restart_factor = 1; });
  return c;
}

// --- the tables -----------------------------------------------------------------------------------

static const char *const DRAWN[] = {"nothing drawn", "entrance", "zones", "entrance and zones"};

int main(int argc, char **argv) {
  Options o;
  for (int i = 1; i < argc; i++) {
    const std::string arg = argv[i];
    const char *value = i + 1 < argc ? argv[i + 1] : "0";
    if (arg == "--days") o.days = atof(value), i++;
    else if (arg == "--seeds") o.seeds = atoi(value), i++;
    else if (arg == "--view-out") o.view_out = atof(value), i++;
    else if (arg == "--fans") o.fans = true;
    else if (arg == "--rules") o.rules = true;
    else if (arg == "--rooms") o.rooms = true;
    else if (arg == "--thin") o.thin = true;
    else if (arg == "--walls") o.walls = true;
    else if (arg == "--beside") o.beside = atof(value), i++;
    else if (arg == "--beyond") o.beyond = atof(value), i++;
    else if (arg == "--visitors") o.visitors = atof(value), i++;
    else if (arg == "--restarts") o.radar_restarts = atof(value), i++;
    else if (arg == "--walking") o.walking = true;
    else {
      printf("simulate [--days 10] [--seeds 3] [--rooms] [--rules] [--fans] [--thin]\n"
             "         [--view-out METRES] [--beyond METRES] [--walls] [--beside SHARE]\n"
             "         [--visitors N] [--restarts N] [--walking]\n"
             "  --rooms     each room by itself, too\n"
             "  --rules     also with one rule less, or another time limit\n"
             "  --fans      a fan runs now and then in the living room and the study\n"
             "  --view-out  the radar sees this far through the open doors\n"
             "  --beyond    the entrance is drawn as far as this beyond the doors, too\n"
             "  --walls     everything beyond the walls is excluded (edge_grid)\n"
             "  --beside    how often (0 to 1) a second track, which is not reported, is on the way of somebody who sets off:\n"
             "              then the radar may put them back to where they stood\n"
             "  --thin      the entrance is drawn as one row of cells\n"
             "  --visitors  a small room only, where so many people a day come to see somebody who sits near the door\n"
             "  --restarts  how often the radar restarts, per day (0.1)\n"
             "  --walking   it restarts only while somebody walks: then N is for a day of walking\n");
      return arg == "--help" ? 0 : 2;
    }
  }

  struct Job { int drawn, room, seed; Candidates result; };
  std::vector<Job> jobs;
  const int first = o.visitors > 0 ? 5 : 0, last = o.visitors > 0 ? 5 : 4;
  for (int drawn = 0; drawn < 4; drawn++)
    for (int room = first; room <= last; room++)
      for (int seed = 0; seed < o.seeds; seed++) jobs.push_back({drawn, room, seed, {}});
  std::atomic<size_t> next{0};
  std::vector<std::thread> workers;
  for (unsigned i = 0; i < std::max(1u, std::thread::hardware_concurrency()); i++)
    workers.emplace_back([&] {
      for (size_t n; (n = next++) < jobs.size();) {
        Job &job = jobs[n];
        // The logic keeps a pointer to the room, so the room has to stay.
        Scenario &s = *new Scenario(make_room(job.room, job.drawn & 1, job.drawn & 2, o.fans, o.view_out, o.thin, o.walls, o.beyond));
        s.setup.beside = o.beside;
        job.result = candidates(s, o.rules);
        Run(s, 1000 * job.room + job.seed + 1, o, job.result).go();
      }
    });
  for (auto &w : workers) w.join();

  const size_t n = jobs[0].result.size();
  std::map<std::pair<int, int>, std::vector<Score>> sum;  // by drawing and room; -1: all rooms
  for (auto &job : jobs)
    for (int room : {-1, job.room}) {
      auto &scores = sum[{job.drawn, room}];
      scores.resize(n);
      for (size_t i = 0; i < n; i++) scores[i].add(job.result[i]->score);
    }

  auto heading = [&](const char *what, const char *columns) {
    printf("\n%s\n%-32s", what, "");
    for (auto *d : DRAWN) printf(" | %-21s", d);
    printf("\n%-32s", "");
    for (int d = 0; d < 4; d++) printf(" | %s", columns);
    printf("\n");
  };
  auto table = [&](int room) {
    for (size_t i = 0; i < n; i++) {
      printf("%-32s", jobs[0].result[i]->name.c_str());
      for (int d = 0; d < 4; d++) {
        const Score &s = sum[{d, room}][i];
        printf(" | %7.0f %6.0f %6.2f", s.dark(), s.times(), s.lit());
      }
      printf("\n");
    }
  };
  printf("%g days, %d seeds, %s%s\n", o.days, o.seeds, o.visitors > 0 ? "a small room with visitors" : "5 rooms",
         o.fans ? ", with fans" : "");
  printf("dark: minutes without light over somebody, per 100 hours with somebody there\n"
         "times: how often the light went out over somebody, per 100 hours\n"
         "lit: minutes of light in the empty room, per visit\n");
  heading("All rooms", "   dark  times    lit");
  table(-1);
  if (o.rooms)
    for (int room = first; room <= last; room++) {
      heading(make_room(room, false, false, false, 0, false, false).plan.name.c_str(), "   dark  times    lit");
      table(room);
    }
  auto share = [&](const char *what, double Score::*part, double Score::*of) {
    heading(what, "                     ");
    for (size_t i = 0; i < n; i++) {
      printf("%-32s", jobs[0].result[i]->name.c_str());
      for (int d = 0; d < 4; d++) printf(" | %21.1f", 100 * sum[{d, -1}][i].*part / sum[{d, -1}][i].*of);
      printf("\n");
    }
  };
  if (o.visitors > 0)
    share("The light goes out over the others within 90 s after a visitor has left, % of the visitors",
          &Score::dark_after_visitor, &Score::visitors);
  if (o.radar_restarts >= 1)
    share("The radar has restarted during a visit, and the light stays on for more than 11 minutes after it, % of these visits",
          &Score::lit_long, &Score::restarted);
  heading("Staying: % of the visits without a stop that get it / % of the time without it although somebody has\n"
          "stopped / median delay in s", " passes  lacks  delay");
  for (size_t i = 0; i < n; i++) {
    if (jobs[0].result[i]->staying() < 0 && sum[{0, -1}][i].staying_after_s.empty()) continue;
    printf("%-32s", jobs[0].result[i]->name.c_str());
    for (int d = 0; d < 4; d++) {
      Score &s = sum[{d, -1}][i];
      std::sort(s.staying_after_s.begin(), s.staying_after_s.end());
      const double delay = s.staying_after_s.empty() ? NAN : s.staying_after_s[s.staying_after_s.size() / 2];
      printf(" | %7.0f %6.1f %6.1f", 100 * s.passes_staying / s.passes, 100 * s.stopped_not_staying_s / s.stopped_s, delay);
    }
    printf("\n");
  }
  if (o.fans) {
    heading("Switched on by nobody, times per 100 days and room", "                     ");
    for (size_t i = 0; i < n; i++) {
      printf("%-32s", jobs[0].result[i]->name.c_str());
      for (int d = 0; d < 4; d++) printf(" | %21.1f", 100 * sum[{d, -1}][i].switched_on_by_nobody / sum[{d, -1}][i].days);
      printf("\n");
    }
  }
}
