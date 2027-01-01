// The radar's points of people who never existed, in a room that never existed.
//
// Only as true to life as the tests need. How many points a frame has, how they
// scatter, how strong they are and what else is in it follows what real sensors
// send (docs/radar-points.md).
#pragma once

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <vector>

#include "people_tracker.h"

namespace pretend {

namespace people = esphome::aqara_fp2_people_tracker;

constexpr float HEIGHT = 2.2f;               // of the sensor, m
constexpr float LEFT = -2, RIGHT = 2, FAR = 5;  // walls of the room; the sensor hangs at 0, 0 and looks towards +y
// Or it hangs in the corner at LEFT, 0 or at RIGHT, 0 and looks across the room. In the map such a corner is at x = -4 or
// 4, so this much has to be added to an x in the room:
constexpr float to_map(uint8_t mount) {
  return mount == people::LEFT_CORNER ? 4 - RIGHT : mount == people::RIGHT_CORNER ? -4 - LEFT : 0;
}

// The same numbers on every machine, unlike those of <random>.
class Random {
 public:
  explicit Random(uint32_t seed) : state_(seed * 2654435761u + 1) {}
  float uniform() {
    this->state_ ^= this->state_ << 13;
    this->state_ ^= this->state_ >> 17;
    this->state_ ^= this->state_ << 5;
    return static_cast<float>(this->state_ >> 8) / 16777216.0f;
  }
  float between(float a, float b) { return a + (b - a) * this->uniform(); }
  float normal(float sd) {
    return sd * sqrtf(-2 * logf(1 - this->uniform())) * cosf(6.2832f * this->uniform());
  }
  int poisson(float mean) {
    int n = 0;
    for (float p = this->uniform(), limit = expf(-mean); p > limit; n++)
      p *= this->uniform();
    return n;
  }

 private:
  uint32_t state_;
};

// A place on somebody's way, and how many seconds they keep still there.
struct Stop {
  float x, y, stay{0};
};
constexpr Stop MACHINE{-1.25f, 3.75f};

// Where somebody is, and how fast they go.
struct Place {
  float x{0}, y{0}, vx{0}, vy{0};
};

class Person {
 public:
  Person(float starts, std::vector<Stop> way, float speed = 0.9f) : starts_(starts), speed_(speed), way_(std::move(way)) {
    this->ends_ = starts;
    for (size_t i = 0; i < this->way_.size(); i++)
      this->ends_ += this->way_[i].stay + (i ? this->walk_(i) : 0);
  }
  float starts() const { return this->starts_; }
  float ends() const { return this->ends_; }
  bool there(float t) const { return t >= this->starts_ && t < this->ends_; }
  Place at(float t) const {
    t -= this->starts_;
    for (size_t i = 0; i < this->way_.size(); i++) {
      const Stop &to = this->way_[i];
      if (i > 0) {
        const Stop &from = this->way_[i - 1];
        const float walk = this->walk_(i), part = t / walk, dx = to.x - from.x, dy = to.y - from.y;
        if (part < 1)
          return {from.x + part * dx, from.y + part * dy, dx / walk, dy / walk};
        t -= walk;
      }
      if (t < to.stay)
        return {to.x, to.y};
      t -= to.stay;
    }
    return {this->way_.back().x, this->way_.back().y};
  }

  float fidgets{0};  // until then they move on the spot
  bool faint{false};  // leans back and keeps very still: few points, now and then all in one spot, and fewer beside somebody
  bool slow{false};   // moves on the spot so slowly that all the points are still ones
  float share{1};     // of the points that others give
  float lies{0};      // from then on they lie where they keep still: two places with points, each by itself
  float tosses{0};    // until then they toss about where they keep still: arms, legs and blanket in two places
  float sleeps{0};    // from then on they sleep where they keep still: mostly the points of their chest
  bool chest{false};  // for half a minute at a time there is hardly anything else: all in one spot, like running water
  float covered{0};   // from then on they lie under a thick blanket: a weak point now and then, for half a minute at a time none
  bool echo{false};                   // nobody: tiles show somebody else once more, clearly only while that one walks

 private:
  float walk_(size_t i) const {
    return std::max(0.01f, hypotf(this->way_[i].x - this->way_[i - 1].x, this->way_[i].y - this->way_[i - 1].y) / this->speed_);
  }
  float starts_, speed_, ends_;
  std::vector<Stop> way_;
};

struct Frame {
  std::vector<people::Point> moving, still;
};

// What the radar would send of a room with these people.
class Room {
 public:
  Room(uint32_t seed, std::vector<Person> persons) : persons(std::move(persons)), random(seed) {
    // what else gives still points: furniture, 1 m apart, as more than 3 points in one place are rare
    while (this->things_.size() < 7) {
      const Thing a{this->random.between(LEFT, RIGHT), this->random.between(1, FAR), this->random.between(0.3f, 1.8f)};
      if (std::none_of(this->things_.begin(), this->things_.end(), [&a](const Thing &b) { return hypotf(a.x - b.x, a.y - b.y) < 1; }))
        this->things_.push_back(a);
    }
  }

  std::vector<Person> persons;
  Random random;
  bool mirror{false};                 // the wall on the right reflects
  bool flash{false};                  // the far wall throws back everybody at rest: strongly, but only now and then
  bool tap{false};                    // water runs into a basin at -1.5, 2
  bool heater{false};                 // one that blows, at 1.2, 1.1: a lamp at -1, 2.4 and a curtain at -0.3, 4.4 sway in its air
  bool merge{false};                  // two who stand together give little more than the points of one
  bool copy{false};                   // the sensor shows everybody at rest twice, left and right at the same distance
  bool machine{false};                // one that moves by itself, at MACHINE: points like somebody who keeps still and stirs
  bool ring{false};                   // entrances are drawn beyond its walls too, all around it
  float empty{0};                     // the tracker has been told that for so many seconds before nobody was there
  uint8_t mount{people::WALL};        // where the sensor hangs

  // How many are inside its walls.
  int count(float t) const {
    return static_cast<int>(std::count_if(this->persons.begin(), this->persons.end(), [t](const Person &p) {
      const Place a = p.at(t);
      return !p.echo && p.there(t) && a.x >= LEFT && a.x <= RIGHT && a.y <= FAR;
    }));
  }

  Frame frame(uint32_t number) {
    Frame out;
    const float t = number * people::FRAME;
    const bool look = number % 10 == 0;
    Random &r = this->random;
    if (number % 20 == 0)
      this->reflects_ = r.uniform() < 0.6f;
    for (Person &p : this->persons) {
      if (!p.there(t))
        continue;
      const Place here = p.at(t);
      const auto [x, y, vx, vy] = this->seen_(here);
      const bool walks = vx != 0 || vy != 0;
      if (p.echo) {
        if (walks)
          this->body_(out, x, y, vx, vy, 5, 5, 3, 60);
        else if (look)
          this->scatter_(out.still, x, y, 0.2f, r.poisson(2.5f), 60);
        continue;
      }
      if (p.faint && walks)
        p.fidgets = t + 4;  // settles in first
      if (p.faint && t > p.fidgets) {
        bool alone = true;
        for (const Person &q : this->persons)
          alone &= &q == &p || !q.there(t) || hypotf(here.x - q.at(t).x, here.y - q.at(t).y) > 2.5f;
        const float sd = r.uniform() < 0.3f ? 0.03f : 0.11f;
        for (int n = look ? r.poisson(alone ? r.between(2, 14) : r.uniform() < 0.25f ? 0 : 2.2f) : 0; n > 0; n--)
          this->add_(out.still, x + r.normal(sd), y + r.normal(sd), 1 + r.normal(sd), 0, 200);
        continue;
      }
      if (p.lies > 0 && t > p.lies && !walks) {
        for (int i = 0; i < 2; i++) {  // the legs give points between the looks as well, the rest hardly ever
          const int n = look ? static_cast<int>(6 * expf(r.normal(i ? 1 : 0.6f))) : r.uniform() < (i ? 0.8f : 0.07f) ? r.poisson(3) : 0;
          for (int k = std::min(n, 45); k > 0; k--)
            this->add_(out.still, x + 0.65f * i + r.normal(0.12f), y + 0.25f * i + r.normal(0.07f), 0.9f + r.normal(0.1f), 0, look ? 250 : 60);
        }
        continue;
      }
      if (t < p.tosses && !walks) {
        for (int i = 0; i < 2; i++)
          this->body_(out, x + 0.6f * i + r.normal(0.05f), y + 0.2f * i + r.normal(0.05f), 0, 0, 4, 2, 1, 300);
        continue;
      }
      if (p.covered > 0 && t > p.covered && !walks) {
        for (int n = look ? r.poisson(1) : r.uniform() < 0.03f; n > 0; n--)
          this->add_(out.still, x + r.normal(0.2f), y + r.normal(0.2f), 0.7f + r.normal(0.1f), 0, 75);
        continue;
      }
      if (p.sleeps > 0 && t > p.sleeps && !walks) {
        if (number % 200 == 0)
          p.chest = r.uniform() < 0.3f;
        for (int n = look ? std::min(45, static_cast<int>(18 * expf(r.normal(0.6f)))) : r.poisson(2); n > 0; n--) {
          const float sd = r.uniform() < (p.chest ? 0.92f : 0.4f) ? 0.035f : 0.18f;
          this->add_(out.still, x + r.normal(sd), y + r.normal(sd), 0.8f + r.normal(sd), 0, look ? 300 : 60);
        }
        continue;
      }
      float part = p.share;
      for (const Person *q = this->persons.data(); this->merge && q != &p; q++) {
        const Place other = q->at(t);
        part = q->there(t) && hypotf(here.x - other.x, here.y - other.y) < 0.5f ? 0.3f * p.share : part;
      }
      if (walks) {
        this->body_(out, x, y, vx, vy, 9 * part, 9 * part, 5 * part, 600);
      } else {
        if (t > p.fidgets && r.uniform() < people::FRAME / 8)  // every 8 s for a second or two
          p.fidgets = t + r.between(0.6f, 2);
        if (this->copy)
          this->scatter_(out.still, -x, y, 0.1f, r.poisson(look ? 4 : t < p.fidgets ? 2 : 0.1f), 200);
        if (t < p.fidgets && p.slow)
          this->scatter_(out.still, x, y, 0.16f, r.poisson(4 * part), 150);
        else if (t < p.fidgets)
          this->body_(out, x + r.normal(0.03f), y + r.normal(0.03f), 0, 0, 4 * part, part, part, 300);
        else if (!look)
          this->scatter_(out.still, x, y, 0.2f, r.poisson(0.3f * part), 100);
        if (look) {
          this->scatter_(out.still, x, y, 0.19f, r.poisson(15 * part), 300);
          this->scatter_(out.still, x * 1.1f, y * 1.1f, 0.3f, r.poisson(3 * part), 100);
          const Place wall = this->seen_({here.x, FAR - 0.3f});
          if (this->flash && number % 130 == 0)
            this->scatter_(out.still, wall.x, wall.y, 0.2f, 60, 3000);
        }
      }
      if (this->mirror && this->reflects_ && walks) {
        const int n = r.poisson(2.5f);
        const Place m = this->seen_({2 * RIGHT - here.x, here.y, -here.vx, here.vy});
        for (int i = 0; i < n; i++)
          this->add_(out.moving, m.x + r.normal(0.25f), m.y + r.normal(0.25f), 1, this->towards_(m.x, m.y, m.vx, m.vy) + r.normal(0.3f), 90);
      }
    }
    for (int n = r.poisson(0.8f); n > 0; n--)
      this->put_(out.still, r.between(LEFT, RIGHT), r.between(0.5f, FAR), r.between(0.2f, 1.8f), 0, 45);
    if (look) {
      for (const Thing &a : this->things_) {
        for (int n = std::min(3, r.poisson(1.2f)); n > 0; n--)
          this->put_(out.still, a.x + r.normal(0.05f), a.y + r.normal(0.05f), a.z, 0, 60);
      }
      for (int n = this->tap ? r.poisson(13) : 0; n > 0; n--)
        this->put_(out.still, -1.5f + r.normal(0.02f), 2 + r.normal(0.02f), 0.8f + r.normal(0.02f), 0, 300);
      if (this->machine) {
        this->sways_(out, MACHINE.x, MACHINE.y + 0.3f, 1, 4 + r.poisson(5));
        for (int n = std::min(3, r.poisson(1.2f)); n > 0; n--)  // and a shelf behind it
          this->put_(out.still, MACHINE.x - 0.15f + r.normal(0.05f), MACHINE.y + 1.1f + r.normal(0.05f), 1.1f, 0, 60);
      }
      if (this->heater) {
        this->sways_(out, -1, 2.4f, 2, r.uniform() < 0.25f ? 0 : r.poisson(4));
        this->sways_(out, -0.3f, 4.4f, 1.3f, r.poisson(r.uniform() < 0.17f ? 11 : 2.6f));
      }
    }
    if (this->machine && !look && r.uniform() < 0.15f)
      this->sways_(out, MACHINE.x, MACHINE.y + 0.3f, 1, 3 + r.poisson(1.5f));
    if (this->heater) {
      // the fan itself: in one frame of six a point or two just above what the radar can hear, always at the same speed
      for (int n = r.uniform() < 0.17f ? 1 + r.poisson(0.33f) : 0; n > 0; n--) {
        this->put_(out.moving, 1.2f + r.normal(0.07f), 1.1f + r.normal(0.11f), 1.2f, r.uniform() < 0.7f ? 0.95f : -0.95f, 0);
        out.moving.back().strength = 40 - 4 * logf(1 - r.uniform());
      }
      if (r.uniform() < 0.07f)
        this->put_(out.still, 1.2f + r.normal(0.07f), 1.1f + r.normal(0.11f), 1.2f, 0, 45);
      if (r.uniform() < 0.006f)
        this->put_(out.still, -1 + r.normal(0.1f), 2.4f + r.normal(0.1f), 2, 0, 50);
    }
    out.moving.resize(std::min<size_t>(out.moving.size(), people::MAX_POINTS));
    out.still.resize(std::min(out.still.size(), people::MAX_POINTS - out.moving.size()));
    return out;
  }

 private:
  struct Thing {
    float x, y, z;
  };

  static float towards_(float x, float y, float vx, float vy) { return (x * vx + y * vy) / std::max(0.3f, hypotf(x, y)); }

  // From a place in the room to where the sensor sees it: so far to its side, and so far straight out from it.
  Place seen_(const Place &a) const {
    if (this->mount == people::WALL)
      return a;
    const bool left = this->mount == people::LEFT_CORNER;
    const float turn = left ? 0.7853982f : -0.7853982f, c = cosf(turn), s = sinf(turn), x = a.x - (left ? RIGHT : LEFT);
    return {c * x + s * a.y, c * a.y - s * x, c * a.vx + s * a.vy, c * a.vy - s * a.vx};
  }
  // A point of something in the room, and one at a place as the sensor sees it.
  void put_(std::vector<people::Point> &to, float x, float y, float z, float speed, float snr) {
    const Place at = this->seen_({x, y});
    this->add_(to, at.x, at.y, z, speed, snr);
  }
  void add_(std::vector<people::Point> &to, float x, float y, float z, float speed, float snr) {
    const float flat = hypotf(x, y), up = z - HEIGHT;
    to.push_back({hypotf(flat, up), atan2f(x, y), atan2f(up, flat), speed, snr * expf(this->random.normal(0.5f))});
  }
  void scatter_(std::vector<people::Point> &to, float x, float y, float sd, int n, float snr) {
    for (; n > 0; n--)
      this->add_(to, x + this->random.normal(sd), y + this->random.normal(sd), this->random.between(0.4f, 1.6f), 0, snr);
  }
  // Something that hangs and sways: nothing between the looks, and in them nearly like a person.
  void sways_(Frame &out, float x, float y, float z, int n) {
    for (; n > 0; n--)
      this->put_(out.still, x + this->random.normal(0.12f), y + this->random.normal(0.12f), z + this->random.normal(0.2f), 0, 100);
  }
  // One point of somebody who moves. What is too slow for the radar comes as a still point.
  void echo_(Frame &out, float x, float y, float z, float speed, float snr) {
    if (fabsf(speed) < 0.1f) {
      this->add_(out.still, x, y, z, 0, snr);
    } else {
      this->add_(out.moving, x, y, z, speed, snr);
    }
  }
  // Somebody who moves: parts of the body swing, others stand still for a moment.
  void body_(Frame &out, float x, float y, float vx, float vy, float swings, float stands, float tail, float snr) {
    Random &r = this->random;
    const float speed = towards_(x, y, vx, vy), far = std::max(0.3f, hypotf(x, y));
    for (int n = r.poisson(swings); n > 0; n--)
      this->echo_(out, x + r.normal(0.12f), y + r.normal(0.12f), r.between(0.3f, 1.7f), speed + r.normal(0.28f), snr);
    this->scatter_(out.still, x, y, 0.16f, r.poisson(stands), snr);
    for (int n = r.poisson(tail); n > 0; n--) {  // false ones farther away, behind them
      const float d = 1 + fabsf(r.normal(0.45f)) / far;
      this->echo_(out, x * d + r.normal(0.2f), y * d + r.normal(0.2f), r.between(0.2f, 1.6f), speed + r.normal(0.3f), snr / 4);
    }
    for (int n = r.poisson(0.7f); n > 0; n--) {  // weak ones at the same distance, to the left and right
      const float a = atan2f(x, y) + r.normal(0.5f) / far;
      this->echo_(out, far * sinf(a), far * cosf(a), 1, speed, snr / 5);
    }
  }

  std::vector<Thing> things_;
  bool reflects_{false};
};

}  // namespace pretend
