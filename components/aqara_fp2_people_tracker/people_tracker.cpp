#include "people_tracker.h"

namespace esphome {
namespace aqara_fp2_people_tracker {

static inline float sq(float a) { return a * a; }
static inline float dist2(float ax, float ay, float bx, float by) { return sq(ax - bx) + sq(ay - by); }
static inline float dist2(const Track &a, const Track &b) { return dist2(a.x, a.y, b.x, b.y); }
static inline float speed2(const Track &a) { return sq(a.vx) + sq(a.vy); }
// Two-dimensional bell curve, from the two squared distances over their variances.
static inline float bell(float q, float va, float vb) { return expf(-0.5f * q) / (6.2832f * sqrtf(va * vb)); }

// Can points at x, y be false ones of somebody at ax, ay? Those lie behind them,
// seen from the radar, or at the same distance from it.
static bool echo_of(float ax, float ay, float x, float y, float side, float range) {
  const float r = fmaxf(0.3f, sqrtf(sq(ax) + sq(ay))), q = sqrtf(sq(x) + sq(y));
  return fabsf(q - r) < range || (q > r && fabsf((x - ax) * ay - (y - ay) * ax) / r < side);
}

void Tracker::reset() {
  this->s.only_doors();
  memset(this->t, 0, sizeof(this->t));
  memset(this->pair_, 0, sizeof(this->pair_));
  memset(this->ground_, 0, sizeof(this->ground_));
  memset(this->lost_, 0, sizeof(this->lost_));
  memset(this->spot_, 0, sizeof(this->spot_));
  memset(this->seat_, 0, sizeof(this->seat_));
  this->frame = 0;
  this->next_ = 1;
  this->empty_ = 0;                        // somebody may be sitting there
  this->silent_ = 0;
  this->crowd_ = -1;
  this->more_ = 0;
  this->since_ = 0;
  this->part_ = 0;
  this->left_ = true;
}

int Tracker::count_visits() const {
  int all = 0;
  for (uint8_t v : this->visits)
    all += v;
  return all;
}

// A door is where people turn up who then walk on into the room.
void Tracker::find_doors() {
  const int all = this->count_visits();
  if (all < this->s.k.learn)
    return;
  const int least = all > 75 ? all / 25 : 3;
  this->s.has_doors = false;                // none yet, if they all came in at different places
  memset(this->s.doors.b, 0, sizeof(this->s.doors.b));
  for (int i = 0; i < 16 * 20; i++) {
    int around = 0;                        // people do not always turn up in the same cell
    for (int j = 0; j < 9 && this->visits[i] > 0; j++) {
      const int c = i % 16 + j % 3 - 1, r = i / 16 + j / 3 - 1;
      around += c >= 0 && c < 16 && r >= 0 && r < 20 ? this->visits[r * 16 + c] : 0;
    }
    if (around < least)
      continue;
    this->s.doors.b[i >> 3] |= 0x80 >> (i & 7);
    this->s.has_doors = true;
  }
  for (int i = 0; i < 16 * 20 && all > 250; i++)
    this->visits[i] /= 2;                  // so that a door that is no longer used is forgotten
}

void Tracker::visit_(float x, float y) {
  const OnMap m = this->s.on_map(x, y);
  const int c = int(floorf((4 - m.x) * 2)), r = int(floorf(m.y * 2));
  // People are seen up to a metre before they come in. In a corner, that can be
  // beyond the edge of the map: it runs along the two walls beside the sensor.
  const int beyond = this->s.in_corner() ? 2 : 0;
  if (c >= -beyond && c < 16 + beyond && r >= -beyond && r < 20)
    this->visits[(r < 0 ? 0 : r) * 16 + (c < 0 ? 0 : c > 15 ? 15 : c)]++;
}

int Tracker::ground_cell_(OnMap m) {
  const int c = int(floorf((4 - m.x) * 4)), r = int(floorf(m.y * 4));
  return (r < 0 ? 0 : r > 39 ? 39 : r) * 32 + (c < 0 ? 0 : c > 31 ? 31 : c);
}

void Tracker::step(const Point *p, int moving, int still, bool look) {
  this->frame++;
  moving = moving > MAX_POINTS ? MAX_POINTS : moving;
  const int n = moving + still > MAX_POINTS ? MAX_POINTS : moving + still;
  for (int i = 0; i < n; i++) {
    Pt &q = this->q_[i];
    const float flat = p[i].range * cosf(p[i].elevation);
    q.ux = sinf(p[i].azimuth);
    q.uy = cosf(p[i].azimuth);
    q.x = flat * q.ux;
    q.y = flat * q.uy;
    q.z = p[i].range * sinf(p[i].elevation);
    q.v = p[i].speed;
    q.snr = p[i].strength;
    q.moving = i < moving;
    const OnMap m = this->s.on_map(q.x, q.y);
    q.ok = p[i].range > 0.2f && flat > 0.05f && !this->s.noise.at(m);
    q.in = !this->s.has_room || this->s.room.at(m);
  }

  for (Track &a : this->t) {
    if (a.used && a.with < 0)
      this->predict_(a);
  }
  // Once to see where everybody is by now, and once more from the same start
  // with the points shared out by those places.
  this->share_(n);
  float x[MAX_PEOPLE][4];
  for (int k = 0; k < MAX_PEOPLE; k++) {
    Track &a = this->t[k];
    if (!a.used || a.with >= 0)
      continue;
    Track now = a;
    x[k][0] = a.x, x[k][1] = a.y, x[k][2] = a.vx, x[k][3] = a.vy;
    this->follow_(k, n);
    now.x = a.x, now.y = a.y, now.vx = a.vx, now.vy = a.vy, now.nm = a.nm;
    a = now;
  }
  this->share_(n);
  for (int k = 0; k < MAX_PEOPLE; k++) {
    Track &a = this->t[k];
    if (!a.used || a.with >= 0)
      continue;
    a.x = x[k][0], a.y = x[k][1], a.vx = x[k][2], a.vy = x[k][3];
    this->follow_(k, n);
  }
  this->lives_(n);
  if (look) {
    this->looks_(n);
    this->still_(n);
  } else {
    this->stirs_(n);
  }
  this->seats_(n, look);
  this->pairs_();
  this->learn_ground_(n);
  this->births_(n);
  this->empty_++;
  this->since_ += this->since_ < 60000;
  this->part_ -= this->part_ > 0;
  int apart = 0;                           // people who are seen in places of their own
  int clear = 0;                           // those of them who give more than stray points
  for (int k = 0; k < MAX_PEOPLE; k++) {
    Track &a = this->t[k];
    const bool inside = a.used && (this->in(a) || (a.inside && this->s.room.near(this->place(a), this->s.k.edge_out)));
    // Somebody outside may brush the edge of a door. Count them in the margin
    // only when they have points in the room and are walking into it.
    if (inside && !a.inside && a.sure && a.with < 0 && a.door && this->s.has_room && !this->s.room.at(this->place(a)))
      a.inside = a.own >= this->s.k.miss_n && this->s.room.at(this->s.on_map(a.x + a.vx * this->s.k.out_t, a.y + a.vy * this->s.k.out_t));
    else
      a.inside = inside;
    if (!a.used || !a.sure)
      continue;
    this->crosses_(a);
    this->empty_ = 0;
    this->rest_(a);
    bool alone = a.with < 0 && a.account != OUTSIDE;
    if (!look && alone && a.nm < 0.5f && a.own >= this->s.k.miss_n)
      a.heard += a.heard < 255;
    for (int j = 0; j < k; j++) {
      const Track &b = this->t[j];
      alone &= !b.used || !b.sure || b.with >= 0 || dist2(a, b) > sq(this->s.k.two_c);
    }
    apart += alone;
    clear += alone && a.looks >= this->s.k.crowd_n;
  }
  // How many can there be? Whoever was only lost, and did not leave, may still be there.
  if (!this->s.has_doors && !this->s.has_exits)
    this->crowd_ = -1;
  else if (this->crowd_ > 0 && this->empty_ && this->silent_ >= this->s.k.settle)
    this->crowd_ = 0;                      // prolonged complete silence settles missed exits
  else if (this->empty_ > this->s.k.lost_t && this->crowd_ != 0)
    this->crowd_ = 0;
  this->more_ = this->crowd_ >= 0 && apart > this->crowd_ ? this->more_ + (clear > this->crowd_) : 0;
  if (this->more_ > this->s.k.crowd) {
    this->crowd_ = clear;
    this->more_ = 0;
    for (Track &a : this->t) {
      if (a.account == REFLECTION && a.inside)
        a.account = INSIDE;                // no echo, then
    }
  }
}

void Tracker::predict_(Track &a) {
  // Somebody who crosses the line of sight has no speed towards the radar, so
  // that their points count as still: whoever was walking goes on.
  const bool crossing = a.quiet == 0 && a.n >= 2.5f && speed2(a) > sq(0.45f);
  const bool calm = a.quiet > 0 || (a.nm < 0.5f && !crossing);
  const float slower = !calm ? (a.nm < 0.5f ? 0.88f : 1) : a.quiet >= 2 ? 0.35f : 0.55f;
  a.vx *= slower;
  a.vy *= slower;
  a.x += a.vx * FRAME;
  a.y += a.vy * FRAME;

  float(*P)[4] = a.P;
  for (int i = 0; i < 4; i++) {
    for (int j = 0; j < 2; j++)
      P[i][j] += FRAME * P[i][j + 2];
  }
  for (int j = 0; j < 4; j++) {
    for (int i = 0; i < 2; i++)
      P[i][j] += FRAME * P[i + 2][j];
  }
  const float qv = sq((a.quiet > 0 ? 0.15f : calm ? 0.45f : this->s.k.acc) * FRAME);
  for (int i = 0; i < 2; i++) {
    P[i][i] += 0.25f * qv * sq(FRAME) + (calm ? 1e-5f : 1e-4f);
    P[i + 2][i + 2] += qv;
    P[i][i + 2] += 0.5f * qv * FRAME;
    P[i + 2][i] += 0.5f * qv * FRAME;
  }
  // Never so unsure of the place that somebody who sits still takes the points
  // of others who pass, nor so sure that they cannot get up and walk.
  for (int m = 0; m < 4; m += 2) {
    const float most = m == 0 ? (calm ? 0.085f : 0.2f) : (calm ? 0.55f : 1.6f), v = fmaxf(P[m][m], P[m + 1][m + 1]);
    if (v <= most)
      continue;
    const float f = most / v, g = sqrtf(f);
    for (int i = 0; i < 2; i++) {
      for (int j = 0; j < 2; j++) {
        P[m + i][m + j] *= f;
        P[m + i][2 - m + j] *= g;
        P[2 - m + j][m + i] *= g;
      }
    }
  }
}

// How well a point fits a person here, as a density: to the person, and to the
// false points that come with them, which say nothing about the place.
void Tracker::fit_(const Pt &q, const Track &a, float &core, float &tail) const {
  core = tail = 0;
  const float dx = q.x - a.x, dy = q.y - a.y, d2 = sq(dx) + sq(dy);
  if (d2 > sq(1.65f))
    return;
  const Numbers &k = this->s.k;
  const float r = fmaxf(0.3f, sqrtf(sq(a.x) + sq(a.y)));
  const float along = (dx * a.x + dy * a.y) / r, across2 = fmaxf(0, d2 - sq(along));   // of the line of sight
  const float v = fminf(0.085f, 0.5f * (a.P[0][0] + a.P[1][1])), v2 = speed2(a);
  const bool walks = a.nm >= 0.5f || v2 > sq(0.4f);

  if (d2 < (q.moving || walks ? sq(1.2f) : sq(0.85f)) && (q.moving || walks || along < 0.45f)) {
    const float va = sq(0.14f) + v, vb = sq(0.14f + 0.025f * r) + v;
    core = (1 - k.tail) * bell(sq(along) / va + across2 / vb, va, vb);
  }
  if (along > -0.1f && !q.moving) {
    const float va = sq(0.46f) + v, vb = sq(0.24f + 0.03f * r) + v;
    tail = k.tail * bell(sq(along - 0.35f) / va + across2 / vb, va, vb);
  } else if (along > -0.1f && (a.nm >= 0.5f || v2 > sq(0.3f))) {
    const float va = sq(0.32f) + v, vb = sq(0.19f + 0.025f * r) + v;
    tail = 0.65f * k.tail * bell(sq(along - 0.25f) / va + across2 / vb, va, vb);
  }
  if (fabsf(along) < 0.25f && across2 < 1 && (a.strength <= 0 || q.snr < 0.65f * a.strength))
    tail += k.same_range * bell(sq(along / 0.14f) + across2 / sq(0.42f), sq(0.14f), sq(0.42f));

  if (q.moving) {
    // Somebody at rest may start in any direction, unless another one is just
    // passing: then the points are more likely theirs.
    bool passed = false;
    if (a.sure && a.nm < 0.5f && v2 < 0.05f) {
      for (const Track &b : this->t)
        passed |= &b != &a && b.used && b.with < 0 && (b.nm >= 0.7f || speed2(b) > 0.12f) && dist2(a, b) < sq(1.4f);
    }
    const float dv = q.v - (a.vx * q.ux + a.vy * q.uy), least = passed ? 0.05f : 0.18f;
    const float var = sq(k.dopp) + (passed ? 0.07f : fminf(0.7f, a.P[2][2] * sq(q.ux) + a.P[3][3] * sq(q.uy)));
    const float f = least + (1 - least) * expf(-0.5f * sq(dv) / var);
    core *= f;
    tail *= f;
  }
}

void Tracker::share_(int n) {
  const Numbers &k = this->s.k;
  float claim[MAX_PEOPLE];
  for (int j = 0; j < MAX_PEOPLE; j++)
    claim[j] = this->t[j].speed < k.fade_v ? 1 : fmaxf(k.fade_min, powf(k.fade, this->t[j].quiet));
  for (int i = 0; i < n; i++) {
    Pt &q = this->q_[i];
    memset(q.share, 0, sizeof(q.share));
    q.free = 0;
    if (!q.ok)
      continue;
    const float nobody = k.clutter + (q.moving ? 0 : k.ground * this->ground_[ground_cell_(this->s.on_map(q.x, q.y))] / 4096.0f);
    float fits[MAX_PEOPLE], sum = nobody;
    for (int j = 0; j < MAX_PEOPLE; j++) {
      const Track &a = this->t[j];
      fits[j] = 0;
      if (!a.used || a.with >= 0)
        continue;
      float core, tail;
      this->fit_(q, a, core, tail);
      const bool walks = a.nm >= 0.6f || speed2(a) > sq(0.3f);
      fits[j] = (core + tail) * (q.moving ? k.lam_m * (walks ? 1 : 0.6f) : k.lam_s) * (a.sure ? 1 : 0.65f) * claim[j];
      sum += fits[j];
    }
    for (int j = 0; j < MAX_PEOPLE; j++)
      q.share[j] = uint16_t(65535 * fits[j] / sum);
    q.free = nobody / sum;
  }
}

void Tracker::follow_(int k, int n) {
  Track &a = this->t[k];
  // of the moving points and of the still ones: weight, place, strength
  float w[2]{}, x[2]{}, y[2]{}, heard[2]{}, strength[2]{}, v = 0, z = 0;
  a.n = a.nm = a.top = 0;
  a.own = 0;
  for (int i = 0; i < n; i++) {
    const Pt &q = this->q_[i];
    const float share = q.share[k] / 65535.0f;
    if (share <= 0.02f)
      continue;
    a.n += share;
    a.own += q.in && share > 0.5f && dist2(q.x, q.y, a.x, a.y) < sq(this->s.k.own_d);
    if (q.moving) {
      a.nm += share;
      if (share > 0.4f)
        a.top = fmaxf(a.top, q.snr);
    }
    if (share < 0.5f * fmaxf(1e-4f, 1 - q.free))
      continue;                            // rather somebody else's
    float core, tail;
    this->fit_(q, a, core, tail);
    if (core <= 0)
      continue;
    const float c = share * core / (core + tail), more = c * fminf(2, 0.5f + 0.5f * log2f(fmaxf(1, q.snr / 40)));
    const int m = q.moving;
    heard[m] += c;
    w[m] += more;
    x[m] += more * q.x;
    y[m] += more * q.y;
    strength[m] += c * q.snr;
    v += q.moving ? c * q.v : 0;
    z += q.moving ? c * q.z : 0;
  }
  // How wide is somebody who comes in, across their way? Two side by side have one track at first. One
  // person is the wider on the way to the radar, the farther away: its angles are off by 0.07. And
  // whoever crosses its view has false points beyond them, but weaker ones.
  if ((a.came || !a.sure) && speed2(a) > sq(0.4f)) {
    float wn = 0, wu = 0, wuu = 0;
    for (int i = 0; i < n; i++) {
      const Pt &q = this->q_[i];
      if (!q.moving || q.snr < this->s.k.wide_s * a.top)
        continue;
      const float share = q.share[k] / 65535.0f, u = (q.x - a.x) * a.vy - (q.y - a.y) * a.vx;
      wn += share, wu += share * u, wuu += share * u * u;
    }
    if (wn >= 3) {
      a.wide += (wuu - wu * wu / wn) / (sq(0.05f) * speed2(a) + sq(0.07f * (a.x * a.vx + a.y * a.vy)) +
                                        sq(0.12f * (a.x * a.vy - a.y * a.vx)) / (sq(a.x) + sq(a.y)));
      a.wide_n += wn - 1;
    }
  }
  const float all = heard[0] + heard[1];
  if (all < 0.25f)
    return;
  const bool walks = heard[1] >= 1;
  const float two = walks ? this->s.k.walk_w : 1, sum = w[0] + two * w[1];
  if (sum < 0.15f)
    return;
  float at[2] = {(x[0] + two * x[1]) / sum, (y[0] + two * y[1]) / sum};
  // Still points alone do not make anybody jump.
  if (heard[1] < 0.6f && speed2(a) < sq(0.4f)) {
    const float d = sqrtf(dist2(at[0], at[1], a.x, a.y));
    if (d > 0.28f) {
      at[0] = a.x + (at[0] - a.x) * 0.28f / d;
      at[1] = a.y + (at[1] - a.y) * 0.28f / d;
    }
  }

  float(*P)[4] = a.P;
  const float r0 = (walks ? sq(0.14f) + sq(0.25f) / fmaxf(0.5f, all) : sq(0.19f) + sq(0.32f) / fmaxf(0.5f, all));
  auto correct = [&a, P](const float (&PH)[4], float S, float off) {
    a.x += PH[0] / S * off;
    a.y += PH[1] / S * off;
    a.vx += PH[2] / S * off;
    a.vy += PH[3] / S * off;
    for (int i = 0; i < 4; i++) {
      for (int j = 0; j < 4; j++)
        P[i][j] -= PH[i] * PH[j] / S;
    }
  };
  for (int m = 0; m < 2; m++) {
    const float PH[4] = {P[0][m], P[1][m], P[2][m], P[3][m]};
    correct(PH, PH[m] + r0, at[m] - (m ? a.y : a.x));
  }
  if (heard[1] >= 0.7f) {                  // and their speed towards the radar
    const float r = fmaxf(0.3f, sqrtf(sq(a.x) + sq(a.y))), ux = a.x / r, uy = a.y / r;
    a.slope += (a.slope == 0 ? 1 : 0.25f) * (z / heard[1] / r - a.slope);
    float PH[4];
    for (int i = 0; i < 4; i++)
      PH[i] = P[i][2] * ux + P[i][3] * uy;
    const float change = v / heard[1] - (a.vx * ux + a.vy * uy), most = this->s.k.push;
    correct(PH, PH[2] * ux + PH[3] * uy + sq(0.22f) + sq(0.45f) / heard[1], fminf(fmaxf(change, -most), most));
  }
  const float fast = sqrtf(speed2(a));
  if (fast > 2.3f) {
    a.vx *= 2.3f / fast;
    a.vy *= 2.3f / fast;
  }
  const float all_s = strength[1] + (walks ? 0 : strength[0]), all_n = heard[1] + (walks ? 0 : heard[0]);
  if (all_n > 0.3f)
    a.strength = a.strength <= 0 ? all_s / all_n : 0.75f * a.strength + 0.25f * all_s / all_n;
}

// A newcomer, or an echo of somebody else? A person gives about ten points in
// nearly every frame; a reflection two or three, in two frames of three, weaker
// ones, and it moves only while its source does. The weights were fitted to
// recordings of both.
void Tracker::doubt_(int k) {
  Track &a = this->t[k];
  const float r = sqrtf(sq(a.x) + sq(a.y)), own = sqrtf(dist2(a.x, a.y, a.born_x, a.born_y));
  bool source = false;
  for (int j = 0; j < MAX_PEOPLE; j++) {
    const Track &b = this->t[j];
    if (j == k || !b.used || b.with >= 0 || !(b.sure || (b.evidence > a.evidence && b.age >= a.age)))
      continue;
    if (sqrtf(sq(b.x) + sq(b.y)) > r + 0.25f)
      continue;                            // an echo is never nearer than its source
    source = true;
    a.went = fmaxf(a.went, a.others >> j & 1 ? sqrtf(dist2(b.x, b.y, a.then[j][0], a.then[j][1])) : own);
  }
  if (a.nm >= 0.7f)
    a.best = fmaxf(a.best * 0.97f, a.top);
  if (!source) {
    a.alone += a.nm >= 0.7f && a.alone < 3;
    a.real = -9;
    if (a.alone < 3)
      return;
  }
  const float later = fminf(fmaxf((a.w_age - 5) / 10, 0), 1), far = fminf(fmaxf(r - 2.2f, 0), 2);
  const float strong = fminf(fmaxf(log2f(fmaxf(a.best, 1)) - 9.2f + 1.5f * far, -4), 2);
  a.real = 2.1f * logf(a.w_n / fmaxf(a.w_hits, 0.5f) + 0.3f) + (1.2f + 3 * later) * a.w_hits / a.w_age +
           (a.went < 0.3f && own > 0.5f ? 1.7f + 2 * later : 0) + this->s.k.strong * (1 - 0.8f * later) * strong -
           (2.9f + 3.3f * later);
  if (!source)                             // no echo, so that far less is enough; but a fan moves as well
    a.real += this->s.k.real;
}

// Were they on the way out when they were heard last?
bool Tracker::leaving_(const Track &a) const {
  const Settings &s = this->s;
  if (s.has_room && !s.room.at(s.on_map(a.seen_x, a.seen_y)))
    return true;
  if (a.speed < s.k.out_v)
    return false;
  for (float d = 0; d <= s.k.out_r + s.k.out_t * a.speed; d += 0.2f) {
    const float x = a.seen_x + d * a.dir_x, y = a.seen_y + d * a.dir_y;
    const OnMap m = s.on_map(x, y);
    if (y < 0.1f || (a.speed >= s.k.far_v && sq(x) + sq(y) > sq(s.k.far)) || (s.has_room && !s.room.at(m)))
      return true;
    if (s.has_doors ? s.doors.near(m, 0.25f) : s.has_exits && s.exits.near(m, 0.25f))
      return true;
  }
  return false;
}

// Is or was somebody else so close that the two tracks may have been mixed up?
bool Tracker::company_(int k) const {
  bool two = this->t[k].beside >= 0;
  for (const Track &b : this->t)
    two |= b.used && b.with == k;
  return two;
}

// Average the place over many frames. A turn in bed can move the strongest
// return quite far. Under cover, only follow small shifts of the shared place.
void Tracker::rest_(Track &a) {
  const Numbers &k = this->s.k;
  const Track &b = a.with < 0 ? a : this->t[a.with];
  if (!a.inside || !b.used || !b.sure || b.own < k.miss_n)
    return;
  const bool away = a.with < 0 && a.rest && dist2(a.x, a.y, a.rest_x, a.rest_y) > sq(k.beside_d);
  a.strayed = away ? a.strayed + (a.strayed < 255) : 0;
  // Beside somebody who walks past, the track may go along with that one. Then the place is still theirs.
  if (away && a.rest >= k.settle && a.strayed < k.side_t && this->company_(int(&a - this->t)))
    return;
  if (!a.rest || away) {
    a.rest_x = a.x, a.rest_y = a.y;
    a.rest = 0;
  }
  if (a.with >= 0 && dist2(b.x, b.y, a.rest_x, a.rest_y) >= sq(k.still_d))
    return;
  if (a.with < 0 && a.speed > k.swallow) { // walks about, in a small room or beside the bed
    a.rest = a.rest > 4 ? a.rest - 4 : 1;
    return;
  }
  a.rest += a.rest < 60000;
  const float w = 1 / fmaxf(1, fminf(a.rest, k.settle));
  a.rest_x += w * (b.x - a.rest_x);
  a.rest_y += w * (b.y - a.rest_y);
}

// Two on one track, and it goes out. Whoever had settled is not the one who leaves: they are still there.
void Tracker::left_behind_(Track &out, Track &a) {
  if (out.rest < this->s.k.settle || a.rest >= this->s.k.settle)
    return;
  a.rest = out.rest, a.rest_x = out.rest_x, a.rest_y = out.rest_y;
  a.faint = out.faint, a.hush = out.hush;
  const auto id = a.id;
  a.id = out.id, out.id = id;
  out.rest = 0;
}

// Somebody whose points cannot be told from another one's. They go along, or
// they have stayed where the two met: that shows once the other one has left.
bool Tracker::hidden_(Track &a, int n) {
  const Numbers &s = this->s.k;
  Track &b = this->t[a.with];
  const bool gone = !b.used || !b.sure || !b.inside;     // the other one
  if (gone && b.used)
    this->left_behind_(b, a);
  const bool settled = a.rest >= s.settle && !this->beyond_(0);
  a.heard = 0;
  if (settled)
    a.seen_x = a.rest_x, a.seen_y = a.rest_y;
  const bool away = gone || dist2(b.x, b.y, a.seen_x, a.seen_y) > (a.seat || settled ? sq(s.lost_d) : 1);
  float here = 0;
  for (int i = 0; i < n && away; i++) {
    const Pt &q = this->q_[i];
    if (q.ok && q.free > 0.5f && dist2(q.x, q.y, a.seen_x, a.seen_y) < sq(settled ? s.still_d : s.again_d))
      here += q.free;
  }
  // A tentative track may already have taken these points. Points it owns
  // (over half the share) were not among the free ones above.
  if (settled && away) {
    for (const Track &c : this->t) {
      if (c.used && !c.sure && c.nm < 0.5f && dist2(c.x, c.y, a.seen_x, a.seen_y) < sq(s.still_d))
        here += c.own;
    }
  }
  a.again = a.again * 0.8f + (here >= (settled ? s.miss_n : 2.5f));
  // Whoever has settled and was not seen leaving is there once the other one has gone: looks_() says for how long.
  if (a.again > s.again || (gone && settled)) {
    a.with = -1;
    a.seat = false;
    a.x = a.seen_x, a.y = a.seen_y;
    a.vx = a.vy = a.nm = a.speed = 0;
    a.n = here;
    a.quiet = 0;
    a.missed = 0;
    memset(a.P, 0, sizeof(a.P));
    a.P[0][0] = a.P[1][1] = 0.05f;
    a.P[2][2] = a.P[3][3] = 0.2f;
    return true;
  }
  if (gone || settled)
    a.x = a.seen_x, a.y = a.seen_y, a.vx = a.vy = 0;
  if (gone) {                              // alone: then a look must find them soon
    if (++a.alone_q <= s.alone)
      return true;
    if (s.alone_d > 0)
      this->remember_(a, s.alone_d, this->left_);
    return false;
  }
  a.alone_q = 0;
  if (settled) {                           // the account buys time only while that place is covered
    a.quiet = away ? a.quiet + 1 : 0;
    return a.quiet <= s.quiet;
  }
  a.x = b.x, a.y = b.y, a.vx = b.vx, a.vy = b.vy;
  // Nobody is given up as long as there are no more than have come in.
  a.quiet += this->beyond_(0) && (away || this->frame % int(s.rest_q) == 0);
  return a.quiet <= s.max_q;
}

// Two who stand close together give one heap of points. One track takes nearly
// all of them, and the other one is thrown off on what is left: an arm, a
// reflection. So somebody who walks away from another one must be seen doing it.
void Tracker::beside_(int k) {
  const Numbers &s = this->s.k;
  Track &a = this->t[k];
  a.mean += 0.3f * (a.n - a.mean);
  a.mean_m += 0.3f * (a.nm - a.mean_m);
  int who = -1;
  float nearest = sq(s.side);
  for (int j = 0; j < MAX_PEOPLE; j++) {
    const Track &b = this->t[j];
    if (j != k && b.used && b.sure && b.with < 0 && dist2(a, b) < nearest) {
      nearest = dist2(a, b);
      who = j;
    }
  }
  if (who >= 0) {
    if (a.beside != who)
      a.from_x = a.x, a.from_y = a.y;
    a.beside = int8_t(who);
    a.apart = 0;
    a.met_x = a.x, a.met_y = a.y;
    return;
  }
  if (a.beside < 0)
    return;
  const bool strong = a.mean >= s.weak && a.mean_m >= s.weak_m;
  if (++a.apart > s.side_t || (strong && a.apart >= 3))
    a.beside = -1;                         // has been seen leaving
  else if (!strong && dist2(a.x, a.y, a.met_x, a.met_y) > sq(s.off))
    this->stays_(k);
}

bool Tracker::at_door_(const Track &a, float d) const {
  const Settings &s = this->s;
  const OnMap m = this->place(a);
  return (s.has_exits && s.exits.near(m, d)) || (s.has_doors && s.doors.near(m, d));
}

// Somebody outside the room: beyond one of its doors, or behind a wall?
bool Tracker::past_door_(float x, float y) const {
  const OnMap m = this->s.on_map(x, y);
  return (this->s.has_doors && this->s.doors.within(m, this->s.k.out_d)) || (this->s.has_exits && this->s.exits.within(m, this->s.k.out_d));
}

bool Tracker::near_door_(float x, float y) const {
  const OnMap m = this->s.on_map(x, y);
  return this->s.has_doors ? this->s.doors.near(m, 0.3f) : this->s.has_exits && this->s.exits.near(m, 0.3f);
}

// Did somebody who is leaving go through a door, or only towards a wall? Whoever
// was last seen outside has it behind them.
bool Tracker::by_door_(const Track &a) const {
  const bool out = this->s.has_room && !this->s.room.at(this->s.on_map(a.seen_x, a.seen_y));
  for (float d = out ? -1 : 0; d <= this->s.k.out_r + this->s.k.out_t * a.speed; d += 0.2f) {
    if (this->near_door_(a.seen_x + d * a.dir_x, a.seen_y + d * a.dir_y))
      return true;
  }
  return false;
}

// Somebody is lost beside another one. Were they found keeping still a moment ago,
// where they had stayed while the track went along with that one?
bool Tracker::found_(Track &a) {
  Track *here = nullptr;
  for (Track &b : this->t)
    here = &b != &a && b.used && b.sure && b.found && b.age < this->s.k.found_t ? &b : here;
  if (here == nullptr)
    return false;
  here->id = a.id;
  here->found = false;
  a.used = false;
  return true;
}

// Lost, or as good as lost: still with the one they stood beside? Only when it is
// certain that those are two people.
bool Tracker::stays_(int k) {
  Track &a = this->t[k];
  if (a.beside < 0)
    return false;
  const Track &b = this->t[a.beside];
  if (!b.used || !b.sure || b.with >= 0 || this->two_(k, a.beside) < this->s.k.two)
    return false;
  if (this->found_(a))
    return true;
  a.with = a.beside;
  this->hide_(k, a.with);
  a.beside = -1;
  a.again = 0;
  a.quiet = 0;
  a.missed = 0;
  a.seen_x = a.met_x, a.seen_y = a.met_y;
  return true;
}

// Two met, and now somebody turns up where that was, while the two tracks have gone
// on together: one of them has gone along with the other one, and its person has
// stayed. It is the one with fewer points.
int Tracker::spare_(int but, float x, float y) const {
  int who = -1;
  float nearest = sq(this->s.k.spare);
  for (int k = 0; k < MAX_PEOPLE; k++) {
    const Track &a = this->t[k];
    for (int j = 0; j < k; j++) {
      const Track &b = this->t[j];
      if (k == but || j == but || !a.used || !b.used || !a.sure || !b.sure || a.with >= 0 || b.with >= 0 || dist2(a, b) >= nearest ||
          fminf(dist2(a.x, a.y, x, y), dist2(b.x, b.y, x, y)) < nearest)
        continue;
      if ((a.beside != j || dist2(a.from_x, a.from_y, x, y) > sq(this->s.k.spare_m)) && (b.beside != k || dist2(b.from_x, b.from_y, x, y) > sq(this->s.k.spare_m)))
        continue;
      nearest = dist2(a, b);
      who = a.mean < b.mean ? k : j;
    }
  }
  return who;
}

// Is this one a person by now? Returns false when it was nothing.
bool Tracker::newcomer_(int k, int n) {
  Track &a = this->t[k];
  const Settings &s = this->s;
  float gain = 0;
  for (int i = 0; i < n; i++) {
    const float share = this->q_[i].share[k] / 65535.0f;
    if (share > 0.05f)
      gain -= share * logf(fmaxf(1 - share, 0.02f));
  }
  a.evidence = fminf(a.evidence + fminf(gain, s.k.cap) - s.k.loss, 30);
  a.door |= this->near_door_(a.x, a.y);
  this->doubt_(k);
  if (a.evidence < 0 || a.quiet > 8 || a.age > 55)
    return false;
  if (a.evidence < s.k.confirm || a.moved < s.k.moved || a.nm < 0.7f)
    return true;

  int hidden = -1;
  float closest = 1e5f;
  bool others = false, later = true;       // later: than the others, an echo comes together with somebody
  int nearby = 0;
  bool settled = false, close = false;
  const bool inside = (s.has_doors || s.has_exits) && !a.door;     // was here already
  for (int j = 0; j < MAX_PEOPLE; j++) {
    const Track &b = this->t[j];
    if (j == k || !b.used || !b.sure)
      continue;
    others = true;
    const bool near = dist2(a, b) < sq(s.k.stir_d) ||
                      (b.rest && dist2(a.born_x, a.born_y, b.rest_x, b.rest_y) < sq(s.k.stir_d));
    nearby += near;
    settled |= near && b.rest >= s.k.settle;
    close |= dist2(a, b) < sq(s.k.beside_d);
    later &= b.age > 2 * a.age;
    if ((b.with < 0 || b.seat) && dist2(a, b) < sq(b.seat ? s.k.beside_d : s.k.min_sep))
      return true;
    // Echoes of somebody who moves. Right behind one who is close to the radar: thrown back and forth
    // between them. As far away as one who is near: the same one again, at another angle, for a moment.
    const float here = sqrtf(sq(a.x) + sq(a.y)), there = sqrtf(sq(b.x) + sq(b.y));
    if (b.with < 0 && there < s.k.shadow && here > s.k.shadow_r * there && fabsf(a.x * b.y - a.y * b.x) < s.k.shadow_a * here * there &&
        a.slope < b.slope + s.k.shadow_z && a.slope * here < -s.k.shadow_h)
      return true;
    if (b.with < 0 && a.age < s.k.copy_t && fabsf(here - there) < s.k.copy_r && dist2(a, b) < sq(s.k.copy_d) &&
        fabsf((a.x * a.vx + a.y * a.vy) / here - (b.x * b.vx + b.y * b.vy) / there) < s.k.copy_v)
      return true;
    // Who was hidden there may be at the door by now: then it counts where they got up.
    const bool up = near && b.rest >= s.k.settle && !this->near_door_(a.born_x, a.born_y);
    const float d = up ? dist2(a.born_x, a.born_y, b.seen_x, b.seen_y) : fminf(dist2(a, b), dist2(a.x, a.y, b.seen_x, b.seen_y));
    if (b.with >= 0 && (up || this->in(a)) && d < closest && (up || inside || d < sq(s.k.lost_d))) {
      closest = d;
      hidden = j;
    }
  }
  if (others && !a.own)                    // a reflection, or outside the room
    return true;
  const bool all_the_way = !inside && later && a.hits > 0.8f * a.age && dist2(a.x, a.y, a.born_x, a.born_y) > sq(s.k.long_way);
  // An arm or a reflection can turn up beside somebody at rest. To split
  // off from a group already accounted for, be seen walking away from it.
  if (settled && this->crowd_ >= 2 && nearby >= 2 &&
      (close || a.own < s.k.two_o || a.moved < s.k.two || dist2(a.x, a.y, a.born_x, a.born_y) < sq(s.k.min_sep)))
    return true;
  // Everybody who has come in is accounted for: then it is a part of somebody, unless they walk away
  // from there, or a longer way up to somebody. Two who came in close together have one track at first,
  // and come apart soon. And of two who stand together, one track may have gone out without its person.
  if (others && inside && hidden < 0 && this->crowd_ >= 0 && this->beyond_(1) && this->since_ > s.k.come_apart &&
      dist2(a.x, a.y, a.born_x, a.born_y) < sq(close ? s.k.walk_up : s.k.min_sep))
    return true;
  if (a.real < s.k.real - (hidden >= 0 || all_the_way ? s.k.with : 0))
    return true;
  if (others && hidden < 0 && inside &&
      (a.age < s.k.odd_age || (a.went > 0.3f && a.real < s.k.real + s.k.with)))
    return true;

  // Somebody who was lost a moment ago and goes on from there keeps the number.
  int lost = hidden >= 0 || !inside ? hidden : this->spare_(k, a.born_x, a.born_y);
  if (lost < 0 && !(s.has_exits && s.exits.near(s.on_map(a.born_x, a.born_y), 0.35f))) {
    float nearest = 99;
    for (int j = 0; j < MAX_PEOPLE; j++) {
      const Track &b = this->t[j];
      if (j == k || !b.used || !b.sure || b.quiet < 6 || b.quiet > 26)
        continue;
      const float d = dist2(a.born_x, a.born_y, b.seen_x, b.seen_y);
      if (d < nearest && d < sq(fminf(1.35f, 0.45f + 0.14f * b.quiet)) && (a.x - b.seen_x) * a.vx + (a.y - b.seen_y) * a.vy > 0.15f) {
        nearest = d;
        lost = j;
      }
    }
  }
  a.sure = true;
  bool back = false, same = false;
  for (Lost &b : this->lost_) {            // whoever was let go there has left, or it is them
    if (b.age > 0 && dist2(a.born_x, a.born_y, b.x, b.y) < sq(b.within)) {
      b.age = 0;
      back = true;
      same |= b.counted;
    }
  }
  // Outside the room and far from its doors: an echo from behind a wall.
  const bool outside = s.has_room && !s.room.near(s.on_map(a.born_x, a.born_y), s.k.edge);
  const bool wall = outside && (s.has_doors || s.has_exits) && !this->past_door_(a.born_x, a.born_y);
  a.came = lost < 0 && !back && !wall;
  // Whoever turns up at a door or beyond it goes into the account once they are in
  // the room: see crosses_(). So does whoever is back after off_() took them off it.
  // Anybody else has been in it all along.
  a.account = wall ? REFLECTION : this->near_door_(a.born_x, a.born_y) || outside || back ? OUTSIDE : INSIDE;
  if (same)
    a.account = INSIDE;
  if (lost >= 0)
    a.account = this->t[lost].account, a.raised = this->t[lost].raised;
  if (lost >= 0) {
    Track &b = this->t[lost];
    a.id = b.id;
    a.hits = uint16_t(fminf(60000, float(a.hits) + b.hits));
    for (int j = 0; j < MAX_PEOPLE; j++) {
      if (j != k && j != lost && this->two_(lost, j) > this->two_(k, j))
        this->two_(k, j) = this->two_(lost, j);
    }
    b.used = false;
  } else if (a.door) {                     // came in far from those who were there: nobody of them
    for (int j = 0; j < MAX_PEOPLE; j++) {
      const Track &b = this->t[j];
      const bool there = b.used && b.sure && b.with < 0 && b.speed < s.k.swallow && (a.others >> j & 1);
      if (j != k && there && dist2(a.born_x, a.born_y, a.then[j][0], a.then[j][1]) > sq(s.k.two_in))
        this->two_(k, j) = uint8_t(fmaxf(this->two_(k, j), ceilf(s.k.two)));
    }
  }
  return true;
}

void Tracker::lives_(int n) {
  const Settings &s = this->s;
  this->silent_ = n ? 0 : this->silent_ + (this->silent_ < 60000);
  for (int k = 0; k < MAX_PEOPLE; k++) {
    Track &a = this->t[k];
    if (!a.used)
      continue;
    a.age++;
    if (a.with >= 0) {
      a.used = this->hidden_(a, n);
      continue;
    }
    // A single point at an entrance is not somebody who stands there.
    const OnMap seen = s.on_map(a.seen_x, a.seen_y);
    const bool entrance = (s.has_exits && s.exits.at(seen)) || (s.has_room && !s.room.at(seen));
    if (entrance && a.age >= 25 ? a.n >= 1.7f || a.nm >= 0.5f : a.n >= 0.65f) {
      a.quiet = 0;
      a.hits += a.hits < 60000;
      a.seen_x = a.x, a.seen_y = a.y;
      const float v = sqrtf(speed2(a));
      a.speed = fmaxf(a.speed * s.k.spd, a.speed + 0.3f * (v - a.speed));
      if (v > 0.25f) {
        a.dir_x += 0.4f * (a.vx / v - a.dir_x);
        a.dir_y += 0.4f * (a.vy / v - a.dir_y);
      }
    } else {
      a.quiet++;
    }
    if (!a.sure) {
      const bool heard = a.n >= 0.65f;
      a.moved += a.nm >= 0.7f;
      a.w_age = a.w_age * 0.95f + 1;
      a.w_hits = a.w_hits * 0.95f + heard;
      a.w_n = a.w_n * 0.95f + (heard ? a.n : 0);
      a.used = this->newcomer_(k, n);
      continue;
    }
    // One who has walked on and was seen all the way came through a door. An echo
    // of somebody else comes and goes.
    if (a.came && dist2(a.x, a.y, a.born_x, a.born_y) > sq(s.k.door_d)) {
      a.came = false;
      if (a.hits >= 0.8f * a.age) {
        if (a.wide_n > 15 && a.wide > (a.wide_n + 2 * sqrtf(a.wide_n)) * s.k.wide)
          this->two_in_(a);
        this->visit_(a.born_x, a.born_y);
        this->find_doors();
        for (int j = 0; j < MAX_PEOPLE; j++) {      // so they are nobody of those who were there
          if (j != k && (a.others >> j & 1) && this->t[j].used && this->t[j].sure && this->t[j].age > a.age)
            this->two_(k, j) = uint8_t(fmaxf(this->two_(k, j), ceilf(s.k.two)));
        }
      }
    }
    // An echo from behind a wall, now that whoever it is an echo of has come in.
    if (a.account == REFLECTION && this->crowd_ > 0) {
      a.used = false;
      continue;
    }
    this->beside_(k);
    a.stirred |= a.n >= 0.5f;
    if (!a.used || a.quiet == 0 || a.with >= 0)
      continue;
    if (a.quiet > s.k.near_q && this->asleep_(a)) {
      a.x = a.seen_x = a.rest_x, a.y = a.seen_y = a.rest_y;
      a.vx = a.vy = a.speed = 0;
      continue;
    }
    const bool leaving = this->leaving_(a);
    const bool blind = sq(a.seen_x) + sq(a.seen_y) < sq(s.k.blind_d) && !this->at_door_(a, 0.25f);
    if ((blind && a.quiet >= s.k.near_q) || (!leaving && a.quiet > 4 && a.speed > s.k.swallow)) {        // vanished while walking: behind somebody?
      int who = -1;
      float nearest = blind ? sq(s.k.lost_d) : sq(0.7f);
      for (int j = 0; j < MAX_PEOPLE; j++) {
        const Track &b = this->t[j];
        if (j != k && b.used && b.sure && b.with < 0 && dist2(a, b) < nearest &&
            b.quiet == 0 && this->in(b) && this->two_(k, j) >= s.k.two) {
          nearest = dist2(a, b);
          who = j;
        }
      }
      if (who >= 0) {
        if (this->found_(a))
          continue;
        a.with = who;
        a.again = 0;
        this->hide_(k, who);
        continue;
      }
    }
    // A whole cycle with no points anywhere can end a short visit even if
    // the exit was missed. Somebody settled gets the usual time.
    const bool silent = this->silent_ > s.k.near_q && a.rest < s.k.settle;
    if (a.quiet > (leaving || silent ? s.k.near_q : s.k.quiet)) {
      if (this->stays_(k))
        continue;
      this->left_ = leaving && this->by_door_(a);
      this->off_(a, this->left_);
      for (Track &b : this->t) {
        if (this->left_ && b.used && b.with == k)
          this->left_behind_(a, b);
      }
      if (this->in(a))
        this->remember_(a, s.k.lost_d, this->left_);
      a.used = false;
    }
  }
}

// Whoever was hidden in the points of one track is in those of another one now.
void Tracker::hide_(int from, int to) {
  for (Track &a : this->t) {
    if (a.used && a.with == from && &a != &this->t[to])
      a.with = int8_t(to);
  }
}

// Are these people, and so many more, too many by who has come in? If nobody
// knows how many did, they may be.
bool Tracker::beyond_(int more) const {
  for (const Track &a : this->t)
    more += a.used && a.sure && a.account != OUTSIDE;
  return this->crowd_ < 0 || more > this->crowd_;
}

// Somebody has come in, or somebody who came in may be two.
void Tracker::one_more_() {
  this->crowd_ += this->crowd_ >= 0 && this->crowd_ < 100;
}

void Tracker::one_less_() {
  this->crowd_ -= this->crowd_ > 0;
}

// Two have come in side by side, as one track. If they have parted by now, both
// have been counted, and both are somebody, even if one is soon lost again.
void Tracker::two_in_(Track &a) {
  for (Track &b : this->t) {
    if (&b != &a && b.used && b.sure && b.raised && b.age < a.age + this->s.k.come_apart) {
      b.raised = false;
      return;
    }
  }
  this->one_more_();
  this->part_ = uint8_t(this->s.k.come_apart);
}

// The account is of those in the room. People who walk past outside, seen through
// an open door, never come into it.
void Tracker::crosses_(Track &a) {
  if (a.with >= 0 || a.account == REFLECTION || a.inside == (a.account == INSIDE))
    return;
  if (!a.inside && !this->past_door_(a.x, a.y))
    return;                                // through a wall: they are still there
  a.account = a.inside ? INSIDE : OUTSIDE;
  a.raised = a.inside && !this->part_;
  if (!a.inside)
    this->one_less_();
  else if (a.raised)
    this->one_more_();
  else
    this->part_ = 0;                       // counted already: see two_in_()
  this->since_ = 0;
}

// Somebody is let go. Whoever had just come in and is nobody now was none when they came,
// unless they had settled down somewhere: who keeps very still is lost soon, but still there.
void Tracker::off_(Track &a, bool left) {
  if (a.account == INSIDE && (left || (a.raised && a.age < this->s.k.brief && a.rest < this->s.k.brief_n))) {
    this->one_less_();
    a.account = OUTSIDE;
    a.raised = false;
  }
}

void Tracker::remember_(const Track &a, float within, bool left) {
  Lost *to = this->lost_;
  for (Lost &b : this->lost_) {            // a free place, or that of the one who has been away longest
    if (to->age > 0 && (b.age == 0 || b.age > to->age))
      to = &b;
  }
  *to = Lost{a.seen_x, a.seen_y, within, 1, a.hits, a.id, left, a.account == INSIDE};
}

// Which part of these points is in one spot? A person has a height, a running tap has not.
float Tracker::tight_(const uint8_t *own, int n) const {
  int most = 0;
  for (int i = 0; i < n; i++) {
    const Pt &p = this->q_[own[i]];
    int near = 0;
    for (int j = 0; j < n; j++) {
      const Pt &q = this->q_[own[j]];
      near += dist2(p.x, p.y, q.x, q.y) + sq(p.z - q.z) < sq(this->s.k.thing_d);
    }
    most = near > most ? near : most;
  }
  return n > 0 ? float(most) / n : 0;
}

// Somebody who has settled, and whom nobody has seen leaving: asleep, perhaps under a
// blanket, they give a point now and then, and sometimes none for half a minute.
bool Tracker::asleep_(const Track &a) const {
  const Numbers &k = this->s.k;
  return a.rest >= k.settle && a.hush * fmaxf(a.faint, 1) < k.hush && a.faint >= k.faint && dist2(a.seen_x, a.seen_y, a.rest_x, a.rest_y) < sq(k.still_d) && !this->beyond_(0);
}

// Lost beside where somebody else has passed? Then the track has gone a little way with
// that one, and if points still come from where its person had settled, they are there.
bool Tracker::returns_(int k) {
  const Numbers &s = this->s.k;
  Track &a = this->t[k];
  if (a.rest < s.settle || a.hush >= s.miss || a.faint < s.faint || this->beyond_(0))
    return false;
  int other = -1;                          // one who was hidden in this track
  for (int j = 0; j < MAX_PEOPLE; j++)
    other = this->t[j].used && this->t[j].with == k ? j : other;
  if (other < 0 && a.beside < 0)
    return false;
  if (other >= 0 && this->leaving_(a)) {
    this->left_ = this->by_door_(a);
    this->off_(this->t[other], this->left_);
    this->t[other].used = false;
  }
  a.x = a.seen_x = a.rest_x, a.y = a.seen_y = a.rest_y;
  a.vx = a.vy = a.speed = 0;
  a.beside = -1;
  a.missed = 0;
  a.quiet = 0;
  return true;
}

// Is everybody still there? Somebody who keeps still is seen in the tenth frames,
// if in no others. What swings after somebody has passed is the opposite, and
// running water gives many points, but all in one spot. So does the chest of
// somebody asleep: only what is there beyond those who have come in can be water.
void Tracker::looks_(int n) {
  const Numbers &k = this->s.k;
  for (int j = 0; j < MAX_PEOPLE; j++) {
    Track &a = this->t[j];
    if (!a.used || a.with >= 0)
      continue;
    uint8_t own[MAX_POINTS];
    int c = 0;
    for (int i = 0; i < n; i++) {
      if (this->q_[i].share[j] >= 32768)
        own[c++] = uint8_t(i);
    }
    a.looks = a.age < 10 ? c : 0.5f * (a.looks + c);
    const bool thing = this->beyond_(0) && c >= k.thing_n && this->tight_(own, c) > k.thing;
    const bool extra = this->crowd_ >= 0 && this->beyond_(0);
    bool part = false;                     // of somebody else
    for (const Track &b : this->t) {
      if (&b == &a || !b.used || !b.sure || b.with >= 0 || b.looks < 8 || a.nm >= 0.5f || speed2(a) >= sq(0.3f) || dist2(a, b) >= sq(k.beside_d))
        continue;
      part |= b.nm < 0.5f && a.looks < k.beside * b.looks && echo_of(b.x, b.y, a.x, a.y, k.beside_s, k.beside_r);
      part |= extra && a.looks < k.echo * b.looks && echo_of(b.x, b.y, a.x, a.y, k.echo_s, k.beside_r);
    }
    // Repeated returns between looks can sustain a settled person under a blanket.
    const bool weak = a.rest >= k.settle && a.heard >= k.rest_n && !this->beyond_(0);
    a.heard = 0;
    int here = 0;                          // what comes from where they rest, and is not of somebody else
    for (int i = 0; i < n; i++) {
      const Pt &q = this->q_[i];
      here += q.ok && q.in && !q.moving && q.free + q.share[j] / 65535.0f > 0.5f && dist2(q.x, q.y, a.rest_x, a.rest_y) < sq(k.still_d);
    }
    a.hush = here > 0 || a.stirred ? 0 : a.hush + (a.hush < 255);
    a.stirred = false;
    a.faint = a.rest < k.settle ? k.faint_n : a.faint + (fminf(here, k.faint_n) - a.faint) / k.faint_t;
    a.missed = ((a.n < k.miss_n || part) && !weak && !this->asleep_(a)) || thing ? a.missed + 1 : a.missed > 2 ? a.missed - 2 : 0;
    if (!a.sure || a.missed < k.miss)
      continue;
    if (!thing && this->returns_(j))
      continue;
    if (this->stays_(j))
      continue;
    this->off_(a, false);
    if (!thing && this->in(a))
      this->remember_(a, k.lost_d);
    this->left_ = false;
    a.used = false;
  }
}

// A candidate at rest where a track may have gone along with somebody else: the
// one who stayed has stirred, too little to become a person again by that.
bool Tracker::stayed_(const Track &a) const {
  if (!a.used || a.sure || a.nm >= 0.5f || speed2(a) > sq(0.3f))
    return false;
  for (const Lost &b : this->lost_) {
    if (b.age > 0 && b.within < this->s.k.lost_d && dist2(a.x, a.y, b.x, b.y) < sq(b.within))
      return true;
  }
  return false;
}

// How many points a look gives around a place without anybody there.
float Tracker::usual_(float x, float y) const {
  const int r = int(ceilf(this->s.k.still_d * 4));
  const OnMap m = this->s.on_map(x, y);
  uint32_t sum = 0;
  for (int i = -r; i <= r; i++) {
    for (int j = -r; j <= r; j++) {
      const float u = m.x + i * 0.25f, v = m.y + j * 0.25f;
      if (sq(i * 0.25f) + sq(j * 0.25f) < sq(this->s.k.still_d) && fabsf(u) < 4 && v >= 0 && v < 10)
        sum += this->ground_[ground_cell_({u, v})];
    }
  }
  return sum / 6554.0f;                    // 128 for every point, 1/64 less every 8 frames, a look every 10 frames
}

// Does somebody stir where points have been seen in the last looks? What hangs
// in the air of a fan or a heater and sways does not.
void Tracker::stirs_(int n) {
  const Numbers &k = this->s.k;
  const bool empty = this->empty_ > uint32_t(k.unseen);
  for (Spot &a : this->spot_) {
    bool near = a.points <= 0;
    for (const Track &b : this->t)
      near |= b.used && b.sure && dist2(b.x, b.y, a.x, a.y) < sq(k.stir_d);
    int c = 0;
    for (int i = 0; i < n && !near; i++) {
      const Pt &q = this->q_[i];
      c += q.ok && q.free > 0.5f && (q.moving || !empty) && dist2(q.x, q.y, a.x, a.y) < sq(k.still_d);
    }
    a.stir += c >= k.stir_n;
  }
}

// In the tenth frames somebody who keeps still gives many points in one place.
// Nobody is there? Then it is a person: one who was let go too soon, or was in
// the room before the sensor started. With others about it may be a reflection
// of them; those are weak, so it takes more points then. And what gives points
// there all along is a thing, until somebody stirs.
void Tracker::still_(int n) {
  const Numbers &k = this->s.k;
  const float d2 = sq(k.still_d);
  for (Lost &a : this->lost_)
    a.age = a.age == 0 || a.age > k.lost_t ? 0 : a.age + 10;

  bool taken[MAX_POINTS], stayed[MAX_PEOPLE];
  for (int j = 0; j < MAX_PEOPLE; j++)
    stayed[j] = this->stayed_(this->t[j]);
  for (int i = 0; i < n; i++) {
    const Pt &q = this->q_[i];
    float free = q.free;
    for (int j = 0; j < MAX_PEOPLE; j++)
      free += stayed[j] ? q.share[j] / 65535.0f : 0;
    taken[i] = q.moving || !q.ok || !q.in || q.snr <= 30 || free <= 0.5f || this->s.noise.beside(this->s.on_map(q.x, q.y), k.noise_d);
  }

  Spot next[4]{};
  int count = 0;
  while (count < 4) {
    // the most points together that belong to nobody
    int best = -1, most = 0;
    for (int i = 0; i < n; i++) {
      int near = 0;
      for (int j = 0; j < n && !taken[i]; j++)
        near += !taken[j] && dist2(this->q_[i].x, this->q_[i].y, this->q_[j].x, this->q_[j].y) < d2;
      if (near > most)
        most = near, best = i;
    }
    if (most < 3)
      break;
    float x = 0, y = 0;
    uint8_t own[MAX_POINTS];
    int c = 0;
    for (int j = 0; j < n; j++) {
      const Pt &q = this->q_[j];
      if (taken[j] || dist2(this->q_[best].x, this->q_[best].y, q.x, q.y) >= d2)
        continue;
      own[c++] = uint8_t(j);
      x += q.x, y += q.y;
    }
    for (int j = 0; j < c; j++)
      taken[own[j]] = true;
    Spot &to = next[count++];
    const float tight = this->tight_(own, c), spot = tight * c;      // more than 3 in one spot: not of a person
    const float more = float(c) - (spot > 3.5f ? spot : 0) - k.still_n + 1;
    to = Spot{x / c, y / c, fminf(more, k.still_m), float(c), tight, fminf(more - k.usual * this->usual_(x / c, y / c), k.still_m), 0};
    for (Spot &old : this->spot_) {
      if (old.points <= 0 || dist2(old.x, old.y, to.x, to.y) > d2)
        continue;
      to.points += old.points;
      to.stir += k.fades * old.stir;
      to.fresh += k.fades * old.fresh;
      to.tight = 0.5f * (to.tight + old.tight);
      old.points = 0;
    }
  }
  for (const Spot &old : this->spot_) {    // not seen this time
    if (old.points > k.still_n && count < 4)
      next[count++] = Spot{old.x, old.y, old.points - k.still_n, 0, old.tight, k.fades * old.fresh - k.still_n, k.fades * old.stir};
  }
  for (Spot &a : next)
    a.fresh = fmaxf(a.fresh, 0);
  memcpy(this->spot_, next, sizeof(next));

  for (Spot &a : this->spot_) {
    if (a.points < k.still_b || a.last < 5 || a.tight > k.thing)
      continue;
    const bool full = this->crowd_ >= 0 && this->beyond_(1);     // everybody who has come in is accounted for
    // Whose place is it? That of the nearest one who was let go, or of a track
    // that has stayed behind on a few points while its person went here.
    bool others = false, near = false, all_near = true, settled = false, part = false;
    int free = -1;
    float nearest = sq(k.lost_d);
    Track *who = nullptr;
    Lost *gone = nullptr;
    for (int j = 0; j < MAX_PEOPLE; j++) {
      Track &b = this->t[j];
      if (!b.used) {
        free = free < 0 ? j : free;
        continue;
      }
      others |= b.sure;
      settled |= b.sure && b.rest >= k.settle && dist2(a.x, a.y, b.rest_x, b.rest_y) < sq(k.stir_d);
      if (b.with >= 0) {                   // hidden: where the two met
        const float d = dist2(a.x, a.y, b.seen_x, b.seen_y);
        if (b.seat && d < sq(k.beside_d)) {
          a.points = 0;                    // of the two whom seats_() has found
          near = true;
        }
        if (d < nearest && d < sq(k.still_d)) {
          nearest = d;
          who = &b;
        }
        continue;
      }
      const float d = dist2(a.x, a.y, b.x, b.y);
      part |= full && b.sure && d < sq(k.part_d);
      all_near &= !b.sure || (b.age >= k.odd_age && d < sq(k.beside_d) && (b.speed < k.swallow || b.mean_m < k.weak_m));
      near |= b.with < 0 && d < sq(k.min_sep) && !stayed[j];
      if (b.sure && b.with < 0 && b.nm < 0.5f && speed2(b) < sq(0.3f) && b.looks < k.still_w * a.last && d < nearest) {
        nearest = d;
        who = &b;
      }
    }
    for (Lost &b : this->lost_) {
      // An old loss or a real exit is no reason to count a part of somebody at rest.
      if (settled && (b.left || b.age > k.found_t))
        continue;
      const float d = dist2(a.x, a.y, b.x, b.y);
      // With everybody accounted for, nobody is missing. But who went out may have stopped at the door.
      if (full && b.counted)
        continue;
      if (b.age > 0 && d < nearest && d < sq(b.within)) {
        nearest = d;
        gone = &b;
        who = nullptr;
      }
    }
    if (near || (who && who->rest >= k.settle && !this->beyond_(0)))
      continue;
    if (who == nullptr) {
      const float need = gone != nullptr ? k.still_b : others ? k.still_o : k.still_c;
      if (a.points < need || (a.stir < k.stir && (a.fresh < need || (gone == nullptr && !others))))
        continue;                          // nobody, or something that sways: nobody comes in unseen
      for (Track &b : this->t)             // somebody was hidden, but not where the two met
        who = (gone == nullptr || full) && b.used && b.with >= 0 ? &b : who;
      const int two = who == nullptr && gone == nullptr ? this->spare_(-1, a.x, a.y) : -1;
      if (two >= 0) {
        who = &this->t[two];
      }
    }
    if (who == nullptr) {
      // Beside somebody at rest it may be their legs: that is for seats_() to say. And
      // when everybody who has come in is accounted for, it is a part of somebody.
      if (free < 0 || (others && all_near && gone == nullptr && a.stir < 1) || (part && gone == nullptr))
        continue;
      who = &this->start_(free, a.x, a.y);
      who->sure = true;
      who->hits = 1;
      who->found = gone == nullptr && others;
      who->account = gone != nullptr && !gone->counted ? OUTSIDE : INSIDE;       // is back: one more again
      if (gone != nullptr) {
        for (Track &b : this->t) {         // the track went along with somebody else: the number stays here
          if (&b != who && b.used && b.id == gone->id)
            b.id = who->id;
        }
        who->id = gone->id;
        who->hits = gone->hits;
        gone->age = 0;
      }
    }
    for (int j = 0; j < MAX_PEOPLE; j++) {
      if (stayed[j] && who != &this->t[j] && dist2(a.x, a.y, this->t[j].x, this->t[j].y) < sq(k.min_sep))
        this->t[j].used = false;
    }
    who->with = -1;
    who->seat = false;
    who->x = who->seen_x = a.x;
    who->y = who->seen_y = a.y;
    who->vx = who->vy = who->speed = 0;
    who->looks = a.last;
    who->missed = 0;
    who->quiet = 0;
    memset(who->P, 0, sizeof(who->P));
    who->P[0][0] = who->P[1][1] = 0.05f;
    who->P[2][2] = who->P[3][3] = 0.2f;
    a.points = 0;
  }
}

// Two who keep still side by side may have only one track: it takes the points
// of both. But then there are two places that give points in the same looks,
// again and again, and somebody stirs at both of them between the looks. One
// person who moves over gives points at one place or at the other, and an echo
// hardly ever gives any between the looks.
void Tracker::seats_(int n, bool look) {
  const Numbers &k = this->s.k;
  int hidden = -1, free = -1;
  for (int i = 0; i < MAX_PEOPLE; i++) {
    const Track &a = this->t[i];
    if (!a.used)
      free = i;
    else if (a.with >= 0 && (hidden < 0 || a.seat))
      hidden = i;
  }
  if (hidden != this->second_)             // what the two gave together is of no use once one has gone
    memset(this->seat_, 0, sizeof(this->seat_));
  this->second_ = hidden;
  const bool found = hidden >= 0 && this->t[hidden].seat;      // the two places are known and stay as they are
  const int several = -2;
  auto near = [&](float x, float y) {      // the one track close to a place, or -1, or `several`
    int who = -1;
    for (int i = 0; i < MAX_PEOPLE; i++) {
      const Track &a = this->t[i];
      if (a.used && a.sure && a.with < 0 && dist2(a.x, a.y, x, y) < sq(k.beside_d))
        who = who == -1 ? i : several;
    }
    return who;
  };

  // Each point belongs to the nearest place. In a look, one far from all of them makes a new one.
  const int seats = found ? 2 : SEATS;
  struct Sum {
    float x, y, z;
    int n;
  } sum[SEATS]{};
  for (int i = 0; i < n; i++) {
    const Pt &q = this->q_[i];
    if (!q.ok || !q.in || (look && q.moving) || this->s.noise.beside(this->s.on_map(q.x, q.y), k.noise_d))
      continue;
    // Nearer than 3 m a person's points are stronger, and so are the false ones of a person.
    if (look && q.snr * fminf((sq(q.x) + sq(q.y) + sq(q.z)) / 9, 1) < k.seat_snr)
      continue;
    int to = -1, empty = -1;
    float nearest = sq(k.own_d);
    for (int j = 0; j < seats; j++) {
      const Seat &a = this->seat_[j];
      if (!found && !a.here && !sum[j].n) {
        empty = j;
      } else if (dist2(q.x, q.y, a.x, a.y) < nearest) {
        nearest = dist2(q.x, q.y, a.x, a.y);
        to = j;
      }
    }
    if (to < 0 && look && empty >= 0) {
      to = empty;
      this->seat_[to] = Seat{q.x, q.y, q.z, 0, 0, 0};
    } else if (to < 0 || nearest > sq(k.seat_d)) {
      continue;
    }
    Sum &b = sum[to];
    b.n++;
    b.x += q.x, b.y += q.y, b.z += q.z;
    if (!look && (b.n > 1 || (found && nearest < sq(k.beside_s / 2))))
      this->seat_[to].stir |= 1;
  }
  if (!look)
    return;
  // One heap of points between two places is one person who leans over: it belongs to one of them.
  for (int i = 1; i < seats; i++) {
    for (int j = 0; j < i; j++) {
      const bool more = sum[i].n > sum[j].n;
      Sum &a = sum[more ? i : j], &b = sum[more ? j : i];
      if (b.n > 0 && dist2(a.x / a.n, a.y / a.n, b.x / b.n, b.y / b.n) < sq(k.seat_min / 2)) {
        a.x += b.x, a.y += b.y, a.z += b.z, a.n += b.n;
        b.n = 0;
      }
    }
  }

  auto count = [](unsigned bits) { return __builtin_popcount(bits); };
  for (int i = 0; i < seats; i++) {
    Seat &a = this->seat_[i];
    const Sum &b = sum[i];
    if (b.n > 0) {                         // the mean of all looks
      const float w = 1.0f / (b.n * (1 + count(a.here))), stays = 1 - w * b.n;
      if (!found)
        a.x = stays * a.x + w * b.x, a.y = stays * a.y + w * b.y;
      a.z = stays * a.z + w * b.z;
    }
    a.here = (a.here << 1) | (b.n > 0);
    a.stir <<= 1;
    a.missed = b.n > 0 ? 0 : a.missed + 1;
    // Not seen for a while, or what two tracks give together.
    if (!found && (a.missed >= k.miss || near(a.x, a.y) == several))
      a.here = a.stir = 0;
  }
  for (int i = 1; i < seats && !found; i++) {
    for (int j = 0; j < i; j++) {
      Seat &a = this->seat_[i], &b = this->seat_[j];
      if (a.here && b.here && dist2(a.x, a.y, b.x, b.y) < sq(k.own_d))
        (count(a.here) > count(b.here) ? b : a).here = 0;      // one place, not two
    }
  }

  // It takes less to keep somebody than to find them.
  const float looks = hidden >= 0 ? k.seat_n / 2 : k.seat_n, stirs = hidden >= 0 ? k.seat_stir / 2 : k.seat_stir;
  for (int i = 1; i < seats; i++) {
    for (int j = 0; j < i; j++) {
      const Seat &a = this->seat_[i], &b = this->seat_[j];
      const unsigned both = a.here & b.here;
      if (!(both & 1) || count(both) < looks || count(a.stir) < stirs || count(b.stir) < stirs || fabsf(a.z - b.z) > k.seat_z)
        continue;
      const float x = (a.x + b.x) / 2, y = (a.y + b.y) / 2, d = dist2(a.x, a.y, b.x, b.y);
      const float across2 = sq(a.x * b.y - b.x * a.y) / (sq(x) + sq(y));       // side by side, seen from the radar
      if (!found && (sum[i].n < 2 || sum[j].n < 2 || d < sq(k.seat_min) || d > sq(k.beside_d) || across2 < sq(k.seat_side)))
        continue;
      const int one = near(x, y);          // the track they share, which must be at rest
      if (one < 0 || (hidden >= 0 && this->t[hidden].with != one))
        continue;
      const Track &c = this->t[one];
      if (c.nm >= 0.5f || speed2(c) > sq(0.3f) || dist2(c.x, c.y, x, y) > sq(k.still_d))
        continue;
      if (hidden >= 0) {
        this->t[hidden].quiet = 0;         // still there
      } else if (free >= 0 && (this->crowd_ < 0 || !this->beyond_(1))) {      // otherwise it is one who lies down
        Track &who = this->start_(free, x, y);
        who.sure = who.seat = true;
        who.hits = 1;
        who.account = INSIDE;
        who.with = one;
        this->two_(one, free) = uint8_t(ceilf(k.two));
        const Seat left = a, right = b;
        memset(this->seat_, 0, sizeof(this->seat_));
        this->seat_[0] = left;
        this->seat_[1] = right;
        this->second_ = free;
      }
      return;
    }
  }
}

// Two tracks are two people once both have been heard at the same moment in
// different places. Until then they may be one person with two tracks.
void Tracker::pairs_() {
  const Numbers &q = this->s.k;
  for (int k = 1; k < MAX_PEOPLE; k++) {
    for (int j = 0; j < k; j++) {
      Track &a = this->t[k], &b = this->t[j];
      if (!a.used || !b.used || a.with >= 0 || b.with >= 0)
        continue;
      const float d = dist2(a, b), dv = dist2(a.vx, a.vy, b.vx, b.vy);
      uint8_t &two = this->two_(k, j), &one = this->one_(k, j);
      const bool left = a.own >= q.two_o, right = b.own >= q.two_o;
      two += two < 250 && d > sq(q.two_c) && this->in(a) && this->in(b) &&
             ((left && right) || (left && b.sure && b.looks >= q.two_look && b.quiet < q.two_quiet) ||
              (right && a.sure && a.looks >= q.two_look && a.quiet < q.two_quiet));
      if (!a.sure || !b.sure) {
        Track &young = a.sure ? b : b.sure ? a : a.evidence < b.evidence ? a : b;
        if (d < sq(0.45f) && (a.sure == b.sure || dv < sq(0.55f) || young.age < 8)) {
          const Track &old = &young == &a ? b : a;
          if (old.sure && young.evidence >= q.confirm && young.moved >= q.moved && young.real >= q.real &&
              dist2(young.born_x, young.born_y, old.x, old.y) > 1) {
            this->remember_(old, q.still_d);
          }
          young.used = false;
        }
        continue;
      }
      Track &old = a.hits > b.hits ? a : b, &young = &old == &a ? b : a;
      if (two < q.two) {
        one = d < sq(q.near_d) ? one + 1 : one - (one > 0);
        if (one > q.one) {
          Track &keep = a.quiet > b.quiet ? b : a.quiet < b.quiet ? a : old, &drop = &keep == &a ? b : a;
          for (int i = 0; i < MAX_PEOPLE && &keep != &old; i++) {
            const int from = &old - this->t, to = &keep - this->t;
            if (i != from && i != to && this->two_(from, i) > this->two_(to, i))
              this->two_(to, i) = this->two_(from, i);
          }
          keep.id = old.id;
          keep.hits = old.hits;
          if (drop.raised && keep.raised)
            this->one_less_();
          if (drop.account == INSIDE)
            keep.account = INSIDE;
          drop.used = false;
          this->hide_(&drop - this->t, &keep - this->t);
        }
        continue;
      }
      one = d < sq(q.merged) && dv < sq(0.35f) && a.quiet == 0 && b.quiet == 0 ? one + 1 : 0;
      if (one > q.merge_t) {
        young.with = int8_t(&old - this->t);
        this->hide_(&young - this->t, young.with);
        young.again = 0;
        young.seen_x = young.x, young.seen_y = young.y;
        one = 0;
      }
    }
  }
}

// Still points from places where nobody is: furniture, walls. They fade in about a minute.
void Tracker::learn_ground_(int n) {
  if (this->frame % 8 == 0) {
    for (uint16_t &g : this->ground_)
      g -= g >= 64 ? g / 64 : g > 0 && this->frame % 64 == 0;
  }
  for (int i = 0; i < n; i++) {
    const Pt &q = this->q_[i];
    if (q.moving || !q.ok || q.free < 0.5f)
      continue;
    bool near = false;
    for (const Track &a : this->t)
      near |= a.used && a.sure && (dist2(a.x, a.y, q.x, q.y) < sq(0.8f) || (a.with >= 0 && dist2(a.seen_x, a.seen_y, q.x, q.y) < sq(0.8f)));
    for (const Lost &b : this->lost_)
      near |= b.age > 0 && dist2(b.x, b.y, q.x, q.y) < sq(0.8f);      // they may still be there
    uint16_t &g = this->ground_[ground_cell_(this->s.on_map(q.x, q.y))];
    if (!near && g < 65000 - 128)
      g += 128;
  }
}

// The number comes round again after 255.
bool Tracker::taken_(const Track &a) const {
  for (const Track &b : this->t) {
    if (&b != &a && b.used && b.id == a.id)
      return true;
  }
  return false;
}

Track &Tracker::start_(int k, float x, float y) {
  Track &a = this->t[k];
  memset(&a, 0, sizeof(a));
  a.x = a.born_x = a.seen_x = x;
  a.y = a.born_y = a.seen_y = y;
  a.P[0][0] = a.P[1][1] = 0.05f;
  a.P[2][2] = a.P[3][3] = 0.8f;
  a.with = a.beside = -1;
  a.used = true;
  do {
    a.id = this->next_++;
  } while (a.id == 0 || this->taken_(a));
  for (int j = 0; j < MAX_PEOPLE; j++) {
    this->pair_[k][j] = this->pair_[j][k] = 0;
    const Track &b = this->t[j];
    if (j != k && b.used) {
      a.then[j][0] = b.x, a.then[j][1] = b.y;
      a.others |= 1 << j;
    }
  }
  return a;
}

void Tracker::births_(int n) {
  const float r2 = sq(this->s.k.birth_d);
  for (int tries = 0; tries < 2; tries++) {
    // The point with the most others around it, among those that belong to nobody.
    int best = -1;
    float most = 2.2f;
    for (int i = 0; i < n; i++) {
      const Pt &q = this->q_[i];
      if (!q.ok || !q.moving || q.free <= 0.45f)
        continue;
      bool near = false;
      for (const Track &a : this->t)
        near |= a.used && !a.sure && dist2(q.x, q.y, a.x, a.y) < sq(0.5f);
      if (near)
        continue;
      float w = 0;
      for (int j = 0; j < n; j++) {
        const Pt &p = this->q_[j];
        if (p.ok && p.free > 0.45f && dist2(q.x, q.y, p.x, p.y) < r2)
          w += p.moving ? 1.5f : 0.8f;
      }
      if (w > most) {
        most = w;
        best = i;
      }
    }
    int k = 0;
    while (k < MAX_PEOPLE && this->t[k].used)
      k++;
    if (best < 0 || k == MAX_PEOPLE)
      return;

    const Pt c = this->q_[best];
    float w = 0, x = 0, y = 0, v = 0, strength = 0, moving = 0;
    for (int j = 0; j < n; j++) {
      Pt &p = this->q_[j];
      if (!p.ok || p.free <= 0.45f || dist2(c.x, c.y, p.x, p.y) >= r2)
        continue;
      const float m = p.moving ? 1.5f : 0.7f;
      w += m;
      x += m * p.x;
      y += m * p.y;
      if (p.moving) {
        moving++;
        v += p.v;
        strength += p.snr;
      }
      p.free = 0;
    }
    v = fminf(fmaxf(v / moving, -1.5f), 1.5f);

    Track &a = this->start_(k, x / w, y / w);
    a.vx = v * c.ux;
    a.vy = v * c.uy;
    a.n = w;
    a.nm = moving;
    a.strength = strength / moving;
    a.evidence = a.moved = a.hits = 1;
  }
}

}  // namespace aqara_fp2_people_tracker
}  // namespace esphome
