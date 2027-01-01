#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>

namespace esphome {
namespace aqara_fp2_room_occupancy {

// Is somebody in the room, and are they staying?
//
// The radar answers another question: does it see somebody at this moment. It
// drops the track of a person who sits still, and that of a person who has
// walked out. Here both are remembered: the first for the hold time of the
// place where they were last seen, the second for a minute only. Which of the
// two it was is read from how they moved before they were last seen.
// Every memory has a time limit, so a wrong "occupied" ends by itself.
//
// What users see is in docs/room-occupancy.md. The tests, a simulator and a
// replay for recordings are in tests/room_occupancy/. They run this file on a
// PC, so it has no ESPHome includes.
//
// Times are millis() and may wrap round. Places are centimetres as in 0x0117.
// Nothing is allocated.

struct RoomOccupancyTuning {
  // Walking or not
  int16_t stop_cm{70};           // somebody has stopped once they keep within this distance of one place
  uint32_t walking_ms{1600};     // last seen this soon after reaching a new place: they were walking
  uint32_t stay_ms{4000};        // stopped for this long: they stay
  // Leaving
  uint32_t leave_ms{60000};      // after walking out they count for this much longer
  uint32_t door_pause_ms{5000};  // stopping for this long at a way out is still leaving: doors need opening
  int16_t step_cm{30};           // a step this long says which way they go; one back by stop_cm is doubted
  int16_t entrance_cm{25};       // reach of a drawn entrance cell
  uint32_t doorway_ms{120000};   // stopped for longer than that in the entrance: the longest hold there
  // Coming back into view
  int16_t still_cm{70};          // a track that starts this near somebody who was still is that person
  int16_t walking_cm{150};       // ... who was walking, or whom a restart has lost
  // Ways out nobody has drawn
  int16_t way_out_cm{60};        // reach of a learned way out
  int16_t way_same_cm{60};       // two walkers lost this near each other took the same way
  int16_t way_walk_cm{100};      // whoever has not come this far has only just come in, or sits next to it
  uint8_t way_needs{2};          // so many walkers have to vanish there first; one who stays there undoes as many
  uint8_t way_most{4};           // more than that are not counted
  uint32_t seat_ms{120000};      // somebody is found there and does not move on for this long: they stay
  // Fans, curtains, pets
  uint32_t quiet_ms{900000};     // nobody for this long: from now on a target has to be plausible
  int16_t ghost_entrance_cm{200};  // plausible: it starts this near the entrance ...
  int16_t ghost_move_cm{100};    // ... or it has moved this far
  uint32_t endless_ms{43200000};  // nobody stays on one spot for longer than this (12 h)
  // The machinery
  uint8_t restart_factor{3};     // a restarted radar finds still people late, so they are held this much longer
  uint32_t restart_ms{10000};    // ... and those who walk at once: a track this soon is one of them, wherever it is
  uint32_t deleting_ms{60000};   // tracks that were to be deleted are gone by then (the radar can hang over it)
  uint32_t silence_ms{2500};     // no target frame for this long: nobody is tracked (one comes every 0.75 s)
  uint32_t no_targets_ms{5000};  // presence without any target for this long: this mode sends none
  uint32_t deaf_ms{30000};       // nothing at all from the radar for this long: it is not only a lost frame
  // For the simulator, which shows what each rule is worth
  bool leaving{true}, finding_again{true}, restarting{true}, learning{true}, ghosts{true}, doubting{true};
};

class RoomOccupancy {
 public:
  struct Target {
    uint8_t slot;
    int16_t x, y;
    int16_t speed;     // 0 in a frame without points
    uint32_t hold_ms;  // hold time of the place it is in
    uint8_t status{PERSON};  // the pet filter's class: PERSON, UNDECIDED or 1, an animal. Without the filter PERSON
  };
  static constexpr uint8_t PERSON = 0, UNDECIDED = 0xFF;

  // What happened, for the log and the replay.
  enum class Event : uint8_t {
    ARRIVED, FOUND_AGAIN, IMPLAUSIBLE, PLAUSIBLE, STAYS,  // while they are seen
    LEFT, DOORWAY, VANISHED, FADED,                       // the radar has dropped them
    ENDLESS, TIME_UP, DELETED, WAY_LEARNED, WAY_FORGOTTEN,
  };
  // `ms`: for how much longer they count, when they have just been dropped.
  using Listener = void (*)(void *context, Event event, int16_t x, int16_t y, uint32_t ms);

  static constexpr size_t MAX_PEOPLE = 20;  // the radar tracks 10; the rest is memory
  static constexpr size_t MAX_WAYS = 8;
  static constexpr size_t MAX_SLOTS = 10;   // its slots: 0 to 9

  explicit RoomOccupancy(const RoomOccupancyTuning &tuning = RoomOccupancyTuning()) : t_(tuning) {}

  void set_leave_ms(uint32_t ms) { this->t_.leave_ms = ms; }
  void set_listener(Listener listener, void *context) {
    this->listener_ = listener;
    this->context_ = context;
  }

  // Start with an unknown room. It is known once somebody is seen, or once
  // nobody has been for as long as a still person may take to be found.
  void begin(uint32_t now, uint32_t hold_ms) {
    for (auto &p : this->people_)
      p = Person{};
    this->forget_old_records_();
    this->began_ = this->last_frame_ = this->heard_at_ = this->heard_since_ = now;
    this->first_hold_ms_ = hold_ms * this->t_.restart_factor;
    this->known_ = this->occupied_ = this->staying_ = this->quiet_ = this->presence_ = this->no_targets_ = false;
    this->persons_ = 0;
  }

  // The drawn entrance, 40 bytes as in 0x0109, or nullptr. Not copied: it may change at any time.
  void set_entrance(const uint8_t *grid) { this->entrance_ = grid; }

  // A 0x0117 frame.
  void frame(const Target *all, size_t count, uint32_t now) {
    this->last_frame_ = now;
    if (count > 0)
      this->no_targets_ = false;
    Target targets[MAX_SLOTS];
    count = this->persons_of_(all, count, targets);
    for (size_t slot = 0; slot < MAX_SLOTS; slot++) {
      if (find_(targets, count, slot) == nullptr)
        this->old_records_[slot].used = false;
    }
    for (auto &p : this->people_) {
      if (p.state != SEEN || p.nowhere)
        continue;
      const Target *mine = find_(targets, count, p.slot);
      if (mine != nullptr) {
        // Slots are used again. Nobody covers more than 3 m in a second.
        const int32_t reach = 100 + static_cast<int32_t>(std::min<uint32_t>(now - p.seen_at, 10000)) * 3 / 10;
        const bool same = within(mine->x, mine->y, p.x, p.y, reach);
        if (same && (p.believed() || shows_life(*mine, p.x, p.y, p.speed)))
          continue;
        // They have been put back: shown there twice in a row without a sign of
        // them, or too far away, and without the points a new track has.
        if (p.slot < MAX_SLOTS && (same || mine->speed == 0))
          this->old_records_[p.slot] = {true, mine->x, mine->y, mine->speed};
      }
      this->dropped_(p, now);
    }
    bool anybody = false;
    for (size_t i = 0; i < count; i++) {
      const Target &t = targets[i];
      if (t.slot < MAX_SLOTS && this->old_records_[t.slot].used) {
        OldRecord &old = this->old_records_[t.slot];
        if (!shows_life(t, old.x, old.y, old.speed))
          continue;
        old.used = false;
      }
      anybody = true;
      Person *who = nullptr;
      for (auto &p : this->people_) {
        if (p.state == SEEN && !p.nowhere && p.slot == t.slot)
          who = &p;
      }
      if (who == nullptr)
        who = this->appears_(t, now);
      if (who != nullptr)
        this->follow_(*who, t, now);
    }
    // Somebody is still here, so whoever vanished may just have changed their slot.
    if (anybody) {
      for (auto &p : this->people_)
        p.vanished = false;
    }
    this->update_(now);
  }

  // Several times a second. `heard_at`: when the radar last sent anything.
  // `presence`: its Global Presence, with the hold time to use where the radar
  // sends no targets. `targets`: false in a mode that sends none (Fall
  // Detection, Sleep Monitoring).
  void tick(uint32_t now, uint32_t heard_at, bool presence, uint32_t hold_ms, bool targets = true) {
    if (heard_at - this->heard_at_ >= this->t_.silence_ms)
      this->heard_since_ = heard_at;
    this->heard_at_ = heard_at;
    const uint32_t deaf = now - heard_at;
    if (deaf >= this->t_.deaf_ms) {
      this->tracks_lost(now);
    } else if (deaf < this->t_.silence_ms && now - this->heard_since_ >= this->t_.silence_ms &&
               now - this->last_frame_ >= this->t_.silence_ms) {
      // The radar talks, but not about targets: the last, empty frame was lost.
      for (auto &p : this->people_) {
        if (p.state == SEEN && !p.nowhere)
          this->dropped_(p, now);
      }
      this->forget_old_records_();
      // Or the mode has changed. FW2 does not restart between its two Fall
      // modes, so presence can have been on since before the targets ended.
      if (!targets)
        this->no_targets_ = presence;
    }
    this->presence_only_(now, presence, hold_ms);
    this->update_(now);
  }

  // The radar has restarted: it has lost everybody, wherever they are. It finds
  // still people late. Whoever was walking is found at once, or has left.
  void tracks_lost(uint32_t now) {
    this->forget_old_records_();
    this->restarted_at_ = now;
    for (auto &p : this->people_) {
      if (p.state == SEEN && (!p.counted || p.deleted))
        this->forget_(p);
      if (p.state == FREE || p.left)
        continue;
      if (p.state == SEEN && !p.nowhere) {
        const Event how = this->judge_(p);
        p.walking = how == Event::VANISHED || how == Event::LEFT;
      }
      const uint32_t until = p.seen_at + p.hold_ms * (p.walking && this->t_.restarting ? 1 : this->t_.restart_factor);
      if (p.state == SEEN || before(p.until, until))
        p.until = until;
      p.state = REMEMBERED;
      p.vanished = false;
      p.restarted = this->t_.restarting;
    }
    this->update_(now);
  }

  // Somebody wants the tracks gone, and the radar is about to delete them. So
  // nobody is remembered any longer, and those it still shows will not be.
  void tracks_deleted(uint32_t now) {
    this->deleted_at_ = now;
    for (auto &p : this->people_) {
      p.deleted = p.state != FREE;
      if (p.state == REMEMBERED)
        this->forget_(p);
    }
    this->update_(now);
  }

  // The sensor hangs differently now, so learned places are somewhere else.
  void forget_ways() {
    for (auto &w : this->ways_)
      w = Way{};
  }

  bool known() const { return this->known_; }
  bool occupied() const { return this->occupied_; }
  bool staying() const { return this->staying_; }
  // How many people it counts, seen and remembered.
  size_t people() const {
    size_t n = 0;
    for (const auto &p : this->people_)
      n += p.state != FREE && p.counted;
    return n;
  }

  static const char *text(Event event) {
    switch (event) {
      case Event::ARRIVED: return "somebody has come in";
      case Event::FOUND_AGAIN: return "found again";
      case Event::IMPLAUSIBLE: return "a target far from the entrance in an empty room: not counted until it moves on";
      case Event::PLAUSIBLE: return "that target moves about: counted";
      case Event::STAYS: return "somebody has stopped and stays";
      case Event::LEFT: return "walked out";
      case Event::DOORWAY: return "lost standing in the entrance";
      case Event::VANISHED: return "lost while walking";
      case Event::FADED: return "faded while still";
      case Event::ENDLESS: return "on one spot for too long: not counted until it moves on";
      case Event::TIME_UP: return "not seen again: no longer counted";
      case Event::DELETED: return "deleted: no longer counted";
      case Event::WAY_LEARNED: return "this seems to be a way out";
      case Event::WAY_FORGOTTEN: return "people stay here: no way out";
    }
    return "";
  }

 protected:
  enum State : uint8_t { FREE, SEEN, REMEMBERED };

  struct Place {
    int16_t x{0}, y{0};
    uint32_t at{0};  // when
  };

  struct Person {
    State state{FREE};
    uint8_t slot{0};
    bool nowhere{false};   // known only from Global Presence
    bool counted{true};    // false: probably not a person
    bool moved{false};     // has gone from where they were first seen
    bool roamed{false};    // ... and far enough to take a learned way out
    bool sits{false};      // has not moved since, for seat_ms
    bool stays{false};
    bool left{false};      // remembered, but they walked out
    bool walking{false};   // ... were walking when they were lost
    bool vanished{false};  // ... and nobody has been seen since
    bool restarted{false};  // ... lost by a restart of the radar
    bool deleted{false};   // the radar was told to delete them
    int16_t x{0}, y{0}, speed{0};  // in the last frame
    uint32_t seen_at{0};
    Place last;            // the last sign of them, not only an old record repeated
    Place stop;            // this track has kept within stop_cm of this since then
    Place from;            // where they were before their last long step, and when that was
    uint32_t spot_since{0};  // the same, but it goes on when they are found again
    int16_t start_x{0}, start_y{0};
    uint32_t hold_ms{0};
    uint32_t until{0};     // remembered until
    // Is the last record about where they are?
    bool believed() const { return this->x == this->last.x && this->y == this->last.y; }
  };

  // The radar sometimes puts somebody whom it loses back to where they last
  // stood, up to 1.5 m away, and keeps them there for as long as it
  // keeps anybody: with a drawn entrance for up to 5 minutes. It does so when a
  // second track, reported or not, was on their way: a person, a door that
  // opens (FW1: "Recover Old Position"). Such a record is about nobody until
  // there is a sign of somebody at that place.
  struct OldRecord {
    bool used{false};
    int16_t x{0}, y{0}, speed{0};
  };

  struct Way {
    int16_t x{0}, y{0};
    uint8_t seen{0};  // walkers who went out of sight here, less twice those who stayed; 0: none
  };

  static bool before(uint32_t a, uint32_t b) { return static_cast<int32_t>(a - b) < 0; }

  static int64_t distance2(int32_t ax, int32_t ay, int32_t bx, int32_t by) {
    const int64_t dx = ax - bx, dy = ay - by;
    return dx * dx + dy * dy;
  }
  static bool within(int32_t ax, int32_t ay, int32_t bx, int32_t by, int32_t cm) {
    return distance2(ax, ay, bx, by) <= static_cast<int64_t>(cm) * cm;
  }

  static const Target *find_(const Target *targets, size_t count, size_t slot) {
    for (size_t i = 0; i < count; i++) {
      if (targets[i].slot == slot)
        return &targets[i];
    }
    return nullptr;
  }
  // In a frame without points the speed is 0.
  static bool shows_life(const Target &t, int16_t x, int16_t y, int16_t speed) {
    return t.speed != 0 && (t.speed != speed || t.x != x || t.y != y);
  }
  void forget_old_records_() {
    for (auto &r : this->old_records_)
      r.used = false;
  }

  // The targets that are people. Until the pet filter has decided about one, it
  // is what it was before, as for the radar itself; a new one is nobody yet.
  size_t persons_of_(const Target *all, size_t count, Target *persons) {
    uint32_t slots = 0;
    size_t n = 0;
    for (size_t i = 0; i < count && n < MAX_SLOTS; i++) {
      const uint32_t slot = all[i].slot < MAX_SLOTS ? 1u << all[i].slot : 0;
      if (all[i].status != PERSON && (all[i].status != UNDECIDED || (this->persons_ & slot) == 0))
        continue;
      slots |= slot;
      persons[n++] = all[i];
    }
    this->persons_ = slots;
    return n;
  }

  void tell_(Event event, int16_t x, int16_t y, uint32_t ms = 0) const {
    if (this->listener_ != nullptr)
      this->listener_(this->context_, event, x, y, ms);
  }

  // Squared distance to the nearest entrance cell, or -1 if none is drawn.
  int64_t entrance_distance2_(int32_t x, int32_t y) const {
    int64_t nearest = -1;
    if (this->entrance_ == nullptr)
      return nearest;
    for (int row = 0; row < 20; row++) {
      uint32_t cells = (this->entrance_[2 * row] << 8) | this->entrance_[2 * row + 1];
      for (int32_t right = 400; cells != 0; cells = (cells << 1) & 0xFFFF, right -= 50) {
        if ((cells & 0x8000) == 0)
          continue;
        const int32_t dx = std::max({x - right, right - 50 - x, int32_t{0}});
        const int32_t dy = std::max({50 * row - y, y - 50 * row - 50, int32_t{0}});
        const int64_t d = distance2(dx, dy, 0, 0);
        if (nearest < 0 || d < nearest)
          nearest = d;
      }
    }
    return nearest;
  }
  bool at_entrance_(int32_t x, int32_t y, int32_t cm) const {
    const int64_t d = this->entrance_distance2_(x, y);
    return d >= 0 && d <= static_cast<int64_t>(cm) * cm;
  }
  bool at_learned_way_(int32_t x, int32_t y) const {
    for (const auto &w : this->ways_) {
      if (w.seen >= this->t_.way_needs && within(w.x, w.y, x, y, this->t_.way_out_cm))
        return true;
    }
    return false;
  }

  // What has become of somebody the radar no longer has points for?
  Event judge_(const Person &p) const {
    // For how long had they been where they were last seen? Displacement, not
    // the reported speed, which jumps when somebody shifts on a chair.
    const uint32_t here = p.last.at - p.stop.at;
    const bool passing = p.moved && here <= this->t_.door_pause_ms;
    if (this->t_.leaving && this->at_entrance_(p.last.x, p.last.y, this->t_.entrance_cm))
      return passing ? Event::LEFT : Event::DOORWAY;
    if (this->t_.leaving && passing && p.roamed && this->at_learned_way_(p.last.x, p.last.y))
      return Event::LEFT;
    return p.moved && here <= this->t_.walking_ms ? Event::VANISHED : Event::FADED;
  }

  void forget_(Person &p) {
    if (p.deleted && p.counted)
      this->tell_(Event::DELETED, p.last.x, p.last.y);
    p = Person{};
  }

  void dropped_(Person &p, uint32_t now) {
    if (!p.counted || p.deleted) {
      this->forget_(p);
      return;
    }
    const Event how = p.nowhere ? Event::FADED : this->judge_(p);
    p.state = REMEMBERED;
    p.left = how == Event::LEFT;
    p.vanished = how == Event::VANISHED;
    p.walking = p.left || p.vanished;
    if (how == Event::LEFT) {
      p.until = p.last.at + std::min(p.hold_ms, this->t_.leave_ms);
    } else {
      p.until = now + (how == Event::DOORWAY ? std::min(p.hold_ms, this->t_.doorway_ms) : p.hold_ms);
    }
    this->tell_(how, p.last.x, p.last.y, before(now, p.until) ? p.until - now : 0);
  }

  // A new track: somebody who has come in, or a remembered person found again.
  Person *appears_(const Target &t, uint32_t now) {
    Person *place = nullptr;  // a free one, else that of whoever would be forgotten next
    Person *same = nullptr, *lost = nullptr;
    int64_t same_d = 0, lost_d = 0;
    const int64_t entrance = this->entrance_distance2_(t.x, t.y);
    for (auto &p : this->people_) {
      if (p.state == SEEN)
        continue;
      if (place == nullptr || (place->state != FREE && (p.state == FREE || before(p.until, place->until))))
        place = &p;
      if (p.state == FREE || p.nowhere)
        continue;
      const int64_t d = distance2(p.last.x, p.last.y, t.x, t.y);
      // Most likely one who was walking, else the nearest.
      if (p.restarted && (lost == nullptr || (p.walking == lost->walking ? d <= lost_d : p.walking))) {
        lost = &p;
        lost_d = d;
      }
      // Nearer to the entrance than to them: somebody else has come in. Taking
      // their place would let the room go empty over them later. A restarted
      // radar finds people anywhere, so there it says nothing.
      if (!p.left && !p.restarted && entrance >= 0 && entrance <= d)
        continue;
      const int64_t reach = p.walking || p.restarted ? this->t_.walking_cm : this->t_.still_cm;
      if (d <= reach * reach && (same == nullptr || d <= same_d)) {
        same = &p;
        same_d = d;
      }
    }
    if (same == nullptr && now - this->restarted_at_ < this->t_.restart_ms)
      same = lost;
    if (!this->t_.finding_again)
      same = nullptr;
    if (same == nullptr && place == nullptr)
      return nullptr;

    Person p;
    p.state = SEEN;
    p.slot = t.slot;
    p.x = p.start_x = t.x;
    p.y = p.start_y = t.y;
    p.speed = t.speed;
    p.seen_at = now;
    p.last = p.stop = {t.x, t.y, now};
    p.spot_since = now;
    p.hold_ms = t.hold_ms;
    if (same != nullptr) {
      p.stays = same->stays;
      if (within(same->stop.x, same->stop.y, t.x, t.y, this->t_.stop_cm))
        p.spot_since = same->spot_since;  // a fan that comes and goes is still the same fan
    } else if (this->t_.ghosts && this->quiet_ && entrance > static_cast<int64_t>(this->t_.ghost_entrance_cm) * this->t_.ghost_entrance_cm) {
      p.counted = false;
    }
    this->tell_(same != nullptr ? Event::FOUND_AGAIN : p.counted ? Event::ARRIVED : Event::IMPLAUSIBLE, t.x, t.y);
    if (same == nullptr)
      same = place;
    *same = p;
    return same;
  }

  // They were walking, and now they are far back towards where they came from:
  // see OldRecord. Few people turn round that fast.
  bool steps_back_(const Person &p, const Target &t, uint32_t now) const {
    return this->t_.doubting && p.moved && now - p.from.at <= this->t_.walking_ms && !within(t.x, t.y, p.x, p.y, this->t_.stop_cm) &&
           (t.x - p.x) * (p.x - p.from.x) + (t.y - p.y) * (p.y - p.from.y) < 0;
  }

  void follow_(Person &p, const Target &t, uint32_t now) {
    // In a frame without points the radar repeats the place, with speed 0. Of
    // somebody in an excluded cell (edge_grid) it repeats the last record from
    // outside, speed included, for as long as it keeps them.
    const bool moved = t.x != p.x || t.y != p.y;
    if (!p.believed() || (moved ? !this->steps_back_(p, t, now) : shows_life(t, p.x, p.y, p.speed))) {
      if (!within(t.x, t.y, p.last.x, p.last.y, this->t_.step_cm))
        p.from = {p.last.x, p.last.y, now};
      p.last = {t.x, t.y, now};
      if (!within(t.x, t.y, p.stop.x, p.stop.y, this->t_.stop_cm)) {
        p.stop = p.last;
        p.spot_since = now;
        p.moved = true;
      }
      if (!within(t.x, t.y, p.start_x, p.start_y, this->t_.way_walk_cm))
        p.roamed = true;
    }
    p.x = t.x;
    p.y = t.y;
    p.speed = t.speed;
    p.seen_at = now;
    if (p.believed())
      p.hold_ms = t.hold_ms;
    if (!p.counted) {
      if (within(p.last.x, p.last.y, p.start_x, p.start_y, this->t_.ghost_move_cm))
        return;
      p.counted = true;
      p.spot_since = now;
      this->tell_(Event::PLAUSIBLE, t.x, t.y);
    }
    if (!p.stays && (p.last.at - p.stop.at >= this->t_.stay_ms ||
                     (now - p.last.at >= this->t_.stay_ms && this->judge_(p) == Event::FADED))) {
      p.stays = true;
      this->tell_(Event::STAYS, t.x, t.y);
    }
    // Whoever comes in through a door walks on. Somebody who is found here and stays sits here.
    if (!p.moved && !p.sits && now - p.stop.at >= this->t_.seat_ms) {
      p.sits = true;
      this->doubt_way_(p.last.x, p.last.y);
    }
    if (now - p.spot_since >= this->t_.endless_ms) {
      p.counted = false;
      p.start_x = t.x;
      p.start_y = t.y;
      this->tell_(Event::ENDLESS, t.x, t.y);
    }
  }

  // Presence without targets: a person, but nobody knows where.
  void presence_only_(uint32_t now, bool presence, uint32_t hold_ms) {
    if (presence && !this->presence_) {
      this->no_targets_ = true;  // until a frame() has some
      this->presence_since_ = now;
    }
    this->presence_ = presence;
    if (!presence)
      this->no_targets_ = false;
    const bool wanted = this->no_targets_ && now - this->presence_since_ >= this->t_.no_targets_ms;
    Person *who = nullptr, *place = nullptr;
    for (auto &p : this->people_) {
      if (p.state != FREE && p.nowhere)
        who = &p;
      if (p.state == FREE)
        place = &p;
    }
    if (wanted) {
      if (who == nullptr)
        who = place;
      if (who == nullptr)
        return;
      if (who->state != SEEN) {
        *who = Person{};
        who->state = SEEN;
        who->nowhere = who->stays = true;
        who->spot_since = now;
        this->tell_(Event::ARRIVED, 0, 0);
      }
      who->seen_at = now;
      who->hold_ms = hold_ms;
      if (who->counted && now - who->spot_since >= this->t_.endless_ms) {
        who->counted = false;
        this->tell_(Event::ENDLESS, 0, 0);
      }
    } else if (who != nullptr && who->state == SEEN) {
      if (presence) {
        *who = Person{};  // the targets have come, and they are the same people
      } else {
        this->dropped_(*who, now);
      }
    }
  }

  void update_(uint32_t now) {
    bool anybody = false, staying = false;
    for (auto &p : this->people_) {
      if (p.state == REMEMBERED && !before(now, p.until)) {
        this->tell_(Event::TIME_UP, p.last.x, p.last.y);
        if (p.vanished || (p.left && this->at_learned_way_(p.last.x, p.last.y)))
          this->learn_way_(p.last.x, p.last.y);
        p = Person{};
      }
      // Still there, so the radar has not deleted them.
      p.deleted = p.deleted && now - this->deleted_at_ < this->t_.deleting_ms;
      if (p.state == FREE || !p.counted)
        continue;
      anybody = true;
      staying = staying || p.stays;
    }
    if (anybody) {
      this->known_ = true;
      this->quiet_ = false;
    } else if (!this->known_) {
      this->known_ = now - this->began_ >= this->first_hold_ms_;
      this->empty_since_ = now;
    } else if (this->occupied_) {
      this->empty_since_ = now;
    } else if (now - this->empty_since_ >= this->t_.quiet_ms) {
      this->quiet_ = true;  // kept, so that millis() may wrap round in an empty house
    }
    this->occupied_ = anybody;
    this->staying_ = staying;
  }

  // Somebody walked out of sight here, and nobody at all was seen for a whole
  // hold time; or they left by a way out that is known. The most recent one
  // comes first, and the one unused for longest makes room for a new one.
  void learn_way_(int16_t x, int16_t y) {
    if (!this->t_.learning)
      return;
    Way way{x, y, 0};
    size_t i = 0;
    while (i < MAX_WAYS && (this->ways_[i].seen == 0 || !within(this->ways_[i].x, this->ways_[i].y, x, y, this->t_.way_same_cm)))
      i++;
    if (i < MAX_WAYS) {
      way = this->ways_[i];
    } else {
      i = MAX_WAYS - 1;
    }
    for (; i > 0; i--)
      this->ways_[i] = this->ways_[i - 1];
    if (way.seen < this->t_.way_most && ++way.seen == this->t_.way_needs)
      this->tell_(Event::WAY_LEARNED, way.x, way.y);
    this->ways_[0] = way;
  }
  // Somebody stays here. That can be a seat beside a door, so a way that is
  // often used survives it once. Twice in a row is no way out.
  void doubt_way_(int16_t x, int16_t y) {
    for (auto &w : this->ways_) {
      if (w.seen == 0 || !within(w.x, w.y, x, y, this->t_.way_out_cm))
        continue;
      const bool known = w.seen >= this->t_.way_needs;
      w.seen -= std::min(w.seen, this->t_.way_needs);
      if (known && w.seen < this->t_.way_needs)
        this->tell_(Event::WAY_FORGOTTEN, w.x, w.y);
    }
  }

  RoomOccupancyTuning t_;
  Person people_[MAX_PEOPLE];
  OldRecord old_records_[MAX_SLOTS];  // by slot
  Way ways_[MAX_WAYS];
  const uint8_t *entrance_{nullptr};
  Listener listener_{nullptr};
  void *context_{nullptr};
  uint32_t began_{0}, first_hold_ms_{0};
  uint32_t last_frame_{0};
  uint32_t heard_at_{0}, heard_since_{0};  // since: without a gap
  uint32_t presence_since_{0};
  uint32_t empty_since_{0};
  uint32_t restarted_at_{0}, deleted_at_{0};
  uint32_t persons_{0};     // bits: the slots that were people in the last frame
  bool known_{false}, occupied_{false}, staying_{false};
  bool quiet_{false};       // has been empty for quiet_ms
  bool presence_{false};    // Global Presence at the last tick
  bool no_targets_{false};  // it came on, and no target has come since
};

// The hold time for a zone without one of its own, from the zone's type
// (0x0152): long where people sit or lie, short where they only walk.
inline uint32_t zone_type_hold_ms(uint8_t type, uint32_t default_ms) {
  switch (type) {
    case 39:  // bed
      return std::max<uint32_t>(default_ms, 60 * 60000);
    case 2:   // television_area
    case 3:   // sofa_area
    case 5:   // entertainment_area
    case 6:   // reading_area
    case 13:  // dressing_table
    case 15:  // desk
    case 16:  // deck_chair
    case 19:  // dining_table
    case 23:  // shower_area
    case 24:  // bathtub_area
    case 25:  // toilet_area
    case 30:  // conference_table
    case 31:  // negotiation_area
    case 33:  // office_cubicle
    case 34:  // rest_area
      return std::max<uint32_t>(default_ms, 20 * 60000);
    case 36:  // stairs
    case 37:  // corridor
    case 38:  // intersection
      return std::min<uint32_t>(default_ms, 2 * 60000);
    default:
      return default_ms;
  }
}

}  // namespace aqara_fp2_room_occupancy
}  // namespace esphome
