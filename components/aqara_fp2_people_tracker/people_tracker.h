#pragma once

#include <cmath>
#include <cstdint>
#include <cstring>

#include "../aqara_fp2/radar_points.h"

// Several people from the radar's raw points. Nothing of ESPHome is used in
// here, so that it can be tried on recordings on a PC.
//
// Every 150 ms the radar gives a frame of points. Somebody who walks gives 10
// to 30 of them, somebody who keeps still few or none. But every tenth frame is
// a look for people who keep still: there they give 5 to 40, even 7 m away, and
// what else is in a room hardly ever more than 3 in one place. Walls and
// furniture add false ones: a tail behind each person, weak copies at the same
// distance, reflections farther away.
//
// A track is a person, or something that may turn out to be one. Each frame
//   predict()  moves the tracks on by their speed,
//   share()    gives every point to the tracks it fits, in shares, or to nobody,
//   follow()   moves each track to its points,
//   doubt()    asks whether a newcomer is a person or a reflection of one,
//   lives()    decides who counts, who is hidden and who has gone,
//   looks()    asks in the tenth frames whether everybody is still there,
//   still()    finds people who keep still there, and those who were let go too soon,
//   seats()    finds two people side by side who have only one track,
//   pairs()    looks for two tracks on one person, and for two people in one place,
//   births()   starts a track where moving points belong to nobody.
namespace esphome {
namespace aqara_fp2_people_tracker {

static const float FRAME = 0.15f;                       // seconds
static const int MAX_PEOPLE = 10, MAX_POINTS = 140;

using Point = aqara_fp2::RadarPoint;

// The tracker works in the sensor's own view, in metres: x to the side, y
// straight out. The map shows the room. On a wall the two are the same. In a
// corner the sensor looks across the room and hangs at x = 4 or -4 in the map,
// so places are turned by 45 degrees there, as the radar does with its own
// (docs/protocol.md, Coordinates).
enum Mount : uint8_t { WALL = 1, LEFT_CORNER = 2, RIGHT_CORNER = 3 };     // the radar's numbers
struct OnMap {
  float x, y;
};

// 16 x 20 cells of 0.5 m, as in the map messages.
struct Grid {
  uint8_t b[40]{};
  bool cell(int c, int r) const {
    return c >= 0 && c < 16 && r >= 0 && r < 20 && (b[r * 2 + (c >> 3)] >> (7 - (c & 7)) & 1);
  }
  bool at(OnMap m) const { return this->cell(int(floorf((4 - m.x) * 2)), int(floorf(m.y * 2))); }
  bool near(OnMap m, float d) const {
    return this->at(m) || this->at({m.x + d, m.y}) || this->at({m.x - d, m.y}) || this->at({m.x, m.y + d}) || this->at({m.x, m.y - d});
  }
  bool within(OnMap m, float d) const {              // the middle of a cell
    for (int i = 0; i < 16 * 20; i++) {
      const float dx = 3.75f - 0.5f * (i % 16) - m.x, dy = 0.25f + 0.5f * (i / 16) - m.y;
      if (this->cell(i % 16, i / 16) && dx * dx + dy * dy < d * d)
        return true;
    }
    return false;
  }
  bool beside(OnMap m, float d) const {              // across the corner as well
    return this->near({m.x - d, m.y}, d) || this->near(m, d) || this->near({m.x + d, m.y}, d);
  }
};

// Found by trying them on recordings. All of them floats, so that a program
// that looks for better ones can treat them as a list. Times are in frames.
struct Numbers {
  // points per frame and m2 that belong to nobody
  float clutter = 0.35f;     // anywhere
  float ground = 13;         // where still points were seen with nobody near: so many times what was seen
  // what a person looks like
  float lam_m = 16;          // moving points per frame
  float lam_s = 7.7f;        // still ones
  float walk_w = 4;          // weight of the moving points of somebody who walks, for the place
  float tail = 0.53f;        // share of them in the tail behind the person
  float same_range = 0.036f; // weak ones at the same distance, to the left and right
  float dopp = 0.3f;         // m/s, how far the speeds of the points differ
  float acc = 3.2f;          // m/s2, how fast somebody changes speed
  float fade = 0.85f;        // per frame, the claim on points of somebody who walked and fell silent: they have
  float fade_min = 0.05f;    // probably left, and the next one at the same door is somebody else
  float fade_v = 0.05f;      // m/s, "walked"
  // a newcomer
  float birth_d = 0.87f;     // m, points this close start one together
  float cap = 4.1f;          // most evidence one frame can give ...
  float loss = 0.55f;        // ... and what each frame costs
  float confirm = 9.9f;      // enough evidence
  float moved = 4;           // and so many frames with moving points
  float min_sep = 0.7f;      // m from everybody else
  float real = 3.1f;         // doubt(): this much must speak for a person
  float strong = 0.71f;      // doubt(): weight of the strength of the points
  // somebody who gives no points any more has gone after
  float near_q = 9.2f;       // on the way out
  float quiet = 45;          // anywhere else
  // "on the way out": last speed, how far ahead a door may be, the radar's reach
  float out_v = 0.1f, out_r = 0.53f, out_t = 0.62f, spd = 0.57f, far = 3.4f;
  float far_v = 0.3f;        // m/s, who walks there
  // people who keep still, in the looks for them
  float still_n = 5;         // so many points ...
  float still_d = 0.7f;      // ... this close together (m) are somebody ...
  float still_c = 15;        // ... once it is this many, in several looks
  float still_o = 30;        // ... or this many while others are there: it may be a reflection of them
  float still_b = 5;         // ... or this many, near somebody who was let go or has few points
  float still_m = 14;        // one look counts for so many at most: a wall can throw back a hundred, once
  float still_w = 0.35f;     // "few": this part of what is seen here
  // something that sways in the air of a fan or a heater looks the same. But it has given points there all along,
  // and next to none between the looks
  float usual = 0.5f;        // this part of what the place gives anyway does not count ...
  float stir = 5;            // ... unless somebody stirred there: so many of the other frames ...
  float stir_n = 3;          // ... with so many points ...
  float stir_d = 2;          // ... while nobody was this near (m)
  float fades = 0.9f;        // per look, for both
  float unseen = 800;        // the room has been empty for so long: then somebody has to move, for nobody comes in unseen
  float noise_d = 0.5f;      // m from a place that is to be ignored: what moves there by itself reaches further than the mark
  float miss = 4;            // so many looks without somebody: gone, whatever swings there in the other frames
  float miss_n = 1.5f;       // points in a look: "without"
  float thing_n = 10;        // or at least so many ...
  float thing = 0.7f;        // ... and more than this part of them ...
  float thing_d = 0.12f;     // ... in one spot of this size (m): running water, not a person
  float beside_d = 1.3f;     // beside somebody (m) ...
  float beside = 0.25f;      // ... who has more points than this share says: a part of them ...
  float beside_s = 0.5f;     // ... if they lie behind that one, less than this to the side (m) ...
  float beside_r = 0.2f;     // ... or as far from the radar, give or take so much (m)
  float echo = 0.125f;       // one more than have come in, with fewer points than this share says: an echo, also of ...
  float echo_s = 0.8f;       // ... somebody who moves, if they lie less than this to the side (m)
  float door_d = 1.5f;       // m from where they turned up: they have come in
  float learn = 12;          // so many who came in, before the doors are known
  float out_d = 1.8f;        // m from every door, or more: who turns up there, outside the room, has not come in by one
  float edge = 0.15f;        // m, in the room from so close to it on ...
  float edge_out = 0.25f;    // ... and outside from so far away on
  float lost_d = 1.6f;       // m from where somebody was let go: it is them
  float lost_t = 800;        // ... for so long
  // two people in one place: only one of them can be seen
  float swallow = 0.29f;     // m/s, somebody who walked and vanished beside another one
  float merged = 0.26f;      // m, or this close ...
  float merge_t = 6.6f;      // ... for so long
  float max_q = 400;         // hidden for that long, and more of them than have come in: gone ...
  float rest_q = 10;         // ... or so many times that, while the other one has not left the place either
  float again = 0.92f;       // points where they met, after the other one has left ...
  float again_d = 0.5f;      // ... this close (m) ...
  float alone = 6;           // ... and for so long after that one has left the room ...
  float alone_d = 1.6f;      // ... but still points this near bring them back later (m)
  float found_t = 200;       // for so long somebody found keeping still explains one who vanishes
  float with = 0.95f;        // a newcomer near a hidden one needs this much less in doubt()
  float shadow = 1.8f;       // m from the radar: whoever turns up behind somebody so close ...
  float shadow_r = 1.8f;     // ... so many times farther away ...
  float shadow_a = 0.17f;    // ... in the same direction (radians between them) ...
  float shadow_z = 0.05f;    // ... not at a higher angle, give or take so much ...
  float shadow_h = 1.5f;     // ... and so far below the radar (m), which is under most floors: an echo
  float copy_r = 0.3f;       // m, as far from the radar as somebody else, give or take so much ...
  float copy_d = 1;          // ... so near to that one (m) ...
  float copy_v = 0.4f;       // ... and just as fast towards the radar (m/s): the same one, seen a second time to the side ...
  float copy_t = 20;         // ... unless still there after so long
  float odd_age = 15;        // a newcomer who has passed no door, while others are there, waits for so long
  // two tracks: two people, or one with two tracks?
  float two = 10;            // two people after so many frames ...
  float two_o = 4;           // ... in which each had so many points of their own ...
  float two_c = 0.8f;        // ... this far apart (m);
  float two_in = 1.5f;       // ... or at once, when one comes in so far from the other (m);
  float two_look = 8;        // for one who keeps still it is enough to have had so many in the looks ...
  float two_quiet = 5;       // ... and to have been quiet for less than this long
  float near_d = 0.61f;      // otherwise one, when this close ...
  float one = 40;            // ... for so long
  // somebody who stood beside another one and moves away on few points: they are still there
  float side = 0.6f;         // m, beside
  float side_t = 120;        // so long after that ...
  float weak = 7;            // ... with fewer points per frame than this ...
  float weak_m = 2.2f;       // ... or fewer moving ones ...
  float off = 0.35f;         // ... and this far from where they stood (m)
  float push = 1;            // m/s, the most a speed can change in one frame
  float spare = 0.7f;        // m, two tracks this close: one of them may be that of somebody ...
  float spare_m = 1.2f;      // ... who turns up this near to where the two met
  float own_d = 0.45f;       // m, how close a point of their own must be
  float blind_d = 1;         // m from the radar, where people disappear below it
  // two who sit side by side and have only one track: two places ...
  float seat_n = 6;          // ... with points in so many of the last 16 looks at the same time ...
  float seat_snr = 140;      // ... this strong, for a radar 3 m away ...
  float seat_stir = 3;       // ... and where somebody stirred so many times between them ...
  float seat_d = 0.375f;     // ... each with the points this close (m) ...
  float seat_min = 0.55f;    // ... at least this far apart (m) ...
  float seat_side = 0.44f;   // ... and this far across, seen from the radar: an echo lies behind somebody ...
  float seat_z = 0.24f;      // ... but at the same height, give or take so much: not somebody's legs
  // how many can be in the room: nobody appears in the middle of it
  float crowd = 100;         // more people than have come in, for so many frames: then somebody was missed at the door ...
  float crowd_n = 3;         // ... if they give so many points in the looks: stray ones are nobody
  float part_d = 1.4f;       // m: with everybody accounted for, still points this near somebody are a part of them
  float wide = 1.4f;         // somebody who comes in so many times wider than one person (squared) may be two side by side; the fewer points, the wider they have to be
  float wide_s = 0.25f;      // ... counted are only points this strong, compared with the strongest one
  float long_way = 1.2f;     // m, whoever was seen all the way from a door to here needs as much less in doubt() as `with`
  float brief = 200;         // frames: whoever came in and is nobody before that never did ...
  float brief_n = 14;        // ... unless they gave points in so many frames from where they sat down
  float walk_up = 1.1f;      // m, with everybody accounted for: whoever has walked so far up to another one is somebody else, a part of them never does
  float come_apart = 100;    // frames after somebody came in or went out: so soon there may be one more than was booked
  float settle = 200;        // frames in one place to settle, or of complete silence to clear the account
  float rest_n = 3;          // frames with points of their own between looks to sustain a settled person
  float faint = 0.3f;        // so many points per look from there, smoothed: somebody is still there ...
  float hush = 14;           // ... unless there was nothing at all for so many looks ...
  float faint_n = 2;         // ... one look counts for so many at most ...
  float faint_t = 60;        // ... over so many looks
};

struct Settings {
  Grid room, exits, noise;                 // where people can be, drawn entrances, places to ignore
  Grid doors;                              // where they really come and go: the tracker learns it by itself
  bool has_room = false, has_exits = false, has_doors = false;
  uint8_t mount = WALL;

  bool in_corner() const { return this->mount == LEFT_CORNER || this->mount == RIGHT_CORNER; }
  OnMap on_map(float x, float y) const {
    if (!this->in_corner())
      return {x, y};
    const float side = this->mount == LEFT_CORNER ? 1 : -1, half = 0.70710678f;      // the sine and cosine of 45 degrees
    return {4 * side + (x - side * y) * half, (side * x + y) * half};
  }

  // Some draw entrances all around the room, beyond its walls, so that the radar
  // lets go of people there. The doors are those that reach into the room.
  void only_doors() {
    Grid in;
    bool any = false;
    for (int i = 0; i < 40; i++)
      any |= (in.b[i] = this->exits.b[i] & this->room.b[i]) != 0;
    if (this->has_room && any)
      this->exits = in;
  }
  Numbers k;
};

// How many are in the room, by who came and went through its doors: has this one been counted there?
enum Account : uint8_t {
  OUTSIDE,                                 // not yet: they may walk past
  INSIDE,
  REFLECTION,                              // never: from behind a wall
};

struct Track {
  float x, y, vx, vy, P[4][4];
  float n, nm;                             // points of this frame, moving ones among them
  float strength;                          // of its points, smoothed
  float slope;                             // how far below the radar its moving points are, for each metre away, smoothed
  float looks;                             // points in the looks, smoothed
  uint8_t missed;                          // looks without this person
  float seen_x, seen_y;                    // where it had points last
  float speed, dir_x, dir_y;               // smoothed, for the way out
  uint32_t age;                            // frames: since its birth
  uint16_t hits, moved, quiet;             // with points; with moving ones; without any, at present
  uint8_t id;
  bool used, sure;                         // sure: counts as a person
  bool inside;                             // the room
  bool came;                               // newly here, perhaps through a door
  bool door;                               // has passed one that is known
  bool found;                              // was seen first when keeping still, with others there
  Account account;                         // do we have them in the room?
  bool raised;                             // and it was their coming in that made it one more
  int8_t with;                             // hidden in the points of this other track, or -1
  bool seat;                               // hidden, and found by seats_()
  float again;
  uint8_t alone_q;                         // frames since that one has left the room
  int8_t beside;                           // who stood close to them a moment ago, or -1
  uint8_t apart;                           // frames since then
  float from_x, from_y, met_x, met_y;      // where they met, and where they parted
  float mean, mean_m;                      // points per frame, and moving ones, smoothed
  float rest_x, rest_y;                    // where they have settled
  uint16_t rest;                           // frames heard there, including under cover
  uint8_t strayed;                         // frames since they are somewhere else, beside somebody
  uint8_t heard;                           // quiet frames with points of their own since the last look
  float faint;                             // points per look from there, smoothed
  uint8_t hush;                            // looks since the last point from there
  bool stirred;                            // a point since the last look
  float wide, wide_n;                      // while they come in: how wide their moving points lie across their way, squared, as a multiple of one person's, and how many
  // only for doubt()
  float evidence;                          // natural logarithm
  float born_x, born_y, then[MAX_PEOPLE][2];   // where it was at its birth, and the others
  uint16_t others;                         // which ones there were
  float w_age, w_hits, w_n;                // the last three seconds: frames, those with points, points
  float went, top, best, real;
  uint8_t alone;
  uint8_t own;                             // points near them that are mostly theirs
};

// Somebody who was let go: where they were heard last, and when. Or somebody at
// rest whose track may have gone along with another one who came close.
struct Lost {
  float x, y, within;                      // within: how far from there they may be found, m
  uint16_t age, hits;                      // age: frames since then, 0: nobody
  uint8_t id;
  bool left;                               // through a door
  bool counted;                            // still in the account
};

// A place where somebody may keep still.
struct Spot {
  float x, y, points, last, tight;         // points: of the looks so far, of the last one; tight: the part of them in one spot
  float fresh, stir;                       // points beyond what the place gives anyway; other frames in which somebody stirred
};

class Tracker {
 public:
  Settings s;
  Track t[MAX_PEOPLE];
  uint32_t frame = 0;
  uint8_t visits[16 * 20]{};               // how often somebody came in here, by cells of 0.5 m: to be kept over a restart

  void reset();                            // forget everybody, not the doors
  void was_empty(uint32_t frames) { this->empty_ = frames; }   // after reset(): nobody had been there for so long
  void find_doors();                       // after visits have been read back
  int count_visits() const;
  OnMap place(const Track &a) const { return this->s.on_map(a.x, a.y); }
  bool in(const Track &a) const { return !this->s.has_room || this->s.room.near(this->place(a), this->s.k.edge); }
  bool counts(const Track &a) const { return a.used && a.sure && a.inside; }      // somebody in the room
  // look: this is one of the tenth frames
  void step(const Point *p, int moving, int still, bool look);

 protected:
  struct Pt {
    float x, y, z, ux, uy, v, snr, free;   // z: above the sensor; free: the share that belongs to nobody
    uint16_t share[MAX_PEOPLE];
    bool moving, ok, in;                   // in: in the room
  };

  void predict_(Track &a);
  void fit_(const Pt &q, const Track &a, float &core, float &tail) const;
  void share_(int n);
  void follow_(int k, int n);
  bool company_(int k) const;
  void left_behind_(Track &out, Track &a);
  void rest_(Track &a);
  void doubt_(int k);
  bool leaving_(const Track &a) const;
  bool hidden_(Track &a, int n);
  void beside_(int k);
  bool found_(Track &a);
  bool stays_(int k);
  bool asleep_(const Track &a) const;
  bool returns_(int k);
  bool at_door_(const Track &a, float d) const;
  bool near_door_(float x, float y) const;
  bool by_door_(const Track &a) const;
  int spare_(int but, float x, float y) const;
  bool newcomer_(int k, int n);
  void lives_(int n);
  bool beyond_(int more) const;
  void hide_(int from, int to);
  void one_more_();
  void one_less_();
  void two_in_(Track &a);
  void crosses_(Track &a);
  void off_(Track &a, bool left);
  bool past_door_(float x, float y) const;
  void remember_(const Track &a, float within, bool left = false);
  float tight_(const uint8_t *own, int n) const;
  void looks_(int n);
  void still_(int n);
  void seats_(int n, bool look);
  void stirs_(int n);
  float usual_(float x, float y) const;
  bool stayed_(const Track &a) const;
  bool taken_(const Track &a) const;
  void pairs_();
  void births_(int n);
  Track &start_(int k, float x, float y);
  void learn_ground_(int n);
  void visit_(float x, float y);
  static int ground_cell_(OnMap m);
  uint8_t &two_(int a, int b) { return a > b ? this->pair_[a][b] : this->pair_[b][a]; }
  uint8_t &one_(int a, int b) { return a > b ? this->pair_[b][a] : this->pair_[a][b]; }

  Pt q_[MAX_POINTS];
  uint8_t pair_[MAX_PEOPLE][MAX_PEOPLE];   // two_: below the diagonal, one_: above it
  Lost lost_[4];
  Spot spot_[4];
  static const int SEATS = 16;
  struct Seat {                            // a place with points in the looks
    float x, y, z;
    uint16_t here, stir;                   // a bit for each look: points in it, somebody stirred before it
    uint8_t missed;                        // looks without points
  } seat_[SEATS];
  int second_ = -1;                        // who was hidden in the last frame
  uint32_t empty_ = 0;                     // for so many frames nobody has been in the room
  uint16_t silent_ = 0;                    // consecutive frames without a single point
  int8_t crowd_ = -1;                      // so many can be in the room at most, by who came and went through the doors; -1: unknown
  uint8_t more_ = 0;                       // for so many frames there have been more
  uint16_t since_ = 0;                     // frames since somebody came in or went out
  uint8_t part_ = 0;                       // for so many frames more: two came in as one track and were counted, and may part
  bool left_ = true;                       // the last one who was let go had gone through a door
  uint16_t ground_[32 * 40];               // still points where nobody is, cells of 0.25 m
  uint8_t next_ = 1;
};

}  // namespace aqara_fp2_people_tracker
}  // namespace esphome
