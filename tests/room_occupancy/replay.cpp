// The room occupancy logic as a library for replay.py.

#include "room_occupancy.h"

using esphome::aqara_fp2_room_occupancy::RoomOccupancy;
using esphome::aqara_fp2_room_occupancy::zone_type_hold_ms;

namespace {
struct Replay {
  RoomOccupancy room;
  uint8_t entrance[40];
  void (*listener)(const char *text, int x, int y, uint32_t ms);
};
}  // namespace

extern "C" {

void *replay_new(uint32_t leave_ms, const uint8_t *entrance, void (*listener)(const char *, int, int, uint32_t)) {
  auto *r = new Replay{};
  r->listener = listener;
  r->room.set_leave_ms(leave_ms);
  if (entrance != nullptr) {
    std::copy(entrance, entrance + 40, r->entrance);
    r->room.set_entrance(r->entrance);
  }
  r->room.set_listener(
      [](void *me, RoomOccupancy::Event event, int16_t x, int16_t y, uint32_t ms) {
        static_cast<Replay *>(me)->listener(RoomOccupancy::text(event), x, y, ms);
      },
      r);
  return r;
}
void replay_delete(void *r) { delete static_cast<Replay *>(r); }

void replay_begin(void *r, uint32_t now, uint32_t hold_ms) { static_cast<Replay *>(r)->room.begin(now, hold_ms); }

// `targets`: slot, x, y, speed, hold in ms, status for each.
void replay_frame(void *r, const int32_t *targets, uint32_t count, uint32_t now) {
  RoomOccupancy::Target t[RoomOccupancy::MAX_PEOPLE];
  count = std::min<uint32_t>(count, RoomOccupancy::MAX_PEOPLE);
  for (uint32_t i = 0; i < count; i++, targets += 6)
    t[i] = {static_cast<uint8_t>(targets[0]), static_cast<int16_t>(targets[1]), static_cast<int16_t>(targets[2]),
            static_cast<int16_t>(targets[3]), static_cast<uint32_t>(targets[4]), static_cast<uint8_t>(targets[5])};
  static_cast<Replay *>(r)->room.frame(t, count, now);
}

void replay_tick(void *r, uint32_t now, uint32_t heard_at, int presence, uint32_t hold_ms) {
  static_cast<Replay *>(r)->room.tick(now, heard_at, presence != 0, hold_ms);
}

// 1 known, 2 occupied, 4 staying
int replay_state(const void *r) {
  const auto &room = static_cast<const Replay *>(r)->room;
  return room.known() | room.occupied() << 1 | room.staying() << 2;
}

uint32_t replay_type_hold(uint8_t type, uint32_t hold_ms) { return zone_type_hold_ms(type, hold_ms); }

}  // extern "C"
