#!/usr/bin/env python3
"""What would Room Occupancy have said? Runs a recording from the debug port through the component's logic.

Record on the sensor's network, with the default channels (targets and events):

    python3 scripts/fp2_debug.py fp2-office.local --secrets secrets.yaml > office.ndjson

Then, with g++ installed:

    python3 tests/room_occupancy/replay.py office.ndjson --map office-map.json --hold 10min

--map takes what the action esphome.<device>_get_map_config returns: the
entrance and the types of the zones come from there. Without it, no entrance is
drawn and every zone has the default hold time.

The recording has no heartbeats. The replay assumes that the radar was alive,
so what the sensor does while the radar is silent does not show here.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
COMPONENTS = HERE.parents[1] / "components"

LISTENER = ctypes.CFUNCTYPE(None, ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_uint32)
UNITS = {"ms": 1, "s": 1000, "sec": 1000, "min": 60_000, "h": 3_600_000}
TICK_MS = 250
WRAP = 1 << 32


def build_library(folder: Path) -> ctypes.CDLL:
    library = folder / "replay.so"
    subprocess.run(
        ["g++", "-std=c++20", "-O2", "-shared", "-fPIC", f"-I{COMPONENTS / 'aqara_fp2_room_occupancy'}",
         str(HERE / "replay.cpp"), "-o", str(library)],
        check=True,
    )
    lib = ctypes.CDLL(str(library))
    u32, pointer = ctypes.c_uint32, ctypes.c_void_p
    lib.replay_new.argtypes, lib.replay_new.restype = [u32, ctypes.c_char_p, LISTENER], pointer
    lib.replay_delete.argtypes, lib.replay_delete.restype = [pointer], None
    lib.replay_begin.argtypes, lib.replay_begin.restype = [pointer, u32, u32], None
    lib.replay_frame.argtypes, lib.replay_frame.restype = [pointer, ctypes.POINTER(ctypes.c_int32), u32, u32], None
    lib.replay_tick.argtypes, lib.replay_tick.restype = [pointer, u32, u32, ctypes.c_int, u32], None
    lib.replay_state.argtypes, lib.replay_state.restype = [pointer], ctypes.c_int
    lib.replay_type_hold.argtypes, lib.replay_type_hold.restype = [ctypes.c_uint8, u32], u32
    return lib


def duration(text: str) -> int:
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([a-z]*)\s*", text)
    if match is None or match[2] not in UNITS:
        raise argparse.ArgumentTypeError(f"{text!r} is not a time like 30s, 10min or 2h")
    return int(float(match[1]) * UNITS[match[2]])


def zone_hold(text: str) -> tuple[int, int]:
    zone, _, time = text.partition("=")
    if not zone.isdigit():
        raise argparse.ArgumentTypeError(f"{text!r} is not like 2=30min")
    return int(zone), duration(time)


def zone_types() -> dict[str, int]:
    """The names and numbers of the zone types, from the table in aqara_fp2."""
    source = (COMPONENTS / "aqara_fp2" / "fp2_component.cpp").read_text()
    table = source[source.index("ZONE_TYPES[] = {"):]
    return {name: int(index) for index, name in re.findall(r'\{(\d+), "(\w+)", \d\}', table[: table.index("};")])}


def read_map(path: str) -> tuple[bytes | None, dict[int, int]]:
    """The entrance grid as the radar has it, and the type of each zone by zone ID."""
    data = json.loads(Path(path).read_text())
    while isinstance(data, dict) and "zones" not in data and "exit_grid" not in data:
        inner = next((v for v in data.values() if isinstance(v, (dict, str))), None)  # response wrappers
        if inner is None:
            raise SystemExit(f"{path}: this is not a map")
        data = json.loads(inner) if isinstance(inner, str) else inner
    grid = bytes.fromhex(data.get("exit_grid_full") or data.get("exit_grid") or "")
    grid = grid.ljust(40, b"\0")
    types = zone_types()
    zones = {
        zone.get("id", zone.get("index", number) + 1): types.get(zone.get("type") or "", 0)
        for number, zone in enumerate(data.get("zones", []))
    }
    return (grid if any(grid) else None), zones


class Totals:
    """How long something was on, and how often it went off."""

    def __init__(self) -> None:
        self.on = False
        self.ms = 0
        self.offs = 0

    def pass_time(self, ms: int) -> None:
        self.ms += ms if self.on else 0

    def set(self, on: bool) -> bool:
        changed = on != self.on
        self.offs += changed and not on
        self.on = on
        return changed


class Replay:
    def __init__(self, lib: ctypes.CDLL, args: argparse.Namespace, out=print) -> None:
        self.lib = lib
        self.out = out
        self.hold = args.hold
        entrance, self.types = read_map(args.map) if args.map else (None, {})
        self.holds = dict(args.zone_hold or [])
        self.listener = LISTENER(self.happened)  # kept here, or it would be collected
        self.room = lib.replay_new(args.leave, entrance, self.listener)
        self.clock = 0  # ms since the start of the recording
        self.now: int | None = None  # the sensor's millis()
        self.next_tick = 0
        self.presence = Totals()
        self.occupied = Totals()
        self.staying = Totals()
        self.known = False
        self.frames = 0

    def close(self) -> None:
        self.lib.replay_delete(self.room)

    def say(self, text: str) -> None:
        seconds, ms = divmod(self.clock, 1000)
        self.out(f"{seconds // 3600:3d}:{seconds // 60 % 60:02d}:{seconds % 60:02d}.{ms // 100}  {text}")

    def happened(self, text: bytes, x: int, y: int, ms: int) -> None:
        more = f", counted for {ms / 1000:.0f} s more" if ms else ""
        self.say(f"    {x / 100:+.1f}, {y / 100:.1f} m: {text.decode()}{more}")

    def zone_hold(self, zone: int) -> int:
        if zone in self.holds:
            return self.holds[zone]
        return self.lib.replay_type_hold(self.types.get(zone, 0), self.hold)

    def look(self) -> None:
        state = self.lib.replay_state(self.room)
        known, occupied, staying = bool(state & 1), bool(state & 2), bool(state & 4)
        if known and not self.known and not occupied:
            self.say("EMPTY (nobody has been seen since the start)")
        if self.occupied.set(occupied) and known:
            self.say("OCCUPIED" if occupied else "EMPTY")
        if self.staying.set(staying) and staying:
            self.say("STAYING")
        if self.known and not known:
            self.say("UNKNOWN")
        self.known = known

    def advance(self, t: int) -> None:
        """Let the time pass until the sensor's clock reads t."""
        if self.now is None or ((t - self.now) % WRAP) > WRAP // 2:
            if self.now is not None:
                self.say("--- the sensor has restarted")
                self.presence.set(False)
            self.now = t
            self.lib.replay_begin(self.room, t, self.hold)
            self.look()
            self.next_tick = self.clock + TICK_MS
            return
        end = self.clock + (t - self.now) % WRAP
        while self.next_tick <= end:
            self.step(self.next_tick - self.clock)
            self.lib.replay_tick(self.room, self.now, self.now, self.presence.on, self.hold)
            self.look()
            self.next_tick += TICK_MS
        self.step(end - self.clock)

    def step(self, ms: int) -> None:
        for totals in (self.presence, self.occupied, self.staying):
            totals.pass_time(ms)
        self.clock += ms
        self.now = (self.now + ms) % WRAP

    def message(self, msg: dict) -> None:
        kind = msg.get("type")
        if not isinstance(msg.get("t"), int) or kind not in ("targets", "presence"):
            return
        self.advance(msg["t"])
        if kind == "presence":
            present = bool(msg["present"])
            if self.presence.set(present):
                self.say(f"Global Presence {'on' if present else 'off'}")
        elif msg.get("mode") != "sleep":
            targets = msg["targets"]
            values = [v for t in targets for v in
                      (t["slot"], t["x"], t["y"], t["spd"], self.zone_hold(t["z_id"]), t["st"])]
            self.lib.replay_frame(self.room, (ctypes.c_int32 * len(values))(*values), len(targets), self.now)
            self.frames += 1
            self.look()

    def summary(self) -> None:
        self.out("")
        self.out(f"{self.clock / 3.6e6:.2f} h recorded, {self.frames} target frames")
        for name, totals in (("Global Presence", self.presence), ("Room Occupancy", self.occupied), ("Staying", self.staying)):
            self.out(f"{name:16} on for {totals.ms / 60_000:8.1f} min, went off {totals.offs} times")


def run(argv: list[str] | None = None, out=print) -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("recording", help="JSON lines from fp2_debug.py; - for standard input")
    parser.add_argument("--map", help="JSON file with the map (see above)")
    parser.add_argument("--hold", type=duration, default="10min", help="hold_time (default: %(default)s)")
    parser.add_argument("--leave", type=duration, default="1min", help="leave_time (default: %(default)s)")
    parser.add_argument("--zone-hold", type=zone_hold, action="append", metavar="ID=TIME",
                        help="hold_time of one zone, by its ID (repeatable)")
    parser.add_argument("--after", type=duration, default="0s", help="go on for this long after the last message")
    args = parser.parse_args(argv)
    if shutil.which("g++") is None:
        raise SystemExit("this needs g++")

    with tempfile.TemporaryDirectory() as folder:
        replay = Replay(build_library(Path(folder)), args, out)
        lines = sys.stdin if args.recording == "-" else open(args.recording, encoding="utf-8")
        with lines:
            for number, line in enumerate(lines, 1):
                try:
                    msg = json.loads(line)
                except ValueError:
                    if line.strip():
                        print(f"line {number}: not JSON, skipped", file=sys.stderr)
                    continue
                if isinstance(msg, dict):
                    replay.message(msg)
        if replay.now is None:
            raise SystemExit("no targets and no presence in this recording")
        if args.after:
            replay.advance((replay.now + args.after) % WRAP)
        replay.summary()
        replay.close()


if __name__ == "__main__":
    run()
