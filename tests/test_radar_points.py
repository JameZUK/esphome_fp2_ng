"""The radar's raw points (components/aqara_fp2/radar_points.h), built on its own."""

from __future__ import annotations

import base64
import json
import math
from pathlib import Path
import shutil
import struct
import subprocess

import pytest

COMPONENT = Path(__file__).parent.parent / "components" / "aqara_fp2"

MAIN = r"""
#include "radar_points.h"
#include "radar_text.h"
using namespace esphome::aqara_fp2;
// Points as "P<line>", text as "T<line>". "main 120": the states of
// radar_debug_sensor instead, as in test_radar_text.py. "main frames": the
// points as other components get them, without the lines.
int main(int argc, char **argv) {
  RadarPoints points;
  if (argc > 1 && std::string(argv[1]) == "frames") {
    points.want_frames();
    for (int c; (c = getchar()) != EOF;) {
      if (points.feed(static_cast<uint8_t>(c)) != RadarPoints::Result::FRAME)
        continue;
      const RadarPointFrame f = points.frame();
      printf("%u %u %u %zu", f.number, f.moving, f.still, points.line().size());
      for (int i = 0; i < f.moving + f.still; i++) {
        const RadarPoint &p = f.points[i];
        printf(" %.9g %.9g %.9g %.9g %.9g", p.range, p.azimuth, p.elevation, p.speed, p.strength);
      }
      printf("\n");
    }
    return 0;
  }
  points.want_line(true);
  RadarText text;
  RadarTextBatch batch;
  batch.expect_points(true);
  std::string out;
  uint32_t now = 1000;
  for (int c; (c = getchar()) != EOF;) {
    const auto got = points.feed(static_cast<uint8_t>(c));
    if (got == RadarPoints::Result::FRAME) {
      batch.add_points(points.line());
      if (argc == 1)
        printf("P%s\n", points.line().c_str());
    } else if (got == RadarPoints::Result::OTHER && text.feed(static_cast<uint8_t>(c))) {
      batch.add(text);
      if (argc == 1)
        printf("T%s\n", text.line().c_str());
    }
    if (argc > 1 && batch.take(++now, std::stoi(argv[1]), &out))
      printf("%u|%s\x1e", now, out.c_str());
  }
}
"""

Point = tuple[float, float, float, float, float]


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory):
    compiler = shutil.which("g++") or shutil.which("clang++")
    if compiler is None:
        pytest.skip("no C++ compiler")
    folder = tmp_path_factory.mktemp("radar_points")
    (folder / "main.cpp").write_text(MAIN)
    subprocess.run(
        [compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", f"-I{COMPONENT}", "main.cpp", "-o", "main"],
        cwd=folder,
        check=True,
    )
    return lambda data, *args: subprocess.run(
        [folder / "main", *args], input=data, capture_output=True, check=True
    ).stdout.decode("ascii")


def record(frame: int, moving: list[Point], still: list[Point]) -> bytes:
    """As the radar's task sends it (docs/radar-modding.md)."""
    header = struct.pack("<IIHHII", 0xFFFFFFFF, len(moving) + len(still), len(moving), len(still), frame, 0xE1E2E3E4)
    return header + b"".join(struct.pack("<5f", *p) for p in moving + still)


def unpack(line: str) -> tuple[int, int, int, list[tuple[int, int, int, int, int]]]:
    """A line of points, in the steps it is sent in."""
    word, frame, moving, still, data = line.split(" ")
    assert word == "Points"
    return int(frame), int(moving), int(still), list(struct.iter_unpack("<HbbbB", base64.b64decode(data)))


def test_a_frame_of_points(run) -> None:
    data = record(2780, [(2.464, -0.5, -0.25, 4.704, 1000.0)], [(3.0, 1.2, 0.1, -0.168, 1.0), (0.5, 0, 0, 0, 1e7)])
    (line,) = run(data).splitlines()
    assert unpack(line[1:]) == (2780, 1, 2, [(246, -40, -20, 94, 96), (300, 96, 8, -3, 0), (50, 0, 0, 0, 224)])


def test_no_points(run) -> None:
    assert run(record(7, [], [])) == "PPoints 7 0 0 \n"


def test_values_beyond_the_steps_are_cut(run) -> None:
    (line,) = run(record(1, [(9.0, 3.0, -3.0, -12.0, 9e8)], [])).splitlines()
    assert unpack(line[1:])[3] == [(900, 127, -127, -127, 255)]


def test_other_components_get_the_points_as_sent(run) -> None:
    moving: list[Point] = [(2.464, -0.5, -0.25, 4.704, 1000.0), (4.0, 0.7, 0.3, -0.168, 30.0)]
    still: list[Point] = [(3.0, 1.2, 0.1, 0.0, 2500.0)]
    busy: list[Point] = [(1.0 + n / 100, 0, 0, 0, 1.0) for n in range(250)]
    data = record(7, moving, still) + b"usetime=1.5\n" + record(8, [], []) + record(70000, [], busy) + record(70001, busy, still)
    frames = [[float(v) for v in line.split()] for line in run(data, "frames").splitlines()]
    sent = [v for p in moving + still for v in p]
    assert frames[0] == [7, 2, 1, 0, *(pytest.approx(v, rel=1e-6) for v in sent)]
    assert frames[1] == [8, 0, 0, 0]
    # A full room is cut, and then the still ones go first
    assert frames[2][:4] == [70000, 0, 200, 0] and len(frames[2]) == 4 + 5 * 200
    assert frames[3][:4] == [70001, 200, 0, 0] and len(frames[3]) == 4 + 5 * 200


def test_text_and_points_are_told_apart(run) -> None:
    """In the radar's order, with a line that it left open before the points."""
    point = (2.4, 0.1, -0.4, 0.168, 55.0)
    out = run(b"FrameCount=7\nusetime=1.5\n" + record(7, [point] * 3, [point] * 20) + b"FrameCount=8\nuse" + record(8, [], []) + b"time=1.5\n")
    assert [line[:12] for line in out.splitlines()] == ["TFrameCount=", "Tusetime=1.5", "PPoints 7 3 ", "TFrameCount=", "PPoints 8 0 ", "Tusetime=1.5"]
    assert len(unpack(out.splitlines()[2][1:])[3]) == 23


@pytest.mark.parametrize("lost", [3, 15, 21, 30, 60, 190])
def test_a_lost_byte_costs_one_frame(run, lost: int) -> None:
    """Where the UART's buffer was full: nothing wrong comes out, and the next
    frame is whole. (Only the last point of a frame could come out wrong.)"""
    points = [(2.4 + n / 10, 0.1, -0.4, 0.168, 55.0) for n in range(10)]
    damaged = record(7, points, [])
    out = run(damaged[:lost] + damaged[lost + 1 :] + b"\nFrameCount=8\n" + record(8, points, [])).splitlines()
    assert out[-1].startswith("PPoints 8 10 0 ") and len(unpack(out[-1][1:])[3]) == 10
    assert not any(line.startswith("PPoints 7") for line in out)


def test_a_wrong_header_is_dropped(run) -> None:
    wrong = bytearray(record(7, [(1, 0, 0, 0, 1)], []))
    wrong[8] = 5  # more moving points than points
    assert not any(line.startswith("P") for line in run(bytes(wrong) + b"\nPose:2\n").splitlines())


def test_a_full_room_is_cut(run) -> None:
    (line,) = run(record(1, [(1.0, 0, 0, 0, 1.0)] * 250, [])).splitlines()
    frame, moving, still, points = unpack(line[1:])
    assert (moving, still, len(points)) == (250, 0, 200)


def test_the_sensor_sends_points_with_their_frame(run) -> None:
    points = [(2.4, 0.1, -0.4, 0.168, 55.0)] * 10
    frames = [f"FrameCount={n}\n{'x' * 99}\nusetime=115.0\n".encode() + record(n, points, []) for n in range(5)]
    states = [state.split("|", 1)[1] for state in run(b"".join(frames), "120").split("\x1e")[:-1]]
    assert len(states) == 5
    for n, text in enumerate(states):
        assert text.startswith(f"FrameCount={n}\n") and f"\nPoints {n} 10 0 " in text


def test_a_frame_without_points_is_not_kept_back(run) -> None:
    """A record the radar didn't get rid of: the text goes with the next frame."""
    text = b"FrameCount=%d\nusetime=115.0\n"
    out = run(text % 1 + b"x" * 150 + b"\n" + text % 2 + record(2, [], []), "20")
    assert "FrameCount=1\nusetime=115.0\n" in out and "Points 2 0 0 " in out


CARD = r"""
Object.assign(globalThis, { HTMLElement: class {}, customElements: { define() {}, get() {} }, window: globalThis });
const fs = require("fs");
(0, eval)(fs.readFileSync(process.argv[1], "utf8") + "\nglobalThis.RadarModel = RadarModel;");
const model = new RadarModel();
model.add(fs.readFileSync(0, "utf8"), 1000);
fs.writeFileSync(process.argv[2], JSON.stringify({ echoes: model.echoes, frames: model.echoFrames, sources: [...model.sources], log: model.lines.map((e) => [e.kind, e.text]) }));
"""


def test_the_card_reads_what_the_sensor_sends(run, tmp_path: Path) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("no node")
    moving: list[Point] = [(2.464, -0.5, -0.25, 4.704, 1000.0), (4.0, 0.7, 0.3, -0.168, 30.0)]
    still: list[Point] = [(3.0, 0.0, -0.1, 0.0, 2500.0)]
    lines = run(record(7, moving, still) + record(8, [], [])).splitlines()
    text = "FrameCount=7\n" + "\n".join(line[1:] for line in lines) + "\nusetime=1.5\n"
    card = Path(__file__).parent.parent / "card.js"
    subprocess.run([node, "-e", CARD, card, tmp_path / "out.json"], input=text.encode(), stdout=subprocess.DEVNULL, check=True)
    out = json.loads((tmp_path / "out.json").read_text())
    assert out["frames"] == 2 and [len(e["points"]) for e in out["echoes"]] == [3, 0]
    for got, (r, side, up, speed, strength) in zip(out["echoes"][0]["points"], moving + still):
        place = (r * math.cos(up) * math.sin(side), r * math.cos(up) * math.cos(side), r * math.sin(up))
        assert math.dist((got["x"], got["y"], got["z"]), place) < 0.03
        assert got["v"] == pytest.approx(speed, abs=1e-6) and got["snr"] == pytest.approx(strength, rel=0.08)
    assert [p["moving"] for p in out["echoes"][0]["points"]] == [True, True, False]
    assert len(out["sources"]) == 3
    raw = [text for kind, text in out["log"] if kind == "raw"]
    assert len(raw) == 1 and "4.7 m/s away" in raw[0] and "0.2 m/s towards" in raw[0] and "not moving" in raw[0]
