"""The radar's debug text (components/aqara_fp2/radar_text.h), built on its own."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

import pytest

COMPONENT = Path(__file__).parent.parent / "components" / "aqara_fp2"

MAIN = r"""
#include "radar_text.h"
#include <cstdio>
using esphome::aqara_fp2::RadarText;
using esphome::aqara_fp2::RadarTextBatch;
using esphome::aqara_fp2::RadarTextRoute;
// "main 120": the states of radar_debug_sensor instead, \x1e after each, with
// one millisecond per byte and 120 ms between two states at least.
int main(int argc, char **argv) {
  RadarText text;
  int c;
  if (argc > 1 && std::string(argv[1]) == "route") {
    const uint8_t build = std::stoi(argv[2]);
    for (uint8_t i = 0; i < (argc > 3 ? RadarTextRoute::STEPS_WITH_POINTS : RadarTextRoute::STEPS); i++) {
      const auto step = RadarTextRoute::step(build, i);
      printf("%04x %04x\n", step.attr, step.value);
    }
    return RadarTextRoute::SAVE_BLOCKED;
  }
  if (argc > 1) {
    RadarTextBatch batch;
    std::string out;
    uint32_t now = 1000;
    while ((c = getchar()) != EOF) {
      if (text.feed(static_cast<uint8_t>(c)))
        batch.add(text);
      if (batch.take(++now, std::stoi(argv[1]), &out))
        printf("%u|%s\x1e", now, out.c_str());
    }
    return 0;
  }
  while ((c = getchar()) != EOF) {
    if (text.feed(static_cast<uint8_t>(c)))
      printf("%d|%s\n", static_cast<int>(text.kind()), text.line().c_str());
  }
}
"""
EVENT, FRAME, SAMPLE, DETAIL = range(4)


@pytest.fixture(scope="module")
def decode(tmp_path_factory: pytest.TempPathFactory):
    """Run bytes through the class; returns [(kind, line), …]."""
    compiler = shutil.which("g++") or shutil.which("clang++")
    if compiler is None:
        pytest.skip("no C++ compiler")
    folder = tmp_path_factory.mktemp("radar_text")
    (folder / "main.cpp").write_text(MAIN)
    subprocess.run(
        [compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", f"-I{COMPONENT}", "main.cpp", "-o", "main"],
        cwd=folder,
        check=True,
    )

    def run(data: bytes) -> list[tuple[int, str]]:
        out = subprocess.run([folder / "main"], input=data, capture_output=True, check=True).stdout.decode("ascii")
        return [(int(line[0]), line[2:]) for line in out.splitlines()]

    def states(data: bytes, gap: int) -> list[tuple[int, str]]:
        out = subprocess.run([folder / "main", str(gap)], input=data, capture_output=True, check=True).stdout.decode("ascii")
        return [(int(at), text) for at, text in (state.split("|", 1) for state in out.split("\x1e")[:-1])]

    def route(build: int, *points: str) -> tuple[list[tuple[int, int]], int]:
        out = subprocess.run([folder / "main", "route", str(build), *points], capture_output=True, text=True, check=False)
        return [tuple(int(v, 16) for v in line.split()) for line in out.stdout.splitlines()], out.returncode

    run.states = states
    run.route = route
    return run


TEXT_BYTES = {
    99: [(0x00008497, 0xE0), (0x0802D96C, 0x28)],
    100: [(0x000083EF, 0xE0), (0x0802D96C, 0x28)],
}
# The task must be changed before the last byte wakes it.
POINTS_BYTES = {
    99: [
        # The points' task wakes the reports and starts over: nothing runs this
        # until the last byte
        (0x0001B8A8, 0x80),
        (0x0001B8AC, 0xFB),
        (0x0001B8AE, 0xD0),
        (0x0001B8AF, 0xFB),
        (0x0001B8B0, 0xD0),
        (0x0001B8B1, 0xE7),
        # The tracker wakes the points' task, and last, at every mode
        (0x0001A360, 0x88),
        (0x0001A35D, 0xD0),
    ],
    100: [
        (0x0001B248, 0x80),
        (0x0001B24C, 0xFB),
        (0x0001B24E, 0x78),
        (0x0001B24F, 0xFC),
        (0x0001B250, 0xD0),
        (0x0001B251, 0xE7),
        (0x00019D00, 0x88),
        (0x00019CFD, 0xD0),
    ],
}


@pytest.mark.parametrize("build", [99, 100])
@pytest.mark.parametrize("points", [[], ["points"]])
def test_route_changes_only_these_bytes(decode, build: int, points: list[str]) -> None:
    """The commands against what the radar's handlers do with them (docs/protocol.md)."""
    commands, save_blocked = decode.route(build, *points)
    pointer = bytearray(b"\xff" * 4)  # as found on a sensor: anything
    written = []
    for attr, value in commands:
        if attr == 0x0152:
            zone = value >> 8
            assert 0x97 <= zone <= 0x9A  # anything else is another zone's setting
            pointer[zone - 0x97] = value & 0xFF
        else:
            assert attr == 0x0203 and value <= 0xFF
            written.append((int.from_bytes(pointer, "little") + 7, value))
    assert written == TEXT_BYTES[build] + (POINTS_BYTES[build] if points else [])
    # The save is blocked by the first write, straight after the pointer is set.
    assert [attr for attr, _ in commands[:save_blocked]] == [0x0152] * 4 + [0x0203]


def test_build_99_has_this_code() -> None:
    """What the changes meet, in the radar image that the repository has."""
    image = (COMPONENT.parent.parent / "backup" / "radar_firmware.bin").read_bytes()

    def code(address: int, size: int) -> str:
        return image[0x12008 + address :][:size].hex()

    assert code(0x8497, 1) == "d1"  # BNE
    # LDR r0, [r4, #0x184]; MOV r1, r6; BL 0x10200 (wait); then the list of targets
    assert code(0x1B8A6, 12) == "d4f88401" + "3146" + "f4f7a8fc" + "b4f8"
    # BNE 0x1A2D6; LDR r0, [r4, #0x184]; B 0x1A2DA
    assert code(0x1A35C, 8) == "bbd1" + "d4f88401" + "bae7"
    # There: LDR r0, [r4, #0x180]; BL 0x17050 (post), which wakes the reports
    assert code(0x1A2D6, 8) == "d4f88001" + "fcf7b9fe"


def test_one_radar_frame(decode) -> None:
    """As build 100 prints it, with one confirmed track."""
    text = (
        "FrameCount=2780\ndynamic point num=4\tstatic point num=24\nAngle = 1,1\n\n"
        "afer background point dnum=4, dnum=4, snum=24, snum=9\n"
        "TID:  3 UID:2 x:-0.68 y:2.26 snr=  1612,zone= 1\nTID:  3 UID:2 Dynamic:  4 Static:  3 State:255\n\n\n"
        "ALL_Target_angle=-18.334352\ntrackerProcessingTimeInUsec=2.849560\nusetime=115.854858\n"
    )
    lines = decode(text.encode())
    assert [kind for kind, _ in lines] == [FRAME, SAMPLE, DETAIL, DETAIL, SAMPLE, SAMPLE, DETAIL, DETAIL, DETAIL]
    assert lines[1][1] == "dynamic point num=4 static point num=24"


@pytest.mark.parametrize(
    ("chinese", "english"),
    [
        ("航迹起始，运动次数太少，删除目标", "Deleted a new track: it moved too few times"),
        ("删除被遮挡目标", "Deleted a target that is hidden by another one"),
        ("删除最后一个目标", "Deleted the last target"),
        ("删除空白区域目标", "Deleted a target in an empty area"),
        ("删除出入口目标", "Deleted a target at an entrance"),
        ("删除新航迹，旧航迹重新关联新航迹", "Deleted a new track: an old one takes its place"),
        ("删除干扰源内的航迹", "Deleted a track in an interference source"),
        ("删除干扰源内的长时间航迹", "Deleted a long-lived track in an interference source"),
        ("删除假目标长时间静止的航迹", "Deleted a false target: still for a long time"),
        ("加入战队", "A track joined a group"),
        ("雷达有目标遮挡", "A target is hidden"),
        ("没有空闲的轨迹", "No free track left"),
        ("\n\n有人远离雷达", "Somebody is moving away from the radar"),
        ("\n\n有人接近雷达", "Somebody is coming closer to the radar"),
        ("进入产测跟踪模式", "Factory test tracking mode"),
    ],
)
def test_reasons_are_translated(decode, chinese: str, english: str) -> None:
    assert decode(f"{chinese}\n".encode("gbk")) == [(EVENT, english)]


def test_other_text(decode) -> None:
    # What it prints when a track starts isn't a per-frame line.
    assert decode(b"TID:  3 UID:2\r\nPose:2\n") == [(EVENT, "TID:  3 UID:2"), (EVENT, "Pose:2")]
    # Comes about once a second in an empty room.
    assert decode("雷达全扫描\n".encode("gbk")) == [(DETAIL, "Radar full scan")]
    # Unknown bytes stay readable and can't break the log or the JSON.
    assert decode(b"a\xc4\xe3\x01b\n") == [(EVENT, r"a\xC4\xE3\x01b")]


def test_noise_is_dropped(decode) -> None:
    assert decode(b"\xff\nPose:2\n") == [(EVENT, "Pose:2")]  # a radar restart
    assert decode(b"U\x00\x10\x3e\x12abc\nPose:2\n") == [(EVENT, "Pose:2")]  # the rest of a damaged frame


def test_a_line_without_an_end_is_cut(decode) -> None:
    lines = decode(b"x" * 400 + b"\nPose:1\n")
    assert [len(line) for _, line in lines] == [160, 160, 80, 6]


def radar_frame(number: int, size: int = 0) -> str:
    return f"FrameCount={number}\n{'x' * 99 + chr(10) if size else ''}{('y' * 99 + chr(10)) * (size // 100)}usetime=115.0\n"


def test_the_sensor_sends_whole_radar_frames(decode) -> None:
    """A state per frame, and two frames in one when they come too close: the
    API would drop the first of two states within its batch delay."""
    frames = [radar_frame(n, size) for n, size in enumerate((300, 300, 0, 0, 300, 300))]
    states = decode.states(("usetime=1\n" + "".join(frames)).encode(), 120)
    assert "".join(text for _, text in states) == "usetime=1\n" + "".join(frames)
    assert all(later - at >= 120 for (at, _), (later, _) in zip(states, states[1:]))
    assert all(text.endswith("usetime=115.0\n") for _, text in states[1:])
    assert any(text.count("FrameCount=") == 2 for _, text in states)


def test_the_sensor_never_grows_without_end(decode) -> None:
    states = decode.states((radar_frame(1, 20000) + radar_frame(2, 300)).encode(), 120)
    assert all(len(text) <= 4200 for _, text in states)
    assert states[-1][1].endswith(radar_frame(2, 300))
