"""Tests of Room Occupancy's logic, components/aqara_fp2_room_occupancy/room_occupancy.h.

They compile the header for this machine: the situations in
test_room_occupancy.cpp, a short run of simulate.cpp against simpler rules, and
replay.py on a made-up recording. They need only g++ and no Home Assistant:

    python3 -m unittest tests.room_occupancy.test_room_occupancy
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.room_occupancy import replay

HERE = Path(__file__).resolve().parent
COMPONENT = HERE.parents[1] / "components" / "aqara_fp2_room_occupancy"
WARNINGS = ["-std=c++20", "-O2", "-Wall", "-Wextra", "-Werror", f"-I{COMPONENT}"]


@unittest.skipIf(shutil.which("g++") is None, "g++ not installed")
class RoomOccupancyTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def build_and_run(self, source: str, flags: list[str], *arguments: str) -> str:
        binary = self.folder / source.removesuffix(".cpp")
        build = subprocess.run(
            ["g++", *WARNINGS, *flags, str(HERE / source), "-o", str(binary)], capture_output=True, text=True
        )
        self.assertEqual(build.returncode, 0, build.stderr)
        run = subprocess.run([str(binary), *arguments], capture_output=True, text=True, timeout=300)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        return run.stdout

    def test_situations(self):
        self.build_and_run("test_room_occupancy.cpp", ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"])

    def test_simulated_rooms(self):
        """Darker over people or lit for longer than a single timer: then the rules are not worth having."""
        output = self.build_and_run("simulate.cpp", ["-pthread"], "--days", "5", "--seeds", "2")
        table = output[output.index("All rooms"):output.index("Staying:")]
        rows = {}
        for line in table.splitlines():
            name, *cells = line.split(" | ")
            if len(cells) == 4 and cells[0].split()[0].replace(".", "").isdigit():
                rows[name.strip()] = [[float(v) for v in cell.split()] for cell in cells]
        room, timer, slow = (rows[n] for n in ("Room Occupancy", "One timer, 2/10 min", "Global Presence + 10 min"))
        for drawn, (ours, simple, waiting) in enumerate(zip(room, timer, slow)):
            with self.subTest(drawn=("nothing", "entrance", "zones", "entrance and zones")[drawn]):
                self.assertLess(ours[0], simple[0] / 2)  # dark over somebody
                self.assertLess(ours[1], simple[1])  # how often
                # Lit while empty. Without an entrance the ways out are learned first, and five days are short.
                self.assertLess(ours[2], simple[2] * (1 if drawn in (1, 3) else 1.25))
                self.assertLess(ours[2], waiting[2] / 2)

    def test_replay(self):
        clock = 2**32 - 40_000  # wraps round on the way
        lines = ['{"type":"hello","proto":1}']

        def send(kind: str, **fields):
            lines.append(json.dumps({"t": clock, "type": kind, **fields}, separators=(",", ":")))

        def frame(*targets):
            nonlocal clock
            clock = (clock + 745) % 2**32
            names = ("slot", "x", "y", "spd", "z_id", "st")
            send("targets", targets=[{"z": 0, "snr": 900, "st": 0, "pos": 0, **dict(zip(names, t))} for t in targets])

        def presence(on: bool):
            send("presence", state=int(on), present=on)

        frame((0, 0, 420, 90, 0))
        presence(True)
        for y in range(420, 190, -70):  # comes in
            frame((0, 0, y, 95, 0))
        for i in range(10):  # sits down on the sofa
            frame((0, 5 * (i % 2), 200, 6, 2))
        for _ in range(16):  # and fades
            frame((0, 5, 200, 0, 2))
        frame()
        presence(False)
        clock = (clock + 15 * 60_000) % 2**32
        frame((1, 10, 205, 5, 2))  # shifts
        presence(True)
        for y in range(200, 440, 70):  # walks out
            frame((1, 0, y, 95, 0))
        for _ in range(4):
            frame((1, 0, 410, 0, 0))
        frame()
        presence(False)
        lines.append('{"t":12,"type":"tar')  # the connection broke here
        clock = 5000  # the sensor has restarted
        frame((1, -100, 100, 5, 0, 1))  # an animal
        presence(True)
        frame((1, -100, 100, 6, 0, 1))
        frame((1, -100, 100, 5, 0, 1), (0, 200, 100, 5, 0))

        recording, sensor_map = self.folder / "room.ndjson", self.folder / "map.json"
        recording.write_text("\n".join(lines))
        # As the action's response arrives: wrapped, and the entrance as 14 rows of 16 columns.
        sensor_map.write_text(
            json.dumps(
                {
                    "response": {
                        "exit_grid": "0000" * 8 + "0180" + "0000" * 5,
                        "zones": [{"index": 0, "id": 1, "type": ""}, {"index": 1, "id": 2, "type": "sofa_area"}],
                    }
                }
            )
        )
        said: list[str] = []
        replay.run([str(recording), "--map", str(sensor_map)], out=said.append)
        story = [line[12:].strip() for line in said if line[12:15] != "   " and line[:1] == " "]
        self.assertEqual(
            story,
            [
                "OCCUPIED",
                "Global Presence on",
                "STAYING",
                "Global Presence off",
                "Global Presence on",
                "Global Presence off",
                "--- the sensor has restarted",
                "UNKNOWN",
                "Global Presence on",
                "OCCUPIED",
            ],
        )
        self.assertTrue(any("faded while still, counted for 1200 s more" in line for line in said), said)
        self.assertTrue(any("walked out" in line for line in said), said)

        said.clear()  # without the map: no entrance, 10 minutes everywhere
        replay.run([str(recording), "--hold", "10min"], out=said.append)
        self.assertTrue(any(line.endswith("  EMPTY") for line in said), said)
        said.clear()
        replay.run([str(recording), "--zone-hold", "2=20min"], out=said.append)
        self.assertFalse(any(line.endswith("  EMPTY") for line in said), said)


if __name__ == "__main__":
    unittest.main()
