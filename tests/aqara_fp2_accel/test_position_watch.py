"""Compiles and runs test_position_watch.cpp, the tests of aqara_fp2_accel's Sensor Moved logic.

They need only g++ and no Home Assistant:

    python3 -m unittest tests.aqara_fp2_accel.test_position_watch
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
COMPONENT = HERE.parents[1] / "components" / "aqara_fp2_accel"


class PositionWatchTest(unittest.TestCase):
    @unittest.skipIf(shutil.which("g++") is None, "g++ not installed")
    def test_simulated_accelerometer(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "test_position_watch"
            build = subprocess.run(
                [
                    "g++",
                    "-std=c++20",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all",
                    f"-I{COMPONENT}",
                    str(HERE / "test_position_watch.cpp"),
                    "-o",
                    str(binary),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(build.returncode, 0, build.stderr)

            run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=120)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)


if __name__ == "__main__":
    unittest.main()
