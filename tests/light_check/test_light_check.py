"""Compiles and runs test_light_check.cpp, the tests of light_check's rule.

They need only g++ and no Home Assistant:

    python3 -m unittest tests.light_check.test_light_check
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
COMPONENT = HERE.parents[1] / "components" / "light_check"


class LightCheckTest(unittest.TestCase):
    @unittest.skipIf(shutil.which("g++") is None, "g++ not installed")
    def test_made_up_visits(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "test_light_check"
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
                    str(HERE / "test_light_check.cpp"),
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
