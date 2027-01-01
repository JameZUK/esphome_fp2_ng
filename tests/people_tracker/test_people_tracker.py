"""Tests of the people tracker's logic, components/aqara_fp2_people_tracker/people_tracker.h.

They compile it for this machine, with the situations in
test_people_tracker.cpp and test_people_rules.cpp, and people_counter.h with those in
test_people_counter.cpp. They need only g++ and no Home Assistant:

    python3 -m unittest tests.people_tracker.test_people_tracker
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
COMPONENT = HERE.parents[1] / "components" / "aqara_fp2_people_tracker"
SANITIZERS = ("-fsanitize=address,undefined", "-fno-sanitize-recover=all")
FLAGS = ["-std=c++20", "-O2", "-Wall", "-Wextra", "-Werror", f"-I{COMPONENT}"]


@unittest.skipIf(shutil.which("g++") is None, "g++ not installed")
class PeopleTrackerTest(unittest.TestCase):
    def build_and_run(self, test: str, *flags: str) -> None:
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / "test"
            sources = [str(COMPONENT / "people_tracker.cpp"), str(HERE / test)]
            build = subprocess.run(["g++", *FLAGS, *flags, *sources, "-o", str(binary)], capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=600)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_situations(self):
        self.build_and_run("test_people_tracker.cpp")

    def test_situations_with_sanitizers(self):
        self.build_and_run("test_people_tracker.cpp", *SANITIZERS)

    def test_rules(self):
        self.build_and_run("test_people_rules.cpp")

    def test_rules_with_sanitizers(self):
        self.build_and_run("test_people_rules.cpp", *SANITIZERS)

    def test_silence_is_not_an_empty_room(self):
        self.build_and_run("test_people_counter.cpp", *SANITIZERS)

    def test_numbers_starts(self):
        # A bare % in a help text stops argparse, on Python 3.14 even without --help.
        run = subprocess.run([sys.executable, str(HERE / "numbers.py"), "--help"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)


if __name__ == "__main__":
    unittest.main()
