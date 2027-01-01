"""Runs test_suggest_zones.mjs, the tests of the map editor's Suggest zones in card.js.

They need only Node.js and no Home Assistant:

    python3 -m unittest tests.card.test_suggest_zones
"""

from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


class SuggestZonesTest(unittest.TestCase):
    @unittest.skipIf(shutil.which("node") is None, "Node.js not installed")
    def test_made_up_rooms(self):
        run = subprocess.run(
            ["node", "--test", str(HERE / "test_suggest_zones.mjs")],
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)


if __name__ == "__main__":
    unittest.main()
