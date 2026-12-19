"""Compile & run the pure-C firmware protocol & flow-control unit tests and cross-check with Python."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from helpers import TEST_KEY  # noqa: F401 - ensures repo root on sys.path

from fp2migrate import bridge_proto as proto

ROOT = Path(__file__).resolve().parents[1]
FW_MAIN = ROOT / "bridge" / "main"
C_TEST = ROOT / "bridge" / "host_tests" / "test_proto.c"


class BridgeCProtocolTest(unittest.TestCase):
    @unittest.skipIf(shutil.which("cc") is None, "C compiler not installed")
    def test_c_protocol_and_flow_unit_tests(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "test_proto"
            compile_cmd = [
                "cc",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                f"-I{FW_MAIN}",
                str(FW_MAIN / "bridge_proto.c"),
                str(FW_MAIN / "bridge_flow.c"),
                str(C_TEST),
                "-o",
                str(binary),
            ]
            res = subprocess.run(compile_cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"C compile failed:\n{res.stderr}")

            run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=15)
            self.assertEqual(run.returncode, 0, f"C test failed:\n{run.stderr}\n{run.stdout}")
            self.assertIn("ALL C BRIDGE PROTOCOL & FLOW TESTS PASSED", run.stdout)

            # Cross-check binary frame encoded by C against Python bridge_proto.encode_frame.
            golden = subprocess.run([str(binary), "--golden"], capture_output=True, text=True, timeout=15)
            self.assertEqual(golden.returncode, 0)
            py_hex = proto.encode_frame(proto.MsgType.CMD_PING, 0x0201, bytes([0x01, 0x02, 0x03, 0xFE, 0xFF])).hex()
            self.assertEqual(golden.stdout.strip(), py_hex)


if __name__ == "__main__":
    unittest.main()
