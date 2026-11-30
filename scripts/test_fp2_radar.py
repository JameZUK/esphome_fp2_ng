"""Tests for fp2_radar.py and the tools built on it, against a mock debug port."""

import base64
import contextlib
import io
import os
import socket
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fp2_debug  # noqa: E402
import fp2_radar as radar  # noqa: E402
import overnight_logger  # noqa: E402
import probe_subids  # noqa: E402
import validate_sleep_subids  # noqa: E402

try:
    from noise.connection import NoiseConnection
except ImportError:  # pragma: no cover
    NoiseConnection = None

KEY = bytes(range(1, 33))


def h(text: str) -> bytes:
    return bytes.fromhex(text.replace(" ", ""))


class CodecTest(unittest.TestCase):
    # The example frames in docs/protocol.md#frame-format.
    def test_protocol_examples(self):
        self.assertEqual(radar.build_write(0x0122, radar.DTYPE_UINT8, 1, seq=5),
                         h("55 00 01 05 02 00 04 9F 01 22 00 01 B2 2C"))
        self.assertEqual(radar.build_frame(radar.OP_REPORT, h("01 04 00 01"), 0x2A),
                         h("55 00 01 2A 05 00 04 77 01 04 00 01 AA 27"))
        self.assertEqual(radar.build_frame(radar.OP_ACK, h("01 04 00 00"), 0x2A),
                         h("55 00 01 2A 03 00 04 79 01 04 00 00 82 0C"))
        self.assertEqual(radar.build_read(0x0143, seq=7), h("55 00 01 07 01 00 02 A0 01 43 94 70"))
        self.assertEqual(radar.build_frame(radar.OP_READ_RESPONSE, h("01 43 00 03"), 7),
                         h("55 00 01 07 04 00 04 9B 01 43 00 03 0A B9"))

    def test_values(self):
        self.assertEqual(radar.encode_value(radar.DTYPE_UINT16, 250), h("00 FA"))
        self.assertEqual(radar.encode_value(radar.DTYPE_UINT32, 0x01900190), h("01 90 01 90"))
        self.assertEqual(radar.encode_value(radar.DTYPE_BLOB2, b"\x01\x02"), h("00 02 01 02"))
        self.assertEqual(radar.encode_value(radar.DTYPE_VOID, 0), b"")
        frame = radar.FrameStream().feed(radar.build_write(0x0177, radar.DTYPE_UINT16, 50, 1))[0]
        self.assertEqual((frame.subid, frame.dtype, frame.value), (0x0177, radar.DTYPE_UINT16, h("00 32")))
        self.assertIn("0x0177 SLEEP_BED_HEIGHT", frame.describe())

    def test_stream_reassembles_and_resyncs(self):
        a = radar.build_frame(radar.OP_REPORT, h("01 04 00 01"), 1)
        b = radar.build_frame(radar.OP_REPORT, h("01 02 00 64"), 2)
        bad = bytearray(radar.build_frame(radar.OP_REPORT, h("01 03 00 07"), 3))
        bad[-1] ^= 0xFF
        stream = radar.FrameStream()
        data = h("00 55 13") + a + bytes(bad) + b       # junk with a false sync, a bad CRC
        got = []
        for i in range(0, len(data), 5):                 # split across reads
            got += stream.feed(data[i : i + 5], t=i)
        self.assertEqual([f.subid for f in got], [0x0104, 0x0102])
        self.assertEqual(stream.bad_frames, 1)
        self.assertEqual(stream.buf, bytearray())
        two = stream.feed(a + b)                         # two in one read
        self.assertEqual([f.seq for f in two], [1, 2])


class MockDevice(threading.Thread):
    """Debug-port responder that acts like a radar on the raw channel.

    TX of a WRITE gets an ACK; a write to SIDE_EFFECT_SUBID also gets a REPORT
    of 0x01AB; a READ of 0x0116 gets work mode 3. SUB raw starts a heartbeat
    and a presence report, the second split across two rx lines.
    """

    SIDE_EFFECT_SUBID = 0x01AA

    def __init__(self, commands=True):
        super().__init__(daemon=True)
        self.commands = commands
        self.srv = socket.create_server(("127.0.0.1", 0))
        self.port = self.srv.getsockname()[1]
        self.received = []
        self.tx_frames = []

    def send(self, conn, noise, line: str):
        body = noise.encrypt(line.encode() + b"\n")
        conn.sendall(len(body).to_bytes(2, "big") + body)

    def rx(self, conn, noise, data: bytes, t=1):
        self.send(conn, noise, '{"t":%d,"type":"rx","hex":"%s"}' % (t, data.hex()))

    def run(self):
        conn, _ = self.srv.accept()
        buf = b""
        try:
            noise = NoiseConnection.from_name(fp2_debug.PROTOCOL)
            noise.set_as_responder()
            noise.set_psks(psk=KEY)
            noise.set_prologue(fp2_debug.PROLOGUE)
            noise.start_handshake()
            while True:
                while len(buf) < 2 or len(buf) < 2 + int.from_bytes(buf[:2], "big"):
                    data = conn.recv(4096)
                    if not data:
                        return
                    buf += data
                n = int.from_bytes(buf[:2], "big")
                msg, buf = buf[2 : 2 + n], buf[2 + n :]
                if not noise.handshake_finished:
                    noise.read_message(msg)
                    out = noise.write_message()
                    conn.sendall(len(out).to_bytes(2, "big") + out)
                    self.send(conn, noise, '{"type":"hello","proto":1,"channels":["targets","events"],'
                                           '"commands":%s}' % ("true" if self.commands else "false"))
                    continue
                for line in noise.decrypt(msg).decode().splitlines():
                    self.received.append(line)
                    self.handle(conn, noise, line)
        finally:
            conn.close()
            self.srv.close()

    def handle(self, conn, noise, line):
        cmd = line.split()[0]
        if cmd in ("SUB", "UNSUB"):
            self.send(conn, noise, '{"type":"ok","cmd":"%s","channels":[]}' % cmd)
            if line == "SUB raw":
                self.rx(conn, noise, radar.build_frame(radar.OP_REPORT, h("01 02 00 64"), 1))
                report = radar.build_frame(radar.OP_REPORT, h("01 04 00 01"), 2)
                self.rx(conn, noise, report[:5], t=2)
                self.rx(conn, noise, report[5:], t=3)
        elif cmd == "STATUS":
            self.send(conn, noise, '{"type":"status","mode":"NORMAL","uptime_ms":5,"ready":true}')
        elif cmd == "TX":
            if not self.commands:
                self.send(conn, noise, '{"type":"error","msg":"commands are off"}')
                return
            frame = radar.FrameStream().feed(bytes.fromhex(line[3:]))[0]
            self.tx_frames.append(frame)
            self.send(conn, noise, '{"type":"ok","cmd":"TX","bytes":%d}' % (10 + len(frame.payload)))
            sid = frame.payload[:2]
            if frame.op == radar.OP_WRITE:
                self.rx(conn, noise, radar.build_frame(radar.OP_ACK, sid + h("00 00"), 0x30))
                if frame.subid == self.SIDE_EFFECT_SUBID:
                    self.rx(conn, noise, radar.build_frame(radar.OP_REPORT, h("01 AB 00 05"), 0x31))
            elif frame.op == radar.OP_READ_REQUEST and frame.subid == 0x0116:
                self.rx(conn, noise, radar.build_frame(radar.OP_READ_RESPONSE, h("01 16 00 03"), frame.seq))


KEY_ARGS = ["--key", base64.b64encode(KEY).decode()]


def run_tool(main, argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = main(argv)
    return code, out.getvalue()


@unittest.skipIf(NoiseConnection is None, "needs the noiseprotocol package")
class SessionTest(unittest.TestCase):
    def start(self, **kw):
        dev = MockDevice(**kw)
        dev.start()
        return dev

    def test_session_frames_and_send(self):
        dev = self.start()
        session = radar.RawSession.connect("127.0.0.1", dev.port, KEY, need_commands=True)
        self.assertEqual(dev.received, ["UNSUB all", "SUB raw"])
        got = session.frames(0.5)
        self.assertEqual([(f.subid, f.t) for f in got], [(0x0102, 1), (0x0104, 3)])
        self.assertEqual(session.status()["mode"], "NORMAL")
        session.send(radar.build_write(0x0112, radar.DTYPE_BOOL, 1, 9))
        acks = [f for f in session.frames(0.5) if f.op == radar.OP_ACK]
        self.assertEqual([(f.subid, f.ack_status) for f in acks], [(0x0112, 0)])
        session.close()
        dev.join(5)

    def test_commands_off_refused_before_sending(self):
        dev = self.start(commands=False)
        with self.assertRaisesRegex(fp2_debug.DebugPortError, "commands: true"):
            radar.RawSession.connect("127.0.0.1", dev.port, KEY, need_commands=True)
        dev.join(5)
        self.assertEqual(dev.received, [])

    def test_probe_end_to_end(self):
        dev = self.start()
        code, out = run_tool(probe_subids.main, ["127.0.0.1", *KEY_ARGS, "--port", str(dev.port),
                                                 "--start", "0x01A9", "--end", "0x01AA", "--wait", "0.3",
                                                 "--baseline", "0.3", "--yes"])
        dev.join(5)
        self.assertEqual(code, 0, out)
        self.assertEqual([f.subid for f in dev.tx_frames], [0x01A9, 0x01AA])
        self.assertIn("0x01AA ACK", out.replace("  ", " "))
        self.assertIn("SIDE=0x01AB", out)
        self.assertIn("1 produced side effects", out)

    def test_validate_end_to_end(self):
        dev = self.start()
        code, out = run_tool(validate_sleep_subids.main, ["127.0.0.1", *KEY_ARGS, "--port", str(dev.port),
                                                          "--only", "0x0177,0x0178", "--wait", "0.3",
                                                          "--baseline", "0.3", "--yes"])
        dev.join(5)
        self.assertEqual(code, 0, out)
        self.assertEqual([(f.op, f.subid) for f in dev.tx_frames],
                         [(radar.OP_READ_REQUEST, 0x0116), (radar.OP_WRITE, 0x0177), (radar.OP_WRITE, 0x0178)])
        self.assertEqual(dev.tx_frames[1].value, h("00 32"))
        self.assertIn("Work mode: 3 Zone Detection", out)
        self.assertIn("2 of 2 writes ACKed", out)

    def test_logger_end_to_end(self):
        dev = self.start(commands=False)
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "fp2.log")
            code, out = run_tool(overnight_logger.main, ["127.0.0.1", log, *KEY_ARGS, "--port", str(dev.port),
                                                         "--duration", "1.0", "--summary", "0.5"])
            dev.join(5)
            with open(log) as f:
                text = f.read()
        self.assertEqual(code, 0, out)
        self.assertEqual(dev.received, ["UNSUB all", "SUB raw"])
        self.assertIn("REPORT 0x0104 PRESENCE_DETECT", text)
        self.assertNotIn("REPORT 0x0102", text)               # heartbeats only counted
        self.assertIn("counts: 0x0102=1 0x0104=1", text)


class PlanTest(unittest.TestCase):
    def test_probe_skips_known_and_dangerous(self):
        code, out = run_tool(probe_subids.main, ["x", "--start", "0x0115", "--end", "0x0119", "--dry-run"])
        self.assertEqual(code, 0)
        self.assertIn("Never probed (restart, update or wipe the radar): 0x0116 WORK_MODE", out)
        self.assertIn("2 write(s)", out)                         # 0x0118 and 0x0119
        self.assertNotIn("  0x0117 ", out)
        code, out = run_tool(probe_subids.main, ["x", "--start", "0x0115", "--end", "0x0119", "--dry-run",
                                                 "--include-known"])
        self.assertIn("4 write(s)", out)                         # still never 0x0116
        code, out = run_tool(probe_subids.main, ["x", "--start", "0x0116", "--end", "0x0116", "--dry-run"])
        self.assertIn("Nothing to probe", out)

    def test_sleep_plan(self):
        args = validate_sleep_subids.main.__globals__["argparse"].Namespace(
            bed_height=60, overhead_height=240, work_mode=False, sleep_stage=None, only=None)
        writes = validate_sleep_subids.plan_writes(args)
        subids = [w[0] for w in writes]
        self.assertNotIn(0x0116, subids)
        self.assertNotIn(0x0203, subids)
        self.assertNotIn(0x0113, subids)                         # RESET_ABSENT_STATUS, not the 0x0117 gate
        self.assertIn(0x0112, subids)
        self.assertEqual([w[2] for w in writes if w[0] == 0x0168][-1], 0)   # ends centred
        self.assertEqual([w[2] for w in writes if w[0] == 0x0177], [60])
        args.work_mode, args.only = True, {0x0116}
        self.assertEqual([w[:3] for w in validate_sleep_subids.plan_writes(args)], [(0x0116, radar.DTYPE_UINT8, 9)])


if __name__ == "__main__":
    unittest.main()
