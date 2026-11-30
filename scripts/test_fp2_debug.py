"""Tests for fp2_debug.py against a mock debug port (same Noise handshake and framing)."""

import base64
import contextlib
import io
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fp2_debug  # noqa: E402

try:
    from noise.connection import NoiseConnection
except ImportError:  # pragma: no cover
    NoiseConnection = None

KEY = bytes(range(1, 33))
KEY_B64 = base64.b64encode(KEY).decode()


def frame(body: bytes) -> bytes:
    return len(body).to_bytes(2, "big") + body


class MockDevice(threading.Thread):
    """Responder side of the debug port, enough to exercise the client."""

    def __init__(self, psk=KEY, split_frames=False, stall_partial=False):
        super().__init__(daemon=True)
        self.psk = psk
        self.split_frames = split_frames
        self.stall_partial = stall_partial  # then send half a frame and go quiet
        self.srv = socket.create_server(("127.0.0.1", 0))
        self.port = self.srv.getsockname()[1]
        self.received = []
        self.error = None

    def recv_frame(self, conn, buf):
        while len(buf) < 2 or len(buf) < 2 + int.from_bytes(buf[:2], "big"):
            data = conn.recv(4096)
            if not data:
                return None, buf
            buf += data
        n = int.from_bytes(buf[:2], "big")
        return buf[2 : 2 + n], buf[2 + n :]

    def run(self):
        conn, _ = self.srv.accept()
        buf = b""
        try:
            noise = NoiseConnection.from_name(fp2_debug.PROTOCOL)
            noise.set_as_responder()
            noise.set_psks(psk=self.psk)
            noise.set_prologue(fp2_debug.PROLOGUE)
            noise.start_handshake()
            msg, buf = self.recv_frame(conn, buf)
            try:
                noise.read_message(msg)
            except Exception as err:  # wrong key: the device just closes
                self.error = err
                conn.close()
                return
            conn.sendall(frame(noise.write_message()))
            lines = [
                b'{"type":"hello","proto":1,"channels":["targets","events"],"commands":false}\n',
                b'{"t":5,"type":"targets","targets":[{"slot":0,"x":10,"y":200}]}\n',
                b'{"t":6,"type":"rx","hex":"5501AB"}\n',
            ]
            if self.split_frames:
                # several frames in one TCP write, and one line split across frames
                blob = b"".join(frame(noise.encrypt(x)) for x in (lines[0], lines[1][:20]))
                blob += frame(noise.encrypt(lines[1][20:] + lines[2]))
                conn.sendall(blob)
            else:
                for x in lines:
                    conn.sendall(frame(noise.encrypt(x)))
            if self.stall_partial:
                # On its own, after the client has read the rest, so select()
                # reports it and the client starts reading a frame that never ends.
                time.sleep(0.4)
                half = frame(noise.encrypt(b'{"type":"targets","targets":[]}\n'))
                conn.sendall(half[: len(half) // 2])
            while True:
                msg, buf = self.recv_frame(conn, buf)
                if msg is None:
                    break
                for line in noise.decrypt(msg).decode().splitlines():
                    self.received.append(line)
                    if line == "QUIT":
                        return
                    if line == "STATUS":
                        conn.sendall(frame(noise.encrypt(
                            b'{"type":"status","mode":"NORMAL","uptime_ms":1,"heartbeat_ms":2,"init":true,'
                            b'"ready":true,"queue":0,"acks":3,"drops":0,"clients":1}\n')))
        finally:
            conn.close()
            self.srv.close()


@unittest.skipIf(NoiseConnection is None, "needs the noiseprotocol package")
class ClientTest(unittest.TestCase):
    def collect(self, client, count):
        out = []
        while len(out) < count:
            msgs = client.read_messages(timeout=5)
            if msgs is None:
                break
            out.extend(msgs)
        return out

    def test_handshake_and_messages(self):
        dev = MockDevice()
        dev.start()
        client = fp2_debug.DebugClient("127.0.0.1", dev.port, KEY, timeout=5)
        msgs = self.collect(client, 3)
        self.assertEqual([m["type"] for m in msgs], ["hello", "targets", "rx"])
        self.assertEqual(msgs[1]["targets"][0]["y"], 200)
        client.send_line("STATUS")
        status = self.collect(client, 1)[0]
        self.assertEqual(status["type"], "status")
        self.assertTrue(fp2_debug.legacy_line(status).startswith("STATUS mode=NORMAL"))
        client.close()
        dev.join(5)
        self.assertIn("STATUS", dev.received)

    def test_read_timeout_returns_empty(self):
        dev = MockDevice()
        dev.start()
        client = fp2_debug.DebugClient("127.0.0.1", dev.port, KEY, timeout=5)
        self.collect(client, 3)
        self.assertEqual(client.read_messages(timeout=0.2), [])
        client.close()
        dev.join(5)

    def test_frames_batched_and_split(self):
        dev = MockDevice(split_frames=True)
        dev.start()
        client = fp2_debug.DebugClient("127.0.0.1", dev.port, KEY, timeout=5)
        msgs = self.collect(client, 3)
        self.assertEqual([m["type"] for m in msgs], ["hello", "targets", "rx"])
        client.close()
        dev.join(5)

    def test_wrong_key_refused(self):
        dev = MockDevice(psk=bytes(32 * [7]))
        dev.start()
        with self.assertRaises(fp2_debug.DebugPortError):
            fp2_debug.DebugClient("127.0.0.1", dev.port, KEY, timeout=5)
        dev.join(5)
        self.assertIsNotNone(dev.error)

    def test_set_channels(self):
        dev = MockDevice()
        dev.start()
        client = fp2_debug.DebugClient("127.0.0.1", dev.port, KEY, timeout=5)
        self.collect(client, 3)
        fp2_debug.set_channels(client, ["raw", "accel"])
        client.close()
        dev.join(5)
        self.assertEqual(dev.received, ["UNSUB all", "SUB raw,accel"])


@unittest.skipIf(NoiseConnection is None, "needs the noiseprotocol package")
class RobustnessTest(unittest.TestCase):
    def test_duration_with_half_a_frame(self):
        """--duration ends on time even when a frame never finishes arriving."""
        dev = MockDevice(stall_partial=True)
        dev.start()
        client = fp2_debug.DebugClient("127.0.0.1", dev.port, KEY, timeout=5)
        args = SimpleNamespace(channels=None, cmd=None, duration=1.0, text=False)
        start = time.monotonic()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(fp2_debug.run_print(client, args), 0)
        self.assertLess(time.monotonic() - start, 3.0)
        client.close()
        dev.join(5)

    def test_unknown_host_is_an_error_not_a_traceback(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = fp2_debug.main(["no-such-host.invalid", "--key", KEY_B64, "--duration", "1"])
        self.assertEqual(code, 2)
        self.assertIn("can't reach no-such-host.invalid", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_bridge_survives_a_local_reset(self):
        """A local client whose connection resets (recv raises) is dropped; the
        bridge keeps serving the next one."""

        class ResetOnRecv(socket.socket):
            def recv(self, *args):
                raise ConnectionResetError(104, "Connection reset by peer")

        class Server(socket.socket):
            accepted = 0

            def accept(self):
                conn, addr = super().accept()
                Server.accepted += 1
                if Server.accepted == 1:  # the first client's connection resets
                    conn = ResetOnRecv(fileno=conn.detach())
                return conn, addr

        def create_server(address):
            srv = Server()
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(address)
            srv.listen()
            return srv

        dev = MockDevice()
        dev.start()
        client = fp2_debug.DebugClient("127.0.0.1", dev.port, KEY, timeout=5)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        result = {}

        def run():
            result["code"] = fp2_debug.run_bridge(client, f"127.0.0.1:{port}")

        with contextlib.redirect_stderr(io.StringIO()), mock.patch.object(fp2_debug.socket, "create_server", create_server):
            bridge = threading.Thread(target=run)
            bridge.start()
            deadline = time.monotonic() + 5
            while True:
                try:
                    first = socket.create_connection(("127.0.0.1", port), timeout=5)
                    break
                except ConnectionRefusedError:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(0.05)
            self.assertTrue(first.recv(200).startswith(b"# FP2 debug port bridge"))
            first.sendall(b"STATUS\n")  # the bridge's recv on it raises
            time.sleep(0.3)
            first.close()
            with socket.create_connection(("127.0.0.1", port), timeout=5) as second:
                self.assertTrue(second.recv(200).startswith(b"# FP2 debug port bridge"))
                second.sendall(b"QUIT\n")  # the mock device then closes
                bridge.join(5)
        self.assertFalse(bridge.is_alive())
        self.assertEqual(result.get("code"), 1)
        client.close()
        dev.join(5)


class FormatTest(unittest.TestCase):
    def test_legacy_lines(self):
        self.assertEqual(fp2_debug.legacy_line({"t": 7, "type": "rx", "hex": "5501ab"}), "RX t=7 55 01 ab")
        self.assertEqual(fp2_debug.legacy_line({"t": 8, "type": "tx", "hex": "55"}), "TXLOG t=8 55")
        self.assertEqual(fp2_debug.legacy_line({"type": "ok", "cmd": "TX", "bytes": 4}), "OK TX 4 bytes")
        self.assertEqual(fp2_debug.legacy_line({"type": "ok", "cmd": "MODE", "mode": "RAW"}), "OK MODE RAW")
        self.assertEqual(fp2_debug.legacy_line({"type": "error", "msg": "commands are off"}), "ERR commands are off")
        self.assertEqual(fp2_debug.legacy_line({"type": "temp", "c": 52}), '{"type":"temp","c":52}')

    def test_keys(self):
        self.assertEqual(fp2_debug.decode_key(KEY_B64 + "\n"), KEY)
        for bad in ("not base64!", base64.b64encode(b"short").decode()):
            with self.assertRaises(fp2_debug.DebugPortError):
                fp2_debug.decode_key(bad)
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
            f.write("wifi_ssid: x\napi_encryption_key: \"%s\"  # the API key\n" % KEY_B64)
        try:
            self.assertEqual(fp2_debug.key_from_secrets(f.name, "api_encryption_key"), KEY_B64)
            with self.assertRaises(fp2_debug.DebugPortError):
                fp2_debug.key_from_secrets(f.name, "missing")
        finally:
            os.unlink(f.name)


if __name__ == "__main__":
    unittest.main()
