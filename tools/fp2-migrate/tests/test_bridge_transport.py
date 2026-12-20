"""Tests for BridgeTransport RPC, baud upgrade, multiplexed TCP streams, and credit flow control."""

from __future__ import annotations

import hashlib
import queue
import struct
import threading
import time
import unittest

from fake_bridge import FakeESP32SerialBridge
from helpers import TEST_IV, TEST_KEY

from fp2migrate import bridge_proto as proto
from fp2migrate.bridge_net import ESP32Wifi
from fp2migrate.bridge_transport import BridgeTransport
from fp2migrate.keys import SharedKeys

KEYS = SharedKeys(TEST_KEY, TEST_IV, "test")


class _ScriptedSerial:
    """Minimal in-memory serial double for deterministic wire-level transport tests."""

    def __init__(self, on_tx=None) -> None:
        self.baudrate = 115200
        self._rx: queue.Queue[bytes] = queue.Queue()
        self._closed = False
        self._on_tx = on_tx
        self.tx_frames: list[proto.Frame] = []
        self._tx_parser = proto.FrameParser()

    def push_rx(self, data: bytes) -> None:
        self._rx.put(data)

    def read(self, size: int = 1) -> bytes:
        del size
        if self._closed:
            return b""
        try:
            return self._rx.get(timeout=0.05)
        except queue.Empty:
            return b""

    def write(self, data: bytes) -> int:
        raw = bytes(data)
        for frame in self._tx_parser.feed(raw):
            self.tx_frames.append(frame)
            if self._on_tx is not None:
                self._on_tx(frame, self)
        return len(raw)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        self._closed = True
        self._rx.put(b"")


class BridgeTransportTest(unittest.TestCase):
    def test_handshake_ignores_rom_boot_noise_and_upgrades_baud(self):
        bridge = FakeESP32SerialBridge(KEYS, b"\xff" * 65536, inject_boot_noise=True)
        transport = BridgeTransport(bridge.serial_handle)
        try:
            info = transport.handshake(target_baud=921600)
            self.assertEqual(info.chip_name, "esp32s3")
            self.assertEqual(info.fw_version, "1.0.0")
            self.assertEqual(info.baud, 921600)
            self.assertEqual(bridge.baud, 921600)
            self.assertEqual(transport.ping(b"check"), b"check")
        finally:
            transport.close()

    def test_bidirectional_credit_flow_control_backpressure(self):
        """Transfer 256 KB in both directions through a tiny 4 KB ESP32 window without dropping a byte."""
        bridge = FakeESP32SerialBridge(KEYS, b"\xff" * 65536, esp_rx_window=4096, inject_boot_noise=False)
        transport = BridgeTransport(bridge.serial_handle)
        try:
            transport.handshake(target_baud=None)
            lid, port, accept_q = transport.tcp_listen("10.42.0.1", 9000, host_rx_window=8192)
            self.assertEqual(port, 9000)

            peer_stream = bridge._open_inbound_stream(9000, "10.42.0.50", 55555)
            host_stream = accept_q.get(timeout=5.0)
            self.assertIsNotNone(host_stream)
            assert host_stream is not None
            self.assertEqual(host_stream.peer_addr, ("10.42.0.50", 55555))

            host_to_peer_data = bytes((i * 13) & 0xFF for i in range(262144))
            peer_to_host_data = bytes((i * 29 + 7) & 0xFF for i in range(262144))
            peer_received = bytearray()
            host_received = bytearray()
            errors: list[Exception] = []

            def peer_reader() -> None:
                try:
                    peer_received.extend(peer_stream.read_until_host_eof(timeout=15.0))
                except Exception as err:
                    errors.append(err)

            def peer_writer() -> None:
                try:
                    peer_stream.send_to_host(peer_to_host_data, timeout=15.0)
                    peer_stream.close_peer()
                except Exception as err:
                    errors.append(err)

            def host_writer() -> None:
                try:
                    host_stream.sendall(host_to_peer_data)
                    host_stream.shutdown()
                except Exception as err:
                    errors.append(err)

            threads = [
                threading.Thread(target=peer_reader),
                threading.Thread(target=peer_writer),
                threading.Thread(target=host_writer),
            ]
            for t in threads:
                t.start()

            while True:
                chunk = host_stream.recv(4096)
                if not chunk:
                    break
                host_received.extend(chunk)

            for t in threads:
                t.join(timeout=15.0)
                self.assertFalse(t.is_alive())

            self.assertEqual(errors, [])
            self.assertEqual(hashlib.sha256(peer_received).digest(), hashlib.sha256(host_to_peer_data).digest())
            self.assertEqual(hashlib.sha256(host_received).digest(), hashlib.sha256(peer_to_host_data).digest())

            host_stream.close()
            transport.tcp_unlisten(lid)
        finally:
            transport.close()

    def test_reset_tears_down_ap_and_listeners(self):
        bridge = FakeESP32SerialBridge(KEYS, b"\xff" * 65536)
        transport = BridgeTransport(bridge.serial_handle)
        try:
            transport.handshake(target_baud=None)
            transport.ap_start("fp2-migrate-test", "password1234", channel=6)
            self.assertEqual(bridge.ap_ssid, "fp2-migrate-test")
            lid, _, _ = transport.tcp_listen("10.42.0.1", 5050)
            self.assertGreater(lid, 0)
            transport.reset()
            self.assertIsNone(bridge.ap_ssid)
            self.assertGreaterEqual(bridge.reset_count, 1)
        finally:
            transport.close()

    def test_tcp_connect_preserves_immediate_server_first_data(self):
        """Server-first STREAM_DATA coalesced directly after TCP_CONNECT RESP_OK must not be dropped."""
        banner = b"220 server-first greeting\r\n"

        def on_tx(frame: proto.Frame, ser: _ScriptedSerial) -> None:
            if frame.msg_type == proto.MsgType.CMD_TCP_CONNECT:
                sid = 42
                resp = proto.encode_frame(proto.MsgType.RESP_OK, frame.seq, struct.pack("<HI", sid, 8192))
                data_frame = proto.encode_frame(
                    proto.MsgType.MSG_STREAM_DATA, 0, struct.pack("<H", sid) + banner
                )
                fin_frame = proto.encode_frame(
                    proto.MsgType.MSG_STREAM_CLOSE, 0, struct.pack("<HB", sid, proto.CLOSE_FIN)
                )
                # Deliver RESP_OK + immediate STREAM_DATA + FIN in one single serial read chunk.
                ser.push_rx(resp + data_frame + fin_frame)

        ser = _ScriptedSerial(on_tx=on_tx)
        transport = BridgeTransport(ser)
        try:
            for _ in range(20):
                st = transport.tcp_connect("10.42.0.2", 25, timeout=2.0)
                received = bytearray()
                while True:
                    chunk = st.recv(1024)
                    if not chunk:
                        break
                    received.extend(chunk)
                self.assertEqual(bytes(received), banner)
                st.close()
        finally:
            transport.close()

    def test_stream_recv_raises_connection_reset_on_rst(self):
        """Peer RST raises ConnectionResetError after buffered bytes are drained."""

        def on_tx(frame: proto.Frame, ser: _ScriptedSerial) -> None:
            if frame.msg_type == proto.MsgType.CMD_TCP_CONNECT:
                sid = 7
                ser.push_rx(
                    proto.encode_frame(proto.MsgType.RESP_OK, frame.seq, struct.pack("<HI", sid, 8192))
                    + proto.encode_frame(proto.MsgType.MSG_STREAM_DATA, 0, struct.pack("<H", sid) + b"part")
                    + proto.encode_frame(proto.MsgType.MSG_STREAM_CLOSE, 0, struct.pack("<HB", sid, proto.CLOSE_RST))
                )

        ser = _ScriptedSerial(on_tx=on_tx)
        transport = BridgeTransport(ser)
        try:
            st = transport.tcp_connect("10.42.0.2", 80, timeout=2.0)
            self.assertEqual(st.recv(1024), b"part")
            with self.assertRaises(ConnectionResetError):
                st.recv(1024)
            st.close()
        finally:
            transport.close()

    def test_callback_exception_does_not_kill_reader_thread(self):
        """An exception inside on_sta_event or on_log must not terminate the RX reader thread."""

        def on_tx(frame: proto.Frame, ser: _ScriptedSerial) -> None:
            if frame.msg_type == proto.MsgType.CMD_PING:
                ser.push_rx(proto.encode_frame(proto.MsgType.RESP_OK, frame.seq, frame.payload))

        def bad_sta_cb(*_args):
            raise RuntimeError("boom in sta callback")

        ser = _ScriptedSerial(on_tx=on_tx)
        transport = BridgeTransport(ser, on_sta_event=bad_sta_cb)
        try:
            # Inject an event whose callback raises.
            ser.push_rx(proto.encode_frame(proto.MsgType.EVT_AP_STA_CONNECTED, 0, b"\xaa\xbb\xcc\xdd\xee\xff\x01"))
            # Reader thread must still be alive and answer subsequent RPCs.
            self.assertEqual(transport.ping(b"still-alive", timeout=2.0), b"still-alive")
        finally:
            transport.close()

    def test_unknown_listener_accept_sends_rst(self):
        """EVT_TCP_ACCEPT for an unknown listener sends CLOSE_RST to avoid leaking an ESP32 stream slot."""
        rst_seen = threading.Event()

        def on_tx(frame: proto.Frame, _ser: _ScriptedSerial) -> None:
            if frame.msg_type == proto.MsgType.MSG_STREAM_CLOSE and len(frame.payload) >= 3:
                sid, flags = struct.unpack_from("<HB", frame.payload, 0)
                if sid == 99 and (flags & proto.CLOSE_RST):
                    rst_seen.set()

        ser = _ScriptedSerial(on_tx=on_tx)
        transport = BridgeTransport(ser)
        try:
            # Listener 555 is unknown; stream 99 must be immediately reset.
            payload = struct.pack("<HH", 555, 99) + bytes([10, 42, 0, 5]) + struct.pack("<HI", 12345, 8192)
            ser.push_rx(proto.encode_frame(proto.MsgType.EVT_TCP_ACCEPT, 0, payload))
            self.assertTrue(rst_seen.wait(timeout=2.0), "expected CLOSE_RST for unknown listener accept")
        finally:
            transport.close()

    def test_unresponsive_bridge_cleanup_is_fast(self):
        """Teardown against an unresponsive bridge short-circuits after one timeout (< 3 s, not ~23 s)."""
        ser = _ScriptedSerial(on_tx=None)  # drops all TX, never replies
        transport = BridgeTransport(ser)
        wifi = ESP32Wifi(transport, own_transport=True)
        t0 = time.monotonic()
        try:
            transport.tcp_unlisten(1)
            transport.tcp_unlisten(2)
            wifi.down("hotspot")
            wifi.__exit__(None, None, None)
        finally:
            transport.close()
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 3.0, f"cleanup took {elapsed:.2f}s (expected < 3.0s)")

    def test_frame_drop_and_corruption_resyncs_and_detects_short_transfer(self):
        """A corrupted/dropped STREAM_DATA frame increments bad_crc_count, resyncs, and never silently matches."""
        part1 = b"A" * 512
        part2 = b"B" * 512  # will be corrupted on the wire
        part3 = b"C" * 512

        def on_tx(frame: proto.Frame, ser: _ScriptedSerial) -> None:
            if frame.msg_type == proto.MsgType.CMD_TCP_CONNECT:
                sid = 11
                f_ok = proto.encode_frame(proto.MsgType.RESP_OK, frame.seq, struct.pack("<HI", sid, 8192))
                f1 = proto.encode_frame(proto.MsgType.MSG_STREAM_DATA, 0, struct.pack("<H", sid) + part1)
                f2_bad = bytearray(proto.encode_frame(proto.MsgType.MSG_STREAM_DATA, 0, struct.pack("<H", sid) + part2))
                f2_bad[-1] ^= 0xFF  # flip CRC byte -> dropped by parser
                f3 = proto.encode_frame(proto.MsgType.MSG_STREAM_DATA, 0, struct.pack("<H", sid) + part3)
                f_fin = proto.encode_frame(proto.MsgType.MSG_STREAM_CLOSE, 0, struct.pack("<HB", sid, proto.CLOSE_FIN))
                ser.push_rx(f_ok + f1 + bytes(f2_bad) + f3 + f_fin)
            elif frame.msg_type == proto.MsgType.CMD_PING:
                ser.push_rx(proto.encode_frame(proto.MsgType.RESP_OK, frame.seq, frame.payload))

        ser = _ScriptedSerial(on_tx=on_tx)
        transport = BridgeTransport(ser)
        try:
            st = transport.tcp_connect("10.42.0.2", 80, timeout=2.0)
            got = bytearray()
            while True:
                chunk = st.recv(1024)
                if not chunk:
                    break
                got.extend(chunk)
            st.close()
            # Stream lost part2 (caught by upper-layer length/SHA-256), parser counted the bad CRC,
            # and resynchronized cleanly so part3 and subsequent RPCs still succeed.
            self.assertEqual(bytes(got), part1 + part3)
            self.assertGreaterEqual(transport._parser.bad_crc_count, 1)
            self.assertEqual(transport.ping(b"after-drop", timeout=2.0), b"after-drop")
        finally:
            transport.close()


class CrcHintTest(unittest.TestCase):
    """The CRC warning names the real option, and only suggests a baud rate where one applies."""

    def _warning_after_bad_frame(self, transport_type: int) -> str:
        bridge = FakeESP32SerialBridge(KEYS, b"\xff" * 4096,
                                       transport_type=transport_type, inject_boot_noise=False)
        transport = BridgeTransport(bridge.serial_handle)
        try:
            transport.handshake(target_baud=None)
            bad = bytearray(proto.encode_frame(proto.MsgType.RESP_OK, 0, b"x" * 16))
            bad[-1] ^= 0xFF
            with self.assertLogs("fp2migrate.bridge_transport", "WARNING") as logs:
                bridge._esp_to_host.write(bytes(bad))
                deadline = time.monotonic() + 2.0
                while transport._parser.bad_crc_count == 0 and time.monotonic() < deadline:
                    time.sleep(0.01)
                time.sleep(0.05)
            return "\n".join(logs.output)
        finally:
            transport.close()
            bridge.stop()

    def test_uart_suggests_a_lower_esp32_baud(self):
        msg = self._warning_after_bad_frame(proto.TRANSPORT_UART0)
        self.assertIn("CRC error", msg)
        self.assertIn("--esp32-baud", msg)
        self.assertNotIn("--baud ", msg)

    def test_native_usb_suggests_the_cable_not_a_baud_rate(self):
        msg = self._warning_after_bad_frame(proto.TRANSPORT_USB_SERIAL_JTAG)
        self.assertIn("CRC error", msg)
        self.assertNotIn("baud", msg)
        self.assertIn("cable", msg)


if __name__ == "__main__":
    unittest.main()
