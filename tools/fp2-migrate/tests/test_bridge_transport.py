"""Tests for BridgeTransport RPC, baud upgrade, multiplexed TCP streams, and credit flow control."""

from __future__ import annotations

import hashlib
import threading
import unittest

from fake_bridge import FakeESP32SerialBridge
from helpers import TEST_IV, TEST_KEY

from fp2migrate.bridge_transport import BridgeTransport
from fp2migrate.keys import SharedKeys

KEYS = SharedKeys(TEST_KEY, TEST_IV, "test")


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


if __name__ == "__main__":
    unittest.main()
