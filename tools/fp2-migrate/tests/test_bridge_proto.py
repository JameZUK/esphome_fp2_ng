"""Unit tests for ESP32 bridge binary wire protocol framing, CRC32, resync, and payload codecs."""

from __future__ import annotations

import struct
import unittest

from helpers import TEST_KEY  # noqa: F401 - ensures repo root on sys.path

from fp2migrate import bridge_proto as proto


class BridgeProtoTest(unittest.TestCase):
    def test_crc32_known_vectors(self):
        self.assertEqual(proto.crc32(b"123456789"), 0xCBF43926)
        self.assertEqual(proto.crc32(b""), 0)

    def test_golden_vector_matches_c_implementation(self):
        raw = proto.encode_frame(proto.MsgType.CMD_PING, 0x0201, bytes([0x01, 0x02, 0x03, 0xFE, 0xFF]))
        self.assertEqual(raw.hex(), "a55a010101020500010203feff5745bf70")

    def test_parser_resyncs_through_boot_logs_and_corrupt_frames(self):
        f1 = proto.encode_frame(proto.MsgType.CMD_PING, 11, b"ping-1")
        f2 = proto.encode_frame(proto.MsgType.MSG_STREAM_DATA, 0, b"\xa5\x5a\x01\x99\xff")
        corrupt = bytearray(f1)
        corrupt[-1] ^= 0xAA
        bad_len_hdr = b"\xa5\x5a\x01\x01\x00\x00\xff\xff"

        stream = b"ets Jun  8 2016 00:22:57\r\n" + bytes(corrupt) + f1 + bad_len_hdr + f2
        parser = proto.FrameParser()
        out: list[proto.Frame] = []
        for b in stream:
            out.extend(parser.feed(bytes([b])))

        self.assertEqual(len(out), 2)
        self.assertEqual(out[0], proto.Frame(proto.MsgType.CMD_PING, 11, b"ping-1"))
        self.assertEqual(out[1], proto.Frame(proto.MsgType.MSG_STREAM_DATA, 0, b"\xa5\x5a\x01\x99\xff"))
        self.assertGreaterEqual(parser.bad_crc_count, 1)
        self.assertGreater(parser.dropped_bytes, 0)

    def test_encode_rejects_oversized_payload(self):
        with self.assertRaisesRegex(ValueError, "payload too large"):
            proto.encode_frame(proto.MsgType.CMD_PING, 1, b"x" * (proto.MAX_PAYLOAD + 1))

    def test_payload_codecs_roundtrip(self):
        raw_scan = struct.pack("<H", 2)
        raw_scan += bytes.fromhex("aabbccddeeff") + struct.pack("<BbBB", 6, -45, 0, 9) + b'Bob"s\\AP!'
        raw_scan += bytes.fromhex("112233445566") + struct.pack("<BbBB", 11, -82, 3, 4) + b"Home"
        entries = proto.decode_wifi_scan(raw_scan)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].ssid, 'Bob"s\\AP!')
        self.assertEqual(entries[0].channel, 6)
        self.assertEqual(entries[0].rssi, -45)
        self.assertEqual(entries[0].bssid, "aa:bb:cc:dd:ee:ff")

        raw_sta = bytes([1]) + bytes.fromhex("54ef44aabbcc") + proto.ipv4_to_bytes("10.42.0.25") + struct.pack("<b", -39)
        stations = proto.decode_ap_stations(raw_sta)
        self.assertEqual(stations, [proto.StationInfo(mac="54:ef:44:aa:bb:cc", ip="10.42.0.25", rssi=-39)])

        self.assertGreater(len(proto.encode_sta_connect("lumi-motion-agl001_miap1234", "")), 4)
        with self.assertRaises(ValueError):
            proto.encode_ap_start("ok", "short")
        with self.assertRaises(ValueError):
            proto.encode_sta_connect("", "")


if __name__ == "__main__":
    unittest.main()
