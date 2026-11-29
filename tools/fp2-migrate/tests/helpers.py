"""Synthetic ESP32 images and test key material (no Aqara values)."""

from __future__ import annotations

import hashlib
import struct
import sys
from functools import reduce
from operator import xor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fp2migrate import espimage  # noqa: E402

TEST_KEY = bytes(range(16))
TEST_IV = bytes(range(16, 32))


def make_image(segments: list[tuple[int, bytes]], chip_id: int = 0, min_rev: int = 0, max_rev: int = 399,
               hash_appended: bool = True, spi: int = 2, size_freq: int = 0x40) -> bytes:
    """A valid ESP32 app image (esptool layout) from (load address, data) segments."""
    hdr = bytes([espimage.MAGIC, len(segments), spi, size_freq]) + struct.pack("<I", 0x40080000)
    ext = bytes([0xEE, 0, 0, 0]) + struct.pack("<HBHH", chip_id, 0, min_rev, max_rev) + bytes(4) + bytes([int(hash_appended)])
    body = bytearray(hdr + ext)
    for addr, data in segments:
        body += struct.pack("<II", addr, len(data)) + data
    body += bytes(15 - len(body) % 16)
    body += bytes([reduce(xor, b"".join(d for _, d in segments), 0xEF)])
    if hash_appended:
        body += hashlib.sha256(bytes(body)).digest()
    return bytes(body)


def app_desc(project: bytes = b"test", version: bytes = b"1.0") -> bytes:
    d = bytearray(256)
    struct.pack_into("<I", d, 0, 0xABCD5432)
    d[16:16 + len(version)] = version
    d[48:48 + len(project)] = project
    return bytes(d)


def canary_settings(ssid: bytes = b"fp2-migrate", psk: bytes = b"") -> bytes:
    return espimage.CANARY_MAGIC + ssid.ljust(33, b"\0") + psk.ljust(65, b"\0")
