"""Synthetic ESP32 images and test key material (no Aqara values)."""

from __future__ import annotations

import hashlib
import struct
import sys
import zlib
from functools import reduce
from operator import xor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fp2migrate import espimage, stock  # noqa: E402

TEST_KEY = bytes(range(16))
TEST_IV = bytes(range(16, 32))
TEST_HASHES = {
    "KEY_SHA256": hashlib.sha256(TEST_KEY).digest(),
    "IV_SHA256": hashlib.sha256(TEST_IV).digest(),
}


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


def app_desc(project: bytes = b"test", version: bytes = b"1.0", idf: bytes = b"v5.5.6") -> bytes:
    d = bytearray(256)
    struct.pack_into("<I", d, 0, 0xABCD5432)
    d[16:16 + len(version)] = version
    d[48:48 + len(project)] = project
    d[112:112 + len(idf)] = idf
    return bytes(d)


def canary_settings(ssid: bytes = b"fp2-migrate", psk: bytes = b"") -> bytes:
    return espimage.CANARY_MAGIC + ssid.ljust(33, b"\0") + psk.ljust(65, b"\0")


def make_stock_app(version: bytes = b"1.3.6") -> bytes:
    return make_image(
        [(0x3F400020, app_desc(b"aqara", version, b"v4.4.6") + b"\x55" * 64 + TEST_KEY + b"\x66" * 7 + TEST_IV)]
    )


def make_canary_image(extra_bytes: int = 32768) -> bytes:
    return make_image(
        [
            (0x3F400020, app_desc(b"fp2_backup_canary", b"0.3") + canary_settings()),
            (0x40080000, bytes(i & 0xFF for i in range(extra_bytes))),
        ]
    )


def make_bootstrap_image(extra_bytes: int = 40960) -> bytes:
    return make_image(
        [
            (0x3F400020, app_desc(b"esphome", b"2026.11.1")),
            (0x40080000, bytes((i * 7) & 0xFF for i in range(extra_bytes))),
        ]
    )


def table_entry(label: bytes, ptype: int, subtype: int, offset: int, size: int) -> bytes:
    return struct.pack("<HBBII", stock.TABLE_MAGIC, ptype, subtype, offset, size) + label.ljust(16, b"\0") + bytes(4)


def otadata_entry(seq: int) -> bytes:
    return struct.pack("<I20xII", seq, 0, zlib.crc32(struct.pack("<I", seq), 0xFFFFFFFF))


def make_stock_flash_16mb(fw1: bytes | None = None, fw2: bytes = b"", seq: int = 2) -> bytes:
    """Realistic 16 MB stock FP2 flash image (bootloader, partition table, otadata, app slots, fctry)."""
    if fw1 is None:
        fw1 = make_stock_app()
    f = bytearray(b"\xff" * stock.FLASH_SIZE)
    f[0x1000:0x1010] = b"FAKE-BOOTLOADER!"
    table = b"".join(
        [
            table_entry(b"nvs", 1, 2, 0x9000, 0x8000),
            table_entry(b"otadata", 1, 0, 0x11000, 0x2000),
            table_entry(b"phy_init", 1, 1, 0x13000, 0x1000),
            table_entry(b"aqara_fw1", 0, 0x10, 0x20000, 0x200000),
            table_entry(b"aqara_fw2", 0, 0x11, 0x220000, 0x200000),
            table_entry(b"test", 1, 0x99, 0x420000, 0x13000),
            table_entry(b"mcu_ota", 1, 0x80, 0x433000, 0x400000),
            table_entry(b"fctry", 1, 0xFE, 0x833000, 0x6000),
        ]
    )
    f[0x8000:0x8000 + len(table)] = table
    f[0x11000:0x11000 + 32] = otadata_entry(seq)
    f[0x20000:0x20000 + len(fw1)] = fw1
    if fw2:
        f[0x220000:0x220000 + len(fw2)] = fw2
    f[0x833000:0x833040] = b"FCTRY-HOMEKIT-CALIBRATION-DATA" + b"\x42" * 34
    return bytes(f)
