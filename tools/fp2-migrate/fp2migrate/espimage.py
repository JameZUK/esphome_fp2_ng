"""ESP32 app images: check one before it is pushed, patch the backup
canary's settings block and re-sign the result.

Layout (esptool's image format): a 24-byte header, segments of
(load address, length, data), padding so that the checksum byte ends a
16-byte block, the checksum (0xEF XOR every segment byte), and, when the
header says so, a SHA-256 of everything before it. The stock bootloader and
the stock updater check both.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from functools import reduce
from operator import xor

MAGIC = 0xE9
CHIP_ESP32 = 0
MAX_APP = 0x200000  # stock app slot
FP2_CHIP_REV = 101  # ESP32 rev 1.1 (units seen so far)
SPI_MODES = {0: "QIO", 1: "QOUT", 2: "DIO", 3: "DOUT"}
SPI_FREQS = {0: "40 MHz", 1: "26 MHz", 2: "20 MHz", 0xF: "80 MHz"}
FLASH_SIZES = {0: "1 MB", 1: "2 MB", 2: "4 MB", 3: "8 MB", 4: "16 MB"}

CANARY_MAGIC = b"FP2MIGRATE-CFG-1"
CANARY_SSID_LEN = 33
CANARY_PSK_LEN = 65


class ImageError(Exception):
    """Not an image the stock updater and bootloader would accept."""


@dataclass
class ImageInfo:
    size: int
    segments: int
    spi_mode: str
    spi_freq: str
    flash_size: str
    min_rev: int
    max_rev: int
    hash_appended: bool
    project: str
    version: str
    idf: str

    def warnings(self) -> list[str]:
        out = []
        if self.spi_mode != "DIO" or self.spi_freq != "40 MHz":
            out.append(f"flash set to {self.spi_mode} {self.spi_freq}; the stock bootloader runs DIO 40 MHz")
        if self.flash_size != "16 MB":
            out.append(f"image says {self.flash_size} flash; the FP2 has 16 MB")
        return out


def _layout(img: bytes) -> tuple[int, list[tuple[int, int, int]]]:
    """(offset of the checksum byte, [(load addr, data offset, length)])."""
    if len(img) < 24 or img[0] != MAGIC:
        raise ImageError("not an ESP32 app image (no 0xE9 magic)")
    off, segs = 24, []
    for _ in range(img[1]):
        if off + 8 > len(img):
            raise ImageError("image truncated in a segment header")
        addr, length = struct.unpack_from("<II", img, off)
        if off + 8 + length > len(img):
            raise ImageError("image truncated in a segment")
        segs.append((addr, off + 8, length))
        off += 8 + length
    return off + (15 - off % 16), segs


def checksum(img: bytes, segs: list[tuple[int, int, int]]) -> int:
    return reduce(xor, b"".join(img[o:o + n] for _, o, n in segs), 0xEF)


def inspect(img: bytes) -> ImageInfo:
    """Parse and verify an image; raises ImageError if the FP2 would reject it."""
    chk_off, segs = _layout(img)
    if len(img) > MAX_APP:
        raise ImageError(f"{len(img)} bytes: larger than the 2 MB stock app slot")
    chip_id, _, min_rev, max_rev = struct.unpack_from("<HBHH", img, 12)
    hash_appended = bool(img[23])
    if chip_id != CHIP_ESP32:
        raise ImageError(f"built for chip id {chip_id}, not the ESP32")
    if not min_rev <= FP2_CHIP_REV <= max_rev:
        raise ImageError(f"chip revisions {min_rev}-{max_rev} exclude the FP2's ESP32 rev 1.1")
    if chk_off >= len(img) or img[chk_off] != checksum(img, segs):
        raise ImageError("checksum doesn't match")
    if hash_appended and img[chk_off + 1:chk_off + 33] != hashlib.sha256(img[:chk_off + 1]).digest():
        raise ImageError("appended SHA-256 doesn't match")
    desc = img[segs[0][1]:segs[0][1] + 256]
    if struct.unpack_from("<I", desc, 0)[0] == 0xABCD5432:
        version = desc[16:48].split(b"\0")[0].decode("ascii", "replace")
        project = desc[48:80].split(b"\0")[0].decode("ascii", "replace")
        idf = desc[112:144].split(b"\0")[0].decode("ascii", "replace")
    else:
        version = project = idf = "?"
    return ImageInfo(len(img), len(segs), SPI_MODES.get(img[2], str(img[2])),
                     SPI_FREQS.get(img[3] & 0xF, str(img[3] & 0xF)), FLASH_SIZES.get(img[3] >> 4, "?"),
                     min_rev, max_rev, hash_appended, project, version, idf)


def resign(img: bytes) -> bytes:
    """Recompute the checksum and the appended SHA-256 after a patch."""
    chk_off, segs = _layout(img)
    out = bytearray(img[:chk_off]) + bytes([checksum(img, segs)])
    if img[23]:
        out += hashlib.sha256(bytes(out)).digest()
    return bytes(out)


def patch_canary(img: bytes, ssid: str, psk: str) -> bytes:
    """Write the migration hotspot's SSID and password into the canary's
    settings block, then re-sign the image."""
    s, p = ssid.encode(), psk.encode()
    if not 1 <= len(s) < CANARY_SSID_LEN or len(p) >= CANARY_PSK_LEN or (p and len(p) < 8):
        raise ImageError("SSID must be 1-32 bytes and the password 8-64 bytes (or empty)")
    at = img.find(CANARY_MAGIC)
    if at < 0 or img.find(CANARY_MAGIC, at + 1) >= 0:
        raise ImageError("not a backup canary image (settings block missing or repeated)")
    _, segs = _layout(img)
    end = at + len(CANARY_MAGIC) + CANARY_SSID_LEN + CANARY_PSK_LEN
    if not any(o <= at and end <= o + n for _, o, n in segs):
        raise ImageError("canary settings block isn't inside one segment")
    out = bytearray(img)
    o = at + len(CANARY_MAGIC)
    out[o:o + CANARY_SSID_LEN] = s.ljust(CANARY_SSID_LEN, b"\0")
    o += CANARY_SSID_LEN
    out[o:o + CANARY_PSK_LEN] = p.ljust(CANARY_PSK_LEN, b"\0")
    return resign(bytes(out))
