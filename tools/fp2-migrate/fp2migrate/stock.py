"""Aqara's stock FP2 app, for going back to stock over the air.

A unit migrated with fp2-migrate keeps Aqara's bootloader, partition table
and fctry; only its app slots hold ESPHome. ESPHome's own OTA writes any valid
ESP32 app into the spare slot and boots it, so the stock app can go back the
way ESPHome updates arrive (esphome_ota.py). This module finds that app in an
image file or a 16 MB flash backup, trims it to its real length and checks it
is the FP2's stock app before anything is sent.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

from . import espimage, keys

FLASH_SIZE = 0x1000000
TABLE_OFFSET = 0x8000
TABLE_ENTRY = 32
TABLE_MAGIC = 0x50AA  # bytes AA 50, little-endian
TYPE_APP, TYPE_DATA = 0, 1
SUBTYPE_OTADATA = 0
SUBTYPE_OTA_0 = 0x10
STOCK_PROJECT = "aqara"


class StockImageError(Exception):
    """No usable stock app in what was given."""


@dataclass(frozen=True)
class Partition:
    label: str
    type: int
    subtype: int
    offset: int
    size: int


@dataclass(frozen=True)
class StockApp:
    image: bytes
    source: str
    info: espimage.ImageInfo


def partitions(flash: bytes) -> list[Partition]:
    """The partition table of a flash image (ESP-IDF layout, at 0x8000)."""
    out = []
    for off in range(TABLE_OFFSET, TABLE_OFFSET + 0xC00, TABLE_ENTRY):
        magic, ptype, subtype, offset, size = struct.unpack_from("<HBBII", flash, off)
        if magic != TABLE_MAGIC:
            break
        label = flash[off + 12:off + 28].split(b"\0")[0].decode("ascii", "replace")
        out.append(Partition(label, ptype, subtype, offset, size))
    return out


def boot_slot(flash: bytes, parts: list[Partition]) -> int | None:
    """The OTA slot otadata selects (0 or 1), or None if it selects none.

    Each of otadata's two sectors starts with {ota_seq, label[20], state, crc}
    where crc = esp_rom_crc32_le(UINT32_MAX, &ota_seq, 4), which is zlib's
    CRC-32 started from 0xFFFFFFFF. The valid entry with the higher ota_seq
    wins and selects slot (ota_seq - 1) % number of OTA slots.
    """
    data = next((p for p in parts if p.type == TYPE_DATA and p.subtype == SUBTYPE_OTADATA), None)
    slots = [p for p in parts if p.type == TYPE_APP and SUBTYPE_OTA_0 <= p.subtype < SUBTYPE_OTA_0 + 16]
    if data is None or not slots:
        return None
    best = None
    for sector in (data.offset, data.offset + 0x1000):
        seq, _state, crc = struct.unpack_from("<I20xII", flash, sector)
        if seq in (0, 0xFFFFFFFF) or crc != zlib.crc32(struct.pack("<I", seq), 0xFFFFFFFF):
            continue
        best = seq if best is None else max(best, seq)
    return None if best is None else (best - 1) % len(slots)


def trim(img: bytes) -> bytes:
    """The image without the erased flash after it (a partition dump is 2 MB)."""
    chk_off, _ = espimage._layout(img)
    end = chk_off + 1 + (32 if img[23] else 0)
    if end > len(img):
        raise StockImageError("image truncated before its checksum")
    return img[:end]


def check(img: bytes, source: str) -> StockApp:
    """Verify an Aqara FP2 stock app: a valid ESP32 image (chip, checksum,
    SHA-256), project "aqara", and Aqara's FP2 key inside, which only the FP2
    app carries."""
    img = trim(img)
    try:
        info = espimage.inspect(img)
    except espimage.ImageError as err:
        raise StockImageError(f"{source}: {err}") from err
    if info.project != STOCK_PROJECT:
        raise StockImageError(f"{source} is project '{info.project}', not Aqara's stock app")
    try:
        keys.find_keys(img, source)
    except keys.KeySourceError as err:
        raise StockImageError(f"{source} isn't the FP2's stock app: Aqara's FP2 key isn't in it") from err
    return StockApp(img, source, info)


def from_flash(flash: bytes, source: str) -> StockApp:
    """The stock app in a 16 MB flash backup: the slot otadata boots if it holds
    the stock app, else whichever slot does. (An fp2-migrate backup keeps
    otadata as found, so it points at the backup canary's slot.)"""
    parts = partitions(flash)
    slots = [p for p in parts if p.type == TYPE_APP and SUBTYPE_OTA_0 <= p.subtype < SUBTYPE_OTA_0 + 16]
    if not slots:
        raise StockImageError(f"{source}: no app slots in its partition table")
    booted = boot_slot(flash, parts)
    order = sorted(range(len(slots)), key=lambda i: i != booted)
    problems = []
    for i in order:
        p = slots[i]
        img = flash[p.offset:p.offset + p.size]
        if img[:1] != bytes([espimage.MAGIC]):
            problems.append(f"{p.label}: empty")
            continue
        try:
            return check(img, f"{source} ({p.label} at 0x{p.offset:x})")
        except StockImageError as err:
            problems.append(str(err))
    raise StockImageError(f"{source} has no stock app: " + "; ".join(problems))


def from_bytes(data: bytes, source: str) -> StockApp:
    """An app image (a partition dump is fine) or a 16 MB flash backup."""
    if data[:1] == bytes([espimage.MAGIC]):
        return check(data, source)
    if len(data) == FLASH_SIZE:
        return from_flash(data, source)
    raise StockImageError(f"{source} is neither an ESP32 app image nor a 16 MB flash backup")
