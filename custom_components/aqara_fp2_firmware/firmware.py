"""FP2 radar firmware: version parsing, image checks and the ESPHome manifest.

No Home Assistant imports, so it can be tested on its own.
"""

from __future__ import annotations

import re
import zlib
from datetime import UTC, datetime
from typing import Any

from .const import FP2_MODEL, RELEASE_NOTES_URL

TRAILER_MARKER = b"www.aqara.com"


def radar_build(version: str | None) -> int | None:
    """The radar build from an Aqara version: 100 from '1.3.6_0003.0100'."""
    if not version:
        return None
    match = re.search(r"_\d+\.(\d+)$", version.strip())
    return int(match.group(1)) if match else None


def check_radar_image(data: bytes) -> str | None:
    """Return why `data` isn't a complete FP2 radar image, or None if it is.

    The same checks as the ESPHome component: a TI MSTR container at the
    start, and a trailer of 'www.aqara.com' plus a little-endian CRC32 of
    everything before the CRC (docs/radar-ota.md#configuration).
    """
    if len(data) < 1024 + len(TRAILER_MARKER) + 4:
        return f"too small ({len(data)} bytes)"
    if data[:4] != b"MSTR":
        return f"no MSTR header (starts {data[:4].hex()})"
    if data[-17:-4] != TRAILER_MARKER:
        return "no www.aqara.com trailer"
    stored = int.from_bytes(data[-4:], "little")
    computed = zlib.crc32(data[:-4]) & 0xFFFFFFFF
    if stored != computed:
        return f"trailer CRC32 mismatch (file {stored:08X}, computed {computed:08X})"
    return None


def build_manifest(offer: dict[str, Any], file_url: str) -> dict[str, Any]:
    """The manifest the component's radar_firmware_update entity reads."""
    released = ""
    if offer.get("released"):
        try:
            released = datetime.fromtimestamp(int(offer["released"]) / 1000, UTC).strftime(
                " (released %Y-%m-%d)"
            )
        except (TypeError, ValueError, OverflowError, OSError):
            released = ""
    log = " ".join(str(offer.get("update_log") or "").split())
    summary = f"Radar build {offer['build']} from Aqara{released}."
    if log:
        summary += f" Aqara's notes: {log}"
    if len(summary) > 250:
        summary = summary[:247] + "..."
    return {
        "model": FP2_MODEL,
        "source": "Aqara cloud, via the Aqara FP2 Firmware integration",
        "radar": {
            "version": offer["build"],
            "aqara_version": offer.get("aqara_version"),
            "title": "Aqara FP2 radar firmware",
            "summary": summary,
            "url": file_url,
            "size": offer["size"],
            "md5": offer["md5"],
            "release_url": RELEASE_NOTES_URL,
        },
    }
