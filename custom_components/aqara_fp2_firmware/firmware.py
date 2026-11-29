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


def one_radar_build_behind(version: str | None) -> str | None:
    """'1.3.6_0003.0100' -> '1.3.6_0003.0099': same ESP32 app, radar one build older."""
    match = re.fullmatch(r"(.*_\d+\.)(\d+)", (version or "").strip())
    if not match or int(match.group(2)) <= 1:
        return None
    width = len(match.group(2))
    return f"{match.group(1)}{int(match.group(2)) - 1:0{width}d}"


def radar_build_from_name(name: str) -> int | None:
    """The build from a radar file name: 100 from '..._radar_V0100_...bin'."""
    match = re.search(r"radar_V(\d{1,4})(?:\D|$)", name)
    return int(match.group(1)) if match else None


def released_from_name(name: str) -> int | None:
    """Aqara file names start with the upload time, '20250923130946_...' (UTC
    assumed); returned in milliseconds like the cloud's releaseDate."""
    match = re.match(r"(\d{14})_", name)
    if not match:
        return None
    try:
        when = datetime.strptime(match.group(1), "%Y%m%d%H%M%S").replace(tzinfo=UTC)
    except ValueError:
        return None
    return int(when.timestamp() * 1000)


def md5_hint_from_name(name: str) -> str | None:
    """Aqara radar file names end with the MD5's last 6 hex digits
    ('..._445ED8.bin'); None if the name has no such suffix."""
    match = re.search(r"_([0-9A-Fa-f]{6})\.bin$", name)
    return match.group(1).lower() if match else None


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
