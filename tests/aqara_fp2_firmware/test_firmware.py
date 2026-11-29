"""Version parsing, image checks and the manifest."""

import zlib

from custom_components.aqara_fp2_firmware.firmware import (
    build_manifest,
    check_radar_image,
    md5_hint_from_name,
    one_radar_build_behind,
    released_from_name,
    radar_build,
    radar_build_from_name,
)


def test_radar_build() -> None:
    assert radar_build("1.3.6_0003.0100") == 100
    assert radar_build("1.3.3_0002.0099") == 99
    assert radar_build("4.5.70_0011") is None
    assert radar_build("") is None
    assert radar_build(None) is None


def test_check_radar_image(radar_image: bytes) -> None:
    assert check_radar_image(radar_image) is None
    assert "MSTR" in check_radar_image(b"XXXX" + radar_image[4:])
    assert "trailer" in check_radar_image(radar_image[:-1])
    flipped = bytearray(radar_image)
    flipped[5000] ^= 0xFF
    assert "CRC32" in check_radar_image(bytes(flipped))
    assert "too small" in check_radar_image(b"MSTR")


def test_check_radar_image_trailer_math() -> None:
    body = b"MSTR" + bytes(2000) + b"www.aqara.com"
    good = body + zlib.crc32(body).to_bytes(4, "little")
    assert check_radar_image(good) is None


def test_build_manifest() -> None:
    offer = {
        "build": 100,
        "aqara_version": "1.3.6_0003.0100",
        "file": "x.bin",
        "size": 2424849,
        "md5": "0" * 32,
        "released": 1758604186000,
        "update_log": "Fix   known\nissues",
    }
    manifest = build_manifest(offer, "http://ha:8123/aqara_fp2_firmware/x.bin")
    radar = manifest["radar"]
    assert radar["version"] == 100
    assert radar["url"] == "http://ha:8123/aqara_fp2_firmware/x.bin"
    assert radar["size"] == 2424849 and radar["md5"] == "0" * 32
    assert "released 2025-09-23" in radar["summary"]
    assert radar["summary"].endswith("Fix known issues")
    long = build_manifest({**offer, "update_log": "x" * 500}, "http://h/x")
    assert len(long["radar"]["summary"]) <= 250


def test_name_helpers() -> None:
    name = "20250923130946_lumi.motion.agl001_radar_V0100_20250920_445ED8.bin"
    assert radar_build_from_name(name) == 100
    assert md5_hint_from_name(name) == "445ed8"
    assert radar_build_from_name("20260430093908_lumi.motion.agl001.bin") is None
    assert md5_hint_from_name("20260430093908_lumi.motion.agl001.bin") is None


def test_one_radar_build_behind() -> None:
    assert one_radar_build_behind("1.3.6_0003.0100") == "1.3.6_0003.0099"
    assert one_radar_build_behind("1.2.4_0002.0066") == "1.2.4_0002.0065"
    assert one_radar_build_behind("1.3.6_0003.0001") is None
    assert one_radar_build_behind("4.5.70_0011") is None
    assert one_radar_build_behind(None) is None


def test_released_from_name() -> None:
    ms = released_from_name("20250923130946_lumi.motion.agl001_radar_V0100_20250920_445ED8.bin")
    assert ms == 1758632986000  # 2025-09-23 13:09:46 UTC
    assert released_from_name("radar.bin") is None
