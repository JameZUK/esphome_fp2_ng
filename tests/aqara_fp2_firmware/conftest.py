"""Fixtures for the Aqara FP2 Firmware integration tests.

Run from the repo root with pytest-homeassistant-custom-component installed:
    pytest tests/aqara_fp2_firmware
"""

from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
RADAR_IMAGE = REPO / "backup" / "radar_firmware.bin"


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    """Let Home Assistant load custom_components/ from the repo."""
    yield


@pytest.fixture
def radar_image() -> bytes:
    return RADAR_IMAGE.read_bytes()
