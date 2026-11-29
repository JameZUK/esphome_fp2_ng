"""Fixtures for the Aqara FP2 integration tests.

Run from the repo root with pytest-homeassistant-custom-component installed:
    pytest tests/aqara_fp2
"""

from pathlib import Path
from unittest.mock import patch

import pytest

from homeassistant.core import HomeAssistant

REPO = Path(__file__).resolve().parents[2]
RADAR_IMAGE = REPO / "backup" / "radar_firmware.bin"


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    """Let Home Assistant load custom_components/ from the repo."""
    yield


@pytest.fixture(autouse=True)
def stub_heavy_dependencies(hass: HomeAssistant):
    """The integration depends on frontend and recorder. The frontend needs the
    hass_frontend package and the recorder a database, neither of which these
    tests use: mark both as loaded and skip the card's registration with the
    frontend (the card file is still served)."""
    hass.config.components.update({"frontend", "recorder"})
    with patch("homeassistant.components.frontend.add_extra_js_url") as add_js:
        yield add_js


@pytest.fixture
def radar_image() -> bytes:
    return RADAR_IMAGE.read_bytes()
