"""Polling, keeping the radar image and writing the manifest."""

import hashlib
import json
from pathlib import Path

from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.aqara_fp2_firmware.const import (
    CONF_DIDS,
    CONF_PASSWORD_MD5,
    CONF_REGION,
    CONF_TOKEN,
    CONF_USER_ID,
    DOMAIN,
    FILES_DIR,
    FIRMWARE_PATH,
    LOGIN_PATH,
    MANIFEST_FILE,
)
from homeassistant.const import CONF_USERNAME
from homeassistant.core import HomeAssistant
from homeassistant.core_config import async_process_ha_core_config

HOST = "https://rpc-ger.aqara.com"
CDN = "https://cdn.aqara.com/cdn/opencloud-product/x/20250923130946_lumi.motion.agl001_radar_V0100_20250920_445ED8.bin"


def firmware_reply(image: bytes, md5: str | None = None) -> dict:
    return {
        "code": 0,
        "result": [
            {"firmwareType": "main", "did": "lumi1.bbbb", "deviceName": "Old", "deviceOnline": 0,
             "firmwareVersion": "1.3.3_0002.0099", "upgradeFirmware": {}},
            {"firmwareType": "zigbee", "did": "lumi1.bbbb", "deviceName": "Old", "deviceOnline": 0,
             "firmwareVersion": "1.3.3_0002.0099",
             "upgradeFirmware": {"firmwareVersion": "1.3.6_0003.0100", "downloadUrl": CDN,
                                 "fileSize": len(image), "firmwareMD5": md5 or hashlib.md5(image).hexdigest(),
                                 "releaseDate": 1758604186000, "updateLog": "Fix known issues"}},
        ],
    }


def make_entry() -> MockConfigEntry:
    return MockConfigEntry(
        domain=DOMAIN,
        unique_id="EU_7",
        title="Aqara test",
        data={CONF_REGION: "EU", CONF_USERNAME: "me@example.com",
              CONF_PASSWORD_MD5: hashlib.md5(b"pw").hexdigest(), CONF_USER_ID: "7", CONF_TOKEN: "tok"},
        options={CONF_DIDS: ["lumi1.bbbb"]},
    )


async def setup(hass: HomeAssistant, entry: MockConfigEntry, config_dir: Path) -> None:
    hass.config.config_dir = str(config_dir)  # the harness shares one config dir between tests
    await async_process_ha_core_config(hass, {"internal_url": "http://192.168.4.2:8123"})
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()


def sensor_state(hass: HomeAssistant):
    states = hass.states.async_all("sensor")
    assert len(states) == 1
    return states[0]


async def test_keeps_offered_radar_image(hass: HomeAssistant, aioclient_mock, radar_image: bytes, tmp_path: Path) -> None:
    aioclient_mock.get(HOST + FIRMWARE_PATH, json=firmware_reply(radar_image))
    aioclient_mock.get(CDN, content=radar_image)
    await setup(hass, make_entry(), tmp_path)

    files = Path(hass.config.path(FILES_DIR))
    kept = files / Path(CDN).name
    assert kept.read_bytes() == radar_image
    manifest = json.loads((files / MANIFEST_FILE).read_text())
    radar = manifest["radar"]
    assert radar["version"] == 100
    assert radar["url"] == f"http://192.168.4.2:8123/aqara_fp2_firmware/{kept.name}"
    assert radar["md5"] == hashlib.md5(radar_image).hexdigest()
    assert radar["size"] == len(radar_image)

    state = sensor_state(hass)
    assert state.state == "100"
    assert state.attributes["manifest_url"] == "http://192.168.4.2:8123/aqara_fp2_firmware/radar_manifest.json"
    assert state.attributes["devices"]["lumi1.bbbb"]["offered"] == {"zigbee": "1.3.6_0003.0100"}


async def test_keeps_image_after_offer_disappears(hass: HomeAssistant, aioclient_mock, radar_image: bytes, tmp_path: Path) -> None:
    aioclient_mock.get(HOST + FIRMWARE_PATH, json=firmware_reply(radar_image))
    aioclient_mock.get(CDN, content=radar_image)
    entry = make_entry()
    await setup(hass, entry, tmp_path)

    aioclient_mock.clear_requests()
    aioclient_mock.get(HOST + FIRMWARE_PATH, json={"code": 0, "result": [
        {"firmwareType": "zigbee", "did": "lumi1.bbbb", "firmwareVersion": "1.3.6_0003.0100", "upgradeFirmware": {}}]})
    await entry.runtime_data.async_refresh()
    await hass.async_block_till_done()
    assert sensor_state(hass).state == "100"
    assert not any(call[1].host == "cdn.aqara.com" for call in aioclient_mock.mock_calls)


async def test_bad_md5_is_not_kept(hass: HomeAssistant, aioclient_mock, radar_image: bytes, tmp_path: Path) -> None:
    aioclient_mock.get(HOST + FIRMWARE_PATH, json=firmware_reply(radar_image, md5="0" * 32))
    aioclient_mock.get(CDN, content=radar_image)
    await setup(hass, make_entry(), tmp_path)
    files = Path(hass.config.path(FILES_DIR))
    assert not (files / MANIFEST_FILE).exists()
    state = sensor_state(hass)
    assert state.state == "unknown"
    assert "MD5" in state.attributes["last_error"]


async def test_relogin_on_expired_token(hass: HomeAssistant, aioclient_mock, radar_image: bytes, tmp_path: Path) -> None:
    calls = {"n": 0}

    async def firmware(method, url, data):
        from pytest_homeassistant_custom_component.test_util.aiohttp import AiohttpClientMockResponse
        calls["n"] += 1
        if calls["n"] == 1:
            return AiohttpClientMockResponse(method, url, json={"code": 108, "message": "expired"})
        return AiohttpClientMockResponse(method, url, json=firmware_reply(radar_image))

    aioclient_mock.get(HOST + FIRMWARE_PATH, side_effect=firmware)
    aioclient_mock.post(HOST + LOGIN_PATH, json={"code": 0, "result": {"userId": 7, "token": "new"}})
    aioclient_mock.get(CDN, content=radar_image)
    entry = make_entry()
    await setup(hass, entry, tmp_path)
    assert entry.data[CONF_TOKEN] == "new"
    assert sensor_state(hass).state == "100"
