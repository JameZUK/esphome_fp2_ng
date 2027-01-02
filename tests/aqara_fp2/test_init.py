"""Polling, keeping the radar image and writing the manifest."""

import hashlib
import json
from pathlib import Path

from pytest_homeassistant_custom_component.common import MockConfigEntry

from unittest.mock import patch

import pytest

from custom_components.aqara_fp2.const import (
    CONF_DIDS,
    CONF_REPORT_DIDS,
    REPORT_VERSION_PATH,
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
FOLDER = "https://cdn.aqara.com/cdn/opencloud-product/x"
MAIN_URL = f"{FOLDER}/20260430093908_lumi.motion.agl001.bin"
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


def main_only_reply() -> dict:
    """What the cloud really sent for an offline FP2 still on app 1.3.3."""
    return {"code": 0, "result": [
        {"firmwareType": "main", "did": "lumi1.bbbb", "deviceName": "Old", "deviceOnline": 0,
         "firmwareVersion": "1.3.3_0002.0099",
         "upgradeFirmware": {"firmwareVersion": "1.3.6_0003.0100", "downloadUrl": MAIN_URL,
                             "fileSize": 1605632, "firmwareMD5": "a" * 32, "releaseDate": 1778751548000}}]}


def make_entry(title: str = "Aqara account (EU)", **options) -> MockConfigEntry:
    return MockConfigEntry(
        domain=DOMAIN,
        unique_id="EU_7",
        title=title,
        data={CONF_REGION: "EU", CONF_USERNAME: "me@example.com",
              CONF_PASSWORD_MD5: hashlib.md5(b"pw").hexdigest(), CONF_USER_ID: "7", CONF_TOKEN: "tok"},
        options={CONF_DIDS: ["lumi1.bbbb"], **options},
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
    assert radar["url"] == f"http://192.168.4.2:8123/aqara_fp2/firmware/{kept.name}"
    assert radar["md5"] == hashlib.md5(radar_image).hexdigest()
    assert radar["size"] == len(radar_image)

    state = sensor_state(hass)
    assert state.state == "100"
    assert state.attributes["manifest_url"] == "http://192.168.4.2:8123/aqara_fp2/firmware/radar_manifest.json"
    offered = state.attributes["devices"]["lumi1.bbbb"]["offered"]
    assert set(offered) == {"zigbee"} and offered["zigbee"]["version"] == "1.3.6_0003.0100"
    assert state.attributes["verified_by"] == "MD5 from Aqara"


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


async def test_known_radar_file_next_to_the_app(hass: HomeAssistant, aioclient_mock, radar_image: bytes, tmp_path: Path) -> None:
    """Offered only the ESP32 app: the known radar file is fetched from the app's folder."""
    md5 = hashlib.md5(radar_image).hexdigest()
    name = f"20250923130946_lumi.motion.agl001_radar_V0100_20250920_{md5[-6:].upper()}.bin"
    aioclient_mock.get(HOST + FIRMWARE_PATH, json=main_only_reply())
    aioclient_mock.get(f"{FOLDER}/{name}", content=radar_image)
    with patch("custom_components.aqara_fp2.coordinator.KNOWN_RADAR_FILES", {100: name}):
        await setup(hass, make_entry(), tmp_path)
    state = sensor_state(hass)
    assert state.state == "100"
    assert state.attributes["verified_by"] == "MD5 suffix in the file name"
    manifest = json.loads((Path(hass.config.path(FILES_DIR)) / MANIFEST_FILE).read_text())
    assert "released 2025-09-23" in manifest["radar"]["summary"]  # the file's date, not the app's
    assert not any(call[1].path.endswith("agl001.bin") for call in aioclient_mock.mock_calls)  # the app isn't downloaded


async def test_known_radar_file_wrong_md5_suffix(hass: HomeAssistant, aioclient_mock, radar_image: bytes, tmp_path: Path) -> None:
    name = "20250923130946_lumi.motion.agl001_radar_V0100_20250920_445ED8.bin"
    aioclient_mock.get(HOST + FIRMWARE_PATH, json=main_only_reply())
    aioclient_mock.get(f"{FOLDER}/{name}", content=radar_image)
    with patch("custom_components.aqara_fp2.coordinator.KNOWN_RADAR_FILES", {100: name}):
        await setup(hass, make_entry(), tmp_path)
    state = sensor_state(hass)
    assert state.state == "unknown" and "445ed8" in state.attributes["last_error"]


REPORT = {"did": "lumi1.bbbb", "model": "lumi.motion.agl001", "firmwareVersion": "1.3.6_0003.0099"}


def radar_only_reply(image: bytes) -> dict:
    """What the cloud really sent after that report: the radar file alone."""
    part = firmware_reply(image)["result"][1]
    return {"code": 0, "result": [{**part, "firmwareVersion": "1.3.6_0003.0099"}]}


async def test_report_one_build_behind(hass: HomeAssistant, aioclient_mock, radar_image: bytes, tmp_path: Path) -> None:
    """Opt-in: an offline FP2 offered only the app is reported as one radar build behind."""
    replies = iter([main_only_reply(), radar_only_reply(radar_image)])

    async def firmware(method, url, data):
        from pytest_homeassistant_custom_component.test_util.aiohttp import AiohttpClientMockResponse
        return AiohttpClientMockResponse(method, url, json=next(replies))

    aioclient_mock.get(HOST + FIRMWARE_PATH, side_effect=firmware)
    aioclient_mock.post(HOST + REPORT_VERSION_PATH, json={"code": 0, "result": ""})
    aioclient_mock.get(CDN, content=radar_image)
    with patch("custom_components.aqara_fp2.coordinator.KNOWN_RADAR_FILES", {}):
        await setup(hass, make_entry(**{CONF_REPORT_DIDS: ["lumi1.bbbb"]}), tmp_path)
    reports = [c for c in aioclient_mock.mock_calls if c[1].path == REPORT_VERSION_PATH]
    assert len(reports) == 1
    assert json.loads(reports[0][2]) == REPORT
    state = sensor_state(hass)
    assert state.state == "100" and state.attributes["devices"]["lumi1.bbbb"]["reported"] is True


async def test_report_accepted_but_ignored(hass: HomeAssistant, aioclient_mock, tmp_path: Path) -> None:
    """The cloud can answer code 0 and keep the old version. The error says so,
    and the next check doesn't repeat the report."""
    aioclient_mock.get(HOST + FIRMWARE_PATH, json=main_only_reply())
    aioclient_mock.post(HOST + REPORT_VERSION_PATH, json={"code": 0, "result": ""})
    entry = make_entry(**{CONF_REPORT_DIDS: ["lumi1.bbbb"]})
    with patch("custom_components.aqara_fp2.coordinator.KNOWN_RADAR_FILES", {}):
        await setup(hass, entry, tmp_path)
        await entry.runtime_data.async_refresh()
        await hass.async_block_till_done()
    assert [json.loads(c[2]) for c in aioclient_mock.mock_calls if c[1].path == REPORT_VERSION_PATH] == [REPORT]
    device = sensor_state(hass).attributes["devices"]["lumi1.bbbb"]
    assert "reported" not in device
    assert device["report_error"] == "Aqara accepted the report of 1.3.6_0003.0099 but doesn't offer radar build 100"


async def test_old_radar_offer_does_not_hide_a_newer_release(
    hass: HomeAssistant, aioclient_mock, radar_image: bytes, tmp_path: Path
) -> None:
    """Still offered radar build 100 when an app with build 101 comes out: reported again."""
    old = radar_only_reply(radar_image)
    app = main_only_reply()["result"][0]
    app["upgradeFirmware"]["firmwareVersion"] = "1.3.7_0003.0101"
    old["result"].append(app)
    aioclient_mock.get(HOST + FIRMWARE_PATH, json=old)
    aioclient_mock.post(HOST + REPORT_VERSION_PATH, json={"code": 0, "result": ""})
    aioclient_mock.get(CDN, content=radar_image)
    await setup(hass, make_entry(**{CONF_REPORT_DIDS: ["lumi1.bbbb"]}), tmp_path)
    reports = [json.loads(c[2])["firmwareVersion"] for c in aioclient_mock.mock_calls if c[1].path == REPORT_VERSION_PATH]
    assert reports == ["1.3.7_0003.0100"]


async def test_no_report_without_opt_in(hass: HomeAssistant, aioclient_mock, tmp_path: Path) -> None:
    aioclient_mock.get(HOST + FIRMWARE_PATH, json=main_only_reply())
    with patch("custom_components.aqara_fp2.coordinator.KNOWN_RADAR_FILES", {}):
        await setup(hass, make_entry(), tmp_path)
    assert not any(c[1].path == REPORT_VERSION_PATH for c in aioclient_mock.mock_calls)


async def test_import_action(hass: HomeAssistant, aioclient_mock, radar_image: bytes, tmp_path: Path) -> None:
    from homeassistant.exceptions import HomeAssistantError

    aioclient_mock.get(HOST + FIRMWARE_PATH, json={"code": 0, "result": []})
    md5 = hashlib.md5(radar_image).hexdigest()
    url = f"{FOLDER}/x_lumi.motion.agl001_radar_V0099_y_{md5[-6:]}.bin"
    aioclient_mock.get(url, content=radar_image)
    await setup(hass, make_entry(), tmp_path)
    result = await hass.services.async_call(DOMAIN, "import_radar_image", {"url": url}, blocking=True, return_response=True)
    assert result["build"] == 99 and result["verified"] == "MD5 suffix in the file name"
    await hass.async_block_till_done()
    assert sensor_state(hass).state == "99"
    with pytest.raises(HomeAssistantError, match="refusing"):
        await hass.services.async_call(DOMAIN, "import_radar_image", {"url": "https://example.com/radar_V0100.bin"}, blocking=True)
    with pytest.raises(HomeAssistantError, match="older"):
        await hass.services.async_call(DOMAIN, "import_radar_image", {"url": url, "build": 98}, blocking=True)


async def test_title_without_account_name(hass: HomeAssistant, aioclient_mock, tmp_path: Path) -> None:
    aioclient_mock.get(HOST + FIRMWARE_PATH, json={"code": 0, "result": []})
    entry = make_entry(title="Aqara me@example.com (EU)")
    await setup(hass, entry, tmp_path)
    assert entry.title == "Aqara account (EU)"


async def test_network_error_retries_soon(hass: HomeAssistant, aioclient_mock, radar_image: bytes, tmp_path: Path) -> None:
    """A download that fails on the network is retried in 10 minutes, not given up on."""
    import aiohttp

    from custom_components.aqara_fp2.coordinator import RETRY_INTERVAL
    from custom_components.aqara_fp2.const import SCAN_INTERVAL

    aioclient_mock.get(HOST + FIRMWARE_PATH, json=firmware_reply(radar_image))
    aioclient_mock.get(CDN, exc=aiohttp.ClientConnectionError("DNS server returned answer with no data"))
    entry = make_entry()
    await setup(hass, entry, tmp_path)
    coordinator = entry.runtime_data
    assert sensor_state(hass).state == "unknown"
    assert coordinator.update_interval == RETRY_INTERVAL
    assert "retrying" in coordinator.last_error

    aioclient_mock.clear_requests()
    aioclient_mock.get(HOST + FIRMWARE_PATH, json=firmware_reply(radar_image))
    aioclient_mock.get(CDN, content=radar_image)
    await coordinator.async_refresh()
    await hass.async_block_till_done()
    assert sensor_state(hass).state == "100"
    assert coordinator.update_interval == SCAN_INTERVAL


GONE = {"code": 706, "message": "This device is deleted or you do not have permission to perform this operation."}


async def test_device_gone_from_account(hass: HomeAssistant, aioclient_mock, radar_image: bytes, tmp_path: Path) -> None:
    """A device the Aqara account no longer has (an FP2 migrated to ESPHome,
    or deleted) answers 706. The rest are still checked, the gone one is named
    in a repair, and the options form offers it unticked."""
    from homeassistant.config_entries import ConfigEntryState
    from homeassistant.helpers import issue_registry as ir
    from pytest_homeassistant_custom_component.test_util.aiohttp import AiohttpClientMockResponse

    async def firmware(method, url, data):
        did = url.query.get("did") or json.loads(data or "{}").get("did")
        return AiohttpClientMockResponse(method, url, json=GONE if did == "lumi1.gone" else firmware_reply(radar_image))

    aioclient_mock.get(HOST + FIRMWARE_PATH, side_effect=firmware)
    aioclient_mock.get(CDN, content=radar_image)
    entry = make_entry()
    entry = MockConfigEntry(domain=DOMAIN, unique_id=entry.unique_id, title=entry.title, data=entry.data,
                            options={CONF_DIDS: ["lumi1.gone", "lumi1.bbbb"]})
    await setup(hass, entry, tmp_path)
    assert entry.state is ConfigEntryState.LOADED
    state = sensor_state(hass)
    assert state.state == "100"
    assert list(state.attributes["devices"]) == ["lumi1.bbbb"]
    assert list(state.attributes["gone"]) == ["lumi1.gone"]
    issue = ir.async_get(hass).async_get_issue(DOMAIN, f"devices_gone_{entry.entry_id}")
    assert issue and issue.translation_placeholders["devices"] == "lumi1.gone"

    # The options form labels the gone device and leaves it unticked.
    aioclient_mock.get(HOST + "/app/v1.0/lumi/dev/query/detail", json={"code": 0, "result": []})
    with patch("custom_components.aqara_fp2.config_flow._fp2_choices", return_value={"lumi1.bbbb": "Old (1.3.3)"}):
        result = await hass.config_entries.options.async_init(entry.entry_id)
    schema = result["data_schema"].schema
    dids_key = next(k for k in schema if k == CONF_DIDS)
    assert dids_key.default() == ["lumi1.bbbb"]
    assert "no longer in this Aqara account" in schema[dids_key].options["lumi1.gone"]
    result = await hass.config_entries.options.async_configure(result["flow_id"], {CONF_DIDS: ["lumi1.bbbb"]})
    await hass.async_block_till_done()
    assert entry.options[CONF_DIDS] == ["lumi1.bbbb"]
    assert ir.async_get(hass).async_get_issue(DOMAIN, f"devices_gone_{entry.entry_id}") is None


async def test_options_while_not_loaded(hass: HomeAssistant, aioclient_mock, tmp_path: Path) -> None:
    """Configure on an entry that couldn't load says so instead of failing."""
    from homeassistant.config_entries import ConfigEntryState

    aioclient_mock.get(HOST + FIRMWARE_PATH, json={"code": 500, "message": "server error"})
    entry = make_entry()
    hass.config.config_dir = str(tmp_path)
    await async_process_ha_core_config(hass, {"internal_url": "http://192.168.4.2:8123"})
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.SETUP_RETRY
    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert result["type"] == "abort" and result["reason"] == "not_loaded"


async def test_token_refresh_does_not_reload(hass: HomeAssistant, aioclient_mock, radar_image: bytes, tmp_path: Path) -> None:
    """A refreshed token is saved in the entry's data by the running
    coordinator; that mustn't restart the entry in the middle of its update."""
    from pytest_homeassistant_custom_component.test_util.aiohttp import AiohttpClientMockResponse

    replies = iter([firmware_reply(radar_image), {"code": 108, "message": "expired"}, firmware_reply(radar_image)])

    async def firmware(method, url, data):
        return AiohttpClientMockResponse(method, url, json=next(replies))

    aioclient_mock.get(HOST + FIRMWARE_PATH, side_effect=firmware)
    aioclient_mock.post(HOST + LOGIN_PATH, json={"code": 0, "result": {"userId": 7, "token": "new"}})
    aioclient_mock.get(CDN, content=radar_image)
    entry = make_entry()
    await setup(hass, entry, tmp_path)
    coordinator = entry.runtime_data
    with patch.object(hass.config_entries, "async_reload") as reload:
        await coordinator.async_refresh()
        await hass.async_block_till_done()
    assert entry.data[CONF_TOKEN] == "new"
    reload.assert_not_called()
    assert entry.runtime_data is coordinator and coordinator.last_update_success


async def test_removing_account_clears_its_repair(hass: HomeAssistant, aioclient_mock, radar_image: bytes, tmp_path: Path) -> None:
    from homeassistant.helpers import issue_registry as ir
    from pytest_homeassistant_custom_component.test_util.aiohttp import AiohttpClientMockResponse

    async def firmware(method, url, data):
        return AiohttpClientMockResponse(method, url, json=GONE)

    aioclient_mock.get(HOST + FIRMWARE_PATH, side_effect=firmware)
    entry = make_entry()
    await setup(hass, entry, tmp_path)
    issue_id = f"devices_gone_{entry.entry_id}"
    assert ir.async_get(hass).async_get_issue(DOMAIN, issue_id)
    assert await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    assert ir.async_get(hass).async_get_issue(DOMAIN, issue_id) is None
