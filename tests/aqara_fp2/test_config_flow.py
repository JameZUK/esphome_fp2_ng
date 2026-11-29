"""Login and device selection."""

import hashlib
from unittest.mock import patch

import pytest

from custom_components.aqara_fp2.const import (
    CONF_DIDS,
    CONF_PASSWORD_MD5,
    DEVICES_PATH,
    DOMAIN,
    LOGIN_PATH,
)
from homeassistant import config_entries
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType

HOST = "https://rpc-ger.aqara.com"
DEVICES = {
    "code": 0,
    "result": {
        "devices": [
            {"did": "lumi1.aaaa", "model": "lumi.motion.agl001", "deviceName": "Office", "firmwareVersion": "1.3.6_0003.0100"},
            {"did": "lumi1.bbbb", "model": "lumi.motion.agl001", "deviceName": "Old", "firmwareVersion": "1.3.3_0002.0099"},
            {"did": "lumi1.hub", "model": "lumi.gateway.agl004", "deviceName": "Hub"},
        ]
    },
}


@pytest.fixture(autouse=True)
def no_setup():
    """Create the entry without setting it up."""
    with patch("custom_components.aqara_fp2.async_setup_entry", return_value=True):
        yield


LOGIN = {"user": {"region": "EU", "username": "me@example.com", "password": "pw"}}


async def start_account(hass: HomeAssistant):
    """The first step is a menu; pick the Aqara account."""
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    assert result["type"] is FlowResultType.MENU and set(result["menu_options"]) == {"heatmap", "account"}
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"next_step_id": "account"})
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "account"
    return result


async def test_full_flow(hass: HomeAssistant, aioclient_mock) -> None:
    aioclient_mock.post(HOST + LOGIN_PATH, json={"code": 0, "result": {"userId": 7, "token": "tok"}})
    aioclient_mock.get(HOST + DEVICES_PATH, json=DEVICES)
    result = await start_account(hass)
    result = await hass.config_entries.flow.async_configure(result["flow_id"], LOGIN["user"])
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "devices"
    schema_keys = result["data_schema"].schema
    choices = next(iter(schema_keys.values())).options
    assert set(choices) == {"lumi1.aaaa", "lumi1.bbbb"}  # FP2s only

    result = await hass.config_entries.flow.async_configure(result["flow_id"], {CONF_DIDS: ["lumi1.bbbb"]})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    data = result["data"]
    assert data[CONF_PASSWORD_MD5] == hashlib.md5(b"pw").hexdigest()
    assert data["kind"] == "account"
    assert "password" not in data
    assert result["options"] == {CONF_DIDS: ["lumi1.bbbb"]}
    assert result["result"].unique_id == "EU_7"
    assert result["title"] == "Aqara account (EU)"  # no account name in titles or entity IDs


async def test_bad_login(hass: HomeAssistant, aioclient_mock) -> None:
    aioclient_mock.post(HOST + LOGIN_PATH, json={"code": 101, "message": "bad"})
    result = await start_account(hass)
    result = await hass.config_entries.flow.async_configure(result["flow_id"], LOGIN["user"])
    assert result["type"] is FlowResultType.FORM and result["errors"] == {"base": "invalid_auth"}


async def test_no_fp2(hass: HomeAssistant, aioclient_mock) -> None:
    aioclient_mock.post(HOST + LOGIN_PATH, json={"code": 0, "result": {"userId": 7, "token": "tok"}})
    aioclient_mock.get(HOST + DEVICES_PATH, json={"code": 0, "result": {"devices": []}})
    result = await start_account(hass)
    result = await hass.config_entries.flow.async_configure(result["flow_id"], LOGIN["user"])
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "no_fp2"
