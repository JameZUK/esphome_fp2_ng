"""The card's map actions: found from the ESPHome config entry, not the device name."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.aqara_fp2.const import DOMAIN
from custom_components.aqara_fp2.map_actions import map_action_prefix, node_names
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr
from homeassistant.setup import async_setup_component


def fp2(hass: HomeAssistant, node: str, name: str, mac: str, actions=("get_map_config", "set_map_config")):
    """An ESPHome FP2: its config entry, its device and its registered actions."""
    entry = MockConfigEntry(domain="esphome", data={"host": f"{node}.local", "device_name": node})
    entry.add_to_hass(hass)
    device = dr.async_get(hass).async_get_or_create(
        config_entry_id=entry.entry_id, connections={(dr.CONNECTION_NETWORK_MAC, mac)}, name=name
    )
    for action in actions:
        hass.services.async_register("esphome", f"{node.replace('-', '_')}_{action}", lambda call: None)
    return entry, device


async def test_renamed_device_next_to_a_second_fp2(hass: HomeAssistant) -> None:
    """The device kept its old name, "FP2 Bedroom", after its node became
    fp2-basement-office, and another unit is now fp2-bedroom: a guess from the
    name would pick the other unit's actions."""
    _, office = fp2(hass, "fp2-basement-office", "FP2 Bedroom", "aa:bb:cc:dd:ee:01")
    _, bedroom = fp2(hass, "fp2-bedroom", "FP2 Bedroom", "aa:bb:cc:dd:ee:02")
    assert map_action_prefix(hass, office.id) == "fp2_basement_office"
    assert map_action_prefix(hass, bedroom.id) == "fp2_bedroom"


async def test_running_node_name_first(hass: HomeAssistant) -> None:
    """A loaded entry's device info is the node name the device runs now; the
    entry's saved name can lag behind a rename until it is updated."""
    entry, device = fp2(hass, "fp2-old", "FP2", "aa:bb:cc:dd:ee:03", actions=())
    hass.services.async_register("esphome", "fp2_new_get_map_config", lambda call: None)
    entry.runtime_data = SimpleNamespace(device_info=SimpleNamespace(name="fp2-new"))
    assert node_names(hass, device.id) == ["fp2-new", "fp2-old"]
    assert map_action_prefix(hass, device.id) == "fp2_new"


async def test_mac_suffix_and_no_actions(hass: HomeAssistant) -> None:
    _, suffixed = fp2(hass, "fp2-migrated-c97a27", "FP2", "aa:bb:cc:dd:ee:04")
    assert map_action_prefix(hass, suffixed.id) == "fp2_migrated_c97a27"
    _, bare = fp2(hass, "fp2-bare", "FP2 Bare", "aa:bb:cc:dd:ee:05", actions=())
    assert map_action_prefix(hass, bare.id) is None
    assert map_action_prefix(hass, "no-such-device") is None
    # A device from another integration has no ESPHome node name.
    other = MockConfigEntry(domain="zha")
    other.add_to_hass(hass)
    zha = dr.async_get(hass).async_get_or_create(config_entry_id=other.entry_id, identifiers={("zha", "x")}, name="Plug")
    assert node_names(hass, zha.id) == []


@pytest.mark.parametrize(
    ("actions", "expected"),
    [
        (("get_map_config", "set_map_config"), ("fp2_basement_office", ["get_map_config", "set_map_config"])),
        (("get_map_config",), ("fp2_basement_office", ["get_map_config"])),
        ((), (None, [])),
    ],
)
async def test_websocket(hass: HomeAssistant, hass_ws_client, actions, expected) -> None:
    _, device = fp2(hass, "fp2-basement-office", "FP2 Bedroom", "aa:bb:cc:dd:ee:06", actions=actions)
    assert await async_setup_component(hass, DOMAIN, {})
    await hass.async_block_till_done()
    client = await hass_ws_client(hass)
    await client.send_json_auto_id({"type": "aqara_fp2/map_actions", "device_id": device.id})
    msg = await client.receive_json()
    assert msg["success"], msg
    assert (msg["result"]["prefix"], msg["result"]["actions"]) == expected
