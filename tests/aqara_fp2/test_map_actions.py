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


# ---------- zone entities: found by YAML name, named after the zone ----------

from homeassistant.helpers import entity_registry as er  # noqa: E402

from custom_components.aqara_fp2.map_actions import zone_entity_name  # noqa: E402


def zone_entities_for(hass: HomeAssistant, entry, device, mac: str, label: str, disabled: bool):
    """A zone's ESPHome entities as Home Assistant registers them."""
    ent_reg = er.async_get(hass)
    disabled_by = er.RegistryEntryDisabler.INTEGRATION if disabled else None
    out = {}
    for domain, kind, suffix in (("binary_sensor", "binary_sensor", "Presence"), ("binary_sensor", "binary_sensor", "Motion"),
                                 ("sensor", "sensor", "People Count")):
        name = f"{label} {suffix}"
        e = ent_reg.async_get_or_create(
            domain, "esphome", f"{mac}/0/{kind}/{name}", config_entry=entry, device_id=device.id,
            original_name=name, suggested_object_id=f"fp2_office_{name}".lower().replace(" ", "_"),
            disabled_by=disabled_by, has_entity_name=True,
        )
        out[name] = e.entity_id
    return out


def test_zone_entity_name() -> None:
    assert zone_entity_name("Zone Slot 1 Presence", "Zone Slot 1", "Standing Desk") == "Standing Desk Presence"
    assert zone_entity_name("Desk 2 People Count", "Desk 2", "Window Desk") == "Window Desk People Count"
    assert zone_entity_name("Desk 2 Presence", "Desk 2", "Desk 2") is None     # back to the YAML name
    assert zone_entity_name("Desk 2 Presence", "Desk 2", None) is None
    assert zone_entity_name("Occupancy", "Bed", "Sofa") == "Sofa Occupancy"     # YAML name without the label


async def test_add_rename_delete_zone(hass: HomeAssistant, hass_ws_client) -> None:
    entry, device = fp2(hass, "fp2-office", "FP2 Office", "aa:bb:cc:dd:ee:07")
    slot = zone_entities_for(hass, entry, device, "AA:BB:CC:DD:EE:07", "Zone Slot 1", disabled=True)
    desk = zone_entities_for(hass, entry, device, "AA:BB:CC:DD:EE:07", "Desk 2", disabled=False)
    assert await async_setup_component(hass, DOMAIN, {})
    await hass.async_block_till_done()
    client = await hass_ws_client(hass)
    ent_reg = er.async_get(hass)

    await client.send_json_auto_id({"type": "aqara_fp2/zone_entities", "device_id": device.id})
    msg = await client.receive_json()
    assert msg["success"], msg
    found = msg["result"]["entities"]
    assert found["Zone Slot 1 Presence"] == {"entity_id": slot["Zone Slot 1 Presence"], "name": None, "disabled": True}
    assert found["Desk 2 Motion"]["disabled"] is False

    # Add: a spare zone becomes "Standing Desk", enabled, with matching entity IDs.
    await client.send_json_auto_id({"type": "aqara_fp2/name_zone", "device_id": device.id, "yaml_label": "Zone Slot 1",
                                    "names": list(slot), "label": "Standing Desk", "enabled": True, "rename_entity_ids": True})
    msg = await client.receive_json()
    assert msg["success"], msg
    assert msg["result"]["entities"]["Zone Slot 1 Presence"] == "binary_sensor.fp2_office_standing_desk_presence"
    e = ent_reg.async_get("binary_sensor.fp2_office_standing_desk_presence")
    assert e.name == "Standing Desk Presence" and e.disabled_by is None
    assert ent_reg.async_get("sensor.fp2_office_standing_desk_people_count").name == "Standing Desk People Count"

    # Rename a YAML zone: names follow, entity IDs stay (automations keep working).
    await client.send_json_auto_id({"type": "aqara_fp2/name_zone", "device_id": device.id, "yaml_label": "Desk 2",
                                    "names": list(desk), "label": "Window Desk"})
    msg = await client.receive_json()
    assert msg["success"], msg
    assert msg["result"]["entities"] == desk
    assert ent_reg.async_get(desk["Desk 2 Presence"]).name == "Window Desk Presence"

    # Delete: the spare zone's names go back and its entities are disabled again.
    await client.send_json_auto_id({"type": "aqara_fp2/name_zone", "device_id": device.id, "yaml_label": "Zone Slot 1",
                                    "names": list(slot), "label": None, "enabled": False})
    msg = await client.receive_json()
    assert msg["success"], msg
    e = ent_reg.async_get("binary_sensor.fp2_office_standing_desk_presence")
    assert e.name is None and e.disabled_by is er.RegistryEntryDisabler.USER
    # The other zone's entities are left alone.
    assert ent_reg.async_get(desk["Desk 2 Motion"]).name == "Window Desk Motion"


async def test_name_zone_needs_admin(hass: HomeAssistant, hass_ws_client, hass_read_only_access_token) -> None:
    entry, device = fp2(hass, "fp2-office", "FP2 Office", "aa:bb:cc:dd:ee:08")
    assert await async_setup_component(hass, DOMAIN, {})
    await hass.async_block_till_done()
    client = await hass_ws_client(hass, hass_read_only_access_token)
    await client.send_json_auto_id({"type": "aqara_fp2/name_zone", "device_id": device.id, "yaml_label": "Desk",
                                    "names": ["Desk Presence"], "label": "Sofa"})
    msg = await client.receive_json()
    assert not msg["success"] and msg["error"]["code"] == "unauthorized"
