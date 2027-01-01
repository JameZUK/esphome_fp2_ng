"""What the card needs to know about an FP2 device from Home Assistant.

- map_actions: which esphome.<node>_get_map_config action is the device's.
  ESPHome names a device's actions after its node name (`esphome: name:`),
  with `-` as `_`. The card can't see the node name, and its guess from the
  device name stops matching once the device is renamed (docs/naming.md).
  The device's ESPHome config entry has the node name. The answer also says
  whether the card can subscribe to the device's live positions (live.py).
- zone_entities: the device's entities by the name the YAML gave them
  (the registry's original_name), which a rename in Home Assistant keeps.
- name_zone: name a zone's entities after the zone, and enable or disable
  them, when a zone is added, renamed or deleted in the card. A zone added
  from the card uses a spare zone (zone_slots), whose entities start
  disabled.
"""

from __future__ import annotations

from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr, entity_registry as er
from homeassistant.util import slugify

from . import live
from .const import DOMAIN

ESPHOME = "esphome"
CONF_DEVICE_NAME = "device_name"  # where ESPHome's config entry keeps the node name
MAP_ACTIONS = ("get_map_config", "set_map_config")


def node_names(hass: HomeAssistant, device_id: str) -> list[str]:
    """Node names from the device's ESPHome config entries: the running
    device's first (a loaded entry's device info), then the saved one."""
    dev_reg = dr.async_get(hass)
    names: list[str] = []
    # From the ESPHome entries to their devices: newer Home Assistant
    # deprecates DeviceEntry.config_entries (a device has one config entry),
    # and older versions have no config_entry_id.
    for entry in hass.config_entries.async_entries(ESPHOME):
        if not any(d.id == device_id for d in dr.async_entries_for_config_entry(dev_reg, entry.entry_id)):
            continue
        info = getattr(getattr(entry, "runtime_data", None), "device_info", None)
        for name in (getattr(info, "name", None), entry.data.get(CONF_DEVICE_NAME)):
            if isinstance(name, str) and name and name not in names:
                names.append(name)
    return names


def map_action_prefix(hass: HomeAssistant, device_id: str) -> str | None:
    """The prefix of the device's map actions, or None if it has no get_map_config."""
    for name in node_names(hass, device_id):
        prefix = name.replace("-", "_")
        if hass.services.has_service(ESPHOME, f"{prefix}_get_map_config"):
            return prefix
    return None


@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/map_actions", vol.Required("device_id"): str})
@callback
def ws_map_actions(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    prefix = map_action_prefix(hass, msg["device_id"])
    actions = [a for a in MAP_ACTIONS if prefix and hass.services.has_service(ESPHOME, f"{prefix}_{a}")]
    connection.send_result(
        msg["id"],
        {
            "prefix": prefix,
            "actions": actions,
            "live_targets": live.available(hass, msg["device_id"]),
            "radar_text": live.available(hass, msg["device_id"], live.RADAR_TEXT),
        },
    )


def device_entities(hass: HomeAssistant, device_id: str) -> list[er.RegistryEntry]:
    """The device's ESPHome entities, disabled ones included."""
    return [
        e
        for e in er.async_entries_for_device(er.async_get(hass), device_id, include_disabled_entities=True)
        if e.platform == ESPHOME and e.original_name
    ]


@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/zone_entities", vol.Required("device_id"): str})
@callback
def ws_zone_entities(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    connection.send_result(
        msg["id"],
        {
            "entities": {
                e.original_name: {"entity_id": e.entity_id, "name": e.name, "disabled": e.disabled_by is not None}
                for e in device_entities(hass, msg["device_id"])
            }
        },
    )


def zone_entity_name(original: str, yaml_label: str, label: str | None) -> str | None:
    """The registry name for a zone entity: its YAML name with the zone's YAML
    label replaced by the new one ("Zone Slot 1 Presence" -> "Standing Desk
    Presence"); None (the YAML name) without a label or back at the YAML one."""
    if not label or label == yaml_label:
        return None
    if yaml_label and original.startswith(yaml_label):
        return f"{label}{original[len(yaml_label):]}"
    return f"{label} {original}"


def name_zone(
    hass: HomeAssistant,
    device_id: str,
    yaml_label: str,
    names: list[str],
    label: str | None,
    enabled: bool | None = None,
    rename_entity_ids: bool = False,
) -> dict[str, str]:
    """Names (and enables or disables) the zone's entities, found by their YAML
    names. Returns YAML name -> entity ID, after any rename."""
    ent_reg = er.async_get(hass)
    device = dr.async_get(hass).async_get(device_id)
    device_slug = slugify((device.name_by_user or device.name) if device else "") if device else ""
    out: dict[str, str] = {}
    for entry in device_entities(hass, device_id):
        if entry.original_name not in names:
            continue
        changes: dict[str, Any] = {"name": zone_entity_name(entry.original_name, yaml_label, label)}
        if enabled is True and entry.disabled_by is not None:
            changes["disabled_by"] = None
        elif enabled is False and entry.disabled_by is None:
            changes["disabled_by"] = er.RegistryEntryDisabler.USER
        if rename_entity_ids and changes["name"]:
            object_id = slugify(f"{device_slug} {changes['name']}" if device_slug else changes["name"])
            new_id = f"{entry.domain}.{object_id}"
            if new_id != entry.entity_id:
                changes["new_entity_id"] = ent_reg.async_generate_entity_id(entry.domain, object_id)
        entry = ent_reg.async_update_entity(entry.entity_id, **changes)
        out[entry.original_name] = entry.entity_id
    return out


@websocket_api.websocket_command(
    {
        vol.Required("type"): f"{DOMAIN}/name_zone",
        vol.Required("device_id"): str,
        vol.Required("yaml_label"): str,
        vol.Required("names"): [str],
        vol.Optional("label"): vol.Any(None, vol.All(str, vol.Length(max=31))),
        vol.Optional("enabled"): bool,
        vol.Optional("rename_entity_ids", default=False): bool,
    }
)
@websocket_api.require_admin
@callback
def ws_name_zone(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    entities = name_zone(
        hass, msg["device_id"], msg["yaml_label"], msg["names"], (msg.get("label") or "").strip() or None,
        msg.get("enabled"), msg["rename_entity_ids"],
    )
    connection.send_result(msg["id"], {"entities": entities})


@callback
def async_register_websocket(hass: HomeAssistant) -> None:
    websocket_api.async_register_command(hass, ws_map_actions)
    websocket_api.async_register_command(hass, ws_zone_entities)
    websocket_api.async_register_command(hass, ws_name_zone)
