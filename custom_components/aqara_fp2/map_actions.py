"""Which esphome.<node>_get_map_config action belongs to an FP2 device.

ESPHome names a device's actions after its node name (`esphome: name:`), with
`-` as `_`. The card can't see the node name, and its guess from the device
name stops matching once the device is renamed (docs/naming.md). The device's
ESPHome config entry has the node name, so the card asks here first.
"""

from __future__ import annotations

from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr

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
    connection.send_result(msg["id"], {"prefix": prefix, "actions": actions})


@callback
def async_register_websocket(hass: HomeAssistant) -> None:
    websocket_api.async_register_command(hass, ws_map_actions)
