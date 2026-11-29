"""Aqara FP2 Firmware: fetches FP2 radar firmware from your Aqara account.

It logs in to the Aqara cloud as the Aqara Home app does, asks which firmware
the cloud offers your FP2s, and keeps the newest radar image on this Home
Assistant with a manifest that the esphome_fp2_ng radar_firmware_update entity
reads (docs/radar-ota.md#firmware-from-your-aqara-account).
"""

from __future__ import annotations

from homeassistant.const import Platform
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .api import AqaraAppApi
from .const import CONF_REGION, CONF_TOKEN, CONF_USER_ID, DOMAIN, REGIONS, URL_PATH
from .coordinator import Fp2FirmwareConfigEntry, Fp2FirmwareCoordinator

PLATFORMS = [Platform.SENSOR]
_STATIC_REGISTERED = f"{DOMAIN}_static_path"


async def async_setup_entry(hass: HomeAssistant, entry: Fp2FirmwareConfigEntry) -> bool:
    """Set up one Aqara account."""
    api = AqaraAppApi(
        async_get_clientsession(hass),
        REGIONS[entry.data[CONF_REGION]],
        entry.data.get(CONF_USER_ID),
        entry.data.get(CONF_TOKEN),
    )
    coordinator = Fp2FirmwareCoordinator(hass, entry, api)
    await hass.async_add_executor_job(lambda: coordinator.files_dir.mkdir(parents=True, exist_ok=True))
    await _register_static_path(hass, str(coordinator.files_dir))
    await coordinator.async_load()
    await coordinator.async_config_entry_first_refresh()
    entry.runtime_data = coordinator
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    entry.async_on_unload(entry.add_update_listener(_async_reload))
    return True


async def _register_static_path(hass: HomeAssistant, directory: str) -> None:
    """Serve the kept images and manifest without login, once per HA run.

    The FP2 fetches them over the LAN and can't log in. They hold only Aqara's
    firmware files and their checksums.
    """
    if hass.data.get(_STATIC_REGISTERED) or hass.http is None:
        return
    from homeassistant.components.http import StaticPathConfig  # noqa: PLC0415

    await hass.http.async_register_static_paths([StaticPathConfig(URL_PATH, directory, False)])
    hass.data[_STATIC_REGISTERED] = True


async def async_unload_entry(hass: HomeAssistant, entry: Fp2FirmwareConfigEntry) -> bool:
    """Unload. The static path stays registered until Home Assistant restarts."""
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)


async def _async_reload(hass: HomeAssistant, entry: Fp2FirmwareConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)
