"""Aqara FP2 Firmware: fetches FP2 radar firmware from your Aqara account.

It logs in to the Aqara cloud as the Aqara Home app does, asks which firmware
the cloud offers your FP2s, and keeps the newest radar image on this Home
Assistant with a manifest that the esphome_fp2_ng radar_firmware_update entity
reads (docs/radar-ota.md#firmware-from-your-aqara-account).
"""

from __future__ import annotations

import voluptuous as vol

from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import CONF_USERNAME, Platform
from homeassistant.core import HomeAssistant, ServiceCall, ServiceResponse, SupportsResponse
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.typing import ConfigType

from .api import AqaraApiError, AqaraAppApi
from .const import CONF_REGION, CONF_TOKEN, CONF_USER_ID, DOMAIN, REGIONS, URL_PATH
from .coordinator import Fp2FirmwareConfigEntry, Fp2FirmwareCoordinator

PLATFORMS = [Platform.SENSOR]
CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)
_STATIC_REGISTERED = f"{DOMAIN}_static_path"

SERVICE_IMPORT = "import_radar_image"
IMPORT_SCHEMA = vol.Schema(
    {
        vol.Required("url"): cv.url,
        vol.Optional("build"): vol.All(vol.Coerce(int), vol.Range(min=1, max=9999)),
        vol.Optional("config_entry_id"): cv.string,
    }
)


def entry_title(region: str) -> str:
    """Entry title; kept free of the account name, which would end up in entity IDs."""
    return f"Aqara account ({region})"


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Register the import action."""

    async def import_radar_image(call: ServiceCall) -> ServiceResponse:
        entries = [
            e
            for e in hass.config_entries.async_entries(DOMAIN)
            if e.state is ConfigEntryState.LOADED
            and call.data.get("config_entry_id") in (None, e.entry_id)
        ]
        if not entries:
            raise HomeAssistantError("No loaded Aqara FP2 Firmware entry")
        coordinator: Fp2FirmwareCoordinator = entries[0].runtime_data
        try:
            build = await coordinator.async_import(call.data["url"], call.data.get("build"))
        except AqaraApiError as err:
            raise HomeAssistantError(f"Not imported: {err}") from err
        return {"build": build, "manifest_url": coordinator.manifest_url(), **(coordinator.latest or {})}

    hass.services.async_register(
        DOMAIN,
        SERVICE_IMPORT,
        import_radar_image,
        schema=IMPORT_SCHEMA,
        supports_response=SupportsResponse.OPTIONAL,
    )
    return True


async def async_setup_entry(hass: HomeAssistant, entry: Fp2FirmwareConfigEntry) -> bool:
    """Set up one Aqara account."""
    if entry.title != entry_title(entry.data[CONF_REGION]) and entry.data[CONF_USERNAME] in entry.title:
        hass.config_entries.async_update_entry(entry, title=entry_title(entry.data[CONF_REGION]))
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
