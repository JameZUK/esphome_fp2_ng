"""Aqara FP2: Home Assistant side of esphome_fp2_ng.

Two kinds of config entry:
- An FP2's heat-map history: keeps the sensor's per-minute occupancy
  summaries as hourly totals for as long as you choose, for the card's heat
  map (docs/home-assistant.md).
- An Aqara account: fetches the FP2 radar firmware the Aqara cloud offers your
  sensors and publishes it for the radar_firmware_update entity
  (docs/radar-ota.md#firmware-from-your-aqara-account).

It also serves the Lovelace card, registers it with the frontend, tells the
card which ESPHome actions belong to a device (map_actions.py), and runs live
tracking while a card is watching (live.py).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import SOURCE_IMPORT, ConfigEntry, ConfigEntryState
from homeassistant.const import CONF_USERNAME, Platform
from homeassistant.core import HomeAssistant, ServiceCall, ServiceResponse, SupportsResponse, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import config_validation as cv, issue_registry as ir
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.typing import ConfigType

from . import heatmap, live, map_actions
from .api import AqaraApiError, AqaraAppApi
from .const import (
    CARD_FILE,
    CARD_URL,
    CONF_KIND,
    CONF_REGION,
    CONF_TOKEN,
    CONF_USER_ID,
    DOMAIN,
    KIND_ACCOUNT,
    KIND_HEATMAP,
    OLD_DOMAIN,
    REGIONS,
    URL_PATH,
)
from .coordinator import Fp2FirmwareCoordinator

PLATFORMS = [Platform.SENSOR]
CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)
_STATIC_REGISTERED = f"{DOMAIN}_static_paths"

CARD_ISSUE = "card_installed_twice"
# A separate copy of the card: the Marketplace (HACS) Dashboard download
# (/local/community/esphome_fp2_ng/card.js, or /hacsfiles/... on older HACS) or a
# copy of its own under /local/.
_OTHER_CARD = re.compile(r"esphome_fp2|aqara[-_]fp2[-_]card|/fp2[^/]*/card\.js$")

SERVICE_IMPORT = "import_radar_image"
IMPORT_SCHEMA = vol.Schema(
    {
        vol.Required("url"): cv.url,
        vol.Optional("build"): vol.All(vol.Coerce(int), vol.Range(min=1, max=9999)),
        vol.Optional("config_entry_id"): cv.string,
    }
)


def entry_kind(entry: ConfigEntry) -> str:
    return entry.data.get(CONF_KIND, KIND_ACCOUNT)


def account_title(region: str) -> str:
    """Account entry title; kept free of the account name, which would end up in entity IDs."""
    return f"Aqara account ({region})"


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Register the card, the import action and the card's APIs; import old entries."""
    await _register_card(hass)
    hass.async_create_task(_watch_card_resources(hass))
    heatmap.async_register_websocket(hass)
    map_actions.async_register_websocket(hass)
    await live.async_setup(hass)

    async def import_radar_image(call: ServiceCall) -> ServiceResponse:
        entries = [
            e
            for e in hass.config_entries.async_entries(DOMAIN)
            if entry_kind(e) == KIND_ACCOUNT
            and e.state is ConfigEntryState.LOADED
            and call.data.get("config_entry_id") in (None, e.entry_id)
        ]
        if not entries:
            raise HomeAssistantError("No loaded Aqara account entry")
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

    _import_old_entries(hass)
    return True


def _import_old_entries(hass: HomeAssistant) -> None:
    """Bring Aqara accounts over from the integration's first name, aqara_fp2_firmware."""
    old = hass.config_entries.async_entries(OLD_DOMAIN)
    if not old:
        ir.async_delete_issue(hass, DOMAIN, "remove_old_integration")
        return
    for entry in old:
        hass.async_create_task(
            hass.config_entries.flow.async_init(
                DOMAIN, context={"source": SOURCE_IMPORT}, data={"data": dict(entry.data), "options": dict(entry.options)}
            )
        )
    ir.async_create_issue(
        hass,
        DOMAIN,
        "remove_old_integration",
        is_fixable=False,
        severity=ir.IssueSeverity.WARNING,
        translation_key="remove_old_integration",
    )


async def _register_card(hass: HomeAssistant) -> None:
    """Serve the card and add it to every dashboard."""
    if hass.http is None or hass.data.get(f"{DOMAIN}_card"):
        return
    from homeassistant.components.frontend import add_extra_js_url  # noqa: PLC0415
    from homeassistant.components.http import StaticPathConfig  # noqa: PLC0415

    path = Path(__file__).parent / CARD_FILE
    manifest = await hass.async_add_executor_job(lambda: json.loads((Path(__file__).parent / "manifest.json").read_text()))
    await hass.http.async_register_static_paths([StaticPathConfig(CARD_URL, str(path), True)])
    # The version busts the browser cache when the integration is updated.
    add_extra_js_url(hass, f"{CARD_URL}?v={manifest.get('version', '0')}")
    hass.data[f"{DOMAIN}_card"] = True


def other_card_urls(resources: list[dict[str, Any]]) -> list[str]:
    """Dashboard resources that load a separate copy of the card."""
    urls = []
    for item in resources:
        url = str(item.get("url") or "")
        path = url.split("?", 1)[0].split("#", 1)[0].lower()
        if path != CARD_URL and _OTHER_CARD.search(path):
            urls.append(url)
    return urls


async def _watch_card_resources(hass: HomeAssistant) -> None:
    """Raise a repair while a dashboard resource also loads the card.

    Both copies register the same element and the browser keeps whichever
    loads first, which can be an older card without the newer views.
    """
    data = hass.data.get("lovelace")
    resources = getattr(data, "resources", None)
    if resources is None and isinstance(data, dict):  # before Home Assistant 2025.1
        resources = data.get("resources")
    if resources is None or not hasattr(resources, "async_items"):
        return
    if not getattr(resources, "loaded", True):
        await resources.async_get_info()  # loads the stored resources

    @callback
    def check() -> None:
        urls = other_card_urls(resources.async_items() or [])
        if urls:
            ir.async_create_issue(
                hass,
                DOMAIN,
                CARD_ISSUE,
                is_fixable=False,
                severity=ir.IssueSeverity.WARNING,
                translation_key=CARD_ISSUE,
                translation_placeholders={"urls": ", ".join(urls)},
            )
        else:
            ir.async_delete_issue(hass, DOMAIN, CARD_ISSUE)

    check()
    if hasattr(resources, "async_add_listener"):  # storage mode: follow edits and removals

        async def _changed(*_args: Any) -> None:
            check()

        resources.async_add_listener(_changed)


async def _register_firmware_path(hass: HomeAssistant, directory: str) -> None:
    """Serve kept radar images and their manifest without login, once per HA run.

    The FP2 fetches them over the LAN and can't log in. They hold only Aqara's
    firmware files and their checksums.
    """
    if hass.http is None or hass.data.get(_STATIC_REGISTERED):
        return
    from homeassistant.components.http import StaticPathConfig  # noqa: PLC0415

    await hass.http.async_register_static_paths([StaticPathConfig(URL_PATH, directory, False)])
    hass.data[_STATIC_REGISTERED] = True


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up an Aqara account or an FP2's heat-map history."""
    if entry_kind(entry) == KIND_HEATMAP:
        if not await heatmap.async_setup_entry(hass, entry):
            return False
    else:
        if entry.data[CONF_USERNAME] in entry.title:
            hass.config_entries.async_update_entry(entry, title=account_title(entry.data[CONF_REGION]))
        api = AqaraAppApi(
            async_get_clientsession(hass),
            REGIONS[entry.data[CONF_REGION]],
            entry.data.get(CONF_USER_ID),
            entry.data.get(CONF_TOKEN),
        )
        coordinator = Fp2FirmwareCoordinator(hass, entry, api)
        await hass.async_add_executor_job(lambda: coordinator.files_dir.mkdir(parents=True, exist_ok=True))
        await _register_firmware_path(hass, str(coordinator.files_dir))
        await coordinator.async_load()
        await coordinator.async_config_entry_first_refresh()
        entry.runtime_data = coordinator
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    entry.async_on_unload(entry.add_update_listener(_reload_on_new_options(entry)))
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload. Static paths stay registered until Home Assistant restarts."""
    ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if ok and entry_kind(entry) == KIND_HEATMAP:
        await heatmap.async_unload_entry(hass, entry)
    return ok


async def async_remove_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Deleting a heat-map entry deletes its history files; deleting an
    account deletes its repair about devices it no longer has."""
    if entry_kind(entry) == KIND_HEATMAP:
        await heatmap.async_remove_entry(hass, entry)
    else:
        ir.async_delete_issue(hass, DOMAIN, f"devices_gone_{entry.entry_id}")


def _reload_on_new_options(entry: ConfigEntry):
    """An update listener that reloads only when the options change. Home
    Assistant also calls it for data changes, such as the refreshed Aqara token
    the running coordinator saves; reloading then would restart the entry in the
    middle of that coordinator's update."""
    options = dict(entry.options)

    async def listener(hass: HomeAssistant, updated: ConfigEntry) -> None:
        if dict(updated.options) != options:
            await hass.config_entries.async_reload(updated.entry_id)

    return listener
