"""Config flow: an FP2's heat-map history, or an Aqara account for radar firmware."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import ConfigEntry, ConfigFlow, ConfigFlowResult, OptionsFlow
from homeassistant.const import CONF_ENTITY_ID, CONF_PASSWORD, CONF_USERNAME
from homeassistant.core import callback
from homeassistant.helpers import config_validation as cv, device_registry as dr, entity_registry as er
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import (
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    SelectOptionDict,
    SelectSelector,
    SelectSelectorConfig,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .api import AqaraApiError, AqaraAppApi, AqaraAuthError, password_md5
from .const import (
    CONF_DIDS,
    CONF_ENTITY_UUID,
    CONF_KEEP_DAYS,
    CONF_KIND,
    CONF_PASSWORD_MD5,
    CONF_REGION,
    CONF_REPORT_DIDS,
    CONF_TOKEN,
    CONF_USER_ID,
    DEFAULT_KEEP_DAYS,
    DOMAIN,
    FP2_MODEL,
    KIND_ACCOUNT,
    KIND_HEATMAP,
    REGIONS,
)

PASSWORD_SELECTOR = TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))
KEEP_DAYS_SELECTOR = NumberSelector(
    NumberSelectorConfig(min=0, max=3650, step=1, mode=NumberSelectorMode.BOX, unit_of_measurement="days")
)
HEATMAP_SUFFIX = "_occupancy_heatmap"
# The sensor's YAML name. Renaming the entity in Home Assistant keeps it in the
# registry's original_name and in the ESPHome unique ID, which ends with it
# ("<MAC>/0/text_sensor/Occupancy Heatmap"; older ESPHome: "<mac>-occupancy_heatmap").
HEATMAP_NAME = "occupancy heatmap"


def is_heatmap_sensor(ent: er.RegistryEntry) -> bool:
    """An FP2's occupancy heat-map sensor, also after its entity was renamed."""
    if ent.domain != "sensor" or ent.platform != "esphome":
        return False
    unique_id = (ent.unique_id or "").lower()
    return (
        ent.entity_id.endswith(HEATMAP_SUFFIX)
        or (ent.original_name or "").strip().lower() == HEATMAP_NAME
        or unique_id.endswith("/" + HEATMAP_NAME)
        or unique_id.endswith("-" + HEATMAP_NAME.replace(" ", "_"))
    )


async def _fp2_choices(api: AqaraAppApi) -> dict[str, str]:
    """did -> 'name (installed firmware)' for every FP2 on the account."""
    return {
        d["did"]: f"{d.get('deviceName') or d['did']} ({d.get('firmwareVersion') or 'unknown'})"
        for d in await api.devices()
        if d.get("model") == FP2_MODEL and d.get("did")
    }


def heatmap_entities(hass) -> dict[str, str]:
    """entity_id -> device name for every FP2 occupancy heat-map sensor."""
    ent_reg = er.async_get(hass)
    dev_reg = dr.async_get(hass)
    out = {}
    for ent in ent_reg.entities.values():
        if not is_heatmap_sensor(ent):
            continue
        device = dev_reg.async_get(ent.device_id) if ent.device_id else None
        out[ent.entity_id] = (device.name_by_user or device.name) if device else ent.entity_id
    return out


class AqaraFp2ConfigFlow(ConfigFlow, domain=DOMAIN):
    """Heat-map history for an FP2, or an Aqara account."""

    VERSION = 1

    def __init__(self) -> None:
        self._api: AqaraAppApi | None = None
        self._data: dict[str, Any] = {}
        self._choices: dict[str, str] = {}

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        return self.async_show_menu(step_id="user", menu_options=["heatmap", "account"])

    # ----- heat-map history -----

    async def async_step_heatmap(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        choices = heatmap_entities(self.hass)
        choices = {k: v for k, v in choices.items() if not self._history_kept(k)}
        if not choices:
            return self.async_abort(reason="no_heatmap")
        if user_input is not None:
            entity_id = user_input[CONF_ENTITY_ID]
            reg = er.async_get(self.hass).async_get(entity_id)
            await self.async_set_unique_id(f"heatmap_{reg.unique_id if reg else entity_id}")
            self._abort_if_unique_id_configured()
            return self.async_create_entry(
                title=f"Heat map: {choices.get(entity_id, entity_id)}",
                data={CONF_KIND: KIND_HEATMAP, CONF_ENTITY_ID: entity_id, CONF_ENTITY_UUID: reg.id if reg else None},
                options={CONF_KEEP_DAYS: int(user_input[CONF_KEEP_DAYS])},
            )
        schema = vol.Schema(
            {
                vol.Required(CONF_ENTITY_ID, default=next(iter(choices))): SelectSelector(
                    SelectSelectorConfig(options=[SelectOptionDict(value=k, label=f"{v} ({k})") for k, v in choices.items()])
                ),
                vol.Required(CONF_KEEP_DAYS, default=DEFAULT_KEEP_DAYS): KEEP_DAYS_SELECTOR,
            }
        )
        return self.async_show_form(step_id="heatmap", data_schema=schema)

    def _history_kept(self, entity_id: str) -> bool:
        """True if a heat-map entry exists for this sensor. Matched by the
        registry's unique ID and ID, which survive renames; the entity ID saved
        at setup is only a fallback for a sensor no longer in the registry."""
        entries = [e for e in self._async_current_entries() if e.data.get(CONF_KIND) == KIND_HEATMAP]
        reg = er.async_get(self.hass).async_get(entity_id)
        if reg is None:
            return any(e.data.get(CONF_ENTITY_ID) == entity_id for e in entries)
        return any(e.unique_id == f"heatmap_{reg.unique_id}" or e.data.get(CONF_ENTITY_UUID) == reg.id for e in entries)

    # ----- Aqara account -----

    async def _login(self, region: str, username: str, password: str) -> tuple[AqaraAppApi | None, str | None]:
        api = AqaraAppApi(async_get_clientsession(self.hass), REGIONS[region])
        try:
            await api.login(username, password_md5(password))
        except AqaraAuthError:
            return None, "invalid_auth"
        except AqaraApiError:
            return None, "cannot_connect"
        return api, None

    async def async_step_account(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            region = user_input[CONF_REGION]
            api, error = await self._login(region, user_input[CONF_USERNAME], user_input[CONF_PASSWORD])
            if error:
                errors["base"] = error
            else:
                await self.async_set_unique_id(f"{region}_{api.user_id}")
                self._abort_if_unique_id_configured()
                self._api = api
                # Only the password's MD5 is kept: it is what the login sends.
                self._data = {
                    CONF_KIND: KIND_ACCOUNT,
                    CONF_REGION: region,
                    CONF_USERNAME: user_input[CONF_USERNAME],
                    CONF_PASSWORD_MD5: password_md5(user_input[CONF_PASSWORD]),
                    CONF_USER_ID: api.user_id,
                    CONF_TOKEN: api.token,
                }
                return await self.async_step_devices()
        schema = vol.Schema(
            {
                vol.Required(CONF_REGION, default="EU"): SelectSelector(SelectSelectorConfig(options=list(REGIONS))),
                vol.Required(CONF_USERNAME): str,
                vol.Required(CONF_PASSWORD): PASSWORD_SELECTOR,
            }
        )
        return self.async_show_form(step_id="account", data_schema=schema, errors=errors)

    async def async_step_devices(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        assert self._api is not None
        if not self._choices:
            try:
                self._choices = await _fp2_choices(self._api)
            except AqaraApiError:
                return self.async_abort(reason="cannot_connect")
            if not self._choices:
                return self.async_abort(reason="no_fp2")
        if user_input is not None:
            return self.async_create_entry(
                title=f"Aqara account ({self._data[CONF_REGION]})",
                data=self._data,
                options={CONF_DIDS: user_input[CONF_DIDS]},
            )
        schema = vol.Schema({vol.Required(CONF_DIDS, default=list(self._choices)): cv.multi_select(self._choices)})
        return self.async_show_form(step_id="devices", data_schema=schema)

    async def async_step_import(self, import_data: dict[str, Any]) -> ConfigFlowResult:
        """An account from the integration's first name, aqara_fp2_firmware: no new login needed."""
        data = {**import_data.get("data", {}), CONF_KIND: KIND_ACCOUNT}
        if not data.get(CONF_REGION) or not data.get(CONF_USER_ID):
            return self.async_abort(reason="import_failed")
        await self.async_set_unique_id(f"{data[CONF_REGION]}_{data[CONF_USER_ID]}")
        self._abort_if_unique_id_configured()
        return self.async_create_entry(
            title=f"Aqara account ({data[CONF_REGION]})", data=data, options=dict(import_data.get("options", {}))
        )

    async def async_step_reauth(self, entry_data: Mapping[str, Any]) -> ConfigFlowResult:
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        entry = self._get_reauth_entry()
        errors: dict[str, str] = {}
        if user_input is not None:
            api, error = await self._login(entry.data[CONF_REGION], entry.data[CONF_USERNAME], user_input[CONF_PASSWORD])
            if error:
                errors["base"] = error
            else:
                return self.async_update_reload_and_abort(
                    entry,
                    data={
                        **entry.data,
                        CONF_PASSWORD_MD5: password_md5(user_input[CONF_PASSWORD]),
                        CONF_USER_ID: api.user_id,
                        CONF_TOKEN: api.token,
                    },
                )
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=vol.Schema({vol.Required(CONF_PASSWORD): PASSWORD_SELECTOR}),
            description_placeholders={"username": entry.data[CONF_USERNAME]},
            errors=errors,
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        if config_entry.data.get(CONF_KIND) == KIND_HEATMAP:
            return HeatmapOptionsFlow()
        return AccountOptionsFlow()


class HeatmapOptionsFlow(OptionsFlow):
    """How long to keep the heat-map history."""

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if user_input is not None:
            return self.async_create_entry(data={CONF_KEEP_DAYS: int(user_input[CONF_KEEP_DAYS])})
        keep = self.config_entry.options.get(CONF_KEEP_DAYS, DEFAULT_KEEP_DAYS)
        return self.async_show_form(
            step_id="init", data_schema=vol.Schema({vol.Required(CONF_KEEP_DAYS, default=keep): KEEP_DAYS_SELECTOR})
        )


class AccountOptionsFlow(OptionsFlow):
    """Which FP2s are checked, and which offline ones may be reported as behind."""

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if user_input is not None:
            return self.async_create_entry(
                data={
                    CONF_DIDS: user_input[CONF_DIDS],
                    CONF_REPORT_DIDS: [d for d in user_input.get(CONF_REPORT_DIDS, []) if d in user_input[CONF_DIDS]],
                }
            )
        # Set only once the entry has loaded; until then there's no session.
        coordinator = getattr(self.config_entry, "runtime_data", None)
        if coordinator is None:
            return self.async_abort(reason="not_loaded")
        try:
            choices = await _fp2_choices(coordinator.api)
        except AqaraApiError:
            return self.async_abort(reason="cannot_connect")
        options = self.config_entry.options
        current = options.get(CONF_DIDS, [])
        for did in current:
            choices.setdefault(did, did)
        # Devices the account no longer has: labelled, and unticked so saving drops them.
        for did in coordinator.gone:
            choices[did] = f"{did} (no longer in this Aqara account)"
        schema = vol.Schema(
            {
                vol.Required(CONF_DIDS, default=[d for d in current if d not in coordinator.gone]): cv.multi_select(choices),
                vol.Optional(CONF_REPORT_DIDS, default=options.get(CONF_REPORT_DIDS, [])): cv.multi_select(choices),
            }
        )
        return self.async_show_form(step_id="account", data_schema=schema)

    async def async_step_account(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """The form is shown as step "account" (its labels are under
        options.step.account), so its answer arrives here."""
        return await self.async_step_init(user_input)
