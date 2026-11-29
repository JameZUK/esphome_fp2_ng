"""Config flow: log in to Aqara, then pick which FP2s to check."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import ConfigFlow, ConfigFlowResult, OptionsFlow
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME
from homeassistant.core import callback
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import (
    SelectSelector,
    SelectSelectorConfig,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .api import AqaraApiError, AqaraAppApi, AqaraAuthError, password_md5
from .const import (
    CONF_DIDS,
    CONF_PASSWORD_MD5,
    CONF_REGION,
    CONF_REPORT_DIDS,
    CONF_TOKEN,
    CONF_USER_ID,
    DOMAIN,
    FP2_MODEL,
    REGIONS,
)

PASSWORD_SELECTOR = TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))


async def _fp2_choices(api: AqaraAppApi) -> dict[str, str]:
    """did -> 'name (installed firmware)' for every FP2 on the account."""
    return {
        d["did"]: f"{d.get('deviceName') or d['did']} ({d.get('firmwareVersion') or 'unknown'})"
        for d in await api.devices()
        if d.get("model") == FP2_MODEL and d.get("did")
    }


class AqaraFp2FirmwareConfigFlow(ConfigFlow, domain=DOMAIN):
    """Log in, then choose FP2s."""

    VERSION = 1

    def __init__(self) -> None:
        self._api: AqaraAppApi | None = None
        self._data: dict[str, Any] = {}
        self._choices: dict[str, str] = {}

    async def _login(self, region: str, username: str, password: str) -> tuple[AqaraAppApi | None, str | None]:
        api = AqaraAppApi(async_get_clientsession(self.hass), REGIONS[region])
        try:
            await api.login(username, password_md5(password))
        except AqaraAuthError:
            return None, "invalid_auth"
        except AqaraApiError:
            return None, "cannot_connect"
        return api, None

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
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
                    CONF_REGION: region,
                    CONF_USERNAME: user_input[CONF_USERNAME],
                    CONF_PASSWORD_MD5: password_md5(user_input[CONF_PASSWORD]),
                    CONF_USER_ID: api.user_id,
                    CONF_TOKEN: api.token,
                }
                return await self.async_step_devices()
        schema = vol.Schema(
            {
                vol.Required(CONF_REGION, default="EU"): SelectSelector(
                    SelectSelectorConfig(options=list(REGIONS))
                ),
                vol.Required(CONF_USERNAME): str,
                vol.Required(CONF_PASSWORD): PASSWORD_SELECTOR,
            }
        )
        return self.async_show_form(step_id="user", data_schema=schema, errors=errors)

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
        schema = vol.Schema(
            {vol.Required(CONF_DIDS, default=list(self._choices)): cv.multi_select(self._choices)}
        )
        return self.async_show_form(step_id="devices", data_schema=schema)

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
    def async_get_options_flow(config_entry) -> OptionsFlow:
        return AqaraFp2FirmwareOptionsFlow()


class AqaraFp2FirmwareOptionsFlow(OptionsFlow):
    """Change which FP2s are checked."""

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if user_input is not None:
            return self.async_create_entry(
                data={
                    CONF_DIDS: user_input[CONF_DIDS],
                    CONF_REPORT_DIDS: [d for d in user_input.get(CONF_REPORT_DIDS, []) if d in user_input[CONF_DIDS]],
                }
            )
        coordinator = self.config_entry.runtime_data
        try:
            choices = await _fp2_choices(coordinator.api)
        except AqaraApiError:
            return self.async_abort(reason="cannot_connect")
        options = self.config_entry.options
        current = options.get(CONF_DIDS, [])
        for did in current:
            choices.setdefault(did, did)
        schema = vol.Schema(
            {
                vol.Required(CONF_DIDS, default=current): cv.multi_select(choices),
                vol.Optional(CONF_REPORT_DIDS, default=options.get(CONF_REPORT_DIDS, [])): cv.multi_select(choices),
            }
        )
        return self.async_show_form(step_id="init", data_schema=schema)
