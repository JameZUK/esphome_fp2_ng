"""The bundled card: the repair raised while a separate copy is also loaded."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from homeassistant.components.lovelace.resources import ResourceStorageCollection
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from homeassistant.setup import async_setup_component

from custom_components.aqara_fp2 import CARD_ISSUE, other_card_urls
from custom_components.aqara_fp2.const import CARD_URL, DOMAIN

HACS_URL = "/hacsfiles/esphome_fp2_ng/card.js?hacstag=1234567"


def test_other_card_urls() -> None:
    resources = [
        {"url": HACS_URL},
        {"url": "/local/community/esphome_fp2_ng/card.js?v=1207719536-v2.0.1"},
        {"url": "/local/aqara-fp2-card.js?v=2"},
        {"url": "/local/fp2/card.js"},
        {"url": f"{CARD_URL}?v=1.0.0"},  # the integration's own copy
        {"url": "/hacsfiles/mushroom/mushroom.js"},
        {"url": "/local/card.js"},  # too generic to call
        {"url": None},
    ]
    assert other_card_urls(resources) == [
        HACS_URL,
        "/local/community/esphome_fp2_ng/card.js?v=1207719536-v2.0.1",
        "/local/aqara-fp2-card.js?v=2",
        "/local/fp2/card.js",
    ]


async def _resources(hass: HomeAssistant) -> ResourceStorageCollection:
    """Lovelace's stored resources, as Home Assistant keeps them."""
    ll_config = MagicMock(async_load=AsyncMock(return_value={}))
    resources = ResourceStorageCollection(hass, ll_config)
    await resources.async_get_info()
    hass.data["lovelace"] = SimpleNamespace(resources=resources)
    return resources


async def test_repair_while_a_second_copy_loads(hass: HomeAssistant) -> None:
    resources = await _resources(hass)
    item = await resources.async_create_item({"res_type": "module", "url": HACS_URL})
    assert await async_setup_component(hass, DOMAIN, {})
    await hass.async_block_till_done()

    issue = ir.async_get(hass).async_get_issue(DOMAIN, CARD_ISSUE)
    assert issue is not None
    assert issue.translation_placeholders == {"urls": HACS_URL}

    # Removing the download removes its resource, and the repair with it.
    await resources.async_delete_item(item["id"])
    await hass.async_block_till_done()
    assert ir.async_get(hass).async_get_issue(DOMAIN, CARD_ISSUE) is None

    # Adding one back raises it again.
    await resources.async_create_item({"res_type": "module", "url": "/local/aqara-fp2-card.js"})
    await hass.async_block_till_done()
    assert ir.async_get(hass).async_get_issue(DOMAIN, CARD_ISSUE) is not None


async def test_no_repair_for_other_cards(hass: HomeAssistant) -> None:
    resources = await _resources(hass)
    await resources.async_create_item({"res_type": "module", "url": "/hacsfiles/mushroom/mushroom.js"})
    assert await async_setup_component(hass, DOMAIN, {})
    await hass.async_block_till_done()
    assert ir.async_get(hass).async_get_issue(DOMAIN, CARD_ISSUE) is None


async def test_without_lovelace(hass: HomeAssistant) -> None:
    assert await async_setup_component(hass, DOMAIN, {})
    await hass.async_block_till_done()
    assert ir.async_get(hass).async_get_issue(DOMAIN, CARD_ISSUE) is None
