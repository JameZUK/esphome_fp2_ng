"""Live positions: tracking on only while a card is watching, and frames that
bypass Home Assistant's states while the Targets entity is disabled."""

import asyncio
from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta
import sys
from types import ModuleType, SimpleNamespace

import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry, async_capture_events, async_fire_time_changed

from homeassistant.const import EVENT_STATE_CHANGED
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import Unauthorized
from homeassistant.helpers import device_registry as dr, entity_registry as er
from homeassistant.setup import async_setup_component
from homeassistant.util import dt as dt_util

from custom_components.aqara_fp2.const import DOMAIN
from custom_components.aqara_fp2.live import DATA_LIVE, LINGER, RETURN_TIME

TARGETS = "sensor.fp2_office_targets"
SWITCH = "switch.fp2_office_report_targets"
STORE = "aqara_fp2.live_targets"
ONE, TWO = "AQECAAAAAAAAAAAAAAAB", "AQEDAAAAAAAAAAAAAAAB"


@dataclass
class TextSensorInfo:
    name: str
    key: int
    device_id: int = 0


@dataclass
class TextSensorState:
    key: int
    state: str
    missing_state: bool = False
    device_id: int = 0


class EspHomeData:
    """What live.py uses of the ESPHome integration's RuntimeEntryData."""

    def __init__(self, by_device: bool = True) -> None:
        self.by_device = by_device  # Home Assistant 2026.12 keys states by (device_id, key)
        self.info = {TextSensorInfo: {(0, 1): TextSensorInfo("Radar State", 1), (0, 42): TextSensorInfo("Targets", 42)}}
        self.state = defaultdict(dict)
        self.subs = {}

    def async_subscribe_state_update(self, device_id, state_type, key, update):
        slot = (state_type, device_id, key)
        self.subs[slot] = update
        return lambda: self.subs.pop(slot)

    def frame(self, value: str) -> None:
        self.state[TextSensorState][(0, 42) if self.by_device else 42] = TextSensorState(42, value)
        if update := self.subs.get((TextSensorState, 0, 42)):
            update()


class Fp2:
    """An FP2 in Home Assistant: its entities, its switch and the ESPHome data."""

    def __init__(self, hass: HomeAssistant, disabled: bool) -> None:
        self.hass = hass
        self.entry = MockConfigEntry(domain="esphome", data={"host": "fp2-office.local", "device_name": "fp2-office"})
        self.entry.add_to_hass(hass)
        self.data = self.entry.runtime_data = EspHomeData()
        self.device = dr.async_get(hass).async_get_or_create(
            config_entry_id=self.entry.entry_id, connections={(dr.CONNECTION_NETWORK_MAC, "aa:bb:cc:dd:ee:01")}, name="FP2 Office"
        )
        self.reg = er.async_get(hass)
        for domain, kind, name, off in (("sensor", "text_sensor", "Targets", disabled), ("switch", "switch", "Report Targets", False)):
            self.reg.async_get_or_create(
                domain, "esphome", f"AA:BB:CC:DD:EE:01/0/{kind}/{name}", config_entry=self.entry, device_id=self.device.id,
                original_name=name, suggested_object_id=f"fp2_office_{name}".lower().replace(" ", "_"),
                disabled_by=er.RegistryEntryDisabler.USER if off else None,
            )
        self.calls: list[str] = []
        self.confirm = True  # the switch follows its commands at once
        if not disabled:
            hass.states.async_set(TARGETS, "AA==")
        hass.states.async_set(SWITCH, "off")

        @callback
        def command(call) -> None:
            self.calls.append(call.service if call.data["entity_id"] == SWITCH else f"{call.data['entity_id']} {call.service}")
            if self.confirm:
                hass.states.async_set(call.data["entity_id"], "on" if call.service == "turn_on" else "off")

        hass.services.async_register("switch", "turn_on", command)
        hass.services.async_register("switch", "turn_off", command)

    @property
    def tracking(self) -> str:
        return self.hass.states.get(SWITCH).state


class Card:
    """A card in a browser tab of its own."""

    def __init__(self, client) -> None:
        self.client = client
        self.sub = None

    async def watch(self, device_id: str, what: str = "targets"):
        await self.client.send_json_auto_id({"type": f"{DOMAIN}/subscribe_{what}", "device_id": device_id})
        msg = await self.client.receive_json()
        self.sub = msg["id"]
        return msg

    async def frame(self):
        async with asyncio.timeout(2):
            msg = await self.client.receive_json()
        assert msg["type"] == "event" and msg["id"] == self.sub, msg
        ((_, frame),) = msg["event"].items()
        return frame

    async def leave(self) -> None:
        await self.client.send_json_auto_id({"type": "unsubscribe_events", "subscription": self.sub})
        while (await self.client.receive_json())["type"] != "result":
            pass


@pytest.fixture(autouse=True)
def aioesphomeapi(monkeypatch):
    module = ModuleType("aioesphomeapi")
    module.TextSensorInfo, module.TextSensorState = TextSensorInfo, TextSensorState
    monkeypatch.setitem(sys.modules, "aioesphomeapi", module)
    return module


@pytest.fixture
def card(hass: HomeAssistant, hass_ws_client):
    async def open_card() -> Card:
        return Card(await hass_ws_client(hass))

    return open_card


async def start(hass: HomeAssistant, disabled: bool = False) -> Fp2:
    fp2 = Fp2(hass, disabled)
    assert await async_setup_component(hass, DOMAIN, {})
    await hass.async_block_till_done()
    return fp2


async def later(hass: HomeAssistant, seconds: float) -> None:
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=seconds + 1))
    await hass.async_block_till_done()


async def test_tracking_follows_the_viewers(hass: HomeAssistant, card) -> None:
    fp2 = await start(hass)
    first, second = await card(), await card()
    assert (await first.watch(fp2.device.id))["success"]
    assert await first.frame() is None  # the card reads the entity
    assert fp2.tracking == "on"
    await second.watch(fp2.device.id)
    assert fp2.calls == ["turn_on"]

    await first.leave()
    await later(hass, LINGER)
    assert fp2.tracking == "on"  # the second card is still watching

    await second.leave()
    await hass.async_block_till_done()
    assert fp2.tracking == "on"  # a card moved within a view comes straight back
    await later(hass, LINGER)
    assert fp2.calls == ["turn_on", "turn_off"]


async def test_closed_tab_stops_tracking(hass: HomeAssistant, card) -> None:
    fp2 = await start(hass)
    tab = await card()
    await tab.watch(fp2.device.id)
    await tab.client.close()
    await hass.async_block_till_done()
    await later(hass, LINGER)
    assert fp2.tracking == "off"


async def test_card_back_within_the_linger_time(hass: HomeAssistant, card) -> None:
    fp2 = await start(hass)
    tab = await card()
    await tab.watch(fp2.device.id)
    await tab.leave()
    await tab.watch(fp2.device.id)
    await later(hass, LINGER)
    assert fp2.calls == ["turn_on"]


async def test_tracking_a_person_turned_on_stays_on(hass: HomeAssistant, card) -> None:
    fp2 = await start(hass)
    hass.states.async_set(SWITCH, "on")
    tab = await card()
    await tab.watch(fp2.device.id)
    await tab.leave()
    await later(hass, LINGER)
    assert fp2.calls == [] and fp2.tracking == "on"


@pytest.mark.parametrize("by_device", [True, False])
async def test_frames_bypass_the_states(hass: HomeAssistant, card, by_device: bool) -> None:
    fp2 = await start(hass, disabled=True)
    fp2.data.by_device = by_device
    first, second = await card(), await card()
    await first.watch(fp2.device.id)
    assert await first.frame() == ""
    await second.watch(fp2.device.id)
    assert await second.frame() == ""
    changes = async_capture_events(hass, EVENT_STATE_CHANGED)
    for value in (ONE, TWO, "AA=="):
        fp2.data.frame(value)
        assert await first.frame() == value
        assert await second.frame() == value
    await hass.async_block_till_done()
    assert changes == [] and hass.states.get(TARGETS) is None

    fp2.data.frame(ONE)
    assert await first.frame() == ONE and await second.frame() == ONE
    late = await card()
    await late.watch(fp2.device.id)
    assert await late.frame() == ONE  # what is on the map now, at once

    for tab in (first, second, late):
        await tab.leave()
    await later(hass, LINGER)
    assert fp2.data.subs == {} and fp2.tracking == "off"


async def test_turning_recording_off_and_on_while_watching(hass: HomeAssistant, card) -> None:
    fp2 = await start(hass)
    tab, admin = await card(), await card()
    await tab.watch(fp2.device.id)
    assert await tab.frame() is None

    async def record(on: bool):
        await admin.client.send_json_auto_id({"type": f"{DOMAIN}/record_targets", "device_id": fp2.device.id, "record": on})
        msg = await admin.client.receive_json()
        assert msg["success"] and msg["result"] == {"entity_id": TARGETS, "record": on}

    await record(False)
    assert fp2.reg.async_get(TARGETS).disabled_by is er.RegistryEntryDisabler.USER
    assert await tab.frame() == ""
    assert fp2.data.subs == {}  # the entity still has its place in the ESPHome data
    hass.states.async_remove(TARGETS)
    await hass.async_block_till_done()
    assert await tab.frame() == ""
    fp2.data.frame(ONE)
    assert await tab.frame() == ONE

    # Let go before Home Assistant loads the entity again.
    await record(True)
    assert await tab.frame() is None
    assert fp2.data.subs == {}
    await tab.leave()
    await later(hass, LINGER)


async def test_turned_off_by_a_person_stays_off(hass: HomeAssistant, card) -> None:
    fp2 = await start(hass)
    tab = await card()
    await tab.watch(fp2.device.id)
    hass.states.async_set(SWITCH, "off")
    await hass.async_block_till_done()
    assert fp2.calls == ["turn_on"]
    # Opening another card asks for it again.
    other = await card()
    await other.watch(fp2.device.id)
    assert fp2.calls == ["turn_on", "turn_on"]
    await tab.leave()
    await other.leave()
    await later(hass, LINGER)
    assert fp2.tracking == "off"


async def test_sensor_restart(hass: HomeAssistant, card) -> None:
    """Report Targets is off after every boot of the sensor."""
    fp2 = await start(hass, disabled=True)
    tab = await card()
    await tab.watch(fp2.device.id)
    assert await tab.frame() == ""
    fp2.data.frame(ONE)
    assert await tab.frame() == ONE
    hass.states.async_set(SWITCH, "unavailable")
    await hass.async_block_till_done()
    assert await tab.frame() == ""
    hass.states.async_set(SWITCH, "off")
    await hass.async_block_till_done()
    assert fp2.calls == ["turn_on", "turn_on"] and fp2.tracking == "on"
    await tab.leave()
    await later(hass, LINGER)


async def test_esphome_entry_reload(hass: HomeAssistant, card) -> None:
    fp2 = await start(hass, disabled=True)
    tab = await card()
    await tab.watch(fp2.device.id)
    assert await tab.frame() == ""
    hass.states.async_set(SWITCH, "unavailable")
    await hass.async_block_till_done()
    assert await tab.frame() == ""
    fp2.data = fp2.entry.runtime_data = EspHomeData()
    hass.states.async_set(SWITCH, "on")
    await hass.async_block_till_done()
    assert await tab.frame() == ""
    fp2.data.frame(TWO)
    assert await tab.frame() == TWO
    await tab.leave()
    await later(hass, LINGER)


async def test_card_opened_as_tracking_turns_off(hass: HomeAssistant, card) -> None:
    """The switch confirms a command a moment later: that isn't a person turning it off."""
    fp2 = await start(hass)
    tab = await card()
    await tab.watch(fp2.device.id)
    await tab.leave()
    fp2.confirm = False
    await later(hass, LINGER)
    assert fp2.calls == ["turn_on", "turn_off"] and fp2.tracking == "on"
    await tab.watch(fp2.device.id)
    assert fp2.calls == ["turn_on", "turn_off", "turn_on"]
    hass.states.async_set(SWITCH, "off")
    await hass.async_block_till_done()
    fp2.confirm = True
    hass.states.async_set(SWITCH, "on")
    await tab.leave()
    await later(hass, LINGER)
    assert fp2.tracking == "off"


@pytest.mark.parametrize("returns", [True, False])
async def test_left_on_over_a_restart(hass: HomeAssistant, card, hass_storage, returns: bool) -> None:
    hass_storage[STORE] = {"version": 1, "minor_version": 1, "key": STORE, "data": {"turned_on": []}}
    fp2 = Fp2(hass, False)
    hass_storage[STORE]["data"]["turned_on"] = [fp2.device.id]
    hass.states.async_set(SWITCH, "on")
    assert await async_setup_component(hass, DOMAIN, {})
    await hass.async_block_till_done()
    tab = await card()
    if returns:
        await tab.watch(fp2.device.id)
    await later(hass, RETURN_TIME)
    assert fp2.tracking == ("on" if returns else "off")
    if returns:
        await tab.leave()
        await later(hass, LINGER)
        assert fp2.tracking == "off"
    await later(hass, 5)
    assert hass_storage[STORE]["data"]["turned_on"] == []


async def test_offline_sensor_turned_off_when_a_card_next_leaves(hass: HomeAssistant, card) -> None:
    fp2 = await start(hass)
    tab = await card()
    await tab.watch(fp2.device.id)
    hass.states.async_set(SWITCH, "unavailable")
    await tab.leave()
    await later(hass, LINGER)
    assert hass.data[DATA_LIVE].owned(fp2.device.id)
    hass.states.async_set(SWITCH, "on")  # lost the network, didn't restart
    await tab.watch(fp2.device.id)
    await tab.leave()
    await later(hass, LINGER)
    assert fp2.calls == ["turn_on", "turn_off"]


async def test_changed_esphome_internals(hass: HomeAssistant, card, caplog) -> None:
    fp2 = await start(hass, disabled=True)
    fp2.entry.runtime_data = SimpleNamespace()
    tab = await card()
    assert (await tab.watch(fp2.device.id))["success"]
    assert await tab.frame() == ""
    hass.states.async_set(SWITCH, "unavailable")
    hass.states.async_set(SWITCH, "on")
    await hass.async_block_till_done()
    assert caplog.text.count("doesn't hand over") == 1
    await tab.leave()
    await later(hass, LINGER)


async def test_refused_or_unknown(hass: HomeAssistant, card, hass_ws_client, hass_read_only_access_token) -> None:
    fp2 = await start(hass)
    tab = await card()
    msg = await tab.watch("no-such-device")
    assert not msg["success"] and msg["error"]["code"] == "not_found"

    # A user who can't switch it on doesn't count as a viewer.
    reader = Card(await hass_ws_client(hass, hass_read_only_access_token))

    async def refuse(call) -> None:
        raise Unauthorized

    hass.services.async_register("switch", "turn_on", refuse)
    msg = await reader.watch(fp2.device.id)
    assert not msg["success"] and msg["error"]["code"] == "unauthorized"
    await reader.client.send_json_auto_id({"type": f"{DOMAIN}/record_targets", "device_id": fp2.device.id, "record": False})
    msg = await reader.client.receive_json()
    assert not msg["success"] and msg["error"]["code"] == "unauthorized"
    await later(hass, LINGER)
    assert hass.data[DATA_LIVE].device(fp2.device.id).viewers == 0
    assert fp2.reg.async_get(TARGETS).disabled_by is None


async def test_map_actions_says_if_live_positions_are_there(hass: HomeAssistant, card) -> None:
    fp2 = await start(hass, disabled=True)
    tab = await card()
    for expected in (True, False):
        await tab.client.send_json_auto_id({"type": f"{DOMAIN}/map_actions", "device_id": fp2.device.id})
        assert (await tab.client.receive_json())["result"]["live_targets"] is expected
        fp2.reg.async_remove(SWITCH)


# ---------- the radar's debug text ----------

DEBUG_SWITCH = "switch.fp2_office_radar_debug_text"
DEBUG_DATA = "sensor.fp2_office_radar_debug_data"
TEXT = "FrameCount=7\ndynamic point num=4 static point num=24\nusetime=115.8\n"


def add_radar_text(hass: HomeAssistant, fp2: Fp2, disabled: bool = True) -> None:
    """The entities of radar_debug_switch and radar_debug_sensor."""
    for domain, kind, name, off in (("sensor", "text_sensor", "Radar Debug Data", disabled), ("switch", "switch", "Radar Debug Text", False)):
        fp2.reg.async_get_or_create(
            domain, "esphome", f"AA:BB:CC:DD:EE:01/0/{kind}/{name}", config_entry=fp2.entry, device_id=fp2.device.id,
            original_name=name, suggested_object_id=f"fp2_office_{name}".lower().replace(" ", "_"),
            disabled_by=er.RegistryEntryDisabler.INTEGRATION if off else None,
        )
    hass.states.async_set(DEBUG_SWITCH, "off")
    fp2.data.info[TextSensorInfo][(0, 77)] = TextSensorInfo("Radar Debug Data", 77)


def radar_says(fp2: Fp2, text: str) -> None:
    fp2.data.state[TextSensorState][(0, 77)] = TextSensorState(77, text)
    if update := fp2.data.subs.get((TextSensorState, 0, 77)):
        update()


async def test_radar_text_only_while_watched(hass: HomeAssistant, card) -> None:
    """The switch is on while the viewer is open, the text goes to it alone,
    and live tracking isn't touched."""
    fp2 = await start(hass)
    add_radar_text(hass, fp2)
    radar_says(fp2, "from last time")
    changes = async_capture_events(hass, EVENT_STATE_CHANGED)
    viewer = await card()
    assert (await viewer.watch(fp2.device.id, "radar_text"))["success"]
    assert await viewer.frame() == ""  # not what was sent the last time
    assert fp2.calls == [f"{DEBUG_SWITCH} turn_on"]
    radar_says(fp2, TEXT)
    assert await viewer.frame() == TEXT
    assert {e.data["entity_id"] for e in changes} == {DEBUG_SWITCH}
    await viewer.leave()
    await later(hass, LINGER)
    assert fp2.calls == [f"{DEBUG_SWITCH} turn_on", f"{DEBUG_SWITCH} turn_off"]
    assert fp2.tracking == "off" and not fp2.data.subs


async def test_radar_text_and_positions_together(hass: HomeAssistant, card) -> None:
    fp2 = await start(hass, disabled=True)
    add_radar_text(hass, fp2)
    viewer, main = await card(), await card()
    await viewer.watch(fp2.device.id, "radar_text")
    await main.watch(fp2.device.id)
    assert await viewer.frame() == "" and await main.frame() == ""
    radar_says(fp2, TEXT)
    fp2.data.frame(ONE)
    assert await viewer.frame() == TEXT and await main.frame() == ONE
    await viewer.leave()
    await later(hass, LINGER)
    assert hass.states.get(DEBUG_SWITCH).state == "off" and fp2.tracking == "on"


async def test_radar_text_left_on_over_a_restart(hass: HomeAssistant, hass_storage) -> None:
    hass_storage[STORE] = {"version": 1, "key": STORE, "data": {"turned_on": []}}
    fp2 = Fp2(hass, False)
    add_radar_text(hass, fp2)
    hass.states.async_set(DEBUG_SWITCH, "on")
    hass_storage[STORE]["data"]["turned_on"] = [f"{fp2.device.id}/radar_text", f"{fp2.device.id}/a_later_version"]
    assert await async_setup_component(hass, DOMAIN, {})
    await hass.async_block_till_done()
    await later(hass, RETURN_TIME)
    assert fp2.calls == [f"{DEBUG_SWITCH} turn_off"]


async def test_enabled_radar_text_entity_says_so(hass: HomeAssistant, card) -> None:
    fp2 = await start(hass)
    add_radar_text(hass, fp2, disabled=False)
    viewer = await card()
    await viewer.watch(fp2.device.id, "radar_text")
    assert await viewer.frame() is None


async def test_radar_text_refused_or_missing(hass: HomeAssistant, card, hass_ws_client, hass_read_only_access_token) -> None:
    fp2 = await start(hass)
    client = await hass_ws_client(hass)

    async def has_text() -> bool:
        await client.send_json_auto_id({"type": f"{DOMAIN}/map_actions", "device_id": fp2.device.id})
        return (await client.receive_json())["result"]["radar_text"]

    assert (await (await card()).watch(fp2.device.id, "radar_text"))["error"]["code"] == "not_found"
    assert not await has_text()
    add_radar_text(hass, fp2)
    assert await has_text()
    user = next(u for u in await hass.auth.async_get_users() if u.name == "Mock User" and not u.is_admin)
    user.mock_policy({"entities": {"entity_ids": {DEBUG_SWITCH: True}}})
    limited = Card(await hass_ws_client(hass, hass_read_only_access_token))
    assert (await limited.watch(fp2.device.id, "radar_text"))["error"]["code"] == "unauthorized"
    assert not fp2.calls
