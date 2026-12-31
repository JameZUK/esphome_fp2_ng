"""Heat-map history: decoding, hourly buckets, queries, storage, backfill, API."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta
from unittest.mock import patch

import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry, async_fire_time_changed

from custom_components.aqara_fp2.const import CONF_KEEP_DAYS, CONF_KIND, DOMAIN, KIND_HEATMAP
from custom_components.aqara_fp2.heatmap import (
    CONF_ENTITY_UUID,
    HeatmapArchive,
    decode_summary,
    pack_hour,
    unpack_hour,
)
from homeassistant import config_entries
from homeassistant.const import CONF_ENTITY_ID
from homeassistant.core import HomeAssistant, ServiceCall, State, SupportsResponse
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import device_registry as dr, entity_registry as er, issue_registry as ir
from homeassistant.util import dt as dt_util

HEAT = "sensor.fp2_office_occupancy_heatmap"
UTC = dt_util.UTC


def summary(seq: int, entries: list[tuple[int, int, int]]) -> str:
    """Encode a summary like FP2Component::heatmap_flush_."""
    b = bytearray([1, (seq >> 8) & 255, seq & 255, 60])
    for cell, posture, secs in entries:
        w = (cell << 14) | (posture << 12) | secs
        b += w.to_bytes(3, "big")
    return base64.b64encode(bytes(b)).decode()


@pytest.fixture
def fp2_entity(hass: HomeAssistant) -> er.RegistryEntry:
    """An ESPHome FP2 device with its occupancy_heatmap sensor."""
    esp = MockConfigEntry(domain="esphome")
    esp.add_to_hass(hass)
    device = dr.async_get(hass).async_get_or_create(
        config_entry_id=esp.entry_id,
        connections={(dr.CONNECTION_NETWORK_MAC, "aa:bb:cc:dd:ee:ff")},
        name="FP2 Office",
    )
    return er.async_get(hass).async_get_or_create(
        "sensor", "esphome", "aabbccddeeff-occupancy_heatmap",
        suggested_object_id="fp2_office_occupancy_heatmap", device_id=device.id, config_entry=esp,
    )


def heat_entry(reg: er.RegistryEntry, keep_days: int = 0) -> MockConfigEntry:
    return MockConfigEntry(
        domain=DOMAIN,
        title="Heat map: FP2 Office",
        unique_id=f"heatmap_{reg.unique_id}",
        data={CONF_KIND: KIND_HEATMAP, CONF_ENTITY_ID: reg.entity_id, CONF_ENTITY_UUID: reg.id},
        options={CONF_KEEP_DAYS: keep_days},
    )


async def setup_entry(hass: HomeAssistant, entry: MockConfigEntry, history: list[State] | None = None) -> HeatmapArchive:
    entry.add_to_hass(hass)
    with patch("custom_components.aqara_fp2.heatmap._read_history", return_value=history or []):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
    return entry.runtime_data


async def push(hass: HomeAssistant, freezer, when: str, value: str) -> None:
    freezer.move_to(when)
    hass.states.async_set(HEAT, value)
    await hass.async_block_till_done()


# ---------- formats ----------


def test_decode_summary() -> None:
    seq, entries = decode_summary(summary(513, [(0, 1, 30), (895, 3, 4095), (100, 0, 0)]))
    assert seq == 513
    assert entries == [(0, 1, 30), (895, 3, 4095)]  # zero-second entries dropped
    assert decode_summary("unknown") is None
    assert decode_summary("not base64!") is None
    assert decode_summary(base64.b64encode(b"\x02\x00\x00\x3c").decode()) is None  # other format
    assert decode_summary(summary(1, [])) == (1, [])


def test_pack_roundtrip() -> None:
    entries = {(5 << 2) | 1: 60, (895 << 2) | 3: 7200, (6 << 2) | 0: 0}
    assert unpack_hour(pack_hour(entries)) == {(5 << 2) | 1: 60, (895 << 2) | 3: 7200}


# ---------- live updates and queries ----------


async def test_hourly_buckets_and_query(hass: HomeAssistant, fp2_entity, hass_ws_client) -> None:
    """The clock isn't moved here (the websocket client's token would expire):
    summaries are dated in the future and bucketed by their own timestamps."""
    await hass.config.async_set_time_zone("Europe/London")
    archive = await setup_entry(hass, heat_entry(fp2_entity))

    def at(text: str, value: str) -> State:
        return State(HEAT, value, last_updated=dt_util.parse_datetime(text))

    # 1 March 2027 is a Monday; London is on UTC then.
    assert await archive.async_add_state(at("2027-03-01T09:01:00+00:00", summary(1, [(10, 2, 50)])))
    assert await archive.async_add_state(at("2027-03-01T09:02:00+00:00", summary(2, [(10, 2, 55), (11, 1, 5)])))
    assert await archive.async_add_state(at("2027-03-01T18:30:00+00:00", summary(3, [(200, 3, 60)])))
    assert await archive.async_add_state(at("2027-03-06T10:00:00+00:00", summary(4, [(10, 2, 60)])))  # Saturday
    # The same state again (e.g. a reconnect) is not counted twice.
    assert not await archive.async_add_state(at("2027-03-06T10:00:00+00:00", summary(4, [(10, 2, 60)])))
    assert archive.coverage()["hours"] == 3

    result = await archive.async_query(None, None, None, None, None)
    assert result["cells"] == [[10, 2, 165], [11, 1, 5], [200, 3, 60]]
    assert [0, 9, 2, 105] in result["profile"] and [5, 10, 2, 60] in result["profile"]

    mornings = await archive.async_query(None, None, list(range(6, 12)), None, None)
    assert mornings["cells"] == [[10, 2, 165], [11, 1, 5]]
    weekdays = await archive.async_query(None, None, None, [0, 1, 2, 3, 4], None)
    assert weekdays["cells"] == [[10, 2, 105], [11, 1, 5], [200, 3, 60]]
    ranged = await archive.async_query(
        datetime(2027, 3, 1, 12, tzinfo=UTC), datetime(2027, 3, 7, tzinfo=UTC), None, None, None
    )
    assert ranged["cells"] == [[10, 2, 60], [200, 3, 60]]
    # cells restricts the profile only
    only = await archive.async_query(None, None, None, None, [200])
    assert len(only["cells"]) == 3 and only["profile"] == [[0, 18, 3, 60]]

    # Over the websocket API
    client = await hass_ws_client(hass)
    await client.send_json_auto_id({"type": "aqara_fp2/heatmap", "entity_id": HEAT, "weekdays": [5, 6]})
    msg = await client.receive_json()
    assert msg["success"], msg
    assert msg["result"]["cells"] == [[10, 2, 60]]
    assert msg["result"]["first"].startswith("2027-03-01T09:00") and msg["result"]["backfilled"] is True
    await client.send_json_auto_id(
        {"type": "aqara_fp2/heatmap", "entity_id": HEAT, "start": "2027-03-01T00:00:00Z", "end": "2027-03-02T00:00:00Z", "hours": [18]}
    )
    msg = await client.receive_json()
    assert msg["success"] and msg["result"]["cells"] == [[200, 3, 60]]
    await client.send_json_auto_id({"type": "aqara_fp2/heatmap", "entity_id": "sensor.nope"})
    msg = await client.receive_json()
    assert not msg["success"] and msg["error"]["code"] == "not_found"


async def test_local_hours_follow_the_time_zone(hass: HomeAssistant, fp2_entity, freezer) -> None:
    await hass.config.async_set_time_zone("Europe/London")
    freezer.move_to("2026-07-06 06:00:00+00:00")  # summer: London is UTC+1
    archive = await setup_entry(hass, heat_entry(fp2_entity))
    await push(hass, freezer, "2026-07-06 08:30:00+00:00", summary(1, [(1, 1, 30)]))  # 09:30 local
    assert (await archive.async_query(None, None, [9], None, None))["cells"] == [[1, 1, 30]]
    assert (await archive.async_query(None, None, [8], None, None))["cells"] == []


# ---------- the sensor's mount ----------


@pytest.fixture
def fp2_map(hass: HomeAssistant, fp2_entity) -> dict:
    """What the sensor's get_map_config answers; "offline" makes it fail, as ESPHome does."""
    esp = hass.config_entries.async_get_entry(fp2_entity.config_entry_id)
    hass.config_entries.async_update_entry(esp, data={"device_name": "fp2-office"})
    answer = {"version": 2, "mounting_position": "wall", "left_right_reverse": False}

    async def get_map_config(call: ServiceCall) -> dict:
        if answer.get("offline"):
            raise HomeAssistantError("not connected")
        return dict(answer)

    hass.services.async_register(
        "esphome", "fp2_office_get_map_config", get_map_config, supports_response=SupportsResponse.ONLY
    )
    return answer


async def test_mount_change_is_noted(hass: HomeAssistant, fp2_entity, fp2_map, freezer) -> None:
    """Asked once an hour. A sensor that is offline or restarts hasn't changed,
    nor has the first mount known."""
    freezer.move_to("2026-11-10 09:20:00+00:00")
    entry = heat_entry(fp2_entity)
    archive = await setup_entry(hass, entry)
    await push(hass, freezer, "2026-11-10 09:25:00+00:00", summary(1, [(1, 1, 30)]))

    async def an_hour_later(**changed) -> str | None:
        fp2_map.update(changed)
        freezer.tick(timedelta(hours=1))
        async_fire_time_changed(hass)
        await hass.async_block_till_done(wait_background_tasks=True)
        return archive.mount_since and dt_util.utc_from_timestamp(archive.mount_since * 3600).strftime("%H:%M")

    assert await an_hour_later() is None
    assert await an_hour_later(offline=True) is None
    assert await an_hour_later(offline=False) is None
    # 13:25: mirrored since some time after 12:25, so 14:00 is the first hour
    # that is all from after it.
    assert await an_hour_later(left_right_reverse=True) == "14:00"
    assert await an_hour_later() == "14:00"
    assert await an_hour_later(mounting_position="left_upper_corner") == "16:00"
    assert await an_hour_later(offline=True) == "16:00"

    # Both are kept over a restart of Home Assistant, here a reload.
    fp2_map["offline"] = False
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    archive = entry.runtime_data
    assert await an_hour_later() == "16:00"
    # What was counted before a change stays: only Suggest zones leaves it out.
    assert archive.coverage()["hours"] == 1


async def test_mount_since_command(hass: HomeAssistant, fp2_entity, fp2_map, hass_ws_client) -> None:
    """The card gets the time of the last change, and one saved just now counts."""
    await setup_entry(hass, heat_entry(fp2_entity))
    client = await hass_ws_client(hass)

    async def ask(entity_id: str = HEAT) -> dict:
        await client.send_json_auto_id({"type": "aqara_fp2/mount_since", "entity_id": entity_id})
        return await client.receive_json()

    assert (await ask())["result"] == {"entity_id": HEAT, "since": None}
    fp2_map["offline"] = True
    assert (await ask())["result"]["since"] is None
    fp2_map.update(offline=False, left_right_reverse=True)
    before = dt_util.utcnow()
    since = dt_util.parse_datetime((await ask())["result"]["since"])
    assert since.minute == since.second == 0 and timedelta(0) < since - before <= timedelta(hours=1)
    assert dt_util.parse_datetime((await ask())["result"]["since"]) == since
    assert (await ask("sensor.nope"))["error"]["code"] == "not_found"


async def test_mount_of_a_sensor_without_map_actions(hass: HomeAssistant, fp2_entity, hass_ws_client) -> None:
    await setup_entry(hass, heat_entry(fp2_entity))
    client = await hass_ws_client(hass)
    await client.send_json_auto_id({"type": "aqara_fp2/mount_since", "entity_id": HEAT})
    assert (await client.receive_json())["result"]["since"] is None


# ---------- storage ----------


async def test_shards_save_and_reload(hass: HomeAssistant, fp2_entity, freezer, hass_storage) -> None:
    freezer.move_to("2026-10-31 22:00:00+00:00")
    entry = heat_entry(fp2_entity)
    archive = await setup_entry(hass, entry)
    await push(hass, freezer, "2026-10-31 23:10:00+00:00", summary(1, [(3, 1, 40)]))
    await push(hass, freezer, "2026-11-01 00:10:00+00:00", summary(2, [(4, 2, 50)]))
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()

    base = f"{DOMAIN}.heatmap.{entry.entry_id}"
    assert set(hass_storage[base]["data"]["months"]) == {"2026-10", "2026-11"}
    assert len(hass_storage[f"{base}.2026-10"]["data"]["hours"]) == 1
    assert len(hass_storage[f"{base}.2026-11"]["data"]["hours"]) == 1

    with patch("custom_components.aqara_fp2.heatmap._read_history", return_value=[]):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
    archive = entry.runtime_data
    assert (await archive.async_query(None, None, None, None, None))["cells"] == [[3, 1, 40], [4, 2, 50]]
    assert archive.coverage()["hours"] == 2

    # Deleting the entry deletes its history.
    assert await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    assert not [k for k in hass_storage if k.startswith(base)]


async def test_retention(hass: HomeAssistant, fp2_entity, freezer, hass_storage) -> None:
    freezer.move_to("2026-09-01 10:00:00+00:00")
    entry = heat_entry(fp2_entity, keep_days=30)
    archive = await setup_entry(hass, entry)
    await push(hass, freezer, "2026-09-01 10:30:00+00:00", summary(1, [(1, 1, 10)]))
    await push(hass, freezer, "2026-10-15 10:30:00+00:00", summary(2, [(2, 1, 20)]))
    await push(hass, freezer, "2026-11-01 10:30:00+00:00", summary(3, [(3, 1, 30)]))
    await archive.async_prune()
    assert (await archive.async_query(None, None, None, None, None))["cells"] == [[2, 1, 20], [3, 1, 30]]
    assert f"{DOMAIN}.heatmap.{entry.entry_id}.2026-09" not in hass_storage  # emptied month removed

    # Shortening keep_days through the options drops more on reload.
    hass.config_entries.async_update_entry(entry, options={CONF_KEEP_DAYS: 7})
    await hass.async_block_till_done()
    archive = entry.runtime_data
    assert (await archive.async_query(None, None, None, None, None))["cells"] == [[3, 1, 30]]


# ---------- backfill ----------


async def test_backfill_from_recorder(hass: HomeAssistant, fp2_entity, freezer) -> None:
    freezer.move_to("2026-11-10 12:00:00+00:00")
    old = [
        State(HEAT, summary(1, [(7, 2, 60)]), last_updated=datetime(2026, 11, 3, 9, 1, tzinfo=UTC)),
        State(HEAT, summary(2, [(7, 2, 60)]), last_updated=datetime(2026, 11, 3, 9, 2, tzinfo=UTC)),
        State(HEAT, "unavailable", last_updated=datetime(2026, 11, 3, 9, 3, tzinfo=UTC)),
        State(HEAT, summary(3, [(8, 3, 60)]), last_updated=datetime(2026, 11, 9, 2, 0, tzinfo=UTC)),
    ]
    entry = heat_entry(fp2_entity)
    archive = await setup_entry(hass, entry, history=old)
    cov = archive.coverage()
    assert cov["backfill"] == "done" and cov["hours"] == 2
    assert (await archive.async_query(None, None, None, None, None))["cells"] == [[7, 2, 120], [8, 3, 60]]

    # A state at the backfill's end is the backfill's; later ones are live.
    stale = State(HEAT, summary(4, [(9, 1, 60)]), last_updated=archive.backfill_end)
    assert not await archive.async_add_state(stale)
    await push(hass, freezer, "2026-11-10 12:05:00+00:00", summary(5, [(9, 1, 60)]))
    assert [9, 1, 60] in (await archive.async_query(None, None, None, None, None))["cells"]

    # The backfill runs once: a reload doesn't read the recorder again.
    assert await hass.config_entries.async_unload(entry.entry_id)
    with patch("custom_components.aqara_fp2.heatmap._read_history", return_value=old) as read:
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
    read.assert_not_called()


# ---------- config flow and sensor ----------


async def test_heatmap_flow(hass: HomeAssistant, fp2_entity) -> None:
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    assert result["type"] is FlowResultType.MENU
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"next_step_id": "heatmap"})
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "heatmap"
    with patch("custom_components.aqara_fp2.heatmap._read_history", return_value=[]):
        result = await hass.config_entries.flow.async_configure(result["flow_id"], {CONF_ENTITY_ID: HEAT, CONF_KEEP_DAYS: 365})
        await hass.async_block_till_done()
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"] == {CONF_KIND: KIND_HEATMAP, CONF_ENTITY_ID: HEAT, CONF_ENTITY_UUID: fp2_entity.id}
    assert result["options"] == {CONF_KEEP_DAYS: 365}
    assert result["title"] == "Heat map: FP2 Office"

    # Every heat-map sensor now has its history kept.
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"next_step_id": "heatmap"})
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "no_heatmap"


async def test_heatmap_flow_after_rename(hass: HomeAssistant, fp2_entity, freezer) -> None:
    """A sensor whose history is kept isn't offered again once renamed, and a
    renamed sensor without history is still found by its ESPHome unique ID."""
    freezer.move_to("2026-11-10 12:00:00+00:00")
    await setup_entry(hass, heat_entry(fp2_entity))
    ent_reg = er.async_get(hass)
    ent_reg.async_update_entity(HEAT, new_entity_id="sensor.basement_office_occupancy_heatmap")
    await hass.async_block_till_done()
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"next_step_id": "heatmap"})
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "no_heatmap"

    # Two more FP2s whose sensors were renamed to IDs without the usual ending:
    # one with current ESPHome's unique ID ("<MAC>/0/<platform>/<name>"), one
    # without original_name and with the older "<mac>-<object_id>" form.
    for mac, unique_id, original_name, new_id in (
        ("11:22:33:44:55:66", "11:22:33:44:55:66/0/text_sensor/Occupancy Heatmap", "Occupancy Heatmap", "sensor.hall_heat"),
        ("11:22:33:44:55:77", "112233445577-occupancy_heatmap", None, "sensor.lounge_heat"),
    ):
        esp = MockConfigEntry(domain="esphome")
        esp.add_to_hass(hass)
        device = dr.async_get(hass).async_get_or_create(
            config_entry_id=esp.entry_id, connections={(dr.CONNECTION_NETWORK_MAC, mac)}, name=f"FP2 {mac[-2:]}"
        )
        other = ent_reg.async_get_or_create(
            "sensor", "esphome", unique_id, suggested_object_id=f"fp2_{mac[-2:]}_occupancy_heatmap",
            device_id=device.id, config_entry=esp, original_name=original_name,
        )
        ent_reg.async_update_entity(other.entity_id, new_entity_id=new_id)
    # Other ESPHome sensors aren't offered.
    ent_reg.async_get_or_create("sensor", "esphome", "11:22:33:44:55:66/0/sensor/Uptime", original_name="Uptime")
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"next_step_id": "heatmap"})
    assert result["type"] is FlowResultType.FORM
    options = result["data_schema"].schema[CONF_ENTITY_ID].config["options"]
    assert sorted(o["value"] for o in options) == ["sensor.hall_heat", "sensor.lounge_heat"]


async def test_heatmap_flow_without_sensor(hass: HomeAssistant) -> None:
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"next_step_id": "heatmap"})
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "no_heatmap"


async def test_heatmap_options(hass: HomeAssistant, fp2_entity, freezer) -> None:
    freezer.move_to("2026-11-10 12:00:00+00:00")
    entry = heat_entry(fp2_entity)
    await setup_entry(hass, entry)
    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "init"
    result = await hass.config_entries.options.async_configure(result["flow_id"], {CONF_KEEP_DAYS: 90})
    await hass.async_block_till_done()
    assert result["type"] is FlowResultType.CREATE_ENTRY and entry.options == {CONF_KEEP_DAYS: 90}
    assert entry.runtime_data.keep_days == 90


async def test_history_sensor(hass: HomeAssistant, fp2_entity, freezer) -> None:
    freezer.move_to("2026-11-01 00:00:00+00:00")
    entry = heat_entry(fp2_entity, keep_days=365)
    await setup_entry(hass, entry)
    ent_reg = er.async_get(hass)
    sensor_id = ent_reg.async_get_entity_id("sensor", DOMAIN, f"{entry.entry_id}_heatmap_history")
    assert sensor_id
    # On the FP2's own device page.
    assert ent_reg.async_get(sensor_id).device_id == fp2_entity.device_id
    assert hass.states.get(sensor_id).state == "unknown"

    await push(hass, freezer, "2026-11-01 00:30:00+00:00", summary(1, [(1, 1, 60)]))
    freezer.move_to("2026-11-04 00:00:00+00:00")
    hass.states.async_set(HEAT, summary(2, [(1, 1, 60)]))
    await hass.async_block_till_done()
    state = hass.states.get(sensor_id)
    assert float(state.state) == 3.0
    assert state.attributes["hours"] == 2 and state.attributes["keep_days"] == 365
    assert state.attributes["first"].startswith("2026-11-01T00:00") and state.attributes["backfill"] == "done"


async def test_import_old_account(hass: HomeAssistant) -> None:
    data = {"region": "EU", "username": "me@example.com", "password_md5": "x" * 32, "user_id": "7", "token": "tok"}
    old = MockConfigEntry(domain="aqara_fp2_firmware", title="Aqara account (EU)", data=data, options={"dids": ["lumi1.a"]})
    old.add_to_hass(hass)
    with patch("custom_components.aqara_fp2.async_setup_entry", return_value=True):
        from homeassistant.setup import async_setup_component

        assert await async_setup_component(hass, DOMAIN, {})
        await hass.async_block_till_done()
    entries = hass.config_entries.async_entries(DOMAIN)
    assert len(entries) == 1
    new = entries[0]
    assert new.data == {**data, CONF_KIND: "account"} and new.options == {"dids": ["lumi1.a"]}
    assert new.unique_id == "EU_7" and new.title == "Aqara account (EU)"
    assert ir.async_get(hass).async_get_issue(DOMAIN, "remove_old_integration")

    # Importing again changes nothing.
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_IMPORT}, data={"data": data, "options": {}}
    )
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "already_configured"
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_IMPORT}, data={"data": {}, "options": {}}
    )
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "import_failed"


async def test_card_is_served(hass: HomeAssistant, hass_client_no_auth, stub_heavy_dependencies) -> None:
    from homeassistant.setup import async_setup_component

    assert await async_setup_component(hass, DOMAIN, {})
    await hass.async_block_till_done()
    url = stub_heavy_dependencies.call_args[0][1]
    assert url.startswith("/aqara_fp2/card/aqara-fp2-card.js?v=")
    client = await hass_client_no_auth()
    resp = await client.get(url)
    assert resp.status == 200 and "aqara-fp2-card" in await resp.text()



# ---------- repeats from reconnects and restarts ----------


async def test_reconnect_repeat_not_counted(hass: HomeAssistant, fp2_entity, freezer) -> None:
    """An ESPHome reconnect (or the reload after a zone's entities are enabled)
    sends the current summary again with a new last_updated: counted once."""
    freezer.move_to("2026-11-10 12:00:00+00:00")
    entry = heat_entry(fp2_entity)
    archive = await setup_entry(hass, entry)
    a = summary(5, [(10, 2, 60)])
    assert await archive.async_add_state(State(HEAT, a, last_updated=dt_util.parse_datetime("2026-11-10T12:01:00+00:00")))
    assert not await archive.async_add_state(State(HEAT, "unavailable", last_updated=dt_util.parse_datetime("2026-11-10T12:01:30+00:00")))
    assert not await archive.async_add_state(State(HEAT, a, last_updated=dt_util.parse_datetime("2026-11-10T12:01:40+00:00")))
    assert await archive.async_add_state(State(HEAT, summary(6, [(10, 2, 60)]), last_updated=dt_util.parse_datetime("2026-11-10T12:02:00+00:00")))
    assert (await archive.async_query(None, None, None, None, None))["cells"] == [[10, 2, 120]]

    # A restart (here a reload) keeps the last summary, so its repeat isn't counted either.
    await archive.async_save_now()
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    archive = entry.runtime_data
    assert not await archive.async_add_state(
        State(HEAT, summary(6, [(10, 2, 60)]), last_updated=dt_util.parse_datetime("2026-11-10T12:05:00+00:00")))
    assert (await archive.async_query(None, None, None, None, None))["cells"] == [[10, 2, 120]]


async def test_long_backfill_keeps_every_month(hass: HomeAssistant, fp2_entity, freezer) -> None:
    """More months than the cache holds: none are evicted before they are saved,
    and a reconnect's repeat in the recorder is counted once."""
    freezer.move_to("2026-11-10 12:00:00+00:00")
    history = []
    for i, month in enumerate((3, 5, 7, 9)):
        when = datetime(2026, month, 2, 9, 1, tzinfo=UTC)
        history.append(State(HEAT, summary(i, [(i + 1, 2, 60)]), last_updated=when))
    history.insert(1, State(HEAT, history[0].state, last_updated=datetime(2026, 3, 2, 9, 1, 30, tzinfo=UTC)))
    with patch("custom_components.aqara_fp2.heatmap.MONTH_CACHE", 2):
        archive = await setup_entry(hass, heat_entry(fp2_entity), history=history)
        cells = (await archive.async_query(None, None, None, None, None))["cells"]
    assert cells == [[1, 2, 60], [2, 2, 60], [3, 2, 60], [4, 2, 60]]
    for month in ("2026-03", "2026-05", "2026-07", "2026-09"):
        saved = await archive._month_store(month).async_load()
        assert saved and saved["hours"], month
