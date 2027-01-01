"""Heat-map history: an FP2's per-minute occupancy summaries kept as hourly totals.

The sensor's occupancy_heatmap text sensor publishes, about once a minute
while someone is in the room, how many seconds people spent in each 25 cm
cell and posture (format in components/aqara_fp2/fp2_component.h). Home
Assistant's recorder keeps those for its keep_days only, so this archive
folds them into hourly totals and keeps them for as long as the entry's
keep_days option says (0 keeps everything).

Storage: one Store per UTC month, `aqara_fp2.heatmap.<entry_id>.<YYYY-MM>`,
{"hours": {"<epoch hour>": "<base64 of 4-byte big-endian entries
cell << 22 | posture << 20 | seconds>"}}, plus a meta Store with a summary of
every month (so coverage needs no month loaded), the backfill marker, and the
sensor's mount with the hour it changed. Only the months that change are
written, after a delay.
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
import logging
from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.config_entries import ConfigEntry, ConfigEntryState
from homeassistant.const import CONF_ENTITY_ID, EVENT_HOMEASSISTANT_STOP, STATE_UNAVAILABLE, STATE_UNKNOWN
from homeassistant.core import Event, EventStateChangedData, HomeAssistant, State, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import config_validation as cv, entity_registry as er
from homeassistant.helpers import device as device_helper
from homeassistant.helpers.event import async_track_state_change_event, async_track_time_interval
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .const import CONF_ENTITY_UUID, CONF_KEEP_DAYS, CONF_KIND, DEFAULT_KEEP_DAYS, DOMAIN, KIND_HEATMAP
from .map_actions import ESPHOME, map_action_prefix

_LOGGER = logging.getLogger(__name__)

STORE_VERSION = 1
FORMAT_VERSION = 1
SAVE_DELAY = 120  # seconds
HEAT_CELLS = 896  # 32 half-columns x 28 rows of 25 cm
BACKFILL_YEARS = 10
MONTH_CACHE = 24  # decoded months kept in memory

type Entries = dict[int, int]  # (cell << 2 | posture) -> seconds


# ---------- formats ----------


def decode_summary(value: str | None) -> tuple[int, list[tuple[int, int, int]]] | None:
    """One sensor summary -> (seq, [(cell, posture, seconds)]), or None."""
    if not value or value in (STATE_UNKNOWN, STATE_UNAVAILABLE):
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        return None
    if len(raw) < 4 or raw[0] != 1:
        return None
    seq = (raw[1] << 8) | raw[2]
    out = []
    for o in range(4, len(raw) - 2, 3):
        w = int.from_bytes(raw[o : o + 3], "big")
        cell, posture, secs = w >> 14, (w >> 12) & 3, w & 0xFFF
        if cell < HEAT_CELLS and secs:
            out.append((cell, posture, secs))
    return seq, out


def pack_hour(entries: Entries) -> str:
    out = bytearray()
    for key in sorted(entries):
        secs = min(int(entries[key]), 0xFFFFF)
        if secs <= 0:
            continue
        out += ((key >> 2) << 22 | (key & 3) << 20 | secs).to_bytes(4, "big")
    return base64.b64encode(bytes(out)).decode()


def unpack_hour(packed: str) -> Entries:
    raw = base64.b64decode(packed)
    out: Entries = {}
    for o in range(0, len(raw) - 3, 4):
        w = int.from_bytes(raw[o : o + 4], "big")
        out[((w >> 22) << 2) | ((w >> 20) & 3)] = w & 0xFFFFF
    return out


def month_of_hour(hour: int) -> str:
    return datetime.fromtimestamp(hour * 3600, UTC).strftime("%Y-%m")


def hour_iso(hour: int) -> str:
    return datetime.fromtimestamp(hour * 3600, UTC).isoformat()


# ---------- archive ----------


class HeatmapArchive:
    """Hourly heat-map totals for one FP2."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        self.hass = hass
        self.entry = entry
        self.keep_days: int = int(entry.options.get(CONF_KEEP_DAYS, DEFAULT_KEEP_DAYS))
        self._meta_store: Store[dict[str, Any]] = Store(hass, STORE_VERSION, f"{DOMAIN}.heatmap.{entry.entry_id}")
        self._month_stores: dict[str, Store[dict[str, Any]]] = {}
        self._months: dict[str, dict[int, str]] = {}  # loaded months: hour -> packed entries
        self._summary: dict[str, dict[str, int]] = {}  # month -> {hours, first, last, bytes}
        self.backfilled_until: float | None = None
        # Set at setup when a backfill is due: live states up to here are left
        # to the backfill, so nothing is counted twice.
        self.backfill_end: datetime | None = None
        self.backfill_state = "done"
        self._dirty: set[str] = set()  # months changed since load; never evicted
        self._listeners: list[Callable[[], None]] = []
        self._unsubs: list[Callable[[], None]] = []
        # The last summary counted, as the sensor's text (sequence number and
        # cells). An ESPHome reconnect or reload, or a Home Assistant restart,
        # sends the current summary again with a new last_updated; the text is
        # the same, so it isn't counted twice. Saved with the archive.
        self._last_summary: str | None = None
        # The mounting position and the mirror the sensor had when last asked,
        # and the first whole hour since they last changed.
        self._mount: list[Any] | None = None
        self.mount_since: int | None = None
        # The history sensor goes on the FP2's own device. Newer Home Assistant
        # links through device_entry; older versions through device_info.
        self.device_entry = None
        self.device_info = None
        if self.entity_id:
            if hasattr(device_helper, "async_entity_id_to_device"):
                self.device_entry = device_helper.async_entity_id_to_device(hass, self.entity_id)
            else:
                self.device_info = device_helper.async_device_info_to_link_from_entity(hass, self.entity_id)

    # ----- identity -----

    @property
    def entity_id(self) -> str | None:
        """The heat-map sensor, followed through renames via its registry id."""
        uuid = self.entry.data.get(CONF_ENTITY_UUID)
        if uuid:
            resolved = er.async_resolve_entity_id(er.async_get(self.hass), uuid)
            if resolved:
                return resolved
        return self.entry.data.get(CONF_ENTITY_ID)

    # ----- listeners -----

    @callback
    def async_add_listener(self, cb: Callable[[], None]) -> Callable[[], None]:
        self._listeners.append(cb)

        @callback
        def remove() -> None:
            if cb in self._listeners:
                self._listeners.remove(cb)

        return remove

    @callback
    def _notify(self) -> None:
        for cb in list(self._listeners):
            cb()

    # ----- storage -----

    def _month_store(self, month: str) -> Store[dict[str, Any]]:
        if month not in self._month_stores:
            self._month_stores[month] = Store(self.hass, STORE_VERSION, f"{DOMAIN}.heatmap.{self.entry.entry_id}.{month}")
        return self._month_stores[month]

    async def _ensure_month(self, month: str) -> dict[int, str]:
        if month in self._months:
            return self._months[month]
        data: dict[int, str] = {}
        if month in self._summary:
            stored = await self._month_store(month).async_load() or {}
            data = {int(h): v for h, v in (stored.get("hours") or {}).items()}
        self._months[month] = data
        self._trim_cache(keep=month)
        return data

    def _trim_cache(self, keep: str) -> None:
        current = month_of_hour(int(dt_util.utcnow().timestamp()) // 3600)
        while len(self._months) > MONTH_CACHE:
            victim = next((m for m in self._months if m not in (keep, current) and m not in self._dirty), None)
            if victim is None:
                break
            del self._months[victim]

    def _summarise(self, month: str) -> None:
        hours = self._months.get(month) or {}
        if not hours:
            self._summary.pop(month, None)
            return
        self._summary[month] = {
            "hours": len(hours),
            "first": min(hours),
            "last": max(hours),
            "bytes": sum(len(v) for v in hours.values()),
        }

    def _schedule_save(self, months: Iterable[str]) -> None:
        for month in set(months):
            self._dirty.add(month)
            data = self._months.get(month)
            if data is None:
                continue
            self._month_store(month).async_delay_save(lambda m=month: self._month_payload(m), SAVE_DELAY)
        self._meta_store.async_delay_save(self._meta_payload, SAVE_DELAY)

    def _month_payload(self, month: str) -> dict[str, Any]:
        return {"hours": {str(h): v for h, v in sorted((self._months.get(month) or {}).items())}}

    def _meta_payload(self) -> dict[str, Any]:
        return {"format": FORMAT_VERSION, "months": self._summary, "backfilled_until": self.backfilled_until,
                "last_summary": self._last_summary, "mount": self._mount, "mount_since": self.mount_since}

    async def async_save_now(self) -> None:
        for month in sorted(self._dirty):
            if month in self._months:
                await self._month_store(month).async_save(self._month_payload(month))
        await self._meta_store.async_save(self._meta_payload())

    async def async_load(self) -> None:
        meta = await self._meta_store.async_load() or {}
        self._summary = {m: dict(v) for m, v in (meta.get("months") or {}).items()}
        self.backfilled_until = meta.get("backfilled_until")
        self._last_summary = meta.get("last_summary")
        self._mount = meta.get("mount")
        self.mount_since = meta.get("mount_since")
        now_hour = int(dt_util.utcnow().timestamp()) // 3600
        await self._ensure_month(month_of_hour(now_hour))
        await self.async_prune()

    # ----- adding -----

    def _fold(self, hour: int, entries: list[tuple[int, int, int]]) -> str:
        """Add entries to an hour of a loaded month. Returns the month."""
        month = month_of_hour(hour)
        hours = self._months[month]
        current = unpack_hour(hours[hour]) if hour in hours else {}
        for cell, posture, secs in entries:
            key = (cell << 2) | posture
            current[key] = current.get(key, 0) + secs
        hours[hour] = pack_hour(current)
        self._summarise(month)
        return month

    async def async_add_state(self, state: State) -> bool:
        """Fold one summary state in (live path). Returns True if it counted."""
        decoded = decode_summary(state.state)
        if decoded is None:
            return False
        _seq, entries = decoded
        if state.state == self._last_summary:
            return False  # the same summary again (a reconnect or restart)
        cutoff = self.backfilled_until
        if cutoff is None and self.backfill_end is not None:
            cutoff = self.backfill_end.timestamp()
        if cutoff is not None and state.last_updated.timestamp() <= cutoff:
            return False  # the backfill covers it
        self._last_summary = state.state
        if not entries:
            return False
        hour = int(state.last_updated.timestamp()) // 3600
        month = month_of_hour(hour)
        await self._ensure_month(month)
        self._fold(hour, entries)
        self._schedule_save([month])
        self._notify()
        return True

    @callback
    def _on_state(self, event: Event[EventStateChangedData]) -> None:
        new = event.data["new_state"]
        if new is not None:
            self.hass.async_create_task(self.async_add_state(new), eager_start=True)

    # ----- mount -----

    async def async_check_mount(self) -> None:
        """Ask the sensor for its mount, and note when it isn't the one from before.

        With another mounting position or mirror, the same cell is another place
        in the room. Neither leaves a trace in the summaries, and the mirror has
        no entity. Only an answer counts: a sensor that is offline or restarting
        gives none, and hasn't changed.
        """
        entity = er.async_get(self.hass).async_get(self.entity_id or "")
        prefix = map_action_prefix(self.hass, entity.device_id) if entity and entity.device_id else None
        if prefix is None:
            return
        try:
            answer = await self.hass.services.async_call(
                ESPHOME, f"{prefix}_get_map_config", blocking=True, return_response=True
            )
        except HomeAssistantError:
            return
        if not answer or "mounting_position" not in answer:
            return
        mount = [answer["mounting_position"], bool(answer.get("left_right_reverse"))]
        if mount == self._mount:
            return
        if self._mount is not None:  # else it is the first one known, not a change
            self.mount_since = int(dt_util.utcnow().timestamp()) // 3600 + 1
        self._mount = mount
        self._meta_store.async_delay_save(self._meta_payload, SAVE_DELAY)

    # ----- backfill -----

    async def async_backfill(self) -> None:
        """Fold in the recorder's history once, up to the moment the entry was set up."""
        if self.backfilled_until is not None or not self.entity_id:
            return
        self.backfill_state = "running"
        self._notify()
        end = self.backfill_end or dt_util.utcnow()
        try:
            states = await _read_history(self.hass, self.entity_id, end - timedelta(days=365 * BACKFILL_YEARS), end)
            by_hour: dict[int, list[tuple[int, int, int]]] = {}
            last_summary = None
            for state in states:
                decoded = decode_summary(state.state)
                if decoded is None:
                    continue
                _seq, entries = decoded
                if state.state == last_summary or not entries:
                    continue  # a reconnect's repeat, or an empty minute
                last_summary = state.state
                by_hour.setdefault(int(state.last_updated.timestamp()) // 3600, []).extend(entries)
            touched = set()
            for hour in sorted(by_hour):
                month = month_of_hour(hour)
                await self._ensure_month(month)
                # Dirty at once: loading later months mustn't evict it unsaved.
                self._dirty.add(self._fold(hour, by_hour[hour]))
                touched.add(month)
            if last_summary is not None and self._last_summary is None:
                self._last_summary = last_summary
            self.backfilled_until = end.timestamp()
            for month in touched:
                await self._month_store(month).async_save(self._month_payload(month))
            await self._meta_store.async_save(self._meta_payload())
            await self.async_prune()
            _LOGGER.info("Heat-map history for %s: %d hours backfilled from the recorder", self.entity_id, len(by_hour))
        except Exception:  # noqa: BLE001
            _LOGGER.exception("Heat-map backfill from the recorder failed; only new data will be kept")
            self.backfilled_until = end.timestamp()
            await self._meta_store.async_save(self._meta_payload())
        finally:
            self.backfill_state = "done"
            self._notify()

    # ----- retention -----

    async def async_prune(self, save: bool = True) -> None:
        """Drop hours older than keep_days (0 keeps everything)."""
        if self.keep_days <= 0:
            return
        cutoff = int((dt_util.utcnow() - timedelta(days=self.keep_days)).timestamp()) // 3600
        changed = False
        for month in sorted(self._summary):
            info = self._summary[month]
            if info["first"] >= cutoff:
                continue
            if info["last"] < cutoff:
                self._summary.pop(month, None)
                self._months.pop(month, None)
                self._dirty.discard(month)
                await self._month_store(month).async_remove()
                changed = True
                continue
            hours = await self._ensure_month(month)
            for h in [h for h in hours if h < cutoff]:
                del hours[h]
            self._summarise(month)
            self._dirty.add(month)
            if save:
                await self._month_store(month).async_save(self._month_payload(month))
            changed = True
        if changed:
            if save:
                await self._meta_store.async_save(self._meta_payload())
            self._notify()

    async def async_remove_all(self) -> None:
        for month in set(self._summary) | set(self._months):
            await self._month_store(month).async_remove()
        await self._meta_store.async_remove()
        self._summary.clear()
        self._months.clear()

    # ----- reading -----

    def coverage(self) -> dict[str, Any]:
        if not self._summary:
            return {
                "days": None,
                "first": None,
                "last": None,
                "hours": 0,
                "size_bytes": 0,
                "keep_days": self.keep_days,
                "backfill": self.backfill_state,
            }
        first = min(v["first"] for v in self._summary.values())
        last = max(v["last"] for v in self._summary.values())
        days = (dt_util.utcnow().timestamp() - first * 3600) / 86400
        return {
            "days": round(max(days, 0.0), 1),
            "first": hour_iso(first),
            "last": hour_iso(last),
            "hours": sum(v["hours"] for v in self._summary.values()),
            "size_bytes": sum(v["bytes"] for v in self._summary.values()),
            "keep_days": self.keep_days,
            "backfill": self.backfill_state,
        }

    async def async_query(
        self,
        start: datetime | None,
        end: datetime | None,
        hours: list[int] | None,
        weekdays: list[int] | None,
        cells: list[int] | None,
    ) -> dict[str, Any]:
        """Totals per cell and posture, and a weekday x hour profile, for a range."""
        start_h = int(start.timestamp()) // 3600 if start else None
        end_h = int(end.timestamp()) // 3600 if end else None
        wanted = [
            m
            for m, info in sorted(self._summary.items())
            if (start_h is None or info["last"] >= start_h) and (end_h is None or info["first"] <= end_h)
        ]
        packed: list[tuple[int, str]] = []
        for month in wanted:
            for hour, value in (await self._ensure_month(month)).items():
                if (start_h is None or hour >= start_h) and (end_h is None or hour <= end_h):
                    packed.append((hour, value))
        tz = dt_util.get_default_time_zone()
        return await self.hass.async_add_executor_job(_aggregate, packed, tz, hours, weekdays, cells)


def _aggregate(
    packed: list[tuple[int, str]],
    tz,
    hours: list[int] | None,
    weekdays: list[int] | None,
    cells: list[int] | None,
) -> dict[str, Any]:
    hour_set = set(hours) if hours else None
    day_set = set(weekdays) if weekdays else None
    cell_set = set(cells) if cells else None
    totals: dict[int, int] = {}
    profile: dict[tuple[int, int, int], int] = {}
    counted = 0
    for hour, value in packed:
        local = datetime.fromtimestamp(hour * 3600, tz)
        if hour_set is not None and local.hour not in hour_set:
            continue
        if day_set is not None and local.weekday() not in day_set:
            continue
        counted += 1
        for key, secs in unpack_hour(value).items():
            totals[key] = totals.get(key, 0) + secs
            if cell_set is None or (key >> 2) in cell_set:
                pk = (local.weekday(), local.hour, key & 3)
                profile[pk] = profile.get(pk, 0) + secs
    return {
        "cells": [[key >> 2, key & 3, secs] for key, secs in sorted(totals.items())],
        "profile": [[d, h, p, secs] for (d, h, p), secs in sorted(profile.items())],
        "hours_counted": counted,
    }


async def _read_history(hass: HomeAssistant, entity_id: str, start: datetime, end: datetime) -> list[State]:
    """The recorder's states for the entity, oldest first (empty without a recorder)."""
    if "recorder" not in hass.config.components:
        return []
    from homeassistant.components.recorder import get_instance, history  # noqa: PLC0415

    result = await get_instance(hass).async_add_executor_job(
        history.state_changes_during_period, hass, start, end, entity_id, True, False, None, False
    )
    return list(result.get(entity_id, []))


# ---------- entry setup ----------


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    archive = HeatmapArchive(hass, entry)
    await archive.async_load()
    entry.runtime_data = archive
    if archive.backfilled_until is None:
        archive.backfill_end = dt_util.utcnow()

    if archive.entity_id:
        archive._unsubs.append(async_track_state_change_event(hass, [archive.entity_id], archive._on_state))

    async def daily(_now) -> None:
        await archive.async_prune()

    archive._unsubs.append(async_track_time_interval(hass, daily, timedelta(days=1)))

    async def hourly(_now) -> None:
        await archive.async_check_mount()

    archive._unsubs.append(async_track_time_interval(hass, hourly, timedelta(hours=1)))
    entry.async_create_background_task(hass, archive.async_check_mount(), f"{DOMAIN} mount check")

    async def on_stop(_event) -> None:
        await archive.async_save_now()

    archive._unsubs.append(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, on_stop))
    entry.async_create_background_task(hass, archive.async_backfill(), f"{DOMAIN} heat-map backfill")
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    archive: HeatmapArchive = entry.runtime_data
    for unsub in archive._unsubs:
        unsub()
    archive._unsubs.clear()
    await archive.async_save_now()


async def async_remove_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    archive = HeatmapArchive(hass, entry)
    meta = await archive._meta_store.async_load() or {}
    archive._summary = {m: dict(v) for m, v in (meta.get("months") or {}).items()}
    await archive.async_remove_all()


# ---------- websocket API ----------


def _find_archive(hass: HomeAssistant, entity_id: str) -> HeatmapArchive | None:
    for entry in hass.config_entries.async_entries(DOMAIN):
        if entry.data.get(CONF_KIND) != KIND_HEATMAP or entry.state is not ConfigEntryState.LOADED:
            continue
        archive: HeatmapArchive = entry.runtime_data
        if archive.entity_id == entity_id or entry.data.get(CONF_ENTITY_ID) == entity_id:
            return archive
    return None


@websocket_api.websocket_command(
    {
        vol.Required("type"): f"{DOMAIN}/heatmap",
        vol.Required("entity_id"): cv.entity_id,
        vol.Optional("start"): cv.datetime,
        vol.Optional("end"): cv.datetime,
        vol.Optional("hours"): vol.All(cv.ensure_list, [vol.All(vol.Coerce(int), vol.Range(min=0, max=23))]),
        vol.Optional("weekdays"): vol.All(cv.ensure_list, [vol.All(vol.Coerce(int), vol.Range(min=0, max=6))]),
        vol.Optional("cells"): vol.All(cv.ensure_list, [vol.All(vol.Coerce(int), vol.Range(min=0, max=HEAT_CELLS - 1))]),
    }
)
@websocket_api.async_response
async def ws_heatmap(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    archive = _find_archive(hass, msg["entity_id"])
    if archive is None:
        connection.send_error(msg["id"], "not_found", f"No heat-map history is kept for {msg['entity_id']}")
        return
    start = dt_util.as_utc(msg["start"]) if msg.get("start") else None
    end = dt_util.as_utc(msg["end"]) if msg.get("end") else None
    result = await archive.async_query(start, end, msg.get("hours"), msg.get("weekdays"), msg.get("cells"))
    cov = archive.coverage()
    connection.send_result(
        msg["id"],
        {
            "entity_id": msg["entity_id"],
            **result,
            "first": cov["first"],
            "last": cov["last"],
            "keep_days": archive.keep_days,
            "backfilled": archive.backfilled_until is not None and archive.backfill_state == "done",
        },
    )


@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/mount_since", vol.Required("entity_id"): cv.entity_id})
@websocket_api.async_response
async def ws_mount_since(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    """Since when the sensor has had its present mount, or None if no change is known."""
    archive = _find_archive(hass, msg["entity_id"])
    if archive is None:
        connection.send_error(msg["id"], "not_found", f"No heat-map history is kept for {msg['entity_id']}")
        return
    await archive.async_check_mount()  # it may have changed since the last hourly check
    since = archive.mount_since
    connection.send_result(msg["id"], {"entity_id": msg["entity_id"], "since": None if since is None else hour_iso(since)})


@callback
def async_register_websocket(hass: HomeAssistant) -> None:
    websocket_api.async_register_command(hass, ws_heatmap)
    websocket_api.async_register_command(hass, ws_mount_since)
