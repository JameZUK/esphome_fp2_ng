"""Live positions for the card, with no more tracking than someone is watching.

The card subscribes to a sensor (aqara_fp2/subscribe_targets) while it is on
screen. The first subscriber turns the sensor's Report Targets switch on and
the last one to go turns it off again. Home Assistant ends a subscription when
its browser tab goes away, so a closed tab can't leave tracking on.

Where the positions come from depends on the sensor's Targets entity:

- Enabled (the default): the card reads the entity's state, as it does without
  this integration. Every new frame is a state change, which the recorder keeps.
- Disabled: Home Assistant has no such state, so nothing is recorded and no
  event is fired. The ESPHome integration still receives the frames over the
  connection it has open, and they go from there to the subscribed cards only.

Disabling the entity is therefore the whole setting: the card's editor does it
(aqara_fp2/record_targets), and so does the entity's own settings page.

The radar viewer card gets the radar's debug text in the same way
(aqara_fp2/subscribe_radar_text): the Radar Debug Text switch is on while
someone is watching, and the text comes from the Radar Debug Data entity, which
has to be disabled (it is, unless someone enabled it).
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
import logging
import time
from typing import Any

import voluptuous as vol

from homeassistant.auth.permissions.const import POLICY_READ
from homeassistant.components import websocket_api
from homeassistant.const import (
    ATTR_ENTITY_ID,
    SERVICE_TURN_OFF,
    SERVICE_TURN_ON,
    STATE_OFF,
    STATE_ON,
    STATE_UNAVAILABLE,
    STATE_UNKNOWN,
)
from homeassistant.core import Context, Event, EventStateChangedData, HassJob, HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError, Unauthorized
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.event import async_call_later, async_track_state_change_event
from homeassistant.helpers.start import async_at_started
from homeassistant.helpers.storage import Store

from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

DATA_LIVE = f"{DOMAIN}_live"
STORE_VERSION = 1
# Tracking outlasts the last card by this much: Home Assistant takes a card off
# the page and puts it back while it lays out a view.
LINGER = 10  # seconds
# After a restart, how long the cards get to come back before tracking left on
# from before it is turned off.
RETURN_TIME = 120  # seconds
# The sensor confirms a switch command with a state change a moment later.
CONFIRM_TIME = 5  # seconds
NO_STATE = (None, STATE_UNAVAILABLE, STATE_UNKNOWN)

# Gets each frame: the sensor's base64 target list ("" for none), or None when
# the card should read the Targets entity.
type Viewer = Callable[[str | None], None]


@dataclass(frozen=True)
class Feed:
    """Something a sensor sends only while its switch is on."""

    source: str  # the text sensor's name in the YAML
    switch: str
    key: str  # tells the feeds of one device apart in the store
    replay: bool  # a card that joins gets the last frame at once


TARGETS = Feed("Targets", "Report Targets", "", True)
RADAR_TEXT = Feed("Radar Debug Data", "Radar Debug Text", "/radar_text", False)
FEEDS = {feed.key: feed for feed in (TARGETS, RADAR_TEXT)}


def _entity(hass: HomeAssistant, device_id: str, domain: str, name: str) -> er.RegistryEntry | None:
    """The device's ESPHome entity with this YAML name, or the entity ID the
    card would look for; disabled ones too."""
    entries = [
        e
        for e in er.async_entries_for_device(er.async_get(hass), device_id, include_disabled_entities=True)
        if e.platform == "esphome" and e.domain == domain
    ]
    suffix = "_" + name.lower().replace(" ", "_")
    return next((e for e in entries if (e.original_name or "").strip().lower() == name.lower()), None) or next(
        (e for e in entries if e.entity_id.endswith(suffix)), None
    )


def source_entity(hass: HomeAssistant, device_id: str, feed: Feed = TARGETS) -> er.RegistryEntry | None:
    return _entity(hass, device_id, "sensor", feed.source)


def switch_entity(hass: HomeAssistant, device_id: str, feed: Feed = TARGETS) -> er.RegistryEntry | None:
    return _entity(hass, device_id, "switch", feed.switch)


def available(hass: HomeAssistant, device_id: str, feed: Feed = TARGETS) -> bool:
    """True if a card can subscribe to this feed of the device."""
    return source_entity(hass, device_id, feed) is not None and switch_entity(hass, device_id, feed) is not None


class LiveFeed:
    """The viewers of one sensor's feed."""

    def __init__(self, hass: HomeAssistant, manager: LiveManager, device_id: str, feed: Feed) -> None:
        self.hass = hass
        self.manager = manager
        self.device_id = device_id
        self.feed = feed
        self.key = device_id + feed.key
        self._viewers: dict[object, Viewer] = {}
        self._source_ent: er.RegistryEntry | None = None
        self._switch: er.RegistryEntry | None = None
        self._unsubs: list[Callable[[], None]] = []
        self._linger: Callable[[], None] | None = None
        self._lock = asyncio.Lock()
        self._command: tuple[str, float] | None = None  # the state last asked for, and until when to expect it
        self._stopped = False  # someone turned the switch off while a card was watching
        self._frames: Callable[[], None] | None = None  # ends our subscription to the ESPHome data
        self._source: Any = None  # the ESPHome data it belongs to: a new object after each reload
        self._read: Callable[[], str] | None = None
        self._warned = False

    @property
    def viewers(self) -> int:
        return len(self._viewers)

    # ---------- viewers ----------

    @callback
    def async_add(self, viewer: Viewer) -> Callable[[], None]:
        """Add a card. Returns what removes it."""
        key = object()
        self._viewers[key] = viewer
        self._stopped = False
        if self._linger:
            self._linger()
            self._linger = None
        elif len(self._viewers) == 1:
            self._follow()

        @callback
        def remove() -> None:
            if self._viewers.pop(key, None) is not None and not self._viewers:
                self._linger = async_call_later(self.hass, LINGER, HassJob(self._async_idle, cancel_on_shutdown=True))

        return remove

    async def _async_idle(self, _now: Any) -> None:
        self._linger = None
        if self._viewers:
            return
        self._unfollow()
        await self.async_release()

    @callback
    def current(self) -> str | None:
        """What a card that just joined should show."""
        if self._source_ent is None or self._source_ent.disabled_by is None:
            return None
        return self._read() if self._read and self.feed.replay else ""

    @callback
    def _send(self, frame: str | None) -> None:
        for viewer in list(self._viewers.values()):
            viewer(frame)

    # ---------- the switch ----------

    def _asked_for(self, state: str) -> bool:
        """True if a command of ours for this state may still be on its way."""
        return self._command is not None and self._command[0] == state and time.monotonic() < self._command[1]

    def _switch_state(self) -> str | None:
        """The switch's state, or the one it is about to have."""
        state = self.hass.states.get(self._switch.entity_id) if self._switch else None
        if state is None or state.state in NO_STATE:
            return None
        return self._command[0] if self._command and self._asked_for(self._command[0]) else state.state

    async def async_start(self, context: Context | None = None) -> None:
        """Turn the switch on for the viewers, unless it already is."""
        async with self._lock:
            if self._viewers and not self._stopped and self._switch_state() == STATE_OFF:
                await self._call(SERVICE_TURN_ON, context)
                self.manager.set_owned(self.key, True)

    async def async_release(self) -> None:
        """Turn the switch off if a card turned it on and none is left."""
        async with self._lock:
            if self._viewers or not self.manager.owned(self.key):
                return
            self._switch = switch_entity(self.hass, self.device_id, self.feed)
            if self._switch_state() == STATE_ON:
                try:
                    await self._call(SERVICE_TURN_OFF)
                except HomeAssistantError as err:
                    _LOGGER.warning("Couldn't turn %s off: %s", self._switch.entity_id, err)
                    return
            elif self._switch is not None and self._switch_state() is None:
                return  # offline: it is still ours to turn off if it comes back on
            self.manager.set_owned(self.key, False)

    async def _call(self, service: str, context: Context | None = None) -> None:
        self._command = (STATE_ON if service == SERVICE_TURN_ON else STATE_OFF, time.monotonic() + CONFIRM_TIME)
        try:
            await self.hass.services.async_call(
                "switch", service, {ATTR_ENTITY_ID: self._switch.entity_id}, blocking=True, context=context
            )
        except BaseException:
            self._command = None
            raise

    @callback
    def _on_switch(self, event: Event[EventStateChangedData]) -> None:
        old = event.data["old_state"].state if event.data["old_state"] else None
        new = event.data["new_state"].state if event.data["new_state"] else None
        if (old, new) == (STATE_ON, STATE_OFF) and self._asked_for(STATE_ON):
            return  # a card came back just as we turned it off: "on" follows
        ours = new is not None and self._asked_for(new)
        self._command = None
        if new in NO_STATE:
            if self._frames:
                self._send("")  # offline: nobody is on the map
            return
        if old in NO_STATE:
            self._attach()  # back online, or the ESPHome entry was reloaded
        if new == STATE_OFF and self._viewers:
            if old == STATE_ON and not ours:
                self._stopped = True
                self.manager.set_owned(self.key, False)
            else:
                # The sensor restarted, which turns the switch off.
                self.hass.async_create_task(self._async_restart(), f"{DOMAIN} live feed")

    async def _async_restart(self) -> None:
        try:
            await self.async_start()
        except HomeAssistantError as err:
            _LOGGER.warning("Couldn't turn %s back on: %s", self._switch.entity_id, err)

    # ---------- the frames ----------

    @callback
    def _follow(self) -> None:
        """Follow the two entities, and the frames if the source is disabled."""
        self._unfollow()
        self._source_ent = source_entity(self.hass, self.device_id, self.feed)
        self._switch = switch_entity(self.hass, self.device_id, self.feed)
        if self._switch:
            self._unsubs.append(async_track_state_change_event(self.hass, [self._switch.entity_id], self._on_switch))
        if self._source_ent:
            self._unsubs.append(async_track_state_change_event(self.hass, [self._source_ent.entity_id], self._on_targets))
        self._unsubs.append(self.hass.bus.async_listen(er.EVENT_ENTITY_REGISTRY_UPDATED, self._on_registry))
        self._attach()

    @callback
    def _unfollow(self) -> None:
        self._detach()
        while self._unsubs:
            self._unsubs.pop()()

    @callback
    def _on_registry(self, event: Event[er.EventEntityRegistryUpdatedData]) -> None:
        ids = {e.entity_id for e in (self._source_ent, self._switch) if e}
        if event.data["entity_id"] in ids or event.data.get("old_entity_id") in ids:
            self._follow()
            self._send(self.current())

    @callback
    def _on_targets(self, event: Event[EventStateChangedData]) -> None:
        # Disabled just now: Home Assistant has let go of the entity.
        if event.data["new_state"] is None:
            self._attach()

    @callback
    def _attach(self) -> None:
        """Take the frames from the ESPHome integration while the source entity is disabled."""
        ent = self._source_ent
        # Its place in the ESPHome data is the entity's own until the entity is gone.
        if ent is None or ent.disabled_by is None or self.hass.states.get(ent.entity_id) is not None:
            self._detach()
            return
        entry = self.hass.config_entries.async_get_entry(ent.config_entry_id) if ent.config_entry_id else None
        data = getattr(entry, "runtime_data", None)
        if data is None or (self._frames and data is self._source):
            return
        self._detach()
        # RuntimeEntryData isn't a public API: say so once if it has changed,
        # and show nobody rather than fail.
        try:
            from aioesphomeapi import TextSensorInfo, TextSensorState  # noqa: PLC0415

            infos = data.info.get(TextSensorInfo, {}).values()
            info = next((i for i in infos if i.name == ent.original_name), None)
            if info is None:
                return  # not connected since Home Assistant started: _on_switch tries again

            @callback
            def read() -> str:
                states = data.state[TextSensorState]
                # Keyed by (device_id, key) since Home Assistant 2026.12, by key before.
                state = states.get((info.device_id, info.key)) or states.get(info.key)
                return "" if state is None or state.missing_state else state.state

            self._frames = data.async_subscribe_state_update(
                info.device_id, TextSensorState, info.key, callback(lambda: self._send(read()))
            )
        except (ImportError, AttributeError, KeyError, TypeError) as err:
            if not self._warned:
                self._warned = True
                _LOGGER.warning(
                    "This Home Assistant version doesn't hand over %s while it is disabled (%r)%s",
                    ent.entity_id,
                    err,
                    ". Enable the entity to see people on the card" if self.feed is TARGETS else "",
                )
            return
        self._source = data
        self._read = read
        self._send(read())

    @callback
    def _detach(self) -> None:
        if self._frames:
            try:
                self._frames()
            except KeyError:
                pass  # already gone from the ESPHome data
        self._frames = self._source = self._read = None


class LiveManager:
    """Every sensor's viewers, and which switches the cards turned on.

    That is stored: after a restart, a switch left on would otherwise look like
    one a person turned on, and stay on for good.
    """

    def __init__(self, hass: HomeAssistant) -> None:
        self.hass = hass
        self._feeds: dict[str, LiveFeed] = {}
        self._owned: set[str] = set()
        self._store: Store[dict[str, list[str]]] = Store(hass, STORE_VERSION, f"{DOMAIN}.live_targets")

    async def async_load(self) -> None:
        self._owned = set((await self._store.async_load() or {}).get("turned_on", []))
        if self._owned:

            @callback
            def started(hass: HomeAssistant) -> None:
                async_call_later(hass, RETURN_TIME, HassJob(self._async_release_unused, cancel_on_shutdown=True))

            async_at_started(self.hass, started)

    async def _async_release_unused(self, _now: Any) -> None:
        for key in list(self._owned):
            device_id, slash, name = key.partition("/")
            if feed := FEEDS.get(slash + name):
                await self.device(device_id, feed).async_release()

    @callback
    def device(self, device_id: str, feed: Feed = TARGETS) -> LiveFeed:
        key = device_id + feed.key
        if key not in self._feeds:
            self._feeds[key] = LiveFeed(self.hass, self, device_id, feed)
        return self._feeds[key]

    def owned(self, key: str) -> bool:
        return key in self._owned

    @callback
    def set_owned(self, key: str, owned: bool) -> None:
        if owned == (key in self._owned):
            return
        (self._owned.add if owned else self._owned.discard)(key)
        self._store.async_delay_save(lambda: {"turned_on": sorted(self._owned)}, 1)


# ---------- WebSocket commands ----------


async def _subscribe(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict[str, Any], feed: Feed, field: str
) -> None:
    source = source_entity(hass, msg["device_id"], feed)
    if source is None or switch_entity(hass, msg["device_id"], feed) is None:
        connection.send_error(
            msg["id"], websocket_api.ERR_NOT_FOUND, f"The device has no {feed.source} and {feed.switch} entities"
        )
        return
    if not connection.user.permissions.check_entity(source.entity_id, POLICY_READ):
        raise Unauthorized(entity_id=source.entity_id, permission=POLICY_READ)

    subscribed = False

    @callback
    def forward(frame: str | None) -> None:
        if subscribed:  # the reply comes first
            connection.send_message(websocket_api.event_message(msg["id"], {field: frame}))

    live = hass.data[DATA_LIVE].device(msg["device_id"], feed)
    remove = live.async_add(forward)
    # Before the wait below: the tab can go away during it.
    connection.subscriptions[msg["id"]] = remove
    try:
        await live.async_start(connection.context(msg))
    except HomeAssistantError:
        if connection.subscriptions.pop(msg["id"], None):
            remove()
        raise
    connection.send_result(msg["id"])
    subscribed = True
    forward(live.current())


@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/subscribe_targets", vol.Required("device_id"): str})
@websocket_api.async_response
async def ws_subscribe_targets(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    """Live positions while subscribed: {"targets": <base64 target list>}, or
    {"targets": null} when the card should read the Targets entity."""
    await _subscribe(hass, connection, msg, TARGETS, "targets")


@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/subscribe_radar_text", vol.Required("device_id"): str})
@websocket_api.async_response
async def ws_subscribe_radar_text(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict[str, Any]
) -> None:
    """The radar's debug text while subscribed: {"text": <lines of whole radar
    frames>}, or {"text": null} while the Radar Debug Data entity is enabled,
    which keeps the text from the card."""
    await _subscribe(hass, connection, msg, RADAR_TEXT, "text")


@websocket_api.websocket_command(
    {vol.Required("type"): f"{DOMAIN}/record_targets", vol.Required("device_id"): str, vol.Required("record"): bool}
)
@websocket_api.require_admin
@callback
def ws_record_targets(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    """Enable or disable the sensor's Targets entity. Home Assistant loads an
    entity it enables again about 30 seconds later."""
    ent = source_entity(hass, msg["device_id"])
    if ent is None:
        connection.send_error(msg["id"], websocket_api.ERR_NOT_FOUND, "The device has no Targets entity")
        return
    if (ent.disabled_by is None) != msg["record"]:
        er.async_get(hass).async_update_entity(
            ent.entity_id, disabled_by=None if msg["record"] else er.RegistryEntryDisabler.USER
        )
    connection.send_result(msg["id"], {"entity_id": ent.entity_id, "record": msg["record"]})


async def async_setup(hass: HomeAssistant) -> None:
    hass.data[DATA_LIVE] = manager = LiveManager(hass)
    await manager.async_load()
    websocket_api.async_register_command(hass, ws_subscribe_targets)
    websocket_api.async_register_command(hass, ws_subscribe_radar_text)
    websocket_api.async_register_command(hass, ws_record_targets)
