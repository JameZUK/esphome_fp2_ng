"""Sensor: the newest FP2 radar build kept on this Home Assistant."""

from __future__ import annotations

from typing import Any

from homeassistant.components.sensor import SensorEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory, UnitOfTime
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import CONF_KIND, DOMAIN, KIND_HEATMAP
from .coordinator import Fp2FirmwareCoordinator


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    if entry.data.get(CONF_KIND) == KIND_HEATMAP:
        async_add_entities([HeatmapHistorySensor(entry)])
    else:
        async_add_entities([LatestRadarFirmwareSensor(entry.runtime_data)])


class HeatmapHistorySensor(SensorEntity):
    """State: days of heat-map history kept. Attributes: the range it covers,
    its size on disk and the backfill from the recorder. Attached to the FP2's
    own device."""

    _attr_has_entity_name = True
    _attr_translation_key = "heatmap_history"
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_native_unit_of_measurement = UnitOfTime.DAYS
    _attr_suggested_display_precision = 0
    _attr_should_poll = False

    def __init__(self, entry: ConfigEntry) -> None:
        self._archive = entry.runtime_data
        self._attr_unique_id = f"{entry.entry_id}_heatmap_history"
        # Shown on the FP2's own (ESPHome) device page.
        self.device_entry = self._archive.device_entry
        self._attr_device_info = self._archive.device_info

    async def async_added_to_hass(self) -> None:
        self.async_on_remove(self._archive.async_add_listener(self.async_write_ha_state))

    @property
    def native_value(self) -> float | None:
        return self._archive.coverage().get("days")

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {k: v for k, v in self._archive.coverage().items() if k != "days"}


class LatestRadarFirmwareSensor(CoordinatorEntity[Fp2FirmwareCoordinator], SensorEntity):
    """State: the radar build kept here. Attributes: the manifest URL for
    ESPHome, the image's details, and what the cloud reports per FP2."""

    _attr_has_entity_name = True
    _attr_translation_key = "latest_radar_build"
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator: Fp2FirmwareCoordinator) -> None:
        super().__init__(coordinator)
        entry = coordinator.config_entry
        self._attr_unique_id = f"{entry.entry_id}_latest_radar_build"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)},
            name=entry.title,
            manufacturer="Aqara",
            model="Cloud account",
            entry_type=DeviceEntryType.SERVICE,
        )

    @property
    def native_value(self) -> int | None:
        latest = self.coordinator.latest
        return latest["build"] if latest else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        latest = self.coordinator.latest or {}
        data = self.coordinator.data or {}
        return {
            "manifest_url": self.coordinator.manifest_url(),
            "aqara_version": latest.get("aqara_version"),
            "file": latest.get("file"),
            "size": latest.get("size"),
            "md5": latest.get("md5"),
            "verified_by": latest.get("verified"),
            "cdn_url": latest.get("cdn_url"),
            "update_log": latest.get("update_log"),
            "kept_at": latest.get("kept_at"),
            "last_check": data.get("checked"),
            "last_error": self.coordinator.last_error,
            "devices": data.get("devices", {}),
            "gone": data.get("gone", {}),
        }
