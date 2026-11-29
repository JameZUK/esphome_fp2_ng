"""Sensor: the newest FP2 radar build kept on this Home Assistant."""

from __future__ import annotations

from typing import Any

from homeassistant.components.sensor import SensorEntity
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import Fp2FirmwareConfigEntry, Fp2FirmwareCoordinator


async def async_setup_entry(
    hass: HomeAssistant,
    entry: Fp2FirmwareConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    async_add_entities([LatestRadarFirmwareSensor(entry.runtime_data)])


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
        }
