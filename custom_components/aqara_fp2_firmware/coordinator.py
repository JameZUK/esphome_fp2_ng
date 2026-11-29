"""Polls the Aqara cloud for FP2 firmware and publishes the radar image locally."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_USERNAME
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.network import NoURLAvailableError, get_url
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util

from .api import AqaraApiError, AqaraAppApi, AqaraAuthError
from .const import (
    CONF_DIDS,
    CONF_PASSWORD_MD5,
    CONF_TOKEN,
    CONF_USER_ID,
    DOMAIN,
    FILES_DIR,
    MANIFEST_FILE,
    MAX_IMAGE_SIZE,
    RADAR_FIRMWARE_TYPE,
    SCAN_INTERVAL,
    URL_PATH,
)
from .firmware import build_manifest, check_radar_image, radar_build

_LOGGER = logging.getLogger(__name__)
STORAGE_VERSION = 1

type Fp2FirmwareConfigEntry = ConfigEntry[Fp2FirmwareCoordinator]


class Fp2FirmwareCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Asks the Aqara cloud what firmware it offers each selected FP2.

    When it offers a radar image newer than the one already kept, the image is
    downloaded, checked (size, MD5, MSTR header, trailer CRC32) and saved with a
    manifest under <config>/aqara_fp2_firmware, which Home Assistant serves at
    /aqara_fp2_firmware/. The cloud only offers firmware to a device whose stored
    version is older, so the newest image is kept after the offer disappears.
    """

    config_entry: Fp2FirmwareConfigEntry

    def __init__(self, hass: HomeAssistant, entry: Fp2FirmwareConfigEntry, api: AqaraAppApi) -> None:
        super().__init__(
            hass, _LOGGER, name=DOMAIN, update_interval=SCAN_INTERVAL, config_entry=entry
        )
        self.api = api
        self.files_dir = Path(hass.config.path(FILES_DIR))
        self._store: Store[dict[str, Any]] = Store(hass, STORAGE_VERSION, f"{DOMAIN}.{entry.entry_id}")
        self.latest: dict[str, Any] | None = None
        self.last_error: str | None = None

    async def async_load(self) -> None:
        """Load the kept image's details and rewrite its manifest (the HA URL may have changed)."""
        stored = await self._store.async_load() or {}
        self.latest = stored.get("latest")
        if self.latest and await self.hass.async_add_executor_job(self._file_path(self.latest).exists):
            await self._write_manifest()

    def _file_path(self, offer: dict[str, Any]) -> Path:
        return self.files_dir / offer["file"]

    def base_url(self) -> str | None:
        """This Home Assistant's LAN address, as the FP2 should use it."""
        try:
            return get_url(self.hass, allow_external=False, allow_cloud=False, prefer_external=False)
        except NoURLAvailableError:
            return None

    def manifest_url(self) -> str | None:
        base = self.base_url()
        return f"{base}{URL_PATH}/{MANIFEST_FILE}" if base else None

    async def _relogin(self) -> None:
        entry = self.config_entry
        try:
            await self.api.login(entry.data[CONF_USERNAME], entry.data[CONF_PASSWORD_MD5])
        except AqaraAuthError as err:
            raise ConfigEntryAuthFailed(str(err)) from err
        self.hass.config_entries.async_update_entry(
            entry, data={**entry.data, CONF_USER_ID: self.api.user_id, CONF_TOKEN: self.api.token}
        )

    async def _firmware(self, did: str) -> list[dict[str, Any]]:
        if not self.api.token:
            await self._relogin()
        try:
            return await self.api.firmware(did)
        except AqaraAuthError:
            await self._relogin()
            return await self.api.firmware(did)

    async def _async_update_data(self) -> dict[str, Any]:
        devices: dict[str, Any] = {}
        radar_offers: list[dict[str, Any]] = []
        try:
            for did in self.config_entry.options.get(CONF_DIDS, []):
                device: dict[str, Any] = {"installed": {}, "offered": {}}
                for part in await self._firmware(did):
                    ftype = str(part.get("firmwareType") or "unknown")
                    device.setdefault("name", part.get("deviceName"))
                    device["online"] = bool(part.get("deviceOnline"))
                    device["installed"][ftype] = part.get("firmwareVersion")
                    upgrade = part.get("upgradeFirmware") or {}
                    if upgrade.get("downloadUrl"):
                        device["offered"][ftype] = upgrade.get("firmwareVersion")
                        if ftype == RADAR_FIRMWARE_TYPE:
                            radar_offers.append(upgrade)
                devices[did] = device
        except AqaraApiError as err:
            raise UpdateFailed(f"Aqara cloud: {err}") from err

        self.last_error = None
        best = max(
            radar_offers, key=lambda u: radar_build(u.get("firmwareVersion")) or -1, default=None
        )
        build = radar_build(best.get("firmwareVersion")) if best else None
        if best is not None and build is not None:
            kept = self.latest
            missing = kept is not None and not await self.hass.async_add_executor_job(
                self._file_path(kept).exists
            )
            if kept is None or build > kept["build"] or (build == kept["build"] and missing):
                try:
                    await self._fetch(best, build)
                except AqaraApiError as err:
                    self.last_error = str(err)
                    _LOGGER.warning("Radar build %s not kept: %s", build, err)

        return {"devices": devices, "checked": dt_util.utcnow().isoformat()}

    async def _fetch(self, upgrade: dict[str, Any], build: int) -> None:
        """Download, check and keep one radar image, then publish its manifest."""
        url = str(upgrade["downloadUrl"])
        data = await self.api.download(url, MAX_IMAGE_SIZE)
        expected_size = int(upgrade.get("fileSize") or 0)
        if expected_size and len(data) != expected_size:
            raise AqaraApiError(f"size {len(data)}, Aqara says {expected_size}")
        md5 = hashlib.md5(data).hexdigest()
        expected_md5 = str(upgrade.get("firmwareMD5") or "").lower()
        if expected_md5 and md5 != expected_md5:
            raise AqaraApiError(f"MD5 {md5}, Aqara says {expected_md5}")
        if problem := check_radar_image(data):
            raise AqaraApiError(f"not a complete FP2 radar image: {problem}")

        name = os.path.basename(urlparse(url).path)
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", name):
            name = f"fp2_radar_{build:04d}.bin"
        offer = {
            "build": build,
            "aqara_version": upgrade.get("firmwareVersion"),
            "file": name,
            "size": len(data),
            "md5": md5,
            "cdn_url": url,
            "released": upgrade.get("releaseDate"),
            "update_log": upgrade.get("updateLog"),
            "kept_at": dt_util.utcnow().isoformat(),
        }
        await self.hass.async_add_executor_job(self._write_file, name, data)
        self.latest = offer
        await self._store.async_save({"latest": offer})
        await self._write_manifest()
        _LOGGER.info("Kept FP2 radar build %s (%s, %d bytes)", build, name, len(data))

    def _write_file(self, name: str, data: bytes) -> None:
        self.files_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.files_dir / (name + ".part")
        tmp.write_bytes(data)
        tmp.replace(self.files_dir / name)

    async def _write_manifest(self) -> None:
        if self.latest is None:
            return
        base = self.base_url()
        if base is None:
            self.last_error = "Home Assistant has no LAN URL; set one under Settings > System > Network"
            return
        manifest = build_manifest(self.latest, f"{base}{URL_PATH}/{self.latest['file']}")
        text = json.dumps(manifest, indent=2)
        await self.hass.async_add_executor_job(self._write_text, MANIFEST_FILE, text)

    def _write_text(self, name: str, text: str) -> None:
        self.files_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.files_dir / (name + ".part")
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(self.files_dir / name)
