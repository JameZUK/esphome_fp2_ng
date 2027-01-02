"""Polls the Aqara cloud for FP2 firmware and publishes the radar image locally."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_USERNAME
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.network import NoURLAvailableError, get_url
from homeassistant.helpers.storage import Store
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util

from .api import AqaraApiError, AqaraAppApi, AqaraAuthError, AqaraDeviceGoneError
from .const import (
    CONF_DIDS,
    CONF_PASSWORD_MD5,
    CONF_REPORT_DIDS,
    CONF_TOKEN,
    CONF_USER_ID,
    DOMAIN,
    FILES_DIR,
    FP2_MODEL,
    KNOWN_RADAR_FILES,
    MAIN_FIRMWARE_TYPE,
    MANIFEST_FILE,
    MAX_IMAGE_SIZE,
    RADAR_FIRMWARE_TYPE,
    SCAN_INTERVAL,
    URL_PATH,
)
from .firmware import (
    build_manifest,
    check_radar_image,
    md5_hint_from_name,
    one_radar_build_behind,
    radar_build,
    radar_build_from_name,
    released_from_name,
)

_LOGGER = logging.getLogger(__name__)
STORAGE_VERSION = 1
RETRY_INTERVAL = timedelta(minutes=10)  # after a network error, instead of SCAN_INTERVAL


class ImageCheckError(AqaraApiError):
    """A downloaded file failed its checks; it isn't downloaded again until restart."""

type Fp2FirmwareConfigEntry = ConfigEntry[Fp2FirmwareCoordinator]


def _offer_details(upgrade: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": upgrade.get("firmwareVersion"),
        "url": upgrade.get("downloadUrl"),
        "md5": upgrade.get("firmwareMD5"),
        "size": upgrade.get("fileSize"),
        "released": upgrade.get("releaseDate"),
        "update_log": upgrade.get("updateLog"),
    }


class Fp2FirmwareCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Asks the Aqara cloud what firmware it offers each selected FP2.

    When it offers a radar image newer than the one already kept, the image is
    downloaded, checked (size, MD5, MSTR header, trailer CRC32) and saved with a
    manifest under <config>/aqara_fp2, which Home Assistant serves at
    /aqara_fp2/. The cloud only offers firmware to a device whose stored
    version is older, so the newest image is kept after the offer disappears.

    The cloud offers the radar file only to an FP2 already on the newest ESP32
    app. For a device offered only the app it looks for a known radar file in
    the app's CDN folder, and (opt-in, offline devices only) reports the device
    as one radar build behind so that the radar file is offered.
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
        self._failed_urls: set[str] = set()  # downloads that failed their checks, until restart
        self._report_failed: dict[str, str] = {}  # did -> why reporting didn't work
        self.gone: dict[str, str] = {}  # devices the account no longer has: did -> error

    async def async_load(self) -> None:
        """Load the kept image's details and rewrite its manifest (the HA URL may have changed)."""
        stored = await self._store.async_load() or {}
        self.latest = stored.get("latest")
        # 0.2.0 dated radar files found by name with the app's release date.
        if self.latest and (named := released_from_name(self.latest["file"])) and self.latest.get("released") != named:
            self.latest["released"] = named
            await self._store.async_save({"latest": self.latest})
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

    async def _call(self, func, *args):
        """Call the API, logging in again once if the token has expired."""
        if not self.api.token:
            await self._relogin()
        try:
            return await func(*args)
        except AqaraAuthError:
            await self._relogin()
            return await func(*args)

    async def _query(self, did: str) -> dict[str, Any]:
        device: dict[str, Any] = {"installed": {}, "offered": {}}
        for part in await self._call(self.api.firmware, did):
            ftype = str(part.get("firmwareType") or "unknown")
            device.setdefault("name", part.get("deviceName"))
            device["online"] = bool(part.get("deviceOnline"))
            device["installed"][ftype] = part.get("firmwareVersion")
            upgrade = part.get("upgradeFirmware") or {}
            if upgrade.get("downloadUrl"):
                device["offered"][ftype] = _offer_details(upgrade)
        return device

    async def _async_update_data(self) -> dict[str, Any]:
        options = self.config_entry.options
        report_dids = set(options.get(CONF_REPORT_DIDS, []))
        devices: dict[str, Any] = {}
        gone: dict[str, str] = {}
        try:
            for did in options.get(CONF_DIDS, []):
                try:
                    device = await self._query(did)
                except AqaraDeviceGoneError as err:
                    # One device the account no longer has mustn't stop the
                    # others being checked.
                    if did not in self.gone:
                        _LOGGER.warning("Skipping %s, which this Aqara account no longer has: %s", did, err)
                    gone[did] = str(err)
                    continue
                if did in report_dids:
                    device = await self._report_behind(did, device)
                if did in self._report_failed:
                    device["report_error"] = self._report_failed[did]
                devices[did] = device
        except AqaraApiError as err:
            raise UpdateFailed(f"Aqara cloud: {err}") from err

        self.gone = gone
        self._update_gone_issue()
        self.last_error = None
        transient = await self._keep_newest_radar(devices)
        # A download that failed on the network is tried again soon.
        self.update_interval = RETRY_INTERVAL if transient else SCAN_INTERVAL
        return {"devices": devices, "gone": gone, "checked": dt_util.utcnow().isoformat()}

    def _update_gone_issue(self) -> None:
        """A repair naming the devices the account no longer has, removed once
        none are left (taken out under Configure, or back in the account)."""
        issue_id = f"devices_gone_{self.config_entry.entry_id}"
        if not self.gone:
            ir.async_delete_issue(self.hass, DOMAIN, issue_id)
            return
        ir.async_create_issue(
            self.hass,
            DOMAIN,
            issue_id,
            is_fixable=False,
            severity=ir.IssueSeverity.WARNING,
            translation_key="devices_gone",
            translation_placeholders={"devices": ", ".join(sorted(self.gone)), "title": self.config_entry.title},
        )

    async def _report_behind(self, did: str, device: dict[str, Any]) -> dict[str, Any]:
        """If an offline FP2 is offered a newer ESP32 app without its radar
        file, report it as already on that app but one radar build behind.
        Returns what the cloud says about the device afterwards.

        The cloud can answer OK and keep the old version, so a report counts
        only once the cloud offers the radar file."""
        main = device["offered"].get(MAIN_FIRMWARE_TYPE)
        newest = radar_build(main.get("version")) if main else None
        if device.get("online") or newest is None or self._offers_radar(device, newest):
            self._report_failed.pop(did, None)
            return device
        target = one_radar_build_behind(main.get("version"))
        if did in self._report_failed or target is None:
            return device
        try:
            await self._call(self.api.report_version, did, FP2_MODEL, target)
        except AqaraAuthError:
            raise
        except AqaraApiError as err:
            error = str(err)
        else:
            device = await self._query(did)
            if self._offers_radar(device, newest):
                _LOGGER.info("Reported offline FP2 %s as %s to be offered its radar image", did, target)
                device["reported"] = True
                return device
            error = f"Aqara accepted the report of {target} but doesn't offer radar build {newest}"
        self._report_failed[did] = error
        _LOGGER.warning("Reporting %s as %s didn't work: %s", did, target, error)
        return device

    @staticmethod
    def _offers_radar(device: dict[str, Any], build: int) -> bool:
        """Whether the cloud offers the device this radar build or a newer one."""
        offer = device["offered"].get(RADAR_FIRMWARE_TYPE) or {}
        return (radar_build(offer.get("version")) or 0) >= build

    async def _keep_newest_radar(self, devices: dict[str, Any]) -> bool:
        """Keep the newest radar image offered. Returns True if a download
        failed on the network (worth retrying soon)."""
        radar: list[dict[str, Any]] = []
        mains: list[dict[str, Any]] = []
        for device in devices.values():
            if offer := device["offered"].get(RADAR_FIRMWARE_TYPE):
                radar.append(offer)
            if offer := device["offered"].get(MAIN_FIRMWARE_TYPE):
                mains.append(offer)

        candidates: list[tuple[int, dict[str, Any]]] = []
        for offer in radar:
            if (build := radar_build(offer.get("version"))) is not None:
                candidates.append((build, offer))
        # Offered only the ESP32 app: look for a known radar file in its folder.
        for offer in mains:
            build = radar_build(offer.get("version"))
            name = KNOWN_RADAR_FILES.get(build) if build is not None else None
            if name and offer.get("url"):
                folder = str(offer["url"]).rsplit("/", 1)[0]
                # The app offer's date is the app's; the radar file's is in its name.
                candidates.append(
                    (build, {"version": offer.get("version"), "url": f"{folder}/{name}", "released": released_from_name(name)})
                )

        transient = False
        for build, offer in sorted(candidates, key=lambda c: c[0], reverse=True):
            if not await self._wants(build) or offer["url"] in self._failed_urls:
                continue
            try:
                await self._fetch(offer, build)
                return False
            except ImageCheckError as err:
                self._failed_urls.add(offer["url"])
                self.last_error = f"radar build {build}: {err}"
                _LOGGER.warning("Radar build %s not kept: %s", build, err)
            except AqaraApiError as err:
                transient = True
                self.last_error = f"radar build {build}: {err} (retrying in 10 minutes)"
                _LOGGER.warning("Radar build %s not downloaded, retrying in 10 minutes: %s", build, err)
        return transient

    async def _wants(self, build: int) -> bool:
        kept = self.latest
        if kept is None or build > kept["build"]:
            return True
        if build == kept["build"]:
            return not await self.hass.async_add_executor_job(self._file_path(kept).exists)
        return False

    async def async_import(self, url: str, build: int | None) -> int:
        """Keep a radar image from an Aqara URL given by hand. Returns its build."""
        name = os.path.basename(urlparse(url).path)
        build = build if build is not None else radar_build_from_name(name)
        if build is None:
            raise AqaraApiError("can't tell the radar build from the file name; give it as 'build'")
        if self.latest is not None and build < self.latest["build"]:
            raise AqaraApiError(f"build {build} is older than the kept build {self.latest['build']}")
        await self._fetch({"url": url, "version": None, "released": released_from_name(name)}, build)
        self.async_update_listeners()
        return build

    async def _fetch(self, offer: dict[str, Any], build: int) -> None:
        """Download, check and keep one radar image, then publish its manifest."""
        url = str(offer["url"])
        name = os.path.basename(urlparse(url).path)
        if (named := radar_build_from_name(name)) is not None and named != build:
            raise ImageCheckError(f"file name says build {named}, expected {build}")
        data = await self.api.download(url, MAX_IMAGE_SIZE)
        expected_size = int(offer.get("size") or 0)
        if expected_size and len(data) != expected_size:
            raise ImageCheckError(f"size {len(data)}, Aqara says {expected_size}")
        md5 = hashlib.md5(data).hexdigest()
        expected_md5 = str(offer.get("md5") or "").lower()
        if expected_md5:
            if md5 != expected_md5:
                raise ImageCheckError(f"MD5 {md5}, Aqara says {expected_md5}")
            verified = "MD5 from Aqara"
        elif hint := md5_hint_from_name(name):
            if not md5.endswith(hint):
                raise ImageCheckError(f"MD5 {md5} doesn't end with the file name's {hint}")
            verified = "MD5 suffix in the file name"
        else:
            verified = "image CRC only"
        if problem := check_radar_image(data):
            raise ImageCheckError(f"not a complete FP2 radar image: {problem}")

        if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", name):
            name = f"fp2_radar_{build:04d}.bin"
        kept = {
            "build": build,
            "aqara_version": offer.get("version"),
            "file": name,
            "size": len(data),
            "md5": md5,
            "verified": verified,
            "cdn_url": url,
            "released": offer.get("released"),
            "update_log": offer.get("update_log"),
            "kept_at": dt_util.utcnow().isoformat(),
        }
        await self.hass.async_add_executor_job(self._write_file, name, data)
        self.latest = kept
        await self._store.async_save({"latest": kept})
        await self._write_manifest()
        _LOGGER.info("Kept FP2 radar build %s (%s, %d bytes, %s)", build, name, len(data), verified)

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
