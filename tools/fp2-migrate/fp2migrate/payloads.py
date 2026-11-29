"""The two images the tool pushes.

- fp2-backup-canary.bin: ESP-IDF app (payloads/canary). Points the boot back
  at stock first, then serves the whole flash read-only.
- fp2-bootstrap.bin: ESPHome app (payloads/bootstrap) with no secrets: a setup
  hotspot with a captive portal, the API and OTA, for adoption.

CI builds both for each release and attaches them with payloads.json, which
lists their SHA-256. --payload-dir uses local builds instead (payloads/build.sh).
"""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request
from pathlib import Path

from .espimage import ImageError, inspect

REPO = "JameZUK/esphome_fp2_ng"
RELEASES = f"https://github.com/{REPO}/releases"
FILES = {"canary": "fp2-backup-canary.bin", "bootstrap": "fp2-bootstrap.bin"}


class PayloadError(Exception):
    pass


def _get(url: str, limit: int = 0x200001) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=60) as r:
            return r.read(limit)
    except OSError as err:
        raise PayloadError(f"can't download {url}: {err}") from err


def no_payloads(release: str) -> str:
    return (f"release {release} has no fp2-migrate payloads: it isn't published yet, or it is older than the "
            f"tool (releases before v2.2.0 never had them). A new release gets them a few minutes after it is "
            f"published. See {RELEASES}, or build the payloads yourself and pass --payload-dir "
            f"(docs/ota-migration.md#building-the-payloads).")


def manifest_url(release: str) -> str:
    return f"{RELEASES}/download/{release}/payloads.json"


def available(release: str) -> bool | None:
    """True if the release lists payloads, False if it doesn't, None if GitHub can't be reached."""
    try:
        with urllib.request.urlopen(urllib.request.Request(manifest_url(release), method="HEAD"), timeout=20):
            return True
    except urllib.error.HTTPError as err:
        if err.code == 404:
            return False
        return None
    except OSError:
        return None


def _manifest(release: str) -> dict:
    try:
        with urllib.request.urlopen(manifest_url(release), timeout=60) as r:
            raw = r.read(65536)
    except urllib.error.HTTPError as err:
        if err.code == 404:
            raise PayloadError(no_payloads(release)) from err
        raise PayloadError(f"can't download {manifest_url(release)}: {err}") from err
    except OSError as err:
        raise PayloadError(f"can't download {manifest_url(release)}: {err}") from err
    try:
        manifest = json.loads(raw)
        for kind in FILES:
            if not isinstance(manifest[kind]["sha256"], str):
                raise TypeError
    except (ValueError, KeyError, TypeError) as err:
        raise PayloadError(f"payloads.json in release {release} isn't valid") from err
    return manifest


def load(release: str, payload_dir: Path | None, cache_dir: Path, say=print) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    if payload_dir:
        for kind, name in FILES.items():
            path = payload_dir / name
            if not path.exists():
                raise PayloadError(f"{path} is missing (build it with payloads/build.sh)")
            out[kind] = path.read_bytes()
    else:
        base = f"{RELEASES}/download/{release}"
        manifest = _manifest(release)
        cache = cache_dir / release
        cache.mkdir(parents=True, exist_ok=True)
        for kind, name in FILES.items():
            want = manifest[kind]["sha256"]
            path = cache / name
            data = path.read_bytes() if path.exists() else b""
            if hashlib.sha256(data).hexdigest() != want:
                say(f"Downloading {name} from release {release}...")
                data = _get(f"{base}/{name}")
                if hashlib.sha256(data).hexdigest() != want:
                    raise PayloadError(f"{name} from {release} doesn't match payloads.json")
                path.write_bytes(data)
            out[kind] = data
    for kind, data in out.items():
        try:
            inspect(data)
        except ImageError as err:
            raise PayloadError(f"{FILES[kind]}: {err}") from err
    return out
