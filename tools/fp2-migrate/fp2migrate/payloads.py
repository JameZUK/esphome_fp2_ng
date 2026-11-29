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
import urllib.request
from pathlib import Path

from .espimage import ImageError, inspect

REPO = "JameZUK/esphome_fp2_ng"
FILES = {"canary": "fp2-backup-canary.bin", "bootstrap": "fp2-bootstrap.bin"}


class PayloadError(Exception):
    pass


def _get(url: str, limit: int = 0x200001) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=60) as r:
            return r.read(limit)
    except OSError as err:
        raise PayloadError(f"can't download {url}: {err}") from err


def load(release: str, payload_dir: Path | None, cache_dir: Path, say=print) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    if payload_dir:
        for kind, name in FILES.items():
            path = payload_dir / name
            if not path.exists():
                raise PayloadError(f"{path} is missing (build it with payloads/build.sh)")
            out[kind] = path.read_bytes()
    else:
        base = f"https://github.com/{REPO}/releases/download/{release}"
        manifest = json.loads(_get(f"{base}/payloads.json", 65536))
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
