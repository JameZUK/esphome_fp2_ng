"""Aqara's firmware-wide key and IV for pairing and the dispatcher link.

The tool never carries them. It finds them in a stock FP2 app image by their
SHA-256, so any stock build works (1.3.3 and 1.3.6 hold the same values at
different addresses; they can't change without breaking the Aqara app's
pairing of older units). Sources, in order of preference:

- an image the user gives (``--stock-image``), for example from GitHub;
- Aqara's own public CDN copy of app 1.3.6 (the default, no login);
- the app file Aqara offers the user's account (``--aqara-login``).
"""

from __future__ import annotations

import hashlib
import urllib.request
from dataclasses import dataclass
from pathlib import Path

KEY_SHA256 = bytes.fromhex("5d4f2a7f319fa9cdd9785261807cf1b7a8a06ac72b18f36361e55fdf6b98430a")
IV_SHA256 = bytes.fromhex("5c3fefcb03d701288e5dab0331eca58249aed221ca5fd3601aeb96786043821b")

# Aqara's public copy of FP2 app 1.3.6 (the file its cloud offers units).
STOCK_CDN_URL = ("https://cdn.aqara.com/cdn/opencloud-product/mainland/product-firmware/prd/"
                 "lumi.motion.agl001/20260430093908_lumi.motion.agl001.bin")
STOCK_CDN_MD5 = "a691fa0e4e997831fcd9df23dac7a869"
STOCK_CDN_SIZE = 1605632
MAX_APP = 0x200000


class KeySourceError(Exception):
    """No usable key material (bad image, download failure)."""


@dataclass(frozen=True)
class SharedKeys:
    key: bytes
    iv: bytes
    source: str

    def __repr__(self) -> str:  # never show the material
        return f"SharedKeys(source={self.source!r}, key=<16 bytes>, iv=<16 bytes>)"


def find_keys(img: bytes, source: str) -> SharedKeys:
    """Find the key and IV in a stock app image by their SHA-256."""
    if img[:1] != b"\xe9":
        raise KeySourceError(f"{source} is not an ESP32 app image")
    key = iv = None
    sha = hashlib.sha256
    for i in range(len(img) - 15):
        d = sha(img[i:i + 16]).digest()
        if d == KEY_SHA256:
            key = img[i:i + 16]
        elif d == IV_SHA256:
            iv = img[i:i + 16]
        if key and iv:
            return SharedKeys(key, iv, source)
    raise KeySourceError(f"{source} doesn't hold the stock key: is it a stock Aqara FP2 app image?")


def from_file(path: str | Path) -> SharedKeys:
    """A stock app image, or a full flash backup (its app slots are searched)."""
    data = Path(path).read_bytes()
    if data[:1] == b"\xe9":
        return find_keys(data[:MAX_APP], str(path))
    if len(data) == 0x1000000:
        for off in (0x20000, 0x220000):  # the stock app slots
            if data[off:off + 1] == b"\xe9":
                try:
                    return find_keys(data[off:off + MAX_APP], f"{path} (app at 0x{off:x})")
                except KeySourceError:
                    continue
    raise KeySourceError(f"{path} is neither a stock FP2 app image nor a stock flash backup")


def _keep(path: Path, data: bytes) -> None:
    """Cache a copy for the next run. Best effort: the caller has the data.

    A cache written by an older run under sudo can belong to root; a run as
    the user can read it but not replace it.
    """
    try:
        if path.exists() and path.read_bytes() == data:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    except OSError:
        pass


def cdn_app(cache_dir: Path, progress=print) -> tuple[bytes, str]:
    """Aqara's public copy of app 1.3.6, checked by MD5 and cached after the
    first download. Returns (image, source)."""
    cache = cache_dir / f"stock-{STOCK_CDN_MD5}.bin"
    if cache.exists() and hashlib.md5(cache.read_bytes()).hexdigest() == STOCK_CDN_MD5:
        return cache.read_bytes(), "Aqara CDN app 1.3.6 (cached)"
    progress(f"Downloading the stock FP2 app 1.3.6 from Aqara's CDN ({STOCK_CDN_SIZE // 1024} KB)...")
    try:
        with urllib.request.urlopen(STOCK_CDN_URL, timeout=60) as r:
            data = r.read(MAX_APP + 1)
    except OSError as err:
        raise KeySourceError(f"can't download the stock app from Aqara ({err}); use --stock-image or --aqara-login") from err
    if hashlib.md5(data).hexdigest() != STOCK_CDN_MD5:
        raise KeySourceError("Aqara's CDN served a different file than expected; use --stock-image or --aqara-login")
    _keep(cache, data)
    return data, "Aqara CDN app 1.3.6"


def from_cdn(cache_dir: Path, progress=print) -> SharedKeys:
    """The key from Aqara's public copy of app 1.3.6."""
    return find_keys(*cdn_app(cache_dir, progress))


def from_bytes(data: bytes, source: str, cache_dir: Path | None = None) -> SharedKeys:
    keys = find_keys(data, source)
    if cache_dir is not None:
        _keep(cache_dir / f"stock-{hashlib.md5(data).hexdigest()}.bin", data)
    return keys
