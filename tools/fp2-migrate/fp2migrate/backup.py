"""Fetch the full flash from the backup canary and check it.

The canary hashes the flash as found when it starts (otadata taken from its
RAM copy of the state before it pointed the boot back at stock), so a
download whose SHA-256 matches is the unit's flash as the stock updater left
it. The files hold the unit's own keys and pairing data: they are written 0600.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import time
import urllib.request
from pathlib import Path

TABLE_OFFSET = 0x8000


def _url(host: str, path: str) -> str:
    return f"http://{host}{path}"


def get_status(host: str, timeout: float = 10, http_connection=None) -> dict:
    if http_connection is not None:
        conn = http_connection(host, 80, timeout=timeout)
        try:
            conn.request("GET", "/status.json", headers={"Connection": "close"})
            resp = conn.getresponse()
            body = resp.read()
            if resp.status != 200:
                raise OSError(f"canary /status.json returned HTTP {resp.status}")
            return json.loads(body)
        finally:
            conn.close()
    with urllib.request.urlopen(_url(host, "/status.json"), timeout=timeout) as r:
        return json.loads(r.read())


def _mkdir_private(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(path, 0o700)


def _open_private_write(path: Path):
    if os.name == "nt":
        return open(path, "wb")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    return os.fdopen(fd, "wb")


def _write_private(path: Path, data: bytes) -> None:
    with _open_private_write(path) as f:
        f.write(data)


def download_flash(host: str, dest: Path, size: int, progress=print, http_connection=None) -> tuple[int, str]:
    """Stream /flash.bin to dest; return (length, sha256 hex)."""
    h = hashlib.sha256()
    got = 0
    t0 = time.monotonic()

    def _stream(reader) -> None:
        nonlocal got
        with _open_private_write(dest) as f:
            next_mark = 0
            while True:
                chunk = reader.read(65536)
                if not chunk:
                    break
                f.write(chunk)
                h.update(chunk)
                got += len(chunk)
                if got >= next_mark:
                    rate = got / max(time.monotonic() - t0, 1e-3) / 1e6
                    progress(f"  {got / 1048576:5.1f} / {size / 1048576:.1f} MB  ({rate:.2f} MB/s)")
                    next_mark += 1048576

    if http_connection is not None:
        conn = http_connection(host, 80, timeout=60.0)
        try:
            conn.request("GET", "/flash.bin", headers={"Connection": "close"})
            resp = conn.getresponse()
            if resp.status != 200:
                raise OSError(f"canary /flash.bin returned HTTP {resp.status}")
            _stream(resp)
        finally:
            conn.close()
    else:
        with urllib.request.urlopen(_url(host, "/flash.bin"), timeout=30) as r:
            _stream(r)
    return got, h.hexdigest()


def parse_partition_table(flash: bytes) -> list[dict]:
    """Entries of the ESP-IDF partition table at 0x8000 (stops at the MD5 entry or blank)."""
    out = []
    for i in range(0, 0xC00, 32):
        e = flash[TABLE_OFFSET + i:TABLE_OFFSET + i + 32]
        magic = struct.unpack_from("<H", e)[0]
        if magic != 0x50AA:  # 0xEBEB MD5 entry or 0xFFFF blank
            break
        ptype, subtype, offset, size = struct.unpack_from("<BBII", e, 2)
        label = e[12:28].split(b"\0")[0].decode("ascii", "replace")
        out.append({"label": label, "type": ptype, "subtype": subtype, "offset": offset, "size": size})
    return out


def split_partitions(flash: bytes, outdir: Path) -> list[dict]:
    pdir = outdir / "partitions"
    _mkdir_private(pdir)
    parts = parse_partition_table(flash)
    regions = [("bootloader", 0x1000, TABLE_OFFSET - 0x1000), ("partition-table", TABLE_OFFSET, 0x1000)]
    regions += [(p["label"], p["offset"], p["size"]) for p in parts]
    out = []
    for label, off, size in regions:
        data = flash[off:off + size]
        _write_private(pdir / f"{off:07x}-{label}.bin", data)
        out.append({"label": label, "offset": off, "size": size, "sha256": hashlib.sha256(data).hexdigest(),
                    "blank": data.count(0xFF) == len(data)})
    return out


def reboot(host: str, http_connection=None) -> str:
    if http_connection is not None:
        conn = http_connection(host, 80, timeout=15.0)
        try:
            conn.request("POST", "/reboot", body=b"", headers={"Content-Length": "0", "Connection": "close"})
            resp = conn.getresponse()
            return resp.read().decode("ascii", "replace").strip()
        finally:
            conn.close()
    req = urllib.request.Request(_url(host, "/reboot"), data=b"", method="POST")
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.read().decode("ascii", "replace").strip()


def run(host: str, outdir: Path, do_reboot: bool, say=print, http_connection=None) -> int:
    st = get_status(host, http_connection=http_connection)
    if "error" in st:
        say(f"Canary status error: {st['error']}")
        return 1
    say(f"Canary {st['canary']} ({st['idf']}) running from {st['running']}; stock slot {st['stock']}")
    say(f"Boot revert: {st['revert']}")
    for s in st["slots"]:
        say(f"  slot {s['label']}: " + (f"{s['project']} {s['version']} (IDF {s['idf']})" if s["app"] else "no app"))
    size = st["flash"]["size"]
    if not st["sha256"] or len(st["sha256"]) != 64:
        say(f"Canary has no flash hash: {st['sha256']}")
        return 1
    _mkdir_private(outdir)
    _write_private(outdir / "status.json", json.dumps(st, indent=2).encode())
    dest = outdir / "flash.bin"
    say(f"Downloading {size} bytes to {dest}")
    got, sha = download_flash(host, dest, size, progress=say, http_connection=http_connection)
    ok = got == size and sha == st["sha256"]
    say(f"Received {got} bytes, sha256 {sha}: {'MATCHES the canary' if ok else 'DOES NOT MATCH ' + st['sha256']}")
    if not ok:
        return 1
    flash = dest.read_bytes()
    parts = split_partitions(flash, outdir)
    manifest = {"flash_sha256": sha, "size": size, "taken": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "canary_status": st, "regions": parts}
    _write_private(outdir / "manifest.json", json.dumps(manifest, indent=2).encode())
    for p in parts:
        say(f"  {p['offset']:#09x} {p['size']:#09x} {p['label']:<16} {'blank' if p['blank'] else p['sha256'][:16]}")
    say(f"Backup verified and saved in {outdir}")
    if do_reboot:
        say(f"Reboot: {reboot(host, http_connection=http_connection)}")
    return 0
