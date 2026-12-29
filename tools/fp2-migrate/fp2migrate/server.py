"""The tool's servers on the migration hotspot.

- A fake Aqara dispatcher on TCP 5050. After pairing, a stock unit connects
  to `country_domain`:5050 and sends one CoAP GET with an encrypted
  Uri-Query and no payload. On this link the unit decrypts incoming payloads
  with the firmware-wide key and routes CON requests by path alone, so a push
  to the OTA path installs an app image. Don't answer the unit's request: a
  reply redirects it to a broker.
- An HTTP server on 8080 that serves the offered image (the stock updater
  uses plain HTTP, no certificate) and takes the backup canary's log.
"""

from __future__ import annotations

import hashlib
import json
import logging
import secrets
import socket
import socketserver
import struct
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from . import coap
from .crypto import decrypt, encrypt
from .keys import SharedKeys

_LOG = logging.getLogger(__name__)
OTA_PATH = "/v1.0/lumi/dev/ota/upgrade/firmware"
DISPATCH_PORT = 5050
HTTP_PORT = 8080
MAX_APP = 0x200000
UPDATER_CHUNK = 10240  # the stock updater writes, and counts its progress, 10 KB at a time


def _progress_reaches_100(size: int) -> bool:
    last = 0
    for pos in range(UPDATER_CHUNK, size, UPDATER_CHUNK):
        percent = pos * 100 // size
        if percent > last + 9:
            last = percent
    return last <= 90  # or the 100 at the end isn't recorded either


def pad_image(data: bytes) -> bytes:
    """Pad an image so that the stock updater downloads it once, not ten times (issue #77).

    The updater repeats a download, up to ten times, until the progress it
    recorded is exactly 100 %. It records a value only when that is at least
    10 points above the last one, so for most sizes it sticks in the 90s: for
    799,728 bytes at 92. It then installs the image after the tenth download,
    if the unit hasn't given up on the pairing by then (about 120 s). Same code
    in stock 1.3.2, 1.3.3 and 1.3.6 (0x400e9918 and 0x400e9504 in 1.3.3).

    0xFF is what the erased slot holds anyway, so the installed slot comes out
    the same. The image checks stop at the end of the app and ignore the rest.
    """
    size = len(data)
    while not _progress_reaches_100(size):
        size += 16
    return data.ljust(size, b"\xff")


class Downloads:
    """How often the FP2 fetched the offered image, and if it got all of it the last time."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started = self.finished = 0

    def begin(self) -> int:
        with self._lock:
            self.started += 1
            return self.started

    def finish(self, number: int) -> None:
        with self._lock:
            self.finished = max(self.finished, number)

    @property
    def cut_short(self) -> bool:
        with self._lock:
            return self.finished < self.started


@dataclass
class Offer:
    data: bytes  # padded: see pad_image()
    name: str
    version: str = "9.9.9"
    md5: str = field(init=False)
    size: int = field(init=False)

    def __post_init__(self) -> None:
        if self.data[:1] != b"\xe9" or len(self.data) > MAX_APP:
            raise ValueError(f"{self.name} isn't an ESP32 app image of at most 2 MB")
        self.data = pad_image(self.data)
        self.md5 = hashlib.md5(self.data).hexdigest()
        self.size = len(self.data)


def push_body(url: str, offer: Offer) -> dict:
    return {"sDev": [{"firmware": [{
        "firmwareType": "main", "filePath": url, "firmwareVersion": offer.version,
        "fileSize": offer.size, "firmwareMd5": offer.md5,
    }]}]}


def push_frame(keys: SharedKeys, url: str, offer: Offer) -> bytes:
    body = json.dumps(push_body(url, offer), separators=(",", ":")).encode()
    msg = coap.Message(coap.CON, coap.POST, secrets.randbits(16), secrets.token_bytes(8),
                       [(coap.URI_PATH, OTA_PATH.encode())], encrypt(keys, body))
    return coap.frame(msg)


def describe_hello(keys: SharedKeys, msg: coap.Message) -> dict:
    out = {"path": coap.joined_path(msg)}
    for q in msg.option(coap.URI_QUERY):
        try:
            fields = parse_qs(decrypt(keys, q).decode("ascii", "replace").rstrip("\0"))
            out.update({k: v[0] for k, v in fields.items()})
        except ValueError as err:
            out["query_error"] = str(err)
    return out


def read_frame(sock: socket.socket) -> bytes:
    def exactly(n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("closed")
            buf += chunk
        return buf
    (length,) = struct.unpack(">H", exactly(2))
    if length > coap.MAX_FRAME:
        raise ValueError(f"frame of {length} bytes")
    return exactly(length)


class _HTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer without the reverse DNS lookup at bind.

    HTTPServer.server_bind() sets server_name from socket.getfqdn(host), a
    reverse lookup of the hotspot address. Once the only Wi-Fi adapter runs
    the hotspot, the host's DNS servers can be out of reach and that lookup
    blocks until the resolver gives up (about 2 minutes on some hosts), so
    the FP2 joins, finds no dispatcher serving and gives up (issue #63).
    Nothing here reads server_name.
    """

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


class Servers:
    """Dispatcher + HTTP, in background threads, for one run."""

    def __init__(self, keys: SharedKeys, advertise: str, host: str = "0.0.0.0",
                 dispatch_port: int = DISPATCH_PORT, http_port: int = HTTP_PORT, log_path: Path | None = None):
        self.keys, self.advertise, self.log_path = keys, advertise, log_path
        self.offer: Offer | None = None
        self.unit_ip: str | None = None
        self.canary_ip: str | None = None
        self.connected = threading.Event()
        self.downloaded = threading.Event()
        self.downloads = Downloads()
        self.log_event = threading.Event()
        self.log_lines: list[str] = []
        outer = self

        class Dispatch(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                sock, peer = self.request, self.client_address[0]
                sock.settimeout(10)
                try:
                    hello = coap.decode(read_frame(sock))
                    info = describe_hello(outer.keys, hello)
                    _LOG.info("unit %s connected (mac %s)", peer, info.get("mac", "?"))
                    outer.unit_ip = peer
                    offer = outer.offer
                    if offer is None:
                        return
                    url = f"http://{outer.advertise}:{outer.http_port}/fw/{offer.name}"
                    sock.sendall(push_frame(outer.keys, url, offer))
                    _LOG.info("pushed %s (%d bytes, md5 %s)", offer.name, offer.size, offer.md5)
                    outer.connected.set()
                    sock.settimeout(30)
                    while True:  # the unit's ACK goes to its broker link; drain until close
                        read_frame(sock)
                except (ConnectionError, socket.timeout, TimeoutError, OSError):
                    pass
                except ValueError as err:
                    _LOG.warning("unit %s: %s", peer, err)

        class Http(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                offer = outer.offer
                if offer is None or self.path != f"/fw/{offer.name}":
                    self.send_error(404)
                    return
                downloads = outer.downloads
                number = downloads.begin()
                _LOG.info("%s is downloading %s (download %d)", self.client_address[0], offer.name, number)
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(offer.size))
                self.end_headers()
                try:
                    for i in range(0, offer.size, 16384):
                        self.wfile.write(offer.data[i:i + 16384])
                except OSError:
                    _LOG.warning("%s broke off the download", self.client_address[0])
                    return
                _LOG.info("%s finished the download", self.client_address[0])
                downloads.finish(number)
                outer.downloaded.set()

            def do_POST(self) -> None:  # noqa: N802
                if self.path != "/log":
                    self.send_error(404)
                    return
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(min(n, 1 << 20))
                outer.canary_ip = self.client_address[0]
                text = body.decode("utf-8", "replace")
                if outer.log_path:
                    with open(outer.log_path, "a", encoding="utf-8") as f:
                        f.write(text if text.endswith("\n") else text + "\n")
                outer.log_lines.extend(text.splitlines())
                outer.log_event.set()
                self.send_response(204)
                self.end_headers()

            def log_message(self, fmt: str, *args) -> None:
                _LOG.debug("http: " + fmt, *args)

        socketserver.ThreadingTCPServer.allow_reuse_address = True
        self._dispatch = socketserver.ThreadingTCPServer((host, dispatch_port), Dispatch)
        self._dispatch.daemon_threads = True
        self._http = _HTTPServer((host, http_port), Http)  # reuses the address, as HTTPServer does
        self._http.daemon_threads = True
        self.dispatch_port = self._dispatch.server_address[1]
        self.http_port = self._http.server_address[1]
        for srv in (self._dispatch, self._http):
            threading.Thread(target=srv.serve_forever, daemon=True).start()

    def set_offer(self, offer: Offer | None) -> None:
        self.offer = offer
        self.connected.clear()
        self.downloaded.clear()
        self.downloads = Downloads()
        self.unit_ip = None

    def close(self) -> None:
        for srv in (self._dispatch, self._http):
            srv.shutdown()
            srv.server_close()
