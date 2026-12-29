"""Fake Aqara dispatcher (:5050) and firmware/log HTTP server (:8080) tunneled over the ESP32 bridge.

Reuses the CoAP framing, offer validation, and payload helpers from `server.py`,
binding its listeners on the ESP32 bridge's SoftAP (10.42.0.1:5050 and :8080)
instead of host OS sockets.
"""

from __future__ import annotations

import logging
import queue
import socket
import threading
from pathlib import Path

from . import coap
from .bridge_transport import BridgeStream, BridgeTransport
from .keys import SharedKeys
from .server import DISPATCH_PORT, HTTP_PORT, Downloads, Offer, describe_hello, push_frame, read_frame

_LOG = logging.getLogger(__name__)


class BridgeServers:
    """Dispatcher (:5050) + HTTP (:8080) served through the ESP32 SoftAP bridge."""

    def __init__(
        self,
        transport: BridgeTransport,
        keys: SharedKeys,
        advertise: str,
        bind_ip: str = "10.42.0.1",
        dispatch_port: int = DISPATCH_PORT,
        http_port: int = HTTP_PORT,
        log_path: Path | None = None,
    ) -> None:
        self.transport = transport
        self.keys = keys
        self.advertise = advertise
        self.log_path = log_path
        self.offer: Offer | None = None
        self.unit_ip: str | None = None
        self.canary_ip: str | None = None
        self.connected = threading.Event()
        self.downloaded = threading.Event()
        self.downloads = Downloads()
        self.log_event = threading.Event()
        self.log_lines: list[str] = []
        self._closed = False
        self._downloading = False
        self._log_lock = threading.Lock()

        self._dispatch_lid, self.dispatch_port, self._dispatch_q = transport.tcp_listen(bind_ip, dispatch_port)
        try:
            self._http_lid, self.http_port, self._http_q = transport.tcp_listen(bind_ip, http_port)
        except Exception:
            transport.tcp_unlisten(self._dispatch_lid)
            raise

        self._threads = [
            threading.Thread(target=self._accept_loop, args=(self._dispatch_q, self._handle_dispatch), daemon=True),
            threading.Thread(target=self._accept_loop, args=(self._http_q, self._handle_http), daemon=True),
        ]
        for t in self._threads:
            t.start()

    def set_offer(self, offer: Offer | None) -> None:
        self.offer = offer
        self.connected.clear()
        self.downloaded.clear()
        self.downloads = Downloads()
        self._downloading = False
        self.unit_ip = None

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.transport.tcp_unlisten(self._dispatch_lid)
        self.transport.tcp_unlisten(self._http_lid)

    def _accept_loop(self, q: queue.Queue[BridgeStream | None], handler) -> None:
        while not self._closed:
            stream = q.get()
            if stream is None:
                break
            threading.Thread(target=handler, args=(stream,), daemon=True).start()

    def _handle_dispatch(self, stream: BridgeStream) -> None:
        peer = stream.peer_addr[0]
        stream.settimeout(10.0)
        try:
            with stream:
                hello = coap.decode(read_frame(stream))
                info = describe_hello(self.keys, hello)
                _LOG.info("unit %s connected (mac %s)", peer, info.get("mac", "?"))
                self.unit_ip = peer
                offer = self.offer
                if offer is None:
                    return
                if not self._downloading and not self.downloaded.is_set():
                    url = f"http://{self.advertise}:{self.http_port}/fw/{offer.name}"
                    stream.sendall(push_frame(self.keys, url, offer))
                    _LOG.info("pushed %s (%d bytes, md5 %s)", offer.name, offer.size, offer.md5)
                    self.connected.set()
                else:
                    _LOG.info("unit %s reconnected while downloading/installing; not re-pushing", peer)
                stream.settimeout(30.0)
                while True:  # drain until the unit closes after starting OTA
                    read_frame(stream)
        except (ConnectionError, TimeoutError, OSError):
            pass
        except ValueError as err:
            _LOG.warning("unit %s: %s", peer, err)

    def _handle_http(self, stream: BridgeStream) -> None:
        peer = stream.peer_addr[0]
        stream.settimeout(30.0)
        try:
            with stream, stream.makefile("rb", buffering=8192) as rfile:
                req_line = rfile.readline(8192)
                if not req_line:
                    return
                parts = req_line.decode("iso-8859-1", "replace").strip().split()
                if len(parts) < 2:
                    self._send_http_error(stream, 400, "Bad Request")
                    return
                method, path = parts[0].upper(), parts[1]

                headers: dict[str, str] = {}
                for _ in range(100):
                    line = rfile.readline(8192)
                    if not line or line in (b"\r\n", b"\n"):
                        break
                    decoded = line.decode("iso-8859-1", "replace")
                    if ":" in decoded:
                        k, v = decoded.split(":", 1)
                        headers[k.strip().lower()] = v.strip()

                if method == "GET":
                    offer = self.offer
                    if offer is None or path != f"/fw/{offer.name}":
                        self._send_http_error(stream, 404, "Not Found")
                        return
                    downloads = self.downloads
                    number = downloads.begin()
                    _LOG.info("%s is downloading %s (%d bytes, download %d)", peer, offer.name, offer.size, number)
                    self._downloading = True
                    try:
                        hdr = (
                            "HTTP/1.1 200 OK\r\n"
                            "Content-Type: application/octet-stream\r\n"
                            f"Content-Length: {offer.size}\r\n"
                            "Connection: close\r\n\r\n"
                        ).encode("ascii")
                        stream.sendall(hdr)
                        for i in range(0, offer.size, 16384):
                            stream.sendall(offer.data[i:i + 16384])
                        stream.shutdown(socket.SHUT_WR)
                        _LOG.info("%s finished the download", peer)
                        downloads.finish(number)
                        self.downloaded.set()
                    finally:
                        self._downloading = False
                    return

                if method == "POST":
                    if path != "/log":
                        self._send_http_error(stream, 404, "Not Found")
                        return
                    try:
                        content_len = max(0, min(int(headers.get("content-length", "0")), 1 << 20))
                    except ValueError:
                        content_len = 0
                    body = rfile.read(content_len) if content_len else b""
                    self.canary_ip = peer
                    text = body.decode("utf-8", "replace")
                    with self._log_lock:
                        if self.log_path:
                            with open(self.log_path, "a", encoding="utf-8") as f:
                                f.write(text if text.endswith("\n") else text + "\n")
                        self.log_lines.extend(text.splitlines())
                    self.log_event.set()
                    stream.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    stream.shutdown(socket.SHUT_WR)
                    return

                self._send_http_error(stream, 405, "Method Not Allowed")
        except (ConnectionError, TimeoutError, OSError) as err:
            _LOG.warning("HTTP connection from %s ended early: %s", peer, err)

    @staticmethod
    def _send_http_error(stream: BridgeStream, code: int, reason: str) -> None:
        resp = f"HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode("ascii")
        try:
            stream.sendall(resp)
            stream.shutdown(socket.SHUT_WR)
        except OSError:
            pass
