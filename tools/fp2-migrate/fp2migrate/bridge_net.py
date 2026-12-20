"""High-level Wi-Fi, HTTP client, and serial port helpers backed by the ESP32 bridge.

Implements the same `Wifi` interface as `net.py` so the entire FP2 migration runs
on macOS, Windows, and rootless Linux without NetworkManager or firewall rules.
"""

from __future__ import annotations

import http.client
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .bridge_proto import BridgeInfo
from .bridge_server import BridgeServers
from .bridge_transport import BridgeError, BridgeStream, BridgeTimeoutError, BridgeTransport, DEFAULT_TARGET_BAUD
from .keys import SharedKeys
from .net import HOTSPOT_IP, NetError

HOTSPOT_NETMASK = "255.255.255.0"
HOTSPOT_CHANNEL = 6

# Common USB VIDs for ESP32 dev boards (Espressif native USB, Silicon Labs CP210x, WCH CH340/CH9102, FTDI).
ESP32_USB_VIDS = {0x303A, 0x10C4, 0x1A86, 0x0403}


@dataclass(frozen=True)
class SerialPortInfo:
    device: str
    description: str
    hwid: str
    vid: int | None
    pid: int | None

    @property
    def looks_like_esp32(self) -> bool:
        if self.vid in ESP32_USB_VIDS:
            return True
        text = f"{self.device} {self.description}".lower()
        return any(
            k in text
            for k in ("cp210", "ch340", "ch910", "ftdi", "usbserial", "usbmodem", "ttyusb", "ttyacm", "esp32", "jtag")
        )


def list_serial_ports() -> list[SerialPortInfo]:
    try:
        from serial.tools import list_ports
    except ImportError as err:
        raise NetError(
            "ESP32 bridge mode requires pyserial "
            "(install with `pipx inject fp2-migrate pyserial` or `pip install pyserial`)"
        ) from err

    out: list[SerialPortInfo] = []
    for p in list_ports.comports():
        out.append(
            SerialPortInfo(
                device=p.device,
                description=p.description or "",
                hwid=p.hwid or "",
                vid=p.vid,
                pid=p.pid,
            )
        )
    return out


def pick_serial_port(requested: str | None) -> str:
    if requested and requested.lower() != "auto":
        return requested
    ports = list_serial_ports()
    candidates = [p for p in ports if p.looks_like_esp32]
    if len(candidates) == 1:
        return candidates[0].device
    if not ports:
        raise NetError("no USB serial ports found; plug in your ESP32 bridge board and pass --esp32-port <device>")
    listing = ", ".join(f"{p.device} ({p.description})" for p in (candidates or ports))
    raise NetError(f"choose the ESP32 bridge serial port with --esp32-port: {listing}")


class BridgeHTTPConnection(http.client.HTTPConnection):
    """Standard-library HTTP/1.1 client tunneled through an ESP32 bridge TCP stream.

    Handles HTTP/1.1 chunked transfer encoding (used by canary `/flash.bin`),
    headers, timeouts, and status codes natively.
    """

    def __init__(self, transport: BridgeTransport, host: str, port: int = 80, timeout: float = 30.0) -> None:
        super().__init__(host, port=port, timeout=timeout)
        self._transport = transport

    def connect(self) -> None:
        stream: BridgeStream = self._transport.tcp_connect(self.host, self.port, timeout=self.timeout or 15.0)
        stream.settimeout(self.timeout)
        self.sock = stream  # type: ignore[assignment]


class ESP32Wifi:
    """Drop-in replacement for `net.Wifi`, backed by an ESP32 USB bridge."""

    def __init__(
        self,
        transport: BridgeTransport,
        say: Callable[[str], None] = print,
        target_baud: int | None = DEFAULT_TARGET_BAUD,
        own_transport: bool = True,
    ) -> None:
        self.transport = transport
        self.say = say
        self._target_baud = target_baud
        self._own_transport = own_transport
        self.info: BridgeInfo | None = None
        self._sta_lock = threading.Lock()
        self._stations: dict[str, str | None] = {}
        self._sta_event = threading.Event()
        self.transport._on_sta_event = self._handle_sta_event

    def _handle_sta_event(self, kind: str, mac: str, ip: str | None) -> None:
        with self._sta_lock:
            if kind == "connected":
                self._stations.setdefault(mac, None)
            elif kind == "ip":
                self._stations[mac] = ip
            elif kind == "disconnected":
                self._stations.pop(mac, None)
            self._sta_event.set()

    def __enter__(self) -> "ESP32Wifi":
        try:
            self.info = self.transport.handshake(target_baud=self._target_baud)
            self.transport.reset()
        except BridgeError as err:
            if self._own_transport:
                self.transport.close()
            raise NetError(str(err)) from err
        return self

    def __exit__(self, *exc: object) -> None:
        try:
            self.transport.reset(timeout=1.5, best_effort=True)
        except Exception:
            pass
        if self._own_transport:
            self.transport.close()

    # --- scanning -------------------------------------------------------------
    def fresh_scan(self) -> list[tuple[str, int, int]]:
        """Return [(ssid, channel, rssi_dbm)] from a live 2.4 GHz scan on the ESP32."""
        try:
            entries = self.transport.wifi_scan(active=True, dwell_ms=120)
        except BridgeError as err:
            raise NetError(f"ESP32 Wi-Fi scan failed: {err}") from err
        return [(e.ssid, e.channel, e.rssi) for e in entries if e.ssid]

    def wait_for(self, pattern: str, timeout: float, tick: Callable[[int], None] | None = None) -> tuple[str, int]:
        rx = re.compile(pattern)
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                hits = sorted((n for n in self.fresh_scan() if rx.search(n[0])), key=lambda n: -n[2])
            except NetError as err:
                self.say(f"  ({err}; retrying)")
                try:
                    self.info = self.transport.handshake(target_baud=self._target_baud, retries=6)
                except BridgeError:
                    pass
                time.sleep(1.5)
                continue
            if hits:
                return hits[0][0], hits[0][1]
            if tick:
                tick(max(0, int(end - time.monotonic())))
            time.sleep(0.5)
        raise NetError(f"no network matching {pattern} within {int(timeout)} s")

    # --- STA / SoftAP ---------------------------------------------------------
    def join(self, ssid: str, psk: str | None = None, name: str = "client", timeout_ms: int = 25000) -> tuple[str, str]:
        """Join a 2.4 GHz Wi-Fi network as STA. Returns (ip, gateway)."""
        del name
        try:
            ip, _mask, gw = self.transport.sta_connect(ssid, psk or "", timeout_ms=timeout_ms)
            return ip, gw
        except BridgeError as err:
            raise NetError(f"ESP32 could not join {ssid!r}: {err}") from err

    def hotspot(self, ssid: str, psk: str, channel: int = HOTSPOT_CHANNEL) -> None:
        """Start the migration WPA2-PSK SoftAP at 10.42.0.1/24 with lwIP DHCP server."""
        with self._sta_lock:
            self._stations.clear()
            self._sta_event.clear()
        try:
            self.transport.ap_start(
                ssid=ssid,
                psk=psk,
                channel=channel,
                ip=HOTSPOT_IP,
                netmask=HOTSPOT_NETMASK,
                gw=HOTSPOT_IP,
                max_conn=4,
            )
        except BridgeError as err:
            raise NetError(f"ESP32 could not start SoftAP {ssid!r}: {err}") from err

    def down(self, name: str) -> None:
        try:
            if name == "hotspot":
                self.transport.ap_stop()
                with self._sta_lock:
                    self._stations.clear()
            else:
                self.transport.sta_disconnect()
        except BridgeError:
            pass

    def stations(self) -> list[str]:
        """Return MAC addresses of stations currently associated with the SoftAP."""
        try:
            return [s.mac for s in self.transport.ap_stations()]
        except BridgeError:
            with self._sta_lock:
                return list(self._stations.keys())

    # --- Network primitives over the bridge -----------------------------------
    def create_servers(self, keys: SharedKeys, advertise: str = HOTSPOT_IP,
                       log_path: Path | None = None) -> BridgeServers:
        return BridgeServers(self.transport, keys, advertise=advertise, bind_ip=advertise, log_path=log_path)

    def udp_send_recv(self, dst_ip: str, dst_port: int, payload: bytes, timeout: float = 5.0) -> bytes:
        try:
            _, _, reply = self.transport.udp_send_recv(dst_ip, dst_port, payload, timeout_ms=int(timeout * 1000))
            return reply
        except BridgeTimeoutError as err:
            raise TimeoutError(str(err)) from err
        except BridgeError as err:
            raise OSError(str(err)) from err

    def http_connection(self, host: str, port: int = 80, timeout: float = 30.0) -> BridgeHTTPConnection:
        return BridgeHTTPConnection(self.transport, host, port=port, timeout=timeout)
