"""Binary wire protocol matching firmware/main/bridge_proto.h and bridge_proto.c 1:1."""

from __future__ import annotations

import enum
import ipaddress
import struct
import zlib
from dataclasses import dataclass

MAGIC = b"\xa5\x5a"
PROTO_VERSION = 0x01
HEADER_LEN = 8
CRC_LEN = 4
MAX_PAYLOAD = 4096
MAX_FRAME = HEADER_LEN + MAX_PAYLOAD + CRC_LEN
MAX_STREAM_CHUNK = 4000

TRANSPORT_UART0 = 1
TRANSPORT_USB_SERIAL_JTAG = 2
TRANSPORT_USB_CDC = 3

TRANSPORT_NAMES = {
    TRANSPORT_UART0: "UART0",
    TRANSPORT_USB_SERIAL_JTAG: "USB-Serial-JTAG",
    TRANSPORT_USB_CDC: "USB-CDC",
}

CAP_BAUD_SWITCH = 0x01

CLOSE_FIN = 0x01
CLOSE_RST = 0x02


class MsgType(enum.IntEnum):
    # System
    CMD_PING = 0x01
    CMD_INFO = 0x02
    CMD_SET_BAUD = 0x03
    CMD_RESET = 0x04

    # Wi-Fi
    CMD_WIFI_SCAN = 0x10
    CMD_STA_CONNECT = 0x11
    CMD_STA_DISCONNECT = 0x12
    CMD_AP_START = 0x13
    CMD_AP_STOP = 0x14
    CMD_AP_STATIONS = 0x15

    # UDP
    CMD_UDP_SEND_RECV = 0x20

    # Multiplexed TCP streams
    CMD_TCP_LISTEN = 0x30
    CMD_TCP_UNLISTEN = 0x31
    CMD_TCP_CONNECT = 0x32
    MSG_STREAM_DATA = 0x33
    MSG_STREAM_WINDOW = 0x34
    MSG_STREAM_CLOSE = 0x35

    # Responses
    RESP_OK = 0x81
    RESP_ERR = 0x82

    # Asynchronous events (ESP32 -> Host)
    EVT_AP_STA_CONNECTED = 0x90
    EVT_AP_STA_DISCONNECTED = 0x91
    EVT_AP_STA_IP_ASSIGNED = 0x92
    EVT_TCP_ACCEPT = 0x93
    EVT_LOG = 0x94


class ErrCode(enum.IntEnum):
    UNKNOWN = 1
    INVALID_ARG = 2
    UNSUPPORTED = 3
    TIMEOUT = 4
    BUSY = 5
    NO_MEM = 6
    WIFI = 7
    NET = 8
    NOT_FOUND = 9


@dataclass(frozen=True)
class Frame:
    msg_type: int
    seq: int
    payload: bytes


@dataclass(frozen=True)
class BridgeInfo:
    fw_version: str
    chip_model_id: int
    chip_name: str
    transport: int
    capabilities: int
    baud: int
    max_payload: int
    max_streams: int
    stream_rx_window: int
    mac: str
    idf_version: str

    @property
    def transport_name(self) -> str:
        return TRANSPORT_NAMES.get(self.transport, f"unknown({self.transport})")

    @property
    def supports_baud_switch(self) -> bool:
        return bool(self.capabilities & CAP_BAUD_SWITCH)


@dataclass(frozen=True)
class ScanEntry:
    bssid: str
    channel: int
    rssi: int
    authmode: int
    ssid: str


@dataclass(frozen=True)
class StationInfo:
    mac: str
    ip: str
    rssi: int


def crc32(data: bytes | memoryview) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def encode_frame(msg_type: int, seq: int, payload: bytes = b"") -> bytes:
    if len(payload) > MAX_PAYLOAD:
        raise ValueError(f"payload too large: {len(payload)} > {MAX_PAYLOAD}")
    body = struct.pack("<BBHH", PROTO_VERSION, msg_type & 0xFF, seq & 0xFFFF, len(payload)) + payload
    return MAGIC + body + struct.pack("<I", crc32(body))


class FrameParser:
    """Streaming, resynchronizing binary frame parser matching bridge_proto.c.

    Note: on CRC failure, resynchronization advances one byte and scans forward
    for the next magic + header + CRC32 match. If a corrupted outer frame's
    payload happened to embed a valid-looking frame (magic, version, length,
    and matching CRC32), resync would deliver those inner bytes as a frame
    (unlikely by accident given the 32-bit CRC).
    """

    def __init__(self) -> None:
        self._buf = bytearray()
        self.bad_crc_count = 0
        self.dropped_bytes = 0

    def feed(self, data: bytes) -> list[Frame]:
        if data:
            self._buf.extend(data)
        out: list[Frame] = []
        buf = self._buf
        while buf:
            if buf[0] != MAGIC[0]:
                idx = buf.find(MAGIC[0])
                if idx < 0:
                    self.dropped_bytes += len(buf)
                    buf.clear()
                    break
                self.dropped_bytes += idx
                del buf[:idx]
                continue
            if len(buf) < 2:
                break
            if buf[1] != MAGIC[1]:
                self.dropped_bytes += 1
                del buf[:1]
                continue
            if len(buf) < HEADER_LEN:
                break
            version = buf[2]
            plen = struct.unpack_from("<H", buf, 6)[0]
            if version != PROTO_VERSION or plen > MAX_PAYLOAD:
                self.dropped_bytes += 1
                del buf[:1]
                continue
            total = HEADER_LEN + plen + CRC_LEN
            if len(buf) < total:
                break
            want_crc = struct.unpack_from("<I", buf, HEADER_LEN + plen)[0]
            got_crc = crc32(memoryview(buf)[2:HEADER_LEN + plen])
            if got_crc != want_crc:
                self.bad_crc_count += 1
                self.dropped_bytes += 1
                del buf[:1]
                continue
            msg_type = buf[3]
            seq = struct.unpack_from("<H", buf, 4)[0]
            payload = bytes(buf[HEADER_LEN:HEADER_LEN + plen])
            del buf[:total]
            out.append(Frame(msg_type=msg_type, seq=seq, payload=payload))
        return out


# --- Binary payload encoders/decoders -----------------------------------------

def ipv4_to_bytes(ip: str) -> bytes:
    return ipaddress.IPv4Address(ip).packed


def bytes_to_ipv4(raw: bytes) -> str:
    return str(ipaddress.IPv4Address(raw))


def bytes_to_mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def decode_info(payload: bytes) -> BridgeInfo:
    if len(payload) < 26:
        raise ValueError("truncated INFO payload")
    maj, minor, patch, chip_id, transport, caps = struct.unpack_from("<BBBBBB", payload, 0)
    baud, max_payload, max_streams, rx_win = struct.unpack_from("<IHHI", payload, 6)
    mac = bytes_to_mac(payload[18:24])
    pos = 24
    clen = payload[pos]
    pos += 1
    chip_name = payload[pos:pos + clen].decode("ascii", "replace")
    pos += clen
    ilen = payload[pos]
    pos += 1
    idf_ver = payload[pos:pos + ilen].decode("ascii", "replace")
    return BridgeInfo(
        fw_version=f"{maj}.{minor}.{patch}",
        chip_model_id=chip_id,
        chip_name=chip_name,
        transport=transport,
        capabilities=caps,
        baud=baud,
        max_payload=max_payload,
        max_streams=max_streams,
        stream_rx_window=rx_win,
        mac=mac,
        idf_version=idf_ver,
    )


def encode_wifi_scan(active: bool = True, dwell_ms: int = 120) -> bytes:
    return struct.pack("<BH", 1 if active else 0, dwell_ms)


def decode_wifi_scan(payload: bytes) -> list[ScanEntry]:
    if len(payload) < 2:
        return []
    (count,) = struct.unpack_from("<H", payload, 0)
    pos = 2
    entries: list[ScanEntry] = []
    for _ in range(count):
        if pos + 10 > len(payload):
            break
        bssid = bytes_to_mac(payload[pos:pos + 6])
        pos += 6
        channel, rssi, authmode, slen = struct.unpack_from("<BbBB", payload, pos)
        pos += 4
        ssid = payload[pos:pos + slen].decode("utf-8", "replace")
        pos += slen
        entries.append(ScanEntry(bssid=bssid, channel=channel, rssi=rssi, authmode=authmode, ssid=ssid))
    return entries


def encode_sta_connect(ssid: str, psk: str = "", timeout_ms: int = 20000) -> bytes:
    sb, pb = ssid.encode("utf-8"), psk.encode("utf-8")
    if not 1 <= len(sb) <= 32 or len(pb) > 64:
        raise ValueError("SSID must be 1..32 bytes and PSK <= 64 bytes")
    return struct.pack("<HB", timeout_ms, len(sb)) + sb + struct.pack("<B", len(pb)) + pb


def decode_sta_connect(payload: bytes) -> tuple[str, str, str]:
    if len(payload) < 12:
        raise ValueError("truncated STA_CONNECT response")
    return bytes_to_ipv4(payload[0:4]), bytes_to_ipv4(payload[4:8]), bytes_to_ipv4(payload[8:12])


def encode_ap_start(
    ssid: str,
    psk: str,
    channel: int = 6,
    ip: str = "10.42.0.1",
    netmask: str = "255.255.255.0",
    gw: str = "10.42.0.1",
    max_conn: int = 4,
) -> bytes:
    sb, pb = ssid.encode("utf-8"), psk.encode("utf-8")
    if not 1 <= len(sb) <= 32 or (pb and not 8 <= len(pb) <= 64):
        raise ValueError("AP SSID must be 1..32 bytes and PSK empty or 8..64 bytes")
    return (
        struct.pack("<BB", channel, max_conn)
        + ipv4_to_bytes(ip)
        + ipv4_to_bytes(netmask)
        + ipv4_to_bytes(gw)
        + struct.pack("<B", len(sb))
        + sb
        + struct.pack("<B", len(pb))
        + pb
    )


def decode_ap_stations(payload: bytes) -> list[StationInfo]:
    if not payload:
        return []
    count = payload[0]
    pos = 1
    out: list[StationInfo] = []
    for _ in range(count):
        if pos + 11 > len(payload):
            break
        mac = bytes_to_mac(payload[pos:pos + 6])
        ip = bytes_to_ipv4(payload[pos + 6:pos + 10])
        (rssi,) = struct.unpack_from("<b", payload, pos + 10)
        pos += 11
        out.append(StationInfo(mac=mac, ip=ip, rssi=rssi))
    return out


def encode_udp_send_recv(dst_ip: str, dst_port: int, payload: bytes, timeout_ms: int = 5000) -> bytes:
    return ipv4_to_bytes(dst_ip) + struct.pack("<HHH", dst_port, timeout_ms, len(payload)) + payload


def decode_udp_send_recv(payload: bytes) -> tuple[str, int, bytes]:
    if len(payload) < 6:
        raise ValueError("truncated UDP response")
    src_ip = bytes_to_ipv4(payload[0:4])
    (src_port,) = struct.unpack_from("<H", payload, 4)
    return src_ip, src_port, payload[6:]


def encode_tcp_listen(bind_ip: str, port: int, backlog: int = 4, initial_host_window: int = 32768) -> bytes:
    return ipv4_to_bytes(bind_ip) + struct.pack("<HBI", port, backlog, initial_host_window)


def decode_tcp_listen(payload: bytes) -> tuple[int, int]:
    if len(payload) < 4:
        raise ValueError("truncated TCP_LISTEN response")
    return struct.unpack_from("<HH", payload, 0)


def encode_tcp_connect(dst_ip: str, dst_port: int, timeout_ms: int = 10000, host_rx_window: int = 32768) -> bytes:
    return ipv4_to_bytes(dst_ip) + struct.pack("<HHI", dst_port, timeout_ms, host_rx_window)


def decode_tcp_connect(payload: bytes) -> tuple[int, int]:
    if len(payload) < 6:
        raise ValueError("truncated TCP_CONNECT response")
    return struct.unpack_from("<HI", payload, 0)
