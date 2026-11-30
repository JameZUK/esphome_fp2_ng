"""Radar UART frames (docs/protocol.md) and raw radar traffic over the debug port.

Frame codec:
    build_write(0x0122, DTYPE_UINT8, 1, seq=5)   -> bytes ready for TX
    stream = FrameStream(); stream.feed(data)     -> complete, checked Frames

Raw session (needs scripts/fp2_debug.py and the device's debug port on):
    session = RawSession.connect(host, port, psk, need_commands=True)
    for frame in session.frames(5.0): ...
    reply = session.send(build_read(0x0128, seq=1))

Frames are reassembled across reads, so a frame split between two UART reads
is not lost.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field

import fp2_debug

SYNC = 0x55
VERSION = (0x00, 0x01)

OP_READ_REQUEST = 0x01
OP_WRITE = 0x02
OP_ACK = 0x03
OP_READ_RESPONSE = 0x04
OP_REPORT = 0x05
OP_NAMES = {1: "READ_REQUEST", 2: "WRITE", 3: "ACK", 4: "READ_RESPONSE", 5: "REPORT"}

DTYPE_UINT8 = 0x00
DTYPE_UINT16 = 0x01
DTYPE_UINT32 = 0x02
DTYPE_VOID = 0x03
DTYPE_BOOL = 0x04
DTYPE_STRING = 0x05
DTYPE_BLOB2 = 0x06

MAX_PAYLOAD = 4096  # longer than any real frame; anything bigger is a false sync

# Names from docs/protocol.md.
SUBID_NAMES = {
    0x0101: "HW_VERSION", 0x0102: "RADAR_SW_VERSION", 0x0103: "MOTION_DETECT", 0x0104: "PRESENCE_DETECT",
    0x0105: "MONITOR_MODE", 0x0106: "CLOSING_SETTING", 0x0107: "EDGE_MAP", 0x0109: "ENTRY_EXIT_MAP",
    0x0110: "INTERFERENCE_MAP", 0x0111: "PRESENCE_DETECT_SENSITIVITY", 0x0112: "LOCATION_REPORT_ENABLE",
    0x0113: "RESET_ABSENT_STATUS", 0x0114: "ZONE_MAP", 0x0115: "DETECT_ZONE_MOTION", 0x0116: "WORK_MODE",
    0x0117: "LOCATION_TRACKING_DATA", 0x0120: "ANGLE_SENSOR_DATA", 0x0121: "FALL_DETECTION_RESULT",
    0x0122: "LEFT_RIGHT_REVERSE", 0x0123: "FALL_SENSITIVITY", 0x0124: "SOFT_RESET",
    0x0125: "INTERFERENCE_AUTO_SET", 0x0127: "OTA_SET_FLAG", 0x0128: "TEMPERATURE",
    0x0134: "FALL_OVERTIME_PERIOD", 0x0135: "FALL_OVERTIME_DETECTION", 0x0138: "THERMO_EN",
    0x0139: "INTERFERENCE_AUTO_ENABLE", 0x0141: "THERMO_DATA", 0x0142: "ZONE_PRESENCE",
    0x0143: "DEVICE_DIRECTION", 0x0149: "EDGE_AUTO_SET", 0x0150: "EDGE_AUTO_ENABLE",
    0x0151: "ZONE_SENSITIVITY", 0x0152: "DETECT_ZONE_TYPE", 0x0153: "ZONE_CLOSE_AWAY_ENABLE",
    0x0154: "TARGET_POSTURE", 0x0155: "PEOPLE_COUNTING", 0x0156: "SLEEP_REPORT_ENABLE",
    0x0157: "POSTURE_REPORT_ENABLE", 0x0158: "PEOPLE_COUNT_REPORT_ENABLE", 0x0159: "SLEEP_DATA",
    0x0160: "DELETE_FALSE_TARGETS", 0x0161: "SLEEP_STATE", 0x0162: "PEOPLE_NUMBER_ENABLE",
    0x0163: "TARGET_TYPE_ENABLE", 0x0164: "REALTIME_PEOPLE", 0x0165: "ONTIME_PEOPLE_NUMBER",
    0x0166: "REALTIME_COUNT", 0x0167: "SLEEP_PRESENCE", 0x0168: "SLEEP_MOUNT_POSITION",
    0x0169: "SLEEP_ZONE_SIZE", 0x0170: "WALL_CORNER_POS", 0x0171: "SLEEP_IN_OUT",
    0x0172: "DWELL_TIME_ENABLE", 0x0173: "WALK_DISTANCE_ENABLE", 0x0174: "WALK_DISTANCE_ALL",
    0x0175: "ZONE_PEOPLE_NUMBER", 0x0176: "SLEEP_EVENT", 0x0177: "SLEEP_BED_HEIGHT",
    0x0178: "OVERHEAD_HEIGHT", 0x0179: "FALL_DELAY_TIME", 0x0180: "FALLDOWN_BLIND_ZONE",
    0x0201: "DEBUG_LOG", 0x0202: "ZONE_ACTIVATION_LIST", 0x0203: "SLEEP_STAGE",
    0x0307: "FACTORY_RESET", 0x0901: "TRACE_OUTPUT",
}

# Writes that restart the radar, start its firmware update or wipe it.
DANGEROUS_WRITES = {0x0116, 0x0124, 0x0127, 0x0307}


def subid_name(subid: int | None) -> str:
    if subid is None:
        return "-"
    return f"0x{subid:04X} {SUBID_NAMES.get(subid, '?')}"


def crc16_modbus(data: bytes) -> int:
    """CRC-16/MODBUS: init 0xFFFF, poly 0xA001 (reflected 0x8005)."""
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def header_check(header7: bytes) -> int:
    return (~(sum(header7) - 1)) & 0xFF


def build_frame(op: int, payload: bytes, seq: int) -> bytes:
    n = len(payload)
    header = bytes([SYNC, *VERSION, seq & 0xFF, op, (n >> 8) & 0xFF, n & 0xFF])
    body = header + bytes([header_check(header)]) + payload
    crc = crc16_modbus(body)
    return body + bytes([crc & 0xFF, crc >> 8])


def encode_value(dtype: int, value) -> bytes:
    """Value bytes for a payload: ints by type (big-endian), bytes as given."""
    if isinstance(value, (bytes, bytearray)):
        if dtype in (DTYPE_STRING, DTYPE_BLOB2):
            return len(value).to_bytes(2, "big") + bytes(value)
        return bytes(value)
    if dtype in (DTYPE_UINT8, DTYPE_BOOL):
        return bytes([value & 0xFF])
    if dtype == DTYPE_UINT16:
        return (value & 0xFFFF).to_bytes(2, "big")
    if dtype == DTYPE_UINT32:
        return (value & 0xFFFFFFFF).to_bytes(4, "big")
    if dtype == DTYPE_VOID:
        return b""
    raise ValueError(f"no integer encoding for data type 0x{dtype:02X}")


def build_write(subid: int, dtype: int, value, seq: int) -> bytes:
    return build_frame(OP_WRITE, subid.to_bytes(2, "big") + bytes([dtype]) + encode_value(dtype, value), seq)


def build_read(subid: int, seq: int) -> bytes:
    return build_frame(OP_READ_REQUEST, subid.to_bytes(2, "big"), seq)


@dataclass
class Frame:
    seq: int
    op: int
    payload: bytes
    t: int | None = None          # device millis() of the read that completed it
    direction: str = "rx"         # "rx" from the radar, "tx" sent by the device

    @property
    def subid(self) -> int | None:
        return int.from_bytes(self.payload[:2], "big") if len(self.payload) >= 2 else None

    @property
    def dtype(self) -> int | None:
        return self.payload[2] if len(self.payload) >= 3 and self.op != OP_READ_REQUEST else None

    @property
    def value(self) -> bytes:
        return self.payload[3:] if len(self.payload) >= 3 else b""

    @property
    def ack_status(self) -> int | None:
        return self.payload[3] if self.op == OP_ACK and len(self.payload) >= 4 else None

    def describe(self) -> str:
        return (f"{self.direction} {OP_NAMES.get(self.op, f'op=0x{self.op:02X}')} {subid_name(self.subid)} "
                f"seq=0x{self.seq:02X} payload={self.payload.hex(' ').upper()}")


@dataclass
class FrameStream:
    """Reassembles frames from a byte stream; checks HCheck and CRC."""

    buf: bytearray = field(default_factory=bytearray)
    bad_frames: int = 0

    def feed(self, data: bytes, t: int | None = None, direction: str = "rx") -> list[Frame]:
        self.buf += data
        out: list[Frame] = []
        while True:
            start = self.buf.find(SYNC)
            if start < 0:
                self.buf.clear()
                return out
            if start:
                del self.buf[:start]
            if len(self.buf) < 8:
                return out
            header = bytes(self.buf[:7])
            n = (header[5] << 8) | header[6]
            if header[1:3] != bytes(VERSION) or self.buf[7] != header_check(header) or n > MAX_PAYLOAD:
                del self.buf[0]          # false sync: look for the next 0x55
                continue
            total = 8 + n + 2
            if len(self.buf) < total:
                return out
            body = bytes(self.buf[: 8 + n])
            crc = self.buf[8 + n] | (self.buf[9 + n] << 8)
            if crc != crc16_modbus(body):
                self.bad_frames += 1
                del self.buf[0]
                continue
            out.append(Frame(seq=header[3], op=header[4], payload=body[8:], t=t, direction=direction))
            del self.buf[:total]


class RawSession:
    """Raw radar traffic over the debug port's raw channel.

    rx and tx frames are reassembled separately; command replies (ok, error,
    status) are kept apart from frames.
    """

    def __init__(self, client: fp2_debug.DebugClient, hello: dict):
        self.client = client
        self.hello = hello
        self.rx = FrameStream()
        self.tx = FrameStream()
        self.frames_pending: deque[Frame] = deque()
        self.replies: deque[dict] = deque()

    @classmethod
    def connect(cls, host: str, port: int, psk: bytes, need_commands: bool = False,
                timeout: float = 10.0) -> "RawSession":
        client = fp2_debug.DebugClient(host, port, psk, timeout=timeout)
        hello: dict = {}
        msgs = client.read_messages(timeout=timeout) or []
        for m in msgs:
            if m.get("type") == "hello":
                hello = m
        if need_commands and not hello.get("commands"):
            client.close()
            raise fp2_debug.DebugPortError(
                "this tool sends frames to the radar, but the device's debug port has commands off: "
                "set commands: true under debug_port and reflash")
        session = cls(client, hello)
        fp2_debug.set_channels(client, ["raw"])
        session._wait_reply("UNSUB")
        session._wait_reply("SUB")
        return session

    def close(self) -> None:
        self.client.close()

    def _ingest(self, msgs: list[dict]) -> None:
        for m in msgs:
            kind = m.get("type")
            if kind in ("rx", "tx"):
                stream = self.rx if kind == "rx" else self.tx
                for fr in stream.feed(bytes.fromhex(m.get("hex", "")), m.get("t"), kind):
                    self.frames_pending.append(fr)
            elif kind in ("ok", "error", "status", "help"):
                self.replies.append(m)

    def poll(self, timeout: float) -> None:
        msgs = self.client.read_messages(timeout=timeout)
        if msgs is None:
            raise fp2_debug.DebugPortError("the device closed the connection")
        self._ingest(msgs)

    def frames(self, seconds: float, include_tx: bool = False) -> list[Frame]:
        """Every frame seen in the next `seconds` (plus any already buffered)."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.poll(max(0.05, end - time.monotonic()))
        out = [f for f in self.frames_pending if include_tx or f.direction == "rx"]
        self.frames_pending.clear()
        return out

    def drain(self) -> None:
        """Discards buffered frames and anything that arrives in the next 50 ms."""
        self.poll(0.05)
        self.frames_pending.clear()

    def _wait_reply(self, cmd: str | None = None, timeout: float = 3.0) -> dict:
        end = time.monotonic() + timeout
        while True:
            while self.replies:
                r = self.replies.popleft()
                if cmd is None or r.get("cmd", "").startswith(cmd) or r.get("type") in ("error", "status"):
                    return r
            left = end - time.monotonic()
            if left <= 0:
                raise fp2_debug.DebugPortError(f"no reply from the device{' to ' + cmd if cmd else ''}")
            self.poll(left)

    def command(self, line: str, timeout: float = 3.0) -> dict:
        self.client.send_line(line)
        return self._wait_reply(line.split()[0].upper(), timeout)

    def status(self) -> dict:
        self.client.send_line("STATUS")
        return self._wait_reply("STATUS")

    def send(self, frame: bytes) -> dict:
        """Sends raw bytes to the radar (needs commands on). Returns the reply."""
        reply = self.command("TX " + frame.hex().upper())
        if reply.get("type") == "error":
            raise fp2_debug.DebugPortError(f"TX refused: {reply.get('msg')}")
        return reply
