"""Minimal CoAP (RFC 7252) over the stock unit's TCP framing: a 2-byte
big-endian length, then a CoAP message with an 8-byte token."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

CON, NON, ACK, RST = 0, 1, 2, 3
GET, POST = 0x01, 0x02
URI_PATH, URI_QUERY = 11, 15
MAX_FRAME = 0x2800  # FUN_4012f298 drops longer frames


@dataclass
class Message:
    mtype: int
    code: int
    mid: int
    token: bytes
    options: list[tuple[int, bytes]] = field(default_factory=list)
    payload: bytes = b""

    def option(self, number: int) -> list[bytes]:
        return [v for n, v in self.options if n == number]


def _ext(value: int) -> tuple[int, bytes]:
    if value < 13:
        return value, b""
    if value < 269:
        return 13, bytes([value - 13])
    return 14, struct.pack(">H", value - 269)


def encode(msg: Message) -> bytes:
    if len(msg.token) > 8:
        raise ValueError("token longer than 8 bytes")
    out = bytearray([0x40 | (msg.mtype << 4) | len(msg.token), msg.code])
    out += struct.pack(">H", msg.mid) + msg.token
    last = 0
    for number, value in sorted(msg.options, key=lambda o: o[0]):
        d, dext = _ext(number - last)
        l, lext = _ext(len(value))
        out += bytes([(d << 4) | l]) + dext + lext + value
        last = number
    if msg.payload:
        out += b"\xff" + msg.payload
    return bytes(out)


def decode(data: bytes) -> Message:
    if len(data) < 4 or data[0] >> 6 != 1:
        raise ValueError("not a CoAP 1 message")
    tkl = data[0] & 0x0F
    msg = Message((data[0] >> 4) & 3, data[1], struct.unpack_from(">H", data, 2)[0], data[4:4 + tkl])
    i, number = 4 + tkl, 0
    while i < len(data):
        if data[i] == 0xFF:
            msg.payload = data[i + 1:]
            break
        d, l = data[i] >> 4, data[i] & 0x0F
        i += 1
        vals = []
        for nib in (d, l):
            if nib == 13:
                vals.append(data[i] + 13); i += 1
            elif nib == 14:
                vals.append(struct.unpack_from(">H", data, i)[0] + 269); i += 2
            elif nib == 15:
                raise ValueError("reserved option nibble")
            else:
                vals.append(nib)
        number += vals[0]
        msg.options.append((number, data[i:i + vals[1]]))
        i += vals[1]
    return msg


def frame(msg: Message) -> bytes:
    body = encode(msg)
    if len(body) + 2 > MAX_FRAME:
        raise ValueError("frame larger than the unit accepts")
    return struct.pack(">H", len(body)) + body


def joined_path(msg: Message) -> str:
    """The path the stock router compares (FUN_401314e0): '/' + each segment,
    one leading slash dropped from a '//' start."""
    path = "".join("/" + seg.decode() for seg in msg.option(URI_PATH))
    return path[1:] if path.startswith("//") else path
