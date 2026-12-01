"""Send an app image to an ESPHome device over ESPHome's native OTA (TCP 3232).

The plain form of the protocol (version 2, no compression, no encryption),
which ESPHome devices keep accepting from older clients. It is what
esphome/espota2.py speaks when it doesn't ask for the extended protocol:

    client: magic 6C 26 F7 5C 45         device: 00, version (1 or 2)
    client: features 02 (SHA-256 auth)   device: 40 (header OK)
    device: 41 (no password), or 01 / 02 then a 32 / 64-character nonce:
            client sends a cnonce and hex(hash(password + nonce + cnonce)),
            device: 41
    client: size (4 bytes, big-endian)   device: 42 (prepared)
    client: MD5 of the image (32 hex)    device: 43
    client: the image in 8 KB blocks     device: 47 per block (version 2)
                                         device: 44, then 45 once the image
                                         is checked and set to boot
    client: 00; the device reboots

A device configured with `ota: encryption:` refuses plaintext clients: use
`esphome upload --file` there.
"""

from __future__ import annotations

import hashlib
import secrets
import socket
from typing import Callable

PORT = 3232
MAGIC = bytes([0x6C, 0x26, 0xF7, 0x5C, 0x45])
FEATURE_SHA256_AUTH = 0x02
OK = 0x00
REQUEST_AUTH_MD5, REQUEST_AUTH_SHA256 = 0x01, 0x02
HEADER_OK, AUTH_OK, PREPARE_OK, MD5_OK = 0x40, 0x41, 0x42, 0x43
RECEIVE_OK, END_OK, SUPPORTS_COMPRESSION, CHUNK_OK = 0x44, 0x45, 0x46, 0x47
BLOCK = 8192
AUTH = {REQUEST_AUTH_MD5: (hashlib.md5, 32), REQUEST_AUTH_SHA256: (hashlib.sha256, 64)}

ERRORS = {
    0x80: "the device didn't recognise the request (wrong port?)",
    0x81: "the device couldn't prepare the update",
    0x82: "wrong OTA password",
    0x83: "the device couldn't write its flash",
    0x84: "the device refused the image when checking it (nothing changed: it stays on ESPHome)",
    0x89: "the image is larger than the device's spare app slot",
    0x8A: "the device has no spare app slot",
    0x8B: "the image arrived damaged (MD5 mismatch); try again",
    0x8D: "the device only accepts signed images",
    0x93: "the device refuses older versions (downgrade protection)",
    0x94: "the device requires an encrypted OTA connection: use `esphome upload --file` instead",
    0x95: "the device is busy with another update",
}


class OTAError(Exception):
    """The upload failed; the message says why."""


def _recv(sock: socket.socket, n: int, what: str) -> bytes:
    data = b""
    while len(data) < n:
        try:
            chunk = sock.recv(n - len(data))
        except OSError as err:
            raise OTAError(f"no answer from the device ({what}: {err})") from err
        if not chunk:
            raise OTAError(f"the device closed the connection ({what})")
        data += chunk
    return data


def _expect(sock: socket.socket, want: int, what: str) -> None:
    got = _recv(sock, 1, what)[0]
    if got != want:
        raise OTAError(ERRORS.get(got, f"unexpected answer 0x{got:02X} ({what})"))


def _send(sock: socket.socket, data: bytes, what: str) -> None:
    try:
        sock.sendall(data)
    except OSError as err:
        raise OTAError(f"sending {what}: {err}") from err


def _hello(sock: socket.socket) -> int:
    _send(sock, MAGIC, "magic bytes")
    status, version = _recv(sock, 2, "version")
    if status != OK:
        raise OTAError(ERRORS.get(status, f"unexpected answer 0x{status:02X} (version)"))
    if version not in (1, 2):
        raise OTAError(f"the device speaks ESPHome OTA version {version}; this tool knows 1 and 2")
    return version


def probe(host: str, port: int = PORT, timeout: float = 10) -> int:
    """The device's OTA protocol version; raises OTAError if it isn't an ESPHome OTA server."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            return _hello(sock)
    except OSError as err:
        raise OTAError(f"can't reach ESPHome OTA on {host}:{port} ({err})") from err


def upload(host: str, image: bytes, port: int = PORT, password: Callable[[], str] | None = None,
           progress: Callable[[float], None] | None = None, timeout: float = 30) -> None:
    """Send `image`; returns once the device has checked it and set it to boot.

    `password` is called only if the device asks for one.
    """
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as err:
        raise OTAError(f"can't reach ESPHome OTA on {host}:{port} ({err})") from err
    with sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        version = _hello(sock)
        _send(sock, bytes([FEATURE_SHA256_AUTH]), "features")
        got = _recv(sock, 1, "features")[0]
        if got not in (HEADER_OK, SUPPORTS_COMPRESSION):
            raise OTAError(ERRORS.get(got, f"unexpected answer 0x{got:02X} (features)"))
        auth = _recv(sock, 1, "auth")[0]
        if auth in AUTH:
            if password is None:
                raise OTAError("the device asks for its OTA password")
            hash_func, size = AUTH[auth]
            nonce = _recv(sock, size, "auth nonce").decode("ascii", "replace")
            cnonce = secrets.token_hex(size // 2)
            _send(sock, cnonce.encode(), "auth cnonce")
            result = hash_func(password().encode() + nonce.encode() + cnonce.encode()).hexdigest()
            _send(sock, result.encode(), "auth result")
            _expect(sock, AUTH_OK, "auth result")
        elif auth != AUTH_OK:
            raise OTAError(ERRORS.get(auth, f"unexpected answer 0x{auth:02X} (auth)"))
        _send(sock, len(image).to_bytes(4, "big"), "image size")
        _expect(sock, PREPARE_OK, "prepare")
        _send(sock, hashlib.md5(image).hexdigest().encode(), "MD5")
        _expect(sock, MD5_OK, "MD5")
        for off in range(0, len(image), BLOCK):
            _send(sock, image[off:off + BLOCK], "image")
            if version >= 2:
                _expect(sock, CHUNK_OK, "block")
            if progress:
                progress(min(off + BLOCK, len(image)) / len(image))
        sock.settimeout(max(timeout, 60))  # the check of a 2 MB image takes a few seconds
        _expect(sock, RECEIVE_OK, "receive")
        _expect(sock, END_OK, "image check")
        try:
            _send(sock, bytes([OK]), "end acknowledgement")
        except OTAError:
            pass  # the device is already rebooting into the new image
