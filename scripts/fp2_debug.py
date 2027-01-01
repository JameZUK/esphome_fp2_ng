#!/usr/bin/env python3
"""Client for the aqara_fp2 debug port (docs/configuration.md#debugging).

The port is encrypted and authenticated with the same Noise handshake as the
ESPHome native API (Noise_NNpsk0_25519_ChaChaPoly_SHA256), keyed with the
API encryption key unless debug_port sets its own key. Turn the port on with
the device's "Debug Port" switch first; it is off at every boot.

Examples:
  # live targets and events as JSON lines (the default channels)
  fp2_debug.py fp2-office.local --secrets /config/esphome/secrets.yaml

  # raw radar bytes in the old telnet text format, and a status line
  fp2_debug.py fp2-office.local --key-file key.txt --channels raw --text --cmd STATUS

  # old telnet scripts: point them at 127.0.0.1:6666
  fp2_debug.py fp2-office.local --key-file key.txt --bridge 127.0.0.1:6666

The key can come from --key, --key-file, --secrets (a secrets.yaml and the
name in --secret, default api_encryption_key), or $FP2_DEBUG_KEY. Needs the
`noiseprotocol` package (installed with ESPHome; or: pip install noiseprotocol).
"""

from __future__ import annotations

import argparse
import binascii
import json
import os
import select
import socket
import sys
import time

PROTOCOL = b"Noise_NNpsk0_25519_ChaChaPoly_SHA256"
PROLOGUE = b"fp2-debug-port/1"
DEFAULT_PORT = 6060
CHANNELS = ("targets", "events", "raw", "accel", "text")


class DebugPortError(Exception):
    pass


class DebugPortTimeout(DebugPortError):
    pass


def decode_key(text: str) -> bytes:
    try:
        key = binascii.a2b_base64(text.strip())
    except (binascii.Error, ValueError) as err:
        raise DebugPortError("the key must be base64") from err
    if len(key) != 32:
        raise DebugPortError("the key must be 32 bytes, base64-encoded (like api: encryption: key:)")
    return key


def key_from_secrets(path: str, name: str) -> str:
    """Reads `name: value` from a secrets.yaml without needing PyYAML."""
    with open(path, encoding="utf-8") as f:
        for line in f:
            head, sep, value = line.partition(":")
            if sep and head.strip() == name:
                value = value.split(" #", 1)[0].strip().strip("'\"")
                if value:
                    return value
    raise DebugPortError(f"{name} not found in {path}")


def add_key_arguments(parser: argparse.ArgumentParser) -> None:
    """The key options every debug-port tool takes."""
    key = parser.add_mutually_exclusive_group()
    key.add_argument("--key", help="base64 key (visible in the process list; prefer --key-file)")
    key.add_argument("--key-file", help="file holding the base64 key")
    key.add_argument("--secrets", help="secrets.yaml to read the key from")
    parser.add_argument("--secret", default="api_encryption_key", help="name in --secrets (default: %(default)s)")


def key_from_arguments(args) -> bytes:
    """The key from --key, --key-file, --secrets or $FP2_DEBUG_KEY."""
    if args.key:
        return decode_key(args.key)
    if args.key_file:
        with open(args.key_file, encoding="utf-8") as f:
            return decode_key(f.read())
    if args.secrets:
        return decode_key(key_from_secrets(args.secrets, args.secret))
    if os.environ.get("FP2_DEBUG_KEY"):
        return decode_key(os.environ["FP2_DEBUG_KEY"])
    raise DebugPortError("give the key with --key-file, --secrets, --key or $FP2_DEBUG_KEY")


class DebugClient:
    """One authenticated connection to the debug port."""

    def __init__(self, host: str, port: int, psk: bytes, timeout: float = 10.0):
        try:
            from noise.connection import NoiseConnection
        except ImportError as err:  # pragma: no cover - depends on the environment
            raise DebugPortError("needs the noiseprotocol package: pip install noiseprotocol") from err
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._rx = b""
        self._text = b""
        self.noise = NoiseConnection.from_name(PROTOCOL)
        self.noise.set_as_initiator()
        self.noise.set_psks(psk=psk)
        self.noise.set_prologue(PROLOGUE)
        self.noise.start_handshake()
        try:
            self._send_frame(self.noise.write_message())
            reply = self._recv_frame(timeout)
            if reply is None:
                raise DebugPortError("the device closed the connection during the handshake (wrong key?)")
            try:
                self.noise.read_message(reply)
            except Exception as err:  # noise raises several types
                raise DebugPortError(f"handshake failed: {err}") from err
            if not self.noise.handshake_finished:
                raise DebugPortError("handshake did not finish")
        except BaseException:
            self.sock.close()
            raise
        self.sock.settimeout(None)

    def fileno(self) -> int:
        return self.sock.fileno()

    def close(self) -> None:
        self.sock.close()

    def _send_frame(self, body: bytes) -> None:
        if len(body) > 0xFFFF:
            raise DebugPortError("frame too large")
        self.sock.sendall(len(body).to_bytes(2, "big") + body)

    def _recv_frame(self, timeout: float | None) -> bytes | None:
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            if len(self._rx) >= 2:
                n = int.from_bytes(self._rx[:2], "big")
                if len(self._rx) >= 2 + n:
                    body, self._rx = self._rx[2 : 2 + n], self._rx[2 + n :]
                    return body
            if deadline is not None:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise DebugPortTimeout("timed out waiting for the device")
                self.sock.settimeout(left)
            else:
                self.sock.settimeout(None)
            try:
                data = self.sock.recv(4096)
            except socket.timeout as err:
                raise DebugPortTimeout("timed out waiting for the device") from err
            if not data:
                return None
            self._rx += data

    def send_line(self, line: str) -> None:
        self._send_frame(self.noise.encrypt((line.rstrip("\n") + "\n").encode()))

    def _buffered_frame(self) -> bytes | None:
        if len(self._rx) >= 2:
            n = int.from_bytes(self._rx[:2], "big")
            if len(self._rx) >= 2 + n:
                body, self._rx = self._rx[2 : 2 + n], self._rx[2 + n :]
                return body
        return None

    def read_messages(self, timeout: float | None = None) -> list[dict] | None:
        """Waits for a frame and returns the JSON lines in it and in any frames
        already received behind it; [] when `timeout` passes first; None when
        the device closed."""
        try:
            body = self._recv_frame(timeout)
        except DebugPortTimeout:
            return []
        if body is None:
            return None
        self._text += self.noise.decrypt(body)
        while (more := self._buffered_frame()) is not None:
            self._text += self.noise.decrypt(more)
        *lines, self._text = self._text.split(b"\n")
        out = []
        for raw in lines:
            if raw.strip():
                try:
                    out.append(json.loads(raw))
                except ValueError:
                    out.append({"type": "unparsed", "line": raw.decode(errors="replace")})
        return out


def legacy_line(msg: dict) -> str:
    """Formats a message the way the old telnet bridge did."""
    kind = msg.get("type")
    if kind in ("rx", "tx"):
        hexstr = msg.get("hex", "")
        pairs = " ".join(hexstr[i : i + 2] for i in range(0, len(hexstr), 2))
        return f"{'RX' if kind == 'rx' else 'TXLOG'} t={msg.get('t', 0)} {pairs}".rstrip()
    if kind == "status":
        return (
            f"STATUS mode={msg.get('mode')} uptime_ms={msg.get('uptime_ms')} hb={msg.get('heartbeat_ms')} "
            f"init={int(bool(msg.get('init')))} rdy={int(bool(msg.get('ready')))} q={msg.get('queue')} "
            f"ack={msg.get('acks')} drop={msg.get('drops')}"
        )
    if kind == "ok":
        extra = f" {msg['bytes']} bytes" if "bytes" in msg else (f" {msg['mode']}" if "mode" in msg else "")
        return f"OK {msg.get('cmd', '')}{extra}".rstrip()
    if kind == "error":
        return f"ERR {msg.get('msg', '')}"
    return json.dumps(msg, separators=(",", ":"))


def set_channels(client: DebugClient, channels: list[str]) -> None:
    client.send_line("UNSUB all")
    if channels:
        client.send_line("SUB " + ",".join(channels))


def run_print(client: DebugClient, args) -> int:
    if args.channels is not None:
        set_channels(client, args.channels)
    for cmd in args.cmd or []:
        client.send_line(cmd)
    end = None if args.duration is None else time.monotonic() + args.duration
    while end is None or time.monotonic() < end:
        left = None if end is None else max(0.0, end - time.monotonic())
        ready, _, _ = select.select([client], [], [], left)
        if not ready:
            break
        # The rest of a frame may never come: wait no longer than --duration.
        msgs = client.read_messages(None if end is None else max(0.0, end - time.monotonic()))
        if msgs is None:
            print("# the device closed the connection", file=sys.stderr)
            return 1
        for msg in msgs:
            print(legacy_line(msg) if args.text else json.dumps(msg, separators=(",", ":")), flush=True)
    return 0


def run_bridge(client: DebugClient, listen: str) -> int:
    """Plain-text local bridge for the old telnet scripts (one client at a time)."""
    host, _, port = listen.rpartition(":")
    srv = socket.create_server((host or "127.0.0.1", int(port)))
    print(f"# bridge listening on {host or '127.0.0.1'}:{port}", file=sys.stderr)
    set_channels(client, ["raw"])
    local = None
    buf = b""
    while True:
        socks = [client, srv] + ([local] if local else [])
        ready, _, _ = select.select(socks, [], [])
        if srv in ready:
            conn, _ = srv.accept()
            if local:
                local.close()
            local, buf = conn, b""
            local.sendall(b"# FP2 debug port bridge (encrypted to the device). TX <hex>, MODE RAW|NORMAL, "
                          b"RESET RADAR, REBOOT ESP, STATUS, HELP\n")
        if client in ready:
            msgs = client.read_messages()
            if msgs is None:
                print("# the device closed the connection", file=sys.stderr)
                return 1
            for msg in msgs:
                if local:
                    try:
                        local.sendall((legacy_line(msg) + "\n").encode())
                    except OSError:
                        local.close()
                        local = None
        if local and local in ready:
            try:
                data = local.recv(4096)
            except OSError:  # the local client reset its connection
                data = b""
            if not data:
                local.close()
                local = None
                continue
            buf += data
            *lines, buf = buf.split(b"\n")
            for line in lines:
                text = line.decode(errors="replace").strip()
                if text:
                    try:
                        client.send_line(text)
                    except OSError as err:
                        print(f"# the connection to the device failed: {err}", file=sys.stderr)
                        return 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("host")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    add_key_arguments(ap)
    ap.add_argument("--channels", type=lambda s: [c for c in s.split(",") if c],
                    help=f"exact set to receive, from {', '.join(CHANNELS)} (default: targets,events)")
    ap.add_argument("--cmd", action="append", help="send a command line, e.g. STATUS (repeatable)")
    ap.add_argument("--duration", type=float, help="stop after this many seconds")
    ap.add_argument("--text", action="store_true", help="print raw bytes and replies in the old telnet format")
    ap.add_argument("--bridge", metavar="HOST:PORT", help="plain-text local bridge for old telnet scripts")
    args = ap.parse_args(argv)
    try:
        psk = key_from_arguments(args)
        for ch in args.channels or []:
            if ch not in CHANNELS:
                ap.error(f"unknown channel {ch!r}; channels are {', '.join(CHANNELS)}")
        client = DebugClient(args.host, args.port, psk)
        hello = client.read_messages(timeout=10)
        if hello:
            print("# " + " ".join(json.dumps(m, separators=(",", ":")) for m in hello), file=sys.stderr)
        try:
            return run_bridge(client, args.bridge) if args.bridge else run_print(client, args)
        finally:
            client.close()
    except DebugPortError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    except (ConnectionRefusedError, socket.timeout, TimeoutError) as err:
        print(f"error: can't reach {args.host}:{args.port} ({err}); is the Debug Port switch on?", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        # Output piped into something that stopped reading (| head): exit quietly.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except OSError as err:  # unknown host, no route, connection reset
        print(f"error: can't reach {args.host}:{args.port} ({err})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
