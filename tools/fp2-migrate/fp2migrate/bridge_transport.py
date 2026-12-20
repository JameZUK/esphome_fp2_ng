"""Threaded serial transport + RPC + credit-flow-controlled TCP stream multiplexer.

Speaks the binary wire protocol in `bridge_proto.py` over pyserial (or any injected
serial-like byte stream for testing). Works identically on macOS, Windows, and
Linux without root privileges.
"""

from __future__ import annotations

import io
import logging
import queue
import socket
import struct
import threading
import time
from typing import Any, Callable, Protocol

from . import bridge_proto as proto

_LOG = logging.getLogger(__name__)

DEFAULT_INITIAL_BAUD = 115200
DEFAULT_TARGET_BAUD = 460800
DEFAULT_HOST_RX_WINDOW = 16384


class BridgeError(Exception):
    """Error reported by or while communicating with the ESP32 bridge."""

    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


class BridgeTimeoutError(BridgeError, TimeoutError):
    """Command or I/O operation timed out."""


class SerialLike(Protocol):
    baudrate: int

    def read(self, size: int = 1) -> bytes: ...
    def write(self, data: bytes) -> int | None: ...
    def flush(self) -> None: ...
    def close(self) -> None: ...


class _PendingRPC:
    def __init__(self, on_ok: Callable[[bytes], Any] | None = None) -> None:
        self.event = threading.Event()
        self.ok = False
        self.payload = b""
        self.result: Any = None
        self.on_ok = on_ok
        self.err_code: int | None = None
        self.err_msg = ""


class BridgeStream:
    """Bidirectional TCP stream tunneled over the ESP32 bridge with credit flow control."""

    def __init__(
        self,
        transport: "BridgeTransport",
        stream_id: int,
        peer_addr: tuple[str, int],
        esp_rx_window: int,
        host_rx_window: int = DEFAULT_HOST_RX_WINDOW,
    ) -> None:
        self._transport = transport
        self.stream_id = stream_id
        self.peer_addr = peer_addr
        self._host_rx_window = host_rx_window
        self._ack_threshold = max(4096, host_rx_window // 2)

        self._cond = threading.Condition()
        self._rx_buf = bytearray()
        self._rx_consumed_unacked = 0
        self._peer_eof = False
        self._peer_rst = False
        self._local_fin = False
        self._closed = False
        self._close_requested = False
        self._io_refs = 0
        self._send_credit = esp_rx_window
        self._timeout: float | None = 30.0

    # --- Callbacks from transport reader thread ---
    def _on_data(self, data: bytes) -> None:
        if not data:
            return
        with self._cond:
            if self._closed:
                return
            self._rx_buf.extend(data)
            self._cond.notify_all()

    def _on_window(self, delta: int) -> None:
        if delta <= 0:
            return
        with self._cond:
            self._send_credit += delta
            self._cond.notify_all()

    def _on_close(self, flags: int) -> None:
        with self._cond:
            if flags & proto.CLOSE_RST:
                self._peer_rst = True
                self._peer_eof = True
            else:
                self._peer_eof = True
            self._cond.notify_all()

    def _on_transport_closed(self) -> None:
        with self._cond:
            self._peer_rst = True
            self._peer_eof = True
            self._closed = True
            self._cond.notify_all()

    # --- Public socket-like API ---
    def settimeout(self, timeout: float | None) -> None:
        self._timeout = timeout

    def gettimeout(self) -> float | None:
        return self._timeout

    def getpeername(self) -> tuple[str, int]:
        return self.peer_addr

    def recv(self, bufsize: int) -> bytes:
        if bufsize <= 0:
            return b""
        win_delta = 0
        with self._cond:
            deadline = None if self._timeout is None else (time.monotonic() + self._timeout)
            while not self._rx_buf and not self._peer_eof and not self._closed:
                if deadline is not None:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError("timed out")
                    self._cond.wait(rem)
                else:
                    self._cond.wait()
            if self._rx_buf:
                take = min(bufsize, len(self._rx_buf))
                out = bytes(self._rx_buf[:take])
                del self._rx_buf[:take]
                self._rx_consumed_unacked += take
                if (
                    not self._peer_eof
                    and not self._closed
                    and (self._rx_consumed_unacked >= self._ack_threshold or not self._rx_buf)
                ):
                    win_delta = self._rx_consumed_unacked
                    self._rx_consumed_unacked = 0
            elif self._peer_rst and not self._local_fin:
                raise ConnectionResetError("ESP32 bridge stream reset by peer")
            else:
                out = b""
        if win_delta > 0:
            self._transport._send_stream_window(self.stream_id, win_delta)
        return out

    def recv_into(self, buffer: bytearray | memoryview, nbytes: int = 0) -> int:
        view = memoryview(buffer)
        want = nbytes if nbytes > 0 else len(view)
        chunk = self.recv(want)
        n = len(chunk)
        if n:
            view[:n] = chunk
        return n

    def send(self, data: bytes | bytearray | memoryview) -> int:
        mv = memoryview(data)
        if not mv:
            return 0
        with self._cond:
            deadline = None if self._timeout is None else (time.monotonic() + self._timeout)
            while self._send_credit <= 0 and not self._peer_rst and not self._closed and not self._local_fin:
                if deadline is not None:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError("timed out waiting for ESP32 stream window")
                    self._cond.wait(rem)
                else:
                    self._cond.wait()
            if self._closed or self._local_fin or self._peer_rst:
                raise BrokenPipeError("stream is closed")
            take = min(len(mv), proto.MAX_STREAM_CHUNK, self._send_credit)
            self._send_credit -= take
        self._transport._send_stream_data(self.stream_id, bytes(mv[:take]))
        return take

    def sendall(self, data: bytes | bytearray | memoryview) -> None:
        mv = memoryview(data)
        sent = 0
        while sent < len(mv):
            n = self.send(mv[sent:])
            if n <= 0:
                raise BrokenPipeError("stream send returned 0")
            sent += n

    def shutdown(self, how: int = socket.SHUT_WR) -> None:
        send_fin = False
        with self._cond:
            if how in (socket.SHUT_WR, socket.SHUT_RDWR) and not self._local_fin and not self._closed:
                self._local_fin = True
                send_fin = True
                self._cond.notify_all()
        if send_fin:
            self._transport._send_stream_close(self.stream_id, proto.CLOSE_FIN)

    def close(self) -> None:
        with self._cond:
            self._close_requested = True
            if self._io_refs > 0:
                return
        self._real_close()

    def _decref_io(self) -> None:
        should_close = False
        with self._cond:
            self._io_refs = max(0, self._io_refs - 1)
            if self._close_requested and self._io_refs == 0 and not self._closed:
                should_close = True
        if should_close:
            self._real_close()

    def _real_close(self) -> None:
        send_close = False
        flags = proto.CLOSE_FIN
        with self._cond:
            if not self._closed:
                if not self._local_fin:
                    flags = proto.CLOSE_FIN if self._peer_eof else proto.CLOSE_RST
                    self._local_fin = True
                    send_close = True
                self._closed = True
                self._cond.notify_all()
        if send_close:
            try:
                self._transport._send_stream_close(self.stream_id, flags)
            except OSError:
                pass
        self._transport._unregister_stream(self.stream_id)

    def makefile(self, mode: str = "rb", buffering: int = -1) -> Any:
        if "b" not in mode:
            raise ValueError("BridgeStream.makefile supports binary modes only")
        with self._cond:
            self._io_refs += 1
        raw = _StreamRawIO(self)
        if "r" in mode and "w" in mode:
            return io.BufferedRWPair(raw, raw, buffering if buffering > 0 else 8192)
        if "w" in mode:
            if buffering == 0:
                return raw
            return io.BufferedWriter(raw, buffering if buffering > 0 else 8192)
        if buffering == 0:
            return raw
        return io.BufferedReader(raw, buffering if buffering > 0 else 8192)

    def __enter__(self) -> "BridgeStream":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class _StreamRawIO(io.RawIOBase):
    def __init__(self, stream: BridgeStream) -> None:
        self._stream = stream

    def readable(self) -> bool:
        return True

    def writable(self) -> bool:
        return True

    def readinto(self, b: bytearray | memoryview) -> int:
        return self._stream.recv_into(b)

    def write(self, b: bytes | bytearray | memoryview) -> int:
        self._stream.sendall(b)
        return len(b)

    def close(self) -> None:
        if not self.closed:
            super().close()
            self._stream._decref_io()


class BridgeTransport:
    """Thread-safe framed serial transport to the ESP32 Wi-Fi bridge."""

    def __init__(
        self,
        ser: SerialLike,
        on_sta_event: Callable[[str, str, str | None], None] | None = None,
        on_log: Callable[[str], None] | None = None,
    ) -> None:
        self._ser = ser
        self._on_sta_event = on_sta_event
        self._on_log = on_log

        self._tx_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._next_seq = 1
        self._pending: dict[int, _PendingRPC] = {}
        self._streams: dict[int, BridgeStream] = {}
        self._listeners: dict[int, tuple[queue.Queue[BridgeStream | None], int]] = {}
        self._closed = False
        self._unresponsive = False
        self._pause_rx = threading.Event()
        self._rx_paused = threading.Event()
        self._parser = proto.FrameParser()
        self._link: int | None = None  # proto.TRANSPORT_*, from INFO after the handshake

        self._reader = threading.Thread(target=self._read_loop, name="esp32-bridge-rx", daemon=True)
        self._reader.start()

    @classmethod
    def open_serial(
        cls,
        port: str,
        initial_baud: int = DEFAULT_INITIAL_BAUD,
        on_sta_event: Callable[[str, str, str | None], None] | None = None,
        on_log: Callable[[str], None] | None = None,
    ) -> "BridgeTransport":
        try:
            import serial  # pyserial
        except ImportError as err:
            raise BridgeError(
                "ESP32 bridge mode requires pyserial "
                "(install with `pipx inject fp2-migrate pyserial` or `pip install pyserial`)"
            ) from err

        ser = serial.Serial(
            port=port,
            baudrate=initial_baud,
            timeout=0.05,
            write_timeout=5.0,
        )
        # Deassert DTR/RTS so ESP32 DevKit auto-reset circuits release EN and IO0.
        try:
            ser.dtr = False
            ser.rts = False
        except OSError:
            pass
        # Wait briefly in case opening the port triggered an ESP32 DTR/RTS reset.
        time.sleep(0.15)
        try:
            ser.reset_input_buffer()
        except OSError:
            pass
        return cls(ser, on_sta_event=on_sta_event, on_log=on_log)

    def close(self) -> None:
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
            pending = list(self._pending.values())
            self._pending.clear()
            streams = list(self._streams.values())
            self._streams.clear()
            listeners = list(self._listeners.values())
            self._listeners.clear()

        for rpc in pending:
            rpc.ok = False
            rpc.err_msg = "transport closed"
            rpc.event.set()
        for st in streams:
            st._on_transport_closed()
        for q, _ in listeners:
            q.put(None)
        try:
            self._ser.close()
        except OSError:
            pass
        self._reader.join(timeout=1.0)

    def _send_frame(self, msg_type: int, seq: int, payload: bytes = b"") -> None:
        raw = proto.encode_frame(msg_type, seq, payload)
        with self._tx_lock:
            if self._closed:
                raise BridgeError("serial bridge transport is closed")
            view = memoryview(raw)
            written = 0
            while written < len(view):
                n = self._ser.write(view[written:])
                if n is None:
                    written = len(view)
                elif n <= 0:
                    raise BridgeError("short write to serial bridge")
                else:
                    written += n
            self._ser.flush()

    def _alloc_seq(self) -> int:
        with self._state_lock:
            seq = self._next_seq
            self._next_seq = (self._next_seq % 0xFFFE) + 1
            return seq

    def call(
        self,
        msg_type: int,
        payload: bytes = b"",
        timeout: float = 15.0,
        on_ok: Callable[[bytes], Any] | None = None,
    ) -> Any:
        seq = self._alloc_seq()
        rpc = _PendingRPC(on_ok=on_ok)
        with self._state_lock:
            if self._closed:
                raise BridgeError("serial bridge transport is closed")
            self._pending[seq] = rpc
        try:
            self._send_frame(msg_type, seq, payload)
            if not rpc.event.wait(timeout):
                raise BridgeTimeoutError(f"ESP32 bridge command 0x{msg_type:02x} timed out after {timeout:.1f}s")
        finally:
            with self._state_lock:
                self._pending.pop(seq, None)
        if not rpc.ok:
            if rpc.err_code == proto.ErrCode.TIMEOUT:
                raise BridgeTimeoutError(rpc.err_msg or "bridge timeout", code=rpc.err_code)
            raise BridgeError(rpc.err_msg or f"bridge error {rpc.err_code}", code=rpc.err_code)
        return rpc.result if on_ok is not None else rpc.payload

    def _call_teardown(self, msg_type: int, payload: bytes = b"", timeout: float = 1.5) -> None:
        """Best-effort teardown RPC that short-circuits once the bridge stops responding."""
        if self._unresponsive or self._closed:
            return
        try:
            self.call(msg_type, payload, timeout=timeout)
        except BridgeTimeoutError:
            self._unresponsive = True
        except BridgeError:
            pass

    # --- High-level bridge commands -------------------------------------------

    def ping(self, data: bytes = b"fp2", timeout: float = 2.0) -> bytes:
        return self.call(proto.MsgType.CMD_PING, data, timeout=timeout)

    def _switch_local_baud(self, new_baud: int) -> None:
        self._pause_rx.set()
        self._rx_paused.wait(timeout=1.0)
        try:
            time.sleep(0.05)
            self._ser.baudrate = new_baud
            if hasattr(self._ser, "reset_input_buffer"):
                self._ser.reset_input_buffer()
            self._parser = proto.FrameParser()
        finally:
            self._pause_rx.clear()

    def handshake(self, target_baud: int | None = DEFAULT_TARGET_BAUD, retries: int = 12) -> proto.BridgeInfo:
        """Wait for ESP32 boot (up to a few seconds), fetch INFO, and optionally upgrade UART baud."""
        initial_baud = self._ser.baudrate
        probe_bauds = [initial_baud]
        for cand in (target_baud, DEFAULT_TARGET_BAUD):
            if cand and cand not in probe_bauds:
                probe_bauds.append(cand)

        last_err: Exception | None = None
        rts_reset_done = False
        for attempt in range(retries):
            # After 2 attempts at initial_baud, cycle through target_baud in case the bridge
            # stayed at its upgraded baud rate from a prior session (no DTR/RTS reset).
            if attempt >= 2 and len(probe_bauds) > 1:
                want_baud = probe_bauds[attempt % len(probe_bauds)]
                if self._ser.baudrate != want_baud:
                    self._switch_local_baud(want_baud)
            # If still unresponsive halfway through, pulse RTS to reset the ESP32 cleanly.
            if attempt == 4 and not rts_reset_done and hasattr(self._ser, "rts") and hasattr(self._ser, "dtr"):
                rts_reset_done = True
                try:
                    self._ser.dtr = False
                    self._ser.rts = True
                    time.sleep(0.08)
                    self._ser.rts = False
                except OSError:
                    pass
                if self._ser.baudrate != initial_baud:
                    self._switch_local_baud(initial_baud)
                time.sleep(0.6)
            try:
                if self.ping(b"hi", timeout=0.6) == b"hi":
                    break
            except BridgeError as err:
                last_err = err
                time.sleep(0.2)
        else:
            if self._ser.baudrate != initial_baud:
                self._switch_local_baud(initial_baud)
            raise BridgeError(
                f"ESP32 bridge did not respond to PING ({last_err}). Check the port (`fp2-migrate ports`), "
                "that the bridge firmware is on the board (`fp2-migrate flash-bridge`), and that the image "
                "matches the USB port: usb_jtag or usb_cdc for the chip's own USB, uart0 for a USB-to-serial chip."
            )

        info = self.info()
        if target_baud and info.supports_baud_switch and info.baud != target_baud:
            if self.set_baud(target_baud):
                info = self.info()
        self._link = info.transport
        return info

    def info(self) -> proto.BridgeInfo:
        return proto.decode_info(self.call(proto.MsgType.CMD_INFO, timeout=3.0))

    def set_baud(self, new_baud: int) -> bool:
        """Upgrade UART0 baud rate; falls back cleanly to previous baud if verification fails."""
        old_baud = self._ser.baudrate
        try:
            self.call(proto.MsgType.CMD_SET_BAUD, struct.pack("<I", new_baud), timeout=3.0)
        except BridgeError:
            return False

        # Pause reader while switching OS serial baudrate cleanly.
        self._switch_local_baud(new_baud)

        for _ in range(4):
            try:
                if self.ping(b"baud", timeout=0.5) == b"baud":
                    return True
            except BridgeError:
                time.sleep(0.05)

        # Fallback to old baud if the USB-UART adapter couldn't handle new_baud.
        self._switch_local_baud(old_baud)
        return False

    def reset(self, timeout: float = 5.0, *, best_effort: bool = False) -> None:
        if best_effort:
            self._call_teardown(proto.MsgType.CMD_RESET, timeout=timeout)
        else:
            self.call(proto.MsgType.CMD_RESET, timeout=timeout)
        with self._state_lock:
            streams = list(self._streams.values())
            self._streams.clear()
            listeners = list(self._listeners.values())
            self._listeners.clear()
        for st in streams:
            st._on_transport_closed()
        for q, _ in listeners:
            q.put(None)

    def wifi_scan(self, active: bool = True, dwell_ms: int = 120, timeout: float = 20.0) -> list[proto.ScanEntry]:
        raw = self.call(proto.MsgType.CMD_WIFI_SCAN, proto.encode_wifi_scan(active, dwell_ms), timeout=timeout)
        return proto.decode_wifi_scan(raw)

    def sta_connect(self, ssid: str, psk: str = "", timeout_ms: int = 20000) -> tuple[str, str, str]:
        raw = self.call(
            proto.MsgType.CMD_STA_CONNECT,
            proto.encode_sta_connect(ssid, psk, timeout_ms),
            timeout=(timeout_ms / 1000.0) + 10.0,
        )
        return proto.decode_sta_connect(raw)

    def sta_disconnect(self, timeout: float = 2.0) -> None:
        self._call_teardown(proto.MsgType.CMD_STA_DISCONNECT, timeout=timeout)

    def ap_start(
        self,
        ssid: str,
        psk: str,
        channel: int = 6,
        ip: str = "10.42.0.1",
        netmask: str = "255.255.255.0",
        gw: str = "10.42.0.1",
        max_conn: int = 4,
    ) -> None:
        self.call(
            proto.MsgType.CMD_AP_START,
            proto.encode_ap_start(ssid, psk, channel=channel, ip=ip, netmask=netmask, gw=gw, max_conn=max_conn),
            timeout=15.0,
        )

    def ap_stop(self, timeout: float = 2.0) -> None:
        self._call_teardown(proto.MsgType.CMD_AP_STOP, timeout=timeout)

    def ap_stations(self) -> list[proto.StationInfo]:
        return proto.decode_ap_stations(self.call(proto.MsgType.CMD_AP_STATIONS, timeout=5.0))

    def udp_send_recv(self, dst_ip: str, dst_port: int, payload: bytes, timeout_ms: int = 5000) -> tuple[str, int, bytes]:
        raw = self.call(
            proto.MsgType.CMD_UDP_SEND_RECV,
            proto.encode_udp_send_recv(dst_ip, dst_port, payload, timeout_ms),
            timeout=(timeout_ms / 1000.0) + 5.0,
        )
        return proto.decode_udp_send_recv(raw)

    def tcp_listen(
        self,
        bind_ip: str,
        port: int,
        backlog: int = 4,
        host_rx_window: int = DEFAULT_HOST_RX_WINDOW,
    ) -> tuple[int, int, queue.Queue[BridgeStream | None]]:
        def _register_listener(payload: bytes) -> tuple[int, int, queue.Queue[BridgeStream | None]]:
            lid, actual_port = proto.decode_tcp_listen(payload)
            q: queue.Queue[BridgeStream | None] = queue.Queue()
            with self._state_lock:
                self._listeners[lid] = (q, host_rx_window)
            return lid, actual_port, q

        return self.call(
            proto.MsgType.CMD_TCP_LISTEN,
            proto.encode_tcp_listen(bind_ip, port, backlog=backlog, initial_host_window=host_rx_window),
            timeout=10.0,
            on_ok=_register_listener,
        )

    def tcp_unlisten(self, listener_id: int, timeout: float = 1.5) -> None:
        with self._state_lock:
            entry = self._listeners.pop(listener_id, None)
        if entry is not None:
            entry[0].put(None)
        self._call_teardown(proto.MsgType.CMD_TCP_UNLISTEN, struct.pack("<H", listener_id), timeout=timeout)

    def tcp_connect(
        self,
        dst_ip: str,
        dst_port: int,
        timeout: float = 10.0,
        host_rx_window: int = DEFAULT_HOST_RX_WINDOW,
    ) -> BridgeStream:
        timeout_ms = max(500, min(60000, int(timeout * 1000)))

        def _register_stream(payload: bytes) -> BridgeStream:
            sid, esp_win = proto.decode_tcp_connect(payload)
            stream = BridgeStream(
                self, sid, (dst_ip, dst_port), esp_rx_window=esp_win, host_rx_window=host_rx_window
            )
            with self._state_lock:
                self._streams[sid] = stream
            return stream

        return self.call(
            proto.MsgType.CMD_TCP_CONNECT,
            proto.encode_tcp_connect(dst_ip, dst_port, timeout_ms=timeout_ms, host_rx_window=host_rx_window),
            timeout=(timeout_ms / 1000.0) + 5.0,
            on_ok=_register_stream,
        )

    # --- Internal stream frame senders ---
    def _send_stream_data(self, stream_id: int, data: bytes) -> None:
        self._send_frame(proto.MsgType.MSG_STREAM_DATA, 0, struct.pack("<H", stream_id) + data)

    def _send_stream_window(self, stream_id: int, delta: int) -> None:
        self._send_frame(proto.MsgType.MSG_STREAM_WINDOW, 0, struct.pack("<HI", stream_id, delta))

    def _send_stream_close(self, stream_id: int, flags: int) -> None:
        self._send_frame(proto.MsgType.MSG_STREAM_CLOSE, 0, struct.pack("<HB", stream_id, flags))

    def _unregister_stream(self, stream_id: int) -> None:
        with self._state_lock:
            self._streams.pop(stream_id, None)

    # --- Reader thread ---
    def _read_loop(self) -> None:
        while not self._closed:
            if self._pause_rx.is_set():
                self._rx_paused.set()
                time.sleep(0.01)
                continue
            self._rx_paused.clear()
            try:
                waiting = getattr(self._ser, "in_waiting", None)
                if waiting is None:
                    chunk = self._ser.read(4096)
                else:
                    chunk = self._ser.read(min(4096, waiting) if waiting > 0 else 1)
            except Exception:
                if self._closed:
                    break
                time.sleep(0.02)
                continue
            if not chunk:
                continue
            prev_bad = self._parser.bad_crc_count
            for frame in self._parser.feed(chunk):
                try:
                    self._dispatch_frame(frame)
                except Exception:
                    _LOG.exception(
                        "Unhandled error dispatching ESP32 bridge frame type=0x%02x seq=%d",
                        frame.msg_type,
                        frame.seq,
                    )
            if self._parser.bad_crc_count > prev_bad:
                _LOG.warning(
                    "ESP32 serial CRC error (total=%d, dropped_bytes=%d): %s",
                    self._parser.bad_crc_count,
                    self._parser.dropped_bytes,
                    self._crc_hint(),
                )

    def _crc_hint(self) -> str:
        if self._link in (None, proto.TRANSPORT_UART0):
            return "try a lower --esp32-baud (230400 or 115200) or a shorter cable"
        return "try a shorter USB data cable, or another USB port without a hub"

    def _dispatch_frame(self, frame: proto.Frame) -> None:
        self._unresponsive = False
        mt = frame.msg_type
        p = frame.payload

        if mt == proto.MsgType.RESP_OK:
            with self._state_lock:
                rpc = self._pending.get(frame.seq)
            if rpc is not None:
                if rpc.on_ok is not None:
                    try:
                        rpc.result = rpc.on_ok(p)
                        rpc.ok = True
                        rpc.payload = p
                    except Exception as err:
                        rpc.ok = False
                        rpc.err_code = proto.ErrCode.UNKNOWN
                        rpc.err_msg = str(err)
                else:
                    rpc.ok = True
                    rpc.payload = p
                rpc.event.set()
            return

        if mt == proto.MsgType.RESP_ERR:
            with self._state_lock:
                rpc = self._pending.get(frame.seq)
            if rpc is not None:
                rpc.ok = False
                rpc.err_code = p[0] if p else proto.ErrCode.UNKNOWN
                rpc.err_msg = p[1:].decode("utf-8", "replace") if len(p) > 1 else ""
                rpc.event.set()
            return

        if mt == proto.MsgType.MSG_STREAM_DATA and len(p) >= 2:
            (sid,) = struct.unpack_from("<H", p, 0)
            with self._state_lock:
                st = self._streams.get(sid)
            if st is not None:
                st._on_data(p[2:])
            return

        if mt == proto.MsgType.MSG_STREAM_WINDOW and len(p) >= 6:
            sid, delta = struct.unpack_from("<HI", p, 0)
            with self._state_lock:
                st = self._streams.get(sid)
            if st is not None:
                st._on_window(delta)
            return

        if mt == proto.MsgType.MSG_STREAM_CLOSE and len(p) >= 3:
            sid, flags = struct.unpack_from("<HB", p, 0)
            with self._state_lock:
                st = self._streams.get(sid)
            if st is not None:
                st._on_close(flags)
            return

        if mt == proto.MsgType.EVT_TCP_ACCEPT and len(p) >= 14:
            lid, sid = struct.unpack_from("<HH", p, 0)
            peer_ip = proto.bytes_to_ipv4(p[4:8])
            (peer_port, esp_win) = struct.unpack_from("<HI", p, 8)
            with self._state_lock:
                listener = self._listeners.get(lid)
                if listener is not None:
                    q, host_win = listener
                    stream = BridgeStream(
                        self,
                        sid,
                        (peer_ip, peer_port),
                        esp_rx_window=esp_win,
                        host_rx_window=host_win,
                    )
                    self._streams[sid] = stream
                else:
                    q = None
                    stream = None
            if stream is None:
                # Unknown/closed listener: reset immediately so the ESP32 frees its stream slot.
                try:
                    self._send_stream_close(sid, proto.CLOSE_RST)
                except (BridgeError, OSError):
                    pass
                return
            assert q is not None
            q.put(stream)
            return

        if mt == proto.MsgType.EVT_AP_STA_CONNECTED and len(p) >= 7:
            mac = proto.bytes_to_mac(p[0:6])
            if self._on_sta_event:
                self._on_sta_event("connected", mac, None)
            return

        if mt == proto.MsgType.EVT_AP_STA_DISCONNECTED and len(p) >= 7:
            mac = proto.bytes_to_mac(p[0:6])
            if self._on_sta_event:
                self._on_sta_event("disconnected", mac, None)
            return

        if mt == proto.MsgType.EVT_AP_STA_IP_ASSIGNED and len(p) >= 10:
            mac = proto.bytes_to_mac(p[0:6])
            ip = proto.bytes_to_ipv4(p[6:10])
            if self._on_sta_event:
                self._on_sta_event("ip", mac, ip)
            return

        if mt == proto.MsgType.EVT_LOG and len(p) >= 1:
            msg = p[1:].decode("utf-8", "replace").strip()
            if msg and self._on_log:
                self._on_log(msg)
            return
