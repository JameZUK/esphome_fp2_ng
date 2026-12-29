"""Full wire-level FakeESP32SerialBridge simulating an ESP32 bridge + Aqara FP2.

Speaks the exact binary wire protocol (`proto.py` / `bridge_proto.c`) over an
in-memory serial byte stream, enforcing real credit-based TCP flow control and
simulating the entire Aqara FP2 lifecycle:
  1. Setup mode AP (`lumi-motion-agl001_miapFC1C`) + UDP :10008 pairing
  2. Joining the bridge's SoftAP (`10.42.0.1/24`), CoAP dispatcher on :5050,
     HTTP firmware download from :8080, MD5 verification, and AP disconnect
  3. Backup canary booting, parsing patched `FP2MIGRATE-CFG-1`, joining SoftAP,
     posting logs to `http://10.42.0.1:8080/log`, serving `/status.json`,
     chunked HTTP/1.1 `/flash.bin` (full 16 MB!), and `POST /reboot`
  4. ESPHome bootstrap opening `fp2-migrate-setup`, receiving Wi-Fi credentials
     at `GET http://192.168.4.1/wifisave?ssid=...&psk=...`, and closing its AP
"""

from __future__ import annotations

import hashlib
import json
import struct
import threading
import time
from urllib.parse import parse_qs, urlparse

from stock_updater import StockUpdater

from fp2migrate import bridge_proto as proto
from fp2migrate import coap, espimage
from fp2migrate.crypto import decrypt, encrypt
from fp2migrate.keys import SharedKeys


class _GaveUp(Exception):
    """The FP2 ran out of time during a download."""


class _BytePipe:
    """Thread-safe blocking byte pipe emulating one direction of a serial link."""

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._buf = bytearray()
        self._closed = False

    def write(self, data: bytes | memoryview) -> int:
        with self._cond:
            if self._closed:
                raise OSError("pipe closed")
            self._buf.extend(data)
            self._cond.notify_all()
            return len(data)

    def read(self, size: int = 1, timeout: float = 0.05) -> bytes:
        with self._cond:
            deadline = time.monotonic() + timeout
            while not self._buf and not self._closed:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return b""
                self._cond.wait(rem)
            if not self._buf:
                return b""
            take = min(size, len(self._buf))
            out = bytes(self._buf[:take])
            del self._buf[:take]
            return out

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()


class FakeSerialHandle:
    """Host-side pyserial-compatible handle attached to FakeESP32SerialBridge."""

    def __init__(self, bridge: "FakeESP32SerialBridge") -> None:
        self._bridge = bridge
        self.baudrate = 115200

    def read(self, size: int = 1) -> bytes:
        return self._bridge._esp_to_host.read(size, timeout=0.02)

    def write(self, data: bytes | memoryview) -> int:
        return self._bridge._host_to_esp.write(data)

    def flush(self) -> None:
        pass

    def reset_input_buffer(self) -> None:
        pass

    def close(self) -> None:
        self._bridge.stop()


class _FakeStream:
    """Bridge-side view of one multiplexed TCP stream with real credit flow control."""

    def __init__(self, bridge: "FakeESP32SerialBridge", stream_id: int, esp_rx_window: int, tx_credit: int) -> None:
        self._bridge = bridge
        self.stream_id = stream_id
        self.esp_rx_window = esp_rx_window
        self._cond = threading.Condition()
        self._from_host = bytearray()
        self._consumed_unacked = 0
        self._tx_credit = tx_credit
        self._host_fin = False
        self._closed = False

    def on_host_data(self, data: bytes) -> None:
        with self._cond:
            if len(self._from_host) + len(data) > self.esp_rx_window:
                # Enforce strict ESP32 ring-buffer limit just like bridge_flow.c!
                self._closed = True
                self._cond.notify_all()
                self._bridge.emit_frame(proto.MsgType.MSG_STREAM_CLOSE, 0, struct.pack("<HB", self.stream_id, proto.CLOSE_RST))
                return
            self._from_host.extend(data)
            self._cond.notify_all()

    def on_host_window(self, delta: int) -> None:
        with self._cond:
            self._tx_credit += delta
            self._cond.notify_all()

    def on_host_close(self, flags: int) -> None:
        with self._cond:
            if flags & proto.CLOSE_RST:
                self._closed = True
            self._host_fin = True
            self._cond.notify_all()

    def read_from_host(self, max_bytes: int = 4096, timeout: float = 10.0) -> bytes:
        ack = 0
        with self._cond:
            deadline = time.monotonic() + timeout
            while not self._from_host and not self._host_fin and not self._closed:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("timed out reading from host stream")
                self._cond.wait(rem)
            if not self._from_host:
                return b""
            take = min(max_bytes, len(self._from_host))
            out = bytes(self._from_host[:take])
            del self._from_host[:take]
            self._consumed_unacked += take
            if self._consumed_unacked >= self.esp_rx_window // 2 or not self._from_host:
                ack = self._consumed_unacked
                self._consumed_unacked = 0
        if ack > 0:
            self._bridge.emit_frame(proto.MsgType.MSG_STREAM_WINDOW, 0, struct.pack("<HI", self.stream_id, ack))
        return out

    def read_until_host_eof(self, timeout: float = 30.0) -> bytes:
        chunks = bytearray()
        while True:
            c = self.read_from_host(4096, timeout=timeout)
            if not c:
                break
            chunks.extend(c)
        return bytes(chunks)

    def send_to_host(self, data: bytes, timeout: float = 30.0) -> None:
        mv = memoryview(data)
        off = 0
        while off < len(mv):
            with self._cond:
                deadline = time.monotonic() + timeout
                while self._tx_credit <= 0 and not self._closed:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError("timed out waiting for host rx credit")
                    self._cond.wait(rem)
                if self._closed:
                    return
                take = min(len(mv) - off, proto.MAX_STREAM_CHUNK, self._tx_credit)
                self._tx_credit -= take
            self._bridge.emit_frame(
                proto.MsgType.MSG_STREAM_DATA,
                0,
                struct.pack("<H", self.stream_id) + bytes(mv[off:off + take]),
            )
            off += take

    def close_peer(self, flags: int = proto.CLOSE_FIN) -> None:
        self._bridge.emit_frame(proto.MsgType.MSG_STREAM_CLOSE, 0, struct.pack("<HB", self.stream_id, flags))


class FakeESP32SerialBridge:
    """Simulated ESP32 USB Wi-Fi Bridge + complete virtual Aqara FP2 device."""

    FP2_SETUP_SSID = "lumi-motion-agl001_miapFC1C"
    FP2_MAC = "54:ef:44:aa:bb:cc"
    FP2_AP_IP = "10.42.0.25"

    def __init__(
        self,
        keys: SharedKeys,
        flash_image: bytes,
        *,
        esp_rx_window: int = 8192,
        chip_name: str = "esp32s3",
        transport_type: int = proto.TRANSPORT_UART0,
        inject_boot_noise: bool = True,
    ) -> None:
        self.keys = keys
        self.flash_image = flash_image
        self.flash_sha256 = hashlib.sha256(flash_image).hexdigest()
        self.esp_rx_window = esp_rx_window
        self.chip_name = chip_name
        self.transport_type = transport_type

        self._host_to_esp = _BytePipe()
        self._esp_to_host = _BytePipe()
        self._tx_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._parser = proto.FrameParser()
        self._stop = False

        # Bridge radio state
        self.baud = 115200
        self.sta_ssid: str | None = None
        self.ap_ssid: str | None = None
        self.ap_psk: str | None = None
        self.ap_ip: str = "10.42.0.1"
        self.reset_count = 0

        # Listeners & streams
        self._next_id = 1
        self._listeners: dict[int, tuple[str, int, int]] = {}  # lid -> (ip, port, init_host_win)
        self._streams: dict[int, _FakeStream] = {}

        # Virtual FP2 state machine:
        # "SETUP" | "PAIRED" | "CANARY" | "BOOTSTRAP_AP" | "JOINED_USER_WIFI"
        self.fp2_state = "SETUP"
        self.fp2_paired_ssid: str | None = None
        self.fp2_paired_psk: str | None = None
        self.fp2_paired_server: str | None = None
        self.fp2_stations_connected: list[tuple[str, str, int]] = []
        # Set when the host lists the hotspot's stations and gets none, after the FP2 left it.
        self._host_saw_fp2_leave = threading.Event()
        self.fp2_downloaded_images: list[bytes] = []
        self.fp2_download_counts: list[int] = []  # downloads it took, per image
        self.fp2_gives_up_in_download: int | None = None
        self.fp2_provisioned_wifi: tuple[str, str] | None = None
        self.fp2_canary_rebooted = False

        if inject_boot_noise:
            # Realistic ESP32 ROM boot chatter before any valid binary frame!
            self._esp_to_host.write(b"ets Jul 29 2019 12:21:46\r\nrst:0x1 (POWERON_RESET)\r\n")

        self.serial_handle = FakeSerialHandle(self)
        self._thread = threading.Thread(target=self._run, name="fake-esp32-bridge", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop = True
        self._host_to_esp.close()
        self._esp_to_host.close()
        self._thread.join(timeout=1.0)

    def emit_frame(self, msg_type: int, seq: int, payload: bytes = b"") -> None:
        raw = proto.encode_frame(msg_type, seq, payload)
        with self._tx_lock:
            if not self._stop:
                try:
                    self._esp_to_host.write(raw)
                except OSError:
                    pass

    def _ok(self, seq: int, payload: bytes = b"") -> None:
        self.emit_frame(proto.MsgType.RESP_OK, seq, payload)

    def _err(self, seq: int, code: int, msg: str) -> None:
        self.emit_frame(proto.MsgType.RESP_ERR, seq, bytes([code]) + msg.encode("utf-8"))

    def _alloc_id(self) -> int:
        with self._state_lock:
            val = self._next_id
            self._next_id += 1
            return val

    def _run(self) -> None:
        while not self._stop:
            chunk = self._host_to_esp.read(4096, timeout=0.02)
            if not chunk:
                continue
            for frame in self._parser.feed(chunk):
                self._handle_frame(frame)

    def _handle_frame(self, f: proto.Frame) -> None:
        mt, seq, p = f.msg_type, f.seq, f.payload

        if mt == proto.MsgType.CMD_PING:
            self._ok(seq, p)
        elif mt == proto.MsgType.CMD_INFO:
            caps = proto.CAP_BAUD_SWITCH if self.transport_type == proto.TRANSPORT_UART0 else 0
            cname = self.chip_name.encode()
            idf = b"v5.5.0-fake"
            mac = bytes.fromhex("aabbcc112233")
            payload = (
                struct.pack("<BBBBBB", 1, 0, 0, 9, self.transport_type, caps)
                + struct.pack("<IHHI", self.baud, proto.MAX_PAYLOAD, 4, self.esp_rx_window)
                + mac
                + bytes([len(cname)])
                + cname
                + bytes([len(idf)])
                + idf
            )
            self._ok(seq, payload)
        elif mt == proto.MsgType.CMD_SET_BAUD:
            (new_baud,) = struct.unpack_from("<I", p, 0)
            self.baud = new_baud
            self._ok(seq, struct.pack("<I", new_baud))
        elif mt == proto.MsgType.CMD_RESET:
            self.reset_count += 1
            self.sta_ssid = None
            self.ap_ssid = None
            self.ap_psk = None
            self.fp2_stations_connected.clear()
            with self._state_lock:
                self._listeners.clear()
                self._streams.clear()
            self._ok(seq)
        elif mt == proto.MsgType.CMD_WIFI_SCAN:
            aps: list[tuple[bytes, int, int, int, bytes]] = [
                (bytes.fromhex("112233445566"), 1, -72, 3, b"NeighborWiFi"),
            ]
            if self.fp2_state == "SETUP":
                aps.append((bytes.fromhex("54ef44aabbcc"), 6, -42, 0, self.FP2_SETUP_SSID.encode()))
            elif self.fp2_state == "BOOTSTRAP_AP":
                aps.append((bytes.fromhex("54ef44aabbcd"), 6, -40, 0, b"fp2-migrate-setup"))
            out = bytearray(struct.pack("<H", len(aps)))
            for bssid, ch, rssi, auth, ssid in aps:
                out += bssid + struct.pack("<BbBB", ch, rssi, auth, len(ssid)) + ssid
            self._ok(seq, bytes(out))
        elif mt == proto.MsgType.CMD_STA_CONNECT:
            _timeout, slen = struct.unpack_from("<HB", p, 0)
            ssid = p[3:3 + slen].decode()
            valid = (self.fp2_state == "SETUP" and ssid == self.FP2_SETUP_SSID) or (
                self.fp2_state == "BOOTSTRAP_AP" and ssid == "fp2-migrate-setup"
            )
            if not valid:
                self._err(seq, proto.ErrCode.WIFI, f"AP {ssid} not found")
                return
            self.sta_ssid = ssid
            self._ok(
                seq,
                proto.ipv4_to_bytes("192.168.4.2")
                + proto.ipv4_to_bytes("255.255.255.0")
                + proto.ipv4_to_bytes("192.168.4.1"),
            )
        elif mt == proto.MsgType.CMD_STA_DISCONNECT:
            self.sta_ssid = None
            self._ok(seq)
        elif mt == proto.MsgType.CMD_AP_START:
            _ch, _maxc = struct.unpack_from("<BB", p, 0)
            self.ap_ip = proto.bytes_to_ipv4(p[2:6])
            slen = p[14]
            self.ap_ssid = p[15:15 + slen].decode()
            plen = p[15 + slen]
            self.ap_psk = p[16 + slen:16 + slen + plen].decode()
            self.fp2_stations_connected.clear()
            self._ok(seq)
        elif mt == proto.MsgType.CMD_AP_STOP:
            self.ap_ssid = None
            self.ap_psk = None
            self.fp2_stations_connected.clear()
            with self._state_lock:
                self._listeners.clear()
            self._ok(seq)
        elif mt == proto.MsgType.CMD_AP_STATIONS:
            stations = list(self.fp2_stations_connected)
            out = bytearray([len(stations)])
            for mac, ip, rssi in stations:
                out += bytes.fromhex(mac.replace(":", "")) + proto.ipv4_to_bytes(ip) + struct.pack("<b", rssi)
            self._ok(seq, bytes(out))
            if not stations:
                self._host_saw_fp2_leave.set()
        elif mt == proto.MsgType.CMD_UDP_SEND_RECV:
            dst_ip = proto.bytes_to_ipv4(p[0:4])
            dst_port, _tms, rlen = struct.unpack_from("<HHH", p, 4)
            req_bytes = p[10:10 + rlen]
            if self.sta_ssid == self.FP2_SETUP_SSID and dst_ip == "192.168.4.1" and dst_port == 10008:
                req = json.loads(decrypt(self.keys, req_bytes))
                self.fp2_paired_ssid = req["ssid"]
                self.fp2_paired_psk = req["passwd"]
                self.fp2_paired_server = req["country_domain"]
                self.fp2_state = "PAIRED"
                reply = encrypt(
                    self.keys,
                    json.dumps({"result": "ok", "model": "lumi.motion.agl001", "mac": "54EF44AABBCC"}).encode(),
                )
                self._ok(seq, proto.ipv4_to_bytes(dst_ip) + struct.pack("<H", dst_port) + reply)
            else:
                self._err(seq, proto.ErrCode.TIMEOUT, "no UDP listener")
        elif mt == proto.MsgType.CMD_TCP_LISTEN:
            bind_ip = proto.bytes_to_ipv4(p[0:4])
            port, _backlog, init_win = struct.unpack_from("<HBI", p, 4)
            lid = self._alloc_id()
            with self._state_lock:
                self._listeners[lid] = (bind_ip, port, init_win)
            self._ok(seq, struct.pack("<HH", lid, port))
            # Once BOTH dispatcher (5050) and HTTP (8080) listeners are active on the paired AP,
            # launch the virtual FP2 stock OTA client thread!
            self._maybe_trigger_fp2_join()
        elif mt == proto.MsgType.CMD_TCP_UNLISTEN:
            (lid,) = struct.unpack_from("<H", p, 0)
            with self._state_lock:
                self._listeners.pop(lid, None)
            self._ok(seq)
        elif mt == proto.MsgType.CMD_TCP_CONNECT:
            dst_ip = proto.bytes_to_ipv4(p[0:4])
            dst_port, _tms, host_win = struct.unpack_from("<HHI", p, 4)
            sid = self._alloc_id()
            stream = _FakeStream(self, sid, self.esp_rx_window, tx_credit=host_win)
            with self._state_lock:
                self._streams[sid] = stream
            self._ok(seq, struct.pack("<HI", sid, self.esp_rx_window))
            threading.Thread(
                target=self._handle_outbound_tcp,
                args=(stream, dst_ip, dst_port),
                daemon=True,
            ).start()
        elif mt == proto.MsgType.MSG_STREAM_DATA:
            (sid,) = struct.unpack_from("<H", p, 0)
            with self._state_lock:
                st = self._streams.get(sid)
            if st is not None:
                st.on_host_data(p[2:])
        elif mt == proto.MsgType.MSG_STREAM_WINDOW:
            sid, delta = struct.unpack_from("<HI", p, 0)
            with self._state_lock:
                st = self._streams.get(sid)
            if st is not None:
                st.on_host_window(delta)
        elif mt == proto.MsgType.MSG_STREAM_CLOSE:
            sid, flags = struct.unpack_from("<HB", p, 0)
            with self._state_lock:
                st = self._streams.get(sid)
            if st is not None:
                st.on_host_close(flags)

    def _find_listener(self, port: int) -> tuple[int, int] | None:
        with self._state_lock:
            for lid, (_ip, lport, init_win) in self._listeners.items():
                if lport == port:
                    return lid, init_win
        return None

    def _open_inbound_stream(self, port: int, peer_ip: str, peer_port: int) -> _FakeStream:
        found = self._find_listener(port)
        assert found is not None, f"no listener on port {port}"
        lid, init_win = found
        sid = self._alloc_id()
        st = _FakeStream(self, sid, self.esp_rx_window, tx_credit=init_win)
        with self._state_lock:
            self._streams[sid] = st
        evt = (
            struct.pack("<HH", lid, sid)
            + proto.ipv4_to_bytes(peer_ip)
            + struct.pack("<HI", peer_port, self.esp_rx_window)
        )
        self.emit_frame(proto.MsgType.EVT_TCP_ACCEPT, 0, evt)
        return st

    def _maybe_trigger_fp2_join(self) -> None:
        if (
            self.fp2_state == "PAIRED"
            and self.ap_ssid == self.fp2_paired_ssid
            and self.ap_psk == self.fp2_paired_psk
            and self._find_listener(5050)
            and self._find_listener(8080)
        ):
            self.fp2_state = "DOWNLOADING"
            threading.Thread(target=self._fp2_stock_ota_flow, daemon=True).start()

    def _fp2_connect_station(self) -> None:
        self.fp2_stations_connected = [(self.FP2_MAC, self.FP2_AP_IP, -38)]
        mac_b = bytes.fromhex(self.FP2_MAC.replace(":", ""))
        self.emit_frame(proto.MsgType.EVT_AP_STA_CONNECTED, 0, mac_b + bytes([1]))
        self.emit_frame(proto.MsgType.EVT_AP_STA_IP_ASSIGNED, 0, mac_b + proto.ipv4_to_bytes(self.FP2_AP_IP))

    def _fp2_disconnect_station(self) -> None:
        self._host_saw_fp2_leave.clear()  # before the list empties, so only a later listing counts
        self.fp2_stations_connected.clear()
        mac_b = bytes.fromhex(self.FP2_MAC.replace(":", ""))
        self.emit_frame(proto.MsgType.EVT_AP_STA_DISCONNECTED, 0, mac_b + bytes([1]))

    def _fp2_stock_ota_flow(self) -> None:
        """Simulate stock Aqara FP2 connecting to :5050, downloading from :8080, and rebooting."""
        time.sleep(0.05)
        self._fp2_connect_station()

        # 1. Connect to fake dispatcher (:5050) and send encrypted CoAP hello
        st5050 = self._open_inbound_stream(5050, self.FP2_AP_IP, 41001)
        query = encrypt(self.keys, b"t=83&sign=deadbeef&mac=54EF44AABBCC")
        hello = coap.Message(coap.CON, coap.GET, 1, b"\x02" * 8, [(coap.URI_PATH, b""), (coap.URI_QUERY, query)])
        st5050.send_to_host(coap.frame(hello))

        # Receive encrypted CoAP OTA push
        raw = bytearray()
        while len(raw) < 2:
            raw.extend(st5050.read_from_host(2 - len(raw)))
        (flen,) = struct.unpack(">H", raw[:2])
        while len(raw) < 2 + flen:
            raw.extend(st5050.read_from_host(2 + flen - len(raw)))
        push = coap.decode(bytes(raw[2:2 + flen]))
        st5050.close_peer()

        fw_info = json.loads(decrypt(self.keys, push.payload))["sDev"][0]["firmware"][0]
        url = urlparse(fw_info["filePath"])

        # 2. Download firmware over HTTP (:8080), as often as the stock updater does
        updater = StockUpdater(fw_info["fileSize"])

        def fetch() -> bytes:
            st8080 = self._open_inbound_stream(url.port or 8080, self.FP2_AP_IP, 41002)
            req = f"GET {url.path} HTTP/1.1\r\nHost: {url.hostname}\r\nConnection: close\r\n\r\n".encode()
            st8080.send_to_host(req)
            if updater.downloads == self.fp2_gives_up_in_download:
                st8080.read_from_host(1000)
                raise _GaveUp
            resp_all = st8080.read_until_host_eof(timeout=30.0)
            st8080.close_peer()
            header_raw, _, body = resp_all.partition(b"\r\n\r\n")
            assert b"200 OK" in header_raw, f"unexpected HTTP response: {header_raw!r}"
            return body

        try:
            body = updater.run(fetch)
        except _GaveUp:
            # About 120 s after pairing: off the hotspot, back to setup mode on the stock firmware.
            self._fp2_disconnect_station()
            self.fp2_state = "SETUP"
            return
        finally:
            self.fp2_download_counts.append(updater.downloads)
        assert len(body) == fw_info["fileSize"], f"size mismatch {len(body)} != {fw_info['fileSize']}"
        assert hashlib.md5(body).hexdigest() == fw_info["firmwareMd5"], "MD5 mismatch"
        self.fp2_downloaded_images.append(body)

        # 3. Verify ESP32 image integrity, leave hotspot to reboot!
        info = espimage.inspect(body)
        time.sleep(0.05)
        self._fp2_disconnect_station()

        # 4. Boot whichever image was installed!
        if info.project == "fp2_backup_canary":
            at = body.find(espimage.CANARY_MAGIC)
            assert at >= 0
            o = at + len(espimage.CANARY_MAGIC)
            c_ssid = body[o:o + 33].split(b"\0")[0].decode()
            c_psk = body[o + 33:o + 98].split(b"\0")[0].decode()
            assert c_ssid == self.ap_ssid and c_psk == self.ap_psk, "canary patched credentials mismatch"
            # A real FP2 is away for seconds while it reboots into the canary (the canary also holds
            # its LED on for 3 s before joining), and the tool polls the hotspot's stations until the
            # FP2 has gone. Rejoin only once the host has seen it gone: a fixed 50 ms gap was shorter
            # than one station query on a slow CI runner, so the tool waited out its 3 minutes.
            self._host_saw_fp2_leave.wait(timeout=10.0)
            self.fp2_state = "CANARY"
            self._fp2_connect_station()
            # Post logs to http://10.42.0.1:8080/log just like canary.c
            log_st = self._open_inbound_stream(8080, self.FP2_AP_IP, 41003)
            log_body = b"I (10) canary: boot revert: ok: next boot is aqara_fw1\nI (120) canary: ready\n"
            log_req = (
                f"POST /log HTTP/1.1\r\nHost: 10.42.0.1:8080\r\nContent-Type: text/plain\r\n"
                f"Content-Length: {len(log_body)}\r\nConnection: close\r\n\r\n"
            ).encode() + log_body
            log_st.send_to_host(log_req)
            log_st.read_until_host_eof(timeout=5.0)
            log_st.close_peer()
        else:
            # Booted ESPHome bootstrap -> opens fp2-migrate-setup AP!
            time.sleep(0.05)
            self.fp2_state = "BOOTSTRAP_AP"

    def _handle_outbound_tcp(self, stream: _FakeStream, dst_ip: str, dst_port: int) -> None:
        """Serve canary HTTP (:80 at 10.42.0.25) and bootstrap captive portal (:80 at 192.168.4.1)."""
        try:
            req_buf = bytearray()
            while b"\r\n\r\n" not in req_buf:
                chunk = stream.read_from_host(4096, timeout=10.0)
                if not chunk:
                    return
                req_buf.extend(chunk)
            req_line = req_buf.split(b"\r\n", 1)[0].decode("ascii", "replace")
            method, target, *_ = req_line.split()

            if self.fp2_state == "CANARY" and dst_ip == self.FP2_AP_IP and dst_port == 80:
                if method == "GET" and target == "/status.json":
                    status = {
                        "canary": "0.3",
                        "idf": "v5.5.6",
                        "chip": {"model": 1, "revision": 101, "cores": 1, "mac": self.FP2_MAC},
                        "flash": {"size": len(self.flash_image), "physical": len(self.flash_image), "jedec_id": "0xef4018"},
                        "running": "aqara_fw2",
                        "stock": "aqara_fw1",
                        "revert": "ok: next boot is aqara_fw1",
                        "slots": [
                            {"label": "aqara_fw1", "app": True, "project": "aqara", "version": "1.3.6", "idf": "v4.4.6"},
                            {"label": "aqara_fw2", "app": True, "project": "fp2_backup_canary", "version": "0.3", "idf": "v5.5.6"},
                        ],
                        "sha256": self.flash_sha256,
                    }
                    body = json.dumps(status).encode()
                    resp = (
                        f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                    ).encode() + body
                    stream.send_to_host(resp)
                    stream.close_peer()
                    return

                if method == "GET" and target == "/flash.bin":
                    # Mirror canary.c: HTTP/1.1 Transfer-Encoding: chunked in 16 KB chunks!
                    hdr = (
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: application/octet-stream\r\n"
                        "Transfer-Encoding: chunked\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode()
                    stream.send_to_host(hdr)
                    chunk_sz = 16384
                    for off in range(0, len(self.flash_image), chunk_sz):
                        piece = self.flash_image[off:off + chunk_sz]
                        stream.send_to_host(f"{len(piece):x}\r\n".encode() + piece + b"\r\n")
                    stream.send_to_host(b"0\r\n\r\n")
                    stream.close_peer()
                    return

                if method == "POST" and target == "/reboot":
                    body = b"rebooting; boot revert ok: next boot is aqara_fw1\n"
                    resp = (
                        f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                    ).encode() + body
                    stream.send_to_host(resp)
                    stream.close_peer()
                    self.fp2_canary_rebooted = True
                    self._fp2_disconnect_station()
                    self.fp2_state = "SETUP"
                    return

            if self.fp2_state == "BOOTSTRAP_AP" and self.sta_ssid == "fp2-migrate-setup" and dst_ip == "192.168.4.1" and dst_port == 80:
                parsed = urlparse(target)
                if method == "GET" and parsed.path == "/wifisave":
                    qs = parse_qs(parsed.query, keep_blank_values=True)
                    ssid = qs.get("ssid", [""])[0]
                    psk = qs.get("psk", [""])[0]
                    self.fp2_provisioned_wifi = (ssid, psk)
                    body = b"Saved"
                    resp = (
                        f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                    ).encode() + body
                    stream.send_to_host(resp)
                    stream.close_peer()
                    # Bootstrap joins user Wi-Fi and closes fp2-migrate-setup!
                    self.fp2_state = "JOINED_USER_WIFI"
                    return

            stream.send_to_host(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            stream.close_peer()
        except Exception:
            stream.close_peer(proto.CLOSE_RST)
