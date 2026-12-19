import hashlib
import socket
import threading
import unittest

import helpers  # noqa: F401  (puts the package on the path)

from fp2migrate import esphome_ota as ota


class FakeDevice(threading.Thread):
    """The device side of ESPHome's plain OTA protocol (ota_esphome.cpp)."""

    def __init__(self, password: str | None = None, end_answer: int = ota.END_OK, version: int = 2):
        super().__init__(daemon=True)
        self.password, self.end_answer, self.version = password, end_answer, version
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.received = None
        self.features = None
        self.error = None

    def _read(self, conn, n):
        data = b""
        while len(data) < n:
            chunk = conn.recv(n - len(data))
            if not chunk:
                raise ConnectionError("client left")
            data += chunk
        return data

    def run(self):
        try:
            self._serve()
        except Exception as err:  # noqa: BLE001 - reported by the test
            self.error = err
        finally:
            self.srv.close()

    def _serve(self):
        while True:  # a probe connects, reads the version and leaves; then the upload comes
            conn, _ = self.srv.accept()
            assert self._read(conn, 5) == ota.MAGIC
            conn.sendall(bytes([ota.OK, self.version]))
            try:
                self.features = self._read(conn, 1)[0]
            except ConnectionError:
                conn.close()
                continue
            break
        with conn:
            conn.sendall(bytes([ota.HEADER_OK]))
            if self.password is None:
                conn.sendall(bytes([ota.AUTH_OK]))
            else:
                nonce = "ab" * 32
                conn.sendall(bytes([ota.REQUEST_AUTH_SHA256]) + nonce.encode())
                cnonce = self._read(conn, 64).decode()
                result = self._read(conn, 64).decode()
                want = hashlib.sha256((self.password + nonce + cnonce).encode()).hexdigest()
                if result != want:
                    conn.sendall(bytes([0x82]))
                    return
                conn.sendall(bytes([ota.AUTH_OK]))
            size = int.from_bytes(self._read(conn, 4), "big")
            conn.sendall(bytes([ota.PREPARE_OK]))
            md5 = self._read(conn, 32).decode()
            conn.sendall(bytes([ota.MD5_OK]))
            data = b""
            acked = 0
            while len(data) < size:
                data += conn.recv(min(1040, size - len(data)))
                while self.version == 2 and (acked + ota.BLOCK <= len(data) or
                                             (len(data) == size and acked < size)):
                    conn.sendall(bytes([ota.CHUNK_OK]))
                    acked += ota.BLOCK
            if hashlib.md5(data).hexdigest() != md5:
                conn.sendall(bytes([0x8B]))
                return
            self.received = data
            conn.sendall(bytes([ota.RECEIVE_OK, self.end_answer]))
            if self.end_answer == ota.END_OK:
                assert self._read(conn, 1) == bytes([ota.OK])


class UploadTest(unittest.TestCase):
    image = bytes(range(256)) * 100 + b"tail"  # 25,604 bytes: three full blocks and a partial one

    def run_upload(self, dev: FakeDevice, **kw):
        dev.start()
        try:
            ota.upload("127.0.0.1", self.image, dev.port, timeout=5, **kw)
        finally:
            dev.join(5)
        self.assertIsNone(dev.error)

    def test_upload_without_password(self):
        dev = FakeDevice()
        seen = []
        self.run_upload(dev, progress=seen.append)
        self.assertEqual(dev.received, self.image)
        self.assertEqual(dev.features, ota.FEATURE_SHA256_AUTH)  # plain protocol: no extended, no compression
        self.assertEqual(seen[-1], 1.0)

    def test_version_1_has_no_block_acks(self):
        dev = FakeDevice(version=1)
        self.run_upload(dev)
        self.assertEqual(dev.received, self.image)

    def test_sha256_password(self):
        dev = FakeDevice(password="hunter22")
        asked = []
        self.run_upload(dev, password=lambda: asked.append(1) or "hunter22")
        self.assertEqual(dev.received, self.image)
        self.assertEqual(asked, [1])

    def test_wrong_password(self):
        dev = FakeDevice(password="hunter22")
        with self.assertRaisesRegex(ota.OTAError, "wrong OTA password"):
            self.run_upload(dev, password=lambda: "nope")

    def test_password_needed_but_none(self):
        dev = FakeDevice(password="hunter22")
        with self.assertRaisesRegex(ota.OTAError, "asks for its OTA password"):
            self.run_upload(dev)

    def test_device_rejects_image(self):
        dev = FakeDevice(end_answer=0x84)
        with self.assertRaisesRegex(ota.OTAError, "stays on ESPHome"):
            self.run_upload(dev)

    def test_probe(self):
        dev = FakeDevice()
        dev.start()
        self.assertEqual(ota.probe("127.0.0.1", dev.port, timeout=5), 2)
        try:
            dev.srv.shutdown(socket.SHUT_RDWR)  # it waits for the upload that follows a probe
        except OSError:
            pass
        dev.srv.close()
        dev.join(5)

    def test_nothing_listening(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        with self.assertRaisesRegex(ota.OTAError, "can't reach"):
            ota.probe("127.0.0.1", port, timeout=2)


if __name__ == "__main__":
    unittest.main()
