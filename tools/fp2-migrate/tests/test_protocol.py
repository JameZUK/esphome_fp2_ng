import hashlib
import json
import socket
import struct
import tempfile
import unittest
import urllib.request
from unittest import mock
from pathlib import Path

from helpers import TEST_IV, TEST_KEY, app_desc, make_image
from stock_updater import StockUpdater

from fp2migrate import backup, coap, espimage, server
from fp2migrate.crypto import decrypt, encrypt
from fp2migrate.keys import SharedKeys
from fp2migrate.net import nm_fields
from fp2migrate.pairing import pairing_request

KEYS = SharedKeys(TEST_KEY, TEST_IV, "test")


class CoapTest(unittest.TestCase):
    def test_round_trip(self):
        msg = coap.Message(coap.CON, coap.POST, 0x1234, b"\x01" * 8,
                           [(coap.URI_PATH, server.OTA_PATH.encode()), (coap.URI_QUERY, b"q" * 300)], b"payload")
        back = coap.decode(coap.encode(msg))
        self.assertEqual((back.mtype, back.code, back.mid, back.token, back.payload),
                         (coap.CON, coap.POST, 0x1234, b"\x01" * 8, b"payload"))
        self.assertEqual(coap.joined_path(back), server.OTA_PATH)

    def test_crypto_round_trip(self):
        self.assertEqual(decrypt(KEYS, encrypt(KEYS, b"hello world")), b"hello world")


class PairingTest(unittest.TestCase):
    def test_fields(self):
        req = pairing_request("fp2-migrate-ab12", "pw12345678", "10.42.0.1")
        self.assertEqual(set(req), {"ssid", "passwd", "bindKey", "country_domain"})
        self.assertEqual(req["country_domain"], "10.42.0.1")


class ServersTest(unittest.TestCase):
    """A simulated stock unit against the dispatcher and the image server."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.srv = server.Servers(KEYS, advertise="127.0.0.1", host="127.0.0.1", dispatch_port=0, http_port=0,
                                  log_path=Path(self.tmp.name, "canary.log"))

    def tearDown(self):
        self.srv.close()
        self.tmp.cleanup()

    def _unit(self) -> dict:
        query = encrypt(KEYS, b"t=83&sign=d41d8cd98f00b204e9800998ecf8427e&mac=AABBCCDDEEFF")
        hello = coap.Message(coap.CON, coap.GET, 1, b"\x02" * 8, [(coap.URI_PATH, b""), (coap.URI_QUERY, query)])
        with socket.create_connection(("127.0.0.1", self.srv.dispatch_port), timeout=5) as s:
            s.sendall(coap.frame(hello))
            push = coap.decode(server.read_frame(s))
        self.assertEqual((push.mtype, coap.joined_path(push)), (coap.CON, server.OTA_PATH))
        return json.loads(decrypt(KEYS, push.payload))["sDev"][0]["firmware"][0]

    def test_push_and_download(self):
        img = make_image([(0x3F400020, app_desc())])
        self.srv.set_offer(server.Offer(img, "fw.bin"))
        item = self._unit()
        self.assertTrue(self.srv.connected.wait(2))
        self.assertEqual((item["firmwareType"], item["fileSize"]), ("main", len(img)))
        data = urllib.request.urlopen(item["filePath"], timeout=5).read()
        self.assertEqual(data, img)
        self.assertTrue(self.srv.downloaded.wait(2))

    def test_the_stock_updater_downloads_an_offer_once(self):
        # The size of fp2-bootstrap.bin in v2.2.0 to v2.7.0 (issue #77), over the real HTTP server.
        img = b"\xe9" + bytes(799727)

        def install(offer):
            self.srv.set_offer(offer)
            url = f"http://127.0.0.1:{self.srv.http_port}/fw/{offer.name}"
            updater = StockUpdater(offer.size)
            flash = updater.run(lambda: urllib.request.urlopen(url, timeout=5).read())
            self.assertEqual(hashlib.md5(flash).hexdigest(), offer.md5)
            self.assertEqual(self.srv.downloads.started, updater.downloads)
            return updater

        with mock.patch.object(server, "pad_image", side_effect=lambda data: data):
            unpadded = install(server.Offer(img, "fw.bin"))
        self.assertEqual((unpadded.downloads, unpadded.progress), (10, [10, 20, 30, 40, 51, 61, 71, 81, 92]))
        padded = install(server.Offer(img, "fw.bin"))
        self.assertEqual((padded.downloads, padded.progress[-1]), (1, 100))

    def test_no_offer_no_push(self):
        query = encrypt(KEYS, b"t=1&sign=x&mac=AABBCCDDEEFF")
        hello = coap.Message(coap.CON, coap.GET, 1, b"\x02" * 8, [(coap.URI_QUERY, query)])
        with socket.create_connection(("127.0.0.1", self.srv.dispatch_port), timeout=5) as s:
            s.sendall(coap.frame(hello))
            s.settimeout(2)
            self.assertEqual(s.recv(10), b"")
        self.assertFalse(self.srv.connected.is_set())

    def test_canary_log(self):
        req = urllib.request.Request(f"http://127.0.0.1:{self.srv.http_port}/log",
                                     data=b"I (1) canary: ready\n", method="POST")
        urllib.request.urlopen(req, timeout=5).read()
        self.assertEqual(self.srv.canary_ip, "127.0.0.1")
        self.assertIn("I (1) canary: ready", self.srv.log_lines)
        self.assertIn("canary: ready", Path(self.tmp.name, "canary.log").read_text())

    def test_offer_rejects_non_images(self):
        with self.assertRaises(ValueError):
            server.Offer(b"not an image", "x.bin")


class PadImageTest(unittest.TestCase):
    def test_every_size_is_downloaded_once_and_fits_the_slot(self):
        slot = bytes(server.MAX_APP + 1)
        padded = 0
        for size in [*range(16, server.MAX_APP, 16 * 509), 799728, 816816, server.MAX_APP - 16, server.MAX_APP]:
            out = server.pad_image(slot[:size])
            updater = StockUpdater(len(out))
            updater.run(lambda: out)
            self.assertEqual(updater.downloads, 1, size)
            self.assertLessEqual(len(out), server.MAX_APP, size)
            self.assertEqual(len(out) % 16, 0, size)
            padded += len(out) != size
        self.assertGreater(padded, 50)

    def test_padding_is_erased_flash_after_a_valid_app(self):
        img = make_image([(0x3F400020, app_desc(b"esphome")), (0x40080000, bytes(32768))])
        offer = server.Offer(img, "fw.bin")
        self.assertGreater(offer.size, len(img))  # an unlucky size
        self.assertEqual(offer.data, img + b"\xff" * (offer.size - len(img)))
        self.assertEqual(offer.md5, hashlib.md5(offer.data).hexdigest())
        self.assertEqual(espimage.inspect(offer.data).project, "esphome")

    def test_a_lucky_size_is_left_alone(self):
        self.assertEqual(server.pad_image(bytes(816816)), bytes(816816))


class NoReverseLookupTest(unittest.TestCase):
    """The servers start without a DNS lookup (issue #63): once the only
    Wi-Fi adapter runs the hotspot, the host's DNS servers can be out of reach
    and a reverse lookup of the hotspot address blocks for minutes, so the FP2
    finds no dispatcher and gives up."""

    def test_no_lookup_at_start(self):
        def blocked(*_args):
            raise AssertionError("DNS lookup while starting the servers")

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch("socket.getfqdn", side_effect=blocked) as fqdn, \
                mock.patch("socket.gethostbyaddr", side_effect=blocked) as byaddr:
            srv = server.Servers(KEYS, advertise="127.0.0.1", host="127.0.0.1", dispatch_port=0, http_port=0,
                                 log_path=Path(tmp, "canary.log"))
            try:
                self.assertFalse(fqdn.called)
                self.assertFalse(byaddr.called)
                # Still serving: the canary's log reaches it.
                req = urllib.request.Request(f"http://127.0.0.1:{srv.http_port}/log", data=b"hi\n", method="POST")
                urllib.request.urlopen(req, timeout=5).read()
                self.assertIn("hi", srv.log_lines)
            finally:
                srv.close()


class ParsingTest(unittest.TestCase):
    def test_nmcli_escapes(self):
        self.assertEqual(nm_fields(r"my\:net:6:80"), ["my:net", "6", "80"])
        self.assertEqual(nm_fields(r"back\\slash::42"), ["back\\slash", "", "42"])

    def test_partition_table(self):
        flash = bytearray(b"\xff" * 0x10000)
        ent = lambda t, st, off, size, label: struct.pack("<HBBII16sI", 0x50AA, t, st, off, size, label, 0)
        flash[0x8000:0x8040] = ent(1, 2, 0x9000, 0x8000, b"nvs") + ent(0, 0x10, 0x20000, 0x200000, b"aqara_fw1")
        flash[0x8040:0x8042] = b"\xeb\xeb"
        parts = backup.parse_partition_table(bytes(flash))
        self.assertEqual([p["label"] for p in parts], ["nvs", "aqara_fw1"])
        self.assertEqual(parts[1]["offset"], 0x20000)


if __name__ == "__main__":
    unittest.main()
