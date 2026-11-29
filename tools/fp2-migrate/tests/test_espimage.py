import hashlib
import unittest

from helpers import app_desc, canary_settings, make_image

from fp2migrate import espimage


class InspectTest(unittest.TestCase):
    def test_valid_image(self):
        img = make_image([(0x3F400020, app_desc(b"fp2_backup_canary", b"0.3")), (0x40080000, b"\x01" * 64)])
        info = espimage.inspect(img)
        self.assertEqual((info.project, info.version, info.spi_mode, info.flash_size), ("fp2_backup_canary", "0.3", "DIO", "16 MB"))
        self.assertEqual(info.warnings(), [])

    def test_corruption_is_caught(self):
        img = bytearray(make_image([(0x3F400020, app_desc()), (0x40080000, b"\x01" * 64)]))
        img[300] ^= 1
        with self.assertRaisesRegex(espimage.ImageError, "checksum"):
            espimage.inspect(bytes(img))

    def test_hash_is_checked(self):
        img = bytearray(make_image([(0x3F400020, app_desc())]))
        img[-1] ^= 1
        with self.assertRaisesRegex(espimage.ImageError, "SHA-256"):
            espimage.inspect(bytes(img))

    def test_wrong_chip_and_revision(self):
        with self.assertRaisesRegex(espimage.ImageError, "chip id"):
            espimage.inspect(make_image([(0x3F400020, app_desc())], chip_id=9))
        with self.assertRaisesRegex(espimage.ImageError, "rev 1.1"):
            espimage.inspect(make_image([(0x3F400020, app_desc())], min_rev=300))

    def test_flash_settings_warn(self):
        info = espimage.inspect(make_image([(0x3F400020, app_desc())], spi=0, size_freq=0x2F))
        self.assertEqual(len(info.warnings()), 2)

    def test_too_big(self):
        with self.assertRaisesRegex(espimage.ImageError, "2 MB"):
            espimage.inspect(make_image([(0x3F400020, app_desc() + bytes(0x200000))]))

    def test_resign_is_identity_on_a_good_image(self):
        img = make_image([(0x3F400020, app_desc()), (0x40080000, b"\x02" * 33)])
        self.assertEqual(espimage.resign(img), img)


class PatchCanaryTest(unittest.TestCase):
    def setUp(self):
        self.img = make_image([(0x3F400020, app_desc() + canary_settings()), (0x40080000, b"\x03" * 40)])

    def test_patch_and_resign(self):
        out = espimage.patch_canary(self.img, "fp2-migrate-ab12", "secretpassword1")
        espimage.inspect(out)  # checksum and hash are valid again
        at = out.find(espimage.CANARY_MAGIC) + 16
        self.assertEqual(out[at:at + 33].rstrip(b"\0"), b"fp2-migrate-ab12")
        self.assertEqual(out[at + 33:at + 98].rstrip(b"\0"), b"secretpassword1")
        self.assertEqual(len(out), len(self.img))

    def test_bad_values(self):
        for ssid, psk in (("", "x" * 10), ("x" * 33, "x" * 10), ("ok", "short"), ("ok", "x" * 65)):
            with self.assertRaises(espimage.ImageError):
                espimage.patch_canary(self.img, ssid, psk)

    def test_not_a_canary(self):
        with self.assertRaisesRegex(espimage.ImageError, "not a backup canary"):
            espimage.patch_canary(make_image([(0x3F400020, app_desc())]), "ssid", "password123")

    def test_two_blocks_refused(self):
        img = make_image([(0x3F400020, app_desc() + canary_settings() + canary_settings())])
        with self.assertRaisesRegex(espimage.ImageError, "repeated"):
            espimage.patch_canary(img, "ssid", "password123")

    def test_open_network(self):
        out = espimage.patch_canary(self.img, "open-net", "")
        self.assertEqual(hashlib.sha256(out[:-32]).digest(), out[-32:])


if __name__ == "__main__":
    unittest.main()
