import hashlib
import struct
import unittest
import zlib
from unittest import mock

from helpers import TEST_IV, TEST_KEY, app_desc, make_image

from fp2migrate import keys, stock

TEST_HASHES = {"KEY_SHA256": hashlib.sha256(TEST_KEY).digest(), "IV_SHA256": hashlib.sha256(TEST_IV).digest()}
FW1, FW2 = 0x20000, 0x220000


def stock_app(version: bytes = b"1.3.6") -> bytes:
    return make_image([(0x3F400020, app_desc(b"aqara", version) + b"\x55" * 64 + TEST_KEY + b"\x66" * 7 + TEST_IV)])


def other_app(project: bytes) -> bytes:
    return make_image([(0x3F400020, app_desc(project) + b"\x11" * 64)])


def table_entry(label: bytes, ptype: int, subtype: int, offset: int, size: int) -> bytes:
    return struct.pack("<HBBII", stock.TABLE_MAGIC, ptype, subtype, offset, size) + label.ljust(16, b"\0") + bytes(4)


def otadata_entry(seq: int) -> bytes:
    return struct.pack("<I20xII", seq, 0, zlib.crc32(struct.pack("<I", seq), 0xFFFFFFFF))


def flash(fw1: bytes = b"", fw2: bytes = b"", seq: int | None = None) -> bytes:
    """A 16 MB flash laid out like a stock FP2 (stock partition table)."""
    f = bytearray(b"\xff" * stock.FLASH_SIZE)
    table = b"".join([
        table_entry(b"nvs", 1, 2, 0x9000, 0x8000),
        table_entry(b"otadata", 1, 0, 0x11000, 0x2000),
        table_entry(b"phy_init", 1, 1, 0x13000, 0x1000),
        table_entry(b"aqara_fw1", 0, 0x10, FW1, 0x200000),
        table_entry(b"aqara_fw2", 0, 0x11, FW2, 0x200000),
        table_entry(b"fctry", 1, 0xFE, 0x833000, 0x6000),
    ])
    f[0x8000:0x8000 + len(table)] = table
    if seq is not None:
        f[0x11000:0x11000 + 32] = otadata_entry(seq)
    f[FW1:FW1 + len(fw1)] = fw1
    f[FW2:FW2 + len(fw2)] = fw2
    return bytes(f)


@mock.patch.multiple(keys, **TEST_HASHES)
class StockAppTest(unittest.TestCase):
    def test_app_image_is_trimmed(self):
        img = stock_app()
        app = stock.from_bytes(img + b"\xff" * 4096, "dump")  # a partition dump has erased flash after it
        self.assertEqual(app.image, img)
        self.assertEqual((app.info.project, app.info.version), ("aqara", "1.3.6"))

    def test_esphome_image_refused(self):
        with self.assertRaisesRegex(stock.StockImageError, "project 'esphome'"):
            stock.from_bytes(other_app(b"esphome"), "firmware.ota.bin")

    def test_aqara_project_without_fp2_key_refused(self):
        img = make_image([(0x3F400020, app_desc(b"aqara") + b"\x11" * 64)])
        with self.assertRaisesRegex(stock.StockImageError, "FP2's stock app"):
            stock.from_bytes(img, "other.bin")

    def test_damaged_image_refused(self):
        img = bytearray(stock_app())
        img[200] ^= 1
        with self.assertRaises(stock.StockImageError):
            stock.from_bytes(bytes(img), "bad.bin")

    def test_partitions_and_boot_slot(self):
        f = flash(stock_app(), other_app(b"fp2_backup_canary"), seq=2)
        parts = stock.partitions(f)
        self.assertEqual([p.label for p in parts], ["nvs", "otadata", "phy_init", "aqara_fw1", "aqara_fw2", "fctry"])
        self.assertEqual(stock.boot_slot(f, parts), 1)  # ota_seq 2 selects the second slot
        self.assertEqual(stock.boot_slot(flash(seq=1), parts), 0)
        self.assertIsNone(stock.boot_slot(flash(), parts))  # erased otadata

    def test_bad_otadata_crc_ignored(self):
        f = bytearray(flash(seq=2))
        f[0x11000 + 28] ^= 0xFF
        self.assertIsNone(stock.boot_slot(bytes(f), stock.partitions(bytes(f))))

    def test_backup_with_canary_booted_gives_the_stock_slot(self):
        # An fp2-migrate backup keeps otadata as found: it points at the canary.
        app = stock.from_bytes(flash(stock_app(), other_app(b"fp2_backup_canary"), seq=2), "flash.bin")
        self.assertIn("aqara_fw1", app.source)

    def test_backup_prefers_the_booted_stock_slot(self):
        app = stock.from_bytes(flash(stock_app(b"1.3.2"), stock_app(b"1.3.3"), seq=2), "flash.bin")
        self.assertEqual(app.info.version, "1.3.3")
        self.assertIn("aqara_fw2", app.source)

    def test_backup_without_stock_app(self):
        with self.assertRaisesRegex(stock.StockImageError, "no stock app"):
            stock.from_bytes(flash(other_app(b"esphome"), b""), "flash.bin")

    def test_neither(self):
        with self.assertRaisesRegex(stock.StockImageError, "neither"):
            stock.from_bytes(b"\x00" * 100, "x.bin")


if __name__ == "__main__":
    unittest.main()
