import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from helpers import TEST_IV, TEST_KEY, app_desc, make_image

from fp2migrate import keys

TEST_HASHES = {"KEY_SHA256": hashlib.sha256(TEST_KEY).digest(), "IV_SHA256": hashlib.sha256(TEST_IV).digest()}


def stock_like() -> bytes:
    return make_image([(0x3F400020, app_desc(b"aqara") + b"\x55" * 100 + TEST_KEY + b"\x66" * 7 + TEST_IV)])


@mock.patch.multiple(keys, **TEST_HASHES)
class FindKeysTest(unittest.TestCase):
    def test_found_by_hash(self):
        k = keys.find_keys(stock_like(), "test")
        self.assertEqual((k.key, k.iv), (TEST_KEY, TEST_IV))
        self.assertNotIn(TEST_KEY.hex(), repr(k))

    def test_missing(self):
        with self.assertRaises(keys.KeySourceError):
            keys.find_keys(make_image([(0x3F400020, app_desc())]), "test")

    def test_not_an_image(self):
        with self.assertRaises(keys.KeySourceError):
            keys.find_keys(b"\x00" * 64, "test")

    def test_file_app_and_flash_backup(self):
        with tempfile.TemporaryDirectory() as d:
            app = Path(d, "app.bin")
            app.write_bytes(stock_like())
            self.assertEqual(keys.from_file(app).key, TEST_KEY)
            flash = bytearray(b"\xff" * 0x1000000)
            flash[0x220000:0x220000 + len(stock_like())] = stock_like()
            backup = Path(d, "flash.bin")
            backup.write_bytes(bytes(flash))
            self.assertIn("0x220000", keys.from_file(backup).source)

    def test_cdn_uses_valid_cache(self):
        data = stock_like()
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(keys, "STOCK_CDN_MD5", hashlib.md5(data).hexdigest()), \
                mock.patch("urllib.request.urlopen") as urlopen:
            Path(d, f"stock-{hashlib.md5(data).hexdigest()}.bin").write_bytes(data)
            self.assertEqual(keys.from_cdn(Path(d), progress=lambda *_: None).iv, TEST_IV)
            urlopen.assert_not_called()

    def test_cdn_rejects_other_file(self):
        fake = mock.MagicMock()
        fake.__enter__.return_value.read.return_value = b"not the app"
        with tempfile.TemporaryDirectory() as d, mock.patch("urllib.request.urlopen", return_value=fake):
            with self.assertRaisesRegex(keys.KeySourceError, "different file"):
                keys.from_cdn(Path(d), progress=lambda *_: None)


@mock.patch.multiple(keys, **TEST_HASHES)
class CacheTest(unittest.TestCase):
    """The cache is only a convenience: a run that has the key never stops on it."""

    def test_account_copy_cache_unwritable(self):
        with tempfile.TemporaryDirectory() as d:
            not_a_dir = Path(d, "cache")
            not_a_dir.write_bytes(b"")  # mkdir and the write both fail
            self.assertEqual(keys.from_bytes(stock_like(), "Aqara account", not_a_dir).key, TEST_KEY)

    def test_account_copy_already_cached_read_only(self):
        # The laptop case: a cache left by an earlier sudo run, read-only to the user.
        data = stock_like()
        with tempfile.TemporaryDirectory() as d:
            cache = Path(d, "cache")
            cache.mkdir()
            cached = cache / f"stock-{hashlib.md5(data).hexdigest()}.bin"
            cached.write_bytes(data)
            cached.chmod(0o444)
            cache.chmod(0o555)
            try:
                with mock.patch.object(Path, "write_bytes", side_effect=AssertionError("rewrote the cache")):
                    self.assertEqual(keys.from_bytes(data, "Aqara account", cache).iv, TEST_IV)
            finally:
                cache.chmod(0o755)

    def test_cdn_download_cache_unwritable(self):
        data = stock_like()
        fake = mock.MagicMock()
        fake.__enter__.return_value.read.return_value = data
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(keys, "STOCK_CDN_MD5", hashlib.md5(data).hexdigest()), \
                mock.patch("urllib.request.urlopen", return_value=fake):
            not_a_dir = Path(d, "cache")
            not_a_dir.write_bytes(b"")
            self.assertEqual(keys.from_cdn(not_a_dir, progress=lambda *_: None).key, TEST_KEY)


class RealHashesTest(unittest.TestCase):
    def test_hashes_are_not_the_test_values(self):
        self.assertEqual(len(keys.KEY_SHA256), 32)
        self.assertNotEqual(keys.KEY_SHA256, keys.IV_SHA256)


if __name__ == "__main__":
    unittest.main()
