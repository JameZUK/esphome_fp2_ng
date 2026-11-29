import hashlib
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from helpers import app_desc, make_image

from fp2migrate import payloads

CANARY = make_image([(0x3F400020, app_desc(b"fp2_backup_canary", b"0.3"))])
BOOTSTRAP = make_image([(0x3F400020, app_desc(b"fp2-bootstrap", b"2026.11.1"))])


def http_error(url: str, code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, code, "error", {}, io.BytesIO(b""))


class FakeGitHub:
    """urlopen stand-in: serves the given files by name and 404s the rest."""

    def __init__(self, files: dict[str, bytes]):
        self.files = files
        self.fetched: list[str] = []

    def __call__(self, req, timeout=None):
        url = req if isinstance(req, str) else req.full_url
        name = url.rsplit("/", 1)[-1]
        self.fetched.append(name)
        if name not in self.files:
            raise http_error(url, 404)
        resp = mock.MagicMock()
        resp.__enter__.return_value.read.side_effect = lambda n=-1: self.files[name]
        return resp


def release_files(**override) -> dict[str, bytes]:
    files = {"fp2-backup-canary.bin": CANARY, "fp2-bootstrap.bin": BOOTSTRAP}
    manifest = {kind: {"sha256": hashlib.sha256(files[name]).hexdigest()} for kind, name in payloads.FILES.items()}
    files["payloads.json"] = json.dumps(manifest).encode()
    files.update(override)
    return files


class ReleaseTest(unittest.TestCase):
    def load(self, gh: FakeGitHub, release: str = "v2.2.0") -> dict[str, bytes]:
        with tempfile.TemporaryDirectory() as d, mock.patch("urllib.request.urlopen", gh):
            return payloads.load(release, None, Path(d), say=lambda *_: None)

    def test_release_without_payloads_says_so(self):
        with self.assertRaises(payloads.PayloadError) as cm:
            self.load(FakeGitHub({}), "v2.1.3")
        msg = str(cm.exception)
        self.assertIn("release v2.1.3 has no fp2-migrate payloads", msg)
        self.assertIn("--payload-dir", msg)
        self.assertNotIn("HTTP Error", msg)

    def test_other_http_errors_are_reported_as_they_are(self):
        def fail(req, timeout=None):
            raise http_error("https://github.com/x", 503)
        with tempfile.TemporaryDirectory() as d, mock.patch("urllib.request.urlopen", fail):
            with self.assertRaisesRegex(payloads.PayloadError, "can't download .*503"):
                payloads.load("v2.2.0", None, Path(d), say=lambda *_: None)

    def test_downloads_and_checks(self):
        out = self.load(FakeGitHub(release_files()))
        self.assertEqual(out, {"canary": CANARY, "bootstrap": BOOTSTRAP})

    def test_cached_copies_are_reused(self):
        gh = FakeGitHub(release_files())
        with tempfile.TemporaryDirectory() as d, mock.patch("urllib.request.urlopen", gh):
            payloads.load("v2.2.0", None, Path(d), say=lambda *_: None)
            gh.fetched.clear()
            payloads.load("v2.2.0", None, Path(d), say=lambda *_: None)
        self.assertEqual(gh.fetched, ["payloads.json"])

    def test_tampered_payload_refused(self):
        with self.assertRaisesRegex(payloads.PayloadError, "doesn't match payloads.json"):
            self.load(FakeGitHub(release_files(**{"fp2-bootstrap.bin": CANARY})))

    def test_bad_manifest_refused(self):
        for bad in (b"not json", b"{}", json.dumps({"canary": {"sha256": 1}, "bootstrap": {}}).encode()):
            with self.subTest(bad=bad), self.assertRaisesRegex(payloads.PayloadError, "isn't valid"):
                self.load(FakeGitHub(release_files(**{"payloads.json": bad})))


class AvailableTest(unittest.TestCase):
    def test_states(self):
        with mock.patch("urllib.request.urlopen", FakeGitHub(release_files())):
            self.assertTrue(payloads.available("v2.2.0"))
        with mock.patch("urllib.request.urlopen", FakeGitHub({})):
            self.assertFalse(payloads.available("v2.1.3"))
        with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("offline")):
            self.assertIsNone(payloads.available("v2.2.0"))


class PayloadDirTest(unittest.TestCase):
    def test_missing_file_named(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "fp2-backup-canary.bin").write_bytes(CANARY)
            with self.assertRaisesRegex(payloads.PayloadError, "fp2-bootstrap.bin is missing"):
                payloads.load("v2.2.0", Path(d), Path(d), say=lambda *_: None)

    def test_local_builds_used(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "fp2-backup-canary.bin").write_bytes(CANARY)
            Path(d, "fp2-bootstrap.bin").write_bytes(BOOTSTRAP)
            self.assertEqual(payloads.load("v2.2.0", Path(d), Path(d), say=lambda *_: None)["bootstrap"], BOOTSTRAP)


if __name__ == "__main__":
    unittest.main()
