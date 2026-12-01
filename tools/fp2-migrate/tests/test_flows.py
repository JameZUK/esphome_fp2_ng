import tempfile
import unittest
from pathlib import Path
from unittest import mock

from helpers import app_desc, make_image

from fp2migrate import flows
from fp2migrate.keys import SharedKeys
from fp2migrate.net import NetError


class BootstrapHotspotTest(unittest.TestCase):
    def test_missing_hotspot_explains_saved_wifi(self):
        wifi = mock.MagicMock()
        wifi.wait_for.side_effect = NetError("no network matching ^fp2-migrate-setup$ within 120 s")
        with tempfile.TemporaryDirectory() as d:
            s = flows.Session(wifi, SharedKeys(bytes(16), bytes(16), "test"), Path(d), say=lambda *_: None)
            with mock.patch.object(flows.Session, "deliver"), \
                    self.assertRaisesRegex(flows.FlowError, "ran ESPHome before.*joined the Wi-Fi"):
                s.migrate(make_image([(0x3F400020, app_desc(b"esphome"))]), "fp2-bootstrap.bin", None, None,
                          bootstrap=True)


if __name__ == "__main__":
    unittest.main()
