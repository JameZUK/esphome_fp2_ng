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


class LeaveHotspotTest(unittest.TestCase):
    """deliver() waits for the FP2 to leave the hotspot after the download."""

    def deliver(self, stations):
        wifi = mock.MagicMock()
        wifi.stations.side_effect = stations
        with tempfile.TemporaryDirectory() as d:
            s = flows.Session(wifi, SharedKeys(bytes(16), bytes(16), "test"), Path(d), say=lambda *_: None,
                              post_leave_delay=0, station_poll_interval=0)
            s.deliver(mock.MagicMock(name="offer"))
        return wifi.stations.call_count

    def test_the_canary_back_quickly_still_counts_as_left(self):
        # On, gone, then the canary back on: the second listing settles it. Asking again after
        # it (as before) found the canary and reported the FP2 as never having left.
        self.assertEqual(self.deliver([["54:ef:44:aa:bb:cc"], [], ["54:ef:44:aa:bb:cc"]]), 2)

    def test_never_leaving_stops_after_3_minutes(self):
        clock = iter(range(0, 1000, 60))  # each reading of the clock is a minute later
        with mock.patch.object(flows.time, "monotonic", side_effect=lambda: next(clock)), \
                self.assertRaisesRegex(flows.FlowError, "still on the hotspot 3 minutes"):
            self.deliver(lambda: ["54:ef:44:aa:bb:cc"])


if __name__ == "__main__":
    unittest.main()
