import tempfile
import unittest
from pathlib import Path
from unittest import mock

from helpers import app_desc, make_image

from fp2migrate import flows
from fp2migrate.keys import SharedKeys
from fp2migrate.net import NetError
from fp2migrate.server import Downloads


class BootstrapHotspotTest(unittest.TestCase):
    def test_missing_hotspot_explains_saved_wifi(self):
        wifi = mock.MagicMock()
        wifi.wait_for.side_effect = NetError("no network matching ^fp2-migrate-setup$ within 120 s")
        wifi.fresh_scan.return_value = [("home", 1, 60), ("lumi-motion-agl001_miapBBBB", 1, 60)]  # another FP2
        self.migrate(wifi, "ran ESPHome before.*joined the Wi-Fi")

    def test_back_in_setup_mode_is_recognised(self):
        wifi = mock.MagicMock()
        wifi.wait_for.side_effect = NetError("no network matching ^fp2-migrate-setup$ within 120 s")
        wifi.fresh_scan.return_value = [("home", 1, 60), ("lumi-motion-agl001_miapAAAA", 1, 60)]
        self.migrate(wifi, "back in setup mode .*miapAAAA.*still runs its old firmware")
        # Only after the full wait: the first scans can still list the hotspot from before the pairing.
        wifi.wait_for.assert_called_once_with("^fp2-migrate-setup$", 120)

    def migrate(self, wifi, error):
        with tempfile.TemporaryDirectory() as d:
            s = flows.Session(wifi, SharedKeys(bytes(16), bytes(16), "test"), Path(d), say=lambda *_: None)
            s.setup_ssid = "lumi-motion-agl001_miapAAAA"
            with mock.patch.object(flows.Session, "deliver"), self.assertRaisesRegex(flows.FlowError, error):
                s.migrate(make_image([(0x3F400020, app_desc(b"esphome"))]), "fp2-bootstrap.bin", None, None,
                          bootstrap=True)


class JoinTest(unittest.TestCase):
    """Joining one of the FP2's hotspots is tried again: one failed try says little."""

    def session(self, wifi, d):
        self.said = []
        return flows.Session(wifi, SharedKeys(bytes(16), bytes(16), "test"), Path(d), say=self.said.append, join_pause=0)

    def bootstrap(self, wifi):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(flows.Session, "deliver"):
            self.session(wifi, d).migrate(make_image([(0x3F400020, app_desc(b"esphome"))]), "fp2-bootstrap.bin",
                                          "home", "secret", bootstrap=True)

    def test_bootstrap_joined_at_the_fourth_try(self):
        wifi = mock.MagicMock()
        wifi.join.side_effect = [NetError("ESP_FAIL")] * 3 + [("10.0.0.2", "10.0.0.1")]
        wifi.http_connection.return_value.getresponse.return_value.status = 200
        wifi.fresh_scan.return_value = [("home", 1, 60)]
        self.bootstrap(wifi)
        self.assertEqual(wifi.join.call_count, 4)
        self.assertEqual(sum("trying again" in s for s in self.said), 3)
        self.assertIn("The FP2 joined home (its setup hotspot closed).", self.said)

    def test_bootstrap_never_joined_says_what_is_left(self):
        wifi = mock.MagicMock()
        wifi.join.side_effect = NetError("ESP_FAIL")
        with self.assertRaisesRegex(flows.FlowError, "only the Wi-Fi step is left: join fp2-migrate-setup from a phone"):
            self.bootstrap(wifi)
        self.assertEqual(wifi.join.call_count, flows.JOIN_TRIES)
        wifi.http_connection.assert_not_called()

    def test_setup_hotspot_joined_at_the_second_try(self):
        wifi = mock.MagicMock()
        wifi.join.side_effect = [NetError("ESP_FAIL"), ("10.0.0.2", "10.0.0.1")]
        reply = {"result": "ok", "model": "m", "mac": "a"}
        with tempfile.TemporaryDirectory() as d, mock.patch.object(flows, "send_pairing", return_value=reply):
            self.session(wifi, d).pair("lumi-motion-agl001_miapAAAA")
        self.assertEqual(wifi.join.call_count, 2)

    def test_setup_hotspot_never_joined(self):
        wifi = mock.MagicMock()
        wifi.join.side_effect = NetError("ESP_FAIL")
        with tempfile.TemporaryDirectory() as d, self.assertRaisesRegex(flows.FlowError, "couldn't join lumi"):
            self.session(wifi, d).pair("lumi-motion-agl001_miapAAAA")
        self.assertEqual(wifi.join.call_count, flows.JOIN_TRIES)


class LeaveHotspotTest(unittest.TestCase):
    """deliver() waits for the FP2 to leave the hotspot after the download."""

    def deliver(self, stations, downloads=None):
        wifi = mock.MagicMock()
        wifi.stations.side_effect = stations
        if downloads is None:
            downloads = Downloads()
            downloads.finish(downloads.begin())
        wifi.create_servers.return_value.downloads = downloads
        self.said = []
        with tempfile.TemporaryDirectory() as d:
            s = flows.Session(wifi, SharedKeys(bytes(16), bytes(16), "test"), Path(d), say=self.said.append,
                              post_leave_delay=0, station_poll_interval=0)
            s.deliver(mock.MagicMock(name="offer"))
        return wifi.stations.call_count

    def test_repeated_downloads_are_reported(self):
        downloads = Downloads()
        downloads.finish(downloads.begin())
        polls = iter([1, 1, 2, 2, 3, None])  # downloads started by each poll; then it has left

        def stations():
            want = next(polls)
            while want and downloads.started < want:
                downloads.finish(downloads.begin())
            return ["54:ef:44:aa:bb:cc"] if want else []

        self.deliver(stations, downloads)
        self.assertEqual([line[:48] for line in self.said if "again" in line],
                         ["The FP2 is downloading it again (download 2): the"[:48],
                          "The FP2 is downloading it again (download 3): the"[:48]])

    def test_leaving_during_a_download_means_it_gave_up(self):
        downloads = Downloads()
        downloads.finish(downloads.begin())
        downloads.begin()
        with self.assertRaisesRegex(flows.FlowError, "left during download 2, so it didn't install"):
            self.deliver([[]], downloads)
        self.assertNotIn("rebooting", " ".join(self.said))

    def test_a_broken_first_download_doesnt_count_once_a_later_one_finished(self):
        downloads = Downloads()
        downloads.begin()
        downloads.finish(downloads.begin())
        self.deliver([[]], downloads)
        self.assertIn("rebooting", " ".join(self.said))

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
