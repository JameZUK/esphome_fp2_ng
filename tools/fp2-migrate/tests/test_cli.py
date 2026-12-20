import os
import signal
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipIf(os.name == "nt", "POSIX signals only")
class SignalTest(unittest.TestCase):
    def _run(self, sig: int) -> str:
        code = textwrap.dedent(f"""
            import os, signal, time
            from fp2migrate.cli import install_signal_handlers
            install_signal_handlers()
            try:
                os.kill(os.getpid(), {int(sig)})
                time.sleep(5)
                print("no interrupt")
            except KeyboardInterrupt:
                print("cleanup ran")
        """)
        # Start it with SIGINT ignored, as a background job of a non-interactive shell is.
        r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=20,
                           preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_IGN))
        return r.stdout.strip()

    def test_sigterm_sighup_sigint_reach_cleanup(self):
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            with self.subTest(sig=sig):
                self.assertEqual(self._run(sig), "cleanup ran")


class HelpTest(unittest.TestCase):
    def test_help_and_version(self):
        env = {**os.environ, "PYTHONPATH": str(ROOT)}
        out = subprocess.run([sys.executable, "-m", "fp2migrate", "--version"], cwd=ROOT, env=env,
                             capture_output=True, text=True, timeout=20).stdout
        self.assertIn("fp2-migrate", out)


class DoctorTest(unittest.TestCase):
    """doctor reports a release without payloads (the rest of the machine mocked as fine)."""

    def run_doctor(self, found):
        import contextlib
        import io
        from unittest import mock

        sys.path.insert(0, str(ROOT))
        from fp2migrate import cli, payloads
        out = io.StringIO()
        with mock.patch("os.geteuid", return_value=0), \
                mock.patch.object(cli.shutil, "which", return_value="/usr/bin/x"), \
                mock.patch.object(cli, "sh", return_value="running"), \
                mock.patch.object(cli, "wifi_devices", return_value=[]), \
                mock.patch.object(payloads, "available", return_value=found), \
                contextlib.redirect_stdout(out):
            code = cli.main(["--release", "v2.1.3", "doctor"])
        return code, out.getvalue()

    def test_missing_payloads_fail(self):
        code, out = self.run_doctor(False)
        self.assertEqual(code, 1)
        self.assertIn("FAIL  release v2.1.3 has no fp2-migrate payloads", out)

    def test_offline_is_only_a_note(self):
        _, out = self.run_doctor(None)
        self.assertIn("note  couldn't reach GitHub", out)


if __name__ == "__main__":
    unittest.main()


@unittest.skipIf(os.name == "nt", "POSIX ownership only")
class GiveBackCacheTest(unittest.TestCase):
    def test_cache_goes_back_to_the_sudo_user(self):
        from fp2migrate import cli
        with tempfile.TemporaryDirectory() as d:
            cache = Path(d, ".cache", "fp2-migrate")
            (cache / "v2.5.1").mkdir(parents=True)
            (cache / "stock-x.bin").write_bytes(b"x")
            with mock.patch.object(cli, "_cache_dir", return_value=cache), \
                    mock.patch.dict(os.environ, {"SUDO_UID": "1000", "SUDO_GID": "1000"}), \
                    mock.patch("os.chown") as chown:
                cli._give_back_cache()
            owned = {Path(c.args[0]) for c in chown.call_args_list}
            self.assertEqual(owned, {cache, cache / "v2.5.1", cache / "stock-x.bin"})

    def test_nothing_without_sudo(self):
        from fp2migrate import cli
        env = {k: v for k, v in os.environ.items() if k not in ("SUDO_UID", "SUDO_GID")}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch("os.chown") as chown:
            cli._give_back_cache()
        chown.assert_not_called()


class RestoreStockTest(unittest.TestCase):
    """restore-stock end to end against a fake ESPHome OTA device."""

    def test_sends_the_stock_app(self):
        import hashlib

        from test_esphome_ota import FakeDevice
        from test_stock import TEST_HASHES, stock_app

        from fp2migrate import cli, keys
        dev = FakeDevice()
        dev.start()
        with tempfile.TemporaryDirectory() as d, mock.patch.multiple(keys, **TEST_HASHES), \
                mock.patch.object(cli, "_port_open", return_value=False), mock.patch("time.sleep"):
            img = Path(d, "aqara_fw1.bin")
            img.write_bytes(stock_app() + b"\xff" * 8192)  # a partition dump
            rc = cli.main(["--yes", "--stock-image", str(img), "restore-stock", "127.0.0.1",
                           "--port", str(dev.port)])
        dev.join(5)
        self.assertIsNone(dev.error)
        self.assertEqual(rc, 0)
        self.assertEqual(hashlib.md5(dev.received).hexdigest(), hashlib.md5(stock_app()).hexdigest())

    def test_refuses_an_esphome_image(self):
        from test_stock import other_app

        from fp2migrate import cli
        with tempfile.TemporaryDirectory() as d:
            img = Path(d, "firmware.ota.bin")
            img.write_bytes(other_app(b"esphome"))
            self.assertEqual(cli.main(["--yes", "--stock-image", str(img), "restore-stock", "127.0.0.1"]), 1)


class OptionPlacementTest(unittest.TestCase):
    """Global options work before or after the command, as the tool's own hints suggest them."""

    def parse(self, argv):
        from fp2migrate import cli
        return cli.build_parser().parse_args(argv)

    def test_global_options_after_the_command(self):
        ns = self.parse(["restore-stock", "192.168.1.50", "--stock-image", "app.bin", "--yes"])
        self.assertEqual((ns.cmd, ns.host, ns.stock_image, ns.yes), ("restore-stock", "192.168.1.50", "app.bin", True))
        ns = self.parse(["run", "--interface", "wlan1", "-v", "--wifi-ssid", "Home"])
        self.assertEqual((ns.interface, ns.verbose, ns.wifi_ssid), ("wlan1", True, "Home"))
        ns = self.parse(["doctor", "--release", "v9.9.9", "--payload-dir", "out"])
        self.assertEqual((ns.release, ns.payload_dir), ("v9.9.9", "out"))
        ns = self.parse(["key", "--aqara-login", "--region", "US"])
        self.assertEqual((ns.aqara_login, ns.region), (True, "US"))

    def test_before_the_command_unchanged(self):
        from fp2migrate import __version__
        ns = self.parse(["--stock-image", "app.bin", "-y", "restore-stock", "h"])
        self.assertEqual((ns.stock_image, ns.yes, ns.port), ("app.bin", True, 3232))
        ns = self.parse(["--esp32-port", "auto", "run"])
        self.assertEqual((ns.esp32_port, ns.esp32_baud, ns.release), ("auto", 460800, f"v{__version__}"))
        ns = self.parse(["run"])
        self.assertEqual((ns.stock_image, ns.aqara_login, ns.interface, ns.yes, ns.verbose, ns.region),
                         (None, False, None, False, False, "EU"))

    def test_after_wins_over_before(self):
        ns = self.parse(["--esp32-baud", "115200", "run", "--esp32-baud", "230400"])
        self.assertEqual(ns.esp32_baud, 230400)

    def test_stock_image_and_aqara_login_still_exclusive_across_positions(self):
        from fp2migrate import cli
        with mock.patch("sys.stderr"), self.assertRaises(SystemExit) as cm:
            cli.main(["--stock-image", "app.bin", "key", "--aqara-login"])
        self.assertEqual(cm.exception.code, 2)


class NotLinuxTest(unittest.TestCase):
    """Without --esp32-port on macOS or Windows, say to use an ESP32 board (not "root for NetworkManager")."""

    def test_points_to_esp32_port(self):
        from fp2migrate import cli
        for plat in ("darwin", "win32"):
            with self.subTest(plat):
                with mock.patch.object(cli.sys, "platform", plat), \
                        mock.patch.object(cli.os, "execvp") as execvp, self.assertRaises(SystemExit) as cm:
                    cli.main(["doctor"])
                self.assertIn("--esp32-port", str(cm.exception.code))
                execvp.assert_not_called()

