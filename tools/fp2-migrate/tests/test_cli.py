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
