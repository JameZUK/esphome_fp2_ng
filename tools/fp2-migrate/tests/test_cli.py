import os
import signal
import subprocess
import sys
import textwrap
import unittest
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
