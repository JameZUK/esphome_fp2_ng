"""Full simulated end-to-end Aqara FP2 migration tests over FakeESP32SerialBridge.

Exercises the complete binary serial wire protocol, credit-based TCP flow
control, 16 MB chunked flash backup + SHA-256 verification + partition split,
canary reboot, bootstrap delivery, captive-portal Wi-Fi provisioning, `backup`,
`doctor --esp32-port`, and `Ctrl-C` cleanup.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fake_bridge import FakeESP32SerialBridge
from helpers import (
    TEST_HASHES,
    TEST_IV,
    TEST_KEY,
    make_bootstrap_image,
    make_canary_image,
    make_stock_app,
    make_stock_flash_16mb,
)

from fp2migrate import cli, keys, server
from fp2migrate.bridge_net import ESP32Wifi
from fp2migrate.bridge_transport import BridgeTransport
from fp2migrate.flows import FlowError, Session

TEST_KEYS = keys.SharedKeys(TEST_KEY, TEST_IV, "test")


class BridgeE2ETest(unittest.TestCase):
    def test_full_end_to_end_migration_with_16mb_flash_backup(self):
        """Simulates a complete `run`: setup -> pair -> canary -> 16 MB flash dump -> reboot -> pair -> bootstrap -> Wi-Fi."""
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            flash_16mb = make_stock_flash_16mb()
            self.assertEqual(len(flash_16mb), 16 * 1024 * 1024)
            canary_bin = make_canary_image(extra_bytes=24576)
            bootstrap_bin = make_bootstrap_image(extra_bytes=32768)

            bridge = FakeESP32SerialBridge(TEST_KEYS, flash_16mb, esp_rx_window=8192)
            transport = BridgeTransport(bridge.serial_handle)
            logs: list[str] = []

            with ESP32Wifi(transport, say=logs.append, target_baud=921600) as wifi:
                self.assertIsNotNone(wifi.info)
                assert wifi.info is not None
                self.assertEqual(wifi.info.baud, 921600)

                session = Session(
                    wifi, TEST_KEYS, tmp_path, say=logs.append,
                    post_leave_delay=0.05, station_poll_interval=0.02,
                )
                try:
                    setup_ssid_1 = session.wait_setup(timeout=10.0)
                    self.assertEqual(setup_ssid_1, FakeESP32SerialBridge.FP2_SETUP_SSID)
                    session.pair(setup_ssid_1)
                    session.backup(canary_bin, tmp_path / "backup")
                    self.assertTrue(bridge.fp2_canary_rebooted)

                    setup_ssid_2 = session.wait_setup(timeout=10.0)
                    self.assertEqual(setup_ssid_2, FakeESP32SerialBridge.FP2_SETUP_SSID)
                    session.pair(setup_ssid_2)
                    session.migrate(bootstrap_bin, "fp2-bootstrap.bin", "MyHomeWiFi", "SuperSecretPass!", bootstrap=True)
                finally:
                    session.close()

            backup_dir = tmp_path / "backup"
            saved_flash = (backup_dir / "flash.bin").read_bytes()
            self.assertEqual(len(saved_flash), 16 * 1024 * 1024)
            self.assertEqual(hashlib.sha256(saved_flash).hexdigest(), bridge.flash_sha256)

            manifest = json.loads((backup_dir / "manifest.json").read_text())
            self.assertEqual(manifest["flash_sha256"], bridge.flash_sha256)
            self.assertEqual(manifest["size"], 16 * 1024 * 1024)
            labels = {r["label"] for r in manifest["regions"]}
            self.assertTrue({"bootloader", "partition-table", "nvs", "otadata", "aqara_fw1", "aqara_fw2", "fctry"} <= labels)

            fctry_file = backup_dir / "partitions" / "0833000-fctry.bin"
            self.assertTrue(fctry_file.exists())
            self.assertTrue(fctry_file.read_bytes().startswith(b"FCTRY-HOMEKIT-CALIBRATION-DATA"))

            canary_log = (tmp_path / "canary.log").read_text()
            self.assertIn("canary: ready", canary_log)
            self.assertEqual(len(bridge.fp2_downloaded_images), 2)
            self.assertEqual(bridge.fp2_download_counts, [1, 1])
            self.assertEqual(bridge.fp2_provisioned_wifi, ("MyHomeWiFi", "SuperSecretPass!"))
            self.assertEqual(bridge.fp2_state, "JOINED_USER_WIFI")
            self.assertIsNone(bridge.ap_ssid)
            self.assertGreaterEqual(bridge.reset_count, 2)

    def test_fp2_giving_up_during_a_repeated_download_is_reported(self):
        """Issue #77: the updater downloads an unpadded image over and over until the FP2 gives up on the
        pairing. The tool called that "rebooting into the new image"; it must say what happened instead."""
        with tempfile.TemporaryDirectory() as td:
            bridge = FakeESP32SerialBridge(TEST_KEYS, make_stock_flash_16mb(), esp_rx_window=8192)
            bridge.fp2_gives_up_in_download = 3
            logs: list[str] = []
            with ESP32Wifi(BridgeTransport(bridge.serial_handle), say=logs.append) as wifi:
                session = Session(wifi, TEST_KEYS, Path(td), say=logs.append,
                                  post_leave_delay=0, station_poll_interval=0.02)
                try:
                    session.pair(session.wait_setup(timeout=10.0))
                    with mock.patch.object(server, "pad_image", side_effect=lambda data: data), \
                            self.assertRaisesRegex(FlowError, "left during download 3, so it didn't install"):
                        session.migrate(make_bootstrap_image(extra_bytes=32768), "fp2-bootstrap.bin",
                                        None, None, bootstrap=True)
                finally:
                    session.close()
            self.assertEqual(bridge.fp2_download_counts, [3])
            self.assertEqual(bridge.fp2_state, "SETUP")
            self.assertFalse([line for line in logs if "rebooting into the new image" in line], logs)

    def test_cli_doctor_and_backup_via_fake_bridge(self):
        """Run `fp2-migrate doctor --esp32-port ...` and `fp2-migrate backup --esp32-port ...`."""
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            payload_dir = tmp_path / "payloads"
            payload_dir.mkdir()
            (payload_dir / "fp2-backup-canary.bin").write_bytes(make_canary_image(extra_bytes=8192))
            (payload_dir / "fp2-bootstrap.bin").write_bytes(make_bootstrap_image(extra_bytes=8192))

            stock_img = tmp_path / "stock.bin"
            stock_img.write_bytes(make_stock_app())
            flash_16mb = make_stock_flash_16mb()

            def make_bridge_transport(_port: str, **_kw):
                b = FakeESP32SerialBridge(TEST_KEYS, flash_16mb, esp_rx_window=8192)
                return BridgeTransport(b.serial_handle)

            with mock.patch.multiple(keys, **TEST_HASHES), mock.patch.object(
                BridgeTransport, "open_serial", side_effect=make_bridge_transport
            ):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli.main([
                        "--stock-image", str(stock_img),
                        "--payload-dir", str(payload_dir),
                        "doctor", "--esp32-port", "/dev/fake-esp32",
                    ])
                out = buf.getvalue()
                self.assertEqual(rc, 0, out)
                self.assertIn("ESP32 bridge ready: esp32s3", out)
                self.assertIn("2.4 GHz scan succeeded", out)
                self.assertIn("SoftAP (10.42.0.1/24 ch 6) + TCP listeners (5050, 8080) passed", out)

                workdir = tmp_path / "backup-run"
                orig_session = cli.Session

                def fast_session(wifi, k, wd, say):
                    return orig_session(wifi, k, wd, say, post_leave_delay=0.02, station_poll_interval=0.02)

                with mock.patch.object(cli, "Session", side_effect=fast_session):
                    rc2 = cli.main([
                        "--yes",
                        "--stock-image", str(stock_img),
                        "--payload-dir", str(payload_dir),
                        "--workdir", str(workdir),
                        "backup", "--esp32-port", "/dev/fake-esp32",
                    ])
                self.assertEqual(rc2, 0)
                self.assertEqual((workdir / "backup" / "flash.bin").stat().st_size, 16 * 1024 * 1024)
                self.assertTrue((workdir / "backup" / "manifest.json").exists())

    def test_ctrl_c_interrupt_resets_esp32_bridge(self):
        """Interrupting mid-run must send CMD_RESET so no rogue SoftAP remains active on the ESP32."""
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            bridge = FakeESP32SerialBridge(TEST_KEYS, make_stock_flash_16mb())
            transport = BridgeTransport(bridge.serial_handle)

            with mock.patch.object(BridgeTransport, "open_serial", return_value=transport):
                args = cli.build_parser().parse_args(["--esp32-port", "/dev/fake-esp32", "backup"])

                def interrupted_body(s: Session) -> None:
                    s.wifi.hotspot("fp2-migrate-rogue", "password1234")
                    self.assertEqual(bridge.ap_ssid, "fp2-migrate-rogue")
                    raise KeyboardInterrupt

                rc = cli._session(args, tmp_path, lambda *_: None, None, TEST_KEYS, interrupted_body)

            self.assertEqual(rc, 130)
            self.assertIsNone(bridge.ap_ssid)
            self.assertGreaterEqual(bridge.reset_count, 2)


if __name__ == "__main__":
    unittest.main()
