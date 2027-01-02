"""fp2-migrate: move a stock Aqara FP2 to ESPHome over the air.

Runs on Linux with NetworkManager, root, and a Wi-Fi adapter that can run a
hotspot, or on macOS, Windows, and rootless Linux using any spare USB-connected
ESP32 board as a 2.4 GHz radio bridge (`--esp32-port`). Full guide:
docs/ota-migration.md in esphome_fp2_ng.
"""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import platform
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

from . import __version__, aqara, esphome_ota, keys, payloads, stock
from .espimage import ImageError, inspect
from .flows import FlowError, Session
from .net import HOTSPOT_IP, NetError, Wifi, pick_device, sh, wifi_devices
from .server import DISPATCH_PORT, HTTP_PORT

DEFAULT_ESP32_BAUD = 460800

RESET_HELP = ("Put the FP2 in setup mode now: if it has never been added to the Aqara app, unplug it and plug "
              "it back in; otherwise hold its button for about 10 s (this removes it from HomeKit and, "
              "if it is online, from the Aqara app). It then shows a hotspot named lumi-motion-agl001_miap… for 10 minutes.")


ACCOUNT_HELP = ("If this FP2 is on your Aqara account: holding its button removes it from the account, unless it is "
                "offline at that moment. Home Assistant needs one FP2 on the account to fetch new radar firmware "
                "for all of them. To keep this one there, cut its internet first and wait until the Aqara app shows "
                "it as offline. See docs/ota-migration.md#keep-it-on-your-aqara-account.")


class Log:
    def __init__(self, path: Path | None):
        self.path = path

    def __call__(self, msg: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        print(line, flush=True)
        if self.path:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line + "\n")


def _cache_dir() -> Path:
    home = Path(os.path.expanduser(f"~{os.environ.get('SUDO_USER', '')}"))
    return home / ".cache" / "fp2-migrate"


def _give_back(path: Path) -> None:
    """Files made under sudo belong to the user who ran it."""
    if os.name == "nt":
        return
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid:
        for p in [path, *path.rglob("*")]:
            os.chown(p, int(uid), int(gid))


def _give_back_cache() -> None:
    """The cache too, so a later run without sudo (fp2-migrate key) can use it."""
    if os.name == "nt":
        return
    cache = _cache_dir()
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if not (uid and gid) or not cache.exists():
        return
    if cache.parent.stat().st_uid == 0:  # ~/.cache itself, made by this run
        os.chown(cache.parent, int(uid), int(gid))
    _give_back(cache)


def _need_root() -> None:
    """The Linux way: re-run under sudo with this same interpreter (keeps a pipx/venv install's packages)."""
    if not sys.platform.startswith("linux"):
        name = {"darwin": "macOS", "win32": "Windows"}.get(sys.platform, platform.system())
        sys.exit(f"Without --esp32-port, fp2-migrate needs Linux with NetworkManager. On {name}, use a spare "
                 "ESP32 board as its radio: add --esp32-port auto (`fp2-migrate ports` lists the boards).")
    if os.geteuid() == 0:
        return
    if not shutil.which("sudo") or os.environ.get("FP2MIGRATE_NO_SUDO"):
        sys.exit("fp2-migrate drives NetworkManager and the firewall: run it as root, "
                 "or use a spare ESP32 board with --esp32-port (no root needed)")
    print("fp2-migrate needs root for NetworkManager and the firewall; asking sudo...", flush=True)
    os.execvp("sudo", ["sudo", sys.executable, "-m", "fp2migrate", *sys.argv[1:]])


def _confirm(args, question: str) -> None:
    if args.yes:
        return
    if input(f"{question} [y/N] ").strip().lower() not in ("y", "yes"):
        sys.exit("Stopped; nothing was changed.")


def get_keys(args, say) -> keys.SharedKeys:
    if args.stock_image:
        return keys.from_file(args.stock_image)
    if args.aqara_login:
        account = input("Aqara account (email or phone): ").strip()
        password = getpass.getpass("Aqara password (used for this login only): ")
        data, _ = aqara.download_offered_app(args.region, account, password, say)
        return keys.from_bytes(data, "Aqara account", _cache_dir())
    return keys.from_cdn(_cache_dir(), say)


def cmd_key(args) -> int:
    say = Log(None)
    k = get_keys(args, say)
    say(f"Key material found in {k.source}.")
    return 0


def _open_esp32_wifi(args, say):
    from .bridge_net import ESP32Wifi, pick_serial_port
    from .bridge_transport import BridgeTransport

    port = pick_serial_port(args.esp32_port)
    say(f"Connecting to ESP32 bridge on {port}...")
    transport = BridgeTransport.open_serial(
        port,
        on_log=(lambda msg: say(f"  [bridge] {msg}")) if getattr(args, "verbose", False) else None,
    )
    return ESP32Wifi(transport, say=say, target_baud=args.esp32_baud)


def cmd_ports(args) -> int:
    del args
    from .bridge_net import list_serial_ports

    ports = list_serial_ports()
    if not ports:
        print("No USB serial ports detected.")
        return 1
    print("Detected serial ports:")
    for p in ports:
        tag = " [likely ESP32]" if p.looks_like_esp32 else ""
        print(f"  {p.device:<28} {p.description}{tag}")
    return 0


def cmd_flash_bridge(args) -> int:
    from .bridge_net import pick_serial_port

    fw = Path(args.firmware)
    if not fw.exists():
        print(f"Firmware file not found: {fw}", file=sys.stderr)
        return 1
    port = pick_serial_port(args.esp32_port)
    cmd = [
        sys.executable,
        "-m",
        "esptool",
        "--chip",
        args.chip,
        "--port",
        port,
        "--baud",
        str(args.flash_baud),
        "write_flash",
        "0x0",
        str(fw),
    ]
    print("Running:", " ".join(cmd), flush=True)
    res = subprocess.run(cmd)
    if res.returncode != 0:
        print(
            "Flashing failed. Install esptool (`pipx inject fp2-migrate esptool` or `pip install esptool`) "
            "and check --chip / --esp32-port.",
            file=sys.stderr,
        )
    return res.returncode


def _doctor_esp32(args) -> int:
    from .bridge_net import pick_serial_port
    from .bridge_transport import BridgeError

    ok = True

    def check(cond: bool, good: str, bad: str) -> None:
        nonlocal ok
        print(("  ok    " if cond else "  FAIL  ") + (good if cond else bad))
        ok &= cond

    print(f"fp2-migrate {__version__} ESP32 bridge checks ({platform.system()} / Python {platform.python_version()}):")
    check(sys.version_info >= (3, 10), f"Python {platform.python_version()} (>= 3.10)", "Python 3.10+ required")
    if args.payload_dir:
        missing = [n for n in payloads.FILES.values() if not (Path(args.payload_dir) / n).exists()]
        check(not missing, f"payloads found in {args.payload_dir}", f"missing in {args.payload_dir}: {', '.join(missing)}")
    else:
        found = payloads.available(args.release)
        if found is None:
            print(f"  note  couldn't reach GitHub to check release {args.release} for payloads")
        else:
            check(found, f"release {args.release} has the payloads", payloads.no_payloads(args.release))
    if args.stock_image:
        try:
            k = keys.from_file(args.stock_image)
            check(True, f"stock key found in {k.source}", "")
        except (keys.KeySourceError, OSError) as err:
            check(False, "", f"stock image check failed: {err}")
    else:
        cached = _cache_dir() / f"stock-{keys.STOCK_CDN_MD5}.bin"
        if cached.exists():
            print(f"  ok    Aqara stock app 1.3.6 is cached at {cached}")
        else:
            print("  note  Aqara stock app 1.3.6 not cached yet (will download on first run)")
    try:
        port = pick_serial_port(args.esp32_port)
        check(True, f"using serial port {port}", "")
    except NetError as err:
        check(False, "", str(err))
        return 1
    try:
        with _open_esp32_wifi(args, say=lambda msg: print(f"  info  {msg}")) as wifi:
            info = wifi.info
            assert info is not None
            baud_note = f" @ {info.baud} bps" if info.baud else ""
            check(True, f"ESP32 bridge ready: {info.chip_name} (fw {info.fw_version}, IDF {info.idf_version}, "
                  f"{info.transport_name}{baud_note}, MAC {info.mac})", "")
            nets = wifi.fresh_scan()
            check(True, f"2.4 GHz scan succeeded ({len(nets)} networks visible)", "")
            test_ssid = f"fp2-test-{secrets.token_hex(2)}"
            test_psk = secrets.token_hex(8)
            wifi.hotspot(test_ssid, test_psk)
            lid1, p1, _ = wifi.transport.tcp_listen(HOTSPOT_IP, DISPATCH_PORT)
            lid2, p2, _ = wifi.transport.tcp_listen(HOTSPOT_IP, HTTP_PORT)
            wifi.transport.tcp_unlisten(lid2)
            wifi.transport.tcp_unlisten(lid1)
            wifi.down("hotspot")
            check(True, f"SoftAP ({HOTSPOT_IP}/24 ch 6) + TCP listeners ({p1}, {p2}) passed", "")
    except (NetError, BridgeError, OSError) as err:
        check(False, "", f"ESP32 bridge self-test failed: {err}")
    return 0 if ok else 1


def cmd_doctor(args) -> int:
    if args.esp32_port:
        return _doctor_esp32(args)
    _need_root()
    ok = True

    def check(cond: bool, good: str, bad: str) -> None:
        nonlocal ok
        print(("  ok    " if cond else "  FAIL  ") + (good if cond else bad))
        ok &= cond
    print(f"fp2-migrate {__version__} checks:")
    check(os.geteuid() == 0, "running as root", "not root: run with sudo")
    for tool in ("nmcli", "iw", "busctl"):
        check(bool(shutil.which(tool)), f"{tool} found", f"{tool} missing")
    check(bool(shutil.which("dnsmasq")), "dnsmasq found (NetworkManager hotspots need it)",
          "dnsmasq missing: NetworkManager can't share a hotspot without it")
    try:
        state = sh("nmcli", "-t", "-f", "RUNNING", "general").strip()
        check(state == "running", "NetworkManager is running", f"NetworkManager: {state}")
        devs = wifi_devices()
        for d in devs:
            print(f"        {d.iface}: {d.driver}{' (USB)' if d.usb else ''}, {d.state}"
                  f"{f' to {d.connection}' if d.connection else ''}, {'hotspot OK' if d.ap_capable else 'no AP mode'}")
        usable = [d for d in devs if d.ap_capable]
        check(bool(usable), "a Wi-Fi adapter can run a hotspot",
              "no Wi-Fi adapter with AP mode; or use a spare ESP32 board (--esp32-port auto)")
        if usable and all(d.busy for d in usable):
            print("  note  the hotspot adapter is your active connection: it drops for the run (a few minutes)")
    except NetError as err:
        check(False, "", str(err))
    for port in (5050, 8080):
        with socket.socket() as s:
            free = s.connect_ex(("127.0.0.1", port)) != 0
        check(free, f"TCP {port} is free", f"TCP {port} is in use on this machine")
    fw = ("firewalld" if shutil.which("firewall-cmd") and sh("firewall-cmd", "--state", check=False).strip() == "running"
          else "ufw" if shutil.which("ufw") and "Status: active" in sh("ufw", "status", check=False) else "none found")
    print(f"  info  firewall: {fw} (the tool opens TCP 5050/8080 on the hotspot only, for the run)")
    if args.payload_dir:
        missing = [n for n in payloads.FILES.values() if not (Path(args.payload_dir) / n).exists()]
        check(not missing, f"payloads found in {args.payload_dir}", f"missing in {args.payload_dir}: {', '.join(missing)}")
    else:
        found = payloads.available(args.release)
        if found is None:
            print(f"  note  couldn't reach GitHub to check release {args.release} for payloads")
        else:
            check(found, f"release {args.release} has the payloads", payloads.no_payloads(args.release))
    return 0 if ok else 1


def _workdir(args) -> Path:
    wd = Path(args.workdir or time.strftime("fp2-migrate-%Y%m%d-%H%M%S")).resolve()
    wd.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(wd, 0o700)
    return wd


def _prepare(args, need_bootstrap: bool):
    if not args.esp32_port:
        _need_root()
    wd = _workdir(args)
    say = Log(wd / "run.log")
    say(f"fp2-migrate {__version__}; files go to {wd}")
    try:
        # Payloads first: a release without them stops the run before anything is downloaded or touched.
        p = payloads.load(args.release, Path(args.payload_dir) if args.payload_dir else None, _cache_dir(), say)
        if not need_bootstrap:
            p.pop("bootstrap", None)
        dev = None
        if not args.esp32_port:
            dev = pick_device(args.interface)
            if not dev.ap_capable:
                raise NetError(f"{dev.iface} can't run a hotspot (no AP mode)")
            if dev.busy:
                say(f"Note: {dev.iface} is connected to {dev.connection}; it is taken over for the run.")
        k = get_keys(args, say)
    finally:
        _give_back_cache()  # both write the cache, as root
    say(f"Stock key found in {k.source}")
    return wd, say, dev, k, p


def _session(args, wd, say, dev, k, body) -> int:
    bridge_errors: tuple[type[BaseException], ...] = ()
    if args.esp32_port:
        from .bridge_transport import BridgeError
        bridge_errors = (BridgeError,)
    try:
        wifi_ctx = _open_esp32_wifi(args, say) if args.esp32_port else Wifi(dev, say)
        with wifi_ctx as wifi:
            if args.esp32_port and getattr(wifi, "info", None):
                info = wifi.info
                baud_note = f" @ {info.baud} bps" if info.baud else ""
                say(f"ESP32 bridge online: {info.chip_name} (fw {info.fw_version}, {info.transport_name}{baud_note})")
            session = Session(wifi, k, wd, say)
            try:
                body(session)
            finally:
                session.close()
    except (FlowError, NetError, ImageError, payloads.PayloadError, keys.KeySourceError, *bridge_errors) as err:
        say(f"Stopped: {err}")
        return 1
    except KeyboardInterrupt:
        if args.esp32_port:
            say("Interrupted. ESP32 bridge reset and SoftAP stopped.")
        else:
            say("Interrupted. The adapter, firewall and profiles were restored.")
        return 130
    finally:
        _give_back(wd)
    return 0


def cmd_backup(args) -> int:
    wd, say, dev, k, p = _prepare(args, need_bootstrap=False)
    say(ACCOUNT_HELP)
    _confirm(args, "Back up this FP2's full flash (it stays on stock firmware)?")
    say(RESET_HELP)

    def body(s: Session) -> None:
        s.pair(s.wait_setup())
        s.backup(p["canary"], wd / "backup")
        say(f"Done. The backup is in {wd / 'backup'}; the FP2 is back on stock firmware.")
    return _session(args, wd, say, dev, k, body)


def cmd_run(args) -> int:
    own = Path(args.image).read_bytes() if args.image else None
    if own is not None:
        info = inspect(own)
        for w in info.warnings():
            print(f"Warning: {w}")
    wd, say, dev, k, p = _prepare(args, need_bootstrap=own is None)
    wifi_ssid = wifi_psk = None
    if own is None and not args.no_wifi:
        wifi_ssid = args.wifi_ssid or input("Wi-Fi the FP2 should join (SSID): ").strip()
        wifi_psk = getpass.getpass(f"Password for {wifi_ssid} (given to the FP2 only): ")
    steps = ([] if args.no_backup else ["back up the full flash"]) + [
        f"install {'your image ' + Path(args.image).name if own else 'the ESPHome bootstrap'}"]
    say(ACCOUNT_HELP)
    _confirm(args, f"This will {', then '.join(steps)}. The stock firmware is replaced (restore-stock puts it "
                   "back over Wi-Fi; the backup restores the exact flash, by serial). Continue?")
    say(RESET_HELP)

    def body(s: Session) -> None:
        if not args.no_backup:
            s.pair(s.wait_setup())
            s.backup(p["canary"], wd / "backup")
            say("Backup verified. The FP2 is on stock again; it returns to setup mode by itself in a "
                "minute or two (or unplug it and plug it back in).")
        s.pair(s.wait_setup())
        if own is not None:
            s.migrate(own, Path(args.image).name, None, None, bootstrap=False)
        else:
            s.migrate(p["bootstrap"], "fp2-bootstrap.bin", wifi_ssid, wifi_psk, bootstrap=True)
            say("Next: in the ESPHome Device Builder, adopt the discovered fp2-migrated-xxxxxx (or create a "
                "config from the guide and install it wirelessly). See docs/ota-migration.md#after-the-migration.")
        say(f"Done. Logs{' and backup' if not args.no_backup else ''} are in {wd}")
    return _session(args, wd, say, dev, k, body)


RESTORE_AFTER = (
    "Next: the FP2 starts Aqara's stock firmware in setup mode, with its hotspot lumi-motion-agl001_miap… "
    "(if it doesn't show within a few minutes, hold its button for about 10 s). Add it in the Aqara Home "
    "app, or migrate it again with fp2-migrate. Remove the old device from Home Assistant's ESPHome "
    "integration.")


def get_stock_app(args, say) -> stock.StockApp:
    """Aqara's stock app: --stock-image (an app image or a 16 MB backup), the app
    the Aqara account offers (--aqara-login), or Aqara's CDN copy of 1.3.6."""
    if args.stock_image:
        return stock.from_bytes(Path(args.stock_image).read_bytes(), args.stock_image)
    if args.aqara_login:
        account = input("Aqara account (email or phone): ").strip()
        password = getpass.getpass("Aqara password (used for this login only): ")
        data, _ = aqara.download_offered_app(args.region, account, password, say)
        return stock.from_bytes(data, "Aqara account")
    return stock.from_bytes(*keys.cdn_app(_cache_dir(), say))


def _ota_password() -> str:
    pw = os.environ.get("FP2MIGRATE_OTA_PASSWORD")
    return pw if pw is not None else getpass.getpass("The FP2's ESPHome OTA password: ")


def _port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=3):
            return True
    except OSError:
        return False


def cmd_restore_stock(args) -> int:
    say = Log(None)
    app = get_stock_app(args, say)
    say(f"Stock app: {app.source}, version {app.info.version}, {len(app.image)} bytes")
    version = esphome_ota.probe(args.host, args.port)
    say(f"{args.host}:{args.port} runs ESPHome OTA version {version}")
    _confirm(args, f"Replace ESPHome on {args.host} with Aqara's stock firmware? Only for FP2s migrated over "
                   "the air with fp2-migrate: they still have Aqara's partition table (a unit flashed over "
                   "serial with ESPHome's own table needs serial to go back). Set its Operating Mode to Zone "
                   "Detection first. Continue?")
    last = [-1]

    def progress(frac: float) -> None:
        pct = int(frac * 100)
        if pct // 10 != last[0] // 10:
            last[0] = pct
            say(f"Sending: {pct}%")
    start = time.monotonic()
    esphome_ota.upload(args.host, app.image, args.port, _ota_password, progress)
    say(f"Sent and checked by the FP2 in {time.monotonic() - start:.0f} s; it is rebooting into the stock app.")
    for _ in range(30):  # the reboot closes the port within a few seconds
        time.sleep(2)
        if not _port_open(args.host, args.port):
            break
    time.sleep(30)  # had it come back up on ESPHome, boot and Wi-Fi would be done by now
    if _port_open(args.host, args.port):
        say(f"Warning: {args.host}:{args.port} still answers like ESPHome. Check the device's log: it may "
            "not have switched.")
        return 1
    say(f"{args.host} no longer answers on ESPHome's OTA port: it has left ESPHome.")
    say(RESTORE_AFTER)
    return 0


def _interrupt(signum, frame) -> None:
    raise KeyboardInterrupt


def install_signal_handlers() -> None:
    """Ctrl-C, kill and a closed terminal all end the run through the normal
    cleanup (adapter, firewall, profiles). SIGINT is reset too: a process
    started in the background by a non-interactive shell inherits it ignored."""
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, _interrupt)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, _interrupt)


def _add_global_options(p: argparse.ArgumentParser, *, after_command: bool = False) -> None:
    """The global options. Each command takes them too (with no defaults of its own, so a value given
    before the command stays), as `fp2-migrate restore-stock HOST --stock-image FILE` is how people type
    what the tool's hints suggest."""
    def d(value):
        return argparse.SUPPRESS if after_command else value

    src = p.add_mutually_exclusive_group()
    src.add_argument("--stock-image", metavar="FILE", default=d(None),
                     help="stock FP2 app image or stock flash backup: where Aqara's key is read from, and "
                          "the app restore-stock installs (default: download app 1.3.6 from Aqara's CDN)")
    src.add_argument("--aqara-login", action="store_true", default=d(False),
                     help="get the stock app from your Aqara account instead")
    p.add_argument("--region", default=d("EU"), choices=sorted(aqara.REGIONS), help="Aqara account region")
    p.add_argument("--interface", "-i", default=d(None),
                   help="Wi-Fi adapter to use (default: the only free one with AP mode)")
    p.add_argument("--esp32-port", metavar="DEVICE", default=d(None),
                   help="use an ESP32 USB Wi-Fi bridge on this serial port (or 'auto') instead of Linux NetworkManager")
    p.add_argument("--esp32-baud", type=int, default=d(DEFAULT_ESP32_BAUD),
                   help=f"target UART0 baud rate for the ESP32 bridge (default: {DEFAULT_ESP32_BAUD}; ignored on native USB)")
    p.add_argument("--release", default=d(f"v{__version__}"), help="esphome_fp2_ng release to take the payloads from")
    p.add_argument("--payload-dir", metavar="DIR", default=d(None), help="use local payload builds instead of the release")
    p.add_argument("--workdir", metavar="DIR", default=d(None),
                   help="where logs and the backup go (default: ./fp2-migrate-<time>)")
    p.add_argument("--yes", "-y", action="store_true", default=d(False), help="don't ask for confirmation")
    p.add_argument("--verbose", "-v", action="store_true", default=d(False), help="print verbose diagnostic logs")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="fp2-migrate", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    _add_global_options(p)
    sub = p.add_subparsers(dest="cmd")

    r = sub.add_parser("run", help="back up, then migrate to ESPHome (the default)")
    _add_global_options(r, after_command=True)
    r.add_argument("--no-backup", action="store_true", help="skip the full-flash backup")
    r.add_argument("--image", metavar="FILE", help="install this ESPHome firmware (.ota.bin) instead of the bootstrap")
    r.add_argument("--wifi-ssid", help="Wi-Fi for the bootstrap (asked for if not given)")
    r.add_argument("--no-wifi", action="store_true", help="leave Wi-Fi setup to the bootstrap's hotspot")

    bk = sub.add_parser("backup", help="back up the full flash and return the FP2 to stock")
    _add_global_options(bk, after_command=True)

    doc = sub.add_parser("doctor", help="check this machine (or ESP32 bridge) can run a migration")
    _add_global_options(doc, after_command=True)

    _add_global_options(sub.add_parser("key", help="only check that Aqara's key can be found"), after_command=True)
    sub.add_parser("ports", help="list detected USB serial ports for --esp32-port")

    fl = sub.add_parser("flash-bridge", help="flash a merged ESP32 bridge firmware .bin via esptool")
    fl.add_argument("firmware", help="path to merged bridge firmware .bin (flashed at 0x0)")
    fl.add_argument("--esp32-port", metavar="DEVICE", default=argparse.SUPPRESS, help="ESP32 serial port")
    fl.add_argument("--chip", default="auto", help="ESP32 chip type (default: auto)")
    fl.add_argument("--flash-baud", type=int, default=460800, help="esptool flashing baud rate (default: 460800)")

    rs = sub.add_parser("restore-stock", help="put Aqara's stock firmware back on a migrated FP2, over Wi-Fi")
    rs.add_argument("host", help="the FP2's address while it runs ESPHome (IP or hostname)")
    rs.add_argument("--port", type=int, default=esphome_ota.PORT, help="ESPHome OTA port")
    _add_global_options(rs, after_command=True)
    return p


def main(argv: list[str] | None = None) -> int:
    install_signal_handlers()
    p = build_parser()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    args = p.parse_args(raw_argv)
    if args.cmd is None:
        args = p.parse_args([*raw_argv, "run"])
    if args.stock_image and args.aqara_login:  # one before the command, one after
        p.error("argument --aqara-login: not allowed with argument --stock-image")
    if args.verbose:
        logging.basicConfig(level=logging.INFO, format="[%(name)s] %(message)s")
    bridge_errors: tuple[type[BaseException], ...] = ()
    if args.esp32_port:
        from .bridge_transport import BridgeError
        bridge_errors = (BridgeError,)
    try:
        return {"run": cmd_run, "backup": cmd_backup, "doctor": cmd_doctor, "key": cmd_key,
                "ports": cmd_ports, "flash-bridge": cmd_flash_bridge,
                "restore-stock": cmd_restore_stock}[args.cmd](args)
    except (NetError, ImageError, payloads.PayloadError, keys.KeySourceError, aqara.AqaraError,
            stock.StockImageError, esphome_ota.OTAError, OSError, *bridge_errors) as err:
        print(f"Stopped: {err}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
