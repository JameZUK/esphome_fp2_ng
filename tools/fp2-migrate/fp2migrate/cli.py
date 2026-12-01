"""fp2-migrate: move a stock Aqara FP2 to ESPHome over the air.

Needs Linux, NetworkManager, root, and one Wi-Fi adapter that can run a
hotspot (a USB dongle keeps your own connection up). Full guide:
docs/ota-migration.md in esphome_fp2_ng.
"""

from __future__ import annotations

import argparse
import getpass
import os
import shutil
import signal
import socket
import sys
import time
from pathlib import Path

from . import __version__, aqara, esphome_ota, keys, payloads, stock
from .espimage import ImageError, inspect
from .flows import FlowError, Session
from .net import NetError, Wifi, pick_device, sh, wifi_devices

RESET_HELP = ("Put the FP2 in setup mode now: if it has never been added to the Aqara app, unplug it and plug "
              "it back in; otherwise hold its button for about 10 s (this removes it from the Aqara app and "
              "HomeKit). It then shows a hotspot named lumi-motion-agl001_miap… for 10 minutes.")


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
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid:
        for p in [path, *path.rglob("*")]:
            os.chown(p, int(uid), int(gid))


def _give_back_cache() -> None:
    """The cache too, so a later run without sudo (fp2-migrate key) can use it."""
    cache = _cache_dir()
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if not (uid and gid) or not cache.exists():
        return
    if cache.parent.stat().st_uid == 0:  # ~/.cache itself, made by this run
        os.chown(cache.parent, int(uid), int(gid))
    _give_back(cache)


def _need_root() -> None:
    """Re-run under sudo with this same interpreter (keeps a pipx/venv install's packages)."""
    if os.geteuid() == 0:
        return
    if not shutil.which("sudo") or os.environ.get("FP2MIGRATE_NO_SUDO"):
        sys.exit("fp2-migrate drives NetworkManager and the firewall: run it as root")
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


def cmd_doctor(args) -> int:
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
        check(bool(usable), "a Wi-Fi adapter can run a hotspot", "no Wi-Fi adapter with AP mode")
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
    os.chmod(wd, 0o700)
    return wd


def _prepare(args, need_bootstrap: bool):
    _need_root()
    wd = _workdir(args)
    say = Log(wd / "run.log")
    say(f"fp2-migrate {__version__}; files go to {wd}")
    try:
        # Payloads first: a release without them stops the run before anything is downloaded or touched.
        p = payloads.load(args.release, Path(args.payload_dir) if args.payload_dir else None, _cache_dir(), say)
        if not need_bootstrap:
            p.pop("bootstrap", None)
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
    try:
        with Wifi(dev, say) as wifi:
            session = Session(wifi, k, wd, say)
            try:
                body(session)
            finally:
                session.close()
    except (FlowError, NetError, ImageError, payloads.PayloadError, keys.KeySourceError) as err:
        say(f"Stopped: {err}")
        return 1
    except KeyboardInterrupt:
        say("Interrupted. The adapter, firewall and profiles were restored.")
        return 130
    finally:
        _give_back(wd)
    return 0


def cmd_backup(args) -> int:
    wd, say, dev, k, p = _prepare(args, need_bootstrap=False)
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
    signal.signal(signal.SIGHUP, _interrupt)


def main(argv: list[str] | None = None) -> int:
    install_signal_handlers()
    p = argparse.ArgumentParser(prog="fp2-migrate", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--stock-image", metavar="FILE",
                     help="stock FP2 app image or stock flash backup: where Aqara's key is read from, and "
                          "the app restore-stock installs (default: download app 1.3.6 from Aqara's CDN)")
    src.add_argument("--aqara-login", action="store_true",
                     help="get the stock app from your Aqara account instead")
    p.add_argument("--region", default="EU", choices=sorted(aqara.REGIONS), help="Aqara account region")
    p.add_argument("--interface", "-i", help="Wi-Fi adapter to use (default: the only free one with AP mode)")
    p.add_argument("--release", default=f"v{__version__}", help="esphome_fp2_ng release to take the payloads from")
    p.add_argument("--payload-dir", metavar="DIR", help="use local payload builds instead of the release")
    p.add_argument("--workdir", metavar="DIR", help="where logs and the backup go (default: ./fp2-migrate-<time>)")
    p.add_argument("--yes", "-y", action="store_true", help="don't ask for confirmation")
    sub = p.add_subparsers(dest="cmd")

    r = sub.add_parser("run", help="back up, then migrate to ESPHome (the default)")
    r.add_argument("--no-backup", action="store_true", help="skip the full-flash backup")
    r.add_argument("--image", metavar="FILE", help="install this ESPHome firmware (.ota.bin) instead of the bootstrap")
    r.add_argument("--wifi-ssid", help="Wi-Fi for the bootstrap (asked for if not given)")
    r.add_argument("--no-wifi", action="store_true", help="leave Wi-Fi setup to the bootstrap's hotspot")
    sub.add_parser("backup", help="back up the full flash and return the FP2 to stock")
    sub.add_parser("doctor", help="check this machine can run a migration")
    sub.add_parser("key", help="only check that Aqara's key can be found")
    rs = sub.add_parser("restore-stock", help="put Aqara's stock firmware back on a migrated FP2, over Wi-Fi")
    rs.add_argument("host", help="the FP2's address while it runs ESPHome (IP or hostname)")
    rs.add_argument("--port", type=int, default=esphome_ota.PORT, help="ESPHome OTA port")
    args = p.parse_args(argv)
    if args.cmd is None:
        args = p.parse_args([*(argv or sys.argv[1:]), "run"])
    try:
        return {"run": cmd_run, "backup": cmd_backup, "doctor": cmd_doctor, "key": cmd_key,
                "restore-stock": cmd_restore_stock}[args.cmd](args)
    except (NetError, ImageError, payloads.PayloadError, keys.KeySourceError, aqara.AqaraError,
            stock.StockImageError, esphome_ota.OTAError, OSError) as err:
        print(f"Stopped: {err}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
