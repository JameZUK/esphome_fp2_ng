"""Wi-Fi through NetworkManager, for one adapter, run as root.

Lessons built in (docs/ota-migration.md#how-it-works):
- Scans must be real. Without root, NetworkManager refuses rescans over SSH
  ("not authorized") and `nmcli --rescan yes` quietly prints its cache, which
  can be minutes old. fresh_scan() checks NetworkManager's LastScan moved on.
- The adapter must stay where the tool puts it, so its autoconnect is off for
  the run, and every profile the tool adds is named fp2migrate-* and removed.
- NetworkManager's hotspot (shared mode) needs its firewall zone opened for
  the two server ports; firewalld and ufw are handled, the hole is runtime-only.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

PROFILE_PREFIX = "fp2migrate-"
HOTSPOT_IP = "10.42.0.1"


class NetError(Exception):
    pass


def sh(*args: str, check: bool = True, timeout: float = 60) -> str:
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as err:
        raise NetError(f"{args[0]} is not installed") from err
    except subprocess.TimeoutExpired as err:
        raise NetError(f"{' '.join(args[:3])}… timed out") from err
    if check and r.returncode != 0:
        raise NetError(f"{' '.join(args[:4])}… failed: {(r.stderr or r.stdout).strip()}")
    return r.stdout


def nm_fields(line: str) -> list[str]:
    """Split one `nmcli -t` line (':' separates, '\\:' and '\\\\' escape)."""
    out, cur, i = [], [], 0
    while i < len(line):
        c = line[i]
        if c == "\\" and i + 1 < len(line):
            cur.append(line[i + 1])
            i += 2
            continue
        if c == ":":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    out.append("".join(cur))
    return out


@dataclass
class WifiDevice:
    iface: str
    state: str
    connection: str
    phy: str
    ap_capable: bool
    driver: str
    usb: bool

    @property
    def busy(self) -> bool:
        return self.state.startswith("connected")


def wifi_devices() -> list[WifiDevice]:
    out = []
    for line in sh("nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device").splitlines():
        dev, typ, state, con = (nm_fields(line) + ["", "", "", ""])[:4]
        if typ != "wifi":
            continue
        base = Path("/sys/class/net") / dev
        phy = (base / "phy80211" / "name").read_text().strip() if (base / "phy80211").exists() else ""
        modes = sh("iw", "phy", phy, "info", check=False) if phy else ""
        block = modes.split("Supported interface modes:", 1)[-1].split("Band", 1)[0] if "Supported interface modes:" in modes else ""
        driver = Path(os.path.realpath(base / "device" / "driver")).name if (base / "device" / "driver").exists() else "?"
        out.append(WifiDevice(dev, state, con, phy, bool(re.search(r"\*\s+AP\s*$", block, re.M)), driver,
                              "/usb" in os.path.realpath(base / "device")))
    return out


def pick_device(name: str | None) -> WifiDevice:
    devs = wifi_devices()
    if not devs:
        raise NetError("no Wi-Fi adapter managed by NetworkManager; "
                       "or use a spare ESP32 board as the radio (--esp32-port auto)")
    if name:
        for d in devs:
            if d.iface == name:
                return d
        raise NetError(f"no Wi-Fi adapter {name!r}; found {', '.join(d.iface for d in devs)}")
    free = [d for d in devs if d.ap_capable and not d.busy]
    if len(free) == 1:
        return free[0]
    if not any(d.ap_capable for d in devs):
        raise NetError("no Wi-Fi adapter with AP mode (" + ", ".join(f"{d.iface}: {d.driver}" for d in devs)
                       + "); use one that can run a hotspot, or a spare ESP32 board (--esp32-port auto)")
    raise NetError("choose the adapter with --interface: " + ", ".join(
        f"{d.iface} ({d.driver}{', USB' if d.usb else ''}, {d.state}{', AP' if d.ap_capable else ', no AP mode'})"
        for d in devs))


class Wifi:
    """One adapter, driven for one run. Use as a context manager."""

    def __init__(self, dev: WifiDevice, say=print):
        self.dev, self.iface, self.say = dev, dev.iface, say
        self._autoconnect_off = False
        self._firewall: list[list[str]] = []

    def __enter__(self) -> "Wifi":
        self.remove_profiles()
        sh("nmcli", "device", "set", self.iface, "autoconnect", "no")
        self._autoconnect_off = True
        if self.dev.busy:
            sh("nmcli", "device", "disconnect", self.iface, check=False)
        return self

    def __exit__(self, *exc) -> None:
        self.close_firewall()
        self.remove_profiles()
        if self._autoconnect_off:
            sh("nmcli", "device", "set", self.iface, "autoconnect", "yes", check=False)

    # --- scanning -----------------------------------------------------------
    def _last_scan(self) -> int:
        out = sh("busctl", "--system", "call", "org.freedesktop.NetworkManager",
                 "/org/freedesktop/NetworkManager", "org.freedesktop.NetworkManager",
                 "GetDeviceByIpIface", "s", self.iface)
        path = out.split()[1].strip('"')
        val = sh("busctl", "--system", "get-property", "org.freedesktop.NetworkManager", path,
                 "org.freedesktop.NetworkManager.Device.Wireless", "LastScan")
        return int(val.split()[1])

    def fresh_scan(self) -> list[tuple[str, int, int]]:
        """[(ssid, channel, signal)] from a scan that ran during this call."""
        before = self._last_scan()
        out = sh("nmcli", "-t", "-f", "SSID,CHAN,SIGNAL", "device", "wifi", "list", "ifname", self.iface,
                 "--rescan", "yes", timeout=30)
        if self._last_scan() <= before:
            raise NetError("the scan didn't refresh (NetworkManager returned its cache)")
        nets = []
        for line in out.splitlines():
            f = nm_fields(line)
            if len(f) >= 3 and f[0]:
                nets.append((f[0], int(f[1] or 0), int(f[2] or 0)))
        return nets

    def wait_for(self, pattern: str, timeout: float, tick=None) -> tuple[str, int]:
        rx, end = re.compile(pattern), time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                hits = sorted((n for n in self.fresh_scan() if rx.search(n[0])), key=lambda n: -n[2])
            except NetError as err:
                self.say(f"  ({err}; retrying)")
                time.sleep(2)
                continue
            if hits:
                return hits[0][0], hits[0][1]
            if tick:
                tick(int(end - time.monotonic()))
        raise NetError(f"no network matching {pattern} within {int(timeout)} s")

    # --- connections ----------------------------------------------------------
    def _add(self, name: str, *settings: str) -> str:
        con = PROFILE_PREFIX + name
        sh("nmcli", "connection", "delete", con, check=False)
        sh("nmcli", "connection", "add", "type", "wifi", "ifname", self.iface, "con-name", con,
           "autoconnect", "no", *settings)
        return con

    def join(self, ssid: str, psk: str | None = None, name: str = "client") -> tuple[str, str]:
        """Join a network as a client (never the default route). Returns (ip, gateway)."""
        sec = ["wifi-sec.key-mgmt", "wpa-psk", "wifi-sec.psk", psk] if psk else []
        con = self._add(name, "ssid", ssid, "ipv4.never-default", "yes", "ipv6.method", "disabled", *sec)
        sh("nmcli", "--wait", "30", "connection", "up", con, timeout=45)
        ip = sh("nmcli", "-g", "IP4.ADDRESS", "device", "show", self.iface).strip().split("/")[0]
        gw = sh("nmcli", "-g", "IP4.GATEWAY", "device", "show", self.iface).strip()
        return ip, gw

    def hotspot(self, ssid: str, psk: str) -> None:
        con = self._add("hotspot", "ssid", ssid, "802-11-wireless.mode", "ap", "802-11-wireless.band", "bg",
                        "802-11-wireless.channel", "6", "ipv4.method", "shared",
                        "ipv4.addresses", f"{HOTSPOT_IP}/24", "ipv6.method", "disabled",
                        "wifi-sec.key-mgmt", "wpa-psk", "wifi-sec.proto", "rsn", "wifi-sec.pairwise", "ccmp",
                        "wifi-sec.group", "ccmp", "wifi-sec.pmf", "disable", "wifi-sec.psk", psk)
        sh("nmcli", "--wait", "30", "connection", "up", con, timeout=45)
        self.open_firewall()

    def down(self, name: str) -> None:
        sh("nmcli", "connection", "down", PROFILE_PREFIX + name, check=False)

    def stations(self) -> list[str]:
        out = sh("iw", "dev", self.iface, "station", "dump", check=False)
        return re.findall(r"^Station ([0-9a-f:]{17})", out, re.M)

    def remove_profiles(self) -> None:
        for line in sh("nmcli", "-t", "-f", "NAME", "connection", "show", check=False).splitlines():
            name = nm_fields(line)[0]
            if name.startswith(PROFILE_PREFIX):
                sh("nmcli", "connection", "delete", name, check=False)

    # --- firewall ---------------------------------------------------------------
    def open_firewall(self, ports=(5050, 8080)) -> None:
        if self._firewall:
            return
        if shutil.which("firewall-cmd") and sh("firewall-cmd", "--state", check=False).strip() == "running":
            zone = sh("firewall-cmd", f"--get-zone-of-interface={self.iface}", check=False).strip() or "nm-shared"
            for p in ports:
                sh("firewall-cmd", f"--zone={zone}", f"--add-port={p}/tcp")
                self._firewall.append(["firewall-cmd", f"--zone={zone}", f"--remove-port={p}/tcp"])
            self.say(f"  firewalld: opened TCP {', '.join(map(str, ports))} in zone {zone} (runtime only)")
        elif shutil.which("ufw") and "Status: active" in sh("ufw", "status", check=False):
            for p in ports:
                sh("ufw", "allow", "in", "on", self.iface, "to", "any", "port", str(p), "proto", "tcp")
                self._firewall.append(["ufw", "delete", "allow", "in", "on", self.iface, "to", "any",
                                       "port", str(p), "proto", "tcp"])
            self.say(f"  ufw: allowed TCP {', '.join(map(str, ports))} on {self.iface}")

    def close_firewall(self) -> None:
        while self._firewall:
            sh(*self._firewall.pop(), check=False)
