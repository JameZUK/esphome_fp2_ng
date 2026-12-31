"""The migration steps, on one adapter, in one session.

pair     the unit is in setup mode: join its open hotspot, send the pairing
         datagram that points it at our own WPA2 hotspot, start that hotspot.
deliver  the unit connects to the dispatcher, gets the push, downloads the
         image and reboots into it. Keep the hotspot up until it has left:
         a unit that loses the network before it commits the image keeps
         stock (seen live: the first canary run).
backup   deliver the canary (patched with our hotspot's details); it points
         the boot back at stock first, joins our hotspot, posts its log and
         serves the flash; download, verify, reboot it into stock.
migrate  deliver the ESPHome bootstrap (or the user's own image); the
         bootstrap opens its setup hotspot, where its captive portal takes
         the user's Wi-Fi details.
"""

from __future__ import annotations

import secrets
import string
import time
import urllib.parse
import urllib.request
from pathlib import Path

from . import backup as backup_mod
from .espimage import patch_canary
from .keys import SharedKeys
from .net import HOTSPOT_IP, NetError, Wifi
from .pairing import SETUP_AP_IP, SETUP_SSID_PREFIX, pairing_request, send_pairing
from .server import Offer, Servers

BOOTSTRAP_AP_SSID = "fp2-migrate-setup"  # payloads/bootstrap/fp2-bootstrap.yaml
BOOTSTRAP_AP_IP = "192.168.4.1"  # ESPHome's soft-AP address
SETUP_WAIT = 20 * 60
JOIN_TRIES = 5
TRY_AGAIN = ("Run the tool again with the FP2 close to the Wi-Fi adapter or ESP32 board. With a board, a shorter "
             "USB cable or another USB port can help too.")


class FlowError(Exception):
    pass


def _token(n: int) -> str:
    return "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(n))


def _wait(event, seconds: float, what: str) -> None:
    if not event.wait(seconds):
        raise FlowError(what)


class Session:
    def __init__(self, wifi: Wifi, keys: SharedKeys, workdir: Path, say=print,
                 post_leave_delay: float = 15.0, station_poll_interval: float = 1.0, join_pause: float = 2.0):
        self.wifi, self.keys, self.workdir, self.say = wifi, keys, workdir, say
        self._post_leave_delay = post_leave_delay
        self._station_poll_interval = station_poll_interval
        self._join_pause = join_pause
        self.hotspot_ssid = f"fp2-migrate-{_token(4).lower()}"
        self.hotspot_psk = _token(16)
        self._servers = None
        self.hotspot_up = False
        self.setup_ssid: str | None = None

    @property
    def servers(self):
        """Started once the hotspot is up, bound to its address only, so nothing
        on your other networks can reach the dispatcher or post a canary log."""
        if self._servers is None:
            if hasattr(self.wifi, "create_servers"):
                self._servers = self.wifi.create_servers(self.keys, advertise=HOTSPOT_IP,
                                                         log_path=self.workdir / "canary.log")
            else:
                self._servers = Servers(self.keys, advertise=HOTSPOT_IP, host=HOTSPOT_IP,
                                        log_path=self.workdir / "canary.log")
        return self._servers

    def _stop_hotspot(self) -> None:
        if self._servers is not None and hasattr(self.wifi, "create_servers"):
            self._servers.close()
            self._servers = None
        if self.hotspot_up:
            self.wifi.down("hotspot")
            self.hotspot_up = False

    def close(self) -> None:
        if self._servers is not None:
            self._servers.close()
            self._servers = None
        self.wifi.down("hotspot")
        self.hotspot_up = False

    # --- steps --------------------------------------------------------------------
    def wait_setup(self, timeout: float = SETUP_WAIT) -> str:
        self._stop_hotspot()
        self.say("Waiting for the FP2's setup hotspot (scanning every few seconds)...")
        last = [0.0]

        def tick(left: int) -> None:
            if time.monotonic() - last[0] > 60:
                self.say(f"  still waiting ({left // 60} min left)")
                last[0] = time.monotonic()
        ssid, chan = self.wifi.wait_for("^" + SETUP_SSID_PREFIX, timeout, tick)
        self.say(f"Found {ssid} (channel {chan})")
        return ssid

    def _join(self, ssid: str, name: str) -> tuple[str, str]:
        # One failed try says little: on 2026-12-31 an ESP32 bridge joined the bootstrap's hotspot only at the fourth.
        for _ in range(JOIN_TRIES - 1):
            try:
                return self.wifi.join(ssid, name=name)
            except NetError as err:
                self.say(f"  ({err}; trying again)")
                time.sleep(self._join_pause)
        return self.wifi.join(ssid, name=name)

    def pair(self, setup_ssid: str) -> None:
        self.setup_ssid = setup_ssid
        try:
            ip, gw = self._join(setup_ssid, name="setup")
        except NetError as err:
            raise FlowError(f"couldn't join {setup_ssid}: {err}") from err
        self.say(f"Joined it as {ip}; sending the pairing message")
        reply = send_pairing(self.keys, pairing_request(self.hotspot_ssid, self.hotspot_psk, HOTSPOT_IP),
                             gw or SETUP_AP_IP, udp_send_recv=getattr(self.wifi, "udp_send_recv", None))
        self.wifi.down("setup")
        if not reply or reply.get("result") != "ok":
            raise FlowError(f"the FP2 didn't accept the pairing message (reply: {reply})")
        self.say(f"Paired (model {reply.get('model')}, mac {reply.get('mac')})")
        self.wifi.hotspot(self.hotspot_ssid, self.hotspot_psk)
        self.hotspot_up = True
        self.servers  # start them on the hotspot's address
        self.say(f"Hotspot {self.hotspot_ssid} is up; waiting for the FP2 to join it")

    def deliver(self, offer: Offer) -> None:
        self.servers.set_offer(offer)
        _wait(self.servers.connected, 150, "the FP2 joined no dispatcher within 150 s (it gives up and "
              "returns to setup mode; check the firewall messages above)")
        self.say(f"Pushed {offer.name}; the FP2 is downloading it")
        _wait(self.servers.downloaded, 180, "the FP2 didn't finish downloading the image")
        self.say("Downloaded. Keeping the hotspot up while the FP2 installs it...")
        # Keep the answer that saw it go: asking again can find the canary already back on the hotspot.
        end = time.monotonic() + 180
        downloads, told = self.servers.downloads, 1
        while self.wifi.stations():
            if downloads.started > told:
                told = downloads.started
                self.say(f"The FP2 is downloading it again (download {told}): the last one didn't arrive complete")
            if time.monotonic() >= end:
                raise FlowError("the FP2 is still on the hotspot 3 minutes after the download")
            time.sleep(self._station_poll_interval)
        if downloads.cut_short:
            raise FlowError(f"the FP2 left during download {downloads.started}, so it didn't install {offer.name}. "
                            "It gives up about 2 minutes after pairing and goes back to setup mode, still on its "
                            f"old firmware. {TRY_AGAIN}")
        self.say("The FP2 left the hotspot: it is rebooting into the new image")
        if self._post_leave_delay > 0:
            time.sleep(self._post_leave_delay)

    def backup(self, canary: bytes, outdir: Path) -> None:
        image = patch_canary(canary, self.hotspot_ssid, self.hotspot_psk)
        self.servers.canary_ip = None
        self.servers.log_event.clear()
        self.deliver(Offer(image, "fp2-backup-canary.bin"))
        end = time.monotonic() + 120
        while time.monotonic() < end and not (self.servers.canary_ip and
                                               any("canary: ready" in ln for ln in self.servers.log_lines)):
            self.servers.log_event.wait(2)
            self.servers.log_event.clear()
        if not self.servers.canary_ip:
            raise FlowError("the backup canary never reported in. It points the boot back at stock "
                            "before anything else, so the FP2 is on stock firmware again; see canary.log")
        self.say(f"Backup canary is online at {self.servers.canary_ip}")
        if backup_mod.run(self.servers.canary_ip, outdir, do_reboot=True, say=self.say,
                          http_connection=getattr(self.wifi, "http_connection", None)) != 0:
            raise FlowError("the backup didn't verify; the FP2 reboots into stock after 30 idle minutes, "
                            "or unplug it and plug it back in")

    def _back_in_setup_mode(self) -> bool:
        try:
            return self.setup_ssid is not None and any(s == self.setup_ssid for s, _, _ in self.wifi.fresh_scan())
        except NetError:
            return False

    def migrate(self, image: bytes, name: str, wifi_ssid: str | None, wifi_psk: str | None,
                bootstrap: bool) -> None:
        self.deliver(Offer(image, name))
        self._stop_hotspot()
        if not bootstrap:
            self.say("Your image is installed; the FP2 boots it now.")
            return
        self.say(f"Waiting for the ESPHome bootstrap's hotspot {BOOTSTRAP_AP_SSID}...")
        try:
            self.wifi.wait_for(f"^{BOOTSTRAP_AP_SSID}$", 120)
        except NetError as err:
            # Only now, after 2 minutes of scans: the first ones can still list it from before the pairing.
            if self._back_in_setup_mode():
                raise FlowError(f"the FP2 is back in setup mode ({self.setup_ssid}): it didn't install {name} and "
                                f"still runs its old firmware. {TRY_AGAIN}") from err
            # Seen 2026-12-01 when migrating a unit again after restore-stock:
            # ESPHome's saved Wi-Fi outlives the stock app, so the bootstrap
            # joined that network instead of opening its hotspot.
            raise FlowError(
                f"{err}. The FP2 took the bootstrap, but its hotspot didn't appear. If this unit ran ESPHome "
                "before (for example, migrated again after restore-stock), the bootstrap has joined the Wi-Fi "
                "that ESPHome saved: look for fp2-migrated-xxxxxx on that network and install your config. "
                f"Otherwise unplug the FP2, plug it back in and look for {BOOTSTRAP_AP_SSID}.") from err
        if not wifi_ssid:
            self.say(f"ESPHome is running. Join {BOOTSTRAP_AP_SSID} from a phone and pick your Wi-Fi there.")
            return
        try:
            self._join(BOOTSTRAP_AP_SSID, name="bootstrap")
        except NetError as err:
            raise FlowError(f"{err}. ESPHome is running on the FP2, only the Wi-Fi step is left: join "
                            f"{BOOTSTRAP_AP_SSID} from a phone and pick your Wi-Fi there.") from err
        q = urllib.parse.urlencode({"ssid": wifi_ssid, "psk": wifi_psk or ""})
        try:
            http_conn = getattr(self.wifi, "http_connection", None)
            if http_conn is not None:
                conn = http_conn(BOOTSTRAP_AP_IP, 80, timeout=15.0)
                try:
                    conn.request("GET", f"/wifisave?{q}", headers={"Connection": "close"})
                    resp = conn.getresponse()
                    resp.read()
                    if resp.status >= 400:
                        raise OSError(f"captive portal returned HTTP {resp.status}")
                finally:
                    conn.close()
            else:
                urllib.request.urlopen(f"http://{BOOTSTRAP_AP_IP}/wifisave?{q}", timeout=15).read()
        except OSError as err:
            raise FlowError(f"couldn't give the bootstrap your Wi-Fi details: {err}") from err
        self.wifi.down("bootstrap")
        self.say(f"Gave the FP2 your Wi-Fi ({wifi_ssid}); checking it moves over...")
        end = time.monotonic() + 90
        while time.monotonic() < end:
            if not any(s == BOOTSTRAP_AP_SSID for s, _, _ in self.wifi.fresh_scan()):
                self.say(f"The FP2 joined {wifi_ssid} (its setup hotspot closed).")
                return
        raise FlowError(f"the FP2 still shows {BOOTSTRAP_AP_SSID} after 90 s: wrong Wi-Fi password, or "
                        "the network is out of range. Join that hotspot from a phone to fix it.")
