"""Pair a stock FP2 in setup mode over its open access point.

A stock FP2 that isn't set up (new, or reset with a 10 s button hold) opens
the open hotspot `lumi-motion-agl001_miapXXXX` at 192.168.4.1 for 10 minutes
after power-up. One datagram to UDP 10008, JSON encrypted with the shared
key, gives it Wi-Fi details and a `country_domain`. It replies, joins that
Wi-Fi about 2 s later and connects to `country_domain`:5050. It drops the
Wi-Fi details again if nothing there binds it within about 120 s.
"""

from __future__ import annotations

import json
import secrets
import socket

from .crypto import decrypt, encrypt
from .keys import SharedKeys

PAIR_PORT = 10008
SETUP_AP_IP = "192.168.4.1"  # CONFIRMED on unit FC1C (2026-11-29)
SETUP_SSID_PREFIX = "lumi-motion-agl001_miap"


def pairing_request(ssid: str, password: str, server: str) -> dict:
    return {"ssid": ssid, "passwd": password, "bindKey": secrets.token_hex(8), "country_domain": server}


def send_pairing(keys: SharedKeys, request: dict, ap_ip: str = SETUP_AP_IP, timeout: float = 5.0,
                 tries: int = 3, udp_send_recv=None) -> dict | None:
    """Send the pairing datagram; return the unit's decrypted reply, or None."""
    payload = encrypt(keys, json.dumps(request, separators=(",", ":")).encode())
    if udp_send_recv is not None:
        for _ in range(tries):
            try:
                data = udp_send_recv(ap_ip, PAIR_PORT, payload, timeout=timeout)
                return json.loads(decrypt(keys, data))
            except (TimeoutError, OSError):
                continue
            except ValueError:
                return {"result": "unreadable reply"}
        return None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        for _ in range(tries):
            sock.sendto(payload, (ap_ip, PAIR_PORT))
            try:
                data, _ = sock.recvfrom(2048)
                return json.loads(decrypt(keys, data))
            except (TimeoutError, socket.timeout):
                continue
            except ValueError:
                return {"result": "unreadable reply"}
    return None
