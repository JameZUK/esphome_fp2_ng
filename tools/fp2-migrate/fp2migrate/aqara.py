"""Fetch the stock FP2 app from the user's Aqara account (``--aqara-login``).

A synchronous, standard-library port of the Aqara FP2 integration's client
(custom_components/aqara_fp2/api.py): log in as the Aqara Home app does, list
the account's FP2s, and download the ESP32 app file the cloud offers one of
them. The cloud offers the app only to a unit on an older version; units on
the latest get nothing, and then the default CDN download or --stock-image is
the way. The password is used for this login only and never stored.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
import urllib.error
import urllib.request
import uuid
from typing import Any
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric import padding, rsa

REGIONS = {
    "EU": "https://rpc-ger.aqara.com",
    "US": "https://aiot-rpc-usa.aqara.com",
    "CN": "https://aiot-rpc.aqara.cn",
    "RU": "https://rpc-ru.aqara.com",
    "KR": "https://rpc-kr.aqara.com",
    "AU": "https://rpc-au.aqara.com",
}
LOGIN_PATH = "/app/v1.0/lumi/user/login"
DEVICES_PATH = "/app/v1.0/lumi/app/position/device/query"
FIRMWARE_PATH = "/app/v1.0/lumi/ota/query/firmware"
# The Aqara Home app's (Appid, Appkey) pairs and headers, as in the integration
# (from the public Aqara-Firmware-Query tool).
APP_KEYS = [
    ("7be1984f0556276133336839", "Jddz01kIORDYrBzqGYgpUXKBnIHfW8E3"),
    ("94549908487478b220992a70", "Jddz01kIORDYrBzqGYgpUXKBnIHfW8E3"),
    ("94549908487478b220992a70", "euGhPe2rcmxwculATNj45eEtnd50zp0I"),
]
APP_HEADERS = {"User-Agent": "okhttp/4.12.0", "App-Version": "6.1.6", "Sys-Type": "1", "Lang": "en",
               "Phone-Model": "Pixel 6##Mobile"}
RSA_EXPONENT = 65537
RSA_MODULUS_HEX = (
    "86e3ab25079ef4d77249b3856f8f9715c8ca51f5bf81d85f98254eaa8411186e"
    "212621d5a914fa4eb818a40ecd8570f4b5f4c896ab522b9b126d908086baba88"
    "99152de253faf3c2169449aa1df4b14917f6f9a1f4707f15599d8e6999f90d64"
    "881c83c117693133bd6af2cb66a18895d2866cad9cc11ec32e0700382d077107"
)
DOWNLOAD_HOSTS = ("aqara.com", "aqara.cn")
FP2_MODEL = "lumi.motion.agl001"
CODE_OK, CODE_BAD_SIGNATURE = "0", "106"


class AqaraError(Exception):
    pass


def _sign(app_id: str, app_key: str, nonce: str, ts: str, token: str | None, payload: str) -> str:
    tok = f"&Token={token}" if token else ""
    return hashlib.md5(f"Appid={app_id}&Nonce={nonce}&Time={ts}{tok}&{payload}&{app_key}".encode()).hexdigest()


def _encrypt_password(password: str) -> str:
    pw_md5 = hashlib.md5(password.encode()).hexdigest()
    key = rsa.RSAPublicNumbers(RSA_EXPONENT, int(RSA_MODULUS_HEX, 16)).public_key()
    return base64.b64encode(key.encrypt(pw_md5.encode(), padding.PKCS1v15())).decode()


class AqaraApp:
    def __init__(self, region: str):
        if region not in REGIONS:
            raise AqaraError(f"unknown region {region!r}; one of {', '.join(REGIONS)}")
        self.host = REGIONS[region]
        self.user_id: str | None = None
        self.token: str | None = None

    def _request(self, method: str, path: str, payload: str) -> dict[str, Any]:
        for app_id, app_key in APP_KEYS:
            nonce = hashlib.md5(uuid.uuid4().hex.encode()).hexdigest()
            ts = str(int(time.time() * 1000))
            headers = {**APP_HEADERS, "PhoneId": str(uuid.uuid4()).upper(), "Appid": app_id, "Nonce": nonce,
                       "Time": ts, "Content-Type": "application/json",
                       "Sign": _sign(app_id, app_key, nonce, ts, self.token, payload)}
            if self.token:
                headers["Token"] = self.token
            if self.user_id:
                headers["Userid"] = self.user_id
            url = self.host + path + (f"?{payload}" if method == "GET" and payload else "")
            req = urllib.request.Request(url, data=payload.encode() if method == "POST" else None,
                                         headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=20) as r:
                    data = json.loads(r.read())
            except (urllib.error.URLError, TimeoutError, ValueError) as err:
                raise AqaraError(f"can't reach {self.host}: {err}") from err
            if str(data.get("code")) != CODE_BAD_SIGNATURE:
                return data
        raise AqaraError(f"{self.host} refused every app signature")

    def login(self, account: str, password: str) -> None:
        body = json.dumps({"account": account, "encryptType": 2, "password": _encrypt_password(password)})
        data = self._request("POST", LOGIN_PATH, body)
        result = data.get("result") or {}
        if str(data.get("code")) != CODE_OK or not result.get("token"):
            raise AqaraError(f"login refused (code {data.get('code')}: {data.get('message')})")
        self.user_id, self.token = str(result["userId"]), str(result["token"])

    def _result(self, method: str, path: str, payload: str) -> Any:
        data = self._request(method, path, payload)
        if str(data.get("code")) != CODE_OK:
            raise AqaraError(f"Aqara error {data.get('code')}: {data.get('message')}")
        return data.get("result")

    def fp2_dids(self) -> list[str]:
        dids, start = [], 0
        while True:
            page = (self._result("GET", DEVICES_PATH, f"size=300&startIndex={start}") or {}).get("devices") or []
            dids += [d["did"] for d in page if d.get("model") == FP2_MODEL and d.get("did")]
            if len(page) < 300:
                return dids
            start += len(page)

    def offered_app_url(self, did: str) -> str | None:
        for part in self._result("GET", FIRMWARE_PATH, f"did={did}") or []:
            url = (part.get("upgradeFirmware") or {}).get("downloadUrl")
            if part.get("firmwareType") == "main" and url:
                return url
        return None


def download_offered_app(region: str, account: str, password: str, progress=print) -> tuple[bytes, str]:
    """Log in and download the app file offered to one of the account's FP2s."""
    app = AqaraApp(region)
    app.login(account, password)
    dids = app.fp2_dids()
    if not dids:
        raise AqaraError("this Aqara account has no FP2")
    for did in dids:
        url = app.offered_app_url(did)
        if not url:
            continue
        host = (urlparse(url).hostname or "").lower()
        if not any(host == h or host.endswith("." + h) for h in DOWNLOAD_HOSTS):
            raise AqaraError(f"refusing to download from {host!r}")
        progress(f"Downloading the app Aqara offers FP2 {did[-6:]}...")
        with urllib.request.urlopen(urlparse(url)._replace(scheme="https").geturl(), timeout=120) as r:
            return r.read(0x200001), url
    raise AqaraError("Aqara offers no app file to this account's FP2s (they run the latest); "
                     "use the default CDN download or --stock-image")
