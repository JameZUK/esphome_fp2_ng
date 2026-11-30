"""Client for the Aqara Home app's cloud API.

Only what this integration needs: log in, list the account's devices, ask
which firmware the cloud offers for one device, and download a file. It has
no Home Assistant imports so it can be tested on its own.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid
from typing import Any
from urllib.parse import urlparse

import aiohttp
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .const import (
    APP_HEADERS,
    APP_KEYS,
    DEVICES_PATH,
    DOWNLOAD_HOSTS,
    FIRMWARE_PATH,
    LOGIN_PATH,
    REPORT_VERSION_PATH,
    RSA_EXPONENT,
    RSA_MODULUS_HEX,
)

CODE_OK = "0"
CODE_BAD_SIGNATURE = "106"
CODE_TOKEN_EXPIRED = "108"
# "This device is deleted or you do not have permission to perform this
# operation": the account no longer has the device, for example an FP2 moved
# to ESPHome, deleted in the app, or no longer shared with this account.
CODE_DEVICE_GONE = "706"
REQUEST_TIMEOUT = aiohttp.ClientTimeout(total=20)


class AqaraApiError(Exception):
    """The server could not be reached or answered with an error."""


class AqaraDeviceGoneError(AqaraApiError):
    """The account no longer has this device (Aqara error 706)."""


class AqaraAuthError(AqaraApiError):
    """The login was refused, or the saved login has expired."""


def password_md5(password: str) -> str:
    """The app sends (and this integration stores) only the password's MD5."""
    return hashlib.md5(password.encode()).hexdigest()


def encrypt_password(pw_md5: str) -> str:
    """base64(RSA-PKCS#1 v1.5(md5 hex)), as the app sends it (encryptType 2)."""
    key = rsa.RSAPublicNumbers(RSA_EXPONENT, int(RSA_MODULUS_HEX, 16)).public_key()
    return base64.b64encode(key.encrypt(pw_md5.encode(), padding.PKCS1v15())).decode()


def sign(app_id: str, app_key: str, nonce: str, timestamp: str, token: str | None, payload: str) -> str:
    """Request signature: MD5 over the headers, the query or body, and the app key."""
    tok = f"&Token={token}" if token else ""
    src = f"Appid={app_id}&Nonce={nonce}&Time={timestamp}{tok}&{payload}&{app_key}"
    return hashlib.md5(src.encode()).hexdigest()


def is_aqara_download_url(url: str) -> bool:
    """True for an http(s) URL on one of Aqara's own hosts."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    return parsed.scheme in ("http", "https") and any(
        host == h or host.endswith("." + h) for h in DOWNLOAD_HOSTS
    )


class AqaraAppApi:
    """A session with the Aqara Home app API for one account."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        host: str,
        user_id: str | None = None,
        token: str | None = None,
    ) -> None:
        self._session = session
        self._host = host.rstrip("/")
        self.user_id = user_id
        self.token = token
        self._keys = list(APP_KEYS)

    async def _request(self, method: str, path: str, payload: str) -> dict[str, Any]:
        """Send one signed request; try each app key pair until one is accepted."""
        for app_id, app_key in list(self._keys):
            nonce = hashlib.md5(uuid.uuid4().hex.encode()).hexdigest()
            timestamp = str(int(time.time() * 1000))
            headers = {
                **APP_HEADERS,
                "PhoneId": str(uuid.uuid4()).upper(),
                "Appid": app_id,
                "Nonce": nonce,
                "Time": timestamp,
                "Content-Type": "application/json",
                "Sign": sign(app_id, app_key, nonce, timestamp, self.token, payload),
            }
            if self.token:
                headers["Token"] = self.token
            if self.user_id:
                headers["Userid"] = str(self.user_id)
            url = self._host + path
            if method == "GET" and payload:
                url += "?" + payload
            body = payload if method == "POST" else None
            try:
                async with self._session.request(
                    method, url, data=body, headers=headers, timeout=REQUEST_TIMEOUT
                ) as resp:
                    text = await resp.text()
                    status = resp.status
            except (aiohttp.ClientError, TimeoutError) as err:
                raise AqaraApiError(f"cannot reach {self._host}: {err}") from err
            try:
                data = json.loads(text)
            except ValueError as err:
                raise AqaraApiError(f"unexpected reply from {self._host} (HTTP {status})") from err
            if str(data.get("code")) == CODE_BAD_SIGNATURE:
                continue
            # Try the pair that worked first next time.
            self._keys.remove((app_id, app_key))
            self._keys.insert(0, (app_id, app_key))
            return data
        raise AqaraApiError(f"{self._host} refused every app signature (code {CODE_BAD_SIGNATURE})")

    @staticmethod
    def _check(data: dict[str, Any]) -> Any:
        code = str(data.get("code"))
        if code == CODE_TOKEN_EXPIRED:
            raise AqaraAuthError("the Aqara login has expired")
        if code == CODE_DEVICE_GONE:
            raise AqaraDeviceGoneError(f"Aqara error {code}: {data.get('message')}")
        if code != CODE_OK:
            raise AqaraApiError(f"Aqara error {code}: {data.get('message')}")
        return data.get("result")

    async def login(self, account: str, pw_md5: str) -> None:
        """Log in; sets user_id and token. pw_md5 is password_md5(password)."""
        body = json.dumps(
            {"account": account, "encryptType": 2, "password": encrypt_password(pw_md5)}
        )
        self.user_id = None
        self.token = None
        data = await self._request("POST", LOGIN_PATH, body)
        if str(data.get("code")) != CODE_OK:
            raise AqaraAuthError(f"login refused (code {data.get('code')}: {data.get('message')})")
        result = data.get("result") or {}
        if not result.get("userId") or not result.get("token"):
            raise AqaraApiError("login reply has no userId or token")
        self.user_id = str(result["userId"])
        self.token = str(result["token"])

    async def devices(self) -> list[dict[str, Any]]:
        """Every device on the account: did, model, deviceName, firmwareVersion, …"""
        devices: list[dict[str, Any]] = []
        start = 0
        while True:
            result = self._check(
                await self._request("GET", DEVICES_PATH, f"size=300&startIndex={start}")
            )
            page = (result or {}).get("devices") or []
            devices.extend(page)
            if len(page) < 300:
                return devices
            start += len(page)

    async def firmware(self, did: str) -> list[dict[str, Any]]:
        """One entry per firmware part of the device; an offered update has
        upgradeFirmware.downloadUrl. The cloud only offers firmware newer than
        the version it has stored for the device."""
        return self._check(await self._request("GET", FIRMWARE_PATH, f"did={did}")) or []

    async def report_version(self, did: str, model: str, version: str) -> None:
        """Tell the cloud which firmware a device runs, as the app does for
        Bluetooth devices. The request body isn't known for certain (the app
        builds it in code its packer hides), so two likely shapes are tried:
        the one the FP2 itself uses for this path, then a flat one."""
        bodies = (
            {"did": did, "data": {"model": model, "firmwareVersion": version}},
            {"did": did, "model": model, "firmwareVersion": version},
        )
        last: dict[str, Any] = {}
        for body in bodies:
            last = await self._request("POST", REPORT_VERSION_PATH, json.dumps(body, separators=(",", ":")))
            code = str(last.get("code"))
            if code == CODE_TOKEN_EXPIRED:
                raise AqaraAuthError("the Aqara login has expired")
            if code == CODE_OK:
                return
        raise AqaraApiError(f"version report refused (code {last.get('code')}: {last.get('message')})")

    async def download(self, url: str, max_size: int) -> bytes:
        """Download a firmware file from Aqara's CDN (always over HTTPS)."""
        if not is_aqara_download_url(url):
            raise AqaraApiError(f"refusing to download from {urlparse(url).hostname!r}")
        https_url = urlparse(url)._replace(scheme="https").geturl()
        chunks: list[bytes] = []
        total = 0
        try:
            async with self._session.get(
                https_url, timeout=aiohttp.ClientTimeout(total=300)
            ) as resp:
                if resp.status != 200:
                    raise AqaraApiError(f"download failed: HTTP {resp.status}")
                async for chunk in resp.content.iter_chunked(65536):
                    total += len(chunk)
                    if total > max_size:
                        raise AqaraApiError(f"download larger than {max_size} bytes")
                    chunks.append(chunk)
        except (aiohttp.ClientError, TimeoutError) as err:
            raise AqaraApiError(f"download failed: {err}") from err
        return b"".join(chunks)
