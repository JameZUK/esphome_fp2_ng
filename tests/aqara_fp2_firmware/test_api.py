"""The Aqara app API client, against a mocked server."""

import hashlib

import pytest

from custom_components.aqara_fp2_firmware.api import (
    AqaraApiError,
    AqaraAppApi,
    AqaraAuthError,
    encrypt_password,
    is_aqara_download_url,
    password_md5,
    sign,
)
from custom_components.aqara_fp2_firmware.const import APP_KEYS, FIRMWARE_PATH, LOGIN_PATH
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

HOST = "https://rpc-ger.aqara.com"


def test_sign_matches_the_app_format() -> None:
    expected = hashlib.md5(b"Appid=a&Nonce=n&Time=1&Token=t&did=x&k").hexdigest()
    assert sign("a", "k", "n", "1", "t", "did=x") == expected
    no_token = hashlib.md5(b"Appid=a&Nonce=n&Time=1&{}&k").hexdigest()
    assert sign("a", "k", "n", "1", None, "{}") == no_token


def test_password_handling() -> None:
    md5 = password_md5("secret")
    assert md5 == hashlib.md5(b"secret").hexdigest()
    one, two = encrypt_password(md5), encrypt_password(md5)
    assert len(one) == 172 and one != two  # 1024-bit RSA, random PKCS#1 padding


def test_download_hosts() -> None:
    assert is_aqara_download_url("https://cdn.aqara.com/cdn/x.bin")
    assert is_aqara_download_url("http://cdn.aqara.cn/x.bin")
    assert not is_aqara_download_url("https://cdn.aqara.com.evil.example/x.bin")
    assert not is_aqara_download_url("https://example.com/aqara.com/x.bin")
    assert not is_aqara_download_url("ftp://cdn.aqara.com/x.bin")


async def test_login_tries_the_next_key_on_code_106(hass: HomeAssistant, aioclient_mock) -> None:
    aioclient_mock.post(HOST + LOGIN_PATH, json={"code": 106, "message": "sign"})
    api = AqaraAppApi(async_get_clientsession(hass), HOST)
    with pytest.raises(AqaraApiError, match="refused every app signature"):
        await api.login("me@example.com", password_md5("pw"))
    assert aioclient_mock.call_count == len(APP_KEYS)

    aioclient_mock.clear_requests()
    aioclient_mock.post(HOST + LOGIN_PATH, json={"code": 0, "result": {"userId": 42, "token": "tok"}})
    md5 = password_md5("secret-password")
    await api.login("me@example.com", md5)
    assert (api.user_id, api.token) == ("42", "tok")
    method, url, body, headers = aioclient_mock.mock_calls[0]
    # Neither the password nor its MD5 travels in clear.
    assert "secret-password" not in body and md5 not in body and headers["Appid"]


async def test_login_refused(hass: HomeAssistant, aioclient_mock) -> None:
    aioclient_mock.post(HOST + LOGIN_PATH, json={"code": 101, "message": "wrong password"})
    api = AqaraAppApi(async_get_clientsession(hass), HOST)
    with pytest.raises(AqaraAuthError, match="refused"):
        await api.login("me@example.com", password_md5("pw"))


async def test_expired_token(hass: HomeAssistant, aioclient_mock) -> None:
    aioclient_mock.get(HOST + FIRMWARE_PATH, json={"code": 108, "message": "token expired"})
    api = AqaraAppApi(async_get_clientsession(hass), HOST, "42", "old")
    with pytest.raises(AqaraAuthError):
        await api.firmware("lumi1.0011")


async def test_download_refuses_other_hosts(hass: HomeAssistant) -> None:
    api = AqaraAppApi(async_get_clientsession(hass), HOST)
    with pytest.raises(AqaraApiError, match="refusing"):
        await api.download("https://example.com/x.bin", 1000)
