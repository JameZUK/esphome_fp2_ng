"""Constants for the Aqara FP2 Firmware integration."""

from datetime import timedelta

DOMAIN = "aqara_fp2_firmware"

# Aqara Home app API servers, by account region.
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
# The app reports a device's firmware version here (used for Bluetooth devices).
REPORT_VERSION_PATH = "/app/v1.0/lumi/dev/info/upload"

# Requests are signed with one of the Aqara Home app's (Appid, Appkey) pairs.
# The pairs and the request format follow the public Aqara-Firmware-Query
# tool (github.com/absent42/Aqara-Firmware-Query); the app IDs were also found
# in Aqara Home 6.1.5 (docs/radar-firmware-versions.md#getting-official-images).
APP_KEYS = [
    ("7be1984f0556276133336839", "Jddz01kIORDYrBzqGYgpUXKBnIHfW8E3"),
    ("94549908487478b220992a70", "Jddz01kIORDYrBzqGYgpUXKBnIHfW8E3"),
    ("94549908487478b220992a70", "euGhPe2rcmxwculATNj45eEtnd50zp0I"),
]

# Headers the app sends with every request.
APP_HEADERS = {
    "User-Agent": "okhttp/4.12.0",
    "App-Version": "6.1.6",
    "Sys-Type": "1",
    "Lang": "en",
    "Phone-Model": "Pixel 6##Mobile",
}

# The app RSA-encrypts the password's MD5 with this key (the certificate from
# the app's native SDK, LumiDevSDK.getCert()).
RSA_EXPONENT = 65537
RSA_MODULUS_HEX = (
    "86e3ab25079ef4d77249b3856f8f9715c8ca51f5bf81d85f98254eaa8411186e"
    "212621d5a914fa4eb818a40ecd8570f4b5f4c896ab522b9b126d908086baba88"
    "99152de253faf3c2169449aa1df4b14917f6f9a1f4707f15599d8e6999f90d64"
    "881c83c117693133bd6af2cb66a18895d2866cad9cc11ec32e0700382d077107"
)

# Only download firmware from Aqara's own hosts.
DOWNLOAD_HOSTS = ("aqara.com", "aqara.cn")

FP2_MODEL = "lumi.motion.agl001"
RADAR_FIRMWARE_TYPE = "zigbee"  # the FP2's radar image
MAIN_FIRMWARE_TYPE = "main"  # the ESP32 app

# Radar images known by name, by build. The cloud offers the radar file only to
# an FP2 already on the matching ESP32 app; a device still on an older app is
# offered the app ("main") alone. When that happens the radar file is looked
# for in the same CDN folder as the app. Names from the public
# Aqara-Firmware-Query README.
KNOWN_RADAR_FILES = {
    100: "20250923130946_lumi.motion.agl001_radar_V0100_20250920_445ED8.bin",
}

CONF_REGION = "region"
CONF_PASSWORD_MD5 = "password_md5"
CONF_USER_ID = "user_id"
CONF_TOKEN = "token"
CONF_DIDS = "dids"
# Offline FP2s to report as one radar build behind (opt-in, experimental).
CONF_REPORT_DIDS = "report_dids"

SCAN_INTERVAL = timedelta(hours=6)

# Downloaded images and the manifest the ESPHome update entity reads are kept
# in <config>/aqara_fp2_firmware and served, without login, at this path.
FILES_DIR = "aqara_fp2_firmware"
URL_PATH = "/aqara_fp2_firmware"
MANIFEST_FILE = "radar_manifest.json"
MAX_IMAGE_SIZE = 8 * 1024 * 1024
RELEASE_NOTES_URL = (
    "https://github.com/JameZUK/esphome_fp2_ng/blob/main/docs/radar-firmware-versions.md"
)
