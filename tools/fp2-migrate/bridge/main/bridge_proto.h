/*
 * Wire protocol framing and CRC32 for the fp2-migrate ESP32 USB Wi-Fi Bridge.
 *
 * Pure C11 with zero ESP-IDF dependencies so it can be unit-tested directly
 * on the host with AddressSanitizer / UndefinedBehaviorSanitizer.
 *
 * Frame layout:
 *   [0]      0xA5 (BRIDGE_MAGIC_0)
 *   [1]      0x5A (BRIDGE_MAGIC_1)
 *   [2]      0x01 (BRIDGE_PROTO_VERSION)
 *   [3]      msg_type (bridge_msg_type_t)
 *   [4..5]   seq (uint16 little-endian)
 *   [6..7]   payload_len (uint16 little-endian, 0..BRIDGE_MAX_PAYLOAD)
 *   [8..]    payload (payload_len bytes)
 *   [8+len..11+len]  IEEE 802.3 CRC32 (uint32 little-endian) over bytes [2 .. 8+len)
 */
#ifndef BRIDGE_PROTO_H
#define BRIDGE_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BRIDGE_FW_MAJOR 1
#define BRIDGE_FW_MINOR 0
#define BRIDGE_FW_PATCH 0

#define BRIDGE_MAGIC_0 0xA5u
#define BRIDGE_MAGIC_1 0x5Au
#define BRIDGE_PROTO_VERSION 0x01u

#define BRIDGE_HEADER_LEN 8u
#define BRIDGE_CRC_LEN 4u
#define BRIDGE_MAX_PAYLOAD 4096u
#define BRIDGE_MAX_FRAME (BRIDGE_HEADER_LEN + BRIDGE_MAX_PAYLOAD + BRIDGE_CRC_LEN)
#define BRIDGE_MAX_STREAM_CHUNK 4000u

#define BRIDGE_TRANSPORT_UART0 1u
#define BRIDGE_TRANSPORT_USB_SERIAL_JTAG 2u
#define BRIDGE_TRANSPORT_USB_CDC 3u

#define BRIDGE_CAP_BAUD_SWITCH 0x01u

#define BRIDGE_CLOSE_FIN 0x01u
#define BRIDGE_CLOSE_RST 0x02u

typedef enum {
    /* System */
    BRIDGE_CMD_PING = 0x01,
    BRIDGE_CMD_INFO = 0x02,
    BRIDGE_CMD_SET_BAUD = 0x03,
    BRIDGE_CMD_RESET = 0x04,

    /* Wi-Fi */
    BRIDGE_CMD_WIFI_SCAN = 0x10,
    BRIDGE_CMD_STA_CONNECT = 0x11,
    BRIDGE_CMD_STA_DISCONNECT = 0x12,
    BRIDGE_CMD_AP_START = 0x13,
    BRIDGE_CMD_AP_STOP = 0x14,
    BRIDGE_CMD_AP_STATIONS = 0x15,

    /* UDP */
    BRIDGE_CMD_UDP_SEND_RECV = 0x20,

    /* Multiplexed TCP streams */
    BRIDGE_CMD_TCP_LISTEN = 0x30,
    BRIDGE_CMD_TCP_UNLISTEN = 0x31,
    BRIDGE_CMD_TCP_CONNECT = 0x32,
    BRIDGE_MSG_STREAM_DATA = 0x33,
    BRIDGE_MSG_STREAM_WINDOW = 0x34,
    BRIDGE_MSG_STREAM_CLOSE = 0x35,

    /* Responses */
    BRIDGE_RESP_OK = 0x81,
    BRIDGE_RESP_ERR = 0x82,

    /* Asynchronous events (ESP32 -> Host) */
    BRIDGE_EVT_AP_STA_CONNECTED = 0x90,
    BRIDGE_EVT_AP_STA_DISCONNECTED = 0x91,
    BRIDGE_EVT_AP_STA_IP_ASSIGNED = 0x92,
    BRIDGE_EVT_TCP_ACCEPT = 0x93,
    BRIDGE_EVT_LOG = 0x94,
} bridge_msg_type_t;

typedef enum {
    BRIDGE_ERR_UNKNOWN = 1,
    BRIDGE_ERR_INVALID_ARG = 2,
    BRIDGE_ERR_UNSUPPORTED = 3,
    BRIDGE_ERR_TIMEOUT = 4,
    BRIDGE_ERR_BUSY = 5,
    BRIDGE_ERR_NO_MEM = 6,
    BRIDGE_ERR_WIFI = 7,
    BRIDGE_ERR_NET = 8,
    BRIDGE_ERR_NOT_FOUND = 9,
} bridge_err_code_t;

typedef struct {
    uint8_t msg_type;
    uint16_t seq;
    uint16_t payload_len;
    const uint8_t *payload;
} bridge_frame_t;

typedef struct {
    uint8_t buf[BRIDGE_MAX_FRAME];
    size_t len;
    uint32_t bad_crc_count;
    uint32_t dropped_bytes;
} bridge_parser_t;

/* Little-endian helpers */
static inline uint16_t bridge_get_u16_le(const uint8_t *p)
{
    return (uint16_t) p[0] | ((uint16_t) p[1] << 8);
}

static inline uint32_t bridge_get_u32_le(const uint8_t *p)
{
    return (uint32_t) p[0] | ((uint32_t) p[1] << 8) | ((uint32_t) p[2] << 16) | ((uint32_t) p[3] << 24);
}

static inline void bridge_put_u16_le(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t) (v & 0xFFu);
    p[1] = (uint8_t) ((v >> 8) & 0xFFu);
}

static inline void bridge_put_u32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t) (v & 0xFFu);
    p[1] = (uint8_t) ((v >> 8) & 0xFFu);
    p[2] = (uint8_t) ((v >> 16) & 0xFFu);
    p[3] = (uint8_t) ((v >> 24) & 0xFFu);
}

/* Standard IEEE 802.3 CRC32 (matches Python zlib.crc32). */
uint32_t bridge_crc32(const uint8_t *data, size_t len);

/* Encode a frame into out (must hold at least payload_len + 12 bytes).
 * Returns encoded byte length, or 0 on error. */
size_t bridge_encode_frame(uint8_t *out, size_t out_cap, uint8_t msg_type, uint16_t seq,
                           const uint8_t *payload, uint16_t payload_len);

/* Initialize a streaming parser. */
void bridge_parser_init(bridge_parser_t *p);

/* Feed bytes into parser; invokes cb for each valid frame found.
 * Safely skips stray log bytes and recovers from bad CRCs or invalid headers.
 * Note: on CRC failure the parser advances 1 byte and scans forward for the next
 * magic+header+CRC match. If a corrupted outer frame's payload itself contained a
 * valid-looking frame (magic, version, length, and matching CRC32), resync would
 * deliver those inner bytes as a frame (unlikely by accident given the 32-bit CRC). */
typedef void (*bridge_frame_cb_t)(const bridge_frame_t *frame, void *ctx);
void bridge_parser_feed(bridge_parser_t *p, const uint8_t *data, size_t len,
                        bridge_frame_cb_t cb, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* BRIDGE_PROTO_H */
