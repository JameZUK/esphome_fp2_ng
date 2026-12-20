#include "bridge_proto.h"

#include <string.h>

uint32_t bridge_crc32(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t) data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

size_t bridge_encode_frame(uint8_t *out, size_t out_cap, uint8_t msg_type, uint16_t seq,
                           const uint8_t *payload, uint16_t payload_len)
{
    if (out == NULL || payload_len > BRIDGE_MAX_PAYLOAD) {
        return 0;
    }
    size_t total = (size_t) BRIDGE_HEADER_LEN + payload_len + BRIDGE_CRC_LEN;
    if (out_cap < total) {
        return 0;
    }
    if (payload_len > 0 && payload == NULL) {
        return 0;
    }

    out[0] = BRIDGE_MAGIC_0;
    out[1] = BRIDGE_MAGIC_1;
    out[2] = BRIDGE_PROTO_VERSION;
    out[3] = msg_type;
    bridge_put_u16_le(out + 4, seq);
    bridge_put_u16_le(out + 6, payload_len);
    if (payload_len > 0) {
        memcpy(out + BRIDGE_HEADER_LEN, payload, payload_len);
    }

    uint32_t crc = bridge_crc32(out + 2, (size_t) (BRIDGE_HEADER_LEN - 2u) + payload_len);
    bridge_put_u32_le(out + BRIDGE_HEADER_LEN + payload_len, crc);
    return total;
}

void bridge_parser_init(bridge_parser_t *p)
{
    memset(p, 0, sizeof(*p));
}

static void parser_consume(bridge_parser_t *p, size_t n)
{
    if (n >= p->len) {
        p->len = 0;
    } else if (n > 0) {
        memmove(p->buf, p->buf + n, p->len - n);
        p->len -= n;
    }
}

static void parser_drain(bridge_parser_t *p, bridge_frame_cb_t cb, void *ctx)
{
    while (p->len > 0) {
        /* 1. Sync to MAGIC_0 */
        if (p->buf[0] != BRIDGE_MAGIC_0) {
            size_t skip = 1;
            while (skip < p->len && p->buf[skip] != BRIDGE_MAGIC_0) {
                skip++;
            }
            p->dropped_bytes += (uint32_t) skip;
            parser_consume(p, skip);
            continue;
        }
        if (p->len < 2) {
            return;
        }
        /* 2. Check MAGIC_1 */
        if (p->buf[1] != BRIDGE_MAGIC_1) {
            p->dropped_bytes += 1;
            parser_consume(p, 1);
            continue;
        }
        if (p->len < BRIDGE_HEADER_LEN) {
            return;
        }
        /* 3. Validate version and payload length */
        uint8_t version = p->buf[2];
        uint16_t plen = bridge_get_u16_le(p->buf + 6);
        if (version != BRIDGE_PROTO_VERSION || plen > BRIDGE_MAX_PAYLOAD) {
            p->dropped_bytes += 1;
            parser_consume(p, 1);
            continue;
        }

        size_t total = (size_t) BRIDGE_HEADER_LEN + plen + BRIDGE_CRC_LEN;
        if (p->len < total) {
            return;
        }

        /* 4. Verify CRC32 over [2 .. 8 + plen) */
        uint32_t want_crc = bridge_get_u32_le(p->buf + BRIDGE_HEADER_LEN + plen);
        uint32_t got_crc = bridge_crc32(p->buf + 2, (size_t) (BRIDGE_HEADER_LEN - 2u) + plen);
        if (got_crc != want_crc) {
            p->bad_crc_count += 1;
            p->dropped_bytes += 1;
            parser_consume(p, 1);
            continue;
        }

        /* 5. Deliver valid frame */
        bridge_frame_t f = {
            .msg_type = p->buf[3],
            .seq = bridge_get_u16_le(p->buf + 4),
            .payload_len = plen,
            .payload = (plen > 0) ? (p->buf + BRIDGE_HEADER_LEN) : NULL,
        };
        if (cb != NULL) {
            cb(&f, ctx);
        }
        parser_consume(p, total);
    }
}

void bridge_parser_feed(bridge_parser_t *p, const uint8_t *data, size_t len,
                        bridge_frame_cb_t cb, void *ctx)
{
    if (p == NULL || data == NULL || len == 0) {
        return;
    }

    size_t off = 0;
    while (off < len) {
        size_t avail = BRIDGE_MAX_FRAME - p->len;
        if (avail == 0) {
            /* Buffer full without a valid frame: advance 1 byte and resync. */
            p->dropped_bytes += 1;
            parser_consume(p, 1);
            parser_drain(p, cb, ctx);
            continue;
        }
        size_t take = len - off;
        if (take > avail) {
            take = avail;
        }
        memcpy(p->buf + p->len, data + off, take);
        p->len += take;
        off += take;
        parser_drain(p, cb, ctx);
    }
}
