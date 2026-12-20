/*
 * Host-compiled unit tests for bridge_proto.c and bridge_flow.c.
 *
 * Build & run on macOS / Linux:
 *   cc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined \
 *      -I../main ../main/bridge_proto.c ../main/bridge_flow.c test_proto.c -o test_proto && ./test_proto
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bridge_flow.h"
#include "bridge_proto.h"

typedef struct {
    int count;
    uint8_t types[16];
    uint16_t seqs[16];
    uint16_t lens[16];
    uint8_t payloads[16][64];
} capture_t;

static void on_test_frame(const bridge_frame_t *f, void *ctx)
{
    capture_t *c = (capture_t *) ctx;
    assert(c->count < 16);
    int idx = c->count++;
    c->types[idx] = f->msg_type;
    c->seqs[idx] = f->seq;
    c->lens[idx] = f->payload_len;
    if (f->payload_len > 0 && f->payload_len <= 64) {
        memcpy(c->payloads[idx], f->payload, f->payload_len);
    }
}

static void test_crc32_known_vectors(void)
{
    /* Standard IEEE 802.3 CRC32("123456789") == 0xCBF43926 */
    const uint8_t v[] = "123456789";
    assert(bridge_crc32(v, 9) == 0xCBF43926u);
    assert(bridge_crc32(v, 0) == 0x00000000u);
}

static void test_roundtrip_and_noise_resync(void)
{
    uint8_t f1[BRIDGE_MAX_FRAME];
    uint8_t f2[BRIDGE_MAX_FRAME];
    const uint8_t p1[] = "hello-fp2";
    const uint8_t p2[] = {0xA5, 0x5A, 0x01, 0x02, 0xFF}; /* contains magic bytes inside payload! */

    size_t l1 = bridge_encode_frame(f1, sizeof(f1), BRIDGE_CMD_PING, 42, p1, sizeof(p1) - 1);
    size_t l2 = bridge_encode_frame(f2, sizeof(f2), BRIDGE_MSG_STREAM_DATA, 0x1234, p2, sizeof(p2));
    assert(l1 == 8 + 9 + 4);
    assert(l2 == 8 + 5 + 4);

    /* Construct noisy stream: ROM boot text + false magic + corrupt frame + f1 + junk + f2 */
    uint8_t wire[512];
    size_t pos = 0;
    const char *boot_noise = "ets Jul 29 2019 12:21:46\r\nrst:0x1 (POWERON_RESET)\r\n";
    memcpy(wire + pos, boot_noise, strlen(boot_noise));
    pos += strlen(boot_noise);

    /* Corrupt copy of f1 (flip a CRC byte) */
    memcpy(wire + pos, f1, l1);
    wire[pos + l1 - 1] ^= 0x55;
    pos += l1;

    /* Valid f1 */
    memcpy(wire + pos, f1, l1);
    pos += l1;

    /* False header with impossible length (> BRIDGE_MAX_PAYLOAD) */
    uint8_t bad_hdr[] = {0xA5, 0x5A, 0x01, 0x01, 0x00, 0x00, 0xFF, 0xFF};
    memcpy(wire + pos, bad_hdr, sizeof(bad_hdr));
    pos += sizeof(bad_hdr);

    /* Valid f2 */
    memcpy(wire + pos, f2, l2);
    pos += l2;

    /* Feed 1 byte at a time to stress streaming parser */
    bridge_parser_t parser;
    bridge_parser_init(&parser);
    capture_t cap = {0};
    for (size_t i = 0; i < pos; i++) {
        bridge_parser_feed(&parser, wire + i, 1, on_test_frame, &cap);
    }

    assert(cap.count == 2);
    assert(cap.types[0] == BRIDGE_CMD_PING && cap.seqs[0] == 42 && cap.lens[0] == 9);
    assert(memcmp(cap.payloads[0], p1, 9) == 0);
    assert(cap.types[1] == BRIDGE_MSG_STREAM_DATA && cap.seqs[1] == 0x1234 && cap.lens[1] == 5);
    assert(memcmp(cap.payloads[1], p2, 5) == 0);
    assert(parser.bad_crc_count >= 1);
}

static void test_max_payload_frame(void)
{
    uint8_t payload[BRIDGE_MAX_PAYLOAD];
    for (size_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (uint8_t) ((i * 37u) & 0xFFu);
    }
    uint8_t encoded[BRIDGE_MAX_FRAME];
    size_t elen = bridge_encode_frame(encoded, sizeof(encoded), BRIDGE_MSG_STREAM_DATA, 7,
                                      payload, BRIDGE_MAX_PAYLOAD);
    assert(elen == BRIDGE_MAX_FRAME);

    /* Reject over-length payload */
    assert(bridge_encode_frame(encoded, sizeof(encoded), BRIDGE_CMD_PING, 1, payload, BRIDGE_MAX_PAYLOAD + 1) == 0);

    bridge_parser_t parser;
    bridge_parser_init(&parser);
    capture_t cap = {0};
    /* Feed in awkward prime-sized chunks */
    for (size_t off = 0; off < elen; ) {
        size_t chunk = (elen - off < 137) ? (elen - off) : 137;
        bridge_parser_feed(&parser, encoded + off, chunk, on_test_frame, &cap);
        off += chunk;
    }
    assert(cap.count == 1);
    assert(cap.lens[0] == BRIDGE_MAX_PAYLOAD);
    assert(cap.seqs[0] == 7);
}

static void test_flow_control_ring_wrap_and_credits(void)
{
    uint8_t ring_buf[BRIDGE_FLOW_RING_SIZE];
    bridge_flow_t flow;
    bridge_flow_init(&flow, ring_buf, sizeof(ring_buf), 32768u);

    assert(bridge_flow_ring_free(&flow) == BRIDGE_FLOW_RING_SIZE);
    assert(bridge_flow_ring_used(&flow) == 0);

    /* Fill, partially consume, wrap around multiple times and verify byte integrity */
    uint8_t in[3000];
    uint32_t seq_in = 0, seq_out = 0;
    uint32_t total_acked = 0;

    for (int round = 0; round < 20; round++) {
        for (size_t i = 0; i < sizeof(in); i++) {
            in[i] = (uint8_t) ((seq_in++) & 0xFFu);
        }
        assert(bridge_flow_ring_push(&flow, in, sizeof(in)));

        /* Drain 2800 bytes per round (leaves +200 B/round to force ring wrap within 8192 B) */
        uint32_t need = 2800;
        while (need > 0) {
            const uint8_t *ptr = NULL;
            uint32_t contig = bridge_flow_ring_peek(&flow, &ptr);
            assert(contig > 0);
            uint32_t take = (contig < need) ? contig : need;
            for (uint32_t i = 0; i < take; i++) {
                assert(ptr[i] == (uint8_t) ((seq_out++) & 0xFFu));
            }
            bridge_flow_ring_consume(&flow, take);
            need -= take;
        }
        total_acked += bridge_flow_take_window_ack(&flow, false);
    }

    /* Drain remaining */
    while (bridge_flow_ring_used(&flow) > 0) {
        const uint8_t *ptr = NULL;
        uint32_t contig = bridge_flow_ring_peek(&flow, &ptr);
        for (uint32_t i = 0; i < contig; i++) {
            assert(ptr[i] == (uint8_t) ((seq_out++) & 0xFFu));
        }
        bridge_flow_ring_consume(&flow, contig);
    }
    total_acked += bridge_flow_take_window_ack(&flow, false);

    assert(seq_in == seq_out);
    assert(total_acked == seq_in);
    assert(bridge_flow_ring_used(&flow) == 0);

    /* Reject overflow beyond BRIDGE_FLOW_RING_SIZE */
    uint8_t big[BRIDGE_FLOW_RING_SIZE];
    memset(big, 0xAA, sizeof(big));
    assert(bridge_flow_ring_push(&flow, big, BRIDGE_FLOW_RING_SIZE));
    assert(!bridge_flow_ring_push(&flow, big, 1));

    /* Peer -> Host tx_credit enforcement */
    assert(bridge_flow_can_read_peer(&flow, 4000) == 4000);
    bridge_flow_consume_tx_credit(&flow, 30000);
    assert(bridge_flow_can_read_peer(&flow, 4000) == 2768);
    bridge_flow_consume_tx_credit(&flow, 2768);
    assert(bridge_flow_can_read_peer(&flow, 4000) == 0);
    bridge_flow_add_tx_credit(&flow, 8192);
    assert(bridge_flow_can_read_peer(&flow, 4000) == 4000);
    flow.peer_eof = true;
    assert(bridge_flow_can_read_peer(&flow, 4000) == 0);
}

static void test_dropped_and_truncated_frames_resync(void)
{
    uint8_t f1[BRIDGE_MAX_FRAME], f2[BRIDGE_MAX_FRAME], f3[BRIDGE_MAX_FRAME];
    const uint8_t p1[] = "frame-one";
    const uint8_t p2[] = "frame-two-dropped";
    const uint8_t p3[] = "frame-three-ok";

    size_t l1 = bridge_encode_frame(f1, sizeof(f1), BRIDGE_CMD_PING, 1, p1, sizeof(p1) - 1);
    size_t l2 = bridge_encode_frame(f2, sizeof(f2), BRIDGE_MSG_STREAM_DATA, 2, p2, sizeof(p2) - 1);
    size_t l3 = bridge_encode_frame(f3, sizeof(f3), BRIDGE_CMD_PING, 3, p3, sizeof(p3) - 1);

    /* Concatenate f1 + truncated half of f2 + f3 (simulates serial RX drop mid-frame) */
    uint8_t wire[256];
    size_t pos = 0;
    memcpy(wire + pos, f1, l1);
    pos += l1;
    memcpy(wire + pos, f2, l2 / 2);
    pos += l2 / 2;
    memcpy(wire + pos, f3, l3);
    pos += l3;

    bridge_parser_t parser;
    bridge_parser_init(&parser);
    capture_t cap = {0};
    bridge_parser_feed(&parser, wire, pos, on_test_frame, &cap);

    assert(cap.count == 2);
    assert(cap.seqs[0] == 1 && cap.lens[0] == sizeof(p1) - 1);
    assert(memcmp(cap.payloads[0], p1, sizeof(p1) - 1) == 0);
    assert(cap.seqs[1] == 3 && cap.lens[1] == sizeof(p3) - 1);
    assert(memcmp(cap.payloads[1], p3, sizeof(p3) - 1) == 0);
    assert(parser.bad_crc_count >= 1);
    assert(parser.dropped_bytes >= l2 / 2);
}

int main(int argc, char **argv)
{
    test_crc32_known_vectors();
    test_roundtrip_and_noise_resync();
    test_max_payload_frame();
    test_flow_control_ring_wrap_and_credits();
    test_dropped_and_truncated_frames_resync();

    /* Optional golden-vector dump mode for Python cross-verification */
    if (argc == 2 && strcmp(argv[1], "--golden") == 0) {
        uint8_t out[64];
        const uint8_t payload[] = {0x01, 0x02, 0x03, 0xFE, 0xFF};
        size_t n = bridge_encode_frame(out, sizeof(out), BRIDGE_CMD_PING, 0x0201, payload, sizeof(payload));
        for (size_t i = 0; i < n; i++) {
            printf("%02x", out[i]);
        }
        printf("\n");
        return 0;
    }

    printf("ALL C BRIDGE PROTOCOL & FLOW TESTS PASSED\n");
    return 0;
}
