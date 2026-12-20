/*
 * Credit-based per-stream flow control & fixed ring buffer for the ESP32 bridge.
 *
 * Pure C11 with zero ESP-IDF dependencies so it is unit-tested on the host.
 *
 * Two independent flow-controlled directions per TCP stream:
 *   1. Host -> ESP32 -> Peer (ring buffer of size BRIDGE_FLOW_RING_SIZE):
 *      ESP32 initially advertises `rx_window = BRIDGE_FLOW_RING_SIZE`.
 *      Incoming STREAM_DATA appends to the ring; writing to lwIP pops bytes
 *      and accumulates `pending_window_ack`. Once `pending_window_ack >=
 *      BRIDGE_FLOW_ACK_THRESHOLD` (or the ring drains empty while > 0), ESP32
 *      sends MSG_STREAM_WINDOW(stream_id, delta) back to the host.
 *
 *   2. Peer -> ESP32 -> Host (`tx_credit`):
 *      Initialized from the host's advertised window. ESP32 only reads up to
 *      `tx_credit` bytes from lwIP (stopping `select()` reads when 0 so lwIP
 *      TCP flow control cleanly throttles the remote peer!). Host replenishes
 *      `tx_credit` via MSG_STREAM_WINDOW.
 */
#ifndef BRIDGE_FLOW_H
#define BRIDGE_FLOW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BRIDGE_FLOW_RING_SIZE 8192u
#define BRIDGE_FLOW_ACK_THRESHOLD 4096u

typedef struct {
    uint8_t *ring;     /* caller-owned ring buffer (heap-allocated per active stream on ESP32) */
    uint32_t ring_cap; /* ring capacity in bytes */
    uint32_t head;     /* next read index */
    uint32_t tail;     /* next write index */
    uint32_t count;    /* bytes currently buffered for peer send */

    uint32_t pending_window_ack; /* bytes consumed by peer send, not yet ACKed to host */
    uint32_t tx_credit;          /* bytes ESP32 is allowed to send to host */

    bool host_fin;  /* host requested half-close (SHUT_WR after ring drains) */
    bool peer_eof;  /* remote TCP peer sent FIN */
} bridge_flow_t;

void bridge_flow_init(bridge_flow_t *f, uint8_t *ring_buf, uint32_t ring_cap, uint32_t initial_tx_credit);

/* Host -> ESP32 ring operations */
uint32_t bridge_flow_ring_free(const bridge_flow_t *f);
uint32_t bridge_flow_ring_used(const bridge_flow_t *f);
bool bridge_flow_ring_push(bridge_flow_t *f, const uint8_t *data, uint32_t len);
/* Contiguous peek pointer for zero-copy lwIP send(). Returns contiguous length. */
uint32_t bridge_flow_ring_peek(const bridge_flow_t *f, const uint8_t **ptr);
/* Mark `n` bytes as sent to lwIP socket; adds to pending_window_ack. */
void bridge_flow_ring_consume(bridge_flow_t *f, uint32_t n);
/* Returns >0 if a STREAM_WINDOW update should be sent to host, and resets pending count. */
uint32_t bridge_flow_take_window_ack(bridge_flow_t *f, bool force);

/* Peer -> ESP32 -> Host credit operations */
void bridge_flow_add_tx_credit(bridge_flow_t *f, uint32_t delta);
uint32_t bridge_flow_can_read_peer(const bridge_flow_t *f, uint32_t max_chunk);
void bridge_flow_consume_tx_credit(bridge_flow_t *f, uint32_t n);

#ifdef __cplusplus
}
#endif

#endif /* BRIDGE_FLOW_H */
