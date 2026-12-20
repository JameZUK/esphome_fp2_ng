#include "bridge_flow.h"

#include <string.h>

void bridge_flow_init(bridge_flow_t *f, uint8_t *ring_buf, uint32_t ring_cap, uint32_t initial_tx_credit)
{
    memset(f, 0, sizeof(*f));
    f->ring = ring_buf;
    f->ring_cap = (ring_buf != NULL) ? ring_cap : 0u;
    f->tx_credit = initial_tx_credit;
}

uint32_t bridge_flow_ring_free(const bridge_flow_t *f)
{
    if (f->ring == NULL || f->count >= f->ring_cap) {
        return 0;
    }
    return f->ring_cap - f->count;
}

uint32_t bridge_flow_ring_used(const bridge_flow_t *f)
{
    return f->count;
}

bool bridge_flow_ring_push(bridge_flow_t *f, const uint8_t *data, uint32_t len)
{
    if (len == 0) {
        return true;
    }
    if (f->ring == NULL || f->ring_cap == 0 || data == NULL || len > bridge_flow_ring_free(f)) {
        return false;
    }
    uint32_t first = f->ring_cap - f->tail;
    if (first > len) {
        first = len;
    }
    memcpy(f->ring + f->tail, data, first);
    if (len > first) {
        memcpy(f->ring, data + first, len - first);
    }
    f->tail = (f->tail + len) % f->ring_cap;
    f->count += len;
    return true;
}

uint32_t bridge_flow_ring_peek(const bridge_flow_t *f, const uint8_t **ptr)
{
    if (f->ring == NULL || f->ring_cap == 0 || f->count == 0) {
        if (ptr != NULL) {
            *ptr = NULL;
        }
        return 0;
    }
    if (ptr != NULL) {
        *ptr = f->ring + f->head;
    }
    uint32_t contig = f->ring_cap - f->head;
    return (contig < f->count) ? contig : f->count;
}

void bridge_flow_ring_consume(bridge_flow_t *f, uint32_t n)
{
    if (f->ring_cap == 0) {
        return;
    }
    if (n > f->count) {
        n = f->count;
    }
    f->head = (f->head + n) % f->ring_cap;
    f->count -= n;
    f->pending_window_ack += n;
}

uint32_t bridge_flow_take_window_ack(bridge_flow_t *f, bool force)
{
    if (f->pending_window_ack == 0) {
        return 0;
    }
    if (force || f->pending_window_ack >= BRIDGE_FLOW_ACK_THRESHOLD || f->count == 0) {
        uint32_t delta = f->pending_window_ack;
        f->pending_window_ack = 0;
        return delta;
    }
    return 0;
}

void bridge_flow_add_tx_credit(bridge_flow_t *f, uint32_t delta)
{
    if (UINT32_MAX - f->tx_credit < delta) {
        f->tx_credit = UINT32_MAX;
    } else {
        f->tx_credit += delta;
    }
}

uint32_t bridge_flow_can_read_peer(const bridge_flow_t *f, uint32_t max_chunk)
{
    if (f->peer_eof || f->tx_credit == 0) {
        return 0;
    }
    return (f->tx_credit < max_chunk) ? f->tx_credit : max_chunk;
}

void bridge_flow_consume_tx_credit(bridge_flow_t *f, uint32_t n)
{
    if (n >= f->tx_credit) {
        f->tx_credit = 0;
    } else {
        f->tx_credit -= n;
    }
}
