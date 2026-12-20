/*
 * lwIP TCP multiplexer + UDP helper for the fp2-migrate ESP32 USB Wi-Fi Bridge.
 *
 * Supports:
 *  - TCP listeners (e.g. 10.42.0.1:5050 fake Aqara dispatcher, 10.42.0.1:8080 HTTP)
 *  - Outbound TCP connections (e.g. 10.42.0.x:80 canary, 192.168.4.1:80 bootstrap)
 *  - Strict bidirectional credit-based flow control (bridge_flow_t)
 *  - Single-shot UDP send/recv (e.g. 192.168.4.1:10008 Aqara pairing)
 */
#ifndef NET_MUX_H
#define NET_MUX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bridge_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NET_MUX_MAX_LISTENERS 4u
#define NET_MUX_MAX_STREAMS 4u

void net_mux_init(void);

/* Start a TCP listener (created paused until net_mux_listener_activate). Returns BRIDGE_ERR_* (0 on success). */
int net_mux_listen(const uint8_t bind_ip[4], uint16_t port, uint8_t backlog,
                   uint32_t initial_host_window, uint16_t *out_listener_id, uint16_t *out_port);
void net_mux_listener_activate(uint16_t listener_id);

int net_mux_unlisten(uint16_t listener_id);

/* Open an outbound TCP connection (created paused until net_mux_stream_activate). Returns 0 or bridge_err_code_t. */
int net_mux_connect(const uint8_t dst_ip[4], uint16_t dst_port, uint16_t timeout_ms,
                    uint32_t initial_host_window, uint16_t *out_stream_id, uint32_t *out_esp_rx_window);
void net_mux_stream_activate(uint16_t stream_id);

/* Host -> ESP32 stream data / window / close handlers (called from serial RX loop). */
void net_mux_on_stream_data(uint16_t stream_id, const uint8_t *data, uint16_t len);
void net_mux_on_stream_window(uint16_t stream_id, uint32_t delta);
void net_mux_on_stream_close(uint16_t stream_id, uint8_t flags);

/* Single-shot UDP send & receive. Returns 0 on success, or bridge_err_code_t. */
int net_mux_udp_send_recv(const uint8_t dst_ip[4], uint16_t dst_port, uint16_t timeout_ms,
                          const uint8_t *req, uint16_t req_len,
                          uint8_t *resp_buf, size_t resp_cap,
                          uint8_t out_src_ip[4], uint16_t *out_src_port, uint16_t *out_resp_len);

/* Close all active listeners and streams. */
void net_mux_close_all(void);

#ifdef __cplusplus
}
#endif

#endif /* NET_MUX_H */
