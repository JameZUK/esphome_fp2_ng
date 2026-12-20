/*
 * fp2-migrate ESP32 USB Wi-Fi Radio Bridge — main command dispatcher.
 *
 * Turns any spare ESP32 / ESP32-S2 / ESP32-S3 / ESP32-C3 / ESP32-C6 dev board
 * into a cross-platform USB Wi-Fi adapter (2.4 GHz STA + SoftAP + TCP/UDP
 * multiplexer) driven by the host Python `fp2-migrate --esp32-port` CLI with zero
 * root privileges, zero Linux dependencies, and zero PSRAM required.
 *
 * Task architecture:
 *   - app_main (RX task, prio 5): continuously drains serial RX so UART/USB
 *     buffers never overflow. Handles fast non-blocking frames (PING, INFO,
 *     SET_BAUD, STREAM_DATA, STREAM_WINDOW, STREAM_CLOSE) inline and dispatches
 *     blocking Wi-Fi / socket RPCs to cmd_worker_task via s_cmd_queue.
 *   - cmd_worker_task (prio 4): executes slow control commands (scan, STA
 *     connect, AP start/stop, UDP, TCP listen/connect, reset) off the RX loop.
 *   - net_mux_task (prio 5): sole owner of active lwIP sockets (select/accept/
 *     recv/send/shutdown/close) and stream ring allocation teardown.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bridge_flow.h"
#include "bridge_proto.h"
#include "esp_chip_info.h"
#include "esp_idf_version.h"
#include "esp_mac.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "net_mux.h"
#include "nvs_flash.h"
#include "serial_io.h"
#include "wifi_mgr.h"

#define CMD_QUEUE_DEPTH 2

typedef struct {
    uint8_t msg_type;
    uint16_t seq;
    uint16_t payload_len;
    uint8_t *payload; /* heap-allocated copy when payload_len > 0; freed by cmd_worker_task */
} cmd_req_t;

static bridge_parser_t s_parser;
static uint8_t s_rx_chunk[1024];
/* Used exclusively by cmd_worker_task (single consumer). */
static uint8_t s_resp_buf[BRIDGE_MAX_PAYLOAD];
static QueueHandle_t s_cmd_queue;

static const char *chip_model_name(esp_chip_model_t model)
{
    switch (model) {
    case CHIP_ESP32:
        return "esp32";
    case CHIP_ESP32S2:
        return "esp32s2";
    case CHIP_ESP32S3:
        return "esp32s3";
    case CHIP_ESP32C3:
        return "esp32c3";
#ifdef CHIP_ESP32C6
    case CHIP_ESP32C6:
        return "esp32c6";
#endif
#ifdef CHIP_ESP32C2
    case CHIP_ESP32C2:
        return "esp32c2";
#endif
#ifdef CHIP_ESP32H2
    case CHIP_ESP32H2:
        return "esp32h2";
#endif
    default:
        return "esp32-unknown";
    }
}

static void handle_info(uint16_t seq)
{
    esp_chip_info_t ci;
    esp_chip_info(&ci);
    uint8_t mac[6] = {0};
    esp_read_mac(mac, ESP_MAC_WIFI_STA);

    const char *cname = chip_model_name(ci.model);
    const char *idf = esp_get_idf_version();
    size_t clen = strlen(cname);
    size_t ilen = strlen(idf);
    if (clen > 32) {
        clen = 32;
    }
    if (ilen > 64) {
        ilen = 64;
    }

    uint8_t buf[160];
    size_t pos = 0;
    buf[pos++] = BRIDGE_FW_MAJOR;
    buf[pos++] = BRIDGE_FW_MINOR;
    buf[pos++] = BRIDGE_FW_PATCH;
    buf[pos++] = (uint8_t) ci.model;
    buf[pos++] = serial_io_transport_type();
    buf[pos++] = serial_io_capabilities();
    bridge_put_u32_le(buf + pos, serial_io_current_baud());
    pos += 4;
    bridge_put_u16_le(buf + pos, BRIDGE_MAX_PAYLOAD);
    pos += 2;
    bridge_put_u16_le(buf + pos, NET_MUX_MAX_STREAMS);
    pos += 2;
    bridge_put_u32_le(buf + pos, BRIDGE_FLOW_RING_SIZE);
    pos += 4;
    memcpy(buf + pos, mac, 6);
    pos += 6;
    buf[pos++] = (uint8_t) clen;
    memcpy(buf + pos, cname, clen);
    pos += clen;
    buf[pos++] = (uint8_t) ilen;
    memcpy(buf + pos, idf, ilen);
    pos += ilen;

    serial_io_send_ok(seq, buf, (uint16_t) pos);
}

static void execute_slow_cmd(const cmd_req_t *req)
{
    const uint8_t *p = req->payload;
    uint16_t n = req->payload_len;
    uint16_t seq = req->seq;

    switch ((bridge_msg_type_t) req->msg_type) {
    case BRIDGE_CMD_RESET:
        net_mux_close_all();
        wifi_mgr_reset();
        serial_io_send_ok(seq, NULL, 0);
        break;

    case BRIDGE_CMD_WIFI_SCAN: {
        bool active = (n >= 1) ? (p[0] != 0) : true;
        uint16_t dwell = (n >= 3) ? bridge_get_u16_le(p + 1) : 120u;
        uint16_t rlen = 0;
        esp_err_t err = wifi_mgr_scan(active, dwell, s_resp_buf, sizeof(s_resp_buf), &rlen);
        if (err == ESP_OK) {
            serial_io_send_ok(seq, s_resp_buf, rlen);
        } else {
            serial_io_send_err(seq, BRIDGE_ERR_WIFI, esp_err_to_name(err));
        }
        break;
    }

    case BRIDGE_CMD_STA_CONNECT: {
        if (n < 4) {
            serial_io_send_err(seq, BRIDGE_ERR_INVALID_ARG, "truncated STA_CONNECT");
            break;
        }
        uint16_t timeout_ms = bridge_get_u16_le(p);
        uint8_t ssid_len = p[2];
        if ((size_t) (3 + ssid_len + 1) > n) {
            serial_io_send_err(seq, BRIDGE_ERR_INVALID_ARG, "bad ssid_len");
            break;
        }
        const char *ssid = (const char *) (p + 3);
        uint8_t psk_len = p[3 + ssid_len];
        if ((size_t) (4 + ssid_len + psk_len) > n) {
            serial_io_send_err(seq, BRIDGE_ERR_INVALID_ARG, "bad psk_len");
            break;
        }
        const char *psk = (const char *) (p + 4 + ssid_len);
        uint8_t ip[4], mask[4], gw[4];
        esp_err_t err = wifi_mgr_sta_connect(ssid, ssid_len, psk, psk_len, timeout_ms, ip, mask, gw);
        if (err == ESP_OK) {
            memcpy(s_resp_buf, ip, 4);
            memcpy(s_resp_buf + 4, mask, 4);
            memcpy(s_resp_buf + 8, gw, 4);
            serial_io_send_ok(seq, s_resp_buf, 12);
        } else if (err == ESP_ERR_TIMEOUT) {
            serial_io_send_err(seq, BRIDGE_ERR_TIMEOUT, "STA connect timed out");
        } else {
            serial_io_send_err(seq, BRIDGE_ERR_WIFI, esp_err_to_name(err));
        }
        break;
    }

    case BRIDGE_CMD_STA_DISCONNECT:
        net_mux_close_all();
        wifi_mgr_sta_disconnect();
        serial_io_send_ok(seq, NULL, 0);
        break;

    case BRIDGE_CMD_AP_START: {
        if (n < 16) {
            serial_io_send_err(seq, BRIDGE_ERR_INVALID_ARG, "truncated AP_START");
            break;
        }
        uint8_t channel = p[0];
        uint8_t max_conn = p[1];
        const uint8_t *ip = p + 2;
        const uint8_t *mask = p + 6;
        const uint8_t *gw = p + 10;
        uint8_t ssid_len = p[14];
        if ((size_t) (15 + ssid_len + 1) > n) {
            serial_io_send_err(seq, BRIDGE_ERR_INVALID_ARG, "bad AP ssid_len");
            break;
        }
        const char *ssid = (const char *) (p + 15);
        uint8_t psk_len = p[15 + ssid_len];
        if ((size_t) (16 + ssid_len + psk_len) > n) {
            serial_io_send_err(seq, BRIDGE_ERR_INVALID_ARG, "bad AP psk_len");
            break;
        }
        const char *psk = (const char *) (p + 16 + ssid_len);
        net_mux_close_all();
        esp_err_t err = wifi_mgr_ap_start(channel, max_conn, ip, mask, gw, ssid, ssid_len, psk, psk_len);
        if (err == ESP_OK) {
            serial_io_send_ok(seq, NULL, 0);
        } else {
            serial_io_send_err(seq, BRIDGE_ERR_WIFI, esp_err_to_name(err));
        }
        break;
    }

    case BRIDGE_CMD_AP_STOP:
        net_mux_close_all();
        wifi_mgr_ap_stop();
        serial_io_send_ok(seq, NULL, 0);
        break;

    case BRIDGE_CMD_AP_STATIONS: {
        uint16_t rlen = 0;
        esp_err_t err = wifi_mgr_ap_stations(s_resp_buf, sizeof(s_resp_buf), &rlen);
        if (err == ESP_OK) {
            serial_io_send_ok(seq, s_resp_buf, rlen);
        } else {
            serial_io_send_err(seq, BRIDGE_ERR_WIFI, esp_err_to_name(err));
        }
        break;
    }

    case BRIDGE_CMD_UDP_SEND_RECV: {
        if (n < 10) {
            serial_io_send_err(seq, BRIDGE_ERR_INVALID_ARG, "truncated UDP_SEND_RECV");
            break;
        }
        const uint8_t *dst_ip = p;
        uint16_t dst_port = bridge_get_u16_le(p + 4);
        uint16_t timeout_ms = bridge_get_u16_le(p + 6);
        uint16_t req_len = bridge_get_u16_le(p + 8);
        if ((size_t) (10 + req_len) > n) {
            serial_io_send_err(seq, BRIDGE_ERR_INVALID_ARG, "bad UDP payload_len");
            break;
        }
        uint8_t src_ip[4];
        uint16_t src_port = 0;
        uint16_t resp_len = 0;
        int rc = net_mux_udp_send_recv(dst_ip, dst_port, timeout_ms, p + 10, req_len,
                                       s_resp_buf + 6, sizeof(s_resp_buf) - 6,
                                       src_ip, &src_port, &resp_len);
        if (rc == 0) {
            memcpy(s_resp_buf, src_ip, 4);
            bridge_put_u16_le(s_resp_buf + 4, src_port);
            serial_io_send_ok(seq, s_resp_buf, (uint16_t) (6 + resp_len));
        } else {
            serial_io_send_err(seq, (bridge_err_code_t) rc,
                               rc == BRIDGE_ERR_TIMEOUT ? "UDP reply timed out" : "UDP socket error");
        }
        break;
    }

    case BRIDGE_CMD_TCP_LISTEN: {
        if (n < 11) {
            serial_io_send_err(seq, BRIDGE_ERR_INVALID_ARG, "truncated TCP_LISTEN");
            break;
        }
        const uint8_t *bind_ip = p;
        uint16_t port = bridge_get_u16_le(p + 4);
        uint8_t backlog = p[6];
        uint32_t init_win = bridge_get_u32_le(p + 7);
        uint16_t lid = 0, actual_port = 0;
        int rc = net_mux_listen(bind_ip, port, backlog, init_win, &lid, &actual_port);
        if (rc == 0) {
            bridge_put_u16_le(s_resp_buf, lid);
            bridge_put_u16_le(s_resp_buf + 2, actual_port);
            serial_io_send_ok(seq, s_resp_buf, 4);
            net_mux_listener_activate(lid);
        } else {
            serial_io_send_err(seq, (bridge_err_code_t) rc, "TCP listen failed");
        }
        break;
    }

    case BRIDGE_CMD_TCP_UNLISTEN: {
        if (n < 2) {
            serial_io_send_err(seq, BRIDGE_ERR_INVALID_ARG, "missing listener_id");
            break;
        }
        int rc = net_mux_unlisten(bridge_get_u16_le(p));
        if (rc == 0) {
            serial_io_send_ok(seq, NULL, 0);
        } else {
            serial_io_send_err(seq, (bridge_err_code_t) rc, "listener not found");
        }
        break;
    }

    case BRIDGE_CMD_TCP_CONNECT: {
        if (n < 12) {
            serial_io_send_err(seq, BRIDGE_ERR_INVALID_ARG, "truncated TCP_CONNECT");
            break;
        }
        const uint8_t *dst_ip = p;
        uint16_t dst_port = bridge_get_u16_le(p + 4);
        uint16_t timeout_ms = bridge_get_u16_le(p + 6);
        uint32_t host_win = bridge_get_u32_le(p + 8);
        uint16_t sid = 0;
        uint32_t esp_win = 0;
        int rc = net_mux_connect(dst_ip, dst_port, timeout_ms, host_win, &sid, &esp_win);
        if (rc == 0) {
            bridge_put_u16_le(s_resp_buf, sid);
            bridge_put_u32_le(s_resp_buf + 2, esp_win);
            serial_io_send_ok(seq, s_resp_buf, 6);
            net_mux_stream_activate(sid);
        } else {
            serial_io_send_err(seq, (bridge_err_code_t) rc,
                               rc == BRIDGE_ERR_TIMEOUT ? "TCP connect timed out" : "TCP connect failed");
        }
        break;
    }

    default:
        serial_io_send_err(seq, BRIDGE_ERR_UNSUPPORTED, "unknown command");
        break;
    }
}

static void cmd_worker_task(void *arg)
{
    (void) arg;
    cmd_req_t req;
    for (;;) {
        if (xQueueReceive(s_cmd_queue, &req, portMAX_DELAY) == pdTRUE) {
            execute_slow_cmd(&req);
            free(req.payload);
        }
    }
}

static void enqueue_slow_cmd(const bridge_frame_t *f)
{
    cmd_req_t req = {
        .msg_type = f->msg_type,
        .seq = f->seq,
        .payload_len = f->payload_len,
        .payload = NULL,
    };
    if (f->payload_len > 0) {
        req.payload = (uint8_t *) malloc(f->payload_len);
        if (req.payload == NULL) {
            serial_io_send_err(f->seq, BRIDGE_ERR_NO_MEM, "out of memory");
            return;
        }
        memcpy(req.payload, f->payload, f->payload_len);
    }
    if (xQueueSend(s_cmd_queue, &req, 0) != pdTRUE) {
        free(req.payload);
        serial_io_send_err(f->seq, BRIDGE_ERR_BUSY, "command worker busy");
    }
}

static void on_frame(const bridge_frame_t *f, void *ctx)
{
    (void) ctx;
    const uint8_t *p = f->payload;
    uint16_t n = f->payload_len;

    switch ((bridge_msg_type_t) f->msg_type) {
    /* Fast non-blocking frames handled inline on the serial RX task. */
    case BRIDGE_CMD_PING:
        serial_io_send_ok(f->seq, p, n);
        break;

    case BRIDGE_CMD_INFO:
        handle_info(f->seq);
        break;

    case BRIDGE_CMD_SET_BAUD:
        if (n < 4) {
            serial_io_send_err(f->seq, BRIDGE_ERR_INVALID_ARG, "missing baud");
            break;
        }
        serial_io_reply_ok_and_set_baud(f->seq, bridge_get_u32_le(p));
        break;

    case BRIDGE_MSG_STREAM_DATA:
        if (n >= 2) {
            net_mux_on_stream_data(bridge_get_u16_le(p), p + 2, (uint16_t) (n - 2));
        }
        break;

    case BRIDGE_MSG_STREAM_WINDOW:
        if (n >= 6) {
            net_mux_on_stream_window(bridge_get_u16_le(p), bridge_get_u32_le(p + 2));
        }
        break;

    case BRIDGE_MSG_STREAM_CLOSE:
        if (n >= 3) {
            net_mux_on_stream_close(bridge_get_u16_le(p), p[2]);
        }
        break;

    /* Blocking Wi-Fi and socket control commands run off the RX task. */
    case BRIDGE_CMD_RESET:
    case BRIDGE_CMD_WIFI_SCAN:
    case BRIDGE_CMD_STA_CONNECT:
    case BRIDGE_CMD_STA_DISCONNECT:
    case BRIDGE_CMD_AP_START:
    case BRIDGE_CMD_AP_STOP:
    case BRIDGE_CMD_AP_STATIONS:
    case BRIDGE_CMD_UDP_SEND_RECV:
    case BRIDGE_CMD_TCP_LISTEN:
    case BRIDGE_CMD_TCP_UNLISTEN:
    case BRIDGE_CMD_TCP_CONNECT:
        enqueue_slow_cmd(f);
        break;

    default:
        serial_io_send_err(f->seq, BRIDGE_ERR_UNSUPPORTED, "unknown command");
        break;
    }
}

void app_main(void)
{
    esp_err_t nvs_err = nvs_flash_init();
    if (nvs_err == ESP_ERR_NVS_NO_FREE_PAGES || nvs_err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        nvs_err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(nvs_err);

    serial_io_init();
    wifi_mgr_init();
    net_mux_init();

    s_cmd_queue = xQueueCreate(CMD_QUEUE_DEPTH, sizeof(cmd_req_t));
    configASSERT(s_cmd_queue != NULL);
    xTaskCreate(cmd_worker_task, "cmd_worker", 6144, NULL, 4, NULL);

    bridge_parser_init(&s_parser);

    for (;;) {
        int n = serial_io_read(s_rx_chunk, sizeof(s_rx_chunk), 20);
        if (n > 0) {
            bridge_parser_feed(&s_parser, s_rx_chunk, (size_t) n, on_frame, NULL);
        }
    }
}
