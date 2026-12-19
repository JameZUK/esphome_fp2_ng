/*
 * fp2-migrate ESP32 USB Wi-Fi Radio Bridge — main command dispatcher.
 *
 * Turns any spare ESP32 / ESP32-S2 / ESP32-S3 / ESP32-C3 / ESP32-C6 dev board
 * into a cross-platform USB Wi-Fi adapter (2.4 GHz STA + SoftAP + TCP/UDP
 * multiplexer) driven by the host Python `fp2-migrate --esp32-port` CLI with zero
 * root privileges, zero Linux dependencies, and zero PSRAM required.
 */
#include <stdio.h>
#include <string.h>

#include "bridge_flow.h"
#include "bridge_proto.h"
#include "esp_chip_info.h"
#include "esp_idf_version.h"
#include "esp_mac.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "net_mux.h"
#include "nvs_flash.h"
#include "serial_io.h"
#include "wifi_mgr.h"

static bridge_parser_t s_parser;
static uint8_t s_rx_chunk[1024];
static uint8_t s_resp_buf[BRIDGE_MAX_PAYLOAD];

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

    size_t pos = 0;
    s_resp_buf[pos++] = BRIDGE_FW_MAJOR;
    s_resp_buf[pos++] = BRIDGE_FW_MINOR;
    s_resp_buf[pos++] = BRIDGE_FW_PATCH;
    s_resp_buf[pos++] = (uint8_t) ci.model;
    s_resp_buf[pos++] = serial_io_transport_type();
    s_resp_buf[pos++] = serial_io_capabilities();
    bridge_put_u32_le(s_resp_buf + pos, serial_io_current_baud());
    pos += 4;
    bridge_put_u16_le(s_resp_buf + pos, BRIDGE_MAX_PAYLOAD);
    pos += 2;
    bridge_put_u16_le(s_resp_buf + pos, NET_MUX_MAX_STREAMS);
    pos += 2;
    bridge_put_u32_le(s_resp_buf + pos, BRIDGE_FLOW_RING_SIZE);
    pos += 4;
    memcpy(s_resp_buf + pos, mac, 6);
    pos += 6;
    s_resp_buf[pos++] = (uint8_t) clen;
    memcpy(s_resp_buf + pos, cname, clen);
    pos += clen;
    s_resp_buf[pos++] = (uint8_t) ilen;
    memcpy(s_resp_buf + pos, idf, ilen);
    pos += ilen;

    serial_io_send_ok(seq, s_resp_buf, (uint16_t) pos);
}

static void on_frame(const bridge_frame_t *f, void *ctx)
{
    (void) ctx;
    const uint8_t *p = f->payload;
    uint16_t n = f->payload_len;

    switch ((bridge_msg_type_t) f->msg_type) {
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

    case BRIDGE_CMD_RESET:
        net_mux_close_all();
        wifi_mgr_reset();
        serial_io_send_ok(f->seq, NULL, 0);
        break;

    case BRIDGE_CMD_WIFI_SCAN: {
        bool active = (n >= 1) ? (p[0] != 0) : true;
        uint16_t dwell = (n >= 3) ? bridge_get_u16_le(p + 1) : 120u;
        uint16_t rlen = 0;
        esp_err_t err = wifi_mgr_scan(active, dwell, s_resp_buf, sizeof(s_resp_buf), &rlen);
        if (err == ESP_OK) {
            serial_io_send_ok(f->seq, s_resp_buf, rlen);
        } else {
            serial_io_send_err(f->seq, BRIDGE_ERR_WIFI, esp_err_to_name(err));
        }
        break;
    }

    case BRIDGE_CMD_STA_CONNECT: {
        if (n < 4) {
            serial_io_send_err(f->seq, BRIDGE_ERR_INVALID_ARG, "truncated STA_CONNECT");
            break;
        }
        uint16_t timeout_ms = bridge_get_u16_le(p);
        uint8_t ssid_len = p[2];
        if ((size_t) (3 + ssid_len + 1) > n) {
            serial_io_send_err(f->seq, BRIDGE_ERR_INVALID_ARG, "bad ssid_len");
            break;
        }
        const char *ssid = (const char *) (p + 3);
        uint8_t psk_len = p[3 + ssid_len];
        if ((size_t) (4 + ssid_len + psk_len) > n) {
            serial_io_send_err(f->seq, BRIDGE_ERR_INVALID_ARG, "bad psk_len");
            break;
        }
        const char *psk = (const char *) (p + 4 + ssid_len);
        uint8_t ip[4], mask[4], gw[4];
        esp_err_t err = wifi_mgr_sta_connect(ssid, ssid_len, psk, psk_len, timeout_ms, ip, mask, gw);
        if (err == ESP_OK) {
            memcpy(s_resp_buf, ip, 4);
            memcpy(s_resp_buf + 4, mask, 4);
            memcpy(s_resp_buf + 8, gw, 4);
            serial_io_send_ok(f->seq, s_resp_buf, 12);
        } else if (err == ESP_ERR_TIMEOUT) {
            serial_io_send_err(f->seq, BRIDGE_ERR_TIMEOUT, "STA connect timed out");
        } else {
            serial_io_send_err(f->seq, BRIDGE_ERR_WIFI, esp_err_to_name(err));
        }
        break;
    }

    case BRIDGE_CMD_STA_DISCONNECT:
        net_mux_close_all();
        wifi_mgr_sta_disconnect();
        serial_io_send_ok(f->seq, NULL, 0);
        break;

    case BRIDGE_CMD_AP_START: {
        if (n < 16) {
            serial_io_send_err(f->seq, BRIDGE_ERR_INVALID_ARG, "truncated AP_START");
            break;
        }
        uint8_t channel = p[0];
        uint8_t max_conn = p[1];
        const uint8_t *ip = p + 2;
        const uint8_t *mask = p + 6;
        const uint8_t *gw = p + 10;
        uint8_t ssid_len = p[14];
        if ((size_t) (15 + ssid_len + 1) > n) {
            serial_io_send_err(f->seq, BRIDGE_ERR_INVALID_ARG, "bad AP ssid_len");
            break;
        }
        const char *ssid = (const char *) (p + 15);
        uint8_t psk_len = p[15 + ssid_len];
        if ((size_t) (16 + ssid_len + psk_len) > n) {
            serial_io_send_err(f->seq, BRIDGE_ERR_INVALID_ARG, "bad AP psk_len");
            break;
        }
        const char *psk = (const char *) (p + 16 + ssid_len);
        net_mux_close_all();
        esp_err_t err = wifi_mgr_ap_start(channel, max_conn, ip, mask, gw, ssid, ssid_len, psk, psk_len);
        if (err == ESP_OK) {
            serial_io_send_ok(f->seq, NULL, 0);
        } else {
            serial_io_send_err(f->seq, BRIDGE_ERR_WIFI, esp_err_to_name(err));
        }
        break;
    }

    case BRIDGE_CMD_AP_STOP:
        net_mux_close_all();
        wifi_mgr_ap_stop();
        serial_io_send_ok(f->seq, NULL, 0);
        break;

    case BRIDGE_CMD_AP_STATIONS: {
        uint16_t rlen = 0;
        esp_err_t err = wifi_mgr_ap_stations(s_resp_buf, sizeof(s_resp_buf), &rlen);
        if (err == ESP_OK) {
            serial_io_send_ok(f->seq, s_resp_buf, rlen);
        } else {
            serial_io_send_err(f->seq, BRIDGE_ERR_WIFI, esp_err_to_name(err));
        }
        break;
    }

    case BRIDGE_CMD_UDP_SEND_RECV: {
        if (n < 10) {
            serial_io_send_err(f->seq, BRIDGE_ERR_INVALID_ARG, "truncated UDP_SEND_RECV");
            break;
        }
        const uint8_t *dst_ip = p;
        uint16_t dst_port = bridge_get_u16_le(p + 4);
        uint16_t timeout_ms = bridge_get_u16_le(p + 6);
        uint16_t req_len = bridge_get_u16_le(p + 8);
        if ((size_t) (10 + req_len) > n) {
            serial_io_send_err(f->seq, BRIDGE_ERR_INVALID_ARG, "bad UDP payload_len");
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
            serial_io_send_ok(f->seq, s_resp_buf, (uint16_t) (6 + resp_len));
        } else {
            serial_io_send_err(f->seq, (bridge_err_code_t) rc,
                               rc == BRIDGE_ERR_TIMEOUT ? "UDP reply timed out" : "UDP socket error");
        }
        break;
    }

    case BRIDGE_CMD_TCP_LISTEN: {
        if (n < 11) {
            serial_io_send_err(f->seq, BRIDGE_ERR_INVALID_ARG, "truncated TCP_LISTEN");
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
            serial_io_send_ok(f->seq, s_resp_buf, 4);
        } else {
            serial_io_send_err(f->seq, (bridge_err_code_t) rc, "TCP listen failed");
        }
        break;
    }

    case BRIDGE_CMD_TCP_UNLISTEN: {
        if (n < 2) {
            serial_io_send_err(f->seq, BRIDGE_ERR_INVALID_ARG, "missing listener_id");
            break;
        }
        int rc = net_mux_unlisten(bridge_get_u16_le(p));
        if (rc == 0) {
            serial_io_send_ok(f->seq, NULL, 0);
        } else {
            serial_io_send_err(f->seq, (bridge_err_code_t) rc, "listener not found");
        }
        break;
    }

    case BRIDGE_CMD_TCP_CONNECT: {
        if (n < 12) {
            serial_io_send_err(f->seq, BRIDGE_ERR_INVALID_ARG, "truncated TCP_CONNECT");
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
            serial_io_send_ok(f->seq, s_resp_buf, 6);
        } else {
            serial_io_send_err(f->seq, (bridge_err_code_t) rc,
                               rc == BRIDGE_ERR_TIMEOUT ? "TCP connect timed out" : "TCP connect failed");
        }
        break;
    }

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
    bridge_parser_init(&s_parser);

    for (;;) {
        int n = serial_io_read(s_rx_chunk, sizeof(s_rx_chunk), 20);
        if (n > 0) {
            bridge_parser_feed(&s_parser, s_rx_chunk, (size_t) n, on_frame, NULL);
        }
    }
}
