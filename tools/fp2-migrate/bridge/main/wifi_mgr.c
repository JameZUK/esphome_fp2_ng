#include "wifi_mgr.h"

#include <stdlib.h>
#include <string.h>

#include "bridge_proto.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/semphr.h"
#include "serial_io.h"

#define WIFI_MGR_MAX_STATIONS 8
#define STA_BIT_GOT_IP BIT0
#define STA_BIT_DISCONNECTED BIT1

typedef struct {
    bool in_use;
    uint8_t mac[6];
    uint8_t ip[4];
    uint8_t aid;
} tracked_sta_t;

static esp_netif_t *s_sta_netif;
static esp_netif_t *s_ap_netif;
static EventGroupHandle_t s_sta_events;
static SemaphoreHandle_t s_sta_table_mux;
static tracked_sta_t s_stations[WIFI_MGR_MAX_STATIONS];
static uint8_t s_sta_ip[4];
static uint8_t s_sta_mask[4];
static uint8_t s_sta_gw[4];
static bool s_wifi_started;
static bool s_sta_connecting;

static void sta_table_clear(void)
{
    xSemaphoreTake(s_sta_table_mux, portMAX_DELAY);
    memset(s_stations, 0, sizeof(s_stations));
    xSemaphoreGive(s_sta_table_mux);
}

static void sta_table_add(const uint8_t mac[6], uint8_t aid)
{
    xSemaphoreTake(s_sta_table_mux, portMAX_DELAY);
    int free_idx = -1;
    for (int i = 0; i < WIFI_MGR_MAX_STATIONS; i++) {
        if (s_stations[i].in_use && memcmp(s_stations[i].mac, mac, 6) == 0) {
            s_stations[i].aid = aid;
            xSemaphoreGive(s_sta_table_mux);
            return;
        }
        if (!s_stations[i].in_use && free_idx < 0) {
            free_idx = i;
        }
    }
    if (free_idx >= 0) {
        s_stations[free_idx].in_use = true;
        memcpy(s_stations[free_idx].mac, mac, 6);
        memset(s_stations[free_idx].ip, 0, 4);
        s_stations[free_idx].aid = aid;
    }
    xSemaphoreGive(s_sta_table_mux);
}

static void sta_table_set_ip(const uint8_t mac[6], const uint8_t ip[4])
{
    xSemaphoreTake(s_sta_table_mux, portMAX_DELAY);
    for (int i = 0; i < WIFI_MGR_MAX_STATIONS; i++) {
        if (s_stations[i].in_use && memcmp(s_stations[i].mac, mac, 6) == 0) {
            memcpy(s_stations[i].ip, ip, 4);
            xSemaphoreGive(s_sta_table_mux);
            return;
        }
    }
    /* Fallback: add if IP event arrived before STACONNECTED was recorded. */
    for (int i = 0; i < WIFI_MGR_MAX_STATIONS; i++) {
        if (!s_stations[i].in_use) {
            s_stations[i].in_use = true;
            memcpy(s_stations[i].mac, mac, 6);
            memcpy(s_stations[i].ip, ip, 4);
            s_stations[i].aid = 0;
            break;
        }
    }
    xSemaphoreGive(s_sta_table_mux);
}

static void sta_table_remove(const uint8_t mac[6])
{
    xSemaphoreTake(s_sta_table_mux, portMAX_DELAY);
    for (int i = 0; i < WIFI_MGR_MAX_STATIONS; i++) {
        if (s_stations[i].in_use && memcmp(s_stations[i].mac, mac, 6) == 0) {
            memset(&s_stations[i], 0, sizeof(s_stations[i]));
            break;
        }
    }
    xSemaphoreGive(s_sta_table_mux);
}

static void sta_table_lookup_ip(const uint8_t mac[6], uint8_t out_ip[4])
{
    memset(out_ip, 0, 4);
    xSemaphoreTake(s_sta_table_mux, portMAX_DELAY);
    for (int i = 0; i < WIFI_MGR_MAX_STATIONS; i++) {
        if (s_stations[i].in_use && memcmp(s_stations[i].mac, mac, 6) == 0) {
            memcpy(out_ip, s_stations[i].ip, 4);
            break;
        }
    }
    xSemaphoreGive(s_sta_table_mux);
}

static void on_wifi_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void) arg;
    if (base == WIFI_EVENT) {
        if (id == WIFI_EVENT_STA_DISCONNECTED) {
            if (s_sta_connecting) {
                xEventGroupSetBits(s_sta_events, STA_BIT_DISCONNECTED);
            }
        } else if (id == WIFI_EVENT_AP_STACONNECTED) {
            const wifi_event_ap_staconnected_t *ev = (const wifi_event_ap_staconnected_t *) data;
            sta_table_add(ev->mac, (uint8_t) ev->aid);
            uint8_t payload[7];
            memcpy(payload, ev->mac, 6);
            payload[6] = (uint8_t) ev->aid;
            serial_io_send_frame(BRIDGE_EVT_AP_STA_CONNECTED, 0, payload, sizeof(payload));
        } else if (id == WIFI_EVENT_AP_STADISCONNECTED) {
            const wifi_event_ap_stadisconnected_t *ev = (const wifi_event_ap_stadisconnected_t *) data;
            sta_table_remove(ev->mac);
            uint8_t payload[7];
            memcpy(payload, ev->mac, 6);
            payload[6] = (uint8_t) ev->aid;
            serial_io_send_frame(BRIDGE_EVT_AP_STA_DISCONNECTED, 0, payload, sizeof(payload));
        }
    } else if (base == IP_EVENT) {
        if (id == IP_EVENT_STA_GOT_IP) {
            const ip_event_got_ip_t *ev = (const ip_event_got_ip_t *) data;
            memcpy(s_sta_ip, &ev->ip_info.ip.addr, 4);
            memcpy(s_sta_mask, &ev->ip_info.netmask.addr, 4);
            memcpy(s_sta_gw, &ev->ip_info.gw.addr, 4);
            xEventGroupSetBits(s_sta_events, STA_BIT_GOT_IP);
        } else if (id == IP_EVENT_AP_STAIPASSIGNED) {
            const ip_event_ap_staipassigned_t *ev = (const ip_event_ap_staipassigned_t *) data;
            uint8_t ip[4];
            memcpy(ip, &ev->ip.addr, 4);
            sta_table_set_ip(ev->mac, ip);
            uint8_t payload[10];
            memcpy(payload, ev->mac, 6);
            memcpy(payload + 6, ip, 4);
            serial_io_send_frame(BRIDGE_EVT_AP_STA_IP_ASSIGNED, 0, payload, sizeof(payload));
        }
    }
}

void wifi_mgr_init(void)
{
    s_sta_events = xEventGroupCreate();
    s_sta_table_mux = xSemaphoreCreateMutex();

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    s_sta_netif = esp_netif_create_default_wifi_sta();
    s_ap_netif = esp_netif_create_default_wifi_ap();
    esp_netif_set_hostname(s_sta_netif, "fp2-bridge");

    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_wifi_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, ESP_EVENT_ANY_ID, on_wifi_event, NULL));

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    cfg.nvs_enable = 0;
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_NULL));
    s_wifi_started = false;
}

static esp_err_t ensure_mode_started(wifi_mode_t mode)
{
    wifi_mode_t cur = WIFI_MODE_NULL;
    esp_wifi_get_mode(&cur);
    if (s_wifi_started && cur == mode) {
        return ESP_OK;
    }
    if (s_wifi_started) {
        esp_wifi_stop();
        s_wifi_started = false;
    }
    esp_err_t err = esp_wifi_set_mode(mode);
    if (err != ESP_OK) {
        return err;
    }
    err = esp_wifi_start();
    if (err == ESP_OK) {
        s_wifi_started = true;
        esp_wifi_set_max_tx_power(44); /* 11 dBm */
    }
    return err;
}

esp_err_t wifi_mgr_scan(bool active, uint16_t dwell_ms, uint8_t *out_buf, size_t out_cap, uint16_t *out_len)
{
    if (out_buf == NULL || out_cap < 2 || out_len == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    esp_err_t err = ensure_mode_started(WIFI_MODE_STA);
    if (err != ESP_OK) {
        return err;
    }
    /* Make sure we are not mid-connect before scanning. */
    esp_wifi_disconnect();

    wifi_scan_config_t scfg = {0};
    scfg.show_hidden = false;
    scfg.scan_type = active ? WIFI_SCAN_TYPE_ACTIVE : WIFI_SCAN_TYPE_PASSIVE;
    if (dwell_ms > 0) {
        if (active) {
            scfg.scan_time.active.min = 0;
            scfg.scan_time.active.max = dwell_ms;
        } else {
            scfg.scan_time.passive = dwell_ms;
        }
    }

    err = esp_wifi_scan_start(&scfg, true);
    if (err != ESP_OK) {
        return err;
    }

    uint16_t ap_num = 0;
    err = esp_wifi_scan_get_ap_num(&ap_num);
    if (err != ESP_OK) {
        return err;
    }
    if (ap_num > 48) {
        ap_num = 48;
    }

    wifi_ap_record_t *recs = NULL;
    if (ap_num > 0) {
        recs = calloc(ap_num, sizeof(wifi_ap_record_t));
        if (recs == NULL) {
            return ESP_ERR_NO_MEM;
        }
        err = esp_wifi_scan_get_ap_records(&ap_num, recs);
        if (err != ESP_OK) {
            free(recs);
            return err;
        }
    }

    size_t pos = 2;
    uint16_t packed = 0;
    for (uint16_t i = 0; i < ap_num; i++) {
        size_t slen = strnlen((const char *) recs[i].ssid, 32);
        size_t entry_len = 6 + 1 + 1 + 1 + 1 + slen;
        if (pos + entry_len > out_cap) {
            break;
        }
        memcpy(out_buf + pos, recs[i].bssid, 6);
        pos += 6;
        out_buf[pos++] = recs[i].primary;
        out_buf[pos++] = (uint8_t) recs[i].rssi;
        out_buf[pos++] = (uint8_t) recs[i].authmode;
        out_buf[pos++] = (uint8_t) slen;
        if (slen > 0) {
            memcpy(out_buf + pos, recs[i].ssid, slen);
            pos += slen;
        }
        packed++;
    }
    free(recs);

    bridge_put_u16_le(out_buf, packed);
    *out_len = (uint16_t) pos;
    return ESP_OK;
}

esp_err_t wifi_mgr_sta_connect(const char *ssid, size_t ssid_len, const char *psk, size_t psk_len,
                               uint32_t timeout_ms, uint8_t out_ip[4], uint8_t out_mask[4], uint8_t out_gw[4])
{
    if (ssid == NULL || ssid_len == 0 || ssid_len > 32 || psk_len > 64) {
        return ESP_ERR_INVALID_ARG;
    }
    esp_err_t err = ensure_mode_started(WIFI_MODE_STA);
    if (err != ESP_OK) {
        return err;
    }
    esp_wifi_disconnect();

    wifi_config_t cfg = {0};
    memcpy(cfg.sta.ssid, ssid, ssid_len);
    if (psk != NULL && psk_len > 0) {
        memcpy(cfg.sta.password, psk, psk_len);
        cfg.sta.threshold.authmode = WIFI_AUTH_WPA_WPA2_PSK;
    } else {
        cfg.sta.threshold.authmode = WIFI_AUTH_OPEN;
    }
    cfg.sta.pmf_cfg.capable = true;
    cfg.sta.pmf_cfg.required = false;
    cfg.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;

    err = esp_wifi_set_config(WIFI_IF_STA, &cfg);
    if (err != ESP_OK) {
        return err;
    }

    xEventGroupClearBits(s_sta_events, STA_BIT_GOT_IP | STA_BIT_DISCONNECTED);
    s_sta_connecting = true;
    err = esp_wifi_connect();
    if (err != ESP_OK) {
        s_sta_connecting = false;
        return err;
    }

    TickType_t deadline = xTaskGetTickCount() + pdMS_TO_TICKS(timeout_ms > 0 ? timeout_ms : 20000);
    int retries = 2;
    while (true) {
        TickType_t now = xTaskGetTickCount();
        if ((int32_t) (deadline - now) <= 0) {
            s_sta_connecting = false;
            esp_wifi_disconnect();
            return ESP_ERR_TIMEOUT;
        }
        EventBits_t bits = xEventGroupWaitBits(s_sta_events, STA_BIT_GOT_IP | STA_BIT_DISCONNECTED,
                                               pdTRUE, pdFALSE, deadline - now);
        if (bits & STA_BIT_GOT_IP) {
            s_sta_connecting = false;
            memcpy(out_ip, s_sta_ip, 4);
            memcpy(out_mask, s_sta_mask, 4);
            memcpy(out_gw, s_sta_gw, 4);
            return ESP_OK;
        }
        if (bits & STA_BIT_DISCONNECTED) {
            if (retries-- > 0) {
                vTaskDelay(pdMS_TO_TICKS(300));
                esp_wifi_connect();
                continue;
            }
            s_sta_connecting = false;
            return ESP_FAIL;
        }
    }
}

esp_err_t wifi_mgr_sta_disconnect(void)
{
    s_sta_connecting = false;
    if (s_wifi_started) {
        esp_wifi_disconnect();
    }
    return ESP_OK;
}

esp_err_t wifi_mgr_ap_start(uint8_t channel, uint8_t max_conn,
                            const uint8_t ip[4], const uint8_t netmask[4], const uint8_t gw[4],
                            const char *ssid, size_t ssid_len, const char *psk, size_t psk_len)
{
    if (ssid == NULL || ssid_len == 0 || ssid_len > 32 || psk_len > 64) {
        return ESP_ERR_INVALID_ARG;
    }
    if (psk_len > 0 && psk_len < 8) {
        return ESP_ERR_INVALID_ARG;
    }
    if (channel < 1 || channel > 13) {
        channel = 6;
    }
    if (max_conn == 0 || max_conn > WIFI_MGR_MAX_STATIONS) {
        max_conn = 4;
    }

    if (s_wifi_started) {
        esp_wifi_stop();
        s_wifi_started = false;
    }
    sta_table_clear();

    /* Configure SoftAP static IP (e.g. 10.42.0.1/24) and restart lwIP DHCP server. */
    esp_netif_dhcps_stop(s_ap_netif);
    esp_netif_ip_info_t ip_info = {0};
    memcpy(&ip_info.ip.addr, ip, 4);
    memcpy(&ip_info.netmask.addr, netmask, 4);
    memcpy(&ip_info.gw.addr, gw, 4);
    esp_err_t err = esp_netif_set_ip_info(s_ap_netif, &ip_info);
    if (err != ESP_OK) {
        return err;
    }
    err = esp_netif_dhcps_start(s_ap_netif);
    if (err != ESP_OK) {
        return err;
    }

    wifi_config_t cfg = {0};
    memcpy(cfg.ap.ssid, ssid, ssid_len);
    cfg.ap.ssid_len = (uint8_t) ssid_len;
    cfg.ap.channel = channel;
    cfg.ap.max_connection = max_conn;
    cfg.ap.beacon_interval = 100;
    if (psk != NULL && psk_len >= 8) {
        memcpy(cfg.ap.password, psk, psk_len);
        cfg.ap.authmode = WIFI_AUTH_WPA2_PSK;
        cfg.ap.pairwise_cipher = WIFI_CIPHER_TYPE_CCMP;
    } else {
        cfg.ap.authmode = WIFI_AUTH_OPEN;
    }
    /* Keep PMF optional (required = false) so stock IDF 4.4.6 FP2 clients without
     * PMF support can associate. Note: pmf_cfg.capable is deprecated and ignored
     * in ESP-IDF 5.5, so SoftAP may still negotiate PMF with capable clients. */
    cfg.ap.pmf_cfg.required = false;

    err = esp_wifi_set_mode(WIFI_MODE_AP);
    if (err != ESP_OK) {
        return err;
    }
    err = esp_wifi_set_config(WIFI_IF_AP, &cfg);
    if (err != ESP_OK) {
        return err;
    }
    err = esp_wifi_start();
    if (err == ESP_OK) {
        s_wifi_started = true;
        esp_wifi_set_max_tx_power(44); /* 11 dBm */
    }
    return err;
}

esp_err_t wifi_mgr_ap_stop(void)
{
    sta_table_clear();
    if (s_wifi_started) {
        esp_wifi_stop();
        s_wifi_started = false;
    }
    esp_wifi_set_mode(WIFI_MODE_NULL);
    return ESP_OK;
}

esp_err_t wifi_mgr_ap_stations(uint8_t *out_buf, size_t out_cap, uint16_t *out_len)
{
    if (out_buf == NULL || out_cap < 1 || out_len == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    wifi_mode_t mode = WIFI_MODE_NULL;
    esp_wifi_get_mode(&mode);
    if (!s_wifi_started || (mode != WIFI_MODE_AP && mode != WIFI_MODE_APSTA)) {
        out_buf[0] = 0;
        *out_len = 1;
        return ESP_OK;
    }

    wifi_sta_list_t sta_list = {0};
    esp_err_t err = esp_wifi_ap_get_sta_list(&sta_list);
    if (err != ESP_OK) {
        out_buf[0] = 0;
        *out_len = 1;
        return ESP_OK;
    }

    size_t pos = 1;
    uint8_t count = 0;
    for (int i = 0; i < sta_list.num; i++) {
        if (pos + 11 > out_cap) {
            break;
        }
        uint8_t ip[4];
        sta_table_lookup_ip(sta_list.sta[i].mac, ip);
        memcpy(out_buf + pos, sta_list.sta[i].mac, 6);
        pos += 6;
        memcpy(out_buf + pos, ip, 4);
        pos += 4;
        out_buf[pos++] = (uint8_t) sta_list.sta[i].rssi;
        count++;
    }
    out_buf[0] = count;
    *out_len = (uint16_t) pos;
    return ESP_OK;
}

void wifi_mgr_reset(void)
{
    s_sta_connecting = false;
    sta_table_clear();
    if (s_wifi_started) {
        esp_wifi_stop();
        s_wifi_started = false;
    }
    esp_wifi_set_mode(WIFI_MODE_NULL);
}
