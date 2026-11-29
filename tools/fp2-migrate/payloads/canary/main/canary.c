/*
 * fp2-migrate's backup canary (docs/ota-migration.md).
 *
 * The stock firmware's OTA push installs this into the spare app slot. On boot:
 *   1. It copies otadata to RAM, then points the boot partition back at the
 *      stock app, so any reset from here on boots stock again.
 *   2. LED solid for 3 s (proof it booted), then it joins the migration
 *      hotspot named in s_settings as a client and streams its log to
 *      CONFIG_CANARY_LOG_URL once it has an address (QEMU Ethernet in the test build).
 *   3. It hashes the whole flash as found (otadata taken from the RAM copy),
 *      posts its status and serves, read-only, on port 80:
 *        GET  /status.json  device, slots, partitions, as-found otadata, SHA-256
 *        GET  /flash.bin    the whole flash as found
 *        POST /reboot       reboot (into stock)
 *   4. It reboots into stock after CONFIG_CANARY_AUTO_REBOOT_MIN idle minutes.
 * NVS is never initialised; the otadata update is the only flash write.
 * LED: solid = booted (3 s), quick blink = joining Wi-Fi, slow blink = online,
 * fast blink = download running.
 */
#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "driver/gpio.h"
#include "esp_app_desc.h"
#include "esp_chip_info.h"
#include "esp_event.h"
#include "esp_flash.h"
#include "esp_http_client.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mbedtls/sha256.h"
#include "sdkconfig.h"

#if CONFIG_CANARY_QEMU_ETH
#include "esp_eth.h"
#include "esp_eth_mac_openeth.h"
#else
#include "esp_wifi.h"
#endif

#define CANARY_VERSION "0.3"
#define LED_GPIO 27 /* FP2 status LED, active low */
#define CHUNK 16384
#define OTADATA_MAX 0x2000
#define IDLE_EXTEND_US (5LL * 60 * 1000000)
#define LOGBUF 16384

static const char *TAG = "canary";

/* The migration hotspot. fp2-migrate writes its SSID and password here in the
 * image before the push and re-signs it (fp2migrate/espimage.py patch_canary),
 * so one prebuilt canary serves every run. Keep the layout: 16-byte magic,
 * 33-byte SSID, 65-byte password, all NUL-padded. An empty password means an
 * open network. */
typedef struct {
    __attribute__((nonstring)) char magic[16];
    char ssid[33];
    char psk[65];
} canary_settings_t;
__attribute__((used)) static const volatile canary_settings_t s_settings = {
    .magic = "FP2MIGRATE-CFG-1",
    .ssid = "fp2-migrate",
    .psk = "",
};

/* Copy a volatile, NUL-padded settings field into a plain string. */
static void settings_copy(char *dst, size_t n, const volatile char *src, size_t src_len)
{
    size_t i = 0;
    for (; i + 1 < n && i < src_len && src[i]; i++) {
        dst[i] = src[i];
    }
    dst[i] = 0;
}

static uint8_t s_ota_found[OTADATA_MAX]; /* otadata as found, before the revert */
static uint32_t s_ota_off, s_ota_len;
static uint32_t s_flash_size, s_flash_physical, s_flash_id;
static char s_sha_hex[65] = "pending";
static char s_revert[96] = "not attempted";
static const esp_partition_t *s_running, *s_stock;
static esp_reset_reason_t s_reset_reason;
static uint8_t s_buf[CHUNK]; /* boot hash, then the single httpd task */
static char s_json[4096];
static volatile bool s_busy;
static volatile int64_t s_deadline_us;
static const char *s_stock_label = "?";
static volatile int s_led;      /* 0 solid, 1 joining, 2 online */
static volatile bool s_have_ip;

/* Log capture: every log line also goes to a RAM buffer the uploader posts. */
static char s_log[LOGBUF], s_post[LOGBUF];
static size_t s_log_len;
static portMUX_TYPE s_log_mux = portMUX_INITIALIZER_UNLOCKED;
static vprintf_like_t s_orig_vprintf;

static void log_append(const char *p, size_t len, bool front)
{
    portENTER_CRITICAL(&s_log_mux);
    if (s_log_len + len > LOGBUF) { /* drop the oldest half */
        size_t keep = s_log_len / 2;
        memmove(s_log, s_log + s_log_len - keep, keep);
        s_log_len = keep;
    }
    if (s_log_len + len <= LOGBUF) {
        if (front) {
            memmove(s_log + len, s_log, s_log_len);
            memcpy(s_log, p, len);
        } else {
            memcpy(s_log + s_log_len, p, len);
        }
        s_log_len += len;
    }
    portEXIT_CRITICAL(&s_log_mux);
}

static int log_vprintf(const char *fmt, va_list ap)
{
    char line[256];
    va_list ap2;
    va_copy(ap2, ap);
    int n = vsnprintf(line, sizeof line, fmt, ap2);
    va_end(ap2);
    if (n > 0) {
        log_append(line, n < (int) sizeof line ? (size_t) n : sizeof line - 1, false);
    }
    return s_orig_vprintf(fmt, ap);
}

static esp_err_t post_text(const char *body, size_t len)
{
    esp_http_client_config_t c = {.url = CONFIG_CANARY_LOG_URL, .method = HTTP_METHOD_POST, .timeout_ms = 3000};
    esp_http_client_handle_t h = esp_http_client_init(&c);
    if (h == NULL) {
        return ESP_FAIL;
    }
    esp_http_client_set_header(h, "Content-Type", "text/plain");
    esp_http_client_set_post_field(h, body, len);
    esp_err_t err = esp_http_client_perform(h);
    esp_http_client_cleanup(h);
    return err;
}

static void uploader_task(void *arg)
{
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(1000));
        if (!s_have_ip) {
            continue;
        }
        portENTER_CRITICAL(&s_log_mux);
        size_t len = s_log_len;
        memcpy(s_post, s_log, len);
        s_log_len = 0;
        portEXIT_CRITICAL(&s_log_mux);
        if (len && post_text(s_post, len) != ESP_OK) {
            log_append(s_post, len, true); /* keep it for the next try */
        }
    }
}

/* Read flash as it was when the canary started: otadata from the RAM copy. */
static esp_err_t read_as_found(uint32_t off, uint8_t *buf, uint32_t len)
{
    esp_err_t err = esp_flash_read(NULL, buf, off, len);
    if (err != ESP_OK || s_ota_len == 0) {
        return err;
    }
    uint32_t lo = off > s_ota_off ? off : s_ota_off;
    uint32_t hi = (off + len) < (s_ota_off + s_ota_len) ? (off + len) : (s_ota_off + s_ota_len);
    if (lo < hi) {
        memcpy(buf + (lo - off), s_ota_found + (lo - s_ota_off), hi - lo);
    }
    return ESP_OK;
}

static void capture_otadata(void)
{
    const esp_partition_t *p = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_OTA, NULL);
    if (p == NULL || p->size > OTADATA_MAX) {
        ESP_LOGE(TAG, "otadata partition missing or too large");
        return;
    }
    if (esp_flash_read(NULL, s_ota_found, p->address, p->size) == ESP_OK) {
        s_ota_off = p->address;
        s_ota_len = p->size;
    }
}

/* Point the next boot at the other OTA slot (stock). Done before anything else. */
static void revert_boot(void)
{
    s_running = esp_ota_get_running_partition();
    s_stock = esp_ota_get_next_update_partition(s_running);
    if (s_stock == NULL || s_stock == s_running) {
        snprintf(s_revert, sizeof s_revert, "not done: no other app slot");
        return;
    }
    s_stock_label = s_stock->label;
    esp_app_desc_t d;
    if (esp_ota_get_partition_description(s_stock, &d) != ESP_OK) {
        snprintf(s_revert, sizeof s_revert, "not done: no app in %s", s_stock->label);
        return;
    }
    esp_err_t err = esp_ota_set_boot_partition(s_stock); /* verifies the image first */
    if (err == ESP_OK) {
        snprintf(s_revert, sizeof s_revert, "ok: next boot is %s", s_stock->label);
    } else {
        snprintf(s_revert, sizeof s_revert, "failed: %s", esp_err_to_name(err));
    }
    ESP_LOGI(TAG, "boot revert: %s", s_revert);
}

static void hash_flash(void)
{
    mbedtls_sha256_context c;
    uint8_t h[32];
    mbedtls_sha256_init(&c);
    mbedtls_sha256_starts(&c, 0);
    for (uint32_t off = 0; off < s_flash_size; off += CHUNK) {
        if (read_as_found(off, s_buf, CHUNK) != ESP_OK) {
            snprintf(s_sha_hex, sizeof s_sha_hex, "read error at 0x%08" PRIx32, off);
            mbedtls_sha256_free(&c);
            return;
        }
        mbedtls_sha256_update(&c, s_buf, CHUNK);
        if ((off & 0x3ffff) == 0) {
            vTaskDelay(1); /* let the idle task run (task watchdog) */
        }
    }
    mbedtls_sha256_finish(&c, h);
    mbedtls_sha256_free(&c);
    for (int i = 0; i < 32; i++) {
        sprintf(s_sha_hex + 2 * i, "%02x", h[i]);
    }
    ESP_LOGI(TAG, "flash sha256 %s", s_sha_hex);
}

/* Copy a firmware string into JSON-safe printable ASCII. */
static void safe_copy(char *dst, size_t n, const char *src)
{
    size_t i = 0;
    for (; src[i] && i + 1 < n; i++) {
        char ch = src[i];
        dst[i] = (ch < 0x20 || ch > 0x7e || ch == '"' || ch == '\\') ? '?' : ch;
    }
    dst[i] = 0;
}

static size_t s_jlen;
static bool s_jfull;

static void jput(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void jput(const char *fmt, ...)
{
    if (s_jfull) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    int w = vsnprintf(s_json + s_jlen, sizeof s_json - s_jlen, fmt, ap);
    va_end(ap);
    if (w < 0 || (size_t) w >= sizeof s_json - s_jlen) {
        s_jfull = true;
    } else {
        s_jlen += w;
    }
}

static void json_slot(const esp_partition_t *p)
{
    esp_app_desc_t d;
    char proj[40], ver[40], idf[40];
    if (esp_ota_get_partition_description(p, &d) != ESP_OK) {
        jput("{\"label\":\"%s\",\"app\":false}", p->label);
        return;
    }
    safe_copy(proj, sizeof proj, d.project_name);
    safe_copy(ver, sizeof ver, d.version);
    safe_copy(idf, sizeof idf, d.idf_ver);
    jput("{\"label\":\"%s\",\"app\":true,\"project\":\"%s\",\"version\":\"%s\",\"idf\":\"%s\"}", p->label, proj, ver,
         idf);
}

static void build_status(void)
{
    s_jlen = 0;
    s_jfull = false;
    esp_chip_info_t ci;
    esp_chip_info(&ci);
    uint8_t mac[6] = {0};
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    jput("{\"canary\":\"%s\",\"idf\":\"%s\",", CANARY_VERSION, esp_get_idf_version());
    jput("\"chip\":{\"model\":%d,\"revision\":%d,\"cores\":%d,\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\"},",
         (int) ci.model, ci.revision, ci.cores, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    jput("\"reset_reason\":%d,", (int) s_reset_reason);
    jput("\"flash\":{\"size\":%" PRIu32 ",\"physical\":%" PRIu32 ",\"jedec_id\":\"0x%06" PRIx32 "\"},", s_flash_size,
         s_flash_physical, s_flash_id);
    jput("\"running\":\"%s\",\"stock\":\"%s\",\"revert\":\"%s\",", s_running ? s_running->label : "?", s_stock_label,
         s_revert);
    jput("\"otadata_as_found\":{\"offset\":%" PRIu32 ",\"entries\":[", s_ota_off);
    for (uint32_t e = 0; s_ota_len && e * 0x1000 + 32 <= s_ota_len; e++) {
        uint32_t seq, state;
        memcpy(&seq, s_ota_found + e * 0x1000, 4);
        memcpy(&state, s_ota_found + e * 0x1000 + 24, 4);
        jput("%s{\"seq\":%" PRIu32 ",\"state\":\"0x%08" PRIx32 "\"}", e ? "," : "", seq, state);
    }
    jput("]},\"slots\":[");
    bool first = true;
    esp_partition_iterator_t it = esp_partition_find(ESP_PARTITION_TYPE_APP, ESP_PARTITION_SUBTYPE_ANY, NULL);
    for (; it; it = esp_partition_next(it)) {
        const esp_partition_t *p = esp_partition_get(it);
        if (p->subtype < ESP_PARTITION_SUBTYPE_APP_OTA_MIN || p->subtype >= ESP_PARTITION_SUBTYPE_APP_OTA_MAX) {
            continue;
        }
        jput("%s", first ? "" : ",");
        first = false;
        json_slot(p);
    }
    esp_partition_iterator_release(it);
    jput("],\"partitions\":[");
    first = true;
    it = esp_partition_find(ESP_PARTITION_TYPE_ANY, ESP_PARTITION_SUBTYPE_ANY, NULL);
    for (; it; it = esp_partition_next(it)) {
        const esp_partition_t *p = esp_partition_get(it);
        jput("%s{\"label\":\"%s\",\"type\":%d,\"subtype\":%d,\"offset\":%" PRIu32 ",\"size\":%" PRIu32 "}",
             first ? "" : ",", p->label, (int) p->type, (int) p->subtype, p->address, p->size);
        first = false;
    }
    esp_partition_iterator_release(it);
    int64_t now = esp_timer_get_time();
    int64_t left = (s_deadline_us - now) / 1000000;
    jput("],\"sha256\":\"%s\",\"uptime_s\":%" PRId64 ",\"reboot_in_s\":%" PRId64 ",\"free_heap\":%" PRIu32 "}\n",
         s_sha_hex, now / 1000000, left > 0 ? left : 0, esp_get_free_heap_size());
    if (s_jfull) {
        snprintf(s_json, sizeof s_json, "{\"error\":\"status too long\"}\n");
    }
}

static void touch(void)
{
    int64_t t = esp_timer_get_time() + IDLE_EXTEND_US;
    if (t > s_deadline_us) {
        s_deadline_us = t;
    }
}

static esp_err_t h_root(httpd_req_t *r)
{
    touch();
    httpd_resp_set_type(r, "text/plain");
    return httpd_resp_sendstr(r, "FP2 backup canary " CANARY_VERSION
                                 "\nGET /status.json, GET /flash.bin, POST /reboot (boots stock)\n");
}

static esp_err_t h_status(httpd_req_t *r)
{
    touch();
    build_status();
    httpd_resp_set_type(r, "application/json");
    return httpd_resp_sendstr(r, s_json);
}

static esp_err_t h_flash(httpd_req_t *r)
{
    esp_err_t err = ESP_OK;
    s_busy = true;
    ESP_LOGI(TAG, "flash download started");
    httpd_resp_set_type(r, "application/octet-stream");
    httpd_resp_set_hdr(r, "Content-Disposition", "attachment; filename=\"fp2-flash.bin\"");
    for (uint32_t off = 0; off < s_flash_size && err == ESP_OK; off += CHUNK) {
        if (read_as_found(off, s_buf, CHUNK) != ESP_OK) {
            ESP_LOGE(TAG, "read error at 0x%08" PRIx32, off);
            err = ESP_FAIL;
            break;
        }
        err = httpd_resp_send_chunk(r, (const char *) s_buf, CHUNK);
        if ((off & 0xffff) == 0xffff - (CHUNK - 1)) {
            vTaskDelay(1); /* single core: let the idle task run every 64 KB (task watchdog) */
        }
    }
    if (err == ESP_OK) {
        err = httpd_resp_send_chunk(r, NULL, 0);
    }
    ESP_LOGI(TAG, "flash download %s", err == ESP_OK ? "complete" : "aborted");
    s_busy = false;
    touch();
    return err; /* ESP_FAIL closes the socket, so a short read shows */
}

static void reboot_cb(void *arg)
{
    esp_restart();
}

static esp_err_t h_reboot(httpd_req_t *r)
{
    static esp_timer_handle_t t;
    char msg[160];
    snprintf(msg, sizeof msg, "rebooting; boot revert %s\n", s_revert);
    httpd_resp_set_type(r, "text/plain");
    httpd_resp_sendstr(r, msg);
    const esp_timer_create_args_t a = {.callback = reboot_cb, .name = "reboot"};
    if (t == NULL && esp_timer_create(&a, &t) == ESP_OK) {
        esp_timer_start_once(t, 500 * 1000);
    }
    return ESP_OK;
}

/* 100 ms tick: LED pattern by state, and the idle reboot. */
static void tick_cb(void *arg)
{
    static uint32_t n;
    n++;
    int on = s_busy ? (n & 1) : s_led == 0 ? 1 : s_led == 1 ? ((n / 2) & 1) : ((n / 5) & 1);
    gpio_set_level(LED_GPIO, on ? 0 : 1);
    if (!s_busy && esp_timer_get_time() > s_deadline_us) {
        ESP_LOGW(TAG, "idle timeout, rebooting");
        esp_restart();
    }
}

static void on_net_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
#if !CONFIG_CANARY_QEMU_ETH
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_CONNECTED) {
        ESP_LOGI(TAG, "associated with the migration hotspot");
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        const wifi_event_sta_disconnected_t *d = data;
        ESP_LOGW(TAG, "wifi disconnected, reason %d; retrying", d->reason);
        s_have_ip = false;
        s_led = 1;
        esp_wifi_connect();
    }
#endif
    if (base == IP_EVENT && (id == IP_EVENT_STA_GOT_IP || id == IP_EVENT_ETH_GOT_IP)) {
        const ip_event_got_ip_t *e = data;
        ESP_LOGI(TAG, "got ip " IPSTR, IP2STR(&e->ip_info.ip));
        s_have_ip = true;
        s_led = 2;
    }
}

static void net_start(void)
{
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, ESP_EVENT_ANY_ID, on_net_event, NULL));
#if CONFIG_CANARY_QEMU_ETH
    esp_netif_config_t cfg = ESP_NETIF_DEFAULT_ETH();
    esp_netif_t *netif = esp_netif_new(&cfg);
    esp_netif_set_hostname(netif, "fp2-canary");
    eth_mac_config_t mac_config = ETH_MAC_DEFAULT_CONFIG();
    eth_phy_config_t phy_config = ETH_PHY_DEFAULT_CONFIG();
    phy_config.autonego_timeout_ms = 100;
    esp_eth_mac_t *mac = esp_eth_mac_new_openeth(&mac_config);
    esp_eth_phy_t *phy = esp_eth_phy_new_dp83848(&phy_config);
    esp_eth_config_t config = ETH_DEFAULT_CONFIG(mac, phy);
    esp_eth_handle_t eth = NULL;
    ESP_ERROR_CHECK(esp_eth_driver_install(&config, &eth));
    ESP_ERROR_CHECK(esp_netif_attach(netif, esp_eth_new_netif_glue(eth)));
    ESP_ERROR_CHECK(esp_eth_start(eth));
    ESP_LOGI(TAG, "QEMU Ethernet started");
#else
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_net_event, NULL));
    esp_netif_t *netif = esp_netif_create_default_wifi_sta();
    esp_netif_set_hostname(netif, "fp2-canary");
    wifi_init_config_t wcfg = WIFI_INIT_CONFIG_DEFAULT();
    wcfg.nvs_enable = 0;
    ESP_LOGI(TAG, "esp_wifi_init");
    ESP_ERROR_CHECK(esp_wifi_init(&wcfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    wifi_config_t sta = {0};
    settings_copy((char *) sta.sta.ssid, sizeof sta.sta.ssid, s_settings.ssid, sizeof s_settings.ssid);
    settings_copy((char *) sta.sta.password, sizeof sta.sta.password, s_settings.psk, sizeof s_settings.psk);
    sta.sta.threshold.authmode = sta.sta.password[0] ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    sta.sta.pmf_cfg.capable = true;
    sta.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sta));
    ESP_LOGI(TAG, "esp_wifi_start");
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_LOGI(TAG, "wifi started, joining %s", (const char *) sta.sta.ssid);
#endif
}

static void http_start(void)
{
    httpd_config_t hc = HTTPD_DEFAULT_CONFIG();
    hc.lru_purge_enable = true;
    hc.stack_size = 6144;
    httpd_handle_t srv = NULL;
    ESP_ERROR_CHECK(httpd_start(&srv, &hc));
    const httpd_uri_t uris[] = {
        {.uri = "/", .method = HTTP_GET, .handler = h_root},
        {.uri = "/status.json", .method = HTTP_GET, .handler = h_status},
        {.uri = "/flash.bin", .method = HTTP_GET, .handler = h_flash},
        {.uri = "/reboot", .method = HTTP_POST, .handler = h_reboot},
    };
    for (size_t i = 0; i < sizeof uris / sizeof uris[0]; i++) {
        ESP_ERROR_CHECK(httpd_register_uri_handler(srv, &uris[i]));
    }
}

void app_main(void)
{
    gpio_reset_pin(LED_GPIO);
    gpio_set_direction(LED_GPIO, GPIO_MODE_OUTPUT);
    gpio_set_level(LED_GPIO, 0); /* solid on: the canary booted */
    s_orig_vprintf = esp_log_set_vprintf(log_vprintf);
    esp_log_level_set("HTTP_CLIENT", ESP_LOG_WARN);
    esp_log_level_set("esp-tls", ESP_LOG_WARN);
    esp_log_level_set("transport_base", ESP_LOG_WARN);
    s_reset_reason = esp_reset_reason();
    ESP_LOGI(TAG, "canary %s booted (reset reason %d)", CANARY_VERSION, (int) s_reset_reason);
    char hotspot[33];
    settings_copy(hotspot, sizeof hotspot, s_settings.ssid, sizeof s_settings.ssid);
    ESP_LOGI(TAG, "migration hotspot: %s", hotspot); /* also keeps s_settings in every build */

    /* 1. Make every later reset boot stock. */
    capture_otadata();
    revert_boot();

    s_deadline_us = esp_timer_get_time() + (int64_t) CONFIG_CANARY_AUTO_REBOOT_MIN * 60 * 1000000;
    const esp_timer_create_args_t ta = {.callback = tick_cb, .name = "tick"};
    esp_timer_handle_t tick;
    ESP_ERROR_CHECK(esp_timer_create(&ta, &tick));
    ESP_ERROR_CHECK(esp_timer_start_periodic(tick, 100 * 1000));
    vTaskDelay(pdMS_TO_TICKS(3000)); /* LED solid for 3 s, before anything risky */

    /* 2. Network and log upload. */
    s_led = 1;
    xTaskCreate(uploader_task, "upload", 6144, NULL, 4, NULL);
    net_start();

    /* 3. Hash the flash as found, report, serve. */
    esp_flash_get_size(NULL, &s_flash_size);
    esp_flash_get_physical_size(NULL, &s_flash_physical);
    esp_flash_read_id(NULL, &s_flash_id);
    ESP_LOGI(TAG, "running %s, flash %" PRIu32 " (physical %" PRIu32 ", id 0x%06" PRIx32 ")",
             s_running ? s_running->label : "?", s_flash_size, s_flash_physical, s_flash_id);
    hash_flash();
    for (int i = 0; i < 300 && !s_have_ip; i++) {
        vTaskDelay(pdMS_TO_TICKS(100));
    }
    http_start();
    if (s_have_ip) {
        build_status();
        ESP_LOGI(TAG, "status posted: %s", post_text(s_json, strlen(s_json)) == ESP_OK ? "ok" : "failed");
    }
    ESP_LOGI(TAG, "ready");
}
