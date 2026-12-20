/*
 * ESP-IDF Wi-Fi STA / SoftAP manager for the fp2-migrate USB bridge.
 *
 * Uses RAM-only Wi-Fi storage (never touches NVS) and tracks connected SoftAP
 * stations + DHCP-assigned IPv4 leases, emitting async bridge events on
 * connect, IP assignment, and disconnect.
 */
#ifndef WIFI_MGR_H
#define WIFI_MGR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

void wifi_mgr_init(void);

/* Perform a fresh 2.4 GHz scan; writes packed binary entries into out_buf.
 * Format: [u16 count] followed by count * ([6B bssid][1B chan][1B i8 rssi][1B auth][1B ssid_len][ssid]). */
esp_err_t wifi_mgr_scan(bool active, uint16_t dwell_ms, uint8_t *out_buf, size_t out_cap, uint16_t *out_len);

/* Join a 2.4 GHz network (open if psk_len == 0, else WPA/WPA2/WPA3).
 * Outputs IPv4 address, netmask, and gateway in network byte order (4 bytes each). */
esp_err_t wifi_mgr_sta_connect(const char *ssid, size_t ssid_len, const char *psk, size_t psk_len,
                               uint32_t timeout_ms, uint8_t out_ip[4], uint8_t out_mask[4], uint8_t out_gw[4]);

esp_err_t wifi_mgr_sta_disconnect(void);

/* Start WPA2-PSK SoftAP (or open if psk_len == 0) with static IP + lwIP DHCP server. */
esp_err_t wifi_mgr_ap_start(uint8_t channel, uint8_t max_conn,
                            const uint8_t ip[4], const uint8_t netmask[4], const uint8_t gw[4],
                            const char *ssid, size_t ssid_len, const char *psk, size_t psk_len);

esp_err_t wifi_mgr_ap_stop(void);

/* Pack currently associated SoftAP stations:
 * [u8 count] followed by count * ([6B mac][4B ipv4][1B i8 rssi]). */
esp_err_t wifi_mgr_ap_stations(uint8_t *out_buf, size_t out_cap, uint16_t *out_len);

/* Stop Wi-Fi cleanly and clear station state. */
void wifi_mgr_reset(void);

#ifdef __cplusplus
}
#endif

#endif /* WIFI_MGR_H */
