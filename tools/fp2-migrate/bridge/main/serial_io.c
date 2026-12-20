#include "serial_io.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "sdkconfig.h"

#if CONFIG_BRIDGE_TRANSPORT_USB_SERIAL_JTAG
#include "driver/usb_serial_jtag.h"
#elif CONFIG_BRIDGE_TRANSPORT_USB_CDC
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include "esp_vfs_cdcacm.h"
#else
#include "driver/uart.h"
#endif

/* Keep RX buffer >= 2x BRIDGE_FLOW_RING_SIZE so a full stream window burst
 * never overflows the serial driver ring while frames are being drained. */
#define SERIAL_RX_BUF_SIZE 16384
#define SERIAL_TX_BUF_SIZE 8192

static SemaphoreHandle_t s_tx_mutex;
static uint8_t s_tx_frame_buf[BRIDGE_MAX_FRAME];
static uint32_t s_current_baud = 115200;
static volatile bool s_in_log;

static bool write_all_raw(const uint8_t *data, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
#if CONFIG_BRIDGE_TRANSPORT_USB_SERIAL_JTAG
        int n = usb_serial_jtag_write_bytes(data + sent, len - sent, pdMS_TO_TICKS(1000));
        if (n <= 0) {
            return false;
        }
        sent += (size_t) n;
#elif CONFIG_BRIDGE_TRANSPORT_USB_CDC
        ssize_t n = write(STDOUT_FILENO, data + sent, len - sent);
        if (n > 0) {
            sent += (size_t) n;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            vTaskDelay(1);
        } else {
            return false;
        }
#else
        int n = uart_write_bytes(UART_NUM_0, (const char *) (data + sent), len - sent);
        if (n < 0) {
            return false;
        }
        sent += (size_t) n;
#endif
    }
    return true;
}

static int bridge_log_vprintf(const char *fmt, va_list ap)
{
#if CONFIG_BRIDGE_FORWARD_IDF_LOGS
    if (s_tx_mutex == NULL || s_in_log) {
        return 0;
    }
    char msg[240];
    int n = vsnprintf(msg, sizeof(msg), fmt, ap);
    if (n <= 0) {
        return 0;
    }
    size_t len = (n < (int) sizeof(msg)) ? (size_t) n : (sizeof(msg) - 1);
    while (len > 0 && (msg[len - 1] == '\n' || msg[len - 1] == '\r')) {
        len--;
    }
    if (len == 0) {
        return n;
    }
    /* Non-blocking lock so logging never stalls or deadlocks TX path. */
    if (xSemaphoreTake(s_tx_mutex, 0) == pdTRUE) {
        s_in_log = true;
        uint8_t payload[242];
        payload[0] = 0; /* level: info/warn */
        memcpy(payload + 1, msg, len);
        size_t flen = bridge_encode_frame(s_tx_frame_buf, sizeof(s_tx_frame_buf), BRIDGE_EVT_LOG, 0,
                                          payload, (uint16_t) (len + 1));
        if (flen > 0) {
            (void) write_all_raw(s_tx_frame_buf, flen);
        }
        s_in_log = false;
        xSemaphoreGive(s_tx_mutex);
    }
    return n;
#else
    (void) fmt;
    (void) ap;
    return 0;
#endif
}

void serial_io_init(void)
{
    s_tx_mutex = xSemaphoreCreateMutex();

    /* Immediately capture/silence ESP-IDF logs so ASCII never hits the binary wire. */
    esp_log_set_vprintf(bridge_log_vprintf);

#if CONFIG_BRIDGE_TRANSPORT_USB_SERIAL_JTAG
    s_current_baud = 0;
    usb_serial_jtag_driver_config_t cfg = {
        .rx_buffer_size = SERIAL_RX_BUF_SIZE,
        .tx_buffer_size = SERIAL_TX_BUF_SIZE,
    };
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&cfg));
#elif CONFIG_BRIDGE_TRANSPORT_USB_CDC
    s_current_baud = 0;
    /* Force LF line endings on CDC-ACM VFS so 0x0A/0x0D bytes in binary frames are never translated. */
    esp_vfs_dev_cdcacm_set_tx_line_endings(ESP_LINE_ENDINGS_LF);
    esp_vfs_dev_cdcacm_set_rx_line_endings(ESP_LINE_ENDINGS_LF);
    int flags = fcntl(STDIN_FILENO, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(STDIN_FILENO, F_SETFL, flags | O_NONBLOCK);
    }
#else
    s_current_baud = (uint32_t) CONFIG_BRIDGE_UART_INITIAL_BAUD;
    uart_config_t ucfg = {
        .baud_rate = (int) s_current_baud,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    ESP_ERROR_CHECK(uart_driver_install(UART_NUM_0, SERIAL_RX_BUF_SIZE, SERIAL_TX_BUF_SIZE, 0, NULL, 0));
    ESP_ERROR_CHECK(uart_param_config(UART_NUM_0, &ucfg));
    ESP_ERROR_CHECK(uart_set_pin(UART_NUM_0, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE,
                                 UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE));
#endif
}

int serial_io_read(uint8_t *buf, size_t max_len, uint32_t timeout_ms)
{
#if CONFIG_BRIDGE_TRANSPORT_USB_SERIAL_JTAG
    int n = usb_serial_jtag_read_bytes(buf, max_len, pdMS_TO_TICKS(timeout_ms));
    return (n > 0) ? n : 0;
#elif CONFIG_BRIDGE_TRANSPORT_USB_CDC
    ssize_t n = read(STDIN_FILENO, buf, max_len);
    if (n > 0) {
        return (int) n;
    }
    if (timeout_ms > 0) {
        vTaskDelay(pdMS_TO_TICKS(timeout_ms > 10 ? 10 : timeout_ms));
    }
    return 0;
#else
    int n = uart_read_bytes(UART_NUM_0, buf, max_len, pdMS_TO_TICKS(timeout_ms));
    return (n > 0) ? n : 0;
#endif
}

bool serial_io_send_frame(uint8_t msg_type, uint16_t seq, const uint8_t *payload, uint16_t payload_len)
{
    if (s_tx_mutex == NULL) {
        return false;
    }
    if (xSemaphoreTake(s_tx_mutex, pdMS_TO_TICKS(5000)) != pdTRUE) {
        return false;
    }
    size_t flen = bridge_encode_frame(s_tx_frame_buf, sizeof(s_tx_frame_buf), msg_type, seq, payload, payload_len);
    bool ok = (flen > 0) && write_all_raw(s_tx_frame_buf, flen);
    xSemaphoreGive(s_tx_mutex);
    return ok;
}

bool serial_io_send_ok(uint16_t seq, const uint8_t *payload, uint16_t payload_len)
{
    return serial_io_send_frame(BRIDGE_RESP_OK, seq, payload, payload_len);
}

bool serial_io_send_err(uint16_t seq, bridge_err_code_t code, const char *msg)
{
    uint8_t buf[160];
    buf[0] = (uint8_t) code;
    size_t mlen = 0;
    if (msg != NULL) {
        mlen = strlen(msg);
        if (mlen > sizeof(buf) - 1) {
            mlen = sizeof(buf) - 1;
        }
        memcpy(buf + 1, msg, mlen);
    }
    return serial_io_send_frame(BRIDGE_RESP_ERR, seq, buf, (uint16_t) (mlen + 1));
}

bool serial_io_reply_ok_and_set_baud(uint16_t seq, uint32_t new_baud)
{
    if (s_tx_mutex == NULL) {
        return false;
    }
    if (xSemaphoreTake(s_tx_mutex, pdMS_TO_TICKS(5000)) != pdTRUE) {
        return false;
    }
    uint8_t payload[4];
    bridge_put_u32_le(payload, new_baud);
    size_t flen = bridge_encode_frame(s_tx_frame_buf, sizeof(s_tx_frame_buf), BRIDGE_RESP_OK, seq, payload, 4);
    bool ok = (flen > 0) && write_all_raw(s_tx_frame_buf, flen);
#if !CONFIG_BRIDGE_TRANSPORT_USB_SERIAL_JTAG && !CONFIG_BRIDGE_TRANSPORT_USB_CDC
    if (ok && new_baud >= 9600 && new_baud <= 3000000) {
        uart_wait_tx_done(UART_NUM_0, pdMS_TO_TICKS(500));
        if (uart_set_baudrate(UART_NUM_0, new_baud) == ESP_OK) {
            s_current_baud = new_baud;
        }
    }
#else
    (void) new_baud;
#endif
    xSemaphoreGive(s_tx_mutex);
    return ok;
}

uint8_t serial_io_transport_type(void)
{
#if CONFIG_BRIDGE_TRANSPORT_USB_SERIAL_JTAG
    return BRIDGE_TRANSPORT_USB_SERIAL_JTAG;
#elif CONFIG_BRIDGE_TRANSPORT_USB_CDC
    return BRIDGE_TRANSPORT_USB_CDC;
#else
    return BRIDGE_TRANSPORT_UART0;
#endif
}

uint8_t serial_io_capabilities(void)
{
#if !CONFIG_BRIDGE_TRANSPORT_USB_SERIAL_JTAG && !CONFIG_BRIDGE_TRANSPORT_USB_CDC
    return BRIDGE_CAP_BAUD_SWITCH;
#else
    return 0;
#endif
}

uint32_t serial_io_current_baud(void)
{
    return s_current_baud;
}
