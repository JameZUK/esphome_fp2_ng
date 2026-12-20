/*
 * Host serial transport abstraction (UART0 / USB-Serial-JTAG / USB-CDC)
 * with mutex-protected binary frame emission and safe log redirection.
 */
#ifndef SERIAL_IO_H
#define SERIAL_IO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bridge_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

void serial_io_init(void);

/* Read up to max_len raw bytes from host serial; returns bytes read (0 on timeout). */
int serial_io_read(uint8_t *buf, size_t max_len, uint32_t timeout_ms);

/* Thread-safe framed TX. Returns true if sent. */
bool serial_io_send_frame(uint8_t msg_type, uint16_t seq, const uint8_t *payload, uint16_t payload_len);

bool serial_io_send_ok(uint16_t seq, const uint8_t *payload, uint16_t payload_len);
bool serial_io_send_err(uint16_t seq, bridge_err_code_t code, const char *msg);

/* Atomically sends RESP_OK for seq, flushes TX FIFO, then switches UART baud rate.
 * On USB-Serial-JTAG / USB-CDC, sends RESP_OK and leaves USB link unchanged. */
bool serial_io_reply_ok_and_set_baud(uint16_t seq, uint32_t new_baud);

uint8_t serial_io_transport_type(void);
uint8_t serial_io_capabilities(void);
uint32_t serial_io_current_baud(void);

#ifdef __cplusplus
}
#endif

#endif /* SERIAL_IO_H */
