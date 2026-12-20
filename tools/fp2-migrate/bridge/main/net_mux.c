#include "net_mux.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <unistd.h>

#include "bridge_flow.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"
#include "serial_io.h"

typedef struct {
    bool active;
    bool ready;   /* true once RESP_OK has been emitted to host */
    bool closing; /* close requested by another task; closed solely by net_mux_task */
    uint16_t id;
    int fd;
    uint32_t initial_host_window;
} listener_slot_t;

typedef struct {
    bool active;
    bool ready;         /* true once RESP_OK / EVT_TCP_ACCEPT has been emitted to host */
    bool rst_requested; /* close requested by another task; closed solely by net_mux_task */
    bool send_rst_evt;  /* emit STREAM_CLOSE(RST) to host when closing */
    uint16_t id;
    int fd;
    bool shut_wr_done;
    uint8_t *ring_buf; /* heap-allocated on open, freed solely by net_mux_task on close */
    bridge_flow_t flow;
} stream_slot_t;

static SemaphoreHandle_t s_mux;
static listener_slot_t s_listeners[NET_MUX_MAX_LISTENERS];
static stream_slot_t s_streams[NET_MUX_MAX_STREAMS];
static uint16_t s_next_id = 1;
/* Scratch buffer used only by net_mux_task for peer -> host STREAM_DATA frames. */
static uint8_t s_rx_scratch[2u + BRIDGE_MAX_STREAM_CHUNK];

static uint16_t alloc_id_locked(void)
{
    uint16_t id = s_next_id++;
    if (s_next_id == 0) {
        s_next_id = 1;
    }
    return id;
}

static void set_nonblock_and_nodelay(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

static stream_slot_t *find_stream_locked(uint16_t id)
{
    for (size_t i = 0; i < NET_MUX_MAX_STREAMS; i++) {
        if (s_streams[i].active && s_streams[i].id == id) {
            return &s_streams[i];
        }
    }
    return NULL;
}

static stream_slot_t *alloc_stream_locked(int fd, uint32_t initial_tx_credit, bool ready, int *err_out)
{
    for (size_t i = 0; i < NET_MUX_MAX_STREAMS; i++) {
        if (!s_streams[i].active) {
            uint8_t *ring = (uint8_t *) malloc(BRIDGE_FLOW_RING_SIZE);
            if (ring == NULL) {
                if (err_out != NULL) {
                    *err_out = BRIDGE_ERR_NO_MEM;
                }
                return NULL;
            }
            s_streams[i].active = true;
            s_streams[i].ready = ready;
            s_streams[i].rst_requested = false;
            s_streams[i].send_rst_evt = false;
            s_streams[i].id = alloc_id_locked();
            s_streams[i].fd = fd;
            s_streams[i].shut_wr_done = false;
            s_streams[i].ring_buf = ring;
            bridge_flow_init(&s_streams[i].flow, ring, BRIDGE_FLOW_RING_SIZE, initial_tx_credit);
            if (err_out != NULL) {
                *err_out = 0;
            }
            return &s_streams[i];
        }
    }
    if (err_out != NULL) {
        *err_out = BRIDGE_ERR_BUSY;
    }
    return NULL;
}

/* Must only be called from net_mux_task while holding s_mux.
 * Keeping every close() of active listener/stream fds inside net_mux_task
 * prevents dual-core lwIP fd-reuse races between select/recv/accept and close. */
static void close_stream_locked(stream_slot_t *s)
{
    if (s->active) {
        if (s->fd >= 0) {
            close(s->fd);
        }
        free(s->ring_buf);
        s->ring_buf = NULL;
        s->flow.ring = NULL;
        s->flow.ring_cap = 0;
        s->fd = -1;
        s->active = false;
        s->ready = false;
        s->rst_requested = false;
        s->send_rst_evt = false;
    }
}

static void close_listener_locked(listener_slot_t *l)
{
    if (l->active) {
        if (l->fd >= 0) {
            close(l->fd);
        }
        l->fd = -1;
        l->active = false;
        l->ready = false;
        l->closing = false;
    }
}

static void send_stream_window(uint16_t stream_id, uint32_t delta)
{
    uint8_t p[6];
    bridge_put_u16_le(p, stream_id);
    bridge_put_u32_le(p + 2, delta);
    serial_io_send_frame(BRIDGE_MSG_STREAM_WINDOW, 0, p, sizeof(p));
}

static void send_stream_close(uint16_t stream_id, uint8_t flags)
{
    uint8_t p[3];
    bridge_put_u16_le(p, stream_id);
    p[2] = flags;
    serial_io_send_frame(BRIDGE_MSG_STREAM_CLOSE, 0, p, sizeof(p));
}

static void net_mux_task(void *arg)
{
    (void) arg;
    for (;;) {
        fd_set rfds, wfds;
        FD_ZERO(&rfds);
        FD_ZERO(&wfds);
        int maxfd = -1;
        bool has_work = false;

        int l_fds[NET_MUX_MAX_LISTENERS];
        uint16_t l_ids[NET_MUX_MAX_LISTENERS];
        uint32_t l_wins[NET_MUX_MAX_LISTENERS];

        int s_fds[NET_MUX_MAX_STREAMS];
        uint16_t s_ids[NET_MUX_MAX_STREAMS];
        bool s_want_r[NET_MUX_MAX_STREAMS];
        bool s_want_w[NET_MUX_MAX_STREAMS];

        uint16_t rst_notify_ids[NET_MUX_MAX_STREAMS];
        size_t rst_notify_count = 0;

        xSemaphoreTake(s_mux, portMAX_DELAY);
        for (size_t i = 0; i < NET_MUX_MAX_LISTENERS; i++) {
            l_fds[i] = -1;
            if (s_listeners[i].active && s_listeners[i].closing) {
                close_listener_locked(&s_listeners[i]);
                continue;
            }
            if (s_listeners[i].active && s_listeners[i].ready && s_listeners[i].fd >= 0) {
                l_fds[i] = s_listeners[i].fd;
                l_ids[i] = s_listeners[i].id;
                l_wins[i] = s_listeners[i].initial_host_window;
                FD_SET(l_fds[i], &rfds);
                if (l_fds[i] > maxfd) {
                    maxfd = l_fds[i];
                }
            }
        }
        for (size_t i = 0; i < NET_MUX_MAX_STREAMS; i++) {
            s_fds[i] = -1;
            s_want_r[i] = false;
            s_want_w[i] = false;
            if (!s_streams[i].active) {
                continue;
            }
            stream_slot_t *s = &s_streams[i];
            if (s->rst_requested) {
                if (s->send_rst_evt) {
                    rst_notify_ids[rst_notify_count++] = s->id;
                }
                close_stream_locked(s);
                continue;
            }
            if (s->fd >= 0) {
                /* Finalize half-closed / fully-closed streams */
                if (s->flow.host_fin && bridge_flow_ring_used(&s->flow) == 0 && !s->shut_wr_done) {
                    shutdown(s->fd, SHUT_WR);
                    s->shut_wr_done = true;
                }
                if (s->shut_wr_done && s->flow.peer_eof) {
                    close_stream_locked(s);
                    continue;
                }
                s_fds[i] = s->fd;
                s_ids[i] = s->id;
                if (s->ready && bridge_flow_can_read_peer(&s->flow, BRIDGE_MAX_STREAM_CHUNK) > 0) {
                    FD_SET(s->fd, &rfds);
                    s_want_r[i] = true;
                }
                if (bridge_flow_ring_used(&s->flow) > 0) {
                    FD_SET(s->fd, &wfds);
                    s_want_w[i] = true;
                }
                if ((s_want_r[i] || s_want_w[i]) && s->fd > maxfd) {
                    maxfd = s->fd;
                }
            }
        }
        xSemaphoreGive(s_mux);

        for (size_t i = 0; i < rst_notify_count; i++) {
            send_stream_close(rst_notify_ids[i], BRIDGE_CLOSE_RST);
        }

        if (maxfd < 0) {
            vTaskDelay(pdMS_TO_TICKS(2));
            continue;
        }

        struct timeval tv = {.tv_sec = 0, .tv_usec = 2000}; /* 2 ms max idle latency */
        int ready = select(maxfd + 1, &rfds, &wfds, NULL, &tv);
        if (ready <= 0) {
            continue;
        }

        /* 1. Accept new incoming TCP connections */
        for (size_t i = 0; i < NET_MUX_MAX_LISTENERS; i++) {
            if (l_fds[i] < 0 || !FD_ISSET(l_fds[i], &rfds)) {
                continue;
            }
            struct sockaddr_in peer = {0};
            socklen_t plen = sizeof(peer);
            int cfd = accept(l_fds[i], (struct sockaddr *) &peer, &plen);
            if (cfd < 0) {
                continue;
            }
            set_nonblock_and_nodelay(cfd);

            uint16_t sid = 0;
            bool listener_alive = false;
            xSemaphoreTake(s_mux, portMAX_DELAY);
            if (s_listeners[i].active && s_listeners[i].id == l_ids[i] && !s_listeners[i].closing) {
                listener_alive = true;
                /* Start paused until EVT_TCP_ACCEPT is transmitted on the wire. */
                stream_slot_t *s = alloc_stream_locked(cfd, l_wins[i], false, NULL);
                if (s != NULL) {
                    sid = s->id;
                }
            }
            xSemaphoreGive(s_mux);

            if (!listener_alive || sid == 0) {
                close(cfd);
                continue;
            }

            uint8_t evt[14];
            bridge_put_u16_le(evt + 0, l_ids[i]);
            bridge_put_u16_le(evt + 2, sid);
            memcpy(evt + 4, &peer.sin_addr.s_addr, 4);
            bridge_put_u16_le(evt + 8, ntohs(peer.sin_port));
            bridge_put_u32_le(evt + 10, BRIDGE_FLOW_RING_SIZE);
            serial_io_send_frame(BRIDGE_EVT_TCP_ACCEPT, 0, evt, sizeof(evt));

            xSemaphoreTake(s_mux, portMAX_DELAY);
            stream_slot_t *s_act = find_stream_locked(sid);
            if (s_act != NULL && !s_act->rst_requested) {
                s_act->ready = true;
            }
            xSemaphoreGive(s_mux);
            has_work = true;
        }

        /* 2. Service writable and readable streams */
        for (size_t i = 0; i < NET_MUX_MAX_STREAMS; i++) {
            if (s_fds[i] < 0) {
                continue;
            }

            /* 2a. Flush Host -> Peer ring buffer */
            if (s_want_w[i] && FD_ISSET(s_fds[i], &wfds)) {
                uint32_t win_ack = 0;
                uint8_t close_flag = 0;
                xSemaphoreTake(s_mux, portMAX_DELAY);
                stream_slot_t *s = find_stream_locked(s_ids[i]);
                if (s != NULL && s->fd == s_fds[i] && !s->rst_requested) {
                    const uint8_t *ptr = NULL;
                    uint32_t avail = bridge_flow_ring_peek(&s->flow, &ptr);
                    if (avail > 0) {
                        ssize_t sent = send(s->fd, ptr, avail, 0);
                        if (sent > 0) {
                            bridge_flow_ring_consume(&s->flow, (uint32_t) sent);
                            win_ack = bridge_flow_take_window_ack(&s->flow, false);
                            has_work = true;
                        } else if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                            close_stream_locked(s);
                            close_flag = BRIDGE_CLOSE_RST;
                        }
                    }
                    if (close_flag == 0 && s->flow.host_fin && bridge_flow_ring_used(&s->flow) == 0 &&
                        !s->shut_wr_done) {
                        shutdown(s->fd, SHUT_WR);
                        s->shut_wr_done = true;
                        if (s->flow.peer_eof) {
                            close_stream_locked(s);
                        }
                    }
                }
                xSemaphoreGive(s_mux);

                if (win_ack > 0) {
                    send_stream_window(s_ids[i], win_ack);
                }
                if (close_flag != 0) {
                    send_stream_close(s_ids[i], close_flag);
                    continue;
                }
            }

            /* 2b. Read Peer -> Host data up to tx_credit */
            if (s_want_r[i] && FD_ISSET(s_fds[i], &rfds)) {
                uint32_t to_read = 0;
                xSemaphoreTake(s_mux, portMAX_DELAY);
                stream_slot_t *s = find_stream_locked(s_ids[i]);
                if (s != NULL && s->fd == s_fds[i] && s->ready && !s->rst_requested) {
                    to_read = bridge_flow_can_read_peer(&s->flow, BRIDGE_MAX_STREAM_CHUNK);
                }
                xSemaphoreGive(s_mux);

                if (to_read == 0) {
                    continue;
                }
                ssize_t n = recv(s_fds[i], s_rx_scratch + 2, to_read, 0);
                if (n > 0) {
                    bool still_open = false;
                    xSemaphoreTake(s_mux, portMAX_DELAY);
                    stream_slot_t *s2 = find_stream_locked(s_ids[i]);
                    if (s2 != NULL && !s2->rst_requested) {
                        bridge_flow_consume_tx_credit(&s2->flow, (uint32_t) n);
                        still_open = true;
                    }
                    xSemaphoreGive(s_mux);

                    if (still_open) {
                        bridge_put_u16_le(s_rx_scratch, s_ids[i]);
                        serial_io_send_frame(BRIDGE_MSG_STREAM_DATA, 0, s_rx_scratch, (uint16_t) (2 + n));
                    }
                    has_work = true;
                } else if (n == 0) {
                    bool notify_fin = false;
                    xSemaphoreTake(s_mux, portMAX_DELAY);
                    stream_slot_t *s2 = find_stream_locked(s_ids[i]);
                    if (s2 != NULL && !s2->rst_requested) {
                        s2->flow.peer_eof = true;
                        notify_fin = true;
                        if (s2->shut_wr_done) {
                            close_stream_locked(s2);
                        }
                    }
                    xSemaphoreGive(s_mux);
                    if (notify_fin) {
                        send_stream_close(s_ids[i], BRIDGE_CLOSE_FIN);
                    }
                } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    bool notify_rst = false;
                    xSemaphoreTake(s_mux, portMAX_DELAY);
                    stream_slot_t *s2 = find_stream_locked(s_ids[i]);
                    if (s2 != NULL) {
                        notify_rst = !s2->rst_requested || s2->send_rst_evt;
                        close_stream_locked(s2);
                    }
                    xSemaphoreGive(s_mux);
                    if (notify_rst) {
                        send_stream_close(s_ids[i], BRIDGE_CLOSE_RST);
                    }
                }
            }
        }

        if (!has_work) {
            taskYIELD();
        }
    }
}

void net_mux_init(void)
{
    s_mux = xSemaphoreCreateMutex();
    memset(s_listeners, 0, sizeof(s_listeners));
    memset(s_streams, 0, sizeof(s_streams));
    for (size_t i = 0; i < NET_MUX_MAX_LISTENERS; i++) {
        s_listeners[i].fd = -1;
    }
    for (size_t i = 0; i < NET_MUX_MAX_STREAMS; i++) {
        s_streams[i].fd = -1;
    }
    xTaskCreate(net_mux_task, "net_mux", 6144, NULL, 5, NULL);
}

int net_mux_listen(const uint8_t bind_ip[4], uint16_t port, uint8_t backlog,
                   uint32_t initial_host_window, uint16_t *out_listener_id, uint16_t *out_port)
{
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    if (fd < 0) {
        return BRIDGE_ERR_NET;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    set_nonblock_and_nodelay(fd);

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    memcpy(&addr.sin_addr.s_addr, bind_ip, 4);

    if (bind(fd, (struct sockaddr *) &addr, sizeof(addr)) != 0) {
        close(fd);
        return BRIDGE_ERR_NET;
    }
    if (listen(fd, backlog > 0 ? backlog : 4) != 0) {
        close(fd);
        return BRIDGE_ERR_NET;
    }

    struct sockaddr_in actual = {0};
    socklen_t alen = sizeof(actual);
    if (getsockname(fd, (struct sockaddr *) &actual, &alen) == 0) {
        *out_port = ntohs(actual.sin_port);
    } else {
        *out_port = port;
    }

    uint32_t win = (initial_host_window > 0) ? initial_host_window : 16384u;
    xSemaphoreTake(s_mux, portMAX_DELAY);
    int slot = -1;
    for (size_t i = 0; i < NET_MUX_MAX_LISTENERS; i++) {
        if (!s_listeners[i].active) {
            slot = (int) i;
            break;
        }
    }
    if (slot < 0) {
        xSemaphoreGive(s_mux);
        close(fd);
        return BRIDGE_ERR_BUSY;
    }
    s_listeners[slot].active = true;
    s_listeners[slot].ready = false;
    s_listeners[slot].closing = false;
    s_listeners[slot].id = alloc_id_locked();
    s_listeners[slot].fd = fd;
    s_listeners[slot].initial_host_window = win;
    *out_listener_id = s_listeners[slot].id;
    xSemaphoreGive(s_mux);
    return 0;
}

void net_mux_listener_activate(uint16_t listener_id)
{
    xSemaphoreTake(s_mux, portMAX_DELAY);
    for (size_t i = 0; i < NET_MUX_MAX_LISTENERS; i++) {
        if (s_listeners[i].active && s_listeners[i].id == listener_id && !s_listeners[i].closing) {
            s_listeners[i].ready = true;
            break;
        }
    }
    xSemaphoreGive(s_mux);
}

int net_mux_unlisten(uint16_t listener_id)
{
    bool found = false;
    xSemaphoreTake(s_mux, portMAX_DELAY);
    for (size_t i = 0; i < NET_MUX_MAX_LISTENERS; i++) {
        if (s_listeners[i].active && s_listeners[i].id == listener_id) {
            s_listeners[i].closing = true;
            found = true;
            break;
        }
    }
    xSemaphoreGive(s_mux);
    if (!found) {
        return BRIDGE_ERR_NOT_FOUND;
    }

    /* Wait briefly for net_mux_task to close the listening socket synchronously. */
    for (int tries = 0; tries < 50; tries++) {
        bool still_active = false;
        xSemaphoreTake(s_mux, portMAX_DELAY);
        for (size_t i = 0; i < NET_MUX_MAX_LISTENERS; i++) {
            if (s_listeners[i].active && s_listeners[i].id == listener_id) {
                still_active = true;
                break;
            }
        }
        xSemaphoreGive(s_mux);
        if (!still_active) {
            break;
        }
        vTaskDelay(pdMS_TO_TICKS(2));
    }
    return 0;
}

int net_mux_connect(const uint8_t dst_ip[4], uint16_t dst_port, uint16_t timeout_ms,
                    uint32_t initial_host_window, uint16_t *out_stream_id, uint32_t *out_esp_rx_window)
{
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    if (fd < 0) {
        return BRIDGE_ERR_NET;
    }
    set_nonblock_and_nodelay(fd);

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(dst_port);
    memcpy(&addr.sin_addr.s_addr, dst_ip, 4);

    int rc = connect(fd, (struct sockaddr *) &addr, sizeof(addr));
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        return BRIDGE_ERR_NET;
    }
    if (rc < 0) {
        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(fd, &wfds);
        uint32_t tms = timeout_ms > 0 ? timeout_ms : 10000u;
        struct timeval tv = {.tv_sec = (long) (tms / 1000u), .tv_usec = (long) ((tms % 1000u) * 1000u)};
        int sel = select(fd + 1, NULL, &wfds, NULL, &tv);
        if (sel <= 0) {
            close(fd);
            return BRIDGE_ERR_TIMEOUT;
        }
        int so_err = 0;
        socklen_t elen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0 || so_err != 0) {
            close(fd);
            return BRIDGE_ERR_NET;
        }
    }

    uint32_t win = (initial_host_window > 0) ? initial_host_window : 16384u;
    int err = BRIDGE_ERR_BUSY;
    xSemaphoreTake(s_mux, portMAX_DELAY);
    /* Start paused until RESP_OK is emitted on the wire so server-first data cannot precede it. */
    stream_slot_t *s = alloc_stream_locked(fd, win, false, &err);
    if (s == NULL) {
        xSemaphoreGive(s_mux);
        close(fd);
        return err;
    }
    *out_stream_id = s->id;
    *out_esp_rx_window = BRIDGE_FLOW_RING_SIZE;
    xSemaphoreGive(s_mux);
    return 0;
}

void net_mux_stream_activate(uint16_t stream_id)
{
    xSemaphoreTake(s_mux, portMAX_DELAY);
    stream_slot_t *s = find_stream_locked(stream_id);
    if (s != NULL && !s->rst_requested) {
        s->ready = true;
    }
    xSemaphoreGive(s_mux);
}

void net_mux_on_stream_data(uint16_t stream_id, const uint8_t *data, uint16_t len)
{
    xSemaphoreTake(s_mux, portMAX_DELAY);
    stream_slot_t *s = find_stream_locked(stream_id);
    if (s != NULL && !s->rst_requested && !s->flow.host_fin) {
        if (!bridge_flow_ring_push(&s->flow, data, len)) {
            /* Host violated advertised rx_window -> request reset from net_mux_task. */
            s->rst_requested = true;
            s->send_rst_evt = true;
        }
    }
    xSemaphoreGive(s_mux);
}

void net_mux_on_stream_window(uint16_t stream_id, uint32_t delta)
{
    xSemaphoreTake(s_mux, portMAX_DELAY);
    stream_slot_t *s = find_stream_locked(stream_id);
    if (s != NULL && !s->rst_requested) {
        bridge_flow_add_tx_credit(&s->flow, delta);
    }
    xSemaphoreGive(s_mux);
}

void net_mux_on_stream_close(uint16_t stream_id, uint8_t flags)
{
    xSemaphoreTake(s_mux, portMAX_DELAY);
    stream_slot_t *s = find_stream_locked(stream_id);
    if (s != NULL && !s->rst_requested) {
        if (flags & BRIDGE_CLOSE_RST) {
            s->rst_requested = true;
            s->send_rst_evt = false;
        } else {
            s->flow.host_fin = true;
        }
    }
    xSemaphoreGive(s_mux);
}

int net_mux_udp_send_recv(const uint8_t dst_ip[4], uint16_t dst_port, uint16_t timeout_ms,
                          const uint8_t *req, uint16_t req_len,
                          uint8_t *resp_buf, size_t resp_cap,
                          uint8_t out_src_ip[4], uint16_t *out_src_port, uint16_t *out_resp_len)
{
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
    if (fd < 0) {
        return BRIDGE_ERR_NET;
    }

    struct sockaddr_in dst = {0};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(dst_port);
    memcpy(&dst.sin_addr.s_addr, dst_ip, 4);

    ssize_t sent = sendto(fd, req, req_len, 0, (struct sockaddr *) &dst, sizeof(dst));
    if (sent != (ssize_t) req_len) {
        close(fd);
        return BRIDGE_ERR_NET;
    }

    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    uint32_t tms = timeout_ms > 0 ? timeout_ms : 5000u;
    struct timeval tv = {.tv_sec = (long) (tms / 1000u), .tv_usec = (long) ((tms % 1000u) * 1000u)};
    int sel = select(fd + 1, &rfds, NULL, NULL, &tv);
    if (sel <= 0) {
        close(fd);
        return BRIDGE_ERR_TIMEOUT;
    }

    struct sockaddr_in src = {0};
    socklen_t slen = sizeof(src);
    ssize_t got = recvfrom(fd, resp_buf, resp_cap, 0, (struct sockaddr *) &src, &slen);
    close(fd);
    if (got < 0) {
        return BRIDGE_ERR_NET;
    }

    memcpy(out_src_ip, &src.sin_addr.s_addr, 4);
    *out_src_port = ntohs(src.sin_port);
    *out_resp_len = (uint16_t) got;
    return 0;
}

void net_mux_close_all(void)
{
    xSemaphoreTake(s_mux, portMAX_DELAY);
    for (size_t i = 0; i < NET_MUX_MAX_LISTENERS; i++) {
        if (s_listeners[i].active) {
            s_listeners[i].closing = true;
        }
    }
    for (size_t i = 0; i < NET_MUX_MAX_STREAMS; i++) {
        if (s_streams[i].active) {
            s_streams[i].rst_requested = true;
            s_streams[i].send_rst_evt = false;
        }
    }
    xSemaphoreGive(s_mux);

    /* Wait for net_mux_task to close all sockets and free all stream rings. */
    for (int tries = 0; tries < 50; tries++) {
        bool any_active = false;
        xSemaphoreTake(s_mux, portMAX_DELAY);
        for (size_t i = 0; i < NET_MUX_MAX_LISTENERS; i++) {
            if (s_listeners[i].active) {
                any_active = true;
                break;
            }
        }
        if (!any_active) {
            for (size_t i = 0; i < NET_MUX_MAX_STREAMS; i++) {
                if (s_streams[i].active) {
                    any_active = true;
                    break;
                }
            }
        }
        xSemaphoreGive(s_mux);
        if (!any_active) {
            break;
        }
        vTaskDelay(pdMS_TO_TICKS(2));
    }
}
