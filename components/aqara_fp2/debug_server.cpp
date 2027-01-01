#include "debug_server.h"

#ifdef USE_FP2_DEBUG_PORT

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>

#include <esp_netif.h>
#include <lwip/sockets.h>

#include "esphome/core/hal.h"
#include "esphome/core/log.h"

namespace esphome {
namespace aqara_fp2 {

static const char *const TAG = "aqara_fp2.debug";

static constexpr uint32_t HANDSHAKE_TIMEOUT_MS = 5000;
static constexpr uint32_t BIND_RETRY_MS = 5000;
static constexpr size_t MAX_RX_FRAME = 2048;     // largest frame a client may send
static constexpr size_t PLAIN_CHUNK = 1024;      // plaintext per encrypted frame
static constexpr size_t MAC_LEN = 16;            // ChaChaPoly tag
static constexpr size_t MAX_QUEUED = 16384;      // per client, plaintext or wire; more = too slow
// TCP keepalive: a client that vanished without closing is dropped after 60 s without an answer.
static constexpr int KEEPALIVE_IDLE_S = 30;      // silence before the first probe
static constexpr int KEEPALIVE_INTERVAL_S = 10;  // between probes
static constexpr int KEEPALIVE_PROBES = 3;       // unanswered

static const char *const CHANNEL_NAMES[] = {"targets", "events", "raw", "accel", "text"};
static constexpr size_t CHANNEL_COUNT = sizeof(CHANNEL_NAMES) / sizeof(CHANNEL_NAMES[0]);
static constexpr uint8_t ALL_CHANNELS = (1 << CHANNEL_COUNT) - 1;

static std::string channel_list_(uint8_t mask) {
  std::string out = "[";
  for (size_t i = 0; i < CHANNEL_COUNT; i++) {
    if (mask & (1 << i)) {
      if (out.size() > 1)
        out += ",";
      out += "\"";
      out += CHANNEL_NAMES[i];
      out += "\"";
    }
  }
  out += "]";
  return out;
}

static std::string upper_(std::string s) {
  for (auto &c : s)
    c = (c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : c;
  return s;
}

void DebugServer::configure(uint16_t port, const std::array<uint8_t, 32> &psk, bool commands_allowed) {
  this->port_ = port;
  this->psk_ = psk;
  this->commands_allowed_ = commands_allowed;
}

void DebugServer::set_enabled(bool enabled) {
  if (enabled == this->enabled_)
    return;
  this->enabled_ = enabled;
  if (enabled) {
    ESP_LOGI(TAG, "Debug port on: listening on TCP %u once the network is up", (unsigned) this->port_);
    this->last_bind_attempt_ms_ = 0;
    return;
  }
  for (auto &c : this->clients_) {
    if (c.fd >= 0)
      this->close_client_(c, "debug port turned off");
  }
  this->close_listener_();
  this->update_channels_();
  ESP_LOGI(TAG, "Debug port off");
}

size_t DebugServer::client_count() const {
  size_t n = 0;
  for (const auto &c : this->clients_) {
    if (c.fd >= 0 && c.state == State::READY)
      n++;
  }
  return n;
}

bool DebugServer::open_listener_() {
  // The netif list only changes on the main loop (Wi-Fi setup), where this
  // runs too. lwIP sockets assert if used before the TCP/IP stack is up.
  if (esp_netif_next_unsafe(nullptr) == nullptr)
    return false;
  uint32_t now = millis();
  if (this->last_bind_attempt_ms_ != 0 && now - this->last_bind_attempt_ms_ < BIND_RETRY_MS)
    return false;
  this->last_bind_attempt_ms_ = now == 0 ? 1 : now;

  int fd = lwip_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (fd < 0) {
    ESP_LOGW(TAG, "Debug port: socket() failed (errno %d)", errno);
    return false;
  }
  int yes = 1;
  lwip_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
  int flags = lwip_fcntl(fd, F_GETFL, 0);
  if (flags >= 0)
    lwip_fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  struct sockaddr_in addr = {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(this->port_);
  if (lwip_bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) < 0 ||
      lwip_listen(fd, MAX_CLIENTS) < 0) {
    ESP_LOGW(TAG, "Debug port: bind/listen on %u failed (errno %d)", (unsigned) this->port_, errno);
    lwip_close(fd);
    return false;
  }
  this->listen_fd_ = fd;
  ESP_LOGI(TAG, "Debug port listening on TCP %u (Noise, pre-shared key; commands %s)", (unsigned) this->port_,
           this->commands_allowed_ ? "on" : "off");
  return true;
}

void DebugServer::close_listener_() {
  if (this->listen_fd_ >= 0) {
    lwip_close(this->listen_fd_);
    this->listen_fd_ = -1;
  }
}

void DebugServer::loop() {
  if (!this->enabled_)
    return;
  if (this->listen_fd_ < 0 && !this->open_listener_())
    return;
  this->accept_clients_();
  uint32_t now = millis();
  for (auto &c : this->clients_) {
    if (c.fd >= 0)
      this->service_client_(c, now);
  }
}

void DebugServer::accept_clients_() {
  while (true) {
    struct sockaddr_in caddr = {};
    socklen_t clen = sizeof(caddr);
    int fd = lwip_accept(this->listen_fd_, reinterpret_cast<struct sockaddr *>(&caddr), &clen);
    if (fd < 0)
      return;
    uint32_t a = caddr.sin_addr.s_addr;  // network byte order
    char peer[16];
    snprintf(peer, sizeof(peer), "%u.%u.%u.%u", (unsigned) (a & 0xff), (unsigned) ((a >> 8) & 0xff),
             (unsigned) ((a >> 16) & 0xff), (unsigned) ((a >> 24) & 0xff));
    Client *slot = nullptr;
    for (auto &c : this->clients_) {
      if (c.fd < 0) {
        slot = &c;
        break;
      }
    }
    if (slot == nullptr) {
      ESP_LOGW(TAG, "Debug port: refused %s, %u clients already connected", peer, (unsigned) MAX_CLIENTS);
      lwip_close(fd);
      continue;
    }
    int flags = lwip_fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
      lwip_fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int nodelay = 1;
    lwip_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    // A client that left raw mode on and then vanished would keep it on for good: nothing is sent to it that
    // could time out.
    int keepalive = 1;
    lwip_setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &keepalive, sizeof(keepalive));
    lwip_setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &KEEPALIVE_IDLE_S, sizeof(KEEPALIVE_IDLE_S));
    lwip_setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &KEEPALIVE_INTERVAL_S, sizeof(KEEPALIVE_INTERVAL_S));
    lwip_setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &KEEPALIVE_PROBES, sizeof(KEEPALIVE_PROBES));
    slot->fd = fd;
    slot->state = State::HANDSHAKE;
    slot->since_ms = millis();
    slot->channels = 0;
    if (!this->start_handshake_(*slot)) {
      this->close_client_(*slot, "handshake setup failed");
      continue;
    }
    ESP_LOGI(TAG, "Debug port: connection from %s, waiting for the handshake", peer);
  }
}

bool DebugServer::start_handshake_(Client &c) {
  NoiseProtocolId nid;
  memset(&nid, 0, sizeof(nid));
  nid.pattern_id = NOISE_PATTERN_NN;
  nid.cipher_id = NOISE_CIPHER_CHACHAPOLY;
  nid.dh_id = NOISE_DH_CURVE25519;
  nid.prefix_id = NOISE_PREFIX_STANDARD;
  nid.hybrid_id = NOISE_DH_NONE;
  nid.hash_id = NOISE_HASH_SHA256;
  nid.modifier_ids[0] = NOISE_MODIFIER_PSK0;
  int err = noise_handshakestate_new_by_id(&c.handshake, &nid, NOISE_ROLE_RESPONDER);
  if (err == NOISE_ERROR_NONE)
    err = noise_handshakestate_set_pre_shared_key(c.handshake, this->psk_.data(), this->psk_.size());
  if (err == NOISE_ERROR_NONE)
    err = noise_handshakestate_set_prologue(c.handshake, PROLOGUE, strlen(PROLOGUE));
  if (err == NOISE_ERROR_NONE)
    err = noise_handshakestate_start(c.handshake);
  if (err != NOISE_ERROR_NONE) {
    ESP_LOGW(TAG, "Debug port: handshake setup failed (noise error %d)", err);
    return false;
  }
  return true;
}

void DebugServer::service_client_(Client &c, uint32_t now) {
  uint8_t buf[512];
  for (int i = 0; i < 4; i++) {
    ssize_t n = lwip_recv(c.fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n == 0) {
      this->close_client_(c, "disconnected");
      return;
    }
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK)
        break;
      this->close_client_(c, "read error");
      return;
    }
    c.rx.append(reinterpret_cast<const char *>(buf), static_cast<size_t>(n));
    if (static_cast<size_t>(n) < sizeof(buf))
      break;
  }
  while (c.rx.size() >= 2) {
    size_t len = (static_cast<uint8_t>(c.rx[0]) << 8) | static_cast<uint8_t>(c.rx[1]);
    if (len == 0 || len > MAX_RX_FRAME) {
      this->close_client_(c, "bad frame length");
      return;
    }
    if (c.rx.size() < 2 + len)
      break;
    std::string frame = c.rx.substr(2, len);
    c.rx.erase(0, 2 + len);
    if (!this->handle_frame_(c, reinterpret_cast<uint8_t *>(&frame[0]), len))
      return;
  }
  if (c.state == State::HANDSHAKE && now - c.since_ms > HANDSHAKE_TIMEOUT_MS) {
    this->close_client_(c, "no handshake within 5 s");
    return;
  }
  this->flush_(c);
}

bool DebugServer::handle_frame_(Client &c, uint8_t *data, size_t len) {
  if (c.state == State::HANDSHAKE) {
    if (noise_handshakestate_get_action(c.handshake) != NOISE_ACTION_READ_MESSAGE) {
      this->close_client_(c, "unexpected handshake data");
      return false;
    }
    NoiseBuffer mbuf;
    noise_buffer_init(mbuf);
    noise_buffer_set_input(mbuf, data, len);
    int err = noise_handshakestate_read_message(c.handshake, &mbuf, nullptr);
    if (err != NOISE_ERROR_NONE) {
      this->close_client_(c, err == NOISE_ERROR_MAC_FAILURE ? "wrong key" : "bad handshake");
      return false;
    }
    if (noise_handshakestate_get_action(c.handshake) != NOISE_ACTION_WRITE_MESSAGE) {
      this->close_client_(c, "bad handshake state");
      return false;
    }
    uint8_t out[2 + 128];
    noise_buffer_init(mbuf);
    noise_buffer_set_output(mbuf, out + 2, sizeof(out) - 2);
    err = noise_handshakestate_write_message(c.handshake, &mbuf, nullptr);
    if (err != NOISE_ERROR_NONE || noise_handshakestate_get_action(c.handshake) != NOISE_ACTION_SPLIT) {
      this->close_client_(c, "handshake reply failed");
      return false;
    }
    out[0] = static_cast<uint8_t>(mbuf.size >> 8);
    out[1] = static_cast<uint8_t>(mbuf.size);
    c.wire.append(reinterpret_cast<const char *>(out), 2 + mbuf.size);
    err = noise_handshakestate_split(c.handshake, &c.send_cipher, &c.recv_cipher);
    noise_handshakestate_free(c.handshake);
    c.handshake = nullptr;
    if (err != NOISE_ERROR_NONE) {
      this->close_client_(c, "handshake split failed");
      return false;
    }
    c.state = State::READY;
    c.channels = DEBUG_CH_TARGETS | DEBUG_CH_EVENTS;
    this->update_channels_();
    char hello[192];
    snprintf(hello, sizeof(hello),
             "{\"type\":\"hello\",\"proto\":1,\"channels\":%s,\"available\":%s,\"commands\":%s}\n",
             channel_list_(c.channels).c_str(), channel_list_(ALL_CHANNELS).c_str(),
             this->commands_allowed_ ? "true" : "false");
    this->reply_(c, hello);
    ESP_LOGI(TAG, "Debug port: client authenticated (%u connected)", (unsigned) this->client_count());
    return true;
  }

  NoiseBuffer mbuf;
  noise_buffer_init(mbuf);
  noise_buffer_set_inout(mbuf, data, len, len);
  if (noise_cipherstate_decrypt(c.recv_cipher, &mbuf) != NOISE_ERROR_NONE) {
    this->close_client_(c, "decrypt failed");
    return false;
  }
  for (size_t i = 0; i < mbuf.size; i++) {
    char ch = static_cast<char>(data[i]);
    if (ch == '\r')
      continue;
    if (ch == '\n') {
      if (!c.line.empty()) {
        std::string line;
        line.swap(c.line);
        this->handle_line_(c, line);
        if (c.fd < 0)
          return false;
      }
      continue;
    }
    if (c.line.size() < 512)
      c.line.push_back(ch);
  }
  return true;
}

void DebugServer::handle_line_(Client &c, const std::string &line) {
  size_t space = line.find(' ');
  std::string cmd = upper_(line.substr(0, space));
  std::string args = space == std::string::npos ? "" : line.substr(space + 1);

  if (cmd == "SUB" || cmd == "UNSUB") {
    uint8_t mask = 0;
    std::string name;
    for (size_t i = 0; i <= args.size(); i++) {
      char ch = i < args.size() ? args[i] : ',';
      if (ch == ',' || ch == ' ') {
        if (!name.empty()) {
          bool found = false;
          for (size_t k = 0; k < CHANNEL_COUNT; k++) {
            if (name == CHANNEL_NAMES[k] || (name == "all")) {
              mask |= name == "all" ? ALL_CHANNELS : (1 << k);
              found = true;
              if (name != "all")
                break;
            }
          }
          if (!found) {
            this->reply_(c, "{\"type\":\"error\",\"msg\":\"unknown channel; channels are targets, events, raw, "
                            "accel, text, all\"}\n");
            return;
          }
          name.clear();
        }
      } else {
        name.push_back(static_cast<char>((ch >= 'A' && ch <= 'Z') ? ch - 'A' + 'a' : ch));
      }
    }
    if (cmd == "SUB")
      c.channels |= mask;
    else
      c.channels &= static_cast<uint8_t>(~mask);
    this->update_channels_();
    this->reply_(c, "{\"type\":\"ok\",\"cmd\":\"" + cmd + "\",\"channels\":" + channel_list_(c.channels) + "}\n");
    return;
  }
  if (cmd == "HELP" || cmd == "?") {
    this->reply_(c, std::string("{\"type\":\"help\",\"always\":[\"SUB <channels>\",\"UNSUB <channels>\",\"STATUS\","
                                "\"HELP\"],\"with_commands\":[\"TX <hex>\",\"MODE RAW\",\"MODE NORMAL\","
                                "\"RESET RADAR\",\"REBOOT ESP\"],\"channels\":") +
                        channel_list_(ALL_CHANNELS) + ",\"commands\":" + (this->commands_allowed_ ? "true" : "false") + "}\n");
    return;
  }
  if (cmd != "STATUS" && !this->commands_allowed_) {
    this->reply_(c, "{\"type\":\"error\",\"msg\":\"commands are off: set commands: true under debug_port\"}\n");
    return;
  }
  if (!this->handler_) {
    this->reply_(c, "{\"type\":\"error\",\"msg\":\"unknown command; try HELP\"}\n");
    return;
  }
  this->reply_(c, this->handler_(cmd, args));
}

void DebugServer::reply_(Client &c, const std::string &line) {
  c.out += line;
  if (line.empty() || line.back() != '\n')
    c.out += '\n';
}

void DebugServer::emit(uint8_t channel, const char *line, size_t len) {
  if ((this->channels_ & channel) == 0 || len == 0)
    return;
  for (auto &c : this->clients_) {
    if (c.fd < 0 || c.state != State::READY || (c.channels & channel) == 0)
      continue;
    if (c.out.size() + len > MAX_QUEUED) {
      this->close_client_(c, "too slow, dropped");
      continue;
    }
    c.out.append(line, len);
  }
}

bool DebugServer::flush_(Client &c) {
  while (c.state == State::READY && !c.out.empty()) {
    size_t take = std::min(c.out.size(), PLAIN_CHUNK);
    if (take < c.out.size()) {
      size_t nl = c.out.rfind('\n', take - 1);
      if (nl != std::string::npos)
        take = nl + 1;
    }
    uint8_t frame[2 + PLAIN_CHUNK + MAC_LEN];
    memcpy(frame + 2, c.out.data(), take);
    NoiseBuffer mbuf;
    noise_buffer_init(mbuf);
    noise_buffer_set_inout(mbuf, frame + 2, take, sizeof(frame) - 2);
    if (noise_cipherstate_encrypt(c.send_cipher, &mbuf) != NOISE_ERROR_NONE) {
      this->close_client_(c, "encrypt failed");
      return false;
    }
    frame[0] = static_cast<uint8_t>(mbuf.size >> 8);
    frame[1] = static_cast<uint8_t>(mbuf.size);
    c.wire.append(reinterpret_cast<const char *>(frame), 2 + mbuf.size);
    c.out.erase(0, take);
    if (c.wire.size() > MAX_QUEUED) {
      this->close_client_(c, "too slow, dropped");
      return false;
    }
  }
  while (!c.wire.empty()) {
    ssize_t n = lwip_send(c.fd, c.wire.data(), c.wire.size(), MSG_DONTWAIT);
    if (n > 0) {
      c.wire.erase(0, static_cast<size_t>(n));
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
      break;
    this->close_client_(c, "send failed");
    return false;
  }
  return true;
}

void DebugServer::close_client_(Client &c, const char *why) {
  bool was_ready = c.state == State::READY;
  if (c.fd >= 0)
    lwip_close(c.fd);
  if (c.handshake != nullptr)
    noise_handshakestate_free(c.handshake);
  if (c.send_cipher != nullptr)
    noise_cipherstate_free(c.send_cipher);
  if (c.recv_cipher != nullptr)
    noise_cipherstate_free(c.recv_cipher);
  c.fd = -1;
  c.state = State::HANDSHAKE;
  c.handshake = nullptr;
  c.send_cipher = nullptr;
  c.recv_cipher = nullptr;
  c.channels = 0;
  c.rx.clear();
  c.line.clear();
  c.out.clear();
  c.wire.clear();
  c.rx.shrink_to_fit();
  c.out.shrink_to_fit();
  c.wire.shrink_to_fit();
  ESP_LOGI(TAG, "Debug port: client closed (%s)", why);
  this->update_channels_();
  if (was_ready && this->client_count() == 0 && this->on_idle_)
    this->on_idle_();
}

void DebugServer::update_channels_() {
  uint8_t mask = 0;
  for (const auto &c : this->clients_) {
    if (c.fd >= 0 && c.state == State::READY)
      mask |= c.channels;
  }
  this->channels_ = mask;
}

}  // namespace aqara_fp2
}  // namespace esphome

#endif  // USE_FP2_DEBUG_PORT
