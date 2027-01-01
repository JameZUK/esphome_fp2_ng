#pragma once

#include <cstddef>
#include <cstdint>

namespace esphome {
namespace aqara_fp2 {

// What a debug-port client can subscribe to. Defined whether or not the debug
// port is built, so the emit points in fp2_component.cpp need no #ifdefs.
enum DebugChannel : uint8_t {
  DEBUG_CH_TARGETS = 1 << 0,  // decoded 0x0117 target frames, unthrottled
  DEBUG_CH_EVENTS = 1 << 1,   // presence, motion, zones, people, posture, vitals, temp, radar debug strings
  DEBUG_CH_RAW = 1 << 2,      // every UART byte from the radar and every frame the component sends
  DEBUG_CH_ACCEL = 1 << 3,    // raw accelerometer samples at 100 Hz
  DEBUG_CH_TEXT = 1 << 4,     // the radar's own debug text, while radar_debug_switch is on
};

}  // namespace aqara_fp2
}  // namespace esphome

#include "esphome/core/defines.h"
#ifdef USE_FP2_DEBUG_PORT

#include <array>
#include <functional>
#include <string>

#include <noise/protocol.h>

namespace esphome {
namespace aqara_fp2 {

/** Encrypted debug port: one TCP listener, up to MAX_CLIENTS clients.
 *
 * Each client must complete a Noise_NNpsk0_25519_ChaChaPoly_SHA256 handshake
 * with the pre-shared key (by default the native API's encryption key), the
 * same scheme the ESPHome API uses, with this port's own prologue. A client
 * without the key gets no data and is disconnected. After the handshake, the
 * device sends JSON lines for the channels the client subscribed to, and
 * accepts command lines. Everything runs on the main loop; sockets are
 * non-blocking, and a client that can't keep up is dropped.
 *
 * Wire format (both directions): frames of [length:2, big-endian][body].
 * Handshake bodies are the raw Noise messages; afterwards each body is one
 * ciphertext holding one or more '\n'-terminated lines.
 */
class DebugServer {
 public:
  static constexpr size_t MAX_CLIENTS = 2;
  static constexpr const char *PROLOGUE = "fp2-debug-port/1";

  /// Handles a command the server doesn't handle itself. Returns one JSON
  /// reply line ending in '\n'. `cmd` is upper-cased; `args` is as sent.
  using CommandHandler = std::function<std::string(const std::string &cmd, const std::string &args)>;

  void configure(uint16_t port, const std::array<uint8_t, 32> &psk, bool commands_allowed);
  void set_command_handler(CommandHandler handler) { this->handler_ = std::move(handler); }
  /// Called when the last authenticated client disconnects or the port closes.
  void set_on_idle(std::function<void()> cb) { this->on_idle_ = std::move(cb); }

  /// Opens or closes the listener. Closing drops every client.
  void set_enabled(bool enabled);
  bool is_enabled() const { return this->enabled_; }
  uint16_t port() const { return this->port_; }
  bool commands_allowed() const { return this->commands_allowed_; }
  size_t client_count() const;

  void loop();

  /// Channel mask of all authenticated clients.
  uint8_t channels() const { return this->channels_; }
  bool wants(uint8_t channel) const { return (this->channels_ & channel) != 0; }
  /// Queues one line (ending in '\n') for every client subscribed to `channel`.
  void emit(uint8_t channel, const char *line, size_t len);

 protected:
  enum class State : uint8_t { HANDSHAKE, READY };
  struct Client {
    int fd{-1};
    State state{State::HANDSHAKE};
    NoiseHandshakeState *handshake{nullptr};
    NoiseCipherState *send_cipher{nullptr};
    NoiseCipherState *recv_cipher{nullptr};
    uint8_t channels{0};
    uint32_t since_ms{0};
    std::string rx;        // received bytes not yet a whole frame
    std::string line;      // decrypted command text not yet a whole line
    std::string out;       // queued plaintext lines
    std::string wire;      // encrypted frames not yet sent
  };

  bool open_listener_();
  void close_listener_();
  void accept_clients_();
  void service_client_(Client &c, uint32_t now);
  bool start_handshake_(Client &c);
  bool handle_frame_(Client &c, uint8_t *data, size_t len);
  void handle_line_(Client &c, const std::string &line);
  bool flush_(Client &c);
  void reply_(Client &c, const std::string &line);
  void close_client_(Client &c, const char *why);
  void update_channels_();

  uint16_t port_{0};
  std::array<uint8_t, 32> psk_{};
  bool commands_allowed_{false};
  bool enabled_{false};
  int listen_fd_{-1};
  uint32_t last_bind_attempt_ms_{0};
  uint8_t channels_{0};
  Client clients_[MAX_CLIENTS];
  CommandHandler handler_;
  std::function<void()> on_idle_;
};

}  // namespace aqara_fp2
}  // namespace esphome

#endif  // USE_FP2_DEBUG_PORT
