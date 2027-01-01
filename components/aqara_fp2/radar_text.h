#pragma once

// The radar's own debug text, and how to get it between the radar's frames.
// No ESPHome headers here: tests/test_radar_text.py builds this file on its
// own.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

namespace esphome {
namespace aqara_fp2 {

/// Zone Detection (radar builds 99 and 100) prints its text to its second UART,
/// which the ESP32 can't read (0x0901 = 2, as at boot). 0x0901 = 1 prints it to
/// the ESP32, but then the radar sends no reports at all: no heartbeat, presence
/// or people. So the component points the second UART's handle at the ESP32's
/// link and stays at 2. That is one byte in the radar's memory. Another one
/// keeps the radar from saving its settings, which hold the pointer used to
/// write them. Nothing is written to its flash, and a radar restart undoes it
/// (docs/protocol.md, 0x0901).
class RadarTextRoute {
 public:
  struct Command {
    uint16_t attr;  // 0x0152: UINT16, 0x0203: UINT8
    uint16_t value;
  };
  static constexpr bool knows(uint8_t build) { return build == 99 || build == 100; }
  static constexpr uint8_t STEPS = 10;
  /// With the points of every radar frame too (radar_debug_points, or for an
  /// FP2Listener). The radar has a task that sends them over the same UART as
  /// the text, but it only runs while 0x0901 is 1, when the reports stop. Here
  /// it runs between the two others: the tracker wakes it when it is done, and
  /// it wakes the reports. They must not overlap, because the radar's UART
  /// driver drops whatever is written while another write is going on.
  static constexpr uint8_t STEPS_WITH_POINTS = 50;
  /// From the first command until this many are through, the radar would save
  /// the changed pointer 30 frames (4.5 s) later: reset it if they get stuck.
  static constexpr uint8_t SAVE_BLOCKED = 5;
  static constexpr uint32_t SAVE_BLOCKED_WITHIN_MS = 3000;
  /// The radar saves a setting 30 frames after it arrived, and a frame more for
  /// each grid.
  static constexpr uint32_t SETTINGS_SAVED_AFTER_MS = 8000;

  /// 0x0152 stores [zone][value] without checking the zone: 0x97 to 0x9A are
  /// the bytes of a pointer. 0x0203 stores its value 7 bytes behind it.
  static Command step(uint8_t build, uint8_t i) {
    struct Byte {
      uint32_t address;
      uint8_t value;
    };
    static const Byte BUILD_100[] = {
        {0x000083EF, 0xE0},  // delayed save: the BNE over it becomes a B
        {0x0802D96C, 0x28},  // handle of the UART for text, 0x0802A934: the ESP32's is 0x0802A928
        // The points' task, after the points. It sleeps until the last byte.
        {0x0001B248, 0x80},  // the semaphore of the reports, not that of the targets...
        {0x0001B24C, 0xFB},  // ...is posted, not waited for: BL 0xFCF0 becomes BL 0x16B40...
        {0x0001B24E, 0x78},
        {0x0001B24F, 0xFC},
        {0x0001B250, 0xD0},  // ...and then B to its start, without the list of targets
        {0x0001B251, 0xE7},
        // The tracker's task, at its end
        {0x00019D00, 0x88},  // what it wakes when 0x0901 is 1: the points' task...
        {0x00019CFD, 0xD0},  // ...and now at 2 and 0 too: BNE becomes BEQ. This one switches it on
    };
    // The same code, 0xA8 and 0x660 further up
    static const Byte BUILD_99[] = {
        {0x00008497, 0xE0}, {0x0802D96C, 0x28},
        {0x0001B8A8, 0x80}, {0x0001B8AC, 0xFB}, {0x0001B8AE, 0xD0}, {0x0001B8AF, 0xFB},  // BL 0x10200 becomes BL 0x17050
        {0x0001B8B0, 0xD0}, {0x0001B8B1, 0xE7},
        {0x0001A360, 0x88}, {0x0001A35D, 0xD0},
    };
    const Byte &change = (build == 99 ? BUILD_99 : BUILD_100)[i / 5];
    const uint32_t pointer = change.address - 7;
    const uint8_t part = i % 5;
    if (part == 4)
      return {0x0203, change.value};
    const uint8_t byte = 3 - part;
    return {0x0152, static_cast<uint16_t>((0x97 + byte) << 8 | (pointer >> (8 * byte) & 0xFF))};
  }
};

class RadarText {
 public:
  enum class Kind : uint8_t {
    EVENT,   // something happened: a track started or ended, and why
    FRAME,   // first line of a radar frame (every 150 ms)
    SAMPLE,  // per frame: the number of points, and each track
    DETAIL,  // per frame, of little use in a log: times, angles, filters
  };

  /// Takes one byte that belongs to no frame. True: a line is complete, and
  /// line() and kind() describe it until the next call.
  bool feed(uint8_t byte) {
    if (byte != '\n' && len_ < sizeof(raw_)) {
      if (byte != '\r')
        raw_[len_++] = byte;
      if (len_ < sizeof(raw_))
        return false;
    }
    const size_t len = len_;
    len_ = 0;
    // Nothing, a byte or two of noise while the radar restarts, or the rest of
    // something that isn't text.
    if (len == 0 || (len < 4 && raw_[0] >= 0x80) || memchr(raw_, 0, len) != nullptr)
      return false;
    decode_(len);
    return true;
  }

  void clear() { len_ = 0; }
  const std::string &line() const { return line_; }
  Kind kind() const { return kind_; }
  /// The last line of a radar frame.
  bool ends_frame() const { return kind_ == Kind::DETAIL && starts_with_("usetime="); }

 protected:
  struct Message {
    const char *gbk;
    const char *english;
    Kind kind;
  };

  bool starts_with_(const char *prefix) const { return line_.compare(0, strlen(prefix), prefix) == 0; }

  bool contains_(size_t len, const char *needle) const {
    const size_t n = strlen(needle);
    for (size_t i = 0; i + n <= len; i++) {
      if (memcmp(raw_ + i, needle, n) == 0)
        return true;
    }
    return false;
  }

  void decode_(size_t len) {
    // Zone Detection, the same bytes in builds 99 and 100 (GBK).
    static const Message MESSAGES[] = {
        {"\xC0\xD7\xB4\xEF\xC8\xAB\xC9\xA8\xC3\xE8", "Radar full scan", Kind::DETAIL},
        {"\xBA\xBD\xBC\xA3\xC6\xF0\xCA\xBC\xA3\xAC\xD4\xCB\xB6\xAF\xB4\xCE\xCA\xFD\xCC\xAB\xC9\xD9",
         "Deleted a new track: it moved too few times", Kind::EVENT},
        {"\xC9\xBE\xB3\xFD\xB1\xBB\xD5\xDA\xB5\xB2\xC4\xBF\xB1\xEA", "Deleted a target that is hidden by another one",
         Kind::EVENT},
        {"\xC9\xBE\xB3\xFD\xD7\xEE\xBA\xF3\xD2\xBB\xB8\xF6\xC4\xBF\xB1\xEA", "Deleted the last target", Kind::EVENT},
        {"\xC9\xBE\xB3\xFD\xBF\xD5\xB0\xD7\xC7\xF8\xD3\xF2\xC4\xBF\xB1\xEA", "Deleted a target in an empty area",
         Kind::EVENT},
        {"\xC9\xBE\xB3\xFD\xB3\xF6\xC8\xEB\xBF\xDA\xC4\xBF\xB1\xEA", "Deleted a target at an entrance", Kind::EVENT},
        {"\xC9\xBE\xB3\xFD\xD0\xC2\xBA\xBD\xBC\xA3", "Deleted a new track: an old one takes its place", Kind::EVENT},
        {"\xC9\xBE\xB3\xFD\xB8\xC9\xC8\xC5\xD4\xB4\xC4\xDA\xB5\xC4\xBA\xBD\xBC\xA3",
         "Deleted a track in an interference source", Kind::EVENT},
        {"\xC9\xBE\xB3\xFD\xB8\xC9\xC8\xC5\xD4\xB4\xC4\xDA\xB5\xC4\xB3\xA4\xCA\xB1\xBC\xE4\xBA\xBD\xBC\xA3",
         "Deleted a long-lived track in an interference source", Kind::EVENT},
        {"\xC9\xBE\xB3\xFD\xBC\xD9\xC4\xBF\xB1\xEA", "Deleted a false target: still for a long time", Kind::EVENT},
        {"\xBC\xD3\xC8\xEB\xD5\xBD\xB6\xD3", "A track joined a group", Kind::EVENT},
        {"\xC0\xD7\xB4\xEF\xD3\xD0\xC4\xBF\xB1\xEA\xD5\xDA\xB5\xB2", "A target is hidden", Kind::EVENT},
        {"\xC3\xBB\xD3\xD0\xBF\xD5\xCF\xD0\xB5\xC4\xB9\xEC\xBC\xA3", "No free track left", Kind::EVENT},
        {"\xD3\xD0\xC8\xCB\xD4\xB6\xC0\xEB\xC0\xD7\xB4\xEF", "Somebody is moving away from the radar", Kind::EVENT},
        {"\xD3\xD0\xC8\xCB\xBD\xD3\xBD\xFC\xC0\xD7\xB4\xEF", "Somebody is coming closer to the radar", Kind::EVENT},
        {"\xBD\xF8\xC8\xEB\xB2\xFA\xB2\xE2\xB8\xFA\xD7\xD9\xC4\xA3\xCA\xBD", "Factory test tracking mode", Kind::EVENT},
    };
    for (const auto &m : MESSAGES) {
      if (contains_(len, m.gbk)) {
        line_ = m.english;
        kind_ = m.kind;
        return;
      }
    }

    line_.clear();
    for (size_t i = 0; i < len; i++) {
      const uint8_t c = raw_[i];
      if (c >= 0x20 && c < 0x7F) {
        line_.push_back(static_cast<char>(c));
      } else if (c == '\t') {
        line_.push_back(' ');
      } else {  // text without a translation: look it up as GBK
        char hex[5];
        snprintf(hex, sizeof(hex), "\\x%02X", c);
        line_ += hex;
      }
    }

    kind_ = Kind::EVENT;
    if (starts_with_("FrameCount=")) {
      kind_ = Kind::FRAME;
    } else if (starts_with_("dynamic point num=") ||
               // Each track has two lines per frame. A bare "TID: UID:" is
               // part of what it prints when a track starts.
               (starts_with_("TID:") &&
                (line_.find(" x:") != std::string::npos || line_.find("Dynamic:") != std::string::npos))) {
      kind_ = Kind::SAMPLE;
    } else if (starts_with_("Angle =") || starts_with_("afer background") || starts_with_("ALL_Target_angle=") ||
               starts_with_("trackerProcessingTimeInUsec=") || starts_with_("usetime=")) {
      kind_ = Kind::DETAIL;
    }
  }

  uint8_t raw_[160];  // the longest text it prints per frame is about 90 bytes
  size_t len_{0};
  std::string line_;
  Kind kind_{Kind::EVENT};
};

/// Gathers the lines for radar_debug_sensor, whole radar frames at a time. A
/// new state takes the place of one that the API hasn't sent yet, so they must
/// be further apart than its batch delay: a frame that comes too soon waits,
/// and goes out together with the next one.
class RadarTextBatch {
 public:
  /// A radar frame then ends with its points, which come last.
  void expect_points(bool expect) { points_ = expect; }

  void add(const RadarText &text) {
    if (text.kind() == RadarText::Kind::FRAME)
      whole_ = text_.size();
    append_(text.line());
    if (text.ends_frame() && !points_)
      whole_ = text_.size();
  }

  void add_points(const std::string &line) {
    append_(line);
    whole_ = text_.size();
  }

  /// True: out holds what to send now.
  bool take(uint32_t now, uint32_t gap, std::string *out) {
    if (whole_ == 0 || now - sent_ < gap)
      return false;
    sent_ = now;
    out->assign(text_, 0, whole_);
    text_.erase(0, whole_);
    whole_ = 0;
    return true;
  }

  void clear() {
    text_.clear();
    whole_ = 0;
  }

 protected:
  void append_(const std::string &line) {
    if (text_.size() + line.size() < MAX_SIZE) {
      text_ += line;
      text_ += '\n';
    }
  }

  // A frame is about 250 bytes, about 100 more for each person, and 8 for each
  // point.
  static constexpr size_t MAX_SIZE = 4096;
  bool points_{false};
  std::string text_;
  size_t whole_{0};  // this much of it is whole frames
  uint32_t sent_{0};
};

}  // namespace aqara_fp2
}  // namespace esphome
