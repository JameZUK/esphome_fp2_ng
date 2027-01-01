# Development

How the repository is laid out, how to build and test it, and how to add
support for a radar attribute. It is for contributors to the component, the
card or the scripts.

## Repository layout

```
esphome_fp2_ng/
├── components/
│   ├── aqara_fp2/
│   │   ├── __init__.py          # YAML schema and code generation
│   │   ├── fp2_component.h      # AttrId / OpCode enums, FP2Component class
│   │   ├── fp2_component.cpp    # UART protocol, init, report handlers, map API,
│   │   │                        # radar OTA, debug-port glue
│   │   ├── debug_server.cpp/.h  # the encrypted debug port (Noise, channels, commands)
│   │   ├── fp2_listener.h       # for other components that follow the radar
│   │   ├── ghost_tracks.h       # still_timeout, interference_timeout, ghost_timeout: which track has nobody in
│   │   │                        # it, without ESPHome includes
│   │   ├── fine_zones.h         # fine_zones: who is in which, without ESPHome includes
│   │   └── partitions_fp2.csv   # 16 MB partition table (keeps mcu_ota and fctry)
│   ├── aqara_fp2_people_tracker/
│   │   ├── __init__.py          # schema of the people tracker
│   │   ├── people_tracker.h/.cpp  # finds and follows people; nothing of ESPHome in it
│   │   ├── people_counter.h     # when the count is known, and when it isn't
│   │   └── aqara_fp2_people_tracker.h/.cpp  # connects it to aqara_fp2 and the entities
│   ├── aqara_fp2_accel/
│   │   ├── __init__.py          # accelerometer and light sensor schema
│   │   ├── aqara_fp2_accel.h
│   │   └── aqara_fp2_accel.cpp  # da218B and OPT3001 driver, orientation, lux calibration
│   ├── aqara_fp2_room_occupancy/
│   │   ├── __init__.py          # schema of Room Occupancy
│   │   ├── room_occupancy.h     # is somebody in the room; nothing of ESPHome in it
│   │   └── aqara_fp2_room_occupancy.h/.cpp  # connects it to aqara_fp2 and the entities
│   └── light_check/             # switch the light on again when the room stays dark
│       ├── __init__.py          # YAML schema and code generation
│       ├── light_check.cpp/.h   # reads the two sensors, runs on_dark
│       └── rule.h               # when to run it, without ESPHome includes
├── custom_components/
│   └── aqara_fp2/               # HA integration: heat-map history, live positions, Aqara
│                                # radar firmware; frontend/ holds a copy of card.js (keep
│                                # them identical)
├── firmware/radar/manifest.json # the update entity's default manifest
├── tests/aqara_fp2/             # tests for that integration (pytest)
├── tests/aqara_fp2_accel/       # tests for the accelerometer logic (g++)
├── tests/people_tracker/        # tests for the people tracker, on pretend people (g++)
├── tests/ghost_tracks/          # tests for still_timeout, interference_timeout and ghost_timeout (g++)
├── tests/light_check/           # tests for light_check (g++)
├── tests/fine_zones/            # tests for fine_zones (g++)
├── tests/card/                  # tests for the card's Suggest zones (Node.js)
├── tests/room_occupancy/        # tests, a simulator and a replay for Room Occupancy (g++)
├── .github/workflows/           # CI: hassfest, HACS validation, tests, card copy check
├── card.js                      # Lovelace card (HACS frontend plugin, see hacs.json)
├── fp2-card-test.html           # card test page with a fake Home Assistant and sensor
├── example_config.yaml          # reference ESPHome configuration
├── examples/fp2-dashboard.yaml  # example sections dashboard
├── backup/                      # radar_firmware.bin and a sanitised stock flash image
├── scripts/                     # firmware extraction, sanitising, serve-once, tests
├── docs/, images/               # documentation (index in README.md), photos
└── pyproject.toml, uv.lock      # pinned ESPHome for local builds (Python 3.11)
```

## Building

The component needs the 16 MB flash layout (`flash_size: 16MB`,
`partitions: partitions_fp2.csv`); see [install.md](install.md). It builds
on ESPHome 2025.12.4 (the lockfile) and 2026.11.1.

### Locally

Point your config at the checkout:

```yaml
external_components:
  - source:
      type: local
      path: /path/to/esphome_fp2_ng/components
```

Then `esphome compile your_config.yaml` and `esphome upload your_config.yaml`.
To use the pinned ESPHome, run `uv sync` once and prefix the commands with
`uv run`.

### From GitHub

Replace `@main` with a branch or tag to test it:

```yaml
external_components:
  - source: github://JameZUK/esphome_fp2_ng@main
    refresh: 120s
    components: [ aqara_fp2, aqara_fp2_accel ]
```

## Adding a radar attribute

First check that the radar really handles the SubID, in every image that
matters ([protocol.md](protocol.md), [firmware.md](firmware.md)). The radar
ACKs some unsupported SubIDs with status 0 (0x0134, for example), so an ACK
proves nothing. Use the data type stock uses: 0x0169 sent as BLOB2 instead of
UINT32 made the radar store garbage.

### 1. Define the attribute ID

In `fp2_component.h`, add it to the `AttrId` enum:

```cpp
enum class AttrId : uint16_t {
    // ...
    NEW_ATTRIBUTE = 0x0XXX,
};
```

### 2. Handle it in the report switch

In `fp2_component.cpp`, add a case to `handle_report_()`:

```cpp
case AttrId::NEW_ATTRIBUTE:
    if (payload.size() == expected_size && payload[2] == expected_type) {
        // parse, then publish if a sensor is configured
    }
    break;  // always break unconditionally, after the if block
```

A `break` inside the `if` falls through when the size check fails.

### 3. Add a sensor (if it goes to Home Assistant)

In `fp2_component.h`:

```cpp
sensor::Sensor *new_sensor_{nullptr};
void set_new_sensor(sensor::Sensor *sensor) { new_sensor_ = sensor; }
```

In `__init__.py`:

```python
CONF_NEW_SENSOR = "new_sensor"

# in CONFIG_SCHEMA
cv.Optional(CONF_NEW_SENSOR): sensor.sensor_schema(
    accuracy_decimals=0,
    state_class=STATE_CLASS_MEASUREMENT,
),

# in SENSOR_MAP (ZONE_SENSOR_MAP for per-zone entities)
CONF_NEW_SENSOR: (sensor.new_sensor, "set_new_sensor"),
```

### 4. Send it during init (if it is a setting)

In `check_initialization_()`, inside the block that `emulate_stock` skips in
Sleep Monitoring:

```cpp
enqueue_command_(OpCode::WRITE, AttrId::NEW_ATTRIBUTE, (uint8_t) value);
```

Then document the SubID in [protocol.md](protocol.md) and the change in
[changelog.md](changelog.md).

## Implementation patterns

- **Null-check before publishing.** Every sensor is optional:

  ```cpp
  if (some_sensor_ != nullptr) some_sensor_->publish_state(value);
  ```

- **Command queue.** Use the typed overloads; the queue is bounded, and each
  WRITE waits for its ACK (500 ms timeout, 3 attempts). ACKs and
  READ_RESPONSEs are sent at once, outside the queue.

  ```cpp
  enqueue_command_(OpCode::WRITE, attr_id, (uint8_t) val);   // UINT8
  enqueue_command_(OpCode::WRITE, attr_id, (uint16_t) val);  // UINT16
  enqueue_command_(OpCode::WRITE, attr_id, (uint32_t) val);  // UINT32
  enqueue_command_(OpCode::WRITE, attr_id, true);            // BOOL
  enqueue_command_blob2_(attr_id, blob_data);                // BLOB2
  enqueue_read_(attr_id);                                    // READ_REQUEST
  ```

- **Clearing a sensor:** publish an explicit value (`"none"`, an empty target
  frame). `set_has_state(false)` never reaches Home Assistant.
- **Live data without Home Assistant:** the [debug port](configuration.md#debug-port)
  (`debug_port`, `scripts/fp2_debug.py`) carries unthrottled targets, events,
  raw radar traffic and raw accelerometer samples. Its protocol is below.
- **Threads:** publish only from the ESPHome main loop. The accelerometer
  task, the radar OTA transfer and staging run as FreeRTOS tasks and hand
  data over under a mutex.
- **Grid bitmaps:** 20 rows × 16 columns of 0.5 m cells, 2 bytes per row,
  big-endian, bit 15 = column 0 (geometry in [protocol.md](protocol.md)):

  ```cpp
  uint16_t row_val = (grid[row * 2] << 8) | grid[row * 2 + 1];
  bool active = (row_val & (1 << (15 - col))) != 0;   // col 0–15, row 0–19
  ```

## A component that follows the radar

Logic that works with what the radar sends can be a component of its own. It
then changes without touching `aqara_fp2`. It implements `FP2Listener`
(`fp2_listener.h`) and registers itself before `setup()`:

```cpp
class MyComponent : public Component, public aqara_fp2::FP2Listener {
 public:
  void set_parent(aqara_fp2::FP2Component *parent) {
    parent_ = parent;
    parent->add_listener(this, true);  // true: on_points() too, which the radar has to be asked for
  }
  void on_points(const aqara_fp2::RadarPointFrame &frame) override;
  void on_radar_lost() override;
  // ...
};
```

- **`on_points()`** gets the points of every radar frame, every 150 ms and also
  when there are none, in metres and radians. They are gone after the call. The
  radar only sends them if a listener asks for them (or `radar_debug_points`
  does), in Zone Detection with radar build 99 or 100. They start about 8 s
  after the radar's settings. If they stop, the component restarts the radar to
  start them again. The third time within an hour it gives up: that restart
  brings the radar back without them, until the ESP32 restarts.
- **`on_targets()`** gets everybody the radar itself follows: each
  [target report](protocol.md#target-records-0x0117), before any throttling and
  whether or not `location_report_switch` is on. One comes every 0.75 s while
  there is anybody, at once when their number changes, and an empty one when the
  last has gone. With the pet filter on, `status` tells people from animals.
- **`on_tracks_deleted()`**: somebody pressed Delete False Targets or Reset
  Absence, so the radar forgets everybody it follows within the next seconds.
  For these two functions the component's `to_code()` has to call
  `cg.add_define("USE_FP2_TARGET_LISTENER")`. They don't exist without it, so
  that a build which doesn't need them stays as it is.
- **`on_radar_lost()`**: the radar restarts, changes its operating mode, or its
  points stopped coming. Forget what it said about the room. It is called more
  than once in a restart, and can be called before your `setup()`.
- **The radar now:** `get_presence()` is what it says about the room,
  `get_radar_heard_ms()` when it last sent anything, and `sends_targets()`
  whether it sends target reports in this operating mode.
- **The map:** `get_edge_grid()`, `get_interference_grid()` and
  `get_entry_exit_grid()` return the grids as they are now, or `nullptr`.
  `get_entry_exit_grid(false)` leaves out the entrances that the radar has
  learned by itself. `get_zones()` has the zones with their numbers and types.
  `get_mounting_position()` and `get_left_right_reverse()` say how the sensor
  hangs. The card can change all of them while the sensor runs.
- **The debug port:** `debug_port_wants(channel)` and `debug_port_send(channel,
  line)` put a line of JSON on one of its channels.

Everything happens in the main loop. A call that takes longer than a few
milliseconds delays the radar's reports.

## I2C bus sharing

The da218B accelerometer (0x27) and the OPT3001 (0x44) share the I2C bus on
GPIO32/33. One FreeRTOS task (`accel_task_`) reads both, with a 5 ms
`vTaskDelay` between them, and reads the OPT3001 every 10th cycle (about
1 s). When `pause_lux_on_led` is enabled (the default), OPT3001 reads pause
while GPIO14, GPIO26 or GPIO27 is active and for 1800 ms afterwards, while
accelerometer reads continue unaffected. On `ESP_ERR_INVALID_STATE` or
`ESP_ERR_TIMEOUT` it resets the bus with `i2c_master_bus_reset()`. Lux is
cached under a mutex and published from the main loop once a valid sample has
been read.

The ESP-IDF 5.5+ `i2c_master` API gives each device its own
`i2c_master_dev_handle_t` on a shared `i2c_master_bus_handle_t`. Use
`i2c_master_transmit_receive()` for register reads; `i2c_master_receive()`
skips the register-address write.

## Testing the card

`fp2-card-test.html` runs `card.js` without Home Assistant. It stubs the HA
elements the card uses and fakes the sensor: its entities, two people
walking about, and the `get_map_config` / `set_map_config` actions. Serve the
repository root and open the page:

```bash
python3 -m http.server 8799 --bind 127.0.0.1   # any free port
# then open http://localhost:8799/fp2-card-test.html
```

Buttons switch theme, width and mode, pause the people, and turn
`set_map_config`, the heat-map archive and position recording on and off. The
page acts as if the Aqara FP2 integration were installed; add `?standalone` to
the address to test the card on its own. Fonts and icons load from the
internet when available; offline, icons show as circles.

## Scripts and tests

The scripts are described in [scripts/README.md](../scripts/README.md). Run
all 44 tests (the real-backup ones skip without a private full-flash backup):

```bash
python3 -m unittest discover -s scripts -p 'test_*.py'
```

The Aqara FP2 integration's tests run against a mocked Aqara cloud
and need `pytest-homeassistant-custom-component` (it brings Home Assistant):

```bash
pip install pytest-homeassistant-custom-component
pytest tests/aqara_fp2
```

The accelerometer's Sensor Moved logic and the rules behind [`still_timeout`,
`interference_timeout` and `ghost_timeout`](configuration.md#people-who-have-left)
are tested on the PC and need only g++:

```bash
python3 -m unittest tests.aqara_fp2_accel.test_position_watch
python3 -m unittest tests.ghost_tracks.test_ghost_tracks
```

The rule of [`light_check`](light-check.md) is tested on the PC and needs only
g++:

```bash
python3 -m unittest tests.light_check.test_light_check
```

The logic of [`fine_zones`](configuration.md#fine-zones) is tested on the PC
and needs only g++:

```bash
python3 -m unittest tests.fine_zones.test_fine_zones
```

The card's **Suggest zones** has its own tests, on made-up rooms. They need
only Node.js:

```bash
python3 -m unittest tests.card.test_suggest_zones
```

So is the logic of [Room Occupancy](room-occupancy.md). The same folder has a
simulator and a replay for recordings
([README](../tests/room_occupancy/README.md)):

```bash
python3 -m unittest tests.room_occupancy.test_room_occupancy
```

The integration serves its own copy of the card. After changing `card.js`,
copy it across (CI fails while the two differ):

```bash
cp card.js custom_components/aqara_fp2/frontend/aqara-fp2-card.js
```

### Live positions and Home Assistant updates

With the Targets entity disabled, `live.py` takes the frames from the ESPHome
integration's `RuntimeEntryData` (`async_subscribe_state_update`, `info` and
`state`). That isn't a public API, so check it when a new Home Assistant
version changes the ESPHome integration:

- `tests/aqara_fp2/test_live.py` covers `live.py` with a stand-in for that
  class, so it can't notice such a change.
- To test for real, set **Record in Home Assistant** to **Off** for a sensor
  and open its card. People should show, and the log should have no "doesn't
  hand over" warning.

## Ideas and open work

Behaviour that needs a device test first is listed in
[firmware.md](firmware.md#open-questions). Other ideas:

- **Radar OTA:** match stock's trigger handshake (wait for the 0x0127 ACK,
  pulse reset) and find why transfers are slow.
- **Fall modes:** apply FW2's 5 m row offset to zones, blind zone and card.
- **Sleep Monitoring:** re-test without `emulate_stock`; flip 0x0171 if it
  proves inverted.
- **Accelerometer:** `calculate_calibration()` is never called; the factory
  corrections from `fctry` are used instead.
- **Radar reset:** the 0x0124 soft reset could replace the GPIO reset.
- **Thermograph:** 0x0138 / 0x0141 heat-map reports are not decoded.
- **Radar trace stream:** the radar streams point-cloud and target records
  to its logging UART by default (0x0901, [protocol.md](protocol.md)). Finding
  that TX pin on the board would give raw point clouds without touching the
  ESP link.

## Debug port protocol

`components/aqara_fp2/debug_server.cpp` and `scripts/fp2_debug.py` are the
reference implementations. The port is built only with `debug_port:` in the
YAML and listens only while its switch is on.

- **Transport.** TCP, default port 6060. Both directions send frames of
  `[length: 2 bytes, big-endian][body]`; a client frame may be at most 2048
  bytes.
- **Handshake.** `Noise_NNpsk0_25519_ChaChaPoly_SHA256`, the client as
  initiator, the pre-shared key from `debug_port: key:` or else
  `api: encryption: key:` (32 bytes, base64 in the YAML), and the prologue
  `fp2-debug-port/1`. The client sends the first handshake message as one
  frame, the device replies with the second, and both split into transport
  ciphers. A wrong key fails the device's first read (MAC failure) and the
  device closes the connection without sending anything. The handshake must
  finish within 5 s.
- **Transport messages.** Each frame body is one ciphertext (16-byte tag). Its
  plaintext is one or more UTF-8 lines ending in `\n`, at most 1024 bytes per
  frame from the device. A line may be split across frames, so buffer up to
  the newline.
- **Device to client:** one JSON object per line. The first is
  `{"type":"hello","proto":1,"channels":[…],"available":[…],"commands":true|false}`.
  Every data line has `t` (device `millis()`) and `type`:
  - `targets`: `targets` is a list of `{slot,x,y,z,spd,snr,st,pos,z_id}`
    (the 0x0117 fields; see [protocol.md](protocol.md#target-records-0x0117));
    in Sleep Monitoring, `mode:"sleep"` and `{slot,x,y}`.
  - `tracked_people`, on the channel `targets`: what the
    [people tracker](people-tracker.md#what-it-reports) sees.
  - events: `presence`, `motion`, `zone_presence`, `zone_motion`, `people`,
    `posture`, `vitals`, `temp`, `debug`.
  - `rx` / `tx`: `hex`, the bytes as upper-case hex with no separators. An
    `rx` line holds what one main-loop pass read from the UART.
  - `text`: `text`, one line of the radar's debug text (0x0901), translated
    where the component knows it. Other bytes outside ASCII come as `\xNN`.
  - `accel`: `x`, `y`, `z`, raw da218B counts (about 1024 per g, factory
    calibration not applied).
  - replies: `ok` (`cmd` and details), `error` (`msg`), `status`, `help`.
- **Client to device:** command lines. `SUB <channels>` and `UNSUB <channels>`
  take a comma-separated list of `targets`, `events`, `raw`, `accel`,
  `text` or `all`. `STATUS` and `HELP` always work; `TX <hex>`, `MODE RAW`,
  `MODE NORMAL`, `RESET RADAR` and `REBOOT ESP` need `commands: true`.
  A line is cut off after 512 characters, so send at most 254 bytes with one
  `TX`, without spaces between them.
- **Backpressure.** The device never blocks its main loop: a client more than
  16 KB behind is dropped.
- **Dead clients.** An idle client may stay. The device sends TCP keepalives
  and drops a client whose machine hasn't answered for 60 s.

