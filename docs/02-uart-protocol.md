# Aqara FP2 UART Protocol Specification

## Overview

The ESP32 and TI IWR6843AOP radar communicate over UART using a custom
Aqara-designed protocol. This is **not** TI's standard TLV frame format.

- **ESP32 TX pin**: GPIO19
- **ESP32 RX pin**: GPIO18
- **Radar NRESET**: GPIO13
- **Baud rate**: 890,000 in the component. Stock configures UART2 at 921,600
  (`FUN_400e77c0`); both work.

## Frame Format

All frames follow this structure:

```
┌──────┬───────┬───────┬─────┬────────┬───────┬───────┬────────┬─────────┬───────┬───────┐
│ Sync │ Ver_H │ Ver_L │ Seq │ OpCode │ Len_H │ Len_L │ HCheck │ Payload │ CRC_L │ CRC_H │
│ 0x55 │ 0x00  │ 0x01  │     │        │       │       │        │  N bytes│       │       │
│ 1B   │ 1B    │ 1B    │ 1B  │ 1B     │ 1B    │ 1B    │ 1B     │  var    │ 1B    │ 1B    │
└──────┴───────┴───────┴─────┴────────┴───────┴───────┴────────┴─────────┴───────┴───────┘
  [0]    [1]     [2]    [3]    [4]      [5]     [6]     [7]      [8..N+7]  [N+8]  [N+9]
```

| Field | Size | Description |
|-------|------|-------------|
| Sync | 1 | Fixed `0x55` — frame start marker |
| Version | 2 | Fixed `0x0001` — protocol version |
| Sequence | 1 | Rolling counter (0-255) for WRITE/READ_REQUEST/REPORT. ACK and READ_RESPONSE frames **echo the sequence number** of the frame they answer |
| OpCode | 1 | Operation type (see below) |
| Length | 2 | Payload length in bytes (big-endian) |
| Header Check | 1 | `~(sum(bytes[0:7]) - 1) & 0xFF` |
| Payload | N | Attribute data (see Payload Structure) |
| CRC-16 | 2 | CRC-16/MODBUS over entire frame excluding CRC bytes (little-endian) |

## Header Checksum

Computed over bytes 0-6 (Sync through Len_L):

```
header_check = (~(sum(frame[0:7]) - 1)) & 0xFF
```

## CRC-16/MODBUS

- Polynomial: 0xA001 (reflected)
- Initial value: 0xFFFF
- Computed over the entire frame from Sync through Payload (excluding CRC bytes)
- Stored in little-endian byte order

## OpCodes

| Value | Name | Direction | Description |
|-------|------|-----------|-------------|
| 0x01 | READ_REQUEST | Both | Read request: payload is the SubID only, exactly 2 bytes (stock RX at `0x400e7c80` rejects any other length). The radar uses it for reverse reads (asking the ESP for DEVICE_DIRECTION etc.) |
| 0x02 | WRITE | ESP32 → Radar | Write attribute value |
| 0x03 | ACK | Both | Acknowledge a WRITE or REPORT |
| 0x04 | READ_RESPONSE | Both | Answer to a 0x01 read request: `[SubID][DataType][Value]` |
| 0x05 | REPORT | Radar → ESP32 | Asynchronous/unsolicited report |

> Earlier versions of this table swapped the names of 0x01 and 0x04 (calling
> 0x01 "RESPONSE" and 0x04 "READ"). The wire values above are what both stock
> firmware and the component send; the component's `OpCode` enum now uses the
> names in this table.

### OpCode Dispatch Table (from RE)

Found at DROM address `3f40a6cc` in the stock firmware:

| OpCode | Name | Handler Address | Description |
|--------|------|-----------------|-------------|
| 0x01 | READ_REQUEST | `0x400DE904` | Read-request (reverse-read) handler |
| 0x02 | WRITE | `0x400DE8F0` | Write handler |
| 0x03 | ACK | `0x400E1390` | ACK handler (largest) |
| 0x04 | READ_RESPONSE | `0x400DE8DC` | Read-response handler |
| 0x05 | REPORT | `0x400DE8C8` | Report handler |

### ACK Behaviour

- **Format** (stock `send_ack` `0x400de7f4`, `uart_send_frame` `0x400e7e20`):
  payload `[SubID H][SubID L][0x00][status]` (4 bytes), status `0x00` = OK.
  The ACK's sequence number is the sequence number of the frame being
  acknowledged. The radar's decoder rejects payloads shorter than 4 bytes; the
  3-byte `[SubID][VOID]` ACK the component used to send was malformed.
- All WRITE commands expect an ACK from the radar. **The status byte is not
  "accepted".** The radar sets it to 1 only when the handler returns non-zero:
  a rejected 0x0111, a zone ID above 30, or a flash error. An unknown or
  unsupported SubID (0x0134, for example) still gets status 0 (FW1 dispatcher
  `0x97c0`, `FUN_00028f44`).
- All REPORT frames (except heartbeat/`RADAR_SW_VERSION`) are ACKed by the
  ESP32, in every operating mode.
- ACK, READ_REQUEST and READ_RESPONSE frames don't expect an ACK.
- Stock has **no UART-level retry**. It only spaces WRITEs at least 50 ms apart
  (`FUN_400e76c0`, timer `FUN_400e7544`), and the radar's TX path
  (FW1 `FUN_00019590`, new `0x19638`) doesn't retry either. The component's 500 ms timeout with 3
  attempts is its own policy, not part of the protocol.
- The component writes ACKs and READ_RESPONSEs immediately, outside its
  command queue, so they never displace an in-flight WRITE.

## Payload Structure

The payload starts with a 2-byte attribute ID (SubID), followed by a data type
byte and the value:

```
┌────────────┬──────────┬───────────┐
│ SubID (2B) │ DataType │ Data (N)  │
│ Big-endian │  (1B)    │           │
└────────────┴──────────┴───────────┘
```

### Data Types

| Value | Name | Size | Description |
|-------|------|------|-------------|
| 0x00 | UINT8 | 1 byte | Unsigned 8-bit integer |
| 0x01 | UINT16 | 2 bytes | Unsigned 16-bit integer (big-endian) |
| 0x02 | UINT32 | 4 bytes | Unsigned 32-bit integer (big-endian) |
| 0x03 | VOID | 0 bytes | No data. The radar's decoders reject it (`data_type %x false`); ACKs don't use it |
| 0x04 | BOOL | 1 byte | Boolean (0 or 1) |
| 0x05 | STRING | 2 + N bytes | Length-prefixed like BLOB2: `[Len_H][Len_L][chars...]` (stock marshaller `0x400e7ad0`) |
| 0x06 | BLOB2 | 2 + N bytes | Length-prefixed binary: `[Len_H][Len_L][Data...]` |

### Reverse-Read Requests

When the radar sends a READ_REQUEST (0x01), always exactly 2 bytes (SubID
only), it is a **reverse-read request**: the radar is asking the ESP32 for a
value. The ESP32 replies with a READ_RESPONSE (0x04) frame containing the
requested data and echoing the request's sequence number.

Known reverse-read attributes:
- `0x0143` DEVICE_DIRECTION — ESP32 returns accelerometer orientation
- `0x0120` ANGLE_SENSOR_DATA — ESP32 returns accelerometer tilt angle

## Complete Attribute ID (SubID) Reference

Status: Y = implemented, P = partial (defined but not fully handled), N = not implemented

Types and directions below come from the stock registration table at
`0x3FFB1158` (see [Handler Registration Table Structure](#handler-registration-table-structure-from-re))
unless stated otherwise. Value ranges marked "stock range" are the checks in
the stock `cloud_*` write handlers.

**Radar addresses.** The old radar Ghidra programs (`fp2_radar_mss.bin` = FW1,
`fp2_radar_dsp.bin` / `fp2_radar_mss_fw2.bin` = FW2,
`fp2_radar_vitalsigns.bin` = FW3) were raw imports at base 0, so most
addresses in them are shifted from the real RPRC load address. Radar `FUN_`
addresses in this doc are given as *old* (base-0 import) with the *new* (real
load address) next to them. For the FW1/FW2/FW3 MSS main code section
`new = old + 0xa8` (old range 0x58 up to the end of `tcma_s1`); for
`fp2_radar_mss_fw2.bin` it is `old + 0x98`. The full translation table is
[08-radar-address-map.md](08-radar-address-map.md). ESP32 addresses (`0x400d…`, `0x3ff…`) are
unaffected.

### System / Info

| SubID | Name | Type | Dir | Status | Description |
|-------|------|------|-----|--------|-------------|
| 0x0101 | HW_VERSION | UINT8 | R→E | P | Hardware version. FW1 answers a READ_REQUEST for it with a READ_RESPONSE (READ handler `FUN_0001044c`, new `0x104f4`, calls `FUN_00026a98`, new `0x26b40`). The component reads it at init, but the reply is only logged (`[READBACK]`); only a 0x0101 REPORT updates the HW part of the version string |
| 0x0102 | RADAR_SW_VERSION | UINT8 | R→E | Y | Heartbeat / firmware version. FW1 reports it every 8 radar frames (`FUN_00007f00`, new `0x7fa8`). Stock doesn't ACK it |
| 0x0127 | OTA_SET_FLAG | ? | E→R | N | OTA update flag (stock `OtaTrigger_Write_0127` `0x400e6e8c`) |
| 0x0201 | DEBUG_LOG | STRING | R→E | Y | Debug log output (logged in `debug_mode`) |

### Detection Reports

| SubID | Name | Type | Dir | Status | Description |
|-------|------|------|-----|--------|-------------|
| 0x0103 | MOTION_DETECT | UINT8 | R→E | Y | Movement event. FW1 sends **0** when targets appear and **1** when all targets are gone (`FUN_00026830`, new `0x268d8`, on target-count transitions). While targets are present it sends **7** when a target comes within `CLOSING_SETTING` + 1 m and **6** when it moves back out (`FUN_0001c18c`, new `0x1c234`). Stock `radar_motion_detect` (`0x400e1ff4`) treats {0, 2, 4, 6, 7} as active; the component does the same. 2–5 weren't seen in FW1 |
| 0x0104 | PRESENCE_DETECT | UINT8 | R→E | Y | Global presence (0=empty, 1=occupied). FW1 `FUN_00026a10` (new `0x26ab8`) on target-count transitions |
| 0x0115 | DETECT_ZONE_MOTION | UINT16 | R→E | Y | Zone motion `[zone_id<<8\|state]`. Stock (`0x400e1ec8`) forwards the raw value and rejects zone 0. The state values come from a RAM table in FW1, so the component's even=active reading is **unverified** |
| 0x0116 | WORK_MODE | UINT8 | Both | Y | Work mode. Stock `cloud_work_mode` (`0x400e4cb8`) sends 3, 5, 8 or 9 (cloud value 1 is mapped to 3). 3 = Zone Detection, 8 = Fall, 9 = Sleep; **5 is accepted by stock and FW1** (`FUN_00013d9c`, new `0x13e44`) but its meaning is unknown and the component doesn't use it |
| 0x0142 | ZONE_PRESENCE | UINT16 | R→E | Y | Zone presence `[zone_id<<8\|0/1]` (FW1 `FUN_0000f218`, new `0xf2c0`) |

### Configuration

| SubID | Name | Type | Dir | Status | Description |
|-------|------|------|-----|--------|-------------|
| 0x0105 | MONITOR_MODE | UINT8 | E→R | Y | Detection direction (0=default, 1=L/R). Stock range 0–1 |
| 0x0106 | CLOSING_SETTING | UINT8 | E→R | Y | Proximity (0=far, 1=med, 2=close). Stock range 0–2. Also sets the 0x0103 6/7 distance threshold |
| 0x0111 | PRESENCE_DETECT_SENSITIVITY | UINT8 | E→R | Y | Sensitivity. Stock range 0–3; the component uses 1–3 |
| 0x0113 | RESET_ABSENT_STATUS | BOOL | Both | Y | Forces the radar to declare the room empty: FW1 `FUN_00029180` (new `0x29228`) sets a flag that makes the next frame send 0x0103=1 and 0x0104=0. The radar also reports it back. Stock cloud writer `0x400e2ee8`; the component's **Reset Absence** button writes TRUE |
| 0x0122 | LEFT_RIGHT_REVERSE | UINT8 | E→R | Y | Mirror X. 0 = off, 1 = always, 2 = only when 0x0143 is SIDE_REV (4) or DOWN_TILT_REV (7) (FW1 `0x279e8`, FW3 `0x2dd50`). Stock range 0–2 (cloud writer `0x400e2e50`); FW1 stores it at cfg+0x510 (`FUN_00024ccc`, new `0x24d74`). The component sends 1 for `left_right_reverse: true` (it sent 2 before 2026-11-28, which did nothing on a normal mount) |
| 0x0170 | WALL_CORNER_POS | UINT8 | E→R | Y | Mount: 1=wall, 2=left corner, 3=right corner (stock range 0–3). Sets the radar's valid X/Y area (see [Coordinate System](#coordinate-system)) |

### Grid Maps

| SubID | Name | Type | Dir | Status | Description |
|-------|------|------|-----|--------|-------------|
| 0x0107 | EDGE_MAP | BLOB2 | E→R | Y | Detection boundary (40B grid). FW1 copies 40 bytes to cfg+0xa8 (`FUN_0001e54c`, new `0x1e5f4`) |
| 0x0109 | ENTRY_EXIT_MAP | BLOB2 | E↔R | Y | Enter/exit zones (40B grid, cfg+0xac, `FUN_0001ac80`, new `0x1ad28`). Tracks are created and dropped preferentially in these cells, and tracks born there get zone 0 (`FUN_00004b4c`, `FUN_00014638`). With no user grid the radar **learns entrances itself** (`FUN_0000ce58` / `FUN_00017a2c`) and sends them as an opcode-4 0x0109 BLOB2(40); status byte cfg+0xbb4 is 'e' for user-set, 'f' for learned. An all-zero 0x0109 write is ignored unless the previous grid was user-set. The component shows the learned grid on the card and never writes it back |
| 0x0110 | INTERFERENCE_MAP | BLOB2 | E→R | Y | Interference sources (40B grid, cfg+0xb0, `FUN_0001d960`, new `0x1da08`) |
| 0x0114 | ZONE_MAP | BLOB2 | E→R | Y | Zone area `[ID(1) + grid(40)]`, ID 1–30 (FW1 `FUN_0000c968`, new `0xca10`). **ID 0 deletes every zone and also clears the edge, entry/exit, interference and fall blind-zone grids** |
| 0x0151 | ZONE_SENSITIVITY | UINT16 | E→R | Y | Zone sensitivity `[ID<<8\|sens]` |
| 0x0152 | DETECT_ZONE_TYPE | UINT16 | E→R | N | Zone type `[ID<<8\|type]`, stored at cfg+0xae1+ID (FW1 `FUN_000239b4`, new `0x23a5c`). Type values unknown; the component doesn't send it |
| 0x0153 | ZONE_CLOSE_AWAY_ENABLE | UINT16 | E→R | Y | Zone close/away `[ID<<8\|en]`; en≠0 enables that zone's approach/leave 0x0115 events |
| 0x0202 | ZONE_ACTIVATION_LIST | BLOB2 | E→R | Y | 32 bytes indexed by zone ID: a zone whose byte is 0 is deleted (FW1 `FUN_00017ae0`, new `0x17b88`) |
| 0x0203 | SLEEP_STAGE | UINT8 | E→R | N | Sets the radar's sleep stage. Not a zone sync; the component no longer sends it (see [below](#sleep-stage-subid-0x0203)) |

### Auto-Calibration

| SubID | Name | Type | Dir | Status | Description |
|-------|------|------|-----|--------|-------------|
| 0x0125 | INTERFERENCE_AUTO_SET | BLOB2 | R→E | Y | Auto-detected interference grid |
| 0x0139 | INTERFERENCE_AUTO_ENABLE | BOOL | E→R | Y | Start interference auto-detect |
| 0x0149 | EDGE_AUTO_SET | BLOB2 | R→E | Y | Auto-detected edge grid |
| 0x0150 | EDGE_AUTO_ENABLE | BOOL | E→R | Y | Start edge auto-detect |
| 0x0160 | DELETE_FALSE_TARGETS | UINT8 | E→R | Y | Value is a **track ID 0–9** (stock range check `<10` in `0x400e272c`). FW1 `FUN_00027a44` → `FUN_00014590` (new `0x27aec` / `0x14638`) deletes that track if it qualifies as a false target. The component's button sends IDs 0–9 |

### Location Tracking

| SubID | Name | Type | Dir | Status | Description |
|-------|------|------|-----|--------|-------------|
| 0x0112 | LOCATION_REPORT_ENABLE | BOOL | E→R | Y | Enables the 0x0117 stream (FW1 cfg+0xb8, `FUN_00026b20`, new `0x26bc8`). Stock writer `0x400e4e7c` uses BOOL, range 0–1 |
| 0x0117 | LOCATION_TRACKING_DATA | BLOB2 | R→E | Y | Per-target position records, roughly every 5 radar frames (see [Location Tracking Data](#location-tracking-data-subid-0x0117)) |
| 0x0120 | ANGLE_SENSOR_DATA | UINT16 | E→R | Y | Accel angle, sent as a READ_RESPONSE to the radar's reverse read. Stock replies with **UINT16** (`0x400e5388`); the component replies with UINT8. FW1's handler (`FUN_00021d1c`, new `0x21dc4`) reads the low halfword, so both are equivalent for angles below 256 |
| 0x0143 | DEVICE_DIRECTION | UINT8 | E→R | Y | Orientation, READ_RESPONSE to the radar's reverse read (stock `0x400e5318`, UINT8) |

### People Counting

| SubID | Name | Type | Dir | Status | Description |
|-------|------|------|-----|--------|-------------|
| 0x0155 | PEOPLE_COUNTING | BLOB2(7B) | R→E | Y | `[ZoneID:1][Count:2 BE][Dwell:4 BE]`, big-endian inside the BLOB2. **Count is entries, not occupancy:** `FUN_0001670c` adds 1 each time a track enters the zone, and dwell adds 1 per person-frame. `FUN_000156cc` reports and then zeroes both, once per 12 000 frames (about 30 min, called from `0x8312`). Count is filled only when 0x0158=1; dwell (0.15 × frame count) only when 0x0172=1. **Dwell is not a fall indicator**: stock `radar_people_counting` (`0x400e04c4`) forwards it as dwell time. The component only logs it |
| 0x0158 | PEOPLE_COUNT_REPORT_ENABLE | BOOL | E→R | Y | Enables 0x0166 (new tracks since the last report) and the count field of 0x0155. Neither is a live count; the component sends FALSE. See [Report-enable attributes](#report-enable-attributes-0x0157--0x0158--0x0162--0x0163) |
| 0x0162 | PEOPLE_NUMBER_ENABLE | BOOL | E→R | Y | Enables 0x0164, 0x0165 and per-zone 0x0175 |
| 0x0163 | TARGET_TYPE_ENABLE | BOOL | E→R | Y | Pet / non-human filter. When TRUE, 0x0117 byte 11 carries a classification, byte 12 becomes 0xFF, and `FUN_00020a98` drops non-human tracks before the presence, zone and count logic. In mode 3 it forces PRESENCE_DETECT_SENSITIVITY to 3, and a later 0x0111 other than 3 is ACKed with status 1 (`FUN_00022770`), so send 0x0163 before 0x0111. The component always sends FALSE |
| 0x0164 | REALTIME_PEOPLE | UINT32 | R→E | Y | Live total person count (FW1 `FUN_00025318`, new `0x253c0`), sent on change at most every 8 frames while 0x0112=1. Needs 0x0162=1. The component's only source for `people_count` |
| 0x0165 | ONTIME_PEOPLE_NUMBER | UINT32 | R→E | Y | The most people seen over the last 400 frames (~60 s; window peak `DAT_08028adc`), sent on change (FW1 `FUN_0001f360`, new `0x1f408`). Needs 0x0162=1. Not a live count; logged only |
| 0x0166 | REALTIME_COUNT | UINT32 | R→E | Y | Real-time count (logged; FW1 `FUN_000252c0`, new `0x25368`). Needs 0x0158=1 |
| **0x0175** | **ZONE_PEOPLE_NUMBER** | **UINT16** | **R→E** | **Y** | **`[zone_id<<8\|count]`, the radar's own per-zone people count (FW1 `FUN_0001f360`). Needs 0x0162=1** |

### Posture / Activity

| SubID | Name | Type | Dir | Status | Description |
|-------|------|------|-----|--------|-------------|
| 0x0154 | TARGET_POSTURE | UINT16 | R→E | Y | `[track_id<<8\|posture]`, keyed by **track ID** (0–9), not zone ID (FW1 `FUN_000229d0`, new `0x22a78`, keys on target[0]; stock `0x400e0798` indexes by ID). The component maps the track to a zone through byte 13 of the latest 0x0117 record, so this needs the 0x0117 stream. Posture value names (0=none, 1=standing, 2=sitting, 3=lying) are **unverified**. Needs 0x0157=1 |
| 0x0157 | POSTURE_REPORT_ENABLE | BOOL | E→R | Y | Enables 0x0154 (FW1 cfg+0xb70, `FUN_0002496c`, new `0x24a14`) |
| 0x0172 | DWELL_TIME_ENABLE | BOOL | E→R | P | Enables the dwell field of 0x0155 (FW1 cfg+0xba0). BOOL in stock; the component sends UINT8, which the radar also accepts |
| 0x0173 | WALK_DISTANCE_ENABLE | BOOL | E→R | P | Enables 0x0174 (FW1 cfg+0xba1). BOOL in stock; the component sends UINT8, which the radar also accepts |
| 0x0174 | WALK_DISTANCE_ALL | UINT32 | R→E | Y | Walking distance in cm, every 12000 frames (FW1 `FUN_00025780`, new `0x25828`) |

### Fall Detection

Fall Detection mode selects FW2 at boot via `WORK_MODE=8` (SubID 0x0116).
FW2 is a distinct radar firmware image with a DSP-based fall-detection
algorithm.

| SubID | Name | Type | Dir | Status | Description |
|-------|------|------|-----|--------|-------------|
| 0x0121 | FALL_DETECTION_RESULT | UINT8 | R→E | Y | Fall event (0=clear, non-zero=fall). Emitted directly by FW2: `movw r1,#0x121` then send(op 5, UINT8, cfg+0x50c) at `fp2_radar_mss_fw2.bin` `0x0001db88`/`0x0001db92` (new `0x1dc20`/`0x1dc2a` in `FUN_0001dc08`; `fp2_radar_dsp.bin` old `0x1db78`). Stock routes it through registration entry `0x3ffb13b8` → `radar_fall_detection` `0x400e1e10` |
| 0x0123 | FALL_SENSITIVITY | UINT8 | E→R | Y | Sensitivity, **clamped 0..3** by stock (`bltui a10, 0x4` in cloud writer `0x400e2db8`). Default 1 per upstream captured trace. |
| 0x0179 | FALL_DELAY_TIME | UINT16 BE | E→R | Y | Delay before confirming fall. FW1 handler `0x00026200` (new `0x262a8`) decodes u16, stores to config+0x290; FW2 also handles it (`fp2_radar_dsp.bin` `FUN_0001d428`, new `0x1d4d0`). Stock **does** write it: cloud writer `cloud_fall_delay_time` `0x400e20e0`, ACK case in `0x400e1390` |
| 0x0180 | FALLDOWN_BLIND_ZONE | BLOB2(40B) | E→R | Y | Exclusion-zone grid. FW1 handler `0x0001da24` (new `0x1dacc`) memcmp's 40 bytes at config+0x1c, memcpy's if changed; FW2 handler `FUN_000156e0` (new `0x15788`). Same grid encoding as 0x0107/0x0109/0x0110. Stock writes it too: `cloud_falldown_blind_zone` `0x400de6e0` |
| 0x0124 | SOFT_RESET | any | E→R | N | **Radar soft reset.** FW1 `FUN_00025e04` ACKs, then writes 0xAD to 0xFFFFE11C (the same in FW2/FW3). Stock entry has no handler. Could replace the GPIO reset |
| 0x0134 | FALL_OVERTIME_REPORT_PERIOD | UINT32 | E→R | DEAD | Stock **does** have it: registration entry dt=UINT32, cloud writer `cloud_fall_overtime_report_period` `0x400e2d2c`, radar handler `0x400e11ac`, ACK case in `0x400e1390`. But the radar rejects it: the FW1 write dispatcher sends it to the unknown-SubID error path (`FUN_00009718` → `0x9BFC: movw r2, #0x59f; b 0x9db0`; new `FUN_000097c0`, `0x9ca4`, `0x9e58`) and so does FW2 (`fp2_radar_dsp.bin` `FUN_000049ac`, new `0x4a54`). The YAML option stays a no-op |
| 0x0135 | FALL_OVERTIME_DETECTION | UINT32 | R→E | N | Stock registers it as a UINT32 REPORT with a real handler, `radar_fall_overtime_det` `0x400df760`: it stores the value, ACKs, and forwards it to the cloud as resource `13.25.85` (a resource ID, not a version string). A `movw #0x135` search of the three MSS images found no emitter (the only hits are in BSS code), so it is PLAUSIBLY never sent; the component ignores it |
| 0x0136 | — | — | — | — | Null entry in the stock table (no handler). Not a fall event |

**Fall Detection vs Fall + Positioning:** both modes select FW2; the
driver differentiates via `LOCATION_REPORT_ENABLE` (0x0112):

- *Fall Detection* → `LOCATION_REPORT_ENABLE=0` (suppresses the 0x0117
  target stream; fall events only)
- *Fall + Positioning* → `LOCATION_REPORT_ENABLE=1` (fall events plus
  live target positions)

The driver writes LOCATION_REPORT_ENABLE **before** WORK_MODE so the
value is captured atomically in the radar's flash-save.

**Superseded claim (for historical context):** earlier documentation
stated that 0x0121 was "not sent by the radar" and that fall events
came through 0x0155 PEOPLE_COUNTING. The 2026-04-23 audit against
`fp2_radar_mss_fw2.bin` proved this wrong — FW2 emits 0x0121 directly.
(0x0155's last field is dwell time, not a fall flag.) An earlier version
of the 0x0121 row cited `0x3ffb13a0` → `0x400e5388`; that is the 0x0120
ANGLE_SENSOR_DATA entry.
The `radar_fall_detection` comment at stock ESP `0x400e1e10` threw
older RE sessions off because it was mis-bound to the `left_right_reverse`
ack format string. See `docs/06-changelog.md` 2026-04-23 entry for the
full audit trail.

### Sleep Monitoring

Sleep Monitoring mode selects FW3 (vital signs) at boot via
`WORK_MODE=9` (SubID 0x0116). FW3 is built from TI's
`capon3d_vitalsigns` + GTrack reference pipeline — distinct from FW1
Zone Detection and FW2 Fall Detection.

**Mode activation sequence** (handled by `set_operating_mode`):

1. Pre-stage sleep zone params (all sent BEFORE WORK_MODE so the
   flash-save captures them atomically):
   - `SLEEP_MOUNT_POSITION` (0x0168) — U8, 0=centered
   - `SLEEP_ZONE_SIZE` (0x0169) — **U32** (not BLOB2), packed
     `(width_cm<<16) | length_cm`. FW3 cold-init clamps 0 or −1 to
     the default 0x00c800c8 (200×200 cm).
   - `SLEEP_BED_HEIGHT` (0x0177) — U16 cm, FW3 clamps to 40 if >150
   - `OVERHEAD_HEIGHT` (0x0178) — U16 cm, FW3 clamps to 220 if
     outside [150, 400]
2. `SLEEP_REPORT_ENABLE` = 1 (BOOL, dtype 0x04). Note: this is a
   no-op inside FW3 — the handler only logs — but the stock SBL
   firmware-selector also treats a persisted `byte[4]==1` as a
   secondary FW3 trigger, so it's written for compatibility.
3. `WORK_MODE` (0x0116) = 9 — triggers flash save + radar restart
   into FW3.

**Driver caveat: `emulate_stock: true` is required.** Our default
post-boot init burst (15+ WRITEs) disrupts FW3's DSS GTrack track
allocation. Stock ESP emits zero UART WRITEs on radar-ready (verified
via Ghidra of stock `fp2_aqara_fw1.bin`); the `emulate_stock` flag
skips the burst in Sleep mode so FW3's DSS can cleanly initialise.
See `docs/04-esphome-component.md` → *Operating Modes* → *Sleep
Monitoring*. Note that the burst this was observed with also contained two
writes now known to be wrong: 0x0169 sent as BLOB2 (garbage zone size) and
a per-heartbeat 0x0203 (sleep stage overwritten every second). Both are
fixed. Whether `emulate_stock` is still required without them hasn't been
re-tested.

**GTrack velocity gate**: FW3's GTrack allocator requires centroid
radial velocity > 0.1 m/s to create a track. A person lying still
from outside the FOV won't be tracked. After WORK_MODE=9 the user
must walk into bed with deliberate motion. Once allocated the track
survives via `sleep2free=9000` frames (~10.5 min of stillness at FW3's 70 ms frame). Full
details in `docs/04-esphome-component.md`.

| SubID | Name | Type | Dir | Status | Description |
|-------|------|------|-----|--------|-------------|
| 0x0156 | SLEEP_REPORT_ENABLE | BOOL | E→R | Y | Written = 1 before WORK_MODE=9. **No-op inside FW3**. Stock's `radar_sw_version` (`0x400e4f28`) uses `sleep_report_enable == 1` as one of the conditions for its one-shot 0x0203 sleep-stage write. The FW1/FW3 READ handlers don't answer a READ_REQUEST for 0x0156 |
| 0x0159 | SLEEP_DATA | BLOB2(12B) | R→E | Y | **Primary vitals channel in FW3.** Direct u8 HR/BR — see layout below. |
| 0x0161 | SLEEP_STATE | UINT8 | R→E | Y | 0=awake, 1=light, 2=deep (no REM in FW3). |
| 0x0167 | SLEEP_PRESENCE | UINT8 | R→E | Y | Sleep-zone presence bit (binary_sensor). |
| 0x0168 | SLEEP_MOUNT_POSITION | UINT8 | E→R | Y | 0=centered; 1/2 shift bed region ±width/4 along X via FW3 `FUN_0002b760` (new `0x2b808`). Sent before WORK_MODE=9 in Sleep mode. |
| 0x0169 | SLEEP_ZONE_SIZE | UINT32 | E→R | Y | Packed `(width_cm<<16) \| length_cm`. Stock cloud handler `FUN_400e247c` writes it as **UINT32** (dtype 0x02) and only when both halves are non-zero. The component now sends UINT32 everywhere. Its init burst used to send BLOB2: the radar decoder (FW3 `FUN_0001d834`, new `0x1d8dc`) then puts the blob length and a data pointer where the value should be, so the handler (`FUN_00029f48`, new `0x29ff0`) stored a garbage size and marked it for flash save |
| 0x0171 | SLEEP_IN_OUT | UINT8 | R→E | Y | Sleep zone in/out flag. **Probably inverted (1 = out):** FW3 `FUN_00006d2c` forces it to 1 whenever the target count is 0 or Reset Absence is running, then sends it (`FUN_0002dfc4`). The component still treats 1 as "in" until this is confirmed on a device |
| 0x0176 | SLEEP_EVENT | UINT8 | R→E | Y | Sleep event type (logged; no dedicated sensor). |
| 0x0177 | SLEEP_BED_HEIGHT | UINT16 | E→R | Y | Bed/mattress height (cm). Sent before WORK_MODE=9. |
| 0x0178 | OVERHEAD_HEIGHT | UINT16 | E↔R | Y | Ceiling height (cm). Sent before WORK_MODE=9. FW2 also **measures it itself** (`FUN_00002350` → `FUN_0001c230`) and sends the result as a UINT16 REPORT, saving it to flash; our `overhead_height` write overrides it |

**SubID 0x0117 in FW3 (PLAUSIBLY position, not vitals):** FW3's
emitter (`FUN_00006c84`, new `0x6d2c`) also sends a 15-byte 0x0117
payload: `[count=1][track_id][X u16 BE][Y u16 BE, clamped ≥ 0][10 zero
bytes]`. X and Y are floats × 100.0 (scale literal at old `0x6fd0`, new `0x7078`).
Before scaling, X goes through FW3 `FUN_0002b760` (new `0x2b808`), which
mirrors it and shifts it by ±width/4 per SLEEP_MOUNT_POSITION. That is a
coordinate transform, so these fields are almost certainly the track's
**position in cm**, the same as FW1, and not HR×100 / BR×100 as earlier
versions of this doc said. Emission is gated on `config+0xb8 == 1`
(LOCATION_REPORT_ENABLE=1), a frame counter `+0x28 > 15`, and a non-zero
track count. The driver only logs these payloads in sleep mode and takes
HR/BR solely from 0x0159.

**Heart rate deviation** is not emitted by the radar on any SubID.
The driver derives it ESP-side as the rolling population standard
deviation over the last 10 valid HR readings from 0x0159 (~60 s at
the 6 s 0x0159 cadence). Reasonable HRV proxy; not clinical-grade.

### BLOB2 Byte Order

Typed protocol fields (UINT8, UINT16, UINT32) use **big-endian** byte order
in the UART payload. BLOB2 content has **no single byte order**: each
SubID defines its own layout, and the multi-byte fields checked so far are
**big-endian**:

- 0x0117: X, Y, speed and the 9–10 field are written high byte first by
  FW1 `FUN_00012f4c` (new `0x12ff4`).
- 0x0155: count and dwell are written high byte first by FW1
  `FUN_00015624` (new `0x156cc`), and stock `radar_people_counting`
  (`0x400e04c4`) reads them big-endian.
- 0x0159 holds only single-byte fields, so byte order doesn't matter.
  Stock `radar_sleep_data` (`0x400e47c4`) copies the 12 bytes raw.

An earlier version of this section said BLOB2 content is little-endian;
that was a generalisation from the 0x0159 `memcpy` and is wrong.

### Sleep Data (SubID 0x0159) — from FW3 vitals_hr_br_emitter

**12-byte BLOB2 payload. Direct u8 fields — NOT floats.** From
decompiling `vitals_hr_br_emitter @ fp2_radar_vitalsigns.bin:0x00006c84`
(new `0x6d2c`) and its emit call site at `0x0000701a` (new `0x70c2`),
with offsets populated from ctx struct `+0x85..+0x90`. The 2026-11 review
re-confirmed the 12-byte length and dtype 0x06 (`send(5, 0x159, 6, len=0xc)`)
but did not re-derive the per-byte offsets below; they come from the
earlier analysis plus on-device HR/BR readings.

| Offset | Field | Type | Unit | Description |
|--------|-------|------|------|-------------|
| 0 | `tid` | u8 | — | GTrack track ID (the allocated track emitting these vitals). |
| 1 | — | u8 | — | Reserved (0). |
| 2 | — | u8 | — | Reserved (0). |
| 3 | `HR_bpm` | **u8 direct** | bpm | Heart rate — no scaling. |
| 4 | — | u8 | — | Reserved (0). |
| 5 | `HR_conf` | u8 | 0–100 | Heart-rate confidence. Set to 100 when the frame's event byte (offset 11) is 0. |
| 6 | `BR_bpm` | **u8 direct** | br/min | Respiration rate — no scaling. |
| 7 | — | u8 | — | Reserved (0). |
| 8 | `BR_conf` | u8 | 0–100 | Respiration-rate confidence. Set to 100 when event==0. |
| 9 | `sleep_state_flag` | u8 | — | From struct offset `+0x23f0[idx]` (old import labelled it `DAT_000023f0`; it is base 0x08029698 + 0x23f0 = TCMB `0x0802ba88`). Semantics overlap with 0x0161 SLEEP_STATE. |
| 10 | `sleep_stage` | u8 | — | From struct offset `+0x23f4` (TCMB `0x0802ba8c`; old label `DAT_000023f4`). Related but distinct from sleep_state. |
| 11 | `event` | u8 | — | Event/param_8 byte; triggers the 0x0159 emission when state transitions occur. |

**Example frame** (hex payload bytes 5..16 after BLOB header):

```
0E 00 00 46 00 32 15 00 32 03 01 02
```

Decoded: `tid=14, HR=0x46=70 bpm, HR_conf=0x32=50, BR=0x15=21 br/min,
BR_conf=0x32=50, state=3, stage=1, event=2`.

Emit cadence is roughly every 6 seconds while a track is allocated.
`HR=0` / `BR=0` (with `conf=100`) is what FW3 sends during the FFT
warm-up window after track allocation — the driver treats zero as
"no valid reading yet" and publishes NaN.

**Superseded description (for historical context):** earlier
documentation described 0x0159 as "3–4× IEEE 754 float LE
(heartRate, breathRate, heartDev, breathingDev)". That was based on
debug-string grepping without reading the actual emit function. The
2026-04-22 decompile (see `docs/06-changelog.md`) proved it's direct
u8 fields. If you see raw payload bytes, they will NOT make sense as
IEEE-754 floats.

### Walking Distance (SubID 0x0174) — Confirmed

The UINT32 value is in **centimetres**. The stock firmware divides by the
constant 100.0 (confirmed at `Ram400d0ff4` = float 0x42C80000 = 100.0) to
produce metres.

### Previously Undocumented SubIDs (from handler table RE)

| SubID | Type | Dir | Description |
|-------|------|-----|-------------|
| 0x0113 | BOOL | Both | RESET_ABSENT_STATUS — see the Configuration table (resource `4.66.85`) |
| 0x0118 | any | R→E | Reserved (null handler) |
| 0x0119 | any | — | Reserved (null handler) |
| 0x0124 | any | — | Reserved (null handler) |
| 0x0126 | any | R→E | Reserved (null handler) |
| 0x0129 | any | E←R | Reverse-read request (unknown purpose) |
| 0x0130-0x0133 | any | — | Reserved (null handlers) |
| 0x0136-0x0137 | any | — | Reserved (null handlers) |
| 0x0140 | any | R→E | Report only (null handler) |

### Report-enable attributes (0x0157 / 0x0158 / 0x0162 / 0x0163)

These four BOOLs are **plain enables**: TRUE switches on extra reports.
An earlier version of this doc said they had "inverted semantics" and that
TRUE suppressed 0x0103/0x0104/0x0155. That is wrong for FW1 (Zone
Detection).

FW1 write handlers store each flag in the config block, and the
per-frame loop `FUN_00007f00` (new `0x7fa8`) checks them:

| SubID | Name | FW1 handler (old → new) | Flag | When TRUE, the radar emits |
|-------|------|-------------------------|------|----------------------------|
| `0x0157` | POSTURE_REPORT_ENABLE | `FUN_0002496c` → `0x24a14` | cfg+0xb70 | 0x0154 per-track posture (`FUN_000229d0`, new `0x22a78`) |
| `0x0158` | PEOPLE_COUNT_REPORT_ENABLE | `FUN_00023210` → `0x232b8` | cfg+0xb74 | 0x0166 realtime count (`FUN_000252c0`, new `0x25368`) and 0x0155 with its count field (`FUN_00015624`, new `0x156cc`) |
| `0x0162` | PEOPLE_NUMBER_ENABLE | `FUN_00023e68` → `0x23f10` | cfg+0xb80 | 0x0164 realtime total (`FUN_00025318`, new `0x253c0`); 0x0165 periodic total and per-zone 0x0175 (`FUN_0001f360`, new `0x1f408`) |
| `0x0163` | TARGET_TYPE_ENABLE | `FUN_000190bc` → `0x19164` | cfg+0xb81 | "AI target type": TRUE saves PRESENCE_DETECT_SENSITIVITY and forces it to 3, sending a READ_RESPONSE 0x0111=3 to the ESP; FALSE restores the saved value |

**None of the four gates 0x0103 or 0x0104.** Presence and motion come
from target-count transitions in the same loop (`FUN_00026830` /
`FUN_00026a10`, new `0x268d8` / `0x26ab8`) and from the proximity check
(`FUN_0001c18c`, new `0x1c234`). FW2 and FW3 have handlers with the same
log strings, but their gating was not traced.

**What the component sends now:**

| SubID | Value |
|-------|-------|
| 0x0157 | TRUE if any zone has a `posture` sensor |
| 0x0158 | always FALSE (zone counts come from the 0x0117 zone bytes) |
| 0x0162 | TRUE if the total `people_count` sensor exists |
| 0x0163 | always FALSE |

Setting `disable_extended_reports: true` in YAML forces all four FALSE,
which is the previous behaviour.

**History.** The upstream capture
(`hansihe/AqaraPresenceSensorFP2ReverseEngineering`,
`decoded_conf_zone.txt`) shows the Aqara app writing 0x0158/0x0162/0x0163 =
FALSE just before 0x0103/0x0104 reports start. That only shows that user's
app settings, not that FALSE is required. Commit `d7e8c9a` (2026-04-23)
observed 0x0103/0x0104 going silent while all four were TRUE and fixed it
by sending all FALSE. FW1 code doesn't support "TRUE suppresses presence".
The **suspected** cause is 0x0163's sensitivity override (forcing
sensitivity 3 and re-reporting 0x0111), which is why the component keeps
0x0163 FALSE. This still **needs confirmation on a device**. If presence
or motion goes quiet with extended reports on, try
`disable_extended_reports: true` first.

### Temperature

| SubID | Name | Type | Dir | Status | Description |
|-------|------|------|-----|--------|-------------|
| 0x0128 | TEMPERATURE | UINT16 | R→E | Y | Radar chip temperature. FW1 reports it periodically on its own (`FUN_00007f00` calls `FUN_0001bd14(5)`, new `0x1bdbc`), and the radar also answers a READ_REQUEST for it |
| 0x0138 | THERMO_EN | BOOL | E→R | N | **Thermograph (heat-map) switch**, not a temperature enable (FW1 `FUN_00026b64`, new `0x26c0c`, logs "Thermograph switch"; stock name `cloud_thermodynamic_chart_enable`). The component no longer writes it |
| 0x0141 | THERMO_DATA | BLOB2 | R→E | N | **Report-only** heat-map data (stock entry dt=BLOB2, opcodes REPORT only; `radar_thermodynamic_chart_data` `0x400e4988`). The FW1 write dispatcher rejects a WRITE of 0x0141. The component used to write 0x0141=1; it no longer does, and it doesn't decode the reports. That 0x0138=TRUE starts these reports is PLAUSIBLE, not traced |

*Dir: R→E = Radar to ESP32, E→R = ESP32 to Radar*

## Location Tracking Data (SubID 0x0117)

This is the richest data source, containing per-target tracking information.
Layout below is from the FW1 emitter `FUN_00012f4c` (new `0x12ff4`). FW1
sends it only while LOCATION_REPORT_ENABLE (cfg+0xb8) is 1, after more
than 4 frames or when the target count changes (`FUN_00007f00`).

### Payload Layout

```
[SubID 2B] [Type 0x06] [Len_H] [Len_L] [Count 1B] [Target0 14B] [Target1 14B] ...
```

- **Count** (byte 5 in payload): Number of tracked targets (uint8)
- **Targets**: Array of 14-byte target structures. BLOB2 length = 14 × count + 1

### Target Structure (14 bytes)

All multi-byte fields are big-endian. "t[n]" is byte n of the radar's
internal 0x21-byte target record.

| Offset | Field | Type | Unit | Description |
|--------|-------|------|------|-------------|
| 0 | Track ID | uint8 | — | GTrack track ID (t[0]); also the key of 0x0154 posture reports |
| 1-2 | X | int16 BE | **cm** | x_metres × 100.0 |
| 3-4 | Y | int16 BE | **cm** | y_metres × 100.0; clamped to ≥ 0 in work mode 3 |
| 5-6 | (Z) | — | — | **Always 0** in FW1 |
| 7-8 | Speed | int16 BE | cm/s | √(vx² + vy²) × 100: a magnitude, not a signed velocity |
| 9-10 | (unknown) | uint16 BE | — | t[0x19] / 196608.0. Earlier versions of this doc called it SNR; its meaning is unverified |
| 11 | Status | uint8 | — | t[0x1f]. 0 = normal; non-zero values are used by the radar's target filter (`FUN_000209f0`, new `0x20a98`). Exact meanings unverified |
| 12 | Posture | uint8 | — | t[0x1d], or 0xFF when byte 11 ≠ 0. Value names unverified |
| 13 | Zone ID | uint8 | — | t[0x1e], the zone the radar placed the target in (0 = none). The radar's per-zone counting uses the same field. Earlier versions of this doc called it "Active" |

The component records byte 13 for each track ID so it can attribute 0x0154
posture reports to a zone.

### Coordinate System

X and Y are in **centimetres** (float metres × 100.0, scale literal at FW1
old `0x13154`, new `0x131fc`). The radar's valid area depends on WALL_CORNER_POS (0x0170),
from FW1 bound functions `FUN_00028da0` / `FUN_000289c8` / `FUN_000289a8`
(new `0x28e48` / `0x28a70` / `0x28a50`):

| Mount (0x0170) | X range | Y range | Grid columns | Grid rows |
|----------------|---------|---------|--------------|-----------|
| 1 wall | −400 … +400 cm | 0 … 1000 cm | 0–15 | 0–19 |
| 2 left corner | −300 … +400 cm | 0 … 700 cm | 0–13 | 0–13 |
| 3 right corner | −400 … +300 cm | 0 … 700 cm | 2–15 | 0–13 |

- **Y axis**: distance out from the sensor; 0 = at the sensor.
- **X axis**: across the sensor face. Grid column 0 is the X = +400 cm side.
  Which physical side +X is (as seen from the sensor) wasn't verified.
- **Conversion**: `metres = raw / 100.0`. The old `raw / 800 × 7` formula was wrong.

## Startup Sequence

**Stock behaviour.** The stock ESP32 sends **zero WRITEs** when the radar
becomes ready. `boot_init_main` (`0x400de62c`) → `radar_ready_init_state`
(`0x400e6350`) only sets up state. After that, the stock firmware issues
lazy READ_REQUESTs for 0x0102 / 0x0116 / 0x0128 when its cached values are
zero (`lazy_read_and_publish_state` `0x400e5c50`, helpers
`0x400ded38` / `0x400ded7c` / `0x400dedc0`). Every other radar WRITE is a
forwarded cloud write. The radar keeps its own configuration in flash.

**Component sequence:**

1. ESP32 resets the radar via GPIO13 (NRESET low for 500 ms, then high,
   then a 1 s wait).
2. The radar sends heartbeat reports (`RADAR_SW_VERSION`).
3. **Init fires on the first heartbeat.** After a mode change, it waits
   until the WORK_MODE (0x0116) WRITE has been ACKed. Until then,
   heartbeats still come from the old firmware image; the next heartbeat
   after the ACK starts the new boot.
4. Init burst, in this order:
   1. Basic settings and report enables (skipped in Sleep mode when
      `emulate_stock: true`): monitor mode, L/R reverse, sensitivity,
      proximity, FALL_SENSITIVITY, the four report-enable BOOLs (see
      [Report-enable attributes](#report-enable-attributes-0x0157--0x0158--0x0162--0x0163)),
      LOCATION_REPORT_ENABLE, mount position, dwell/walking-distance enables,
      and the optional sleep/fall parameters. 0x0169 goes as UINT32.
   2. Grid maps: interference, entry/exit, edge (an empty grid if no
      `edge_grid` is configured).
   3. Zone maps with per-zone sensitivity.
   4. Zone activation list (0x0202).
   5. Per-zone close/away enable (0x0153).
   6. READ_REQUESTs for 0x0102, 0x0116, 0x0128 and 0x0101.
5. Each WRITE waits for its ACK (component policy: 500 ms timeout,
   3 attempts).
6. The ESP32 publishes initial state (all zones = no presence/motion).
7. **Re-init**: the whole burst is sent again on the first 0x0128
   temperature report of each radar boot, and 45 s after the first
   heartbeat of each radar boot. Both triggers re-arm on every radar reset
   or mode change.
8. Steady state: the radar sends reports; the ESP32 ACKs and processes them.

**No longer sent:**

- READs of 0x0112 / 0x0156. The FW1 and FW3 READ handlers (`FUN_0001044c`,
  new `0x104f4`; `FUN_000110d8`, new `0x11180`) don't support them, so they
  were never answered.
- WRITEs of 0x0203 (see [below](#sleep-stage-subid-0x0203)).
- WRITEs of THERMO_EN (0x0138) or 0x0141.

## Grid Maps

All grids are 40 bytes encoding a 20-row x 16-column bitmap of
**0.5 m × 0.5 m cells** (16 × 0.5 m = 8 m wide, 20 × 0.5 m = 10 m deep).

### Encoding

- Each row is 2 bytes, big-endian
- Bit 15 (MSB of first byte) = column 0 (the X = +400 cm side)
- Bit 0 (LSB of second byte) = column 15 (the X = −400 cm side)
- Row 0 is closest to the sensor

This matches the radar's lookup (FW1 `FUN_0001e494`, new `0x1e53c`):
`index = col + 16·row`, `bit = byte[index >> 3] >> (7 − (index & 7))`.

### Mapping Raw Coordinates to Grid

With X and Y in cm from 0x0117:

```
grid_col = floor(2 * (4 - x_m)) = floor((400 - raw_x) / 50)
grid_row = floor(2 * y_m)       = floor(raw_y / 50)
```

Then check the zone's grid bitmap:
```
row_val = (grid[row * 2] << 8) | grid[row * 2 + 1]
is_in_zone = (row_val & (1 << (15 - col))) != 0
```

The old `int((-raw_x + 400) / 800.0 * 14.0) + 2` formula assumed
57 cm cells and was wrong. The component's `is_target_in_zone_` and the
Lovelace card now use 50 cm cells.

Which cells can ever hold a target depends on the mount (see the table in
[Coordinate System](#coordinate-system)): wall = columns 0–15 × rows 0–19,
left corner = columns 0–13 × rows 0–13, right corner = columns 2–15 ×
rows 0–13.

### User-Facing Grid (14x14)

The user configures zones using a 14x14 ASCII grid. At codegen,
`user_grid_to_radar` places it on the radar grid with a **per-mount** column
offset (`GRID_COL_OFFSETS` in `__init__.py`):

| Mount | Column offset | User columns 0–13 → radar columns |
|-------|---------------|-----------------------------------|
| left corner | 0 | 0–13 (the whole valid area) |
| right corner | +2 | 2–15 (the whole valid area) |
| wall | +1 | 1–14 (centred, ±3.5 m; radar columns 0 and 15 aren't reachable) |

Rows map 1:1 (user rows 0–13 = radar rows 0–13 = 0–7 m). On a wall mount,
rows 14–19 (7–10 m) can't be reached from the grid. The same offset applies
to every user grid (zones, `edge_grid`, `exit_grid`, `interference_grid`,
`falldown_blind_zone`). The device reports it to the card as
`grid_col_offset`.

**Changed 2026-11-28.** The offset used to be +2 for every mount, which only
fitted right-corner mounts. On the default left-corner mount, user columns
12–13 were outside the field of view and radar columns 0–1 couldn't be
reached. Left-corner zone grids now sit two columns further left on the
radar, and wall-mount grids one column, so re-check zones drawn under the
old mapping against the card.

## Edge Grid (0x0107): Set Cells Are Excluded

**Cells set in the edge grid are cells the radar treats as room edge and
does not track targets in.** An edge grid with every cell set hides the
whole room. This was confirmed on a device on 2026-11-28 (wall mount, FW1,
zone mode):

| Edge grid | Result while people walked in front of the sensor |
|-----------|---------------------------------------------------|
| every cell set (the old "full-coverage" default, `0xFFFF` × 14 rows) | no targets at all for several minutes; no presence or motion reports |
| empty (all zero), sent at runtime | track allocated within seconds; presence (0x0104 = 1), motion (0x0103), zone presence (0x0142) and zone motion (0x0115) reported; the 0x0117 zone byte followed the target in and out of zone 1 |

Earlier captures were consistent with this: every target the radar
reported sat in cells the edge grid left clear.

If no `edge_grid` is specified, the component sends an **empty** edge grid.
That also clears any stale grid the radar kept in flash. **Clear Room
Boundaries** sends an empty grid too. Mark cells in `edge_grid` only for
areas you want ignored, such as space beyond a wall or a doorway into
another room. The radar's own auto-calibration (**Calibrate Room
Boundaries**, 0x0150 → 0x0149) returns a grid in the same format.

**Superseded.** Earlier versions of this section claimed:
- the radar sends no presence/motion reports unless an edge grid is
  configured;
- a "full-coverage" default should therefore be sent.

Both were wrong. The 2026-11-28 device test shows presence and motion with an
empty grid, and no tracking at all with a full one. The component sent full
coverage (columns 2–15) from April to November 2026; if your sensor showed
phantom targets near one side, latched presence or a people count stuck at 0,
that was the cause.

## Sleep Stage (SubID 0x0203)

Earlier versions of this doc called 0x0203 "ZONE_CONFIG_SYNC". It is not a
zone sync: on the radar it **sets the sleep stage**.

### Radar Side

- FW1: write dispatcher case 0x0203 → `FUN_0002790c` (new `0x279b4`). It
  logs `"Sleep Stage:%d"`, stores the value at `*(cfg+0xb78)+7` and sets a
  flag.
- FW3: write dispatcher `FUN_00009e80` (new `0x9f28`) → `FUN_0002dc74`
  (new `0x2dd1c`). It logs `"Sleep Stage:%d"`, stores the value at
  `*(cfg+0xb78)+7` and sets a flag at +0x1c.
- FW2 also has a 0x0203 case in its write dispatcher (`fp2_radar_dsp.bin`
  `FUN_0001e9d8`, new `0x1ea80`); not traced further.

### Stock Trigger (one-shot)

```
FUN_400e5f78   counts consecutive cloud-write results with status 3 (counter at
               0x3ffb6625, cleared by every radar ACK in ack_handler 0x400e1390);
               on the 3rd:
  └─ FUN_400e5ebc (PLAUSIBLY "radar_sensor_timeout_reset"): bumps an NVS
     counter, calls FUN_400e7694 (TX-queue reset), resets detection states
     to 0xFF and sets flag 0x3ffb6629 (Ram400d1480)
radar_sw_version() @ 0x400e4f28   next heartbeat with a non-zero version:
  if flag set: clear it, and if sleep_report_enable == 1 || work_mode == 9:
  └─ heartbeat_config_sync() @ 0x400decd4
       └─ uart_send_frame(WRITE) @ 0x400e7e20:
          [0x02 0x03][0x00 UINT8][state(Ram400d0e2c)+0x257]
```

So stock sends 0x0203 **once**, only after three consecutive failed writes
(status 3, PLAUSIBLY an ACK timeout, i.e. an unresponsive radar), and only
in sleep mode. It restores a sleep-stage value the ESP holds
at state+0x257. The code that writes state+0x257 wasn't found.

SubID 0x0203 has **no entry** in the handler registration table at
`0x3FFB1158`. SubID 0x0202 (ZONE_ACTIVATION_LIST) is also write-only with no
handler entry.

### Component

The component **no longer sends 0x0203**. It used to write 0 at init and
then an incrementing counter on every heartbeat in sleep mode, which
overwrote FW3's sleep-stage field about once a second.

## Handler Function Name Table (from RE)

Extracted from DROM at `3f409d80 - 3f40a6b0`. Each SubID has two handler
functions in the stock firmware:
- `radar_*` — processes data from the radar locally (HomeKit, sensor updates)
- `cloud_*` — handles the Aqara cloud attribute. For configuration SubIDs this
  is the **writer** that sends the WRITE to the radar; a cloud read with no
  value sends a READ_REQUEST instead.

The names are stored in the same order as the registration table, so they
are matched to SubIDs by position. The `radar_*` / `cloud_*` function
pointers themselves are in the table (offsets +0x08 / +0x0C).

| SubID | radar_ handler | cloud_ handler |
|-------|---------------|----------------|
| 0x0101 | `radar_hw_version` | — |
| 0x0102 | `radar_sw_version` | — |
| 0x0103 | `radar_motion_detection` | `cloud_motion_detection` |
| 0x0104 | `radar_presence_detection` | `cloud_presence_detection` |
| 0x0105 | — | `cloud_monitor_mode` |
| 0x0106 | — | `cloud_closing_setting` |
| 0x0107 | — | `cloud_edge_lable` |
| 0x0109 | — | `cloud_import_export_lable` |
| 0x0110 | — | `cloud_interference_source` |
| 0x0111 | — | `cloud_presence_detection_sensitivity` |
| 0x0112 | — | `cloud_location_report_enable` |
| 0x0113 | — | `cloud_reset_absent_status` |
| 0x0114 | `radar_zone_map` | `cloud_detect_zone_setting` |
| 0x0115 | `radar_detect_zone_motion` | `cloud_detect_zone_motion` |
| 0x0116 | — | `cloud_work_mode` |
| 0x0117 | `radar_location_track_data` | `cloud_location_track_data` |
| 0x0120 | `radar_angle_sensor_data` | — |
| 0x0121 | `radar_fall_detection` | `cloud_fall_detection` |
| 0x0122 | — | `cloud_left_right_reverse` |
| 0x0123 | — | `cloud_fall_detection_sensitivity` |
| 0x0125 | `radar_interference_auto_setting` | — |
| 0x0128 | `radar_temperature` | `cloud_temperature` |
| 0x0134 | — | `cloud_fall_overtime_report_period` |
| 0x0135 | `radar_fall_overtime_detection` | `cloud_fall_overtime_detection` |
| 0x0138 | — | `cloud_thermodynamic_chart_enable` |
| 0x0139 | — | `cloud_interference_auto_enable` |
| 0x0141 | `radar_thermodynamic_chart_data` | `cloud_thermodynamic_chart_data` |
| 0x0142 | `radar_detect_zone_presence` | `cloud_detect_zone_presence` |
| 0x0143 | `radar_device_direction` | — |
| 0x0149 | `radar_edge_auto_setting` | — |
| 0x0150 | — | `cloud_edge_auto_enable` |
| 0x0151 | — | `cloud_detect_zone_sensitivity` |
| 0x0152 | — | `cloud_detect_zone_type` |
| 0x0153 | — | `cloud_detect_zone_close_away_enalbe` |
| 0x0154 | `radar_target_posture` | `cloud_target_posture` |
| 0x0155 | `radar_people_counting` | `cloud_people_counting` |
| 0x0156 | — | `cloud_sleep_report_enable` |
| 0x0157 | — | `cloud_posture_report_enable` |
| 0x0158 | — | `cloud_people_counting_report_enable` |
| 0x0159 | `radar_sleep_data` | `cloud_sleep_data` |
| 0x0160 | — | `cloud_delete_false_target` |
| 0x0161 | `radar_sleep_state` | `cloud_sleep_state` |
| 0x0162 | — | `cloud_people_number_enable` |
| 0x0163 | — | `cloud_target_type_enable` |
| 0x0164 | `radar_realtime_people_number` | `cloud_realtime_people_number` |
| 0x0165 | `radar_ontime_people_number` | `cloud_ontime_people_number` |
| 0x0166 | `radar_realtime_people_counting` | `cloud_realtime_people_counting` |
| 0x0167 | `radar_sleep_presence` | `cloud_sleep_presence` |
| 0x0168 | — | `cloud_sleep_zone_mount_position` |
| 0x0169 | — | `cloud_sleep_zone_size` |
| 0x0170 | — | `cloud_wall_corner_mount_position` |
| 0x0171 | `radar_sleep_inout_state` | `cloud_sleep_inout_state` |
| 0x0172 | — | `cloud_dwell_time_enable` |
| 0x0173 | — | `cloud_walking_distance_enable` |
| 0x0174 | `radar_walking_distance_all` | `cloud_walking_distance_all` |
| 0x0176 | `radar_sleep_event` | `cloud_sleep_event` |
| 0x0175 | `radar_zone_people_number` | `cloud_zone_people_number` |
| 0x0177 | — | `cloud_sleep_bed_height` (`0x400e2218`) |
| 0x0178 | — | `cloud_overhead_height` (`0x400e217c`) |
| 0x0179 | — | `cloud_fall_delay_time` (`0x400e20e0`) |
| 0x0180 | — | `cloud_falldown_blind_zone` (`0x400de6e0`) |
| 0x0201 | `radar_debug_log_report` | — |

### Cloud-Only Attributes (from RE)

These attributes have stock cloud handlers but no radar SubID. Their
registration entries have SubID 0:

| Handler Name | Description |
|---|---|
| `cloud_disturbance_enable` | Disturbance suppression toggle |
| `cloud_disturbance_time_setting` | Disturbance suppression timing |
| `cloud_interface_ctrl_report` | Interface control reporting (meaning unknown) |

Earlier versions of this list also included `cloud_sleep_bed_height`,
`cloud_overhead_height`, `cloud_fall_delay_time`,
`cloud_falldown_blind_zone` and `cloud_reset_absent_status`. Those are the
cloud writers for SubIDs 0x0177, 0x0178, 0x0179, 0x0180 and 0x0113, and
stock does send them to the radar.

### Native Per-Zone People Counting (SubID 0x0175)

The radar natively supports per-zone person counting via SubID **0x0175**
(`radar_zone_people_number`). Payload format: **UINT16** where
`high byte = zone ID`, `low byte = people count in that zone`. This is the
same format as zone presence (0x0142). Target posture (0x0154) looks the
same but its high byte is a **track ID**, not a zone ID.

FW1 emits 0x0175 from `FUN_0001f360` (new `0x1f408`), only while
PEOPLE_NUMBER_ENABLE (0x0162) is TRUE.

**Status: Implemented.** The ESPHome component handles 0x0175 reports
directly and enables 0x0162 when any `zone_people_count` sensor exists. The
position-based fallback that would derive counts from 0x0117 is present in
the code but disabled.

### Handler Registration Table Structure (from RE)

The stock firmware's SubID dispatch uses a registration table at DRAM
`0x3FFB1158` with 139 entries, each 32 bytes:

```c
struct handler_entry {          // 32 bytes per entry
    uint16_t sub_id;            // +0x00: SubID
    uint8_t  data_type;         // +0x02: expected type (7 = any)
    uint8_t  padding;           // +0x03
    uint32_t user_data;         // +0x04: context passed to handler
    void    *handler_func;      // +0x08: radar handler function
    void    *cloud_func;        // +0x0C: cloud relay function
    uint8_t  reserved[8];       // +0x10 - +0x17
    uint8_t  allowed_opcodes[5];// +0x18 - +0x1C: which opcodes trigger this
};
```

`user_data` points to the entry's Aqara cloud **resource ID** string (for
example `"3.51.85"` for 0x0104, `"4.66.85"` for 0x0113, `"13.25.85"` for
0x0135).

The dispatcher at `FUN_400de81c` handles opcodes 0x01/0x02/0x04/0x05 (ACKs go
straight to `ack_handler` `0x400e1390`). It iterates all 139 entries,
matching on SubID and allowed opcode. If the data type doesn't match (and
isn't 7/any), it sends an ACK with status 1 (`0x400de7f4(subid, 1, seq)`)
instead of calling the handler. Handlers ACK with status 0 themselves.

## Aqara Resource ID Strings ("3.x.85")

The strings at DROM `3f40a6f4` (`3.1.85, 3.2.85, 3.3.85, …`) are **Aqara
cloud resource IDs** (PLAUSIBLY the per-zone presence resources;
0x0142's own ID is "3.0.85"). They are not a radar-firmware
version compatibility table, as earlier versions of this doc said. Other
resource IDs in the same scheme are the registration-table `user_data`
strings above. "4.66.85" is the resource ID of 0x0113, not the ESP32
firmware version. The ESP32 app_desc version is `b48ac7fc-dirty`, built
Jul 8 2025.
