# UART protocol

The protocol between the FP2's ESP32 and its TI IWR6843AOP radar: framing,
opcodes, data types, startup and every known SubID. It is for anyone changing
the component or checking a claim against the firmware.

Status labels: CONFIRMED (read in the firmware or seen on a device), LIKELY,
UNVERIFIED, OPEN (needs a device test). FW1/FW2/FW3 addresses are real load
addresses in the `fw1_mode3_mss`, `fw2_mode8_mss` and `fw3_mode9_mss` Ghidra
programs ([radar-address-map.md](radar-address-map.md) converts older ones);
`0x400…` and `0x3f…` addresses are in the stock ESP32 app
([reverse-engineering.md](reverse-engineering.md)).

## Link

ESP32 TX is GPIO19, RX is GPIO18, and GPIO13 drives the radar's NRESET
(active low). The component runs at 890,000 baud; stock sets UART2 to 921,600
(`0x400e77c0`). Both work. The protocol is Aqara's own, not TI's TLV demo
format, and either side can send at any time. Board details are in
[hardware.md](hardware.md).

## Frame format

```
byte   0     1      2      3    4       5      6      7       8 … 7+N   8+N    9+N
field  Sync  Ver_H  Ver_L  Seq  OpCode  Len_H  Len_L  HCheck  Payload   CRC_L  CRC_H
       0x55  0x00   0x01
```

| Field | Bytes | Meaning |
|-------|-------|---------|
| Sync, Version | 1, 2 | `0x55`, then `0x0001` |
| Seq | 1 | Sender's rolling counter, 0–255 (see [Sequence numbers](#sequence-numbers)) |
| OpCode | 1 | See [Opcodes](#opcodes) |
| Length | 2 | Payload length N, big-endian |
| HCheck | 1 | `~(sum(frame[0:7]) - 1) & 0xFF` |
| Payload | N | `[SubID][DataType][Value]`, or `[SubID]` alone in a read request |
| CRC | 2 | CRC-16/MODBUS (poly 0xA001 reflected, init 0xFFFF) over bytes 0 … 7+N, low byte first |

```
header                   payload      CRC     (examples)
55 00 01 05 02 00 04 9F  01 22 00 01  B2 2C   ESP WRITE   0x0122 = UINT8 1
55 00 01 2A 05 00 04 77  01 04 00 01  AA 27   radar REPORT 0x0104 = UINT8 1
55 00 01 2A 03 00 04 79  01 04 00 00  82 0C   ESP ACK of that report, status 0
55 00 01 07 01 00 02 A0  01 43        94 70   radar READ_REQUEST 0x0143
55 00 01 07 04 00 04 9B  01 43 00 03  0A B9   ESP READ_RESPONSE 0x0143 = 3 (SIDE)
```

The component's parser resyncs on the next `0x55` after a bad version and
gives up a partial frame after 50 ms of silence. When it gives up a frame, or
HCheck or CRC is wrong, it parses the bytes behind that header again: a frame
that lost bytes has swallowed the start of the next one.

### Sequence numbers

Each side counts its own WRITE, READ_REQUEST and REPORT frames. The ESP
echoes the received frame's seq in its ACK and READ_RESPONSE (stock `send_ack`
`0x400de7f4`, frame builder `0x400e7e20`; the component does the same). The
radar does **not** echo the ESP's seq in its ACKs, and its READ_RESPONSEs
always carry seq 4 (`0x19658`; both CONFIRMED on a device), so match them by
SubID, as the component does.

## Opcodes

| Value | Name | Sent by | Payload | Stock handler |
|-------|------|---------|---------|---------------|
| 0x01 | READ_REQUEST | both | `[SubID]`, exactly 2 bytes; stock RX (`0x400e7c80`) rejects other lengths | `0x400de904` |
| 0x02 | WRITE | ESP | `[SubID][Type][Value]` | `0x400de8f0` |
| 0x03 | ACK | both | `[SubID][0x00][status]` | `0x400e1390` |
| 0x04 | READ_RESPONSE | both | `[SubID][Type][Value]` | `0x400de8dc` |
| 0x05 | REPORT | radar | `[SubID][Type][Value]` | `0x400de8c8` |

Stock's opcode table is at DROM `0x3f40a6cc`. Only WRITE and REPORT expect an
ACK. The radar does nothing with the ACK of a REPORT (`0x12242` is empty) and
keeps no copy, so a lost REPORT is never sent again (CONFIRMED). Some data
arrives as a READ_RESPONSE (the learned 0x0109 grid, 0x0111 after 0x0163). The
component uses 0x0109 and 0x0128 from a READ_RESPONSE like a REPORT, and only
logs the others (`[READBACK]`).

## ACKs

- Payload `[SubID H][SubID L][0x00][status]`, 4 bytes. The radar's decoder
  rejects anything shorter.
- **Status 0 means "received", not "applied".** The radar sets status 1 only
  when its handler returns non-zero: a rejected 0x0111, a zone ID above 30, a
  flash error. An unknown SubID still gets status 0 (FW1 write dispatcher
  `0x97c0`, `0x28f44`).
- Stock's dispatcher (`0x400de81c`) ACKs status 1 on a data-type mismatch
  with its registration table; its handlers ACK status 0 themselves.
- The ESP ACKs every REPORT except the 0x0102 heartbeat, in every mode.
- No protocol-level retries: stock only spaces WRITEs ≥ 50 ms apart
  (`0x400e76c0`, timer `0x400e7544`), and the radar's TX path (FW1 `0x19638`)
  doesn't retry.
- **A missing ACK doesn't mean a failed WRITE.** The radar acts first and
  answers after. If its frame task is sending at that moment, the UART driver
  refuses the ACK or READ_RESPONSE, and nothing checks for that (`0x229f8`,
  `0x29300`). Send it again.
- Component policy: one WRITE in flight, 500 ms ACK timeout, 3 attempts. ACKs
  and READ_RESPONSEs are sent at once, outside the queue.

## Payload and data types

| Value | Type | Value bytes | Notes |
|-------|------|-------------|-------|
| 0x00 | UINT8 | 1 | |
| 0x01 | UINT16 | 2 | big-endian |
| 0x02 | UINT32 | 4 | big-endian |
| 0x03 | VOID | 0 | The radar's decoders reject it (`data_type %x false`). Unused. |
| 0x04 | BOOL | 1 | 0 or 1 |
| 0x05 | STRING | 2 + N | `[Len_H][Len_L][chars]` (stock marshaller `0x400e7ad0`) |
| 0x06 | BLOB2 | 2 + N | `[Len_H][Len_L][bytes]` |

The SubID is 2 bytes, big-endian. Stock's registration table also uses type 7
for "any". Send each SubID with
the type in the tables below. The radar tolerates some substitutes (UINT8 for
BOOL on 0x0172/0x0173) but not all: 0x0169 sent as BLOB2 made FW3 store a
garbage zone size.

**BLOB2 byte order.** BLOB2 content has no single rule; each SubID defines its
layout. Every multi-byte field checked so far is big-endian: 0x0117 (FW1
`0x12ff4`) and 0x0155 (FW1 `0x156cc`; stock `radar_people_counting`
`0x400e04c4` reads it big-endian). 0x0159 holds only single bytes (stock
`0x400e47c4` copies its 12 bytes raw).

## Reverse reads

The radar sends READ_REQUESTs to ask the ESP for accelerometer data. The ESP
answers with a READ_RESPONSE that echoes the seq.

| SubID | Radar asks for | Reply |
|-------|----------------|-------|
| 0x0143 DEVICE_DIRECTION | Orientation | UINT8, values below (stock `0x400e5318`) |
| 0x0120 ANGLE_SENSOR_DATA | Tilt angle | Stock sends UINT16 (`0x400e5388`), the component UINT8. FW1 (`0x21dc4`) reads the low halfword, so both work below 256. |

At boot (FW1 `0xa500`) the radar asks once for 0x0120 and once for 0x0143,
then starts. It asks for 0x0143 again every 240 frames (450 in FW3). It never
asks for 0x0120 again, so tilt compensation stays 0 if that first read goes
unanswered (CONFIRMED). It turns the elevation of every point by 90° minus the
answer (FW1 `0x25c74`), so an answer of 0 would tip a wall-mounted sensor's
view over by 90° until the next radar start. Without a reading the component
answers 90. What the tilt does to positions: [Coordinates](#coordinates).

Orientation values: 0 UP, 1 UP_TILT, 2 UP_TILT_REV, 3 SIDE, 4 SIDE_REV,
5 DOWN, 6 DOWN_TILT, 7 DOWN_TILT_REV, 8 INVALID. A wall mount should read
SIDE. A face-down unit reads DOWN, which confuses the radar's geometry. Stock
holds the last valid orientation for up to 30 invalid samples (`acc_data_deal`
`0x400e85a8`); any valid sample resets the count.

## SubID reference

Dir: R→E radar to ESP, E→R ESP to radar, E↔R both. Types come from stock's
registration table (`0x3ffb1158`) unless noted; "stock range" is the check in
the stock cloud writer.

### System and service

| SubID | Name | Type | Dir | Meaning | Notes / evidence |
|-------|------|------|-----|---------|------------------|
| 0x0101 | HW_VERSION | UINT8 | R→E | Radar hardware version | FW1 answers a READ (`0x104f4` → `0x26b40`). The component reads it at init and only logs the reply (`[READBACK]`); a 0x0101 REPORT adds `(HW:n)` to the version text. |
| 0x0102 | RADAR_SW_VERSION | UINT8 | R→E | Firmware build number; also the heartbeat | FW1 sends it every 8 frames (`0x7fa8`), FW2 every 10, FW3 every 15 whatever the bed state (`0x6d66`). Not ACKed. Stock resets the radar when none arrives in a 5 s tick (`0x400e6078`); the component after 60 s of silence. |
| 0x0124 | SOFT_RESET | any | E→R | Restarts the radar | FW1 `0x25e04` ACKs, then writes 0xAD to 0xFFFFE11C; FW2 and FW3 do the same (CONFIRMED). No stock handler. The component doesn't send it. |
| 0x0127 | OTA_SET_FLAG | BOOL | E→R | Starts a radar firmware update | FW1 `0x1dd18` sets boot-parameter bytes 1 and 5 to 1. Stock writer `0x400e6e8c`. See [radar-ota.md](radar-ota.md). |
| 0x0201 | DEBUG_LOG | STRING | R→E | Radar debug text | FW1 sends flash errors and `ImportStatus:n`, the state of the entrance grid (cfg+0xbb4) after a WRITE of 0x0109. FW2 also has `begin uid:… x:… y:… zid:…` and `end uid:…`. Logged when `debug_mode` is on, and published to `debug_log` when configured (trailing NUL bytes stripped). |
| 0x0901 | TRACE_OUTPUT | UINT8 | E→R | Where the radar's debug output goes | FW1 `0x27510` → `0x1d2f4` stores the mode; FW3 `0x2d660` is the same. The radar's `printf` (`0x254c8`) writes nothing for 0, to UART instance 0 for 1 (the ESP link; build 100 prints whole lines between its frames), and to the logging UART (instance 1, opened by `0x1b434`) for 2. Boot (`0xa500`) sets 2. Only at 1, a task (`0x1b818`) also streams point-cloud and target records (magic `0xE1E2E3E4`, `0xEEEEEEEE`) to the logging UART ([how to get them](radar-modding.md#raw-points-from-the-stock-firmware)). Where that UART's TX pin comes out is OPEN. **While it is 1 the radar sends no reports**: no heartbeat, presence, zones or people, and saves nothing to its flash ([why, and how the component gets both](#radar-debug-text-0x0901)). |
| 0x0302–0x0306 READ | (production test) | — | E→R | **Never read these on a working unit** | READs of 0x0302, 0x0303 and 0x0305 (flash ID, radar ID, calibration result) set cfg+0x587 = 1 (FW1 `0x25d14`, `0x269ec`, `0x1ea40`; the same in FW3). The radar then stops sending 0x0102 and 0x0128. 0x0306 (`0x1e484`) also sets test mode 2 and forces sensitivity 3 on the DSS. The flag is in the flash-saved config block, but the boot code clears it (`0x2924`). |
| 0x0301–0x030A WRITE | (production test) | — | E→R | **Never send these** | FW1 dispatcher `0x97c0`, FW3 `0x9f28`, the same in both. 0x0301 (`0x26964`, FW3 `0x2c850`) only enters test mode (cfg+0x587 = 1). **0x0304** (`0x19f6c`, FW3 `0x2a87c`) enters test mode, re-measures the RX phase calibration and, if that succeeds, saves it to the radar's flash (`0x21310`); it then reports 0x0305 = 0 and soft-resets. It can overwrite the factory phase calibration. 0x0308 (`0x262f4`) sets the phase-calibration position and saves the config block; 0x0309 (`0x1ef38`) loads six test target positions (int16 ÷ 100); 0x030A (`0x295e4`) enters test mode. 0x0302, 0x0303, 0x0305 and 0x0306 have no WRITE handler. CONFIRMED (code). |
| 0x0307 | FACTORY_RESET | BOOL | E→R | Radar factory reset | FW1 `0x13424` erases config sectors 0x31000–0x35000 and sets the boot parameters to mode 3, sleep off. Stock sends BOOL 1 from its factory-reset path (`0x400dc468` → `0x400e6244`), LIKELY 10 button presses. |

Stock also registers these with no handler: 0x0118 (REPORT), 0x0119, 0x0126
(READ_RESPONSE, REPORT), 0x0129 (reverse read), 0x0130–0x0133, 0x0137 and
0x0140 (ACK, REPORT). The FW1 and FW3 WRITE dispatchers have no handler for
0x0126 either; they log an error.

### Presence and motion reports

| SubID | Name | Type | Dir | Meaning | Notes / evidence |
|-------|------|------|-----|---------|------------------|
| 0x0103 | MOTION_DETECT | UINT8 | R→E | Global movement event | FW1 sends 0 when targets appear and 1 when all are gone (`0x268d8`). While targets are present it sends 6 when one comes nearer than the closing distance (3 m minus CLOSING_SETTING, cfg+0xa4) and 7 when it is 1 m beyond that distance again (`0x1c234`). With 0x0105 = 1 it also sends 2 or 4 (someone appeared at x > 0 or x < 0) and 5 or 3 (the last one was lost at x > 0 or x < 0), each followed by the plain 0 or 1. Stock (`0x400e1ff4`) and the component treat {0, 2, 4, 6, 7} as active; `proximity_event` maps them to `present`, `none`, `motion`, `approaching` and `receding`. |
| 0x0104 | PRESENCE_DETECT | UINT8 | R→E | Global presence: 0 empty, 1 occupied | FW1 `0x26ab8`, on target-count changes. FW1 sends no 0x0117 for an empty room, so the component clears the target list on 0x0104 = 0 (LIKELY). FW1 answers a READ of it, see below. |
| 0x0115 | DETECT_ZONE_MOTION | UINT16 | R→E | `[zone << 8 \| state]` | Sent with 0x0142 (FW1 `0xf2c0`). Entering: 0x01, 0x0142 = 1, then 0x04 (0x10 comes before them when approach reports are on for the zone). Last person leaving: 0x02, 0x0142 = 0, then 0x08. **0x10 / 0x20 are proximity events, not occupancy:** a target entered or left the zone's approach area, the zone plus a margin of 2 × cfg+0xa4 cells (cfg+0xa4 defaults to 2, so about 2 m), built when the zone is written (`0xfefc`). They fire outside the zone and need 0x0153. CONFIRMED for FW1 on builds 99 and 100: the codes are a `.data` table at `0x08028b28`, decoded from the TI init image ([reverse-engineering.md](reverse-engineering.md#analysis-tips)). FW2 (`0x9048`) is the same code with its own table; its codes are LIKELY the same. Stock (`0x400e1ec8`) forwards the raw value and rejects zone 0. The component treats 0x01 and 0x04 as motion, 0x02 and 0x08 as none, and routes 0x10 / 0x20 to that zone's optional `zone_approach` binary sensor. |
| 0x0142 | ZONE_PRESENCE | UINT16 | R→E | `[zone << 8 \| 0 or 1]` | FW1 `0xf2c0`, for every zone that contains a person. A zone stays on for at least 8 frames (1.2 s). |

FW1 sends these four once per change and never repeats them, so a frame lost
on the UART would leave presence wrong until the next change. It answers a
READ of 0x0104 with the live state (`0x104f4` → `0x26ab8`, the variable the
report carries; sequence number 4) and doesn't answer a READ of 0x0103, 0x0115
or 0x0142 (CONFIRMED in the code of build 99; seen on a device for all but
0x0115, 2026-12-30). In Zone Detection the component therefore:

- reads 0x0104 after every heartbeat. When the answer differs from the last
  report, it does what the lost 0x0103 and 0x0104 would have done, and logs a
  warning.
- compares each zone's presence with the [target records](#target-records-0x0117).
  A person is in a zone when byte 13 names it. Byte 13 holds only the first of
  overlapping zones, while FW1 sends 0x0142 for each (`0xf2c0` tests the
  position against every grid, and never reads byte 13), so for the others the
  record's position is looked up in the zone's grid. FW1 can hold a zone for 8
  frames after a short visit, so only a contradiction that lasts 3 s counts as
  a lost 0x0142. With the pet filter on, a target without a class (byte 11 =
  0xFF) decides nothing: FW1 counts it only if it was a person before
  (`0x20a98`), and the record doesn't show that.

FW3 sends 0x0103, 0x0104 and 0x0128 only in reply to a READ (`0x2c960`,
`0x1f9e8`, reached only from READ handler `0x11180`). In Sleep Monitoring,
presence comes from 0x0167, 0x0171, 0x0159 and 0x0117 (CONFIRMED).

### Mode and detection settings

| SubID | Name | Type | Dir | Meaning | Notes / evidence |
|-------|------|------|-----|---------|------------------|
| 0x0116 | WORK_MODE | UINT8 | E↔R | Radar image: 3 Zone Detection (FW1), 8 Fall (FW2), 9 Sleep (FW3) | The radar ACKs, saves the mode in its boot parameters and restarts into that image ([firmware.md](firmware.md)). Stock `cloud_work_mode` (`0x400e4cb8`) sends 3, 5, 8 or 9 (cloud 1 becomes 3). Stock and FW1 (`0x13e44`) accept 5. `lazy_read_and_publish_state` (`0x400e5c50`) flags mode 3 on a face-down unit and mode 5 otherwise, so 5 is LIKELY a ceiling-mount zone mode. The component doesn't use 5. |
| 0x0105 | MONITOR_MODE | UINT8 | E→R | Detection direction: 0 default, 1 left/right | Stock range 0–1. The component sends 0. |
| 0x0106 | CLOSING_SETTING | UINT8 | E→R | Proximity: 0 far, 1 medium, 2 close | Stock range 0–2. Sets the 0x0103 6/7 distance. The component sends 1. |
| 0x0111 | PRESENCE_DETECT_SENSITIVITY | UINT8 | E→R | Global sensitivity | Stock range 0–3; the component sends 1–3. In mode 3 with 0x0163 = 1, any value other than 3 gets status 1 (`0x22770`) and the sensitivity stays 3. FW1 passes it only to the DSS (`0x22668`, message `0xfeed0006`): it changes how many points are detected, not the tracker ([firmware.md](firmware.md#fw1-tracking-zone-detection)). |
| 0x0122 | LEFT_RIGHT_REVERSE | UINT8 | E→R | Mirror X: 0 off, 1 always, 2 only when 0x0143 is SIDE_REV (4) or DOWN_TILT_REV (7) | CONFIRMED (FW1 `0x279e8`, FW3 `0x2dd50`). Stock range 0–2 (`0x400e2e50`). FW1 stores it at cfg+0x510 (`0x24d74`). The component sends 1 for `left_right_reverse: true`. Applies at runtime: written while running (2026-11-30, FW1, wall mount), the radar started a new track and the person's position flipped left to right on the card. |
| 0x0170 | WALL_CORNER_POS | UINT8 | E→R | Mount: 1 wall, 2 left corner, 3 right corner | Stock range 0–3. Sets the valid area ([Coordinates](#coordinates)). A stock cloud setting (`cloud_wall_corner_mount_position`), so the stock firmware changes it at runtime. The component sends it at runtime too (2026-11-30); that the radar applies it then is not yet confirmed. |

### Grids and zones

| SubID | Name | Type | Dir | Meaning | Notes / evidence |
|-------|------|------|-----|---------|------------------|
| 0x0107 | EDGE_MAP | BLOB2(40) | E→R | Room-edge grid. **Set cells are excluded.** | FW1 copies it to cfg+0xa8 (`0x1e5f4`). See [Edge grid](#edge-grid-0x0107). |
| 0x0109 | ENTRY_EXIT_MAP | BLOB2(40) | E↔R | Entrances | cfg+0xac (`0x1ad28`). Tracks are created and dropped preferentially here, and tracks born here get zone 0 (`0x4b4c`, `0x14638`). With no user grid, build 99 learns entrances itself (`0xce58`, `0x17a2c`) and sends them as a READ_RESPONSE BLOB2(40); build 100 has no learner, but a grid learned earlier stays in flash. cfg+0xbb4 is `e` for user-set, `f` for learned. A learned grid is in force before it is sent, and survives a restart. An all-zero write is ignored unless the previous grid was user-set: the radar keeps a learned grid and says `ImportStatus:102` (0x0201). To clear one, write a grid that isn't empty, then an all-zero one, wait 5 s and restart the radar. The component shows the learned grid on the card and never writes it back. |
| 0x0110 | INTERFERENCE_MAP | BLOB2(40) | E→R | Interference sources | cfg+0xb0 (`0x1da08`). The tracker still uses the points in these cells. It doesn't report a track that starts in one, and writing the grid deletes the tracks that did. |
| 0x0114 | ZONE_MAP | BLOB2(41) | E→R | `[zone ID][grid 40]`, ID 1–30 | FW1 `0xca10`. ID above 30 gets status 1. **ID 0 deletes every zone and also clears the edge, entrance, interference and fall blind-zone grids.** An empty grid (or a 0 in 0x0202) for a zone somebody is in clears its state without a 0x0142 report, so the component publishes that zone as empty itself. |
| 0x0151 | ZONE_SENSITIVITY | UINT16 | E→R | `[zone << 8 \| sensitivity]` | The component sends 1–3. FW1 stores it at cfg+0x5bc+zone (`0x239ec`) and uses it only to decide how long a person who stops giving points stays tracked in that zone: about 12 s at 1, 30 s at 2, a minute or more at 3 ([firmware.md](firmware.md#when-a-track-is-dropped)). Outside zones there is no such keep-alive. |
| 0x0152 | DETECT_ZONE_TYPE | UINT16 | E→R | `[zone << 8 \| type]` | Stored at cfg+0xae1+ID (FW1 `0x23a5c`). Stock (`0x400e0ad0`) sends `(zone << 8) \| index`, the index of the app's type ID in a 40-entry table at `0x3f40afa0`. See [Zone types](#zone-types-0x0152). FW1 acts only on 39 (Bed). The component sends it per zone (0 without a `type`). |
| 0x0153 | ZONE_CLOSE_AWAY_ENABLE | UINT16 | E→R | `[zone << 8 \| enable]` | Non-zero turns on that zone's approach/away 0x0115 events (0x10 / 0x20); FW1 `0x22e70` stores `value == 0` at cfg+0xb01+zone and saves only on a change. A zone written while empty starts with them on (`0xca10`). Stock sends it per zone from the app's settings. The component sends 1 only for zones with `zone_approach` configured, and 0 for all other zones, at init and after each zone write. |
| 0x0202 | ZONE_ACTIVATION_LIST | BLOB2(32) | E→R | One byte per zone ID; 0 deletes that zone | FW1 `0x17b88`. No stock registration entry, but stock sends it at startup. The component sets byte[ID] = ID for each zone. |

### Calibration and clean-up

| SubID | Name | Type | Dir | Meaning | Notes / evidence |
|-------|------|------|-----|---------|------------------|
| 0x0150 | EDGE_AUTO_ENABLE | BOOL | E→R | Start edge auto-detection | Any value starts it. FW1 `0x25d64` sets cfg+0x5dc = 1 and a 180-frame countdown at cfg+0x5de, and clears the visit buffer at cfg+0x518. Each frame, the loop `0x7fa8` records the cells of one target (`0x19e50`: if another track ID appears it clears the tracks and follows again). At 0 it sends 0x0149 (`0x13c44`). CONFIRMED on a device, 2026-11-30: 27.0 s. It drops all tracks when it starts: 0x0142 = 0 and 0x0104 = 0 follow, but no 0x0117 with count 0. |
| 0x0149 | EDGE_AUTO_SET | BLOB2(40) | R→E | Learned edge grid | Same encoding as 0x0107. From the visited cells' leftmost column (in columns 0–7), rightmost column (8–15) and furthest row: rows from the furthest one are set, and in the rows before it the columns left of the leftmost and from the rightmost. All zero when no cell was visited (CONFIRMED, 2026-11-30: a run with nobody in the room returned all zeros). Radar bug (CONFIRMED in the code of b99 `0x13c44` and b100 `0x13734`; seen on a device, issue #55): the leftmost-column search starts at 0x7FFF, so if no visited cell lies in columns 0–7, every row before the furthest one gets 0x7FFF bits set from its start (the index is masked to 16 bits but never wraps). The whole grid comes back set, and about 4 KB of radar RAM past the 320-byte buffer at cfg+0x518 is ORed with ones. In an emulator these include the tracker's own pointers, and the next frame crashes (`0x5dd8`). The rightmost search can't overrun: with nothing in columns 8–15 it is skipped. Someone followed only in row 0 also gives a full grid, without the overrun. The component applies neither: it keeps the current grid. After a full one it reports "no usable result" and resets the radar (`edge_result_rejected_`), after an empty one "done, nobody tracked" (`edge_result_empty_`). Walking into columns 0–7 avoids it; with a corner mount in a narrow room they can lie almost outside the room. |
| 0x0139 | INTERFERENCE_AUTO_ENABLE | BOOL | E→R | Start interference auto-detection | Any value starts it. FW1 `0x26210` (its debug string says "reset unmanned status On") sets cfg+0x51d = 1 and a 50-frame countdown at cfg+0x51c. While it runs, the frame loop skips the rest of its work, location reports and edge counting included, and sends 0x0125 at 0. CONFIRMED on a device, 2026-11-30: 7.4 s. Then it learns the background for 80 more frames (`0x8486` → `0x26a74`), reports 0x0113 = 1 and saves it. So the room must be empty for 20 s, and the radar must not restart for 25 s. |
| 0x0125 | INTERFERENCE_AUTO_SET | BLOB2(40) | R→E | Learned interference grid | |
| 0x0160 | DELETE_FALSE_TARGETS | UINT8 | E→R | Track slot 0–9 to delete | Stock range < 10 (`0x400e272c`). FW1 `0x27aec` → `0x14638` deletes the track in that slot if it is a confirmed, visible person, which is what the radar reports. **For a track that isn't, FW1 hangs until it is reset**, so send it only right after a 0x0117 that shows the slot, and never repeat it. FW2 deletes every track, whatever the value; FW3 ignores it. More, and how people come back: [firmware.md](firmware.md#delete-false-targets). |
| 0x0113 | RESET_ABSENT_STATUS | BOOL | E↔R | Force "room empty", **and learn the background** | FW1 `0x29228` → `0x16bbc` drops every track, clears the people lists and counters, and makes the next frame send 0x0103 = 1 and 0x0104 = 0. **It also starts background learning (`0x16d2e` → `0x26a74`): for 80 frames (12 s) the radar takes everything it sees for background. A person who is there is ignored on that spot from then on, also after a restart** ([firmware.md](firmware.md#still-for-an-hour-the-background-map)). CONFIRMED in the code of build 99, and by running it in an emulator. The 0x0113 = 1 that the radar reports back is the end of learning. FW3 `0x2fc60` mutes reports for 200 frames, saves flash and soft-restarts (`0x2b8a8`). Stock writer `0x400e2ee8`. |

### Location tracking

| SubID | Name | Type | Dir | Meaning | Notes / evidence |
|-------|------|------|-----|---------|------------------|
| 0x0112 | LOCATION_REPORT_ENABLE | BOOL | E→R | Turns the 0x0117 stream on | FW1 cfg+0xb8 (`0x26bc8`); FW3 handler `0x2ca70`. Saved with the config block, but FW1 sets it to 0 at every boot (`0x3a10`): write it after each radar restart. Stock writer `0x400e4e7c` turns it off again after 150 s. The component keeps it on, except FALSE in Fall Detection (TRUE in Fall + Positioning). |
| 0x0117 | LOCATION_TRACKING_DATA | BLOB2 | R→E | Per-target records | See [Target records](#target-records-0x0117). |
| 0x0120 | ANGLE_SENSOR_DATA | UINT16 | E→R | Tilt angle, in reply to the radar's read | See [Reverse reads](#reverse-reads). Registered as type "any". |
| 0x0143 | DEVICE_DIRECTION | UINT8 | E→R | Orientation, in reply to the radar's read | See [Reverse reads](#reverse-reads). **Never send a READ of it:** FW1 doesn't answer, but stores 0 as the orientation (`0x10688`) until it asks again, up to 36 s later. Registered as type "any". |

### People counting

Live counts come from 0x0164 (total) and the 0x0117 zone byte (per zone). FW2
sends none of the reports in this table (CONFIRMED: no call of its sender,
`0x11dd4`, uses their SubIDs).

| SubID | Name | Type | Dir | Meaning | Notes / evidence |
|-------|------|------|-----|---------|------------------|
| 0x0164 | REALTIME_PEOPLE | UINT32 | R→E | Live total | FW1 `0x253c0`, on change, at most every 8 frames while 0x0112 = 1. Needs 0x0162. The number of 0x0117 records in the same frame, less those the pet filter drops (`0x20a98`), so the component corrects `people_count` from the records after 3 s. |
| 0x0165 | ONTIME_PEOPLE_NUMBER | UINT32 | R→E | Most people seen in the last 400 frames (~60 s) | FW1 `0x1f408`, on change (window peak at `0x08028adc`). Needs 0x0162. Published to `peak_people_count` when configured. |
| 0x0175 | ZONE_PEOPLE_NUMBER | UINT16 | R→E | `[zone << 8 \| count]`, per-zone peak over ~60 s | FW1 `0x1f408`, on change. Needs 0x0162. Stays up for a minute after a zone empties. Logged only. |
| 0x0166 | REALTIME_COUNT | UINT32 | R→E | New tracks since the last 0x0166 | FW1 `0x1670c` adds 1 per new track; `0x25368` sends the count only when it is non-zero, then zeroes it, so there is no report of 0. Needs 0x0158. Published to `new_tracks_count` when configured. |
| 0x0155 | PEOPLE_COUNTING | BLOB2(7) | R→E | `[zone:1][entries:2][dwell:4]`, big-endian; zone 0 is the whole room | **Entries, not occupancy.** Each frame `0x1670c` adds 1 to a zone's entries when a track moves into it, 1 to zone 0's for each new track, and 1 dwell per tracked person to zone 0 and to that person's zone. A person in no zone is zone 0, so zone 0 gets 2 for them: the whole-room dwell counts time outside zones twice (CONFIRMED in the code, `0x167a4`–`0x167c0`). Every 12,000 frames (~30 min, called from `0x8312`) `0x156cc` sends zone 0 and then each zone, each only when its counters are non-zero, and zeroes them. Dwell goes out as round(person-frames × 0.15): seconds, at FW1's 150 ms frames. Entries need 0x0158 = 1 and dwell 0x0172 = 1; a field that isn't enabled is sent as 0. Not a fall indicator: stock (`0x400e04c4`) forwards it as dwell time. Published to `people_entries` and `dwell_time` when configured. |
| 0x0158 | PEOPLE_COUNT_REPORT_ENABLE | BOOL | E→R | Enables 0x0166 and 0x0155 entries | See [Report enables](#report-enables). |
| 0x0162 | PEOPLE_NUMBER_ENABLE | BOOL | E→R | Enables 0x0164, 0x0165, 0x0175 | See [Report enables](#report-enables). |
| 0x0163 | TARGET_TYPE_ENABLE | BOOL | E→R | Pet / non-human filter | See [Report enables](#report-enables). |

### Posture and activity

| SubID | Name | Type | Dir | Meaning | Notes / evidence |
|-------|------|------|-----|---------|------------------|
| 0x0154 | TARGET_POSTURE | UINT16 | R→E | `[track slot << 8 \| posture]`: 2 standing, 1 sitting | Keyed by track slot 0–9, not zone (FW1 b99 `0x22a78`, b100 `0x22418`). Sent only when a track's posture changes. FW1 forgets the postures when nobody is tracked, so the first record of a person sends one (2 standing; CONFIRMED on a device). Stock (`0x400e0798`) forwards the raw value to the cloud. The component logs it and takes zone posture from 0x0117 byte 12 instead. Needs 0x0157. See [Posture classifier](#posture-classifier-fw1). |
| 0x0157 | POSTURE_REPORT_ENABLE | BOOL | E→R | Enables 0x0154 and the posture classifier | See [Report enables](#report-enables). |
| 0x0172 | DWELL_TIME_ENABLE | BOOL | E→R | Enables the dwell field of 0x0155 | FW1 cfg+0xba0. The component sends UINT8, which the radar accepts. |
| 0x0173 | WALK_DISTANCE_ENABLE | BOOL | E→R | Enables 0x0174 | FW1 cfg+0xba1. The component sends UINT8, which the radar accepts. |
| 0x0174 | WALK_DISTANCE_ALL | UINT32 | R→E | Walking distance in cm | FW1 `0x25828`, every 12,000 frames. Stock divides by 100.0 (`0x400d0ff4`); the component publishes metres. |

#### Posture classifier (FW1)

Read from FW1 builds 99 and 100 (same logic and model weights; addresses
b99 / b100). Values: **2 standing or walking, 1 sitting**. FW1 never sends 3
or 0.

- **Start value:** every new track starts at 2 (allocation `0x4b4c` /
  `0x4aa4`). Without 0x0157 it stays there, which is why byte 12 reads 2 for
  every track then. A new track can instead inherit the posture saved for a
  spot within 1 m of where an earlier track settled (about an hour).
- **Classifier** (`0x1d7b4` / `0x1d154`, every frame per track, gated by
  cfg+0xb70): a two-state machine (`0xc580` / `0xc4b4`; state 1 maps to 2,
  state 2 to 1 in `0x28f28` / `0x288a8`) driven by three linear models over a
  25-frame window (about 3.75 s). The window holds horizontal displacement,
  the drop of the head-height estimate (mean of the three highest points)
  and Doppler velocities. It works on height *changes*, so mounting height
  and tilt cancel out; no setting feeds it except 0x0157.
- **To sitting:** the head drops by roughly 0.2 m or more while the person
  isn't walking, or about 5 minutes of stillness.
- **To standing:** the head rises and the person moves, they walk more than
  0.5 m, or they end up more than 0.67 m from where they sat.
- **Output:** a 56-frame majority vote (`0x1d154`, write at `0x1d214`).
  Sitting can show only after about 4.4 s in the seated state; a return to
  standing shows within 0.3 s.
- **Leaving sitting** (`0xc4b4` exit block at `0xc900`): after an 8-frame
  hold-off, any of: 5 hits in 25 frames, a hit being a frame whose centroid
  is more than 0.5 m from one of the previous 5, or models 2a and 2b both
  firing; or the centroid more than 0.67 m from the sit spot (the centroid
  of the frame the seated state began) in 3 of 5 frames. The centroid is the
  raw mean of up to 30 points associated with the track that frame, not the
  reported position: 0x0117 carries the Kalman position held inside a 0.3 m
  dead-band (`0xbb24`, `0x22194`), and its speed is 0 in any frame without
  points. So a seated person whose point centroid jumps around is put back
  to standing while the reports show them perfectly still.
- **After that** the sit-down model is skipped while the person is still,
  so posture stays 2 until they move or until about 5.25 minutes of
  stillness (2100 frames). Someone already seated when first tracked reads
  standing the same way.
- **Limits on a device** (wall mount at 2 m, seat 2.1 m out, build 100):
  every sit-down was detected, but the radar returned to standing after
  0.75 to 22 s while the person stayed seated. The thresholds and models
  are constants in the image; no host-writable setting reaches them, so
  stock behaves the same. 0x0111 changes the point density and so the odds;
  interference cells near a seat remove points. At 0x0111 = 3 (high) the one
  sit-down tried was never reported, and the seat read 0.6 m further out.

### Fall detection

Fall Detection and Fall + Positioning both run FW2 (WORK_MODE 8). They differ
only in 0x0112, which the component writes before WORK_MODE. FW2 shifts grid
rows by 5 m ([Coordinates](#coordinates)).

| SubID | Name | Type | Dir | Meaning | Notes / evidence |
|-------|------|------|-----|---------|------------------|
| 0x0121 | FALL_DETECTION_RESULT | UINT8 | R→E | 0 clear, non-zero fall | FW2 emits it directly (`0x1dc08`: `movw r1,#0x121` at `0x1dc20`, send at `0x1dc2a`). Stock: `radar_fall_detection` `0x400e1e10`, raw value stored. Presence-off doesn't clear it; only 0x0121 = 0 does. |
| 0x0123 | FALL_SENSITIVITY | UINT8 | E→R | Fall sensitivity | Stock clamps to 0–3 (`0x400e2db8`). |
| 0x0179 | FALL_DELAY_TIME | UINT16 | E→R | Delay before a fall is confirmed | FW1 `0x262a8` stores it at cfg+0x290; FW2 handles it too (`0x1d4d0`). FW2's cold init replaces values above 600 with 20 (`0xdac`). Unit not known. Stock writer `0x400e20e0`. |
| 0x0180 | FALLDOWN_BLIND_ZONE | BLOB2(40) | E→R | Fall exclusion grid | FW1 `0x1dacc` copies 40 bytes to cfg+0x1c if changed; FW2 `0x15788`. Grid encoding as 0x0107. Stock writer `0x400de6e0`. |
| 0x0134 | FALL_OVERTIME_PERIOD | UINT32 | E→R | Dead | Stock writes it (`0x400e2d2c`), but the FW1 write dispatcher sends it to the unknown-SubID path (`0x97c0`, `0x9ca4` → `0x9e58`) and so does FW2 (`0x4a54`). The YAML option has no effect. |
| 0x0135 | FALL_OVERTIME_DETECTION | UINT32 | R→E | Not seen | Stock handler `radar_fall_overtime_det` `0x400df760` stores, ACKs and forwards it as resource `13.25.85`. No `movw #0x135` emitter in the three MSS images, so LIKELY never sent. Ignored. |
| 0x0136 | — | — | — | Null entry | No stock handler. Not a fall event. (The component's enum calls it FALL_OVERTIME_REPORT.) |

### Sleep monitoring

Sleep Monitoring runs FW3 (WORK_MODE 9). See [firmware.md](firmware.md) for
the GTrack allocation rules and [configuration.md](configuration.md) for setup.

| SubID | Name | Type | Dir | Meaning | Notes / evidence |
|-------|------|------|-----|---------|------------------|
| 0x0159 | SLEEP_DATA | BLOB2(12) | R→E | Heart and breathing rate | The vitals channel. See [Sleep data](#sleep-data-0x0159). |
| 0x0161 | SLEEP_STATE | UINT8 | R→E | 0 awake, 1 light, 2 deep | No REM value. |
| 0x0167 | SLEEP_PRESENCE | UINT8 | R→E | Bed-zone presence, 0/1 | |
| 0x0171 | SLEEP_IN_OUT | UINT8 | R→E | Bed in/out flag: 0 in, 1 out | CONFIRMED on a real FP2 (radar build 100, people walking in and out) and in FW3's code: the sleep task (`0x100`) writes 0 where it logs `in value` (`0xafc`) or `leavein` (`0x5ba`), and 1 where it logs `out value` (`0xb66`) or `leaveout` (`0x536`). `0x6d2c` forces it to 1 when the target count is 0 or Reset Absence runs, and sends each change (`0x2dfc4`). `leaveout` is somebody still tracked, 0.25 m or more outside the bed zone. |
| 0x0176 | SLEEP_EVENT | UINT8 | R→E | Sleep event type | Values UNVERIFIED. Published to `sleep_event` when configured. |
| 0x0156 | SLEEP_REPORT_ENABLE | BOOL | E→R | Sleep reports enable | A no-op in FW3 (logger-only handler `0x1fca0`). Stock uses `== 1` as one condition for its one-shot 0x0203. The FW1/FW3 READ handlers don't answer it. The component writes it with every mode change (TRUE for Sleep). |
| 0x0168 | SLEEP_MOUNT_POSITION | UINT8 | E→R | 0 centred; 1/2 shift the bed region ±width/4 along X | FW3 `0x2b808`. FW3's cold init resets values above 3 (`0x39e2`). |
| 0x0169 | SLEEP_ZONE_SIZE | UINT32 | E→R | `(width_cm << 16) \| length_cm` | Stock writes UINT32 only when both halves are non-zero (`0x400e247c`). FW3 cold init replaces 0 or −1 with 0x00C800C8 (200 × 200 cm). Sent as BLOB2, FW3's decoder (`0x1d8dc`) passes a length and pointer and the handler (`0x29ff0`) saves garbage. |
| 0x0177 | SLEEP_BED_HEIGHT | UINT16 | E→R | Mattress height, cm | FW3 clamps values above 150 to 40. |
| 0x0178 | OVERHEAD_HEIGHT | UINT16 | E↔R | Ceiling height, cm | FW3 clamps values outside 150–400 to 220. FW2 build 99 measures it itself (`0x2350` → `0x1c230`), reports it and saves it to flash; a written `overhead_height` overrides it. Build 100 doesn't measure it: it uses the written or saved value, else 220 cm, so set `overhead_height` for the fall modes. FW1 (Zone Detection) stores it, clamps it at load and never reads it (b99 `0x2669c`, b100 `0x2603c`). |
| 0x0203 | SLEEP_STAGE | UINT8 | E→R | Sets the radar's sleep stage | See [Sleep stage](#sleep-stage-0x0203). The component doesn't send it. |

The radar sends no heart-rate deviation. The component computes it as the
population standard deviation of the last 10 non-zero heart rates from 0x0159
(about 60 s).

### Zone types (0x0152)

The Aqara app's zone types, from the app's own list (`GET
/app/tag/bottom/list?tagType=9`, fetched with an account on 2026-12-01). The
app stores the type ID as cloud resource 4.(210 + zone).701, and the ESP32
sends its position in the table at `0x3f40afa0` (the category IDs 1–9 and "0"
fill the gaps; an ID it doesn't know becomes 0). Picking a type in the app also
sets the zone's sensitivity to the one Aqara recommends for it. The YAML and
card key is the component's name for it.

| Index | Aqara ID | Name | Key | Sensitivity |
|-------|----------|------|-----|-------------|
| 2 | 1.1 | Television Area | `television_area` | 1 |
| 3 | 1.2 | Sofa Area | `sofa_area` | 3 |
| 4 | 1.3 | Fitness Area | `fitness_area` | 2 |
| 5 | 1.4 | Entertainment Area | `entertainment_area` | 2 |
| 6 | 1.5 | Reading Area | `reading_area` | 3 |
| 7 | 1.6 | Storage Area | `storage_area` | 1 |
| 9 | 2.1 | Cloth Drying Area | `cloth_drying_area` | 1 |
| 10 | 2.2 | Green Plant Area | `green_plant_area` | 1 |
| 11 | 2.3 | Leisure Area | `leisure_area` | 1 |
| 13 | 3.1 | Dressing Table | `dressing_table` | 3 |
| 14 | 3.2 | Closet | `closet` | 1 |
| 15 | 3.3 | Desk | `desk` | 3 |
| 16 | 3.4 | Deck Chair | `deck_chair` | 3 |
| 17 | 3.5 | Wardrobe | `wardrobe` | 1 |
| 39 | 3.6 | Bed | `bed` | 3 |
| 19 | 4.1 | Dining table | `dining_table` | 3 |
| 20 | 4.2 | Refrigerator | `refrigerator` | 2 |
| 21 | 4.3 | Wine Cabinet | `wine_cabinet` | 2 |
| 23 | 5.1 | Shower Area | `shower_area` | 2 |
| 24 | 5.2 | Bathtub Area | `bathtub_area` | 3 |
| 25 | 5.3 | Toilet Area | `toilet_area` | 3 |
| 27 | 6.1 | Wash Basin | `wash_basin` | 2 |
| 28 | 6.2 | Cooking Area | `cooking_area` | 1 |
| 30 | 7.1 | Conference Table | `conference_table` | 3 |
| 31 | 7.2 | Negotiation Area | `negotiation_area` | 3 |
| 33 | 8.1 | Office Cubicle | `office_cubicle` | 2 |
| 34 | 8.2 | Rest Area | `rest_area` | 3 |
| 36 | 9.1 | Stairs | `stairs` | 1 |
| 37 | 9.2 | Corridor | `corridor` | 1 |
| 38 | 9.3 | Intersection | `intersection` | 1 |

Index 0 is no type. 1, 8, 12, 18, 22, 26, 29, 32 and 35 are the category IDs
1–9, which the app doesn't offer; what each category is called isn't in the
list (the card groups them by room, LIKELY from the names).

**What the radar does with them** (CONFIRMED in FW1 builds 99 and 100): it
looks only for 39, Bed. In a Bed zone at zone sensitivity 3, a person who
walked in is kept however long they give no points, and the "still for an
hour, so a ghost" rule doesn't apply
([firmware.md](firmware.md#fw1-tracking-zone-detection)). Every other type
behaves as no type, so for them the zone sensitivity is what matters.

## Temperature and thermograph

| SubID | Name | Type | Dir | Meaning | Notes / evidence |
|-------|------|------|-----|---------|------------------|
| 0x0128 | TEMPERATURE | UINT16 | R→E | Radar chip temperature | FW1 reports it on its own (`0x7fa8` calls `0x1bdbc`) and answers a READ. FW3 only answers a READ. The component publishes the raw value. |
| 0x0138 | THERMO_EN | BOOL | E→R | Thermograph (heat-map) switch | Not a temperature enable (FW1 `0x26c0c` logs "Thermograph switch"; stock `cloud_thermodynamic_chart_enable`). Not written. |
| 0x0141 | THERMO_DATA | BLOB2 | R→E | Heat-map data | Report only (stock `0x400e4988`); the FW1 write dispatcher rejects a WRITE. FW1 build 99 has no code that sends it. Not decoded. |

## Report enables

0x0157, 0x0158, 0x0162 and 0x0163 are plain enables: TRUE turns extra reports
on (FW1, CONFIRMED; FW2/FW3 not traced). None of them gates 0x0103 or 0x0104,
which come from target-count changes (`0x268d8`, `0x26ab8`) and the
proximity check (`0x1c234`). FW1's frame loop (`0x7fa8`) checks the flags.

| SubID | FW1 handler | Flag | TRUE makes the radar | Component sends |
|-------|-------------|------|----------------------|-----------------|
| 0x0157 | `0x24a14` | cfg+0xb70 | Send 0x0154 (`0x22a78`) and run the posture classifier (`0x1d7b4`) that fills 0x0117 byte 12 | TRUE if any zone has a `posture` sensor, `primary_posture` or the heat map is configured |
| 0x0158 | `0x232b8` | cfg+0xb74 | Send 0x0166 (`0x25368`) and fill the 0x0155 entries field (`0x156cc`) | TRUE if `new_tracks_count` or `people_entries` is configured |
| 0x0162 | `0x23f10` | cfg+0xb80 | Send 0x0164 (`0x253c0`), 0x0165 and 0x0175 (`0x1f408`) | TRUE if `people_count` or `peak_people_count` is configured |
| 0x0163 | `0x19164` | cfg+0xb81 | Filter pets and other non-humans: classification in 0x0117 byte 11, byte 12 = 0xFF, non-human tracks dropped before the presence, zone and count logic (`0x20a98`). It also saves 0x0111, forces it to 3 and sends a READ_RESPONSE 0x0111 = 3; FALSE restores the saved value. If 0x0111 is already 3, nothing is saved, so FALSE restores whatever was saved before. | FALSE at boot; `pet_filter_switch` turns it on (0x0111 sent just before TRUE and just after FALSE, and not at init while it is on) |

`disable_extended_reports: true` makes the component send all four FALSE.
Presence and motion once went quiet with all four TRUE. The LIKELY cause is the
pet filter itself. With it on, 0x0104, 0x0142 and the people count leave out
everyone the radar doesn't take for a person, although 0x0117 still shows them
(`0x20a98`). It decides by the points of the last ten frames, above all by how
tall the point cloud is (`0x74ac`, `0xe908`), needs 0.1 m of movement for it,
and in practice keeps its first verdict. Build 99, run in an emulator with
made-up points:

| With the pet filter on | 0x0104 and 0x0142 |
|------------------------|-------------------|
| Someone walks in | 1 after 11 frames (1.6 s) instead of 2 |
| Then they sit or lie down | stay 1 |
| Their track is lost, and found again at the same place | 1 again |
| Their track is lost, and found again lying 1.5 m away | stay 0 |
| The radar restarts while they sit or lie | stay 0 |

So leave it off where people sit, lie or sleep.

While 0x0163 = 1 in mode 3 the sensitivity is 3 whatever you send, because 0x0111 other than 3 is refused (CONFIRMED on build
100: an ACK with status 1). The radar keeps 0x0163 across a reset. Send 0x0111 before
0x0163 so the radar saves your value and restores it when 0x0163 goes FALSE.
Outside mode 3 a 0x0111 sent after 0x0163 takes effect.

## Target records (0x0117)

FW1 builds 0x0117 in `0x12ff4` from the tracker's whole output (up to 10
tracks), before the target filter, so its count is the number of people the
tracker has ([firmware.md](firmware.md#fw1-tracking-zone-detection) explains
when a second person isn't tracked). It sends it only while 0x0112 = 1, after more
than 4 frames or when the target count changes (`0x7fa8`). When the last track
ends it sends one frame with count 0, even with 0x0112 = 0 (`0x282c` →
`0x27c84`; CONFIRMED on a device), and then nothing while the room is empty.
Reset Absence and Delete False Targets send that frame too, 0x0150 doesn't.

A track that gets no points keeps its record until the radar drops it: the
position stays (it may jump once, by up to 0.3 m) and the speed is 0. Nothing
says why a track ended, or that someone left through an entrance.

The payload is `[01 17][06][Len_H][Len_L][count][14-byte records]`, BLOB2 length
1 + 14 × count. Multi-byte fields are big-endian; t[n] is byte n of the radar's
internal 0x21-byte target record.

| Offset | Field | Type | Meaning |
|--------|-------|------|---------|
| 0 | Slot | uint8 | GTrack slot UID 0–9 (t[0]). Slots are reused between people, so it isn't a person ID. Also the key of 0x0154 and the value 0x0160 takes. CONFIRMED |
| 1–2 | X | int16 | cm (x m × 100). X and Y stay at the last settled position while the track is within 0.3 m of it, and can be 0.3 m off at a zone's border (`0x160bc`) |
| 3–4 | Y | int16 | cm. Clamped to ≥ 0 in mode 3; can be negative in mode 8 (FW2 `0xce64`) |
| 5–6 | Z | — | Always 0 in FW1 |
| 7–8 | Speed | int16 | cm/s, √(vx² + vy²) × 100: a magnitude, not a signed velocity. Exactly 0 when the track got no point in this frame |
| 9–10 | (SNR) | uint16 | t[0x19] / 196608, cut to a whole number: the summed SNR of the track's points in the last frame that had any. 0 in all 302 records of a person 2 to 4 m away |
| 11 | Status | uint8 | t[0x1f]. Always 0 with the pet filter off. With 0x0163 = 1: 0 a person, 1 an animal, 0xFF not decided yet (`0x20a98` lets 0xFF pass if the track was a person before) |
| 12 | Posture | uint8 | t[0x1d], copied from the track's posture (`0xb6e4`), or 0xFF when byte 11 ≠ 0. 2 standing, 1 sitting ([Posture classifier](#posture-classifier-fw1)). Without 0x0157 it stays at the start value, 2, for every track (CONFIRMED) |
| 13 | Zone | uint8 | t[0x1e], the first zone in the radar's list that contains X, Y; 0 = none. CONFIRMED on a device. Overlapping zones aren't all named, but 0x0142 is sent for each. The list is in order of zone ID after a radar restart; a zone written with a changed grid goes to its end |

The component counts byte 13 per zone for `zone_people_count`, and with
byte 12 sets each zone's `posture`: the first person in the zone, `none` when
nobody in it has one.

**FW3.** FW3 (`0x6d2c`) sends an ordinary one-record 0x0117 every 16 frames
(about 1.1 s): count 1, slot, X, Y clamped to ≥ 0, then 10 zero bytes. X and Y
are cm (literal at `0x7078`). X is first mirrored and shifted ±width/4 per
SLEEP_MOUNT_POSITION (`0x2b808`). It carries no heart or breathing rate. It
needs cfg+0xb8 = 1 (0x0112), a frame counter above 15 and a non-zero target
count. FW3 also sends a count-0 frame when the sleeper leaves the bed
(`0x2dce8`).

In Sleep Monitoring the component takes every record as somebody in bed. The
count is not the tracker's but FW3's own "in bed" flag (`0x802ba24`): it is set
once a track lies in the bed zone (`0xa10` to `0x84e`), so somebody who walks
past the bed sends nothing (CONFIRMED in the code). The records are needed:
after somebody got up before falling asleep, FW3 announces the next
person with 0x0171 = 0 only, and keeps 0x0167 and 0x0159 back until they
sleep (`0x6f82`, CONFIRMED in the code). FW3's boot code clears cfg+0xb8
(`0x3dfe`), so the component writes 0x0112 after every radar start, also with
`emulate_stock`.

## Coordinates

X and Y are in cm (float metres × 100; FW1 literal at `0x131fc`). The valid
area depends on 0x0170 (FW1 `0x28e48`, `0x28a70`, `0x28a50`):

| Mount (0x0170) | X | Y | Radar grid columns | Rows |
|----------------|---|---|--------------------|------|
| 1 wall | −400 … +400 cm | 0 … 1000 cm | 0–15 | 0–19 |
| 2 left corner | −300 … +400 cm | 0 … 700 cm | 0–13 | 0–13 |
| 3 right corner | −400 … +300 cm | 0 … 700 cm | 2–15 | 0–13 |

Y is the distance out from the sensor, along the floor (0 at the sensor). X
runs across the sensor face; grid column 0 is the X = +400 cm side. With
0x0122 = 0, +X is the sensor's right hand, looking out from it (LIKELY: on one
device, several walks fit a measured floor plan only that way).

**The radar takes its own tilt out** (CONFIRMED). The reply to 0x0120 is the
angle between straight down and the way the sensor looks: 90 is level, 59
looks 31° down. In every frame the tracker first subtracts 90° minus the
reply from each point's elevation (`0x25c74`, called from `0x5b60`), so a
position is a place on the floor, and someone standing, someone sitting and a
child read the same there. The azimuth isn't corrected: far to the side a low
body reads up to 20 cm too near the middle. Without a reply the radar takes
the sensor for level, and people close to one that looks down read up to 0.5 m
too far away. Checked by running build 99 in an emulator with points at known
places.

**Fall mode shifts rows by 5 m** (code CONFIRMED, effect LIKELY, OPEN). FW2
`0x420c` adds 5.0 to each target's y before the zone lookup (`0x9048`,
`0x1c838`) and the blind-zone test (`0x1ad0c`), then subtracts it. In mode 8
grid row r covers y = r/2 − 5 m, a ceiling mount centred on the sensor, and
0x0117 y can be negative. With a corner value in 0x0170 the valid area shrinks
to y < 2 m. The component doesn't allow for this yet, so zones,
`falldown_blind_zone` and the card are 10 rows off in mode 8.

**A corner mount turns positions by 45°** (CONFIRMED). With 2 or 3 in 0x0170,
FW1 (`0x226ec`) changes the position of every point before it tracks anything.
From x to the side and y straight out, in metres from the sensor:

```
left corner:    X =  4 + (x - y) * 0.7071    Y = (x + y) * 0.7071
right corner:   X = -4 + (x + y) * 0.7071    Y = (y - x) * 0.7071
```

So the sensor is in the corner of the grid, at X = +400 cm (left) or −400 cm
(right) and Y = 0, and X and Y run along the two walls beside it. 0x0117, the
zones and all grids use these positions. 0x0122 (left/right mirror) changes
the sign of x before the turn, which swaps the two walls. FW2 only has the
smaller valid area and FW3 only stores the value. Checked by running build 99
in an emulator with people at 166 known places: all within 5 cm.

## Grids

Every grid SubID (0x0107, 0x0109, 0x0110, 0x0114 after its ID byte, 0x0125,
0x0149, 0x0180) uses the same 40-byte bitmap: 20 rows × 16 columns of
0.5 m × 0.5 m cells, 8 m wide and 10 m deep.

- Each row is 2 bytes, big-endian; row 0 is nearest the sensor. Bit 15 (MSB of
  the first byte) is column 0, the X = +400 cm side; bit 0 is column 15.
- The radar's lookup (FW1 `0x1e53c`): `index = col + 16·row`,
  `bit = byte[index >> 3] >> (7 − (index & 7))`.

From a 0x0117 position:

```
col     = floor((400 - x_cm) / 50)
row     = floor(y_cm / 50)
in_cell = (((grid[2*row] << 8) | grid[2*row + 1]) >> (15 - col)) & 1
```

### YAML grids (14 × 14 and 20 × 16)

YAML grids may be either 14 × 14 or 20 × 16.

For a **14 × 14** grid, `user_grid_to_radar` (`__init__.py`) places user
column c at radar column c + offset, where the offset follows
`mounting_position` (`GRID_COL_OFFSETS`). The leftmost character of a row is
user column 0.

| Mount | Offset | User columns 0–13 land on radar columns |
|-------|--------|-----------------------------------------|
| left corner | 0 | 0–13, the whole valid area |
| right corner | 2 | 2–15, the whole valid area |
| wall | 1 | 1–14, centred (±3.5 m); use 20 × 16 for columns 0 and 15 and rows 14–19 |

Rows map 1:1: user rows 0–13 are radar rows 0–13 (0–7 m).

For a **20 × 16** grid, `user_grid_to_radar` packs all 20 rows × 16 columns
directly into the 40-byte bitmap with no offset shift (leftmost character =
radar column 0 = bit 15, row 0 nearest the sensor), covering the full
8 m × 10 m wall-mount field.

The grid parser applies to every YAML grid: zones, `edge_grid`, `exit_grid`,
`interference_grid` and `falldown_blind_zone`. The device reports the 14 × 14
offset to the card as `grid_col_offset`, exposes both 56-character (14-row)
and 80-character (`*_full`, 20-row) hex strings in `get_map_config` (the
`*_full` ones only while the response fits ESPHome's 5120-byte JSON limit),
and accepts either length in `set_map_config`.

### Edge grid (0x0107)

Cells set in the edge grid are room edge: the radar tracks nobody there, and a
grid with every cell set hides the whole room. CONFIRMED on a device (wall
mount, FW1, Zone Detection): with every cell set (`0xFFFF` rows) people
walking in front of the sensor produced no targets, presence or motion for
several minutes. An empty grid sent at runtime gave a track within seconds,
0x0104, 0x0103, 0x0142 and 0x0115 reports, and a 0x0117 zone byte that
followed the target in and out of the zone.

- Presence and motion don't need an edge grid.
- Without `edge_grid` the component sends an empty grid, which also clears a
  stale grid in the radar's flash. **Clear Room Boundaries** sends an empty
  grid too.
- Mark only areas to ignore, such as space beyond a wall or a doorway into
  another room. Auto-calibration (0x0150 → 0x0149) returns the same format.

## Sleep data (0x0159)

FW3 sends a 12-byte BLOB2 (`0x6d2c`, send at `0x70c2`; CONFIRMED) about every
6 s while a track is allocated, whatever 0x0112 says. Fields are single bytes,
unscaled. The offsets match on-device readings but weren't re-derived at the
real load address (LIKELY).

| Offset | Field | Meaning |
|--------|-------|---------|
| 0 | Slot | GTrack track emitting these vitals |
| 1, 2, 4, 7 | — | 0 |
| 3 | HR | Heart rate, bpm |
| 5 | HR confidence | 0–100; 100 when byte 11 is 0 |
| 6 | BR | Breathing rate, breaths/min |
| 8 | BR confidence | 0–100; 100 when byte 11 is 0 |
| 9 | State flag | From TCMB `0x0802ba88`; overlaps with 0x0161 |
| 10 | Stage | From TCMB `0x0802ba8c` |
| 11 | Event | Event byte; a state change triggers the send |

Example: `0E 00 00 46 00 32 15 00 32 03 01 02` is slot 14, HR 70 bpm (confidence
50), BR 21/min (confidence 50), state 3, stage 1, event 2.

During the FFT warm-up after a track is allocated, FW3 sends HR = 0 and BR = 0
with confidence 100. The component treats 0 as "no reading yet" and publishes
NaN.

## Sleep stage (0x0203)

0x0203 sets the radar's sleep stage. Stock's registration table has no entry
for it. The component doesn't send it.

- **Radar.** FW1 `0x279b4` and FW3 `0x2dd1c` (via write dispatcher `0x9f28`)
  log `Sleep Stage:%d`, store the value at `*(cfg+0xb78)+7` and set a flag.
  FW2 has a case for it too (`0x1ea80`), not traced.
- **Stock sends it once, after a timeout reset, only in sleep mode:**
  1. `0x400e5f78` counts consecutive cloud-write results with status 3
     (LIKELY ACK timeouts). Any radar ACK clears the count (`0x400e1390`).
  2. On the third, `0x400e5ebc` bumps an NVS counter, clears the TX queue and
     pulses NRESET low for 10 ms (`0x400e7694`), resets the detection states
     to 0xFF and sets a flag (`0x3ffb6629`).
  3. On the next heartbeat with a non-zero version, `radar_sw_version`
     (`0x400e4f28`) clears the flag. If sleep_report_enable == 1 or
     work_mode == 9, `heartbeat_config_sync` (`0x400decd4`) writes 0x0203 =
     UINT8 state+0x257. What sets state+0x257 wasn't found.

## Radar debug text (0x0901)

The value says where the radar's `printf` writes: 0 nowhere, 1 to the UART it
shares with the ESP32, 2 to its second UART, which the ESP32 can't read. Boot
sets 2. Only the radar's memory holds it.

**At 1 the radar sends no reports.** After each radar frame the tracker task
wakes the task that sends heartbeats, presence, zones and people, unless the
value is 1: then it wakes the one that streams raw points. The radar still
answers commands. Found in build 99's code (`0x1a2bc`) and confirmed on a
sensor with build 100.

**How the component gets both** (`RadarTextRoute` in `radar_text.h`, builds 99
and 100 in Zone Detection only). It leaves the value at 2 and points the second
UART at the ESP32's link. That is one byte in the radar's memory, written with
two commands that the radar doesn't check:

- WRITE 0x0152 stores `[zone][value]` for any zone number. Zones 0x97 to 0x9A
  are the four bytes of a pointer in the radar's settings.
- WRITE 0x0203 stores its value 7 bytes behind that pointer.

| Step | Address | Byte | Effect |
|---|---|---|---|
| 1 | `0x00008497` (build 99), `0x000083EF` (build 100) | `D1` → `E0` | The radar no longer saves its settings 30 frames after a zone type changes. They hold the changed pointer |
| 2 | `0x0802D96C` | `34` → `28` | The second UART's handle (`0x0802A934`) becomes that of the ESP32's link (`0x0802A928`) |

Each step is four times 0x0152 and once 0x0203, and each command waits for the
ACK of the one before. If the first step isn't through within 3 seconds, the
component resets the radar, before it can save anything. It also resets it
before it changes the operating mode, because 0x0116 saves the settings at
once. After both steps, 0x0901 = 2 turns the text on and 0 turns it off. A
restart of the radar undoes everything.

**An ACK can get lost** (CONFIRMED). The radar refuses to send on a UART that is
still busy, and nothing in it tries again. If it is printing text just then, the
ACK never leaves. That happened to 2 of 422 commands here; the others were
answered within about 15 ms. So the component waits a second and sends the step again,
three times at most. Every step can be repeated: it writes the same byte.

**With the raw points** (`radar_debug_points`) eight more bytes follow, which
put the task that sends the points between the tracker and the reports
([how](radar-modding.md#points-and-reports-together)).

**Don't send these commands to another build.** The addresses are only right for
these two.

## Startup

### Radar

- **Boot** (FW1 `0xa500`): the radar loads its RX phase calibration, pushes
  sensitivity to the DSS, sends the two reverse reads (0x0120, 0x0143) and
  starts reporting. It needs nothing else from the ESP.
- **Boot timeline** (FW1 build 100, one unit, 11 resets on 2026-11-30; times
  from NRESET release):
  - about 0.3 s: one 0x0102 heartbeat, then a 0x0116 work-mode REPORT
    (seen in the debug log), from the boot code (`0x3a4e`, `0x3a54`), while
    the init task is still running. Only the boot code of the three images
    sends 0x0116 as a REPORT (FW2 `0x124e`, FW3 `0x3e42`; an answer to a READ
    is a READ_RESPONSE), so this frame means "the radar has just started";
  - about 1.45 s: the reverse reads 0x0120 and 0x0143, the end of the init
    task;
  - about 2.8 s: frame 8, the first heartbeat from the per-frame function
    (`0x7fa8`), with 0x0128 and another 0x0143 read. Heartbeats then come
    every 8 frames.
- **Short pauses** (CONFIRMED, 2026-11-30): the radar stops reading frames
  for 100–200 ms at two points of every boot. A READ of 0x0102 sent every
  100 ms for 12 s after 5 resets went unanswered at the same slots each time:
  straight after the reverse reads (about 1.9–2.0 s from NRESET release), and
  about 100 ms after frame 8, where an init burst ends. Everything else was
  answered within 30 ms. What the radar does in those pauses is unknown.
  After a mode change (a soft restart, so the boot heartbeat comes at about
  0.2 s):
  - FW2 pauses the same way: after its reverse reads (1.3 s) and after the
    init burst at its second heartbeat (2.5 s; heartbeats every 10 frames of
    100 ms).
  - FW3 sends no reverse reads and showed no pause until init (2.4 s). The
    first WRITE of the burst was lost there, and three READs right after its
    retry went unanswered (about 300 ms).
  - All three images pause around the init burst at their first per-frame
    heartbeat. After a WRITE FW2 once missed two READs as well.
- **Parser recovery** (CONFIRMED by sending cut-off frames on purpose): the
  radar's parser takes the payload length from a frame's header and finishes
  the frame with whatever bytes follow, then hunts for the next 0x55. So a
  frame it got only part of also costs the frames after it, until the owed
  bytes are used up: a header owing 38 bytes cost the next four 12-byte READs.
  Zero bytes after the cut-off frame finish it harmlessly. FW1, FW2 and FW3
  behave the same.
- **What that did to WRITEs:** a WRITE sent into a pause can arrive in part,
  and its retry 500 ms later then went to finishing it. That is the "radar
  ignored every frame for a second" seen in 3 of 5 resets on 2026-11-30: the
  first send and the first retry lost, the second retry ACKed. The component
  now sends 64 zero bytes before every retry (longer than the rest of any
  frame it sends), so the first retry gets through. Tested in FW1, FW2 and
  FW3: a cut-off frame owing 38 bytes followed by a real WRITE cost one retry
  each time, and so did the lost WRITE in FW3's init burst.
- **Persistence:** each config handler compares the new value with the stored
  one and saves only on a change, 30 frames later. The whole 3000-byte block
  goes to QSPI 0x31000 (`0x21310`); grids have their own save flags. Re-sending
  identical values writes no flash. 0x0112 is saved with the block.
  - The zone block (0x500 bytes at 0x32000, `0x20960`) is saved 31 frames
    after the last change (about 4.65 s in FW1), and the other grid blocks a
    frame apart after that. A reset during a save leaves a bad CRC: the next
    boot reports `app flash Area check fail` on 0x0201 (seen once, a reset
    4.65 s after a zone change). The component's init sends the zones again.
- **The first init burst is applied and holds** (CONFIRMED 2026-12-01, FW1
  build 100). Writes sent once the frame loop runs (frame 8) take effect at
  once and are still in place 45 s later:
  - **Method:** make the radar's saved value differ from the one the burst
    sends. 0x0163's handler (`0x19164`) ignores a repeat. A change that moves
    the sensitivity (to 3 when on, back to the saved value when off) is
    answered with a READ_RESPONSE 0x0111. The handler saves 30 frames later;
    `0x22668` only passes the sensitivity to the DSS. Switch the pet filter,
    then reset the radar within 0.1 s of that answer, before the save, so it
    boots with the old value.
  - **Filter on:** the first burst's 0x0163 = 1 was answered with 0x0111 = 3,
    48 ms after init fired. A second burst 42 s later got no answer.
  - **Filter off:** the same, with 0x0111 = 2 (the saved sensitivity back).
  - **Control:** 8 bursts with nothing changed got no answer.
- **Frame period:** FW3 70 ms (CONFIRMED); FW1 149 ms (CONFIRMED, 2026-11-30: the per-frame heartbeat's interval, 8 frames, measured by the component; the 180- and 50-frame auto-detections took 27.0 s and 7.4 s).

### Stock ESP32 (CONFIRMED)

- Once per ESP boot, after the radar is ready, `after_radar_ready_poll`
  (`0x400e62b0`) replays the app's saved attribute values (17 parameters,
  stored as resource/value pairs) through the cloud write dispatcher
  (`0x400e335c`, via `radar_config_init_full` `0x400e5478`). Then it sends the
  grids, the zones (0x0114 and 0x0151), 0x0152 and 0x0153 per zone, and 0x0202.
- `lazy_read_and_publish_state` (`0x400e5c50`) READs 0x0102, 0x0116 and 0x0128
  while its cached values are zero. Every other WRITE is a forwarded cloud write.
- Watchdog: no 0x0102 in a 5 s tick resets the radar (`0x400e6078`).

### Component

1. Hold NRESET low for 500 ms, release it, wait 1 s and flush the UART.
2. Wait for the radar's second 0x0102 since it restarted. The first comes
   from its boot code, later ones from its per-frame function, so the second
   means the radar is running (FW1 frame 8, about 2.8 s after a reset). After
   a mode change, first wait for the ACK of the WORK_MODE WRITE: until then
   heartbeats come from the old image. At ESP boot the flush in step 1 drops
   the boot heartbeat, so init waits for the second per-frame one.

   Nothing else is sent before then either. The command queue holds what
   buttons, the mode select or the card ask for until the radar runs, and the
   init burst goes ahead of it. ACKs and answers to the radar's own reads
   bypass the queue. A radar reset drops whatever is still queued (logged).
3. Send the init burst, one WRITE at a time. Each WRITE waits up to 500 ms
   for its ACK and is sent at most 3 times; before each retry the component
   sends 64 zero bytes (see Parser recovery above).
   1. Settings: 0x0105, 0x0122, 0x0111, 0x0106, 0x0123,
      0x0158, 0x0162, 0x0163, 0x0157, 0x0112, 0x0170, 0x0172, 0x0173, then
      0x0168, 0x0169 (UINT32), 0x0179, 0x0177, 0x0178 and 0x0180 when
      configured. With `emulate_stock: true` only 0x0112 of these is sent in
      Sleep Monitoring.
   2. Grids: 0x0110, 0x0109, 0x0107 (empty unless configured).
   3. Per zone 0x0114, 0x0151 and 0x0152, then 0x0202, then 0x0153 per zone.
   4. READs of 0x0102, 0x0116, 0x0128 and 0x0101. If 0x0116 is not the mode
      saved on the ESP32, the component changes the mode again (5 counts as 3).
4. Publish the first states, once per radar boot: what the radar has reported
   since it started, and "no occupancy" for the rest. It can find someone who
   moves before init runs, and reports that only once.
5. When every command of the burst is done, log how long it took and set
   `radar_state` from "Init sent" to "Ready". A command is done once its ACK
   arrives (WRITE), it is sent (READ), or it is dropped after 3 tries. Any
   dropped SubID is logged; the radar keeps its saved value for it.
   - On FW1 the burst takes under a second. In 6 bursts on 2026-12-01, two
     needed one retry each (0x0109 and 0x0170, about 0.55 s in, in the pause
     after frame 8), and none dropped a WRITE.
   - The burst runs once per radar boot. Two more bursts were dropped:
     - one 45 s after the first heartbeat, on 2026-12-01: the first burst
       holds (see Startup above);
     - one on the first 0x0128 of each boot, on 2026-11-30: only FW1 reports
       0x0128 early (frame 8), FW2 every 300 frames, and FW3 only when READ.

Stock does send a startup burst, so whether FW3 needs the `emulate_stock` skip
is OPEN. The component never sends READs of 0x0112 or 0x0156 (the READ
handlers `0x104f4` and `0x11180` don't answer them), 0x0203, 0x0138, 0x0141
or anything in 0x0302–0x0306.

**Mode change** (`set_operating_mode`): the component clears its queue,
sends 0x0168, 0x0169, 0x0177 and 0x0178 (Sleep only, when set), 0x0156 (TRUE
for Sleep, FALSE otherwise), 0x0112 (mode 8 only: FALSE for Fall Detection,
TRUE for Fall + Positioning), then 0x0116. The WORK_MODE handler saves the
config block before it restarts (FW1 `0x13e44`, FW3 `0x16ec0`), so these
values persist. Asked for while the radar boots (including during an earlier
mode change's restart), these wait until it runs; the heartbeat count starts
again at the WORK_MODE ACK.

A mode the radar already runs is ACKed without a restart (FW1 `0x13e44`, FW2
`0xd298`, FW3 `0x16ec0`). That happens when the active option is picked again,
and between the two fall modes, which are both 8. So the component READs
0x0116 right before the WRITE. If the answer is the wanted mode, it sends the
init burst after the ACK and leaves every state alone, because the radar
reports only changes.

**Radar restarts.** A 0x0116 REPORT after init means that the radar restarted
by itself. The component drops what is queued and sends the init burst again,
as after a reset. If the REPORT comes while WORK_MODE waits for its ACK, the
radar took the mode and only the ACK was lost.

## Stock ESP32 registration table

The stock app registers SubIDs in a 139-entry table at DRAM `0x3ffb1158`. Each
32-byte entry holds the SubID (+0x00), data type (+0x02, 7 = any), a pointer to
the Aqara cloud resource ID (+0x04), the handler (+0x08), the cloud function
(+0x0C) and the allowed opcodes (+0x18 … +0x1C). The dispatcher (`0x400de81c`)
matches SubID and opcode; ACKs go straight to `0x400e1390`. Function names
(DROM `0x3f409d80`–`0x3f40a6b0`) match entries by position. `radar_*` handles
frames from the radar; `cloud_*` handles the cloud attribute and, for a
setting, sends the WRITE (or a READ_REQUEST for a cloud read with no value).
Resource IDs such as `3.51.85` are cloud attribute IDs, not versions; the
`3.1.85` … strings at DROM `0x3f40a6f4` are more of them (LIKELY per-zone
presence). A bare stem below means both `radar_<stem>` and `cloud_<stem>`
exist.

| SubID | Name | Handler | Cloud | Resource | Opcodes |
|-------|------|---------|-------|----------|---------|
| 0x0101 | `radar_hw_version` | `0x400de694` | — | — | 4 5 |
| 0x0102 | `radar_sw_version` | `0x400e4f28` | — | — | 4 5 |
| 0x0103 | `motion_detection` | `0x400e1ff4` | `0x400dfabc` | 13.27.85 | 4 5 |
| 0x0104 | `presence_detection` | `0x400e45c8` | `0x400dfa4c` | 3.51.85 | 4 5 |
| 0x0105 | `cloud_monitor_mode` | `0x400e1368` | `0x400e30a8` | 14.55.85 | 3 4 |
| 0x0106 | `cloud_closing_setting` | `0x400e1344` | `0x400e3018` | 14.47.85 | 3 4 |
| 0x0107 | `cloud_edge_lable` | `0x400e1324` | `0x400debc4` | 4.41.703 | 3 4 |
| 0x0109 | `cloud_import_export_lable` | `0x400e1304` | `0x400deab4` | 4.41.702 | 3 4 |
| 0x0110 | `cloud_interference_source` | `0x400e12e4` | `0x400de9a4` | 4.41.700 | 3 4 |
| 0x0111 | `cloud_presence_detection_sensitivity` | `0x400e12bc` | `0x400e2f80` | 14.1.85 | 3 4 |
| 0x0112 | `cloud_location_report_enable` | `0x400e1298` | `0x400e4e7c` | 4.22.85 | 3 |
| 0x0113 | `cloud_reset_absent_status` | `0x400e1268` | `0x400e2ee8` | 4.66.85 | 3 5 |
| 0x0114 | `radar_zone_map`, `cloud_detect_zone_setting` | `0x400e1224` | `0x400e428c` | 13.21.701 | 3 4 |
| 0x0115 | `detect_zone_motion` | `0x400e1ec8` | `0x400df978` | 13.21.85 | 4 5 |
| 0x0116 | `cloud_work_mode` | `0x400e0924` | `0x400e4cb8` | 14.49.85 | 3 4 5 |
| 0x0117 | `location_track_data` | `0x400e4a58` | `0x400df908` | 4.22.700 | 5 |
| 0x0120 | `radar_angle_sensor_data` | `0x400e5388` | — | 8.0.2116 | 1 |
| 0x0121 | `fall_detection` | `0x400e1e10` | `0x400df898` | 4.31.85 | 4 5 |
| 0x0122 | `cloud_left_right_reverse` | `0x400e11fc` | `0x400e2e50` | 14.51.85 | 3 4 |
| 0x0123 | `cloud_fall_detection_sensitivity` | `0x400e11d4` | `0x400e2db8` | 14.30.85 | 3 4 |
| 0x0125 | `radar_interference_auto_setting` | `0x400df7e8` | — | 4.41.701 | 4 5 |
| 0x0128 | `temperature` | `0x400e0888` | `0x400de918` | 0.30.85 | 4 5 |
| 0x0134 | `cloud_fall_overtime_report_period` | `0x400e11ac` | `0x400e2d2c` | 14.31.85 | 3 4 |
| 0x0135 | `fall_overtime_detection` | `0x400df760` | `0x400df6f0` | 13.25.85 | 4 5 |
| 0x0138 | `cloud_thermodynamic_chart_enable` | `0x400e1188` | `0x400e2c94` | 4.45.85 | 3 |
| 0x0139 | `cloud_interference_auto_enable` | `0x400e1164` | `0x400e2bfc` | 4.41.85 | 3 |
| 0x0141 | `thermodynamic_chart_data` | `0x400e4988` | `0x400df624` | 4.45.700 | 5 |
| 0x0142 | `detect_zone_presence` | `0x400e3cc8` | `0x400df5b4` | 3.0.85 | 4 5 |
| 0x0143 | `radar_device_direction` | `0x400e5318` | — | 13.35.85 | 1 |
| 0x0149 | `radar_edge_auto_setting` | `0x400df504` | — | 4.42.701 | 4 5 |
| 0x0150 | `cloud_edge_auto_enable` | `0x400e1140` | `0x400e2b64` | 4.42.85 | 3 |
| 0x0151 | `cloud_detect_zone_sensitivity` | `0x400e112c` | `0x400e2a94` | 14.10.85 | 3 4 |
| 0x0152 | `cloud_detect_zone_type` | `0x400e10bc` | `0x400e0ad0` | 4.210.701 | 3 4 |
| 0x0153 | `cloud_detect_zone_close_away_enalbe` | `0x400e1064` | `0x400e2988` | 4.210.85 | 3 4 |
| 0x0154 | `target_posture` | `0x400e0798` | `0x400df494` | 13.110.85 | 4 5 |
| 0x0155 | `people_counting` | `0x400e04c4` | `0x400df424` | 13.120.85 | 4 5 |
| 0x0156 | `cloud_sleep_report_enable` | `0x400e1040` | `0x400e28f0` | 4.68.85 | 3 4 5 |
| 0x0157 | `cloud_posture_report_enable` | `0x400e101c` | `0x400e2858` | 4.69.85 | 3 4 5 |
| 0x0158 | `cloud_people_counting_report_enable` | `0x400e0ff8` | `0x400e27c0` | 4.70.85 | 3 4 5 |
| 0x0159 | `sleep_data` | `0x400e47c4` | `0x400df3b4` | 13.106.701 | 5 |
| 0x0160 | `cloud_delete_false_target` | `0x400e0fd4` | `0x400e272c` | 14.56.85 | 3 |
| 0x0161 | `sleep_state` | `0x400e0414` | `0x400df344` | 13.2.85 | 4 5 |
| 0x0162 | `cloud_people_number_enable` | `0x400e0fb0` | `0x400e2694` | 4.71.85 | 3 4 5 |
| 0x0163 | `cloud_target_type_enable` | `0x400e0f8c` | `0x400e25fc` | 4.72.85 | 3 4 5 |
| 0x0164 | `realtime_people_number` | `0x400e0384` | `0x400df2d4` | 0.60.85 | 4 5 |
| 0x0165 | `ontime_people_number` | `0x400e02f4` | `0x400df264` | 0.61.85 | 4 5 |
| 0x0166 | `realtime_people_counting` | `0x400e0264` | `0x400df1f4` | 0.62.85 | 4 5 |
| 0x0167 | `sleep_presence` | `0x400e3bf8` | `0x400df184` | 3.52.85 | 4 5 |
| 0x0168 | `cloud_sleep_zone_mount_position` | `0x400e0f64` | `0x400e2564` | 14.58.85 | 3 4 |
| 0x0169 | `cloud_sleep_zone_size` | `0x400e0f40` | `0x400e247c` | 14.58.700 | 3 4 |
| 0x0170 | `cloud_wall_corner_mount_position` | `0x400e0f18` | `0x400e23e4` | 14.57.85 | 3 4 |
| 0x0171 | `sleep_inout_state` | `0x400e01ac` | `0x400df114` | 13.36.85 | 4 5 |
| 0x0172 | `cloud_dwell_time_enable` | `0x400e0ef4` | `0x400e234c` | 4.74.85 | 3 4 5 |
| 0x0173 | `cloud_walking_distance_enable` | `0x400e0ed0` | `0x400e22b4` | 4.75.85 | 3 4 5 |
| 0x0174 | `walking_distance_all` | `0x400dffec` | `0x400df034` | 0.63.85 | 4 5 |
| 0x0175 | `zone_people_number` | `0x400e009c` | `0x400df0a4` | 0.121.85 | 4 5 |
| 0x0176 | `sleep_event` | `0x400dff48` | `0x400defc4` | 13.3.85 | 4 5 |
| 0x0177 | `cloud_sleep_bed_height` | `0x400e0ea8` | `0x400e2218` | 1.10.85 | 3 4 |
| 0x0178 | `cloud_overhead_height` | `0x400e0e80` | `0x400e217c` | 1.11.85 | 3 4 5 |
| 0x0179 | `cloud_fall_delay_time` | `0x400e0e58` | `0x400e20e0` | 14.59.85 | 3 4 5 |
| 0x0180 | `cloud_falldown_blind_zone` | `0x400e0e38` | `0x400de6e0` | 4.41.705 | 3 4 |
| 0x0201 | `radar_debug_log_report` | `0x400df694` | — | — | 5 |

0x0127, 0x0202 and 0x0203 have no usable entry. Three SubID-0 entries are
cloud-only attributes, matched by position (LIKELY): `cloud_disturbance_enable`
(`0x400e51b0`, 4.23.85), `cloud_disturbance_time_setting` (`0x400e4fdc`,
8.0.2207) and `cloud_interface_ctrl_report` (`0x400e495c`, 8.0.2096). The
remaining SubID-0 entries are per-zone resources that reuse the 0x0152 and
0x0153 cloud writers.
