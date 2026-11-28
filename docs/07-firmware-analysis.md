# Firmware Analysis Guide

## Overview

This guide covers reverse engineering the stock Aqara ESP32 firmware using
Ghidra with the MCP plugin for Claude-assisted analysis.

## Prerequisites

### Hardware
- Aqara FP2 with UART wires attached (TP8, TP9, TP28)
- USB-UART adapter (3.3V logic level)

### Software
- **Ghidra 12.0.3** — https://ghidra-sre.org (native Xtensa support)
- **Java 21 LTS** (OpenJDK)
- **ghidra-esp32-flash-loader** (dynacylabs) — **required** for proper import
- **ghidra-mcp** (bethington) — MCP server for Claude-assisted analysis
- **esptool** — `pip install esptool`
- **Xvfb + XFCE** (for headless servers) — Ghidra needs a display

## Step 1: Dump the Firmware

**Important**: Do this BEFORE flashing ESPHome. The stock firmware contains the
light sensor driver, radar OTA code, and all protocol handlers.

```bash
# Hold TP28 (GPIO0) LOW during power-on to enter download mode
esptool.py --baud 230400 --port /dev/ttyUSB0 read_flash 0x0 0x1000000 fp2_stock.bin

# Label with unit's HomeKit digits — flash contains unit-specific calibration
```

## Step 2: Load in Ghidra

### Install the ESP32 Flash Loader (Critical)

**Do not use the raw binary loader.** It doesn't create cross-references,
which makes analysis nearly impossible. The flash loader maps segments,
imports SVD peripherals and resolves ROM symbols.

Clone with submodules. Without them `data/svd` is empty and no peripheral
blocks are created.

```bash
git clone --recursive https://github.com/dynacylabs/ghidra-esp32-flash-loader.git
cd ghidra-esp32-flash-loader
git checkout v12.0 && git submodule update --init
GHIDRA_INSTALL_DIR=/path/to/ghidra ./gradlew buildExtension
# Install: File → Install Extensions → select dist/*.zip → restart Ghidra
```

### Import the Firmware

1. Extract the `aqara_fw1` app partition (ota_0 at 0x20000 in the full dump).
   That is v1.3.3, the active slot, and every ESP32 address in these docs
   refers to it.
2. `File → Import File` → choose the **ESP32 Flash Image** loader; language
   **Xtensa:LE:32:default**. **Don't auto-analyse yet.**

### Fix the Memory Map Before Analysing

The loader has bugs that wreck decompilation if they're left alone:

- **Clear Volatile on every `app_*` block.** The loader marks the flash code
  block (named `app_IRAM0_400d0020`, but it's really IROM) and the IRAM/DRAM
  blocks volatile. Then every literal decompiles as a `RamXXXXXXXX` read.
- **Add `.bss`.** Delete the ROM ELF's `.bss_btdm` block, then add an
  uninitialised RW block at `0x3FFB4AEC`–`0x3FFDC1FF`.
- **Add peripherals.** Add volatile blocks at `0x3FF00000`–`0x3FF7FFFF` and
  `0x60000000`–`0x6003FFFF`.
- **Disable the "Shared Return Calls" analyzer.** It turns Xtensa
  intra-function `j` into call+return and splits functions in half.

### Analyse, Then Repair the Literal Pools

Run auto-analysis. Then:

- **Make every `l32r` target data** (pointer or dword), clearing any
  instructions decoded over it first. The pools sit mostly 64–256 KB
  *before* their functions, not just before them.
- **Delete** default-named functions that don't start with an `entry`
  instruction.
- **Create** functions at 4-aligned `entry` instructions that follow a
  return.

The author's Ghidra script `RepairEsp32App.java` automates all of this
(run it, run it again with `rounds=0`, then run `ApplyFidOnly.java` to apply
Function ID without re-running every analyzer). These scripts aren't
published in this repo yet.
That combination brought bad-instruction bookmarks from 35,115 to 134 and
literal slots decoded as code from 21,600 to 0.

### Library Names (Function ID)

The stock firmware is **ESP-IDF v4.4.6**; its Wi-Fi/PHY blob versions match
exactly (PHY `Aug 16 2023`). It was built with idf.py at `-Og`, with SPIRAM
support, the memw PSRAM cache workaround, and the `esp32-psram` newlib. A
FidB built from plain v4.4.4 examples matched less than a third as many
functions.

- **Apply:** attach `esp-idf-v4.4.6-psram.fidb` (Tools → Function ID →
  Attach existing FidDb), then run One Shot → Function ID. On fw1 that names
  about 3,270 functions. The FidB and its build scripts aren't in this repo
  yet.
- **Rebuild:**
  - clone esp-idf v4.4.6 with `--recursive`;
  - build the three reference apps with `idf.py build` (they use `genrefs.py`
    to reference every library function);
  - import the ELFs;
  - run `BuildEspIdfFidbV2.java out=… programs=programs.txt
    common=common_symbols.txt exclude=exclude_names.txt`.
- **Not covered:** the HomeKit ADK.

### Verify Proper Import

After import you should see:
- `app_DROM0_3f400020`: flash-mapped read-only data (strings live here)
- `app_IRAM0_40080000`: fast IRAM code
- `app_IRAM0_400d0020`: flash-mapped code (the main application; the name
  is the loader's, really IROM)
- `.text`: ROM code (about 2,400 ROM functions, named from `esp32_rom.elf`)
- your added `.bss` and peripheral blocks

If you only see a single `ram:` segment, the flash loader didn't work.
Expect about 9,500 functions in total (about 7,500 in the app), and a few
minutes of analysis, not seconds.

### Radar Images

Don't import the extracted radar `.bin` files as raw binaries at base 0;
that is how the original project's radar addresses ended up shifted (see
[08-radar-address-map.md](08-radar-address-map.md)). Parse each TI RPRC
image in `mcu_ota` and create one block per section at its load address,
language **ARM:LE:32:v7** (Cortex-R4F, ARM mode) for MSS and BSS. Add RAM
blocks: TCMB `0x08000000`, L3 `0x51000000`, `0x52080000`, peripherals
`0xFFF00000`. Ghidra has no C674x processor, so DSS sections can only be
loaded as data.

## Step 3: Set Up Ghidra MCP

### Install bethington/ghidra-mcp

```bash
git clone https://github.com/bethington/ghidra-mcp.git
cd ghidra-mcp
./ghidra-mcp-setup.sh --deploy --ghidra-path /path/to/ghidra
pip install -r requirements.txt
```

### Enable and Start

1. In Ghidra: `File → Configure → Configure All Plugins → GhidraMCP` (check it)
2. `Tools → GhidraMCP → Start MCP Server`
3. The server binds to a Unix domain socket at
   `/run/user/1000/ghidra-mcp/ghidra-<pid>.sock`

### Configure Claude Code

```bash
claude mcp add ghidra-mcp /path/to/ghidra-mcp/.venv/bin/python /path/to/ghidra-mcp/bridge_mcp_ghidra.py
```

The bridge auto-discovers UDS sockets. All 193 tools become available.

### Headless Server Setup

For servers without a display:

```bash
# Install Xvfb and a desktop
sudo pacman -S xorg-server-xvfb xfce4 x11vnc

# Start virtual display + desktop + VNC
Xvfb :1 -screen 0 1920x1080x24 -nolisten tcp &
DISPLAY=:1 startxfce4 &
x11vnc -display :1 -forever -nopw -listen 0.0.0.0 &

# Launch Ghidra
DISPLAY=:1 /path/to/ghidraRun &
```

Connect via VNC to configure the plugin, then Claude Code connects via MCP.

## Step 4: Analysis Targets

> **Which addresses are which (read this first).**
> - **ESP32 addresses** (`0x400d…`–`0x401f…`, `0x3f40…`, `0x3ffb…`) refer to
>   the stock app in the **ota_0 slot, version 1.3.3** (`aqara_fw1`, built
>   Jul 8 2025, ESP-IDF v4.4.6). The ota_1 slot holds 1.3.2: same code, but
>   its DROM strings sit 0x2DE0 lower, so `0x3f409d00` there is `0x3f406f20`.
> - **Radar addresses** (`FUN_000xxxxx`, `DAT_000xxxxx`) written before
>   2026-11-28 come from the original imports, which loaded each extracted
>   `.bin` as a raw binary at base 0. Inside each RPRC section they are offset
>   by a fixed amount (e.g. FW1 MSS code is +0xA8 in the first section).
>   [08-radar-address-map.md](08-radar-address-map.md) translates every cited
>   address to its real load address.
> - Ten hand-named ESP32 functions in the original project sat on literal
>   words or mid-function, e.g. `HandleCloud_Write_Dispatcher` @ `0x400e3399`
>   is 61 bytes into the real function at `0x400e335c`. They were moved in
>   the 2026-11-28 repair:
>
>   | Name | Old address | Moved to |
>   |------|-------------|----------|
>   | `HandleCloud_Write_Dispatcher` | `0x400e3399` | `0x400e335c` |
>   | `radar_cloud_attr_write_handlers_23` | `0x400e22b0` | `0x400e22b4` |
>   | `radar_ranget_sync` | `0x400e3e48` | `0x400e3dfc` |
>   | `radar_config_init_full` | `0x400e54d0` | `0x400e5478` |
>   | `radar_ota_set_flag` | `0x400d17c4` (literal word) | `0x400e6f60`* |
>   | `radar_ota_start_fn` | `0x400d1848` (literal word) | `0x400e75ac`* |
>   | `radar_ota_xmodem_result` | `0x400d18c4` (literal word) | `0x400e7c80`* |
>   | `init_radar_config_sequence` | `0x400de8f4` | inside `write_handler` `0x400de8f0` |
>   | `cloud_sleep_data_process` | `0x400df3f0` | inside `cloud_sleep_data` `0x400df3b4` |
>   | `radar_paraquery_sync` | `0x400d13c4` (literal word) | loaded by `HandleCloud_Write_Dispatcher` |
>
>   \* These three labels sat on literal words (probably the `__func__`
>   strings used in log calls). They were moved to the function that loads
>   the literal, which may be a caller rather than the named function itself:
>   `0x400e6f60` is the function the docs call `radar_ota_start`.

### Completed: Light Sensor Driver

**Status: SOLVED** — TI OPT3001 at I2C address 0x44. Driver implemented.

Key findings from RE:
- Source: `apps/user/hal/acceleration_ambinent_light.c`
- `FUN_400e8d24` — OPT3001 init: writes config to register 1
- `FUN_400e8d5c` — da218B init: `0x0E` to reg `0x11`, `0x40` to reg `0x0F`
- `FUN_400e8f8c` — Calibration init: reads NVS coefficients (lux_low_k/b, etc.)
- `FUN_400e8d84` — Lux getter: reads structure offset +8
- Calibration: linear k/b coefficients per range, stored in NVS
- **OPT3001 config value**: `0xC610` (auto-range, continuous, 100 ms conversion).
  Our ESPHome driver uses `0xCE10` (continuous mode). Aqara's single-shot
  approach saves power — sensor only converts when polled.

### Completed: Handler Function Name Table

**Status: SOLVED** — complete `radar_*` / `cloud_*` handler table extracted.

Extracted from DROM `3f409d00 - 3f40a6c0`. Maps every SubID to its local
handler (`radar_*`) and cloud relay handler (`cloud_*`). See
[02-uart-protocol.md](02-uart-protocol.md) for the full table.

Key discoveries:
- `radar_zone_people_number` — SubID **0x0175**, native per-zone counting (implemented)
- Cloud-only attributes found: bed height, overhead height, fall delay,
  blind zone, disturbance suppression
- OpCode dispatch table at `3f40a6cc` with 5 handler function pointers

### Completed: OpCode Dispatch Table

**Status: SOLVED** — all 5 opcode handlers identified.

Found at DROM `3f40a6cc`:
| OpCode | Handler Address |
|--------|----------------|
| 1 (RESPONSE) | `0x400DE904` |
| 2 (WRITE) | `0x400DE8F0` |
| 3 (ACK) | `0x400E1390` |
| 4 (READ) | `0x400DE8DC` |
| 5 (REPORT) | `0x400DE8C8` |

Note: Ghidra's auto-analysis did not create functions at these addresses.
Manual function creation in the GUI is needed before decompilation.

### Completed: Radar Firmware Version Table

Compatibility table at DROM `3f40a6f4`: versions `3.1.85` through `3.23.85+`.
The `.85` suffix is shared between ESP32 app (4.x.85) and radar (3.x.85)
firmware, likely a product variant identifier.

### Completed: Radar OTA (XMODEM-1K)

**Status: FULLY REVERSE ENGINEERED, implementation pending**

Complete OTA sequence decompiled from stock firmware:

**Phase 1 — Trigger bootloader:**
Send `WRITE SubID=0x0127 DataType=0x04(BOOL) Value=0x01` via standard
Aqara UART protocol at 890000 baud.

**Phase 2 — XMODEM-1K handshake:**
Radar enters bootloader and sends `'C'` (0x43) requesting CRC mode.
Wait up to 20 seconds for the handshake character.

**Phase 3 — Transfer loop:**
Send 1029-byte packets: `[STX(0x02)][BlkNum][~BlkNum][1024 data][CRC16-hi][CRC16-lo]`
- Block numbers start at 1, wrap at 256
- CRC: CRC-16/XMODEM (poly 0x1021, init 0x0000) — NOT CRC-16/MODBUS
- On ACK (0x06): next block. On timeout (3s): retry (max 5). On CAN (0x18): abort if >10

**Phase 4 — End transfer:**
Send EOT (0x04), wait for ACK. Retry up to 5 times on timeout.

**Key parameters:**

| Parameter | Value |
|-----------|-------|
| Block size | 1024 bytes (XMODEM-1K) |
| Header byte | STX (0x02) |
| CRC polynomial | 0x1021 (CRC-CCITT) |
| CRC init | 0x0000 |
| Start timeout | 20 seconds |
| Transfer timeout | 3 seconds per block |
| Max retries/block | 5 |
| Max CAN before abort | 11 |
| Packet buffer | 1029 bytes (0x405) |

**Firmware source partition:**
- Label: `mcu_ota`, type: DATA, sub_type: 0xFE
- Size: 4MB at flash offset 0x433000
- Access: `esp_partition_find_first(1, 0xFE, "mcu_ota")`

**Function addresses:**

| Function | Address | Purpose |
|----------|---------|---------|
| `radar_ota_start` | 0x400e6f60 | Init OTA, open partition, send 0x0127 |
| `ota_set_flag_send` | 0x400e6e8c | Sends WRITE 0x0127 BOOL=true |
| `xmodem_new` | 0x400e7440 | Allocate XMODEM context (28 bytes) |
| `xmodem_recv` | 0x400e7218 | 3-state XMODEM receive machine |
| `xmodem_build_packet` | 0x400e702c | Build 1029-byte XMODEM-1K packet |
| `xmodem_send_eot` | 0x400e7084 | Send EOT with retry |
| `xmodem_crc16` | 0x400e6fe4 | CRC-16/CCITT calculation |
| `xmodem_timer` | 0x400e7348 | Timeout handler |
| `radar_ota_result` | 0x400e6db8 | Completion handler |

**Source files** (from embedded strings):
- `apps/user/ota/radar_ota.c`
- `apps/user/ota/xmodem.c`
- `apps/user/hal/radar.c`

### Completed: SubID 0x0203 (sleep-stage setter)

**Status: CORRECTED 2026-11-28** — 0x0203 is **not** a zone-config sync.

Call chain on the ESP side:

```
FUN_400e5f78   counts 3 consecutive cloud-write failures
  └─ FUN_400e5ebc   "timeout reset": resets detection state, sets flag 0x3ffb6629
radar_sw_version()         @ 0x400e4f28  (heartbeat handler)
  └─ if (sleep_report_enable==1 || work_mode==9) and flag set: clear flag,
     heartbeat_config_sync()   @ 0x400decd4  → one WRITE 0x0203 UINT8 state[+0x257]
```

Radar side: FW1 `FUN_0002790c` and FW3 `FUN_0002dc74` log `"Sleep Stage:%d"`,
write the value to `*(cfg+0xb78)+7` and set a flag. So 0x0203 **sets the
sleep stage**, and stock writes it **once**, only after a timeout reset.

The component used to send 0x0203 = 0 at init and an incrementing counter on
every heartbeat in sleep mode, which overwrote FW3's sleep-stage field. It
no longer sends 0x0203. (Radar function addresses here are from the old
base-0 imports; see [08-radar-address-map.md](08-radar-address-map.md).)

### Completed: Three Radar Firmware Images Identified

**Status: VALIDATED (layout corrected 2026-11-28)**. `mcu_ota` holds five TI
`MSTR` multicore containers plus a trailer. Every container's CRC32 checks
out, and so does the trailer CRC32.

In each `MSTR` header, word 1 is the **number of files** and word 2 is the
**device ID** (0x37). It is not "version / 55 files", as earlier notes said.

| Offset | Container | Files | CRC32 | Content |
|-------|-----------|-------|-------|---------|
| 0x000000 | FW1 SBL | 1 (MSS) | 0x5F97B23D ✓ | SBL boot loader (has `SBL_WORK_MODE_OFFSET`) |
| 0x012000 | FW1 app | 3 (MSS 0x35510000, BSS 0xB5510000, DSS 0xD5510000) | 0xD8B3A3AA ✓ | Zone detection, people counting |
| 0x0C0000 | FW2 SBL | 1 (MSS) | 0x8EDF2D7A ✓ | SBL boot loader (no work-mode offset) |
| 0x0D2000 | FW2 app | 3 (MSS, BSS, DSS) | 0xD83C969D ✓ | Fall detection with DSP scoring |
| 0x1A0000 | FW3 app | 3 (MSS, BSS, DSS) | 0xA579DCB8 ✓ | Vital signs |
| 0x250000 | Trailer | — | 0x3D8793EC | `www.aqara.com` + LE CRC32 of `[0, 0x25000D)` |

DSS load addresses are in C674x L2/L3 (0x7E0000–0x820000, 0x2000xxxx).

**Naming correction (supersedes earlier notes):** each of the extracted `.bin`
files used for RE is a **whole app container (MSS + BSS + DSS)**, not a single
core's image:
- `fp2_radar_mss.bin` = FW1 app (mcu_ota 0x120B0–0xC0000)
- `fp2_radar_dsp.bin` = FW2 app (it isn't DSP code)
- `fp2_radar_vitalsigns.bin` = FW3 app (0x1A00B0–0x250011, including the trailer)

The `typeN` suffix on `analysis/subimages/*` files is the section count. You
can't turn a container into a flat image by stripping a 48-byte header: it has
13 non-contiguous sections.

**Shared block:** the identical 247,416-byte block (same SHA256) in all three
apps is the **BSS RF firmware** (0x3C678 bytes, 12 sections). It is not a
shared TI-RTOS runtime.

**OTA requirements:** send the raw `mcu_ota` content, trailer included. FW3
has no SBL container of its own.

### SBL OTA Safety Assessment

**Status: VALIDATED** — SBL decompiled in Ghidra (`fp2_sbl.bin`, ARM:LE:32:v7).

### SBL Boot Logic (Ghidra-decompiled: SBL main, real address `0x850`; `FUN_000007d8` in the old base-0 import)

**Boot parameter table** (16 bytes at QSPI + 0x030000):

| Byte | Field | Description |
|------|-------|-------------|
| 0 | Magic | 0xAA (valid config marker) |
| 2 | `SBL_WORK_MODE_OFFSET` | Work mode: 3=zone, 8=fall, 9=sleep |
| 4 | `SBL_SLEEP_ENABLE_OFFSET` | Sleep enable flag (0 or 1). **Dead code in practice** — FW3 never writes config+0xb6c to a non-zero value, so this stays 0 permanently. FW3 activation routes exclusively through byte[2]=9. |
| 5 | `SBL_OTA_VERIFY_OFFSET` | OTA pending flag: 1=new firmware waiting |
| 15 | End marker | 0x55 |

**Firmware selection logic** (decompiled from FUN_000007d8 in `fp2_sbl.bin`):

```
1. Read boot params from QSPI + 0x030000
2. If OTA pending (byte[5] == 1):
     Verify OTA image at QSPI + 0x510000 (FUN_0000a6b0)
     If verify fails → load BACKUP from QSPI + 0x040000
     If verify passes → fall through to normal selection
3. Normal selection (FUN_0000a038 reads byte[4]=sleep_enable, FUN_0000a0bc reads byte[2]=work_mode):
     If sleep_enable == 1 OR work_mode == 9:
       → Load from QSPI + 0x460000  (FW3 vital signs)
       → Backup at QSPI + 0x040000
     Elif work_mode == 8:
       → Load from QSPI + 0x392000  (FW2 fall detection)
       → Backup at QSPI + 0x100000
     Else (default):
       → Load from QSPI + 0x2D2000  (FW1 zone detection)
       → Backup at QSPI + 0x040000
4. If load fails → fall back to backup address
```

**Only `work_mode == 9` triggers FW3 in practice.** The `sleep_enable == 1`
branch exists in the SBL but is effectively dead code on this device: scanning
the FW3 MSS binary for stores to `config+0xb6c` (the source of SBL byte[4])
finds only cold-init zeroing and WORK_MODE-handler clearing — no writer ever
sets it to a non-zero value. The stock Aqara app appears to write
`SLEEP_REPORT_ENABLE` (SubID 0x0156) with value 9 for cloud-symmetry, but in
FW3 the dispatcher routes that WRITE to a logger-only handler (FUN_0001fbf8),
so it never reaches any config field.

### Radar QSPI Flash Layout (Ghidra-confirmed)

| QSPI Address | Content | Source |
|---|---|---|
| 0x000000 | SBL boot loader | — |
| 0x030000 | Boot parameter table (16 bytes) | FUN_00009fb4, FUN_0000a038, FUN_0000a0bc |
| 0x040000 | Backup factory default image | SBL main fallback path |
| 0x100000 | Backup for fall detection mode | SBL main mode-8 fallback |
| 0x2C0000 | Start of the OTA write window (= `mcu_ota` offset 0) | Arithmetic below |
| 0x2D2000 | FW1 Zone Detection app (= 0x2C0000 + 0x12000) | DAT_00000cc8 = 0x002D2000 |
| 0x392000 | FW2 Fall Detection app (= 0x2C0000 + 0xD2000) | DAT_00000ccc = 0x00392000 |
| 0x460000 | FW3 Sleep/Vital Signs app (= 0x2C0000 + 0x1A0000) | SBL main |
| 0x510000 | `www.aqara.com` marker (= 0x2C0000 + 0x250000) | SBL verify reads 13 bytes here |

**The QSPI layout is the `mcu_ota` layout shifted by 0x2C0000.** Every app
address the SBL boots from is 0x2C0000 plus that app's offset in `mcu_ota`, and
the "verify" address is 0x2C0000 plus the trailer offset. So the 2.4 MB OTA
stream lands raw at QSPI 0x2C0000–0x510011, directly over FW1, FW2 and FW3.
Nothing is reformatted, and there is no separate staging area. (Earlier
revisions of this section said the opposite in places.)

**The 2.4 MB `mcu_ota` content is the complete OTA payload.** It is not an
"incomplete backup" of the radar's QSPI: the regions below 0x2C0000 (SBL, boot
parameters, factory backups) are never part of an OTA.

### OTA Safety (Ghidra-confirmed)

**Outside the OTA write window (0x2C0000–0x510011):**
- SBL at 0x000000 ✓
- boot parameters at 0x030000 ✓
- factory backups at 0x040000 and 0x100000 ✓

**Inside it:** all three live apps and the marker. An interrupted transfer
leaves them partly overwritten.

**SBL verify is a marker compare, not a CRC or signature check.** The verify
routine (`0xA728` at the SBL's real load address; `FUN_0000a6b0` in the old
base-0 import) reads 13 bytes at base+0x510000 and `strcmp`s them against the
expected marker. The trailer CRC32 is not checked. Per-segment CRC checks do
happen when the SBL loads an RPRC image (see *Authentication Mechanism*
below), and a failed load falls back to the backup image.

**The SBL contains no XMODEM receiver.** The image-parser state machine
(`0x429c`; `FUN_00004224` in the old import) is only reached from the QSPI
loader path, and no radar image contains a CRC-16/CCITT table or the 0x1021
constant. So the receiver is most likely the running radar app, probably
using hardware CRC. That part is PLAUSIBLE, not confirmed.

**Recovery assessment (corrected):**

| Scenario | Recovery | Risk Level |
|---|---|---|
| Probe (0x0127, then CAN) | Reset → boots existing app | Low (0x0127 may rewrite boot params) |
| XMODEM transfer aborted or power lost | Live apps partly overwritten → image load fails → SBL boots factory backup | **Medium**: radar returns on the factory image |
| Transfer OK, marker missing | SBL boots backup | Medium |
| Transfer OK, verify OK | Boots the image for the current work mode | Safe |
| SBL corruption | **Bricked**; needs SOP-pin recovery | Very unlikely: OTA never writes there |

### Complete OTA Flow (corrected)

```
1. ESP32 sends SubID 0x0127 (OTA_SET_FLAG=true) to the radar app, once, no ACK
   → Stock ESP32: ota_set_flag_send at 0x400e6e8c
   → ESPHome: ota_send_trigger_frame_()
   → FW1 MSS 0x1DD18 ("module upgraded:%d") rewrites boot params at QSPI 0x30000
     (bytes [1] and [5]). This is likely the 0x0127 handler (PLAUSIBLE).

2. The radar emits 'C' and receives XMODEM-1K:
   → Stock ESP32: xmodem_build_packet 0x400e702c, reads the mcu_ota partition
   → 1024-byte blocks, CRC-16/XMODEM (poly 0x1021, init 0, sent big-endian), STX framing
   → 2369 blocks; last block padded with flash 0xFF
   → Data is written raw to QSPI 0x2C0000 + offset (see layout above)

3. End of transfer: stock sends EOT up to 5 times and treats CAN after EOT as success.

4. On the next boot the SBL reads boot params; if the OTA flag is set it checks
   the 13-byte marker at 0x510000, then selects the app by WORK_MODE
   (0x2D2000 / 0x392000 / 0x460000), falling back to the backup if loading fails.
```

**Stock ESP32 XMODEM functions** (from earlier RE, confirmed present):

| Function | Address | Purpose |
|---|---|---|
| `radar_ota_start` | 0x400e6f60 | Init OTA, open mcu_ota partition |
| `ota_set_flag_send` | 0x400e6e8c | Send WRITE 0x0127 BOOL=true |
| `xmodem_new` | 0x400e7440 | Allocate XMODEM context |
| `xmodem_build_packet` | 0x400e702c | Build 1029-byte XMODEM-1K packet |
| `xmodem_recv` | 0x400e7218 | 3-state receive machine |
| `xmodem_send_eot` | 0x400e7084 | Send EOT with retry |
| `xmodem_crc16` | 0x400e6fe4 | CRC-16/CCITT |

### Authentication Mechanism (Ghidra-confirmed: FUN_00000cd4)

**The "authentication" is CRC integrity verification, NOT cryptographic signing.**

FUN_00000cd4 uses the TI CRC hardware driver to compute a CRC signature over
each RPRC segment, then compares it against pre-computed values stored in the
MSTR header segment descriptors (at offsets +0x8a8 and +0x8ac in the segment
array). Functions involved:
- `FUN_0000b9a0` — get CRC transaction ID
- `FUN_00007908` — compute CRC signature over data
- `FUN_0000bcac` — read computed signature result
- Compare against stored values → `"verify success!"` or `"verify failure!"`

**Stock firmware images from `mcu_ota` will pass** because their MSTR headers
contain the correct pre-computed CRC values. Modified or custom firmware would
fail because the CRC would not match.

### XMODEM-1K Protocol — CONFIRMED

**The stock ESP32 XMODEM state machine has been fully decompiled (FUN_400e7218).**
The protocol between ESP32 and radar SBL is standard XMODEM-1K with CRC-16:

```
ESP32 sends:  WRITE SubID=0x0127 DataType=BOOL Value=1
              (FUN_400e6e8c: exactly matches our ESPHome implementation)

Radar:        Restarts into SBL → sends 'C' (0x43) for CRC mode handshake

ESP32 state machine (FUN_400e7218):
  State 0 (WAITING): wait for 'C' or NAK → State 1
  State 1 (TRANSFER): send 1029-byte blocks, wait for ACK → next block
                       if offset >= total_size → send EOT → State 2
  State 2 (ENDING):   wait for ACK → completion callback
  
  CAN (0x18): cancel counter, abort after 10
  Retries: max 5 per block (FUN_400e7128)

Packet format (FUN_400e702c):
  [STX=0x02] [Block#] [~Block#] [1024 data bytes] [CRC-16 HI] [CRC-16 LO]
  Total: 1029 bytes per packet

Data source: read callback at context+0x24, reads from mcu_ota partition
  Offset tracked at context+0x10, incremented by 0x400 per block
```

**Our ESPHome XMODEM-1K implementation is compatible.** The packet format,
handshake protocol, ACK/NAK handling, retry logic, and EOT sequence all match
the stock ESP32 firmware's implementation. The SBL's XMODEM receive handler
is likely in the Thumb code region of the SBL binary (not fully disassembled)
but responds with standard XMODEM 'C'/ACK/NAK bytes.

### Firmware Selection: All Three Images Sent Together

`xmodem_new` (FUN_400e7440) is called with callbacks including a flash read
function that reads from the `mcu_ota` partition (opened via
`esp_partition_find_first(1, 0xFE, "mcu_ota")` in FUN_400e9d90).

The ESPHome `ota_detect_firmware_size_()` finds the end of the data, the
last non-0xFF byte (0x250011 = 2,424,849 bytes). It requires the
`www.aqara.com` + CRC32 trailer there and checks the CRC, then rounds up to a
1024-byte XMODEM block boundary.

**The ENTIRE mcu_ota content (all three firmwares) is sent as one transfer:**
- Transfer size: 2,425,856 bytes (2,369 blocks)
- Contents: FW1 SBL + app (768KB), FW2 SBL + app (896KB), FW3 app (704KB), trailer

The stream lands **raw** at radar QSPI 0x2C0000 + offset, so the apps end up
at 0x2D2000 / 0x392000 / 0x460000 and the marker at 0x510000 (see *Radar
QSPI Flash Layout*). Nothing parses MSTR containers during the transfer, and
the SBL contains no XMODEM receiver. The boot parameter table at
QSPI+0x030000 then determines which image boots.

**What we still don't know:**
- **The erase strategy.** The radar-side receiver (most likely the running
  app) and its QSPI erase routine haven't been located.
- **Whether the Xtensa code at 0x400e6d90 passes a sub-range of the
  partition** (could not decompile the function that calls xmodem_new).
- **Why ESPHome's transfer is so much slower than stock** (~720 ms per
  block, against well under 50 ms).

### Completed: SubID Data Formats & Radar Firmware Validation

**Status: SOLVED** — all priority formats decoded. Validated against
decompiled TI IWR6843 radar firmware (`fp2_radar_mss.bin` = FW1 DSS, ARM:LE:32:v7).

| SubID | Name | Radar FW Function | Decoded Format | Validated? |
|-------|------|-------------------|---------------|------------|
| 0x0104 | PRESENCE_DETECT | `FUN_00026a10` | UINT8 strictly 0/1 | **YES** |
| 0x0142 | ZONE_PRESENCE | `FUN_0000f218` | UINT16 [zone_id, 0/1] | **YES** |
| 0x0115 | ZONE_MOTION | `FUN_0000f218` | UINT16 [zone_id, state] even/odd | **YES** |
| 0x0175 | ZONE_PEOPLE_NUMBER | `FUN_0001f360` | UINT16 [zone_id, count] | **YES** |
| 0x0165 | ONTIME_PEOPLE_NUMBER | `FUN_0001f360` | UINT32 (uint16 zero-ext) | **YES** |
| 0x0121 | FALL_DETECTION | **NOT FOUND** | Not sent by radar | **ISSUE** |
| 0x0154 | TARGET_POSTURE | `FUN_000229d0` | UINT16 [zone_id, posture] | **YES** |
| 0x0159 | (unknown) | — | **Not emitted by FUN_00006c84** — prior note was wrong. 0x0159 may be emitted elsewhere in FW3 but hasn't been traced to a specific emit site. Our older SLEEP_DATA float decoder was based on TI reference debug strings and was never confirmed on the wire. | **NO** |
| 0x0117 | One target record (FW3) | `FUN_00006c84` at `0x00006e2c` | A normal 0x0117 frame with one 14-byte target record, every 16 frames. It does **not** carry HR/BR ×100 (corrected 2026-11-28); vitals come only on 0x0159. Gated on cfg+0xb8 == 1, frame counter > 15 (≈1.1 s) and target count (0x0802ba24) ≠ 0. FW3 also sends a count-0 0x0117 when the sleeper leaves the bed (`FUN_0002dce8`). | **YES** (2026-04-22) |
| 0x0159 | SLEEP_DATA (primary vitals) | `FUN_00006c84` at `0x0000701a` | 12-byte direct-u8 BLOB: `[tid][0][0][HR_bpm u8][0][HR_conf][BR_bpm u8][0][BR_conf][state][stage][event]`. Ungated once track allocated. | **YES** (2026-04-22) |
| 0x0121 | FALL_DETECTION_RESULT (FW2) | radar emit `0x0001db92` → ESP handler `0x400e5388` | UINT8 (0=clear, non-zero=fall) | **YES** (2026-04-23) |
| 0x0161 | SLEEP_STATE | `FUN_00026fcc` | UINT8 (0=awake, 1=light, 2=deep only) | partial |
| 0x0167 | SLEEP_PRESENCE | `FUN_00026a58` | UINT8 strictly 0/1 | partial |
| 0x0171 | SLEEP_IN_OUT | `FUN_0002df1c` (vs) | UINT8 (0=exit, 1=enter) | partial |
| 0x0176 | SLEEP_EVENT | `FUN_0002cf68` (vs) | UINT8 (1=light, 2=deep transition) | partial |

Key findings from validation:
- **0x0121 is FALL_DETECTION_RESULT, emitted directly by FW2 radar**
  (`movw r1, #0x121` at radar `0x0001db88`). Corrected 2026-04-23 after
  earlier sessions mis-identified the handler. Prior claim of
  "SubID 0x0306" was fiction — no MSS firmware emits 0x0306. Prior
  claim that 0x0121 was "angle sensor" was from a mis-read dispatch
  table. Prior claim that fall came via 0x0155 PEOPLE_COUNTING was
  wrong — 0x0155's `ontime` field is dwell time, not fall state.
- **0x0155 PEOPLE_COUNTING is dwell time, not fall** — 7-byte BLOB2:
  `[ZoneID:1][Count:2 BE][DwellTime:4 BE]`. DwellTime = 0.15 × frame_count.
- **SLEEP_STATE has no REM** — only values 0, 1, 2 produced by radar state machine
- **Sleep sensors (0x0159, 0x0161, 0x0167) only produced by FW3** — the vital signs
  DSP code does not exist in FW1. Scene mode 9 alone is insufficient.
- **0x0142 and 0x0115 sent together** from same function on zone transitions
- **Presence values strictly 0/1** — never other non-zero values

### Completed: Scene Mode and Operating Mode Analysis

**Status: CORRECTED 2026-11-28**

- **FUN_00013d9c**: Scene mode write handler. Writes to flash + restarts.
  Modes 3/5 clear `sleep_report_enable`. Mode 9 does not.
- **FUN_000257d4**: Boot-time override. If `sleep_report_enable=1`, forces mode 9.
- **FUN_00025dfc** is TI mmWaveLink's **message-class mapper** (called from
  FUN_000283c0), not a "SubID-to-scene mapper". The earlier claim that any
  0x01xx frame with opcode != 1 forces mode 3 was wrong, and so was the ACK
  suppression the component built on it.
- **Sleep and presence are mutually exclusive**: different chirp configs,
  different DSP.
- **Switching modes does NOT require radar OTA.** All three images are
  resident in the radar's QSPI. WORK_MODE (0x0116) = 3/8/9 is saved to the boot
  parameter table, and the SBL boots FW1/FW2/FW3 (0x2D2000/0x392000/0x460000).

Radar addresses in this section are from the old base-0 imports; see
[08-radar-address-map.md](08-radar-address-map.md).

### Completed: 0x0155 PEOPLE_COUNTING and Fall Detection Path

**Status: SOLVED 2026-04-23** — fall detection uses SubID **0x0121**,
emitted directly by FW2 radar. Earlier claims of 0x0306 or 0x0155
were both wrong.

- **0x0155** is people counting + dwell time. `ontime_value = 0.15 × frame_count`.
  Non-zero whenever anyone is present. NOT a fall indicator.
- **0x0121** is FALL_DETECTION_RESULT. FW2 emits it at radar offset
  `0x0001db92` (loads `[r0+0x50c]`; `movw r1,#0x121`, op 5). Stock ESP routes
  via RAM dispatch `0x3ffb13b8` → handler `0x400e1e10`. (An earlier version
  cited `0x3ffb13a0` → `0x400e5388`, which is the 0x0120 entry.) UINT8: 0=clear, non-zero=fall.
  Stock stores the raw u8 without a type-A/type-B interpretation.
- **Fall detection algorithm** uses a state machine tied to the
  FW2-specific DSP fall scoring. FW1's fall capabilities are limited.
- **FW2 has enhanced fall detection** with DSP scoring, height estimation,
  and a small custom neural network.
- **Superseded prior claims** (preserved so old analyses don't resurface):
  "0x0306" was fiction — no MSS firmware emits 0x0306 at all. "0x0121
  = angle sensor" was a mis-reading of the stock ESP dispatch table.

### Completed: NVS Lux Calibration

**Status: FULLY REVERSE ENGINEERED**

The stock firmware applies a two-range piecewise linear calibration to
OPT3001 readings, **in whole lux** (re-verified 2026-11-28 in `FUN_400e8238`,
the per-sample read, with literals read by hand from the literal pool; an
earlier version of this section said centilux, which was wrong):
`calibrated_lux = filtered_lux * k + b`

**Calibration init** decompiled from `FUN_400e8f8c`. NVS keys are in the
`"fctry"` (factory) partition, NOT the regular `"nvs"` partition.
`FUN_400e8f8c` initialises k and b to 0.0; it doesn't load the defaults below.

**NVS keys and data types:**

| Key | Stored As | Conversion | Use |
|-----|-----------|------------|-----|
| `lux_low_k` | int16 blob | ÷ 1000.0 → float | Low range slope |
| `lux_low_b` | int16 blob | ÷ 10.0 → float | Low range intercept |
| `lux_high_k` | int16 blob | ÷ 1000.0 → float | High range slope |
| `lux_high_b` | int16 blob | ÷ 10.0 → float | High range intercept |
| `lux_low_min` | int32 blob | direct (lux) | Logged only, never used |
| `lux_low_max` | int32 blob | direct (lux) | Crossover, compared with the *uncalibrated* filtered lux |
| `lux_high_min` | int32 blob | direct (lux) | Lower bound when only the high range is valid |
| `lux_high_max` | int32 blob | direct (lux) | Only tested for ≠ 0 |

**Algorithm** (`FUN_400e8238`):
```
raw   = (uint)(pow(2, E) * R) * 0.01          // OPT3001 reg 0, truncated to whole lux
// first 10 samples after boot discarded; then 10-entry ring buffer:
x     = (>=3 non-zero) ? (sum - max - min) / (n - 2) : sum / n
low_ok  = lux_low_max  != 0 && low_k  > 0
high_ok = lux_high_max != 0 && high_k > 0
if low_ok && high_ok:  cal = (x > lux_low_max) ? x*high_k + high_b : x*low_k + low_b
elif high_ok:          cal = x*high_k + high_b;  if cal < lux_high_min: cal = x*3.855 + 1.4
elif low_ok:           cal = x*low_k + low_b;    if cal > lux_low_max:  cal = x*3.876 + 2.9
else:                  cal = x*3.855 + 1.4;      if cal > 160:          cal = x*3.876 + 2.9
cal = clamp(trunc(cal), 0, 83000)             // lux; OPT3001 full scale ~83.8 klux
```
The result is stored at state+8 (state struct 0x3ffb79a0). The getter
`0x400e8d84` returns it, `FUN_400e5de8` sends it to the cloud as `"%u"` on
resource `0.4.85`, and HomeKit gets it as an unscaled float.

**Built-in defaults** (doubles at `0x400d1974`–`0x400d1980`, used when there
is no valid NVS calibration): low range k=3.855, b=1.4; high range k=3.876,
b=2.9; switch to the high range when the low result exceeds 160 lux. Because
the sensor sits behind the front window, even uncalibrated units get about
3.9× gain.

**This unit's extracted values** (from `fp2_fctry.bin`):
```
Low range:  k=4.143, b=0.9    (5-150 lux)
High range: k=4.868, b=-24.9  (160-2000 lux)
Accelerometer corrections: x=-19, y=2, z=-22
```

**Filtering:** 10-sample circular buffer with trimmed mean (discard
highest and lowest when ≥3 non-zero samples), applied **before** calibration.
First 10 readings after boot are discarded as warmup. `aqara_fp2_accel`
doesn't replicate this; add an ESPHome `filters:` block if you want smoothing.

**Implementation notes:**
- Factory partition: `esp_partition_find_first(ESP_PARTITION_TYPE_DATA, 0xFF, "fctry")`
- NVS blob format: 2-byte blobs for int16, 4-byte blobs for int32
- All values are in lux. `aqara_fp2_accel` implements the algorithm above
  (`calibrate_lux_()`), keeping fractional lux instead of truncating.
- The factory NVS survives ESPHome flashing only if `fctry` isn't erased (FLASHING.md
  erases up to 0x433000 only) and the partition table lists it (`partitions_fp2.csv` does)

### Completed: FW3 MSS + DSS — Vital Signs Activation and Row-Noise Trap

**Status: FULLY MAPPED (2026-04-21)** — supersedes earlier notes that
hypothesized FW3 was abandoned or required binary patches.

#### FW3 MSS emit pipeline (Ghidra, `fp2_radar_vitalsigns.bin`)

`FUN_00006c84` is the 0x0117 emitter. It is called from `FUN_0002ad1c` (a task
loop that pends on an IPC semaphore from the DSS). Three gates in series must
all pass:

1. `config+0xb8 == 1` — LOCATION_REPORT_ENABLE gate. Set by the 0x0112 WRITE
   handler at 0x2c9c8. The driver sends this during init.
2. `*(DAT_00006f60 + 0x28) > 15` — rate limiter. This counter increments every
   frame and resets only on successful emit. Not a stabilization window;
   caps emissions at ≈one per 16 frames (≈800ms at 20Hz).
3. `target_count != 0` — the DSS-reported target count, passed as param_9.
   Read from shared-memory byte at `0x0802ba6c - 0x48`. This is the critical
   gate for vital-signs operation.

When all three pass, the emitter writes a 14-byte per-target block to
`*(config+0x500)` at offsets 0..13:

| Offset | Field | Encoding |
|--------|-------|----------|
| 0 | count | 1 (fixed) |
| 1 | track_id | u8 |
| 2-3 | HR × 100 | u16 big-endian |
| 4-5 | BR × 100 | u16 big-endian |
| 6-13 | zero | padding |

Payload is sent as 0x0117 REPORT (opcode 5). Driver must decode 0x0117 as
vitals in FW3 and as X/Y tracking in FW1/FW2 — same SubID, different layout.

#### FW3 WRITE dispatcher map

`FUN_00009e80` routes WRITE SubIDs to per-attribute handlers. Verified 2026-04-21:

| SubID | Handler | Writes | Type | Notes |
|-------|---------|--------|------|-------|
| 0x0112 | `location_report_enable_handler` @ 0x2c9c8 | `+0xb8` | u8 | Opens HR/BR emit gate |
| 0x0116 | `FUN_00016e18` | SBL boot params in flash | — | Triggers flash save + radar restart |
| 0x0122 | `FUN_0002a830` | `+0x510` | u8 | LEFT_RIGHT_REVERSE. `0x2dd50` mirrors X when it is 1, or 2 with a reversed device direction. It only negates X (in `0x2b808`); it does not activate the bed region (corrected 2026-11-28) |
| 0x0143 | `FUN_0002d068` | `+0x5b8` | u8 | DEVICE_DIRECTION (our reverse-read answer); feeds the 0x0122 auto mode |
| 0x0156 | `FUN_0001fbf8` | — | — | **SLEEP_REPORT_ENABLE — logger only, NO-OP**. Prints current flash params; does not write any config field. |
| 0x0168 | `FUN_0002b228` | `+0xb94` | u8 | SLEEP_MOUNT_POSITION (0-3 clamped) |
| 0x0169 | `FUN_00029f48` | `+0xb98` | u32 | SLEEP_ZONE_SIZE packed `(width_cm<<16)\|length_cm` |
| 0x0170 | `FUN_0002b27c` | `+0xb9c` | u8 | WALL_CORNER_POS (mounting orientation for general tracking; distinct from SLEEP_MOUNT_POSITION) |
| 0x0173 | `FUN_0002ae24` | `+0xba1` | u8 | WALK_DISTANCE_ENABLE (also clears `+0xba4` cached walk-distance accumulator on change) |
| 0x0177 | `FUN_0002bfa0` | `+0xb92` | u16 | SLEEP_BED_HEIGHT |
| 0x0178 | `FUN_0002c4a4` | `+0xbb0` | u16 | OVERHEAD_HEIGHT (range [150,400], default 220) |

**SBL byte[4] is permanently 0 on this device.** Scanning the FW3 binary for
all stores to `config+0xb6c` returns only cold-init zeroing and WORK_MODE
clear-to-zero. No WRITE handler sets it non-zero. So the SBL
`sleep_enable==1` firmware-selection branch is dead code, and `work_mode==9`
is the sole path to FW3 boot.

#### FW3 geometry functions (Ghidra)

Bed-region geometry built by `FUN_00006390` in DSS task. Helpers:

- `FUN_0002e768` — width in meters = `(zone_size>>16) / 100.0`
- `FUN_0002e740` — length in meters = `(zone_size & 0xFFFF) / 100.0`
- `FUN_0002b760` / `FUN_0002b850` — mount_position X/Y offset, returns 0 when
  `FUN_0002dca8()` returns 0 or mount_position ∈ {0,3}
- `FUN_0002b620` — mount_angle in radians = `π × (90 - *(config+0x508)) / 180`

`FUN_0002dca8` is a boolean gate:
```
return (config+0x510 == 1)
    OR (config+0x510 == 2 AND config+0x5b8 ∈ {4, 7})
```
Fresh-init defaults: `+0x510=2`, `+0x5b8=3` → returns 0 (geometry disabled).
Driver's init sends `FALL_SENSITIVITY=1` which writes `+0x510=1`, enabling it.

#### FW3 DSS — C674x DSP code analysis (2026-04-21)

`fp2_radar_vitalsigns.bin` is the MSS (Cortex-R4F) slice only. The complete
FW3 image is packaged as three TI RPRC subimages (RPRC magic = `"RPRC"`):

| File | Type | Size | Contents |
|------|------|------|----------|
| `fw3_rprc0_type4.bin` | 0x04 (MSS R4F) | 210KB | Same code as `fp2_radar_vitalsigns.bin` at offset 0 |
| `fw3_rprc1_typec.bin` | 0x0c (DSS_DATA) | 247KB | Shared TI-RTOS blob, identical SHA256 across FW1/FW2/FW3 |
| `fw3_rprc2_typed.bin` | 0x0d (DSS_APP) | 262KB | **FW3 DSS vital-signs application (C674x DSP code)** |

Strip the 48-byte RPRC header to get the raw C674x code at offset 0x30.
Entry point 0x007f5fe0 (from RPRC header offset 4).

**Aqara's FW3 is built from TI mmWave Industrial Toolbox 4.11.0
`Vital_Signs_With_People_Tracking` lab.** Embedded path strings in both MSS
and DSS binaries confirm:

```
C:/ti/mmwave_industrial_toolbox_4_11_0/labs/Vital_Signs/
  Vital_Signs_With_People_Tracking/src/common/dpc/
    capon3d_vitalsigns/src/objectdetection.c
  Vital_Signs_With_People_Tracking/src/common/dpc/
    objdetrangehwa_vitalsigns/src/objdetrangehwa.c
  Vital_Signs_With_People_Tracking/src/dss/dss_main.c
  Vital_Signs_With_People_Tracking/src/mss/mss_main.c
  Vital_Signs_With_People_Tracking/src/mss/pcount3D_cli.c
```

The pipeline is:

1. ADC buffer + range FFT (HWA)
2. `RADARDEMO_aoaEst2DCaponBF` — 2D Capon angle beamforming (azimuth × elevation)
3. Dynamic CFAR (`RADARDEMO_detectionCFAR_handle` configured via
   `dynamicRACfarCfg`) — detects moving targets
4. Static CFAR (configured via `staticRACfarCfg`) — detects stationary targets
5. Point cloud assembly (range, angle, Doppler, SNR per detection)
6. **TI GTrack group tracker** (`src/gtrack_module.c`) — allocates, associates,
   and maintains tracks via Kalman filtering
7. Vital-signs FFT on the tracked point's phase history (breathing + heart rate)
8. Write results into `VS_Data_MSS2DSS` shared-memory struct
9. MSS's `FUN_0002ad1c` task loop reads the struct and calls `FUN_00006c84`
   to emit 0x0117 frames

#### Aqara's hard-coded DSS defaults

Extracted from MSS binary strings (these are the CLI commands Aqara's
`pcount3D_cli.c` fires at boot to configure the DSS):

```
sensorPosition 2 0 0                 # sensor height 2m, az=0°, el=0°
staticBoundaryBox -1.5 1.5 0 2.5 -3 3    # x∈[-1.5,1.5], y∈[0,2.5], z∈[-3,3]
presenceBoundaryBox -1.5 1.5 0 2.5 -3 3
fovCfg -1 70.0 20.0                  # 70° azimuth, 20° elevation

# CFAR
dynamicRACfarCfg -1 3 4 2 2 8 12 4 12 5.00 8.00 0.40 1 1
staticRACfarCfg  -1 6 2 2 2 8 8 6 4 8.00 15.00 0.30 0 0

# Angle estimation
dynamic2DAngleCfg -1 1.5 0.0300 1 0 1 0.30 0.85 8.00
dynamicRangeAngleCfg -1 0.75 0.0010 1 0

# GTrack allocation
allocationParam 20 100 0.1 10 0.5 20
# snrThre=20 snrThrObscured=100 velocityThre=0.1 pointsThre=10 maxDistThre=0.5 maxVelThre=20

# GTrack state machine
stateParam 2 50 50 900 50 9000
# det2active=2 det2free=50 active2free=50 static2free=900 exit2free=50 sleep2free=9000

# GTrack gating
gatingParam 3 2 2 3 4

# GTrack
trackingCfg 1 2 800 1 46 96 70

# Vital signs
vitalsign 15 300
fineMotionCfg -1 1
```

#### The GTrack velocity allocation gate — actual silent-all-night cause

DSS's `gtrack_moduleAllocate()` (verified in TI SDK source
`/tmp/ti-sdk/sdk/mmwave_sdk_01_02_00_05/packages/ti/alg/gtrack/src/gtrack_module.c`,
line 190-192):

```c
if((allocNum > inst->params.allocationParams.pointsThre) &&    // >10 points
   (allocSNR > inst->params.allocationParams.snrThre) &&        // SNR sum > 20
   (fabs(un[2]) > inst->params.allocationParams.velocityThre) ) // |velocity| > 0.1 m/s
{
    /* Allocate new tracker */
}
```

`un[2]` is the cluster centroid's radial velocity (doppler). To allocate a new
track, the centroid must have |velocity| > 0.1 m/s. A sleeping person has
radial velocity ≈ 0 (chest expansion is sub-mm per frame, 0 at CFAR point
resolution). The cluster velocity fails the gate. **No track is ever created,
numCurrentTargets stays 0 in the VS_Data_MSS2DSS struct, no 0x0117 emit.**

This is why the sensor goes silent for the whole night if Sleep Monitoring is
set while the user is already in bed.

#### The workaround (documented in 04-esphome-component.md Operating Modes)

Once a track is allocated from motion, the state machine keeps it alive via
long static/sleep timers:

```
stateParam 2 50 50 900 50 9000
# static2free=900 frames (~63 s)  sleep2free=9000 frames (~10.5 min)
# FW3's frame period is 70 ms (`frameCfg 0 2 48 0 70.00`, fw3_mss 0x3033c).
```

So the correct sleep-mode entry is: cycle Operating Mode to Sleep Monitoring
while empty of bed, let FW3 boot, then **walk to the bed and climb in with
motion**. The track allocates within 2-3 seconds of sustained detection, then
persists via the sleep-state timer. Lying still thereafter is fine.

#### MSS → DSS IOCTL surface (embedded MSS error strings)

```
DPC_OBJDET_IOCTL__STATIC_PRE_START_CFG
DPC_OBJDET_IOCTL__STATIC_PRE_START_COMMON_CFG
DPC_OBJDETRANGEHWA_IOCTL__STATIC_PRE_START_CFG
DPC_OBJDETRANGEHWA_IOCTL__STATIC_PRE_START_COMMON_CFG
DPC_OBJDETRANGEHWA_IOCTL__TRACKER_STATIC_CFG
```

The MSS uses these IOCTLs to push the CLI-derived configs into the DSS
Data-Processing Chain (DPC). Any driver-side fix to override `velocityThre=0`
would need to either send a different `allocationParam` command BEFORE start,
or send a post-start tracker reconfig. Whether Aqara exposes any attribute
SubID that wraps such a command is still undetermined.

#### FW3 DSS ancestor sources (cloned locally for reference)

Public TI-ancestor repos in `/tmp/vital_signs_people_tracking/`:

- `multiple-person-vital-signs/firmware/vital_signs_tracking_dss/` — an
  OLDER `oddemo_heatmap` lineage that Aqara does **NOT** use. Has a
  2000.0f peak threshold and row-noise self-calibration — neither of these
  apply to Aqara's capon3d_vitalsigns build.
- `hoangnv31/mmwave_tracking/datapath/dpc/objectdetection/objdetdsp/` —
  capon3d 3D people counting (no vital signs). Same base detection pipeline
  Aqara uses but without the VS overlay.

TI's GTrack library is shipped with mmwave_sdk — at
`/tmp/ti-sdk/sdk/mmwave_sdk_01_02_00_05/packages/ti/alg/gtrack/`. This
is the authoritative source for the allocation gate logic.

The exact `Vital_Signs_With_People_Tracking` source is TI-proprietary (binary-
only distribution), but we now have enough cross-reference to understand the
algorithm fully.

### 2026-11-28 re-review: corrections and new findings

Two independent passes, one over the ESP32 app and one over the three radar
images, at real load addresses. CONFIRMED means read in the code.

**Fixed in the component (2026-11-28):**
- **0x0122 LEFT_RIGHT_REVERSE values** (CONFIRMED, FW1 `0x279e8`, FW3 `0x2dd50`):
  0 = off, 1 = always mirror, 2 = mirror only when 0x0143 is 4 or 7. The
  component sent 2 for `true`.
- **People counts** (CONFIRMED):
  - 0x0155 counts zone entries per ~30 min, not occupancy.
  - 0x0165 and 0x0175 are 60 s window peaks, sent on change.
  - 0x0164 is the live total.
  - The component now takes the total from 0x0164 and per-zone counts from
    the 0x0117 zone bytes. It no longer infers zone presence from 0x0175 and
    no longer enables 0x0158.
- **Empty room** (LIKELY):
  - FW1 `FUN_00012ff4` sends no 0x0117 when the count is 0. The only empty
    frame comes from `FUN_00027c84` (Reset Absence, deleting the last false
    target, one GTrack free path). The component now clears the target list
    on 0x0104 = 0.
  - Stock doesn't clear a fall on presence-off, and now the component
    doesn't either.
- **Sleep-mode watchdog** (CONFIRMED): FW3 sends 0x0102 every 15 frames at
  the top of its per-frame function (`0x6d66`–`0x6d7c`) whatever the bed
  state, so the watchdog now runs in Sleep Monitoring too.
- **Orientation debounce** (CONFIRMED, stock `acc_data_deal` `0x400e85a8`): an
  invalid reading holds the last orientation for up to 30 samples, and any
  valid one resets the count. The component never reset it after a long
  invalid spell.

**Open (need a device test before changing behaviour):**
- **Fall mode (FW2) shifts rows by 5 m** (CONFIRMED in code, meaning LIKELY):
  - `FUN_0000420c` adds 5.0 to each target's y before the zone lookup
    (`FUN_00009048` / `FUN_0001c838`) and the blind-zone test (`FUN_0001ad0c`),
    then subtracts it.
  - So in mode 8, grid row r covers y = r/2 − 5 m: a ceiling mount centred on
    the sensor. 0x0117 y can be negative there (`FUN_0000ce64`).
  - With a corner value in 0x0170 the valid area shrinks to y < 2 m.
  - Effect: zones, `falldown_blind_zone` and the card are 10 rows off in fall
    mode.
- **FW3 0x0171 looks inverted** (LIKELY): `FUN_00006d2c` forces the flag to 1
  when the target count is 0, so 1 probably means "out".
- **FW3 has no presence/motion/temperature reports** (CONFIRMED): FW3 sends
  0x0104, 0x0103 and 0x0128 only in reply to a READ (`FUN_0002c960` and
  `FUN_0001f9e8`, reached only from READ handler `FUN_00011180`). Sleep-mode
  presence has to come from 0x0167 / 0x0171.
- **FW3 0x0113 (Reset Absence)** (CONFIRMED): `FUN_0002fc60` mutes reports for
  200 frames, saves flash, then soft-restarts the radar (`FUN_0002b8a8`).
- **Radar OTA trigger** (CONFIRMED): stock `OtaTrigger_Write_0127` (0x400e6e8c)
  is a three-step handshake:
  1. Send 0x0127 every 3 s, up to 3 times (`FUN_400e6f04`).
  2. Wait for its ACK with status 0 (`FUN_400e6cc4`).
  3. Start XMODEM and pulse NRESET for 10 ms (`FUN_400e7694`).

  FW1's handler (`FUN_0001dd18`) only writes boot-parameter bytes 1 and 5 =
  1; the radar doesn't restart by itself. The component sends the trigger
  once and never pulses reset before waiting for 'C'.
- **Stock does send a startup burst** (CONFIRMED): `after_radar_ready_poll`
  (0x400e62b0), once per ESP boot, writes 17 parameters through the cloud
  write dispatcher, then the grids, zones (0x0114/0x0151), 0x0152/0x0153 per
  zone and 0x0202. This undercuts the reason for `emulate_stock`; Sleep
  Monitoring should be re-tested without it.
- **Stock watchdog** (CONFIRMED): `FUN_400e6078` resets the radar when no
  0x0102 arrived in a 5 s tick, in every mode.
- **Stock turns location reports off after 150 s** (CONFIRMED): the 0x0112
  writer `FUN_400e4e7c` arms a timer (`FUN_400df9e8` → `FUN_400de978`
  writes FALSE), so tracking only runs while the app is watching.
- **Work mode 5 looks like a ceiling-mount mode** (LIKELY):
  `lazy_read_and_publish_state` (0x400e5c50) flags mode 3 on a face-down unit
  and mode 5 on anything else.
- **0x0152 zone type** (CONFIRMED): stock sends `(zone<<8)|index` into a
  40-entry string table at 0x3f40afa0. The component doesn't send it.

**Radar boot and persistence** (CONFIRMED):
- **Boot** (`FUN_0000a500`):
  - The radar loads its RX phase calibration and pushes sensitivity to the
    DSS.
  - It sends one reverse read each for 0x0120 and 0x0143, then starts. It
    needs nothing from the ESP to report.
  - 0x0143 is asked again every 240 frames (450 in FW3). 0x0120 is never
    asked again, so tilt compensation stays 0 if that first read goes
    unanswered.
- **Persistence:**
  - Every config handler compares the new value with the stored one, and
    only saves on a change, 30 frames later. The whole 3000-byte block goes to
    QSPI 0x31000 (`FUN_00021310`), and grids have their own save flags.
  - So re-sending identical values each boot writes no flash.
  - 0x0112 is saved with the block.
- **Frame periods:**
  - FW3: 70 ms, CONFIRMED.
  - FW1: 150 ms, LIKELY (from a `frameCfg` string and the 0.15 s dwell
    factor).

**FW3 GTrack** (CONFIRMED, corrects the section above):
- GTrack runs on the MSS (`src/gtrack_module.c` at fw3_mss 0x298ac;
  allocation `FUN_00008f9c`), not the DSS.
- **Allocation gate:** only non-zero-Doppler points count. A track needs:
  - at least pointsThre points (≥, not >);
  - |centroid Doppler| ≥ 0.1 m/s;
  - SNR above snrThre × (6/r)⁴, i.e. scaled with range.
- **Tracking box:** x ±2 m, y 0–3 m (`boundaryBox -2 2 0 3 -3 3`).

**0x0117 fields** (CONFIRMED unless marked):
- Byte 0 is the GTrack slot UID (0–9). Slots are reused between people, so
  it is not the TID.
- Bytes 9–10 are the allocation SNR sum ÷ 196608 (LIKELY).
- Byte 12 is 2 for every track unless 0x0157 = 1, because the classifier
  only runs then (`FUN_00029854`). The card only shows posture when posture
  reports are on.

### Priority 4: 0x03xx Attribute Range

Commented-out code references three attributes in the 0x03xx range:
```cpp
// enqueue_read_((AttrId) 0x302); // Read radar flash ID
// enqueue_read_((AttrId) 0x303); // Read radar ID
// enqueue_read_((AttrId) 0x305); // Read radar calibration result
```

These are production-test commands. **Never read them on a working unit.**
FW1 handlers `FUN_00025d14`, `FUN_000269ec` and `FUN_0001ea40` (the same in
FW3) set cfg+0x587 = 1. The frame loop then stops sending the 0x0102
heartbeat and the 0x0128 temperature. 0x0306 (`FUN_0001e484`) also sets test
mode 2 and forces sensitivity 3 on the DSS. cfg+0x587 sits in the config
block that is saved to flash, so the test mode may survive a reboot
(SPECULATIVE).

0x0307 is the radar's **factory reset**: FW1 `FUN_00013424` erases the
config sectors 0x31000–0x35000 and sets the boot parameters to mode 3 with
sleep disabled. Stock sends it as BOOL 1 from its factory-reset path
(`FUN_400dc468` → `HandleWrite_0307_Gated` 0x400e6244), which is most likely
triggered by 10 button presses.

## Ghidra Analysis Tips

### Finding Functions by String Reference

Strings in the FP2 firmware live in `app_DROM0_3f400020`. To find the function
that uses a string:

1. `search_strings` to find the string address
2. `get_xrefs_to` on that address — returns the referencing function
3. `decompile_function` on the function address

### Byte Pattern Search for Strings

If `search_strings` doesn't find a string (e.g., not defined as a string type),
search for the raw bytes:

```
# "lux_low_k" = 6c 75 78 5f 6c 6f 77 5f 6b
search_byte_patterns pattern="6c 75 78 5f 6c 6f 77"
```

Then find references to that address using literal pool searches.

### Xtensa Literal Pools

Xtensa uses `l32r` instructions to load 32-bit values from a literal pool. The
literal pool entries appear as 4-byte little-endian addresses in memory, usually
just before the function that uses them. Search for the address bytes in
little-endian order:

```
# To find code referencing address 3f40b9d8:
search_byte_patterns pattern="d8 b9 40 3f"
```

## Reference Resources

### ESP32 Reverse Engineering

- [BlackVS/ESP32-reversing](https://github.com/BlackVS/ESP32-reversing) — curated resource list
- [wilco375/ESP-Firmware-Toolbox](https://github.com/wilco375/ESP-Firmware-Toolbox) — complete RE toolkit
- [Tarlogic FIDB guide](https://www.tarlogic.com/blog/esp32-firmware-using-ghidra-fidb/) — function identification

### Ghidra Extensions

| Extension | URL | Purpose |
|-----------|-----|---------|
| ghidra-esp32-flash-loader | [dynacylabs](https://github.com/dynacylabs/ghidra-esp32-flash-loader) | Load ESP32 flash dumps (required) |
| GhidraSVD | [antoniovazquezblanco](https://github.com/antoniovazquezblanco/GhidraSVD) | Import SVD peripheral maps |
| ESP32 SVD files | [espressif/svd](https://github.com/espressif/svd) | Official peripheral definitions |

### FP2-Specific RE

- [hansihe/AqaraPresenceSensorFP2ReverseEngineering](https://github.com/hansihe/AqaraPresenceSensorFP2ReverseEngineering) — UART protocol, board schematic, GPIO map
- [niceboygithub/AqaraPresenceSensorFP2](https://github.com/niceboygithub/AqaraPresenceSensorFP2) — hardware details, esptool commands

### MCP Server

- [bethington/ghidra-mcp](https://github.com/bethington/ghidra-mcp) — 193-tool MCP server for Claude-assisted Ghidra analysis
