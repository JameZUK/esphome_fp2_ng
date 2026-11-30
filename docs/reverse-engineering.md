# Reverse engineering

How to dump the stock firmware, load it correctly in Ghidra and check a
claim before it goes into the docs or the code. It is for contributors doing
firmware analysis; the findings themselves are in [firmware.md](firmware.md)
and [protocol.md](protocol.md).

## What you need

- **Hardware:** an FP2 with wires on TP8 (ESP32 TX), TP9 (ESP32 RX), TP28
  (GPIO0) and GND, and a 3.3 V USB-UART adapter. See [install.md](install.md).
- **Software:** Ghidra 12.0.3 or later (native Xtensa) with Java 21; the
  [dynacylabs ghidra-esp32-flash-loader](https://github.com/dynacylabs/ghidra-esp32-flash-loader)
  (required); `esptool`; optionally `uv` and
  [pyghidra-mcp](https://github.com/clearbluejar/pyghidra-mcp).

## 1. Dump the flash

Do this before flashing ESPHome. Hold TP28 low at power-on for download
mode, then read the whole 16 MB twice and compare the two files:

```bash
esptool.py --baud 230400 --port /dev/ttyUSB0 read_flash 0x0 0x1000000 fp2_<unit>.bin
```

Name the file after the unit (`fctry` holds per-unit calibration) and never
run `erase_flash`. **The dump contains secrets:** Wi-Fi credentials and
HomeKit pairing keys in `nvs`; the HomeKit setup code, MFi token and serial in
`fctry`; cloud certificates and tokens. Keep dumps outside the repository
(`.gitignore` blocks `backup/aqara_fp2_homekit-*.bin`). To share one, run
`scripts/sanitize_flash_backup.py` first ([scripts/README.md](../scripts/README.md)).

Extract the `aqara_fw1` partition (ota_0, 0x20000, 2 MB), for example with
`dd if=fp2_<unit>.bin of=aqara_fw1.bin bs=4096 skip=32 count=512`. It is
v1.3.3, the active slot, and every ESP32 address in these docs refers to it;
ota_1 holds v1.3.2 (same code, DROM strings 0x2DE0 lower).
`scripts/extract_radar_firmware.py` writes the radar's `mcu_ota` content.
The partition table is in [hardware.md](hardware.md).

## 2. Load the ESP32 app

### Install the loader

Clone it with submodules (without them no peripheral blocks are created).
Don't use the raw binary loader: it creates no cross-references.

```bash
git clone --recursive https://github.com/dynacylabs/ghidra-esp32-flash-loader.git
cd ghidra-esp32-flash-loader
git checkout v12.0 && git submodule update --init
GHIDRA_INSTALL_DIR=/path/to/ghidra ./gradlew buildExtension
# File → Install Extensions → dist/*.zip, then restart Ghidra
```

Import the `aqara_fw1` partition with **File → Import File**, loader **ESP32
Flash Image**, language **Xtensa:LE:32:default**. Don't auto-analyse yet.

### Fix the memory map

The loader has bugs that wreck decompilation:

- **Clear Volatile on every `app_*` block.** The loader marks the flash code
  block (named `app_IRAM0_400d0020`, but really IROM) and the IRAM/DRAM blocks
  volatile, so every literal decompiles as a `RamXXXXXXXX` read.
- **Add `.bss`:** delete the ROM ELF's `.bss_btdm` block, then add an
  uninitialised RW block at `0x3FFB4AEC`–`0x3FFDC1FF`.
- **Add peripherals:** volatile blocks at `0x3FF00000`–`0x3FF7FFFF` and
  `0x60000000`–`0x6003FFFF`.
- **Disable the "Shared Return Calls" analyser.** It turns Xtensa
  intra-function `j` into call + return and splits functions in half.

### Analyse, then repair the literal pools

Run auto-analysis, then:

- **Make every `l32r` target data** (pointer or dword), clearing any
  instructions decoded over it first. The pools sit mostly 64–256 KB
  *before* their functions.
- **Delete** default-named functions that don't start with `entry`, and
  **create** functions at 4-aligned `entry` instructions that follow a return.

The author's `RepairEsp32App.java` automates this (run it, then again with
`rounds=0`, then `ApplyFidOnly.java` to apply Function ID alone); it isn't
published yet. It cut bad-instruction bookmarks from 35,115 to 134 and
literal slots decoded as code from 21,600 to 0.

### Library names (Function ID)

The stock app is ESP-IDF **v4.4.6** (its Wi-Fi/PHY blob versions match
exactly), built with idf.py at `-Og`, with SPIRAM support, the memw PSRAM
cache workaround and the `esp32-psram` newlib. A FidB built from plain
v4.4.4 examples matched less than a third as many functions.

- **Apply:** attach `esp-idf-v4.4.6-psram.fidb` (**Tools → Function ID →
  Attach existing FidDb**), then run **One Shot → Function ID**. On fw1 it
  names about 3,270 functions. The FidB and its build scripts aren't in this
  repo yet.
- **Rebuild:** clone esp-idf v4.4.6 with `--recursive`; build the three
  reference apps with `idf.py build` (they use `genrefs.py` to reference
  every library function); import the ELFs; run
  `BuildEspIdfFidbV2.java out=… programs=programs.txt common=common_symbols.txt exclude=exclude_names.txt`.
- **Not covered:** the HomeKit ADK.

### Check the import

You should see `app_DROM0_3f400020` (read-only data and strings),
`app_IRAM0_40080000` (IRAM code), `app_IRAM0_400d0020` (the application,
really IROM), `.text` (about 2,400 ROM functions named from
`esp32_rom.elf`), and your `.bss` and peripheral blocks. A single `ram:`
segment means the loader didn't run. Expect about 9,500 functions (about
7,500 in the app) and a few minutes of analysis.

### ESP32 labels that moved

Ten hand-named functions in the original project sat on literal words or
mid-function. The repair moved them:

| Name | Old address | Now |
|------|-------------|-----|
| `HandleCloud_Write_Dispatcher` | `0x400e3399` | `0x400e335c` |
| `radar_cloud_attr_write_handlers_23` | `0x400e22b0` | `0x400e22b4` |
| `radar_ranget_sync` | `0x400e3e48` | `0x400e3dfc` |
| `radar_config_init_full` | `0x400e54d0` | `0x400e5478` |
| `radar_ota_set_flag` | `0x400d17c4` (literal) | `0x400e6f60`\* |
| `radar_ota_start_fn` | `0x400d1848` (literal) | `0x400e75ac`\* |
| `radar_ota_xmodem_result` | `0x400d18c4` (literal) | `0x400e7c80`\* |
| `init_radar_config_sequence` | `0x400de8f4` | inside `write_handler` `0x400de8f0` |
| `cloud_sleep_data_process` | `0x400df3f0` | inside `cloud_sleep_data` `0x400df3b4` |
| `radar_paraquery_sync` | `0x400d13c4` (literal) | loaded by `HandleCloud_Write_Dispatcher` |

\* Moved from a literal word (probably a `__func__` string) to the function
that loads it, which may be a caller. `0x400e6f60` is `radar_ota_start`.

## 3. Load the radar images

Parse each TI RPRC image in `mcu_ota` and create one block per section at
its load address. An RPRC image is a 24-byte file header (`RPRC`, entry,
reserved, section count, version, pad), then per section a 24-byte header
`{u32 load_addr, u32 rsvd, u32 size, u64 crc, u32 rsvd}` and `size` bytes of
data padded to 8.

- **Language:** ARM:LE:32:v7 (Cortex-R4F, ARM mode) for the SBL, MSS and BSS.
  Ghidra has no C674x processor, so DSS sections load as data only.
- **RAM blocks:** TCMB `0x08000000` (192 KB), L3 `0x51000000` (the DSS sees it
  at `0x20000000`), `0x52080000`, and peripherals `0xFFF00000` (volatile).

The project keeps these programs in `/radar/` (`sbl`, `sbl_fw2slot`,
`fw1_mode3_mss`, `fw2_mode8_mss`, `fw3_mode9_mss`, `bss_rf` and three
`fwN_modeM_dss`); block lists and entry points are in
[radar-address-map.md](radar-address-map.md).

### Old radar addresses

The first radar imports loaded each extracted `.bin` as a raw binary at
base 0. Each file starts inside an RPRC image, so headers and padding sit
inline: only the ARM vector table lands at its true address, and every later
section is shifted by a different amount. Branches inside a section still
decompile, but absolute pointers, literal-pool function pointers and
cross-section references are all off.

Those programs are kept in `/legacy_base0/`, and their `FUN_` addresses
still appear in older notes and component comments.
[radar-address-map.md](radar-address-map.md) converts them: FW3's
`FUN_00006c84`, for example, is really `0x6d2c`. The extracted files are also
misnamed: `fp2_radar_mss.bin`, `fp2_radar_dsp.bin` and
`fp2_radar_vitalsigns.bin` are whole FW1, FW2 and FW3 app containers
(MSS + BSS + DSS).

## 4. Connect an AI assistant (MCP)

**Recommended: [pyghidra-mcp](https://github.com/clearbluejar/pyghidra-mcp)**
runs headless and needs no Ghidra GUI. For Claude Code:

```bash
claude mcp add pyghidra -e GHIDRA_INSTALL_DIR=/path/to/ghidra_12.0.3_PUBLIC -- \
  uvx --with "mcp[cli]<2" pyghidra-mcp --project-path /path/to/fp2.gpr
```

Restart the session after adding it. Useful tools: `list_project_binaries`,
`decompile_function`, `disassemble`, `search_strings`, `list_xrefs`,
`read_bytes`, `search_symbols_by_name`; `rename_function`, `set_comment` and
`save` annotate. Only one process can hold the project, so close the GUI and
other scripts first. Without MCP, script pyghidra directly
(`uvx --with pyghidra python`).

**Optional: [bethington/ghidra-mcp](https://github.com/bethington/ghidra-mcp)**
is a GUI plugin with a large tool set. It needs Ghidra running with a
display (Xvfb on a headless server): deploy it with
`./ghidra-mcp-setup.sh --deploy --ghidra-path /path/to/ghidra`, enable
GhidraMCP under **File → Configure**, start it from **Tools → GhidraMCP**,
and add `bridge_mcp_ghidra.py` as the MCP command.

## Analysis tips

- **Function from a string:** find the string (`search_strings`; ESP32
  strings live in `app_DROM0_3f400020`), list its cross-references
  (`list_xrefs`), then decompile the referencing function.
- **Undefined strings:** search memory (**Search → Memory**) for the bytes,
  e.g. `lux_low_k` = `6c 75 78 5f 6c 6f 77 5f 6b`.
- **Xtensa literal pools:** to find code using `0x3f40b9d8`, search for
  `d8 b9 40 3f`, then find the `l32r` that loads that pool slot.
- **Radar SubID emitters:** search for the SubID as an immediate
  (`movw r1,#0x121`) and look for the call to the send function. The send
  functions are FW1 `FUN_00019638`, FW2 `FUN_00011dd4` and FW3
  `FUN_0001c7c4`, called as `(opcode, subid, dtype, data)`.
- **Struct offsets aren't addresses:** `movw r1,#0x23f0` added to a base is
  an offset (FW3 base `0x08029698` + `0x23f0` = TCMB `0x0802ba88`). The old
  flat imports invented `DAT_` labels for such values.
- **`RamXXXXXXXX` reads** in ESP32 decompiles mean a block is still volatile.
- **Radar RAM initial values:** TCMB (`0x08000000`) is imported empty, so a
  global that code only reads (such as the 0x0115 code table at
  `0x08028b28`) has no value in Ghidra. The TI C runtime fills it at boot
  from the init table at the end of the TCMA image: records of `(load
  address, run address)`. The FW1 table sits at file offset `0x49ce8` in
  build 99. Each load block starts with a handler byte. 0 is zero-fill. 1 is
  TI LZSS: a flag byte per eight items, LSB first, 1 meaning a literal byte.
  A 0 means a big-endian 16-bit reference: a 12-bit offset (copy from
  `out - offset - 1`, with 4095 marking the end) and a 4-bit length plus 3.
  A length nibble of 15 takes one more length byte, added to the length; if
  that byte has bit 7 set, a second byte follows and the extra length is
  `(b & 0x7f) | (next << 7)` (decoder at b99 `0x23ea4`). FW1's `.data`
  (handler 1) decompresses to 0xcc3a bytes of RAM from `0x0801e000`.

## UART sniffing

To watch the ESP32–radar traffic without changing firmware, tap ESP32
GPIO19 (TX to the radar) and GPIO18 (RX from the radar) with a logic analyser
or a second UART adapter at 890,000 baud, and decode with the framing in
[protocol.md](protocol.md).
[hansihe/AqaraPresenceSensorFP2ReverseEngineering](https://github.com/hansihe/AqaraPresenceSensorFP2ReverseEngineering)
has Python decoders and `sniff_uart_bidir.py` for the Glasgow Interface
Explorer. On ESPHome, the component's debug port (`debug_port`, off by
default) carries every frame as hex on its `raw` channel, encrypted with the
API key, and `scripts/fp2_debug.py --bridge` keeps tools written for the old
telnet bridge working ([configuration.md](configuration.md#debug-port)).

## How to verify a claim

1. **Read the code at real addresses.** Use the `/radar/` programs and the
   repaired ESP32 app. Translate any old address with
   [radar-address-map.md](radar-address-map.md) first.
2. **Check the right image.** FW1, FW2 and FW3 differ; a handler in FW1 says
   nothing about FW3. ESP32 addresses are v1.3.3 (ota_0).
3. **Read the instructions, not just the decompiler.** Check literal-pool
   values and constants by hand, and tell struct offsets from addresses.
4. **Follow the data both ways:** the radar emitter or handler, the stock
   ESP32 handler (registration table), and what the component does.
5. **Label it:** CONFIRMED (read in the code), LIKELY (strong inference, or
   code read but not seen on a device), UNVERIFIED (from strings, old notes or
   old addresses) or OPEN (unknown). A device test turns LIKELY into
   CONFIRMED.
6. **Cite the evidence:** the program and the real function address.
7. **Never quote secrets from dumps.** Dumps hold Wi-Fi credentials,
   HomeKit keys and setup code, the MFi token, cloud certificates and
   tokens, the serial and the MAC. Don't paste `nvs` or `fctry` contents
   into docs, issues, commits or AI prompts.
8. **Replace, don't append.** Correct the old text so the docs say what is
   true now, and record behaviour changes in [changelog.md](changelog.md).

## Reference resources

- **ESP32 RE:** [BlackVS/ESP32-reversing](https://github.com/BlackVS/ESP32-reversing),
  [wilco375/ESP-Firmware-Toolbox](https://github.com/wilco375/ESP-Firmware-Toolbox),
  [Tarlogic's FIDB guide](https://www.tarlogic.com/blog/esp32-firmware-using-ghidra-fidb/).
- **Ghidra:** [GhidraSVD](https://github.com/antoniovazquezblanco/GhidraSVD),
  [espressif/svd](https://github.com/espressif/svd).
- **FP2:** [hansihe/AqaraPresenceSensorFP2ReverseEngineering](https://github.com/hansihe/AqaraPresenceSensorFP2ReverseEngineering)
  (UART protocol, schematic, GPIO map),
  [niceboygithub/AqaraPresenceSensorFP2](https://github.com/niceboygithub/AqaraPresenceSensorFP2)
  (hardware, esptool commands).
- **TI:** the mmWave SDK's GTrack library
  (`packages/ti/alg/gtrack/src/gtrack_module.c`) is the reference for FW3's
  track allocation. The Industrial Toolbox 4.11.0
  `Vital_Signs_With_People_Tracking` lab that FW3 is built from ships as
  binaries only.
