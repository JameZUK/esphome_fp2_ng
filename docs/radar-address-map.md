# Radar address map

Converts radar addresses from the old Ghidra imports, which loaded each
extracted `.bin` at base 0, to real load addresses. Use it when an older note
or a component comment cites a radar `FUN_`/`DAT_` address. Background is in
[reverse-engineering.md](reverse-engineering.md#old-radar-addresses).

The map comes from re-importing the IWR6843 images at their RPRC load
addresses on 2026-11-28. All radar bytes come from the stock `mcu_ota`
partition, which matches `backup/radar_firmware.bin` for its first 0x250011
bytes. In the Ghidra project (`fp2.gpr`, kept outside this repo), the new
programs are in `/radar/` and the old ones in `/legacy_base0/`.

## Why the old addresses are wrong

Each old radar program was a raw binary at base 0 with one flat `ram` block.
Each file is a slice of `mcu_ota` that starts inside an RPRC image, so RPRC
headers, section headers and 8-byte padding sit inline.

- Only the first 0x3c bytes of each MSS slice (the ARM vector table) land at
  their true address. Every later section is shifted by a different amount.
- The BSS and C674x DSS images that follow were decoded as ARM.
- Branches inside one section still decompile correctly, which is why the
  old analysis mostly worked. Absolute pointers, literal-pool function
  pointers and cross-section references are all off.

RPRC layout (checked on all 11 images in `mcu_ota`): a 24-byte file header
(`RPRC`, entry, reserved, section count, version, pad), then per section a
24-byte header `{u32 load_addr, u32 rsvd, u32 size, u64 crc, u32 rsvd}` and
`size` bytes of data padded to 8.

## New programs (`/radar/`)

| Program | Source (mcu_ota offset) | Language | Functions | Blocks |
|---|---|---|---|---|
| `sbl` | FW1-slot SBL RPRC @0x40 (the SBL with work-mode selection) | ARM:LE:32:v7 | 320 | vectors@00000000+0x3cx<br>tcma_s1@00000100+0xd874x<br>tcma_s2@0000d978+0x21f0x<br>tcma_s3@0000fb68+0xe8x<br>tcma_s4@0000fc50+0x350x<br>tcmb@08000000+0x30000(u)<br>l3_shmem@51000000+0x100000(u)<br>hsram@52080000+0x8000(u)<br>periph@fff00000+0x100000(u) |
| `sbl_fw2slot` | FW2-slot SBL RPRC @0xC0040 (no work-mode logic) | ARM:LE:32:v7 | 305 | vectors@00000000+0x3cx<br>tcma_s1@00000100+0xd704x<br>tcma_s2@0000d808+0x21f0x<br>tcma_s3@0000f9f8+0xe8x<br>tcma_s4@0000fae0+0x350x<br>tcmb@08000000+0x30000(u)<br>l3_shmem@51000000+0x100000(u)<br>hsram@52080000+0x8000(u)<br>periph@fff00000+0x100000(u) |
| `fw1_mode3_mss` | FW1 app MSS RPRC @0x12080 | ARM:LE:32:v7 | 940 | vectors@00000000+0x3cx<br>tcma_s1@00000100+0x29a24x<br>tcma_s2@00029b28+0x16acx<br>tcma_s3@0002b1d8+0xcaf8x<br>tcmb@08000000+0x30000(u)<br>l3_shmem@51000000+0x100000(u)<br>hsram@52080000+0x8000(u)<br>periph@fff00000+0x100000(u) |
| `fw2_mode8_mss` | FW2 app MSS RPRC @0xD2080 | ARM:LE:32:v7 | 866 | vectors@00000000+0x3cx<br>tcma_s1@00000100+0x208b4x<br>tcma_s2@000209b8+0x1d48x<br>tcma_s3@00022700+0x6c8x<br>tcmb@08000000+0x30000(u)<br>l3_shmem@51000000+0x100000(u)<br>hsram@52080000+0x8000(u)<br>periph@fff00000+0x100000(u) |
| `fw3_mode9_mss` | FW3 app MSS RPRC @0x1A0080 | ARM:LE:32:v7 | 1097 | vectors@00000000+0x3cx<br>tcma_s1@00000100+0x30104x<br>tcma_s2@00030208+0x2854x<br>tcma_s3@00032a60+0xc50x<br>tcmb@08000000+0x30000(u)<br>l3_shmem@51000000+0x100000(u)<br>hsram@52080000+0x8000(u)<br>periph@fff00000+0x100000(u) |
| `bss_rf` | BSS RF firmware RPRC @0x49D40 (byte-identical copies at 0xF4E00 and 0x1D3700) | ARM:LE:32:v7 | 481 | bss_s0@00000000+0x44x<br>bss_s1@00000048+0x8x<br>bss_s2@00001200+0x1d14x<br>bss_s3@00002f18+0xf88x<br>bss_s4@00003ea0+0x1c160x<br>bss_s5@00020000+0x10000x<br>bss_s6@00030000+0x3150x<br>bss_s7@00033150+0x2754x<br>bss_s8@0003fff8+0x4x<br>bss_s9@00080030+0x6f4cx<br>bss_s10@00086f80+0xee4x<br>bss_s11@00087ff8+0x4x<br>bss_ram@08000000+0x40000(u)<br>periph@fff00000+0x100000(u) |
| `fw1_mode3_dss` | FW1 DSS RPRC @0x863C0 | DATA:LE:64:default / pointer32 (data only; Ghidra has no C674x processor) | 0 | l2_s0@007e0000+0x200x<br>l2_s1@007e0200+0x1fe00x<br>l2_s2@00800000+0xb520x<br>l2_s3@0081a9c8+0x2654x<br>l2_s4@0081d020+0x4x<br>l2_s5@0081d028+0x148cx<br>l2_s6@0081f5b0+0x1e0x<br>l2_s7@0081f8b0+0x24x<br>l2_s8@0081f8d8+0x10x<br>l3_s9@20000000+0x69a0x<br>l3_s10@200069a0+0xac0x |
| `fw2_mode8_dss` | FW2 DSS RPRC @0x131480 | DATA:LE:64:default / pointer32 (data only; Ghidra has no C674x processor) | 0 | l2_s0@007e0000+0x200x<br>l2_s1@007e0200+0x1fe00x<br>l2_s2@00800000+0x7440x<br>l2_s3@0081a440+0x2814x<br>l2_s4@0081cc58+0x1284x<br>l2_s5@0081efd8+0x1d8x<br>l2_s6@0081f2d0+0x38x<br>l2_s7@0081f318+0x10x<br>l3_s8@20000000+0x5140x<br>l3_s9@20005140+0x960x |
| `fw3_mode9_dss` | FW3 DSS RPRC @0x20FD80 | DATA:LE:64:default / pointer32 (data only; Ghidra has no C674x processor) | 0 | l2_s0@007e0000+0x200x<br>l2_s1@007e0200+0x19900x<br>l2_s2@007fee60+0xabcx<br>l2_s3@007ffa40+0x9cx<br>l2_s4@007ffadc+0x38x<br>l2_s5@007ffb28+0x20x<br>l2_s6@0081c900+0x3340x<br>l2_s7@0081fc40+0x3c0x<br>l3_s8@20090000+0x4ba0x<br>l3_s9@20094ba0+0x4c40x<br>l3_s10@200997e0+0x83c0x<br>l3_s11@200a1ba0+0x1a40x<br>l3_s12@200b7c60+0x83a0x |

Block notation is `name@start+size`; `x` marks executable blocks and `(u)`
uninitialised RAM added so that data references resolve.

- **MSS/SBL RAM:**
  - `tcmb` 0x08000000 (192 KB);
  - `l3_shmem` 0x51000000 (L3 as the MSS sees it; the DSS sees it at
    0x20000000);
  - `hsram` 0x52080000;
  - `periph` 0xFFF00000 (volatile).
- **BSS RAM:** `bss_ram` 0x08000000 and `periph`.
- Each initialised block's comment records its RPRC section number and
  `mcu_ota` offset.

RPRC entry points, labelled `rprc_entry`:

- SBL 0xFBC4;
- FW1 MSS 0x23508, FW2 MSS 0x1A978, FW3 MSS 0x2879C;
- DSS 0x805C40 (FW1), 0x801CC0 (FW2) and 0x7F5FE0 (FW3).

## Old address to new address

Inside each listed range, `new = old + delta`. Addresses outside every listed
range are RPRC or section headers, padding or trailers, and have no load
address.

### `fp2_radar_mss.bin`: FW1 (mode 3) app container

MSS + BSS + DSS as one flat blob, starting at MSS section-0 data; imported as
ARM:LE:32:v7. Old 0 = mcu_ota+0x120b0 (`mcu_ota_offset = old + 0x120b0`); file
size 0xadf50.

| Old range | New program | Block | New address |
|---|---|---|---|
| 0x000000–0x00003b | `fw1_mode3_mss` | `vectors` | old + 0x0 |
| 0x000058–0x029a7b | `fw1_mode3_mss` | `tcma_s1` | old + 0xa8 |
| 0x029a98–0x02b143 | `fw1_mode3_mss` | `tcma_s2` | old + 0x90 |
| 0x02b160–0x037c57 | `fw1_mode3_mss` | `tcma_s3` | old + 0x78 |
| 0x037cc0–0x037d03 | `bss_rf` | `bss_s0` | old - 0x37cc0 |
| 0x037d20–0x037d27 | `bss_rf` | `bss_s1` | old - 0x37cd8 |
| 0x037d40–0x039a53 | `bss_rf` | `bss_s2` | old - 0x36b40 |
| 0x039a70–0x03a9f7 | `bss_rf` | `bss_s3` | old - 0x36b58 |
| 0x03aa10–0x056b6f | `bss_rf` | `bss_s4` | old - 0x36b70 |
| 0x056b88–0x066b87 | `bss_rf` | `bss_s5` | old - 0x36b88 |
| 0x066ba0–0x069cef | `bss_rf` | `bss_s6` | old - 0x36ba0 |
| 0x069d08–0x06c45b | `bss_rf` | `bss_s7` | old - 0x36bb8 |
| 0x06c478–0x06c47b | `bss_rf` | `bss_s8` | old - 0x2c480 |
| 0x06c498–0x0733e3 | `bss_rf` | `bss_s9` | old + 0x13b98 |
| 0x073400–0x0742e3 | `bss_rf` | `bss_s10` | old + 0x13b80 |
| 0x074300–0x074303 | `bss_rf` | `bss_s11` | old + 0x13cf8 |
| 0x074340–0x07453f | `fw1_mode3_dss` | `l2_s0` | old + 0x76bcc0 |
| 0x074558–0x094357 | `fw1_mode3_dss` | `l2_s1` | old + 0x76bca8 |
| 0x094370–0x09f88f | `fw1_mode3_dss` | `l2_s2` | old + 0x76bc90 |
| 0x09f8a8–0x0a1efb | `fw1_mode3_dss` | `l2_s3` | old + 0x77b120 |
| 0x0a1f18–0x0a1f1b | `fw1_mode3_dss` | `l2_s4` | old + 0x77b108 |
| 0x0a1f38–0x0a33c3 | `fw1_mode3_dss` | `l2_s5` | old + 0x77b0f0 |
| 0x0a33e0–0x0a35bf | `fw1_mode3_dss` | `l2_s6` | old + 0x77c1d0 |
| 0x0a35d8–0x0a35fb | `fw1_mode3_dss` | `l2_s7` | old + 0x77c2d8 |
| 0x0a3618–0x0a3627 | `fw1_mode3_dss` | `l2_s8` | old + 0x77c2c0 |
| 0x0a3640–0x0a9fdf | `fw1_mode3_dss` | `l3_s9` | old + 0x1ff5c9c0 |
| 0x0a9ff8–0x0aaab7 | `fw1_mode3_dss` | `l3_s10` | old + 0x1ff5c9a8 |

### `fp2_radar_dsp.bin`: FW2 (mode 8) app container

MSS + BSS + DSS despite the name; imported as ARM:LE:32:Cortex, which is wrong
(Thumb-only). Old 0 = mcu_ota+0xd20b0 (`mcu_ota_offset = old + 0xd20b0`); file
size 0xcdf50.

| Old range | New program | Block | New address |
|---|---|---|---|
| 0x000000–0x00003b | `fw2_mode8_mss` | `vectors` | old + 0x0 |
| 0x000058–0x02090b | `fw2_mode8_mss` | `tcma_s1` | old + 0xa8 |
| 0x020928–0x02266f | `fw2_mode8_mss` | `tcma_s2` | old + 0x90 |
| 0x022688–0x022d4f | `fw2_mode8_mss` | `tcma_s3` | old + 0x78 |
| 0x022d80–0x022dc3 | `bss_rf` | `bss_s0` | old - 0x22d80 |
| 0x022de0–0x022de7 | `bss_rf` | `bss_s1` | old - 0x22d98 |
| 0x022e00–0x024b13 | `bss_rf` | `bss_s2` | old - 0x21c00 |
| 0x024b30–0x025ab7 | `bss_rf` | `bss_s3` | old - 0x21c18 |
| 0x025ad0–0x041c2f | `bss_rf` | `bss_s4` | old - 0x21c30 |
| 0x041c48–0x051c47 | `bss_rf` | `bss_s5` | old - 0x21c48 |
| 0x051c60–0x054daf | `bss_rf` | `bss_s6` | old - 0x21c60 |
| 0x054dc8–0x05751b | `bss_rf` | `bss_s7` | old - 0x21c78 |
| 0x057538–0x05753b | `bss_rf` | `bss_s8` | old - 0x17540 |
| 0x057558–0x05e4a3 | `bss_rf` | `bss_s9` | old + 0x28ad8 |
| 0x05e4c0–0x05f3a3 | `bss_rf` | `bss_s10` | old + 0x28ac0 |
| 0x05f3c0–0x05f3c3 | `bss_rf` | `bss_s11` | old + 0x28c38 |
| 0x05f400–0x05f5ff | `fw2_mode8_dss` | `l2_s0` | old + 0x780c00 |
| 0x05f618–0x07f417 | `fw2_mode8_dss` | `l2_s1` | old + 0x780be8 |
| 0x07f430–0x08686f | `fw2_mode8_dss` | `l2_s2` | old + 0x780bd0 |
| 0x086888–0x08909b | `fw2_mode8_dss` | `l2_s3` | old + 0x793bb8 |
| 0x0890b8–0x08a33b | `fw2_mode8_dss` | `l2_s4` | old + 0x793ba0 |
| 0x08a358–0x08a52f | `fw2_mode8_dss` | `l2_s5` | old + 0x794c80 |
| 0x08a548–0x08a57f | `fw2_mode8_dss` | `l2_s6` | old + 0x794d88 |
| 0x08a598–0x08a5a7 | `fw2_mode8_dss` | `l2_s7` | old + 0x794d80 |
| 0x08a5c0–0x08f6ff | `fw2_mode8_dss` | `l3_s8` | old + 0x1ff75a40 |
| 0x08f718–0x090077 | `fw2_mode8_dss` | `l3_s9` | old + 0x1ff75a28 |

### `fp2_radar_vitalsigns.bin`: FW3 (mode 9) app container

MSS + BSS + DSS plus the 17-byte `www.aqara.com` / CRC32 trailer; imported as
ARM:LE:32:v7. Old 0 = mcu_ota+0x1a00b0 (`mcu_ota_offset = old + 0x1a00b0`);
file size 0xaff61.

| Old range | New program | Block | New address |
|---|---|---|---|
| 0x000000–0x00003b | `fw3_mode9_mss` | `vectors` | old + 0x0 |
| 0x000058–0x03015b | `fw3_mode9_mss` | `tcma_s1` | old + 0xa8 |
| 0x030178–0x0329cb | `fw3_mode9_mss` | `tcma_s2` | old + 0x90 |
| 0x0329e8–0x033637 | `fw3_mode9_mss` | `tcma_s3` | old + 0x78 |
| 0x033680–0x0336c3 | `bss_rf` | `bss_s0` | old - 0x33680 |
| 0x0336e0–0x0336e7 | `bss_rf` | `bss_s1` | old - 0x33698 |
| 0x033700–0x035413 | `bss_rf` | `bss_s2` | old - 0x32500 |
| 0x035430–0x0363b7 | `bss_rf` | `bss_s3` | old - 0x32518 |
| 0x0363d0–0x05252f | `bss_rf` | `bss_s4` | old - 0x32530 |
| 0x052548–0x062547 | `bss_rf` | `bss_s5` | old - 0x32548 |
| 0x062560–0x0656af | `bss_rf` | `bss_s6` | old - 0x32560 |
| 0x0656c8–0x067e1b | `bss_rf` | `bss_s7` | old - 0x32578 |
| 0x067e38–0x067e3b | `bss_rf` | `bss_s8` | old - 0x27e40 |
| 0x067e58–0x06eda3 | `bss_rf` | `bss_s9` | old + 0x181d8 |
| 0x06edc0–0x06fca3 | `bss_rf` | `bss_s10` | old + 0x181c0 |
| 0x06fcc0–0x06fcc3 | `bss_rf` | `bss_s11` | old + 0x18338 |
| 0x06fd00–0x06feff | `fw3_mode9_dss` | `l2_s0` | old + 0x770300 |
| 0x06ff18–0x089817 | `fw3_mode9_dss` | `l2_s1` | old + 0x7702e8 |
| 0x089830–0x08a2eb | `fw3_mode9_dss` | `l2_s2` | old + 0x775630 |
| 0x08a308–0x08a3a3 | `fw3_mode9_dss` | `l2_s3` | old + 0x775738 |
| 0x08a3c0–0x08a3f7 | `fw3_mode9_dss` | `l2_s4` | old + 0x77571c |
| 0x08a410–0x08a42f | `fw3_mode9_dss` | `l2_s5` | old + 0x775718 |
| 0x08a448–0x08d787 | `fw3_mode9_dss` | `l2_s6` | old + 0x7924b8 |
| 0x08d7a0–0x08db5f | `fw3_mode9_dss` | `l2_s7` | old + 0x7924a0 |
| 0x08db78–0x092717 | `fw3_mode9_dss` | `l3_s8` | old + 0x20002488 |
| 0x092730–0x09736f | `fw3_mode9_dss` | `l3_s9` | old + 0x20002470 |
| 0x097388–0x09f747 | `fw3_mode9_dss` | `l3_s10` | old + 0x20002458 |
| 0x09f760–0x0a119f | `fw3_mode9_dss` | `l3_s11` | old + 0x20002440 |
| 0x0a11b8–0x0a9557 | `fw3_mode9_dss` | `l3_s12` | old + 0x20016aa8 |

### `fp2_sbl.bin`: FW1-slot SBL

The SBL RPRC including its 0x30-byte RPRC header, zero padding and CRC32
trailer; imported as ARM:LE:32:v7. Old 0 = mcu_ota+0x40
(`mcu_ota_offset = old + 0x40`); file size 0x11fc0.

| Old range | New program | Block | New address |
|---|---|---|---|
| 0x000030–0x00006b | `sbl` | `vectors` | old - 0x30 |
| 0x000088–0x00d8fb | `sbl` | `tcma_s1` | old + 0x78 |
| 0x00d918–0x00fb07 | `sbl` | `tcma_s2` | old + 0x60 |
| 0x00fb20–0x00fc07 | `sbl` | `tcma_s3` | old + 0x48 |
| 0x00fc20–0x00ff6f | `sbl` | `tcma_s4` | old + 0x30 |

### `fp2_radar_mss_fw2.bin`: FW2 MSS only

The FW2 MSS RPRC, starting 0x10 bytes before section-0 data (inside the
section header) and truncated; imported as ARM:LE:32:v7. Old 0 =
mcu_ota+0xd20a0 (`mcu_ota_offset = old + 0xd20a0`); file size 0x22d60.

| Old range | New program | Block | New address |
|---|---|---|---|
| 0x000010–0x00004b | `fw2_mode8_mss` | `vectors` | old - 0x10 |
| 0x000068–0x02091b | `fw2_mode8_mss` | `tcma_s1` | old + 0x98 |
| 0x020938–0x02267f | `fw2_mode8_mss` | `tcma_s2` | old + 0x80 |
| 0x022698–0x022d5f | `fw2_mode8_mss` | `tcma_s3` | old + 0x68 |

## Prior user work ported

The old programs had no comments, bookmarks, equates, user data types or
user-set signatures. Everything non-default was:

| Old program | Old address | Name | Kind | New program | New address | Check |
|---|---|---|---|---|---|---|
| `fp2_radar_mss.bin` | 0x25cc8 | `edge_auto_enable_handler` | function (USER_DEFINED) | `fw1_mode3_mss` | 0x25d70 | bytes identical |
| `fp2_radar_mss.bin` | 0x25d0c | `monitor_mode_handler` | function (USER_DEFINED) | `fw1_mode3_mss` | 0x25db4 | bytes identical |
| `fp2_radar_mss.bin` | 0x25d08 | `monitor_mode_handler` | label (USER_DEFINED) | `fw1_mode3_mss` | 0x25db0 | bytes identical |
| `fp2_radar_vitalsigns.bin` | 0x2be28 | `auto_edge_setting_handler` | function (USER_DEFINED) | `fw3_mode9_mss` | 0x2bed0 | bytes identical |
| `fp2_radar_vitalsigns.bin` | 0x2be78 | `reset_unmanned_status_handler` | function (USER_DEFINED) | `fw3_mode9_mss` | 0x2bf20 | bytes identical |
| `fp2_radar_vitalsigns.bin` | 0x2c9c8 | `location_report_enable_handler` | function (USER_DEFINED) | `fw3_mode9_mss` | 0x2ca70 | bytes identical |

Everything else was either imported or regenerated:

- **Processor-spec labels:** the ARM exception vectors at 0x0–0x1C and the
  high vectors `H_*` at 0xFFFF0000 were imported labels. The ARMv7 importer
  recreates them, now on the real vector table. The Cortex-M vector names in
  `fp2_radar_dsp.bin` were wrong for an R4F and were dropped.
- **Strings:** the 290–306 ANALYSIS-sourced string labels per program come
  back with auto-analysis.
- **Function starts:** every old entry point inside an MSS/SBL section was
  seeded at its translated address with the same ARM/Thumb mode, so existing
  `FUN_` boundaries survive. Two FW3 seeds (new 0xF158 and 0x28844) clashed
  with instructions the new analysis decoded differently and were skipped.
  Old functions inside BSS/DSS bytes were not seeded: they came from decoding
  those images at the wrong address (and, for the DSS, as the wrong ISA).

## Cited addresses

Every radar address cited in docs and component comments written before
2026-11-28. New names are the default names in the new programs; renamed
functions keep their names. `+0xNN` means the address is inside that
function.

| Cited as | Old program | New program | New address | New symbol / context |
|---|---|---|---|---|
| `FUN_000007d8` | `fp2_sbl.bin` | `sbl` | 0x850 | `FUN_00000850` (function) |
| `FUN_0000a6b0` | `fp2_sbl.bin` | `sbl` | 0xa728 | `FUN_0000a728` (function) |
| `FUN_0000a038` | `fp2_sbl.bin` | `sbl` | 0xa0b0 | `FUN_0000a0b0` (function) |
| `FUN_0000a0bc` | `fp2_sbl.bin` | `sbl` | 0xa134 | `FUN_0000a134` (function) |
| `FUN_00009fb4` | `fp2_sbl.bin` | `sbl` | 0xa02c | `FUN_0000a02c` (function) |
| `DAT_00000cc8` | `fp2_sbl.bin` | `sbl` | 0xd40 | `DAT_00000d40` undefined4=002D2000h |
| `DAT_00000ccc` | `fp2_sbl.bin` | `sbl` | 0xd44 | `DAT_00000d44` undefined4=00392000h |
| `LAB_00000946` | `fp2_sbl.bin` | `sbl` | 0x9be | in `FUN_00000850` 0x16e: `adr r0,[0xc48]` (label `LAB_000009be`) |
| `FUN_00004224` | `fp2_sbl.bin` | `sbl` | 0x429c | `FUN_0000429c` (function) |
| `FUN_00006ae4` | `fp2_sbl.bin` | `sbl` | 0x6b5c | `FUN_00006b5c` (function) |
| `FUN_00006c0c` | `fp2_sbl.bin` | `sbl` | 0x6c84 | `FUN_00006c84` (function) |
| `FUN_00000cd4` | `fp2_sbl.bin` | `sbl` | 0xd4c | `FUN_00000d4c` (function) |
| `FUN_0000b9a0` | `fp2_sbl.bin` | `sbl` | 0xba18 | `FUN_0000ba18` (function) |
| `FUN_00007908` | `fp2_sbl.bin` | `sbl` | 0x7980 | `FUN_00007980` (function) |
| `FUN_0000bcac` | `fp2_sbl.bin` | `sbl` | 0xbd24 | `FUN_0000bd24` (function) |
| `FUN_00009718` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x97c0 | `FUN_000097c0` (function) |
| `0x9BFC` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x9ca4 | in `FUN_000097c0` 0x4e4: `movw r2,#0x59f` (label `caseD_134`) |
| `0x9db0 (branch target)` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x9e58 | in `FUN_000097c0` 0x698: `mov r0,r3` (label `LAB_00009e58`) |
| `0x00026200` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x262a8 | `FUN_000262a8` (function) |
| `0x0001da24` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x1dacc | `FUN_0001dacc` (function) |
| `FUN_00012f4c` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x12ff4 | `FUN_00012ff4` (function) |
| `FUN_00026a10` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x26ab8 | `FUN_00026ab8` (function) |
| `FUN_0000f218` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0xf2c0 | `FUN_0000f2c0` (function) |
| `FUN_0001f360` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x1f408 | `FUN_0001f408` (function) |
| `FUN_000229d0` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x22a78 | `FUN_00022a78` (function) |
| `FUN_00026fcc` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x27074 | `FUN_00027074` (function); the same old address is also a function in FW3, below |
| `FUN_00026a58` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x26b00 | `FUN_00026b00` (function) |
| `FUN_00013d9c` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x13e44 | `FUN_00013e44` (function) |
| `FUN_000257d4` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x2587c | `FUN_0002587c` (function) |
| `FUN_00025dfc` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x25ea4 | `FUN_00025ea4` (function) |
| `FUN_00019590` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x19638 | `FUN_00019638` (function) |
| `FUN_00015624` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x156cc | `FUN_000156cc` (function) |
| `FUN_000265f4` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x2669c | `FUN_0002669c` (function) |
| `FUN_00026a94` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x26b3c | `FUN_00026b3c` (seeded from the old program; its first instruction is `ldrh r4,[r5,#0xe]`, so the old function start may be wrong) |
| `FUN_0001db70` | `fp2_radar_mss_fw2.bin` | `fw2_mode8_mss` | 0x1dc08 | `FUN_0001dc08` (function) |
| `FUN_00011d3c` | `fp2_radar_mss_fw2.bin` | `fw2_mode8_mss` | 0x11dd4 | `FUN_00011dd4` (function) |
| `FUN_000022b8` | `fp2_radar_mss_fw2.bin` | `fw2_mode8_mss` | 0x2350 | `FUN_00002350` (function) |
| `0x0001db92` | `fp2_radar_mss_fw2.bin` | `fw2_mode8_mss` | 0x1dc2a | in `FUN_0001dc08` 0x22: `bl 0x00011dd4` (the 0x0121 send call; the `[r0+0x50c]` loads are at 0x1dc0e/0x1dc16) |
| `0x0001db88` | `fp2_radar_mss_fw2.bin` | `fw2_mode8_mss` | 0x1dc20 | in `FUN_0001dc08` 0x18: `movw r1,#0x121` |
| `FUN_0000cdbc` | `fp2_radar_dsp.bin` | `fw2_mode8_mss` | 0xce64 | `FUN_0000ce64` (function) |
| `FUN_00006c84 / 0x00006c84 / 0x6c84` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x6d2c | `FUN_00006d2c` (function) |
| `0x0000701a` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x70c2 | in `FUN_00006d2c` 0x396: `bl 0x0001c7c4` |
| `0x00006e2c` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x6ed4 | in `FUN_00006d2c` 0x1a8: `bl 0x0001c7c4` |
| `DAT_000023f0` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | — | **not an address**: `movw r1,#0x23f0` is a struct offset added to base 0x08029698, so the real global is TCMB 0x0802ba88. The old flat import invented the `DAT_` label. |
| `DAT_000023f4` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | — | **not an address**: `movw r1,#0x23f4` is a struct offset added to base 0x08029698, so the real global is TCMB 0x0802ba8c. The old flat import invented the `DAT_` label. |
| `DAT_00006f60` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x7008 | `DAT_00007008` undefined4=0802C374h |
| `0x677c ("learn complete!!!")` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x6824 | `s_learn_complete!!!_00006824` string="\nlearn complete!!!\n" |
| `0x2c9c8 (location_report_enable_handler)` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2ca70 | `location_report_enable_handler` (function) |
| `FUN_00009e80` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x9f28 | `FUN_00009f28` (function) |
| `FUN_0001fbf8` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x1fca0 | `FUN_0001fca0` (function) |
| `FUN_0002dca8` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2dd50 | `FUN_0002dd50` (function) |
| `FUN_00006390` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x6438 | `FUN_00006438` (function) |
| `FUN_0002cf28` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2cfd0 | `FUN_0002cfd0` (function) |
| `FUN_0002ad1c` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2adc4 | `FUN_0002adc4` (function) |
| `FUN_00016e18` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x16ec0 | `FUN_00016ec0` (function) |
| `FUN_00026b68` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x26c10 | `FUN_00026c10` (function) |
| `FUN_00002c50` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2cf8 | `FUN_00002cf8` (function) |
| `FUN_0001c71c` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x1c7c4 | `FUN_0001c7c4` (function) |
| `FUN_0002a830` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2a8d8 | `FUN_0002a8d8` (function) |
| `FUN_0002d068` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2d110 | `FUN_0002d110` (function) |
| `FUN_0002b228` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2b2d0 | `FUN_0002b2d0` (function) |
| `FUN_00029f48` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x29ff0 | `FUN_00029ff0` (function) |
| `FUN_0002b27c` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2b324 | `FUN_0002b324` (function) |
| `FUN_0002ae24` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2aecc | `FUN_0002aecc` (function) |
| `FUN_0002bfa0` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2c048 | `FUN_0002c048` (function) |
| `FUN_0002c4a4` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2c54c | `FUN_0002c54c` (function) |
| `FUN_0002e768` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2e810 | `FUN_0002e810` (function) |
| `FUN_0002e740` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2e7e8 | `FUN_0002e7e8` (function) |
| `FUN_0002b760` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2b808 | `FUN_0002b808` (function) |
| `FUN_0002b850` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2b8f8 | `FUN_0002b8f8` (function) |
| `FUN_0002b620` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2b6c8 | `FUN_0002b6c8` (function) |
| `FUN_0002df1c` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2dfc4 | `FUN_0002dfc4` (function) |
| `FUN_0002cf68` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2d010 | `FUN_0002d010` (function) |
| `FUN_00026fcc` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x27074 | `FUN_00027074` (function), if the FW3 binary was meant |

These addresses were already real and need no translation:

- TCMB pointers such as `0x0802ba6c`;
- radar QSPI offsets (`0x030000`, `0x031000`, `0x040000`, `0x100000`,
  `0x2D2000`, `0x392000`, `0x460000`, `0x510000`);
- `mcu_ota` offsets and struct offsets (`config+0x…`);
- the FW3 DSS entry `0x007f5fe0`, now `rprc_entry` in `fw3_mode9_dss`.

`FUN_00026fcc` exists in both the old FW1 and the old FW3 program, so both
translations are listed.
