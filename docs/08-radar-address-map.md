# Radar Ghidra address translation map

Generated 2026-11-28 by re-importing the IWR6843 radar images at their real RPRC load addresses.

All radar bytes come from the stock `mcu_ota` partition (identical to `esphome_fp2/backup/radar_firmware.bin` for the first 0x250011 bytes).

> This table translates radar addresses cited in these docs (and in
> component comments) from the original Ghidra imports, which loaded each
> extracted `.bin` as a raw binary at base 0, to the real RPRC load addresses.
> Addresses in the docs written before 2026-11-28 are in the **old** form
> unless they say otherwise.

## Why the old addresses are wrong

Every old radar program was a *Raw Binary at base 0* with one flat `ram` block. Each file is a slice of `mcu_ota` that starts somewhere inside an RPRC image, so RPRC headers, per-section headers and 8-byte padding sit inline. Only the first 0x3c bytes (the ARM vector table) of each MSS slice land at their true address; every later section is shifted by a different amount, and the BSS and C674x DSS images that follow are decoded as ARM. Branches inside one section still decompile correctly, which is why the old analysis mostly worked, but every absolute pointer, literal-pool function pointer and cross-section reference is off.

RPRC layout (verified on all 11 images in mcu_ota): 24-byte file header (`RPRC`, entry, rsvd, section count, version, pad), then per section a 24-byte header `{u32 load_addr, u32 rsvd, u32 size, u64 crc, u32 rsvd}` followed by `size` bytes of data padded to 8.

## New programs (project folder `/radar/`)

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

Block notation: `name@start+size`; `(u)` = uninitialized RAM added so data references resolve; `x` = executable. MSS/SBL RAM blocks: `tcmb` 0x08000000 (192 KB), `l3_shmem` 0x51000000 (L3, MSS view; the DSS sees it at 0x20000000), `hsram` 0x52080000, `periph` 0xFFF00000 (volatile). BSS: `bss_ram` 0x08000000 and `periph`. Each initialized block's comment records its RPRC section number and mcu_ota offset.

RPRC entry points: SBL 0xFBC4, FW1 MSS 0x23508, FW2 MSS 0x1A978, FW3 MSS 0x2879C (labelled `rprc_entry`); DSS entries 0x805C40 / 0x801CC0 / 0x7F5FE0 (label `rprc_entry` in the DSS programs).

## Old program → new address formulas

`new = old + delta` inside each row's old range. Rows marked *unmapped* are RPRC/section headers, padding or trailers that have no load address.

### `fp2_radar_mss.bin` (old base 0, ARM:LE:32:v7)

FW1 (mode 3) app container: MSS + BSS + DSS RPRCs as one flat blob; starts at MSS section-0 data. Old address 0 = mcu_ota+0x120b0, so `mcu_ota_offset = old + 0x120b0`.

| Old range | New program | Block | New address |
|---|---|---|---|
| 0x000000–0x00003b | `fw1_mode3_mss` | `vectors` | old + 0x0 |
| 0x00003c–0x000057 | *unmapped* | | |
| 0x000058–0x029a7b | `fw1_mode3_mss` | `tcma_s1` | old + 0xa8 |
| 0x029a7c–0x029a97 | *unmapped* | | |
| 0x029a98–0x02b143 | `fw1_mode3_mss` | `tcma_s2` | old + 0x90 |
| 0x02b144–0x02b15f | *unmapped* | | |
| 0x02b160–0x037c57 | `fw1_mode3_mss` | `tcma_s3` | old + 0x78 |
| 0x037c58–0x037cbf | *unmapped* | | |
| 0x037cc0–0x037d03 | `bss_rf` | `bss_s0` | old - 0x37cc0 |
| 0x037d04–0x037d1f | *unmapped* | | |
| 0x037d20–0x037d27 | `bss_rf` | `bss_s1` | old - 0x37cd8 |
| 0x037d28–0x037d3f | *unmapped* | | |
| 0x037d40–0x039a53 | `bss_rf` | `bss_s2` | old - 0x36b40 |
| 0x039a54–0x039a6f | *unmapped* | | |
| 0x039a70–0x03a9f7 | `bss_rf` | `bss_s3` | old - 0x36b58 |
| 0x03a9f8–0x03aa0f | *unmapped* | | |
| 0x03aa10–0x056b6f | `bss_rf` | `bss_s4` | old - 0x36b70 |
| 0x056b70–0x056b87 | *unmapped* | | |
| 0x056b88–0x066b87 | `bss_rf` | `bss_s5` | old - 0x36b88 |
| 0x066b88–0x066b9f | *unmapped* | | |
| 0x066ba0–0x069cef | `bss_rf` | `bss_s6` | old - 0x36ba0 |
| 0x069cf0–0x069d07 | *unmapped* | | |
| 0x069d08–0x06c45b | `bss_rf` | `bss_s7` | old - 0x36bb8 |
| 0x06c45c–0x06c477 | *unmapped* | | |
| 0x06c478–0x06c47b | `bss_rf` | `bss_s8` | old - 0x2c480 |
| 0x06c47c–0x06c497 | *unmapped* | | |
| 0x06c498–0x0733e3 | `bss_rf` | `bss_s9` | old + 0x13b98 |
| 0x0733e4–0x0733ff | *unmapped* | | |
| 0x073400–0x0742e3 | `bss_rf` | `bss_s10` | old + 0x13b80 |
| 0x0742e4–0x0742ff | *unmapped* | | |
| 0x074300–0x074303 | `bss_rf` | `bss_s11` | old + 0x13cf8 |
| 0x074304–0x07433f | *unmapped* | | |
| 0x074340–0x07453f | `fw1_mode3_dss` | `l2_s0` | old + 0x76bcc0 |
| 0x074540–0x074557 | *unmapped* | | |
| 0x074558–0x094357 | `fw1_mode3_dss` | `l2_s1` | old + 0x76bca8 |
| 0x094358–0x09436f | *unmapped* | | |
| 0x094370–0x09f88f | `fw1_mode3_dss` | `l2_s2` | old + 0x76bc90 |
| 0x09f890–0x09f8a7 | *unmapped* | | |
| 0x09f8a8–0x0a1efb | `fw1_mode3_dss` | `l2_s3` | old + 0x77b120 |
| 0x0a1efc–0x0a1f17 | *unmapped* | | |
| 0x0a1f18–0x0a1f1b | `fw1_mode3_dss` | `l2_s4` | old + 0x77b108 |
| 0x0a1f1c–0x0a1f37 | *unmapped* | | |
| 0x0a1f38–0x0a33c3 | `fw1_mode3_dss` | `l2_s5` | old + 0x77b0f0 |
| 0x0a33c4–0x0a33df | *unmapped* | | |
| 0x0a33e0–0x0a35bf | `fw1_mode3_dss` | `l2_s6` | old + 0x77c1d0 |
| 0x0a35c0–0x0a35d7 | *unmapped* | | |
| 0x0a35d8–0x0a35fb | `fw1_mode3_dss` | `l2_s7` | old + 0x77c2d8 |
| 0x0a35fc–0x0a3617 | *unmapped* | | |
| 0x0a3618–0x0a3627 | `fw1_mode3_dss` | `l2_s8` | old + 0x77c2c0 |
| 0x0a3628–0x0a363f | *unmapped* | | |
| 0x0a3640–0x0a9fdf | `fw1_mode3_dss` | `l3_s9` | old + 0x1ff5c9c0 |
| 0x0a9fe0–0x0a9ff7 | *unmapped* | | |
| 0x0a9ff8–0x0aaab7 | `fw1_mode3_dss` | `l3_s10` | old + 0x1ff5c9a8 |
| 0x0aaab8–0x0adf4f | *unmapped* | | |

### `fp2_radar_dsp.bin` (old base 0, ARM:LE:32:Cortex (wrong: Thumb-only))

FW2 (mode 8) app container: MSS + BSS + DSS (not DSP-only, despite the name). Old address 0 = mcu_ota+0xd20b0, so `mcu_ota_offset = old + 0xd20b0`.

| Old range | New program | Block | New address |
|---|---|---|---|
| 0x000000–0x00003b | `fw2_mode8_mss` | `vectors` | old + 0x0 |
| 0x00003c–0x000057 | *unmapped* | | |
| 0x000058–0x02090b | `fw2_mode8_mss` | `tcma_s1` | old + 0xa8 |
| 0x02090c–0x020927 | *unmapped* | | |
| 0x020928–0x02266f | `fw2_mode8_mss` | `tcma_s2` | old + 0x90 |
| 0x022670–0x022687 | *unmapped* | | |
| 0x022688–0x022d4f | `fw2_mode8_mss` | `tcma_s3` | old + 0x78 |
| 0x022d50–0x022d7f | *unmapped* | | |
| 0x022d80–0x022dc3 | `bss_rf` | `bss_s0` | old - 0x22d80 |
| 0x022dc4–0x022ddf | *unmapped* | | |
| 0x022de0–0x022de7 | `bss_rf` | `bss_s1` | old - 0x22d98 |
| 0x022de8–0x022dff | *unmapped* | | |
| 0x022e00–0x024b13 | `bss_rf` | `bss_s2` | old - 0x21c00 |
| 0x024b14–0x024b2f | *unmapped* | | |
| 0x024b30–0x025ab7 | `bss_rf` | `bss_s3` | old - 0x21c18 |
| 0x025ab8–0x025acf | *unmapped* | | |
| 0x025ad0–0x041c2f | `bss_rf` | `bss_s4` | old - 0x21c30 |
| 0x041c30–0x041c47 | *unmapped* | | |
| 0x041c48–0x051c47 | `bss_rf` | `bss_s5` | old - 0x21c48 |
| 0x051c48–0x051c5f | *unmapped* | | |
| 0x051c60–0x054daf | `bss_rf` | `bss_s6` | old - 0x21c60 |
| 0x054db0–0x054dc7 | *unmapped* | | |
| 0x054dc8–0x05751b | `bss_rf` | `bss_s7` | old - 0x21c78 |
| 0x05751c–0x057537 | *unmapped* | | |
| 0x057538–0x05753b | `bss_rf` | `bss_s8` | old - 0x17540 |
| 0x05753c–0x057557 | *unmapped* | | |
| 0x057558–0x05e4a3 | `bss_rf` | `bss_s9` | old + 0x28ad8 |
| 0x05e4a4–0x05e4bf | *unmapped* | | |
| 0x05e4c0–0x05f3a3 | `bss_rf` | `bss_s10` | old + 0x28ac0 |
| 0x05f3a4–0x05f3bf | *unmapped* | | |
| 0x05f3c0–0x05f3c3 | `bss_rf` | `bss_s11` | old + 0x28c38 |
| 0x05f3c4–0x05f3ff | *unmapped* | | |
| 0x05f400–0x05f5ff | `fw2_mode8_dss` | `l2_s0` | old + 0x780c00 |
| 0x05f600–0x05f617 | *unmapped* | | |
| 0x05f618–0x07f417 | `fw2_mode8_dss` | `l2_s1` | old + 0x780be8 |
| 0x07f418–0x07f42f | *unmapped* | | |
| 0x07f430–0x08686f | `fw2_mode8_dss` | `l2_s2` | old + 0x780bd0 |
| 0x086870–0x086887 | *unmapped* | | |
| 0x086888–0x08909b | `fw2_mode8_dss` | `l2_s3` | old + 0x793bb8 |
| 0x08909c–0x0890b7 | *unmapped* | | |
| 0x0890b8–0x08a33b | `fw2_mode8_dss` | `l2_s4` | old + 0x793ba0 |
| 0x08a33c–0x08a357 | *unmapped* | | |
| 0x08a358–0x08a52f | `fw2_mode8_dss` | `l2_s5` | old + 0x794c80 |
| 0x08a530–0x08a547 | *unmapped* | | |
| 0x08a548–0x08a57f | `fw2_mode8_dss` | `l2_s6` | old + 0x794d88 |
| 0x08a580–0x08a597 | *unmapped* | | |
| 0x08a598–0x08a5a7 | `fw2_mode8_dss` | `l2_s7` | old + 0x794d80 |
| 0x08a5a8–0x08a5bf | *unmapped* | | |
| 0x08a5c0–0x08f6ff | `fw2_mode8_dss` | `l3_s8` | old + 0x1ff75a40 |
| 0x08f700–0x08f717 | *unmapped* | | |
| 0x08f718–0x090077 | `fw2_mode8_dss` | `l3_s9` | old + 0x1ff75a28 |
| 0x090078–0x0cdf4f | *unmapped* | | |

### `fp2_radar_vitalsigns.bin` (old base 0, ARM:LE:32:v7)

FW3 (mode 9) app container: MSS + BSS + DSS + the 17-byte www.aqara.com/CRC32 trailer. Old address 0 = mcu_ota+0x1a00b0, so `mcu_ota_offset = old + 0x1a00b0`.

| Old range | New program | Block | New address |
|---|---|---|---|
| 0x000000–0x00003b | `fw3_mode9_mss` | `vectors` | old + 0x0 |
| 0x00003c–0x000057 | *unmapped* | | |
| 0x000058–0x03015b | `fw3_mode9_mss` | `tcma_s1` | old + 0xa8 |
| 0x03015c–0x030177 | *unmapped* | | |
| 0x030178–0x0329cb | `fw3_mode9_mss` | `tcma_s2` | old + 0x90 |
| 0x0329cc–0x0329e7 | *unmapped* | | |
| 0x0329e8–0x033637 | `fw3_mode9_mss` | `tcma_s3` | old + 0x78 |
| 0x033638–0x03367f | *unmapped* | | |
| 0x033680–0x0336c3 | `bss_rf` | `bss_s0` | old - 0x33680 |
| 0x0336c4–0x0336df | *unmapped* | | |
| 0x0336e0–0x0336e7 | `bss_rf` | `bss_s1` | old - 0x33698 |
| 0x0336e8–0x0336ff | *unmapped* | | |
| 0x033700–0x035413 | `bss_rf` | `bss_s2` | old - 0x32500 |
| 0x035414–0x03542f | *unmapped* | | |
| 0x035430–0x0363b7 | `bss_rf` | `bss_s3` | old - 0x32518 |
| 0x0363b8–0x0363cf | *unmapped* | | |
| 0x0363d0–0x05252f | `bss_rf` | `bss_s4` | old - 0x32530 |
| 0x052530–0x052547 | *unmapped* | | |
| 0x052548–0x062547 | `bss_rf` | `bss_s5` | old - 0x32548 |
| 0x062548–0x06255f | *unmapped* | | |
| 0x062560–0x0656af | `bss_rf` | `bss_s6` | old - 0x32560 |
| 0x0656b0–0x0656c7 | *unmapped* | | |
| 0x0656c8–0x067e1b | `bss_rf` | `bss_s7` | old - 0x32578 |
| 0x067e1c–0x067e37 | *unmapped* | | |
| 0x067e38–0x067e3b | `bss_rf` | `bss_s8` | old - 0x27e40 |
| 0x067e3c–0x067e57 | *unmapped* | | |
| 0x067e58–0x06eda3 | `bss_rf` | `bss_s9` | old + 0x181d8 |
| 0x06eda4–0x06edbf | *unmapped* | | |
| 0x06edc0–0x06fca3 | `bss_rf` | `bss_s10` | old + 0x181c0 |
| 0x06fca4–0x06fcbf | *unmapped* | | |
| 0x06fcc0–0x06fcc3 | `bss_rf` | `bss_s11` | old + 0x18338 |
| 0x06fcc4–0x06fcff | *unmapped* | | |
| 0x06fd00–0x06feff | `fw3_mode9_dss` | `l2_s0` | old + 0x770300 |
| 0x06ff00–0x06ff17 | *unmapped* | | |
| 0x06ff18–0x089817 | `fw3_mode9_dss` | `l2_s1` | old + 0x7702e8 |
| 0x089818–0x08982f | *unmapped* | | |
| 0x089830–0x08a2eb | `fw3_mode9_dss` | `l2_s2` | old + 0x775630 |
| 0x08a2ec–0x08a307 | *unmapped* | | |
| 0x08a308–0x08a3a3 | `fw3_mode9_dss` | `l2_s3` | old + 0x775738 |
| 0x08a3a4–0x08a3bf | *unmapped* | | |
| 0x08a3c0–0x08a3f7 | `fw3_mode9_dss` | `l2_s4` | old + 0x77571c |
| 0x08a3f8–0x08a40f | *unmapped* | | |
| 0x08a410–0x08a42f | `fw3_mode9_dss` | `l2_s5` | old + 0x775718 |
| 0x08a430–0x08a447 | *unmapped* | | |
| 0x08a448–0x08d787 | `fw3_mode9_dss` | `l2_s6` | old + 0x7924b8 |
| 0x08d788–0x08d79f | *unmapped* | | |
| 0x08d7a0–0x08db5f | `fw3_mode9_dss` | `l2_s7` | old + 0x7924a0 |
| 0x08db60–0x08db77 | *unmapped* | | |
| 0x08db78–0x092717 | `fw3_mode9_dss` | `l3_s8` | old + 0x20002488 |
| 0x092718–0x09272f | *unmapped* | | |
| 0x092730–0x09736f | `fw3_mode9_dss` | `l3_s9` | old + 0x20002470 |
| 0x097370–0x097387 | *unmapped* | | |
| 0x097388–0x09f747 | `fw3_mode9_dss` | `l3_s10` | old + 0x20002458 |
| 0x09f748–0x09f75f | *unmapped* | | |
| 0x09f760–0x0a119f | `fw3_mode9_dss` | `l3_s11` | old + 0x20002440 |
| 0x0a11a0–0x0a11b7 | *unmapped* | | |
| 0x0a11b8–0x0a9557 | `fw3_mode9_dss` | `l3_s12` | old + 0x20016aa8 |
| 0x0a9558–0x0aff60 | *unmapped* | | |

### `fp2_sbl.bin` (old base 0, ARM:LE:32:v7)

FW1-slot SBL RPRC including its 0x30-byte RPRC header, zero padding and CRC32 trailer. Old address 0 = mcu_ota+0x40, so `mcu_ota_offset = old + 0x40`.

| Old range | New program | Block | New address |
|---|---|---|---|
| 0x000000–0x00002f | *unmapped* | | |
| 0x000030–0x00006b | `sbl` | `vectors` | old - 0x30 |
| 0x00006c–0x000087 | *unmapped* | | |
| 0x000088–0x00d8fb | `sbl` | `tcma_s1` | old + 0x78 |
| 0x00d8fc–0x00d917 | *unmapped* | | |
| 0x00d918–0x00fb07 | `sbl` | `tcma_s2` | old + 0x60 |
| 0x00fb08–0x00fb1f | *unmapped* | | |
| 0x00fb20–0x00fc07 | `sbl` | `tcma_s3` | old + 0x48 |
| 0x00fc08–0x00fc1f | *unmapped* | | |
| 0x00fc20–0x00ff6f | `sbl` | `tcma_s4` | old + 0x30 |
| 0x00ff70–0x011fbf | *unmapped* | | |

### `fp2_radar_mss_fw2.bin` (old base 0, ARM:LE:32:v7)

FW2 MSS RPRC only, starting 0x10 bytes before section-0 data (inside the section header). Old address 0 = mcu_ota+0xd20a0, so `mcu_ota_offset = old + 0xd20a0`.

| Old range | New program | Block | New address |
|---|---|---|---|
| 0x000000–0x00000f | *unmapped* | | |
| 0x000010–0x00004b | `fw2_mode8_mss` | `vectors` | old - 0x10 |
| 0x00004c–0x000067 | *unmapped* | | |
| 0x000068–0x02091b | `fw2_mode8_mss` | `tcma_s1` | old + 0x98 |
| 0x02091c–0x020937 | *unmapped* | | |
| 0x020938–0x02267f | `fw2_mode8_mss` | `tcma_s2` | old + 0x80 |
| 0x022680–0x022697 | *unmapped* | | |
| 0x022698–0x022d5f | `fw2_mode8_mss` | `tcma_s3` | old + 0x68 |

## Prior user work ported

The old programs had no comments, bookmarks, equates, user data types or user-set signatures. Everything non-default was:

| Old program | Old address | Name | Kind | New program | New address | Check |
|---|---|---|---|---|---|---|
| `fp2_radar_mss.bin` | 0x25cc8 | `edge_auto_enable_handler` | function (USER_DEFINED) | `fw1_mode3_mss` | 0x25d70 | bytes identical |
| `fp2_radar_mss.bin` | 0x25d0c | `monitor_mode_handler` | function (USER_DEFINED) | `fw1_mode3_mss` | 0x25db4 | bytes identical |
| `fp2_radar_mss.bin` | 0x25d08 | `monitor_mode_handler` | label (USER_DEFINED) | `fw1_mode3_mss` | 0x25db0 | bytes identical |
| `fp2_radar_vitalsigns.bin` | 0x2be28 | `auto_edge_setting_handler` | function (USER_DEFINED) | `fw3_mode9_mss` | 0x2bed0 | bytes identical |
| `fp2_radar_vitalsigns.bin` | 0x2be78 | `reset_unmanned_status_handler` | function (USER_DEFINED) | `fw3_mode9_mss` | 0x2bf20 | bytes identical |
| `fp2_radar_vitalsigns.bin` | 0x2c9c8 | `location_report_enable_handler` | function (USER_DEFINED) | `fw3_mode9_mss` | 0x2ca70 | bytes identical |

The remaining non-default symbols were IMPORTED processor-spec labels (ARM exception vectors at 0x0–0x1C and high vectors `H_*` at 0xFFFF0000; Cortex-M vector names in `fp2_radar_dsp.bin`). The ARMv7 importer recreates the ARM ones automatically, now on the real vector table; the Cortex-M names were wrong for an R4F and were dropped. ~290–306 ANALYSIS-sourced string labels per program are regenerated by auto-analysis. All old function entry points that fall inside an MSS/SBL section were also seeded at their translated addresses, with the same ARM/Thumb mode, so existing `FUN_` boundaries survive. Two FW3 seeds (new 0xF158 and 0x28844) conflicted with instructions the new analysis decoded differently and were skipped. Old functions found inside the BSS/DSS bytes were not seeded, because they came from decoding those images at the wrong address (and, for DSS, as the wrong ISA).

## Citations in esphome_fp2 docs and code

New names are the default names in the new programs (renamed functions keep their names). `+0xNN` means the address is inside that function. Source refs: `NN:line` = `docs/NN-*.md`; README/FLASHING = repo root; `.cpp`/`.h` = `components/aqara_fp2/`.

| Cited as | Old program | New program | New address | New symbol / context | Cited in |
|---|---|---|---|---|---|
| `FUN_000007d8` | `fp2_sbl.bin` | `sbl` | 0x850 | `FUN_00000850` (function) | 07:277,289,325,326,329,351 |
| `FUN_0000a6b0` | `fp2_sbl.bin` | `sbl` | 0xa728 | `FUN_0000a728` (function) | 07:294,330,348,392 |
| `FUN_0000a038` | `fp2_sbl.bin` | `sbl` | 0xa0b0 | `FUN_0000a0b0` (function) | 07:297,324 |
| `FUN_0000a0bc` | `fp2_sbl.bin` | `sbl` | 0xa134 | `FUN_0000a134` (function) | 07:297,324 |
| `FUN_00009fb4` | `fp2_sbl.bin` | `sbl` | 0xa02c | `FUN_0000a02c` (function) | 07:324,376 |
| `DAT_00000cc8` | `fp2_sbl.bin` | `sbl` | 0xd40 | `DAT_00000d40` undefined4=002D2000h | 07:327 |
| `DAT_00000ccc` | `fp2_sbl.bin` | `sbl` | 0xd44 | `DAT_00000d44` undefined4=00392000h | 07:328 |
| `LAB_00000946` | `fp2_sbl.bin` | `sbl` | 0x9be | in `FUN_00000850` 0x16e: `adr r0,[0xc48]` (label `LAB_000009be`) | 07:352 |
| `FUN_00004224` | `fp2_sbl.bin` | `sbl` | 0x429c | `FUN_0000429c` (function) | 07:377,385,482 |
| `FUN_00006ae4` | `fp2_sbl.bin` | `sbl` | 0x6b5c | `FUN_00006b5c` (function) | 07:386 |
| `FUN_00006c0c` | `fp2_sbl.bin` | `sbl` | 0x6c84 | `FUN_00006c84` (function) | 07:386 |
| `FUN_00000cd4` | `fp2_sbl.bin` | `sbl` | 0xd4c | `FUN_00000d4c` (function) | 07:416,420 |
| `FUN_0000b9a0` | `fp2_sbl.bin` | `sbl` | 0xba18 | `FUN_0000ba18` (function) | 07:424 |
| `FUN_00007908` | `fp2_sbl.bin` | `sbl` | 0x7980 | `FUN_00007980` (function) | 07:425 |
| `FUN_0000bcac` | `fp2_sbl.bin` | `sbl` | 0xbd24 | `FUN_0000bd24` (function) | 07:426 |
| `FUN_00009718` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x97c0 | `FUN_000097c0` (function) | 02:218; 06:81 |
| `0x9BFC` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x9ca4 | in `FUN_000097c0` 0x4e4: `movw r2,#0x59f` (label `caseD_134`) | 02:218; 06:81 |
| `0x9db0 (branch target)` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x9e58 | in `FUN_000097c0` 0x698: `mov r0,r3` (label `LAB_00009e58`) | 02:218; 06:81-82 |
| `0x00026200` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x262a8 | `FUN_000262a8` (function) | 02:215; 06:93; README:562; fp2_component.cpp:658,2199 |
| `0x0001da24` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x1dacc | `FUN_0001dacc` (function) | 02:216; 06:97; README:563; fp2_component.cpp:672,2199 |
| `FUN_00012f4c` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x12ff4 | `FUN_00012ff4` (function) | fp2_component.cpp:1820 |
| `FUN_00026a10` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x26ab8 | `FUN_00026ab8` (function) | 07:512 |
| `FUN_0000f218` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0xf2c0 | `FUN_0000f2c0` (function) | 07:513,514 |
| `FUN_0001f360` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x1f408 | `FUN_0001f408` (function) | 07:515,516 |
| `FUN_000229d0` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x22a78 | `FUN_00022a78` (function) | 07:518 |
| `FUN_00026fcc` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x27074 | `FUN_00027074` (function) | 07:523 (FW1 table; same address also a function in FW3, see below) |
| `FUN_00026a58` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x26b00 | `FUN_00026b00` (function) | 07:524 |
| `FUN_00013d9c` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x13e44 | `FUN_00013e44` (function) | 07:548; 06:671,678 |
| `FUN_000257d4` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x2587c | `FUN_0002587c` (function) | 07:550; 06:673 |
| `FUN_00025dfc` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x25ea4 | `FUN_00025ea4` (function) | 07:551; 06:675; fp2_component.cpp:1176 |
| `FUN_00019590` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x19638 | `FUN_00019638` (function) | 06:683 |
| `FUN_00015624` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x156cc | `FUN_000156cc` (function) | 06:706,761; README:82 |
| `FUN_000265f4` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x2669c | `FUN_0002669c` (function) | 06:728 |
| `FUN_00026a94` | `fp2_radar_mss.bin` | `fw1_mode3_mss` | 0x26b3c | `FUN_00026b3c` (seeded from the old program; its first instruction is `ldrh r4,[r5,#0xe]`, so the old function start may be wrong) | 05:178; 06:768 |
| `FUN_0001db70` | `fp2_radar_mss_fw2.bin` | `fw2_mode8_mss` | 0x1dc08 | `FUN_0001dc08` (function) | 06:482; fp2_component.h:178 |
| `FUN_00011d3c` | `fp2_radar_mss_fw2.bin` | `fw2_mode8_mss` | 0x11dd4 | `FUN_00011dd4` (function) | 06:483 |
| `FUN_000022b8` | `fp2_radar_mss_fw2.bin` | `fw2_mode8_mss` | 0x2350 | `FUN_00002350` (function) | 06:573 |
| `0x0001db92` | `fp2_radar_mss_fw2.bin` | `fw2_mode8_mss` | 0x1dc2a | in `FUN_0001dc08` 0x22: `bl 0x00011dd4` (the 0x0121 send call; the `[r0+0x50c]` loads are at 0x1dc0e/0x1dc16) | 02:213; 06:74; 07:522,565; fp2_component.cpp:1443 |
| `0x0001db88` | `fp2_radar_mss_fw2.bin` | `fw2_mode8_mss` | 0x1dc20 | in `FUN_0001dc08` 0x18: `movw r1,#0x121` | 07:530 |
| `FUN_0000cdbc` | `fp2_radar_dsp.bin` | `fw2_mode8_mss` | 0xce64 | `FUN_0000ce64` (function) | fp2_component.cpp:1819 |
| `FUN_00006c84 / 0x00006c84 / 0x6c84` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x6d2c | `FUN_00006d2c` (function) | 02:324; 04:108,246; 05:189; 06:165,396,439,494; 07:519,520,521,638,748; README:60,546; fp2_component.cpp:222,1586,1822,1829 |
| `0x0000701a` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x70c2 | in `FUN_00006d2c` 0x396: `bl 0x0001c7c4` | 02:325; 04:108; 06:166; 07:521; fp2_component.cpp:1586 |
| `0x00006e2c` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x6ed4 | in `FUN_00006d2c` 0x1a8: `bl 0x0001c7c4` | 06:166; 07:520 |
| `DAT_000023f0` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | — | **not an address**: `movw r1,#0x23f0` is a struct offset added to base 0x08029698, so the real global is TCMB 0x0802ba88. The old flat import invented the `DAT_` label. | 02:339; fp2_component.cpp:1597 |
| `DAT_000023f4` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | — | **not an address**: `movw r1,#0x23f4` is a struct offset added to base 0x08029698, so the real global is TCMB 0x0802ba8c. The old flat import invented the `DAT_` label. | 02:340; fp2_component.cpp:1598 |
| `DAT_00006f60` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x7008 | `DAT_00007008` undefined4=0802C374h | 07:644 |
| `0x677c ("learn complete!!!")` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x6824 | `s_learn_complete!!!_00006824` string="\nlearn complete!!!\n" | 06:565 |
| `0x2c9c8 (location_report_enable_handler)` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2ca70 | `location_report_enable_handler` (function) | 07:643,671; fp2_component.cpp:221,571 |
| `FUN_00009e80` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x9f28 | `FUN_00009f28` (function) | 06:422; 07:667; fp2_component.cpp:220,571 |
| `FUN_0001fbf8` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x1fca0 | `FUN_0001fca0` (function) | 06:422; 07:316,675 |
| `FUN_0002dca8` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2dd50 | `FUN_0002dd50` (function) | 06:436; 07:673,696,699 |
| `FUN_00006390` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x6438 | `FUN_00006438` (function) | 06:565; 07:691 |
| `FUN_0002cf28` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2cfd0 | `FUN_0002cfd0` (function) | 06:566 |
| `FUN_0002ad1c` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2adc4 | `FUN_0002adc4` (function) | 07:638,748 |
| `FUN_00016e18` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x16ec0 | `FUN_00016ec0` (function) | 07:672; fp2_component.cpp:278 |
| `FUN_00026b68` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x26c10 | `FUN_00026c10` (function) | fp2_component.cpp:278 |
| `FUN_00002c50` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2cf8 | `FUN_00002cf8` (function) | fp2_component.cpp:283 |
| `FUN_0001c71c` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x1c7c4 | `FUN_0001c7c4` (function) | fp2_component.cpp:1586 |
| `FUN_0002a830` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2a8d8 | `FUN_0002a8d8` (function) | 07:673 |
| `FUN_0002d068` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2d110 | `FUN_0002d110` (function) | 07:674 |
| `FUN_0002b228` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2b2d0 | `FUN_0002b2d0` (function) | 07:676 |
| `FUN_00029f48` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x29ff0 | `FUN_00029ff0` (function) | 07:677 |
| `FUN_0002b27c` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2b324 | `FUN_0002b324` (function) | 07:678 |
| `FUN_0002ae24` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2aecc | `FUN_0002aecc` (function) | 07:679 |
| `FUN_0002bfa0` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2c048 | `FUN_0002c048` (function) | 07:680 |
| `FUN_0002c4a4` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2c54c | `FUN_0002c54c` (function) | 07:681 |
| `FUN_0002e768` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2e810 | `FUN_0002e810` (function) | 07:693 |
| `FUN_0002e740` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2e7e8 | `FUN_0002e7e8` (function) | 07:694 |
| `FUN_0002b760` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2b808 | `FUN_0002b808` (function) | 02:288; 07:695 |
| `FUN_0002b850` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2b8f8 | `FUN_0002b8f8` (function) | 07:695 |
| `FUN_0002b620` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2b6c8 | `FUN_0002b6c8` (function) | 07:697 |
| `FUN_0002df1c` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2dfc4 | `FUN_0002dfc4` (function) | 07:525 |
| `FUN_0002cf68` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x2d010 | `FUN_0002d010` (function) | 07:526 |
| `FUN_00026fcc` | `fp2_radar_vitalsigns.bin` | `fw3_mode9_mss` | 0x27074 | `FUN_00027074` (function) | 07:523 (if the FW3 binary was meant) |

Addresses in the docs that are already real and need no translation: TCMB pointers such as `0x0802ba6c` (07:648), radar QSPI flash offsets (`0x030000`, `0x040000`, `0x100000`, `0x2D2000`, `0x392000`, `0x460000`, `0x510000`, `0x31000` in fp2_component.cpp:279), mcu_ota offsets, struct offsets (`config+0x...`), and the DSS entry `0x007f5fe0` (07:719, now `rprc_entry` in `fw3_mode9_dss`). The `FUN_00026fcc` in 07:523 exists in both the old FW1 and FW3 programs; both translations are listed above.
