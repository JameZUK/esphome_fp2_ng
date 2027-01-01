# Changing the radar's firmware

How Aqara's radar firmware can be changed, what that makes possible, how to get
the radar back if it goes wrong, and a way to try a change without flashing
anything. It is a page for developers: you don't need any of it to use the FP2.

The method comes from [s0meguy1](https://github.com/s0meguy1), who added raw
radar points to build 99 in
[pull request #105](https://github.com/JameZUK/esphome_fp2_ng/pull/105) (not
merged). This page explains it, adds the addresses for build 100, and looks at
recovery.

> **Warning.** A changed radar firmware can leave you with a radar that doesn't
> start, and then the only known way back may be to open the unit and solder.
> Don't try it on a sensor you need.

Claims are marked as in the other firmware pages: **CONFIRMED** (read in the
code, or seen on a radar), **LIKELY** (the evidence points that way) and
**OPEN**.

| | Seen on a real radar | Worked out here |
|---|---|---|
| Change the image and flash it, build 99 | Yes, by s0meguy1 | Checked in an emulator |
| The same change for build 100 | No | Checked in an emulator |
| Load a change into memory, no flashing | No | Works in an emulator, builds 99 and 100 |
| Recover through TI's built-in bootloader | No | From TI's documents and the radar's pin setup |

## Why it can be changed

Nothing in the radar's firmware is signed (CONFIRMED). The bootloader only
checks that the data arrived intact, and anyone can work out the same checksums
again:

- a TI CRC64 (polynomial 0x1B, start 0) for each core's program
- the same CRC64 over the container's header
- a CRC32 at the end of each container
- the text `www.aqara.com` at the end of the image

The ESP32 side adds one more: a CRC32 over the whole file. A changed image goes
in over the normal [radar update](radar-ota.md), without opening the unit.

## How a change is made

The radar's main core (an Arm Cortex-R4F, Thumb code) runs from memory. The
bootloader copies each program there from flash, section by section. That makes
it simple to add something:

1. **Write the new code in C** and compile it for a fixed address in memory
   that the firmware leaves free.
2. **Add it to the image as one more section** of the main core's program, so
   the bootloader loads it with the rest.
3. **Redirect a few calls.** A Thumb `BL` instruction is 4 bytes. Point it at
   the new code, which does its work and then calls the original function.
4. **Change the build number**, so nobody mistakes the image for Aqara's.
   #105 uses 202.
5. **Work out the checksums again.**

#105 adds 736 bytes of its own code and redirects three calls: the tracker's
step (to copy the points), the sending of reports (to send them) and the
decoding of a command (to switch it on and off). It does nothing until it is
switched on, and is off again after every radar restart. Keep that habit: a
fault in code that is off can't stop the radar from starting.

### Addresses

Zone Detection (FW1), main core. Build 100's addresses were found by comparing
code bytes. All of them match build 99's functions, and #105's code, compiled
for them, gave the same output on both builds in 600 random rounds in an
emulator (CONFIRMED).

| What | Build 99 | Build 100 |
|------|----------|-----------|
| Call to the tracker's step → function | `0x1A31A` → `0x5B60` | `0x19CBA` → `0x5AB8` |
| Call to the frame's reports → function | `0x278D8` → `0x7FA8` | `0x27278` → `0x7F00` |
| Call to decode a WRITE → function | `0x97C8` → `0x1BEA4` | `0x9720` → `0x1B844` |
| Command dispatcher | `0x97C0` | `0x9718` |
| Send a frame (op, SubID, type, value) | `0x19638` | `0x18FD8` |
| Send an ACK (status, SubID) | `0x28F44` | `0x288C4` |
| Raw UART output | `0x29300` | `0x28C80` |
| `memcpy` | `0x20B34` | `0x204D4` |
| Create the tracker, with its constants | `0xC0C4` | `0xBFF8` |
| Flash: read, write, erase a sector | `0x25520`, `0x28D0C`, `0x28418` | `0x24EC0`, `0x2868C`, `0x27DB8` |
| Write the boot parameters | `0x21D38` | `0x216D8` |
| Save the settings | `0x21310` | `0x20CB0` |
| Call that clears the update flags at start | `0x2AD6` | `0x188A` |
| Restart the radar | `0x25E04` | `0x257A4` |
| First free byte after the program | `0x37CD0` | `0x37630` |
| Build number (two bytes) | `0x38E8`, `0x3A06` | `0x269C`, `0x27BA` |

The same in both builds:

| What | Address |
|------|---------|
| Pointer to the settings | `0x080289FC` |
| Pointer to the boot parameters | settings + 0x4FC |
| "Save the settings soon" flag, countdown | `0x08028A90`, `0x08028A91` |
| Pointer to the tracker | `0x0802AABC` |
| Map of fixed echoes (320 cells of 4 bytes) | tracker + 0xFE |
| Build number in FW2, FW3 | `0x10B2` and `0x11EA`, `0x3CA6` and `0x3DDE` |

- **Free memory:** #105 uses `0x37D00`–`0x383CF` on a real radar. Nothing found
  in either build uses the rest of the 512 KB of program memory above that
  (LIKELY free).
- **Room in the image:** FW1's container has to end before `0xC0000`, where
  FW2's bootloader starts. With #105's code it ends at `0xBD244` in build 99
  and would end at `0xBCBC4` in build 100.
- **Sending:** the function that sends a frame builds it in 1,036 bytes on the
  stack and doesn't check the length. 15 of those are its own.

## What it has taught us

From s0meguy1's work with the points, on their own sensors:

- A frame takes 150 ms. Only every tenth frame looks for people who sit still.
- A walking person gives 10–30 points, an empty room 0–4.
- Reflections are never nearer than the person.

What else it could do:

- **Raw points** let you build a tracker outside the radar, as pull request
  [#106](https://github.com/JameZUK/esphome_fp2_ng/pull/106) does.
- **The tracker's fixed limits could become settings.** FW1 doesn't start a
  second track within 1.2 m of an existing one
  ([firmware.md](firmware.md#a-new-track)), which is why two people close
  together can count as one. No command changes that value. It is a constant set
  in the tracker's create function, and the same in build 100, so added code
  could change it. Not tried.

## Trying a change without flashing

**Status: works in an emulator with the radar's real code, for builds 99 and
100. Not tried on a radar.**

Code loaded this way is gone after any radar restart, and the radar's firmware
in flash is never touched. So a crash costs a reset, not a radar.

It is possible because two normal commands can together write any byte of the
radar's memory (CONFIRMED in the code of both builds, which is identical here):

1. **WRITE 0x0152** (zone type, UINT16 `[zone][value]`) stores its value at
   settings + 0xAE1 + zone, and doesn't check the zone number. Zones 0x97–0x9A
   reach a pointer at settings + 0xB78.
2. **WRITE 0x0203** (sleep stage, UINT8) stores its value at that pointer + 7.
   FW1 uses the pointer for nothing else.

The program memory can be written while it runs: the memory protection gives
it read, write and execute (CONFIRMED, `0xF5D8` in build 99).

In the emulator, loading all of #105 took 176 messages:

| Step | Messages |
|------|----------|
| Write an 80-byte loader into free memory, one byte at a time | 166 |
| Redirect one call to the loader | 1 |
| Send the code through the loader, in blocks of 512 bytes | 4 |
| Redirect the three calls, tidy up, and take the loader out again | 5 |

Afterwards only the new code and the three calls differed from stock, the
settings were unchanged, and the flag that saves them to flash was clear.

Three details matter:

- **Redirect with one byte.** The radar runs the call while you change it, so a
  half-written call would crash it. The first byte of a `BL` moves its target
  in steps of 4 KB. If the loader sits a multiple of 4 KB away from the
  original function, one byte is enough: `0x38EA4` in build 99, `0x38844` in
  build 100.
- **The settings are saved to flash** 30 frames (about 4.5 s) after the last
  0x0152, pointer included, and are read back at the next start. So the loader
  has to clear the save flag, and the pointer has to end up somewhere harmless,
  such as unused memory. If the link drops halfway, the worst left over is a
  wrong pointer that only 0x0203 uses.
- **Check the build first.** The addresses differ between builds, and nothing
  checks them for you. The heartbeat (0x0102) carries the build number.

It has to be done again after every radar restart. How long that takes on a
real radar isn't known.

**A good first use** would be a small piece of code that reads the radar's own
flash and sends it to the ESP32. That would give a full backup of the radar
before any other experiment, and show where the update receiver is (OPEN below).

## Getting the radar back

What works depends on how far the radar still gets.

| State of the radar | Way back | Seen on a real radar |
|--------------------|----------|----------------------|
| Runs, but misbehaves | Install the stock image again ([radar-ota.md](radar-ota.md)) | Yes, normal updates |
| Update started but not finished | The bootloader starts the factory backup (build 15 on s0meguy1's unit). That answers the update command, so install again | Yes, by s0meguy1 |
| Image damaged | Its checksum fails, and the bootloader starts the factory backup | No, read in the code |
| Image is intact but crashes later on | Reset the radar and install the stock image before it crashes again | No |
| Image is intact but crashes at once | Depends on when it crashes, see below. Otherwise open the unit | No |

The last one is the dangerous one. The bootloader only checks that an image is
intact, not that it works. It doesn't count failed starts, so it starts a
crashing image again and again (CONFIRMED). The main core's program has no
watchdog code either (only TI's radar core does), but the ESP32 resets a radar
that has gone quiet.

There is one chance. The update command sets two flags in the boot parameters,
and FW1 clears them early in each start. If a new image crashes before that,
the flags are still set, and the next reset should lead to the update receiver
again (LIKELY).

### Through TI's built-in bootloader

The IWR6843 has a bootloader in ROM that can't be overwritten. It listens on
the UART if the pin SOP2 is high when the reset is released
([SWRA627](https://www.ti.com/lit/pdf/swra627),
[datasheet](https://www.ti.com/lit/ds/symlink/iwr6843aop.pdf)):

| SOP2, SOP1, SOP0 | What the radar does |
|------------------|---------------------|
| 0, 0, 1 | Starts from flash, as normal |
| 1, 0, 1 | Waits for commands on the UART |

- **The FP2's own ESP32 may be able to do it.** The ROM uses `MSS_UARTA` at
  115,200 baud on the balls RS232_RX (V16) and RS232_TX (U16). Aqara's firmware
  sets the same two up as the only UART that can receive (CONFIRMED in the
  code), so they are LIKELY the ones wired to the ESP32, which also controls
  the reset.
- **What's missing is SOP2** (ball V10, `PMIC_CLKOUT`), which has to be pulled
  high for a moment. Where it can be reached on the board is OPEN, and so is a
  program for the ESP32 that speaks TI's protocol.
- **It can start a program from memory.** Besides writing to flash, the ROM can
  load an image into memory and run it. Stock FW1 started that way should take
  the normal update, which repairs the flash (not tried).
- **Never send its erase command.** It clears the whole flash, with the factory
  backup, the boot parameters and the bootloader.

### Through the flash chip

The 8-pin header P2 gives direct access to the radar's flash
([hardware.md](hardware.md#radar-programming-interface)). With a programmer and
a backup, any damage can be repaired. So make the backup first, while the radar
still works: read all 8 MB. P2's pin order is OPEN, and so is the voltage.
Measure it before you connect anything.

## Making a flashed change safer

If a change does have to be flashed, in order of how much they help. None has
been tried:

1. **Load it into memory first**, as above, and flash it only once it has run
   for a while.
2. **Keep the stock firmware where it is.** Put the changed FW1 in the place of
   Sleep Monitoring (FW3, `0x1A0000` in the file), which is large enough, and
   start it by switching to mode 9. If its first act is to set the mode back to
   3, every later reset starts the stock FW1. It costs Sleep Monitoring until
   you put the stock image back.
3. **Clear the update flags later.** Take out the call that clears them at the
   start, and let the added code do it after a minute without trouble. A crash
   within that minute should then lead back to the update receiver.
4. **Keep new code off until a command switches it on**, as #105 does.

## Open questions

- **Where the update receiver is.** It isn't in the bootloader or in any of the
  three programs of builds 99 and 100 (CONFIRMED). LIKELY it sits in the part
  of the flash that the update file doesn't cover, from address 0. See
  [radar-ota.md](radar-ota.md#transfer).
- Where SOP2 can be reached on the board, and how P2 is wired.
- How long loading a change into memory takes on a real radar.
- Whether FW1 runs normally while the work mode is 9.
