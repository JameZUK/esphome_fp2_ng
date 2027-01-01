# Changing the radar's firmware

How Aqara's radar firmware can be changed, what that makes possible, how to get
the radar back if it goes wrong, and a way to try a change without flashing
anything. It is a page for developers: you don't need any of it to use the FP2.

The method comes from [s0meguy1](https://github.com/s0meguy1), who first got the
radar's raw points this way, from build 99. They no longer need it: the points
now come [from the stock firmware](#points-and-reports-together). This page
explains the method, adds the addresses for build 100, and looks at recovery.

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
| Load a change into memory, no flashing | Yes, on build 100: a small program that reads the radar's flash | Works in an emulator, builds 99 and 100 |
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
5. **Work out the checksums again.**

The program for the points added 736 bytes of its own code and redirected three
calls: the tracker's step (to copy the points), the sending of reports (to send
them) and the decoding of a command (to switch it on and off). It did nothing
until it was switched on, and was off again after every radar restart. Keep that
habit: a fault in code that is off can't stop the radar from starting.

### Addresses

Zone Detection (FW1), main core. Build 100's addresses were found by comparing
code bytes. All of them match build 99's functions, and the program for the
points, compiled for them, gave the same output on both builds in 600 random
rounds in an emulator (CONFIRMED).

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

- **Free memory:** the program for the points used `0x37D00`–`0x383CF` on a
  real radar. Nothing found in either build uses the rest of the 512 KB of
  program memory above that (LIKELY free).
- **Room in the image:** FW1's container has to end before `0xC0000`, where
  FW2's bootloader starts. With that program it ended at `0xBD244` in build 99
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
  [#106](https://github.com/JameZUK/esphome_fp2_ng/pull/106) does. They come
  [from the stock firmware](#raw-points-from-the-stock-firmware).
- **The tracker's fixed limits can be changed.** No command does it, but they are
  plain values in the tracker's memory, at the same offsets in builds 99 and 100.
  Read from a running radar with build 100 on 2027-01-01, they were as below
  (CONFIRMED):

  | Offset | Type | Value | What it does |
  |--------|------|-------|--------------|
  | +0x64 | float | 1.2 m | No new person starts this close to somebody already tracked |
  | +0x74 to +0x7C | uint16 | 2, 6, 4, 2, 4 | Points needed to start a track |
  | +0x80 | uint16 | 20 frames (3 s) | How long a person without points is kept near an entrance |
  | +0x82, +0x84 | uint16 | 50, 80 frames | The same elsewhere: two or more people, one person |
  | +0x90 | uint16 | 15 frames | How long a new track has to prove itself |
  | +0x1920 | uint32 | 24,000 frames (1 hour) | When somebody who hasn't moved is dropped |

- **A change was tried with a person.** With the stock values the radar dropped
  its track after 21 frames without points. With +0x80, +0x82 and +0x84 set to
  200 it did so after 201 (30 s). A radar reset brought the stock values back.
- **Two people close together need more than one change.** Besides the 1.2 m,
  the code has its own rule against a new track within 1.0 m of a confirmed
  person, and a tracked person also claims points up to 1 m away
  ([firmware.md](firmware.md#which-points-a-track-takes-0x6834)).
- **The radar already prints what its tracker does**, without added code
  (CONFIRMED on two sensors with build 100): every frame brings the number of
  points, and every track its position, signal strength, zone and points. To see
  it, use the component's [`radar_debug_switch`](configuration.md#radar-debug-text)
  and the [radar viewer](dashboard.md#radar-viewer). Don't send 0x0901 = 1
  yourself: the text then comes over the ESP32's link, but the radar stops
  reporting presence, zones and people until the value changes or the radar
  restarts ([why](protocol.md#radar-debug-text-0x0901)).

## Trying a change without flashing

**Status: works.** On 2027-01-01 a 104-byte program was loaded into a radar with
build 100 this way, ran there, and was gone after a radar reset. It
[read the radar's whole flash](#reading-the-radars-flash). Loading the whole
program for the points has only been done in an emulator, with the radar's real
code, for builds 99 and 100.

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

In the emulator, loading that program took 176 messages:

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

It has to be done again after every radar restart. On the real radar, about
235 messages took 7 to 9 seconds, over Wi-Fi and with a wait for each answer.

### Reading the radar's flash

The first thing loaded this way was a program that copies the radar's flash,
because a full backup should come before any other experiment. It was done
through the component's [debug port](configuration.md#debug-port), with
`commands: true`:

1. **Block every write first.** Six changed bytes in memory make the functions
   that write, erase and save do nothing. The first byte takes five messages,
   sent together, and the radar is reset if one goes unanswered. Otherwise it
   would save its settings, with the changed pointer, about 4.5 s later.
2. **Load the reader** and redirect the call that decodes a WRITE to it. For one
   unused SubID it reads up to 1,000 bytes and sends them back. Everything else
   goes on to the original function.
3. **Read all 8 MB twice** and compare. Each pass took just under 8 minutes,
   about 18 kB a second.
4. **Reset the radar.** That removes all of it.

Both passes were identical, the update window matched Aqara's build 100 byte for
byte, and the sensor's map was unchanged afterwards (CONFIRMED). The same steps
had been rehearsed on a virtual radar that runs the real code: without the
changes its save functions erased and wrote the flash, with them nothing did, and
losing any one of the first five messages ended in a reset.

| Change for build 100 | Address | Bytes |
|----------------------|---------|-------|
| Flash write returns at once | `0x2868D` | `B5` → `47` |
| Delayed save never runs | `0x83EF` | `D1` → `E0` |
| Erase and program returns at once | `0x25D2D`, then `0x25D2C` | `B5` → `47`, `F8` → `70` |
| Sector erase returns at once | `0x27DB9`, then `0x27DB8` | `4A` → `47`, `08` → `70` |

A dump holds Aqara's firmware and your sensor's own settings, so keep it
private. The sensor reports nothing new while it is being read.

### Raw points from the stock firmware

Builds 99 and 100 can already pass on every frame's points, but only while
0x0901 is 1, and to the radar's second UART, which the ESP32 can't read. One
changed pointer sends them over the ESP32's link instead. On 2027-01-01 that
gave 100 frames in 15 s with none missing, of which 97 arrived undamaged
(CONFIRMED, one sensor with build 100, empty room).

1. Block the delayed save, as [above](#reading-the-radars-flash), so that the
   changed pointer isn't saved with the settings.
2. Send 0x0901 = 0, so that nothing uses the pointer while it changes.
3. Copy the word at `0x0802D970` (the ESP32's UART) to `0x0802D96C` (the second
   UART). On the sensor that was tried they were `0x0802A928` and `0x0802A934`,
   so a single byte differed.
4. Send 0x0901 = 1. The task that sends the points runs only at exactly 1.

**While it is 1, the radar sends no presence, zones or people.** The tracker
then wakes the task with the points instead of the one with the reports
([why](protocol.md#radar-debug-text-0x0901)). [Eight more bytes](#points-and-reports-together)
give you both.

Per frame, little-endian:

| Part | Content |
|------|---------|
| Header, 20 bytes | `FFFFFFFF`, number of points (uint32), moving and still points (uint16 each), frame number (uint32), `0xE1E2E3E4` |
| Each point, 20 bytes | Five floats: range (m), two angles (rad), speed (m/s), signal strength. The moving points come first |
| Targets | `0xEEEEEEEE`, count (uint32), `0xF1F2F3F4`, then x and y (floats) for each |

The radar hasn't filtered out fixed echoes yet. The debug text and the radar's
normal frames come over the same link, so a reader has to tell the three apart.
A radar reset undoes the change, so it has to be made again after every radar
restart.

The points are as the sensor sees them. The tracker corrects their angles for
the tilt and the left/right mirror before they are sent, but on a corner mount
it turns only its own copy by 45°. Without that turn, `x = r·cos(el)·sin(az)` and
`y = r·cos(el)·cos(az)` are in the same coordinates as the tracks (read from
the code, `0x5CB6` and `0x2208C`). On a sensor that looks down by 39.5°, the
points of people in the room came out 40.0° lower than the same radar's points
taken before the tracker, and a median of 3 cm beside and 4 cm behind the track
(CONFIRMED, build 99, wall mount). Mirrored and corner mounts haven't been
compared yet.

### Points and reports together

The component's experimental [`radar_debug_points`](configuration.md#radar-debug-text)
does this, for builds 99 and 100 in Zone Detection.

The first try simply woke both tasks. The points came, and the reports and
heartbeats stopped (CONFIRMED). Both tasks write to the same UART, and its
driver (`0x22398`) returns an error at once if another write is still running.
The callers ignore that, so whoever comes second loses its data. The task with
the points has the lower priority and was always in the middle of its write when
the reports came.

So the tasks have to take turns: tracker, then points, then reports. The end of
the points task is rewritten to wake the reports, and the tracker to wake only
the points:

| Order | Build 99 | Build 100 | Bytes | Effect |
|---|---|---|---|---|
| 1 | `0x1B8A8` | `0x1B248` | `80` | After its last write, the points task loads the reports' semaphore instead of its own |
| 2 | `0x1B8AC`, then `0x1B8AE`, `0x1B8AF` | `0x1B24C`, then `0x1B24E`, `0x1B24F` | `FB`, then `D0 FB` in build 99 and `78 FC` in build 100 | and posts it instead of waiting for it |
| 3 | `0x1B8B0`, `0x1B8B1` | `0x1B250`, `0x1B251` | `D0 E7` | then goes back to its start, where it waits for the tracker |
| 4 | `0x1A360` | `0x19D00` | `88` | The branch in the tracker that wakes the points task posts the right semaphore |
| 5 | `0x1A35D` | `0x19CFD` | `D0` | The tracker takes that branch at 0 and 2 instead of at 1 |

They follow the two bytes of the [debug text](protocol.md#radar-debug-text-0x0901).
The order matters: until the last byte the points task sleeps, so none of the
code that changes is running. The last byte switches it all on at once. With
0x0901 = 0 the points task sends nothing and still wakes the reports.

On the sensor this gave 499 frames in 75 s with none missing and every point
equal to the radar's own bytes, and heartbeats at most 1.2 s apart. It also came
back after each of five radar resets in a row (CONFIRMED, one sensor with build
100, hardly anybody in the room).

Build 99 does the same: 1,001 frames in 150 s with one or two people in the
room, none missing, up to 120 points in one and every point equal to the radar's
own bytes, heartbeats at most 1.3 s apart, and the points back 6 to 9 s after
each of three radar resets (CONFIRMED, one sensor).

## Getting the radar back

What works depends on how far the radar still gets.

| State of the radar | Way back | Seen on a real radar |
|--------------------|----------|----------------------|
| Runs, but misbehaves | Install the stock image again ([radar-ota.md](radar-ota.md)) | Yes, normal updates |
| Update started but not finished | The bootloader starts the factory backup, an old build (15 on s0meguy1's unit, 86 on another). That answers the update command, so install again | Yes, by s0meguy1 |
| Image damaged | Its checksum fails, and the bootloader starts the factory backup | No, read in the code |
| Image and factory backup both damaged | The bootloader may ask for a new backup, see below. Otherwise open the unit | No, read in the code |
| Image is intact but crashes later on | Reset the radar and install the stock image before it crashes again | No |
| Image is intact but crashes at once | None without opening the unit | No |

The last one is the dangerous one. The bootloader only checks that an image is
intact, not that it works. It doesn't count failed starts, so it starts a
crashing image again and again (CONFIRMED). The main core's program has no
watchdog code either (only TI's radar core does), but the ESP32 resets a radar
that has gone quiet.

### What the first bootloader does

It lies at address 0 of the radar's flash. No update covers it, so it is the
same whatever you install. All of this was read in its code (CONFIRMED, main at
`0x18D0`), from one sensor:

- **It asks for an update only when told to.** The update command sets a flag in
  the boot parameters. The bootloader clears that flag, erases the three live
  programs, and then waits for the new image. If nothing arrives, it starts the
  factory backup.
- **That happens once per command.** The flag is already clear when the new
  image starts, so an image that crashes at once doesn't lead back to the
  receiver.
- **It can repair its factory backup, but only in one case.** If neither the
  image nor the backup loads, and the retry count (byte 3 of the boot parameters)
  is 0xFF, it asks for a new backup over the same UART, and keeps asking until
  one arrives. Once a backup has started, it sets the count to 0, and then it
  only restarts. On the sensor that was read the count was 0.
- **It doesn't listen otherwise.** Nothing sent on the UART during a normal start
  stops it.

### What the ESP32's stock firmware does

Nothing that helps here (CONFIRMED in three stock builds, from July 2025 to April
2026). It resets the radar when no heartbeat arrives, and after three failed
commands. It sends a new image only when Aqara's server asks it to, and that
needs a radar that still answers. It only ever talks to the radar at 921,600 baud,
never at the 115,200 of TI's built-in bootloader, and the only pin it drives
towards the radar is the reset.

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
  high for a moment. The stock firmware never does, and sets up no pin that could
  be wired to it. An unused ESP32 pin may still be connected, which only the
  board can show (OPEN). A program for the ESP32 that speaks TI's protocol is
  missing too.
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
3. **Ask for an update before every start.** The first bootloader goes to the
   receiver whenever byte 1 of the boot parameters is 1. Let the second
   bootloader, which is part of the update file, set it just before it starts
   the radar program, and clear it once the program has run for a minute. FW1
   clears it early in each start, so that call has to come out. Any crash in
   between then ends in the receiver, or in the factory backup if nothing is
   sent. The price is that any reset in that minute, a power cut
   included, also erases the live programs, and it costs two flash writes per
   start.
4. **Keep new code off until a command switches it on.**

## Open questions

- Where SOP2 can be reached on the board, and how P2 is wired.
- Whether every FP2 has the same first bootloader. Only one has been read.
- Whether FW1 runs normally while the work mode is 9.
