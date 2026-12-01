# Scripts

Helper scripts for working with FP2 flash backups, and a client for the
component's debug port and tools built on it. Each backup tool needs only the
Python 3.9+ standard library; the debug-port tools also need `noiseprotocol`,
which ESPHome installs. Radar firmware repair is described in
[radar-ota.md](../docs/radar-ota.md), and the factory partition in
[factory-data.md](../docs/factory-data.md).

## `extract_radar_firmware.py`

Pulls the radar firmware out of a full 16 MB stock flash backup and writes
`radar_firmware.bin`, the file the radar repair tool streams to the radar.

```bash
python3 scripts/extract_radar_firmware.py aqara_fp2_<serial>.bin                # writes radar_firmware.bin next to it
python3 scripts/extract_radar_firmware.py aqara_fp2_<serial>.bin -o radar.bin   # custom output path
python3 scripts/extract_radar_firmware.py aqara_fp2_<serial>.bin --verify-only  # check only
python3 scripts/extract_radar_firmware.py aqara_fp2_<serial>.bin --list-partitions
```

`-q` prints errors only. What it does:

1. Parses the partition table at 0x8000 and checks its MD5.
2. Finds `mcu_ota` by label, or by subtype 0xFE.
3. Trims trailing 0xFF.
4. Checks the `MSTR` containers at 0x000000 (FW1), 0x0C0000 (FW2) and
   0x1A0000 (FW3), and the `www.aqara.com` trailer and its CRC32.
5. Prints a summary: for each container, the file count (MSTR word 1) and
   device ID (word 2).

A stock backup gives 2,424,849 bytes, SHA256
`964d1fc24a78b1dcb1b8c18e3b4167ef475bb4b7cb87c68485909407ba31d2c2`, the same
as `backup/radar_firmware.bin`.

| Exit code | Meaning | Usual fix |
|-----------|---------|-----------|
| 0 | Success | — |
| 1 | Input problem: missing file or too small for a flash dump | Dump the full `0x0 0x1000000` range |
| 2 | Partition table problem: bad magic, MD5 mismatch, no `mcu_ota` | Re-dump; ESPHome backups and old stock firmware have no `mcu_ota` |
| 3 | Image problem: missing `MSTR`, no trailer, trailer CRC32 mismatch | The backup is truncated or corrupt: re-dump and compare two reads |
| 3 | `mcu_ota` is blank (all 0xFF) | The unit has no radar firmware copy (the stock app erases `mcu_ota` before writing a new radar image). Nothing to extract; you can still flash ESPHome |

## `sanitize_flash_backup.py`

Makes a stock backup safe to share. It fills `nvs` (0x9000, 32 KB: Wi-Fi
credentials, HomeKit pairing keys, cloud tokens) and `fctry` (0x833000,
24 KB: HomeKit setup data and factory calibration) with 0xFF, and keeps every
other byte. It refuses anything that isn't the exact stock 16 MB layout, and
then checks that no known secret pattern (`ap.passwd`, `sta.ssid`, `hap.*`, …)
survives. The result can't be flashed back to a device: its calibration is
gone.

```bash
python3 scripts/sanitize_flash_backup.py full_backup.bin [-o safe.bin] [-f] [-q]
```

The default output is `<input>_sanitized.bin`, and `-f` overwrites an
existing file. Exit codes: 0 success, 1 input problem, 2 layout problem,
3 a secret pattern survived. `backup/aqara_fp2_stock_sanitized.bin` was made
with it.

## `serve_once.py`

Serves one file over HTTP, once, to one client IP, then exits. Use it to hand
the private `fctry` image to the FP2 over Wi-Fi without leaving a file server
running; see [factory-data.md](../docs/factory-data.md).

```bash
python3 scripts/serve_once.py <bind-ip> <port> <sensor-ip> /fctry.bin fctry.bin 1800
```

Any other client or path gets a 404. It exits 0 after one complete transfer,
or 2 when the timeout (in seconds) passes first.

## `check_release_assets.py`

Checks that a GitHub release installs as a Dashboard download (the card on
its own). Once a release has assets, the Marketplace and HACS install a
Dashboard repository from those assets alone, so `card.js` must be one of
them ([#42](https://github.com/JameZUK/esphome_fp2_ng/issues/42)). CI runs it
on every published release; it needs `gh`, logged in.

```bash
python3 scripts/check_release_assets.py v2.5.3 --require-fp2-migrate
python3 scripts/check_release_assets.py --all
```

For one release it also checks that the `card.js` asset matches the checkout,
and `--require-fp2-migrate` wants `fp2-migrate`'s payloads too. The rule and
the workflows that keep to it are tested in `tests/test_release_packaging.py`.

## `fp2_debug.py`

Client for the encrypted debug port (`debug_port`,
[configuration.md](../docs/configuration.md#debug-port)). Turn on the device's
**Debug Port** switch first. The key is the API encryption key unless the
YAML gives the port its own.

```bash
# targets and events as JSON lines
python3 scripts/fp2_debug.py fp2-office.local --secrets /path/to/secrets.yaml
# raw radar bytes in the old telnet format, for 10 s
python3 scripts/fp2_debug.py fp2-office.local --key-file key.txt --channels raw --text --duration 10
# plain-text bridge on 127.0.0.1:6666 for tools written for the old telnet bridge
python3 scripts/fp2_debug.py fp2-office.local --key-file key.txt --bridge 127.0.0.1:6666
```

Exit codes: 0 done, 1 the device closed the connection, 2 the key or the
connection failed (a wrong key and a port that's off both end here).

## Radar traffic tools

These work on the radar's own UART frames, taken from the debug port's `raw`
channel. `fp2_radar.py` is the shared part: it builds frames
([protocol.md](../docs/protocol.md#frame-format)) and reassembles the radar's
frames across reads, checking each header and CRC. Every tool takes the same
key options as `fp2_debug.py`.

| Tool | Does | Needs `commands: true` |
|------|------|------------------------|
| `overnight_logger.py` | Logs every radar frame with its SubID name, and the counts every 5 minutes. Reconnects when the connection drops. | No |
| `probe_subids.py` | Writes SubIDs one by one and reports the ACK and any SubID the radar hadn't sent before. | Yes |
| `validate_sleep_subids.py` | Reads the work mode, writes the Sleep Monitoring settings and reports the ACKs, side effects and sleep reports. | Yes |

```bash
python3 scripts/overnight_logger.py fp2-office.local --key-file key.txt /tmp/fp2.log
python3 scripts/probe_subids.py fp2-office.local --key-file key.txt --start 0x0180 --end 0x0190
python3 scripts/validate_sleep_subids.py fp2-office.local --key-file key.txt \
    --bed-height 50 --overhead-height 250
```

Writes change the radar's settings, and some persist in its flash.
- **The probe:** skips SubIDs that protocol.md names unless given
  `--include-known`. It never writes WORK_MODE, SOFT_RESET, OTA_SET_FLAG or
  FACTORY_RESET.
- **The sleep check:** pass the values from your YAML, so it leaves them as
  they were. It writes WORK_MODE and SLEEP_STAGE only when asked to.
- **Both:** list the writes and ask before sending them; `--yes` skips the
  question and `--dry-run` prints the frames without connecting.

The logger only reads. The device's switch is off after every reboot, so an
unattended run waits for it to be turned on again; set the switch's
`restore_mode` for long runs.

## Tests

```bash
python3 -m unittest discover -s scripts -p 'test_*.py'
```

- **`test_extract_radar_firmware.py`** (30 tests): partition parsing,
  `mcu_ota` discovery, trimming, `MSTR` and trailer checks, end-to-end
  extraction of synthetic dumps, and the CLI.
- **`test_sanitize_flash_backup.py`** (14 tests): wiped and kept regions,
  layout rejection, and the CLI.
- **`test_fp2_debug.py`** (7 tests): the debug-port client against a mock
  device with the same handshake and framing: messages, frames batched and
  split, a read timeout, a wrong key, channel changes, the old telnet text format and key
  parsing. Skipped without `noiseprotocol`.
- **`test_fp2_radar.py`** (10 tests): the frame codec against the example
  frames in protocol.md, reassembly across reads with junk, a false sync and a
  bad CRC, and each radar tool end to end against a mock device that ACKs
  writes, answers a READ and sends a side-effect report. Also covers which
  SubIDs the probe skips, and the sleep check's write plan.

Each file has one test that runs against a real private full-flash backup
(the paths are at the top of the test files) and is skipped when it's
missing. The extractor's real-backup test checks that the output matches
`backup/radar_firmware.bin` byte for byte.
