#!/usr/bin/env python3
"""Long-running passive logger for the radar's UART traffic, over the debug port.

Logs every frame the radar sends (heartbeats only in the periodic counts) with
its op, SubID and payload, and the SubID counts every --summary seconds. It
only reads, so the device's debug port can stay read-only (commands: false).
Reconnects when the connection drops; note that the device's "Debug Port"
switch is off after every reboot, so after a reboot the logger waits until the
switch is turned on again (set the switch's restore_mode for unattended runs).

Usage:
    ./overnight_logger.py fp2-office.local --key-file key.txt [logfile]

Replaces the telnet version (scripts/legacy-telnet/overnight_logger.py).
"""

from __future__ import annotations

import argparse
import sys
import time
from collections import Counter
from datetime import datetime

import fp2_debug
import fp2_radar as radar

HEARTBEAT = 0x0102


def stamp() -> str:
    return datetime.now().isoformat(timespec="seconds")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("host")
    ap.add_argument("logfile", nargs="?", help="default: /tmp/fp2_<date>_<time>.log")
    ap.add_argument("--port", type=int, default=fp2_debug.DEFAULT_PORT)
    fp2_debug.add_key_arguments(ap)
    ap.add_argument("--heartbeats", action="store_true", help="log 0x0102 heartbeats too")
    ap.add_argument("--tx", action="store_true", help="log the frames the component sends too")
    ap.add_argument("--summary", type=float, default=300.0, help="seconds between count lines (default 300)")
    ap.add_argument("--duration", type=float, help="stop after this many seconds (default: run until Ctrl+C)")
    args = ap.parse_args(argv)
    try:
        psk = fp2_debug.key_from_arguments(args)
    except fp2_debug.DebugPortError as err:
        ap.error(str(err))

    logfile = args.logfile or f"/tmp/fp2_{datetime.now():%Y%m%d_%H%M%S}.log"
    print(f"Logging to {logfile} (Ctrl+C to stop)")
    counts: Counter = Counter()
    bad_total = 0
    end = None if args.duration is None else time.monotonic() + args.duration
    with open(logfile, "a", buffering=1) as log:
        log.write(f"# FP2 radar logger started {datetime.now().isoformat()}\n")
        last_summary = time.monotonic()
        session = None
        try:
            while end is None or time.monotonic() < end:
                if session is None:
                    try:
                        session = radar.RawSession.connect(args.host, args.port, psk)
                        log.write(f"# {stamp()} connected\n")
                    except (fp2_debug.DebugPortError, OSError) as err:
                        log.write(f"# {stamp()} can't connect ({err}); retrying in 5 s\n")
                        time.sleep(5)
                        continue
                try:
                    batch = session.frames(1.0, include_tx=args.tx)
                except (fp2_debug.DebugPortError, OSError) as err:
                    log.write(f"# {stamp()} disconnected ({err}); reconnecting in 5 s\n")
                    bad_total += session.rx.bad_frames
                    session.close()
                    session = None
                    time.sleep(5)
                    continue
                for fr in batch:
                    if fr.subid is None:
                        continue
                    if fr.direction == "rx":
                        counts[fr.subid] += 1
                    if fr.subid != HEARTBEAT or args.heartbeats:
                        log.write(f"{stamp()} t={fr.t} {fr.describe()}\n")
                if time.monotonic() - last_summary >= args.summary:
                    summary = " ".join(f"0x{s:04X}={n}" for s, n in sorted(counts.items()))
                    bad = bad_total + (session.rx.bad_frames if session else 0)
                    log.write(f"# {stamp()} counts: {summary} bad_frames={bad}\n")
                    last_summary = time.monotonic()
        except KeyboardInterrupt:
            log.write(f"# {stamp()} stopped by user\n")
        finally:
            if session is not None:
                session.close()
    print("\nFrames received:")
    for sid in sorted(counts):
        print(f"  0x{sid:04X} x {counts[sid]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
