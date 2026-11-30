#!/usr/bin/env python3
"""Probe radar SubIDs over the encrypted debug port.

Watches a baseline of what the radar sends on its own, then writes each
candidate SubID in turn and watches the radar's traffic for --wait seconds,
recording:

  - whether the radar ACKed our SubID (it ACKs every well-formed write, so
    this alone means little)
  - any SubID not seen before (a side effect worth a look)
  - how many frames arrived in the window

Writes change the radar's settings, and some persist in its flash. By default
the tool skips SubIDs that docs/protocol.md already names (--include-known
probes them too) and refuses the ones that restart the radar, start its
firmware update or wipe it (WORK_MODE, SOFT_RESET, OTA_SET_FLAG,
FACTORY_RESET). It lists what it will send and asks first; --yes skips the
question.

Needs the device's debug port on (its "Debug Port" switch) with
commands: true, and its key (the API encryption key unless debug_port sets
its own). Replaces probe_telnet.py.

Examples:
    # the SubIDs protocol.md doesn't name in 0x0100..0x01FF, BOOL = 1, 5 s each
    ./probe_subids.py fp2-office.local --key-file key.txt

    # wider range, UINT8 = 0, skipping SubIDs the component sends at init
    ./probe_subids.py fp2-office.local --key-file key.txt --start 0x0100 \\
        --end 0x01FF --dtype 0x00 --value 0 --wait 3 --skip 0x0157,0x0116

    # see the frames without connecting
    ./probe_subids.py fp2-office.local --dry-run
"""

from __future__ import annotations

import argparse
import sys
import time
from collections import Counter

import fp2_debug
import fp2_radar as radar


def parse_int(text: str) -> int:
    return int(text, 0)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("host", help="FP2 address or hostname")
    ap.add_argument("--port", type=int, default=fp2_debug.DEFAULT_PORT)
    fp2_debug.add_key_arguments(ap)
    ap.add_argument("--start", type=parse_int, default=0x0100, help="first SubID (default 0x0100)")
    ap.add_argument("--end", type=parse_int, default=0x01FF, help="last SubID, inclusive (default 0x01FF)")
    ap.add_argument("--wait", type=float, default=5.0, help="seconds to watch after each write (default 5)")
    ap.add_argument("--baseline", type=float, default=10.0, help="seconds of baseline first (default 10)")
    ap.add_argument("--skip", default="", help="comma-separated SubIDs to skip, e.g. 0x0157,0x0116")
    ap.add_argument("--dtype", type=parse_int, default=radar.DTYPE_BOOL, help="data type byte (default 0x04 BOOL)")
    ap.add_argument("--value", type=parse_int, default=1, help="value to write (default 1)")
    ap.add_argument("--seq", type=parse_int, default=0x40, help="first sequence number (default 0x40)")
    ap.add_argument("--include-known", action="store_true", help="probe SubIDs protocol.md names too")
    ap.add_argument("--yes", action="store_true", help="don't ask before writing")
    ap.add_argument("--dry-run", action="store_true", help="print the frames and exit without connecting")
    args = ap.parse_args(argv)

    skip: set[int] = set()
    for item in args.skip.split(","):
        if item.strip():
            try:
                skip.add(int(item.strip(), 0))
            except ValueError:
                ap.error(f"--skip: {item!r} isn't a number")
    in_range = range(args.start, args.end + 1)
    dangerous = sorted(s for s in in_range if s in radar.DANGEROUS_WRITES and s not in skip)
    known = sorted(s for s in in_range if s in radar.SUBID_NAMES and s not in radar.DANGEROUS_WRITES
                   and s not in skip)
    candidates = [s for s in in_range if s not in skip and s not in radar.DANGEROUS_WRITES
                  and (args.include_known or s not in radar.SUBID_NAMES)]
    if dangerous:
        print("Never probed (restart, update or wipe the radar): "
              + ", ".join(radar.subid_name(s) for s in dangerous))
    if known and not args.include_known:
        print(f"Skipping {len(known)} SubID(s) protocol.md names (--include-known probes them).")
    elif known:
        print("Writing known SubIDs, which change these settings: "
              + ", ".join(radar.subid_name(s) for s in known))
    if not candidates:
        print("Nothing to probe.")
        return 0
    frames = []
    seq = args.seq
    for subid in candidates:
        frames.append((subid, radar.build_write(subid, args.dtype, args.value, seq)))
        seq = (seq + 1) & 0xFF

    print(f"{len(candidates)} write(s) in 0x{args.start:04X}-0x{args.end:04X}, dtype 0x{args.dtype:02X}, "
          f"value 0x{args.value:X}, {args.wait} s each"
          + (f"; skipping {', '.join(f'0x{s:04X}' for s in sorted(skip))}" if skip else ""))
    if args.dry_run:
        for subid, frame in frames:
            print(f"  0x{subid:04X}  {frame.hex(' ').upper()}")
        return 0
    if not args.yes:
        answer = input("These writes change the radar's settings, and some persist. Send them? [y/N] ")
        if answer.strip().lower() not in ("y", "yes"):
            print("Nothing sent.")
            return 1

    try:
        psk = fp2_debug.key_from_arguments(args)
        session = radar.RawSession.connect(args.host, args.port, psk, need_commands=True)
    except (fp2_debug.DebugPortError, OSError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2

    try:
        st = session.status()
        print(f"Connected: mode={st.get('mode')} radar ready={st.get('ready')} uptime={st.get('uptime_ms')} ms")

        print(f"\n=== Baseline: {args.baseline} s ===")
        baseline: Counter = Counter()
        for fr in session.frames(args.baseline):
            if fr.subid is not None:
                baseline[fr.subid] += 1
        for sid, cnt in sorted(baseline.items()):
            print(f"  {radar.subid_name(sid):<36} count={cnt}")
        known = set(baseline)

        print(f"\n=== Probing {len(frames)} SubID(s) ===")
        results = []
        for i, (subid, frame) in enumerate(frames, 1):
            session.drain()
            session.send(frame)
            seen: Counter = Counter()
            got_ack = False
            ack_status = None
            side: set[int] = set()
            interesting = []
            for fr in session.frames(args.wait):
                sid = fr.subid
                if sid is None:
                    continue
                seen[sid] += 1
                if fr.op == radar.OP_ACK and sid == subid:
                    got_ack = True
                    ack_status = fr.ack_status
                    continue
                if sid == subid:
                    interesting.append(fr)
                elif sid not in known:
                    side.add(sid)
                    interesting.append(fr)
            tags = []
            if got_ack:
                tags.append("ACK" if not ack_status else f"ACK status {ack_status}")
            if side:
                tags.append("SIDE=" + ",".join(f"0x{s:04X}" for s in sorted(side)))
                known |= side
            print(f"  [{i:3}/{len(frames)}] 0x{subid:04X} {' / '.join(tags) or '-':<40} "
                  f"({sum(seen.values())} frames)")
            for fr in interesting:
                print(f"      {fr.describe()}")
            results.append({"subid": subid, "ack": got_ack, "side": sorted(side)})
    except (fp2_debug.DebugPortError, OSError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    finally:
        session.close()

    print("\n=== Summary ===")
    side_hits = [r for r in results if r["side"]]
    acked = sum(1 for r in results if r["ack"])
    print(f"{acked} of {len(results)} ACKed (the radar ACKs every well-formed write).")
    if side_hits:
        print(f"{len(side_hits)} produced side effects:")
        for r in side_hits:
            print(f"  0x{r['subid']:04X}  side SubIDs: " + ", ".join(radar.subid_name(s) for s in r["side"]))
    else:
        print("No side effects.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
