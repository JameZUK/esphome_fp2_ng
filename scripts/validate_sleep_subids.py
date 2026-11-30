#!/usr/bin/env python3
"""Check the Sleep Monitoring SubIDs against what the radar does, over the debug port.

Reads the radar's work mode, watches a baseline, then writes each sleep setting
in turn and records:
  - whether the radar ACKed it, and with what status
  - any SubID not seen before in the window (a side effect)
  - the radar's debug text (0x0201), when debug output is on
and finishes with which sleep reports (0x0159, 0x0161, 0x0167, 0x0171, 0x0176)
arrived at all. Run it in Sleep Monitoring (work mode 9): the other images
don't send sleep reports.

The writes change saved radar settings. Pass the values from your YAML
(--bed-height, --overhead-height) so the test leaves them as they were;
SLEEP_MOUNT_POSITION is written 1 and then 0 (centred), and
SLEEP_REPORT_ENABLE 0 and then 1. WORK_MODE (restarts the radar into the
Sleep image) and SLEEP_STAGE are only written when asked for. The tool lists
the writes and asks first; --yes skips the question.

Needs the device's debug port on with commands: true. Replaces the telnet
version (scripts/legacy-telnet/validate_sleep_subids.py).

Usage:
    ./validate_sleep_subids.py fp2-office.local --key-file key.txt \\
        --bed-height 50 --overhead-height 250
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter

import fp2_debug
import fp2_radar as radar

SLEEP_REPORTS = (0x0159, 0x0161, 0x0167, 0x0171, 0x0176)
DEBUG_LOG = 0x0201
WORK_MODES = {3: "Zone Detection (FW1)", 8: "Fall Detection (FW2)", 9: "Sleep Monitoring (FW3)"}


def plan_writes(args) -> list[tuple[int, int, int, str]]:
    """(subid, dtype, value, note) in the order sent."""
    writes = [
        (0x0156, radar.DTYPE_BOOL, 0, "a no-op in FW3 (logger-only handler)"),
        (0x0156, radar.DTYPE_BOOL, 1, "back on"),
        (0x0168, radar.DTYPE_UINT8, 1, "shifts the bed region a quarter of its width"),
        (0x0168, radar.DTYPE_UINT8, 0, "centred again"),
        (0x0177, radar.DTYPE_UINT16, args.bed_height, "mattress height, cm (FW3 uses 40 above 150)"),
        (0x0178, radar.DTYPE_UINT16, args.overhead_height, "ceiling height, cm (FW3 uses 220 outside 150-400)"),
        (0x0112, radar.DTYPE_BOOL, 1, "turns the 0x0117 target stream on; the component keeps it on"),
    ]
    if args.work_mode:
        writes.append((0x0116, radar.DTYPE_UINT8, 9, "saves Sleep Monitoring and restarts the radar into it"))
    if args.sleep_stage is not None:
        writes.append((0x0203, radar.DTYPE_UINT8, args.sleep_stage, "sets the radar's sleep stage"))
    if args.only:
        writes = [w for w in writes if w[0] in args.only]
    return writes


def read_work_mode(session: radar.RawSession, seq: int) -> int | None:
    session.drain()
    session.send(radar.build_read(0x0116, seq))
    for fr in session.frames(2.0):
        if fr.subid == 0x0116 and fr.op in (radar.OP_READ_RESPONSE, radar.OP_REPORT) and fr.value:
            return fr.value[-1]
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("host")
    ap.add_argument("--port", type=int, default=fp2_debug.DEFAULT_PORT)
    fp2_debug.add_key_arguments(ap)
    ap.add_argument("--wait", type=float, default=4.0, help="seconds to watch after each write (default 4)")
    ap.add_argument("--baseline", type=float, default=8.0, help="seconds of baseline first (default 8)")
    ap.add_argument("--bed-height", type=int, default=50, help="sleep_bed_height from your YAML (default 50)")
    ap.add_argument("--overhead-height", type=int, default=250,
                    help="overhead_height from your YAML (default 250)")
    ap.add_argument("--work-mode", action="store_true", help="also write WORK_MODE = 9 (restarts the radar)")
    ap.add_argument("--sleep-stage", type=int, help="also write SLEEP_STAGE (0x0203) with this value")
    ap.add_argument("--only", type=lambda t: {int(x, 0) for x in t.split(",") if x.strip()},
                    help="only these SubIDs, e.g. 0x0177,0x0178")
    ap.add_argument("--yes", action="store_true", help="don't ask before writing")
    ap.add_argument("--dry-run", action="store_true", help="print the frames and exit without connecting")
    args = ap.parse_args(argv)

    writes = plan_writes(args)
    seq = 0x90
    frames = []
    for subid, dtype, value, note in writes:
        frames.append((subid, value, note, radar.build_write(subid, dtype, value, seq)))
        seq = (seq + 1) & 0xFF
    print(f"{len(frames)} write(s):")
    for subid, value, note, frame in frames:
        print(f"  {radar.subid_name(subid):<34} = {value:<5} {note}")
        if args.dry_run:
            print(f"      {frame.hex(' ').upper()}")
    if args.dry_run:
        return 0
    if not args.yes:
        answer = input("These writes change saved radar settings. Send them? [y/N] ")
        if answer.strip().lower() not in ("y", "yes"):
            print("Nothing sent.")
            return 1

    try:
        psk = fp2_debug.key_from_arguments(args)
        session = radar.RawSession.connect(args.host, args.port, psk, need_commands=True)
    except (fp2_debug.DebugPortError, OSError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2

    seen_total: Counter = Counter()
    results = []
    try:
        mode = read_work_mode(session, seq)
        seq = (seq + 1) & 0xFF
        if mode is None:
            print("Work mode: no reply to the READ of 0x0116")
        else:
            print(f"Work mode: {mode} {WORK_MODES.get(mode, '(unknown)')}")
            if mode != 9:
                print("  Not Sleep Monitoring: expect no sleep reports.")

        print(f"\n=== Baseline: {args.baseline} s ===")
        baseline: Counter = Counter(fr.subid for fr in session.frames(args.baseline) if fr.subid is not None)
        seen_total.update(baseline)
        for sid, cnt in sorted(baseline.items()):
            print(f"  {radar.subid_name(sid):<36} {cnt}")
        known = set(baseline)

        print(f"\n=== Writes, {args.wait} s each ===")
        for subid, value, note, frame in frames:
            session.drain()
            session.send(frame)
            obs = session.frames(args.wait)
            acks = [fr for fr in obs if fr.op == radar.OP_ACK and fr.subid == subid]
            others = Counter(fr.subid for fr in obs if fr.subid is not None and fr not in acks)
            seen_total.update(others)
            new = set(others) - known
            known |= new
            ack = "NO" if not acks else ("yes" if not acks[0].ack_status else f"status {acks[0].ack_status}")
            print(f"  {radar.subid_name(subid):<34} = {value:<5} ACK {ack:<9} "
                  f"other frames {sum(others.values()):<4} new: "
                  + (", ".join(radar.subid_name(s) for s in sorted(new)) or "-"))
            for fr in obs:
                if fr.subid == DEBUG_LOG and len(fr.value) > 2:
                    text = "".join(chr(b) for b in fr.value if 32 <= b < 127).strip()
                    print(f"      [debug] {text!r}")
            results.append((subid, value, ack, new))
    except (fp2_debug.DebugPortError, OSError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    finally:
        session.close()

    print("\n=== Sleep reports seen ===")
    for sid in SLEEP_REPORTS:
        print(f"  {radar.subid_name(sid):<30} {seen_total.get(sid, 0)}")
    refused = [r for r in results if r[2] != "yes"]
    print(f"\n{len(results) - len(refused)} of {len(results)} writes ACKed with status 0.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
