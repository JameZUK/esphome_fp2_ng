#!/usr/bin/env python3
"""Which of the people tracker's numbers do the tests protect?

Runs all situations once for each of the numbers in people_tracker.h made 30%
smaller and once a third larger, and says which tests notice:

    python3 tests/people_tracker/numbers.py             all of them
    python3 tests/people_tracker/numbers.py fade still_n
    python3 tests/people_tracker/numbers.py --rules     just the exact scenes
    python3 tests/people_tracker/numbers.py --small     check those at +/-2%

It needs g++ and takes a few minutes on a PC with 8 cores.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
COMPONENT = HERE.parents[1] / "components" / "aqara_fp2_people_tracker"
FACTORS = (0.7, 1.333)


def numbers() -> list[tuple[str, str]]:
    """Names and values, in the order of struct Numbers."""
    text = (COMPONENT / "people_tracker.h").read_text()
    text = re.sub(r"//.*", "", text[text.index("struct Numbers {") : text.index("struct Settings {")])
    return [pair for line in re.findall(r"float ([^;]+);", text) for pair in re.findall(r"(\w+) = ([\d.]+)f?", line)]


def main() -> None:
    found = numbers()
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rules", action="store_true", help="only run the exact scenes")
    parser.add_argument("--small", action="store_true", help="require the exact scenes to pass at +/-2%%")
    parser.add_argument("names", nargs="*")
    args = parser.parse_args()
    wanted = set(args.names) or {name for name, _ in found}
    factors = (0.98, 1.02) if args.small else FACTORS
    if unknown := set(wanted) - {name for name, _ in found}:
        sys.exit(f"no such number: {', '.join(sorted(unknown))}")
    source = (HERE / "test_people_tracker.cpp").read_text().splitlines()

    def situation(line: int) -> str:
        """The name of the situation a CHECK belongs to."""
        for text in reversed(source[:line]):
            if name := re.search(r'over\("([^"]+)"', text):
                return name[1]
            if text.startswith("static "):
                return re.sub(r"^static \w+ (\w+).*", r"\1()", text)
        return "?"

    with tempfile.TemporaryDirectory() as folder:
        programs = ["test_people_rules"]
        if not (args.rules or args.small):
            programs.append("test_people_tracker")
        for program in programs:
            binary = Path(folder) / program
            sources = [COMPONENT / "people_tracker.cpp", HERE / f"{program}.cpp"]
            subprocess.run(["g++", "-std=c++20", "-O2", f"-I{COMPONENT}", *sources, "-o", binary], check=True)
            count = subprocess.run([binary, "change", "9999", "1"], capture_output=True, text=True, check=False)
            if count.returncode != 2 or count.stdout.strip() != f"there are {len(found)} numbers":
                sys.exit(f"{len(found)} names read, but {count.stdout}{count.stderr}")
            # A failing test at the original value would appear to protect every number.
            subprocess.run([binary], check=True)

        def noticed(job: tuple[int, float]) -> list[str]:
            tests = []
            for program in programs:
                cmd = [Path(folder) / program, "change", str(job[0]), str(job[1])]
                run = subprocess.run(cmd, capture_output=True, text=True, check=False)
                if run.returncode == 0:
                    continue
                if program == "test_people_rules":
                    failures = re.findall(r"cpp:\d+: failed: (.+?) +\[", run.stdout)
                else:
                    failures = [situation(int(line)) for line in re.findall(r"cpp:(\d+): failed", run.stdout)]
                if run.returncode != 1 or not failures:
                    sys.exit(f"{cmd} exited {run.returncode}\n{run.stdout}{run.stderr}")
                tests.extend(failures)
            return list(dict.fromkeys(tests))

        jobs = [(i, factor) for i, (name, _) in enumerate(found) if name in wanted for factor in factors]
        with ThreadPoolExecutor(min(10, os.cpu_count() or 1)) as pool:
            results = dict(zip(jobs, pool.map(noticed, jobs)))

    free = both = 0
    smaller, larger = ("2% smaller", "2% larger") if args.small else ("30% smaller", "a third larger")
    for i, (name, value) in enumerate(found):
        if name not in wanted:
            continue
        cells = [results[i, factor] for factor in factors]
        free += not any(cells)
        both += all(cells)
        if args.small and not any(cells):
            continue
        said = [f"{len(tests)}: {tests[0]}" if tests else "-" for tests in cells]
        print(f"{name:12} {value:>7}   {smaller}  {said[0]:42} {larger}  {said[1]}")
    if args.small:
        print(f"{free} of {len(wanted)} pass the exact scenes in both directions at 2%")
        sys.exit(free != len(wanted))
    print(f"{free} of {len(wanted)} can change both ways without a test that fails")
    print(f"{both} held on both sides, {len(wanted) - free - both} on one side")


if __name__ == "__main__":
    main()
