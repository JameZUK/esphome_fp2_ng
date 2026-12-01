#!/usr/bin/env python3
"""Check that a GitHub release installs as a Dashboard download (issue #42).

Once a release has assets, the Home Assistant Marketplace (and HACS before it)
installs a Dashboard repository from that release's assets, not from the
repository: every asset is downloaded, and the install fails with "The
installed content has no card.js" when hacs.json's filename isn't one of them.
The Integration category is not affected: it ignores release assets.

    scripts/check_release_assets.py v2.5.3        # one release
    scripts/check_release_assets.py --all         # every release

Needs the GitHub CLI (gh), logged in. Run from the repository root. For one
release it also checks that the card asset is the card.js of the checkout,
which CI checks out at the release's tag.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = "JameZUK/esphome_fp2_ng"
ROOT = Path(__file__).resolve().parents[1]
# fp2-migrate downloads these from the release (tools/fp2-migrate/fp2migrate/payloads.py)
FP2_MIGRATE_ASSETS = ("payloads.json", "fp2-backup-canary.bin", "fp2-bootstrap.bin")


def card_filename(root: Path = ROOT) -> str:
    """The file a Dashboard install of the repository serves."""
    return json.loads((root / "hacs.json").read_text())["filename"]


def dashboard_install_problems(filename: str, asset_names: list[str] | set[str]) -> list[str]:
    """Why a Dashboard install of a release with these assets fails, if it does."""
    if asset_names and filename not in asset_names:
        return [
            f"the release has assets ({', '.join(sorted(asset_names))}) but no {filename}: "
            f'a Dashboard install fails with "The installed content has no {filename}"'
        ]
    return []


def missing_assets(required: tuple[str, ...], asset_names: list[str] | set[str]) -> list[str]:
    return [f"{name} is missing" for name in required if name not in asset_names]


def _gh(*args: str) -> str:
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True).stdout


def release_assets(tag: str) -> list[str]:
    out = _gh("release", "view", tag, "-R", REPO, "--json", "assets", "-q", ".assets[].name")
    return [line for line in out.splitlines() if line]


def check_release(tag: str, *, compare_card: bool, required: tuple[str, ...] = ()) -> list[str]:
    filename = card_filename()
    names = release_assets(tag)
    problems = dashboard_install_problems(filename, names) + missing_assets(required, names)
    if compare_card and filename in names:
        with tempfile.TemporaryDirectory() as d:
            _gh("release", "download", tag, "-R", REPO, "-p", filename, "-D", d)
            if Path(d, filename).read_bytes() != (ROOT / filename).read_bytes():
                problems.append(f"the {filename} asset differs from {filename} at this checkout")
    return problems


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("tag", nargs="?", help="release tag, e.g. v2.5.3")
    p.add_argument("--all", action="store_true", help="check every release (asset names only)")
    p.add_argument("--require-fp2-migrate", action="store_true",
                   help="also require the fp2-migrate payloads (" + ", ".join(FP2_MIGRATE_ASSETS) + ")")
    args = p.parse_args(argv)
    if bool(args.tag) == args.all:
        p.error("give a tag or --all")

    required = FP2_MIGRATE_ASSETS if args.require_fp2_migrate else ()
    if args.all:
        tags = _gh("release", "list", "-R", REPO, "--limit", "200", "--json", "tagName", "-q", ".[].tagName").split()
        results = {tag: check_release(tag, compare_card=False) for tag in tags}
    else:
        results = {args.tag: check_release(args.tag, compare_card=True, required=required)}

    failed = 0
    for tag, problems in results.items():
        print(f"{tag}: {'OK' if not problems else 'FAIL'}")
        for problem in problems:
            print(f"  - {problem}")
        failed += bool(problems)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
