"""How releases are packaged for the Marketplace and HACS (issue #42).

A Dashboard install of a release that has assets takes only its assets, so
every release that carries assets must carry the card too. These tests keep
the workflows to that, and test the rule CI checks each published release by.
"""

from __future__ import annotations

import importlib.util
import json
import shlex
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))

_spec = importlib.util.spec_from_file_location("check_release_assets", ROOT / "scripts" / "check_release_assets.py")
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)

CARD = check.card_filename(ROOT)


def _load(path: Path) -> dict:
    data = yaml.safe_load(path.read_text())
    data["on"] = data.pop(True, data.get("on"))  # YAML 1.1 reads the key on: as True
    return data


def _uploads(run: str) -> list[str]:
    """The files a `gh release upload TAG FILE... [flags]` command attaches."""
    files: list[str] = []
    for line in run.replace("\\\n", " ").splitlines():
        words = shlex.split(line, comments=True)
        for i in range(len(words) - 1):
            if words[i : i + 2] == ["release", "upload"]:
                args = [w for w in words[i + 2 :] if not w.startswith("-")]
                files += [Path(a).name for a in args[1:]]  # args[0] is the tag
    return files


def _release_upload_jobs() -> dict[tuple[str, str], list[str]]:
    jobs = {}
    for wf in WORKFLOWS:
        for name, job in (_load(wf).get("jobs") or {}).items():
            files = [f for step in job.get("steps", []) for f in _uploads(step.get("run", ""))]
            if files:
                jobs[(wf.name, name)] = files
    return jobs


@pytest.mark.parametrize(
    ("assets", "fails"),
    [
        ([], False),  # no assets: installed from the repository
        (["card.js"], False),
        (["payloads.json", "fp2-backup-canary.bin", "fp2-bootstrap.bin", "card.js"], False),
        (["payloads.json", "fp2-backup-canary.bin", "fp2-bootstrap.bin"], True),  # v2.2.0 to v2.5.2
        (["card.js.map"], True),
    ],
)
def test_dashboard_install_rule(assets: list[str], fails: bool) -> None:
    problems = check.dashboard_install_problems("card.js", assets)
    assert bool(problems) is fails
    if fails:
        assert "The installed content has no card.js" in problems[0]


def test_missing_fp2_migrate_assets() -> None:
    assert check.missing_assets(check.FP2_MIGRATE_ASSETS, ["card.js", "payloads.json"]) == [
        "fp2-backup-canary.bin is missing",
        "fp2-bootstrap.bin is missing",
    ]


def test_hacs_card_is_the_bundled_card() -> None:
    assert json.loads((ROOT / "hacs.json").read_text())["filename"] == CARD
    assert CARD.endswith(".js")
    bundled = ROOT / "custom_components" / "aqara_fp2" / "frontend" / "aqara-fp2-card.js"
    assert (ROOT / CARD).read_bytes() == bundled.read_bytes()


def test_upload_parsing() -> None:
    assert _uploads('gh release upload "$TAG" a.bin b.json --clobber') == ["a.bin", "b.json"]
    assert _uploads("gh release upload v1 dist/card.js") == ["card.js"]
    assert _uploads("echo hi\ngh release view v1") == []


def test_every_release_with_assets_gets_the_card() -> None:
    jobs = _release_upload_jobs()
    assert jobs, "no workflow uploads release assets: then this test is moot, remove it"
    uploaded = {f for files in jobs.values() for f in files}
    assert CARD in uploaded, (
        f"workflows attach {sorted(uploaded)} to releases but not {CARD}: "
        "a Dashboard install of those releases fails (issue #42)"
    )


def test_card_is_uploaded_on_every_published_release() -> None:
    for (wf_name, job_name), files in _release_upload_jobs().items():
        if CARD not in files:
            continue
        wf = _load(ROOT / ".github" / "workflows" / wf_name)
        assert "published" in wf["on"]["release"]["types"]
        job = wf["jobs"][job_name]
        assert job.get("needs") is None, "the card upload mustn't wait on (or fail with) another job"
        assert job["permissions"]["contents"] == "write"
        return
    pytest.fail(f"no job uploads {CARD}")


def test_published_releases_are_checked() -> None:
    """After the uploads, CI checks the real release with the same rule."""
    jobs = _release_upload_jobs()
    for wf in WORKFLOWS:
        for job in (_load(wf).get("jobs") or {}).values():
            runs = " ".join(step.get("run", "") for step in job.get("steps", []))
            if "scripts/check_release_assets.py" in runs:
                needs = job.get("needs") or []
                needs = [needs] if isinstance(needs, str) else needs
                uploaders = {name for (w, name) in jobs if w == wf.name}
                assert uploaders <= set(needs), f"the check must run after {sorted(uploaders)}"
                assert "release" in str(job.get("if", ""))
                return
    pytest.fail("no job runs scripts/check_release_assets.py on a published release")
