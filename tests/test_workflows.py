# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The jobs that hold a token, a key or a publishing credential install only what is pinned by hash, and keep
the token away from everything but the steps that push. A plain check of the files, so it runs anywhere."""

import os
import re
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
TESTS_ONLY = {"ci.yml"}           # runs the tests: no secrets, nothing written
CLOCKED = {"cosign.yml": "cosign", "pages.yml": "build"}   # the timer starts these. GitHub's schedule is the backup.


def commands(flow: Path) -> list[str]:
    """The shell lines of a workflow, with lines continued by a backslash joined into one."""
    out, cur = [], ""
    for line in flow.read_text().splitlines():
        if line.strip().startswith("#"):
            continue
        cur += line.rstrip("\\") + " " if line.rstrip().endswith("\\") else line
        if not line.rstrip().endswith("\\"):
            out.append(cur)
            cur = ""
    return out + ([cur] if cur else [])


def test_every_install_is_pinned_by_hash():
    for flow in FLOWS:
        if flow.name in TESTS_ONLY:
            continue
        for line in commands(flow):
            for install in re.findall(r"pip install[^;&|]*", line):
                assert "--require-hashes" in install and "--only-binary :all:" in install, (flow.name, install)
                rest = re.sub(r"(-r|--requirement) \.github/[a-z-]+-requirements\.txt|--?[a-z-]+(?: :all:)?|pip install",
                              "", install)
                assert not rest.strip(), (flow.name, "installs something not in a pinned list:", rest.strip())


def test_the_pinned_lists_pin_every_line():
    lists = sorted((ROOT / ".github").glob("*-requirements.txt"))
    assert {p.name for p in lists} >= {"tools-requirements.txt", "anchor-requirements.txt", "build-requirements.txt",
                                       "site-requirements.txt"}
    for p in lists:
        for line in p.read_text().splitlines():
            if line.strip() and not line.startswith("#"):
                assert re.match(r"^[A-Za-z0-9_.-]+==[0-9][^ ]* (--hash=sha256:[0-9a-f]{64} ?)+$", line), (p.name, line)


def test_the_tests_job_holds_nothing_to_steal():
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert "secrets." not in text and "write" not in text.split("jobs:")[0]


def test_a_job_that_pushes_gives_its_token_only_to_the_push():
    pushing = [f for f in FLOWS if any("git push" in line for line in commands(f))]
    assert {f.name for f in pushing} >= {"cosign.yml", "witness.yml"}
    for flow in pushing:
        text = flow.read_text()
        assert text.count("uses: actions/checkout") == text.count("persist-credentials: false"), flow.name
        for line in commands(flow):
            if "git push" in line:
                assert "x-access-token:${GH_TOKEN}" in line, (flow.name, line.strip())


def job(flow: Path, name: str) -> list[str]:
    """The lines of one job, from its name to the next job."""
    lines = flow.read_text().splitlines()
    start = lines.index(f"  {name}:")
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"^  [a-z][a-z0-9_-]*:\s*$", lines[i])), len(lines))
    return lines[start:end]


def clock_script(flow: Path) -> str:
    """The shell script of the clock job, as GitHub hands it to bash."""
    lines = job(flow, "clock")
    run = next(i for i, line in enumerate(lines) if line.strip() == "run: |")
    indent = len(lines[run]) - len(lines[run].lstrip()) + 2
    body = []
    for line in lines[run + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) < indent:
            break
        body.append(line[indent:])
    return "\n".join(body).strip() + "\n"


def test_the_backup_clock_holds_a_token_that_can_only_read_actions():
    for name in CLOCKED:
        lines = job(ROOT / ".github" / "workflows" / name, "clock")
        perms = lines.index("    permissions:")
        granted = []
        for line in lines[perms + 1:]:
            if not line.startswith("      "):
                break
            granted.append(line.strip())
        assert granted == ["actions: read"], (name, granted)
        text = "\n".join(lines)
        for banned in ("secrets.", "uses:", "pip install", "git push"):
            assert banned not in text, (name, banned)


def test_the_work_waits_for_the_clock():
    for name, first in CLOCKED.items():
        lines = [line.strip() for line in job(ROOT / ".github" / "workflows" / name, first)]
        assert "needs: clock" in lines and "if: needs.clock.outputs.due == 'true'" in lines, name
    assert "needs: cosign" in [line.strip() for line in job(ROOT / ".github" / "workflows" / "cosign.yml", "anchor")]
    assert "needs: build" in [line.strip() for line in job(ROOT / ".github" / "workflows" / "pages.yml", "publish")]


def test_both_clocks_follow_one_rule_on_one_tick():
    flows = [ROOT / ".github" / "workflows" / name for name in CLOCKED]
    assert len({clock_script(f) for f in flows}) == 1
    for f in flows:   # each asks about its own runs
        assert f"actions/workflows/{f.name}/runs?event=workflow_dispatch&per_page=1" in f.read_text(), f.name
    assert {tuple(re.findall(r'- cron: "([^"]+)"', f.read_text())) for f in flows} == {("*/30 * * * *",)}


def _gnu_date() -> bool:
    return shutil.which("bash") is not None and subprocess.run(
        ["date", "-d", "2026-01-01T00:00:00Z", "+%s"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _gnu_date(), reason="needs bash and GNU date, as on GitHub's runners")
def test_a_scheduled_run_steps_aside_only_while_the_timer_works(tmp_path):
    script = tmp_path / "clock.sh"
    script.write_text(clock_script(ROOT / ".github" / "workflows" / "cosign.yml"))
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "gh").write_text('#!/bin/sh\necho "$*" >> "$GH_CALLS"\n[ "$GH_FAIL" = 1 ] && exit 1\n'
                             'printf "%s\\n" "$GH_ANSWER"\n')
    # The clock reads ten past midnight. There an empty answer, read as a date, would look like a recent run.
    (stub / "date").write_text(f'#!/bin/sh\nif [ "$#" = 1 ] && [ "$1" = "+%s" ]; then echo "$NOW"; exit 0; fi\n'
                               f'exec {shutil.which("date")} "$@"\n')
    for tool in ("gh", "date"):
        (stub / tool).chmod(0o755)
    now = int(datetime.now(timezone.utc).replace(hour=0, minute=10, second=0, microsecond=0).timestamp())
    runs = "repos/o/r/actions/workflows/cosign.yml/runs?event=workflow_dispatch&per_page=1"

    def ago(minutes: int) -> str:
        return datetime.fromtimestamp(now - 60 * minutes, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def due(event: str, answer: str = "", fail: bool = False) -> tuple[bool, str]:
        out, calls = tmp_path / "out", tmp_path / "calls"
        out.write_text("")
        calls.write_text("")
        env = {**os.environ, "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}", "TZ": "UTC", "NOW": str(now),
               "EVENT": event, "RUNS": runs, "GITHUB_OUTPUT": str(out), "GH_CALLS": str(calls), "GH_ANSWER": answer,
               "GH_FAIL": "1" if fail else "0", "GH_TOKEN": "not-a-token"}
        subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", str(script)], env=env, check=True,
                       capture_output=True)
        written = out.read_text().split()
        assert written and written[-1] in ("due=true", "due=false"), written
        return written[-1] == "due=true", calls.read_text()

    # a run the timer started, or a push, always does the work, without asking anything
    assert due("workflow_dispatch") == (True, "")
    assert due("push") == (True, "")
    # a scheduled run while the timer works: it steps aside
    works, asked = due("schedule", ago(10))
    assert not works and asked.startswith(f"api {runs} ")
    assert due("schedule", ago(40))[0] is False
    # the timer has gone quiet, or nothing can be told: the backup does the work
    assert due("schedule", ago(50))[0] is True
    assert due("schedule", "")[0] is True              # no run from the timer yet
    assert due("schedule", fail=True)[0] is True       # GitHub did not answer
    assert due("schedule", "not a time")[0] is True    # an answer that is not a time
