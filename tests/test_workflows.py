# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The jobs that hold a token, a key or a publishing credential install only what is pinned by hash, and keep
the token away from everything but the steps that push. A plain check of the files, so it runs anywhere."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
TESTS_ONLY = {"ci.yml"}           # runs the tests: no secrets, nothing written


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
