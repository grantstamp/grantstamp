# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The jobs that hold a token, a key or a publishing credential install only what is pinned by hash, and keep
the token away from everything but the steps that push. A plain check of the files, so it runs anywhere."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
TESTS_ONLY = {"ci.yml"}           # runs the tests: no secrets, nothing written


def test_every_install_is_pinned_by_hash():
    for flow in FLOWS:
        if flow.name in TESTS_ONLY:
            continue
        for n, line in enumerate(flow.read_text().splitlines(), 1):
            if re.search(r"\bpip install\b", line) and not line.strip().startswith("#"):
                assert "--require-hashes" in line and "--only-binary :all:" in line, f"{flow.name}:{n}: {line.strip()}"
                assert re.search(r"-r \.github/[a-z-]+-requirements\.txt", line), f"{flow.name}:{n}"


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
    for name in ("cosign.yml", "witness.yml"):
        text = (ROOT / ".github" / "workflows" / name).read_text()
        assert text.count("uses: actions/checkout") == text.count("persist-credentials: false"), name
        for line in text.splitlines():
            if "git push" in line and not line.strip().startswith("#"):
                assert "x-access-token:${GH_TOKEN}" in line, (name, line.strip())
