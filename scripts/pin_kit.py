# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Pin the version of grantstamp that the witness and mirror kits run, with everything it needs.

    python scripts/pin_kit.py 0.6.10

It writes integrations/join/requirements.txt. Each line is one package at one version, with the hash of
every wheel of that version for CPython 3.13 on x86_64 Linux, so pip finds a listed hash on the runner.
A fork installs only those files. So the project cannot change what a fork runs: a new version reaches
it only when its owner takes it. Run this after a release is on PyPI, then copy the file to
grantstamp-witness and grantstamp-mirror as requirements.txt. Run it with CPython 3.13 on x86_64
Linux, like the runner. Needs pip and the network.
"""

import json
import platform
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

from packaging.utils import parse_wheel_filename

OUT = Path(__file__).resolve().parent.parent / "integrations" / "join" / "requirements.txt"
HEADER = """\
# What the witness and mirror workflows install, pinned to exact files. Written by scripts/pin_kit.py
# in the grantstamp repository. Each line lists every wheel of that version for CPython 3.13 on x86_64
# Linux, so pip finds a listed hash on the runner:
#   pip install --require-hashes --only-binary :all: -r requirements.txt
# A fork runs these files until its owner changes them. Nobody else can, the project included.
"""


def fits(filename: str) -> bool:
    """A wheel that CPython 3.13 on x86_64 Linux can install."""
    _, _, _, tags = parse_wheel_filename(filename)
    for t in tags:
        linux = t.platform == "any" or re.fullmatch(r"(manylinux\w*|linux)_x86_64", t.platform)
        if not linux:
            continue
        if t.abi == "none" and t.interpreter in ("py3", "py313", "cp313"):
            return True
        if t.abi == "cp313" and t.interpreter == "cp313":
            return True
        m = re.fullmatch(r"cp3(\d+)", t.interpreter)
        if t.abi == "abi3" and m and int(m.group(1)) <= 13:
            return True
    return False


def resolve(version: str) -> list[tuple[str, str]]:
    """What pip would install here. This machine must match the runner: CPython 3.13 on x86_64 Linux."""
    if sys.version_info[:2] != (3, 13) or sys.platform != "linux" or platform.machine() != "x86_64":
        raise SystemExit("run this with CPython 3.13 on x86_64 Linux, like the runner")
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.json"
        subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--dry-run", "--ignore-installed",
                        "--report", str(report), "--only-binary", ":all:", f"grantstamp=={version}"], check=True)
        got = json.loads(report.read_text())["install"]
    return sorted(((p["metadata"]["name"], p["metadata"]["version"]) for p in got), key=lambda p: p[0].lower())


def hashes(name: str, version: str) -> list[str]:
    with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/{version}/json", timeout=60) as r:
        files = json.load(r)["urls"]
    out = sorted(f["digests"]["sha256"] for f in files if f["packagetype"] == "bdist_wheel" and fits(f["filename"]))
    if not out:
        raise SystemExit(f"{name} {version} has no wheel for CPython 3.13 on x86_64 Linux")
    return out


def main() -> None:
    if len(sys.argv) != 2 or not re.fullmatch(r"\d+\.\d+\.\d+", sys.argv[1]):
        raise SystemExit("usage: python scripts/pin_kit.py VERSION   (a version that is on PyPI)")
    lines = [f"{n}=={v} " + " ".join(f"--hash=sha256:{h}" for h in hashes(n, v)) for n, v in resolve(sys.argv[1])]
    OUT.write_text(HEADER + "\n".join(lines) + "\n")
    print(f"{OUT.relative_to(OUT.parents[2])}: {len(lines)} packages")


if __name__ == "__main__":
    main()
