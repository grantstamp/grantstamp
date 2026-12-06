# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Pin everything the registry's container image installs, as the workflows pin their tools (0.7).

    python scripts/pin_image.py

It writes server/image-requirements.txt: every package that grantstamp[images] and grantstamp-server[postgres]
need from this checkout, and hatchling, which builds the two from source. Each line is one package at one
version, with the hash of every wheel of that version for CPython 3.13 on x86_64 Linux, the image's. The
Dockerfile installs those files and nothing else, then the two packages from the checkout without their
dependencies, and pip check proves nothing is missing. So a deploy changes what the registry runs only when
this file changes, never because a dependency published a new version. Run it with CPython 3.13 on x86_64
Linux, after a change to either package's dependencies. Needs pip and the network.
"""

import json
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pin_kit import hashes  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "server" / "image-requirements.txt"
LOCAL = {"grantstamp", "grantstamp-server"}   # installed from the checkout itself
HEADER = """\
# What the registry's container image installs, pinned to exact files. Written by scripts/pin_image.py.
# Each line lists every wheel of that version for CPython 3.13 on x86_64 Linux, the image's:
#   pip install --require-hashes --only-binary :all: -r server/image-requirements.txt
# grantstamp and grantstamp-server come from the checkout, without dependencies, and pip check must pass.
# Run the script again after a change to either package's dependencies. A test checks that it was.
"""


def resolve() -> list[tuple[str, str]]:
    """What pip would install for the two packages from this checkout, and hatchling to build them."""
    if sys.version_info[:2] != (3, 13) or sys.platform != "linux" or platform.machine() != "x86_64":
        raise SystemExit("run this with CPython 3.13 on x86_64 Linux, like the image")
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.json"
        subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--dry-run", "--ignore-installed",
                        "--report", str(report), "--only-binary", ":all:", "hatchling>=1.24",
                        f"{ROOT}[images]", f"{ROOT / 'server'}[postgres]"], check=True)
        got = json.loads(report.read_text())["install"]
    pins = {(p["metadata"]["name"], p["metadata"]["version"]) for p in got
            if p["metadata"]["name"].lower().replace("_", "-") not in LOCAL}
    return sorted(pins, key=lambda p: p[0].lower())


def main() -> None:
    lines = [f"{n}=={v} " + " ".join(f"--hash=sha256:{h}" for h in hashes(n, v)) for n, v in resolve()]
    OUT.write_text(HEADER + "\n".join(lines) + "\n")
    print(f"{OUT.relative_to(ROOT)}: {len(lines)} packages")


if __name__ == "__main__":
    main()
