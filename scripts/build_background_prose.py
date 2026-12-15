#!/usr/bin/env python3
"""Build the prose background list shipped with the fingerprinting package (0.7.5).

Texts that many files carry word for word identify no owner: licences, the Project Gutenberg licence and its
header, placeholder text. Their prose features must never count as evidence, so they are removed on both sides,
as the strings and chunks backgrounds are.

    python scripts/build_background_prose.py --out src/grantstamp/fingerprint

Sources, each pinned to a commit so the list can be built again byte for byte:

- Licence texts, and the standard notices that go at the top of files, from the SPDX licence list.
- The header and the licence around public domain books from Project Gutenberg, as GITenberg keeps them. Only
  features found in the boilerplate of at least MIN_BOOKS different books count, so no title or author does.
- Placeholder text.
- Runs of one byte, as the layer reads them: a long row of the digit 0, of one letter, or of 0xFF bytes, which
  read as the Latin-1 letter y with diaeresis. NUL bytes give none, as the layer drops them (eighth review).

The list holds the selected features (prose.W), not every k-gram, so it stays small. A copy of one of these texts
inside another file loses all its features but a few at each edge.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from grantstamp.fingerprint import prose  # noqa: E402

SPDX = "https://raw.githubusercontent.com/spdx/license-list-data/cc4fe1ac462bd3ad3c81a07234baf7d9541ee871"
LICENCES = (
    "0BSD", "AFL-3.0", "AGPL-3.0-only", "Apache-1.1", "Apache-2.0", "Artistic-2.0", "BSD-2-Clause",
    "BSD-3-Clause", "BSD-3-Clause-Clear", "BSD-4-Clause", "BSL-1.0", "BlueOak-1.0.0", "CC-BY-3.0", "CC-BY-4.0",
    "CC-BY-NC-4.0", "CC-BY-NC-ND-4.0", "CC-BY-NC-SA-4.0", "CC-BY-ND-4.0", "CC-BY-SA-3.0", "CC-BY-SA-4.0",
    "CC0-1.0", "CDDL-1.0", "ECL-2.0", "EPL-1.0", "EPL-2.0", "EUPL-1.2", "GFDL-1.3-only", "GPL-2.0-only",
    "GPL-3.0-only", "ISC", "LGPL-2.1-only", "LGPL-3.0-only", "LPPL-1.3c", "MIT", "MIT-0", "MPL-1.1", "MPL-2.0",
    "MS-PL", "MS-RL", "NCSA", "ODbL-1.0", "OFL-1.1", "OSL-3.0", "PostgreSQL", "PSF-2.0", "Python-2.0", "Ruby",
    "Unicode-3.0", "Unicode-DFS-2016", "Unlicense", "UPL-1.0", "Vim", "W3C", "WTFPL", "X11", "Zlib", "ZPL-2.1",
)
# The standard notices of these licences, as their texts' JSON gives them
HEADERS = ("AGPL-3.0-only", "Apache-2.0", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later",
           "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later", "MPL-2.0", "EPL-2.0")
GITENBERG = {   # repository: commit
    "Moby-Dick--Or-The-Whale_2701": "bdf1948e6cd00963730971e5624e764a35f238c3",
    "Pride-and-Prejudice_1342": "81db45c9c48c592f0b77f01fc59e677ad0a5634e",
    "Alice-s-Adventures-in-Wonderland_11": "7f18748e114b994d5d9454d5793581bc0b9cf9d7",
    "Frankenstein_84": "c98a483bd1f34e7366126b81bcedd1a6faee636e",
    "A-Tale-of-Two-Cities_98": "0f6111bc7237af7375295ec1754c2e57e19f67f1",
    "The-Adventures-of-Sherlock-Holmes_1661": "7e5dd2703fbf503c004063e96ab7c61262375e5f",
    "Dracula_345": "5216d6ea255fbf8966426a160b68251b18f16907",
    "The-Picture-of-Dorian-Gray_174": "2e7a9776d3179fac76db4370fd66231ac0f4c184",
}
MIN_BOOKS = 2
PLACEHOLDERS = (
    "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore "
    "magna aliqua. Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo "
    "consequat. Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla "
    "pariatur. Excepteur sint occaecat cupidatat non proident, sunt in culpa qui officia deserunt mollit anim id est "
    "laborum.",
    "The quick brown fox jumps over the lazy dog. The quick brown fox jumps over the lazy dog.",
)
START = re.compile(rb"^\*\*\*\s*START OF[^\n]*$", re.M | re.I)
END = re.compile(rb"^\*\*\*\s*END OF[^\n]*$", re.M | re.I)


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as r:
        return r.read()


def book(repo: str, commit: str) -> bytes:
    number = repo.rsplit("_", 1)[1]
    for name in (f"{number}.txt", f"{number}-0.txt", f"pg{number}.txt"):
        try:
            return fetch(f"https://raw.githubusercontent.com/GITenberg/{repo}/{commit}/{name}")
        except urllib.error.HTTPError:
            continue
    raise SystemExit(f"{repo}: no text found at {commit}")


def boilerplate(text: bytes) -> bytes:
    """The parts of a Project Gutenberg file around the book: before its START line and after its END line."""
    start, end = START.search(text), END.search(text)
    if not start or not end or end.start() < start.end():
        raise ValueError("no START and END lines")
    return text[:start.end()] + b"\n" + text[end.start():]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="src/grantstamp/fingerprint")
    args = ap.parse_args()
    feats: set[int] = set()
    for lid in LICENCES:
        got = prose.fingerprints(fetch(f"{SPDX}/text/{lid}.txt"), f"{lid}.txt")
        feats.update(got)
        print(f"licence {lid}: {len(got)}")
    for lid in HEADERS:
        header = json.loads(fetch(f"{SPDX}/json/details/{lid}.json")).get("standardLicenseHeader") or ""
        got = prose.fingerprints(header.encode("utf-8"), "header.txt")
        feats.update(got)
        print(f"notice {lid}: {len(got)}")
    books: Counter[int] = Counter()
    for repo, commit in GITENBERG.items():
        got = set(prose.fingerprints(boilerplate(book(repo, commit)), "book.txt"))
        books.update(got)
        print(f"book {repo}: {len(got)} in its boilerplate")
    common = {h for h, n in books.items() if n >= MIN_BOOKS}
    print(f"in the boilerplate of at least {MIN_BOOKS} books: {len(common)}")
    feats |= common
    for text in PLACEHOLDERS:
        feats.update(prose.fingerprints(text.encode("utf-8"), "placeholder.txt"))
    runs = {h for b in range(256) for h in prose.fingerprints(bytes([b]) * 256, "run.txt")}
    print(f"runs of one byte: {len(runs)}, {len(runs - feats)} of them new")
    feats |= runs
    out = Path(args.out) / "background_prose_v1.u64"
    out.write_bytes(b"".join(h.to_bytes(8, "big") for h in sorted(feats)))
    print(f"{out}: {len(feats)} prose features, k={prose.K}, w={prose.W}")


if __name__ == "__main__":
    main()
