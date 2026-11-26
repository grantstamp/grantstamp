#!/usr/bin/env python3
"""Build the background feature lists shipped with the fingerprinting package.

Scans a corpus of system binaries and keeps string and chunk features that
appear in at least MIN_DF distinct files. Those features identify toolchains
and runtimes, not owners, so they must never count as evidence.

    python scripts/build_background.py /usr/bin /usr/lib/x86_64-linux-gnu --out src/grantstamp/fingerprint

Run it on Windows and macOS corpora too and merge (the files are sorted
big-endian uint64 lists; concatenate, sort, deduplicate).
"""

from __future__ import annotations

import argparse
import os
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from grantstamp.fingerprint import cdc, strings  # noqa: E402
from grantstamp.fingerprint.filetypes import EXECUTABLE_KINDS, detect  # noqa: E402


def iter_files(roots: list[str], limit: int, max_size: int):
    seen = set()
    n = 0
    for root in roots:
        for dirpath, _dirs, files in os.walk(root):
            for f in sorted(files):
                p = Path(dirpath) / f
                try:
                    if p.is_symlink() or not p.is_file():
                        continue
                    st = p.stat()
                except OSError:
                    continue
                if st.st_size < 4096 or st.st_size > max_size or (st.st_dev, st.st_ino) in seen:
                    continue
                seen.add((st.st_dev, st.st_ino))
                yield p
                n += 1
                if n >= limit:
                    return


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("roots", nargs="+")
    ap.add_argument("--out", default="src/grantstamp/fingerprint")
    ap.add_argument("--limit", type=int, default=3000)
    ap.add_argument("--max-size", type=int, default=64 * 1024 * 1024)
    ap.add_argument("--min-df-strings", type=int, default=5)
    ap.add_argument("--min-df-chunks", type=int, default=3)
    args = ap.parse_args()
    sdf: Counter[int] = Counter()
    cdf: Counter[int] = Counter()
    files = 0
    for p in iter_files(args.roots, args.limit, args.max_size):
        try:
            data = p.read_bytes()
        except OSError:
            continue
        if detect(data[:65536], p.name) not in EXECUTABLE_KINDS:
            continue
        files += 1
        sdf.update(set(strings.hashes(strings.extract(data, is_code=False, is_text=False))))
        cdf.update(set(cdc.chunk_hashes(data, len(data))))
    s_keep = sorted(h for h, c in sdf.items() if c >= args.min_df_strings)
    c_keep = sorted(h for h, c in cdf.items() if c >= args.min_df_chunks)
    out = Path(args.out)
    (out / "background_strings_v1.u64").write_bytes(b"".join(h.to_bytes(8, "big") for h in s_keep))
    (out / "background_chunks_v1.u64").write_bytes(b"".join(h.to_bytes(8, "big") for h in c_keep))
    print(f"scanned {files} executables: {len(s_keep)} background strings, {len(c_keep)} background chunks")


if __name__ == "__main__":
    main()
