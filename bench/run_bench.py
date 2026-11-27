#!/usr/bin/env python3
"""Grantstamp evasion and false-positive benchmark (prototype scale).

1. Detection: compile the toy game many ways (other compilers, optimisation
   levels, stripped, byte-patched), build a "ported" release folder (recompiled
   binary, copied assets, re-encoded image) and a synthetic "decompiled" source
   file, then check each against the registered release build.
2. False positives: register N system executables under separate owners, check
   M *other* system executables, and count matches. Programs from the same
   source package share real code, so this is an upper bound on false positives.
3. Throughput of local fingerprinting.

Writes bench/RESULTS.md. Run: python bench/run_bench.py [--fp-ref 60 --fp-query 400]
"""

from __future__ import annotations

import argparse
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "server" / "src"))

from fastapi.testclient import TestClient  # noqa: E402

from grantstamp.client import Client  # noqa: E402
from grantstamp.crypto import generate_key  # noqa: E402
from grantstamp.fingerprint import REF_CAP, Options, fingerprint  # noqa: E402
from grantstamp.fingerprint.filetypes import EXECUTABLE_KINDS, detect  # noqa: E402
from grantstamp.fingerprint import strings as fstrings  # noqa: E402
from grantstamp_server.app import create_app  # noqa: E402
from grantstamp_server.config import Settings  # noqa: E402

GAME_C = ROOT / "examples" / "toygame" / "src" / "game.c"


def sh(cmd):
    subprocess.run(cmd, check=True, capture_output=True)


def build_variants(work: Path) -> dict[str, Path]:
    v: dict[str, Path] = {}
    specs = [("gcc -O2 (registered)", ["gcc", "-O2"]), ("gcc -O0 -g", ["gcc", "-O0", "-g"]), ("gcc -O3", ["gcc", "-O3"]),
             ("gcc -Os", ["gcc", "-Os"]), ("clang -O0", ["clang", "-O0"]), ("clang -O2", ["clang", "-O2"]),
             ("clang -O3 -flto", ["clang", "-O3", "-flto"])]
    for name, cmd in specs:
        if shutil.which(cmd[0]) is None:
            continue
        out = work / re.sub(r"[^a-z0-9]+", "_", name.lower())
        try:
            sh(cmd + ["-o", str(out), str(GAME_C), "-lm"])
            v[name] = out
        except subprocess.CalledProcessError:
            pass
    base = v["gcc -O2 (registered)"]
    stripped = work / "stripped"
    shutil.copy(base, stripped)
    sh(["strip", str(stripped)])
    v["gcc -O2, stripped"] = stripped
    patched = work / "patched"
    data = bytearray(base.read_bytes())
    rnd = random.Random(1)
    for _ in range(50):
        data[rnd.randrange(1024, len(data) - 1024)] ^= 0xFF
    patched.write_bytes(bytes(data))
    v["gcc -O2, 50 random bytes flipped"] = patched
    # an attacker who also rewrites half of the strings
    edited = work / "strings_half_rewritten.c"
    src = GAME_C.read_text()
    # walk the real string literals in order, so that code between two literals is never mistaken for one
    count = 0

    def rewrite(m: re.Match) -> str:
        nonlocal count
        body = m.group(1)
        if len(body) < 12 or "\\" in body:
            return m.group(0)
        count += 1
        return f'"{body[::-1]}"' if count % 2 == 1 else m.group(0)

    src = re.sub(r'"((?:[^"\\\n]|\\.)*)"', rewrite, src)
    edited.write_text(src)
    out = work / "strings_half_rewritten"
    sh(["gcc", "-O2", "-o", str(out), str(edited), "-lm"])
    v["recompiled with half the strings rewritten"] = out
    return v


def decompiled_source(binary: Path, work: Path, fraction: float = 0.4) -> Path:
    """A stand-in for decompiler output: renamed functions, raw literals, different code."""
    feats = sorted(fstrings.extract(binary.read_bytes(), is_code=False, is_text=False))
    rnd = random.Random(5)
    picked = [s for s in feats if rnd.random() < fraction]
    lines = ["#include <stdio.h>", "", "undefined8 FUN_00101a40(long param_1, int param_2)", "{"]
    for i, s in enumerate(picked):
        lit = s.replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'  if (param_2 == {i}) {{ uVar{i % 7} = FUN_0010{1000 + i:04x}("{lit}\\n"); }}')
    lines += ["  return 0;", "}"]
    p = work / "decompiled_FUN_00101a40.c"
    p.write_text("\n".join(lines) + "\n")
    return p


def build_release_dir(work: Path, exe: Path, name: str) -> Path:
    d = work / name
    (d / "bin").mkdir(parents=True)
    (d / "assets" / "textures").mkdir(parents=True)
    (d / "data").mkdir()
    shutil.copy(exe, d / "bin" / "starfall")
    rnd = random.Random(42)
    for i in range(6):
        (d / "assets" / "textures" / f"tex_{i}.bin").write_bytes(bytes(rnd.getrandbits(8) for _ in range(150_000)))
    try:
        from PIL import Image

        img = Image.new("RGB", (256, 256))
        px = img.load()
        for y in range(256):
            for x in range(256):
                px[x, y] = ((x * 3 + y) % 256, (x ^ y) % 256, (y * 2) % 256)
        img.save(d / "assets" / "textures" / "cover.png")
    except ImportError:
        pass
    (d / "data" / "missions.json").write_text(
        '{"M01": "First Light over Halcyon", "M02": "The Tithe of Varro Station", "M03": "Ghosts in the Kuiper Lanes"}\n')
    return d


def build_port_dir(work: Path, release: Path, recompiled: Path) -> Path:
    d = work / "port"
    shutil.copytree(release, d)
    shutil.copy(recompiled, d / "bin" / "starfall")
    try:
        from PIL import Image

        with Image.open(d / "assets" / "textures" / "cover.png") as im:
            im.resize((200, 200)).save(d / "assets" / "textures" / "cover.jpg", quality=80)
        (d / "assets" / "textures" / "cover.png").unlink()
    except ImportError:
        pass
    t = d / "assets" / "textures" / "tex_0.bin"
    data = bytearray(t.read_bytes())
    data[5000:5010] = b"PATCHED!!!"
    t.write_bytes(bytes(data))
    return d


def system_executables(limit: int, skip: set[str]) -> list[Path]:
    out, seen = [], set()
    for root in ("/usr/bin", "/usr/sbin", "/usr/lib/x86_64-linux-gnu", "/usr/libexec"):
        for dirpath, _d, files in os.walk(root):
            for f in sorted(files):
                p = Path(dirpath) / f
                try:
                    if p.is_symlink() or not p.is_file():
                        continue
                    st = p.stat()
                    if st.st_size < 8192 or st.st_size > 32 * 1024 * 1024 or (st.st_dev, st.st_ino) in seen:
                        continue
                    seen.add((st.st_dev, st.st_ino))
                    with open(p, "rb") as fh:
                        if detect(fh.read(4096), p.name) not in EXECUTABLE_KINDS:
                            continue
                except OSError:
                    continue
                if str(p) in skip:
                    continue
                out.append(p)
    random.Random(9).shuffle(out)
    return out[:limit]


_SRC_CACHE: dict[str, str | None] = {}


def source_package(path: Path) -> str | None:
    """Debian source package of a file (None if unknown or dpkg is missing)."""
    key = str(path)
    if key in _SRC_CACHE:
        return _SRC_CACHE[key]
    src = None
    if shutil.which("dpkg"):
        r = subprocess.run(["dpkg", "-S", key], capture_output=True, text=True)
        if r.returncode == 0 and ":" in r.stdout:
            pkg = r.stdout.split(":")[0].strip()
            q = subprocess.run(["dpkg-query", "-W", "-f=${source:Package}", pkg], capture_output=True, text=True)
            src = (q.stdout.strip() or pkg) if q.returncode == 0 else pkg
    _SRC_CACHE[key] = src
    return src


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fp-ref", type=int, default=60)
    ap.add_argument("--fp-query", type=int, default=400)
    args = ap.parse_args()
    work = Path(tempfile.mkdtemp(prefix="dmbench-"))
    s = Settings(db_url=f"sqlite:///{work}/bench.db", public_url="http://bench", dev=True, require_identity=False)
    s.limits.update({"anonymous": 10**9, "registered": 10**9, "trusted": 10**9, "owner": 10**9})
    http = TestClient(create_app(s))
    owner = Client("http://bench", generate_key(), http=http)
    owner.create_owner("Starfall Studio")
    agent = Client("http://bench", generate_key(), http=http)
    agent.create_agent("bench agent")

    lines = ["# Grantstamp benchmark results", "", f"Run {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}, "
             f"grantstamp {__import__('grantstamp').__version__}, Python {sys.version.split()[0]}.", ""]

    # ---------------------------------------------------------------- detection
    variants = build_variants(work)
    release = build_release_dir(work, variants["gcc -O2 (registered)"], "release")
    owner.register(fingerprint(release, Options(cap=REF_CAP)), title="Starfall Courier", policy={"preset": "standard"})
    rows = []
    for name, path in variants.items():
        r = agent.check(fingerprint(path), use="port")
        rows.append((name, "single executable", r["verdict"]["band"], r["verdict"]["decision"]))
    port = build_port_dir(work, release, variants.get("clang -O3 -flto", variants["gcc -O3"]))
    r = agent.check(fingerprint(port), use="port")
    rows.append(("ported folder: recompiled binary, copied and edited assets, re-encoded image", "folder (9 files)",
                 r["verdict"]["band"], r["verdict"]["decision"]))
    dec = decompiled_source(variants["gcc -O2 (registered)"], work)
    r = agent.check(fingerprint(dec), use="port")
    rows.append(("synthetic decompiler output (40% of the strings, renamed functions)", "C source file",
                 r["verdict"]["band"], r["verdict"]["decision"]))
    lines += ["## Detection against the registered release build", "",
              "| Variant | Input | Band | Decision (policy: standard, use: port) |", "| --- | --- | --- | --- |"]
    lines += [f"| {a} | {b} | {c} | {d} |" for a, b, c, d in rows]

    # ---------------------------------------------------------------- false positives
    pool = system_executables(args.fp_ref + args.fp_query, set())
    refs, queries = pool[: args.fp_ref], pool[args.fp_ref: args.fp_ref + args.fp_query]
    for i, p in enumerate(refs):
        o = Client("http://bench", generate_key(), http=http)
        o.create_owner(f"Owner {i}")
        o.register(fingerprint(p, Options(cap=REF_CAP)), title=p.name, policy={"preset": "standard"}, exclusive=False)
    ref_by_title = {p.name: p for p in refs}
    bands: Counter[str] = Counter()
    related: Counter[str] = Counter()
    unrelated: Counter[str] = Counter()
    examples = []
    t = time.time()
    for q in queries:
        r = agent.check(fingerprint(q), use="analyze")
        b = r["verdict"]["band"]
        bands[b] += 1
        if b != "none":
            ref = ref_by_title.get(r["matches"][0]["stamp"]["title"])
            sq, sr = source_package(q), source_package(ref) if ref else None
            same = sq is not None and sq == sr
            (related if same else unrelated)[b] += 1
            if b in ("medium", "high", "exact") and len(examples) < 10:
                examples.append(f"{q.name} ({sq}) matched {r['matches'][0]['stamp']['title']} ({sr}): {b}"
                                + ("" if same else "  <- different source packages"))
    dt = time.time() - t
    n = len(queries)
    lines += ["", "## Cross-matches between unrelated system executables", "",
              f"{len(refs)} executables registered under {len(refs)} separate owners; {n} other executables "
              "checked by a registered agent (who also sees low bands). Matches are split by Debian source package: "
              "programs built from the same source share real code, so only matches across different source "
              "packages count as false-positive candidates.", "",
              "| Band | All checks | Same source package | Different source packages |", "| --- | --- | --- | --- |"]
    for b in ("none", "low", "medium", "high", "exact"):
        rel = related[b] if b != "none" else "-"
        unr = unrelated[b] if b != "none" else "-"
        lines.append(f"| {b} | {bands[b]} ({bands[b] / max(1, n):.1%}) | {rel} | {unr} |")
    if examples:
        lines += ["", "Examples of medium-or-higher cross-matches:", ""] + [f"- {e}" for e in examples]
    lines += ["", f"Mean check round-trip (fingerprint + registry, local): {dt / max(1, n) * 1000:.0f} ms per file."]

    # ---------------------------------------------------------------- throughput
    big = work / "big.bin"
    with open(big, "wb") as fh:
        fh.write(os.urandom(256 * 1024 * 1024))
    t = time.time()
    fingerprint(big, Options(cap=REF_CAP))
    mbps = 256 / (time.time() - t)
    lines += ["", "## Local fingerprinting throughput", "",
              f"256 MiB random file, all layers: {mbps:.0f} MiB/s on this machine (single core, numpy CDC)."]
    out = ROOT / "bench" / "RESULTS.md"
    out.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
