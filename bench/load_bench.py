#!/usr/bin/env python3
"""Grantstamp registry load benchmark: how fast, and how big.

Registers real system executables and libraries as stamps on a registry running
on this machine (a real HTTP server on loopback), then measures:

1. local fingerprinting speed (the owner's and the agent's side);
2. registration speed and what one registered file costs in the database;
3. check latency for registered files and for unrelated files, one at a time;
4. check throughput with several callers at once;
5. search, exact-range and audit timings.

Writes bench/LOAD.md and bench/load.json.
Run: python bench/load_bench.py --db postgresql://user@host/db --files 3000
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "server" / "src"))

import httpx  # noqa: E402

from grantstamp import __version__  # noqa: E402
from grantstamp.client import Client  # noqa: E402
from grantstamp.crypto import generate_key  # noqa: E402
from grantstamp.fingerprint import REF_CAP, Options, fingerprint  # noqa: E402

PORT = 8765
BASE = f"http://127.0.0.1:{PORT}"


def candidates(limit: int, seed: int) -> list[Path]:
    seen: set[tuple[int, int]] = set()
    out: list[Path] = []
    for root in ("/usr/bin", "/usr/sbin", "/usr/lib", "/usr/local/lib", "/usr/libexec"):
        for dirpath, _dirs, files in os.walk(root):
            for name in files:
                p = Path(dirpath) / name
                try:
                    st = p.lstat()
                except OSError:
                    continue
                if not (0o100000 <= st.st_mode < 0o120000) or not 8_192 <= st.st_size <= 20 * 2**20:
                    continue
                if not (st.st_mode & 0o111 or ".so" in name):
                    continue
                if (st.st_dev, st.st_ino) in seen:
                    continue
                try:
                    with p.open("rb") as f:
                        if f.read(4) != b"\x7fELF":
                            continue
                except OSError:
                    continue
                seen.add((st.st_dev, st.st_ino))
                out.append(p)
    random.Random(seed).shuffle(out)
    return out[:limit]


def pct(values: list[float], q: float) -> float:
    values = sorted(values)
    return values[min(len(values) - 1, int(round(q * (len(values) - 1))))]


def summary(ms: list[float]) -> dict[str, float]:
    return {"n": len(ms), "p50": round(pct(ms, 0.50), 1), "p95": round(pct(ms, 0.95), 1),
            "p99": round(pct(ms, 0.99), 1), "max": round(max(ms), 1), "mean": round(statistics.fmean(ms), 1)}


def db_bytes(db_url: str, path: str | None) -> int:
    if db_url.startswith("postgres"):
        import psycopg

        with psycopg.connect(db_url) as c:
            return int(c.execute("SELECT pg_database_size(current_database())").fetchone()[0])
    return sum(p.stat().st_size for p in Path(path).parent.glob(Path(path).name + "*"))  # type: ignore[arg-type]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", help="postgresql://... (default: a temporary SQLite file)")
    ap.add_argument("--files", type=int, default=3000, help="files to register")
    ap.add_argument("--per-stamp", type=int, default=25)
    ap.add_argument("--owners", type=int, default=40)
    ap.add_argument("--queries", type=int, default=300)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="gs-load-")
    sqlite_path = str(Path(tmp) / "bench.db")
    db_url = args.db or f"sqlite:///{sqlite_path}"
    if db_url.startswith("postgres"):
        import psycopg

        with psycopg.connect(db_url, autocommit=True) as c:
            c.execute("DROP SCHEMA public CASCADE")
            c.execute("CREATE SCHEMA public")

    files = candidates(args.files + args.queries, args.seed)
    ref, other = files[:args.files], files[args.files:args.files + args.queries]
    print(f"{len(ref)} files to register, {len(other)} unrelated files to check")

    # ------------------------------------------------------------ 1. fingerprinting
    t0 = time.perf_counter()
    ref_entries = []
    for p in ref:
        ref_entries.extend(fingerprint(str(p), Options(cap=REF_CAP))["files"])
    t_ref = time.perf_counter() - t0
    ref_bytes = sum(p.stat().st_size for p in ref)
    t0 = time.perf_counter()
    queries_other = [fingerprint(str(p)) for p in other]
    t_q = time.perf_counter() - t0
    q_bytes = sum(p.stat().st_size for p in other)
    rnd = random.Random(args.seed)
    queries_exact = [fingerprint(str(p)) for p in rnd.sample(ref, min(args.queries, len(ref)))]
    wire = [len(json.dumps(q)) for q in queries_other]
    print(f"fingerprinted in {t_ref + t_q:.0f}s")

    # ------------------------------------------------------------ registry on loopback
    # Its own process, as in production: one uvicorn worker. Rate limits and fair-use ceilings are
    # lifted so the benchmark measures the work, not the throttle.
    env = {**os.environ, "GRANTSTAMP_DB": db_url, "GRANTSTAMP_PUBLIC_URL": BASE, "GRANTSTAMP_DEV": "1",
           "GRANTSTAMP_TRUST_PROXY": "0", "GRANTSTAMP_REQUIRE_IDENTITY": "0", "PYTHONPATH": f"{ROOT / 'src'}:{ROOT / 'server' / 'src'}",
           **{f"GRANTSTAMP_LIMIT_{k}": str(10**9) for k in ("ANONYMOUS", "REGISTERED", "TRUSTED", "OWNER")},
           **{f"GRANTSTAMP_QUOTA_{k}": "0" for k in ("STAMPS_UNVERIFIED", "FEATURES_UNVERIFIED", "FEATURES_UNVERIFIED_TOTAL",
                                                      "FEATURES_TOTAL")}}
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "--factory", "grantstamp_server.app:app_factory",
                               "--host", "127.0.0.1", "--port", str(PORT), "--log-level", "warning"], env=env)
    for _ in range(100):
        try:
            if httpx.get(BASE + "/healthz", timeout=1).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    empty = db_bytes(db_url, sqlite_path)

    # ------------------------------------------------------------ 2. registration
    owners = []
    for i in range(args.owners):
        c = Client(BASE, generate_key())
        c.create_owner(f"Bench Owner {i:03d}", url=f"https://owner{i}.example")
        owners.append(c)
    stamps = [ref_entries[i:i + args.per_stamp] for i in range(0, len(ref_entries), args.per_stamp)]
    features = 0
    reg_ms = []
    t0 = time.perf_counter()
    for i, part in enumerate(stamps):
        t1 = time.perf_counter()
        res = owners[i % len(owners)].register({"files": part}, title=f"Bench build {i:04d}", version="1.0",
                                                 exclusive=False,  # system files overlap between owners: share them
                                               policy={"preset": "standard"})
        reg_ms.append((time.perf_counter() - t1) * 1000)
        features += res["stored"]["features"]
    t_reg = time.perf_counter() - t0
    full = db_bytes(db_url, sqlite_path)
    n_files = len(ref_entries)
    print(f"registered {n_files} files in {len(stamps)} stamps in {t_reg:.0f}s")

    # ------------------------------------------------------------ 3. check latency, one caller
    agent = Client(BASE, generate_key())
    agent.create_agent("bench-agent")

    def timed(fn, items):
        ms = []
        for it in items:
            t1 = time.perf_counter()
            fn(it)
            ms.append((time.perf_counter() - t1) * 1000)
        return ms

    bands: dict[str, int] = {}

    def check(q):
        r = agent.check(q, use="port")
        bands[r["verdict"]["band"]] = bands.get(r["verdict"]["band"], 0) + 1
        return r

    timed(check, queries_exact[:20])  # warm up
    bands.clear()
    ms_exact = timed(check, queries_exact)
    exact_bands = dict(bands)
    bands.clear()
    ms_other = timed(check, queries_other)
    other_bands = dict(bands)
    anon = Client(BASE)
    ms_range = timed(lambda q: anon.exact_range(q["files"][0]["sha256"]), queries_other[:200])
    ms_search = timed(lambda i: anon.search(f"build {i:04d}"), range(0, min(200, len(stamps))))
    ms_page = timed(lambda i: anon.search("bench", limit=20), range(100))

    # ------------------------------------------------------------ 4. throughput, several callers
    def hammer(n_threads: int, seconds: float) -> float:
        done = [0] * n_threads
        stop = time.perf_counter() + seconds

        def work(k: int) -> None:
            c = Client(BASE, generate_key())
            c.create_agent(f"bench-agent-{n_threads}-{k}")
            i = k
            while time.perf_counter() < stop:
                c.check(queries_other[i % len(queries_other)], use="analyze")
                done[k] += 1
                i += n_threads

        ts = [threading.Thread(target=work, args=(k,)) for k in range(n_threads)]
        t1 = time.perf_counter()
        [t.start() for t in ts]
        [t.join() for t in ts]
        return sum(done) / (time.perf_counter() - t1)

    rps = {n: round(hammer(n, 8), 1) for n in (1, 4, 16)}

    # ------------------------------------------------------------ 5. audit
    t1 = time.perf_counter()
    rep = anon.audit([], witness=None)
    t_audit = time.perf_counter() - t1
    server.terminate()
    server.wait(timeout=20)

    engine = "PostgreSQL 16" if db_url.startswith("postgres") else "SQLite"
    result = {
        "date": time.strftime("%Y-%m-%d", time.gmtime()), "version": __version__, "engine": engine,
        "machine": f"{os.cpu_count()} vCPU, {platform.machine()}, Python {platform.python_version()}",
        "registered": {"files": n_files, "stamps": len(stamps), "owners": args.owners, "bytes": ref_bytes,
                       "features": features, "features_per_file": round(features / n_files),
                       "db_bytes": full - empty, "db_bytes_per_file": round((full - empty) / n_files),
                       "db_bytes_per_feature": round((full - empty) / features, 1),
                       "files_per_second": round(n_files / t_reg, 1), "stamp_ms": summary(reg_ms)},
        "fingerprint": {"register_mib_s": round(ref_bytes / 2**20 / t_ref, 1),
                        "check_mib_s": round(q_bytes / 2**20 / t_q, 1),
                        "check_ms_per_file": round(t_q * 1000 / len(other), 1),
                        "mean_file_kib": round(q_bytes / len(other) / 1024),
                        "request_kib": round(statistics.fmean(wire) / 1024, 1)},
        "check_registered_ms": summary(ms_exact), "check_registered_bands": exact_bands,
        "check_unrelated_ms": summary(ms_other), "check_unrelated_bands": other_bands,
        "range_ms": summary(ms_range), "search_ms": summary(ms_search), "browse_ms": summary(ms_page),
        "checks_per_second": rps,
        "audit": {"log_entries": rep["log"]["entries"], "seconds": round(t_audit, 2)},
    }
    suffix = "-sqlite" if engine == "SQLite" else ""
    (ROOT / "bench" / f"load{suffix}.json").write_text(json.dumps(result, indent=2) + "\n")
    r = result

    def row(name, s):
        return f"| {name} | {s['p50']} | {s['p95']} | {s['p99']} | {s['max']} | {s['n']} |"

    md = f"""# Grantstamp load benchmark ({engine})

Run {r['date']}, grantstamp {r['version']}, {engine}, {r['machine']}. The registry, the database and the
caller all ran on this one machine and shared its processors, with real HTTP over loopback and signed
requests. The registry ran as one uvicorn worker in its own process. Numbers from another machine or over
the internet will differ; rerun with `python bench/load_bench.py`.

## What was registered

{n_files:,} ELF executables and shared libraries from this system ({ref_bytes / 2**20:,.0f} MiB), as
{len(stamps)} stamps of {args.per_stamp} files under {args.owners} owners.

| Measure | Value |
| --- | --- |
| Fingerprinting for registration | {r['fingerprint']['register_mib_s']} MiB/s on one core |
| Registration, end to end | {r['registered']['files_per_second']} files/s; {r['registered']['stamp_ms']['p50']} ms per {args.per_stamp}-file stamp (median) |
| Features stored | {features:,} ({r['registered']['features_per_file']:,} per file) |
| Database growth | {(full - empty) / 2**20:,.1f} MiB: {r['registered']['db_bytes_per_file'] / 1024:,.1f} KiB per file, {r['registered']['db_bytes_per_feature']} bytes per feature, indexes included |

## Check latency, one caller at a time

Round trip for one file, in milliseconds: sign the request, HTTP over loopback, match, apply the policy,
sign the receipt. Fingerprinting the file first is separate: {r['fingerprint']['check_ms_per_file']} ms for
a mean file of {r['fingerprint']['mean_file_kib']} KiB, and the request it sends is {r['fingerprint']['request_kib']} KiB.

| Request | p50 | p95 | p99 | max | n |
| --- | --- | --- | --- | --- | --- |
{row('Check a registered file', r['check_registered_ms'])}
{row('Check an unrelated file', r['check_unrelated_ms'])}
{row('Exact lookup by hash prefix', r['range_ms'])}
{row('Search stamps by title', r['search_ms'])}
{row('Browse the newest stamps', r['browse_ms'])}

Bands returned for registered files: {exact_bands}. For unrelated files from the same distribution
(which share real library code): {other_bands}.

The stamps in this run are shared, because system files overlap between the 40 owners; a shared file still
matches as exact. A registered file comes back below exact only when another owner holds the same file
under an exclusive stamp, which the registry has refused since 0.3.

## Throughput with several callers

| Callers at once | Checks per second |
| --- | --- |
""" + "\n".join(f"| {n} | {v} |" for n, v in rps.items()) + f"""

The prototype keeps one database connection, so checks run one after another however many callers there
are. A connection pool and more than one worker are the first things to add when traffic needs it.

## Audit

Downloading and verifying the whole log ({rep['log']['entries']:,} entries) took {t_audit:.2f} s.
"""
    (ROOT / "bench" / f"LOAD{suffix.upper()}.md").write_text(md)
    print(md)


if __name__ == "__main__":
    main()
