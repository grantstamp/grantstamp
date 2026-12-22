# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""The registry grades pairs with arrays since 0.7.7, a group of checked files at a time since 0.7.8 (matching.match).
Its answer must be the earlier matcher's (tests/matchref.py) in every element, the order of each stamp's layers
included. Here both run on random
registries made to reach every rule: owners past the first holders, statuses, third-party and signed-only files,
files in dispute, sampled layers, prose, winnow in plain text, owners' procedures, image hashes and markers."""

import json
import os
import random

import pytest

try:
    from grantstamp_server import matching
    from grantstamp_server.db import Database
    from grantstamp_server.store import Store

    from matchref import match_pairwise
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed (pip install -e ./server)", allow_module_level=True)

from grantstamp.crypto import generate_key, public_jwk
from grantstamp.fingerprint.sampling import keep

LAYERS = ("chunks", "strings", "winnow", "symbols", "prose")
STATUSES = ("active", "active", "active", "conflict", "suspended", "withdrawn")


def _hex(h: int) -> str:
    return f"{h:016x}"


def _layer(rng: random.Random, pool: list[int], s: int, n: int) -> dict:
    """A layer at rate s, as a client sends it: only features the rate keeps."""
    got = sorted({h for h in rng.sample(pool, min(n, len(pool))) if keep(h, s)})
    return {"s": s, "h": [_hex(h) for h in got]}


def _file(rng: random.Random, pools: dict[str, list[int]], keys: list[str], dhashes: list[int], recipe: str,
          large: bool = False) -> dict:
    e: dict = {"sha256": f"{rng.randrange(1 << 20):064x}" if rng.random() < 0.8 else "ab" * 32,
               "size": rng.choice((1023, 1024, 5000) if large else (10, 2000, 5000)),
               "kind": rng.choice(("code", "text", "text", "image"))}
    for name in LAYERS:
        if rng.random() < 0.6:
            lay = _layer(rng, pools[name], rng.choice((0, 0, 0, 1, 2)), rng.randrange(1, 260 if large else 40))
            if lay["h"]:
                e[name] = lay
    if rng.random() < 0.3:
        e["dhash"] = _hex(rng.choice(dhashes) ^ (1 << rng.randrange(64) if rng.random() < 0.5 else 0))
    if rng.random() < 0.3:   # often enough that three owners share a procedure's features (0.7.7 review)
        e["recipes"] = {recipe: _layer(rng, pools["chunks"][:12], rng.choice((0, 1)), rng.randrange(1, 12))}
    if rng.random() < 0.1:
        e["conditional_on"] = rng.choice(keys)
    if rng.random() < 0.05:
        e["third_party"] = True
    return e


def _world(seed: int, tmp_path, large: bool = False):
    """A random registry and a check. Large ones hold files of up to some 260 features a layer, near copies of the
    registered files, and files of 1,023 and 1,024 bytes, on both sides of the floor for exact copies."""
    rng = random.Random(seed)
    store = Store(Database(f"sqlite:///{tmp_path}/r{seed}.db"))
    pools = {name: [rng.getrandbits(64) for _ in range(rng.choice((300, 600) if large else (30, 80, 200)))]
             for name in LAYERS}
    keys = [f"{rng.getrandbits(256):064x}" for _ in range(3)]
    dhashes = [rng.getrandbits(64) for _ in range(5)] + [0, 1 << rng.randrange(64), (1 << 64) - 1]   # flat ones too
    recipe = "sha256:" + "1" * 64
    owners = [store.create_owner(f"o{i}", None, None, public_jwk(generate_key()))["id"] for i in range(rng.randrange(1, 6))]
    stamps = []
    registered: list[dict] = []
    for k in range(rng.randrange(1, 9)):
        oid = rng.choice(owners)
        sid = store.create_stamp(oid, f"s{k}", "1", None, None, {"default": "ask"})
        files = [_file(rng, pools, keys, dhashes, recipe, large) for _ in range(rng.randrange(1, 12))]
        for e in files:
            if rng.random() < 0.15:
                e["markers"] = [sid]
        store.add_files(sid, oid, files)
        registered.extend(files)
        status = rng.choice(STATUSES)
        if status != "active":
            store.set_stamp_status(sid, status)
        stamps.append((sid, oid))
    for row in store.db.query("SELECT id FROM files"):
        if rng.random() < 0.05:
            store.db.execute("UPDATE files SET dispute_key = ? WHERE id = ?", (rng.choice(keys), row["id"]))
        if rng.random() < 0.05:
            store.db.execute("UPDATE files SET origin = ? WHERE id = ?", ("sha256:" + "0" * 64, row["id"]))
    query = []
    for _ in range(rng.randrange(1, 15)):
        e = _file(rng, pools, keys, dhashes, recipe, large)
        if large and registered and rng.random() < 0.5:
            # a near copy of a registered file, or one with it inside: a few features gone, or many added
            base = rng.choice(registered)
            e = {**json.loads(json.dumps(base)), "sha256": f"{rng.getrandbits(256):064x}",
                 "size": rng.choice((1023, 1024, 5000))}
            for name in LAYERS:
                if name in e and "h" in e[name]:
                    hs = list(e[name]["h"])
                    if rng.random() < 0.5:
                        hs = [h for h in hs if rng.random() > 0.06]
                    else:
                        extra = _layer(rng, pools[name], e[name]["s"], rng.randrange(1, 200))["h"]
                        hs = sorted(set(hs) | set(extra))
                    e[name] = {**e[name], "h": hs}
        e.pop("conditional_on", None)
        e.pop("third_party", None)
        if rng.random() < 0.2:
            e["markers"] = [rng.choice(stamps)[0]]
        if rng.random() < 0.1:
            e["manifest_hint"] = {"stamp": rng.choice(stamps)[0]}
        if rng.random() < 0.2:
            e["signed_by"] = {"key": rng.choice(keys)}
        query.append(e)
    bundle = {"files": query, **({"signers": "read"} if rng.random() < 0.5 else {})}
    kw = {"common_owners": rng.choice((2, 3, 3)), "statuses": rng.choice((("active", "conflict"), ("active", "suspended"))),
          "without": rng.choice(((), (), ("prose",))),
          "exclude_owner": rng.choice((None, None, rng.choice(owners))),
          "copies": True if large else rng.choice((False, True))}
    return store, bundle, kw


@pytest.mark.parametrize("cap,budget,group", [(1024, 1_000_000, 500_000), (3, 1_000_000, 500_000), (1024, 7, 500_000),
                                              (3, 1, 500_000), (1024, 1_000_000, 1), (3, 7, 2)])
def test_bulk_grading_gives_the_pairwise_answer_on_random_registries(tmp_path, monkeypatch, cap, budget, group):
    """With the usual caps, and with tiny ones: a feature that counts for 3 files at most, rows made a slice of a
    few at a time, so that pairs fall in several slices, and groups of one or two checked files (0.7.8)."""
    monkeypatch.setattr(matching, "MAX_HOLDERS", cap)
    monkeypatch.setattr(matching, "ROW_BUDGET", budget)
    monkeypatch.setattr(matching, "GROUP_COST", group)
    seen = 0
    for seed in range(120):
        store, bundle, kw = _world(seed * 7 + cap + budget % 5, tmp_path)
        want = match_pairwise(store, bundle, **kw)
        got = matching.match(store, bundle, **kw)
        assert json.dumps(got) == json.dumps(want), (seed, kw)
        store.db.close()
        seen += len(want)
    assert seen > 100   # the worlds do match


@pytest.mark.parametrize("group", [500_000, 300])
def test_bulk_grading_gives_the_pairwise_answer_with_large_files(tmp_path, monkeypatch, group):
    """Files of up to some 260 features a layer, near copies of registered files, and sizes either side of 1 KiB, at
    the floor for exact copies, in one group or in groups of a file or two. Both matchers must agree on them too."""
    monkeypatch.setattr(matching, "GROUP_COST", group)
    copies = 0
    for seed in range(60):
        store, bundle, kw = _world(seed + 9000, tmp_path, large=True)
        want = match_pairwise(store, bundle, **kw)
        got = matching.match(store, bundle, **kw)
        assert json.dumps(got) == json.dumps(want), (seed, kw)
        store.db.close()
        copies += sum(len(r["evidence"].get("copy_idx", [])) for r in want)
    assert copies > 20   # the worlds do hold copies


@pytest.mark.parametrize("rows,cap,signed", [(1, 1024, (64, 256)), (2, 2, (1, 2)), (3, 1024, (1, 1)), (7, 1, (2, 3))])
def test_bulk_grading_gives_the_pairwise_answer_when_reads_split(tmp_path, monkeypatch, rows, cap, signed):
    """Reads that hold a few rows each, so that batches of features split down to one feature, and a feature or an
    exact hash held by more files than one read holds is read in pages, by file id (0.7.8, READS). With small limits
    on what counts for a feature too, so that they are reached on one page, on a later one, and on none."""
    monkeypatch.setattr(matching, "READ_ROWS", rows)
    monkeypatch.setattr(matching, "MAX_HOLDERS", cap)
    monkeypatch.setattr(matching, "COND_PER_KEY", signed[0])
    monkeypatch.setattr(matching, "COND_ALL", signed[1])
    later = {"feats": 0, "files": 0}
    # each read is a statement of its own, so on Postgres fewer worlds, or this test alone takes ten minutes there
    for seed in range(12 if os.environ.get("GRANTSTAMP_TEST_ALL_PG") else 60):
        store, bundle, kw = _world(seed * 11 + 5000 + rows, tmp_path, large=seed % 6 == 1)
        want = match_pairwise(store, bundle, **kw)
        orig = store.db.page

        def page(what, value, params, after, most):
            later[what.table] += after >= 0
            return orig(what, value, params, after, most)

        store.db.page = page
        got = matching.match(store, bundle, **kw)
        assert json.dumps(got) == json.dumps(want), (seed, kw)
        store.db.close()
    assert later["feats"] > 100 and (later["files"] or rows > 2), later   # features and hashes did take many pages


def test_bulk_grading_rounds_shares_as_python_does():
    import numpy as np

    values = np.array([0.12345, 0.25005, 0.33335, 1 / 3, 2 / 3, 0.5, 0.99995, 0.00005, 0.30005] +
                      [a / b for b in range(1, 400) for a in range(b + 1)])
    assert matching._round4(values).tolist() == [round(float(v), 4) for v in values]


def test_leading_zeros_decide_what_a_rate_keeps():
    import numpy as np

    rng = random.Random(5)
    hs = [0, 1, (1 << 63), (1 << 64) - 1] + [rng.getrandbits(64) >> rng.randrange(64) for _ in range(5000)]
    lz = matching._leading_zeros(np.array(hs, dtype=np.uint64)).tolist()
    for h, z in zip(hs, lz):
        for s in range(64):
            assert keep(h, s) == (s <= 0 or z >= s)
