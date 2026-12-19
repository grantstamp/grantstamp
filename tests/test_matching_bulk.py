# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""The registry grades every pair at once since 0.7.7 (matching.match), and reads only the rows marked as ones that
may count (holders.py). Its answer must be the earlier matcher's (tests/matchref.py), which reads every row, in every
element, the order of each stamp's layers included. Here both run on random registries made to reach every rule:
owners past the first holders, statuses, third-party and signed-only files, files in dispute, sampled layers, prose,
winnow in plain text, owners' procedures, image hashes and markers."""

import json
import random

import pytest

try:
    from grantstamp_server import holders, matching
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


def _file(rng: random.Random, pools: dict[str, list[int]], keys: list[str], dhashes: list[int], recipe: str) -> dict:
    e: dict = {"sha256": f"{rng.randrange(1 << 20):064x}" if rng.random() < 0.8 else "ab" * 32,
               "size": rng.choice((10, 2000, 5000)), "kind": rng.choice(("code", "text", "text", "image"))}
    for name in LAYERS:
        if rng.random() < 0.6:
            lay = _layer(rng, pools[name], rng.choice((0, 0, 0, 1, 2)), rng.randrange(1, 40))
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


def _world(seed: int, tmp_path):
    rng = random.Random(seed)
    store = Store(Database(f"sqlite:///{tmp_path}/r{seed}.db"))
    holders.adopt(store.db, rng.choice((2, 3, 3)))   # marks kept, and searches that follow their rule or another
    pools = {name: [rng.getrandbits(64) for _ in range(rng.choice((30, 80, 200)))] for name in LAYERS}
    keys = [f"{rng.getrandbits(256):064x}" for _ in range(3)]
    dhashes = [rng.getrandbits(64) for _ in range(5)] + [0, 1 << rng.randrange(64), (1 << 64) - 1]   # flat ones too
    recipe = "sha256:" + "1" * 64
    owners = [store.create_owner(f"o{i}", None, None, public_jwk(generate_key()))["id"] for i in range(rng.randrange(1, 6))]
    stamps = []
    for k in range(rng.randrange(1, 9)):
        oid = rng.choice(owners)
        sid = store.create_stamp(oid, f"s{k}", "1", None, None, {"default": "ask"})
        files = [_file(rng, pools, keys, dhashes, recipe) for _ in range(rng.randrange(1, 12))]
        for e in files:
            if rng.random() < 0.15:
                e["markers"] = [sid]
        store.add_files(sid, oid, files)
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
        e = _file(rng, pools, keys, dhashes, recipe)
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
          "exclude_owner": rng.choice((None, None, rng.choice(owners))), "copies": rng.choice((False, True))}
    return store, bundle, kw


@pytest.mark.parametrize("cap,budget", [(1024, 1_000_000), (3, 1_000_000), (1024, 7), (3, 1)])
def test_bulk_grading_gives_the_pairwise_answer_on_random_registries(tmp_path, monkeypatch, cap, budget):
    """With the usual caps, and with tiny ones: a feature that counts for 3 files at most, and rows made a slice of
    a few at a time, so that pairs fall in several slices."""
    monkeypatch.setattr(matching, "MAX_HOLDERS", cap)
    monkeypatch.setattr(matching, "ROW_BUDGET", budget)
    seen = 0
    for seed in range(120):
        store, bundle, kw = _world(seed * 7 + cap + budget % 5, tmp_path)
        want = match_pairwise(store, bundle, **kw)
        got = matching.match(store, bundle, **kw)
        assert json.dumps(got) == json.dumps(want), (seed, kw)
        assert holders.audit(store.db)["missing"] == 0, seed
        store.db.close()
        seen += len(want)
    assert seen > 100   # the worlds do match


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
