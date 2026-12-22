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
# On Postgres each random registry has a schema of its own, some 200 tables and indexes, and the server keeps numbers
# about each of them in shared memory, which some 2,000 registries in one run filled. The two databases differ in how
# rows are read, not in how pairs are graded, so there a quarter of the registries is enough
FEWER = 4 if os.environ.get("GRANTSTAMP_TEST_ALL_PG") else 1
STATUSES = ("active", "active", "active", "conflict", "suspended", "withdrawn")


def _hex(h: int) -> str:
    return f"{h:016x}"


def _layer(rng: random.Random, pool: list[int], s: int, n: int) -> dict:
    """A layer at rate s, as a client sends it: only features the rate keeps."""
    got = sorted({h for h in rng.sample(pool, min(n, len(pool))) if keep(h, s)})
    return {"s": s, "h": [_hex(h) for h in got]}


def _file(rng: random.Random, pools: dict[str, list[int]], keys: list[str], dhashes: list[int], recipes: list[str],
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
        # up to three procedures, in any order: a pair counts by its best one, and their features are the same numbers
        e["recipes"] = {rid: _layer(rng, pools["chunks"][:12], rng.choice((0, 1)), rng.randrange(1, 12))
                        for rid in rng.sample(recipes, rng.choice((1, 1, 2, 3)))}
    if rng.random() < 0.1:
        e["conditional_on"] = rng.choice(keys)
    if rng.random() < 0.05:
        e["third_party"] = True
    return e


def _answer(store, bundle, **kw) -> list[dict]:
    """The matcher's answer, its files as lists."""
    return [{**r, "evidence": matching.as_lists(r["evidence"])} for r in matching.match(store, bundle, **kw)]


def _world(seed: int, tmp_path, large: bool = False):
    """A random registry and a check. Large ones hold files of up to some 260 features a layer, near copies of the
    registered files, and files of 1,023 and 1,024 bytes, on both sides of the floor for exact copies."""
    rng = random.Random(seed)
    store = Store(Database(f"sqlite:///{tmp_path}/r{seed}.db"))
    pools = {name: [rng.getrandbits(64) for _ in range(rng.choice((300, 600) if large else (30, 80, 200)))]
             for name in LAYERS}
    keys = [f"{rng.getrandbits(256):064x}" for _ in range(3)]
    dhashes = [rng.getrandbits(64) for _ in range(5)] + [0, 1 << rng.randrange(64), (1 << 64) - 1]   # flat ones too
    recipes = ["sha256:" + c * 64 for c in "123"]
    owners = [store.create_owner(f"o{i}", None, None, public_jwk(generate_key()))["id"] for i in range(rng.randrange(1, 6))]
    stamps = []
    registered: list[dict] = []
    for k in range(rng.randrange(1, 9)):
        oid = rng.choice(owners)
        sid = store.create_stamp(oid, f"s{k}", "1", None, None, {"default": "ask"})
        files = [_file(rng, pools, keys, dhashes, recipes, large) for _ in range(rng.randrange(1, 12))]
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
        e = _file(rng, pools, keys, dhashes, recipes, large)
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
    for seed in range(120 // FEWER):
        store, bundle, kw = _world(seed * 7 + cap + budget % 5, tmp_path)
        want = match_pairwise(store, bundle, **kw)
        got = _answer(store, bundle, **kw)
        assert json.dumps(got) == json.dumps(want), (seed, kw)
        store.db.close()
        seen += len(want)
    assert seen > 100 // FEWER   # the worlds do match


@pytest.mark.parametrize("features,block,group,cap,rows", [(8192, 64, 500_000, 1024, 250_000), (65, 3, 40, 1024, 7),
                                                           (3, 1, 500_000, 3, 250_000), (64, 2, 1, 3, 1)])
def test_bulk_grading_gives_the_pairwise_answer_with_tables(tmp_path, monkeypatch, features, block, group, cap, rows):
    """Features counted as bits (matching.py TABLES): every one, or only the 65 or 3 that make most rows, so that a
    pair shares features in the table and out of it. In blocks of a few files that groups cut across. A table is made
    whenever a layer has a row, whatever it costs."""
    monkeypatch.setattr(matching, "TABLE_ROWS", 1)
    monkeypatch.setattr(matching, "TABLE_SHARED", 1)
    monkeypatch.setattr(matching, "TABLE_FEATURES", features)
    monkeypatch.setattr(matching, "GROUP_COST", group)
    monkeypatch.setattr(matching, "MAX_HOLDERS", cap)
    monkeypatch.setattr(matching, "ROW_BUDGET", rows)
    monkeypatch.setattr(matching._Table, "BLOCK", block)
    made = []
    real = matching._table
    monkeypatch.setattr(matching, "_table", lambda *a: made.append(real(*a)) or made[-1])
    monkeypatch.setattr(matching, "_worth", lambda table: True)
    for seed in range(90 // FEWER):
        store, bundle, kw = _world(seed * 3 + features + 40_000, tmp_path, large=seed % 3 == 0)
        want = match_pairwise(store, bundle, **kw)
        got = _answer(store, bundle, **kw)
        assert json.dumps(got) == json.dumps(want), (seed, kw)
        store.db.close()
    assert sum(t is not None for t in made) > 100 // FEWER


def _alike(n: int, shared: int, seed: int) -> list[dict]:
    """Files made from one template: each has all but one of these shared features, and two of its own."""
    rng = random.Random(seed)
    template = [rng.getrandbits(64) for _ in range(shared)]
    return [{"sha256": f"{rng.getrandbits(256):064x}", "size": 2000, "kind": "code",
             "winnow": {"s": 0, "h": sorted(_hex(h) for i, h in enumerate(template) if i != k % shared)},
             "strings": {"s": 0, "h": sorted(_hex(rng.getrandbits(64)) for _ in range(2))}} for k in range(n)]


def test_files_made_from_one_template_are_counted_as_bits(tmp_path, monkeypatch):
    """Each of 200 files shares some 150 features with each of the 200 registered ones: six million rows. Counted as
    bits they cost a tenth, so a project of such files is not refused, and the answer is the same as row by row."""
    store = Store(Database(f"sqlite:///{tmp_path}/r.db"))
    oid = store.create_owner("o", None, None, public_jwk(generate_key()))["id"]
    files = _alike(200, 150, 5)
    store.add_files(store.create_stamp(oid, "s", "1", None, None, {"default": "ask"}), oid, files)
    costs, answers = [], []
    for rows in (matching.TABLE_ROWS, 10**12):
        monkeypatch.setattr(matching, "TABLE_ROWS", rows)
        budget = matching.Budget()
        answers.append(_answer(store, {"files": files[::-1]}, budget=budget))
        costs.append(budget.cost)
    assert answers[0] == answers[1] and answers[0][0]["evidence"]["files_matched"] == 200
    assert costs[1] - costs[0] > 5_500_000, costs


@pytest.mark.parametrize("group", [500_000, 300])
def test_bulk_grading_gives_the_pairwise_answer_with_large_files(tmp_path, monkeypatch, group):
    """Files of up to some 260 features a layer, near copies of registered files, and sizes either side of 1 KiB, at
    the floor for exact copies, in one group or in groups of a file or two. Both matchers must agree on them too."""
    monkeypatch.setattr(matching, "GROUP_COST", group)
    copies = 0
    for seed in range(60 // FEWER):
        store, bundle, kw = _world(seed + 9000, tmp_path, large=True)
        want = match_pairwise(store, bundle, **kw)
        got = _answer(store, bundle, **kw)
        assert json.dumps(got) == json.dumps(want), (seed, kw)
        store.db.close()
        copies += sum(len(r["evidence"].get("copy_idx", [])) for r in want)
    assert copies > 20 // FEWER   # the worlds do hold copies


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
    for seed in range(12 if FEWER > 1 else 60):
        store, bundle, kw = _world(seed * 11 + 5000 + rows, tmp_path, large=seed % 6 == 1)
        want = match_pairwise(store, bundle, **kw)
        orig = store.db.page

        def page(what, value, params, after, most):
            later[what.table] += after >= 0
            return orig(what, value, params, after, most)

        store.db.page = page
        got = _answer(store, bundle, **kw)
        assert json.dumps(got) == json.dumps(want), (seed, kw)
        store.db.close()
    assert later["feats"] > 100 and (later["files"] or rows > 2), later   # features and hashes did take many pages


@pytest.mark.parametrize("wide,many,kept,graded,rows", [(1, 900, 1_000_000, 1, 250_000), (2, 1, 6, 5, 3),
                                                        (3, 3, 1, 2, 1), (900, 900, 1_000_000, 3, 20)])
def test_bulk_grading_gives_the_pairwise_answer_in_the_smallest_steps(tmp_path, monkeypatch, wide, many, kept, graded,
                                                                      rows):
    """Statements that ask for one to three values, so that disputes, stamps and files' rows take many of them. A
    request that forgets who holds a file, and asks again. And a group whose pairs are graded one to five at a time,
    so that a checked file's pairs with one stamp fall in several parts (0.7.8). In worlds this small, none of them
    happens by itself."""
    monkeypatch.setattr(Database, "wide", wide)
    monkeypatch.setattr(Database, "many", many)
    monkeypatch.setattr(matching, "HOLDERS_KEPT", kept)
    monkeypatch.setattr(matching, "GRADE_PAIRS", graded)
    monkeypatch.setattr(matching, "ROW_BUDGET", rows)
    again, forgot, disputed = [], [], 0
    real_add, real_start = matching._Stamps._add_files, matching._Holders._start

    def add_files(self, st, q, flags, last):
        """How many of these a stamp has already, from the part before."""
        again.append(len(self.spot) and int(((q == self.last) & (self.spot[st] >= 0)).sum()))
        real_add(self, st, q, flags, last)
    monkeypatch.setattr(matching._Stamps, "_add_files", add_files)
    monkeypatch.setattr(matching._Holders, "_start", lambda self: forgot.append(1) or real_start(self))
    n = 24 if FEWER > 1 else 60
    for seed in range(n):
        store, bundle, kw = _world(seed * 17 + 90_000 + wide, tmp_path, large=seed % 5 == 1)
        want = match_pairwise(store, bundle, **kw)
        assert json.dumps(_answer(store, bundle, **kw)) == json.dumps(want), (seed, kw)
        store.db.close()
        disputed += sum(len(r["disputes"]) > 1 for r in want)
    assert sum(again) > 100 // FEWER and disputed > 4 // FEWER
    assert len(forgot) > n + 60 // FEWER or kept == 1_000_000


def test_a_search_of_some_files_names_their_places_in_the_request(tmp_path):
    """A search that is given the places of its files names those, in its evidence and its disputes (0.7.8)."""
    moved = 0
    for seed in range(60 // FEWER):
        store, bundle, kw = _world(seed * 13 + 33_000, tmp_path, large=seed % 2 == 1)
        plain = _answer(store, bundle, **kw)
        at = sorted(random.Random(seed).sample(range(100_000), len(bundle["files"])))
        want = [{**r, "disputes": {at[q]: who for q, who in r["disputes"].items()},
                 "evidence": {k: [at[q] for q in v] if k.endswith("_idx") else v for k, v in r["evidence"].items()}}
                for r in plain]
        assert json.dumps(_answer(store, bundle, places=at, **kw)) == json.dumps(want), seed
        store.db.close()
        moved += sum(bool(r["disputes"]) for r in want)
    assert moved > 5 // FEWER


def test_a_registrants_live_stamps_are_left_out_and_still_hold_what_they_hold(tmp_path):
    """The search for conflicts names the registrant, whose live stamps it would not report. The rest of the answer is
    as if they were asked for: they keep their places among the first holders, and the suspended ones are reported."""
    left_out = 0
    for seed in range(80 // FEWER):
        store, bundle, kw = _world(seed * 5 + 70_000, tmp_path)
        kw = {**kw, "statuses": ("active", "suspended"), "exclude_owner": None}
        owner = store.db.query("SELECT owner_id FROM stamps ORDER BY id")[0]["owner_id"]
        every = _answer(store, bundle, **kw)
        want = [r for r in every if not (r["owner_id"] == owner and r["status"] == "active")]
        assert _answer(store, bundle, registrant=owner, **kw) == want, seed
        store.db.close()
        left_out += len(every) - len(want)
    assert left_out > 20 // FEWER


def test_growing_arrays_hold_ids_past_four_bytes():
    import numpy as np

    ids = matching._Growing(np.int32)
    for x in ([1, 2**31 - 1], [], [2**31, 5], [2**62]):
        ids.add(np.array(x, dtype=np.int64))
    assert ids.array().tolist() == [1, 2**31 - 1, 2**31, 5, 2**62] and ids.array().dtype == np.int64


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
