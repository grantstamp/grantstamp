# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""The registry marks the rows that may count for someone, and a search reads only those (holders.py, 0.7.7).
Every row that counts must stay marked through uploads, status changes and purges, or a match would be lost. Rows
marked that count for no one cost a read and change no answer. Here random registries go through every kind of
change, the marks are checked after each, and every search gives the answer of the matcher that reads every row
(tests/matchref.py)."""

import json
import random
import sqlite3

import pytest
from conftest import sqlite_only

try:
    from grantstamp_server import holders, matching
    from grantstamp_server.db import Database
    from grantstamp_server.store import LAYER_IDS, Store
    from matchref import match_pairwise
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed (pip install -e ./server)", allow_module_level=True)

from grantstamp.crypto import generate_key, public_jwk
from grantstamp.fingerprint.sampling import keep

LAYERS = ("chunks", "strings", "winnow", "symbols", "prose")


def _hex(h: int) -> str:
    return f"{h:016x}"


def _layer(rng, pool, s, n):
    got = sorted({h for h in rng.sample(pool, min(n, len(pool))) if keep(h, s)})
    return {"s": s, "h": [_hex(h) for h in got]}


def _file(rng, pools, keys, shas):
    e = {"sha256": rng.choice(shas) if rng.random() < 0.4 else f"{rng.getrandbits(256):064x}",
         "size": rng.choice((10, 2000, 5000)), "kind": rng.choice(("code", "text", "image"))}
    for name in LAYERS:
        if rng.random() < 0.7:
            lay = _layer(rng, pools[name], rng.choice((0, 0, 1)), rng.randrange(1, 12))
            if lay["h"]:
                e[name] = lay
    if rng.random() < 0.2:
        e["dhash"] = _hex(rng.getrandbits(64))
    if rng.random() < 0.15:
        e["conditional_on"] = rng.choice(keys)
    if rng.random() < 0.05:
        e["third_party"] = True
    return e


def _store(tmp_path, name, common_owners=3):
    store = Store(Database(f"sqlite:///{tmp_path}/{name}.db"))
    holders.adopt(store.db, common_owners)
    return store


def _owner(store, i):
    return store.create_owner(f"o{i}", None, None, public_jwk(generate_key()))["id"]


def _register(store, oid, files, title="s"):
    sid = store.create_stamp(oid, title, "1", None, None, {"default": "ask"})
    store.add_files(sid, oid, files)
    return sid


def _marks(store, h, layer="winnow"):
    return {int(r["file_id"]): int(r["counted"]) for r in store.db.query(
        "SELECT file_id, counted FROM feats WHERE layer = ? AND h = ?", (LAYER_IDS[layer], h))}


def _same(store, bundle, **kw):
    want = match_pairwise(store, bundle, **kw)
    got = matching.match(store, bundle, **kw)
    assert json.dumps(got) == json.dumps(want), kw
    return got


SHARED = list(range(7, 47))   # winnow features every file of _shared() holds


def _shared(n_files=3):
    """Files that all hold the winnow features SHARED, besides a few of their own."""
    rng = random.Random()
    return [{"sha256": f"{rng.getrandbits(256):064x}", "size": 3000, "kind": "code",
             "winnow": {"s": 0, "h": sorted(_hex(h) for h in SHARED + [rng.getrandbits(64) for _ in range(4)])}}
            for _ in range(n_files)]


def _query():
    return {"files": [{"sha256": "cd" * 32, "size": 3000, "kind": "code",
                       "winnow": {"s": 0, "h": sorted(_hex(h) for h in SHARED)}}]}


def test_only_the_first_owners_files_stay_marked(tmp_path):
    store = _store(tmp_path, "first")
    owners = [_owner(store, i) for i in range(5)]
    stamps = [_register(store, o, _shared(), f"s{i}") for i, o in enumerate(owners)]
    fids = [[int(r["id"]) for r in store.db.query("SELECT id FROM files WHERE stamp_id = ? ORDER BY id", (s,))]
            for s in stamps]
    marks = _marks(store, 7)
    assert [marks[f] for f in fids[0] + fids[1]] == [1] * 6      # the first two owners
    assert [marks[f] for f in fids[2] + fids[3] + fids[4]] == [0] * 9
    assert len(holders.feature_rows(store.db, LAYER_IDS["winnow"], [7])) == 6   # what a search reads
    got = _same(store, _query())
    assert {r["stamp_id"] for r in got} == set(stamps[:2])
    assert holders.audit(store.db) == {"missing": 0, "extra": 0, "rows": holders.audit(store.db)["rows"]}


def test_a_suspended_or_purged_first_owner_gives_its_place_to_the_next(tmp_path):
    store = _store(tmp_path, "places")
    owners = [_owner(store, i) for i in range(4)]
    stamps = [_register(store, o, _shared(), f"s{i}") for i, o in enumerate(owners)]
    store.set_stamp_status(stamps[0], "suspended")
    assert {r["stamp_id"] for r in _same(store, _query())} == {stamps[1], stamps[2]}
    assert {r["stamp_id"] for r in _same(store, _query(), statuses=("active", "suspended"))} == set(stamps[:3])
    store.set_stamp_status(stamps[0], "active")   # back in its place, and the third owner's marks may stay
    assert {r["stamp_id"] for r in _same(store, _query())} == {stamps[0], stamps[1]}
    store.set_stamp_status(stamps[1], "withdrawn")
    store.purge_files(stamps[1])
    assert {r["stamp_id"] for r in _same(store, _query())} == {stamps[0], stamps[2]}
    assert holders.audit(store.db)["missing"] == 0
    holders.tighten(store.db)
    got = holders.audit(store.db)
    assert got["missing"] == 0 and got["extra"] == 0
    assert {r["stamp_id"] for r in _same(store, _query())} == {stamps[0], stamps[2]}


def test_exact_hashes_are_marked_the_same_way(tmp_path):
    store = _store(tmp_path, "exact")
    owners = [_owner(store, i) for i in range(4)]
    same = {"sha256": "ef" * 32, "size": 5000, "kind": "code"}
    stamps = [_register(store, o, [dict(same)], f"s{i}") for i, o in enumerate(owners)]
    marks = [int(r["counted"]) for r in store.db.query("SELECT counted FROM files ORDER BY id")]
    assert marks == [1, 1, 0, 0]
    small = _register(store, owners[0], [{"sha256": "aa" * 32, "size": 10, "kind": "code"}], "small")
    assert store.db.one("SELECT counted FROM files WHERE stamp_id = ?", (small,))["counted"] == 0
    q = {"files": [dict(same)]}
    assert {r["stamp_id"] for r in _same(store, q)} == set(stamps[:2])
    store.set_stamp_status(stamps[0], "suspended")
    assert {r["stamp_id"] for r in _same(store, q)} == {stamps[1], stamps[2]}
    assert holders.audit(store.db)["missing"] == 0


def test_marks_follow_the_rule(tmp_path):
    store = _store(tmp_path, "rule", common_owners=3)
    owners = [_owner(store, i) for i in range(4)]
    stamps = [_register(store, o, _shared(), f"s{i}") for i, o in enumerate(owners)]
    assert sum(_marks(store, 7).values()) == 6
    # a search with another number of owners reads every row, and gives the answer of every row
    assert {r["stamp_id"] for r in _same(store, _query(), common_owners=4)} == set(stamps[:3])
    assert not holders.reads_marked(store.db, 4, ("active", "conflict"))
    assert not holders.reads_marked(store.db, 3, ("active", "withdrawn"))
    holders.adopt(store.db, 4)   # as a registry started with GRANTSTAMP_COMMON_OWNERS=4
    assert sum(_marks(store, 7).values()) == 9
    assert holders.reads_marked(store.db, 4, ("active", "conflict"))
    assert {r["stamp_id"] for r in _same(store, _query(), common_owners=4)} == set(stamps[:3])


def test_limits_that_changed_clear_nothing(tmp_path, monkeypatch):
    store = _store(tmp_path, "limits")
    owners = [_owner(store, i) for i in range(4)]
    for i, o in enumerate(owners[:3]):
        _register(store, o, _shared(), f"s{i}")
    monkeypatch.setattr(matching, "MAX_HOLDERS", 2)   # code that counts otherwise than the marks
    assert holders.owners_of_rule(store.db) is None
    assert not holders.reads_marked(store.db, 3, ("active", "conflict"))
    late = _register(store, owners[3], _shared(), "late")
    assert {r["counted"] for r in store.db.query(
        "SELECT counted FROM feats WHERE file_id IN (SELECT id FROM files WHERE stamp_id = ?)", (late,))} == {1}
    _same(store, _query())


def test_an_upload_that_is_not_the_last_keeps_its_marks(tmp_path):
    """Files stored after an upload's first file, as another writer could, leave its marks as they are."""
    store = _store(tmp_path, "order")
    owners = [_owner(store, i) for i in range(4)]
    for i, o in enumerate(owners[:3]):
        _register(store, o, _shared(), f"s{i}")
    sid = _register(store, owners[3], _shared(), "late")
    first = [int(r["id"]) for r in store.db.query("SELECT id FROM files WHERE stamp_id = ?", (sid,))]
    store.db.execute("UPDATE feats SET counted = 1")
    _register(store, owners[0], _shared(1), "after")
    rows = [(int(r["layer"]), int(r["h"]), int(r["file_id"])) for r in store.db.query(
        "SELECT layer, h, file_id FROM feats WHERE file_id IN (SELECT id FROM files WHERE stamp_id = ?)", (sid,))]
    files = [(f, "00" * 32, 3000, False) for f in first]
    mark, never = holders.marks_for_new(store.db, rows, files)
    assert mark.all() and never == []
    assert {m for f, m in _marks(store, 7).items() if f in first} == {1}


def test_the_marked_query_reads_its_partial_index(tmp_path):
    store = _store(tmp_path, "plan")
    if store.db.dialect != "sqlite":
        pytest.skip("SQLite's query plan")
    plan = " ".join(str(r["detail"]) for r in store.db.query(
        "EXPLAIN QUERY PLAN SELECT h, file_id FROM feats WHERE counted = 1 AND layer = ? AND h IN (?, ?)", (3, 1, 2)))
    assert "feats_counted" in plan
    plan = " ".join(str(r["detail"]) for r in store.db.query(
        "EXPLAIN QUERY PLAN SELECT h, file_id FROM feats WHERE counted = 0 AND layer = ? AND h IN (?, ?)", (3, 1, 2)))
    assert "feats_uncounted" in plan
    plan = " ".join(str(r["detail"]) for r in store.db.query(
        "EXPLAIN QUERY PLAN SELECT id FROM files WHERE counted = 1 AND size >= ? AND sha256 IN (?, ?)", (1, "a", "b")))
    assert "files_sha_counted" in plan


@sqlite_only
def test_a_registry_from_076_is_marked_when_it_starts(tmp_path):
    path = tmp_path / "old.db"
    store = Store(Database(f"sqlite:///{path}"))
    owners = [_owner(store, i) for i in range(4)]
    stamps = [_register(store, o, _shared(), f"s{i}") for i, o in enumerate(owners)]
    store.db.close()
    con = sqlite3.connect(path)   # the schema as 0.7.6 left it
    if sqlite3.sqlite_version_info < (3, 35):
        pytest.skip("this SQLite cannot drop a column")
    for ix in ("feats_counted", "feats_uncounted", "files_sha_counted"):
        con.execute(f"DROP INDEX {ix}")
    con.execute("ALTER TABLE feats DROP COLUMN counted")
    con.execute("ALTER TABLE files DROP COLUMN counted")
    con.execute("CREATE INDEX feats_lh ON feats (layer, h)")
    con.execute("DELETE FROM meta WHERE k LIKE 'holders_%'")
    con.commit()
    con.close()
    store = Store(Database(f"sqlite:///{path}"))
    names = {r["name"] for r in store.db.query("SELECT name FROM sqlite_master WHERE type = 'index'")}
    assert {"feats_counted", "feats_uncounted", "files_sha_counted"} <= names and "feats_lh" not in names
    assert sum(_marks(store, 7).values()) == 12   # every row marked: what 0.7.6 read
    assert {r["stamp_id"] for r in _same(store, _query())} == set(stamps[:2])
    assert holders.adopt(store.db, 3)
    assert sum(_marks(store, 7).values()) == 6
    assert holders.audit(store.db)["extra"] == 0
    assert {r["stamp_id"] for r in _same(store, _query())} == set(stamps[:2])


@pytest.mark.parametrize("limits", [(1024, 64, 256), (3, 1, 2)])
def test_marks_hold_through_random_changes(tmp_path, monkeypatch, limits):
    monkeypatch.setattr(matching, "MAX_HOLDERS", limits[0])
    monkeypatch.setattr(matching, "COND_PER_KEY", limits[1])
    monkeypatch.setattr(matching, "COND_ALL", limits[2])
    compared = found = 0
    for seed in range(40):
        rng = random.Random(seed * 31 + limits[0])
        c = rng.choice((2, 3, 3))
        store = _store(tmp_path, f"w{seed}", common_owners=c)
        pools = {name: [rng.getrandbits(64) for _ in range(rng.choice((6, 20, 60)))] for name in LAYERS}
        keys = [f"{rng.getrandbits(256):064x}" for _ in range(3)]
        shas = [f"{rng.getrandbits(256):064x}" for _ in range(3)]
        owners = [_owner(store, i) for i in range(rng.randrange(2, 7))]
        stamps: list[tuple[str, str]] = []
        for step in range(rng.randrange(6, 20)):
            op = rng.random()
            if op < 0.45 or not stamps:
                oid = rng.choice(owners)
                sid = store.create_stamp(oid, f"s{step}", "1", None, None, {"default": "ask"})
                for _part in range(rng.choice((1, 1, 2))):
                    store.add_files(sid, oid, [_file(rng, pools, keys, shas) for _ in range(rng.randrange(1, 7))])
                stamps.append((sid, oid))
            elif op < 0.6:
                sid, oid = rng.choice(stamps)
                store.add_files(sid, oid, [_file(rng, pools, keys, shas) for _ in range(rng.randrange(1, 4))])
            elif op < 0.9:
                sid, _ = rng.choice(stamps)
                store.set_stamp_status(sid, rng.choice(("active", "active", "conflict", "suspended", "withdrawn")))
            else:
                sid, _ = rng.choice(stamps)
                store.set_stamp_status(sid, "withdrawn")
                store.purge_files(sid)
            assert holders.audit(store.db)["missing"] == 0, (seed, step)
        for tight in (False, True):
            if tight:
                holders.tighten(store.db)
                got = holders.audit(store.db)
                assert got["missing"] == 0 and got["extra"] == 0, seed
            for _ in range(4):
                query = [_file(rng, pools, keys, shas) for _ in range(rng.randrange(1, 8))]
                for e in query:
                    e.pop("conditional_on", None)
                    e.pop("third_party", None)
                    if rng.random() < 0.2:
                        e["signed_by"] = {"key": rng.choice(keys)}
                kw = {"common_owners": rng.choice((c, c, c, 2, 4)),
                      "statuses": rng.choice((("active", "conflict"), ("active", "suspended"))),
                      "without": rng.choice(((), ("prose",))), "copies": rng.choice((False, True))}
                found += len(_same(store, {"files": query, "signers": "read"}, **kw))
                compared += 1
        store.db.close()
    assert compared == 320 and found > 100


def _named(store, results):
    names = {r["id"]: r["title"] for r in store.db.query("SELECT id, title FROM stamps")}
    return sorted(names[r["stamp_id"]] for r in results)


def test_a_restored_stamp_brings_its_owners_other_files_back(tmp_path):
    """X1 and X2 are one owner's. While X1 is withdrawn, X is no longer among the first two owners, so X2's marks go.
    Restored, X1 brings X back, and X2 must count again (0.7.7 review)."""
    store = _store(tmp_path, "restore")
    x, b, c = (_owner(store, i) for i in range(3))
    ids = {}
    for title, who in (("X1", x), ("B", b), ("C", c), ("X2", x)):
        ids[title] = _register(store, who, _shared(1), title)
    assert _named(store, _same(store, _query())) == ["B", "X1", "X2"]
    store.set_stamp_status(ids["X1"], "withdrawn")
    assert _named(store, _same(store, _query())) == ["B", "C"]
    store.set_stamp_status(ids["X1"], "active")
    assert _named(store, _same(store, _query())) == ["B", "X1", "X2"]
    assert holders.audit(store.db)["missing"] == 0


def test_a_case_that_restores_a_suspended_stamp_brings_its_owner_back(tmp_path, monkeypatch):
    monkeypatch.setattr(matching, "MAX_HOLDERS", 3)
    store = _store(tmp_path, "case")
    p, q, r, x, b, c = (_owner(store, i) for i in range(6))
    ids = {}
    for title, who in (("P", p), ("Q", q), ("R", r), ("X1", x), ("B", b), ("C", c), ("X2", x)):
        ids[title] = _register(store, who, _shared(1), title)
    for t in ("P", "Q", "R", "X1"):   # past MAX_HOLDERS suspended files, X1's rows are unmarked, and so are X2's
        store.set_stamp_status(ids[t], "suspended", cause={"case": "c" + t})
    assert _named(store, _same(store, _query())) == ["B", "C"]
    store.set_stamp_status(ids["X1"], "active", cause={"case": "cX1"})   # the case is decided for X
    assert _named(store, _same(store, _query())) == ["B", "X1", "X2"]
    assert holders.audit(store.db)["missing"] == 0


def test_a_status_an_older_release_changed_is_put_right(tmp_path):
    """0.7.6 suspends, withdraws and purges without the marks. While a stamp's status and the status its marks were
    kept for differ, a search reads every row, and heal() puts the marks right (0.7.7 review)."""
    store = _store(tmp_path, "older")
    owners = [_owner(store, i) for i in range(3)]
    ids = [_register(store, o, _shared(1), f"s{i}") for i, o in enumerate(owners)]
    assert _named(store, _same(store, _query())) == ["s0", "s1"]
    # as 0.7.6 withdraws and purges s0
    store.db.execute("UPDATE stamps SET status = 'withdrawn' WHERE id = ?", (ids[0],))
    store.db.execute("DELETE FROM feats WHERE file_id IN (SELECT id FROM files WHERE stamp_id = ?)", (ids[0],))
    store.db.execute("DELETE FROM files WHERE stamp_id = ?", (ids[0],))
    assert not holders.reads_marked(store.db, 3, ("active", "conflict"))
    assert _named(store, _same(store, _query())) == ["s1", "s2"]
    assert holders.heal(store.db) == 1
    assert holders.reads_marked(store.db, 3, ("active", "conflict")) and holders.audit(store.db)["missing"] == 0
    assert _named(store, _same(store, _query())) == ["s1", "s2"]
    # and as 0.7.6 suspends s1, which keeps its files
    store.db.execute("UPDATE stamps SET status = 'suspended' WHERE id = ?", (ids[1],))
    assert holders.heal(store.db) == 1 and holders.audit(store.db)["missing"] == 0
    assert _named(store, _same(store, _query())) == ["s2"]
    # and a stamp it made, which keeps no marks status
    late = _owner(store, 9)
    sid = store.create_stamp(late, "s9", "1", None, None, {"default": "ask"})
    store.db.execute("UPDATE stamps SET marks_status = NULL WHERE id = ?", (sid,))
    store.add_files(sid, late, _shared(1))
    assert not holders.reads_marked(store.db, 3, ("active", "conflict"))
    assert holders.heal(store.db) == 1 and holders.audit(store.db)["missing"] == 0
    _same(store, _query())


def test_rows_stored_twice_count_once(tmp_path, monkeypatch):
    """Registries before 0.6.6 kept a feature row twice for some files. Such a file takes one place (0.7.7 review)."""
    from grantstamp.util import u64_to_i64

    monkeypatch.setattr(matching, "MAX_HOLDERS", 3)
    store = _store(tmp_path, "twice")
    p, q, r = (_owner(store, i) for i in range(3))
    ids = {t: _register(store, o, _shared(1), t) for t, o in (("P", p), ("Q", q))}
    f1 = store.db.one("SELECT id FROM files WHERE stamp_id = ?", (ids["P"],))["id"]
    store.db.executemany("INSERT INTO feats (layer, h, file_id) VALUES (?, ?, ?)",
                         [(LAYER_IDS["winnow"], u64_to_i64(h), f1) for h in SHARED])
    for t in ("P", "Q"):
        store.set_stamp_status(ids[t], "suspended", cause={"case": "c" + t})
    sid = store.create_stamp(r, "R", "1", None, None, {"default": "ask"})
    store.set_stamp_status(sid, "suspended", cause={"case": "cR"})
    store.add_files(sid, r, _shared(1))
    assert _named(store, _same(store, _query(), statuses=("active", "suspended"))) == ["P", "Q", "R"]
    assert holders.audit(store.db)["missing"] == 0


def test_counting_stops_when_the_rule_changes(tmp_path, monkeypatch):
    """Counting every row runs in parts. Another process that changes the rule between parts stops it, and nothing
    is cleared under the rule it began with after that (0.7.7 review)."""
    store = _store(tmp_path, "race")
    owners = [_owner(store, i) for i in range(4)]
    for i, o in enumerate(owners):
        _register(store, o, _shared(1), f"s{i}")
    store.db.execute("UPDATE feats SET counted = 1")
    real, calls = holders.lock, [0]

    def lock(db):
        real(db)
        calls[0] += 1
        if calls[0] == 2:   # the second part: another registry took the lock first, with 4 owners
            monkeypatch.setattr(holders, "lock", real)
            holders.follow(db, 4)
    monkeypatch.setattr(holders, "lock", lock)
    _up, _down, done = holders.tighten(store.db, bucket_rows=20)
    assert not done
    assert holders.owners_of_rule(store.db) == 4 and holders.audit(store.db)["missing"] == 0
    assert holders._meta(store.db, holders.TIGHT_KEY) is None


def test_a_search_that_meets_a_status_change_reads_again(tmp_path, monkeypatch):
    """A search reads marked rows, then files and statuses. A status change between them would leave it with the
    marks of one state and the statuses of another, so the search reads again, every row (0.7.7 review)."""
    store = _store(tmp_path, "between")
    owners = [_owner(store, i) for i in range(3)]
    ids = [_register(store, o, _shared(1), f"s{i}") for i, o in enumerate(owners)]
    real, done = holders.feature_rows, []

    def rows_then_change(db, layer_id, hs, *, everything=False):
        got = real(db, layer_id, hs, everything=everything)
        if not done:
            done.append(1)
            store.set_stamp_status(ids[0], "suspended")   # comes in after the rows were read
        return got
    monkeypatch.setattr(holders, "feature_rows", rows_then_change)
    got = matching.match(store, _query())
    monkeypatch.setattr(holders, "feature_rows", real)
    assert _named(store, got) == ["s1", "s2"] == _named(store, match_pairwise(store, _query()))


def test_procedures_count_for_the_first_owners(tmp_path):
    """An owner's procedure counts for the first two owners to hold it, as every feature does, and as 0.7.6 counted it
    (0.7.7 review)."""
    store = _store(tmp_path, "recipes")
    rid = "sha256:" + "1" * 64
    feats = [f"{0x1000 + i:016x}" for i in range(12)]
    for n in range(3):
        oid = _owner(store, n)
        sid = store.create_stamp(oid, f"s{n}", "1", None, None, {"default": "ask"})
        store.add_files(sid, oid, [{"sha256": f"{n + 1:064x}", "size": 5000, "kind": "code",
                                    "recipes": {rid: {"s": 0, "h": feats}}}])
    bundle = {"files": [{"sha256": "ff" * 32, "size": 5000, "kind": "code", "recipes": {rid: {"s": 0, "h": feats}}}]}
    assert _named(store, _same(store, bundle)) == ["s0", "s1"]
    assert holders.audit(store.db) == {**holders.audit(store.db), "missing": 0, "extra": 0}


def test_the_operator_counts_every_row_again(tmp_path):
    from grantstamp_server import admin

    store = _store(tmp_path, "admin")
    owners = [_owner(store, i) for i in range(4)]
    for i, o in enumerate(owners):
        _register(store, o, _shared(2), f"s{i}")
    store.db.execute("UPDATE feats SET counted = 1")   # as a large registry left after it started
    got = admin.count_holders(store, 3, check=True)
    assert got["missing"] == 0 and got["extra"] == 2 * 2 * len(SHARED) and got["follows"] and got["stale_stamps"] == 0
    got = admin.count_holders(store, 3)
    assert got["counted_everything"] and got["cleared"] >= 2 * 2 * len(SHARED)
    assert admin.count_holders(store, 3, check=True)["extra"] == 0
