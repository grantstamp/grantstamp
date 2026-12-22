# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Bounds on one request (0.7.8, matching.py BOUNDS and READS). What all its searches cost together is bounded, and it
is refused before any group is graded. So is the memory that what it finds may take, as it finds it. The registry's
operator sets both. No feature is refused for being common: its files are read in pages."""

import json
import sqlite3

import numpy as np
import pytest

try:
    from grantstamp_server import app as app_module
    from grantstamp_server import matching
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.db import Database
    from grantstamp_server.matching import Budget
    from grantstamp_server.store import Store
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed (pip install -e ./server)", allow_module_level=True)

from fastapi.testclient import TestClient

from conftest import FakeVerifier
from grantstamp.client import Client, RegistryError
from grantstamp.crypto import generate_key, public_jwk

FEATS = [f"{0x1111 * (i + 1):016x}" for i in range(10)]
OTHER = [f"{0x7777 * (i + 1) + 3:016x}" for i in range(5)]


def _store(tmp_path, stamps: int = 1) -> Store:
    """One owner, with stamps that each hold a small file of the ten chunks FEATS: too small for an exact copy."""
    store = Store(Database(f"sqlite:///{tmp_path}/r.db"))
    oid = store.create_owner("o", None, None, public_jwk(generate_key()))["id"]
    for k in range(stamps):
        sid = store.create_stamp(oid, f"s{k}", "1", None, None, {"default": "ask"})
        store.add_files(sid, oid, [{"sha256": f"{k + 1:064x}", "size": 500, "kind": "code",
                                    "chunks": {"s": 0, "h": FEATS}}])
    return store


def _checked(n: int) -> dict:
    return {"files": [{"sha256": f"{n * 100 + i:064x}", "size": 500, "kind": "code",
                       "chunks": {"s": 0, "h": sorted(FEATS + OTHER)}} for i in range(n)]}


def test_the_cost_follows_the_work_and_past_it_nothing_is_graded(tmp_path, monkeypatch):
    """The check's file has 15 chunks, 10 of them held by one registered file. It asks for 15 features, reads 10 rows
    of the feature table, who holds the file, and its row, and makes 10 rows of a feature and a file it counts for.
    Then one pair is graded, who else registered the file's bytes is asked, and one stamp is found, in one file. One
    less than what comes before the groups is refused before any of them, whether the bound is the module's or the
    caller's. Below what the reads cost, those alone pass it."""
    store = _store(tmp_path)
    budget = Budget()
    assert matching.match(store, _checked(1), budget=budget)
    before = (15 * matching.ASK_COST + 10 * matching.READ_COST + matching.HOLDER_COST + matching.HOLDERS_COST +
              matching.FILE_COST + 15 + 10)
    after = (matching.LAYER_COST + matching.GRADE_COST + matching.ASK_COST + matching.NAME_COST + matching.STAMP_COST)
    assert budget.cost == before + after
    assert matching.match(store, _checked(1), budget=Budget(cost=budget.cost))
    calls = []
    monkeypatch.setattr(matching, "_group_pairs", lambda *a, **k: calls.append(a))
    for cost in (before - 1, 15 * matching.ASK_COST + 9):
        with pytest.raises(matching.QueryError, match=f"costs more than {cost}, .* Check fewer files at a time"):
            matching.match(store, _checked(1), budget=Budget(cost=cost))
    monkeypatch.setattr(matching, "MAX_COST", before - 1)
    with pytest.raises(matching.QueryError, match="too large to match at once"):
        matching.match(store, _checked(1))
    assert not calls


def test_searches_of_one_request_share_its_budget(tmp_path):
    """Two searches that cost the same, one after the other: the second is refused at one less than both cost."""
    store = _store(tmp_path)
    one = Budget()
    matching.match(store, _checked(1), budget=one)
    budget = Budget(cost=2 * one.cost)
    for _ in range(2):
        assert matching.match(store, _checked(1), budget=budget)
    budget = Budget(cost=2 * one.cost - 1, remedy="Send fewer files in one upload")
    matching.match(store, _checked(1), budget=budget)
    with pytest.raises(matching.QueryError, match="Send fewer files in one upload"):
        matching.match(store, _checked(1), budget=budget)


@pytest.mark.parametrize("rows", [1, 2, 3, 29, 30])
def test_a_feature_held_by_more_files_than_one_read_holds_is_read_in_pages(tmp_path, monkeypatch, rows):
    """Three stamps hold the ten features, so each is held by three files. Whatever one read holds, the answer is the
    same: anyone can register a common feature many times, so none may be refused for it (fourth review of 0.7.8)."""
    store = _store(tmp_path, stamps=3)
    want = matching.match(store, _checked(2))
    assert len(want) == 3
    monkeypatch.setattr(matching, "READ_ROWS", rows)
    assert matching.match(store, _checked(2)) == want


def test_a_read_from_sqlite_is_one_row_for_the_driver(tmp_path):
    """Python's SQLite driver gives the interpreter up at every row, and beside a busy thread waits to get it back
    each time. So a read of many rows comes as one text, and as rows only when the text would grow too long."""
    store = _store(tmp_path, stamps=3)
    if store.db.dialect != "sqlite":
        pytest.skip("Postgres answers in one packed value")
    keys = np.array([int(h, 16) for h in FEATS + OTHER], dtype=np.uint64).view(np.int64)
    fetched = []

    class Watched(sqlite3.Row):
        def __new__(cls, cursor, row):
            fetched.append(row)
            return super().__new__(cls, cursor, row)
    store.db.conn.row_factory = Watched
    at, fs = store.db.found(matching._BY_FEATURE, keys[::-1], [1])   # in any order
    assert len(fetched) == 1 and len(at) == 30
    assert sorted(zip(at.tolist(), fs.tolist())) == [(14 - i, f) for i in range(9, -1, -1) for f in (1, 2, 3)]
    assert store.db.found(matching._BY_FEATURE, keys, [1], 29) is None
    assert len(store.db.found(matching._BY_FEATURE, keys, [1], 30)[0]) == 30


def test_a_very_common_feature_takes_few_reads_and_each_row_counts_once(tmp_path, monkeypatch):
    """Sixty files hold one feature, and each four of its own. A check lists them all among 500 that no file holds, so
    300 rows exist. Reads of ten rows take a few statements for each ten rows, and cost what one large read does.
    Halving a read until it fitted, then growing again, read a common feature's rows up to forty times, so a dozen
    such features refused every check that held them."""
    common, own, unknown = f"{5:016x}", [[f"{(i + 1) << 56 | 9 + j:016x}" for j in range(4)] for i in range(60)], [
        f"{(i + 1) << 50 | 3:016x}" for i in range(500)]
    monkeypatch.setattr(matching, "HOLDERS_COST", 0)   # more statements give more groups of files with one holder
    store = Store(Database(f"sqlite:///{tmp_path}/r.db"))
    oid = store.create_owner("o", None, None, public_jwk(generate_key()))["id"]
    sid = store.create_stamp(oid, "s", "1", None, None, {"default": "ask"})
    store.add_files(sid, oid, [{"sha256": f"{k + 1:064x}", "size": 500, "kind": "code",
                                "chunks": {"s": 0, "h": sorted([common, *own[k]])}} for k in range(60)])
    bundle = {"files": [{"sha256": "f" * 64, "size": 500, "kind": "code",
                         "chunks": {"s": 0, "h": sorted([common, *sum(own, []), *unknown])}}]}
    whole = Budget()
    want = matching.match(store, bundle, budget=whole)
    found = whole.cost - 60 * (matching.LAYER_COST + matching.GRADE_COST + matching.ASK_COST)
    assert found == (741 * matching.ASK_COST + 300 * matching.READ_COST + 741 + 300 + matching.NAME_COST +
                     60 * (matching.HOLDER_COST + matching.FILE_COST) + matching.STAMP_COST)
    monkeypatch.setattr(matching, "READ_ROWS", 10)
    reads = []
    for name in ("found", "counts", "page"):
        real = getattr(store.db, name)
        monkeypatch.setattr(store.db, name, lambda *a, _r=real, _n=name, **k: reads.append(_n) or _r(*a, **k))
    small = Budget()
    assert matching.match(store, bundle, budget=small) == want
    assert small.cost == whole.cost and len(reads) < 90, reads
    assert reads.count("page") == 7   # six pages of ten rows, and one that finds no more


STAMP, DISPUTE = 2200, 220   # bytes, as measured in the lab (matching.HELD_STAMP and HELD_DISPUTE)


def _files_read(n: int, stamps: int, own: int = 0) -> list[int]:
    """What counts for n files that a request finds and reads, of so many stamps, with so many procedures of owners.
    Each takes 30 bytes while they are found, 5 of them until the rows that name them are done, and 90 from then on."""
    return [n * 30, -n * 25, n * 90, stamps * 1000 + own * 24, -n * 5]


def _held(monkeypatch, run):
    """What run() gives, the most memory its budget had to hold, what its steps took for a while included, and each
    amount that it counted, in order, but those of nothing."""
    most, each = [0], []
    hold, room = Budget.hold, Budget.room

    def held(self, size):
        each.extend([size] if size else [])
        hold(self, size)

    def fits(self, size):
        most[0] = max(most[0], self.held + size)
        room(self, size)
    with monkeypatch.context() as m:
        m.setattr(Budget, "hold", held)
        m.setattr(Budget, "room", fits)
        return run(), most[0], each


@pytest.mark.parametrize("group", [500_000, 1])
def test_what_a_request_finds_takes_at_most_max_held(tmp_path, monkeypatch, group):
    """Three stamps found in two checked files. A bound of exactly what the request holds at its most passes, and one
    byte less is refused, also when each file is a group of its own. What stays held at the end is the answer."""
    monkeypatch.setattr(matching, "GROUP_COST", group)
    store = _store(tmp_path, stamps=3)
    budget = Budget()
    got, most, each = _held(monkeypatch, lambda: matching.match(store, _checked(2), budget=budget))
    assert sum(r["evidence"]["files_matched"] for r in got) == 6
    # Ten features found in thirty rows, and the three files that hold them
    assert each[:6] == [10 * 18 + 30 * 5, *_files_read(3, stamps=3)]
    # Then the group's six pairs in one layer, and those that are graded, and what each stamp keeps of them. The pairs
    # go with the group
    groups = [[6 * 25, 6 * 16, 6 * 6 + 3 * 8, -6 * 41]] if group > 1 else [[3 * 25, 3 * 16, 3 * 6 + 3 * 8, -3 * 41]] * 2
    assert each[6:-2] == sum(groups, [])
    # of six pairs, 3 bytes each stay, and a stamp found takes 2,200
    assert each[-2:] == [-6 * 3, 3 * 2200]
    assert budget.held == 3 * 2200 + 6 * 3 + 8 * (3 if group > 1 else 6)
    assert matching.match(store, _checked(2), budget=Budget(held=most)) == got
    with pytest.raises(matching.QueryError, match="matches too much to answer at once"):
        matching.match(store, _checked(2), budget=Budget(held=most - 1))
    monkeypatch.setattr(matching, "MAX_HELD", 1000)
    with pytest.raises(matching.QueryError, match="takes more than 0 MB, .* Check fewer files at a time"):
        matching.match(store, _checked(2))


def _world(tmp_path, files: list[list[dict]]) -> Store:
    """One owner's stamps, each with some of these files. A file that names a key is another owner's, signed-only."""
    store = Store(Database(f"sqlite:///{tmp_path}/r.db"))
    oid, other = (store.create_owner(n, None, None, public_jwk(generate_key()))["id"] for n in "op")
    for some in files:
        who = other if "conditional_on" in some[0] else oid
        store.add_files(store.create_stamp(who, "s", "1", None, None, {"default": "ask"}), who, some)
    return store


def test_copies_count_in_the_memory_of_a_request(tmp_path, monkeypatch):
    """Three stamps hold two files. A check of both finds six copies, by their bytes alone."""
    files = [{"sha256": f"{i:064x}", "size": 5000, "kind": "code"} for i in (1, 2)]
    store = _world(tmp_path, [files] * 3)
    got, _most, each = _held(monkeypatch, lambda: matching.match(store, {"files": files}))
    assert [r["evidence"]["exact_files"] for r in got] == [2, 2, 2]
    assert each == [6 * 16, *_files_read(6, stamps=3), 6 * 16, 6 * 16, 6 * 6 + 3 * 8, -6 * 32, -6 * 3, 3 * STAMP]


def test_procedures_count_in_the_memory_of_a_request(tmp_path, monkeypatch):
    """Two files hold ten features of one procedure, and another file as many of another. The checked file lists the
    same numbers under both, and under ten more. A pair is made only where a registered file holds the procedure: each
    procedure of a checked file was paired with every file that held its numbers under any other (0.7.8)."""
    rids = ["sha256:" + c * 64 for c in "123456789abc"]
    files = [{"sha256": f"{i + 1:064x}", "size": 500, "kind": "code", "recipes": {rid: {"s": 0, "h": FEATS}}}
             for i, rid in enumerate((rids[0], rids[0], rids[1]))]
    store = _world(tmp_path, [files])
    made = []
    real = matching._row_pairs
    monkeypatch.setattr(matching, "_row_pairs", lambda *a: made.append(real(*a)) or made[-1])
    got, _most, each = _held(monkeypatch, lambda: matching.match(store, {"files": [
        {"sha256": "f" * 64, "size": 500, "kind": "code", "recipes": {rid: {"s": 0, "h": FEATS} for rid in rids}}]}))
    assert got[0]["evidence"]["stamp_files_matched"] == 3 and got[0]["evidence"]["recipes"] == rids[:2]
    assert [len(x[0]) for x in made] == [3]
    assert each == [10 * 18 + 30 * 5, *_files_read(3, stamps=1, own=3), 3 * 40, 3 * 16, 6 + 8, -3 * 56, -3, STAMP]


def test_images_count_in_the_memory_of_a_request(tmp_path, monkeypatch):
    """Of four registered images, two are within ten bits of the checked one, and one shares only a band with it."""
    base = 0x0123456789ABCDEF
    hashes = [base, base ^ 0b111, base ^ 0xFFFF_FFFF, ~base & (2**64 - 1)]
    store = _world(tmp_path, [[{"sha256": f"{i + 1:064x}", "size": 500, "kind": "image", "dhash": f"{h:016x}"}
                               for i, h in enumerate(hashes)]])
    got, _most, each = _held(monkeypatch, lambda: matching.match(store, {"files": [
        {"sha256": "f" * 64, "size": 500, "kind": "image", "dhash": f"{base:016x}"}]}))
    assert got[0]["evidence"]["stamp_files_matched"] == 2
    assert each == [2 * 100, *_files_read(2, stamps=1), 2 * 16, 6 + 8, -2 * 16, -3, STAMP]


def test_a_table_counts_in_the_memory_of_a_request(tmp_path, monkeypatch):
    """Ten features held by five files, as bits: one word for each registered and each checked file, on both sides."""
    monkeypatch.setattr(matching, "TABLE_ROWS", 1)
    monkeypatch.setattr(matching, "_worth", lambda table: True)
    store = _world(tmp_path, [[{"sha256": f"{i + 1:064x}", "size": 500, "kind": "code", "chunks": {"s": 0, "h": FEATS}}
                               for i in range(5)]])
    got, _most, each = _held(monkeypatch, lambda: matching.match(store, _checked(4)))
    assert got[0]["evidence"]["files_matched"] == 4
    assert each == [10 * 18 + 50 * 5, *_files_read(5, stamps=1), (5 + 4) * 8, 20 * 16, 4 * 6 + 8, -20 * 16, -4 * 3,
                    STAMP]


def test_disputes_count_in_the_memory_of_a_request(tmp_path, monkeypatch):
    """Three stamps hold two files, which another owner registered as signed-only with one key, and one of them with a
    second key too. Each hash is asked for once, however many files have it, some hashes at a time: asked for again
    for each stamp, a check against 200 releases took over a minute (matcher review of 0.7.8)."""
    files = [{"sha256": f"{i:064x}", "size": 5000, "kind": "code"} for i in (1, 2)]
    signed = [{**files[0], "conditional_on": "a" * 64}, {**files[1], "conditional_on": "a" * 64},
              {**files[1], "conditional_on": "b" * 64}]
    store = _world(tmp_path, [files] * 3 + [signed])
    monkeypatch.setattr(Database, "wide", 1)
    asked = []
    real = store.db.in_batches
    monkeypatch.setattr(store.db, "in_batches", lambda sql, values, *a, **k: (
        asked.extend(values) if sql == matching.TWINS else None) or real(sql, values, *a, **k))
    got, _most, each = _held(monkeypatch, lambda: matching.match(store, {"files": files}))
    assert asked == [f["sha256"] for f in files]
    assert [{q: [k[0] for _o, k in who] for q, who in r["disputes"].items()} for r in got] == [
        {0: ["a"], 1: ["a", "b"]}] * 3
    # three rows of an owner and a key, and a claim for each stamp and set of them. Then what the answer keeps: each
    # stamp's two files, and each of the two sets once
    learned = [2 * DISPUTE] * 3 + [6 * DISPUTE]
    kept = [DISPUTE, 2 * DISPUTE, DISPUTE, 3 * DISPUTE, *[DISPUTE] * 4]
    at = each.index(2 * DISPUTE)
    assert each[at:at + 4] == learned and sorted(each[at + 4:at + 12]) == sorted(kept)


def test_a_file_that_shares_too_little_to_match_is_not_read(tmp_path, monkeypatch):
    """A pair needs four chunks in common to reach any band, or six strings. A file that shares fewer with all the
    checked files together is left out before its row is read (0.7.8)."""
    several = [FEATS[:3], FEATS[2:6], FEATS[:2] + OTHER[:1], FEATS]
    store = _world(tmp_path, [[{"sha256": f"{10 * k + i:064x}", "size": 500, "kind": "code",
                                name: {"s": 0, "h": sorted(h)}} for i, h in enumerate(several)]
                              for k, name in enumerate(("chunks", "strings"), 1)])
    read = []
    real = matching._Files.__init__
    monkeypatch.setattr(matching._Files, "__init__",
                        lambda self, db, fid, *a: read.append(fid.tolist()) or real(self, db, fid, *a))
    # two checked files, each with half of the features: together they share four chunks with the second file
    checked = {"files": [{"sha256": f"{i:064x}", "size": 500, "kind": "code", "chunks": {"s": 0, "h": sorted(h)},
                          "strings": {"s": 0, "h": sorted(h)}} for i, h in enumerate((FEATS[:5], FEATS[5:]), 7)]}
    got = matching.match(store, checked)
    assert read == [[2, 4, 8]]
    monkeypatch.setattr(matching, "LEAST", dict.fromkeys(matching.LEAST, 1))
    assert matching.match(store, checked) == got and len(read[1]) > 3


@pytest.mark.parametrize("sliced", [1, 60])
def test_what_a_step_takes_for_a_while_must_fit_too(tmp_path, monkeypatch, sliced):
    """One checked file can share features with very many registered ones, and its pairs are one group. What adding
    them up takes beyond what any group may cost must fit in what the request still may hold, though it is freed."""
    store = _store(tmp_path, stamps=30)
    monkeypatch.setattr(matching, "ROW_BUDGET", sliced)
    monkeypatch.setattr(matching, "GROUP_COST", 10)
    monkeypatch.setattr(matching, "HELD_STAMP", 1)   # else what the answer keeps of thirty stamps is more
    stays, steps = [], []
    real = Budget.room

    def room(self, size):
        (steps if size >= 72 * (30 - 10) else stays).append(self.held + size)
        real(self, size)
    monkeypatch.setattr(Budget, "room", room)
    got = matching.match(store, _checked(1))
    most = max(steps)
    assert len(got) == 30 and most > max(stays)
    assert matching.match(store, _checked(1), budget=Budget(held=most)) == got
    with pytest.raises(matching.QueryError, match="matches too much to answer at once"):
        matching.match(store, _checked(1), budget=Budget(held=most - 1))


def test_a_check_of_one_file_fits_whatever_the_default_quotas_let_others_register():
    """A check of one file stays below both bounds when it shares just enough features with as many files as all
    unverified owners together may register, and matches all the stamps that one verified owner may have. In the lab,
    such a check took 9 to 13 seconds and 222 MB. A larger quota, or a size that grows, must not end that unnoticed
    (matcher review of 0.7.8)."""
    s = Settings()
    least = min(matching.LEAST.values())
    files, stamps = s.quota_features_unverified_total // least, s.quota_stamps_verified
    assert (files, stamps) == (250_000, 5000)
    # each file: its rows, its place and itself, its pair in one layer and as graded, and adding its pairs up
    held = files * (least * 5 + matching.HELD_PLACED + matching.HELD_FILE + 25 + 16 + 72)
    held += stamps * (1000 + 9 + matching.HELD_STAMP + app_module.HELD_JUDGED)
    cost = files * (least * (matching.READ_COST + 1) + matching.HOLDER_COST + matching.FILE_COST + matching.LAYER_COST +
                    matching.GRADE_COST) + stamps * (matching.STAMP_COST + matching.NAME_COST)
    assert held < 0.75 * matching.MAX_HELD and cost < 0.5 * matching.MAX_COST, (held, cost)


def test_a_stamp_found_only_by_its_marker_counts_in_the_answer(tmp_path):
    """Files can name many stamps by their markers alone, and each is a match in the answer."""
    store = _store(tmp_path, stamps=3)
    named = [r["id"] for r in store.db.query("SELECT id FROM stamps")]
    bundle = {"files": [{"sha256": "f" * 64, "size": 10, "kind": "code", "markers": named}]}
    assert len(matching.match(store, bundle, budget=Budget(held=3 * matching.HELD_STAMP))) == 3
    with pytest.raises(matching.QueryError, match="matches too much"):
        matching.match(store, bundle, budget=Budget(held=3 * matching.HELD_STAMP - 1))


def test_files_in_dispute_count_in_the_memory_of_a_request(tmp_path):
    """A signed-only file with the bytes of a stamp's file disputes every copy of them that another file is."""
    store = _store(tmp_path)
    other = store.create_owner("p", None, None, public_jwk(generate_key()))["id"]
    sid = store.create_stamp(other, "signed", "1", None, None, {"default": "ask"})
    store.add_files(sid, other, [{"sha256": f"{1:064x}", "size": 500, "kind": "code", "conditional_on": "k" * 64}])
    few, many = Budget(), Budget()
    assert all(r["disputes"] for r in matching.match(store, _checked(1), budget=few))
    got = matching.match(store, _checked(9), budget=many)
    assert len(got[0]["disputes"]) == 9
    assert many.held - few.held == 8 * (matching.HELD_DISPUTE + 3)


@pytest.mark.parametrize("sha", ["ab" * 31 + "00", "ab" * 30 + "0000", "00" * 31 + "01", "00" * 32])
def test_a_dispute_is_found_whatever_a_hash_ends_with(tmp_path, sha):
    """The matcher keeps a file's hash as 32 bytes, and an array drops zero bytes at the end of each."""
    store = _store(tmp_path)
    owners = [store.create_owner(n, None, None, public_jwk(generate_key()))["id"] for n in "pq"]
    for o, only in zip(owners, ({}, {"conditional_on": "k" * 64})):
        store.add_files(store.create_stamp(o, "s", "1", None, None, {"default": "ask"}), o, [
            {"sha256": sha, "size": 500, "kind": "code", "strings": {"s": 0, "h": sorted(FEATS + OTHER)}, **only}])
    got = matching.match(store, {"files": [{"sha256": "f" * 64, "size": 500, "kind": "code",
                                            "strings": {"s": 0, "h": sorted(FEATS + OTHER)}}]})
    assert [(r["owner_id"], r["disputes"]) for r in got] == [(owners[0], {0: [(owners[1], "k" * 64)]})]


def test_a_dispute_is_read_once_for_each_owner_and_key(tmp_path):
    """Many files can be registered as signed-only with the same bytes. An owner and a key say the same for all."""
    store = _store(tmp_path)
    other = store.create_owner("p", None, None, public_jwk(generate_key()))["id"]
    for k in range(3):
        sid = store.create_stamp(other, f"signed {k}", "1", None, None, {"default": "ask"})
        store.add_files(sid, other, [{"sha256": f"{1:064x}", "size": 500, "kind": "code", "conditional_on": key * 64}
                                     for key in "aab"])
    rows = store.db.in_batches(matching.TWINS, [f"{1:064x}"])
    assert sorted(r["cond_key"][0] for r in rows) == ["a", "b"]
    got = matching.match(store, _checked(1))
    assert got[0]["disputes"] == {0: [(other, "a" * 64), (other, "b" * 64)]}


def test_texts_that_are_no_hash_match_nothing_and_stay_apart(tmp_path):
    """A check's hash was only held to 64 characters. One with a NUL failed on Postgres, and an array took two that
    differ in NULs at their end for one, so three files at medium did not add up."""
    store = Store(Database(f"sqlite:///{tmp_path}/r.db"))
    oid = store.create_owner("o", None, None, public_jwk(generate_key()))["id"]
    feats = [sorted(f"{(k + 1) << 40 | i:016x}" for i in range(12)) for k in range(3)]
    store.add_files(store.create_stamp(oid, "s", "1", None, None, {"default": "ask"}), oid, [
        {"sha256": f"{k + 7:064x}", "size": 5000, "kind": "code", "strings": {"s": 0, "h": f}}
        for k, f in enumerate(feats)])
    odd = ("\u0130" + "a" * 62 + "\0", "i\u0307" + "a" * 62, "b" * 64)   # the first is longer in lower case
    got = matching.match(store, {"files": [{"sha256": sha, "size": 5000, "kind": "code", "strings": {"s": 0, "h": f}}
                                           for sha, f in zip(odd, feats)]})
    assert [r["band"] for r in got] == ["high"] and got[0]["evidence"]["exact_files"] == 0


@pytest.mark.parametrize("common_owners", [1, 2, 3])
def test_the_first_holders_of_many_features_are_those_of_each(tmp_path, monkeypatch, common_owners):
    """The matcher takes the first holders of many features at once, signed-only files' among them. first_holders()
    says who they are for one, and the check map uses it. Files of stamps that hold nothing come after them."""
    for name, most in (("MAX_HOLDERS", 6), ("COND_PER_KEY", 2), ("COND_ALL", 3)):
        monkeypatch.setattr(matching, name, most)
    rng = np.random.default_rng(common_owners)
    store = Store(Database(f"sqlite:///{tmp_path}/r.db"))
    owners = [store.create_owner(f"o{i}", None, None, public_jwk(generate_key()))["id"] for i in range(5)]
    ids: list[int] = []
    status = ["active", "active", "conflict", "suspended", "withdrawn"]
    for k in range(40):
        sid = store.create_stamp(owners[k % 5], "s", "1", None, None, {"default": "ask"})
        store.add_files(sid, owners[k % 5], [
            {"sha256": f"{100 * k + i:064x}", "size": 5000, "kind": "code",
             **({"conditional_on": "abc"[rng.integers(3)] * 64} if rng.random() < 0.4 else {}),
             **({"third_party": True} if rng.random() < 0.1 else {})} for i in range(8)], ids)
        store.db.execute("UPDATE stamps SET status = ? WHERE id = ?", (status[rng.integers(5)], sid))
    rows = {r["id"]: r for r in store.db.query("SELECT f.id, f.owner_id, f.cond_key, f.third_party, s.status "
                                               "FROM files f JOIN stamps s ON s.id = f.stamp_id")}
    some = 0
    for statuses in (("active", "conflict"), ("active", "suspended")):
        holders = matching._Holders(store.db, Budget(), statuses, common_owners)
        for _ in range(40):
            held = {f: rng.choice(ids, rng.integers(1, 60)) for f in range(12)}
            want = []
            for feature, fids in held.items():
                live = [f for f in sorted(set(fids.tolist())) if not rows[f]["third_party"]]
                holding = [f for f in live if rows[f]["status"] in matching.HOLDING]
                first = matching.first_holders(holding, {f: rows[f]["owner_id"] for f in holding}, common_owners,
                                               {f: rows[f]["cond_key"] for f in holding})
                late = [f for f in live if f not in holding and rows[f]["status"] in statuses][:matching.MAX_HOLDERS]
                want += [(feature, f) for f in [*(f for f in first if rows[f]["status"] in statuses), *late]]
                some += any(rows[f]["cond_key"] for f in first)
            ks = np.concatenate([np.full(len(f), k) for k, f in held.items()])
            order = rng.permutation(len(ks))
            got = matching._first_holders_in(ks[order], np.concatenate(list(held.values()))[order], holders)
            assert list(zip(*(x.tolist() for x in got))) == want
    assert some > 300


def test_stamps_with_one_policy_share_it_and_its_texts_come_only_when_asked_for(tmp_path):
    """An owner's texts are most of a policy's 25 KB. Of many stamps, only what their policies decide is kept."""
    store = _store(tmp_path, stamps=3)
    sids = [r["id"] for r in store.db.query("SELECT id FROM stamps ORDER BY id")]
    whole = {"default": "deny", "uses": {"train": "deny"}, "accept_purposes": ["education"], "message": "m", "rsl": "r"}
    for sid, message in zip(sids, ("m", "another", "m")):
        store.db.execute("UPDATE stamps SET policy = ? WHERE id = ?", (json.dumps({**whole, "message": message}), sid))
    for texts, alike in ((False, [0, 1, 2]), (True, [0, 2])):
        got = store.stamps_of([*sids, "stamp_none", sids[0]], whole=texts)
        assert list(got) == sids and len({id(got[sids[i]]["policy"]) for i in alike}) == 1
        decides = {k: whole[k] for k in ("default", "uses", "accept_purposes")}
        assert got[sids[0]]["policy"] == (whole if texts else decides)
    assert {k: v for k, v in store.stamp(sids[0]).items() if k in got[sids[0]]} == got[sids[0]]


def test_the_files_that_match_a_stamp_are_lists_only_while_they_are_read():
    """A stamp's lists share its files' places and flags. They read as lists do, compare with them, and join."""
    of, flags = np.array([1, 4, 7, 4999], dtype=np.uint16), np.array([1, 3, 2, 1], dtype=np.uint8)
    every, one, two, none = (matching.Places(of, flags, mask) for mask in (0, 1, 2, 4))
    assert (every, one, two, none) == ([1, 4, 7, 4999], [1, 4, 4999], [4, 7], []) and [4, 7] == two != one
    assert [len(x) for x in (every, one, two, none)] == [4, 3, 2, 0] and one and not none
    assert one[0] == 1 and one[-1] == 4999 and one[:2] == [1, 4] and 4999 in one and 7 not in one
    evidence = {"query_idx": every, "strong_idx": one, "files_matched": 4, "layers": {"chunks": 1.0}}
    assert matching.as_lists(evidence) == {"query_idx": [1, 4, 7, 4999], "strong_idx": [1, 4, 4999], "files_matched": 4,
                                           "layers": {"chunks": 1.0}}
    both = matching.joined([(evidence, range(5000)), ({**evidence, "files_matched": 9}, range(5000, 10_000))])
    assert both["strong_idx"] == [1, 4, 4999, 5001, 5004, 9999] and both["files_matched"] == 4
    assert matching.files_in(two, [9, 1], []).tolist() == [1, 4, 7, 9] and matching.files_in([]).tolist() == []
    assert matching.files_but(every, two).tolist() == [1, 4999] and matching.files_but([3, 2], []).tolist() == [2, 3]


def test_a_procedure_counts_each_side_once_however_many_files_hold_it(tmp_path, monkeypatch):
    """Forty registered files each hold a few features of one owner's procedure, and a checked file holds 5,000. The
    checked file's are counted by rate once. Counted once for each registered file, 1,000 files and 262,144
    features took 30 seconds at a cost of 2,000 (fourth review of 0.7.8)."""
    rid = "sha256:" + "1" * 64
    feats = [f"{(i * 0x9E3779B97F4A7C15) & (2**64 - 1):016x}" for i in range(1, 5001)]
    store = Store(Database(f"sqlite:///{tmp_path}/r.db"))
    oid = store.create_owner("o", None, None, public_jwk(generate_key()))["id"]
    sid = store.create_stamp(oid, "s", "1", None, None, {"default": "ask"})
    store.add_files(sid, oid, [{"sha256": f"{k + 1:064x}", "size": 500, "kind": "code",
                                "recipes": {rid: {"s": 0, "h": sorted(feats[k * 20:k * 20 + 20])}}} for k in range(40)])
    counted = []
    real = matching._leading_zeros
    monkeypatch.setattr(matching, "_leading_zeros", lambda h: counted.append(len(h)) or real(h))
    got = matching.match(store, {"files": [{"sha256": "f" * 64, "size": 500, "kind": "code",
                                            "recipes": {rid: {"s": 0, "h": sorted(feats)}}}]})
    assert got[0]["evidence"]["stamp_files_matched"] == 40 and got[0]["evidence"]["recipes"] == [rid]
    assert sum(counted) == 5000


def _registry(tmp_path, **limits):
    """A registry with these limits, and a client for each of two owners. The first has a stamp of the ten features."""
    settings = Settings(db_url=f"sqlite:///{tmp_path}/registry.db", public_url="http://testserver", dev=True,
                        require_identity=False, **limits)
    http = TestClient(create_app(settings, verifier=FakeVerifier()))
    clients = []
    for name in ("first", "second"):
        c = Client("http://testserver", generate_key(), http=http, solve_pow=True)
        c.create_owner(name, f"a@{name}.example", f"https://{name}.example")
        clients.append(c)
    return http, *clients


def test_the_registry_states_its_limits_on_one_request(tmp_path):
    http, *_ = _registry(tmp_path, max_cost=59, max_memory=7, max_body=2**20)
    assert http.get("/.well-known/grantstamp").json()["limits_per_request"] == {
        "bytes": 2**20, "files": matching.MAX_QUERY_FILES, "cost": 59, "memory": 7}


def test_the_registry_refuses_a_check_or_an_upload_past_its_bound(tmp_path, monkeypatch):
    """Through the registry, with its operator's settings: the check and the upload get a 400 that says what to do,
    and the upload stores nothing."""
    http, first, second = _registry(tmp_path)
    files = [{"path": "a", "kind": "code", "size": 500, "sha256": f"{1:064x}", "chunks": {"s": 0, "h": FEATS}}]
    first.register({"files": files}, title="first", version="1")
    twice = {"files": [{"path": f"c{i}", **_checked(2)["files"][i]} for i in range(2)]}
    one = Budget()
    matching.match(http.app.state.store, {"files": twice["files"][:1]}, budget=one)
    # by what it costs, by what it finds beside its own document, and by its document alone
    for limit, most, status, says in (("max_cost", one.cost, 400, "costs more than"),
                                      ("max_memory", 14_000, 400, "takes more than 0 MB"),
                                      ("max_memory", 1000, 413, "besides its features")):
        with monkeypatch.context() as m:
            m.setattr(http.app.state.settings, limit, most)
            with pytest.raises(RegistryError) as e:
                first.check(twice)
            assert e.value.status == status and says in str(e.value.detail), e.value.detail
            assert "Check fewer files at a time" in str(e.value.detail)
    monkeypatch.setattr(http.app.state.settings, "max_cost", one.cost)
    assert first.check({"files": twice["files"][:1]})["verdict"]["stamp"]
    with pytest.raises(RegistryError) as e:
        second.register(twice, title="second", version="1")
    assert e.value.status == 400 and "Send fewer files in one upload" in str(e.value.detail)
    assert http.app.state.store.db.query("SELECT COUNT(*) AS n FROM files")[0]["n"] == 1


def test_an_uploads_two_searches_share_one_budget(tmp_path, monkeypatch):
    """An upload searches for other owners' stamps twice: every layer but prose, then prose alone. What both cost
    counts together, so an upload at the bound for both passes, and one below it does not (fourth review of 0.7.8)."""
    prose = {"s": 0, "h": [f"{0x5555 * (i + 1) + 7:016x}" for i in range(12)]}
    entry = {"path": "a", "kind": "text", "size": 500, "sha256": f"{1:064x}", "chunks": {"s": 0, "h": FEATS},
             "prose": prose}
    http, first, second = _registry(tmp_path)
    first.register({"files": [entry]}, title="first", version="1", exclusive=False)
    budgets = []
    real = app_module.match
    monkeypatch.setattr(app_module, "match",
                        lambda *a, budget, **k: budgets.append(budget) or real(*a, budget=budget, **k))
    copy = {"files": [{**entry, "sha256": f"{2:064x}"}]}
    second.register(copy, title="second", version="1", exclusive=False, dry_run=True)
    assert len(budgets) == 2 and budgets[0] is budgets[1]
    total = budgets[0].cost
    settings = http.app.state.settings
    monkeypatch.setattr(settings, "max_cost", total)
    second.register(copy, title="second", version="1", exclusive=False, dry_run=True)
    monkeypatch.setattr(settings, "max_cost", total - 1)
    with pytest.raises(RegistryError) as e:
        second.register(copy, title="second", version="1", exclusive=False, dry_run=True)
    assert e.value.status == 400 and "Send fewer files in one upload" in str(e.value.detail)


def test_a_policy_change_past_the_bound_says_who_can_raise_it(tmp_path, monkeypatch):
    """An owner cannot change a policy for fewer files at a time, so the refusal says who can raise the limit."""
    http, first, second = _registry(tmp_path)
    files = [{"path": "a", "kind": "code", "size": 5000, "sha256": f"{1:064x}", "chunks": {"s": 0, "h": FEATS}}]
    for c in (first, second):
        sid = c.register({"files": files}, title="t", version="1", exclusive=False)["stamp"]["id"]
    monkeypatch.setattr(http.app.state.settings, "max_cost", 1)
    with pytest.raises(RegistryError) as e:
        second.set_policy(sid, {"preset": "open"})
    assert e.value.status == 400 and "Only the registry's operator can raise this limit" in str(e.value.detail)


def _same(n: int, size: int = 500) -> list[dict]:
    """Files that each hold the ten features: copies of each other in all but their bytes."""
    return [{"path": f"f{i}", "kind": "code", "size": size, "sha256": f"{i + 1:064x}", "chunks": {"s": 0, "h": FEATS}}
            for i in range(n)]


def test_an_owners_alerts_are_read_once_however_many_stamps_a_check_finds(tmp_path, monkeypatch):
    """A check that finds many stamps of one owner asks once which of them the owner was told of. It asked once for
    each, and each time read all of the owner's alerts, so the time grew with the square of their number (0.7.8)."""
    http, first, second = _registry(tmp_path)
    store = http.app.state.store
    oid = store.db.query("SELECT id FROM owners WHERE name = 'first'")[0]["id"]
    for k in range(30):
        store.add_files(store.create_stamp(oid, f"s{k}", "1", None, None, {"default": "ask"}), oid, _same(1))
    asked, real = [], store._against

    def against(names, rows, *a):
        asked.append((names, len(rows)))
        return real(names, rows, *a)

    monkeypatch.setattr(store, "_against", against)
    for _ in range(2):
        assert second.check({"files": _same(1)})["matches_total"] == 30
    assert [n for names, n in asked if "said" in names and n] == [1, 1]
    told = [a for a in first.alerts()["alerts"] if a["kind"] == "match"]
    assert len(told) == len({a["stamp_id"] for a in told}) == 30   # each stamp's owner is told once


def test_a_licence_token_is_read_once_however_many_stamps_a_check_finds(tmp_path, monkeypatch):
    """Each token was decoded again, and its signature checked again, for every stamp found (0.7.8)."""
    from grantstamp import crypto, tokens

    http, first, second = _registry(tmp_path)
    store = http.app.state.store
    ids = {n: store.db.one("SELECT id FROM owners WHERE name = ?", (n,))["id"] for n in ("first", "second")}
    for n, k in (("first", 5), ("second", 3)):
        for i in range(k):
            store.add_files(store.create_stamp(ids[n], f"s{i}", "1", None, None, {"default": "deny"}), ids[n], _same(1))
    named = sorted(r["id"] for r in store.db.query("SELECT id FROM stamps WHERE owner_id = ?", (ids["first"],)))
    kw = {"subject": "Acme", "uses": ["port"]}
    given = [tokens.issue_license(first.key, owner_id=ids["first"], stamps=named[:4], **kw),
             tokens.issue_license(second.key, owner_id=ids["second"], stamps=["*"], **kw),
             tokens.issue_license(generate_key(), owner_id=ids["first"], stamps=["*"], **kw)]
    forged = given[0][:-8] + "AAAAAAAA"
    opened, checked = [], []
    for module, name, calls in ((tokens, "jws_open", opened), (crypto, "verify_bytes", checked)):
        real = getattr(module, name)
        monkeypatch.setattr(module, name, lambda *a, _r=real, _c=calls, **k: _c.append(1) or _r(*a, **k))
    seen = []
    real = app_module.rules.decide
    monkeypatch.setattr(app_module.rules, "decide",
                        lambda band, policy, use, **k: seen.append(k["licensed_uses"]) or real(band, policy, use, **k))
    anyone = Client("http://testserver", None, http=http, solve_pow=False)
    res = anyone.check({"files": _same(1)}, use="port", license_tokens=[*given, forged, "x" * 70_000, 7])
    assert res["matches_total"] == 8 and len(opened) == 4 and len(checked) == 3
    assert sorted(map(sorted, seen[:8])) == [[]] + [["port"]] * 7   # and once more for each match that is shown
    assert len(seen) == 8 + len(res["matches"])
    for m in res["matches"]:
        mine = m["owner"]["id"] == ids["first"]
        said = [x.get("reason") or "valid" for x in m["licenses"]]
        covered = "valid" if m["stamp"]["id"] in named[:4] else "token does not cover this stamp"
        assert said == [covered if mine else "unknown signing key", "unknown signing key" if mine else "valid",
                        "unknown signing key", "bad signature" if mine else "unknown signing key",
                        "malformed token: longer than 65,536 characters"]


def test_nothing_long_is_parsed_before_its_signature_is_known_to_hold(registry, owner, monkeypatch):
    """The claim that an upload carries is held to its length before any of it is parsed (0.7.8)."""
    from grantstamp import claims, crypto

    body = {"title": "t", "bundle": {"files": _same(1)}, "claim": f"e30.{'A' * 100_000}.AAAA"}
    parsed = []
    real = crypto.json.loads
    monkeypatch.setattr(crypto, "json", type("J", (), {"loads": lambda x: parsed.append(len(x)) or real(x),
                                                       "dumps": json.dumps}))
    c = owner["client"]
    for path, sent in (("/v1/stamps", body), ("/v1/stamps/x/files", {**body["bundle"], "claim": body["claim"]})):
        if "x" in path:
            path = path.replace("/x/", f"/{c.register({'files': _same(1)}, title='t')['stamp']['id']}/")
            parsed.clear()
        with pytest.raises(RegistryError) as e:
            c._request("POST", path, sent, sign=True)
        assert e.value.status == 400 and "claim must be a compact JWS" in e.value.detail
    assert max(parsed, default=0) < claims.MAX_CLAIM
    with pytest.raises(crypto.SignatureError, match="too long for a claim"):
        claims.verify(body["claim"], lambda kid: None)


def test_an_owners_next_release_is_not_matched_against_the_earlier_ones(tmp_path, monkeypatch):
    """The search for conflicts reports none of the registrant's own live stamps, and finds another owner's."""
    http, first, second = _registry(tmp_path)
    for k in range(3):
        first.register({"files": _same(2)}, title="t", version=str(k), exclusive=False)
    found = []
    real = app_module.match
    monkeypatch.setattr(app_module, "match", lambda *a, **k: found.append(real(*a, **k)) or found[-1])
    first.register({"files": _same(2)}, title="t", version="4", exclusive=False)
    assert found and not any(found)
    found.clear()
    second.register({"files": _same(2)}, title="u", version="1", exclusive=False)
    assert len(found[0]) == 4


def test_lists_of_files_are_cut_when_an_answer_names_many_stamps(tmp_path, monkeypatch):
    """Each stamp's lists hold all its files while they are few. Lists for thousands of stamps are cut, those that
    refuse first, but never below twenty (0.7.8)."""
    http, first, second = _registry(tmp_path)
    for k in range(2):
        first.register({"files": _same(30, 5000)}, title="t", version=str(k))
    mine = {"files": [{**f, "sha256": "f" * 60 + f"{i:04x}" if i < 5 else f["sha256"]}
                      for i, f in enumerate(_same(30, 5000))]}
    for most, places in ((app_module.MAX_LISTED, 30), (50, 25), (2, 20)):
        monkeypatch.setattr(app_module, "MAX_LISTED", most)
        with pytest.raises(RegistryError) as e:
            second.register(mine, title="u", version="1")
        assert e.value.status == 409 and len(e.value.detail["existing"]) == 2
        for x in e.value.detail["existing"]:
            assert x["copy_idx"] == list(range(5, 30))[:places]
            assert x["matched_idx"] == [*range(5, 30), *range(5)][:places]
            assert len(x["copy_files"]) == len(x["matched_files"]) == 20
    for most, names in ((app_module.MAX_NAMED, 20), (2 * 3 * 7, 7), (1, 1)):   # and their names, three lists for each
        monkeypatch.setattr(app_module, "MAX_NAMED", most)
        with pytest.raises(RegistryError) as e:
            second.register(mine, title="u", version="1")
        assert [len(x["copy_files"]) for x in e.value.detail["existing"]] == [names] * 2


def test_what_an_uploads_answer_lists_counts_in_the_memory_of_a_request(tmp_path, monkeypatch):
    """An upload's answer describes every stamp found high, with places and names of the files that match it. So it
    can be far larger than what matching keeps, whose files for a stamp take three bytes each."""
    http, first, second = _registry(tmp_path)
    for k in range(3):
        first.register({"files": _same(30, 5000)}, title="t", version=str(k))
    refuse = lambda: pytest.raises(RegistryError, second.register, {"files": _same(30, 5000)}, title="u",  # noqa: E731
                                   dry_run=True)
    e, most, each = _held(monkeypatch, refuse)
    assert e.value.status == 409 and len(e.value.detail["existing"]) == 3
    assert 3 * (9000 + 80 * 30) in each
    letters = 8 * sum(len(f"f{i}") for i in range(20))   # the names of the first twenty files, in each list of names
    assert each.count(letters) == 3 * 2
    settings = http.app.state.settings
    monkeypatch.setattr(settings, "max_memory", most)
    assert refuse().value.status == 409
    monkeypatch.setattr(settings, "max_memory", most - 1)
    e = refuse()
    assert e.value.status == 400 and "Send fewer files in one upload" in str(e.value.detail)


def test_a_policy_change_counts_the_stamps_own_files(tmp_path, monkeypatch):
    http, first, _second = _registry(tmp_path)
    sid = first.register({"files": _same(5, 5000)}, title="t", version="1", exclusive=False)["stamp"]["id"]
    monkeypatch.setattr(http.app.state.settings, "max_memory", 5 * app_module.HELD_OWN - 1)
    with pytest.raises(RegistryError) as e:
        first.set_policy(sid, {"preset": "open"})
    assert e.value.status == 400 and "Only the registry's operator can raise this limit" in str(e.value.detail)
