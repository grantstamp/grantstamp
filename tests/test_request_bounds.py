# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Bounds on one request (0.7.8, matching.py BOUNDS and READS). What all its searches cost together is bounded, and it
is refused before any group is graded. So is the memory that what it finds may take, as it finds it. The registry's
operator sets both. No feature is refused for being common: its files are read in pages."""

import hashlib
import json
import sqlite3
import time

import numpy as np
import pytest

try:
    from grantstamp_server import app as app_module
    from grantstamp_server import bundles, matching
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.db import Database
    from grantstamp_server.matching import Budget
    from grantstamp_server.store import Store
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed (pip install -e ./server)", allow_module_level=True)

from fastapi.testclient import TestClient

from conftest import FakeVerifier, make_client
from grantstamp.client import Client, RegistryError
from grantstamp.crypto import generate_key, jws_decode_unverified, public_jwk
from grantstamp.policy import normalize_policy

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
    Then one pair is graded, and one stamp is found, in one file. One
    less than what comes before the groups is refused before any of them, whether the bound is the module's or the
    caller's. Below what the reads cost, those alone pass it. No one else registered the file's bytes, so nothing is
    asked about a dispute."""
    store = _store(tmp_path)
    budget = Budget()
    assert matching.match(store, _checked(1), budget=budget)
    before = (15 * matching.ASK_COST + 10 * matching.READ_COST + matching.HOLDER_COST + matching.HOLDERS_COST +
              matching.FILE_COST + 15 + 10)
    after = matching.LAYER_COST + matching.GRADE_COST + matching.NAME_COST + matching.STAMP_COST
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
    assert budget.held == 2 * one.held > 0   # the answers of both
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
    found = whole.cost - 60 * (matching.LAYER_COST + matching.GRADE_COST)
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


# Bytes, as measured in the lab (matching.HELD_STAMP, HELD_LIST and HELD_FILE)
STAMP, LIST, FILE = 600, 300, 64


def _spent(monkeypatch, run):
    """What run() gives, and each cost that its budget counted, in order, but those of nothing."""
    each, spend = [], Budget.spend

    def spent(self, cost):
        each.extend([cost] if cost else [])
        spend(self, cost)
    with monkeypatch.context() as m:
        m.setattr(Budget, "spend", spent)
        return run(), each


def _layer_read(asked: int, found: int, rows: int) -> list[int]:
    """What counts for one layer of which a request asks for so many features. They take 8 bytes each while they are
    asked for. Those found take 18, and 5 for each file that one of them counts for."""
    return [asked * 8, found * 18 + rows * 5, -asked * 8]


def _files_read(n: int, stamps: int, own: int = 0) -> list[int]:
    """What counts for n files that a request finds and reads, of so many stamps, with so many procedures of owners.
    Each takes 30 bytes while they are found, 5 of them until the rows that name them are done, and 64 from then on."""
    return [n * 30, -n * 25, n * FILE, stamps * STAMP, *([own * 24] if own else []), -n * 5]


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
    # Two checked files with a layer each. Ten features found in thirty rows, and the three files that hold them
    before = [2 * 4 * LIST, *_layer_read(15, 10, 30), *_files_read(3, stamps=3)]
    assert each[:len(before)] == before
    # Then the group's six pairs in one layer, those that reach a band, and those that are graded, and what each stamp
    # keeps of them. The pairs go with the group
    groups = [[6 * 25, 6 * 8, 6 * 8, 6 * 6 + 3 * 8, -6 * 41]] if group > 1 else [
        [3 * 25, 3 * 8, 3 * 8, 3 * 6 + 3 * 8, -3 * 41]] * 2
    assert each[len(before):-1] == sum(groups, [])
    # of six pairs, 3 bytes each stay, and the stamps
    assert each[-1] == -6 * 3
    assert budget.held == 3 * STAMP + 6 * 3 + 8 * (3 if group > 1 else 6)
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
    # two hashes found in six rows. Each copy takes 12 bytes, and 8 once it is graded
    assert each == [2 * 3 * LIST, 2 * 18 + 6 * 5, *_files_read(6, stamps=3), 6 * 12, 6 * 8, 6 * 6 + 3 * 8, -6 * 20,
                    -6 * 3]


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
    # joining the entries' pairs takes 200 bytes each for a while, which must fit beyond what any group may cost
    rooms, room = [], Budget.room
    with monkeypatch.context() as m:
        m.setattr(matching, "GROUP_COST", 1)
        m.setattr(Budget, "room", lambda self, size: rooms.append(size) or room(self, size))
        matching.match(store, {"files": [{"sha256": "f" * 64, "size": 500, "kind": "code",
                                          "recipes": {rid: {"s": 0, "h": FEATS} for rid in rids}}]})
    assert 200 * (3 - 1) in rooms
    # the two procedures that recognised the stamp are kept with it
    assert each == [15 * LIST, *_layer_read(10, 10, 30), *_files_read(3, stamps=1, own=3), 3 * 32, 3 * 8, 6 + 8,
                    -3 * 40, -3, 2 * 8]


def test_images_count_in_the_memory_of_a_request(tmp_path, monkeypatch):
    """Of four registered images, two are within ten bits of the checked one, and one shares only a band with it."""
    base = 0x0123456789ABCDEF
    hashes = [base, base ^ 0b111, base ^ 0xFFFF_FFFF, ~base & (2**64 - 1)]
    store = _world(tmp_path, [[{"sha256": f"{i + 1:064x}", "size": 500, "kind": "image", "dhash": f"{h:016x}"}
                               for i, h in enumerate(hashes)]])
    got, _most, each = _held(monkeypatch, lambda: matching.match(store, {"files": [
        {"sha256": "f" * 64, "size": 500, "kind": "image", "dhash": f"{base:016x}"}]}))
    assert got[0]["evidence"]["stamp_files_matched"] == 2
    # three images share a band, in nine rows, and are read for their hashes. Two are kept, with their pairs
    assert each[:3] == [3 * LIST, 3 * 8, 2 * 48] and each[3:] == [
        -3 * 8, *_files_read(2, stamps=1), 2 * 9, 2 * 8, 6 + 8, -2 * 17, -3]


def test_images_cost_what_reading_and_comparing_them_takes(tmp_path, monkeypatch):
    """The four images of the test above. The checked one asks for its four bands, reads nine rows and three hashes,
    and compares nine pairs, one for each band shared. Two are near, and are compared again when their pairs are
    made, in seven."""
    base = 0x0123456789ABCDEF
    store = _world(tmp_path, [[{"sha256": f"{i + 1:064x}", "size": 500, "kind": "image", "dhash": f"{h:016x}"}
                               for i, h in enumerate([base, base ^ 0b111, base ^ 0xFFFF_FFFF, ~base & (2**64 - 1)])]])
    _got, each = _spent(monkeypatch, lambda: matching.match(store, {"files": [
        {"sha256": "f" * 64, "size": 500, "kind": "image", "dhash": f"{base:016x}"}]}))
    assert each == [4 * matching.ASK_COST, 9 * matching.READ_COST, 3 * matching.IMAGE_COST, 9, 2 * matching.FILE_COST,
                    7, 2 * matching.GRADE_COST, matching.NAME_COST, matching.STAMP_COST]


def test_a_group_holds_few_pairs_that_stand_by_themselves(tmp_path, monkeypatch):
    """A group of checked files is chosen by what it costs, and a copy or an image near another weighs four times what
    it costs: each is a pair by itself, where a layer needs several rows for one. A table's pairs weigh two each. So a
    group's pairs stay few, whatever they are (GROUPS)."""
    real, groups = matching._group_pairs, []
    monkeypatch.setattr(matching, "_group_pairs", lambda R, g0, g1, s: groups.append((g0, g1)) or real(R, g0, g1, s))
    monkeypatch.setattr(matching, "GROUP_COST", 8)
    copies = [{"sha256": f"{i:064x}", "size": 5000, "kind": "code"} for i in range(1, 5)]
    images = [{"sha256": f"{i:064x}", "size": 9, "kind": "image",
               "dhash": f"{0x1111_2222_4444_8888 * (i + 1):016x}"[-16:]} for i in range(4)]
    for name, files in (("copies", copies), ("images", images)):
        (tmp_path / name).mkdir()
        groups.clear()
        assert matching.match(_world(tmp_path / name, [files]), {"files": files})[0]["evidence"]["files_matched"] == 4
        # four copies weigh four each. An image shares its four bands with itself, so it weighs sixteen
        assert groups == ([(0, 2), (2, 4)] if name == "copies" else [(0, 1), (1, 2), (2, 3), (3, 4)]), name
    # four files made from one template, counted as bits: each has four pairs, which weigh two each
    monkeypatch.setattr(matching, "TABLE_ROWS", 1)
    monkeypatch.setattr(matching, "_worth", lambda table: True)
    alike = [{"sha256": f"{i + 1:064x}", "size": 500, "kind": "code", "chunks": {"s": 0, "h": FEATS}} for i in range(4)]
    (tmp_path / "alike").mkdir()
    store = _world(tmp_path / "alike", [alike])
    monkeypatch.setattr(matching, "GROUP_COST", 2 * (len(FEATS) + 2 * 4))   # each: its features, and its pairs
    groups.clear()
    assert matching.match(store, {"files": alike})[0]["evidence"]["files_matched"] == 4
    assert groups == [(0, 2), (2, 4)]


def test_a_table_takes_half_of_the_memory_left_at_most(tmp_path, monkeypatch):
    """The features that make the most rows go into a table, as many as it has room for. The rest are counted row by
    row, so the answer is the same."""
    monkeypatch.setattr(matching, "TABLE_ROWS", 1)
    monkeypatch.setattr(matching, "_worth", lambda table: True)
    feats = [f"{0x1111 * (i + 1):016x}" for i in range(640)]
    alike = [{"sha256": f"{i + 1:064x}", "size": 500, "kind": "code", "chunks": {"s": 0, "h": sorted(feats)}}
             for i in range(4)]
    store, real, made = _world(tmp_path, [alike]), matching._table, []

    def table(*args):
        made.append(real(*args[:-1], Budget(held=left)))
        return made[-1]
    monkeypatch.setattr(matching, "_table", table)
    answers = []
    # ten words for each of eight files. With room for forty words, one word of features, and with room for seven none
    for left in (1 << 20, 16 * 40, 16 * 7):
        answers.append(matching.match(store, {"files": alike}))
    assert answers[0] == answers[1] == answers[2]
    assert made[0].words == 10 and made[1].words == 1 and made[2] is None


def test_a_table_counts_in_the_memory_of_a_request(tmp_path, monkeypatch):
    """Ten features held by five files, as bits: one word for each registered and each checked file, on both sides."""
    monkeypatch.setattr(matching, "TABLE_ROWS", 1)
    monkeypatch.setattr(matching, "_worth", lambda table: True)
    store = _world(tmp_path, [[{"sha256": f"{i + 1:064x}", "size": 500, "kind": "code", "chunks": {"s": 0, "h": FEATS}}
                               for i in range(5)]])
    got, _most, each = _held(monkeypatch, lambda: matching.match(store, _checked(4)))
    assert got[0]["evidence"]["files_matched"] == 4
    assert each == [4 * 4 * LIST, *_layer_read(15, 10, 50), *_files_read(5, stamps=1), (5 + 4) * 8, 20 * 8, 20 * 8,
                    4 * 6 + 8, -20 * 16, -4 * 3]


def test_choosing_a_tables_features_takes_little(monkeypatch):
    """A check can hold millions of features that the registry has, and few of them in several files. Choosing among
    all took 32 bytes for each, which nobody counted (tenth review). The table holds those that make most rows."""
    import tracemalloc

    n = 400_000
    held, uh = np.ones(n, dtype=np.uint16), np.arange(1, n + 1, dtype=np.uint64)
    held[::1000] = 3   # too few checked files, whatever their rows
    held[7::4000] = 5
    ucount = np.full(n, 2, dtype=np.int32)
    ucount[::1000] = 1000
    found = (uh, np.cumsum(ucount, dtype=np.int32) - ucount, ucount, np.zeros(int(ucount.sum()), dtype=np.int32))
    monkeypatch.setattr(matching, "TABLE_ROWS", 1000)
    picked = []

    def table(found, pick, nf):
        picked.append(pick.tolist())
        raise StopIteration
    monkeypatch.setattr(matching, "_Table", table)
    ucount[7] = 9
    tracemalloc.start()
    try:
        with pytest.raises(StopIteration):
            matching._table([], "chunks", found, held, np.zeros(1), np.zeros(1), Budget())
        taken = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert picked[0][0] == 7 and sorted(picked[0]) == list(range(7, n, 4000)) and taken < 2 * n, taken
    held[:] = 3
    assert matching._table([], "chunks", found, held, np.zeros(1), np.zeros(1), Budget()) is None


def test_disputes_count_in_the_memory_of_a_request(tmp_path, monkeypatch):
    """Three stamps hold two files, which another owner registered as signed-only with one key, and one of them with a
    second key too, and a file that no one else has. Contents that have such a twin are asked for once each, however
    many files have them, some at a time: asked for again for each stamp, a check against 200 releases took over a
    minute (matcher review of 0.7.8). What is kept of all of it is two keys for each registered file."""
    files = [{"sha256": f"{i:064x}", "size": 5000, "kind": "code"} for i in (1, 2)]
    signed = [{**files[0], "conditional_on": "a" * 64}, {**files[1], "conditional_on": "a" * 64},
              {**files[1], "conditional_on": "b" * 64}]
    alone = {"sha256": f"{3:064x}", "size": 5000, "kind": "code"}
    store = _world(tmp_path, [[*files, alone]] * 3 + [signed])
    monkeypatch.setattr(Database, "many", 1)
    asked, holders = [], []
    real = store.db.grouped
    monkeypatch.setattr(store.db, "grouped", lambda sql, column, ids, **k: (
        asked.append(len(ids)) if sql == matching.TWINS else None) or real(sql, column, ids, **k))
    other = store.db.one("SELECT id FROM owners WHERE name = 'p'")["id"]

    def held_alone(owners):
        holders.append(owners)
        return {other: {"b" * 64}}
    check = {"files": [*files, alone]}
    (got, _most, each), costs = _spent(monkeypatch, lambda: _held(
        monkeypatch, lambda: matching.match(store, check, alone=held_alone)))
    assert [r["contested"] for r in got] == [True] * 3 and asked == [2] and holders == [{other}]
    # asking for two contents, and three rows, each an owner and a key that say one of them
    assert costs.count(2 * matching.ASK_COST) == 1
    assert costs.count(matching.HOLDERS_COST + matching.READ_COST) == 3
    # two keys for each of the twelve files, and twelve bytes for each of the three rows until they are gone through.
    # One of them says a key that its owner holds alone. All of it comes besides what a search that asks for no
    # disputes counts
    more = [12 * 8, 12, 12, 12, matching.HELD_CLAIM, -3 * 12]
    at = next(i for i in range(len(each)) if each[i:i + 6] == more)
    plain = _held(monkeypatch, lambda: matching.match(store, check))[2]
    assert each[:at] + each[at + 6:] == plain
    rooms, room = [], Budget.room
    with monkeypatch.context() as m:
        m.setattr(Budget, "room", lambda self, size: rooms.append(size) or room(self, size))
        matching.match(store, check, alone=held_alone)
    assert 24 * 1 in rooms   # what putting those in order takes for a while
    # some of the rows at a time, since as many accounts as a registry holds can claim one file
    monkeypatch.setattr(Database, "wide", 1)
    holders.clear()
    assert [r["contested"] for r in matching.match(store, check, alone=held_alone)] == [True] * 3
    assert holders == [{other}] * 3
    monkeypatch.undo()
    monkeypatch.setattr(Database, "many", 1)
    monkeypatch.setattr(store.db, "grouped", lambda sql, column, ids, **k: (
        asked.append(len(ids)) if sql == matching.TWINS else None) or real(sql, column, ids, **k))
    # a search for conflicts does not ask, also not for each file, and one where no key is held alone finds no dispute
    asked.clear()
    said, read = [], store.db.in_batches_iter
    monkeypatch.setattr(store.db, "in_batches_iter", lambda sql, *a, **k: said.append(sql) or read(sql, *a, **k))
    assert not any(r["contested"] for r in matching.match(store, check)) and not asked
    files_read = [sql for sql in said if "AS twin" in sql]
    assert files_read and not any("t.cond_key" in sql for sql in files_read)
    assert not any(r["contested"] for r in matching.match(store, check, alone=lambda _owners: {}))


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


@pytest.mark.parametrize("shape", ["many groups", "many files", "files in dispute"])
def test_the_memory_that_a_search_takes_follows_what_it_counts(tmp_path, monkeypatch, shape):
    """The steps of a search have sizes of their own, and all else counts (matching.py BOUNDS). With the steps made
    small, whatever nobody counts shows. The last step sorted all that the groups had found at once, in three times the
    memory that counted, and only a check of 3,300 files that each match 2,048 stamps showed it (0.7.8)."""
    import tracemalloc

    for name, size in (("ROW_BUDGET", 2000), ("GROUP_COST", 4000), ("GRADE_PAIRS", 1000), ("READ_ROWS", 2000),
                       ("HOLDERS_KEPT", 5000)):
        monkeypatch.setattr(matching, name, size)
    for name in ("wide", "many"):   # and what one statement asks for, which is more on Postgres
        monkeypatch.setattr(Database, name, 900)
    n = 400 if shape == "many groups" else 12_000   # the registered files: each in its own stamp, or all in one
    feats = [[f"{(g + 1) << 40 | i:016x}" for i in range(4)] for g in range(n // 1024 + 1)]   # each 1,024 share four
    files = [{"sha256": f"{i + 1:064x}", "size": 5000, "kind": "code", "chunks": {"s": 0, "h": feats[i // 1024]}}
             for i in range(n)]
    signed = [{"sha256": f["sha256"], "size": 5000, "kind": "pe", "conditional_on": "a" * 64} for f in files]
    store = _world(tmp_path, [[f] for f in files] if shape == "many groups" else
                   [files, signed] if shape == "files in dispute" else [files])
    other = store.db.one("SELECT id FROM owners WHERE name = 'p'")["id"]
    check = {"files": [{"sha256": f"{1 << 90 | i:064x}", "size": 5000, "kind": "code",
                        "chunks": {"s": 0, "h": sum(feats, [])}} for i in range(500 if shape == "many groups" else 1)]}

    def search():
        return matching.match(store, check, budget=Budget(cost=10**12, held=10**12),
                              alone=lambda _owners: {other: {"a" * 64}})
    got, most, _each = _held(monkeypatch, search)   # what is loaded once comes before what is measured
    assert len(got) == (n if shape == "many groups" else 1) and got[0]["contested"] == (shape == "files in dispute")
    del got
    tracemalloc.start()
    try:
        search()
        taken = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert most > 2_000_000 and taken < 1.25 * most + 1_000_000, (most, taken)


@pytest.mark.parametrize("sliced", [1, 60])
def test_what_a_step_takes_for_a_while_must_fit_too(tmp_path, monkeypatch, sliced):
    """One checked file can share features with very many registered ones, and its pairs are one group. What adding
    them up takes beyond what any group may cost must fit in what the request still may hold, though it is freed."""
    store = _store(tmp_path, stamps=30)
    monkeypatch.setattr(matching, "ROW_BUDGET", sliced)
    monkeypatch.setattr(matching, "GROUP_COST", 10)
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


def test_a_request_of_one_file_fits_whatever_the_default_quotas_let_others_register():
    """The quotas count what a registry holds in features, and a file and a stamp as some too. So they bound what one
    checked file can meet, whichever way the registry is full: of files that share just enough features with it, of
    images near it, or of stamps with one such file each. Others can have registered each of those files as signed-only
    too, any number of times. A check of it stays below both bounds, and so does an upload, whose two searches can both
    find a stamp. Run in the lab (22 Dec), a check that 65,000 stamps matched took 10 s and 181 MB, and one of an image
    near 440,000 others 6 s and 210 MB. A larger quota, or a size that grows, must not end that unnoticed (matcher
    reviews of 0.7.8)."""
    from grantstamp_server.store import FILE_FEATURES, IMAGE_FEATURES, STAMP_FEATURES

    most, m = Settings().quota_features_total, matching
    least = min(n for name, n in m.LEAST.items() if name != "exact")
    row = m.READ_COST + 1
    file_cost = m.HOLDER_COST + m.FILE_COST + m.LAYER_COST + m.GRADE_COST + least * row
    file_held = least * 5 + m.HELD_PLACED + m.HELD_FILE + 25 + 16   # its rows, itself, and its pair in one layer
    stamp_cost = m.STAMP_COST + m.NAME_COST + m.ANSWER_COST
    stamp_held = m.HELD_STAMP + 14 + app_module.HELD_JUDGED
    fills = {   # what each takes of the quota, costs, and holds
        "features": (1, row, 5),
        "files": (FILE_FEATURES + least, file_cost, file_held),
        "images": (FILE_FEATURES + IMAGE_FEATURES, 4 * row + m.IMAGE_COST + file_cost,
                   m.HELD_PLACED + m.HELD_FILE + m.HELD_IMAGE + 17),
        # a file and one signed-only copy of its bytes, and what one more such copy takes. A row for each owner and key
        "files in dispute": (2 * FILE_FEATURES + least, file_cost + m.ASK_COST + m.READ_COST, file_held + 8 + 60),
        "signed-only copies": (FILE_FEATURES, m.READ_COST, 60),
        "stamps checked": (STAMP_FEATURES + FILE_FEATURES + least, stamp_cost + file_cost, stamp_held + file_held),
        # an upload whose file shares prose too: the second search finds them again
        "stamps uploaded": (STAMP_FEATURES + FILE_FEATURES + least + m.LEAST["prose"],
                            stamp_cost + m.STAMP_COST + m.NAME_COST + 2 * file_cost + m.LEAST["prose"] * row,
                            stamp_held + m.HELD_STAMP + 14 + 2 * file_held)}
    for name, (size, cost, held) in fills.items():
        n = most // size
        assert n * cost < 0.9 * m.MAX_COST and n * held < 0.85 * m.MAX_HELD, (name, n, n * cost, n * held)
    assert most // fills["stamps checked"][0] == 67_796


@pytest.mark.parametrize("pairs", [100_000, 64])
def test_a_stamp_names_each_of_hundreds_of_files_that_it_matches(tmp_path, monkeypatch, pairs):
    """By its place in the request, whichever part of a group's pairs it is graded in."""
    monkeypatch.setattr(matching, "GRADE_PAIRS", pairs)
    store = _store(tmp_path, stamps=2)
    files = _checked(700)["files"]
    for i in range(0, 700, 3):
        files[i]["chunks"] = {"s": 0, "h": OTHER}
    want = [i for i in range(700) if i % 3]
    got = matching.match(store, {"files": files})
    assert [(r["evidence"]["query_idx"], r["evidence"]["strong_idx"]) for r in got] == [(want, want)] * 2


def test_features_are_asked_for_once_each_and_in_order(tmp_path, monkeypatch):
    """Putting them in order takes 17 bytes for each that was sent, for a while, and that must fit."""
    parts = [np.array(x, dtype=np.uint64) for x in ([5, 9, 1], [], [9, 2**64 - 1, 5], [7])]
    assert matching._each_once(parts).tolist() == [1, 5, 7, 9, 2**64 - 1]
    assert matching._each_once(parts[-1:]).tolist() == [7] and matching._each_once(parts[1:2]).tolist() == []
    assert parts[0].tolist() == [5, 9, 1]   # the request's own arrays stay as they are
    store, rooms, room = _store(tmp_path), [], Budget.room
    monkeypatch.setattr(Budget, "room", lambda self, size: rooms.append(size) or room(self, size))
    assert matching.match(store, _checked(3))
    assert 17 * 3 * 15 in rooms


def test_a_stamp_found_only_by_its_marker_counts_in_the_answer(tmp_path):
    """Files can name many stamps by their markers alone, and each is a match in the answer."""
    store = _store(tmp_path, stamps=3)
    named = [r["id"] for r in store.db.query("SELECT id FROM stamps")]
    bundle = {"files": [{"sha256": "f" * 64, "size": 10, "kind": "code", "markers": named}]}
    assert len(matching.match(store, bundle, budget=Budget(held=3 * (LIST + STAMP)))) == 3
    with pytest.raises(matching.QueryError, match="matches too much"):
        matching.match(store, bundle, budget=Budget(held=3 * (LIST + STAMP) - 1))


def test_files_in_dispute_take_no_memory_that_stays(tmp_path):
    """A signed-only file with the bytes of a stamp's file disputes every copy of them that another file is. Whether
    a stamp is in dispute is one answer, however many files say so."""
    store = _store(tmp_path)
    other = store.create_owner("p", None, None, public_jwk(generate_key()))["id"]
    sid = store.create_stamp(other, "signed", "1", None, None, {"default": "ask"})
    store.add_files(sid, other, [{"sha256": f"{1:064x}", "size": 500, "kind": "code", "conditional_on": "k" * 64}])
    for alone, disputed in (({other: {"k" * 64}}, True), ({other: {"j" * 64}}, False), ({}, False)):
        few, many = Budget(), Budget()
        for n, budget in ((1, few), (9, many)):
            got = matching.match(store, _checked(n), budget=budget, alone=lambda _owners: alone)
            assert [r["contested"] for r in got] == [disputed]
        assert many.held - few.held == 8 * 3   # the eight files more that match


@pytest.mark.parametrize("sha", ["ab" * 31 + "00", "ab" * 30 + "0000", "00" * 31 + "01", "00" * 32])
def test_a_dispute_is_found_whatever_a_hash_ends_with(tmp_path, sha):
    store = _store(tmp_path)
    owners = [store.create_owner(n, None, None, public_jwk(generate_key()))["id"] for n in "pq"]
    for o, only in zip(owners, ({}, {"conditional_on": "k" * 64})):
        store.add_files(store.create_stamp(o, "s", "1", None, None, {"default": "ask"}), o, [
            {"sha256": sha, "size": 500, "kind": "code", "strings": {"s": 0, "h": sorted(FEATS + OTHER)}, **only}])
    got = matching.match(store, {"files": [{"sha256": "f" * 64, "size": 500, "kind": "code",
                                            "strings": {"s": 0, "h": sorted(FEATS + OTHER)}}]},
                         alone=lambda _owners: {owners[1]: {"k" * 64}})
    assert [(r["owner_id"], r["contested"]) for r in got] == [(owners[0], True)]


def test_a_dispute_is_read_once_for_each_owner_and_key(tmp_path):
    """Many files can be registered as signed-only with the same bytes. An owner and a key say the same for all."""
    store = _store(tmp_path)
    other = store.create_owner("p", None, None, public_jwk(generate_key()))["id"]
    ids: list[int] = []
    for k in range(3):
        sid = store.create_stamp(other, f"signed {k}", "1", None, None, {"default": "ask"})
        store.add_files(sid, other, [{"sha256": f"{1:064x}", "size": 500, "kind": "code", "conditional_on": key * 64}
                                     for key in "aab"], ids)
    rows = [(r["cond_key"][0], got.tolist()) for r, got in store.db.grouped(matching.TWINS, "f.id", np.array(ids[:1]),
                                                                            once=True)]
    assert sorted(rows) == [("a", ids[:1]), ("b", ids[:1])]
    assert matching.match(store, _checked(1), alone=lambda _owners: {other: {"b" * 64}})[0]["contested"]


def test_a_file_that_a_map_and_a_twin_dispute_is_disputed_by_both(tmp_path):
    """A check map names the key that disputes a file, beside the signed-only files that it holds itself. A copy that
    one of the two keys signed is still disputed by the other."""
    store = _store(tmp_path)
    other = store.create_owner("p", None, None, public_jwk(generate_key()))["id"]
    store.add_files(store.create_stamp(other, "signed", "1", None, None, {"default": "ask"}), other, [
        {"sha256": f"{1:064x}", "size": 500, "kind": "code", "conditional_on": "a" * 64}])
    sid = store.db.one("SELECT stamp_id FROM files WHERE cond_key IS NULL")["stamp_id"]

    def contested(signer: str | None, alone: dict) -> bool:
        entry = {**_checked(1)["files"][0], **({"signed_by": {"key": signer * 64}} if signer else {})}
        got = matching.match(store, {"files": [entry]}, alone=lambda _owners: alone)
        return next(r["contested"] for r in got if r["stamp_id"] == sid)
    holds = {other: {"a" * 64}}
    for named, want in ((None, [True, False, True]), ("b", [True, True, True]), ("a", [True, False, True])):
        store.db.execute("UPDATE files SET dispute_key = ? WHERE cond_key IS NULL", (named and named * 64,))
        assert [contested(s, holds) for s in (None, "a", "b")] == want, named
    assert [contested(s, {}) for s in (None, "a", "b")] == [True, False, True]   # the map's word alone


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
    later = {k: matching.Places(np.arange(5000, 10_000)[v.of], v.flags, v.mask) if isinstance(v, matching.Places) else v
             for k, v in {**evidence, "files_matched": 9}.items()}   # a second part of the request, by its places there
    both = matching.joined([evidence, later])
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


def test_the_key_of_a_files_own_owner_does_not_dispute_it(tmp_path):
    """Two owners registered the bytes of a file as signed-only, and one of them has a stamp of them for all copies
    too. A copy that the other owner's key signed is that owner's, so nothing about it is in dispute, whichever of the
    two registered them first."""
    exe = {"sha256": "ab" * 32, "size": 5000, "kind": "pe"}
    for names in (("own", "other"), ("other", "own")):
        store = Store(Database("sqlite:///:memory:"))
        ids = {n: store.create_owner(n, None, None, public_jwk(generate_key()))["id"] for n in ("other", "own")}
        keys = {"other": "1" * 64, "own": "2" * 64}

        def stamp(name, store=store, ids=ids, **more):
            sid = store.create_stamp(ids[name], "s", "1", None, None, {"default": "allow"})
            store.add_files(sid, ids[name], [{**exe, **more}])
            return sid
        for name in names:
            stamp(name, conditional_on=keys[name])
        mine = stamp("own")
        for signer, want in (("other", False), ("own", True), (None, True)):
            check = {**exe, **({"signed_by": {"key": keys[signer]}} if signer else {})}
            got = matching.match(store, {"files": [check]}, common_owners=9,
                                 alone=lambda _o, ids=ids: {ids[n]: {keys[n]} for n in ids})
            assert {r["stamp_id"]: r["contested"] for r in got}[mine] is want, (names, signer)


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
    """Through the registry, with its operator's settings: the check and the upload get a 413 that says what to do, and
    the upload stores nothing."""
    http, first, second = _registry(tmp_path)
    files = [{"path": "a", "kind": "code", "size": 500, "sha256": f"{1:064x}", "chunks": {"s": 0, "h": FEATS}}]
    first.register({"files": files}, title="first", version="1")
    twice = {"files": [{"path": f"c{i}", **_checked(2)["files"][i]} for i in range(2)]}
    one = Budget()
    matching.match(http.app.state.store, {"files": twice["files"][:1]}, budget=one)
    enough = one.cost + matching.ANSWER_COST   # for one file, the reading of the stamp for the answer included
    weighed = []
    with monkeypatch.context() as m:
        m.setattr(bundles, "weigh", lambda text, real=bundles.weigh: weighed.append(real(text)) or weighed[-1])
        first.check(twice)
    document = weighed[-1][0]   # what it takes to parse it, more in Python 3.10
    # by what it costs, by what it finds beside its own document, and by its document alone
    for limit, most, says in (("max_cost", enough, "costs more than"),
                              ("max_memory", document, "takes more than 0 MB"),
                              ("max_memory", document - 1, "besides its features")):
        with monkeypatch.context() as m:
            m.setattr(http.app.state.settings, limit, most)
            with pytest.raises(RegistryError) as e:
                first.check(twice)
            assert e.value.status == 413 and says in str(e.value.detail), e.value.detail
            assert "Check fewer files at a time" in str(e.value.detail)
    monkeypatch.setattr(http.app.state.settings, "max_cost", enough - 1)
    with pytest.raises(RegistryError, match="costs more than"):
        first.check({"files": twice["files"][:1]})
    monkeypatch.setattr(http.app.state.settings, "max_cost", enough)
    assert first.check({"files": twice["files"][:1]})["verdict"]["stamp"]
    monkeypatch.setattr(http.app.state.settings, "max_cost", enough // 2)
    with pytest.raises(RegistryError) as e:
        second.register(twice, title="second", version="1")
    assert e.value.status == 413 and "Send fewer files in one upload" in str(e.value.detail)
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
    assert e.value.status == 413 and "Send fewer files in one upload" in str(e.value.detail)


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
    http.app.state.store.db.execute(
        "INSERT INTO domains (owner_id, domain, challenge, method, created, verified_at) "
        "SELECT id, 'first.example', 'x', 'dns', 1, 1 FROM owners WHERE name = 'first'")
    refuse = lambda: pytest.raises(RegistryError, second.register, {"files": _same(30, 5000)}, title="u",  # noqa: E731
                                   dry_run=True)
    e, most, each = _held(monkeypatch, refuse)
    assert e.value.status == 409 and len(e.value.detail["existing"]) == 3
    # what each stamp takes until the answer is sent, and while it is read. Then what the answer says of each, and the
    # names of the first twenty files, in each of its lists of names
    assert each.count(3 * (250 + 3000)) == 1 and each.count(9000 + 80 * 30) == 3
    assert each.count(8 * sum(len(f"f{i}") for i in range(20))) == 3 * 2
    assert each.count(3 * len("first.example")) == 3   # and its owner's domain
    settings = http.app.state.settings
    monkeypatch.setattr(settings, "max_memory", most)
    assert refuse().value.status == 409
    monkeypatch.setattr(settings, "max_memory", most - 1)
    sent, real = [], second._request
    monkeypatch.setattr(second, "_request", lambda method, path, body=None, **k: sent.append(body) or real(
        method, path, body, **k))
    assert refuse().value.status == 409   # in two uploads, as the client then sends them
    with pytest.raises(RegistryError) as e:
        real("POST", "/v1/stamps", next(b for b in sent if b), sign=True)
    assert e.value.status == 413 and "Send fewer files in one upload" in str(e.value.detail)


def test_policies_that_wait_are_read_a_hundred_at_a_time(tmp_path, monkeypatch):
    """Each can take 70 KB, and thousands of stamps can wait for one."""
    store = _store(tmp_path, stamps=101)
    sids = [r["id"] for r in store.db.query("SELECT id FROM stamps ORDER BY id")]
    for sid in sids:
        store.set_pending_policy(sid, {"policy": {"default": "ask"}, "uses": {}, "kid": None, "token": None, "at": 1})
    read, real = [], store.db.query
    monkeypatch.setattr(store.db, "query", lambda *a, **k: read.append(real(*a, **k)) or read[-1])
    assert sorted(sid for sid, _asked in store.pending_policies(sids)) == sids
    assert [len(rows) for rows in read] == [100, 1]


def _others(http, first, n: int, **kw) -> list[str]:
    """Stamps of the first owner that each hold one same file, and one of their own."""
    own = [{"path": "own", "kind": "code", "size": 9, "sha256": f"{k:064x}"} for k in range(100, 100 + n)]
    return [first.register({"files": [*_same(1, 5000), e]}, title=f"t{k}", version="1", exclusive=False,
                           **kw)["stamp"]["id"] for k, e in enumerate(own, 100)]


def test_an_answer_takes_the_stamps_some_at_a_time(tmp_path, monkeypatch):
    """A check that finds seven stamps, read all at once and three at a time: the same answer, the same events and the
    same alerts. The verdict rests on the strictest stamp, wherever it stands, and the answer shows it beside the first
    five."""
    http, first, _second = _registry(tmp_path)
    sids, store = _others(http, first, 7, policy={"default": "allow"}), http.app.state.store
    store.update_policies({sids[6]: normalize_policy({"default": "deny"})})   # the strictest one is found last
    asker, seen = Client("http://testserver", generate_key(), http=http, solve_pow=True), []
    asker.create_owner("asker", "a@asker.example", "https://asker.example")
    for some in (5000, 3, 1):
        monkeypatch.setattr(app_module, "MANY", some)
        for table in ("events", "alerts"):
            store.db.execute(f"DELETE FROM {table}")
        for _ in range(2):   # the second time, each owner was told a moment ago
            got = asker.check({"files": _same(1, 5000)})
        got = {k: v for k, v in got.items() if k != "receipt"}
        events = store.db.query("SELECT stamp_id, band, decision, principal, SUM(n) AS n FROM events "
                                "GROUP BY stamp_id, band, decision, principal ORDER BY stamp_id")
        alerts = store.db.query("SELECT stamp_id, kind, detail FROM alerts ORDER BY stamp_id")
        seen.append((got, events, alerts))
    assert seen[0] == seen[1] == seen[2]
    got, events, alerts = seen[0]
    assert got["matches_total"] == 7 and [m["stamp"]["id"] for m in got["matches"]] == [*sids[:5], sids[6]]
    assert got["verdict"]["stamp"] == sids[6]
    assert [e["n"] for e in events] == [2] * 7 and sorted(a["stamp_id"] for a in alerts) == sorted(sids)


def test_of_many_stamps_only_those_an_answer_shows_are_read_whole(tmp_path, monkeypatch):
    """An owner's texts can take 60 KB a stamp. Of few stamps they come in the same read. Of many, those that decide
    nothing are read for the stamps that the answer describes, and they are there."""
    http, first, _second = _registry(tmp_path)
    sids = _others(http, first, 4, policy={"default": "allow", "message": "ask us first"})
    read, real = [], http.app.state.store.stamps_of

    def stamps_of(ids, whole=False):
        ids = list(ids)
        read.append((whole, len(ids)))
        return real(ids, whole=whole)
    monkeypatch.setattr(http.app.state.store, "stamps_of", stamps_of)
    anyone = make_client({"http": http})
    for most, want in ((20, [(True, 4)]), (3, [(False, 4), (True, 4)])):
        monkeypatch.setattr(app_module, "MAX_WHOLE", most)
        read.clear()
        got = anyone.check({"files": _same(1, 5000)})
        assert http.app.state.alerts.idle()   # the sender reads the titles of stamps whose owners have a webhook
        assert [x for x in read if x[1]] == want
        assert [m["stamp"]["id"] for m in got["matches"]] == sids
        assert all(m["policy"]["message"] == "ask us first" for m in got["matches"])


def test_an_upload_lists_the_first_stamps_and_tells_every_owner(tmp_path, monkeypatch):
    """An answer describes the first stamps of each kind, and says how many there are. All of them count: every owner
    is told, one that conflicts refuses even when it is not among the first, and a policy waits for all of them."""
    http, first, second = _registry(tmp_path)
    sids = _others(http, first, 5)
    monkeypatch.setattr(app_module, "MAX_SHOWN", 2)
    said = second.register({"files": _same(1, 5000)}, title="u", version="1", exclusive=False, dry_run=True)
    assert [x["stamp"] for x in said["co_owners"]] == sids[:2] and said["co_owners_total"] == 5
    assert "overlaps_total" not in said
    mine = second.register({"files": _same(1, 5000)}, title="u", version="1", exclusive=False)["stamp"]["id"]
    told = {a["stamp_id"] for a in first.alerts()["alerts"] if a["kind"] == "co-owner"}
    assert told == set(sids)
    waits = second.set_policy(mine, {"default": "deny"})
    assert [x["stamp"] for x in waits["waiting_for"]] == sids[:2] and waits["waiting_for_total"] == 5
    assert {a["stamp_id"] for a in first.alerts()["alerts"] if a["kind"] == "policy-proposed"} == set(sids)
    # one that conflicts, found last: named apart from the first ones, which do not
    http.app.state.store.update_policies({sids[4]: normalize_policy({"default": "deny"})})
    with pytest.raises(RegistryError) as e:
        second.register({"files": [*_same(1, 5000), {"path": "x", "sha256": "e" * 64, "size": 7}]}, title="v",
                        version="1", exclusive=False)
    assert e.value.status == 409 and e.value.detail["existing_total"] == 5
    assert [(x["stamp"], bool(x["conflict"])) for x in e.value.detail["existing"]] == [
        (sids[0], False), (sids[1], False), (sids[4], True)]
    refusal = jws_decode_unverified(e.value.detail["refusal"])[1]
    assert [x["stamp"] for x in refusal["earlier"]] == [sids[4]] and "earlier_total" not in refusal
    http.app.state.store.update_policies({s: normalize_policy({"default": "deny"}) for s in sids})
    with pytest.raises(RegistryError) as e:
        second.register({"files": [*_same(1, 5000), {"path": "x", "sha256": "e" * 64, "size": 7}]}, title="v",
                        version="1", exclusive=False)
    refusal = jws_decode_unverified(e.value.detail["refusal"])[1]
    assert [x["stamp"] for x in refusal["earlier"]] == sids[:2] and refusal["earlier_total"] == 5
    http.app.state.store.update_policies({s: normalize_policy({}) for s in sids})
    # stamps that match with no file a copy are another kind
    near = {"files": [{**_same(1, 5000)[0], "sha256": "d" * 64}]}
    said = second.register(near, title="w", version="1", dry_run=True)
    assert len(said["overlaps"]) == 2 and said["overlaps_total"] == 5 and said["co_owners"] == []


def test_a_request_tells_an_owner_of_some_of_its_stamps(tmp_path, monkeypatch):
    """An owner can have thousands of stamps that hold one file. A check of it, an upload and a change of policy each
    wrote a row for every one of them. Now each owner hears of the first ones, and every owner hears (0.7.8)."""
    http, first, second = _registry(tmp_path)
    third = Client("http://testserver", generate_key(), http=http, solve_pow=True)
    third.create_owner("third", "a@third.example", "https://third.example")
    monkeypatch.setattr(app_module, "MAX_TOLD", 2)
    sids = _others(http, first, 4)
    theirs = _others(http, third, 1)
    store = http.app.state.store

    def told(kind):
        rows = store.db.query("SELECT stamp_id FROM alerts WHERE kind = ?", (kind,))
        return {r["stamp_id"] for r in rows}
    store.db.execute("DELETE FROM alerts")
    assert make_client({"http": http}).check({"files": _same(1, 5000)})["matches_total"] == 5
    events = {r["stamp_id"] for r in store.db.query("SELECT stamp_id FROM events")}
    assert events == told("match") == {*sids[:2], *theirs}
    mine = second.register({"files": _same(1, 5000)}, title="u", version="1", exclusive=False)
    assert len(mine["co_owners"]) == 5 and told("co-owner") == {*sids[:2], *theirs}
    waits = second.set_policy(mine["stamp"]["id"], {"default": "deny"})
    assert len(waits["waiting_for"]) == 5 and told("policy-proposed") == {*sids[:2], *theirs}


def test_the_first_of_every_owner_is_told_before_the_second_of_any(monkeypatch):
    """One request tells an owner of a hundred stamps at most, and all owners of 2,000. A check can find 67,000 stamps
    of many owners, and wrote an event and an alert for each, which are kept for months (matcher review of 0.7.8)."""
    monkeypatch.setattr(app_module, "MAX_TOLD", 3)
    found = [(o, i) for i, o in enumerate("aaaabaaccb")]
    for most, places in ((100, [0, 1, 2, 4, 7, 8, 9]), (6, [0, 1, 4, 7, 8, 9]), (5, [0, 1, 4, 7, 8]), (3, [0, 4, 7]),
                         (2, [0, 4])):
        monkeypatch.setattr(app_module, "TOLD_IN_ALL", most)
        assert [i for _o, i in app_module.to_tell(iter(found), lambda x: x[0])] == places, most


def test_an_answer_about_many_stamps_takes_few_statements(tmp_path, monkeypatch):
    """The hosted registry's database is a round trip of some 57 ms away. A check read the stamps it found a thousand
    at a time, their owners again each time, and then asked for the alerts that it had just written (matcher review of
    0.7.8). Now a check and an upload take as many statements for sixty stamps as for thirty."""
    counts = []
    for n in (30, 60):
        (tmp_path / str(n)).mkdir()
        http, _first, second = _registry(tmp_path / str(n))
        store, asked = http.app.state.store, []
        oid = store.db.one("SELECT id FROM owners WHERE name = 'first'")["id"]
        for k in range(n):
            sid = store.create_stamp(oid, f"t{k}", "1", None, None, normalize_policy({}), exclusive=False)
            store.add_files(sid, oid, _same(1, 5000))
        anyone = Client("http://testserver", generate_key(), http=http, solve_pow=True)
        anyone.create_owner("anyone", "a@anyone.example", "https://anyone.example")
        real = store.db._raw_execute
        monkeypatch.setattr(store.db, "_raw_execute",
                            lambda sql, *a, _r=real, _s=asked, **k: _s.append(sql) or _r(sql, *a, **k))
        for run in (lambda: anyone.check({"files": _same(1, 5000)}),
                    lambda: second.register({"files": _same(1, 5000)}, title="u", version="1", exclusive=False)):
            asked.clear()
            run()
            http.app.state.alerts.idle(10)
            counts.append(sum("alerts" not in sql or "INSERT" in sql for sql in asked))
    assert counts[0] == counts[2] and counts[1] == counts[3], counts


def _later_answer(monkeypatch, client, files, **kw):
    """What the registry says about the second of two uploads of these files, one each."""
    answers, real = [], client._request
    with monkeypatch.context() as m:
        m.setattr("grantstamp.client.UPLOAD_MAX_FILES", 1)
        m.setattr(client, "_request", lambda method, path, *a, **k: answers.append(
            (path, json.loads(json.dumps(got := real(method, path, *a, **k))))) or got)
        client.register({"files": files}, version="1", exclusive=False, **kw)
    return next(got for path, got in answers if path.endswith("/files"))


def test_a_co_owner_that_a_marker_found_stays_one_in_a_later_upload(tmp_path, monkeypatch):
    """A file that carries a stamp's marker makes a co-owner, though the two stamps hold no file in common. What the
    earlier upload told its owner says so."""
    _http, first, second = _registry(tmp_path)
    near = {"kind": "code", "size": 5000, "chunks": {"s": 0, "h": FEATS}}
    sid = first.register({"files": [{**near, "path": "n", "sha256": f"{900:064x}"}]}, title="t", version="1",
                         exclusive=False)["stamp"]["id"]
    later = _later_answer(monkeypatch, second, [{**near, "path": "k", "sha256": f"{901:064x}", "markers": [sid]},
                                                {**near, "path": "m", "sha256": f"{902:064x}"}], title="u")
    assert [x["stamp"] for x in later["co_owners"]] == [sid] and later["overlaps"] == []


def test_a_stamp_that_no_upload_found_is_no_co_owner_in_a_later_one(tmp_path, monkeypatch):
    """A file counts for the first two owners who hold it, so no upload of it finds the third. Nor is a stamp found
    that was suspended when it came. A later upload that matches such a stamp's own files, with no copy, says so, as in
    0.7.7 (eleventh review of 0.7.8)."""
    shared = {"path": "s", "kind": "code", "size": 5000, "sha256": f"{1:064x}"}

    def near(k, h=FEATS):
        return {"path": f"n{k}", "kind": "code", "size": 5000, "sha256": f"{900 + k:064x}", "chunks": {"s": 0, "h": h}}
    http, first, second = _registry(tmp_path)
    store, owners = http.app.state.store, [first]
    for n in ("other", "third"):
        owners.append(Client("http://testserver", generate_key(), http=http, solve_pow=True))
        owners[-1].create_owner(n, f"a@{n}.example", f"https://{n}.example")
    sids = [c.register({"files": [shared, near(k, FEATS if k == 2 else [])]}, title=f"t{k}", version="1",
                       exclusive=False)["stamp"]["id"] for k, c in enumerate(owners)]
    later = _later_answer(monkeypatch, second, [shared, near(99)], title="u")
    assert later["co_owners"] == [] and [(x["stamp"], x["via"]) for x in later["overlaps"]] == [(sids[2], "similar")]
    kinds = "SELECT kind FROM alerts WHERE stamp_id = ? AND kind IN ('co-owner', 'overlap')"
    assert [r["kind"] for r in store.db.query(kinds, (sids[2],))] == ["overlap"]

    (tmp_path / "other").mkdir()
    http, first, second = _registry(tmp_path / "other")
    store = http.app.state.store
    sid = first.register({"files": [shared, near(1)]}, title="t", version="1")["stamp"]["id"]
    store.set_stamp_status(sid, "suspended", cause={"by": "operator"})
    mine = second.register({"files": [shared]}, title="u", version="1", exclusive=False)["stamp"]["id"]
    store.set_stamp_status(sid, "active", cause={"by": "operator"})
    later = second._request("POST", f"/v1/stamps/{mine}/files", {"files": [near(99)]}, sign=True)
    assert later["co_owners"] == [] and [(x["stamp"], x["via"]) for x in later["overlaps"]] == [(sid, "similar")]


def test_a_registration_that_is_refused_halfway_names_its_stamp(tmp_path, monkeypatch, capsys):
    """A folder can need several uploads. Where a later one is refused, the stamp holds what came before it, and is
    public. The command said only that it was refused."""
    http, first, _second = _registry(tmp_path)
    monkeypatch.setattr("grantstamp.client.UPLOAD_MAX_FILES", 2)
    files = [{"path": f"f{i}", "kind": "code", "size": 5000, "sha256": f"{i + 1:064x}"} for i in range(5)]
    real, sent = Client._request, []

    def request(self, method, path, *a, **k):
        sent.append(path)
        if path.endswith("/files") and sum(p.endswith("/files") for p in sent) == 2:
            raise RegistryError(403, {"error": "fair-use limit reached"})
        return real(self, method, path, *a, **k)
    monkeypatch.setattr(Client, "_request", request)
    with pytest.raises(RegistryError) as e:
        first.register({"files": files}, title="t", version="1")
    (sid,) = [r["id"] for r in http.app.state.store.db.query("SELECT id FROM stamps")]
    assert e.value.part == (sid, 4, 5)
    with pytest.raises(RegistryError) as e:   # nothing was stored
        monkeypatch.setattr(Client, "_request", lambda *a, **k: (_ for _ in ()).throw(RegistryError(403, "no")))
        first.register({"files": files}, title="t", version="1")
    assert e.value.part is None
    # and the command says how to take it back
    from grantstamp import cli
    from grantstamp import client as client_mod
    monkeypatch.setattr(Client, "_request", real)
    monkeypatch.setattr(client_mod, "Client", lambda base, key=None, **kw: Client(base, key, http=http, solve_pow=True))
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    cli.main(["keygen"])
    cli.main(["--registry", "http://testserver", "owner", "create", "--name", "Beta", "--contact", "b@beta.example",
              "--accept-terms"])
    folder = tmp_path / "folder"
    folder.mkdir()
    for i in range(5):
        (folder / f"{i}.txt").write_text(f"text {i}")
    sent.clear()
    monkeypatch.setattr(Client, "_request", request)
    with pytest.raises((RegistryError, SystemExit)):
        cli.main(["--registry", "http://testserver", "register", str(folder), "--title", "t", "--yes"])
    said = capsys.readouterr().err
    sid = http.app.state.store.db.query("SELECT id FROM stamps ORDER BY seq")[-1]["id"]
    assert f"stamp {sid} holds the first 4 of 5 files" in said and f"grantstamp withdraw {sid}" in said


def test_a_registration_goes_on_when_the_registry_restarts_between_its_uploads(tmp_path, monkeypatch, capsys):
    """A deploy or a restart between two uploads left a public part of a stamp, and a traceback that named no stamp
    (thirteenth review). An upload that never reached the registry is sent again, for up to a minute. So is one whose
    answer was lost, where the registry stores an upload sent again once. Elsewhere it may be stored, and would be
    stored twice, so the command stops and names the stamp."""
    from collections import Counter

    import httpx

    from grantstamp import claims
    from grantstamp import client as client_mod
    from grantstamp.util import digest_json
    many = 10**6   # no rate in the way: an upload refused for its rate is sent again too, and stored nothing
    http, first, _second = _registry(tmp_path, limits={k: many for k in ("anonymous", "registered", "trusted",
                                                                         "owner", "dispute", "change", "log")})
    monkeypatch.setattr("grantstamp.client.UPLOAD_MAX_FILES", 2)
    files = [{"path": f"f{i}", "kind": "code", "size": 5000, "sha256": f"{i + 1:064x}"} for i in range(5)]
    real, supports, sent, slept = Client._request, Client.supports, [], []
    first.sleep = slept.append

    def restarts(times, error, each=False):   # the first times of the later uploads, or of each of them
        tries: Counter[str] = Counter()

        def request(self, method, path, body=None, *a, **k):
            sent.append(path)
            if path.endswith("/files"):
                key = json.dumps(body["files"], sort_keys=True) if each else ""
                tries[key] += 1
                if tries[key] <= times:
                    if error is not httpx.ConnectError:   # it went in, and its answer was lost
                        real(self, method, path, body, *a, **k)
                    raise error("the registry went away") if error is not RegistryError else error(502, "bad gateway")
            return real(self, method, path, body, *a, **k)
        monkeypatch.setattr(Client, "_request", request)

    def older(yes):   # a registry that does not store an upload sent again once
        monkeypatch.setattr(Client, "supports", (lambda self, f: f != client_mod.UPLOADS_ONCE and supports(self, f))
                            if yes else supports)

    def stamps():
        return {r["id"]: int(r["files"]) for r in http.app.state.store.db.query("SELECT id, files FROM stamps")}

    def files_of(sid):
        return sorted(r["sha256"] for r in http.app.state.store.db.query("SELECT sha256 FROM files WHERE stamp_id = ?",
                                                                          (sid,)))
    restarts(3, httpx.ConnectError)
    res = first.register({"files": files}, title="t", version="1")
    assert stamps()[res["stamp"]["id"]] == 5 and res["stored"]["files"] == 5
    assert slept == [client_mod.GONE_WAIT] * 3
    restarts(client_mod.GONE_TRIES - 2, httpx.ConnectError, each=True)   # each upload waits as long
    again = first.register({"files": files}, title="t2", version="1")
    assert stamps()[again["stamp"]["id"]] == 5 and len(slept) == 3 + 2 * (client_mod.GONE_TRIES - 2)
    first.withdraw(again["stamp"]["id"])
    known = set(stamps())
    restarts(client_mod.GONE_TRIES + 1, httpx.ConnectError)   # it does not come back
    with pytest.raises(httpx.ConnectError) as e:
        first.register({"files": files}, title="u", version="1")
    (sid,) = set(stamps()) - known
    assert e.value.part == (sid, 2, 5) and e.value.maybe == 0 and stamps()[sid] == 2
    # an answer lost on the way: sent again, and stored once
    for error in (httpx.ReadError, RegistryError):
        known, sent[:] = set(stamps()), []
        restarts(1, error)
        got = first.register({"files": files}, title="w", version="1")
        (sid,) = set(stamps()) - known
        assert files_of(sid) == sorted(f["sha256"] for f in files) and got["repeated"] == 1
        assert sum(p.endswith("/files") for p in sent) == 3 and got["stored"]["files"] == 5
    def upload(part):   # as a registry sees it
        body = {"files": part, "recipes": None}
        claim = first._claim("files", stamp=sid, files=claims.files_digest(part), n=len(part), sent=digest_json(body))
        return first._request("POST", f"/v1/stamps/{sid}/files", {**body, "claim": claim}, sign=True)
    for repeated in (False, True):                              # the second is stored as nothing
        said = upload(files[:1])
        assert said.get("repeated", False) is repeated and said["stored"]["files"] == 1 and stamps()[sid] == 6
    http.app.state.store.db.execute("UPDATE files SET third_party = 1 WHERE sha256 = ?", (files[0]["sha256"],))
    assert upload(files[:1])["third_party"] == 1                # how many carry no claim, also when sent again (0.7.9)
    http.app.state.store.db.execute("UPDATE files SET third_party = NULL WHERE sha256 = ?", (files[0]["sha256"],))
    assert upload(files[:1])["third_party"] == 0
    monkeypatch.setattr(app_module, "REPEATS_SEEN", 1)          # only the stamp's newest are read (fourteenth)
    upload(files[1:2])
    assert not upload(files[:1]).get("repeated") and stamps()[sid] == 8
    assert upload(files[:1]).get("repeated") is True and stamps()[sid] == 8   # the newest, not the oldest
    monkeypatch.setattr(app_module, "REPEATS_SEEN", 8)
    store, looked = http.app.state.store, []
    newest = store.files_claims

    def late(stamp, most):   # as when another process stores it between the two looks
        looked.append(stamp)
        return [] if len(looked) == 1 else newest(stamp, most)
    monkeypatch.setattr(store, "files_claims", late)
    assert upload(files[:1]).get("repeated") is True and len(looked) == 2 and stamps()[sid] == 8
    monkeypatch.setattr(store, "files_claims", newest)
    # where the registry does not say that it stores one once, an answer lost on the way stops it
    older(True)
    known, sent[:] = set(stamps()), []
    restarts(1, httpx.ReadError)
    with pytest.raises(httpx.ReadError) as e:
        first.register({"files": files}, title="v", version="1")
    (sid,) = set(stamps()) - known
    assert e.value.part == (sid, 2, 5) and e.value.maybe == 2 and stamps()[sid] == 4   # not sent twice
    assert sum(p.endswith("/files") for p in sent) == 1
    # and the command says which, with no traceback
    from grantstamp import cli
    monkeypatch.setattr(Client, "_request", real)
    monkeypatch.setattr(client_mod, "Client", lambda base, key=None, **kw: Client(base, key, http=http, solve_pow=True))
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    cli.main(["keygen"])
    cli.main(["--registry", "http://testserver", "owner", "create", "--name", "Beta", "--contact", "b@beta.example",
              "--accept-terms"])
    folder = tmp_path / "folder"
    folder.mkdir()
    for i in range(5):
        (folder / f"{i}.txt").write_text(f"text {i}")
    older(False)
    monkeypatch.setattr(client_mod, "GONE_WAIT", 0)
    restarts(1, httpx.ReadError)                              # one that stores an upload once
    cli.main(["--registry", "http://testserver", "register", str(folder), "--title", "t", "--yes"])
    assert "the registry had stored 1 of the uploads when their answers were lost" in capsys.readouterr().out
    older(True)
    for error, shown in ((httpx.ReadError, "holds the first 2 of 5 files, or the first 4 if the registry stored"),
                         (httpx.ConnectError, "holds the first 2 of 5 files. The registry could not be reached")):
        sent.clear()
        monkeypatch.setattr(client_mod, "GONE_TRIES", 0)
        restarts(1, error)
        with pytest.raises(SystemExit) as e:
            cli.main(["--registry", "http://testserver", "register", str(folder), "--title", "t", "--yes"])
        said = capsys.readouterr().err
        sid = http.app.state.store.db.query("SELECT id FROM stamps ORDER BY seq")[-1]["id"]
        assert f"stamp {sid} {shown}" in said and f"grantstamp withdraw {sid}" in said, said
        assert "could not be reached, or its answer was lost" in str(e.value) and "Traceback" not in said
    # the answer to the first upload lost: the stamp's name is not known, so where to find it is said

    def first_lost(error):
        def request(self, method, path, body=None, *a, **k):
            got = real(self, method, path, body, *a, **k)
            if path == "/v1/stamps" and method == "POST" and not body.get("dry_run"):
                raise error
            return got
        monkeypatch.setattr(Client, "_request", request)
    for error in (httpx.RemoteProtocolError("the registry went away"), RegistryError(524, "a timeout occurred")):
        first_lost(error)                                        # a gateway's timeout too (fourteenth review)
        with pytest.raises(SystemExit):
            cli.main(["--registry", "http://testserver", "register", str(folder), "--title", "t", "--yes"])
        assert "`grantstamp owner show` lists your stamps" in capsys.readouterr().err
    # a registry that rests stores nothing, and says so: no upload of it may be stored (fifteenth review)
    resting = RegistryError(503, "the registry rests", resting=int(time.time()) + 3600)
    assert not client_mod._lost(resting)
    known = set(stamps())

    def rests(self, method, path, body=None, *a, **k):
        if path == "/v1/stamps" and method == "POST" and not body.get("dry_run"):
            raise resting
        return real(self, method, path, body, *a, **k)
    monkeypatch.setattr(Client, "_request", rests)
    with pytest.raises(SystemExit) as e:
        cli.main(["--registry", "http://testserver", "register", str(folder), "--title", "t", "--yes"])
    said = capsys.readouterr().err
    assert "owner show" not in said and "Nothing was done" in said and set(stamps()) == known
    assert e.value.code == cli.RESTING
    # one that begins to rest after the first upload: a part is stored, so a job must not run it again as it is

    def rests_later(self, method, path, body=None, *a, **k):
        if path.endswith("/files"):
            raise resting
        return real(self, method, path, body, *a, **k)
    monkeypatch.setattr(Client, "_request", rests_later)
    with pytest.raises(SystemExit) as e:
        cli.main(["--registry", "http://testserver", "register", str(folder), "--title", "t", "--yes"])
    said = capsys.readouterr().err
    assert "ONLY A PART IS REGISTERED" in said and "Nothing was done" not in said and e.value.code == 1, said
    # all of it is stored, and the stamp cannot be read back: the command says so, and keeps what it knows

    def unread(self, method, path, body=None, *a, **k):
        if method == "GET" and path.startswith("/v1/stamps/stamp_"):
            raise RegistryError(502, "bad gateway")
        return real(self, method, path, body, *a, **k)
    monkeypatch.setattr(Client, "_request", unread)
    cli.main(["--registry", "http://testserver", "register", str(folder), "--title", "unread", "--yes"])
    said = capsys.readouterr().out
    sid = http.app.state.store.db.query("SELECT id FROM stamps ORDER BY seq")[-1]["id"]
    assert f"registered stamp {sid}  (5 files" in said and "could not be read back after its last upload" in said
    assert (tmp_path / "home" / "receipts" / f"{sid}.jws").exists() and stamps()[sid] == 5
    for error in (RegistryError(404, "no such stamp"), RegistryError(429, "too many"), httpx.ConnectError("gone"),
                  "<html>a portal's page, answered with 200</html>", {"portal": "JSON, answered with 200"}):
        def unread_so(self, method, path, body=None, *a, error=error, **k):
            if method == "GET" and path.startswith("/v1/stamps/stamp_"):
                if not isinstance(error, Exception):
                    return error
                raise error
            return real(self, method, path, body, *a, **k)
        monkeypatch.setattr(Client, "_request", unread_so)
        cli.main(["--registry", "http://testserver", "register", str(folder), "--title", "unread", "--yes"])
        said = capsys.readouterr().out
        sid = http.app.state.store.db.query("SELECT id FROM stamps ORDER BY seq")[-1]["id"]
        assert f"registered stamp {sid}  (5 files" in said and "could not be read back" in said, error
        assert (tmp_path / "home" / "receipts" / f"{sid}.jws").exists() and stamps()[sid] == 5
    monkeypatch.setattr(client_mod, "GONE_TRIES", 2)          # and one whose answer was lost is read again
    reads = []

    def once(self, method, path, body=None, *a, **k):
        if method == "GET" and path.startswith("/v1/stamps/stamp_"):
            reads.append(path)
            if len(reads) == 1:
                raise RegistryError(502, "bad gateway")
        return real(self, method, path, body, *a, **k)
    monkeypatch.setattr(Client, "_request", once)
    cli.main(["--registry", "http://testserver", "register", str(folder), "--title", "read", "--yes"])
    said = capsys.readouterr().out
    assert len(reads) == 2 and "registered stamp" in said and "could not be read back" not in said


def test_a_later_upload_knows_the_co_owners_that_an_earlier_one_told_nothing(tmp_path, monkeypatch):
    """A stamp that shares a file with an earlier upload is a co-owner in the answer about a later one, as if both had
    come in one. The registry read that from the alerts, and one upload now tells an owner of some stamps only, so the
    others came back as stamps that are merely similar (matcher review of 0.7.8). The later upload tells the owner of
    some that the earlier one left out: an owner of very many stamps never heard of the rest (tenth review)."""
    monkeypatch.setattr(app_module, "MAX_TOLD", 2)
    http, first, second = _registry(tmp_path)
    shared = {"path": "s", "kind": "code", "size": 5000, "sha256": f"{1:064x}"}
    near = {"kind": "code", "size": 5000, "chunks": {"s": 0, "h": FEATS}}
    sids = [first.register({"files": [shared, {**near, "path": "n", "sha256": f"{900 + k:064x}"}]}, title=f"t{k}",
                           version="1", exclusive=False)["stamp"]["id"] for k in range(5)]
    only = first.register({"files": [{**near, "path": "n", "sha256": f"{990:064x}"}]}, title="near", version="1",
                          exclusive=False)["stamp"]["id"]
    later = _later_answer(monkeypatch, second, [shared, {**near, "path": "m", "sha256": f"{999:064x}"}], title="u")
    assert [x["stamp"] for x in later["co_owners"]] == sids and all("via" not in x for x in later["co_owners"])
    assert [(x["stamp"], x["via"]) for x in later["overlaps"]] == [(only, "similar")]
    rows = http.app.state.store.db.query("SELECT stamp_id, kind FROM alerts WHERE kind IN ('co-owner', 'overlap')")
    assert sorted((r["stamp_id"], r["kind"]) for r in rows) == sorted([(s, "co-owner") for s in sids[:4]])


def test_a_stamp_that_copied_a_file_later_is_similar_to_an_upload_that_does_not_hold_it(tmp_path):
    """Its owner came after, and was told then that they share a file. An answer about a later upload to the first
    stamp says what that upload has in common with the other, as it did in 0.7.7 (tenth review)."""
    _http, first, second = _registry(tmp_path)
    shared = {"path": "s", "kind": "code", "size": 5000, "sha256": f"{1:064x}"}
    near = {"kind": "code", "size": 5000, "chunks": {"s": 0, "h": FEATS}}
    sid = first.register({"files": [shared]}, title="t", version="1", exclusive=False)["stamp"]["id"]
    got = second.register({"files": [shared, {**near, "path": "n", "sha256": f"{2:064x}"}]}, title="u", version="1",
                          exclusive=False)
    assert [x["stamp"] for x in got["co_owners"]] == [sid]
    later = first._request("POST", f"/v1/stamps/{sid}/files", {"files": [
        {**near, "path": "m", "sha256": f"{3:064x}"}]}, sign=True)
    assert later["co_owners"] == []
    assert [(x["stamp"], x["via"]) for x in later["overlaps"]] == [(got["stamp"]["id"], "similar")]


def test_a_stamp_shares_with_others_only_what_can_be_a_copy(tmp_path):
    """Files under 1 KiB, third-party files and signed-only ones make no one a co-owner. A content that many files of a
    stamp hold is looked up once. A stamp that came after them shares nothing in this sense: no upload of theirs found
    it, and its owner was told of them (tenth review)."""
    store = Store(Database(f"sqlite:///{tmp_path}/r.db"))
    a, b = (store.create_owner(n, None, None, public_jwk(generate_key()))["id"] for n in "ab")
    whole = {"sha256": "ab" * 32, "size": 5000, "kind": "code"}
    odd = {"small": {**whole, "size": 1023}, "third": {**whole, "third_party": True},
           "signed": {**whole, "conditional_on": "c" * 64}, "other": {**whole, "sha256": "cd" * 32}}

    def stamp(owner, *files):
        sid = store.create_stamp(owner, "s", "1", None, None, {"default": "ask"})
        store.add_files(sid, owner, list(files))
        return sid
    copy, theirs = stamp(b, whole, whole), {name: stamp(b, f) for name, f in odd.items()}
    mine = stamp(a, *[whole] * 5)
    after = stamp(b, whole)
    assert store.shares_with(mine, [*theirs.values(), copy, after, "stamp_none"]) == {copy}
    store.add_files(mine, a, [whole])   # another upload with those bytes found both
    assert store.shares_with(mine, [copy, after]) == {copy, after}
    assert store.shares_with(mine, []) == set()
    for name, f in odd.items():
        assert store.shares_with(stamp(a, f), [copy]) == set(), name


def test_the_contents_a_stamp_shares_come_once_each_in_its_own_order(tmp_path):
    """What a change of policy searches with: the stamp's contents that other owners hold too. A stamp of 100,000
    copies of one file made its owner's change of policy take 40 seconds, and one of 210,000 files could never change
    it (matcher review of 0.7.8)."""
    store = Store(Database(f"sqlite:///{tmp_path}/r.db"))
    a, b = (store.create_owner(n, None, None, public_jwk(generate_key()))["id"] for n in "ab")

    def file(n, **more):
        return {"sha256": hashlib.sha256(b"%d" % n).hexdigest(), "size": 5000 + n, "kind": "code", **more}
    key, small = {"conditional_on": "c" * 64}, {"size": 1000}
    sid = store.create_stamp(a, "s", "1", None, None, {"default": "ask"})
    store.add_files(sid, a, [file(9), file(1), file(9), file(2, **key), file(3), file(2), file(4, **small), file(5),
                             file(6, third_party=True), file(7), file(1, size=2000)])
    other = store.create_stamp(b, "s", "1", None, None, {"default": "ask"})
    store.add_files(other, b, [file(n) for n in (1, 2, 4, 6, 9)] + [file(5, **small), file(7, third_party=True)])
    own = store.create_stamp(a, "s", "2", None, None, {"default": "ask"})
    store.add_files(own, a, [file(3)])   # the owner's own other stamp, which is no one else's
    signed = {k: {"key": "c" * 64} for k in ("signed_by", "signed_reported")}
    want = [{"sha256": f["sha256"], "size": f["size"], **(signed if "conditional_on" in f else {})}
            for f in (file(9), file(1), file(2, **key), file(2))]
    for files in (0, 20_000, 500_000):   # in one part, in two, in many
        got = store.shared_contents(sid, a, files)
        assert list(got) == want == got[:] and len(got) == 4 and got[1:3] == want[1:3] and got[-1] == want[-1]
        assert got.place.tolist() == [0, 1, 3, 5]
        assert got.digest() == bundles.digest({"files": want})
    assert list(store.shared_contents(sid, b, 1))[0] == want[0]   # as if it were the other's: then all are shared
    none = store.shared_contents(own, a, 1)
    assert len(none) == 0 and not none and none.digest() == bundles.digest({"files": []})


def test_a_policy_change_searches_with_what_the_stamp_shares(tmp_path, monkeypatch):
    """The contents that a change of policy asks about count in its memory, and files that no one else holds take none.
    A change that is refused names the stamps that share them, and signs what it asked about."""
    http, first, second = _registry(tmp_path)
    own = [{"path": f"own{i}", "kind": "code", "size": 5000, "sha256": f"{700 + i:064x}"} for i in range(9)]
    many = own[:2] + _same(5, 5000) + [{**f, "path": f"{f['path']}b"} for f in _same(3, 5000)] + own[2:]
    sid = first.register({"files": many}, title="t", version="1", exclusive=False)["stamp"]["id"]
    searched, real = [], app_module.match
    monkeypatch.setattr(app_module, "match", lambda store, bundle, **k: searched.append(
        [f["sha256"] for f in bundle["files"]]) or real(store, bundle, **k))
    settings = http.app.state.settings
    monkeypatch.setattr(settings, "max_memory", 0)
    assert first.set_policy(sid, {"preset": "standard"})["stamp"] and not searched   # no one shares anything with it
    monkeypatch.setattr(settings, "max_memory", 128 << 20)
    theirs = second.register({"files": _same(5, 5000)}, title="u", version="1", exclusive=False,
                             policy={"preset": "standard"})["stamp"]["id"]
    searched.clear()
    monkeypatch.setattr(settings, "max_memory", 5 * app_module.HELD_OWN - 1)
    with pytest.raises(RegistryError) as e:
        first.set_policy(sid, {"preset": "open"})
    assert e.value.status == 400 and "Only the registry's operator can raise this limit" in str(e.value.detail)
    monkeypatch.setattr(settings, "max_memory", 128 << 20)
    waits = first.set_policy(sid, {"preset": "open"})
    assert searched == [[f["sha256"] for f in _same(5)]] and [x["stamp"] for x in waits["waiting_for"]] == [theirs]
    http.app.state.store.db.execute("UPDATE stamps SET exclusive = 1 WHERE id = ?", (theirs,))
    with pytest.raises(RegistryError) as e:
        first.set_policy(sid, {"preset": "open"})
    (x,), refusal = e.value.detail["existing"], jws_decode_unverified(e.value.detail["refusal"])[1]
    assert x["stamp"] == theirs and x["matched_idx"] == x["copy_idx"] == [2, 3, 4, 5, 6]
    assert x["matched_files"] == [f"file {i}" for i in range(3, 8)]   # by its place in the stamp, each content once
    assert refusal["files_digest"] == "sha256:" + bundles.digest(
        {"files": [{"sha256": f["sha256"], "size": 5000} for f in _same(5)]})


def test_the_policy_of_a_stamp_with_signed_only_files_can_change(tmp_path):
    """The search for a change of policy finds what those files count for, as an upload's does. An upload's files keep
    it, to be stored. A change of policy stores no file, and keeping it there failed (tenth review)."""
    http, first, second = _registry(tmp_path)
    store, key = http.app.state.store, "ab" * 32
    exe = {"path": "game.exe", "sha256": f"{7:064x}", "size": 90_000, "kind": "pe"}
    second.register({"files": [exe]}, title="u", version="1", exclusive=False)
    store.add_codesign_key(store.db.one("SELECT id FROM owners WHERE name = 'first'")["id"], key, "First Ltd", "CA")
    got = first.register({"files": [{"path": "r", "sha256": f"{8:064x}", "size": 300, "kind": "text"},
                                    {**exe, "signed_by": {"key": key, "publisher": "First Ltd"}}]}, title="t",
                         version="1", policy={"preset": "standard"})
    assert got["signed_only"] == 1
    for preset in ("open", "all-rights-reserved"):
        assert first.set_policy(got["stamp"]["id"], {"preset": preset})["stamp"]["policy"] == normalize_policy(
            {"preset": preset})


def test_a_change_of_policy_sees_the_owners_own_suspended_stamp(tmp_path):
    """A case suspended a stamp of the owner's, so no other stamp of the owner's may claim what it holds, neither by a
    new registration nor by a change of policy. The change asked only about what other owners hold (tenth review)."""
    http, first, second = _registry(tmp_path)
    store = http.app.state.store
    sids = [first.register({"files": files}, title="t", version="1", exclusive=False)["stamp"]["id"]
            for files in (_same(1, 5000), _same(2, 5000), _same(3, 5000)[2:])]
    case = store.create_dispute(sids[1], "c", "c@d.example", "why", [])["id"]
    store.set_stamp_status(sids[1], "suspended", cause={"case": case})
    store.db.execute("UPDATE disputes SET status = 'upheld', resolved = ? WHERE id = ?", (int(time.time()), case))
    said = []
    for call in (lambda: first.set_policy(sids[0], {"preset": "all-rights-reserved"}),
                 lambda: first.register({"files": _same(1, 5000)}, title="u", version="1")):
        with pytest.raises(RegistryError) as e:
            call()
        said.append((e.value.status, e.value.detail["error"]))
    assert said[0] == said[1] and said[0][0] == 409 and "your own stamp, which was suspended" in said[0][1]
    assert first.set_policy(sids[2], {"preset": "all-rights-reserved"})["stamp"]   # it holds none of that


def test_a_signed_only_content_is_counted_for_each_owner_who_holds_its_key_alone(tmp_path, monkeypatch):
    """How many of a newcomer's files another owner disputes: each file once for an owner, whatever keys that owner
    registered it with, and only for a key that the owner still holds alone. Few contents are read at a time."""
    store = Store(Database(f"sqlite:///{tmp_path}/r.db"))
    me, a, b, c = (store.create_owner(n, None, None, public_jwk(generate_key()))["id"] for n in "mabc")
    for owner, key in ((a, "1"), (a, "2"), (b, "3"), (b, "4"), (c, "4"), (me, "5")):
        store.add_codesign_key(owner, key * 64, "P", None)
    for owner, key, contents in ((a, "1", "xy"), (a, "2", "yz"), (b, "3", "x"), (b, "4", "z"), (c, "9", "x"),
                                 (me, "5", "x")):
        sid = store.create_stamp(owner, "s", "1", None, None, {"default": "ask"})
        store.add_files(sid, owner, [{"sha256": hashlib.sha256(x.encode()).hexdigest(), "size": 5, "kind": "pe",
                                      "conditional_on": key * 64} for x in contents] * 2)
    shas = {hashlib.sha256(x.encode()).hexdigest(): x for x in "wxyz"}
    read, real = [], store.db.in_batches_iter
    monkeypatch.setattr(store.db, "in_batches_iter", lambda sql, values, *a, **k: (
        read.append(len(values)) if "f.sha256, f.owner_id" in sql else None) or real(sql, values, *a, **k))
    said: dict[str, str] = {}
    for owner, those in store.signed_only(sorted(shas), me):
        said[owner] = "".join(sorted([*said.get(owner, ""), *(shas[x] for x in those)]))
    assert said == {a: "xyz", b: "x"} and read   # b's other key is c's too, and c never proved the one it named
    read.clear()
    assert list(store.signed_only([hashlib.sha256(b"w").hexdigest()], me)) == [] and not read   # one statement says so
    assert list(store.signed_only([], me)) == []


def test_an_answer_about_a_stamp_lists_the_first_of_its_owners_domains(tmp_path, monkeypatch):
    """One DNS record can prove every name under a domain. Each stamp in an answer repeated all that its owner proved,
    so an upload of one file could be answered with 200 MB (matcher review of 0.7.8)."""
    monkeypatch.setattr(app_module, "NAMES_SHOWN", 3)
    http, first, second = _registry(tmp_path)
    sid = _others(http, first, 1)[0]
    store = http.app.state.store
    oid = store.db.one("SELECT owner_id FROM stamps WHERE id = ?", (sid,))["owner_id"]
    store.db.execute("DELETE FROM domains WHERE owner_id = ?", (oid,))
    now = int(time.time())

    def owner_in_answers():
        check = second.check({"files": _same(1, 5000)})["matches"][0]["owner"]
        with pytest.raises(RegistryError) as e:
            second.register({"files": _same(1, 5000)}, title="u", dry_run=True)
        listed = e.value.detail["existing"][0]["owner"]
        assert listed["verified_domains"] == check["verified_domains"]
        assert listed.get("verified_domains_total") == check.get("verified_domains_total")
        return check
    # the oldest three are too new to count, so what is listed starts after them
    for i in range(8):
        store.db.execute("INSERT INTO domains (owner_id, domain, challenge, method, created, verified_at, "
                         "registered_at) VALUES (?, ?, 'x', 'dns', 1, ?, ?)",
                         (oid, f"d{i}.example", 100 + i, now if i < 3 else 5))
    said = owner_in_answers()
    assert said["verified_domains"] == ["d3.example", "d4.example", "d5.example"] and said["domain_verified"]
    assert said["verified_domains_total"] == 5
    whole = http.get(f"/v1/owners/{oid}").json()
    assert whole["verified_domains"] == [f"d{i}.example" for i in range(3, 8)] and len(whole["domains"]) == 8
    assert "verified_domains_total" not in whole
    store.db.execute("DELETE FROM domains WHERE domain IN ('d3.example', 'd4.example')")
    said = owner_in_answers()
    assert said["verified_domains"] == [f"d{i}.example" for i in (5, 6, 7)] and "verified_domains_total" not in said
    store.db.execute("DELETE FROM domains WHERE registered_at = 5")
    said = owner_in_answers()
    assert said["verified_domains"] == [] and said["domain_verified"] is False


def test_an_owner_proves_a_hundred_domains_at_most(tmp_path, monkeypatch):
    http, first, _second = _registry(tmp_path)
    monkeypatch.setattr(app_module, "MAX_DOMAINS", 2)
    monkeypatch.setattr(FakeVerifier, "verify", lambda self, domain, challenge: "dns")
    store = http.app.state.store
    oid = store.db.one("SELECT id FROM owners WHERE name = 'first'")["id"]
    for name in ("one.example", "two.example"):
        first.add_domain(oid, name)
        first.verify_domain(oid, name)
    first.add_domain(oid, "three.example")
    with pytest.raises(RegistryError) as e:
        first.verify_domain(oid, "three.example")
    assert e.value.status == 409 and "at most 2 domains" in str(e.value.detail)
    assert first.verify_domain(oid, "two.example")["verified"]   # one that is proven stays so
    assert store.domains_proven(oid) == 2 and store.owners_verified([oid, "owner_none"]) == {oid}


def test_the_client_sends_a_part_in_two_when_it_is_more_than_the_registry_takes(tmp_path, monkeypatch):
    """A registry answers 413 to an upload that costs more than one request may, or is larger than it takes. It stored
    nothing, so the client sends the files in two uploads instead, and the one half in two again. It said to send fewer
    files, and nobody could: the client sent 2,000 at a time (matcher review of 0.7.8)."""
    http, first, second = _registry(tmp_path, limits={"owner": 10**6})
    files = [{"path": f"g{i}", "kind": "code", "size": 5000, "sha256": f"{i + 1:064x}"} for i in range(7)]
    for k in range(3):   # each upload below finds the three
        first.register({"files": files}, title=f"t{k}", version="1", exclusive=False)
    whole = second.register({"files": files}, title="u", version="1", exclusive=False, dry_run=True)
    settings, store = http.app.state.settings, http.app.state.store
    one = Budget()
    matching.match(store, {"files": files[:2]}, budget=one, statuses=("active", "suspended"), without=("prose",))
    monkeypatch.setattr(settings, "max_cost", one.cost + 3 * matching.ANSWER_COST)   # for two of them at a time
    sent, real = [], second._request

    def request(method, path, body=None, **k):
        got = body and (body.get("bundle") or body).get("files")
        try:
            answer = real(method, path, body, **k)
        except RegistryError as exc:
            sent.append((len(got), exc.status))
            raise
        if got:
            sent.append((len(got), 200))
        return answer
    monkeypatch.setattr(second, "_request", request)
    kept = []
    said = second.register({"files": files}, title="u", version="1", exclusive=False, dry_run=True)
    assert said == whole and max(n for n, status in sent if status == 200) <= 2
    assert sum(n for n, status in sent if status == 200) == 7 and (7, 413) in sent
    sent.clear()
    done = second.register({"files": files}, title="u", version="1", exclusive=False,
                           keep=lambda sid, i, upload: kept.append((sid, i, [f["path"] for f in upload["files"]])))
    sid = done["stamp"]["id"]
    assert done["stored"]["files"] == done["stamp"]["files"] == 7 and done["co_owners"] == whole["co_owners"]
    assert [i for _sid, i, _paths in kept] == list(range(len(kept))) and {x[0] for x in kept} == {sid}
    assert [p for _sid, _i, paths in kept for p in paths] == [f"#{i}" for i in range(7)]   # in order, each once
    assert [u["files"] for u in done["sent"]] == [[{**f, "path": f"#{i}"} for i, f in enumerate(files)][
        int(paths[0][1:]):int(paths[-1][1:]) + 1] for _sid, _i, paths in kept]
    assert store.db.one("SELECT COUNT(*) AS n FROM log WHERE kind IN ('stamp.registered', 'stamp.files') "
                        "AND subject = ?", (sid,))["n"] == len(kept)
    # uploads of one, three and two files. What an answer names by place is counted from the first file of its upload
    monkeypatch.setattr(settings, "max_cost", matching.MAX_COST)
    monkeypatch.setattr("grantstamp.client.UPLOAD_MAX_FILES", 3)
    monkeypatch.setattr("grantstamp.client.UPLOAD_MAX_BYTES", 2000)
    large = [{**files[0], "path": "big", "sha256": f"{99:064x}", "chunks": {"s": 0, "h": sorted(FEATS * 9)}}, *files]
    sent.clear()
    said = second.register({"files": large}, title="w", version="1", exclusive=False)
    assert [n for n, _status in sent] == [1, 3, 3, 1]
    assert [x["matched_idx"] for x in said["co_owners"]] == [list(range(1, 8))] * 3
    monkeypatch.setattr(settings, "max_cost", 1)   # one file alone is not taken: that is said
    for dry in (True, False):
        with pytest.raises(RegistryError) as e:
            second.register({"files": files}, title="v", version="1", exclusive=False, dry_run=dry)
        assert e.value.status == 413 and "Send fewer files" in str(e.value.detail) and sent[-1] == (1, 413)


def test_a_search_for_many_files_adds_up_and_names_each_by_its_place(tmp_path, monkeypatch):
    """A moved stamp's files are searched some thousands at a time (match_all), without copying them all."""
    monkeypatch.setattr(app_module, "MAX_QUERY_FILES", 2)
    http, first, second = _registry(tmp_path)
    strings = [sorted(f"{(k + 1) << 40 | i:016x}" for i in range(12)) for k in range(5)]
    first.register({"files": [{"path": f"a{k}", "kind": "code", "size": 5000, "sha256": f"{k + 1:064x}",
                               "strings": {"s": 0, "h": h}} for k, h in enumerate(strings)]}, title="t", version="1")
    mine = [{"path": f"b{k}", "kind": "code", "size": 5000, "sha256": f"{k + 101:064x}", "strings": {"s": 0, "h": h}}
            for k, h in enumerate(strings)]
    said = second.register({"files": mine}, title="u", version="1", dry_run=True)
    assert [(x["band"], x["matched_idx"]) for x in said["overlaps"]] == [("high", [0, 1, 2, 3, 4])]   # three at medium
    same = [{**f, "sha256": f"{7:064x}"} for f in mine]   # one content, five times: it corroborates nothing
    assert second.register({"files": same}, title="u", version="1", dry_run=True)["overlaps"] == []


def test_a_move_or_a_policy_change_may_cost_as_much_for_each_part_of_its_files(tmp_path, monkeypatch):
    """Its files came in several uploads, each with a bound of its own, and the last part counts as a whole one."""
    monkeypatch.setattr(app_module, "MAX_QUERY_FILES", 2)
    http, first, second = _registry(tmp_path)
    for c in (first, second):
        sid = c.register({"files": _same(5, 5000)}, title="t", version="1", exclusive=False)["stamp"]["id"]
    seen, real = [], app_module.match
    monkeypatch.setattr(app_module, "match", lambda *a, budget, **k: seen.append(budget.max_cost) or real(
        *a, budget=budget, **k))
    second.set_policy(sid, {"preset": "open"})
    assert seen == [3 * http.app.state.settings.max_cost] * 3


def test_lists_of_files_are_as_long_as_those_that_are_shown_allow(tmp_path, monkeypatch):
    """The places that an answer lists are shared out among the stamps that it describes, not among all it counts."""
    http, first, second = _registry(tmp_path)
    for k in range(5):
        first.register({"files": _same(30, 5000)}, title="t", version=str(k), exclusive=False)
    monkeypatch.setattr(app_module, "MAX_LISTED", 100)
    monkeypatch.setattr(app_module, "MAX_SHOWN", 1)   # of each of four kinds at most
    said = second.register({"files": _same(30, 5000)}, title="u", version="1", exclusive=False, dry_run=True)
    assert said["co_owners_total"] == 5 and [len(x["matched_idx"]) for x in said["co_owners"]] == [25]


def test_a_stamp_that_came_back_while_an_upload_was_matched_counts(tmp_path, monkeypatch):
    """The registry's operator decides a case in another process. A stamp that was suspended when the search found it,
    and is active when its record is read, holds its content again (0.7.8)."""
    http, first, second = _registry(tmp_path)
    sid = first.register({"files": _same(1, 5000)}, title="t", version="1")["stamp"]["id"]
    store, real = http.app.state.store, app_module.match
    for back, refused in ((False, False), (True, True)):
        store.db.execute("UPDATE stamps SET status = 'suspended' WHERE id = ?", (sid,))

        def match(*a, **k):
            got = real(*a, **k)
            if back:
                store.db.execute("UPDATE stamps SET status = 'active' WHERE id = ?", (sid,))
            return got
        monkeypatch.setattr(app_module, "match", match)
        if refused:
            with pytest.raises(RegistryError) as e:
                second.register({"files": _same(1, 5000)}, title="u", dry_run=True)
            assert e.value.status == 409 and [x["stamp"] for x in e.value.detail["existing"]] == [sid]
        else:   # no case holds it, so it holds nothing
            assert second.register({"files": _same(1, 5000)}, title="u", dry_run=True)["co_owners"] == []


def test_a_stamp_that_several_parts_find_is_as_strong_as_its_strongest_part(tmp_path, monkeypatch):
    """A moved stamp's files are searched in parts. A marker or a strong file in a later part counts as in the first,
    and what the parts give is counted while it is added up."""
    http, first, second = _registry(tmp_path)
    sid = first.register({"files": _same(1, 5000)}, title="t", version="1")["stamp"]["id"]
    weak = {"path": "w", "kind": "code", "size": 5000, "chunks": {"s": 0, "h": sorted([*FEATS[:4], *OTHER])}}
    strong = {**weak, "chunks": {"s": 0, "h": FEATS}}

    def ask(*files):
        return second.register({"files": [{**f, "sha256": f"{800 + i:064x}"} for i, f in enumerate(files)]}, title="u",
                               dry_run=True)
    assert ask(weak, weak)["overlaps"] == []
    monkeypatch.setattr(app_module, "MAX_QUERY_FILES", 2)
    said, _most, each = _held(monkeypatch, lambda: ask(weak, weak, strong))
    assert [(x["band"], x["matched_idx"]) for x in said["overlaps"]] == [("high", [0, 1, 2])]
    assert app_module.HELD_LISTED in each
    with monkeypatch.context() as m:   # two files, of which only the later is strong, corroborate nothing
        m.setattr(app_module, "MAX_QUERY_FILES", 1)
        assert [(x["band"], x["matched_idx"]) for x in ask(weak, strong)["overlaps"]] == [("high", [0, 1])]
    with pytest.raises(RegistryError) as e:   # the marker refuses, whichever part it comes in
        ask(weak, weak, {**weak, "markers": [sid]})
    assert e.value.status == 409 and e.value.detail["existing"][0]["marker_idx"] == [2]


def test_an_owner_whose_stamps_signed_copies_pass_is_told_of_some_of_them(tmp_path, monkeypatch):
    http, first, second = _registry(tmp_path)
    copy = {"path": "a.exe", "kind": "pe", "size": 5000, "sha256": f"{1:064x}"}
    for k in range(3):
        first.register({"files": [copy]}, title="t", version=str(k), exclusive=False)
    store, key = http.app.state.store, "c" * 64
    oid = store.db.one("SELECT id FROM owners WHERE name = 'second'")["id"]
    store.add_codesign_key(oid, key, "Second", None)
    monkeypatch.setattr(app_module, "MAX_TOLD", 2)
    said = second.register({"files": [{**copy, "signed_by": {"key": key, "publisher": "Second"}}]}, title="u")
    assert said["signed_only"] == 1 and said["co_owners"] == []
    assert sum(a["kind"] == "signed-only" for a in first.alerts()["alerts"]) == 2


def test_a_file_an_image_and_a_stamp_count_as_so_many_features():
    """They take room in the database too. The bounds on one request hold for a registry as full as the quotas allow."""
    from grantstamp_server import store as store_module

    assert (store_module.FILE_FEATURES, store_module.IMAGE_FEATURES, store_module.STAMP_FEATURES) == (5, 4, 50)
    layer, image = {"s": 0, "h": FEATS}, "0123456789abcdef"
    for more, features in (({}, 0), ({"dhash": image}, 4), ({"chunks": layer, "winnow": layer}, 20),
                           ({"recipes": {"sha256:" + "1" * 64: layer}, "dhash": image}, 14)):
        assert store_module.counted([{"sha256": "a" * 64, **more}] * 3) == 3 * (5 + features)


@pytest.mark.parametrize("apart,found", [(10, True), (11, False)])
def test_images_match_within_ten_bits(tmp_path, apart, found):
    """In the three bands that differ. The fourth is the same, which is how the registry finds the image."""
    base = 0x0123456789ABCDEF
    flips = [16, 18, 20, 22, 32, 34, 36, 38, 48, 50, 52][:apart]
    store = _world(tmp_path, [[{"sha256": f"{1:064x}", "size": 500, "kind": "image", "dhash": f"{base:016x}"}]])
    got = matching.match(store, {"files": [{"sha256": "f" * 64, "size": 500, "kind": "image",
                                            "dhash": f"{base ^ sum(1 << i for i in flips):016x}"}]})
    assert [(r["band"], r["evidence"]["layers"]) for r in got] == ([("medium", {"dhash_bits": 10})] if found else [])


@pytest.mark.parametrize("flat,near", [((1 << 60) - 1, (1 << 58) - 1), (0b1111, 0b111111)])
def test_a_flat_image_that_an_older_release_stored_matches_nothing(tmp_path, flat, near):
    """A registration leaves the hash of a flat image out since 0.7.7. One stored before stays, with its bands, and
    matching passes over it, whether its bits are nearly all set or nearly all clear."""
    from grantstamp.fingerprint.image import bands
    from grantstamp_server.store import LAYER_IDS

    check = {"files": [{"sha256": "f" * 64, "size": 500, "kind": "image", "dhash": f"{near:016x}"}]}
    for hashed, found in ((near, 1), (flat, 0)):
        (tmp_path / str(found)).mkdir()
        store = _world(tmp_path / str(found), [[{"sha256": f"{1:064x}", "size": 500, "kind": "image"}]])
        store.db.execute("UPDATE files SET dhash = ?", (f"{hashed:016x}",))
        store.db.executemany("INSERT INTO feats (layer, h, file_id) VALUES (?, ?, 1)",
                             [(LAYER_IDS["dhash"], b) for b in bands(f"{hashed:016x}")])
        assert len(matching.match(store, check)) == found


def test_an_owners_procedures_are_gone_through_some_features_at_a_time(tmp_path, monkeypatch):
    """One file can carry 64 procedures of 262,144 features each. The lists they come in hold ROW_BUDGET of them, or one
    procedure, which counts as 16 more, and the answer is the same."""
    rids = ["sha256:" + c * 64 for c in "123456"]
    entry = {"size": 500, "kind": "code", "recipes": {rid: {"s": 0, "h": FEATS} for rid in rids}}
    store = _world(tmp_path, [[{**entry, "sha256": f"{1:064x}"}]])
    real, lists = matching._entries, []
    monkeypatch.setattr(matching, "_entries", lambda *a: (lists.append([len(x[3]) for x in some]) or some
                                                          for some in real(*a)))
    answers = []
    for most, sizes in ((40, [2, 2, 2]), (9, [1] * 6), (1000, [6])):
        monkeypatch.setattr(matching, "ROW_BUDGET", most)
        lists.clear()
        answers.append(matching.match(store, {"files": [{**entry, "sha256": "f" * 64}]}))
        assert [len(x) for x in lists[:len(sizes)]] == sizes and len(lists) % len(sizes) == 0
    assert answers[0] == answers[1] == answers[2] and answers[0][0]["evidence"]["recipes"] == [rids[0]]


def test_putting_a_groups_pairs_together_must_fit(tmp_path, monkeypatch):
    """The pairs that several layers find are joined and put in order, at sixteen bytes each for a while."""
    store, rooms, room = _store(tmp_path, stamps=30), [], Budget.room
    monkeypatch.setattr(Budget, "room", lambda self, size: rooms.append(size) or room(self, size))
    assert len(matching.match(store, _checked(2))) == 30
    assert 16 * 60 in rooms


def test_a_stamp_that_a_marker_names_costs_the_asking(tmp_path, monkeypatch):
    store = _store(tmp_path, stamps=3)
    named = [r["id"] for r in store.db.query("SELECT id FROM stamps")]
    _got, each = _spent(monkeypatch, lambda: matching.match(store, {"files": [
        {"sha256": "f" * 64, "size": 10, "kind": "code", "markers": [*named, "stamp_none"]}]}))
    assert each == [4 * matching.ASK_COST, 3 * matching.STAMP_COST]
