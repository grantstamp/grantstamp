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


# Bytes, as measured in the lab (matching.HELD_STAMP, HELD_DISPUTE and HELD_LIST)
STAMP, DISPUTE, LIST = 600, 220, 300


def _spent(monkeypatch, run):
    """What run() gives, and each cost that its budget counted, in order, but those of nothing."""
    each, spend = [], Budget.spend

    def spent(self, cost):
        each.extend([cost] if cost else [])
        spend(self, cost)
    with monkeypatch.context() as m:
        m.setattr(Budget, "spend", spent)
        return run(), each


def _files_read(n: int, stamps: int, own: int = 0) -> list[int]:
    """What counts for n files that a request finds and reads, of so many stamps, with so many procedures of owners.
    Each takes 30 bytes while they are found, 5 of them until the rows that name them are done, and 60 from then on."""
    return [n * 30, -n * 25, n * 60, stamps * STAMP, *([own * 24] if own else []), -n * 5]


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
    assert each[:7] == [2 * 4 * LIST, 10 * 18 + 30 * 5, *_files_read(3, stamps=3)]
    # Then the group's six pairs in one layer, those that reach a band, and those that are graded, and what each stamp
    # keeps of them. The pairs go with the group
    groups = [[6 * 25, 6 * 8, 6 * 8, 6 * 6 + 3 * 8, -6 * 41]] if group > 1 else [
        [3 * 25, 3 * 8, 3 * 8, 3 * 6 + 3 * 8, -3 * 41]] * 2
    assert each[7:-1] == sum(groups, [])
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
    assert each == [15 * LIST, 10 * 18 + 30 * 5, *_files_read(3, stamps=1, own=3), 3 * 32, 3 * 8, 6 + 8, -3 * 40, -3,
                    2 * 8]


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
    assert each == [4 * 4 * LIST, 10 * 18 + 50 * 5, *_files_read(5, stamps=1), (5 + 4) * 8, 20 * 8, 20 * 8, 4 * 6 + 8,
                    -20 * 16, -4 * 3]


def test_disputes_count_in_the_memory_of_a_request(tmp_path, monkeypatch):
    """Three stamps hold two files, which another owner registered as signed-only with one key, and one of them with a
    second key too, and a file that no one else has. Each hash that has such a twin is asked for once, however many
    files have it, some hashes at a time: asked for again for each stamp, a check against 200 releases took over a
    minute (matcher review of 0.7.8)."""
    files = [{"sha256": f"{i:064x}", "size": 5000, "kind": "code"} for i in (1, 2)]
    signed = [{**files[0], "conditional_on": "a" * 64}, {**files[1], "conditional_on": "a" * 64},
              {**files[1], "conditional_on": "b" * 64}]
    alone = {"sha256": f"{3:064x}", "size": 5000, "kind": "code"}
    store = _world(tmp_path, [[*files, alone]] * 3 + [signed])
    monkeypatch.setattr(Database, "wide", 1)
    asked = []
    real = store.db.in_batches_iter
    monkeypatch.setattr(store.db, "in_batches_iter", lambda sql, values, *a, **k: (
        asked.extend(values) if sql == matching.TWINS else None) or real(sql, values, *a, **k))
    (got, _most, each), costs = _spent(monkeypatch, lambda: _held(
        monkeypatch, lambda: matching.match(store, {"files": [*files, alone]})))
    # asking for two hashes, three rows in two reads, and a question for each checked file and claim: one owner's key
    # disputes three pairs, and two keys three others
    assert costs.count(2 * matching.ASK_COST) == 1 and costs[-15:].count(matching.GRADE_COST * 2) == 3
    assert costs[-15:].count(matching.GRADE_COST * 3) == 3 and costs.count(2 * matching.READ_COST) >= 1
    assert asked == [f["sha256"] for f in files]
    assert [{q: [k[0] for _o, k in who] for q, who in r["disputes"].items()} for r in got] == [
        {0: ["a"], 1: ["a", "b"]}] * 3
    # the two hashes, as their files are read. Three rows of an owner and a key, those of one hash together, and a claim
    # for each stamp and set of them. Then what the answer keeps: 12 bytes for each stamp's two files, and each of the
    # two sets once
    assert each.count(STAMP + DISPUTE) == 1 and each.count(DISPUTE) == 1
    at = each.index(6 * DISPUTE)
    assert each[at - 2:at] == [2 * DISPUTE, 4 * DISPUTE]
    assert sorted(each[at + 1:at + 9]) == sorted([*[12] * 6, 2 * DISPUTE, 3 * DISPUTE])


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
    images near it, or of stamps with one such file each. A check of it stays below both bounds, and so does an upload,
    whose two searches can both find a stamp. Run in the lab (22 Dec), a check that 65,000 stamps matched took 10 s and
    181 MB, and one of an image near 440,000 others 6 s and 210 MB. A larger quota, or a size that grows, must not end
    that unnoticed (matcher review of 0.7.8)."""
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
        "stamps checked": (STAMP_FEATURES + FILE_FEATURES + least, stamp_cost + file_cost, stamp_held + file_held),
        # an upload whose file shares prose too: the second search finds them again
        "stamps uploaded": (STAMP_FEATURES + FILE_FEATURES + least + m.LEAST["prose"],
                            stamp_cost + m.STAMP_COST + m.NAME_COST + 2 * file_cost + m.LEAST["prose"] * row,
                            stamp_held + m.HELD_STAMP + 14 + 2 * file_held)}
    for name, (size, cost, held) in fills.items():
        n = most // size
        assert n * cost < 0.9 * m.MAX_COST and n * held < 0.85 * m.MAX_HELD, (name, n, n * cost, n * held)
    assert most // fills["stamps checked"][0] == 67_796


def test_a_stamp_found_only_by_its_marker_counts_in_the_answer(tmp_path):
    """Files can name many stamps by their markers alone, and each is a match in the answer."""
    store = _store(tmp_path, stamps=3)
    named = [r["id"] for r in store.db.query("SELECT id FROM stamps")]
    bundle = {"files": [{"sha256": "f" * 64, "size": 10, "kind": "code", "markers": named}]}
    assert len(matching.match(store, bundle, budget=Budget(held=3 * (LIST + STAMP)))) == 3
    with pytest.raises(matching.QueryError, match="matches too much"):
        matching.match(store, bundle, budget=Budget(held=3 * (LIST + STAMP) - 1))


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
    assert many.held - few.held == 8 * (12 + 3)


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


def test_a_file_that_a_map_and_a_twin_dispute_is_disputed_by_both(tmp_path):
    """A check map names the key that disputes a file, beside the signed-only files that it holds itself."""
    store = _store(tmp_path)
    other = store.create_owner("p", None, None, public_jwk(generate_key()))["id"]
    store.add_files(store.create_stamp(other, "signed", "1", None, None, {"default": "ask"}), other, [
        {"sha256": f"{1:064x}", "size": 500, "kind": "code", "conditional_on": "a" * 64}])
    store.db.execute("UPDATE files SET dispute_key = ? WHERE cond_key IS NULL", ("b" * 64,))
    assert matching.match(store, _checked(1))[0]["disputes"] == {0: [(None, "b" * 64), (other, "a" * 64)]}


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
    enough = one.cost + matching.ANSWER_COST   # for one file, the reading of the stamp for the answer included
    weighed = []
    with monkeypatch.context() as m:
        m.setattr(bundles, "weigh", lambda text, real=bundles.weigh: weighed.append(real(text)) or weighed[-1])
        first.check(twice)
    document = weighed[-1][0]   # what it takes to parse it, more in Python 3.10
    # by what it costs, by what it finds beside its own document, and by its document alone
    for limit, most, status, says in (("max_cost", enough, 400, "costs more than"),
                                      ("max_memory", document, 400, "takes more than 0 MB"),
                                      ("max_memory", document - 1, 413, "besides its features")):
        with monkeypatch.context() as m:
            m.setattr(http.app.state.settings, limit, most)
            with pytest.raises(RegistryError) as e:
                first.check(twice)
            assert e.value.status == status and says in str(e.value.detail), e.value.detail
            assert "Check fewer files at a time" in str(e.value.detail)
    monkeypatch.setattr(http.app.state.settings, "max_cost", enough - 1)
    with pytest.raises(RegistryError, match="costs more than"):
        first.check({"files": twice["files"][:1]})
    monkeypatch.setattr(http.app.state.settings, "max_cost", enough)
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
    # what each stamp takes until the answer is sent, and while it is read. Then what the answer says of each, and the
    # names of the first twenty files, in each of its lists of names
    assert each.count(3 * (250 + 8000)) == 1 and each.count(9000 + 80 * 30) == 3
    assert each.count(8 * sum(len(f"f{i}") for i in range(20))) == 3 * 2
    settings = http.app.state.settings
    monkeypatch.setattr(settings, "max_memory", most)
    assert refuse().value.status == 409
    monkeypatch.setattr(settings, "max_memory", most - 1)
    e = refuse()
    assert e.value.status == 400 and "Send fewer files in one upload" in str(e.value.detail)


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
    for some in (1000, 3, 1):
        monkeypatch.setattr(app_module, "SOME", some)
        monkeypatch.setattr(app_module.some_of, "__defaults__", (some,))
        for table in ("events", "alerts"):
            store.db.execute(f"DELETE FROM {table}")
        for _ in range(2):   # the second time, each owner was told within ten minutes
            got = asker.check({"files": _same(1, 5000)})
        got = {k: v for k, v in got.items() if k != "receipt"}
        events = store.db.query("SELECT stamp_id, band, decision, principal FROM events ORDER BY id")
        alerts = store.db.query("SELECT stamp_id, kind, detail FROM alerts ORDER BY stamp_id")
        seen.append((got, events, alerts))
    assert seen[0] == seen[1] == seen[2]
    got, events, alerts = seen[0]
    assert got["matches_total"] == 7 and [m["stamp"]["id"] for m in got["matches"]] == [*sids[:5], sids[6]]
    assert got["verdict"]["stamp"] == sids[6]
    assert len(events) == 14 and sorted(a["stamp_id"] for a in alerts) == sorted(sids)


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


def test_a_policy_change_counts_the_stamps_own_files(tmp_path, monkeypatch):
    http, first, _second = _registry(tmp_path)
    sid = first.register({"files": _same(5, 5000)}, title="t", version="1", exclusive=False)["stamp"]["id"]
    monkeypatch.setattr(http.app.state.settings, "max_memory", 5 * app_module.HELD_OWN - 1)
    with pytest.raises(RegistryError) as e:
        first.set_policy(sid, {"preset": "open"})
    assert e.value.status == 400 and "Only the registry's operator can raise this limit" in str(e.value.detail)
