# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Bounds on one request (0.7.8, matching.py BOUNDS and READS). What all its searches cost together is bounded, and it
is refused before any group is graded. So is the number of pairs of a stamp and a checked file its answer names, as
the groups come. The registry's operator sets both. No feature is refused for being common: its files are read in
pages."""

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


def test_the_cost_is_rows_read_features_and_rows_made_and_past_it_nothing_is_graded(tmp_path, monkeypatch):
    """The check's file has 15 chunks, 10 of them held by one registered file. It reads 10 rows of the feature table,
    and makes 10 rows of a feature and a file it counts for: a cost of 10 + 15 + 10 = 35. At 35 it is graded, and at
    34 it is refused before any group, whether the bound is the module's or the caller's. Below 10 the reads alone
    pass it."""
    store = _store(tmp_path)
    budget = Budget(cost=35)
    assert matching.match(store, _checked(1), budget=budget) and budget.cost == 35
    calls = []
    monkeypatch.setattr(matching, "_group_pairs", lambda *a, **k: calls.append(a))
    for cost in (34, 9):
        with pytest.raises(matching.QueryError, match=f"costs more than {cost}, .* Check fewer files at a time"):
            matching.match(store, _checked(1), budget=Budget(cost=cost))
    monkeypatch.setattr(matching, "MAX_COST", 34)
    with pytest.raises(matching.QueryError, match="too large to match at once"):
        matching.match(store, _checked(1))
    assert not calls


def test_searches_of_one_request_share_its_budget(tmp_path):
    """Two searches of 35 each, one after the other: 70 in all, so the second is refused at 69."""
    store = _store(tmp_path)
    budget = Budget(cost=70)
    for _ in range(2):
        assert matching.match(store, _checked(1), budget=budget)
    budget = Budget(cost=69, remedy="Upload fewer files at a time")
    matching.match(store, _checked(1), budget=budget)
    with pytest.raises(matching.QueryError, match="Upload fewer files at a time"):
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
    """Sixty files hold one feature, and each one of its own. A check lists them all among 500 that no file holds, so
    120 rows exist. Reads of ten rows take a few statements for each ten rows, and cost what one large read does.
    Halving a read until it fitted, then growing again, read a common feature's rows up to forty times, so a dozen
    such features refused every check that held them."""
    common, own, unknown = f"{5:016x}", [f"{(i + 1) << 56 | 9:016x}" for i in range(60)], [
        f"{(i + 1) << 50 | 3:016x}" for i in range(500)]
    store = Store(Database(f"sqlite:///{tmp_path}/r.db"))
    oid = store.create_owner("o", None, None, public_jwk(generate_key()))["id"]
    sid = store.create_stamp(oid, "s", "1", None, None, {"default": "ask"})
    store.add_files(sid, oid, [{"sha256": f"{k + 1:064x}", "size": 500, "kind": "code",
                                "chunks": {"s": 0, "h": sorted([common, own[k]])}} for k in range(60)])
    bundle = {"files": [{"sha256": "f" * 64, "size": 500, "kind": "code",
                         "chunks": {"s": 0, "h": sorted([common, *own, *unknown])}}]}
    whole = Budget()
    want = matching.match(store, bundle, budget=whole)
    assert whole.cost == 120 + 561 + 120
    monkeypatch.setattr(matching, "READ_ROWS", 10)
    reads = []
    for name in ("found", "counts", "page"):
        real = getattr(store.db, name)
        monkeypatch.setattr(store.db, name, lambda *a, _r=real, _n=name, **k: reads.append(_n) or _r(*a, **k))
    small = Budget()
    assert matching.match(store, bundle, budget=small) == want
    assert small.cost == whole.cost and len(reads) < 40, reads
    assert reads.count("page") == 7   # six pages of ten rows, and one that finds no more


@pytest.mark.parametrize("group", [500_000, 1])
def test_an_answer_names_at_most_max_answer_pairs(tmp_path, monkeypatch, group):
    """Three stamps found in each of two checked files name six pairs. Six pass and five are refused, also when each
    file is a group of its own and the bound is passed in the second group."""
    monkeypatch.setattr(matching, "GROUP_COST", group)
    store = _store(tmp_path, stamps=3)
    got = matching.match(store, _checked(2), budget=Budget(answer=6))
    assert sum(r["evidence"]["files_matched"] for r in got) == 6
    with pytest.raises(matching.QueryError, match="more than 5 pairs of a stamp and a file"):
        matching.match(store, _checked(2), budget=Budget(answer=5))
    monkeypatch.setattr(matching, "MAX_ANSWER", 5)
    with pytest.raises(matching.QueryError, match="matches too much to answer at once"):
        matching.match(store, _checked(2))


def test_a_stamp_found_only_by_its_marker_counts_in_the_answer(tmp_path):
    """Files can name many stamps by their markers alone, and each is a match in the answer."""
    store = _store(tmp_path, stamps=3)
    named = [r["id"] for r in store.db.query("SELECT id FROM stamps")]
    bundle = {"files": [{"sha256": "f" * 64, "size": 10, "kind": "code", "markers": named}]}
    assert len(matching.match(store, bundle, budget=Budget(answer=3))) == 3
    with pytest.raises(matching.QueryError, match="more than 2 pairs"):
        matching.match(store, bundle, budget=Budget(answer=2))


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
    http, *_ = _registry(tmp_path, max_cost=59, max_answer=7, max_body=2**20)
    assert http.get("/.well-known/grantstamp").json()["limits_per_request"] == {
        "bytes": 2**20, "files": matching.MAX_QUERY_FILES, "cost": 59, "pairs": 7}


def test_the_registry_refuses_a_check_or_an_upload_past_its_bound(tmp_path):
    """Through the registry, with its operator's settings: the check and the upload get a 400 that says what to do,
    and the upload stores nothing."""
    http, first, second = _registry(tmp_path, max_answer=1)
    files = [{"path": "a", "kind": "code", "size": 500, "sha256": f"{1:064x}", "chunks": {"s": 0, "h": FEATS}}]
    first.register({"files": files}, title="first", version="1")
    twice = {"files": [{"path": f"c{i}", **_checked(2)["files"][i]} for i in range(2)]}
    with pytest.raises(RegistryError) as e:
        first.check(twice)
    assert e.value.status == 400 and "Check fewer files at a time" in str(e.value.detail)
    assert first.check({"files": twice["files"][:1]})["verdict"]["stamp"]
    with pytest.raises(RegistryError) as e:
        second.register(twice, title="second", version="1")
    assert e.value.status == 400 and "Upload fewer files at a time" in str(e.value.detail)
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
    assert e.value.status == 400 and "Upload fewer files at a time" in str(e.value.detail)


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
