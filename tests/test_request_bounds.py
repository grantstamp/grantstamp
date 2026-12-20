# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Bounds on one request (0.7.8, matching.py BOUNDS). A check or an upload that would cost more than MAX_COST is
refused before any group is graded, and one whose answer would name more than MAX_ANSWER pairs of a stamp and a
checked file is refused as the groups come. The registry's operator sets both."""

import pytest

try:
    from grantstamp_server import matching
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.db import Database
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
    assert matching.match(store, _checked(1), max_cost=35)
    calls = []
    monkeypatch.setattr(matching, "_group_pairs", lambda *a, **k: calls.append(a))
    with pytest.raises(matching.QueryError, match="Check fewer files at a time"):
        matching.match(store, _checked(1), max_cost=34)
    with pytest.raises(matching.QueryError, match="its cost passes 9"):
        matching.match(store, _checked(1), max_cost=9)
    monkeypatch.setattr(matching, "MAX_COST", 34)
    with pytest.raises(matching.QueryError, match="too large to grade at once"):
        matching.match(store, _checked(1))
    assert not calls


def test_a_feature_held_by_more_files_than_one_read_holds_is_refused(tmp_path, monkeypatch):
    """Three stamps hold the ten features, so each is held by three files. Reads of two rows split every batch, down to
    one feature, which alone needs three. Reads of three rows grade it."""
    store = _store(tmp_path, stamps=3)
    monkeypatch.setattr(matching, "READ_ROWS", 3)
    assert matching.match(store, _checked(1))
    monkeypatch.setattr(matching, "READ_ROWS", 2)
    with pytest.raises(matching.QueryError, match="held by more than 2 registered files"):
        matching.match(store, _checked(1))


@pytest.mark.parametrize("group", [500_000, 1])
def test_an_answer_names_at_most_max_answer_pairs(tmp_path, monkeypatch, group):
    """Three stamps found in each of two checked files name six pairs. Six pass and five are refused, also when each
    file is a group of its own and the bound is passed in the second group."""
    monkeypatch.setattr(matching, "GROUP_COST", group)
    store = _store(tmp_path, stamps=3)
    got = matching.match(store, _checked(2), max_answer=6)
    assert sum(r["evidence"]["files_matched"] for r in got) == 6
    with pytest.raises(matching.QueryError, match="more than 5 pairs of a stamp and a file"):
        matching.match(store, _checked(2), max_answer=5)
    monkeypatch.setattr(matching, "MAX_ANSWER", 5)
    with pytest.raises(matching.QueryError, match="matches too much to answer at once"):
        matching.match(store, _checked(2))


def test_the_registry_refuses_a_check_or_an_upload_past_its_bound(tmp_path):
    """Through the registry, with its operator's settings: the check and the upload get a 400 that says what to do,
    and the upload stores nothing."""
    settings = Settings(db_url=f"sqlite:///{tmp_path}/registry.db", public_url="http://testserver", dev=True,
                        require_identity=False, max_answer=1)
    http = TestClient(create_app(settings, verifier=FakeVerifier()))
    first = Client("http://testserver", generate_key(), http=http, solve_pow=True)
    first.create_owner("First", "a@first.example", "https://first.example")
    files = [{"path": "a", "kind": "code", "size": 500, "sha256": f"{1:064x}", "chunks": {"s": 0, "h": FEATS}}]
    first.register({"files": files}, title="first", version="1")
    twice = {"files": [{"path": f"c{i}", **_checked(2)["files"][i]} for i in range(2)]}
    with pytest.raises(RegistryError) as e:
        first.check(twice)
    assert e.value.status == 400 and "Check fewer files at a time" in str(e.value.detail)
    assert first.check({"files": twice["files"][:1]})["verdict"]["stamp"]
    second = Client("http://testserver", generate_key(), http=http, solve_pow=True)
    second.create_owner("Second", "b@second.example", "https://second.example")
    with pytest.raises(RegistryError) as e:
        second.register(twice, title="second", version="1")
    assert e.value.status == 400 and "matches too much to answer at once" in str(e.value.detail)
    store = http.app.state.store
    assert store.db.query("SELECT COUNT(*) AS n FROM files")[0]["n"] == 1
