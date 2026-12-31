# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""A request takes as many statements to answer about many stamps or files as about a few (0.7.8). A hosted database is a
round trip away for each, about 57 ms from the first registry's host. Through 0.7.7 a check took some twelve for each
stamp it found, an upload three for each file, and eight for each earlier stamp it overlaps."""

import pytest

try:
    from grantstamp_server import store as store_module
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed (pip install -e ./server)", allow_module_level=True)

from fastapi.testclient import TestClient

from conftest import FakeVerifier
from grantstamp.client import Client
from grantstamp.crypto import generate_key
from grantstamp.tokens import issue_license


def _feats(n: int, seed: int) -> list[str]:
    return sorted(f"{((seed * 1000 + i + 1) * 0x9E3779B97F4A7C15) & (2**64 - 1):016x}" for i in range(n))


def _file(k: int, size: int = 500) -> dict:
    """A small file of its own: 20 chunks that no other file has. Below 1 KiB it is never an exact copy."""
    return {"path": f"f{k}", "kind": "code", "size": size, "sha256": f"{k + 1:064x}",
            "chunks": {"s": 0, "h": _feats(20, k + 1)}}


class World:
    def __init__(self, tmp_path):
        settings = Settings(db_url=f"sqlite:///{tmp_path}/registry.db", public_url="http://testserver", dev=True,
                            require_identity=False,
                            limits={k: 10**6 for k in ("anonymous", "registered", "trusted", "owner")})
        self.app = create_app(settings, verifier=FakeVerifier())
        self.http = TestClient(self.app)
        self.app.state.cache["sweep"] = (float("inf"), [])   # no sweep comes in between: it has statements of its own
        self.n = 0

    def owner(self) -> Client:
        self.n += 1
        c = Client("http://testserver", generate_key(), http=self.http, solve_pow=True)
        c.create_owner(f"o{self.n}", f"a@o{self.n}.example", f"https://o{self.n}.example")
        return c

    def statements(self, what) -> int:
        """How many statements ``what`` makes, those that send its alerts included, which threads of their own make. On
        SQLite the rows of features count for nothing: Postgres takes them in one statement, and SQLite one by one."""
        db, seen, sender = self.app.state.store.db, [], self.app.state.alerts
        assert sender.idle()
        if db.dialect == "postgres":
            import psycopg
            real = psycopg.Cursor.execute

            def execute(cursor, query, *a, **k):
                seen.append(str(query))
                return real(cursor, query, *a, **k)
            psycopg.Cursor.execute = execute
            try:
                what()
                assert sender.idle()
            finally:
                psycopg.Cursor.execute = real
            return len(seen)
        db.conn.set_trace_callback(seen.append)
        try:
            what()
            assert sender.idle()
        finally:
            db.conn.set_trace_callback(None)
        return sum(not s.startswith("INSERT INTO feats") for s in seen)


def test_a_check_takes_as_many_statements_for_many_stamps_as_for_two(tmp_path):
    """An anonymous check of 2 and of 12 stamps, each of an owner of its own. Its first look at each stamp makes an
    alert for the owner, and its second makes none."""
    w = World(tmp_path)
    for k in (*range(12), 99):
        w.owner().register({"files": [_file(k)]}, title=f"t{k}", version="1")
    anyone = Client("http://testserver", None, http=w.http, solve_pow=True)
    anyone.check({"files": [_file(99)]})   # the day's key for callers' ids is made once

    def check(ks):
        assert anyone.check({"files": [{**_file(k), "sha256": f"{k + 500:064x}"} for k in ks]})["matches_total"] == len(ks)

    first = [w.statements(lambda: check(ks)) for ks in (range(2), range(2, 12))]
    again = [w.statements(lambda: check(ks)) for ks in (range(2), range(2, 12))]
    assert first[0] == first[1] < 30 and again[0] == again[1] < first[0], (first, again)
    alerts = w.app.state.store.db.query("SELECT stamp_id FROM alerts WHERE kind = 'match'")
    assert len(alerts) == len({a["stamp_id"] for a in alerts}) == 13
    assert w.app.state.store.db.one("SELECT SUM(n) AS n FROM events")["n"] == 25


def test_an_upload_takes_as_many_statements_for_many_files_as_for_two(tmp_path):
    """SQLite stores 39 files in one statement and looks up 900 features, and Postgres some 1,300 and 32,768."""
    w = World(tmp_path)
    c = w.owner()
    c.register({"files": [_file(0)]}, title="before", version="1")
    took = [w.statements(lambda: c.register({"files": [_file(k) for k in ks]}, title="t", version="1"))
            for ks in (range(10, 12), range(100, 138))]
    # three of them since 0.7.10: which files others list as not theirs, which a case holds, and which this owner let
    # go of
    assert took[0] == took[1] < 52, took
    db = w.app.state.store.db
    rows = db.query("SELECT id, sha256, commit_seq FROM files ORDER BY id")
    assert [r["sha256"] for r in rows] == [f"{k + 1:064x}" for k in (0, 10, 11, *range(100, 138))]   # in their order
    assert all(r["commit_seq"] for r in rows)
    assert [r["n"] for r in db.query("SELECT file_id, COUNT(*) AS n FROM feats GROUP BY file_id")] == [20] * 41


def test_an_upload_takes_as_many_statements_over_many_earlier_stamps_as_over_two(tmp_path):
    """A stamp that overlaps 2 and 12 earlier ones, each of an owner of its own. Each owner is told once."""
    w = World(tmp_path)
    for k in range(14):
        w.owner().register({"files": [_file(k)]}, title=f"t{k}", version="1")
    c = w.owner()
    c.register({"files": [_file(50)]}, title="before", version="1")
    took = []
    for ks in (range(2), range(2, 14)):
        files = [{**_file(k), "sha256": f"{k + 500:064x}"} for k in ks]
        took.append(w.statements(lambda: c.register({"files": files}, title="t", version="1")))
    # three of them since 0.7.10: what others list, what a case holds, and what of it this owner let go of
    assert took[0] == took[1] < 61, took
    told = w.app.state.store.db.query("SELECT stamp_id FROM alerts WHERE kind = 'overlap'")
    assert len(told) == len({r["stamp_id"] for r in told}) == 14


def test_the_features_of_a_few_files_are_found_by_file(tmp_path):
    """SQLite chose the index on (layer, h) for them, and read all of a layer to find 20 files."""
    db = World(tmp_path).app.state.store.db
    if db.dialect != "sqlite":
        pytest.skip("Postgres picks by its statistics")
    what = store_module._BY_FILE
    plan = db.query(f"EXPLAIN QUERY PLAN SELECT {what.value}, {what.number} FROM {what.table} WHERE {what.value} IN "
                    f"(1, 2) AND {what.where}", (1,))
    assert ["feats_file" in r["detail"] for r in plan] == [True], [r["detail"] for r in plan]


def test_a_licence_is_read_once_however_many_stamps_a_check_finds(tmp_path):
    w = World(tmp_path)
    owner = w.owner()
    stamps = [owner.register({"files": [_file(k)]}, title=f"t{k}", version="1")["stamp"] for k in range(6)]
    token = issue_license(owner.key, owner_id=stamps[0]["owner"]["id"], subject="someone", stamps=["*"],
                          uses=["analyze"])
    store, calls = w.app.state.store, {"key_info": 0, "is_revoked": 0}
    for name in calls:
        real = getattr(store, name)

        def counted(*a, _real=real, _name=name):
            calls[_name] += 1
            return _real(*a)
        setattr(store, name, counted)
    anyone = Client("http://testserver", None, http=w.http, solve_pow=True)
    got = anyone.check({"files": [{**_file(k), "sha256": f"{k + 500:064x}"} for k in range(6)]}, license_tokens=[token])
    assert got["matches_total"] == 6 and all(m["licenses"][0]["valid"] for m in got["matches"])
    assert calls == {"key_info": 1, "is_revoked": 1}
