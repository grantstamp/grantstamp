# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""What a request names, the registry reads and writes together (0.7.8). A hosted database is a round trip away from its
registry, some 57 ms, so a request that asked it once for each stamp, file or token it names took minutes. Each test
here counts the statements that a request takes for a few and for many."""

import json
import threading

import pytest

try:
    from grantstamp_server import app as app_module
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.db import Database
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed (pip install -e ./server)", allow_module_level=True)

from fastapi.testclient import TestClient

from conftest import FakeVerifier
from grantstamp.client import Client, RegistryError
from grantstamp.crypto import generate_key
from grantstamp.policy import normalize_policy
from grantstamp.tokens import issue_license
from grantstamp.util import digest_json

FEATS = [f"{0x1111 * (i + 1):016x}" for i in range(24)]


def _files(n: int, size: int = 5000, first: int = 1) -> list[dict]:
    return [{"path": f"f{i}", "kind": "code", "size": size, "sha256": f"{first + i:064x}",
             "chunks": {"s": 0, "h": FEATS}} for i in range(n)]


@pytest.fixture()
def reg(tmp_path):
    """A registry without quotas, and a client for each of two owners."""
    s = Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True, require_identity=False,
                 pow_bits=1, quota_stamps_unverified=0, quota_features_unverified=0)
    for k in s.limits:
        s.limits[k] = 10**9
    http = TestClient(create_app(s, verifier=FakeVerifier()))
    clients = []
    for name in ("first", "second"):
        c = Client("http://testserver", generate_key(), http=http, solve_pow=True)
        c.oid = c.create_owner(name, f"a@{name}.example", None)["owner"]["id"]
        clients.append(c)
    return http.app.state.store, *clients


def _count(monkeypatch, run):
    """What run() gives, and how many statements it took. Those of the threads that send alerts come when they come."""
    n = [0]
    with monkeypatch.context() as m:
        for name in ("_raw_execute", "executemany", "_found"):
            real = getattr(Database, name)

            def one(*a, _r=real, **k):
                n[0] += threading.current_thread().name != "grantstamp-alerts"
                return _r(*a, **k)
            m.setattr(Database, name, one)
        return run(), n[0]


def _stamps(store, oid: str, n: int, files: list[dict], policy: dict | None = None, **row) -> list[str]:
    """Stamps of one owner that each hold these files."""
    out = []
    with store.db.transaction():
        for k in range(n):
            sid = store.create_stamp(oid, f"s{k}", "1", None, None, policy or normalize_policy({"preset": "standard"}))
            store.add_files(sid, oid, [dict(f) for f in files])
            for column, value in row.items():
                store.db.execute(f"UPDATE stamps SET {column} = ? WHERE id = ?", (value, sid))
            out.append(sid)
    return out


def test_an_upload_asks_once_which_of_its_procedures_are_published(reg, monkeypatch):
    """In one statement, however many procedures its files name. The refusal names the first twenty."""
    _store, first, _second = reg
    first.features()   # a client asks once what the registry can do
    took = []
    for n in (4, 400):
        files = [{**f, "recipes": {f"{4 * i + j:064x}": {"s": 0, "h": FEATS[:8]} for j in range(4)}}
                 for i, f in enumerate(_files(n // 4))]
        e, k = _count(monkeypatch, lambda: pytest.raises(RegistryError, first.register, {"files": files}, title="t"))
        assert e.value.status == 400 and len(e.value.detail["missing"]) == min(n, 20), e.value.detail
        took.append(k)
    assert took[0] == took[1]


def test_a_ticket_for_many_stamps_takes_the_statements_of_one_for_a_few(reg, monkeypatch):
    _store, first, _second = reg
    sids = [first.register({"files": _files(1)}, title=f"t{i}")["stamp"]["id"] for i in range(30)]
    few, many = (_count(monkeypatch, lambda: first.move_ticket(first.oid, "https://other.example", some))
                 for some in (sids[:3], sids))
    assert few[1] == many[1] and few[0]["ticket"] and not many[0].get("refused")


def test_a_token_that_names_many_stamps_is_checked_in_one_read(reg, monkeypatch):
    """The first hundred stamps that a licence names are looked up, those of someone else and those not here too."""
    store, first, second = reg
    sids = _stamps(store, first.oid, 60, _files(1))
    gone = [f"stamp_{i:016d}" for i in range(40)]

    def verify(named):
        token = issue_license(first.key, owner_id=first.oid, subject="Acme", stamps=named, uses=["port"])
        return _count(monkeypatch, lambda: first._request("POST", "/v1/tokens/verify", {"token": token}))
    few, many = verify(sids[:2] + gone[:1]), verify(sids + gone)
    assert few[0]["valid"] and few[0]["unknown_stamps"] == gone[:1] and many[0]["unknown_stamps"] == gone
    assert few[1] == many[1]
    other = _stamps(store, second.oid, 1, _files(1))
    assert "someone else owns" in verify(sids + other)[0]["reason"]


def test_the_origin_of_many_files_is_set_in_one_statement(reg, monkeypatch):
    store, first, _second = reg
    sid = _stamps(store, first.oid, 1, _files(500))[0]
    for n, statement in ((2, "one"), (500, "two")):
        shas = [f"{i + 1:064x}" for i in range(n)] * 2
        changed, k = _count(monkeypatch, lambda: store.set_origin(sid, shas, statement))
        assert changed == n and k == 2
        rows = store.db.query("SELECT COUNT(*) AS n FROM files WHERE origin = ?", (statement,))
        assert rows[0]["n"] == n


def _asked(policy: dict, kid: str | None = None, token: str | None = None) -> dict:
    """What a stamp keeps of the policy that its owner has asked for and that waits for others."""
    return {"policy": policy, "kid": kid, "token": token, "at": 1,
            "uses": {**policy["uses"], "accept_purposes": ",".join(policy["accept_purposes"])}}


def test_owners_who_share_content_change_its_policy_together(reg, monkeypatch):
    """One owner's stamps wait for the policy that the other asks for last. Each stamp gets it, with a log entry in
    their order, the payload behind that entry and behind the one it replaces, and what its owner signed. Two dozen
    waiting stamps take as many statements as three, and more than a hundred are read some at a time."""
    store, first, second = reg
    took = []
    for n, at in ((3, 1000), (24, 2000), (130, 3000)):
        mine = second.register({"files": _files(1, first=at)}, title="t", exclusive=False,
                               policy={"preset": "standard"})["stamp"]["id"]
        theirs = _stamps(store, first.oid, n, _files(1, first=at), exclusive=0)
        for sid in theirs:   # as registrations and requests of theirs would have left them
            store.log_append("stamp.registered", sid, {"any": sid})
        new = normalize_policy({"preset": "open", "message": f"\u00e9 {n}"})
        for i, sid in enumerate(theirs):
            told = normalize_policy({"preset": "open", "message": f"theirs {i}"})   # its texts may differ
            store.set_pending_policy(sid, _asked(told, f"kid{i}", f"jws{i}" if i % 2 else None))
        before = store.db.one("SELECT MAX(seq) AS n FROM log")["n"]
        got, k = _count(monkeypatch, lambda: second.set_policy(mine, new))
        took.append(k)
        assert sorted(got["changed_together"]) == sorted(theirs)
        assert store.stamp(mine)["policy"] == new
        for i, sid in enumerate(theirs):
            d = store.stamp(sid)
            assert d["policy"]["message"] == f"theirs {i}" and d["pending_policy"] is None
            signed = [(c["kid"], c["jws"]) for c in store.claims_for(sid) if c["act"] == "policy"]
            assert signed == ([(f"kid{i}", f"jws{i}")] if i % 2 else [])
        log = store.db.query("SELECT l.seq, l.kind, l.subject, l.digest, o.payload FROM log l LEFT JOIN log_openings o "
                             "ON o.seq = l.seq WHERE l.seq > ? ORDER BY l.seq", (before,))
        assert [e["kind"] for e in log] == ["stamp.policy"] * (n + 1)
        assert [e["subject"] for e in log] == [mine, *got["changed_together"]]
        assert all(digest_json(json.loads(e["payload"])) == e["digest"] for e in log)
    assert took[0] == took[1] < took[2] < took[0] + 20


def test_a_stamp_waits_until_each_owner_has_asked_for_the_same_policy(reg):
    """Only stamps whose owners asked for something else are named, and nothing changes."""
    store, first, second = reg
    mine = second.register({"files": _files(1)}, title="t", exclusive=False,
                           policy={"preset": "standard"})["stamp"]["id"]
    theirs = _stamps(store, first.oid, 5, _files(1), exclusive=0)
    for sid, preset in zip(theirs, ("open", "open", "standard", "all-rights-reserved")):
        store.set_pending_policy(sid, _asked(normalize_policy({"preset": preset})))
    got = second.set_policy(mine, {"preset": "open"})
    assert got["pending"] and sorted(x["stamp"] for x in got["waiting_for"]) == sorted(theirs[2:])
    assert {store.stamp(sid)["policy"]["default"] for sid in [mine, *theirs]} == {"ask"}


def test_a_check_reads_whole_policies_and_procedures_only_of_the_stamps_it_shows(reg, monkeypatch):
    """Of the many stamps that a check can find, an answer shows five and the one its verdict rests on. The others'
    texts and procedures, some 60 KB for each stamp, stay in the database (matcher review of 0.7.8)."""
    store, first, second = reg
    standard = normalize_policy({"preset": "standard"})
    texts = [{**standard, "message": f"message {i}", "rsl": "r" * 50} for i in range(30)]
    sids = [_stamps(store, first.oid, 1, _files(1, 500), texts[i])[0] for i in range(30)]
    strict = {**normalize_policy({"preset": "all-rights-reserved"}), "message": "the strictest"}
    store.db.execute("UPDATE stamps SET policy = ? WHERE id = ?", (json.dumps(strict), sids[17]))
    asked = []
    real = store.stamps_of
    monkeypatch.setattr(store, "stamps_of",
                        lambda s, whole=False: asked.append((s := list(s), whole)) or real(s, whole))
    answers = []
    for most in (100, 29):   # all of them at once, then those shown alone
        monkeypatch.setattr(app_module, "MAX_WHOLE", most)
        asked.clear()
        res = second.check({"files": _files(1, 500)}, use="decompile")
        del res["receipt"]
        answers.append(res)
        read = [(len(s), whole) for s, whole in asked if s]
        assert read == ([(30, True)] if most == 100 else [(30, False), (5, True)])
    assert answers[0] == answers[1]
    res = answers[0]
    assert res["matches_total"] == 30 and len(res["matches"]) == 5
    for m in res["matches"]:
        whole = strict if m["stamp"]["id"] == sids[17] else texts[sids.index(m["stamp"]["id"])]
        assert m["policy"] == whole and m["decision"]["message"] == whole["message"]
    # as many statements for thirty stamps as for one, whose owner is told for the first time, and one that counts
    # those found before in the events that are there
    monkeypatch.setattr(app_module, "MAX_WHOLE", 100)
    other = [{**_files(1, 500, 9000)[0], "chunks": {"s": 0, "h": sorted(h[::-1] for h in FEATS)}}]
    alone = _stamps(store, first.oid, 1, other)
    few = _count(monkeypatch, lambda: second.check({"files": other}))
    many = _count(monkeypatch, lambda: second.check({"files": _files(1, 500)}))
    assert few[0]["matches_total"] == 1 and few[0]["matches"][0]["stamp"]["id"] == alone[0]
    assert many[0]["matches_total"] == 30 and many[1] <= few[1] + 1
