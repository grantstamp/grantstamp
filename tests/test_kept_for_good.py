# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""What a registry keeps for good has bounds (0.7.8): the entries of its public log, accounts and keys, cases, and the
evidence of its maps. And a request changes all that it should, or nothing."""

import hashlib
import hmac
import json
import re
import time
from types import SimpleNamespace

import pytest

try:
    from fastapi.testclient import TestClient
    from grantstamp_server import admin
    from grantstamp_server import app as app_module
    from grantstamp_server import db as db_module
    from grantstamp_server import nodemap, ratelimit
    from grantstamp_server import store as store_module
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.logtree import leaf_bytes
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed (pip install -e ./server)", allow_module_level=True)

from conftest import FakeVerifier
from grantstamp import claims, tlog
from grantstamp.client import Client, RegistryError
from grantstamp.crypto import generate_key, public_jwk, thumbprint
from grantstamp.httpsig import sign_request
from grantstamp.util import digest_json

MANY = 10**6
LIMITS = {k: MANY for k in ("anonymous", "registered", "trusted", "owner", "dispute", "change", "log")}


def _world(tmp_path, name="r", **kw):
    s = Settings(**{"db_url": f"sqlite:///{tmp_path}/{name}.db", "public_url": "http://testserver", "dev": True,
                    "require_identity": False, "limits": dict(LIMITS), "accounts_a_day": 0, **kw})
    verifier = FakeVerifier()
    app = create_app(s, verifier=verifier)
    app.state.cache["sweep"] = (time.monotonic() + MANY, [])   # no sweep unless a test asks for one
    return SimpleNamespace(app=app, store=app.state.store, http=TestClient(app), verifier=verifier, settings=s)


@pytest.fixture()
def world(tmp_path):
    return _world(tmp_path)


def _owner(w, name="Owner", **kw):
    c = Client("http://testserver", generate_key(), http=w.http)
    c.oid = c.create_owner(name, **kw)["owner"]["id"]
    return c


def _file(i, **kw):
    return {"path": f"f{i}", "sha256": f"{i + 1:064x}", "size": 4096, "kind": "code", **kw}


def _upload(c, sid, files):
    claim = claims.sign(c.key, "files", stamp=sid, files=claims.files_digest(files), n=len(files),
                        sent=digest_json({"files": files, "recipes": None}))
    return c._request("POST", f"/v1/stamps/{sid}/files", {"files": files, "recipes": None, "claim": claim})


def _refused(status, call, *a, **kw):
    with pytest.raises(RegistryError) as e:
        call(*a, **kw)
    assert e.value.status == status, e.value
    return str(e.value.detail)


def _kinds(store):
    return [e["kind"] for e in store.log_entries(0, 5000)]


# ---------------------------------------------------------------- entries of the log
def test_an_account_changes_so_often_a_day_whatever_changes(world, monkeypatch):
    """A move ticket, a domain, an identity and a key each add an entry about the owner, and every proof of its stamps
    lists it. They count together (ninth review of 0.7.8)."""
    c = _owner(world, public_contact="a@a.example")                               # the first change
    sid = c.register({"files": [_file(1)]}, title="t")["stamp"]["id"]
    c.move_ticket(c.oid, "https://x.example", [sid])                              # the second
    world.verifier.ok["one.example"] = c.add_domain(c.oid, "one.example")["challenge"]
    assert c.verify_domain(c.oid, "one.example")["verified"]                      # and the third
    world.verifier.ok["two.example"] = c.add_domain(c.oid, "two.example")["challenge"]
    monkeypatch.setattr(app_module, "CHANGES_A_DAY", 3)
    held = _kinds(world.store)
    for call in (lambda: c.move_ticket(c.oid, "https://x.example", [sid]), lambda: c.set_contact(c.oid, "b@a.example"),
                 lambda: c.accept_terms(c.oid, world.settings.terms_version),
                 lambda: c.verify_domain(c.oid, "two.example"), lambda: c.withdraw_codesign_key(c.oid, "c" * 64),
                 lambda: c.present_attestation(c.oid, "x"),
                 lambda: c._request("POST", f"/v1/owners/{c.oid}/identity/publisher/verify", {"signature": ""})):
        assert "changed 3 times in the last 24 hours" in _refused(429, call)
    assert _kinds(world.store) == held
    c.set_policy(sid, {"preset": "open"})                                         # a stamp has changes of its own
    world.store.db.execute("UPDATE log SET ts = ts - 90000")
    assert c.verify_domain(c.oid, "two.example")["verified"]


def test_what_is_so_already_is_not_logged_again(world):
    c = _owner(world, public_contact="a@a.example", accept_terms=world.settings.terms_version)
    c.register({"files": [_file(1)]}, title="t")
    admin.verify_identity(world.store, c.oid, "A Ltd")
    c.revoke("one")
    held = _kinds(world.store)
    c.set_contact(c.oid, "a@a.example")
    c.accept_terms(c.oid, world.settings.terms_version)
    admin.verify_identity(world.store, c.oid, "A Ltd")
    c.revoke("one")
    assert _kinds(world.store) == held
    c.set_contact(c.oid, "b@a.example")
    admin.verify_identity(world.store, c.oid, "B Ltd")
    c.revoke("two")
    assert _kinds(world.store) == [*held, "owner.contact", "owner.identity", "token.revoked"]
    # once erased, nobody can tell what the entry said, so the same identity is logged anew
    admin.erase_identity(world.store, c.oid)
    admin.verify_identity(world.store, c.oid, "B Ltd")
    assert _kinds(world.store)[-2:] == ["owner.identity_erased", "owner.identity"]
    assert world.store.identity(c.oid)["name"] == "B Ltd"


def test_the_page_after_a_sign_in_adds_what_it_says_once(world):
    """The page holds for ten minutes. Sent again, it says nothing new, so nothing is logged."""
    c = _owner(world)
    pending = json.dumps({"o": c.oid, "s": "li-9", "n": "N", "p": None, "c": ["ACCOUNT"], "e": int(time.time()) + 600},
                         separators=(",", ":"), sort_keys=True)
    tag = hmac.new(world.store.secret(), b"li-confirm|" + pending.encode(), hashlib.sha256).hexdigest()
    form = {"pending": pending, "tag": tag, "accept": "yes"}
    assert {world.http.post("/v1/identity/linkedin/confirm", data=form).status_code for _ in range(20)} == {200}
    assert _kinds(world.store) == ["owner.created", "owner.identity", "owner.terms"]
    world.settings.limits["anonymous"] = 1
    ratelimit_of(world)._buckets.clear()
    assert [world.http.post("/v1/identity/linkedin/confirm", data=form).status_code for _ in range(2)] == [200, 429]


def ratelimit_of(w):
    """The rate limiter of a test's registry."""
    routes = [getattr(r, "endpoint", None) for r in w.app.routes]
    held = [c.cell_contents for f in routes for c in getattr(f, "__closure__", None) or ()]
    seen = [x for f in held if callable(f) for c in getattr(f, "__closure__", None) or () for x in [c.cell_contents]]
    return next(x for x in [*held, *seen] if isinstance(x, ratelimit.RateLimiter))


def test_only_an_owner_of_stamps_revokes_tokens_and_so_many_a_day(world, monkeypatch):
    """A token counts only for its issuer's stamps, so an account that never had one has nothing to revoke."""
    monkeypatch.setattr(app_module, "REVOKED_A_DAY", 2)
    c = _owner(world)
    assert "never had a stamp" in _refused(409, c.revoke, "x")
    sid = c.register({"files": [_file(1)]}, title="t")["stamp"]["id"]
    c.withdraw(sid)                                     # one that is withdrawn is enough
    c.revoke("x"), c.revoke("y")
    assert "changed 2 times" in _refused(429, c.revoke, "z")
    c.set_contact(c.oid, "a@a.example")                 # they count apart from the account's changes
    assert _kinds(world.store).count("token.revoked") == 2


def test_a_change_of_policy_counts_again_in_its_turn(world, monkeypatch):
    """Requests that wait for their turn had all asked before the first of them changed anything."""
    c = _owner(world)
    sid = c.register({"files": [_file(1)]}, title="t")["stamp"]["id"]
    monkeypatch.setattr(app_module, "CHANGES_A_DAY", 1)
    asked, real = [], world.store.logged_since

    def logged(subject, kinds, since):
        asked.append(subject)
        n = real(subject, kinds, since)
        if len(asked) == 1:                             # another change of this stamp comes first
            world.store.update_policies({sid: {"default": "allow"}})
        return n
    monkeypatch.setattr(world.store, "logged_since", logged)
    assert "changed 1 times" in _refused(429, c.set_policy, sid, {"preset": "open"})
    assert asked == [sid, sid]


def test_recoveries_of_one_account_are_few_in_a_day(world, monkeypatch):
    """One that its owner cancels makes room for another, and each adds an entry and an alert."""
    monkeypatch.setattr(app_module, "CHANGES_A_DAY", 2)
    c = _owner(world)
    for _ in range(2):
        rid = Client("http://testserver", generate_key(), http=world.http).recovery_request(c.oid)["recovery"]["id"]
        c.recovery_cancel(rid)
    assert "changed 2 times" in _refused(
        429, Client("http://testserver", generate_key(), http=world.http).recovery_request, c.oid)


# ---------------------------------------------------------------- accounts and keys
def test_one_address_opens_so_many_accounts_a_day(tmp_path, monkeypatch):
    w = _world(tmp_path, accounts_a_day=3)
    first = _owner(w, "First")
    Client("http://testserver", generate_key(), http=w.http).create_agent("Agent")
    assert _refused(400, _owner, w, "Bad", public_contact="call me") and _refused(400, _owner, w, "Verified: x")
    Client("http://testserver", generate_key(), http=w.http).recovery_request(first.oid)   # what is refused counts not
    for call in (lambda: _owner(w, "Fourth"), lambda: Client("http://testserver", generate_key(), http=w.http)
                 .create_agent("Agent"), lambda: Client("http://testserver", generate_key(), http=w.http)
                 .recovery_request(first.oid)):
        assert "3 new accounts and recoveries a day" in _refused(429, call)
    assert w.store.db.one("SELECT COUNT(*) AS n FROM keys")["n"] == 2
    monkeypatch.setattr(ratelimit, "time", SimpleNamespace(monotonic=lambda: time.monotonic() + 7200))
    assert "3 new accounts and recoveries a day" in _refused(429, _owner, w, "Fourth")   # two hours give back none
    monkeypatch.setattr(ratelimit, "time", SimpleNamespace(monotonic=lambda: time.monotonic() + 86_400))
    _owner(w, "Fourth")


def test_a_key_is_kept_without_what_else_its_jwk_holds(world):
    """A JWK was stored and logged whole. A number that no digest takes, in a member that names nothing, then kept an
    account out of the log, or a recovery from taking effect."""
    def send(path, key, jwk, **more):
        body = json.dumps({**more, "jwk": jwk}).encode()
        return world.http.post(path, content=body, headers={"content-type": "application/json", **sign_request(
            "POST", f"http://testserver{path}", body, key)})
    odd = {"alg": "EdDSA", "big": "x" * 100_000, "half": 0.5, "not": float("nan"), "deep": [[[[1]]]]}
    keys = [generate_key() for _ in range(4)]
    r = send("/v1/owners", keys[0], {**public_jwk(keys[0]), **odd}, name="A")
    assert r.status_code == 201 and r.json()["owner"]["keys"][0]["jwk"] == public_jwk(keys[0])
    oid = r.json()["owner"]["id"]
    assert send("/v1/agents", keys[1], {**public_jwk(keys[1]), **odd}, name="B").status_code == 201
    r = send(f"/v1/owners/{oid}/recovery", keys[2], {**public_jwk(keys[2]), **odd})
    assert r.status_code == 200
    rid = r.json()["recovery"]["id"]
    # one that 0.7.7 kept with all of it still takes effect
    kept = json.dumps({**public_jwk(keys[2]), **odd})
    world.store.db.execute("UPDATE recoveries SET jwk = ? WHERE id = ?", (kept, rid))
    admin.approve_recovery(world.store, rid, "seen", days=0)
    assert world.store.apply_due_recoveries() == [rid]
    kept = {r["kid"]: json.loads(r["jwk"]) for r in world.store.db.query("SELECT kid, jwk FROM keys")}
    assert kept == {thumbprint(k): public_jwk(k) for k in keys[:3]}
    c = Client("http://testserver", keys[2], http=world.http)
    sid = c.register({"files": [_file(1)]}, title="t")["stamp"]["id"]
    assert c.audit([sid], check_dns=False)["ok"]
    # an x that is spelled another way names no other key
    r = send("/v1/owners", keys[3], {**public_jwk(keys[3]), "x": public_jwk(keys[3])["x"] + "=" * 9}, name="C")
    assert r.status_code == 201 and r.json()["owner"]["keys"][0]["kid"] == thumbprint(keys[3])


def test_an_agent_is_its_origin_and_costs_what_an_account_does(tmp_path, monkeypatch):
    """The protocol names an agent by its origin. So directories at several paths of one host are one agent, with one
    rate, and only a key that signed something is kept."""
    w = _world(tmp_path, limits={**LIMITS, "anonymous": 12, "registered": 4})
    keys = {}

    def directory(url, **kw):
        others = [public_jwk(generate_key()) for _ in range(2)]
        return [others[0], public_jwk(keys[url]), "not a key", {**others[1], "x": "!"}]
    monkeypatch.setattr(app_module, "fetch_key_directory", directory)

    def caller(url):
        keys[url] = generate_key()
        return Client("http://testserver", keys[url], http=w.http, signature_agent=url)
    a, b = caller("https://Agents.example/one"), caller("https://agents.example/two")
    bundle = {"files": [_file(1)]}
    assert a.check(bundle)["access"] == "registered" and b.check(bundle)["access"] == "registered"
    agents = w.store.db.query("SELECT id, name, url FROM agents")
    assert [(x["name"], x["url"]) for x in agents] == [("https://agents.example",) * 2]
    assert {r["kid"] for r in w.store.db.query("SELECT kid FROM keys")} == {thumbprint(k) for k in keys.values()}
    a.check(bundle), b.check(bundle)
    assert "rate limit" in _refused(429, a.check, bundle)                      # they share one rate
    assert "rate limit" in _refused(429, caller("https://other.example").check, bundle)   # 5 units for each new key
    assert len(w.store.db.query("SELECT kid FROM keys")) == 2
    # one that 0.7.7 added under its path keeps it
    w2 = _world(tmp_path, "second")
    old = w2.store.create_agent("https://a.example/x", "https://a.example/x", None, public_jwk(generate_key()))
    keys["https://a.example/x"] = k = generate_key()
    assert Client("http://testserver", k, http=w2.http, signature_agent="https://a.example/x").check(bundle)
    assert w2.store.key_info(thumbprint(k))["pid"] == old["id"]


def test_domains_that_wait_to_be_proven_make_room_for_newer_ones(world, monkeypatch):
    monkeypatch.setattr(store_module, "WAITING_DOMAINS", 3)
    c, other = _owner(world), _owner(world, "Other")
    other.add_domain(other.oid, "d0.example")
    world.verifier.ok["proven.example"] = c.add_domain(c.oid, "proven.example")["challenge"]
    c.verify_domain(c.oid, "proven.example")
    first = c.add_domain(c.oid, "d0.example")
    world.store.db.execute("UPDATE domains SET created = created - 100")
    for i in range(1, 6):
        c.add_domain(c.oid, f"d{i}.example")
        world.store.db.execute("UPDATE domains SET created = created - ? WHERE domain = ?", (100 - i, f"d{i}.example"))
    held = {r["domain"] for r in world.store.db.query("SELECT domain FROM domains WHERE owner_id = ?", (c.oid,))}
    assert held == {"proven.example", "d3.example", "d4.example", "d5.example"}
    assert world.store.db.one("SELECT COUNT(*) AS n FROM domains WHERE owner_id = ?", (other.oid,))["n"] == 1
    assert c.add_domain(c.oid, "d0.example")["challenge"] == first["challenge"]   # and what its DNS says still counts


# ---------------------------------------------------------------- cases
def test_cases_are_few_for_a_caller_and_for_a_stamp(tmp_path, monkeypatch):
    """Proof of work pays for checks. It does not pay for cases, which a person reads."""
    w = _world(tmp_path, limits={**LIMITS, "dispute": 2}, pow_bits=8)
    c, an = _owner(w), Client("http://testserver", http=w.http, solve_pow=True)
    sid, other = (c.register({"files": [_file(i)]}, title="t")["stamp"]["id"] for i in (1, 2))
    an.dispute(sid, "C", "c@x.example", "r"), an.dispute(sid, "C", "c@x.example", "r")
    assert "rate limit" in _refused(429, an.dispute, sid, "C", "c@x.example", "r")   # with its proof of work too
    w.settings.limits["dispute"] = MANY
    ratelimit_of(w)._buckets.clear()
    monkeypatch.setattr(app_module, "MAX_OPEN_CASES", 3)
    an.dispute(sid, "C", "c@x.example", "r")
    assert "too many cases" in _refused(429, an.dispute, sid, "C", "c@x.example", "r")
    monkeypatch.setattr(app_module, "CASES_A_DAY", 2)
    ratelimit_of(w)._buckets.clear()
    an.dispute(other, "C", "c@x.example", "r"), an.dispute(other, "C", "c@x.example", "r")
    assert "by you today" in _refused(429, an.dispute, other, "C", "c@x.example", "r")
    case = w.store.db.one("SELECT id FROM disputes WHERE stamp_id = ?", (sid,))["id"]
    admin.resolve_dispute(w.store, case, "rejected", "no", without_notice=True)
    ratelimit_of(w)._buckets.clear()
    c.dispute(sid, "C", "c@x.example", "r")                                     # one that is decided makes room


def test_a_stamp_with_very_many_cases_still_answers(world):
    """The database joins its cases. Naming each in a statement works for as many as it takes values."""
    c = _owner(world)
    sid = c.register({"files": [_file(1)]}, title="t")["stamp"]["id"]
    n = 40_000
    world.store.db.executemany(
        "INSERT INTO disputes (id, stamp_id, claimant, contact, reason, evidence, status, created) "
        "VALUES (?, ?, 'c', 'c', 'r', '[]', 'rejected', 1)", [(f"dsp_{i:016d}", sid) for i in range(n)])
    world.store.log_append("dispute.opened", "dsp_0000000000039999", {"stamp": sid})
    assert c.proof(sid)["log"][-1]["kind"] == "dispute.opened"
    assert world.http.get(f"/s/{sid}").status_code == 200


# ---------------------------------------------------------------- stamps
def test_a_withdrawn_stamp_takes_no_more_files(world):
    """An upload to one was taken. Its fingerprints then stayed, as a second withdrawal found nothing to do."""
    c = _owner(world)
    sid = c.register({"files": [_file(1)]}, title="t")["stamp"]["id"]
    c.withdraw(sid)
    assert "withdrawn" in _refused(409, _upload, c, sid, [_file(2)])
    world.store.db.execute("UPDATE stamps SET status = 'active' WHERE id = ?", (sid,))
    _upload(c, sid, [_file(2)])
    world.store.db.execute("UPDATE stamps SET status = 'withdrawn' WHERE id = ?", (sid,))   # as before 0.7.8
    held = _kinds(world.store)
    c.withdraw(sid)
    assert world.store.db.query("SELECT id FROM files") == [] and _kinds(world.store) == held


def test_what_a_day_adds_counts_whatever_adds_it(world, monkeypatch):
    c = _owner(world)
    sid = c.register({"files": [_file(1)]}, title="t")["stamp"]["id"]
    monkeypatch.setattr(app_module, "KEPT_A_DAY", 1)
    for call in (lambda: c.set_listed(sid, False), lambda: c.set_policy(sid, {"preset": "open"}), lambda: c.attest(sid),
                 lambda: _upload(c, sid, [_file(2)]), lambda: c.register({"files": []}, title="u")):
        assert "the most it may" in _refused(429, call)


def test_a_stamp_is_attested_only_so_often(world, monkeypatch):
    """A proof shows every attestation, whatever else it leaves out."""
    c = _owner(world)
    sid = c.register({"files": [_file(1)]}, title="t")["stamp"]["id"]
    monkeypatch.setattr(app_module, "CHANGES_A_DAY", 2)
    c.attest(sid), c.attest(sid)
    assert "changed 2 times" in _refused(429, c.attest, sid)        # they count among a stamp's changes
    monkeypatch.setattr(app_module, "CHANGES_A_DAY", 100)
    monkeypatch.setattr(app_module, "MAX_ATTESTED", 3)
    c.attest(sid)
    assert "attested 3 times" in _refused(409, c.attest, sid)


# ---------------------------------------------------------------- answers
def test_a_proof_costs_its_caller_by_its_entries_and_holds_them_all(tmp_path, monkeypatch):
    """A proof lists every entry about the stamp and its owner, so its caller pays by their number, as for a page of the
    log. Both are read some at a time."""
    monkeypatch.setattr(store_module, "LOG_PAGE", 7)
    w = _world(tmp_path, limits={**LIMITS, "log": 5})
    c = _owner(w)
    sid = c.register({"files": [_file(1)]}, title="t")["stamp"]["id"]
    for i in range(30):
        w.store.log_append("owner.move", c.oid, {"n": i})
    whole = c.proof(sid)                                             # 1 for it, and 0.34 for its entries
    assert [e["seq"] for e in whole["owner_log"]] == [1, *range(4, 34)] and len(whole["log"]) == 2
    entries = w.http.get("/v1/log", params={"limit": 20}).json()["entries"]
    assert entries == w.store.log_entries(0, 20) and len(entries) == 20
    assert w.http.get("/v1/log", params={"after": 33}).json() == {"entries": []}
    ratelimit_of(w).spend("log:" + w.store.principal_hash("ip:testclient"), "log", 1.5)   # 1 + 1 + 0.54 before
    assert "rate limit" in _refused(429, c.proof, sid)
    assert w.http.get("/v1/log").status_code == 429


def test_answers_that_come_in_parts_read_as_one(world):
    pages = [[{"x": "\u00fc\u4e2d"}], [], [{"y": [1, 2]}, {"z": None}]]
    said = {"a": 1, "log": iter(pages), "none": iter([]), "b": "]"}
    r = app_module.written(said, {"x-test": "1"})
    assert json.loads(bytes(r.body)) == {"a": 1, "log": [{"x": "\u00fc\u4e2d"}, {"y": [1, 2]}, {"z": None}], "none": [],
                                         "b": "]"}
    assert r.headers["x-test"] == "1" and r.headers["content-type"] == "application/json"


def test_a_log_tree_keeps_hashes_alone(world):
    """A tree needs 64 bytes for each entry. The entries themselves are read from the database."""
    for i in range(600):
        world.store.log_append("owner.move", "own_x", {"n": i})
    tree = world.app.state.log_tree
    n = tree.sync()
    assert sum(len(level) for level in tree._tree._levels) <= 64 * n
    entries = world.store.log_entries(0, 5000)
    got = world.http.get("/log/tile/entries/001").content
    assert tlog.decode_bundle(got) == [leaf_bytes(e) for e in entries[256:512]]
    asked, real = [], world.store.db.query
    world.store.db.query = lambda *a, **k: asked.append(a) or real(*a, **k)
    assert world.http.get("/log/tile/0/001").status_code == 200 and asked == []      # a tile it holds reads nothing
    assert world.http.get("/log/tile/entries/002.p/88").status_code == 200 and len(asked) == 1
    assert world.http.get("/log/tile/entries/002.p/89").status_code == 404
    assert world.http.get("/log/tile/entries/900").status_code == 404


def test_the_address_of_a_map_holds_a_number_that_a_file_can_have(tmp_path):
    w = _world(tmp_path, map_enabled=True, map_dir=str(tmp_path / "maps"))
    c = _owner(w)
    c.register({"files": [_file(1)]}, title="t")
    n = w.app.state.maps.refresh(force=True)["generation"]
    assert w.http.get(f"/map/{n}/notice.json").status_code == 200
    long = "x" + "/x".join(["123"] * 1400) + "/123"
    for path in (f"/map/{'9' * 300}/notice.json", f"/map/open/{'9' * 300}/{'a' * 32}", f"/map/{n}/tile/0/{long}",
                 f"/map/{n}/tile/entries/{long}", "/map/0/notice.json", "/map/-1/notice.json"):
        assert w.http.get(path).status_code == 404, path[:40]


# ---------------------------------------------------------------- what a refusal costs
def test_a_check_that_is_refused_pays_for_its_reading(tmp_path, monkeypatch):
    """What a check costs to read is paid by its size before its turn. So one that is refused then, for the number of
    its files, has paid for that."""
    monkeypatch.setattr(app_module, "READ_BYTES", 2000)
    w = _world(tmp_path, limits={**LIMITS, "anonymous": 12})
    many = json.dumps({"bundle": {"files": [_file(i) for i in range(1000)]}, "use": "port"})
    body = json.dumps({"bundle": {"files": [_file(i) for i in range(50)]}, "use": "port"})
    assert 100_000 < len(many) and 6000 < len(body) < 8000
    r = w.http.post("/v1/check", content=many)                       # what it would cost to read is too much already
    assert r.status_code == 429 and r.headers["ratelimit-remaining"] == "12"
    r = w.http.post("/v1/check", content=body)                       # 4 for its size, more than 1.98 for its files
    assert r.status_code == 200 and r.headers["ratelimit-remaining"] == "8"
    monkeypatch.setattr(app_module, "READ_BYTES", 40_000)
    r = w.http.post("/v1/check", content=many)                       # 4 for its size, and 20.98 in all is too much
    assert r.status_code == 429 and r.headers["ratelimit-remaining"] == "4"
    assert w.http.post("/v1/check", content="{").status_code == 400  # and one that is no JSON pays too
    r = w.http.post("/v1/check", content=json.dumps({"bundle": {"files": [_file(1)]}, "use": "port"}))
    assert r.status_code == 200 and r.headers["ratelimit-remaining"] == "2"


def test_a_call_for_tokens_that_is_refused_pays_for_its_reading(tmp_path):
    w = _world(tmp_path, map_enabled=True, map_dir=str(tmp_path / "maps"), limits={**LIMITS, "anonymous": 3})
    w.app.state.maps.refresh(force=True)
    asked = json.dumps({"exact": [f"{i:064x}" for i in range(500)]})
    left = [w.http.post("/v1/tokens", content=asked).headers["ratelimit-remaining"] for _ in range(4)]
    assert left == ["2", "1", "0", "0"]


# ---------------------------------------------------------------- the evidence of maps
@pytest.fixture()
def mapped(tmp_path):
    return _world(tmp_path, map_enabled=True, map_dir=str(tmp_path / "maps"), quota_features_unverified=2000,
                  quota_features_verified=10_000, quota_features_unverified_total=2500, quota_features_total=12_000)


def _evidence(w):
    """The bytes of evidence of each upload in each map, as it is served, by (stamp, map)."""
    return {(r["stamp_id"], r["map_entry"]): r["size"] for r in
            w.store.db.query("SELECT stamp_id, map_entry, size FROM first_maps WHERE size > 0")}


def test_the_evidence_of_maps_counts_against_its_owner(mapped, monkeypatch):
    """Each map writes evidence of the uploads of the last hours again. It counts by its bytes, beside the features that
    the quotas count (ninth review of 0.7.8)."""
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", 20)     # 40 KB for an account, 50 for all without a domain
    a, b = _owner(mapped, "A"), _owner(mapped, "B")
    sid = a.register({"files": [_file(i) for i in range(4)]}, title="a")["stamp"]["id"]
    maps, sizes = mapped.app.state.maps, []
    for i in range(12):
        maps.refresh(force=True)
        sizes.append(sum(_evidence(mapped).values()))
    assert 40_000 <= sizes[-1] < 40_000 + 8000 and sizes[-1] == sizes[-2] > sizes[0] > 4 * 3000
    # another account without a domain has what is left for all of them, and one with a domain its own
    other = b.register({"files": [_file(100 + i) for i in range(4)]}, title="b")["stamp"]["id"]
    for _ in range(4):
        maps.refresh(force=True)
    of_b = [n for (s, _m), n in _evidence(mapped).items() if s == other]
    assert 0 < sum(of_b) < 50_000 + 8000 - sizes[-1]
    mapped.store.domain_challenge(b.oid, "b.example", "k")
    mapped.store.mark_domain_verified(b.oid, "b.example", "dns")
    maps.refresh(force=True)
    assert len([1 for s, _m in _evidence(mapped) if s == other]) == len(of_b) + 1
    # a withdrawal gives an account's back, and what was served of it is gone
    held = mapped.store.evidence_held()
    a.withdraw(sid)
    assert mapped.store.evidence_held()[1] == held[1] - sizes[-1] and a.oid not in mapped.store.evidence_held()[0]
    docs = mapped.store.first_map_docs(0, 50)
    assert docs[0]["doc"]["blobs"] == {} and docs[0]["doc"]["uploads"] and any(d["doc"].get("blobs") for d in docs)


@pytest.mark.parametrize("bound", ["EVIDENCE_UPLOAD", "EVIDENCE_BUILD", "EVIDENCE_TILE"])
def test_the_evidence_of_one_map_is_bounded(mapped, monkeypatch, bound):
    """A mirror keeps the evidence of the maps of 256 entries in one file, and no reader takes one past 64 MiB."""
    monkeypatch.setattr(nodemap, bound, 9000)
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", MANY)
    c = _owner(mapped)
    sids = [c.register({"files": [_file(10 * k + i) for i in range(6)]}, title="t")["stamp"]["id"] for k in range(2)]
    for _ in range(2):
        mapped.app.state.maps.refresh(force=True)
    held = _evidence(mapped)
    one = 9000 + 8000                                            # it stops after the file that passes the bound
    if bound == "EVIDENCE_UPLOAD":
        assert len(held) == 4 and all(9000 <= n < one for n in held.values())
    elif bound == "EVIDENCE_BUILD":                              # the one that got none comes first the next time
        assert [s for s, _m in sorted(held, key=lambda k: k[1])] == sids and all(9000 <= n < one for n in held.values())
    else:
        assert len(held) == 1
        while mapped.store.log_head("x")["seq"] % 256:           # the next file has room of its own
            mapped.store.log_append("owner.move", c.oid, {})
        mapped.app.state.maps.refresh(force=True)
        assert len(_evidence(mapped)) == 2
    # an upload left out this time is no upload that can have none: it is tried for as long as it takes
    assert mapped.store.db.one("SELECT COUNT(*) AS n FROM first_maps WHERE hashes = '[]'")["n"] == 0


def test_a_page_of_evidence_reads_what_it_shows(mapped, monkeypatch):
    """It shows as many documents as fit, and reads no others."""
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", MANY)
    c = _owner(mapped)
    c.register({"files": [_file(i) for i in range(4)]}, title="t")
    for _ in range(5):
        mapped.app.state.maps.refresh(force=True)
    every = mapped.store.first_map_docs(0, 50)
    size = len(json.dumps(every[0]["doc"], separators=(",", ":")))
    asked, real = [], mapped.store.db.query
    monkeypatch.setattr(mapped.store.db, "query", lambda sql, params=(), **k: (
        asked.append((sql, params)) or real(sql, params, **k)))
    assert mapped.store.first_map_docs(0, 50, max_bytes=2 * size + 2000) == every[:2]
    assert mapped.store.first_map_docs(0, 50, max_bytes=10) == every[:1] and len(every) == 5
    shown = {x for sql, p in asked if "packed FROM" in sql or "doc FROM" in sql
             for y in p for x in (y if isinstance(y, list) else [y])}   # Postgres is asked with one array
    assert shown <= {d["seq"] for d in every[:2]}
    # what 0.7.7 kept, in the document itself, reads as before, counts, and goes with its stamp
    doc, row = every[0]["doc"], mapped.store.db.one("SELECT * FROM first_maps ORDER BY map_entry LIMIT 1")
    entry = doc["map_entry"]
    mapped.store.db.execute("UPDATE first_map_docs SET doc = ? WHERE map_entry = ?", (json.dumps(doc), entry))
    before = mapped.store.evidence_held()
    mapped.store.db.execute("UPDATE first_maps SET packed = NULL, size = NULL WHERE map_entry = ?", (entry,))
    assert mapped.store.first_map_docs(0, 50) == every and before[1] > mapped.store.evidence_held()[1] > 4 * size
    c.withdraw(row["stamp_id"])
    assert [d["doc"]["blobs"] for d in mapped.store.first_map_docs(0, 50)] == [{}] * 5
    first = mapped.store.db.one("SELECT doc FROM first_map_docs ORDER BY map_entry")["doc"]
    assert not re.search(r'"blobs":\s*\{"', first)


# ---------------------------------------------------------------- all of a request, or nothing
class Broken(Exception):
    pass


class Breaks:
    """A registry's database, whose nth write fails."""

    def __init__(self, w):
        self.db, self.seen, self.at = w.store.db, 0, 0
        self.tables = [t for t in re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", db_module.SCHEMA) if t != "meta"]
        for name in ("_raw_execute", "executemany", "insert_numbers"):
            setattr(self.db, name, self._counted(name, getattr(self.db, name)))

    def _counted(self, name, real):
        def call(sql, *a, **k):
            if name == "insert_numbers" or re.match(r"\s*(INSERT|UPDATE|DELETE)\b(?! INTO meta| meta)", sql, re.I):
                self.seen += 1
                if self.seen == self.at:
                    raise Broken(sql[:80])
            return real(sql, *a, **k)
        return call

    def held(self):
        self.at = 0
        return {t: sorted(map(repr, (tuple(r.values()) for r in self.db.query(f"SELECT * FROM {t}"))))
                for t in self.tables}


def test_a_request_that_fails_leaves_nothing_behind(tmp_path):
    """Of 35 kinds of request, 15 wrote their parts one by one. One that failed in between left an account whose key
    the log did not know, a case whose stamp's owner never heard of it, or a change that no entry of the log told of."""
    arbiter, second, late = generate_key(), generate_key(), generate_key()
    w = _world(tmp_path, arbiter_keys=json.dumps([public_jwk(arbiter), public_jwk(second)]))
    w.http = TestClient(w.app, raise_server_exceptions=False)
    w.store.undelivered_alerts(0)
    a, b = _owner(w, "A", public_contact="a@a.example"), _owner(w, "B")
    anyone, judge, other = (Client("http://testserver", k, http=w.http) for k in (None, arbiter, second))
    w.verifier.ok["a.example"] = a.add_domain(a.oid, "a.example")["challenge"]
    share = {"policy": {"preset": "standard"}, "exclusive": False}

    def stamp(c, *files, **kw):
        return c.register({"files": [_file(i) for i in files]}, title="t", **kw)["stamp"]["id"]
    plain, gone, shared, theirs = stamp(a, 1), stamp(a, 2), stamp(a, 3, **share), stamp(b, 3, **share)
    stamp(b, 5, **share)
    cases = {}
    for n, name in enumerate(("open", "noticed", "decided", "appealed", "overdue")):
        cases[name] = anyone.dispute(stamp(a, 20 + n), "C", "c@x.example", "r")["id"]
    for name in ("noticed", "overdue"):
        judge.arbiter_statement(cases[name], "notice", days=5, sent_to="x")
    for name in ("decided", "appealed"):
        judge.arbiter_statement(cases[name], "decide", status="upheld", reason="r", without_notice=True)
    a.appeal(cases["appealed"], "wrong")
    w.store.db.execute("UPDATE disputes SET respond_by = 1 WHERE id = ?", (cases["overdue"],))
    agent = Client("http://testserver", generate_key(), http=w.http).create_agent("Agent")["agent"]["id"]
    waits = Client("http://testserver", late, http=w.http).recovery_request(b.oid)["recovery"]["id"]
    due = Client("http://testserver", generate_key(), http=w.http).recovery_request(b.oid)["recovery"]["id"]
    w.store.add_codesign_key(a.oid, "c" * 64, "A Ltd", "CA")
    for c in (a, b):
        c.set_webhook(c.oid, "https://x.example/x", "json")
    w.app.state.alerts.stop()        # what is sent is no part of a request

    def new(**kw):
        return lambda: Client("http://testserver", generate_key(), http=w.http).create_owner(
            "New", "me@x.example", **kw)
    page = json.dumps({"o": a.oid, "s": "li", "n": "N", "p": None, "c": ["ACCOUNT"], "e": int(time.time()) + 600},
                      separators=(",", ":"), sort_keys=True)
    form = {"pending": page, "accept": "yes",
            "tag": hmac.new(w.store.secret(), b"li-confirm|" + page.encode(), hashlib.sha256).hexdigest()}
    requests = {
        "an account": new(public_contact="n@x.example", accept_terms=w.settings.terms_version),
        "the Terms": lambda: a.accept_terms(a.oid, w.settings.terms_version),
        "a contact": lambda: a.set_contact(a.oid, "b@a.example"),
        "a sign-in": lambda: w.http.post("/v1/identity/linkedin/confirm", data=form),
        "a recovery": lambda: Client("http://testserver", generate_key(), http=w.http).recovery_request(a.oid),
        "a cancelled recovery": lambda: b.recovery_cancel(waits),
        "a domain": lambda: a.add_domain(a.oid, "c.example"),
        "a proven domain": lambda: a.verify_domain(a.oid, "a.example"),
        "a webhook": lambda: a.set_webhook(a.oid, "https://y.example/x", "json"),
        "a key given up": lambda: a.withdraw_codesign_key(a.oid, "c" * 64),
        "an agent": lambda: Client("http://testserver", generate_key(), http=w.http).create_agent("Other"),
        "a stamp": lambda: a.register({"files": [_file(100), _file(5)]}, title="n", **share),
        "more files": lambda: _upload(a, shared, [_file(101), _file(5)]),
        "a policy": lambda: a.set_policy(plain, {"default": "allow"}),
        "a policy that waits": lambda: a.set_policy(shared, {"default": "allow"}),
        "a policy of two": lambda: b.set_policy(theirs, {"default": "allow"}),
        "a listing": lambda: a.set_listed(plain, False),
        "an attestation": lambda: a.attest(plain),
        "a withdrawal": lambda: a.withdraw(gone),
        "a ticket": lambda: a.move_ticket(a.oid, "https://z.example", [plain]),
        "a revocation": lambda: a.revoke("some"),
        "a check": lambda: anyone.check({"files": [_file(1), _file(3)]}, use="port"),
        "a case": lambda: anyone.dispute(plain, "C", "c@x.example", "r"),
        "a notice": lambda: judge.arbiter_statement(cases["open"], "notice", days=5, sent_to="x"),
        "a decision": lambda: judge.arbiter_statement(cases["noticed"], "decide", status="upheld", reason="r",
                                                      without_notice=True),
        "an appeal's decision": lambda: other.arbiter_statement(cases["appealed"], "decide-appeal", status="rejected",
                                                                reason="r"),
        "an origin": lambda: judge.arbiter_origin(plain, "confirm-origin", [_file(1)["sha256"]], "seen"),
        "an appeal": lambda: a.appeal(cases["decided"], "no"),
        "a lapse": lambda: w.store.lapse_overdue_notices(),
        "a stamp's status": lambda: admin.set_stamp_status(w.store, plain, "suspended"),
        "an owner's status": lambda: admin.set_owner_status(w.store, b.oid, "suspended"),
        "an owner's name": lambda: admin.edit_owner(w.store, a.oid, name="A2", url="https://a.example"),
        "an identity": lambda: admin.verify_identity(w.store, a.oid, "A Person"),
        "a domain by hand": lambda: admin.verify_domain(w.store, a.oid, "d.example"),
        "an approval": lambda: admin.approve_recovery(w.store, due, "seen", days=0),
        "a new key": lambda: w.store.apply_due_recoveries(),
        "an agent's trust": lambda: admin.trust_agent(w.store, agent, "trusted"),
        "an agent's limit": lambda: admin.set_agent_limit(w.store, agent, 50),
    }
    breaks, writes = Breaks(w), {}
    before = breaks.held()
    for name, send in requests.items():
        for at in range(1, 200):
            breaks.seen, breaks.at = 0, at
            try:
                got = send()
                failed = getattr(got, "status_code", 200) >= 500
            except (Broken, RegistryError) as e:
                assert isinstance(e, Broken) or e.status == 500, (name, at, e)
                failed = True
            fired = breaks.seen >= at
            after = breaks.held()
            if not fired:
                assert not failed and after != before, (name, at)
                before, writes[name] = after, at - 1
                break
            assert after == before, (name, at, [t for t in after if after[t] != before[t]])
    assert set(writes) == set(requests) and sum(writes.values()) > 100, writes
