# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""What a registry keeps for good has bounds (0.7.8): the entries of its public log, accounts and keys, cases, and the
evidence of its maps. And a request changes all that it should, or nothing."""

import concurrent.futures
import hashlib
import hmac
import json
import re
import threading
import time
from types import SimpleNamespace

import pytest

try:
    from fastapi import HTTPException
    from fastapi.testclient import TestClient
    from grantstamp_server import admin, answers
    from grantstamp_server import app as app_module
    from grantstamp_server import db as db_module
    from grantstamp_server import nodemap, ratelimit
    from grantstamp_server import store as store_module
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.logtree import leaf_bytes
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed (pip install -e ./server)", allow_module_level=True)

from conftest import FakeVerifier, sqlite_only
from grantstamp import claims, cli, tlog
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


def _signed(c, path, body):
    raw = json.dumps(body).encode()
    return {"content": raw, "headers": {"content-type": "application/json",
                                        **sign_request("POST", "http://testserver" + path, raw, c.key)}}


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


def test_a_tokens_id_is_bounded_by_its_bytes(world):
    """It is part of a key of the database, which holds so many bytes, and a letter can take four."""
    c = _owner(world)
    c.register({"files": [_file(1)]}, title="t")
    for jti, status in (("\u4e2d" * 333, 200), ("\u4e2d" * 334, 400), ("x" * 1000, 200), ("x" * 1001, 400), ("", 400),
                        (None, 400), (7, 400)):
        r = world.http.post("/v1/tokens/revoke", **_signed(c, "/v1/tokens/revoke", {"jti": jti}))
        assert r.status_code == status, (jti, r.text)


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
    """Each request adds an entry and an alert, so they count by address, and the log and the owner hear of so many a
    day. Past those they hear of one once it is proven, so requests of strangers never keep out the owner's own."""
    c = _owner(world)

    def ask(address, oid=c.oid):
        http = TestClient(world.app, headers={"x-forwarded-for": address})
        return Client("http://testserver", generate_key(), http=http).recovery_request(oid)["recovery"]
    for n in (1, 2, 3):
        rids = [ask(f"198.51.100.{n}")["id"] for _ in range(2)]
        assert "at most 2 requests a day" in _refused(429, ask, f"198.51.100.{n}")
    assert ask("198.51.100.3", _owner(world, "Other").oid)["status"] == "pending"      # of another account
    monkeypatch.setattr(app_module, "RECOVERIES_A_DAY", 7)
    ratelimit_of(world)._buckets.pop(f"recovery:{c.oid}")
    own = [ask(f"203.0.113.{n}")["id"] for n in range(7)][0]

    def told():
        return [a["kind"] for a in world.store.db.query("SELECT kind FROM alerts WHERE owner_id = ?", (c.oid,))]
    heard = _kinds(world.store), told()
    late, later = ask("203.0.113.9")["id"], ask("203.0.113.10")["id"]
    assert (_kinds(world.store), told()) == heard
    assert {late, later} <= {r["id"] for r in world.store.open_recoveries(c.oid)}
    world.store.cancel_recovery(later, "owner")
    assert _kinds(world.store)[len(heard[0]):] == ["owner.recovery_requested", "owner.recovery_cancelled"]
    world.store.approve_recovery(late, "operator", 7)
    assert _kinds(world.store)[-2:] == ["owner.recovery_requested", "owner.recovery_approved"]
    assert len(told()) == len(heard[1]) + 3 and told().count("recovery-approved") == 1
    world.store.cancel_recovery(late, "owner")                                       # and only once
    assert _kinds(world.store)[-2:] == ["owner.recovery_approved", "owner.recovery_cancelled"]
    # one that nobody proved waits for a month, and the owner's list is short again
    world.store.db.execute("UPDATE recoveries SET created = created - ? WHERE id <> ?", (31 * 86_400, own))
    world.app.state.cache.pop("lapse", None)
    world.app.state.sweep()
    assert [r["id"] for r in world.store.open_recoveries(c.oid)] == [own]
    assert world.http.get(f"/v1/recovery/{rids[0]}").json()["status"] == "lapsed"
    assert world.store.approve_recovery(rids[0], "operator", 7) is None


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
    # one that 0.7.7 added under its path keeps it, while its directory lists the key that it had
    w2, had = _world(tmp_path, "second"), generate_key()
    old = w2.store.create_agent("https://a.example/x", "https://a.example/x", None, public_jwk(had))
    keys["https://a.example/x"] = k = generate_key()
    also = [public_jwk(had)]
    monkeypatch.setattr(app_module, "fetch_key_directory", lambda url, **kw: [*directory(url), *also])
    assert Client("http://testserver", k, http=w2.http, signature_agent="https://a.example/x").check(bundle)
    assert w2.store.key_info(thumbprint(k))["pid"] == old["id"]
    also.clear()                                 # and from then on, whatever its directory lists
    keys["https://a.example/x"] = k = generate_key()
    assert Client("http://testserver", k, http=w2.http, signature_agent="https://a.example/x").check(bundle)
    assert w2.store.key_info(thumbprint(k))["pid"] == old["id"]


def test_an_account_that_names_an_agents_address_is_not_that_agent(tmp_path, monkeypatch):
    """Whoever registers an agent says its address, which nobody checks. So the agent whose key directory is there has
    an account of its own, with a rate and a trust of its own (tenth review of 0.7.8)."""
    w = _world(tmp_path)
    real, other = generate_key(), generate_key()
    monkeypatch.setattr(app_module, "fetch_key_directory", lambda url, **kw: [public_jwk(real)])
    for url in ("https://agent.example", "https://agent.example/dir"):
        stranger = Client("http://testserver", other if url.endswith("e") else generate_key(), http=w.http)
        stranger.create_agent("Some agent", url)
    c = Client("http://testserver", real, http=w.http, signature_agent="https://agent.example/dir")
    assert c.whoami()["kind"] == "agent"
    pids = [w.store.key_info(thumbprint(k))["pid"] for k in (real, other)]
    assert pids[0] != pids[1] and len(w.store.db.query("SELECT id FROM agents")) == 3
    admin.trust_agent(w.store, pids[0])
    assert Client("http://testserver", other, http=w.http).whoami()["class"] == "registered"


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


# ---------------------------------------------------------------- limits by the minute and by the day
def test_limits_that_still_count_outlast_those_that_are_full_again(monkeypatch):
    """The registry keeps so many callers in memory. When it makes room, it forgets those whose limit is full again.
    The others stay, and of too many of them those that fill last."""
    now = [1000.0]
    monkeypatch.setattr(ratelimit.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(ratelimit, "MOST", 100)
    limiter = ratelimit.RateLimiter({"anonymous": 60, "none": 0})
    day = {"cap": 10, "per": 86_400}
    assert limiter.allow("day", "x", 10, **day)[0] and not limiter.allow("day", "x", 1, **day)[0]
    assert limiter.credit("worked", "anonymous", 100, "c1") and not limiter.allow("off", "none")[0]
    for i in range(98 + 5 * 50):                    # each from another address, 50 a second
        now[0] += 0.02
        assert limiter.allow(f"a{i}", "anonymous", 1)[0]
        assert len(limiter._buckets) <= 100
    assert not limiter.allow("day", "x", 1, **day)[0] and limiter._buckets["worked"].tokens == 160
    assert "off" not in limiter._buckets and not limiter.allow("off", "none")[0]
    for i in range(500):                            # as many at once, each with a minute to wait
        assert limiter.allow(f"b{i}", "anonymous", 60)[0]
        assert len(limiter._buckets) <= 100
    assert not limiter.allow("day", "x", 1, **day)[0] and not limiter.allow("b499", "anonymous", 1)[0]
    now[0] += 86_400 / 10
    assert limiter.allow("day", "x", 1, **day)[0] and not limiter.allow("day", "x", 1, **day)[0]
    monkeypatch.setattr(limiter, "_pow_most", 3)    # challenges that were used are kept while they could come again
    assert all(limiter.credit("worked", "anonymous", 1, f"d{i}") for i in range(5))
    assert not limiter.credit("worked", "anonymous", 1, "d0") and limiter._pow_most == 100_000
    now[0] += 601
    limiter._pow_most = 3
    assert limiter.credit("worked", "anonymous", 1, "e") and set(limiter._used_pow) == {"e"}


def _reads(w, monkeypatch):
    """Every statement that the database is asked, from now on."""
    asked = []
    for name in ("query", "execute", "binary"):
        real = getattr(w.store.db, name)
        monkeypatch.setattr(w.store.db, name, lambda *a, _real=real, **k: asked.append(a[0]) or _real(*a, **k))
    return asked


def test_every_public_read_of_the_database_has_a_rate(world, monkeypatch):
    """The registry asks before it reads anything, whichever route it is, one added later too. What comes from memory
    or from a file is free, and so are the counts that the registry looks up twice a minute at most."""
    c = _owner(world, public_contact="a@a.example")
    names = {"oid": c.oid, "sid": c.register({"files": [_file(1)]}, title="t")["stamp"]["id"], "seq": 1, "rid": "x"}
    names["dsp"] = c.dispute(names["sid"], "C", "c@x.example", "r")["id"]
    names["aid"] = Client("http://testserver", generate_key(), http=world.http).create_agent("An agent")["agent"]["id"]
    world.app.state.log_tree.sync()                      # which reads new entries once, whoever asks first
    asked, limiter = _reads(world, monkeypatch), ratelimit_of(world)
    key = "log:" + world.store.principal_hash("ip:testclient")
    paths = {re.sub(r"\{(\w+)(:path)?\}", lambda m: str(names.get(m[1], m[0])), r.path) for r in world.app.routes
             if "GET" in getattr(r, "methods", ())} - {"/v1/status", "/v1/stats"}
    paths |= {"/log/tile/entries/000.p/2", "/log/tile/0/000.p/2"}
    reading = set()
    for path in paths:
        limiter._buckets.clear(), asked.clear()
        first = world.http.get(path, follow_redirects=False)
        if asked:
            reading.add(path)
            assert key in limiter._buckets, (path, asked)
            limiter.spend(key, "log", 2 * MANY)          # two minutes' worth, so none is left for one
            asked.clear()
            r = world.http.get(path, follow_redirects=False)
            assert (r.status_code, asked) == (429, []), (path, first.status_code, asked)
            assert r.headers["retry-after"] == "30" and "a minute are answered" in r.json()["detail"]["hint"]
    assert len(reading) >= 20 and {"/log/checkpoint", "/log/tile/entries/000.p/2", "/v1/log/first-maps", "/v1/log",
                                   f"/v1/stamps/{names['sid']}/proof", f"/s/{names['sid']}/badge.svg"} <= reading
    for path in ("/v1/pow", "/log/tile/0/000.p/2", "/healthz", "/v1/status"):
        limiter.spend(key, "log", 2 * MANY)
        assert path not in reading and world.http.get(path).status_code == 200, path


def test_a_client_past_its_rate_asks_for_a_challenge_and_says_why_when_there_is_none(world, monkeypatch):
    world.settings.limits["anonymous"] = 1
    world.settings.pow_bits = 4
    http, asked = world.http, []

    class Asks:
        def request(self, method, url, **kw):
            asked.append(url)
            return http.request(method, url, **kw)

        def get(self, url):
            asked.append(url)
            return http.get(url) if len(asked) < 5 else SimpleNamespace(status_code=503, json=dict)
    c = Client("http://testserver", http=Asks())
    ratelimit_of(world)._buckets.clear()
    for _ in range(2):                                    # the second pays with work, and has 59 left
        assert c.check({"files": [_file(1)]})["verdict"]["decision"] == "no-claim"
    assert [url.rpartition("/")[2] for url in asked] == ["check", "check", "pow", "check"]
    ratelimit_of(world).spend("anonymous:" + world.store.principal_hash("ip:testclient"), "anonymous", 60)
    assert "rate limit exceeded" in _refused(429, c.check, {"files": [_file(1)]})
    assert [url.rpartition("/")[2] for url in asked[4:]] == ["check", "pow"]


def test_a_long_public_read_costs_by_what_it_takes(mapped, monkeypatch):
    c = _owner(mapped)
    sid = c.register({"files": [_file(i) for i in range(9)]}, title="t")["stamp"]["id"]
    for i in range(20):
        c.register({"files": [_file(100 + i)]}, title="t")
    mapped.app.state.maps.refresh(force=True)
    limiter = ratelimit_of(mapped)
    monkeypatch.setattr(ratelimit, "time", SimpleNamespace(monotonic=lambda: 5.0))   # nothing refills

    def cost(path):
        limiter._buckets.clear()
        r = mapped.http.get(path)
        assert r.status_code == 200, r.text
        (log,) = [b for k, b in limiter._buckets.items() if k.startswith("log:")]
        return MANY - log.tokens, len(r.content)
    assert cost(f"/v1/stamps/{sid}")[0] == pytest.approx(1, abs=0.01)
    monkeypatch.setattr(app_module, "READ_UNIT", 100)
    for path in ("/v1/log/commits", "/v1/log/first-maps?after=0&limit=50", "/log/tile/entries/000.p/40",
                 f"/v1/owners/{c.oid}"):
        units, size = cost(path)
        # evidence counts whole for each upload, though what two uploads have in common is sent once
        assert 1 + size / 100 / 3 < units < 1 + size / 100 * 2.5, (path, units, size)
    assert cost("/v1/log?limit=40")[0] == pytest.approx(1.4, abs=0.01)       # by the number of its entries
    # a proof by those, and by the claims and payloads beside them. Any other read by the size of its answer
    signed, said = (sum(len(x[k]) for x in mapped.store.db.query(f"SELECT {k} FROM {t}")) for k, t in (
        ("jws", f"claims WHERE stamp_id = '{sid}'"), ("payload", "log l JOIN log_openings o ON o.seq = l.seq "
                                                      f"WHERE subject = '{sid}'")))
    n = len(mapped.http.get(f"/v1/stamps/{sid}/proof").json()["owner_log"])
    assert signed > 500 and said > 100
    assert cost(f"/v1/stamps/{sid}/proof")[0] == pytest.approx(1 + (2 + n) / 100 + (signed + said) / 100, abs=0.05)
    units, size = cost(f"/v1/stamps/{sid}")
    assert units == pytest.approx(size / 100, abs=0.01) and size > 500
    # a page of evidence has one address, so a cache in front of the registry keeps one copy of it
    entry = mapped.store.db.one("SELECT seq FROM log WHERE kind = 'map.generation'")["seq"]
    for query, status in ((f"after={entry - 1}&limit=1", 200), (f"after={entry}", 200), ("limit=50", 200),
                          (f"limit=1&after={entry}", 400), (f"after=0{entry}", 400), (f"after=%2B{entry}", 400),
                          (f"after={entry}&after={entry}", 400), (f"after={entry}&", 400), ("x=1", 400),
                          ("after=1&limit=1", 400 if entry > 2 else 200)):
        assert mapped.http.get(f"/v1/log/first-maps?{query}").status_code == status, query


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
    # past them an owner who can be found opens one a day all the same
    assert "too many cases" in _refused(429, c.dispute, sid, "C", "c@x.example", "r")
    w.store.domain_challenge(c.oid, "c.example", "k"), w.store.mark_domain_verified(c.oid, "c.example", "dns")
    named = _owner(w, "Named")
    w.store.set_identity(named.oid, "operator", "s", "Name", None, [])
    for owner in (c, named):
        assert owner.dispute(sid, "C", "c@x.example", "r")["status"] == "open"
        assert "too many cases" in _refused(429, owner.dispute, sid, "C", "c@x.example", "r")
    monkeypatch.setattr(app_module, "CASES_A_DAY", 2)
    ratelimit_of(w)._buckets.clear()
    an.dispute(other, "C", "c@x.example", "r"), an.dispute(other, "C", "c@x.example", "r")
    assert "you opened too many cases today" in _refused(429, an.dispute, other, "C", "c@x.example", "r")
    for case in w.store.db.query("SELECT id FROM disputes WHERE stamp_id = ?", (sid,))[:3]:
        admin.resolve_dispute(w.store, case["id"], "rejected", "no", without_notice=True)
    ratelimit_of(w)._buckets.clear()
    an.dispute(sid, "C", "c@x.example", "r")                                    # one that is decided makes room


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
    monkeypatch.setattr(app_module, "KEPT_UNVERIFIED", 1)
    for call in (lambda: c.set_listed(sid, False), lambda: c.set_policy(sid, {"preset": "open"}), lambda: c.attest(sid),
                 lambda: _upload(c, sid, [_file(2)]), lambda: c.register({"files": []}, title="u")):
        assert "this account: 0.0 MB" in _refused(429, call)


ACCOUNTS, NEW, CASES = app_module.UNPROVEN, app_module.NEWCOMERS, app_module.STRANGERS


def test_strangers_share_what_they_add_in_a_day(world, monkeypatch):
    """What each account may add in a day is bounded, and so is what all without a verified domain add together. New
    accounts and cases have a count of their own, so that none of the three keeps out another (eleventh review of
    0.7.8), and all together have one more."""
    monkeypatch.setattr(app_module, "KEPT_LITTLE", 10**9)
    one, two = _owner(world, "One"), _owner(world, "Two")
    sid = one.register({"files": []}, title="t")["stamp"]["id"]
    world.settings.accounts_a_day = MANY
    new = Client("http://testserver", generate_key(), http=world.http)
    calls = {ACCOUNTS: [lambda: two.register({"files": []}, title="t"),
                        lambda: two.set_contact(two.oid, f"a{time.monotonic_ns()}@b.example")],
             NEW: [lambda: _owner(world, "New"), lambda: Client("http://testserver", generate_key(), http=world.http)
                   .create_agent("An agent"), lambda: new.recovery_request(one.oid)],
             CASES: [lambda: two.dispute(sid, "C", "c@x.example", "r"),
                     lambda: Client("http://testserver", http=world.http).dispute(sid, "C", "c@x.example", "r")]}
    limiter = ratelimit_of(world)
    for part in calls:
        limiter._buckets.clear()
        for name, most in app_module.KEPT_SHARED.items():
            limiter.spend(f"kept:{name}", "kept", most - 500 if name == part else 0, cap=most, per=86_400)
        for name, those in calls.items():
            for call in those:
                if name == part:
                    said = _refused(429, call)
                    assert f"{part}: " in said and "no more may be added" in said, said
                    assert ("or verify a domain" in said) == (part == ACCOUNTS)
                    assert (", or write to the registry operator" in said) == (part == NEW)
                else:
                    call()
    # who can be found has no part with strangers
    limiter.spend(f"kept:{CASES}", "kept", 10**8, cap=app_module.KEPT_SHARED[CASES], per=86_400)
    limiter.spend(f"kept:{ACCOUNTS}", "kept", 10**8, cap=app_module.KEPT_SHARED[ACCOUNTS], per=86_400)
    named = _owner(world, "Named")
    world.store.set_identity(named.oid, "operator", "s", "Name", None, [])
    world.store.domain_challenge(two.oid, "two.example", "k")
    world.store.mark_domain_verified(two.oid, "two.example", "dns")
    for owner in (named, two):
        assert owner.dispute(sid, "C", "c@x.example", "r")["status"] == "open"
    two.register({"files": []}, title="t")
    monkeypatch.setattr(app_module, "KEPT_A_DAY", 1)        # an owner with a domain has a limit of its own
    said = _refused(429, two.register, {"files": []}, title="u")
    assert "this account: 0.0 MB" in said and "verify a domain" not in said
    monkeypatch.setattr(app_module, "KEPT_A_DAY", 10**9)
    limiter._buckets["kept:all"].tokens = 1000
    limiter._buckets.pop(f"kept:{two.oid}")
    assert "all accounts together: 100.0 MB" in _refused(429, two.register, {"files": []}, title="u")
    # a domain does not raise what all add together, so no one is told to verify one for that (thirteenth review)
    limiter._buckets.pop(f"kept:{ACCOUNTS}")
    said = _refused(429, one.register, {"files": []}, title="u")
    assert "all accounts together" in said and "verify a domain" not in said


def test_an_ipv6_customer_counts_as_one_address_in_what_stays_for_good(tmp_path, monkeypatch):
    """An IPv6 customer holds a /56 or a /48 (RIPE-690), so 44 of its /64s took all that new accounts share in a day
    (thirteenth review). A /64 counts in its /56 and its /48 too, for new accounts and for the last half of what many
    share. A /56 adds as much as one address, and a /48 four times as much."""
    w = _world(tmp_path, accounts_a_day=3)

    def at(address):
        return Client("http://testserver", generate_key(), http=TestClient(w.app, headers={
            "x-forwarded-for": address}))
    for i in range(3):   # three /64s of one /56
        at(f"2001:db8:0:{i}::1").create_owner(f"A{i}")
    said = _refused(429, at("2001:db8:0:9::1").create_owner, "B")
    assert "at most 3 new accounts and recoveries a day come from one address or IPv6 /56, and 12 from one IPv6 /48" \
        in said
    for i in range(9):   # other /56s of the same /48, up to four times as many in all
        at(f"2001:db8:0:{(i + 1) << 8:x}::1").create_owner(f"C{i}")
    _refused(429, at("2001:db8:0:ff00::1").create_owner, "D")
    at("2001:db8:1::1").create_owner("E")                    # another /48 is another customer
    at("192.0.2.1").create_owner("F")
    assert len(w.store.db.query("SELECT id FROM owners")) == 14
    # the last half of what new accounts share: so much for a /56, and four times as much for its /48
    w.settings.accounts_a_day = MANY
    monkeypatch.setattr(app_module, "KEPT_LITTLE", 3000)       # two accounts
    monkeypatch.setitem(app_module.KEPT_SHARED, NEW, 30_000)   # twenty
    limiter = ratelimit_of(w)
    limiter._buckets.clear()
    for i in range(10):                                        # the first half, from one address
        at("192.0.2.9").create_owner(f"G{i}")
    assert "what is left is for addresses that added less" in _refused(429, at("192.0.2.9").create_owner, "H")
    for i in range(8):                                         # two from each of four /56s of one /48
        at(f"2001:db8:2:{(i // 2) << 8 | i % 2:x}::1").create_owner(f"I{i}")
    assert "what is left is for" in _refused(429, at("2001:db8:2:ff00::1").create_owner, "J")
    at("2001:db8:3::1").create_owner("K")                    # another customer still finds room


def test_the_last_half_of_what_many_share_is_for_those_who_add_little(world, monkeypatch):
    """However many accounts one address has, half of what many share in a day is left to the others."""
    monkeypatch.setattr(app_module, "KEPT_LITTLE", 5000)
    monkeypatch.setitem(app_module.KEPT_SHARED, ACCOUNTS, 60_000)
    monkeypatch.setattr(app_module, "KEPT_UNVERIFIED", 10**9)
    many, n = _owner(world, "Many"), 0
    ratelimit_of(world)._buckets.clear()
    with pytest.raises(RegistryError, match="what is left is for addresses that added less"):
        for n in range(30):
            many.register({"files": []}, title="t")
    left = ratelimit_of(world)._buckets[f"kept:{ACCOUNTS}"].tokens
    assert n > 5 and 30_000 - 1 < left < 30_000 + 5000
    again = _owner(world, "Again")                           # another account, and the same address
    said = _refused(429, again.register, {"files": []}, title="t")
    assert "what is left is for" in said and "opened fewer" not in said   # that is said of new accounts only
    few = Client("http://testserver", generate_key(), http=TestClient(world.app, headers={
        "x-forwarded-for": "192.0.2.7"}))
    few.create_owner("Few")
    few.register({"files": []}, title="t")
    assert ratelimit_of(world)._buckets[f"kept:{ACCOUNTS}"].tokens < left - 1000


def test_no_limit_on_accounts_is_no_limit_on_what_they_share(world):
    """GRANTSTAMP_ACCOUNTS_A_DAY=0 turns off what new accounts add together too, as docs/05 says (a change that the
    fourteenth review made went unseen)."""
    limiter = ratelimit_of(world)
    limiter.spend(f"kept:{NEW}", "kept", 10**9, cap=app_module.KEPT_SHARED[NEW], per=86_400)
    _owner(world, "Unlimited")
    assert limiter._buckets[f"kept:{NEW}"].tokens < 0


def test_the_last_half_of_what_new_accounts_share_is_for_addresses_that_opened_few(tmp_path, monkeypatch):
    """An address that opened 68 accounts still added less than 100 KB, so 44 addresses used up what new accounts share
    in a day (fourteenth review). The last half of it is for addresses that opened fewer than five that day, at any
    pace: one that opens one an hour is not one of few for long."""
    w = _world(tmp_path, accounts_a_day=100)
    monkeypatch.setattr(app_module, "KEPT_LITTLE", 10**9)       # bytes decide nothing here
    monkeypatch.setitem(app_module.KEPT_SHARED, NEW, 30_000)    # twenty accounts

    def at(address):
        return Client("http://testserver", generate_key(), http=TestClient(w.app, headers={
            "x-forwarded-for": address}))
    for i in range(10):                                          # five of few, and five in the first half
        at("192.0.2.1").create_owner(f"A{i}")
    assert "what is left is for addresses that added less" in _refused(429, at("192.0.2.1").create_owner, "A")
    for i in range(5):
        at("192.0.2.2").create_owner(f"B{i}")
    assert "what is left is for" in _refused(429, at("192.0.2.2").create_owner, "B")
    at("192.0.2.3").create_owner("C")
    limiter = ratelimit_of(w)

    def later(seconds):   # what the addresses opened counts as that much older
        for key, bucket in limiter._buckets.items():
            if key.startswith(("accounts:", "few-accounts:")):
                bucket.updated -= seconds
    later(3_600)          # one an hour would stay one of few, if few were counted by what is left of a hundred
    assert "what is left is for" in _refused(429, at("192.0.2.2").create_owner, "B")
    later(86_400 // 5)
    at("192.0.2.2").create_owner("B5")


def test_a_network_whose_parts_each_opened_few_is_not_one_of_few_when_it_opened_many(tmp_path, monkeypatch):
    """Each /56 and /64 of a /48 may have opened few, and the /48 many. Then none of them is one of few (changes made
    to the code on purpose that the fifteenth review found unseen)."""
    w = _world(tmp_path, accounts_a_day=100)
    monkeypatch.setattr(app_module, "KEPT_LITTLE", 10**9)       # bytes decide nothing here
    monkeypatch.setattr(app_module, "FEW_ACCOUNTS", 1)          # one from a /64 or a /56, four from a /48
    monkeypatch.setitem(app_module.KEPT_SHARED, NEW, 30_000)
    ratelimit_of(w).spend(f"kept:{NEW}", "kept", 15_001, cap=30_000, per=86_400)   # only the last half is left

    def at(address):
        return Client("http://testserver", generate_key(), http=TestClient(w.app, headers={
            "x-forwarded-for": address}))
    for i in range(4):
        at(f"2001:db8:1:{i + 1}00::1").create_owner(f"A{i}")
    said = _refused(429, at("2001:db8:1:500::1").create_owner, "A")
    assert "opened fewer than 1 accounts from one address or IPv6 /56, or 4 from one IPv6 /48" in said
    at("2001:db8:2:100::1").create_owner("B")


def test_a_case_counts_by_the_bytes_that_it_takes(world):
    """A letter can take four bytes of a text, and twelve in a list (eleventh review of 0.7.8)."""
    sid = _owner(world).register({"files": []}, title="t")["stamp"]["id"]
    ratelimit_of(world)._buckets.clear()
    an = Client("http://testserver", http=world.http)
    an.dispute(sid, "C", "c@x.example", "\U0001f600" * 4000, ["\U0001f600" * 500] * 20)
    row = world.store.db.one("SELECT reason, evidence FROM disputes")
    takes = len(row["reason"].encode()) + len(row["evidence"].encode())
    count = app_module.KEPT_SHARED[CASES] - ratelimit_of(world)._buckets[f"kept:{CASES}"].tokens
    assert takes > 130_000 and count == pytest.approx(takes + 2000, abs=10)


def test_the_accounts_of_one_address_change_only_so_often_in_a_day(world, monkeypatch):
    """Each change of an account is an entry of the public log, which stays. Those that come from one address count
    together, whichever accounts they are of (tenth review of 0.7.8)."""
    monkeypatch.setattr(app_module, "CHANGES_FROM_ONE", 3)
    one, two = _owner(world, "One"), _owner(world, "Two")
    one.set_contact(one.oid, "a@one.example"), two.set_contact(two.oid, "a@two.example")
    before = ratelimit_of(world)._buckets[f"kept:{two.oid}"].tokens
    one.accept_terms(one.oid, world.settings.terms_version)
    assert "accounts changed 3 times from this address" in _refused(429, two.set_contact, two.oid, "b@two.example")
    assert ratelimit_of(world)._buckets[f"kept:{two.oid}"].tokens == before < app_module.KEPT_UNVERIFIED
    two.http = TestClient(world.app, headers={"x-forwarded-for": "192.0.2.7"})
    two.set_contact(two.oid, "b@two.example")


def test_a_database_with_no_room_left_takes_nothing_new_and_checks_go_on(tmp_path, monkeypatch, caplog):
    """A hosted database that is full refuses every write, and a check writes what it found. So once the database takes
    as much as it may, the registry takes nothing new, and a check leaves nothing. What the quotas count can miss
    something, and this looks at the database itself."""
    w = _world(tmp_path)
    c = _owner(w, public_contact="a@a.example")
    sid = c.register({"files": [_file(1)]}, title="t")["stamp"]["id"]
    size = w.store.database_bytes()
    assert w.settings.room() == 900_000_000 and size > 50_000
    assert [Settings(quota_features_total=n).room() for n in (0, 1000)] == [0, 100_000_000]
    assert Settings(db_room=0).room() == 0
    monkeypatch.setenv("GRANTSTAMP_DB_ROOM", "5000")
    assert Settings.from_env().room() == 5000
    full = _world(tmp_path, db_room=size)
    c.http = full.http
    for call in (lambda: c.register({"files": []}, title="u"), lambda: _upload(c, sid, [_file(2)]),
                 lambda: c.set_policy(sid, {"preset": "open"}), lambda: c.set_listed(sid, False),
                 lambda: _owner(full, "New")):
        assert "this registry is full" in _refused(507, call)
    agent = Client("http://testserver", generate_key(), http=full.http)
    agent.create_agent("An agent")
    found = agent.check({"files": [_file(1)]})
    assert found["verdict"]["band"] == "exact" and found["matches"][0]["stamp"]["id"] == sid
    assert _events(full) == [] and c.alerts()["alerts"] == []
    assert full.http.get("/v1/status").json()["database"]["bytes_limit"] == size
    assert "GRANTSTAMP_DB_ROOM" in caplog.text
    c.withdraw(sid)                                        # what gives room back is never refused
    monkeypatch.setattr(full.store, "database_bytes", lambda: size - 1)
    full.app.state.cache.pop("full")                       # a minute later
    assert c.register({"files": [_file(3)]}, title="u")["stamp"]["id"]


def test_what_a_change_tells_others_counts_as_what_it_adds(world, monkeypatch):
    """An upload writes an alert for each stamp of others that shares its files, and a withdrawal frees no alert. So
    what it wrote counts, once it is known, and the account's next change may have to wait."""
    first, second = (_owner(world, n, public_contact=f"a@{n}.example") for n in ("one", "two"))
    for i in range(3):
        first.register({"files": [_file(1)]}, title=f"t{i}", exclusive=False)
    limiter, key = ratelimit_of(world), f"kept:{second.oid}"
    left = lambda k=key: limiter._buckets[k].tokens  # noqa: E731
    monkeypatch.setattr(ratelimit, "time", SimpleNamespace(monotonic=lambda now=time.monotonic(): now))
    limiter._buckets.clear()    # and the clock stands still: a slow machine gets no room back while it works
    second.register({"files": [_file(9)]}, title="alone", exclusive=False)
    alone = app_module.KEPT_UNVERIFIED - left()
    before, pool = left(), left(f"kept:{ACCOUNTS}")
    sid = second.register({"files": [_file(1)]}, title="alone", exclusive=False)["stamp"]["id"]
    told = 3 * app_module.ALERT_BYTES
    assert before - left() == pytest.approx(alone + told, abs=50) and pool - left(f"kept:{ACCOUNTS}") == \
        pytest.approx(alone + told, abs=50)
    before = left()
    assert second.set_policy(sid, {"preset": "open"})["pending"]          # each of the three is asked to agree
    assert before - left() > told
    monkeypatch.setattr(app_module, "ALERT_BYTES", 10**7)
    second.register({"files": [_file(1)]}, title="more", exclusive=False)
    assert left() < 0 and "this account: 5.0 MB" in _refused(429, second.register, {"files": []}, title="then")
    second.withdraw(sid)


@sqlite_only
def test_room_that_sqlite_uses_again_is_free(world):
    c = _owner(world)
    before = world.store.database_bytes()
    sid = c.register({"files": [_file(i) for i in range(2000)]}, title="t")["stamp"]["id"]
    held = world.store.database_bytes()
    c.withdraw(sid)
    assert held > before + 500_000 and world.store.database_bytes() < before + 200_000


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
def test_a_domain_that_does_not_count_yet_counts_in_no_quota(tmp_path):
    """An owner's own quota and the pool of those without a verified domain go by the same domains: one that is new to
    this registry counts for neither."""
    w = _world(tmp_path, quota_features_unverified_total=1000)
    a, b = _owner(w, "A"), _owner(w, "B")
    for c in (a, b):
        w.store.domain_challenge(c.oid, f"{c.oid[4:]}.example", "k")
        w.store.mark_domain_verified(c.oid, f"{c.oid[4:]}.example", "dns")
    a.register({"files": [_file(i) for i in range(160)]}, title="t")                      # 850
    assert w.store.features_stored() == {"total": 850, "unverified": 0}
    w.store.db.execute("UPDATE domains SET registered_at = ?", (int(time.time()) - 86_400,))   # bought yesterday
    assert not w.store.owner_verified(a.oid) and w.store.features_stored() == {"total": 850, "unverified": 850}
    assert "shared by owners without a verified domain" in _refused(
        403, b.register, {"files": [_file(1000 + i) for i in range(30)]}, title="t")


@sqlite_only
def test_the_pages_of_a_long_list_are_read_by_their_entries(world, monkeypatch):
    """SQLite took the index of the subjects for each page, and went through all of the stamp's entries each time."""
    monkeypatch.setattr(store_module, "LOG_PAGE", 5)
    for i in range(23):
        world.store.log_append("owner.move", "own_x", {"n": i})
    asked, real = [], world.store.db.query
    monkeypatch.setattr(world.store.db, "query", lambda sql, params=(), **k: (
        asked.append((sql, params)) or real(sql, params, **k)))
    pages = list(world.store.log_pages("own_x"))
    assert [e["seq"] for page in pages for e in page] == list(range(1, 24)) and [len(p) for p in pages] == [5] * 4 + [3]
    for sql, params in asked[2:]:
        plan = " ".join(r["detail"] for r in real("EXPLAIN QUERY PLAN " + sql, params))
        assert "(seq>? AND seq<?)" in plan and "log_subject" not in plan, plan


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
    r = answers.written(said, {"x-test": "1"})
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


# ---------------------------------------------------------------- what checks leave
FEATS = {"s": 0, "h": [f"{i:016x}" for i in range(1, 21)]}


def _events(w):
    return w.store.db.query("SELECT stamp_id, band, decision, use_, qd, n, ts, last FROM events ORDER BY id")


def _earlier(w, seconds):
    """What checks and alerts left happened so much earlier."""
    w.store.db.execute("UPDATE events SET ts = ts - ?, last = last - ?", (seconds, seconds))
    w.store.db.execute("UPDATE alerts SET ts = ts - ?", (seconds,))


def test_a_check_that_is_repeated_is_counted_and_leaves_a_row_for_each_hour(world, monkeypatch):
    """A program may check a folder before each change, all day. What it finds again within an hour, in the same band
    and with the same decision, is one row with a count."""
    c, w = _owner(world, public_contact="a@a.example"), world
    policy = {"default": "allow", "uses": {"train": "deny"}}
    sid = c.register({"files": [_file(1, chunks=FEATS)]}, title="t", policy=policy)["stamp"]["id"]
    one, two = (Client("http://testserver", None, http=w.http, solve_pow=True) for _ in range(2))
    clock = [int(time.time()) // 3600 * 3600 + 60]   # a minute past the hour
    for module in (store_module, app_module):
        monkeypatch.setattr(module, "now", lambda: clock[0])

    def check(caller=one, use="port", files=(1,), at=0):
        clock[0] += at
        return caller.check({"files": [_file(i, chunks=FEATS) for i in files]}, use=use)["verdict"]["decision"]
    assert [check(at=600) for _ in range(5)] == ["allow"] * 5
    (row,) = _events(w)
    assert (row["n"], row["last"] - row["ts"], row["use_"]) == (5, 2400, "port") and row["qd"]
    check(use="analyze")                       # the same band and decision: the same row, which names no use then
    check(files=(1, 1))                        # nor what was sent, once that was not one thing
    (row,) = _events(w)
    assert (row["n"], row["use_"], row["qd"]) == (7, None, None)
    assert check(use="train") == "ask" and [e["n"] for e in _events(w)] == [7, 1]
    monkeypatch.setattr(w.store, "caller_id", lambda who, oid: "another")
    check(caller=two)
    assert [e["n"] for e in _events(w)] == [7, 1, 1]
    monkeypatch.undo()
    _earlier(w, 3600)                          # the next hour
    check()
    assert [e["n"] for e in _events(w)][:3] == [7, 1, 1] and len(_events(w)) == 4
    # what 0.7.7 wrote stands for one check each, and the counts say how many checks there were
    w.store.db.execute("UPDATE events SET n = NULL, last = NULL WHERE decision = 'ask'")
    told = c.alerts()["summary"]
    assert {(r["stamp_id"], r["band"], r["decision"]): r["n"] for r in told} == {
        (sid, "exact", "allow"): 9, (sid, "exact", "ask"): 1}
    assert w.store.stats()["matched_checks_7d"] == 10


def test_a_summary_counts_the_checks_since_a_time(world):
    c = _owner(world, public_contact="a@a.example")
    sid = c.register({"files": [_file(1)]}, title="t")["stamp"]["id"]
    add = lambda ts, last, n: world.store.db.insert(  # noqa: E731
        "events", ("ts", "stamp_id", "owner_id", "band", "principal", "ptype", "use_", "decision", "n", "last"),
        [(ts, sid, c.oid, "high", f"p{ts}", "anonymous", "port", "ask", n, last)])
    for ts, last, n in ((1000, 1000, 1), (2000, 5000, 3), (6000, 7000, 5), (6500, None, None)):
        add(ts, last, n)
    seen = lambda since: [(r["n"], r["last"]) for r in world.store.event_summary(c.oid, since)]  # noqa: E731
    assert seen(0) == [(10, 7000)] and seen(5000) == [(9, 7000)] and seen(5001) == [(6, 7000)] and seen(7001) == []


def test_near_misses_of_the_last_hour_count_however_they_are_kept(world, monkeypatch):
    """Five within an hour tell the owner that someone may be changing a file until it no longer matches."""
    hour = int(time.time()) // 3600 * 3600
    monkeypatch.setattr(store_module, "now", lambda: hour + 1200)
    found = lambda band: [("s1", "o1", band, 0.5, "p1", "anonymous", "port", "ask", "d")]  # noqa: E731
    assert world.store.record_events([]) == {}
    assert [world.store.record_events(found("low")) for _ in range(3)] == [{"s1": n} for n in (1, 2, 3)]
    assert world.store.record_events(found("medium")) == {"s1": 4}   # another band is another row, and counts
    assert world.store.record_events(found("high")) == {}
    assert [(e["band"], e["n"]) for e in _events(world)] == [("low", 3), ("medium", 1), ("high", 1)]
    world.store.db.execute("UPDATE events SET ts = ?, last = ? WHERE band = 'low'", (hour - 3000, hour - 2400))
    assert world.store.record_events(found("low")) == {"s1": 5}      # begun over an hour ago, and went on since
    world.store.db.execute("UPDATE events SET last = ? WHERE ts = ?", (hour - 2401, hour - 3000))
    assert world.store.record_events(found("low")) == {"s1": 3}


def test_a_share_is_the_largest_that_fits():
    for has, most, share in (([], 10, 0), ([3, 4], 10, 4), ([5, 5], 10, 5), ([10, 10], 10, 5), ([1, 100, 100], 21, 10),
                             ([1, 2, 3, 50], 12, 6), ([7], 3, 3), ([1, 1, 1], 0, 0)):
        assert store_module.fair_share(has, most) == share, (has, most)
        assert sum(min(n, share) for n in has) <= most
        assert sum(has) <= most or sum(min(n, share + 1) for n in has) > most


def _history(w, owner, n, kind=None, first=1):
    """So many checks of an owner's stamp, or alerts of one kind, a second apart."""
    if kind is None:
        w.store.db.insert("events", ("ts", "stamp_id", "owner_id", "band", "principal", "ptype", "use_", "decision"),
                          [(t, "s", owner, "high", "p", "anonymous", "port", "ask") for t in range(first, first + n)])
    else:
        w.store.db.insert("alerts", ("id", "ts", "owner_id", "stamp_id", "kind", "detail"),
                          [(f"alr_{owner}{kind}{t}", t, owner, "s", kind, "{}") for t in range(first, first + n)])


def test_the_history_of_checks_has_room_that_owners_share_fairly(world, monkeypatch):
    """Past it the oldest checks go, of the owners who have most of them. What else an owner was told stays."""
    for owner, n in (("own_a", 500), ("own_b", 300), ("own_c", 20)):
        _history(world, owner, n)
        _history(world, owner, n // 10, "match")
        _history(world, owner, n // 20, "probing", first=1000)
        _history(world, owner, 5, "notice")

    def held(table, where="TRUE"):
        rows = world.store.db.query(f"SELECT owner_id, COUNT(*) AS n, MIN(ts) AS first FROM {table} WHERE {where} "
                                    "GROUP BY owner_id")
        return {r["owner_id"]: (int(r["n"]), int(r["first"])) for r in rows}
    world.store.trim_checks(820, 123)                        # as many as there are
    assert held("events") == {"own_a": (500, 1), "own_b": (300, 1), "own_c": (20, 1)}
    world.store.trim_checks(200, 40)                         # 180 stay: 20 and twice 80. Of 36 alerts, 3, 16 and 16
    assert held("events") == {"own_a": (80, 421), "own_b": (80, 221), "own_c": (20, 1)}
    assert held("alerts", "kind <> 'notice'") == {"own_a": (16, 1009), "own_b": (16, 30), "own_c": (3, 1)} \
        and set(held("alerts", "kind = 'notice'").values()) == {(5, 1)}


def test_checks_past_the_room_for_their_history_push_out_the_oldest(world, monkeypatch):
    """The registry looks once an hour, and sooner when many came. What the room is follows the database's."""
    s = Settings(db_room=300_000_000)
    assert s.check_rows() == (200_000, 50_000) and Settings(db_room=0).check_rows() == (0, 0)
    c = _owner(world, public_contact="a@a.example")
    for i in range(3):
        c.register({"files": [_file(1)]}, title=f"t{i}")
    monkeypatch.setattr(Settings, "check_rows", lambda self: (40, 40))
    count, clock = lambda: len(_events(world)), [int(time.time())]
    monkeypatch.setattr(store_module, "now", lambda: clock[0])

    def check(n):
        clock[0] += 1
        http = TestClient(world.app, headers={"x-forwarded-for": f"198.51.100.{n}"})
        assert http.post("/v1/check", json={"bundle": {"files": [_file(1)]}, "use": "port"}).status_code == 200
    for n in range(20):
        check(n)
    assert count() == 60
    world.app.state.sweep()
    assert count() == 36 and sum(world.store.added.values()) == 0
    for n in range(20, 25):
        check(n)
    world.app.state.sweep()                                  # many came since: it does not wait for an hour
    assert count() == 36
    monkeypatch.setattr(Settings, "check_rows", lambda self: (0, 0))
    check(30)
    world.app.state.sweep()
    assert count() == 39


def test_no_kind_of_alert_hides_another(world, monkeypatch, capsys):
    """An owner's list holds the newest of each kind, and says how many more there are."""
    c = _owner(world)
    since = int(time.time()) - 1000
    for kind, n in (("match", 150), ("probing", 101), ("notice", 1), ("co-owner", 100)):
        _history(world, c.oid, n, kind, first=since)
    got = c.alerts()
    kinds = [a["kind"] for a in got["alerts"]]
    assert {k: kinds.count(k) for k in kinds} == {"match": 100, "probing": 100, "notice": 1, "co-owner": 100}
    assert got["more"] == {"match": 50, "probing": 1}
    assert [a["ts"] for a in got["alerts"]] == sorted((a["ts"] for a in got["alerts"]), reverse=True)
    assert min(a["ts"] for a in got["alerts"] if a["kind"] == "match") == since + 50
    monkeypatch.setattr(cli, "client", lambda args, who=None: c)
    cli.cmd_alerts(SimpleNamespace(hours=1, json=False))
    said = capsys.readouterr().out
    assert "50 earlier match alerts in this window are not listed" in said and "\n1 earlier probing alerts" in said
    later = c.alerts(since=since + 120)
    assert "more" not in later and {a["kind"] for a in later["alerts"]} == {"match"} and len(later["alerts"]) == 30


def test_a_change_of_policy_that_waits_tells_each_owner_once(world, monkeypatch):
    """Only the last proposal counts, so it takes the place of the one before. One that waits is no entry in the log,
    so the registry counts it."""
    one, two = (_owner(world, n, public_contact=f"a@{n}.example") for n in ("one", "two"))
    sid, theirs, _also = (c.register({"files": [_file(1)]}, title="t", exclusive=False)["stamp"]["id"]
                          for c in (one, two, two))
    proposed = lambda c: [(a["id"], a["detail"]["policy"]) for a in c.alerts()["alerts"]  # noqa: E731
                          if a["kind"] == "policy-proposed"]
    monkeypatch.setattr(app_module, "WAITS_A_DAY", 5)
    ask = lambda c, s, how: bool(c.set_policy(s, {"default": how}).get("pending"))  # noqa: E731
    assert ask(one, sid, "deny")
    first, entries = proposed(two), world.store.log_head("x")["seq"]
    assert [(asks["train"], asks["port"]) for _id, asks in first] == [("deny", "deny")] * 2     # for each of two stamps
    assert ask(one, sid, "deny") and proposed(two) == first                                     # not told again
    assert ask(one, sid, "ask") and ask(one, sid, "ask")
    second = proposed(two)
    assert [asks["train"] for _id, asks in second] == ["ask"] * 2 and not dict(first).keys() & dict(second).keys()
    assert ask(one, sid, "deny") and world.store.log_head("x")["seq"] == entries
    assert "5 changes of this policy waited" in _refused(429, one.set_policy, sid, {"default": "ask"})
    ratelimit_of(world)._buckets.pop(f"waits:{sid}")
    assert ask(one, sid, "ask") and not ask(two, theirs, "ask")       # it waits for nobody, and both change
    assert {world.store.stamp(x)["policy"]["default"] for x in (sid, theirs)} == {"ask"} and proposed(one) == []


def test_a_change_of_policy_costs_by_what_its_stamp_shares(tmp_path, monkeypatch):
    w = _world(tmp_path, limits={**LIMITS, "change": 10})
    one, two = (_owner(w, n, public_contact=f"a@{n}.example") for n in ("one", "two"))
    files = [_file(i) for i in range(600)]
    sid = one.register({"files": files}, title="t", exclusive=False)["stamp"]["id"]
    two.register({"files": files[:500]}, title="t", exclusive=False)
    left = lambda: ratelimit_of(w)._buckets[f"change:{w.store.principal_hash('owner:' + one.oid)}"].tokens  # noqa: E731
    one.set_policy(sid, {"default": "deny"})
    assert left() == pytest.approx(10 - 1 - 5, abs=0.2)


def test_an_owner_hears_again_of_a_caller_after_some_hours_or_of_another_decision(world):
    """A program that goes on checking the same files is news once, and again some hours later."""
    c = _owner(world, public_contact="a@a.example")
    c.register({"files": [_file(1, chunks=FEATS)]}, title="t",
               policy={"default": "allow", "uses": {"train": "deny"}})
    anyone = Client("http://testserver", None, http=world.http, solve_pow=True)

    def alerts():
        # the newest first, and those of one second in any order
        told = sorted(c.alerts()["alerts"], key=lambda a: (a["ts"], a["detail"]["use"]))
        return [(a["detail"]["use"], a["detail"]["decision"]) for a in told]
    check = lambda use: anyone.check({"files": [_file(1, chunks=FEATS)]}, use=use)  # noqa: E731
    check("port"), check("port"), check("analyze")
    assert alerts() == [("port", "allow")]
    check("train")                                         # what it may not do is news
    assert alerts() == [("port", "allow"), ("train", "ask")]
    _earlier(world, app_module.TELL_AGAIN - 60)
    check("port"), check("train")
    assert len(alerts()) == 2
    _earlier(world, 120)
    check("port"), check("port")
    assert alerts() == [("port", "allow"), ("train", "ask"), ("port", "allow")]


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


def test_a_check_that_takes_long_to_match_costs_more(tmp_path, monkeypatch):
    """A few files can match a great deal. What that takes is known only afterwards, and the caller pays for it then."""
    w = _world(tmp_path, limits={**LIMITS, "anonymous": 30})
    c = _owner(w, public_contact="a@a.example")
    for i in range(3):
        c.register({"files": [_file(1, chunks=FEATS)]}, title=f"t{i}")
    body = {"bundle": {"files": [_file(1, chunks=FEATS)]}, "use": "port"}
    left = lambda: ratelimit_of(w)._buckets["anonymous:" + w.store.principal_hash("ip:testclient")].tokens  # noqa: E731

    def is_left(want, since):   # half a unit comes back each second, and a slow machine takes many
        return want - 0.1 <= left() <= want + 0.1 + (time.monotonic() - since) / 2

    ratelimit_of(w)._buckets.clear()
    t = time.monotonic()
    assert w.http.post("/v1/check", json=body).status_code == 200 and is_left(29, t)
    spent, real = [], app_module.Budget
    monkeypatch.setattr(app_module, "Budget", lambda *a, **k: spent.append(real(*a, **k)) or spent[-1])
    ratelimit_of(w)._buckets.clear()
    assert w.http.post("/v1/check", json=body).status_code == 200
    monkeypatch.setattr(app_module, "CHECK_COST", spent[0].cost / 8.5)
    ratelimit_of(w)._buckets.clear()
    t = time.monotonic()
    assert w.http.post("/v1/check", json=body).status_code == 200 and is_left(30 - 8.5, t)
    # one that costs more than its caller has is answered, and the next one waits
    monkeypatch.setattr(app_module, "CHECK_COST", spent[0].cost / 100)
    assert w.http.post("/v1/check", json=body).status_code == 200 and left() < -70
    assert w.http.post("/v1/check", json=body).status_code == 429
    # one that is refused in the end pays for what was done until then (eleventh review of 0.7.8)
    ratelimit_of(w)._buckets.clear()
    w.settings.max_cost = spent[0].cost - 1
    t = time.monotonic()
    assert w.http.post("/v1/check", json=body).status_code == 413
    done = spent[-1].cost
    assert spent[0].cost / 10 < done < spent[0].cost
    assert is_left(30 - 100 * done / spent[0].cost, t)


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


def _documents(w, after=0, limit=50, **kw):
    """What the registry answers with: each map generation's entry and its document."""
    return [{"seq": seq, "doc": w.store.first_map_doc(seq)} for seq in w.store.first_map_sizes(after, limit, **kw)]


def _evidence(w):
    """The bytes of evidence of each upload in each map, as it is served, by (stamp, map)."""
    return {(r["stamp_id"], r["map_entry"]): r["size"] for r in
            w.store.db.query("SELECT stamp_id, map_entry, size FROM first_maps WHERE size > 0")}


def test_the_evidence_of_maps_counts_against_its_owner(mapped, monkeypatch):
    """Each map writes evidence of the uploads of the last hours again. It counts by its bytes, beside the features that
    the quotas count (ninth review of 0.7.8). What is written again fills half of a room at most."""
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", 40)     # 80 KB for an account, 100 for all without a domain
    monkeypatch.setattr(nodemap, "EVIDENCE_SMALL", 0)
    a, b = _owner(mapped, "A"), _owner(mapped, "B")
    sid = a.register({"files": [_file(i) for i in range(4)]}, title="a")["stamp"]["id"]
    maps, sizes = mapped.app.state.maps, []
    for i in range(12):
        maps.refresh(force=True)
        sizes.append(sum(_evidence(mapped).values()))
    assert 40_000 - 6000 < sizes[-1] <= 40_000 and sizes[-1] == sizes[-2] > sizes[0] > 4 * 3000
    # another account without a domain has what is left for all of them, and one with a domain its own
    other = b.register({"files": [_file(100 + i) for i in range(4)]}, title="b")["stamp"]["id"]
    for _ in range(4):
        maps.refresh(force=True)
    of_b = [n for (s, _m), n in _evidence(mapped).items() if s == other]
    assert len(of_b) == 1 and of_b[0] > sizes[0] - 500          # its first, whole, and nothing again
    mapped.store.domain_challenge(b.oid, "b.example", "k")
    mapped.store.mark_domain_verified(b.oid, "b.example", "dns")
    maps.refresh(force=True)
    assert len([1 for s, _m in _evidence(mapped) if s == other]) == 2
    # a withdrawal takes what was served of it away. What a mirror may have copied goes on counting while the
    # mirror's file can still grow (thirteenth review)
    held = mapped.store.evidence_held()
    a.withdraw(sid)
    assert mapped.store.evidence_held()[:3] == held[:3]
    docs = [d["doc"] for d in _documents(mapped)]
    assert docs[0]["blobs"] == {} and docs[0]["uploads"] and any(d.get("blobs") for d in docs)
    # after that file, a withdrawal gives an account's back at once
    while mapped.store.log_head("x")["seq"] % 256:
        mapped.store.log_append("owner.move", b.oid, {})
    held, of_b = mapped.store.evidence_held(), sum(n for (s, _m), n in _evidence(mapped).items() if s == other)
    b.withdraw(other)
    assert mapped.store.evidence_held()[1] == held[1] - of_b and b.oid not in mapped.store.evidence_held()[0]


@pytest.mark.parametrize("bound", ["EVIDENCE_UPLOAD", "EVIDENCE_BUILD", "EVIDENCE_TILE"])
def test_the_evidence_of_one_map_is_bounded(mapped, monkeypatch, bound):
    """A mirror keeps the evidence of the maps of 256 entries in one file, and no reader takes one past 64 MiB. What a
    hash takes is known before it is taken, so no bound is passed."""
    most = 16_000 if bound == "EVIDENCE_UPLOAD" else 24_000
    monkeypatch.setattr(nodemap, bound, most)
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", MANY)
    monkeypatch.setattr(nodemap, "EVIDENCE_SMALL", 0)            # the first of an upload fills three quarters
    c = _owner(mapped)
    sids = [c.register({"files": [_file(10 * k + i) for i in range(6)]}, title="t")["stamp"]["id"] for k in range(2)]
    while bound == "EVIDENCE_TILE" and mapped.store.log_head("x")["seq"] % 256 < 250:   # the file's room is open
        mapped.store.log_append("owner.move", c.oid, {})
    for _ in range(2):
        mapped.app.state.maps.refresh(force=True)
    held, whole = _evidence(mapped), mapped.store.first_map_sizes(0, 50)
    first = min(m for _s, m in held)
    if bound == "EVIDENCE_UPLOAD":
        assert len(held) == 4 and all(most // 2 < n <= most for n in held.values())
    else:   # one upload takes three quarters at most, so there is a hash of the next one too
        assert {s for s, m in held if m == first} == set(sids)
        assert all(most // 2 < n <= most + 1500 for n in whole.values() if n)   # and the document's own text
    if bound == "EVIDENCE_TILE":
        assert len(held) == 2
        while mapped.store.log_head("x")["seq"] % 256 != 128:    # the next file has room of its own, as it fills
            mapped.store.log_append("owner.move", c.oid, {})
        mapped.app.state.maps.refresh(force=True)
        assert len(_evidence(mapped)) == 3
        assert 0 < mapped.store.evidence_held()[2] <= most * 384 // 512 // 2 + 1500   # and the document's text
    # an upload left out this time is no upload that can have none: it is tried for as long as it takes
    assert mapped.store.db.one("SELECT COUNT(*) AS n FROM first_maps WHERE packed IS NULL")["n"] == 0


def test_evidence_that_is_written_again_leaves_room_for_first_evidence(monkeypatch):
    """An upload dates from its first evidence. So what repeats an upload's fills half of each room, the first of a
    large one three quarters, and many small ones the rest."""
    for name, size in (("UPLOAD", 5000), ("TILE", 8000), ("BUILD", 4000), ("SMALL", 100)):
        monkeypatch.setattr(nodemap, f"EVIDENCE_{name}", size)

    def left(tile=0, held=0, by=None, oid="own_a", had=1000, here=0, bundle=0, most=(1000, 2000, 6000, 1 << 62),
             taken=(), place=256, brought=0):
        store = SimpleNamespace(evidence_held=lambda: (by or {}, held, tile, place, brought))
        room = nodemap.EvidenceRoom(store, {"own_a"}, list(most))
        room.here = here
        for one in taken:
            room.take(*one)
        return tuple(max((n for n in range(0, 9000, 10) if room.fits(oid, had, n, bundle, again)), default=-1)
                     for again in (True, False))
    assert left() == (1000, 1500)                                   # half of the owner's 2,000, and three quarters
    assert left(oid="own_b") == (500, 750)                          # and of 1,000 without a domain
    assert left(by={"own_a": 990}) == (10, 510) and left(by={"own_a": 990}, had=0) == (100, 1010)   # a few, or one hash
    assert left(by={"own_a": 1700}, had=0) == (-1, 300) and left(by={"own_a": 2000}, had=0) == (-1, 0)
    assert left(tile=5950) == (-1, 50) and left(tile=5950, had=0) == (50, 2000)
    assert left(tile=6950, had=0) == (-1, 1050) and left(tile=7950, had=0) == (-1, 50)
    assert left(by={"own_c": 5000}, oid="own_b", had=0) == (-1, 1000)    # all of those without a domain share 6,000
    assert left(by={"own_c": 5000}) == (1000, 1500)                 # and one with a domain has its own
    assert left(here=2900) == (1000, 100) and left(here=3950, had=0) == (50, 50)   # those written again come last
    # a bundle counts for a build, a mirror's file and everyone, and in no owner's room
    assert left(bundle=1500) == (1000, 1500) and left(bundle=2500) == (1000, 500) and left(bundle=3100) == (900, -1)
    assert left(bundle=3100, had=0) == (900, 900) and left(bundle=4010, had=0) == (-1, -1)
    assert left(tile=5000, bundle=900) == (-1, 100)
    assert left(held=5000, bundle=900, most=(1 << 62, 1 << 62, 1 << 62, 8000)) == (-1, 100)
    # and what a build takes counts at once
    assert left(taken=[("own_a", 700, 500)]) == (300, 800) and left(taken=[("own_c", 700, 500)]) == (1000, 1500)
    assert left(taken=[("own_a", 700, 500)], most=(1000, 2000, 6000, 2400)) == (0, 600)
    assert left(taken=[("own_c", 4200, 0)], oid="own_b", most=(9000, 9000, 6000, 1 << 62), here=-4200) == (-1, 300)
    # the last eighth of what all share is for owners with a domain
    assert left(held=700, most=(1 << 62, 1 << 62, 1 << 62, 1000), had=0) == (50, 300)
    assert left(held=700, most=(1 << 62, 1 << 62, 1 << 62, 1000), had=0, oid="own_b") == (50, 170)
    assert left(tile=7000, had=0, oid="own_b") == (-1, 0) and left(tile=7000, had=0) == (-1, 1000)
    # the bundles that owners without a domain bring count in their pool, those that they brought before too
    roomy = dict(had=0, here=-10_000, most=(9000, 9000, 4000, 1 << 62))
    assert left(oid="own_b", bundle=3000, **roomy) == (-1, 1000) and left(bundle=3000, **roomy) == (1000, 5000)
    assert left(oid="own_b", taken=[("own_c", 100, 3000)], **roomy) == (-1, 900)
    assert left(oid="own_b", taken=[("own_a", 100, 3000)], **roomy) == (900, 3900)
    assert left(oid="own_b", brought=3000, **roomy) == (0, 1000)
    # the room of a mirror's file opens with its entries: half at the first, all at the last
    assert left(tile=3500, place=0, had=0) == (-1, 500) and left(tile=3500, place=128, had=0) == (100, 2000)
    monkeypatch.setattr(nodemap, "EVIDENCE_UPLOAD", 1200)
    assert left() == (200, 200) and left(had=0) == (1000, 2000)     # but for the first hash


def test_a_large_project_leaves_first_evidence_to_the_next_owner(mapped, monkeypatch):
    """Its evidence is written again at each map for some hours. That must not take all of the room that 256 entries of
    the log have, as the next owner's upload dates from its first evidence too."""
    monkeypatch.setattr(nodemap, "EVIDENCE_TILE", 600_000)
    monkeypatch.setattr(nodemap, "EVIDENCE_SMALL", 5000)
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", MANY)
    a, b = _owner(mapped, "A"), _owner(mapped, "B")
    large = a.register({"files": [_file(i) for i in range(380)]}, title="a")["stamp"]["id"]
    for _ in range(6):
        mapped.app.state.maps.refresh(force=True)
    held = _evidence(mapped)
    # what the file of a mirror opens at the first build, of which an owner without a domain takes five eighths
    room = 600_000 * (256 + (min(m for _s, m in held) - 1) % 256) // 512
    assert {sid for sid, _m in held} == {large}
    assert room * 5 // 8 - 8000 < mapped.store.evidence_held()[2] <= room * 5 // 8
    small = b.register({"files": [_file(1000)]}, title="b")["stamp"]["id"]
    mapped.app.state.maps.refresh(force=True)
    assert small in {sid for sid, _m in _evidence(mapped)}


def test_the_bundles_that_owners_without_a_domain_bring_count_in_their_pool(mapped, monkeypatch):
    """Bundles count as nobody's own. So owners without a domain could fill what all share with them, past their pool,
    and keep each other waiting for days (thirteenth review of 0.7.8)."""
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", MANY)
    store, maps = mapped.store, mapped.app.state.maps
    plain, proven = _owner(mapped, "Plain"), _owner(mapped, "Proven")
    store.domain_challenge(proven.oid, "p.example", "k")
    store.mark_domain_verified(proven.oid, "p.example", "dns")
    mine = plain.register({"files": [_file(i) for i in range(2)]}, title="u")["stamp"]["id"]
    theirs = proven.register({"files": [_file(100 + i) for i in range(2)]}, title="p")["stamp"]["id"]
    maps.refresh(force=True)   # the first to need a bundle brings it, the other's hashes are in it too
    doc = store.db.one("SELECT map_entry, size, unproven FROM first_map_docs")
    assert doc["unproven"] == doc["size"] > 0 and store.evidence_held()[4] == doc["unproven"]
    assert {s for s, _m in _evidence(mapped)} == {mine, theirs}
    while store.log_head("x")["seq"] % 256:                   # the file of a mirror that holds them is full
        store.log_append("owner.move", plain.oid, {})
    every = 1 << 62
    store.drop_evidence([every, every, 1000, every], int(time.time()) + 100)
    assert {s for s, _m in _evidence(mapped)} == {theirs}     # the pool of those without a domain made room
    after = store.db.one("SELECT size, unproven FROM first_map_docs")
    assert (after["size"], after["unproven"]) == (doc["size"], 0) and store.evidence_held()[4] == 0
    assert _documents(mapped)[0]["doc"]["bundles"]             # which the other's evidence still needs
    assert store.db.one("SELECT names FROM first_maps WHERE stamp_id = ?", (mine,))["names"] == "[]"


def test_owners_take_turns_for_their_first_evidence(mapped, monkeypatch):
    """Uploads that wait for their first evidence went in log order, so the many uploads of one owner could fill a
    build. Now the oldest of every owner goes before the second of any."""
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", MANY)
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_BUILD", 4)    # two uploads of two files
    many, other = _owner(mapped, "Many"), _owner(mapped, "Other")
    sids = [many.register({"files": [_file(10 * k + i) for i in range(2)]}, title="m")["stamp"]["id"] for k in range(3)]
    late = other.register({"files": [_file(100 + i) for i in range(2)]}, title="o")["stamp"]["id"]
    mapped.app.state.maps.refresh(force=True)
    assert {s for s, _m in _evidence(mapped)} == {sids[0], late}
    mapped.app.state.maps.refresh(force=True)                # and those that waited before those that have some
    assert {s for s, _m in _evidence(mapped)} == {*sids, late} and len(_evidence(mapped)) == 4


def test_the_hashes_that_take_least_come_first(mapped, monkeypatch):
    """One of an upload can take megabytes, such as that of a file which a stamp holds under very many names. It leaves
    room for the others, and none is looked at as tried that only found no room."""
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", MANY)
    monkeypatch.setattr(nodemap, "EVIDENCE_BUILD", 1000)
    files = [{**_file(1), "path": f"copy{i}"} for i in range(40)] + [_file(10 + i) for i in range(6)]
    _owner(mapped).register({"files": files}, title="t")
    mapped.app.state.maps.refresh(force=True)
    assert mapped.store.db.query("SELECT * FROM first_maps") == []
    monkeypatch.setattr(nodemap, "EVIDENCE_BUILD", 10**6)
    monkeypatch.setattr(nodemap, "EVIDENCE_UPLOAD", 50_000)
    mapped.app.state.maps.refresh(force=True)
    (row,) = mapped.store.db.query("SELECT * FROM first_maps")
    assert set(json.loads(row["hashes"])) == {_file(10 + i)["sha256"] for i in range(6)} and row["size"] < 40_000


def test_files_made_from_one_template_leave_first_evidence_to_everyone(tmp_path):
    """Where very many files share their features, the bundles of a map are long. Each small upload brought its own
    copies of those that it needed, counted as its owner's. After a few, no account without a domain got evidence any
    more, nor would it ever (eleventh review of 0.7.8)."""
    mapped = _world(tmp_path, map_enabled=True, map_dir=str(tmp_path / "maps"), quota_features_unverified=2000,
                    quota_features_unverified_total=40_000, quota_features_total=40_000)   # a pool far above a bundle
    shared = [f"{7 * 10**12 + i:016x}" for i in range(20)]
    _owner(mapped, "Large").register({"files": [_file(i, chunks={"s": 0, "h": shared}) for i in range(60)]}, title="l")
    maps, sids = mapped.app.state.maps, []
    maps.refresh(force=True)
    for i in range(4):
        for k in (0, 1):   # two in each map
            c = _owner(mapped, f"S{i}{k}")
            sids.append(c.register({"files": [_file(1000 + 10 * i + k)]}, title="s")["stamp"]["id"])
        maps.refresh(force=True)
    held = _evidence(mapped)
    assert {sid for sid, _m in held} >= set(sids) and max(n for (s, _m), n in held.items() if s in sids) < 8000
    first = {sid: min(m for s, m in held if s == sid) for sid in sids}
    assert [first[a] == first[b] for a, b in zip(sids, sids[1:])] == [True, False] * 3 + [True]
    long = {r["map_entry"]: r["size"] for r in mapped.store.db.query("SELECT map_entry, size FROM first_map_docs")}
    docs = {d["seq"]: d["doc"] for d in _documents(mapped)}
    whole = mapped.store.first_map_sizes(0, 50)
    for m in set(first.values()):   # the map's one bundle, once, however many uploads need it
        assert whole[m] == pytest.approx(len(json.dumps(docs[m], separators=(",", ":"))), rel=0.01)
        assert len(docs[m]["bundles"]) == 1 and long[m] == len(docs[m]["bundles"]["0"]) > 100_000
        assert len(json.dumps(docs[m], separators=(",", ":"))) < long[m] + 2000 + 7000 * len(docs[m]["blobs"])


def test_the_oldest_evidence_makes_room_for_new_evidence(mapped, monkeypatch):
    """Evidence stayed for as long as its stamp. Once the room was full, no later upload got any, for good (eleventh
    review of 0.7.8). Mirrors keep what they copied."""
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", MANY)
    monkeypatch.setattr(nodemap, "EVIDENCE_WINDOW", 10**9)
    store, maps = mapped.store, mapped.app.state.maps
    a, b, c = _owner(mapped, "A"), _owner(mapped, "B"), _owner(mapped, "C")
    store.domain_challenge(b.oid, "b.example", "k")
    store.mark_domain_verified(b.oid, "b.example", "dns")
    for n, who in enumerate((a, b, c)):
        who.sid = who.register({"files": [_file(100 * n + i) for i in range(2)]}, title="t")["stamp"]["id"]
    for _ in range(4):
        maps.refresh(force=True)

    def has(who):
        return [m for s, m in sorted(_evidence(mapped), key=lambda k: k[1]) if s == who.sid]
    m1, m2, m3, m4 = of = has(a)
    every, late, none = 1 << 62, int(time.time()) + 100, _documents(mapped)
    one = max(_evidence(mapped).values())                      # each has two hashes, and paths of the maps' trees
    small = [6 * one, every, every, every]                     # its four are more than half, and two fit in 3/8
    store.drop_evidence(small, late)
    assert has(a) == has(c) == of                              # the file of a mirror that holds them can still grow
    while store.log_head("x")["seq"] % 256:
        store.log_append("owner.move", c.oid, {})
    store.drop_evidence(small, m1)                             # and they are too new for this one
    store.drop_evidence([every] * 4, late)
    store.drop_evidence([8 * one, every, every, every], late)  # half of it, at most
    assert has(a) == has(c) == has(b) == of and _documents(mapped) == none
    store.drop_evidence(small, late)
    assert has(a) == has(c) == [m3, m4] and has(b) == of       # each account of those without a domain
    store.drop_evidence([every, every, 6 * one, every], late)  # all of those together
    assert has(a) == has(c) == [m4] and has(b) == of
    names = {r["map_entry"]: (r["hashes"], r["names"], r["packed"]) for r in store.db.query(
        "SELECT * FROM first_maps WHERE stamp_id = ? AND map_entry < ?", (a.sid, m4))}
    assert list(names) == [m1] and len(json.loads(names[m1][0])) == 2 and names[m1][1:] == ("[]", None)
    docs = {d["seq"]: d["doc"] for d in _documents(mapped)}
    assert len(docs[m1]["blobs"]) == 2 and len(docs[m4]["blobs"]) == 6 and docs[m1]["bundles"]
    whole = store.first_map_sizes(0, 50)
    store.drop_evidence([every, every, every, 2 * sum(whole.values()) - 100], late)   # and whole maps, for everyone
    assert has(a) == has(c) == [m4] and has(b) == [m3, m4]     # half went, and one more to leave some room
    assert _documents(mapped)[0]["doc"] == {"format": "grantstamp.first-maps/1", "map_entry": m1, "uploads": []}
    assert store.first_map_sizes(0, 50) == {**whole, m1: 0, m2: 0}
    # an upload whose first evidence went gets no other one as its first: it dates from the map that is gone
    monkeypatch.setattr(nodemap, "EVIDENCE_WINDOW", 0)
    maps.refresh(force=True)
    assert has(a) == [m4] and has(b) == [m3, m4]
    # a build makes the room itself, once evidence is two days old
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", 1)
    maps.refresh(force=True)
    assert has(a) == [m4]
    monkeypatch.setattr(nodemap, "EVIDENCE_KEPT", -100)
    maps.refresh(force=True)
    assert has(a) == has(b) == []
    a.withdraw(a.sid)


def test_a_withdrawal_leaves_what_a_mirror_may_have_copied_counted_in_its_file(mapped, monkeypatch):
    """A mirror keeps what it copied. A withdrawal freed what the registry counted for the mirror's file all the same,
    so that file could grow past what readers take (thirteenth review). What was served counts there, and in the owner's
    room and everyone's, until it would go anyway. None of it is served."""
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", MANY)
    monkeypatch.setattr(nodemap, "EVIDENCE_SMALL", 0)
    store, maps = mapped.store, mapped.app.state.maps
    c = _owner(mapped)
    while store.log_head("x")["seq"] % 256:                    # a new file
        store.log_append("owner.move", c.oid, {})

    def cycle(k):
        sid = c.register({"files": [_file(10 * k + i) for i in range(3)]}, title=f"t{k}")["stamp"]["id"]
        maps.refresh(force=True)
        rows = store.db.query("SELECT map_entry, names, size FROM first_maps WHERE stamp_id = ? AND size > 0", (sid,))
        held, sizes = store.evidence_held(), store.first_map_sizes(0, 50)
        c.withdraw(sid)
        assert store.evidence_held()[:3] == held[:3]           # the owner's, everyone's, and the file's
        for r in rows:                                         # what a document takes is what it serves
            sizes[r["map_entry"]] -= r["size"]
        assert store.first_map_sizes(0, 50) == sizes
        for r in rows:                                         # and none of it is served
            blobs = store.first_map_doc(r["map_entry"]).get("blobs") or {}
            assert json.loads(r["names"]) and not set(json.loads(r["names"])) & set(blobs)
        return sum(r["size"] for r in rows)
    served = [cycle(0)]
    monkeypatch.setattr(nodemap, "EVIDENCE_TILE", 8 * served[0])
    served += [cycle(k) for k in range(1, 12)]
    place = store.log_head("x")["seq"] % 256
    assert place < 128 and served[0] > 0 and 0 in served       # the file filled, and it is one file
    assert sum(served) <= nodemap.EVIDENCE_TILE * (256 + place) // 512
    # once the log is past it, what that file held goes as any evidence does
    while store.log_head("x")["seq"] % 256:
        store.log_append("owner.move", c.oid, {})
    assert store.evidence_held()[1] > 0
    store.drop_evidence([1] * 4, int(time.time()) + 100)
    assert store.evidence_held()[1] == 0 and not store.db.query("SELECT 1 AS x FROM first_maps")   # all were withdrawn


def test_a_drop_takes_what_0_7_7_wrote_whole(mapped, monkeypatch):
    """What 0.7.7 wrote is in the document of its map, with no size of its own. A drop of everyone's oldest takes it,
    whole (a change that the thirteenth review made went unseen)."""
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", MANY)
    store, c = mapped.store, _owner(mapped)
    c.register({"files": [_file(i) for i in range(2)]}, title="t")
    mapped.app.state.maps.refresh(force=True)
    (m,) = {r["map_entry"] for r in store.db.query("SELECT map_entry FROM first_maps")}
    doc = store.first_map_doc(m)                               # as 0.7.7 kept it: the blobs in the document
    store.db.execute("UPDATE first_map_docs SET doc = ?, packed = NULL, size = NULL, unproven = NULL WHERE map_entry "
                     "= ?", (json.dumps(doc, sort_keys=True, separators=(",", ":")), m))
    store.db.execute("UPDATE first_maps SET packed = NULL, size = NULL WHERE map_entry = ?", (m,))
    while store.log_head("x")["seq"] % 256:
        store.log_append("owner.move", c.oid, {})
    assert store.first_map_doc(m)["blobs"] and not store.evidence_held()[0]
    store.drop_evidence([MANY, MANY, MANY, 1], int(time.time()) + 100)
    assert store.first_map_doc(m) == {"format": "grantstamp.first-maps/1", "map_entry": m, "uploads": []}


def test_a_withdrawal_of_what_0_7_7_wrote_counts_it_in_its_file_too(mapped, monkeypatch):
    """0.7.7's rows have no size, so a withdrawal kept them, as covering their hashes, and their blobs left the count of
    the mirror's file (fourteenth review). They leave their document, and count in their row as this release's do."""
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", MANY)
    store, c = mapped.store, _owner(mapped)
    sid = c.register({"files": [_file(i) for i in range(2)]}, title="t")["stamp"]["id"]
    mapped.app.state.maps.refresh(force=True)
    (m,) = {r["map_entry"] for r in store.db.query("SELECT map_entry FROM first_maps")}
    doc = store.first_map_doc(m)                               # as 0.7.7 kept it: the blobs in the document
    store.db.execute("UPDATE first_map_docs SET doc = ?, packed = NULL, size = NULL, unproven = NULL WHERE map_entry "
                     "= ?", (json.dumps(doc, sort_keys=True, separators=(",", ":")), m))
    store.db.execute("UPDATE first_maps SET packed = NULL, size = NULL WHERE map_entry = ?", (m,))
    store.db.execute("INSERT INTO first_maps (seq, stamp_id, map_entry, made, hashes, names) VALUES (?, ?, ?, ?, ?, ?)",
                     (10**6, sid, m, 1, '["ff"]', '["not in the document"]'))   # one whose blobs went before
    held = store.evidence_held()
    c.withdraw(sid)
    after = store.evidence_held()
    assert not store.first_map_doc(m)["blobs"] and not store.evidence_hashes([sid])
    # moved from the document to the rows, each blob with the comma that follows it in the document, which its last
    # one has not
    assert after[2] - held[2] == after[1] - held[1] == 1
    while store.log_head("x")["seq"] % 256:                    # once the file is past, it goes as any evidence does
        store.log_append("owner.move", c.oid, {})
    store.drop_evidence([1] * 4, int(time.time()) + 100)
    assert not store.db.query("SELECT 1 AS x FROM first_maps")


def test_the_bundles_brought_by_owners_without_a_domain_are_let_go_only_as_far_as_their_pool_needs(mapped, monkeypatch):
    """A drop counts the bundles that owners without a domain brought in their pool, also when nothing else is past
    half, and lets go of them only up to the map that the pool's cut reaches. Bundles that an owner with a domain
    brought are none of theirs (changes that the fourteenth review made went unseen)."""
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", MANY)
    store, maps = mapped.store, mapped.app.state.maps
    a, b = _owner(mapped, "A"), _owner(mapped, "B")
    store.domain_challenge(b.oid, "b.example", "k")
    store.mark_domain_verified(b.oid, "b.example", "dns")
    b.register({"files": [_file(100 + i) for i in range(2)]}, title="b")
    maps.refresh(force=True)
    assert {int(r["unproven"] or 0) for r in store.db.query("SELECT unproven FROM first_map_docs")} == {0}
    for k in range(2):                                         # two maps, each with bundles of its own
        a.register({"files": [_file(10 * k + i) for i in range(2)]}, title=f"a{k}")
        maps.refresh(force=True)
    docs = {int(r["map_entry"]): int(r["unproven"] or 0) for r in store.db.query(
        "SELECT map_entry, unproven FROM first_map_docs WHERE unproven > 0")}
    assert len(docs) == 2
    m1, m2 = sorted(docs)
    store.db.execute("UPDATE first_maps SET size = 0")        # nothing of the owners' own: the bundles alone
    while store.log_head("x")["seq"] % 256:
        store.log_append("owner.move", a.oid, {})
    every, room = 1 << 62, -(-8 * docs[m2] // 3)   # past half with both, and three eighths left with the second
    assert docs[m1] + docs[m2] > room // 2
    store.drop_evidence([every, every, room, every], int(time.time()) + 100)
    after = {int(r["map_entry"]): int(r["unproven"] or 0) for r in store.db.query(
        "SELECT map_entry, unproven FROM first_map_docs")}
    assert after.get(m1, 0) == 0 and after[m2] == docs[m2]   # down to three eighths of the pool, and no further


def test_a_domain_too_new_to_count_counts_as_none_in_a_drop(mapped, monkeypatch):
    """A domain counts once it is some months old, in quotas and in what evidence owners with one keep. So in a drop,
    an owner whose domain is newer is one of those without a domain (a change that the thirteenth review made went
    unseen)."""
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", MANY)
    store, maps = mapped.store, mapped.app.state.maps
    a, b = _owner(mapped, "A"), _owner(mapped, "B")
    store.domain_challenge(b.oid, "b.example", "k")
    store.mark_domain_verified(b.oid, "b.example", "dns", registered_at=int(time.time()))
    for n, who in enumerate((a, b)):
        who.register({"files": [_file(10 * n + i) for i in range(2)]}, title="t")
    maps.refresh(force=True)
    while store.log_head("x")["seq"] % 256:
        store.log_append("owner.move", a.oid, {})
    assert set(store.evidence_held()[0]) == {a.oid, b.oid}
    store.drop_evidence([1 << 62, 1 << 62, 1, 1 << 62], int(time.time()) + 100)   # the pool of those without one
    assert not store.db.query("SELECT 1 AS x FROM first_maps WHERE size > 0")


def test_a_map_at_the_first_entry_of_a_file_keeps_its_evidence(mapped, monkeypatch):
    """A mirror's file holds 256 entries, and the one that a map's entry opens can still grow. So that map loses no
    evidence yet (a change that the thirteenth review made went unseen)."""
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", MANY)
    store, maps, c = mapped.store, mapped.app.state.maps, _owner(mapped)
    maps.refresh(force=True)                                   # the key's statement is in the log
    c.register({"files": [_file(i) for i in range(2)]}, title="t")
    while store.log_head("x")["seq"] % 256:
        store.log_append("owner.move", c.oid, {})
    maps.refresh(force=True)
    (m,) = {r["map_entry"] for r in store.db.query("SELECT map_entry FROM first_maps")}
    assert m % 256 == 1
    store.drop_evidence([1] * 4, int(time.time()) + 100)
    assert store.db.query("SELECT size FROM first_maps WHERE map_entry = ? AND size > 0", (m,))


def test_evidence_of_an_owner_with_a_domain_is_not_in_the_pool_of_those_without(monkeypatch):
    """Within a build too (a change that the thirteenth review made went unseen)."""
    store = SimpleNamespace(evidence_held=lambda: ({}, 0, 0, 256, 0))
    room = nodemap.EvidenceRoom(store, {"proven"}, [MANY, MANY, 1000, MANY])
    room.take("proven", 950, 0)
    assert room.fits("other", 0, 100, 0) and not room.fits("other", 0, 1001, 0)


def test_a_try_with_no_hash_is_no_first_evidence(world):
    """An upload that had no hash to give evidence of is tried for a week, and one that has evidence is written again
    for some hours. A try is no first evidence, else the hours would count from it (a change that the thirteenth review
    made went unseen)."""
    store = world.store
    store.db.execute("INSERT INTO first_maps (seq, stamp_id, map_entry, made, hashes, names, packed, size) VALUES "
                     "(?, ?, ?, ?, ?, ?, ?, ?)", (7, "stamp_x", 9, 100, "[]", "[]", None, 0))
    assert store.evidenced(["stamp_x"]) == ({}, {7: 100})
    store.db.execute("INSERT INTO first_maps (seq, stamp_id, map_entry, made, hashes, names, packed, size) VALUES "
                     "(?, ?, ?, ?, ?, ?, ?, ?)", (7, "stamp_x", 11, 200, '["ab"]', '["n"]', b"z", 10))
    assert store.evidenced(["stamp_x"]) == ({7: 200}, {7: 100})


def test_a_long_document_of_evidence_asks_for_its_memory_first(mapped, monkeypatch):
    """It takes some three times its length while it is put together (a change that the thirteenth review made went
    unseen)."""
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", MANY)
    _owner(mapped).register({"files": [_file(i) for i in range(4)]}, title="t")
    mapped.app.state.maps.refresh(force=True)
    monkeypatch.setattr(app_module, "FIRST_MAPS_BYTES", 1000)
    asked = []
    monkeypatch.setattr(mapped.app.state.watch, "need", lambda size=0, **_kw: asked.append(size))
    assert mapped.http.get("/v1/log/first-maps").status_code == 200
    long = [n for n in mapped.store.first_map_sizes(0, 50).values() if n > 1000]
    assert long and all(3 * n in asked for n in long)


def test_withdrawals_and_drops_of_evidence_take_one_lock_first(mapped, monkeypatch):
    """A withdrawal took a document of 0.7.7 before its rows, and a drop the rows first. So on Postgres two at once
    could each wait for the other (thirteenth review). Both now take one lock before any of the evidence."""
    store, c = mapped.store, _owner(mapped)
    sid = c.register({"files": [_file(i) for i in range(2)]}, title="t")["stamp"]["id"]
    mapped.app.state.maps.refresh(force=True)
    done, execute, query = [], store.db.execute, store.db.query
    monkeypatch.setattr(store, "hold_evidence", lambda: done.append("lock"))
    monkeypatch.setattr(store.db, "execute", lambda sql, *a, **k: (done.append(sql), execute(sql, *a, **k))[1])
    monkeypatch.setattr(store.db, "query", lambda sql, *a, **k: (done.append(sql), query(sql, *a, **k))[1])
    for call in (lambda: store.drop_evidence([1] * 4, int(time.time()) + 100), lambda: c.withdraw(sid)):
        done.clear()
        call()
        writes = [i for i, sql in enumerate(done) if sql != "lock" and "first_map" in sql and not sql.startswith(
            "SELECT")]
        assert writes and "lock" in done[:writes[0]], done


def test_a_new_agent_is_answered_as_anonymous_when_no_account_can_be_added(tmp_path, monkeypatch):
    """A new agent's first signed request adds its key, which counts in what new accounts share in a day. Once that was
    spent, its checks were refused (thirteenth review). They are answered as an unsigned check is, and the key is not
    kept. It is tried again some minutes later, not at each request."""
    w = _world(tmp_path, accounts_a_day=MANY, limits={**LIMITS, "anonymous": 20})
    key, fetched = generate_key(), []
    monkeypatch.setattr(app_module, "fetch_key_directory", lambda url, **kw: fetched.append(url) or [public_jwk(key)])
    limiter = ratelimit_of(w)
    limiter.spend(f"kept:{NEW}", "kept", 10**9, cap=app_module.KEPT_SHARED[NEW], per=86_400)
    agent = Client("http://testserver", key, http=w.http, signature_agent="https://agent.example")
    assert agent.check({"files": [_file(1)]})["access"] == "anonymous"
    assert not w.store.db.query("SELECT kid FROM keys")
    # its next checks are an unsigned caller's: each of them was a new agent's again, and paid for that (fourteenth)
    assert all(agent.check({"files": [_file(1)]})["access"] == "anonymous" for _ in range(6)) and len(fetched) == 1
    limiter._buckets.pop(f"kept:{NEW}")
    monkeypatch.setattr(app_module, "NO_ROOM_TTL", 0)          # its key is tried again after a while
    assert agent.check({"files": [_file(1)]})["access"] == "registered" and len(fetched) == 2
    # and what is refused for the pool counts in no address's accounts (fourteenth review)
    w = _world(tmp_path, "second", accounts_a_day=2)
    limiter = ratelimit_of(w)
    limiter.spend(f"kept:{NEW}", "kept", 10**9, cap=app_module.KEPT_SHARED[NEW], per=86_400)
    for _ in range(3):
        _refused(429, _owner, w, "Refused")
    limiter._buckets.pop(f"kept:{NEW}")
    _owner(w, "One"), _owner(w, "Two")
    assert "2 new accounts and recoveries a day" in _refused(429, _owner, w, "Three")


def test_what_a_pool_refuses_counts_nowhere(tmp_path):
    """A request that one pool refused still counted in those asked before it, and in the bytes of its address. So an
    address where agents tried their keys while new accounts had added theirs could then add only what the first half
    of a pool leaves (fifteenth review). Refused cases and changes of accounts counted in their address's too, twice
    each, as a client sends one that gets 429 again with a proof of work (sixteenth)."""
    w = _world(tmp_path, accounts_a_day=MANY)
    limiter = ratelimit_of(w)
    c = _owner(w, "Owner")
    sid = c.register({"files": [_file(1)]}, title="t")["stamp"]["id"]
    limiter.spend("kept:all", "kept", 10**12, cap=app_module.KEPT_ALL, per=86_400)
    before = {k: b.tokens for k, b in limiter._buckets.items()}
    for _ in range(3):
        _refused(429, _owner, w, "Refused")
    _refused(429, Client("http://testserver", http=w.http).dispute, sid, "C", "c@x.example", "a reason", [])
    _refused(429, c.set_contact, c.oid, "b@owner.example")
    counted = ("little:", "kept:", "accounts:", "few-", "cases:", "changes:")
    kept = {k: b for k, b in limiter._buckets.items() if k.startswith(counted) and k != "kept:all"}
    assert f"kept:{NEW}" in kept and any(k.startswith("cases:") for k in kept)
    assert all(b.tokens >= before.get(k, b.cap) for k, b in kept.items()), kept   # only filled again since


def test_a_key_that_one_address_could_not_add_is_tried_from_another(tmp_path, monkeypatch):
    """What no account could hold is kept for the address that sent it. A request's signature is not checked before its
    key is added, so a caller whose own address could open no more accounts made a new agent anonymous for ten minutes,
    wherever the agent was (fifteenth review)."""
    w = _world(tmp_path, accounts_a_day=1, limits={**LIMITS, "anonymous": 20})
    key, other, fetched = generate_key(), generate_key(), []
    monkeypatch.setattr(app_module, "fetch_key_directory", lambda url, **kw: fetched.append(url) or [
        public_jwk(key), public_jwk(other)])

    def at(address, signer=key):
        return Client("http://testserver", signer, http=TestClient(w.app, headers={"x-forwarded-for": address}),
                      signature_agent="https://agent.example")
    at("192.0.2.66", generate_key()).create_owner("Spent")       # that address may open no more today
    assert at("192.0.2.66").check({"files": [_file(1)]})["access"] == "anonymous"
    assert at("192.0.2.7").check({"files": [_file(1)]})["access"] == "registered" and len(fetched) == 2
    kept = w.app.state.no_room                                   # what it keeps of them has a limit
    kept.update({str(i): (time.monotonic() - 10**4,) for i in range(10_000)})   # long before: not since the boot
    at("192.0.2.68", generate_key()).create_owner("Spent too")
    assert at("192.0.2.68", other).check({"files": [_file(1)]})["access"] == "anonymous" and len(kept) < 10
    # an IPv6 /64 too, and only it: another /64 of its /56 may be an honest neighbour's (sixteenth review)
    w6 = _world(tmp_path, "six", accounts_a_day=MANY, limits={**LIMITS, "anonymous": 20})
    limiter6 = ratelimit_of(w6)
    limiter6.spend(f"kept:{NEW}", "kept", 10**9, cap=app_module.KEPT_SHARED[NEW], per=86_400)

    def at6(address, signer):
        return Client("http://testserver", signer, http=TestClient(w6.app, headers={"x-forwarded-for": address}),
                      signature_agent="https://agent.example")
    six = generate_key()
    monkeypatch.setattr(app_module, "fetch_key_directory", lambda url, **kw: [public_jwk(six)])
    assert at6("2001:db8:7:100::1", six).check({"files": [_file(1)]})["access"] == "anonymous"
    limiter6._buckets.pop(f"kept:{NEW}")                       # room again
    assert at6("2001:db8:7:101::1", six).check({"files": [_file(1)]})["access"] == "registered"
    monkeypatch.setattr(app_module, "fetch_key_directory", lambda url, **kw: fetched.append(url) or [
        public_jwk(key), public_jwk(other)])
    # and an error of another kind is no anonymous answer
    def full(*_a, **_k):
        raise HTTPException(503, "no room in the database")
    monkeypatch.setattr(w.store, "add_key", full)
    assert "no room in the database" in _refused(503, at("192.0.2.69", other).check, {"files": [_file(1)]})


def test_a_stamp_withdrawn_while_a_map_is_built_takes_its_evidence_with_it(mapped, monkeypatch):
    c = _owner(mapped)
    gone, stays = (c.register({"files": [_file(i)]}, title="t")["stamp"]["id"] for i in (1, 2))
    real = nodemap.build

    def build(*a, **k):
        notice = real(*a, **k)
        c.withdraw(gone)                                 # after the build read it, and before its evidence is kept
        return notice
    monkeypatch.setattr(nodemap, "build", build)
    mapped.app.state.maps.refresh(force=True)
    assert {r["stamp_id"] for r in mapped.store.db.query("SELECT stamp_id FROM first_maps")} == {stays}
    assert gone not in json.dumps(_documents(mapped))


def test_long_documents_of_evidence_are_put_together_one_at_a_time(mapped, monkeypatch):
    """Each takes some three times its length for a moment. Many requests for one at once took so much each."""
    _owner(mapped).register({"files": [_file(i) for i in range(4)]}, title="t")
    mapped.app.state.maps.refresh(force=True)
    monkeypatch.setattr(app_module, "FIRST_MAPS_BYTES", 1000)
    at_work, most, real, go = [], [], mapped.store.first_map_doc, threading.Event()

    def doc(seq):
        at_work.append(seq)
        most.append(len(at_work))
        go.wait(0.2)
        try:
            if len(most) == 2:
                raise HTTPException(503, "no room for this one")   # it makes room for the next one all the same
            return real(seq)
        finally:
            at_work.pop()
    monkeypatch.setattr(mapped.store, "first_map_doc", doc)
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        got = [f.result().status_code for f in [
            pool.submit(TestClient(mapped.app).get, "/v1/log/first-maps") for _ in range(4)]]
    assert sorted(got) == [200, 200, 200, 503] and most == [1] * 4


def test_a_page_of_evidence_reads_what_it_shows(mapped, monkeypatch):
    """It shows as many documents as fit, and reads no others."""
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_FEATURE", MANY)
    c = _owner(mapped)
    c.register({"files": [_file(i) for i in range(4)]}, title="t")
    for _ in range(5):
        mapped.app.state.maps.refresh(force=True)
    every = _documents(mapped)
    size = len(json.dumps(every[0]["doc"], separators=(",", ":")))
    asked, real = [], mapped.store.db.query
    monkeypatch.setattr(mapped.store.db, "query", lambda sql, params=(), **k: (
        asked.append((sql, params)) or real(sql, params, **k)))
    assert _documents(mapped, max_bytes=2 * size + 2000) == every[:2]
    assert _documents(mapped, max_bytes=10) == every[:1] and len(every) == 5
    shown = {x for sql, p in asked if "packed FROM" in sql or "doc FROM" in sql
             for y in p for x in (y if isinstance(y, list) else [y])}   # Postgres is asked with one array
    assert shown <= {d["seq"] for d in every[:2]}
    # what 0.7.7 kept, in the document itself, reads as before, counts, and goes with its stamp
    doc, row = every[0]["doc"], mapped.store.db.one("SELECT * FROM first_maps ORDER BY map_entry LIMIT 1")
    entry = doc["map_entry"]
    mapped.store.db.execute("UPDATE first_map_docs SET doc = ? WHERE map_entry = ?", (json.dumps(doc), entry))
    before = mapped.store.evidence_held()
    mapped.store.db.execute("UPDATE first_maps SET packed = NULL, size = NULL WHERE map_entry = ?", (entry,))
    mapped.store.db.execute("UPDATE first_map_docs SET packed = NULL, size = NULL WHERE map_entry = ?", (entry,))
    assert _documents(mapped) == every and before[1] > mapped.store.evidence_held()[1] > 4 * size
    c.withdraw(row["stamp_id"])
    assert [d["doc"]["blobs"] for d in _documents(mapped)] == [{}] * 5
    first = mapped.store.db.one("SELECT doc FROM first_map_docs ORDER BY map_entry")["doc"]
    assert not re.search(r'"blobs":\s*\{"', first)


# ---------------------------------------------------------------- all of a request, or nothing
def test_a_database_that_lacks_nothing_is_opened_without_a_lock(world, monkeypatch):
    """A statement that creates an index takes a lock on its table, even when the index is there. An operator's command
    opened the database so while the registry worked, and requests that write two tables died in a deadlock (thirteenth
    review of 0.7.8)."""
    db, ran = world.store.db, []
    real = db._raw_execute
    monkeypatch.setattr(db, "_raw_execute", lambda sql, params: ran.append(sql) or real(sql, params))

    def changes():
        return [s for s in ran if s.lstrip().upper().startswith(("CREATE", "ALTER", "SET"))]
    db.migrate()
    assert ran and changes() == []
    db.execute("DROP INDEX alerts_unsent")
    db.migrate()
    assert any("alerts_unsent" in s for s in changes()) and not db._lacks()
    # one that meets a lock tries again
    tries, make = [], db._make

    class Locked(Exception):
        sqlstate = "40P01"

    def once():
        tries.append(1)
        if len(tries) == 1:
            raise Locked()
        make()
    monkeypatch.setattr(db, "_make", once)
    monkeypatch.setattr(db_module.time, "sleep", lambda s: None)
    db.execute("DROP INDEX alerts_unsent")
    db.migrate()
    assert len(tries) == 2 and not db._lacks()
    # a column counts as much as a table (a change that the fourteenth review made went unseen)
    if db.dialect == "sqlite":
        db.execute("ALTER TABLE first_map_docs DROP COLUMN unproven")
        assert db._lacks()
        db.migrate()
        assert "unproven" in db._columns("first_map_docs") and not db._lacks()
    if db.dialect == "postgres":   # where the migration waits ten seconds at most for a lock
        ran.clear()
        db.execute("DROP INDEX alerts_unsent")
        db.migrate()
        assert "SET LOCAL lock_timeout = '10s'" in ran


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


def test_a_request_that_fails_leaves_nothing_behind(tmp_path, monkeypatch):
    """Of 35 kinds of request in 0.7.7, 15 wrote their parts one by one. One that failed in between left an account
    whose key the log did not know, a case whose stamp's owner never heard of it, or a change that no entry of the log
    told of."""
    arbiter, second, late = generate_key(), generate_key(), generate_key()
    monkeypatch.setattr(app_module, "RECOVERIES_FROM_ONE", MANY)
    monkeypatch.setattr(app_module, "RECOVERIES_A_DAY", MANY)
    monkeypatch.setattr("grantstamp.client._lost", lambda exc: False)   # nothing is sent again here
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
    several, held = stamp(a, 40, 41, 42, **share), stamp(a, 43, 44)
    for i in (45, 46):   # others who are asked, as somebody says that the same file is not theirs
        stamp(_owner(w, f"Also {i}"), 40 if i == 45 else 47, i, **share)
    judge.arbiter_statement(anyone.dispute(held, "C", "c@x.example", "r")["id"], "notice", days=5, sent_to="x")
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
        "a withdrawal under a case": lambda: a.withdraw(held),
        "files let go of": lambda: a.disclaim(several, [_file(40)["sha256"]]),
        "a list of files": lambda: a.register({"files": [_file(48)], "shipped": [_file(47)["sha256"]]}, title="n"),
        "the lists of a week": lambda: w.store._renew("", "g", int(time.time()) + 9),
        "the questions of a week": lambda: w.store._ask_some(),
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
        "a stamp set free": lambda: admin.set_stamp_status(w.store, held, "withdrawn"),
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
