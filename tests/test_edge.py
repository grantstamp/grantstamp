"""Stamp pages in the cache in front of the registry, and purging them when a stamp changes (edge.py)."""
import time

import httpx
import pytest

from conftest import FakeVerifier, make_client
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import REF_CAP, Options, fingerprint

try:
    from fastapi.testclient import TestClient

    from grantstamp_server import admin
    from grantstamp_server import edge as edge_mod
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.db import Database, Resting
    from grantstamp_server.edge import EdgeCache, post_purge
    from grantstamp_server.store import private_subject
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed", allow_module_level=True)

POLICY = {"preset": "standard", "contact": "legal@starfall.example"}
MISSING = "stamp_0000000000000000"
START = EdgeCache.start   # the fixture below stops the app's worker from starting, not this one


def register(owner, builds, title="Starfall Courier", **kw):
    b = fingerprint(builds["release"], Options(cap=REF_CAP))
    return owner["client"].register(b, title=title, version="0.9.4", policy=POLICY, **kw)["stamp"]["id"]


@pytest.fixture()
def purging(tmp_path, monkeypatch):
    """A registry with a Cloudflare zone and purge token. The test runs the purge worker's steps itself, on a clock
    it moves, and Cloudflare is a list of the purges it was sent."""
    monkeypatch.setattr(EdgeCache, "start", lambda self: None)
    verifier = FakeVerifier()
    settings = Settings(db_url=f"sqlite:///{tmp_path}/registry.db", public_url="http://testserver", dev=True,
                        require_identity=False, cloudflare_zone="zone", cloudflare_purge_token="token")
    app = create_app(settings, verifier=verifier)
    edge = app.state.edge
    clock = [1000.0]
    edge.clock = lambda: clock[0]
    edge._filled = clock[0]
    sent: list[tuple[str, str, list[str]]] = []
    edge.send = lambda zone, token, tags: (sent.append((zone, token, sorted(tags))), (True, ""))[1]
    edge.check()
    assert edge.flush() is True and edge.working is True       # what the worker does first: Cloudflare takes it
    reg = {"app": app, "http": TestClient(app), "verifier": verifier, "settings": settings, "edge": edge,
           "sent": sent, "clock": clock}
    key = generate_key()
    c = make_client(reg, key)
    oid = c.create_owner("Starfall Studio", "legal@starfall.example", "https://starfall.example")["owner"]["id"]
    verifier.ok["starfall.example"] = c.add_domain(oid, "starfall.example")["challenge"]
    c.verify_domain(oid, "starfall.example")
    reg["owner"] = {"key": key, "client": c, "id": oid}
    return reg


def run(reg, seconds=EdgeCache.SETTLE):
    """What the worker does once the time has come: read the log, then send what is due."""
    reg["clock"][0] += seconds
    reg["sent"].clear()
    reg["edge"].step()
    return {t for _, _, tags in reg["sent"] for t in tags}


def copies(*sids):
    """The prefixes that hold these stamps' copies."""
    return {p for sid in sids for p in (f"testserver/s/{sid}", f"testserver/v1/stamps/{sid}")}


EVERYTHING = {"testserver/s", "testserver/v1/stamps"}


# ---------------------------------------------------------------- what the responses say
def test_stamp_pages_tell_a_cache_how_long_to_keep_them(registry, owner, builds):
    sid = register(owner, builds)
    http = registry["http"]
    assert registry["app"].state.edge.purges is False
    for path in (f"/s/{sid}", f"/v1/stamps/{sid}", f"/s/{sid}/badge.svg", f"/v1/stamps/{sid}/proof"):
        r = http.get(path, headers={"origin": "https://elsewhere.example", "cookie": "theme=dark"})
        assert r.status_code == 200, path
        assert r.headers["cache-control"] == "no-cache", path                    # browsers ask the cache each time
        assert r.headers["cdn-cache-control"] == "max-age=60", path              # no purge token: a minute
        # headers that a host behind Cloudflare removes before the registry's zone sees them are not relied on
        assert "cache-tag" not in r.headers and "cloudflare-cdn-cache-control" not in r.headers, path
        assert r.headers.get_list("access-control-allow-origin") == ["*"], path   # one copy serves every site
        assert "access-control-allow-credentials" not in r.headers, path
        assert "access-control-expose-headers" not in r.headers, path          # nothing said to one caller only
        assert "origin" not in r.headers.get("vary", "").lower(), path
    plain = http.get(f"/v1/stamps/{sid}")
    assert plain.headers["access-control-allow-origin"] == "*"           # without an Origin too, so a kept copy has it
    for path in (f"/s/{MISSING}", f"/v1/stamps/{MISSING}", f"/s/{MISSING}/badge.svg", f"/s/{MISSING}/qr.svg",
                 f"/v1/stamps/{MISSING}/proof", f"/v1/stamps/{sid}/snippet", "/s/not-an-id"):
        assert http.get(path).headers["cache-control"] == "no-store", path   # nothing else under these paths is kept
    assert http.get(f"/s/{sid}/qr.svg").headers["cache-control"] == "public, max-age=86400"   # a QR code never changes
    for path in (f"/s/%73{sid[1:]}", f"/v1/stamps/%73{sid[1:]}", f"/s/{sid}%2Fbadge.svg"):
        r = http.get(path)                                                # the same stamp, at an address spelt another way
        assert r.headers["cache-control"] == "no-store" and "cdn-cache-control" not in r.headers, (path, r.status_code)
    assert http.get(f"/s/{sid}/", follow_redirects=False).headers["cache-control"] == "no-store"


def test_an_answer_the_registry_turns_away_is_not_kept(tmp_path):
    app = create_app(Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True,
                              require_identity=False, max_body=10))
    r = TestClient(app).request("GET", f"/s/{MISSING}", content=b"x" * 100)   # a body too large, refused by middleware
    assert r.status_code == 413 and r.headers["cache-control"] == "no-store"


def test_a_request_that_fails_is_not_kept(registry, owner, builds, monkeypatch):
    sid = register(owner, builds)

    def fails(*a, **kw):
        raise RuntimeError("the database went away")

    monkeypatch.setattr(registry["app"].state.store, "stamp_public", fails)
    http = TestClient(registry["app"], raise_server_exceptions=False)
    for path in (f"/s/{sid}", f"/v1/stamps/{sid}"):
        r = http.get(path)
        assert r.status_code == 500 and r.headers["cache-control"] == "no-store", path


def test_copies_are_kept_an_hour_once_cloudflare_takes_the_token(purging, builds):
    sid = register(purging["owner"], builds)
    for path in (f"/s/{sid}", f"/v1/stamps/{sid}", f"/s/{sid}/badge.svg"):
        r = purging["http"].get(path)
        assert r.headers["cdn-cache-control"] == "max-age=3600" and r.headers["cache-control"] == "no-cache", path
        other = purging["http"].get(path, headers={"host": "other.example"})
        assert other.headers["cdn-cache-control"] == "max-age=60", path      # a name the registry does not purge
        forged = purging["http"].get(path, headers={"x-forwarded-host": "other.example"})
        assert forged.headers["cdn-cache-control"] == "max-age=60", path
    edge = EdgeCache("http://testserver", "zone", "token")
    assert edge.purges and edge.ttl == EdgeCache.SHORT       # a token not yet tried keeps copies a minute


def test_a_registry_served_under_two_names_purges_both():
    sent = []
    edge = EdgeCache("https://one.example", "zone", "token", " Two.example:443 , one.example",
                     send=lambda z, t, prefixes: (sent.append(sorted(prefixes)), (True, ""))[1])
    assert edge.hosts == ["two.example", "one.example"]
    edge.check()
    assert edge.flush() is True and sent == [["one.example/s/check", "two.example/s/check"]]
    assert edge.prefixes("stamp_abc") == ["two.example/s/stamp_abc", "two.example/v1/stamps/stamp_abc",
                                          "one.example/s/stamp_abc", "one.example/v1/stamps/stamp_abc"]
    assert len(edge.everything()) == 4
    for name, kept in (("one.example", 3600), ("TWO.example:443", 3600), ("three.example", 60)):
        assert edge.headers({"host": name})["cdn-cache-control"] == f"max-age={kept}", name
    for asked in ({"host": "one.example", "x-forwarded-host": "three.example"},
                  {"host": "one.example", "x-forwarded-host": "one.example, three.example"},
                  {"host": "one.example, three.example"}, {"host": ""}, {}):
        assert edge.headers(asked)["cdn-cache-control"] == "max-age=60", asked   # every name must be one it purges
    assert edge.headers({"host": "one.example", "x-forwarded-host": "two.example, one.example"})["cdn-cache-control"] \
        == "max-age=3600"
    odd = EdgeCache("https://one.example", "zone", "token", "https://Two.example/x, , [bad")
    assert odd.hosts == ["two.example"]                                  # a URL is read for its host, the rest left out
    assert edge.headers()["cdn-cache-control"] == "max-age=60"           # no request, no name: a minute
    assert EdgeCache("https://one.example:8443/x", "zone", "token").hosts == ["one.example"]


# ---------------------------------------------------------------- what a change drops
def test_a_change_to_a_stamp_drops_its_copies_soon_and_once_more_later(purging, builds):
    sid = register(purging["owner"], builds)
    assert run(purging) == copies(sid)                                      # its page, badge and record
    assert purging["sent"][0][:2] == ("zone", "token")
    assert run(purging, EdgeCache.AGAIN) == copies(sid)                     # the same purge again, for a slow read
    assert run(purging, 600) == set()                                       # and then nothing more
    other = register(purging["owner"], builds, title="Starfall Courier II")
    run(purging, 600)
    purging["owner"]["client"].set_policy(sid, {**POLICY, "contact": "rights@starfall.example"})
    assert run(purging, 0) == set()                                         # not at once: a read in flight lands first
    assert run(purging) == copies(sid) and not copies(other) & copies(sid)   # only that stamp's copies go


def test_an_owner_change_drops_the_copies_of_all_their_stamps(purging, builds):
    oid = purging["owner"]["id"]
    one, two = register(purging["owner"], builds), register(purging["owner"], builds, title="Starfall Courier II")
    run(purging, 600)
    purging["owner"]["client"].set_contact(oid, "press@starfall.example")
    assert run(purging) == copies(one, two)                                 # every page of theirs shows the owner


def test_an_owner_with_many_stamps_drops_every_copy_in_one_go(purging, builds, monkeypatch):
    monkeypatch.setattr(EdgeCache, "ALL", 4)
    oid = purging["owner"]["id"]
    for n in range(4):
        register(purging["owner"], builds, title=f"Starfall Courier {n}")
    run(purging, 600)
    run(purging, 600)
    purging["owner"]["client"].set_contact(oid, "press@starfall.example")
    assert run(purging) == EVERYTHING                                       # two prefixes, not eight
    assert int(purging["app"].state.store.meta_get("edge_seen")) > 0


def test_many_changes_at_once_drop_every_copy_in_one_go():
    edge = EdgeCache("http://testserver", "zone", "token", send=lambda *a: (True, ""))
    edge.queue({f"testserver/s/stamp_{n}": n + 1 for n in range(EdgeCache.ALL + 1)})
    assert set(edge._first) == EVERYTHING == set(edge._again) and edge._first["testserver/s"][2] == 1


def test_an_unlisted_stamp_is_dropped_by_the_name_the_log_gives_it(purging, builds):
    sid = register(purging["owner"], builds, listed=False)
    log = purging["app"].state.store.db.query("SELECT subject FROM log WHERE kind = 'stamp.registered'")
    assert [r["subject"] for r in log] == [private_subject(sid)]             # the public log does not name it
    assert run(purging) == copies(sid)                                       # the registry knows which stamp it is
    run(purging, 600)
    purging["owner"]["client"].set_listed(sid, True)
    assert run(purging) == copies(sid)


def test_a_stamp_is_followed_into_and_out_of_the_listing(purging, builds):
    owner, edge = purging["owner"], purging["edge"]
    sid = register(owner, builds)
    run(purging, 600)
    run(purging, 600)
    owner["client"].set_listed(sid, False)                                   # a listed stamp is unlisted
    assert run(purging) == copies(sid)
    run(purging, 600)
    owner["client"].set_policy(sid, {**POLICY, "contact": "rights@starfall.example"})   # changed while unlisted
    assert run(purging) == copies(sid)
    run(purging, 600)
    owner["client"].set_policy(sid, POLICY)                                  # changed again, under its hashed name
    owner["client"].set_listed(sid, True)                                    # then listed, before the log is read
    assert run(purging) == copies(sid)                                       # the listing names it: no need for more
    run(purging, 600)
    purging["app"].state.store.log_append("stamp.policy", private_subject("stamp_0000000000000000"), {})
    assert run(purging) == set() and edge.pending() == 0                     # a hash of no unlisted stamp drops nothing


def test_entries_that_change_no_page_drop_nothing(purging, builds):
    store, oid = purging["app"].state.store, purging["owner"]["id"]
    register(purging["owner"], builds)
    run(purging, 600)
    run(purging, 600)
    for kind in ("token.revoked", "recipe.published", "owner.recovery_requested"):
        store.log_append(kind, oid, {})
    assert run(purging) == set()
    assert int(store.meta_get("edge_seen")) == store.db.one("SELECT MAX(seq) AS m FROM log")["m"]


def test_many_stamps_changed_in_one_read_drop_every_copy(purging, builds, monkeypatch):
    monkeypatch.setattr(EdgeCache, "ALL", 3)
    store = purging["app"].state.store
    one, two = register(purging["owner"], builds), register(purging["owner"], builds, title="Starfall Courier II")
    run(purging, 600)
    run(purging, 600)
    first = store.log_append("stamp.policy", one, {})["seq"]
    store.log_append("stamp.policy", two, {})                               # four prefixes, more than three
    edge = purging["edge"]
    edge.send = lambda zone, token, prefixes: (False, "failed")
    assert run(purging) == set() and set(edge._first) == EVERYTHING
    assert int(store.meta_get("edge_seen")) == first - 1                    # the position waits for the purge


def test_the_names_come_from_the_settings(tmp_path, monkeypatch):
    monkeypatch.setenv("GRANTSTAMP_CLOUDFLARE_HOSTS", "a.example, b.example")
    monkeypatch.setenv("GRANTSTAMP_DB", f"sqlite:///{tmp_path}/r.db")
    monkeypatch.setenv("GRANTSTAMP_DEV", "1")
    settings = Settings.from_env()
    assert settings.cloudflare_hosts == "a.example, b.example"
    assert create_app(settings).state.edge.hosts == ["a.example", "b.example"]


def test_with_too_many_unlisted_stamps_to_read_every_copy_goes(purging, builds, monkeypatch):
    monkeypatch.setattr(EdgeCache, "UNLISTED", 1)
    register(purging["owner"], builds, listed=False)
    run(purging, 600)
    run(purging, 600)
    register(purging["owner"], builds, title="Starfall Courier II", listed=False)
    assert run(purging) == EVERYTHING                                        # it may be the one that was not read


def test_a_case_drops_the_copies_of_the_stamp_it_is_about(purging, builds):
    sid = register(purging["owner"], builds)
    run(purging, 600)
    make_client(purging).dispute(sid, "Someone", "someone@example.org", "This build is mine.")
    assert run(purging) == copies(sid)


def test_what_an_operator_writes_from_elsewhere_is_dropped_at_the_next_sweep(purging, builds):
    sid = register(purging["owner"], builds)
    run(purging, 600)
    admin.set_stamp_status(admin.open_store(purging["settings"].db_url), sid, "suspended")   # `grantstamp admin`
    assert run(purging) == set()                                            # the server did not write it
    purging["app"].state.sweep()                                            # its next sweep reads the log
    assert run(purging) == copies(sid)


def test_the_log_is_read_once_a_change_is_committed(purging, builds):
    store, edge = purging["app"].state.store, purging["edge"]
    sid = register(purging["owner"], builds)
    run(purging, 600)
    with store.db.transaction():
        store.set_stamp_status(sid, "suspended", cause={"by": "operator"})
        assert edge._soon is None                   # nothing to read before the commit
    assert edge._soon == purging["clock"][0] + EdgeCache.SETTLE
    assert run(purging) == copies(sid)
    with pytest.raises(RuntimeError), store.db.transaction():
        store.set_stamp_status(sid, "active", cause={"by": "operator"})
        raise RuntimeError
    assert edge._soon is None                       # rolled back: there is nothing to drop


def test_a_database_tells_after_its_outermost_commit(tmp_path):
    db = Database(f"sqlite:///{tmp_path}/r.db")
    told = []
    with db.transaction():
        db.after_commit(lambda: told.append("one"))
        with db.transaction():
            db.after_commit(lambda: told.append("two"))
        assert told == []
    assert told == ["one", "two"]
    with pytest.raises(RuntimeError), db.transaction():
        db.after_commit(lambda: told.append("gone"))
        raise RuntimeError
    db.after_commit(lambda: told.append("now"))     # outside a transaction: at once
    assert told == ["one", "two", "now"]


# ---------------------------------------------------------------- restarts
def test_a_purge_still_waiting_is_not_lost_with_a_restart(purging, builds):
    store, edge = purging["app"].state.store, purging["edge"]
    sid = register(purging["owner"], builds)
    run(purging, 600)
    run(purging, 600)                                                       # every purge so far has gone, twice
    edge.send = lambda zone, token, tags: (False, "failed")                 # Cloudflare cannot be reached
    store.set_stamp_status(sid, "suspended", cause={"by": "operator"})
    run(purging)
    assert edge.pending() == 2
    sent = []
    later = EdgeCache("http://testserver", "zone", "token",                 # the process restarts
                      send=lambda z, t, tags: (sent.append(list(tags)), (True, ""))[1])
    later.attach(store)
    START(later)                                                            # and, with no change since, goes on
    deadline = time.monotonic() + 10
    while not copies(sid) <= {t for s in sent for t in s} and time.monotonic() < deadline:
        time.sleep(0.02)
    later.stop()
    assert copies(sid) <= {t for s in sent for t in s}
    assert int(store.meta_get("edge_seen")) == store.db.one("SELECT MAX(seq) AS m FROM log")["m"]   # caught up


def test_the_saved_position_moves_on_once_a_late_purge_goes(purging, builds):
    store, edge = purging["app"].state.store, purging["edge"]
    sid = register(purging["owner"], builds)
    run(purging, 600)
    run(purging, 600)
    top = lambda: store.db.one("SELECT MAX(seq) AS m FROM log")["m"]      # noqa: E731
    edge.send = lambda zone, token, tags: (False, "failed")
    store.set_stamp_status(sid, "suspended", cause={"by": "operator"})
    run(purging)
    assert int(store.meta_get("edge_seen")) == top() - 1                    # held back before the waiting entry
    edge.send = lambda zone, token, tags: (purging["sent"].append((zone, token, sorted(tags))), (True, ""))[1]
    assert run(purging, 60) >= copies(sid)                                  # it goes, late
    purging["app"].state.sweep()
    run(purging)
    assert int(store.meta_get("edge_seen")) == top()                        # and the next read saves the position


def test_after_a_long_stop_the_log_is_read_only_as_far_back_as_a_copy_lives(purging, builds):
    store = purging["app"].state.store
    sid = register(purging["owner"], builds)
    run(purging, 600)
    seen = int(store.meta_get("edge_seen"))
    assert seen == store.db.one("SELECT MAX(seq) AS m FROM log")["m"]      # caught up, every purge gone
    admin.set_stamp_status(admin.open_store(purging["settings"].db_url), sid, "suspended")   # while no server runs
    later = EdgeCache("http://testserver", "zone", "token")
    later.attach(store)
    assert later.seen == seen and later.scan() == copies(sid)
    store.meta_set("edge_seen", str(seen))
    top = store.db.one("SELECT MAX(seq) AS m FROM log")["m"]
    much_later = EdgeCache("http://testserver", "zone", "token", wall=lambda: time.time() + 2 * 3600)
    much_later.attach(store)                                                # two hours on, those copies ran out
    assert much_later.seen == top and much_later.scan() == set()


# ---------------------------------------------------------------- the worker
def test_the_worker_checks_the_token_then_purges_on_its_own(registry, owner, builds, monkeypatch):
    monkeypatch.setattr(EdgeCache, "SETTLE", 0.05)
    store = registry["app"].state.store
    sid = register(owner, builds)
    sent = []
    edge = EdgeCache("http://testserver", "zone", "token", send=lambda z, t, tags: (sent.append(list(tags)), (True, ""))[1])
    edge.attach(store)
    store.after_append = edge.nudge
    assert edge.ttl == EdgeCache.SHORT
    edge.start()
    try:
        deadline = time.monotonic() + 10
        while not edge.working and time.monotonic() < deadline:
            time.sleep(0.02)
        assert sent[0] == ["testserver/s/check"] and edge.ttl == EdgeCache.LONG   # it takes the token: an hour
        store.set_stamp_status(sid, "suspended", cause={"by": "operator"})
        while len(sent) < 2 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert set(sent[1]) == copies(sid)
    finally:
        edge.stop()


def test_a_resting_registry_stops_the_read_not_the_worker():
    class Store:
        class db:
            @staticmethod
            def one(*a):
                raise Resting(time.time() + 60)

    edge = EdgeCache("http://testserver", "zone", "token", send=lambda *a: (True, ""))
    edge.store = Store()
    edge.nudge()
    edge._soon = 0.0
    edge.step()                                                             # no error: the next sweep reads it


# ---------------------------------------------------------------- pace, retries and failures
def test_purges_keep_to_the_plan_and_wait_after_a_failure():
    t = [1000.0]
    calls, answers = [], []

    def send(zone, token, tags):
        calls.append(list(tags))
        return answers.pop(0) if answers else (True, "")

    edge = EdgeCache("https://registry.example", "zone", "token", send=send, clock=lambda: t[0])
    assert edge.prefixes("stamp_abc") == ["registry.example/s/stamp_abc", "registry.example/v1/stamps/stamp_abc"]
    edge.queue({f"p{i}": i + 1 for i in range(80)})
    while edge.flush():
        pass
    assert [len(c) for c in calls] == [30, 30, 20]                      # at most 30 prefixes a request
    t[0] += EdgeCache.AGAIN
    calls.clear()
    while edge.flush():
        pass
    assert [len(c) for c in calls] == [30, 30, 20] and edge.pending() == 0

    edge._tokens = 1.0
    edge.queue({"a": 1})
    assert edge.flush() is True and calls[-1] == ["a"]
    edge.queue({"b": 2})
    assert edge.flush() is None                                       # the plan allows one every 15 seconds
    t[0] += EdgeCache.PACE
    assert edge.flush() is True and calls[-1] == ["b"]
    t[0] += EdgeCache.AGAIN
    while edge.flush():
        pass
    assert calls[-1] == ["a", "b"] and edge.pending() == 0             # both once more, in one request

    edge.queue({"c": 3})
    answers.append((False, "busy"))
    assert edge.flush() is False                                      # Cloudflare is busy: wait 30 seconds
    t[0] += 29
    assert edge.flush() is None
    t[0] += 1
    assert edge.flush() is True and calls[-1] == ["c"]
    assert edge.ttl == EdgeCache.LONG

    t[0] += 600
    edge.queue({"d": 4})
    answers.append((False, "refused"))
    assert edge.flush() is False and edge.ttl == EdgeCache.SHORT       # a refused token: a copy is kept a minute
    assert edge.headers({"host": "registry.example"})["cdn-cache-control"] == "max-age=60"
    t[0] += 30
    assert edge.flush() is True and edge.ttl == EdgeCache.LONG          # until a purge goes through again

    t[0] += 600
    edge.queue({"f": 6})
    answers += [(False, "failed")] * 2
    assert edge.flush() is False and edge.ttl == EdgeCache.LONG         # one failure: Cloudflare may be slow
    t[0] += 30
    assert edge.flush() is False and edge.ttl == EdgeCache.LONG
    t[0] += 60
    assert edge.flush() is True and edge.ttl == EdgeCache.LONG          # it went in the end
    t[0] += 600
    edge.queue({"g": 7})
    answers += [(False, "failed")] * 3
    edge.flush()
    t[0] += 30
    edge.flush()
    t[0] += 60
    assert edge.flush() is False and edge.ttl == EdgeCache.SHORT        # failing for over a minute: a minute too
    t[0] += 120
    assert edge.flush() is True and edge.ttl == EdgeCache.LONG

    t[0] += 600
    edge.queue({"e": 5})
    answers += [(False, "failed")] * 20
    start = t[0]
    while t[0] < start + 2 * 3600:
        edge.flush()
        t[0] += 60
    assert edge.pending() == 0 and edge.flush() is None                 # given up once its copies ran out
    assert calls[-1] == ["e"] and len(answers) > 0                      # it tried, less and less often


def test_how_cloudflare_answers_is_read(monkeypatch):
    def answer(status, body=None, raises=None):
        def post(*a, **kw):
            assert a[0].endswith("/zones/zone/purge_cache") and kw["json"] == {"prefixes": ["registry.example/s/stamp_abc"]}
            if raises:
                raise raises
            return httpx.Response(status, json=body if body is not None else {"success": False, "errors": []})
        monkeypatch.setattr(edge_mod.httpx, "post", post)
        return post_purge("zone", "token", ["registry.example/s/stamp_abc"])

    assert answer(200, {"success": True, "result": {"id": "x"}}) == (True, "")
    assert answer(200, {"success": False}) == (False, "failed")
    assert answer(429) == (False, "busy")
    for status in (400, 401, 403, 404):
        assert answer(status) == (False, "refused"), status            # the token, the zone or the request is wrong
    assert answer(502) == (False, "failed")
    assert answer(0, raises=httpx.ConnectError("down")) == (False, "failed")
    assert answer(0, raises=UnicodeEncodeError("ascii", "\u00e9", 0, 1, "bad")) == (False, "failed")


def test_a_later_change_keeps_a_waiting_purge_alive():
    t = [1000.0]
    edge = EdgeCache("https://registry.example", "zone", "token", send=lambda *a: (False, "failed"), clock=lambda: t[0])
    edge.queue({"tag": 5})
    edge.flush()
    t[0] += EdgeCache.HORIZON - 10
    edge.queue({"tag": 9})                                              # the same stamp changes again, still unpurged
    t[0] += 20
    edge.flush()
    assert edge.pending() == 1 and edge._first["tag"][2] == 5           # kept for the newer change's copies


def test_without_a_zone_and_token_nothing_is_purged():
    edge = EdgeCache("https://registry.example", "zone", "")
    assert not edge.purges and edge.ttl == EdgeCache.SHORT
    edge.nudge()
    assert edge._soon is None
