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


def tagged(sid, oid=None):
    return {f"testserver/{i}" for i in (sid, private_subject(sid), oid) if i}


# ---------------------------------------------------------------- what the responses say
def test_stamp_pages_tell_a_cache_how_long_to_keep_them(registry, owner, builds):
    sid = register(owner, builds)
    http = registry["http"]
    assert registry["app"].state.edge.purges is False
    for path in (f"/s/{sid}", f"/v1/stamps/{sid}", f"/s/{sid}/badge.svg"):
        r = http.get(path, headers={"origin": "https://elsewhere.example", "cookie": "theme=dark"})
        assert r.status_code == 200, path
        assert r.headers["cache-control"] == "no-cache", path                    # browsers ask the cache each time
        assert r.headers["cloudflare-cdn-cache-control"] == "max-age=60", path   # no purge token: a minute
        assert r.headers["cdn-cache-control"] == "max-age=60", path              # and any other cache, a minute
        assert set(r.headers["cache-tag"].split(",")) == tagged(sid, owner["id"]), path
        assert r.headers.get_list("access-control-allow-origin") == ["*"], path   # one copy serves every site
        assert "access-control-allow-credentials" not in r.headers, path
        assert "access-control-expose-headers" not in r.headers, path          # nothing said to one caller only
        assert "origin" not in r.headers.get("vary", "").lower(), path
    plain = http.get(f"/v1/stamps/{sid}")
    assert plain.headers["access-control-allow-origin"] == "*"           # without an Origin too, so a kept copy has it
    for path in (f"/s/{MISSING}", f"/v1/stamps/{MISSING}", f"/s/{MISSING}/badge.svg", f"/s/{MISSING}/qr.svg",
                 f"/v1/stamps/{sid}/proof", f"/v1/stamps/{sid}/snippet", "/s/not-an-id"):
        assert http.get(path).headers["cache-control"] == "no-store", path   # nothing else under these paths is kept
    assert http.get(f"/s/{sid}/qr.svg").headers["cache-control"] == "public, max-age=86400"   # a QR code never changes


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
        assert r.headers["cloudflare-cdn-cache-control"] == "max-age=3600", path
        assert r.headers["cdn-cache-control"] == "max-age=60" and r.headers["cache-control"] == "no-cache", path
    edge = EdgeCache("http://testserver", "zone", "token")
    assert edge.purges and edge.ttl == EdgeCache.SHORT       # a token not yet tried keeps copies a minute


# ---------------------------------------------------------------- what a change drops
def test_a_change_to_a_stamp_drops_its_copies_soon_and_once_more_later(purging, builds):
    oid = purging["owner"]["id"]
    sid = register(purging["owner"], builds)
    assert run(purging) >= {f"testserver/{sid}", f"testserver/{oid}"}
    assert purging["sent"][0][:2] == ("zone", "token")
    assert run(purging, EdgeCache.AGAIN) >= {f"testserver/{sid}"}          # the same purge again, for a slow read
    assert run(purging, 600) == set()                                       # and then nothing more
    purging["owner"]["client"].set_policy(sid, {**POLICY, "contact": "rights@starfall.example"})
    assert run(purging, 0) == set()                                         # not at once: a read in flight lands first
    assert run(purging) == {f"testserver/{sid}"}                            # only that stamp's copies go


def test_an_owner_change_drops_the_copies_of_all_their_stamps(purging, builds):
    oid = purging["owner"]["id"]
    one, two = register(purging["owner"], builds), register(purging["owner"], builds, title="Starfall Courier II")
    run(purging, 600)
    purging["owner"]["client"].set_contact(oid, "press@starfall.example")
    assert run(purging) == {f"testserver/{oid}"}
    page_tags = [set(purging["http"].get(f"/s/{sid}").headers["cache-tag"].split(",")) for sid in (one, two)]
    assert all(f"testserver/{oid}" in t for t in page_tags)                  # one tag reaches every page of theirs


def test_an_unlisted_stamp_is_dropped_by_the_name_the_log_gives_it(purging, builds):
    sid = register(purging["owner"], builds, listed=False)
    dropped = run(purging)
    assert f"testserver/{private_subject(sid)}" in dropped                   # the public log does not name it
    page = purging["http"].get(f"/s/{sid}").headers["cache-tag"].split(",")
    assert f"testserver/{private_subject(sid)}" in page


def test_a_case_drops_the_copies_of_the_stamp_it_is_about(purging, builds):
    sid = register(purging["owner"], builds)
    run(purging, 600)
    make_client(purging).dispute(sid, "Someone", "someone@example.org", "This build is mine.")
    assert f"testserver/{sid}" in run(purging)


def test_what_an_operator_writes_from_elsewhere_is_dropped_at_the_next_sweep(purging, builds):
    sid = register(purging["owner"], builds)
    run(purging, 600)
    admin.set_stamp_status(admin.open_store(purging["settings"].db_url), sid, "suspended")   # `grantstamp admin`
    assert run(purging) == set()                                            # the server did not write it
    purging["app"].state.sweep()                                            # its next sweep reads the log
    assert f"testserver/{sid}" in run(purging)


def test_the_log_is_read_once_a_change_is_committed(purging, builds):
    store, edge = purging["app"].state.store, purging["edge"]
    sid = register(purging["owner"], builds)
    run(purging, 600)
    with store.db.transaction():
        store.set_stamp_status(sid, "suspended", cause={"by": "operator"})
        assert edge._soon is None                   # nothing to read before the commit
    assert edge._soon == purging["clock"][0] + EdgeCache.SETTLE
    assert run(purging) == {f"testserver/{sid}"}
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
    assert edge.pending() == 1
    sent = []
    later = EdgeCache("http://testserver", "zone", "token",                 # the process restarts
                      send=lambda z, t, tags: (sent.append(list(tags)), (True, ""))[1])
    later.attach(store)
    START(later)                                                            # and, with no change since, goes on
    deadline = time.monotonic() + 10
    while f"testserver/{sid}" not in {t for s in sent for t in s} and time.monotonic() < deadline:
        time.sleep(0.02)
    later.stop()
    assert f"testserver/{sid}" in {t for s in sent for t in s}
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
    assert f"testserver/{sid}" in run(purging, 60)                          # it goes, late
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
    assert later.seen == seen and later.scan() == {f"testserver/{sid}"}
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
        assert sent[0] == ["testserver/check"] and edge.ttl == EdgeCache.LONG   # it takes the token: an hour
        store.set_stamp_status(sid, "suspended", cause={"by": "operator"})
        while len(sent) < 2 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert sent[1] == [f"testserver/{sid}"]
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
    assert edge.tags("stamp_abc", "own_xyz")[0] == "registry.example/stamp_abc"
    edge.queue({f"tag{i}": i + 1 for i in range(250)})
    while edge.flush():
        pass
    assert [len(c) for c in calls] == [30] * 8 + [10]                   # at most 30 tags a request
    t[0] += EdgeCache.AGAIN
    calls.clear()
    while edge.flush():
        pass
    assert [len(c) for c in calls] == [30] * 8 + [10] and edge.pending() == 0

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
    assert edge.headers("stamp_abc")["cloudflare-cdn-cache-control"] == "max-age=60"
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
            if raises:
                raise raises
            return httpx.Response(status, json=body if body is not None else {"success": False, "errors": []})
        monkeypatch.setattr(edge_mod.httpx, "post", post)
        return post_purge("zone", "token", ["registry.example/stamp_abc"])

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
