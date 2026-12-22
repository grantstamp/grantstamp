# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""One request matches at a time, in a worker thread, so the registry answers others meanwhile (0.7.8, app.py
MATCHING). The bodies of the requests at work hold at most a budget (BODIES). A registration holds its turn from
its search for other owners' stamps until its files are stored. A client comes back when the registry says it is
busy."""

import asyncio
import contextvars
import json
import sys
import threading
import time

import httpx
import pytest

try:
    from grantstamp_server import app as app_module
    from grantstamp_server import db as db_module
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed (pip install -e ./server)", allow_module_level=True)

from fastapi.testclient import TestClient

from conftest import FakeVerifier
from grantstamp import claims, commit
from grantstamp.client import BUSY_TRIES, Client, RegistryError
from grantstamp.crypto import generate_key

FILES = [{"path": "a", "kind": "code", "size": 500, "sha256": "1" * 64, "chunks": {"s": 0, "h": ["0000000000001111"]}}]


def _app(tmp_path, **kw):
    s = Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True, require_identity=False,
                 **kw)
    return create_app(s, verifier=FakeVerifier())


class Held:
    """A matcher that waits until it is let go, so that a test can hold the registry's turn to match."""

    def __init__(self):
        self.started, self.go = threading.Event(), threading.Event()
        self.real = app_module.match

    def __call__(self, *a, **k):
        self.started.set()
        assert self.go.wait(20)
        return self.real(*a, **k)


def _check(pad: int = 0) -> bytes:
    body = {"bundle": {"files": FILES}, "use": "analyze"}
    if pad:
        body["note"] = "x" * pad
    return json.dumps(body).encode()


async def _until(event: threading.Event) -> None:
    for _ in range(2000):
        if event.is_set():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("never started")


def _client(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")


def test_the_registry_answers_while_a_check_matches_and_a_second_waits_its_turn(tmp_path, monkeypatch):
    app = _app(tmp_path, match_wait=1)
    held = Held()
    monkeypatch.setattr(app_module, "match", held)

    async def run():
        async with _client(app) as c:
            first = asyncio.ensure_future(c.post("/v1/check", content=_check()))
            await _until(held.started)
            t = time.monotonic()
            assert (await c.get("/healthz")).status_code == 200
            assert time.monotonic() - t < 1   # answered while the first one matches
            second = await c.post("/v1/check", content=_check())
            assert second.status_code == 503 and second.headers["retry-after"] == "15"
            assert "try again shortly" in second.json()["detail"]
            held.go.set()
            assert (await first).status_code == 200
            assert (await c.post("/v1/check", content=_check())).status_code == 200

    asyncio.run(run())


def test_a_request_that_goes_away_keeps_the_turn_until_its_match_ends(tmp_path, monkeypatch):
    """Its worker thread cannot be stopped, so no other request matches until that thread is done."""
    app = _app(tmp_path, match_wait=0)
    held = Held()
    monkeypatch.setattr(app_module, "match", held)

    async def run():
        async with _client(app) as c:
            first = asyncio.ensure_future(c.post("/v1/check", content=_check()))
            await _until(held.started)
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first
            assert (await c.post("/v1/check", content=_check())).status_code == 503
            held.go.set()
            for _ in range(200):
                r = await c.post("/v1/check", content=_check())
                if r.status_code != 503:
                    break
                await asyncio.sleep(0.02)
            assert r.status_code == 200

    asyncio.run(run())


def test_the_bodies_at_work_hold_at_most_their_budget(tmp_path, monkeypatch):
    """While a check of some 15 KB waits for its turn, another of 12 KB would pass a budget of 25 KB and is told to come
    back before its body is read. A small one fits, and waits. The one whose turn it is holds no room: its body is gone
    once it is parsed. Then all pass."""
    app = _app(tmp_path, max_body=20_000, body_budget=25_000)
    held = Held()
    monkeypatch.setattr(app_module, "match", held)

    async def run():
        async with _client(app) as c:
            first = asyncio.ensure_future(c.post("/v1/check", content=_check(15_000)))
            await _until(held.started)
            waits = asyncio.ensure_future(c.post("/v1/check", content=_check(15_000)))
            await asyncio.sleep(0.2)
            big = await c.post("/v1/check", content=_check(12_000))
            assert big.status_code == 503 and big.json().get("busy") is True
            small = asyncio.ensure_future(c.post("/v1/check", content=_check()))
            await asyncio.sleep(0.2)
            assert not any(x.done() for x in (first, waits, small))
            held.go.set()
            assert [(await x).status_code for x in (first, waits, small)] == [200] * 3
            assert (await c.post("/v1/check", content=_check(12_000))).status_code == 200


def test_a_request_whose_turn_does_not_come_is_told_to_come_back(tmp_path, monkeypatch):
    app = _app(tmp_path, match_wait=0)
    held = Held()
    monkeypatch.setattr(app_module, "match", held)

    async def run():
        async with _client(app) as c:
            first = asyncio.ensure_future(c.post("/v1/check", content=_check()))
            await _until(held.started)
            other = await c.post("/v1/check", content=_check())
            assert other.status_code == 503 and other.headers["retry-after"] == "15" and "busy" not in other.json()
            held.go.set()
            assert (await first).status_code == 200

    asyncio.run(run())


def _slowly(body: bytes, sent: int, go: asyncio.Event):
    """The body in two pieces, the second one once ``go`` is set."""
    async def pieces():
        if sent:
            yield body[:sent]
        await go.wait()
        yield body[sent:]
    return {"content": pieces(), "headers": {"content-length": str(len(body))}}


def test_a_request_that_only_says_it_is_large_keeps_no_one_out(tmp_path):
    """A body takes room as its bytes come. It took what it said it would hold, so a few silent requests could keep
    every large one out."""
    app = _app(tmp_path, max_body=20_000, body_budget=25_000)

    async def run():
        go = asyncio.Event()
        async with _client(app) as c:
            silent = asyncio.ensure_future(c.post("/v1/check", **_slowly(_check(18_000), 0, go)))
            await asyncio.sleep(0.1)
            assert (await c.post("/v1/check", content=_check(12_000))).status_code == 200
            go.set()
            assert (await silent).status_code == 200   # and it has its room when it comes

    asyncio.run(run())


@pytest.mark.parametrize("seconds", [20.0, 0.05])
def test_a_body_that_comes_too_slowly_gives_way_when_another_needs_its_room(tmp_path, monkeypatch, seconds):
    """One that has come for less than BODY_SECONDS keeps its room, and the other is told to come back. After that it
    is the other way round. Nothing is cut off while there is room for all."""
    monkeypatch.setattr(app_module, "BODY_SECONDS", seconds)
    app = _app(tmp_path, max_body=20_000, body_budget=25_000)

    async def run():
        go = asyncio.Event()
        async with _client(app) as c:
            slow = asyncio.ensure_future(c.post("/v1/check", **_slowly(_check(18_000), 15_000, go)))
            await asyncio.sleep(0.2)
            assert (await c.post("/v1/check", content=_check(5_000))).status_code == 200   # there is room for both
            other = await c.post("/v1/check", content=_check(12_000))
            go.set()
            late = await slow
        first, second = (late, other) if seconds > 1 else (other, late)
        assert first.status_code == 200
        assert second.status_code == 503 and second.json()["busy"] is True and second.headers["retry-after"] == "15"

    asyncio.run(run())


def test_the_room_of_bodies_adds_up():
    asyncio.run(_the_room_of_bodies_adds_up())


async def _the_room_of_bodies_adds_up():
    bodies = app_module.Bodies(100)
    a, b = bodies.begin(60), bodies.begin(40)
    assert bodies.add(a, b"x" * 60) and bodies.add(b, b"x" * 40) and not bodies.add(b, b"x") and bodies.held == 100
    assert bodies.begin(1) is None and bodies.begin(0) is not None
    bodies.whole(a)
    a.since = b.since = -1000.0          # both late, but a is all in
    c = bodies.begin(40)
    assert bodies.begin(41) is None and not bodies.add(c, b"x" * 41) and not b.gone   # taking b's room would not do
    assert bodies.add(c, b"x" * 40) and b.gone and not b.data and bodies.held == 100 and not a.gone
    assert not bodies.add(b, b"x")
    for body in (a, b, c, a):            # each once, whatever happened to it
        bodies.end(body)
    assert bodies.held == 0


def test_a_route_that_waits_for_the_database_holds_up_nothing_else(tmp_path):
    """An upload's transaction holds the one connection for seconds. A lookup that needs it meanwhile waited on the
    event loop, so nothing was answered, not even the health check."""
    app = _app(tmp_path)
    lock = app.state.store.db.lock
    holding, go = threading.Event(), threading.Event()

    def hold():
        with lock:
            holding.set()
            go.wait(20)

    async def run():
        async with _client(app) as c:
            await c.get("/v1/range/abcde")
            holder = threading.Thread(target=hold)
            holder.start()
            await _until(holding)
            lookups = [asyncio.ensure_future(c.get(u)) for u in ("/v1/range/abcde", "/v1/stamps?q=hello")]
            await asyncio.sleep(0.3)
            t = time.monotonic()
            assert (await c.get("/healthz")).status_code == 200
            assert time.monotonic() - t < 1 and not any(x.done() for x in lookups)
            go.set()
            assert [(await x).status_code for x in lookups] == [200, 200]
            holder.join(20)

    try:
        asyncio.run(run())
    finally:
        go.set()


def test_the_database_is_not_used_on_the_loop_that_answers_the_network(tmp_path, caplog):
    """In development it is an error, so a new route that would wait there fails its tests. In production it is
    served, and said once."""
    db = _app(tmp_path).state.store.db
    here = db_module.NETWORK.set(threading.get_ident())
    try:
        with pytest.raises(RuntimeError, match="event loop that answers the network"):
            db.one("SELECT 1 AS x")
        elsewhere = threading.Thread(target=contextvars.copy_context().run, args=(db.one, "SELECT 1 AS x"))
        elsewhere.start()   # as a worker thread, which sees the same setting
        elsewhere.join()
        db.lock.strict = False
        assert [db.one("SELECT 1 AS x")["x"] for _ in range(2)] == [1, 1]
        assert len([r for r in caplog.records if "event loop" in r.getMessage()]) == 1
    finally:
        db_module.NETWORK.reset(here)


def test_one_registration_at_a_time_from_its_search_to_its_files(tmp_path, monkeypatch):
    """Two owners register the same file, exclusively, at once. Storing a stamp takes a while here. The second
    one's search must wait until the first stamp is stored, so it finds the copy and is refused."""
    app = _app(tmp_path)
    real = commit.root_and_parts

    def slow(*a, **k):
        time.sleep(0.5)
        return real(*a, **k)

    monkeypatch.setattr(commit, "root_and_parts", slow)
    files = [{"path": "big", "kind": "code", "size": 5000, "sha256": "ab" * 32,
              "chunks": {"s": 0, "h": [f"{0x5151 * (i + 1):016x}" for i in range(20)]}}]
    with TestClient(app) as http:   # one event loop for every request, as a server has
        owners = []
        for name in ("First", "Second"):
            c = Client("http://testserver", generate_key(), http=http, solve_pow=True)
            c.create_owner(name, f"x@{name.lower()}.example", f"https://{name.lower()}.example")
            owners.append(c)
        out: list = [None, None]

        def register(k):
            try:
                out[k] = owners[k].register({"files": files}, title=f"t{k}", version="1", exclusive=True)
            except RegistryError as exc:
                out[k] = exc

        threads = [threading.Thread(target=register, args=(k,)) for k in (0, 1)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
    refused = [x for x in out if isinstance(x, RegistryError)]
    assert len(refused) == 1 and refused[0].status == 409, out


def test_the_registry_answers_while_an_upload_is_stored(tmp_path):
    """Storing holds the database, for seconds when an upload is large. The health check answers meanwhile. A signed
    request waits for the database in a worker thread, so it holds up nothing else. Once the upload is stored, both
    finish."""
    app = _app(tmp_path)
    store = app.state.store
    storing, go = threading.Event(), threading.Event()
    real = store.add_files

    def slow(*a, **k):   # inside the transaction, so the database is held
        storing.set()
        assert go.wait(20)
        return real(*a, **k)

    with TestClient(app) as http:   # one event loop for every request, as a server has
        c = Client("http://testserver", generate_key(), http=http, solve_pow=True)
        c.create_owner("First", "x@first.example", "https://first.example")
        store.add_files = slow
        out: dict = {}

        def run(name, what):
            out[name] = what()

        first = threading.Thread(target=run, args=("stored", lambda: c.register({"files": FILES}, title="t",
                                                                                version="1")))
        first.start()
        assert storing.wait(20)
        second = threading.Thread(target=run, args=("alerts", c.alerts))
        second.start()
        time.sleep(0.3)
        t = time.monotonic()
        assert http.get("/healthz").status_code == 200
        assert time.monotonic() - t < 1 and not out   # answered while both wait for the database
        go.set()
        first.join(20)
        second.join(20)
    assert out["stored"]["stored"]["files"] == 1 and out["alerts"]["alerts"] == []


def test_a_change_of_policy_holds_off_registrations_from_its_search_to_its_change(tmp_path):
    """A stamp shares its content with no one, and its owner changes its policy. A registration of the same content must
    not be searched for between that search and the change: both would then hold, with policies that differ."""
    app = _app(tmp_path)
    store = app.state.store
    changing, go = threading.Event(), threading.Event()
    real = store.update_policy

    def slow(*a, **k):
        changing.set()
        assert go.wait(20)
        return real(*a, **k)

    files = [{"path": "big", "kind": "code", "size": 5000, "sha256": "cd" * 32,
              "chunks": {"s": 0, "h": [f"{0x5151 * (i + 1):016x}" for i in range(20)]}}]
    with TestClient(app) as http:
        owners = []
        for name in ("First", "Second"):
            c = Client("http://testserver", generate_key(), http=http, solve_pow=True)
            c.create_owner(name, f"x@{name.lower()}.example", f"https://{name.lower()}.example")
            owners.append(c)
        sid = owners[0].register({"files": files}, title="t", version="1", exclusive=False)["stamp"]["id"]
        store.update_policy = slow
        out: dict = {}

        def run(name, what):
            try:
                out[name] = what()
            except RegistryError as exc:
                out[name] = exc

        first = threading.Thread(target=run, args=("policy", lambda: owners[0].set_policy(sid, {"preset": "open"})))
        first.start()
        assert changing.wait(20)
        second = threading.Thread(target=run, args=("stamp", lambda: owners[1].register(
            {"files": files}, title="u", version="1", exclusive=False, policy={"preset": "standard"})))
        second.start()
        time.sleep(0.5)
        assert not out
        go.set()
        first.join(20)
        second.join(20)
    assert out["policy"]["stamp"]["policy"] == store.stamp(sid)["policy"]
    assert isinstance(out["stamp"], RegistryError) and out["stamp"].status == 409   # it met the new policy


def test_an_upload_is_searched_under_the_policy_its_stamp_has_by_then(tmp_path):
    """An owner adds a file that another owner's stamp holds, which its stamp's policy allows, while a change of that
    policy is at work. The upload waits its turn, and must then see the new policy, or two stamps would hold one file
    and disagree."""
    app = _app(tmp_path)
    store = app.state.store
    changing, go = threading.Event(), threading.Event()
    real = store.update_policy

    def slow(*a, **k):
        changing.set()
        assert go.wait(20)
        return real(*a, **k)

    def file(path, sha):
        return {"path": path, "kind": "code", "size": 5000, "sha256": sha * 32,
                "chunks": {"s": 0, "h": [f"{int(sha, 16) * 0x5151 * (i + 1):016x}" for i in range(20)]}}
    with TestClient(app) as http:
        owners = []
        for name in ("First", "Second"):
            c = Client("http://testserver", generate_key(), http=http, solve_pow=True)
            c.create_owner(name, f"x@{name.lower()}.example", f"https://{name.lower()}.example")
            owners.append(c)
        kw = {"version": "1", "exclusive": False, "policy": {"preset": "open"}}
        owners[0].register({"files": [file("shared", "cd")]}, title="t", **kw)
        sid = owners[1].register({"files": [file("own", "ab")]}, title="u", **kw)["stamp"]["id"]
        store.update_policy = slow
        out: dict = {}

        def upload():
            files = [file("late", "cd")]
            claim = owners[1]._claim("files", stamp=sid, files=claims.files_digest(files), n=1)
            return owners[1]._request("POST", f"/v1/stamps/{sid}/files", {"files": files, "claim": claim}, sign=True)

        def run(name, what):
            try:
                out[name] = what()
            except RegistryError as exc:
                out[name] = exc

        change = threading.Thread(target=run, args=("policy", lambda: owners[1].set_policy(sid, {"preset": "standard"})))
        change.start()
        assert changing.wait(20)
        late = threading.Thread(target=run, args=("files", upload))
        late.start()
        time.sleep(0.5)
        assert not out
        go.set()
        change.join(20)
        late.join(20)
    assert out["policy"]["stamp"]["policy"] == store.stamp(sid)["policy"]
    assert isinstance(out["files"], RegistryError) and out["files"].status == 409
    assert store.db.query("SELECT COUNT(*) AS n FROM files WHERE stamp_id = ?", (sid,))[0]["n"] == 1


def test_requests_that_wait_their_turn_hold_only_what_they_sent(tmp_path, monkeypatch):
    """What JSON makes of a request takes far more memory than its text, so a request is read in its turn, not
    before. Else many of them would hold it at once while they wait."""
    app = _app(tmp_path)
    held = Held()
    monkeypatch.setattr(app_module, "match", held)
    read = []
    real = app_module.bundles.loads
    monkeypatch.setattr(app_module.bundles, "loads", lambda body: read.append(len(body)) or real(body))

    async def run():
        async with _client(app) as c:
            first = asyncio.ensure_future(c.post("/v1/check", content=_check()))
            await _until(held.started)
            others = [asyncio.ensure_future(c.post("/v1/check", content=_check(n))) for n in (100, 200)]
            await asyncio.sleep(0.3)
            assert len(read) == 1 and not any(x.done() for x in others)
            held.go.set()
            assert [(await x).status_code for x in (first, *others)] == [200] * 3
        assert len(read) == 3

    asyncio.run(run())


def test_the_server_process_switches_threads_often(tmp_path, monkeypatch):
    """A thread that gives its turn up waits for it for up to the switch interval while another computes. At Python's
    5 ms, a check that takes 1.2 seconds took 46 beside one busy thread. An app made for tests or inside another
    program leaves the setting as it is."""
    was = sys.getswitchinterval()
    settings = Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True)
    try:
        sys.setswitchinterval(0.005)
        create_app(settings)
        assert sys.getswitchinterval() == pytest.approx(0.005, abs=2e-6)   # kept in whole microseconds
        app_module.server_app(settings)
        assert sys.getswitchinterval() == pytest.approx(app_module.SWITCH_SECONDS, abs=2e-6)
        sys.setswitchinterval(0.00005)
        app_module.server_app(settings)   # a shorter one, set by whoever runs it, stays
        assert sys.getswitchinterval() == pytest.approx(0.00005, abs=2e-6)
    finally:
        sys.setswitchinterval(was)


def test_a_client_comes_back_when_the_registry_is_busy():
    """A 503 with a Retry-After of at most a minute is sent again up to BUSY_TRIES times. A registry that rests, or
    asks for a longer wait, is not asked again."""
    answers: list[httpx.Response] = []

    def handler(request: httpx.Request) -> httpx.Response:
        return answers.pop(0)

    c = Client("http://registry.test", None, http=httpx.Client(transport=httpx.MockTransport(handler)), solve_pow=False)
    slept: list[float] = []
    c.sleep = slept.append
    answers[:] = [httpx.Response(503, headers={"retry-after": "2"}, json={"detail": "busy"}),
                  httpx.Response(503, headers={"retry-after": "15"}, json={"detail": "busy"}),
                  httpx.Response(200, json={"ok": True})]
    assert c.status() == {"ok": True} and slept == [2, 15]
    slept.clear()
    answers[:] = [httpx.Response(503, headers={"retry-after": "1"}, json={"detail": "busy"})] * (BUSY_TRIES + 1)
    with pytest.raises(RegistryError) as e:
        c.status()
    assert e.value.status == 503 and slept == [1] * BUSY_TRIES
    slept.clear()
    answers[:] = [httpx.Response(503, headers={"retry-after": "600"},
                                 json={"detail": "resting", "resting": {"until": 9}}),
                  httpx.Response(503, headers={"retry-after": "120"}, json={"detail": "busy"})]
    for _ in range(2):
        with pytest.raises(RegistryError):
            c.status()
    assert slept == []
    c.busy_tries = 0   # as the hook asks, which must answer at once
    answers[:] = [httpx.Response(503, headers={"retry-after": "2"}, json={"detail": "busy"})]
    with pytest.raises(RegistryError):
        c.status()
    assert slept == []


def test_a_registration_in_parts_waits_out_a_busy_registry(registry, owner, monkeypatch):
    """A 503 in the middle of one left it half sent."""
    from grantstamp import client as client_module

    c = owner["client"]
    c.sleep = lambda _s: None
    monkeypatch.setattr(client_module.time, "sleep", lambda _s: None)
    monkeypatch.setattr(client_module, "UPLOAD_MAX_FILES", 1)
    real, busy, seen = c.http.request, [2 * (BUSY_TRIES + 1)], []

    def request(method, url, **kw):
        if url.endswith("/files") and busy[0]:
            busy[0] -= 1
            return httpx.Response(503, headers={"retry-after": "1"}, json={"detail": "busy"})
        seen.append(url)
        return real(method, url, **kw)

    monkeypatch.setattr(c.http, "request", request)
    files = [{"path": f"f{i}", "kind": "code", "size": 9, "sha256": f"{i + 1:064x}"} for i in range(3)]
    sid = c.register({"files": files}, title="t", version=5)["stamp"]["id"]
    store = registry["app"].state.store
    assert busy == [0] and store.db.query("SELECT COUNT(*) AS n FROM files WHERE stamp_id = ?", (sid,))[0]["n"] == 3
    assert store.stamp(sid)["version"] == "5"   # a number is kept as its text, on Postgres too


def test_a_check_too_large_for_the_registry_says_what_to_do():
    c = Client("http://registry.test", None, solve_pow=False, http=httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(413, json={"detail": "request body larger than 100 bytes"}))))
    with pytest.raises(RegistryError) as e:
        c.check({"files": FILES})
    assert e.value.status == 413 and "Check part of it at a time" in e.value.detail
