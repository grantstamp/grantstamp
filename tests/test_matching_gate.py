# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""One request matches at a time, in a worker thread, so the registry answers others meanwhile (0.7.8, app.py
MATCHING). The bodies of the requests at work hold at most a budget (BODIES). A registration holds its turn from
its search for other owners' stamps until its files are stored. A client comes back when the registry says it is
busy."""

import asyncio
import contextvars
import gc
import json
import sys
import threading
import time
from types import SimpleNamespace

import httpx
import numpy as np
import pytest

try:
    from grantstamp_server import app as app_module
    from grantstamp_server import db as db_module
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed (pip install -e ./server)", allow_module_level=True)

from fastapi import HTTPException
from fastapi.testclient import TestClient

from conftest import FakeVerifier
from grantstamp import claims, commit
from grantstamp.client import BUSY_TRIES, RATE_TRIES, Client, RegistryError
from grantstamp.crypto import generate_key, public_jwk, thumbprint
from grantstamp.httpsig import sign_request

FILES = [{"path": "a", "kind": "code", "size": 500, "sha256": "1" * 64, "chunks": {"s": 0, "h": ["0000000000001111"]}}]


def _app(tmp_path, **kw):
    s = Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True, require_identity=False,
                 **kw)
    return create_app(s, verifier=FakeVerifier())


class Held:
    """A matcher, or another function, that waits until it is let go, so that a test can hold the registry's turn."""

    def __init__(self, real=None):
        self.started, self.go = threading.Event(), threading.Event()
        self.real = real or app_module.match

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

    asyncio.run(run())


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


ELSEWHERE = {"x-forwarded-for": "198.51.100.9"}   # a request that comes from another address


def test_addresses_take_turns_and_so_do_the_callers_at_one():
    """One that asks for much waits behind itself: another's request comes after one of each address at most."""
    async def run():
        gate, came = app_module.Gate(wait=30), []
        await gate.enter("X", "x1")

        async def ask(address, caller, n):
            await gate.enter(address, caller)
            came.append(f"{caller}.{n}")

        async def queue(address, caller, times):
            for n in range(times):
                asked[caller, n] = asyncio.ensure_future(ask(address, caller, n))
                await asyncio.sleep(0)

        async def next_ones(times):
            came.clear()
            for _ in range(times):
                gate.leave()
                for _ in range(3):
                    await asyncio.sleep(0)
            return came
        asked: dict = {}
        await queue("A", "a1", 5)
        await queue("A", "a2", 2)
        await queue("B", "b1", 1)
        await queue("C", "c1", 2)
        assert await next_ones(4) == ["a1.0", "b1.0", "c1.0", "a2.0"]
        await queue("D", "d1", 1)                            # one that comes now waits for one of each, not for all
        asked["a1", 1].cancel()                              # one that leaves takes no turn, nor its caller's
        assert await next_ones(3) == ["c1.1", "a1.2", "d1.0"]
        assert await next_ones(3) == ["a2.1", "a1.3", "a1.4"]
        assert gate.held and not gate.lines
        gate.leave()
        assert not gate.held
        await gate.enter("A", "a1")                          # free: no wait
        assert gate.held and not gate.lines
    asyncio.run(run())


def test_a_turn_given_as_its_request_leaves_goes_to_the_next():
    """A request is told that it waited too long at the moment its turn comes. The turn is not lost with it."""
    async def run():
        gate = app_module.Gate(wait=0.05)
        await gate.enter("A", "a")
        late = asyncio.ensure_future(gate.enter("A", "a"))   # behind its own caller's, so it waits so long at most
        with pytest.raises(HTTPException) as e:
            await late
        assert e.value.status_code == 503
        waits = asyncio.ensure_future(gate.enter("C", "c"))
        await asyncio.sleep(0)
        gate.leave()                                         # past the one that has gone
        await waits
        assert gate.held and not gate.lines
        gone, after = (asyncio.ensure_future(gate.enter(x, x)) for x in ("D", "E"))
        await asyncio.sleep(0)
        gate.leave()
        gone.cancel()                                        # its turn had come, and it never took it
        with pytest.raises(asyncio.CancelledError):
            await gone
        await after
        assert gate.held and not gate.lines
    asyncio.run(run())


def test_a_request_waits_for_its_turn_however_long_the_others_take():
    """Each request waited at most some seconds, then was told to come back, and its next try came last again. So
    twenty addresses that each kept one check in line kept all others out, once one turn of each took longer than that
    (thirteenth review). A request now waits for its turn. Only one that comes while another of its caller's waits or
    works is told to come back."""
    async def run():
        gate, came = app_module.Gate(wait=0.05), []
        await gate.enter("X", "x")

        async def ask(address, caller):
            await gate.enter(address, caller)
            came.append(caller)
        others = [asyncio.ensure_future(ask(a, a)) for a in ("A", "B", "C")]
        await asyncio.sleep(0)
        new = asyncio.ensure_future(ask("N", "n"))
        await asyncio.sleep(0)
        again = asyncio.ensure_future(ask("N", "n"))            # the same caller's second waits behind its first
        await asyncio.sleep(0.2)                                 # four times as long as a request may wait
        assert not new.done() and again.done() and isinstance(again.exception(), HTTPException)
        assert again.exception().status_code == 503
        for _ in range(4):
            gate.leave()
            for _ in range(3):
                await asyncio.sleep(0)
        assert came == ["A", "B", "C", "n"] and new.done() and all(x.done() for x in others)
        late = asyncio.ensure_future(ask("N", "n"))             # and one that comes while its caller works
        with pytest.raises(HTTPException):
            await asyncio.wait_for(late, 5)
    asyncio.run(run())


def test_networks_take_turns_from_the_widest_down():
    """The turn counted each IPv6 /64 as an address of its own, so one customer's /48 took a place for each of its
    /64s in every round (fourteenth review). A key names the networks from the widest down, and each level takes
    turns."""
    async def run():
        gate, came = app_module.Gate(wait=30), []
        await gate.enter("x", "x", "x", "x")

        async def ask(*key):
            await gate.enter(*key)
            came.append(key[-1])
        for i in range(6):                                         # one /48, two /56s, three /64s in each
            asyncio.ensure_future(ask("big48", f"56-{i % 2}", f"64-{i}", f"b{i}"))
            await asyncio.sleep(0)
        for name in ("one", "two"):                                # and two others, each its own network
            asyncio.ensure_future(ask(name, name, name, name))
            await asyncio.sleep(0)
        for _ in range(8):
            gate.leave()
            for _ in range(3):
                await asyncio.sleep(0)
        assert came == ["b0", "one", "two", "b1", "b2", "b3", "b4", "b5"]
    asyncio.run(run())


def test_so_many_requests_of_one_network_are_at_work_or_wait_at_once():
    """Each request holds its connection, some 70 KB, so that very many of one network would take the memory of all, in
    the line for the turn (fifteenth review) and in that of the routes' loop (sixteenth). The shares of a /48's /56s
    and /64s leave room in it to the others (sixteenth)."""
    from grantstamp_server.offloop import AtWork
    at = AtWork(lambda request: request, (4, 2, 1), "busy")
    got = [at.enter(["48a", "56a", "64a"]), at.enter(["48a", "56a", "64b"])]
    assert at.enter(["48a", "56a", "64c"]) is None                     # the /56 has its two
    assert at.enter(["48a", "56b", "64x"]) is not None                 # another /56 of the /48 has room
    assert at.enter(["48a", "56b", "64x"]) is None                     # a /64 has one
    got.append(at.enter(["48a", "56c", "64y"]))
    assert at.enter(["48a", "56d", "64z"]) is None and at.all == 4     # and the /48 its four
    assert at.enter(["203.0.113.9"]) == ["203.0.113.9"]                # an IPv4 address counts by itself
    for nets in got:
        at.leave(nets)
    at.leave(["48a", "56b", "64x"])
    at.leave(["203.0.113.9"])
    assert not at.by and at.all == 0


def test_the_registry_lets_so_many_of_one_network_be_at_work(tmp_path, monkeypatch):
    monkeypatch.setattr(app_module, "AT_WORK", (2, 16, 8))
    app = _app(tmp_path)
    for k in app.state.settings.limits:
        app.state.settings.limits[k] = 10**6
    held = Held()
    monkeypatch.setattr(app_module, "match", held)

    async def run():
        async with _client(app) as c:
            def check(address):
                return asyncio.ensure_future(c.post("/v1/check", content=_check(),
                                                    headers={"x-forwarded-for": address}))
            first = check("198.51.100.1")
            await _until(held.started)
            waiting = [check(f"2001:db8:5:{i}00::1") for i in range(1, 3)]
            await asyncio.sleep(0.3)
            refused = await check("2001:db8:5:300::1")
            looked = await c.get("/v1/status", headers={"x-forwarded-for": "2001:db8:5:400::1"})
            other = check("198.51.100.2")
            await asyncio.sleep(0.3)
            assert refused.status_code == looked.status_code == 503 and refused.headers["retry-after"] == "15"
            assert "from this network" in refused.text and refused.json()["busy"] is True
            assert not any(x.done() for x in (*waiting, other))
            held.go.set()
            assert [(await x).status_code for x in (first, *waiting, other)] == [200] * 4
            assert (await c.get("/v1/status", headers={"x-forwarded-for": "2001:db8:5:400::1"})).status_code == 200
        assert app.state.at_work.all == 0 and not app.state.at_work.by
    asyncio.run(run())


def test_the_connection_is_handed_on_by_network_as_the_turn_is():
    """Those that wait for the connection take turns by network, as requests take the turn, and the one that lets it
    go hands it on (sixteenth review)."""
    import contextvars

    from grantstamp_server.db import SHARE, ConnectionLock
    lock, order, ready = ConnectionLock(), [], threading.Semaphore(0)

    def use(share, name):
        SHARE.set(share)
        ready.release()
        with lock:
            order.append(name)
    with lock:
        threads = []
        for share, name in [("a", "a1"), ("a", "a2"), ("a", "a3"), ("b", "b1"), ("a", "a4"), ("c", "c1")]:
            t = threading.Thread(target=contextvars.Context().run, args=(use, share, name))
            t.start()
            threads.append(t)
            ready.acquire()
            for _ in range(200):                            # until it waits
                if sum(map(len, lock._lines.values())) == len(threads):
                    break
                time.sleep(0.005)
        with lock:                                          # the holder may take it again
            assert not order
    for t in threads:
        t.join(5)
    assert order == ["a1", "b1", "c1", "a2", "a3", "a4"] and lock._holder is None and not lock._lines


def test_of_one_networks_uses_of_the_connection_the_oldest_requests_come_first():
    """Taken in the order they came, the uses of requests that began together shared the connection alike, so all of
    them ended together, and none let another in meanwhile (eighteenth review)."""
    from grantstamp_server.db import BEGAN, SHARE, ConnectionLock
    lock, order, ready = ConnectionLock(), [], threading.Semaphore(0)

    def use(share, began, name):
        SHARE.set(share)
        BEGAN.set(began)
        ready.release()
        with lock:
            order.append(name)
    with lock:
        threads = []
        for share, began, name in [("a", 3.0, "a3"), ("a", 1.0, "a1"), ("b", 9.0, "b9"), ("a", 2.0, "a2")]:
            t = threading.Thread(target=contextvars.Context().run, args=(use, share, began, name))
            t.start()
            threads.append(t)
            ready.acquire()
            for _ in range(200):                            # until it waits
                if sum(map(len, lock._lines.values())) == len(threads):
                    break
                time.sleep(0.005)
    for t in threads:
        t.join(5)
    assert order == ["a1", "b9", "a2", "a3"] and not lock._lines   # the networks in turn, and in each the oldest


def test_a_use_of_the_connection_that_stands_for_many_networks_waits_for_one_other_at_most():
    """The lookups' loop and the worker of the request in matching's turn each stand for a line of many networks. With
    a line of their own among the networks, all those shared one network's turns (eighteenth review)."""
    from grantstamp_server.db import FOR_MANY, SHARE, ConnectionLock
    lock, order, ready = ConnectionLock(), [], threading.Semaphore(0)

    def use(share, name, many):
        SHARE.set(share)
        me = threading.get_ident()
        if many:
            FOR_MANY.add(me)
        try:
            ready.release()
            with lock:
                order.append(name)
        finally:
            FOR_MANY.discard(me)
    with lock:
        threads = []
        for share, name, many in [("a", "a1", False), ("b", "b1", False), ("c", "c1", False), ("m", "m1", True),
                                  ("d", "d1", False), ("m", "m2", True)]:
            t = threading.Thread(target=contextvars.Context().run, args=(use, share, name, many))
            t.start()
            threads.append(t)
            ready.acquire()
            for _ in range(200):                            # until it waits
                if sum(map(len, lock._lines.values())) + len(lock._many) == len(threads):
                    break
                time.sleep(0.005)
    for t in threads:
        t.join(5)
    assert order == ["m1", "a1", "m2", "b1", "c1", "d1"] and lock._holder is None and not lock._many


def test_one_request_at_a_time_is_at_work_in_the_lookups_loop(tmp_path):
    """A route there uses the database in that loop, which waits for it, so one that took turns with others there
    would wait for each of theirs at each of its steps. One is at work there at a time, the networks in turn, and one
    that stops waiting goes out of line."""
    from starlette.requests import Request
    app = _app(tmp_path)
    inside = app.state.one_at_a_time

    def request(address):
        return Request({"type": "http", "method": "GET", "path": "/", "query_string": b"", "scheme": "http",
                        "headers": [(b"x-forwarded-for", address.encode())], "client": ("127.0.0.1", 1),
                        "server": ("testserver", 80)})
    order = []

    async def use(address, name):
        await inside.enter(request(address))
        try:
            order.append(name + "+")
            await asyncio.sleep(0.02)
            order.append(name + "-")
        finally:
            inside.leave(request(address))

    async def run():
        uses = [asyncio.ensure_future(use(address, name)) for address, name in [
            ("2001:db8:9:100::1", "a1"), ("2001:db8:9:100::2", "a2"), ("2001:db8:9:200::1", "b1"),
            ("198.51.100.3", "c1")]]
        gone = asyncio.ensure_future(use("2001:db8:9:300::1", "gone"))
        await asyncio.sleep(0.005)
        gone.cancel()                                     # its sender left while it waited
        await asyncio.gather(*uses)
        await asyncio.sleep(0.01)                         # the last one hands it on two turns of the loop later
    asyncio.run(run())
    assert order == ["a1+", "a1-", "a2+", "a2-", "c1+", "c1-", "b1+", "b1-"]   # alone, and another network in between
    assert not inside.turn.held and not inside.turn.lines


def test_the_lookups_turn_is_handed_on_once_those_that_came_meanwhile_are_in_line():
    """A route in the lookups' loop holds it while it waits for the database. Those that came meanwhile begin only in
    the turn of the loop after, so a turn handed on at once went to those already in line, and a crowd's went first."""
    order = []

    async def run():
        for later, want in ((False, ["a", "a", "b", "a"]), (True, ["a", "b", "a", "a"])):
            gate, order[:] = app_module.Gate(None, later=later), []

            async def use(net):
                await gate.enter(net)
                order.append(net)
                gate.leave()
            await gate.enter("a")                              # at work
            crowd = [asyncio.ensure_future(use("a")) for _ in range(3)]
            await asyncio.sleep(0)                             # the crowd waits in line
            gate.leave()
            other = asyncio.ensure_future(use("b"))            # comes as the gate is left
            await asyncio.gather(*crowd, other)
            assert order == want, (later, order)
            await asyncio.sleep(0.01)
            assert not gate.held and not gate.lines
    asyncio.run(run())


def test_a_lookup_lets_its_turn_go_while_it_waits_for_a_worker_thread(tmp_path, monkeypatch):
    """Held while one waited for an agent's key directory, which may take ten seconds, the turn would hold up every
    other lookup, and one whose wait led back to the registry would wait for itself."""
    key = generate_key()
    fetching, go = threading.Event(), threading.Event()

    def fetch(url, **kw):
        fetching.set()
        assert go.wait(20)
        return [public_jwk(key)]
    monkeypatch.setattr(app_module, "fetch_key_directory", fetch)
    app = _app(tmp_path)
    for k in app.state.settings.limits:
        app.state.settings.limits[k] = 10**6
    got: list = []
    with TestClient(app) as http:
        agent = Client("http://testserver", key, http=http, signature_agent="https://agent.example")
        first = threading.Thread(target=lambda: got.append(agent._request("GET", "/v1/stamps", params={"q": "x"},
                                                                          sign=True)))
        first.start()
        try:
            assert fetching.wait(10)
            t = time.monotonic()
            other = http.get("/v1/stamps", params={"q": "y"}, headers={"x-forwarded-for": "198.51.100.40"})
            assert other.status_code == 200 and time.monotonic() - t < 5 and not got
        finally:
            go.set()
        first.join(20)
    assert got and isinstance(got[0], dict)


def test_a_lookup_back_from_its_thread_waits_for_the_one_at_work():
    """It takes its turn again, so one request at a time is still at work in the loop."""
    from fastapi import FastAPI

    from grantstamp_server import offloop
    order, waiting, go = [], threading.Event(), threading.Event()

    class Inside:
        turn = app_module.Gate(None, later=True)

        async def enter(self, request):
            await self.turn.enter(request.headers["x-net"])

        def leave(self, request):
            self.turn.leave()
    app = FastAPI()
    offloop.keep_routes_off_the_network_loop(app, stay=frozenset(), inside=Inside())

    @app.get("/thread")
    async def in_a_thread():
        def wait():
            waiting.set()
            assert go.wait(20)
        await offloop.in_thread(wait)
        order.append("back")
        return {}

    @app.get("/hold")
    async def hold():
        order.append("hold+")
        go.set()                                          # the other's thread ends while this one is at work
        await asyncio.sleep(0.3)                          # not in a thread: the turn stays with this one
        order.append("hold-")
        return {}

    async def run():
        async with _client(app) as c:
            first = asyncio.ensure_future(c.get("/thread", headers={"x-net": "a"}))
            await _until(waiting)
            assert (await c.get("/hold", headers={"x-net": "b"})).status_code == 200
            assert (await first).status_code == 200
    asyncio.run(run())
    assert order == ["hold+", "hold-", "back"]


def test_a_lookup_whose_sender_left_goes_out_of_line_only_before_it_is_at_work():
    """Once at work, it ends its work: one that waits for a thread could not be stopped there."""
    import types

    from grantstamp_server.offloop import Turn
    gate = app_module.Gate(None, later=True)
    inside = types.SimpleNamespace(enter=lambda r: gate.enter(r), leave=lambda r: gate.leave())

    async def run():
        at_work, waiting = Turn(inside, "a"), Turn(inside, "b")
        await at_work.take(first=True)
        task = asyncio.ensure_future(waiting.take(first=True))
        await asyncio.sleep(0.01)
        for turn in (at_work, waiting):                   # told from the network's loop, in another thread
            told = threading.Thread(target=turn.sender_left)
            told.start()
            told.join()
        await asyncio.sleep(0.05)
        assert task.cancelled() and at_work.held and not waiting.held
        at_work.let_go()
        await asyncio.sleep(0.01)
        assert not gate.held and not gate.lines
    asyncio.run(run())


def test_work_that_waits_on_another_server_has_threads_of_its_own(tmp_path, monkeypatch):
    """An agent's key directory is read in threads apart from those of the rest (offloop.OUTSIDE)."""
    key, names = generate_key(), []

    def fetch(url, **kw):
        names.append(threading.current_thread().name)
        return [public_jwk(key)]
    monkeypatch.setattr(app_module, "fetch_key_directory", fetch)
    app = _app(tmp_path)
    for k in app.state.settings.limits:
        app.state.settings.limits[k] = 10**6
    with TestClient(app) as http:
        assert Client("http://testserver", key, http=http, signature_agent="https://agent.example").whoami()["kind"] \
            == "agent"
    assert names == ["grantstamp-outside"]


def test_work_that_waits_on_another_server_takes_turns_by_network():
    """As many at once as it has threads, the networks in turn, and none whose request has gone."""
    from grantstamp_server.offloop import Threads
    outside, started, gates, at_once, lock = Threads(2), [], {}, [], threading.Lock()

    def wait(name):
        with lock:
            started.append(name)
            at_once.append(sum(1 for n in started if not gates[n].is_set()))
        assert gates[name].wait(10)
        return name
    names = [("a", "a1"), ("a", "a2"), ("a", "a3"), ("a", "a4"), ("b", "b1"), ("a", "a5")]
    done = {}
    for net, name in names:
        gates[name] = threading.Event()
        done[name] = outside.run(net, wait, (name,), {})
        time.sleep(0.05)                                  # in this order
    assert done["a5"].cancel()                            # its request has gone
    for name in ["a1", "a2", "a3", "b1", "a4"]:
        gates[name].set()
        assert done[name].result(5) == (None, name)
    time.sleep(0.1)
    assert started == ["a1", "a2", "a3", "b1", "a4"] and max(at_once) == 2   # b's after one more of a's


def test_a_burst_of_work_that_waits_on_another_server_has_as_many_threads_as_it_may():
    """Threads that stayed and waited were woken one for each piece of work, so a burst that came before the first
    woke went to the threads that waited, however few. Six first requests of an agent then waited for each other."""
    from grantstamp_server.offloop import Threads
    outside, met = Threads(4), threading.Barrier(4)
    assert outside.run("a", lambda: 1, (), {}).result(5) == (None, 1)       # one thread was at work before
    time.sleep(0.1)
    burst = [outside.run("a", met.wait, (5,), {}) for _ in range(4)]
    assert all(f.result(10)[0] is None for f in burst)                    # all four at once
    time.sleep(0.1)
    assert outside._workers == 0 and not outside._lines                   # and none stays once no work waits


def test_the_work_of_a_check_in_its_turn_waits_for_no_other_thread(tmp_path, monkeypatch):
    """The work of the request in matching's turn took a thread of the routes' loop, handed out in the order asked
    for. So it waited behind the work of every other request there, holding the turn (eighteenth review)."""
    from grantstamp_server.db import SHARE
    from grantstamp_server.offloop import WORK_THREADS
    app = _app(tmp_path)
    for k in app.state.settings.limits:
        app.state.settings.limits[k] = 10**6
    store, permits, events = app.state.store, threading.Semaphore(0), []
    real_info, real_match = store.key_info, app_module.match

    def key_info(kid):                                    # a read that waits, as for the connection
        events.append(("read", SHARE.get()))
        assert permits.acquire(timeout=30)
        return real_info(kid)

    def match(*a, **k):
        events.append(("check works", SHARE.get()))
        return real_match(*a, **k)
    monkeypatch.setattr(store, "key_info", key_info)
    monkeypatch.setattr(app_module, "match", match)

    async def run():
        async with _client(app) as c:
            crowd = [asyncio.ensure_future(c.get("/v1/whoami", headers={
                **sign_request("GET", "http://testserver/v1/whoami", None, generate_key()),
                "x-forwarded-for": f"198.51.100.{i + 1}"})) for i in range(50)]
            for _ in range(1000):
                if len(events) >= WORK_THREADS:
                    break
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.2)
            check = asyncio.ensure_future(c.post("/v1/check", content=_check(), headers=ELSEWHERE))
            for _ in range(500):
                if any(e[0] == "check works" for e in events):
                    break
                await asyncio.sleep(0.01)
            assert any(e[0] == "check works" for e in events)   # with no thread of the others' let go
            for _ in range(60):
                permits.release()
            assert (await check).status_code == 200
            assert {(await x).status_code for x in crowd} == {401}
    asyncio.run(run())


def test_a_def_lookup_comes_after_one_of_each_other_networks(tmp_path, monkeypatch):
    """A def route took a thread of the answers' loop, handed out in the order asked for, so it waited for every def
    route that came before it (eighteenth review). ANSWERS of them at once take a thread, the networks in turn."""
    from grantstamp_server.db import SHARE
    app = _app(tmp_path)
    for k in app.state.settings.limits:
        app.state.settings.limits[k] = 10**6
    with TestClient(app) as http:
        c = Client("http://testserver", generate_key(), http=http)
        c.create_owner("O", "o@x.example", "https://o.example")
        sid = c.register({"files": FILES}, title="t", version="1")["stamp"]["id"]
    store, permits, events = app.state.store, threading.Semaphore(0), []
    real = store.stamp_public

    def stamp_public(*a, **k):
        events.append(SHARE.get())
        assert permits.acquire(timeout=30)
        return real(*a, **k)
    monkeypatch.setattr(store, "stamp_public", stamp_public)
    out = {}

    async def run():
        async with _client(app) as c:
            crowd = [asyncio.ensure_future(c.get(f"/v1/stamps/{sid}",
                                                 headers={"x-forwarded-for": f"198.51.100.{i % 4 + 1}"}))
                     for i in range(50)]
            for _ in range(1000):
                if len(events) >= app_module.ANSWERS:
                    break
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.2)
            out["at once"] = len(events)
            mine = asyncio.ensure_future(c.get(f"/v1/stamps/{sid}", headers={"x-forwarded-for": "203.0.113.7"}))
            await asyncio.sleep(0.2)
            for n in range(60):
                if "203.0.113.7" in events:
                    break
                permits.release()
                await asyncio.sleep(0.05)
            out["let go before mine"] = n
            for _ in range(60):
                permits.release()
            assert (await mine).status_code == 200
            assert {(await x).status_code for x in crowd} == {200}
    asyncio.run(run())
    assert out["at once"] == app_module.ANSWERS and out["let go before mine"] <= 5, out   # one of each other
    # network's four, then its own: in the order asked for, the eighteen that waited before it


def test_work_that_waits_on_another_server_ends_when_no_thread_can_start(monkeypatch):
    """A thread counted before it began kept its count for good when it could not begin, and its work waited in line
    for good (eighteenth review)."""
    from grantstamp_server import offloop
    real, fails = threading.Thread, [2]

    class Thread(real):
        def start(self):
            if fails[0]:
                fails[0] -= 1
                raise RuntimeError("can't start new thread")
            super().start()
    monkeypatch.setattr(offloop.threading, "Thread", Thread)
    outside = offloop.Threads(2)
    for _ in range(2):
        error, got = outside.run("a", lambda: 1, (), {}).result(5)
        assert isinstance(error, RuntimeError) and got is None and outside._workers == 0 and not outside._lines
    assert outside.run("a", lambda: 1, (), {}).result(5) == (None, 1)   # once one can start again


def test_a_lookup_comes_after_one_of_each_other_network_whatever_a_crowd_sends(tmp_path, monkeypatch):
    """In the lookups' loop, they begin in the order they come, and each runs to its end. So the turn is handed on
    once those that came meanwhile are in line."""
    monkeypatch.setattr(app_module, "AT_WORK", (32, 32, 32))
    app = _app(tmp_path)
    for k in app.state.settings.limits:
        app.state.settings.limits[k] = 10**6
    store, order = app.state.store, []
    real = store.search_stamps

    def slow(q, *a, **k):                                 # as a lookup that waits for the database in its loop
        order.append(q)
        time.sleep(0.03)
        return real(q, *a, **k)
    monkeypatch.setattr(store, "search_stamps", slow)

    async def run():
        async with _client(app) as c:
            def look(q, address):
                return asyncio.ensure_future(c.get("/v1/stamps", params={"q": q}, headers={"x-forwarded-for": address}))
            crowd = [look("crowd", "2001:db8:a:100::1") for _ in range(12)]
            await asyncio.sleep(0.05)
            mine = look("mine", "198.51.100.30")
            assert {(await x).status_code for x in (*crowd, mine)} == {200}
    asyncio.run(run())
    assert order.index("mine") <= 3, order                # after one or two of the crowd's, not all twelve


def test_the_routes_that_read_the_database_in_their_loop_keep_no_check_waiting(tmp_path, monkeypatch):
    """They have a loop of their own, apart from the routes of matching, as they wait for the database there."""
    app = _app(tmp_path)
    for k in app.state.settings.limits:
        app.state.settings.limits[k] = 10**6
    store, go, started = app.state.store, threading.Event(), threading.Event()
    real, blocked = store.search_stamps, []

    def stuck_search(*a, **k):                            # as a lookup that waits for the database in its loop
        blocked.append(1)
        started.set()
        assert go.wait(20)
        return real(*a, **k)
    monkeypatch.setattr(store, "search_stamps", stuck_search)

    async def run():
        async with _client(app) as c:
            look = asyncio.ensure_future(c.get("/v1/stamps", params={"q": "starfall"},
                                               headers={"x-forwarded-for": "198.51.100.21"}))
            try:
                await _until(started)
                t = time.monotonic()
                got = await asyncio.wait_for(c.post("/v1/check", content=_check(), headers=ELSEWHERE), 10)
                assert got.status_code == 200 and time.monotonic() - t < 5 and not look.done()
            finally:
                go.set()
            await look
    asyncio.run(run())
    assert blocked


def test_requests_off_the_turn_count_too(tmp_path, monkeypatch):
    """A lookup takes no turn, and those of one network that waited for the routes' loop had no bound (sixteenth
    review)."""
    monkeypatch.setattr(app_module, "AT_WORK", (2, 16, 8))
    app = _app(tmp_path)
    for k in app.state.settings.limits:
        app.state.settings.limits[k] = 10**6
    store, go, started = app.state.store, threading.Event(), threading.Event()
    real = store.stamp_public

    def slow(*a, **k):
        started.set()
        assert go.wait(20)
        return real(*a, **k)
    monkeypatch.setattr(store, "stamp_public", slow)

    async def run():
        async with _client(app) as c:
            def proof(address):
                return asyncio.ensure_future(c.get("/v1/stamps/stmp_0123456789abcdef",
                                                   headers={"x-forwarded-for": address}))
            looks = [proof(f"2001:db8:6:{i}00::1") for i in range(1, 3)]
            await _until(started)
            await asyncio.sleep(0.2)
            assert (await proof("2001:db8:6:300::1")).status_code == 503
            assert (await c.get("/healthz")).status_code == 200               # what they hold is in use
            go.set()
            assert {(await x).status_code for x in looks} == {404}
    asyncio.run(run())


def test_the_sender_is_heard_of_through_the_servers_own_receive():
    """Read through each middleware that wraps it, every read made a task group, and the end of the wait left them in
    rings, some 14 KB for each request (fifteenth review)."""
    from starlette.requests import Request

    from grantstamp_server import offloop

    async def run():
        heard = []

        async def receive():
            heard.append(1)
            return {"type": "http.disconnect"}

        def wrapped():
            raise AssertionError("read through the middleware")

        async def app(scope, _receive, _send):
            await asyncio.wait_for(offloop._left(Request(scope, receive=wrapped)), 5)
        scope = {"type": "http", "method": "POST", "path": "/", "headers": []}
        await offloop.KeepReceive(app)(scope, receive, None)
        assert heard == [1] and offloop.RECEIVE not in scope            # nor held by the scope after the request
    asyncio.run(run())


def test_the_servers_own_receive_is_kept_by_the_outermost_middleware(tmp_path):
    """So that the scope holds it before any middleware wraps it (sixteenth review)."""
    from grantstamp_server import offloop
    assert _app(tmp_path).user_middleware[0].cls is offloop.KeepReceive


def test_the_registry_gives_the_turn_by_network(tmp_path, monkeypatch):
    """Through the registry: three /64s of one IPv6 /48 and an IPv4 address each send a check while the turn is held.
    The address's comes after one of the /48's, not after all three (fourteenth review)."""
    app = _app(tmp_path)
    for k in app.state.settings.limits:
        app.state.settings.limits[k] = 10**6
    order, real = [], app_module.match
    held = Held(real=lambda store, bundle, *a, **k: order.append(bundle["files"][0]["path"]) or real(store, bundle, *a,
                                                                                                         **k))
    monkeypatch.setattr(app_module, "match", held)

    def check(path, address):
        body = json.dumps({"bundle": {"files": [{**FILES[0], "path": path}]}, "use": "analyze"}).encode()
        return c.post("/v1/check", content=body, headers={"x-forwarded-for": address})

    async def run():
        async with _client(app) as client:
            nonlocal c
            c = client
            first = asyncio.ensure_future(check("first", "198.51.100.1"))
            await _until(held.started)
            asked = []
            for path, address in (("v6-1", "2001:db8:5:1::1"), ("v6-2", "2001:db8:5:2::1"), ("v6-3", "2001:db8:5:3::1"),
                                  ("v4", "192.0.2.77")):
                asked.append(asyncio.ensure_future(check(path, address)))
                await asyncio.sleep(0.1)
            held.go.set()
            assert [(await x).status_code for x in (first, *asked)] == [200] * 5
    c = None
    asyncio.run(run())
    assert order == ["first", "v6-1", "v4", "v6-2", "v6-3"]


def test_none_joins_the_line_when_the_server_has_too_little_memory(tmp_path, monkeypatch):
    """Those that wait hold memory too (fourteenth review)."""
    app = _app(tmp_path)
    held = Held()
    monkeypatch.setattr(app_module, "match", held)

    def short(size=0, **_kw):
        raise app_module.Short("this server has too little memory left for this now")

    async def run():
        async with _client(app) as c:
            first = asyncio.ensure_future(c.post("/v1/check", content=_check()))
            await _until(held.started)
            monkeypatch.setattr(app.state.watch, "need", short)
            other = await asyncio.wait_for(c.post("/v1/check", content=_check(), headers=ELSEWHERE), 5)
            assert other.status_code == 503 and "too little memory" in other.text and not first.done()
            monkeypatch.undo()
            held.go.set()
            assert (await first).status_code == 200
    asyncio.run(run())


def test_the_health_check_fails_while_the_process_keeps_memory_that_nothing_uses(tmp_path, monkeypatch, caplog):
    """What a crowd of requests took stayed with the process once they had gone, and the watch refused every request
    after it, until the process started again (fifteenth review). The health check fails then, and the platform starts
    it again. It asks for the most that the watch refused: asked for nothing, it said 200 while every larger request
    was refused (sixteenth). Whatever works or waits: one caller that kept a request at work kept a stuck process from
    a new start (seventeenth)."""
    from grantstamp_server import memory
    app = _app(tmp_path)
    held = Held()
    monkeypatch.setattr(app_module, "match", held)
    watch, has = app.state.watch, [400 << 20]
    monkeypatch.setattr(watch, "most", 512 << 20)
    monkeypatch.setattr(watch, "start", 100 << 20)
    monkeypatch.setattr(memory, "used", lambda: has[0])

    async def run():
        async with _client(app) as c:
            assert (await c.get("/healthz")).json()["ok"] is True   # 48 MB more could be had
            first = asyncio.ensure_future(c.post("/v1/check", content=_check()))
            await _until(held.started)
            with pytest.raises(memory.Short):
                watch.need(100 << 20)                              # as a large request asks, and is refused
            got = await c.get("/healthz")                          # with a request at work too
            assert got.status_code == 503 and got.json()["ok"] is False and "start the process again" in got.text
            held.go.set()
            assert (await first).status_code == 200
            assert (await c.get("/healthz")).status_code == 503
            has[0] = 300 << 20                                     # what was kept went back to the system
            assert (await c.get("/healthz")).status_code == 200 and watch.refused == 0
            has[0] = 400 << 20
            assert (await c.get("/healthz")).status_code == 200   # and nothing is asked for since
            with pytest.raises(memory.Short):
                watch.need(100 << 20, keep=False)                  # the registry's own work, as a map, counts not
            assert (await c.get("/healthz")).status_code == 200
    with caplog.at_level("WARNING", logger="grantstamp"):
        asyncio.run(run())
    assert sum("keeps too much memory" in r.getMessage() for r in caplog.records) == 1


def test_a_request_whose_sender_has_left_goes_out_of_line(tmp_path, monkeypatch):
    """It kept its place, took its turn and was worked on for nobody, and its caller's next try waited behind it
    (fourteenth review). The network's loop hears that the sender left, and the request is taken out of line."""
    app = _app(tmp_path, match_wait=1)
    matched, real = [], app_module.match
    held = Held(real=lambda *a, **k: matched.append(1) or real(*a, **k))
    monkeypatch.setattr(app_module, "match", held)

    async def run():
        async with _client(app) as c:
            first = asyncio.ensure_future(c.post("/v1/check", content=_check(), headers=ELSEWHERE))
            await _until(held.started)
            body, went = _check(), asyncio.Event()
            sent = [{"type": "http.request", "body": body, "more_body": False}]

            async def receive():   # its body, then nothing until its sender leaves
                if sent:
                    return sent.pop()
                await went.wait()
                return {"type": "http.disconnect"}
            answers = []

            async def send(message):
                answers.append(message)
            scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
                     "scheme": "http", "path": "/v1/check", "raw_path": b"/v1/check", "query_string": b"",
                     "root_path": "", "headers": [(b"host", b"testserver"), (b"content-type", b"application/json"),
                                                  (b"content-length", str(len(body)).encode())],
                     "client": ("203.0.113.9", 1234), "server": ("testserver", 80)}
            left = asyncio.ensure_future(app(scope, receive, send))
            await asyncio.sleep(0.3)
            went.set()                                           # it leaves while it waits for its turn
            await asyncio.wait_for(left, 10)
            assert answers and answers[0]["status"] == 400
            held.go.set()
            assert (await first).status_code == 200
            assert (await c.post("/v1/check", content=_check(), headers={"x-forwarded-for": "203.0.113.9"})
                    ).status_code == 200
            assert len(matched) == 2                             # it was never matched

    asyncio.run(run())


def test_a_check_waits_for_one_of_each_address_not_for_all_that_one_sends(tmp_path, monkeypatch):
    app = _app(tmp_path, match_wait=30)
    order, held = [], Held()

    def match(store, bundle, *a, **k):
        order.append(bundle["files"][0]["size"])
        return held(store, bundle, *a, **k)
    monkeypatch.setattr(app_module, "match", match)

    def sent(c, size, address):
        body = {"bundle": {"files": [{**FILES[0], "size": size}]}, "use": "analyze"}
        return asyncio.ensure_future(c.post("/v1/check", json=body, headers={"x-forwarded-for": address}))

    async def run():
        async with _client(app) as c:
            many = [sent(c, 1000 + i, "198.51.100.1") for i in range(1)]
            await _until(held.started)
            many += [sent(c, 1000 + i, "198.51.100.1") for i in range(1, 8)]
            await asyncio.sleep(0.2)
            other = sent(c, 5000, "203.0.113.9")
            await asyncio.sleep(0.2)
            held.go.set()
            assert {r.status_code for r in await asyncio.gather(*many, other)} == {200}
    asyncio.run(run())
    assert order[0] == 1000 and 5000 in order[1:3] and sorted(order) == [*range(1000, 1008), 5000]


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
            assert (await c.post("/v1/check", content=_check(5_000), headers=ELSEWHERE)).status_code == 200   # there is
            other = await c.post("/v1/check", content=_check(12_000), headers=ELSEWHERE)                     # for both
            go.set()
            late = await slow
        first, second = (late, other) if seconds > 1 else (other, late)
        assert first.status_code == 200
        assert second.status_code == 503 and second.json()["busy"] is True and second.headers["retry-after"] == "15"

    asyncio.run(run())


def test_the_bodies_of_one_address_leave_some_room_to_others(tmp_path, monkeypatch):
    """They hold at most as many bytes as the largest body, together, while they wait for their turns. One of the same
    address that comes too slowly gives way here as well."""
    app = _app(tmp_path, max_body=20_000, body_budget=25_000)

    async def run():
        go = asyncio.Event()
        async with _client(app) as c:
            slow = asyncio.ensure_future(c.post("/v1/check", **_slowly(_check(18_000), 18_000, go)))
            await asyncio.sleep(0.2)
            assert (await c.post("/v1/check", content=_check(3_000))).status_code == 503
            r = await c.post("/v1/check", content=iter([_check(3_000)]).__next__(), headers=ELSEWHERE)
            assert r.status_code == 200
            monkeypatch.setattr(app_module, "BODY_SECONDS", 0.05)
            assert (await c.post("/v1/check", content=_check(3_000))).status_code == 200
            go.set()
            assert (await slow).status_code == 503

    asyncio.run(run())


def test_a_body_that_does_not_say_its_length_is_counted_as_it_comes(tmp_path):
    app = _app(tmp_path, max_body=20_000, body_budget=25_000)

    async def run():
        async def pieces(body):
            for i in range(0, len(body), 1000):
                yield body[i:i + 1000]
        go = asyncio.Event()
        async with _client(app) as c:
            r = await c.post("/v1/check", content=pieces(_check(21_000)))
            assert r.status_code == 413 and "larger than 20000 bytes" in r.json()["detail"]
            assert (await c.post("/v1/check", content=pieces(_check(18_000)))).status_code == 200
            slow = asyncio.ensure_future(c.post("/v1/check", **_slowly(_check(18_000), 15_000, go)))
            await asyncio.sleep(0.2)
            r = await c.post("/v1/check", content=pieces(_check(12_000)), headers=ELSEWHERE)   # there is for a part
            assert r.status_code == 503 and r.json()["busy"] is True
            go.set()
            assert (await slow).status_code == 200

    asyncio.run(run())


def test_a_body_that_comes_slowly_gives_way_only_where_that_helps():
    """An address that has no room of its own left is refused. Another's body would not help it, and goes on."""
    async def run():
        bodies = app_module.Bodies(100, 50)
        mine, slow = bodies.begin(0, "A"), bodies.begin(0, "B")
        assert bodies.add(mine, b"x" * 40) and bodies.add(slow, b"x" * 30)
        bodies.whole(mine)
        slow.since -= app_module.BODY_SECONDS + 1
        more = bodies.begin(0, "A")
        assert not bodies.add(more, b"x" * 20) and not slow.gone and bodies.held == 70
        assert bodies.add(more, b"x" * 10) and bodies.by == {"A": 50, "B": 30}
        other = bodies.begin(0, "C")
        assert bodies.add(other, b"x" * 40) and slow.gone            # here the room of all was short
        for b in (mine, slow, more, other):
            bodies.end(b)
        assert bodies.held == 0 and not bodies.by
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
    assert bodies.held == 0 and not bodies.by
    bodies = app_module.Bodies(100, 70)  # and those of one address hold at most 70 of it
    a, b, c = bodies.begin(60, "one"), bodies.begin(10, "one"), bodies.begin(30, "two")
    assert bodies.add(a, b"x" * 60) and bodies.begin(11, "one") is None
    assert bodies.add(b, b"x" * 10) and not bodies.add(b, b"x") and bodies.add(c, b"x" * 30)
    assert bodies.held == 100 and bodies.by == {"one": 70, "two": 30}
    bodies.whole(b)
    a.since = -1000.0                    # late: it gives way to one of its own address, and to one of another
    d = bodies.begin(20, "one")
    assert bodies.add(d, b"x" * 20) and a.gone and not c.gone and bodies.held == 60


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


def _map_app(tmp_path):
    return _app(tmp_path, map_enabled=True, map_dir=str(tmp_path / "maps"))


def _signed(http, key, method, path, body):
    raw = json.dumps(body).encode()
    headers = {"content-type": "application/json", **sign_request(method, "http://testserver" + path, raw, key)}
    return http.request(method, path, content=raw, headers=headers)


def test_the_token_service_reads_the_logged_map_in_a_worker_thread_while_none_is_held_whole(tmp_path):
    """None is held whole while the map service builds one or brings it back after a start. Read in the routes'
    loop, the log kept every check waiting for the database (eighteenth review)."""
    app = _map_app(tmp_path)
    maps = app.state.maps
    assert maps._lock.acquire(timeout=10)                 # the map service at work
    try:
        assert not maps.held_current() and maps.held() is None
        with TestClient(app) as http:
            got = http.post("/v1/tokens", json={"strings": ["%016x" % 1]})
            assert got.status_code == 200 and "tokens" in got.json(), got.text
    finally:
        maps._lock.release()


def test_an_agents_own_limit_is_read_in_a_worker_thread_never_in_the_routes_loop(tmp_path, monkeypatch):
    """A caller of the token service is kept for ten minutes with no read, and its limit was read again once a
    minute in the routes' loop. One whose limit turned a minute old between its thread and that loop was read there
    too (eighteenth review)."""
    app = _map_app(tmp_path)
    app.state.maps.refresh(force=True)
    key, limits = generate_key(), app.state.agent_limits
    store, reads = app.state.store, []
    real = store.agent
    monkeypatch.setattr(store, "agent", lambda aid: reads.append(threading.current_thread().name) or real(aid))
    with TestClient(app) as http:
        c = Client("http://testserver", key, http=http)
        aid = c.create_agent("tokens", "https://agent.example")["agent"]["id"]
        body = {"strings": ["%016x" % 1]}
        assert _signed(http, key, "POST", "/v1/tokens", body).status_code == 200
        assert key and app.state.token_callers and aid in limits     # kept, both
        when, limit = limits[aid]
        limits[aid] = (when - 61, limit)                  # a minute later, the caller still kept
        reads.clear()
        assert _signed(http, key, "POST", "/v1/tokens", body).status_code == 200
        for _ in range(200):                              # read again, in a thread that it does not wait for
            if limits[aid][0] > when:
                break
            time.sleep(0.05)
        assert reads and limits[aid][0] > when and "routes" not in reads[0]


def test_an_agents_limit_that_turns_a_minute_old_on_its_way_to_the_routes_loop_is_not_read_there(tmp_path,
                                                                                                    monkeypatch):
    """Its thread reads it once it is a minute old. One that turned a minute old after that, while the loop was busy
    with others, was read in the loop (eighteenth review)."""
    monkeypatch.setattr(app_module, "FREE", app_module.FREE | {"GET /v1/busy"})
    app = _app(tmp_path)

    @app.get("/v1/busy")
    async def busy():                                     # the routes' loop at work for others
        time.sleep(0.3)
        return {}
    key, limits = generate_key(), app.state.agent_limits
    with TestClient(app) as http:
        c = Client("http://testserver", key, http=http)
        aid = c.create_agent("checks", "https://agent.example")["agent"]["id"]
        assert c.whoami()["kind"] == "agent"
        store = app.state.store
        real = store.key_info
        monkeypatch.setattr(store, "key_info", lambda kid: time.sleep(0.1) or real(kid))   # a distant database
        limits[aid] = (time.monotonic() - 59.85, limits[aid][1])   # a minute old in 0.15 seconds
        got = {}
        who = threading.Thread(target=lambda: got.setdefault("who", http.get(
            "/v1/whoami", headers=sign_request("GET", "http://testserver/v1/whoami", None, key))))
        who.start()
        time.sleep(0.03)
        http.get("/v1/busy", headers={"x-forwarded-for": "198.51.100.5"})
        who.join(10)
        assert got["who"].status_code == 200 and got["who"].json()["kind"] == "agent", got["who"].text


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
    real = store.update_policies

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
        store.update_policies = slow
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


def test_an_upload_is_searched_under_the_policy_its_stamp_has_by_then(tmp_path, monkeypatch):
    """An owner adds a file that another owner's stamp holds, which its stamp's policy allows, while a change of that
    policy searches for others. The upload waits its turn, and must then see the new policy, or two stamps would hold
    one file and disagree. It read its stamp before it waited, and so searched under the old policy."""
    app = _app(tmp_path)
    store = app.state.store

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
        held = Held(store.shared_contents)   # what the stamp shares: nothing yet, so there is no search after it
        monkeypatch.setattr(store, "shared_contents", held)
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
        assert held.started.wait(20)   # it asks, and holds no lock of the database
        late = threading.Thread(target=run, args=("files", upload))
        late.start()
        time.sleep(0.7)
        assert not out
        held.go.set()
        change.join(20)
        late.join(20)
    assert out["policy"]["stamp"]["policy"] == store.stamp(sid)["policy"]
    assert isinstance(out["files"], RegistryError) and out["files"].status == 409
    assert store.db.query("SELECT COUNT(*) AS n FROM files WHERE stamp_id = ?", (sid,))[0]["n"] == 1


def test_a_withdrawal_waits_for_the_search_that_is_under_way(tmp_path, monkeypatch):
    """Whatever changes which stamps are live takes a turn, so that a search and what is written after it agree."""
    app = _app(tmp_path)
    with TestClient(app) as http:
        c = Client("http://testserver", generate_key(), http=http, solve_pow=True)
        c.create_owner("First", "x@first.example", "https://first.example")
        sid = c.register({"files": [{**FILES[0], "size": 5000}]}, title="t", version="1")["stamp"]["id"]
        held = Held()
        monkeypatch.setattr(app_module, "match", held)
        done: dict = {}   # each answer, whichever comes first
        body = _check().replace(b'"size": 500', b'"size": 5000')
        check = threading.Thread(target=lambda: done.update(check=http.post("/v1/check", content=body).json()))
        check.start()
        assert held.started.wait(20)
        gone = threading.Thread(target=lambda: done.update(gone=c.withdraw(sid)))
        gone.start()
        time.sleep(0.5)
        assert not done and app.state.store.stamp(sid)["status"] == "active"
        held.go.set()
        check.join(20)
        gone.join(20)
    assert done["check"]["matches_total"] == 1 and app.state.store.stamp(sid)["status"] == "withdrawn"


def test_first_requests_of_an_agent_at_one_moment_add_it_once(tmp_path, monkeypatch):
    """Each reads the agent's keys from its site, then adds them in a worker thread, where two could both find that the
    registry does not know it."""
    key, spare = generate_key(), generate_key()
    met = threading.Barrier(6)

    def fetch(url, **kw):
        met.wait(10)
        return [public_jwk(key), public_jwk(spare)]

    monkeypatch.setattr(app_module, "fetch_key_directory", fetch)
    app = _app(tmp_path)
    store = app.state.store
    real = store.agent_at
    monkeypatch.setattr(store, "agent_at", lambda *a: (real(*a), time.sleep(0.05))[0])
    kinds: list = []
    with TestClient(app) as http:
        def first():
            c = Client("http://testserver", key, http=http, signature_agent="https://agent.example")
            kinds.append(c.whoami()["kind"])
        threads = [threading.Thread(target=first) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(20)
    assert kinds == ["agent"] * 6
    assert [store.db.one(f"SELECT COUNT(*) AS n FROM {t}")["n"] for t in ("agents", "keys")] == [1, 1]


@pytest.mark.parametrize("place", [0, 24])
def test_an_agents_key_counts_wherever_its_directory_lists_it(tmp_path, monkeypatch, place):
    """An agent's directory can list very many keys. The one that signs is taken, wherever it stands, and so is another
    one that signs later, but none that never did. It took the first twenty (0.7.8)."""
    keys = [generate_key() for _ in range(25)]
    monkeypatch.setattr(app_module, "fetch_key_directory", lambda url, **kw: [public_jwk(k) for k in keys])
    app = _app(tmp_path)
    with TestClient(app) as http:
        for n, k in enumerate((keys[place], keys[23])):
            c = Client("http://testserver", k, http=http, signature_agent="https://agent.example")
            assert c.whoami()["kind"] == "agent"
            taken = {r["kid"] for r in app.state.store.db.query("SELECT kid FROM keys WHERE ptype = 'agent'")}
            assert thumbprint(k) in taken and len(taken) == 1 + n


def _requests(c, other, sid):
    """Requests of a bundle that end in every way, by name: the status each gets, and what makes one."""
    feats = [f"{(i + 1) << 40 | 7:016x}" for i in range(20_000)]
    files = [{"path": f"f{k}", "kind": "code", "size": 5000, "sha256": f"{k + 7:064x}", "chunks": {"s": 0, "h": feats}}
             for k in range(3)]
    check, no_hash = ({"use": "analyze", "bundle": {"files": some}} for some in (files, [{}, *files]))
    stranger = Client("http://testserver", generate_key(), http=c.http, solve_pow=False)

    def one(path, doc, who=None, cut=lambda b: b, late=b""):
        body = cut(json.dumps(doc).encode())
        url = f"http://testserver{path}"
        return lambda: (path, body + late, sign_request("POST", url, body, who.key) if who else {})
    stamp = {"title": "t", "bundle": {"files": files}}
    return {
        "answered": (200, one("/v1/check", check)),
        "not JSON": (400, one("/v1/check", check, cut=lambda b: b[:-1])),
        "not UTF-8": (400, one("/v1/check", check, cut=lambda b: b[:-2] + b"\xff}")),
        "a file without a hash": (400, one("/v1/check", no_hash)),
        "a key it does not know": (401, one("/v1/check", check, stranger)),
        "a bad signature": (401, one("/v1/check", check, c, late=b" ")),
        "an upload with a bad policy": (400, one("/v1/stamps", {**stamp, "policy": {"uses": 5}}, c)),
        "more files for another's stamp": (403, one(f"/v1/stamps/{sid}/files", {"files": files}, other)),
        "a move from no peer": (400, one("/v1/stamps/import", {"registry": "https://x.example", "stamp": {
            "files": files}}, c)),
        "a dry run": (200, one("/v1/stamps", {**stamp, "dry_run": True}, c)),
    }


async def _straight(app, path, body, headers):
    """The status of a request that goes straight to the app. The client that other tests use keeps in rings of its own
    what it sent."""
    status, coming = [], [{"type": "http.request", "body": body, "more_body": False}]

    async def receive():
        return coming.pop() if coming else {"type": "http.disconnect"}

    async def send(message):
        if message["type"] == "http.response.start":
            status.append(message["status"])
    head = {"host": "testserver", "content-type": "application/json", "content-length": str(len(body)), **headers}
    await app({"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http",
               "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "", "state": {},
               "client": ("testclient", 1), "server": ("testserver", 80),
               "headers": [(k.lower().encode(), v.encode()) for k, v in head.items()]}, receive, send)
    return status[0]


def test_a_request_leaves_nothing_of_its_body_behind(tmp_path):
    """An error holds the calls that it passed through, with all that they had at hand. Handed from a worker thread to
    a loop, it ended up in a ring, which Python frees only when it next looks for rings. Without the collector, only
    rings are left, and none may hold a body, its document or its features."""
    app = _app(tmp_path)
    for k in app.state.settings.limits:
        app.state.settings.limits[k] = 10**6
    left = {}

    async def run(kinds):
        for name, (status, make) in kinds.items():
            assert await _straight(app, *make()) == status, name
            await asyncio.sleep(0.05)
            gc.collect()
            gc.garbage.clear()
            gc.set_debug(gc.DEBUG_SAVEALL)   # what is only in rings goes to gc.garbage
            assert await _straight(app, *make()) == status, name
            await asyncio.sleep(0.05)
            gc.collect()
            gc.set_debug(0)
            held = {id(x): x for y in gc.garbage for x in (y, *gc.get_referents(y))}.values()
            left[name] = max((sys.getsizeof(x) for x in held if isinstance(
                x, (bytes, bytearray, str, np.ndarray, list, dict))), default=0)
            del held
            gc.garbage.clear()

    with TestClient(app) as http:
        c, other = (Client("http://testserver", generate_key(), http=http, solve_pow=True) for _ in range(2))
        for name, who in (("First", c), ("Second", other)):
            who.create_owner(name, f"x@{name.lower()}.example", f"https://{name.lower()}.example")
        sid = c.register({"files": FILES}, title="t", version="1")["stamp"]["id"]
        gc.disable()
        try:
            asyncio.run(run(_requests(c, other, sid)))
        finally:
            gc.set_debug(0)
            gc.garbage.clear()
            gc.enable()
    assert max(left.values()) < 100_000, left   # a body here has 1.2 MB, and its features take 480 KB


def test_an_error_from_a_thread_says_where_it_was_raised_and_holds_nothing(tmp_path):
    from grantstamp_server.offloop import caught, in_thread

    def inner(body):
        try:
            raise ValueError("inner")
        except ValueError as exc:
            raise KeyError("outer") from exc

    def fails(body):
        return inner(body)

    async def run():
        with pytest.raises(KeyError) as e:
            await in_thread(fails, b"x" * 1000)
        lines = [f.name for f in e.traceback]
        assert "inner" in lines and "fails" in lines
        for error in (e.value, e.value.__cause__):
            tb = error.__traceback__
            while tb:
                assert tb.tb_frame.f_code.co_name not in ("inner", "fails") or not tb.tb_frame.f_locals
                tb = tb.tb_next
        assert await in_thread(int, "12", base=8) == 10

    asyncio.run(run())
    assert caught(int, "7") == (None, 7) and isinstance(caught(int, "x")[0], ValueError)


def test_plain_routes_become_json_off_the_loop_that_answers_the_network(tmp_path):
    """A long answer takes tens of milliseconds to become JSON, and so does a refusal that names many stamps. The
    health check waits for neither."""
    app = _app(tmp_path)
    seen: dict = {}

    class Told(dict):
        def items(self):
            seen[self["name"]] = threading.current_thread().name
            return super().items()

    @app.get("/v1/test/{kind}")
    def plain(kind: str):
        seen["route"] = threading.current_thread().name
        if kind == "refused":
            raise HTTPException(409, detail=Told(name=kind))
        return Told(name=kind)

    @app.get("/v1/test-async")
    async def waits():
        return Told(name="async")

    with TestClient(app) as http:
        assert http.get("/v1/test/answered").json() == {"name": "answered"}
        r = http.get("/v1/test/refused")
        assert (r.status_code, r.json()) == (409, {"detail": {"name": "refused"}})
        assert http.get("/v1/test-async").json() == {"name": "async"}
    assert seen["answered"] == "grantstamp-answers" and seen["async"] == "grantstamp-lookups"   # as it is not free
    assert seen["route"] not in ("grantstamp-answers", "grantstamp-routes", "grantstamp-lookups")   # in a worker


def test_requests_that_wait_their_turn_hold_only_what_they_sent(tmp_path, monkeypatch):
    """What JSON makes of a request takes far more memory than its text, so a request is read in its turn, not
    before. Else many of them would hold it at once while they wait."""
    app = _app(tmp_path)
    held = Held()
    monkeypatch.setattr(app_module, "match", held)
    read = []
    real = app_module.bundles.loads
    monkeypatch.setattr(app_module.bundles, "loads", lambda body, *a: read.append(len(body)) or real(body, *a))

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
    5 ms, a check that takes 2 seconds took 56 beside one busy thread. An app made for tests or inside another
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
    """A 503 in the middle of one left it half sent. So its later uploads are sent more often than a call that has
    stored nothing yet, and neither without end."""
    from grantstamp import client as client_module

    c = owner["client"]
    slept: list[float] = []
    c.sleep = slept.append
    monkeypatch.setattr(client_module.time, "sleep", lambda _s: pytest.fail("the call waits as the registry says"))
    monkeypatch.setattr(client_module, "UPLOAD_MAX_FILES", 1)
    real, busy, seen = c.http.request, {"/v1/stamps": 0, "/files": RATE_TRIES}, []

    def request(method, url, **kw):
        kind = "/files" if url.endswith("/files") else "/v1/stamps" if url.endswith("/v1/stamps") else None
        if kind:
            seen.append(kind)
            if busy[kind]:
                busy[kind] -= 1
                return httpx.Response(503, headers={"retry-after": "1"}, json={"detail": "busy"})
        return real(method, url, **kw)

    monkeypatch.setattr(c.http, "request", request)
    files = [{"path": f"f{i}", "kind": "code", "size": 9, "sha256": f"{i + 1:064x}"} for i in range(3)]
    sid = c.register({"files": files}, title="t", version=5)["stamp"]["id"]
    store = registry["app"].state.store
    assert store.db.query("SELECT COUNT(*) AS n FROM files WHERE stamp_id = ?", (sid,))[0]["n"] == 3
    assert seen.count("/files") == 2 + RATE_TRIES and slept == [1] * RATE_TRIES
    assert store.stamp(sid)["version"] == "5"   # a number is kept as its text, on Postgres too
    for kind, tries in (("/v1/stamps", BUSY_TRIES), ("/files", RATE_TRIES)):
        busy.update({"/v1/stamps": 0, "/files": 0, kind: 1000})
        seen.clear()
        with pytest.raises(RegistryError) as e:
            c.register({"files": files}, title="t", version="6")
        assert e.value.busy and seen.count(kind) == 1 + tries


def test_a_limit_that_refills_in_an_hour_is_not_waited_for(registry, owner, monkeypatch):
    """A registration in parts waits for a rate that refills within a minute, and not for one that takes an hour."""
    from grantstamp import client as client_module

    c, slept, real = owner["client"], [], owner["client"].http.request
    monkeypatch.setattr(client_module.time, "sleep", slept.append)
    for after, waits in (("60", RATE_TRIES - 1), ("61", 0), ("3600", 0)):
        slept.clear()
        monkeypatch.setattr(c.http, "request", lambda method, url, **kw: httpx.Response(
            429, headers={"retry-after": after}, json={"detail": "later"}) if url.endswith("/v1/stamps") else
            real(method, url, **kw))
        with pytest.raises(RegistryError) as e:
            c.register({"files": FILES}, title="t", version="1")
        assert e.value.status == 429 and len(slept) == waits, after


def test_a_check_too_large_for_the_registry_says_what_to_do():
    c = Client("http://registry.test", None, solve_pow=False, http=httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(413, json={"detail": "request body larger than 100 bytes"}))))
    with pytest.raises(RegistryError) as e:
        c.check({"files": FILES})
    assert e.value.status == 413 and "Check part of it at a time" in e.value.detail


def _tiny_app():
    """An app whose async routes go to the lookups' loop, one at a time, by the x-net header."""
    from fastapi import FastAPI

    from grantstamp_server import offloop

    class Inside:
        turn = app_module.Gate(None, later=True)

        async def enter(self, request):
            await self.turn.enter(request.headers["x-net"])

        def leave(self, request):
            self.turn.leave()
    app = FastAPI()
    offloop.keep_routes_off_the_network_loop(app, stay=frozenset(), inside=Inside())
    return app


async def _asgi(app, path, net, left=None, header=b"x-net"):
    """A GET through the app itself, whose sender leaves once ``left`` is set. Its status, or None. ``net``: what
    ``header`` says, as where the request comes from."""
    sent, first = [], [True]
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET", "scheme": "http",
             "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
             "headers": [(b"host", b"testserver"), (header, net.encode())], "client": ("127.0.0.1", 1),
             "server": ("testserver", 80)}

    async def receive():
        if first[0]:
            first[0] = False
            return {"type": "http.request", "body": b"", "more_body": False}
        await (left.wait() if left is not None else asyncio.Event().wait())
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)
    await app(scope, receive, send)
    return next((m["status"] for m in sent if m["type"] == "http.response.start"), None)


def test_a_lookup_whose_sender_left_while_the_loop_was_at_work_for_another_never_begins():
    """It had not begun, so it noticed nothing, and it was still answered once the loop was free (eighteenth
    review)."""
    app, order = _tiny_app(), []

    @app.get("/busy")
    async def busy():
        time.sleep(1.0)                                   # the loop at work, as while it waits for the database
        order.append("busy")
        return {}

    @app.get("/look")
    async def look():
        order.append("looked")
        return {}

    async def run():
        left = asyncio.Event()
        first = asyncio.ensure_future(_asgi(app, "/busy", "a"))
        await asyncio.sleep(0.2)
        other = asyncio.ensure_future(_asgi(app, "/look", "b", left))
        await asyncio.sleep(0.2)
        left.set()                                        # its sender leaves meanwhile
        assert await other == 400 and await first == 200
    asyncio.run(run())
    assert order == ["busy"]


def test_work_that_waits_on_another_server_takes_the_lookups_turn_again_after():
    """As in_thread() does: one request at a time is still at work in the loop."""
    from grantstamp_server import offloop
    app, order, waiting, go = _tiny_app(), [], threading.Event(), threading.Event()

    @app.get("/outside")
    async def outside():
        def wait():
            waiting.set()
            assert go.wait(20)
        await offloop.out_there(wait)
        order.append("back")
        return {}

    @app.get("/hold")
    async def hold():
        order.append("hold+")
        go.set()
        await asyncio.sleep(0.3)                          # not in a thread: the turn stays with this one
        order.append("hold-")
        return {}

    async def run():
        async with _client(app) as c:
            first = asyncio.ensure_future(c.get("/outside", headers={"x-net": "a"}))
            await _until(waiting)
            assert (await c.get("/hold", headers={"x-net": "b"})).status_code == 200
            assert (await first).status_code == 200
    asyncio.run(run())
    assert order == ["hold+", "hold-", "back"]


def test_work_that_waits_on_another_server_takes_turns_by_the_network_of_its_request(tmp_path, monkeypatch):
    from grantstamp_server import offloop
    shares, key = [], generate_key()
    real = offloop.OUTSIDE

    class Seen(offloop.Threads):
        def run(self, share, fn, args, kw):
            shares.append(share)
            return real.run(share, fn, args, kw)
    monkeypatch.setattr(offloop, "OUTSIDE", Seen(1))
    monkeypatch.setattr(app_module, "fetch_key_directory", lambda url, **kw: [public_jwk(key)])
    app = _app(tmp_path)
    for k in app.state.settings.limits:
        app.state.settings.limits[k] = 10**6
    with TestClient(app, headers={"x-forwarded-for": "198.51.100.61"}) as http:
        Client("http://testserver", key, http=http, signature_agent="https://agent.example").whoami()
    assert shares == ["198.51.100.61"]


def test_a_sender_that_leaves_once_its_lookup_is_at_work_stops_nothing():
    """The task named as waiting may have its turn by the time the network's word comes."""
    import types

    from grantstamp_server.offloop import Turn
    gate = app_module.Gate(None, later=True)
    inside = types.SimpleNamespace(enter=lambda r: gate.enter(r), leave=lambda r: gate.leave())

    async def run():
        turn = Turn(inside, "a")
        await turn.take(first=True)
        me = asyncio.current_task()
        turn._out(me)                                     # as if told while it waited
        await asyncio.sleep(0.01)
        assert turn.held and not me.cancelled()
        turn.let_go()
    asyncio.run(run())


def test_a_route_that_takes_no_turn_and_uses_the_database_in_its_loop_fails_in_the_tests(tmp_path, monkeypatch):
    """Else a route in FREE could keep every check waiting for the database, and no test would tell (eighteenth
    review)."""
    monkeypatch.setattr(app_module, "FREE", app_module.FREE | {"GET /v1/test-reads"})
    app = _app(tmp_path)

    @app.get("/v1/test-reads")
    async def reads():
        return {"x": app.state.store.db.one("SELECT 1 AS x")["x"]}
    with TestClient(app) as http:
        with pytest.raises(RuntimeError, match="takes no turn used the database"):
            http.get("/v1/test-reads")


def test_the_threads_are_as_many_as_the_docs_say():
    from grantstamp_server import offloop
    assert (offloop.OUTSIDE.threads, offloop.OUTSIDE_THREADS) == (8, 8)    # docs/04: eight threads of its own
    assert offloop.WORK.threads == offloop.WORK_THREADS == 16 and app_module.ANSWERS == 40


def test_the_lookups_loop_matchings_turn_and_the_sweep_stand_for_many_networks(tmp_path, monkeypatch):
    """Their uses of the connection take every other turn (db.FOR_MANY). With a line of their own among the networks,
    all the networks that waited for them shared one network's turns (eighteenth review)."""
    from grantstamp_server.db import FOR_MANY
    app = _app(tmp_path)
    for k in app.state.settings.limits:
        app.state.settings.limits[k] = 10**6
    store, seen = app.state.store, {}

    def mark(name, real):
        return lambda *a, **k: seen.setdefault(name, threading.get_ident() in FOR_MANY) and False or real(*a, **k)
    monkeypatch.setattr(store, "search_stamps", mark("lookup", store.search_stamps))
    monkeypatch.setattr(app_module, "match", mark("check", app_module.match))
    monkeypatch.setattr(store, "lapse_overdue_notices", mark("sweep", store.lapse_overdue_notices))
    with TestClient(app) as http:
        app.state.cache.pop("sweep", None)
        assert http.get("/v1/stamps", params={"q": "x"}).status_code == 200
        assert http.post("/v1/check", content=_check(), headers={"content-type": "application/json"}).status_code \
            == 200
    assert seen == {"lookup": True, "check": True, "sweep": True}


def test_the_lookups_turn_goes_by_each_part_of_a_network_and_waits_without_a_limit(tmp_path):
    """An IPv6 customer holds a /56 or a /48, so its /56s take turns within it (fourteenth review). A lookup waits
    for its turn however long the one at work takes."""
    from starlette.requests import Request
    app = _app(tmp_path)
    inside = app.state.one_at_a_time

    def request(address):
        return Request({"type": "http", "method": "GET", "path": "/", "query_string": b"", "scheme": "http",
                        "headers": [(b"x-forwarded-for", address.encode())], "client": ("127.0.0.1", 1),
                        "server": ("testserver", 80)})
    order = []

    async def use(address, name, hold=0.0):
        await inside.enter(request(address))
        try:
            order.append(name)
            await asyncio.sleep(hold)
        finally:
            inside.leave(request(address))

    async def run():
        first = asyncio.ensure_future(use("2001:db8:7:100::1", "a1", hold=1.5))   # longer than a limit would allow
        await asyncio.sleep(0.05)
        rest = [asyncio.ensure_future(use(address, name)) for address, name in [
            ("2001:db8:7:100::2", "a2"), ("2001:db8:7:100::3", "a3"), ("2001:db8:7:200::1", "b1")]]
        await asyncio.gather(first, *rest)
    asyncio.run(run())
    assert order == ["a1", "a2", "b1", "a3"]              # the other /56 after one of the first one's


def test_whoami_and_the_token_service_answer_in_the_loop_of_matching(tmp_path, monkeypatch):
    """They read no database there, so the lookups' loop keeps neither waiting."""
    app = _map_app(tmp_path)
    app.state.maps.refresh(force=True)
    where = []

    class Limits(dict):
        def get(self, *a):
            where.append(("whoami", threading.current_thread().name))
            return super().get(*a)
    app.state.settings.limits = Limits(app.state.settings.limits)
    real = app.state.maps.held
    monkeypatch.setattr(app.state.maps, "held", lambda: where.append(("tokens", threading.current_thread().name))
                        or real())
    with TestClient(app) as http:
        assert http.get("/v1/whoami").status_code == 200
        assert http.post("/v1/tokens", json={"strings": ["%016x" % 1]}).status_code == 200
    assert ("whoami", "grantstamp-routes") in where and ("tokens", "grantstamp-routes") in where


class _Stop(Exception):
    pass


def test_a_use_that_stops_waiting_for_the_connection_leaves_the_line_or_hands_it_on(monkeypatch):
    """One that stops while it waits goes out of line, and one that was handed it as it stopped hands it on: else
    the connection stayed with a thread that had gone."""
    from grantstamp_server.db import SHARE, ConnectionLock
    real, plan = threading.Event, {}

    class Event(real):
        def wait(self, timeout=None):
            how = plan.get(threading.current_thread().name)
            if how == "now":
                raise _Stop
            got = super().wait(timeout)
            if how == "after":
                raise _Stop
            return got
    monkeypatch.setattr(threading, "Event", Event)
    for how, many in (("now", False), ("after", False), ("now", True), ("after", True)):
        lock, order, stopped = ConnectionLock(), [], []

        def use(name, share):
            SHARE.set(share)
            if many and name == "w1":   # it stands for many networks (db.FOR_MANY)
                db_module.FOR_MANY.add(threading.get_ident())
            try:
                with lock:
                    order.append(name)
            except _Stop:
                stopped.append(name)
            finally:
                db_module.FOR_MANY.discard(threading.get_ident())
        plan.clear()
        plan["w1"] = how
        with lock:
            threads = [threading.Thread(target=contextvars.Context().run, args=(use, name, name), name=name,
                                        daemon=True) for name in ("w1", "w2")]   # a lock that stays held ends no test
            for t in threads:
                t.start()
                for _ in range(200):
                    if sum(map(len, lock._lines.values())) + len(lock._many) + len(stopped) == threads.index(t) + 1:
                        break
                    time.sleep(0.005)
        for t in threads:
            t.join(5)
        assert stopped == ["w1"] and order == ["w2"] and lock._holder is None and not lock._lines, (how, many)
        assert not lock._many, (how, many)


def test_an_agents_checks_read_its_key_again_in_a_thread_they_do_not_wait_for(tmp_path, monkeypatch):
    """Its hook signs each check, and each read of its key and its agent waited for one use of the connection by every
    other network before the check's turn, so a hook's check missed its 8 seconds beside 32 networks. Read again once a
    minute before its turn, the first check after each minute still did (nineteenth review). An agent's key is never
    revoked, and its trust and limit count for a minute, then until they are read again."""
    app = _app(tmp_path)
    for k in app.state.settings.limits:
        app.state.settings.limits[k] = 10**6
    store, reads, key, go = app.state.store, [], generate_key(), threading.Event()
    with TestClient(app) as http:
        c = Client("http://testserver", key, http=http)
        aid = c.create_agent("hook", "https://agent.example")["agent"]["id"]
        for name in ("key_info", "agent"):
            real = getattr(store, name)

            def read(*a, _n=name, _r=real, **k):
                reads.append(_n)
                assert len(reads) < 3 or go.wait(20)   # the database, slow once the minute has gone
                return _r(*a, **k)
            monkeypatch.setattr(store, name, read)
        for _ in range(3):
            assert c.check({"files": FILES})["verdict"] is not None
        assert reads == ["key_info", "agent"]
        kid, (when, *kept) = next(iter(app.state.agent_keys.items()))
        app.state.agent_keys[kid] = (when - 61, *kept)   # a minute later
        t = time.monotonic()
        assert c.check({"files": FILES})["verdict"] is not None
        assert c.check({"files": FILES})["verdict"] is not None
        took = time.monotonic() - t
        go.set()
        for _ in range(200):
            if app.state.agent_keys[kid][0] > when - 61:
                break
            time.sleep(0.05)
        assert took < 10 and reads == ["key_info", "agent"] * 2 and app.state.agent_keys[kid][0] > when - 61
        again, *kept = app.state.agent_keys[kid]
        app.state.agent_keys[kid] = (again - 61, *kept)   # and a minute after that
        assert c.check({"files": FILES})["verdict"] is not None
        for _ in range(200):
            if app.state.agent_keys[kid][0] > again - 61:
                break
            time.sleep(0.05)
    assert reads == ["key_info", "agent"] * 3 and app.state.agent_keys[kid][0] > again - 61
    assert kept[1:] == [aid, "registered"] and app.state.agent_limits[aid][0] > again - 61


def test_an_agents_key_that_was_revoked_counts_no_more_once_it_is_read_again(tmp_path):
    """A key and its agent are read again once they are a minute old, in a thread that no check waits for. One that
    the database no longer confirms is dropped, so the next check is refused, and it counts for ten minutes at most."""
    from grantstamp.util import now
    app = _app(tmp_path)
    for k in app.state.settings.limits:
        app.state.settings.limits[k] = 10**6
    with TestClient(app) as http:
        c = Client("http://testserver", generate_key(), http=http)
        c.create_agent("hook", "https://agent.example")
        assert c.check({"files": FILES})["verdict"] is not None
        app.state.store.db.execute("UPDATE keys SET revoked = ? WHERE pid IN (SELECT id FROM agents)", (now(),))
        assert c.check({"files": FILES})["verdict"] is not None   # kept, under a minute old
        kid, (when, *kept) = next(iter(app.state.agent_keys.items()))
        app.state.agent_keys[kid] = (when - 61, *kept)              # a minute later
        assert c.check({"files": FILES})["verdict"] is not None   # kept meanwhile, and read again in a thread
        for _ in range(200):
            if kid not in app.state.agent_keys:
                break
            time.sleep(0.05)
        assert kid not in app.state.agent_keys
        with pytest.raises(RegistryError) as refused:
            c.check({"files": FILES})
        assert refused.value.status == 401
        app.state.agent_keys[kid] = (time.monotonic() - 601, *kept)  # kept ten minutes, never read again
        with pytest.raises(RegistryError) as refused:
            c.check({"files": FILES})
        assert refused.value.status == 401 and kid not in app.state.agent_keys


def _open_app(tmp_path):
    """An app with limits that these tests never reach, and one stamp."""
    app = _app(tmp_path)
    for k in app.state.settings.limits:
        app.state.settings.limits[k] = 10**6
    with TestClient(app) as http:
        c = Client("http://testserver", generate_key(), http=http)
        c.create_owner("O", "o@x.example", "https://o.example")
        return app, c.register({"files": FILES}, title="t", version="1")["stamp"]["id"]


def test_each_plain_route_gives_its_place_back(tmp_path):
    """More plain routes one after another than there are places for them: one place not given back, and a request
    waited for good once all were taken (nineteenth review)."""
    app, sid = _open_app(tmp_path)

    async def run():
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as c:
                for i in range(app_module.ANSWERS + 20):
                    r = await asyncio.wait_for(c.get(f"/v1/stamps/{sid}",
                                                     headers={"x-forwarded-for": f"198.51.100.{i % 7 + 1}"}), 10)
                    assert r.status_code == 200, (i, r.status_code)
    asyncio.run(run())
    assert app.state.admitted.turn.busy == 0 and not app.state.admitted.turn.held


def test_a_plain_route_whose_sender_leaves_while_it_waits_for_a_place_never_runs(tmp_path, monkeypatch):
    """Every place is taken by plain routes that wait, as for the connection. One more comes, and its sender leaves
    before a place is free. It goes out of line and never runs (nineteenth review)."""
    app, sid = _open_app(tmp_path)
    store, places, seen = app.state.store, threading.Semaphore(0), []
    real = store.stamp_public

    def stamp_public(*a, **k):
        seen.append(1)
        assert places.acquire(timeout=30)
        return real(*a, **k)
    monkeypatch.setattr(store, "stamp_public", stamp_public)

    async def run():
        async with app.router.lifespan_context(app):
            never = asyncio.Event()
            crowd = [asyncio.ensure_future(_asgi(app, f"/v1/stamps/{sid}", f"198.51.100.{i % 4 + 1}", never,
                                                 b"x-forwarded-for")) for i in range(app_module.ANSWERS)]
            for _ in range(1000):
                if len(seen) >= app_module.ANSWERS:
                    break
                await asyncio.sleep(0.01)
            left = asyncio.Event()
            mine = asyncio.ensure_future(_asgi(app, f"/v1/stamps/{sid}", "203.0.113.9", left, b"x-forwarded-for"))
            await asyncio.sleep(0.3)
            left.set()                                    # its sender leaves while it waits for a place
            await asyncio.sleep(2.5)                      # the network's loop looks once a second
            done_before = mine.done()
            for _ in range(app_module.ANSWERS + 5):
                places.release()
            status = await mine
            assert {await x for x in crowd} == {200}
            return done_before, status
    done_before, status = asyncio.run(run())
    assert len(seen) == app_module.ANSWERS and done_before and status == 400, (len(seen), done_before, status)


def test_the_app_says_when_each_request_began(tmp_path, monkeypatch):
    """Of one network's uses of the connection, those of the request that began first come first (db.BEGAN). Never
    set, they all came in the order they asked (nineteenth review)."""
    app, sid = _open_app(tmp_path)
    store, seen = app.state.store, []
    real = store.stamp_public
    monkeypatch.setattr(store, "stamp_public", lambda *a, **k: seen.append(db_module.BEGAN.get()) or real(*a, **k))
    with TestClient(app) as http:
        t0 = time.monotonic()
        assert http.get(f"/v1/stamps/{sid}").status_code == 200
        t1 = time.monotonic()
    assert len(seen) == 1 and t0 <= seen[0] <= t1, (t0, seen, t1)


def test_a_lookup_whose_sender_leaves_as_its_turn_comes_never_begins():
    """Its turn is handed to it, and its sender leaves before it runs again. It hands the turn on and never begins,
    and the one after it has the turn (nineteenth review)."""
    from grantstamp_server.offloop import Turn
    gate = app_module.Gate(None, later=True)
    inside = SimpleNamespace(enter=lambda key: gate.enter(*key), leave=lambda key: gate.leave())
    order = []

    async def run():
        loop = asyncio.get_running_loop()
        a = Turn(inside, ("a", "a", "a"))
        await a.take(first=True)
        b, c = Turn(inside, ("b", "b", "b")), Turn(inside, ("c", "c", "c"))

        async def lookup(name, turn):
            try:
                await turn.take(first=True)
            except asyncio.CancelledError:
                order.append(name + " out")
                return
            order.append(name + " began")
            turn.let_go()
        tb, tc = asyncio.ensure_future(lookup("b", b)), asyncio.ensure_future(lookup("c", c))
        await asyncio.sleep(0.05)                          # both wait in line, b first
        a.let_go()                                         # handed on two turns of the loop later (Gate, later)
        # Gate hands it on in the loop's second turn, asyncio.wait wakes b in the third, and b runs in the fourth:
        # its sender is told to have left in between
        loop.call_soon(loop.call_soon, loop.call_soon, b.sender_left)
        await asyncio.gather(tb, tc)
    asyncio.run(run())
    assert order == ["b out", "c began"] and not gate.held and not gate.lines, order


def test_a_place_handed_to_a_request_as_it_is_cancelled_goes_to_the_next():
    """A plain route's place was handed to a request as its sender left. Not handed on, that place was lost for good,
    and once every place was, plain routes waited for good (nineteenth review)."""
    async def run():
        slots = app_module.Slots(1)
        await slots.enter("a", "a", "a")
        b = asyncio.ensure_future(slots.enter("b", "b", "b"))
        c = asyncio.ensure_future(slots.enter("c", "c", "c"))
        await asyncio.sleep(0.01)                          # both wait, b first
        slots.leave()                                      # its place handed to b
        b.cancel()                                         # as its sender leaves, before b runs again
        with pytest.raises(asyncio.CancelledError):
            await b
        await asyncio.wait_for(c, 2)                       # handed on to c
        assert slots.busy == 1
        slots.leave()
        assert slots.busy == 0 and not slots.held
    asyncio.run(run())

