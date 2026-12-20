# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""One request matches at a time, in a worker thread, so the registry answers others meanwhile (0.7.8, app.py
MATCHING). The bodies of the requests at work hold at most a budget (BODIES). A registration holds its turn from
its search for other owners' stamps until its files are stored. A client comes back when the registry says it is
busy."""

import asyncio
import json
import threading
import time

import httpx
import pytest

try:
    from grantstamp_server import app as app_module
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed (pip install -e ./server)", allow_module_level=True)

from fastapi.testclient import TestClient

from conftest import FakeVerifier
from grantstamp import commit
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
    """While a check of some 15 KB matches, another of 12 KB would pass a budget of 25 KB and is told to come back
    before its body is read. A small one fits, then finds the turn taken. Once the first is done, both pass."""
    app = _app(tmp_path, match_wait=0, max_body=20_000, body_budget=25_000)
    held = Held()
    monkeypatch.setattr(app_module, "match", held)

    async def run():
        async with _client(app) as c:
            first = asyncio.ensure_future(c.post("/v1/check", content=_check(15_000)))
            await _until(held.started)
            big = await c.post("/v1/check", content=_check(12_000))
            assert big.status_code == 503 and big.json().get("busy") is True
            small = await c.post("/v1/check", content=_check())
            assert small.status_code == 503 and "busy" not in small.json()
            held.go.set()
            assert (await first).status_code == 200
            assert (await c.post("/v1/check", content=_check(12_000))).status_code == 200

    asyncio.run(run())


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


def test_a_check_too_large_for_the_registry_says_what_to_do():
    c = Client("http://registry.test", None, solve_pow=False, http=httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(413, json={"detail": "request body larger than 100 bytes"}))))
    with pytest.raises(RegistryError) as e:
        c.check({"files": FILES})
    assert e.value.status == 413 and "Check part of it at a time" in e.value.detail
