# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""The memory that the server's process has, as a second line behind what each request counts (0.7.8, memory.py). A
request that finds too little of it left is told to come again, and the process stays up."""
import json
import os

import pytest

from conftest import make_client
from grantstamp.client import RegistryError
from grantstamp.crypto import generate_key

try:
    from fastapi.testclient import TestClient
    from grantstamp_server import bundles, matching, memory
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed (pip install -e ./server)", allow_module_level=True)

FILE = {"path": "a", "kind": "code", "size": 5000, "sha256": "ab" * 32,
        "chunks": {"s": 0, "h": [f"{0x1111 * (i + 1):016x}" for i in range(10)]}}


@pytest.mark.parametrize("text,most", [("536870912\n", 512 << 20), ("max\n", 0), ("9223372036854771712\n", 0),
                                       ("0\n", 0), ("", 0)])
def test_a_containers_limit_is_read_where_its_system_says_it(tmp_path, monkeypatch, text, most):
    """The second version of control groups says "max" for no limit, and the first a number near 2**63. A place that is
    not there is passed over."""
    (tmp_path / "limit").write_text(text)
    monkeypatch.setattr(memory, "LIMITS", (tmp_path / "missing", tmp_path / "limit"))
    assert memory.allowed() == most and memory.Watch().most == most and memory.Watch(7).most == 7


@pytest.mark.skipif(not memory.STATM.exists(), reason="only Linux says it there")
def test_the_memory_in_use_follows_what_the_process_holds(monkeypatch, tmp_path):
    before = memory.used()
    held = bytearray(os.urandom(1 << 20) * 64)
    assert before > 10 << 20 and memory.used() - before > 60 << 20
    del held
    monkeypatch.setattr(memory, "STATM", tmp_path / "missing")
    assert memory.used() == 0


def test_a_watch_keeps_its_reserve_and_gives_free_memory_back_first(monkeypatch):
    have, freed = [100 << 20], []
    monkeypatch.setattr(memory, "used", lambda: have[0])
    watch = memory.Watch((200 << 20) + memory.RESERVE)
    watch.need()
    watch.need(100 << 20)
    assert not freed
    monkeypatch.setattr(memory, "hand_back", lambda: freed.append(have[0]))
    with pytest.raises(memory.Short, match="its process may have 264 MB"):
        watch.need((100 << 20) + 1)
    assert freed == [100 << 20]
    monkeypatch.setattr(memory, "hand_back", lambda: have.__setitem__(0, 50 << 20))   # half of it was free
    watch.need((100 << 20) + 1)
    monkeypatch.setattr(memory, "allowed", lambda: 0)
    memory.Watch().need(1 << 60)   # where the system states no limit, nothing is refused


def _registry(tmp_path, **settings):
    s = Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True, require_identity=False,
                 **settings)
    app = create_app(s)
    http = TestClient(app)
    c = make_client({"http": http}, generate_key())
    c.create_owner("o", "a@o.example", "https://o.example")
    return app, http, c


def _post(http, path="/v1/check", **more):
    return http.post(path, json={"use": "analyze", "bundle": {"files": [FILE]}, **more})


def test_a_request_that_finds_too_little_memory_left_is_told_to_come_again(tmp_path, monkeypatch):
    """Before its body is parsed, or in the midst of matching. It gets a 503 that says when to come back, which a
    client takes for a busy registry. Nothing is stored, and the next request is served as ever."""
    app, http, c = _registry(tmp_path, process_memory=1 << 40)
    sid = c.register({"files": [FILE]}, title="t", version="1")["stamp"]["id"]
    assert _post(http).json()["verdict"]["stamp"] == sid
    events = app.state.store.db.one("SELECT COUNT(*) AS n FROM events")["n"]
    real, asked = memory.used, []

    def used(short_from):
        def say():
            asked.append(1)
            return 1 << 41 if len(asked) > short_from else real()
        return say
    monkeypatch.setattr(matching.Budget, "LOOK", -1.0)   # asks at every step
    for short_from in (0, 1, 6):
        asked.clear()
        monkeypatch.setattr(memory, "used", used(short_from))
        r = _post(http)
        assert r.status_code == 503 and r.headers["retry-after"] == "30", r.text
        assert "too little memory left" in r.json()["detail"] and len(asked) == short_from + 2   # after handing back
    monkeypatch.setattr(memory, "used", real)
    assert app.state.store.db.one("SELECT COUNT(*) AS n FROM events")["n"] == events
    assert _post(http).json()["verdict"]["stamp"] == sid


def test_the_look_before_a_body_is_parsed_asks_for_what_the_parse_takes(tmp_path, monkeypatch):
    """It asked for nothing, and so found room for a body that took it all. A change of policy looks as well."""
    app, http, c = _registry(tmp_path, process_memory=1 << 40)
    sid = c.register({"files": [FILE]}, title="t", version="1")["stamp"]["id"]
    asked, real = [], app.state.watch.need
    monkeypatch.setattr(app.state.watch, "need", lambda size=0: asked.append(size) or real(size))
    body = json.dumps({"use": "analyze", "bundle": {"files": [FILE]}, "note": ["x"] * 50_000}).encode()
    assert http.post("/v1/check", content=body).status_code == 200
    lists = json.dumps(FILE["chunks"]["h"]).encode()
    assert asked[0] == 0 and asked[1] >= bundles.weigh(body.replace(lists, b"[]"))[0] > 5 << 20
    monkeypatch.setattr(matching.Budget, "LOOK", -1.0)
    monkeypatch.setattr(memory, "used", lambda: 1 << 41)
    with pytest.raises(RegistryError) as e:
        c.set_policy(sid, {"default": "allow"})
    assert e.value.status == 503 and "too little memory left" in e.value.detail


def test_matching_looks_at_the_process_now_and_then_and_says_what_a_step_takes(monkeypatch):
    """Not at every count: reading it takes some microseconds, and there can be millions of counts."""
    asked, clock = [], [0.0]
    monkeypatch.setattr(matching.time, "monotonic", lambda: clock[0])
    clock[0] = 100.0
    budget = matching.Budget(need=asked.append)
    for _ in range(1000):
        budget.hold(1)
    assert asked == [0]
    clock[0] += budget.LOOK * 1.01
    budget.room(5000)
    budget.room(7000)
    clock[0] += budget.LOOK * 1.01
    budget.room(-3)   # a step that takes less than nothing beyond what is counted
    assert asked == [0, 5000, 0]


def test_the_server_says_at_its_start_what_its_process_may_have(tmp_path, caplog, monkeypatch):
    from grantstamp_server import app as app_module

    monkeypatch.setattr(app_module.sys, "setswitchinterval", lambda x: None)
    monkeypatch.setattr(memory, "allowed", lambda: 0)
    for most, says, short in ((1 << 40, "this process may have 1,048,576 MB", False),
                              (0, "the system states no limit", False), (memory.RESERVE, "may have 64 MB", True)):
        caplog.clear()
        with caplog.at_level("INFO", logger="uvicorn.error"):
            app_module.server_app(Settings(db_url=f"sqlite:///{tmp_path}/{most}.db", process_memory=most))
        assert says in caplog.text
        assert ("every check and upload will get a 503" in caplog.text) == short


def test_the_operator_can_state_what_the_process_may_have(monkeypatch):
    monkeypatch.setenv("GRANTSTAMP_PROCESS_MEMORY", str(300 << 20))
    assert Settings.from_env().process_memory == 300 << 20
    assert Settings(db_url="sqlite://").process_memory == 0   # what the container allows
