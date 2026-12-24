# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""The memory that the server's process has, as a second line behind what each request counts (0.7.8, memory.py). A
request that finds too little of it left is told to come again, and the process stays up. And the long answers, which
are held until their readers have them (answers.py)."""
import asyncio
import json
import os
from types import SimpleNamespace

import pytest

from conftest import make_client
from grantstamp.client import RegistryError
from grantstamp.crypto import generate_key

try:
    from fastapi import HTTPException
    from fastapi.testclient import TestClient
    from grantstamp_server import answers, bundles, matching, memory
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
    c.busy_tries = 0   # a 503 is what these tests ask for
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
    for short_from in (0, 2, 7):   # as it comes, at its parse, in matching: its turn looks once as it begins (Since)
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
    monkeypatch.setattr(app.state.watch, "need", lambda size=0, **kw: asked.append(size) or real(size, **kw))
    body = json.dumps({"use": "analyze", "bundle": {"files": [FILE]}, "note": ["x"] * 50_000}).encode()
    assert http.post("/v1/check", content=body).status_code == 200
    lists = json.dumps(FILE["chunks"]["h"]).encode()
    # a look before it waits for its turn, one in its turn, and then one for what the parse takes
    assert asked[0] == 0 and max(asked) >= bundles.weigh(body.replace(lists, b"[]"))[0] > 5 << 20
    monkeypatch.setattr(matching.Budget, "LOOK", -1.0)
    monkeypatch.setattr(memory, "used", lambda: 1 << 41)
    with pytest.raises(RegistryError) as e:
        c.set_policy(sid, {"default": "allow"})
    assert e.value.status == 503 and "too little memory left" in e.value.detail


def test_an_uploads_commitment_must_fit_in_the_request_and_in_the_process(tmp_path, monkeypatch):
    """It is worked out after the searches, a file at a time and a layer at a time, and a file's procedures are one
    layer. What the largest file takes must fit, by the registry's bound and by what the process has left (0.7.8)."""
    import tracemalloc

    from grantstamp import commit
    from grantstamp_server import app as app_module
    from grantstamp_server.store import file_parts

    def layer(n, salt):
        return {"s": 0, "h": [f"{(i * 0x9E3779B97F4A7C15 + salt) % 2**64:016x}" for i in range(n)]}
    small = {"path": "b", "sha256": "cd" * 32, "size": 5000, "kind": "code"}
    for more in ({"chunks": layer(20_000, 1)}, {"chunks": layer(9000, 1), "strings": layer(20_000, 2)},
                 {"chunks": layer(9000, 1), "recipes": {f"sha256:{k:064x}": layer(9000, k) for k in range(3)}}):
        files = [{**small, "chunks": layer(500, 3)}, {**small, **more}, small]
        for e in files:   # as a request holds them once they were checked
            for lay in (*(e[k] for k in ("chunks", "strings") if k in e), *(e.get("recipes") or {}).values()):
                lay["h"] = bundles.Features.of(lay["h"])
        want = commit.root_and_parts(b"1" * 32, (file_parts(e) for e in files))   # and loads what is loaded once
        tracemalloc.start()
        try:
            assert commit.root_and_parts(b"1" * 32, (file_parts(e) for e in files)) == want
            taken = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert taken < 1.1 * app_module.commitment_takes(files) + 100_000, (taken, app_module.commitment_takes(files))
    assert app_module.commitment_takes([small]) == app_module.commitment_takes([]) == 0

    app, http, c = _registry(tmp_path, process_memory=1 << 40)
    asked, real = [], app.state.watch.need
    monkeypatch.setattr(app.state.watch, "need", lambda size=0, **kw: asked.append(size) or real(size, **kw))
    monkeypatch.setattr(matching.Budget, "LOOK", 1e9)   # it looks now, whenever the last look was
    upload = {"files": [{**small, "chunks": layer(2000, 1), "strings": layer(1000, 2)}, small]}
    sid = c.register(upload, title="t", version="1")["stamp"]["id"]
    assert asked.count(8 * 3000 + 40 * 2000) == 1
    monkeypatch.setattr(app_module, "commitment_takes", lambda files: 1 << 41)
    with pytest.raises(RegistryError) as e:
        c.register(upload, title="u", version="1")
    assert e.value.status == 413 and "Send fewer files in one upload" in e.value.detail
    monkeypatch.setattr(app.state.settings, "max_memory", 1 << 42)
    with pytest.raises(RegistryError) as e:
        c.register(upload, title="u", version="1")
    assert e.value.status == 503 and "too little memory left" in e.value.detail
    monkeypatch.undo()
    assert len(app.state.store.db.query("SELECT id FROM stamps")) == 1 and c.withdraw(sid)


def test_long_answers_share_a_room_and_the_address_that_takes_most_gives_way():
    """Each holds its text until its reader has it. A short one counts nowhere, and one alone may be longer."""
    room = answers.Answers(1_000_000)

    def refused(r, size):
        with pytest.raises(HTTPException) as e:
            r.grow(size)
        return r.gone and e.value.status_code == 503 and e.value.headers["Retry-After"] == "15"
    first = room.room("A")
    first.grow(5_000_000)
    short = room.room("B")
    short.grow(answers.PART)
    assert room.held() == 5_000_000 and not first.gone and not short.size
    other = room.room("B")
    other.grow(400_000)                           # another's comes, so the long one gives way, and learns it later
    assert first.gone and room.held() == 400_000 and refused(first, 5_000_001) and room.held() == 400_000
    mine = [room.room("A") for _ in range(4)]
    for r in mine[:3]:
        r.grow(200_000)
    assert refused(mine[3], 200_000) and room.held() == 1_000_000 and not other.gone    # its own last one
    assert refused(other, 700_000) and room.held() == 600_000                           # which is more than A has


def test_an_answer_gives_its_room_back_however_it_ends():
    room = answers.Answers(300_000)
    text = ["x" * 100_000]
    r = answers.written({"a": iter([text, text])}, None, room.room("A"))
    assert room.held() == len(r.body) > 200_000
    with pytest.raises(HTTPException):
        answers.written({"a": iter([text, text])}, None, room.room("A"))
    assert room.held() == len(r.body)             # one that was refused holds nothing, whoever holds its error
    del r                                         # nor one whose reader left before it began
    assert room.held() == 0

    def breaks():
        yield text
        raise RuntimeError
    with pytest.raises(RuntimeError):
        answers.written({"a": breaks()}, None, room.room("A"))
    assert room.held() == 0


def test_a_long_answer_goes_out_in_parts_and_a_slow_reader_is_cut_off(monkeypatch):
    now, room, sent = [0.0], answers.Answers(), []
    monkeypatch.setattr(answers, "time", SimpleNamespace(monotonic=lambda: now[0]))

    def answer():
        return answers.written({"a": iter([["x" * 100_000], ["y" * 100_000]])}, None, room.room("A"))

    async def quick(message):
        sent.append(message)
    asyncio.run(answer()({}, None, quick))
    body = b"".join(m.get("body", b"") for m in sent)
    assert json.loads(body) == {"a": ["x" * 100_000, "y" * 100_000]} and room.held() == 0
    assert dict(sent[0]["headers"])[b"content-length"] == str(len(body)).encode() and sent[-1]["more_body"] is False
    assert max(len(m.get("body", b"")) for m in sent) == answers.PART and len(sent) == 1 + 4 + 1

    async def slow(message):
        sent.append(message)
        if len(sent) == 2:
            now[0] = answers.READER_WAITS + len(body) / answers.SLOWEST - 0.01
        if len(sent) == 3:                        # it has as long as a reader may take for the whole, and no longer
            now[0] += 0.02
            await asyncio.sleep(60)
    sent.clear()
    asyncio.run(answer()({}, None, slow))
    assert len(sent) == 3 and sent[-1]["more_body"] is True and room.held() == 0

    async def stuck(message):
        sent.append(message)
        if len(sent) == 2:
            room.rooms[-1].gone = True            # another took its room, so it does not wait for its reader's time
            await asyncio.sleep(60)
    sent.clear()
    now[0] = 0.0
    asyncio.run(answer()({}, None, stuck))
    assert len(sent) == 2 and room.held() == 0

    cut = []
    sent.clear()
    asyncio.run(answer()({answers.CUT: lambda: cut.append(1)}, None, stuck))
    assert cut == [1] and len(sent) == 2          # its connection ends too

    async def left(message):
        raise OSError("the reader has gone")
    with pytest.raises(OSError):
        asyncio.run(answer()({}, None, left))
    assert room.held() == 0


def test_the_connection_of_a_reader_that_takes_nothing_ends(tmp_path, monkeypatch):
    """Whatever it asked for. The server's object that sends an answer has the connection, as uvicorn's does."""
    app, _http, c = _registry(tmp_path)

    class Connection:
        def __init__(self, takes):
            self.transport, self.takes, self.sent = self, takes, []
            self.gone = asyncio.Event()

        def abort(self):
            self.gone.set()

        async def send(self, message):
            self.sent.append(message)
            if len(self.sent) > self.takes:
                await self.gone.wait()            # as the server's own does, until its connection is lost

    async def ask(path, takes):
        came = [{"type": "http.request", "body": b"", "more_body": False}]

        async def receive():
            return came.pop() if came else await asyncio.sleep(60)
        conn = Connection(takes)
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET", "scheme": "http",
                 "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
                 "client": ("192.0.2.1", 1), "headers": [(b"host", b"testserver")], "server": ("testserver", 80)}
        begun = asyncio.get_running_loop().time()
        await app(scope, receive, conn.send)
        took = asyncio.get_running_loop().time() - begun
        await asyncio.sleep(0.4)                  # and nothing ends it later, once all was taken
        return conn, took
    monkeypatch.setattr(answers, "STALLED", 0.3)
    for path in ("/v1/log", "/healthz", "/v1/docs"):
        conn, _took = asyncio.run(ask(path, 100))
        assert conn.sent[0]["status"] == 200 and not conn.gone.is_set() and len(conn.sent) >= 2
        conn, took = asyncio.run(ask(path, 1))
        assert conn.gone.is_set() and 0.25 < took < 10


def test_an_answer_that_is_refused_ends_its_lists_at_once():
    """An error holds the calls that it passed through, and so a list that was still being read, with what it holds."""
    ended = []

    def some():
        try:
            yield ["x" * answers.PART]
            yield ["y"]
        finally:
            ended.append(True)
    with pytest.raises(answers.HTTPException) as e:
        rooms = answers.Answers(most=answers.PART)
        rooms.room("a").grow(answers.PART + 1)
        answers.written({"list": some()}, room=rooms.room("b"))
    assert e.value.status_code == 503 and ended == [True]


def test_a_sender_that_leaves_halfway_writes_nothing_to_the_log(tmp_path, caplog):
    """Its request ended with an error that nothing caught, and some 45 lines of traceback (thirteenth review)."""
    app, _http, _c = _registry(tmp_path)
    came = [{"type": "http.request", "body": b'{"bundle": {"files": [', "more_body": True}]
    sent = []

    async def receive():
        return came.pop(0) if came else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http",
             "path": "/v1/check", "raw_path": b"/v1/check", "query_string": b"", "root_path": "",
             "client": ("192.0.2.1", 1), "server": ("testserver", 80),
             "headers": [(b"host", b"testserver"), (b"content-type", b"application/json"), (b"content-length", b"999")]}
    asyncio.run(app(scope, receive, send))
    assert sent[0]["status"] == 400 and "Traceback" not in caplog.text and "Exception" not in caplog.text


def test_every_long_answer_of_the_registry_counts(tmp_path, monkeypatch):
    app, http, c = _registry(tmp_path)
    sid = c.register({"files": [FILE]}, title="t", version="1")["stamp"]["id"]
    grown = []
    monkeypatch.setattr(answers.Room, "grow", lambda self, size: grown.append((self.address, size)))
    for path in ("/v1/log", f"/v1/stamps/{sid}/proof", "/v1/log/first-maps"):
        r = http.get(path, headers={"x-forwarded-for": "198.51.100.7"})
        assert r.status_code == 200 and grown[-1] == ("198.51.100.7", len(r.content))


def test_a_long_read_looks_at_the_process_as_it_goes(tmp_path, monkeypatch):
    app, http, c = _registry(tmp_path, process_memory=1 << 40)
    sid = c.register({"files": [FILE]}, title="t", version="1")["stamp"]["id"]
    assert http.get("/v1/log").status_code == http.get(f"/v1/stamps/{sid}/proof").status_code == 200
    monkeypatch.setattr(memory, "used", lambda: 1 << 41)
    for path in ("/v1/log", f"/v1/stamps/{sid}/proof"):
        r = http.get(path)
        assert r.status_code == 503 and r.headers["retry-after"] == "30" and "too little memory" in r.json()["detail"]


def test_matching_looks_at_the_process_now_and_then_and_says_what_a_step_takes(monkeypatch):
    """Not at every count: reading it takes some microseconds, and there can be millions of counts."""
    asked, clock = [], [0.0]
    monkeypatch.setattr(matching.time, "monotonic", lambda: clock[0])
    clock[0] = 100.0
    budget = matching.Budget(need=lambda size, held=0, **kw: asked.append(size))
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


def test_a_process_is_stuck_when_it_keeps_too_much_to_give_what_it_refused(monkeypatch):
    """What a crowd of requests took stays with the process, so the health check asks the watch for the most that it
    refused a request (sixteenth review of 0.7.8), with what that request held already (seventeenth). Only where a
    process that has just begun could give it: for more, a new start would not help, and a request too large for the
    host would make it start again and again."""
    has = [300 << 20]
    monkeypatch.setattr(memory, "used", lambda: has[0])
    watch = memory.Watch(512 << 20)
    assert not watch.stuck() and watch.start == 300 << 20   # the least it had, as the health check asks it
    has[0] = 100 << 20
    assert not watch.stuck() and watch.start == 100 << 20
    has[0] = 300 << 20
    assert not watch.stuck() and watch.start == 100 << 20
    for size in (200 << 20, 160 << 20):
        with pytest.raises(memory.Short):
            watch.need(size)
    assert watch.refused == 200 << 20 and watch.stuck()     # the most, not the last
    has[0] = 200 << 20
    assert not watch.stuck() and watch.refused == 0         # it could give that now, and forgets it
    with pytest.raises(memory.Short):
        watch.need(260 << 20, held=50 << 20)                # with what it held: 310 MB, which a new start gives
    assert watch.refused == 310 << 20 and watch.stuck()
    has[0] = 100 << 20
    assert not watch.stuck()
    has[0] = 300 << 20
    with pytest.raises(memory.Short):
        watch.need(300 << 20, held=100 << 20)               # 400 MB: more than a new process could give (348)
    with pytest.raises(memory.Short):
        watch.need(300 << 20, keep=False)                   # and the registry's own work counts not
    assert watch.refused == 0 and not watch.stuck()
    assert not memory.Watch(0).stuck()                      # no limit, nothing to keep to


def test_a_refusal_counts_all_that_the_process_took_for_its_request(monkeypatch):
    """What a caller can count missed much of what a request holds: its features, and the arrays of matching. So a
    process that kept memory said 200 while it refused a large check for good (eighteenth review). In its turn, a
    request holds at least what the process took since it began, less what the bodies of others took meanwhile."""
    has, others = [60 << 20], [0]
    monkeypatch.setattr(memory, "used", lambda: has[0])
    watch = memory.Watch(512 << 20)
    assert not watch.stuck()                                # begun at 60 MB
    has[0] = 440 << 20                                      # 400 MB kept, and the request's body of 40
    token = memory.BEFORE.set(memory.Since(40 << 20, lambda: others[0]))
    try:
        has[0] += 20 << 20                                  # its features, and the like
        others[0], has[0] = 30 << 20, has[0] + (30 << 20)   # and other bodies that came meanwhile
        with pytest.raises(memory.Short):
            watch.need(50 << 20, held=40 << 20)             # its caller counted 40 MB of it
    finally:
        memory.BEFORE.reset(token)
    assert watch.refused == 110 << 20                       # 60 + 50: not 90, and not 140
    has[0] = 400 << 20                                      # at rest, the request gone
    assert watch.stuck()                                    # 400 + 110 + 64 is more than 512: start it again


def test_a_refusal_at_a_requests_arrival_counts_what_it_may_need_in_all(monkeypatch):
    """Refused as it came, a check of 54 MB counted 54 MB. A new process could give that, but not its parse, so a small
    host started again and again (eighteenth review). It counts as what it may need in all (WHOLE)."""
    has = [60 << 20]
    monkeypatch.setattr(memory, "used", lambda: has[0])
    watch = memory.Watch(225 << 20)
    assert not watch.stuck()                                # begun at 60 MB
    has[0] = (127 + 54) << 20                               # what honest checks left, and the body
    with pytest.raises(memory.Short):
        watch.need(held=54 << 20, whole=memory.WHOLE * (54 << 20))
    has[0] = 127 << 20                                      # the request gone
    assert watch.refused == 0 and not watch.stuck()         # 3 x 54 MB: no new process could give it
    small = 1 << 20
    has[0] = 200 << 20                                      # and one that keeps too much for a small one
    with pytest.raises(memory.Short):
        watch.need(held=small, whole=memory.WHOLE * small)
    assert watch.refused == small and watch.stuck()          # it counts what it held and asked


def test_a_refusal_beside_another_request_asks_a_process_at_rest_for_what_it_held(monkeypatch):
    """Counted as all that it may need, a check refused as it came beside another asked the process at rest for three
    times its body. A small host then failed its health check for good, while checks of that size were served
    (eighteenth review)."""
    has = [100 << 20]
    monkeypatch.setattr(memory, "used", lambda: has[0])
    watch = memory.Watch(320 << 20)
    assert not watch.stuck()                                # begun at 100 MB
    has[0] = 300 << 20                                      # another check at work
    with pytest.raises(memory.Short):
        watch.need(held=41 << 20, whole=memory.WHOLE * (41 << 20))
    assert watch.refused == 41 << 20                        # a new process could give it all: it counts
    has[0] = 140 << 20                                      # at rest
    assert not watch.stuck()                                # 140 + 41 + 64: it can, so no new start


def test_the_health_check_asks_without_what_the_requests_at_work_hold(monkeypatch):
    """Beside a large check at work, a refusal asked for room that the check held, so a small host failed its health
    check under honest load, and the platform stopped sending it requests (eighteenth review)."""
    has, held = [100 << 20], [0]
    monkeypatch.setattr(memory, "used", lambda: has[0])
    watch = memory.Watch(320 << 20)
    watch.bodies = lambda: held[0]
    assert not watch.stuck()                                # begun at 100 MB
    has[0] = 140 << 20                                      # what honest checks left
    has[0], held[0] = has[0] + (40 << 20), 40 << 20         # a body of 40 MB comes
    watch.working = memory.Since(40 << 20, lambda: 0)       # its turn: 140 MB for all else
    held[0] = 0                                             # its body taken in
    has[0] += 120 << 20                                     # and all that it makes of it
    with pytest.raises(memory.Short):
        watch.need(held=41 << 20, whole=memory.WHOLE * (41 << 20))   # another check comes meanwhile
    assert watch.refused == 41 << 20
    assert not watch.stuck()                                # 140 + 41 + 64, not 300 + 41 + 64
    has[0], held[0] = 300 << 20, 160 << 20                  # no turn now, but bodies that wait
    watch.working = None
    assert not watch.stuck()
    has[0], held[0] = 290 << 20, 0                          # kept, with nothing at work: start it again
    watch.refused = 41 << 20
    assert watch.stuck()



def test_a_check_in_its_turn_counts_from_what_the_process_had_without_its_body(tmp_path, monkeypatch):
    """BEFORE is set as its turn begins, at what the process had less the body, so that the body counts as what the
    request holds (eighteenth review)."""
    from grantstamp_server import app as app_module
    app, http, c = _registry(tmp_path)
    seen = []
    real = app_module.match
    monkeypatch.setattr(memory, "used", lambda: 900 << 20)
    monkeypatch.setattr(app_module, "match", lambda *a, **k: seen.append(memory.BEFORE.get()) or real(*a, **k))
    body = json.dumps({"use": "analyze", "bundle": {"files": [FILE]}}).encode()
    assert http.post("/v1/check", content=body, headers={"content-type": "application/json"}).status_code == 200
    assert len(seen) == 1 and isinstance(seen[0], memory.Since)
    assert len(body) <= (900 << 20) - seen[0].base <= 2 * len(body) + 4096   # its body, with its spare room
    assert memory.BEFORE.get() is None and app.state.watch.working is None   # in its turn alone


def test_a_check_as_it_comes_and_the_map_are_asked_of_the_watch_as_they_should(tmp_path, monkeypatch):
    """As a check comes, the watch is asked with its body as what it holds and three times that as what it may need
    in all. The map, the registry's own work, never counts for the health check."""
    app, http, c = _registry(tmp_path, map_enabled=True, map_dir=str(tmp_path / "maps"))
    c.register({"files": [FILE]}, title="t", version="1")
    watch, asked = app.state.watch, []
    real = watch.need
    monkeypatch.setattr(watch, "need", lambda size=0, **kw: asked.append((size, kw)) or real(size, **kw))
    body = json.dumps({"use": "analyze", "bundle": {"files": [FILE]}}).encode()
    assert http.post("/v1/check", content=body, headers={"content-type": "application/json"}).status_code == 200
    assert asked[0] == (0, {"held": len(body), "whole": memory.WHOLE * len(body)})
    asked.clear()
    app.state.maps.refresh(force=True)
    assert asked and all(kw.get("keep") is False for _size, kw in asked)



def test_a_refusal_counts_only_where_a_process_that_has_served_it_could_give_it_again(monkeypatch):
    """Such a process keeps more for good: at most what the request took, and at most KEPT. Counted where only a new
    process could give it, a refusal made a small host start again after each large check that it served (nineteenth
    review). A small request still counts on a small host."""
    has = [102 << 20]
    monkeypatch.setattr(memory, "used", lambda: has[0])
    watch = memory.Watch(256 << 20)
    assert not watch.stuck()                                # begun at 102 MiB
    has[0] = 248 << 20                                      # a large check in its turn
    with pytest.raises(memory.Short):
        watch.need(78 << 20)                                # a new process could give 78 MiB, but not once more
    assert watch.refused == 0
    with pytest.raises(memory.Short):
        watch.need(58 << 20)                                # 102 + 32 + 58 + 64 MiB: the most of 256
    assert watch.refused == 58 << 20
    has[0] = 130 << 20                                      # at rest, as one that has served such checks
    assert not watch.stuck() and watch.refused == 0
    has[0] = 248 << 20
    with pytest.raises(memory.Short):
        watch.need(58 << 20)
    has[0] = 140 << 20                                      # at rest, as one that keeps what a crowd took
    assert watch.stuck()
    small = memory.Watch(192 << 20)
    has[0] = 102 << 20
    assert not small.stuck()
    has[0] = 180 << 20
    with pytest.raises(memory.Short):
        small.need(10 << 20)                                # 102 + 10 + 10 + 64 MiB fit in 192
    with pytest.raises(memory.Short):
        small.need(14 << 20)                                # 102 + 14 + 14 + 64 MiB do not
    assert small.refused == 10 << 20



def test_a_refusal_in_its_turn_counts_what_the_request_may_need_in_all(monkeypatch):
    """A check of 40 MiB was refused in matching, at a step that a new process could give, but it needed more after
    that. No process could match it, so each new one counted it and failed its health check (nineteenth review)."""
    has = [103 << 20]
    monkeypatch.setattr(memory, "used", lambda: has[0])
    watch = memory.Watch(300 << 20)
    assert not watch.stuck()                                # begun at 103 MiB
    has[0] = 220 << 20                                      # its turn begins, with its body of 40 MiB
    token = memory.BEFORE.set(memory.Since(40 << 20, lambda: 0))
    try:
        has[0] = 234 << 20                                  # what it parsed
        with pytest.raises(memory.Short):
            watch.need(16 << 20)                            # 103 + 32 + 70 + 64 fit in 300, not 103 + 32 + 120 + 64
    finally:
        memory.BEFORE.reset(token)
    assert watch.refused == 0
    has[0] = 150 << 20                                      # what the refused check left
    assert not watch.stuck()


def test_the_server_reads_its_lists_of_common_features_as_its_app_is_made(tmp_path):
    """Read at the first large check, they took some 12 MiB more for good, beyond the start that the watch counts from.
    A process that had served one rested 26 to 29 MiB higher, near KEPT (nineteenth review)."""
    from grantstamp.fingerprint import background
    background._array_of.cache_clear()
    create_app(Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True))
    assert background._array_of.cache_info().currsize == 4


def test_what_a_turn_began_with_counts_no_other_bodies(monkeypatch):
    """What the process had for all else as a turn began is less what the bodies held then, so that one that leaves
    meanwhile does not count as the request's (eighteenth review)."""
    has = [300 << 20]
    monkeypatch.setattr(memory, "used", lambda: has[0])
    since = memory.Since(40 << 20, lambda: 70 << 20)
    assert since.base == 260 << 20 and since.rest() == 190 << 20


def test_the_health_check_gives_free_memory_back_before_it_says_503(monkeypatch):
    """What is free but still counts as the process's goes back first, so a process that holds it is not started
    again for it."""
    has = [100 << 20]
    monkeypatch.setattr(memory, "used", lambda: has[0])
    monkeypatch.setattr(memory, "hand_back", lambda: has.__setitem__(0, 200 << 20))
    watch = memory.Watch(512 << 20)
    assert not watch.stuck()
    has[0] = 300 << 20                                      # 100 of it free
    watch.refused = 200 << 20
    assert not watch.stuck()                                # 200 + 200 + 64 fit, once it is given back
    has[0] = 300 << 20
    watch.refused = 200 << 20
    monkeypatch.setattr(memory, "hand_back", lambda: None)
    assert watch.stuck()                                    # 300 + 200 + 64 do not


def test_what_a_request_may_need_in_all_is_what_a_large_check_took_at_its_peak():
    """A check of 40 MiB took 2.6 times its body at its peak (eighteenth review), and one with its stamp 2.66
    (nineteenth). Counted as less, a refusal that no process could give made a small host start again and again."""
    assert memory.WHOLE >= 2.66


def test_a_turn_tells_the_watch_what_it_holds_and_what_other_bodies_hold(tmp_path, monkeypatch):
    """The watch asks a process at rest without what the request at work holds, and that request counts what the
    process took since its turn began, less other bodies: each needs its turn and the bodies wired in (eighteenth
    review)."""
    from grantstamp_server import app as app_module
    app, http, c = _registry(tmp_path)
    watch, bodies, seen = app.state.watch, app.state.bodies, []
    real = app_module.match

    def match(*a, **k):
        since = memory.BEFORE.get()
        bodies.held += 1000                                 # another body comes meanwhile
        seen.append((since, watch.working, since.at, since.others(), watch.bodies(), bodies.held))
        bodies.held -= 1000
        return real(*a, **k)
    monkeypatch.setattr(app_module, "match", match)
    body = json.dumps({"use": "analyze", "bundle": {"files": [FILE]}}).encode()
    assert http.post("/v1/check", content=body, headers={"content-type": "application/json"}).status_code == 200
    (since, working, at, others, held, now), = seen
    assert working is since and at == 0 and others == 1000 and held == now >= 1000   # its own body aside
    assert watch.working is None

