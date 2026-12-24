# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Alerts on their way to owners' webhooks (0.7.8, alerts.py): each is sent once, by a few threads, an owner's own in
order, at the address the owner has by then. An address that fails or takes its time keeps no other owner's waiting for
long, and none is lost when a server stops."""

import json
import threading
import time

import pytest

try:
    from grantstamp_server import alerts as alerts_module
    from grantstamp_server import app as app_module
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.db import Resting
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed (pip install -e ./server)", allow_module_level=True)

from fastapi.testclient import TestClient

from conftest import FakeVerifier
from grantstamp.client import Client
from grantstamp.crypto import generate_key, public_jwk

FILES = [{"path": "a", "kind": "code", "size": 5000, "sha256": "1" * 64, "chunks": {"s": 0, "h": ["0000000000001111"]}}]


def _app(tmp_path):
    return create_app(Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True,
                               require_identity=False), verifier=FakeVerifier())


class Hooks:
    """Webhooks of some owners, whose addresses answer as a test says."""

    def __init__(self, tmp_path, monkeypatch, *names):
        self.app = _app(tmp_path)
        self.store, self.sender = self.app.state.store, self.app.state.alerts
        self.sent, self.lock = [], threading.Lock()   # (address, the alert's id or number), in the order they went out
        self.answer = {}   # address -> what to call when an alert comes
        monkeypatch.setattr(app_module, "post_webhook", self.post)
        self.store.undelivered_alerts(0)   # the first read takes earlier alerts for sent, as releases before 0.3 did
        self.of = {}
        self.keys = {name: generate_key() for name in names}
        for name in names:
            self.of[name] = oid = self.store.create_owner(name, None, None, public_jwk(self.keys[name]))["id"]
            self.store.set_webhook(oid, f"https://{name}.example/x", "json")

    def post(self, url, payload, headers, dev=False):
        name = url.split("//")[1].split(".")[0]
        n = payload["alert"]["detail"].get("n")
        got = self.answer.get(name, lambda n: True)(n)
        with self.lock:
            self.sent.append((name, n))
        return got

    def make(self, name, count, kind="match", start=0):
        """Alerts with the numbers from start on, each made a second after the one before."""
        made = self.store.create_alerts((self.of[name], None, kind, {"n": start + i}) for i in range(count))
        self.store.db.executemany("UPDATE alerts SET ts = ? WHERE id = ?",
                                  [(a["ts"] - count + i, a["id"]) for i, a in enumerate(made)])

    def waiting(self):
        return len(self.store.undelivered_alerts(0, 10_000))


def test_the_sweeps_alerts_go_out_by_a_few_threads(tmp_path, monkeypatch):
    """The sweep gave each alert a thread of its own. Now a few threads send them, one address each, so that an owner's
    come in order. One that fails stops no other."""
    w = Hooks(tmp_path, monkeypatch, *(f"o{i}" for i in range(25)))
    busy, most = [0], [0]

    def slowly(n):
        with w.lock:
            busy[0] += 1
            most[0] = max(most[0], busy[0])
        time.sleep(0.01)
        with w.lock:
            busy[0] -= 1
        if n == 3:
            raise RuntimeError("this one failed")
        return True
    w.answer = {name: slowly for name in w.of}
    for name in w.of:
        w.make(name, 6)
    w.sender.sweep()
    assert w.sender.idle() and 1 < most[0] <= alerts_module.THREADS and w.waiting() == 0
    for name in w.of:
        assert [i for of, i in w.sent if of == name] == [0, 1, 2, 4, 5]   # the third raised, and was tried once


def test_an_alert_is_sent_once_whoever_takes_it(tmp_path, monkeypatch):
    """Two servers on one database, as during a deploy, both find what waits. Only one of them takes each."""
    w = Hooks(tmp_path, monkeypatch, "one", "two")
    other = alerts_module.Sender(w.store, w.sender.send)
    for name in ("one", "two"):
        w.make(name, 60)
    for sender in (w.sender, other):
        sender.sweep()
    assert w.sender.idle() and other.idle()
    assert sorted(w.sent) == [(name, i) for name in ("one", "two") for i in range(60)] and w.waiting() == 0


def test_alerts_that_a_stop_leaves_waiting_go_out_after_the_start(tmp_path, monkeypatch):
    """An alert counts as sent from when a thread takes it, a few at a time, not from when the sweep finds it. So a
    server that stops with alerts waiting loses none of them, and no alert goes out twice."""
    w = Hooks(tmp_path, monkeypatch, "slow")
    first, go = threading.Event(), threading.Event()
    w.answer["slow"] = lambda n: first.set() or go.wait(20)
    none = w.store.create_owner("None", None, None, public_jwk(generate_key()))["id"]   # with no webhook
    w.make("slow", 20)
    w.store.create_alerts([(none, None, "key-contested", {})])
    w.sender.sweep()
    assert first.wait(20) and w.waiting() == 19   # one is taken, and the one with nowhere to go waits for nothing
    w.sender.sweep()   # finds the others waiting here, and brings none a second time
    while w.sender.threads > 1:   # the one that waits for the slow address
        time.sleep(0.01)
    assert len(w.sender.here) == 20 and [len(line.parts[2]) for line in w.sender.lines.values()] == [19]
    w.sender.stopped = True   # the server stops
    go.set()
    assert w.sender.idle() and [i for _of, i in w.sent] == [0] and w.waiting() == 19
    again = alerts_module.Sender(w.store, w.sender.send)
    again.sweep()
    assert again.idle() and [i for _of, i in w.sent] == list(range(20)) and w.waiting() == 0


def test_a_stop_gives_back_what_a_thread_had_taken(tmp_path, monkeypatch):
    w = Hooks(tmp_path, monkeypatch, "quick")
    w.answer["quick"] = lambda n: w.sender.__setattr__("stopped", n >= 4) or True   # the fifth is the last
    w.make("quick", 20)
    w.sender.sweep()   # it takes one, then two, then four
    assert w.sender.idle() and len(w.sent) == 5 and w.waiting() == 15


def test_a_slow_or_dead_address_keeps_no_other_owner_waiting(tmp_path, monkeypatch):
    """One address that takes its time, with very many alerts, held up every other owner's for as long. Now each owner
    has its turn, and an address that fails twice in a row rests, with its alerts kept for later."""
    monkeypatch.setattr(alerts_module, "THREADS", 2)
    monkeypatch.setattr(alerts_module, "TURN", 0.05)
    w = Hooks(tmp_path, monkeypatch, "slow", "dead", "quick", "other")
    w.answer["slow"] = lambda n: time.sleep(0.02) or True
    w.answer["dead"] = lambda n: False
    for name, n in (("slow", 100), ("dead", 50), ("quick", 3), ("other", 1)):
        w.make(name, n)
    w.sender.sweep()
    assert w.sender.idle()
    done = [of for of, _i in w.sent]
    assert max(done.index("other"), len(done) - 1 - done[::-1].index("quick")) < 20   # while the slow one had 80 left
    assert done.count("slow") == 100 and done.count("dead") == alerts_module.FAILURES and w.waiting() == 48
    w.sender.sweep()   # the dead one rests
    assert w.sender.idle() and w.waiting() == 48 and len(w.sent) == 106
    w.answer["dead"] = lambda n: True
    w.sender.rest.clear()   # ten minutes later
    w.sender.sweep()
    assert w.sender.idle() and w.waiting() == 0 and [i for of, i in w.sent if of == "dead"] == list(range(50))


def test_an_alert_about_a_case_goes_before_thousands_about_checks(tmp_path, monkeypatch):
    """The sweep took the oldest 200 alerts a minute, whoever they were for. One check can make a thousand."""
    monkeypatch.setattr(alerts_module, "WAITING", 5)
    w = Hooks(tmp_path, monkeypatch, "popular", "other")
    w.make("popular", 1500)
    w.make("popular", 1, "notice", 5000)
    w.make("other", 1, "recovery-approved", 6000)
    w.make("other", 1, "match", 7000)
    none = w.store.create_owner("None", None, None, public_jwk(generate_key()))["id"]
    w.store.create_alerts((none, None, "match", {}) for _ in range(300))   # with no webhook: they hold up no one
    w.sender.sweep()
    assert w.sender.idle()
    assert set(w.sent) == {("popular", 5000), ("other", 6000), ("popular", 0), ("other", 7000), ("popular", 1)}


def test_a_request_hands_its_alerts_over_and_the_sweep_brings_the_rest(tmp_path, monkeypatch):
    app = _app(tmp_path)
    store, sender = app.state.store, app.state.alerts
    sent: list = []
    monkeypatch.setattr(app_module, "post_webhook", lambda url, payload, headers, dev=False: sent.append(payload))
    monkeypatch.setattr(alerts_module, "WAITING", 2)
    with TestClient(app) as http:
        c = Client("http://testserver", generate_key(), http=http, solve_pow=True)
        oid = c.create_owner("First", "x@first.example", "https://first.example")["owner"]["id"]
        c.set_webhook(oid, "https://hooks.example/x", "json")
        for i in range(5):
            c.register({"files": FILES}, title=f"t{i}", version="1")
        app.state.cache["sweep"] = (time.monotonic(), [])   # no sweep for a minute
        body = json.dumps({"bundle": {"files": FILES}, "use": "analyze"})
        assert http.post("/v1/check", content=body).json()["matches_total"] == 5
        assert sender.idle() and len(sent) == 2 and len(store.undelivered_alerts(0)) == 3
        monkeypatch.setattr(alerts_module, "WAITING", 100)
        app.state.sweep()
        assert sender.idle() and len(sent) == 5 and store.undelivered_alerts(0) == []


def test_an_alert_goes_to_the_address_that_its_owner_has_by_then(tmp_path, monkeypatch):
    """Alerts that waited in memory went to the address that was read when they came, minutes before."""
    monkeypatch.setattr(alerts_module, "FRESH", 0.0)
    monkeypatch.setattr(alerts_module, "TURN", 0.01)
    w = Hooks(tmp_path, monkeypatch, "old")
    first, go = threading.Event(), threading.Event()
    w.answer["old"] = lambda n: first.set() or go.wait(20)
    w.make("old", 5)
    w.sender.sweep()
    assert first.wait(20)
    w.store.set_webhook(w.of["old"], "https://new.example/x", "json")
    time.sleep(0.03)   # its turn is over
    go.set()
    assert w.sender.idle() and w.sent == [("old", 0), *(("new", i) for i in range(1, 5))]
    # and one whose address is gone gets none of the others
    first.clear(), go.clear()
    w.answer["new"] = w.answer["old"]
    w.make("old", 5, start=5)
    w.sender.sweep()
    assert first.wait(20)
    w.store.set_webhook(w.of["old"], None, "json")
    time.sleep(0.03)
    go.set()
    assert w.sender.idle() and w.sent[5:] == [("new", 5)] and w.sender.here == set() and w.waiting() == 4
    w.sender.sweep()
    assert w.sender.idle() and w.waiting() == 0 and len(w.sent) == 6   # they wait for nothing


def test_an_address_rests_and_its_owner_can_name_another(tmp_path, monkeypatch):
    """What rests is the address, for every owner that names it. An owner that names one that works waits no longer."""
    w = Hooks(tmp_path, monkeypatch, "dead", "same")
    w.store.set_webhook(w.of["same"], "https://dead.example/x", "json")
    w.answer["dead"] = lambda n: False
    w.make("dead", 4)
    w.sender.sweep()
    assert w.sender.idle() and w.sent == [("dead", 0), ("dead", 1)] and w.waiting() == 2
    w.make("same", 3)
    w.sender.sweep()
    assert w.sender.idle() and len(w.sent) == 2 and w.waiting() == 5
    asked, real = [], w.store.undelivered_alerts
    monkeypatch.setattr(w.store, "undelivered_alerts", lambda *a: asked.extend([sorted(x) for x in a[2:]]) or real(*a))
    w.sender.sweep()   # not read again, while what they wait for is not over
    assert w.sender.idle() and asked == [sorted((w.of["dead"], w.of["same"]))] and w.waiting() == 5
    monkeypatch.setattr(app_module, "check_url", lambda url, **kw: url)   # it looks the name up
    owner = Client("http://testserver", w.keys["dead"], http=TestClient(w.app))
    assert owner.set_webhook(w.of["dead"], "https://works.example/x")["webhook"] == "https://works.example/x"
    w.sender.sweep()
    assert w.sender.idle() and w.sent[2:] == [("works", 2), ("works", 3)] and w.waiting() == 3


def test_owners_whose_address_rests_take_no_other_owners_place(tmp_path, monkeypatch):
    """The sweep brings so many alerts at once, the first of each owner first. Those of owners whose address rests are
    left out, so that the places go to others (tenth review of 0.7.8)."""
    monkeypatch.setattr(alerts_module, "WAITING", 6)
    monkeypatch.setattr(alerts_module, "THREADS", 1)
    names = [f"dead{i}" for i in range(12)]
    w = Hooks(tmp_path, monkeypatch, *names, "victim")
    for n in names:
        w.store.set_webhook(w.of[n], "https://dead.example/x", "json")
        w.make(n, 2)
    w.answer["dead"] = lambda n: False
    w.make("victim", 1, start=7000)
    w.store.db.execute("UPDATE alerts SET ts = ts + 60 WHERE owner_id = ?", (w.of["victim"],))
    for _ in range(3):
        w.sender.sweep()
        assert w.sender.idle()
    assert w.sent == [("dead", 0), ("dead", 0), ("victim", 7000)]


def test_a_thread_that_cannot_start_is_no_thread(tmp_path, monkeypatch):
    """It must not count. After as many as may run, no other would start."""
    w = Hooks(tmp_path, monkeypatch, "one")
    real, full = threading.Thread.start, [True]

    def start(thread):
        if full[0] and thread.name == "grantstamp-alerts":
            raise RuntimeError("can't start new thread")
        real(thread)
    monkeypatch.setattr(threading.Thread, "start", start)
    w.make("one", 1)
    for _ in range(20):
        w.sender.sweep()
    assert w.sender.threads == 0 and w.sent == []
    full[0] = False
    w.sender.sweep()
    assert w.sender.idle() and w.sent == [("one", 0)]


def test_an_alert_taken_as_the_connection_is_lost_is_sent_later(tmp_path, monkeypatch):
    """On Postgres one statement took them. When its answer was lost, it ran again on a new connection, found them
    taken, and nobody sent them (tenth review of 0.7.8)."""
    w = Hooks(tmp_path, monkeypatch, "one")
    w.make("one", 3)
    db, seen = w.store.db, []
    real = db.query

    def query(sql, *a, **k):
        if "sent IS NULL AND id IN" in sql and not seen:
            seen.append(db._in_tx)
            real(sql, *a, **k)
            raise OSError("the connection is lost")
        return real(sql, *a, **k)
    monkeypatch.setattr(db, "query", query)
    w.sender.sweep()
    assert w.sender.idle() and seen == [True] and w.waiting() == 3 and w.sent == []
    w.sender.sweep()
    assert w.sender.idle() and [i for _n, i in w.sent] == [0, 1, 2] and w.waiting() == 0


def test_an_address_that_fails_again_and_again_rests_however_few_alerts_come(tmp_path, monkeypatch):
    """Its failures counted within one turn alone. An address that got one alert at a time never rested."""
    w = Hooks(tmp_path, monkeypatch, "dead")
    ok = [False, True, False, False]   # one that works in between counts from the start again
    w.answer["dead"] = lambda n: ok[n]
    for n in range(4):
        w.make("dead", 1, start=n)
        w.sender.sweep()
        assert w.sender.idle() and len(w.sent) == n + 1
    w.make("dead", 1, start=4)
    w.sender.sweep()
    assert w.sender.idle() and len(w.sent) == 4 and w.waiting() == 1
    monkeypatch.setattr(alerts_module.time, "monotonic", lambda real=time.monotonic: real() + alerts_module.REST + 1)
    ok.append(True)
    w.sender.sweep()   # it has rested
    assert w.sender.idle() and len(w.sent) == 5 and w.waiting() == 0


def test_addresses_that_failed_once_are_not_remembered_without_end(tmp_path, monkeypatch):
    monkeypatch.setattr(alerts_module, "FAILED", 2)
    names = ("one", "two", "three", "four")
    w = Hooks(tmp_path, monkeypatch, *names)
    for name in names:
        w.answer[name] = lambda n: False
        w.make(name, 1)
        w.sender.sweep()
        assert w.sender.idle()
    assert list(w.sender.failed.values()) == [1, 1]
    w.make("four", 1, start=1)                          # the last ones are still known
    w.sender.sweep()
    assert w.sender.idle() and len(w.sender.rest) == 1 and len(w.sender.failed) == 1


def test_an_alert_about_a_case_goes_before_those_about_checks_that_wait_in_memory(tmp_path, monkeypatch):
    w = Hooks(tmp_path, monkeypatch, "popular")
    first, go = threading.Event(), threading.Event()
    w.answer["popular"] = lambda n: first.set() or go.wait(20)
    w.make("popular", 8)
    w.sender.sweep()
    assert first.wait(20)
    w.make("popular", 2, "dispute", 100)
    w.sender.sweep()
    while w.sender.threads > 1:   # both are in the line
        time.sleep(0.01)
    go.set()
    assert w.sender.idle() and [n for _of, n in w.sent] == [0, 100, 101, *range(1, 8)]


def test_what_was_decided_goes_before_what_others_did(tmp_path, monkeypatch):
    """A notice must be answered in some days. No number of other owners' uploads or cases comes before it, neither in
    the sweep nor in memory."""
    monkeypatch.setattr(alerts_module, "WAITING", 3)
    w = Hooks(tmp_path, monkeypatch, "one", "two")
    w.make("one", 20, "co-owner")
    w.make("one", 1, "notice", 100)
    w.make("two", 5, "match")
    w.sender.sweep()
    # each owner has a thread of its own, so which of the two is served first is open
    assert w.sender.idle() and [n for name, n in w.sent if name == "one"][0] == 100
    assert {n for name, n in w.sent if name == "two"} == {0}
    line = alerts_module.Line()
    for n, kind in enumerate(("match", "co-owner", "probing", "dispute", "lapsed", "decided")):
        line.add({"id": n, "kind": kind}, None)
    assert list(line.take(2)) == [4, 5] and list(line.take(9)) == [1, 3, 0, 2] and line.take(1) == {}


def test_more_are_taken_at_once_from_an_address_that_answers_quickly(tmp_path, monkeypatch):
    """What a server that is killed had taken is lost, so a slow address has one at a time in its hands."""
    w = Hooks(tmp_path, monkeypatch, "one")
    taken, real = [], w.store.take_alerts
    monkeypatch.setattr(w.store, "take_alerts", lambda ids: taken.append(len(ids)) or real(ids))
    w.make("one", 24)
    w.sender.sweep()
    assert w.sender.idle() and taken == [1, 2, 4, 8, 8, 1]
    taken.clear()
    monkeypatch.setattr(alerts_module, "QUICK", 0.0)
    w.make("one", 3, start=24)
    w.sender.sweep()
    assert w.sender.idle() and taken == [1, 1, 1] and len(w.sent) == 27


def test_alerts_taken_while_the_database_goes_to_rest_wait_again(tmp_path, monkeypatch):
    """What an address that failed leaves is given back. Refused then, it counted as sent, and nobody ever got it."""
    w = Hooks(tmp_path, monkeypatch, "dead")
    w.answer["dead"] = lambda n: n < 3   # it answers three, taken by one and by two, and then fails
    real, rests = w.store.give_back_alerts, [True]

    def give_back(ids):
        if rests[0]:
            raise Resting(0)
        real(ids)
    monkeypatch.setattr(w.store, "give_back_alerts", give_back)
    w.make("dead", 9)
    w.sender.sweep()
    assert w.sender.idle() and len(w.sent) == 5 and len(w.sender.owed) == 2 and w.waiting() == 2
    rests[0] = False
    w.sender.sweep()
    assert w.sender.idle() and w.sender.owed == [] and w.waiting() == 4 and len(w.sent) == 5


def test_alerts_whose_owners_are_not_known_yet_wait_while_the_database_rests(tmp_path, monkeypatch, caplog):
    """A free database's quota can end between two statements. That is no error, and the next sweep brings them."""
    w = Hooks(tmp_path, monkeypatch, "one")
    real, rests = w.store.webhooks_of, [True]

    def webhooks_of(oids):
        if rests[0]:
            raise Resting(0)
        return real(oids)
    monkeypatch.setattr(w.store, "webhooks_of", webhooks_of)
    w.make("one", 3)
    w.sender.sweep()
    assert w.sender.idle() and w.sent == [] and w.waiting() == 3 and not w.sender.here
    assert not [r for r in caplog.records if r.levelname == "ERROR"]
    rests[0] = False
    w.sender.sweep()
    assert w.sender.idle() and w.sent == [("one", n) for n in range(3)]


def test_an_owner_with_many_alerts_waits_for_its_next_turn(tmp_path, monkeypatch):
    """One thread, and two owners whose addresses take longer than a turn to answer. Neither waits for all of the
    other's."""
    monkeypatch.setattr(alerts_module, "THREADS", 1)
    monkeypatch.setattr(alerts_module, "TURN", 0.05)
    w = Hooks(tmp_path, monkeypatch, "one", "two")
    w.answer = dict.fromkeys(w.of, lambda n: time.sleep(0.08) or True)
    for name in w.of:
        w.make(name, 3)
    w.sender.sweep()
    assert w.sender.idle() and [n for _of, n in w.sent] == [0, 0, 1, 1, 2, 2]


def test_an_alert_with_nowhere_to_go_waits_for_the_next_sweep_alone(tmp_path, monkeypatch):
    """Its owner reads it with the registry's API. So a request that made it writes nothing more about it, and the sweep
    passes over all of them at once."""
    w = Hooks(tmp_path, monkeypatch, "one")
    none = w.store.create_owner("None", None, None, public_jwk(generate_key()))["id"]
    w.sender.add(w.store.create_alerts((none, None, "match", {}) for _ in range(3)))
    assert w.sender.idle() and w.waiting() == 3 and not w.sender.here and not w.sender.lines
    w.sender.sweep()
    assert w.sender.idle() and w.waiting() == 0 and w.sent == [] and len(w.store.alerts_for(none)[0]) == 3


def test_an_alert_that_waited_two_days_is_not_sent(tmp_path, monkeypatch):
    w = Hooks(tmp_path, monkeypatch, "one")
    w.make("one", 2)
    w.store.db.execute("UPDATE alerts SET ts = ts - ? WHERE detail LIKE '%0%'", (alerts_module.OLDEST + 60,))
    w.sender.sweep()
    assert w.sender.idle() and w.sent == [("one", 1)] and w.waiting() == 1


def test_a_server_that_stops_waits_for_what_is_being_sent_and_gives_the_rest_back(tmp_path, monkeypatch):
    """The web server ends the process by a signal, so nothing that Python runs at its exit ever ran."""
    w = Hooks(tmp_path, monkeypatch, "slow")
    first = threading.Event()
    w.answer["slow"] = lambda n: n < 3 or first.set() or time.sleep(0.3) or True
    with TestClient(w.app):
        w.make("slow", 12)
        w.sender.sweep()
        assert first.wait(20)       # the fourth is being sent, and three more were taken with it
    assert w.sender.stopped and w.sender.threads == 0 and len(w.sent) == 4 and w.waiting() == 8
    with TestClient(w.app):         # the same app starts again
        w.sender.sweep()
        assert w.sender.idle()
    assert [n for _of, n in w.sent] == list(range(12)) and w.waiting() == 0


def test_the_owner_hears_of_a_new_case_at_once(tmp_path, monkeypatch):
    w = Hooks(tmp_path, monkeypatch)
    with TestClient(w.app) as http:
        c = Client("http://testserver", generate_key(), http=http)
        oid = c.create_owner("First")["owner"]["id"]
        c.set_webhook(oid, "https://first.example/x", "json")
        sid = c.register({"files": FILES}, title="t")["stamp"]["id"]
        w.app.state.cache["sweep"] = (time.monotonic(), [])   # no sweep for a minute
        Client("http://testserver", http=http).dispute(sid, "C", "c@x.example", "mine")
        assert w.sender.idle() and w.sent == [("first", None)] and w.waiting() == 0
