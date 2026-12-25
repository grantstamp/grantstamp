# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The wake budget: a free database that sleeps when idle must not be kept awake into a month without service.

The registry counts its database's awake time itself (wake.py). These tests check that count against a separate
model of the database, which knows only when each use began and ended, and sleeps 5 minutes after the last one,
as Neon's free plan does."""

import calendar
import heapq
import json
import math

import pytest

from conftest import sqlite_only
from grantstamp_server.db import Resting
from grantstamp_server.wake import DAY, Budget, WakeMeter, gate, share_today, ticks_left_today

T0 = calendar.timegm((2026, 11, 1, 0, 0, 0))     # midnight UTC, the first day of a 30-day month
B = Budget()                                       # 75 CU-hours a month at 0.25 CU: 300 hours awake
PER_DAY = B.month_seconds / 30                     # 10 hours awake a day
NEON_IDLE = 300                                    # Neon's free plan sleeps 5 minutes after the last use


def awake(uses, idle=NEON_IDLE, since=-math.inf, until=math.inf):
    """How long the database was awake between ``since`` and ``until``, from when each use began and ended, and
    nothing else: from a use's start until ``idle`` seconds after the last use ends."""
    total, start, end = 0.0, None, None
    for a, b in sorted(uses):
        if end is not None and a <= end:
            end = max(end, b + idle)
            continue
        if end is not None:
            total += max(0.0, min(end, until) - max(start, since))
        start, end = a, b + idle
    if end is not None:
        total += max(0.0, min(end, until) - max(start, since))
    return total


# ---------------------------------------------------------------- the meter
def test_each_use_keeps_the_database_awake_until_the_idle_time_after_it_ends():
    m = WakeMeter(300)
    for t in (0, 100, 1000):
        m.used(T0 + t)
    assert m.day_seconds == m.month_seconds == 300 + 100 + 300
    assert m.awake_until == T0 + 1300
    m.used(T0 + 1250)                              # a use that runs from 1250 to 1900, longer than the idle time
    m.used(T0 + 1900, began=T0 + 1250)
    uses = [(T0, T0), (T0 + 100, T0 + 100), (T0 + 1000, T0 + 1000), (T0 + 1250, T0 + 1900)]
    assert m.day_seconds == awake(uses) == 400 + 1200 and m.awake_until == T0 + 2200


def test_a_new_day_and_a_new_month_start_new_counts():
    m = WakeMeter(300)
    m.used(T0 + 10)
    m.used(T0 + DAY + 10)                          # the second day
    assert (m.day_seconds, m.month_seconds, m.before_today) == (300, 600, 300)
    m.used(calendar.timegm((2026, 12, 1, 0, 0, 5)))   # the next month
    assert (m.month, m.day_seconds, m.month_seconds, m.before_today) == ("2026-12", 300, 300, 0)


def test_a_restart_takes_up_this_months_counts_only():
    m = WakeMeter(300)
    m.used(T0 + DAY + 10)
    saved = json.dumps(m.state())
    again = WakeMeter(300)
    assert again.restore(saved, T0 + DAY + 20) is True
    assert (again.day_seconds, again.month_seconds) == (300, 300)
    later = WakeMeter(300)
    later.restore(saved, T0 + 2 * DAY)              # the next day: what is saved counts as before today
    assert (later.day_seconds, later.month_seconds, later.before_today) == (0, 300, 300)
    for junk in (json.dumps({**m.state(), "month": "2026-10"}), "not json", None, "[]",
                 json.dumps({**m.state(), "day_seconds": -5}), json.dumps({**m.state(), "month_seconds": "NaN"}),
                 json.dumps({**m.state(), "before_today": float("inf")})):
        fresh = WakeMeter(300)
        assert fresh.restore(junk, T0 + DAY + 20) is False, junk
        assert fresh.month_seconds == 0, junk
    ahead = WakeMeter(300)                          # a saved wake far in the future is not believed
    ahead.restore(json.dumps({**m.state(), "awake_until": T0 + 30 * DAY}), T0 + DAY + 20)
    assert ahead.awake_until == T0 + DAY + 20 + 300


def test_with_nothing_saved_a_start_assumes_the_month_so_far_used_its_even_share():
    noon = T0 + 15 * DAY + DAY // 2                 # noon on the 16th
    m = WakeMeter(B.idle)
    assert m.restore(None, noon) is False
    m.assume_on_track(B, noon)
    assert (m.before_today, m.day_seconds) == (15 * PER_DAY, PER_DAY / 2)
    assert m.month_seconds == m.before_today + m.day_seconds
    assert share_today(m, B, noon) == PER_DAY       # so what is left is spent evenly
    assert gate(m, B, noon) is None                 # and the registry does not rest for it


def test_ticks_and_shares():
    assert ticks_left_today(T0, 1800) == 48
    assert ticks_left_today(T0 + 1, 1800) == 47
    assert ticks_left_today(T0 + DAY - 60, 1800) == 0
    m = WakeMeter(B.idle)
    assert share_today(m, B, T0) == PER_DAY == 10 * 3600         # 10 hours on the first day
    m.before_today = 250 * 3600                                  # 250 hours already spent
    assert share_today(m, B, T0 + 29 * DAY) == 50 * 3600         # the last day gets the rest


def test_an_ordinary_day_never_rests():
    m = WakeMeter(B.idle)
    jobs = [T0 + tick * 1800 + s for tick in range(48) for s in (15, 60, 150)]   # the jobs, every half hour
    checks = [T0 + h * 3600 + 1234 for h in range(8, 20)]                     # someone checking files hourly
    for t in sorted(jobs + checks):
        assert gate(m, B, t) is None, t - T0
        m.used(t)
    assert m.day_seconds < PER_DAY


def test_while_resting_new_requests_wait_for_the_next_tick_and_one_let_in_may_finish():
    m = WakeMeter(B.idle)
    ten = T0 + 10 * 3600
    m.used(ten)
    m.day_seconds = 20 * 3600                                    # far past the day's share
    assert gate(m, B, ten + 20 * 60) == ten + 30 * 60            # 10:20: opens at 10:30
    assert gate(m, B, ten + 30 * 60 + 170) is None               # 10:32:50: the jobs' window
    assert gate(m, B, ten + 30 * 60 + 190) == ten + 3600         # 10:33:10: a new request waits for 11:00
    assert gate(m, B, ten + 30 * 60 + 190, late=B.grace) is None   # one let in may still begin to use it
    assert gate(m, B, ten + 30 * 60 + 215, late=B.grace) == ten + 3600   # but not after the grace


# ---------------------------------------------------------------- a month of requests, simulated
class Simulated:
    """The registry's side, as app.py does it: the gate lets requests in, the database layer asks again before
    each use unless the request has begun to use the database, and each use is counted as it starts and ends.
    Every use is also kept apart from the meter, for the model of the database."""

    def __init__(self, budget=B):
        self.b, self.m, self.uses = budget, WakeMeter(budget.idle), []
        self.turned_away, self.refused, self.done = [], [], []

    def run(self, requests):
        """``requests``: (arrival, [(seconds after arrival, how long) for each use], name)."""
        events = [(t, 0, i, -1, 0.0) for i, (t, _, _) in enumerate(requests)]
        heapq.heapify(events)
        begun: dict[int, bool] = {}
        left: dict[int, int] = {}
        while events:
            t, kind, i, k, began = heapq.heappop(events)
            _, plan, name = requests[i]
            if kind == 0:                                        # it arrives
                if gate(self.m, self.b, t) is not None:
                    self.turned_away.append(name)
                    continue
                begun[i], left[i] = False, len(plan)
                for k2, (after, _) in enumerate(plan):
                    heapq.heappush(events, (t + after, 2, i, k2, 0.0))
            elif kind == 2:                                      # a use starts
                if i not in begun:
                    continue                                     # refused before
                if not begun[i] and gate(self.m, self.b, t, late=self.b.grace) is not None:
                    self.refused.append(name)
                    del begun[i]
                    continue
                begun[i] = True
                self.m.used(t)
                end = t + plan[k][1]
                self.uses.append((t, end))
                heapq.heappush(events, (end, 1, i, k, t))
            else:                                                # a use ends
                self.m.used(t, began)
                left[i] -= 1
                if left[i] == 0:
                    self.done.append(name)
        return self


def requests_for(days, every=120):
    out = []
    for day in range(days):
        base = T0 + day * DAY
        for tick in range(48):
            t = base + tick * 1800
            out += [(t + s, [(0, 3)], "job") for s in (15, 40, 60, 150)]                     # the project's jobs
            out.append((t + 175, [(0, 1), (20, 1), (45, 1)], "long"))   # let in at the end of a window, goes on
        out += [(t, [(0, 1)], "flood") for t in range(base + 7, base + DAY, every)]          # lands on every tick
        out += [(t, [(600, 1)], "slow") for t in range(base + 170, base + DAY, 600)]          # waits 10 minutes
        out.append((base + 3600 + 400, [(0, 900)], "heavy"))            # one use that runs for 15 minutes
    return out


def test_a_days_flood_is_held_to_the_days_share():
    sim = Simulated().run(requests_for(1))
    neon = awake(sim.uses)
    assert "job" not in sim.turned_away + sim.refused             # the jobs are never turned away
    assert "slow" in sim.refused and "flood" in sim.turned_away and "heavy" in sim.done
    assert sim.done.count("long") == 48 - sim.turned_away.count("long")   # nothing let in is cut off
    assert sim.m.day_seconds >= neon                              # the meter never counts less than the database
    assert 0.8 * PER_DAY <= neon <= PER_DAY                       # within the share, and not shut for nothing


def test_a_month_long_flood_stays_within_the_budget_and_the_jobs_still_run():
    sim = Simulated().run(requests_for(30))
    neon = awake(sim.uses)
    assert "job" not in sim.turned_away + sim.refused
    assert sim.m.month_seconds >= neon
    assert 0.8 * B.month_seconds <= neon <= B.month_seconds
    for day in range(30):                                         # and no day takes much more than its share
        assert awake(sim.uses, since=T0 + day * DAY, until=T0 + (day + 1) * DAY) <= PER_DAY + 1800, day


def test_a_day_whose_share_is_only_what_the_windows_need_rests_all_day_and_stays_within_it():
    """What is kept back for each tick covers its window, the grace after it and the idle time after that."""
    last = T0 + 29 * DAY                                         # the last day of the month
    window = B.open + B.grace + B.idle
    sim = Simulated()
    sim.m.used(last - DAY)
    sim.m.month_seconds = B.month_seconds - 48 * window           # all but what today's 48 windows need
    sim.m._roll(last)
    assert share_today(sim.m, B, last) == 48 * window
    requests = [(t, [(0, 1)], "flood") for t in range(last + 7, last + DAY, 120)]
    requests += [(last + k * 1800 + B.open - 1, [(0, 1), (B.grace, 1)], "edge") for k in range(48)]
    sim.run(requests)
    assert sim.turned_away.count("flood") > 600                   # almost nothing outside the windows
    assert "edge" not in sim.turned_away + sim.refused            # and every window was open to its end
    assert sim.m.day_seconds <= 48 * window


def test_the_model_of_the_database_catches_a_meter_that_misses_the_end_of_a_use():
    sim = Simulated()
    used = sim.m.used
    sim.m.used = lambda t, began=None: used(t) if began is None else None
    sim.run(requests_for(1))
    assert sim.m.day_seconds < awake(sim.uses, idle=B.idle)


# ---------------------------------------------------------------- the registry, while it rests
def _resting(registry, monkeypatch, at):
    """Make the registry behave like one on Neon whose share for today is spent, at the given time of day."""
    app = registry["app"]
    day = T0 + 4 * DAY                                           # the fifth day of the month, at a fixed clock
    monkeypatch.setattr(app.state, "database_sleeps", True)
    monkeypatch.setattr(app.state, "clock", lambda: day + at)
    app.state.wake.used(day + at)
    app.state.wake.day_seconds = 20 * 3600
    app.state.cache.pop("work", None)                            # no real work in the last minute
    return app, day


def test_while_resting_the_api_says_when_it_opens_and_pages_still_work(registry, monkeypatch):
    app, day = _resting(registry, monkeypatch, 10 * 3600 + 20 * 60)
    http = registry["http"]
    reads = []
    monkeypatch.setattr(app.state.store.db, "query", lambda *a, **k: reads.append(a[0]) or [])
    r = http.get("/v1/log/head", headers={"origin": "https://grantstamp.io"})
    assert r.status_code == 503 and r.headers["Retry-After"] == "600"
    assert "opens again at 10:30 UTC" in r.json()["detail"] and r.json()["resting"]["until"] == day + 37800
    assert r.headers["access-control-allow-origin"] == "*"       # a browser can read it
    assert "retry-after" in r.headers["access-control-expose-headers"]
    assert http.head("/v1/log/head").status_code == 503
    assert http.post("/v1/check", json={}).status_code == 503
    assert http.get("/map/latest.json").status_code == 404      # not held back since 0.7: this registry has no map
    page = http.get("/s/gs_abc")                                 # a stamp link, opened by a person
    assert page.status_code == 503 and page.headers["content-type"].startswith("text/html")
    assert "opens again at 10:30 UTC" in page.text
    badge = http.get("/s/gs_abc/badge.svg")                      # a badge in someone's page
    assert badge.status_code == 503 and badge.headers["content-type"].startswith("image/svg+xml")
    assert "resting until 10:30 UTC" in badge.text
    for path in ("/healthz", "/", "/robots.txt", "/assets/style.css"):
        assert http.get(path).status_code == 200, path
    status = http.get("/v1/status").json()                       # from the snapshot, saying it rests
    assert status["resting"] == {"until": day + 37800} and status["database"]["ok"]
    assert http.get("/v1/stats").status_code == 200
    for name in ("status", "status:swept", "stats", "stats:swept"):   # even a snapshot hours old
        if name in app.state.cache:
            made, value = app.state.cache[name]
            app.state.cache[name] = (made - 4 * 3600, value)
    assert http.get("/v1/status").status_code == http.get("/v1/stats").status_code == 200
    assert reads == []


def test_while_resting_a_check_through_hosts_still_gets_tokens_and_the_newest_map(tmp_path, monkeypatch, builds):
    """0.7: the token service and /map/latest.json answer from memory. So they neither wait for the database nor
    wake it, and a check through hosts works while the registry rests."""
    from fastapi.testclient import TestClient

    from conftest import FakeVerifier, make_client
    from grantstamp.crypto import generate_key
    from grantstamp.fingerprint import REF_CAP, Options, fingerprint
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.nodemap import epoch_of

    app = create_app(Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True,
                              require_identity=False, map_enabled=True, map_dir=str(tmp_path / "maps")),
                     verifier=FakeVerifier())
    http = TestClient(app)
    owner = make_client({"http": http}, generate_key())
    owner.create_owner("Starfall Studio", "legal@starfall.example", None)
    owner.register(fingerprint(builds["release"], Options(cap=REF_CAP)), title="Starfall Courier",
                   policy={"preset": "standard"})
    agent = make_client({"http": http}, generate_key())
    agent.create_agent("Prober")
    known_key = generate_key()
    known = make_client({"http": http}, known_key)
    known.create_agent("Known prober")
    made = app.state.maps.refresh(force=True)
    known._request("POST", "/v1/tokens", {"epoch": epoch_of(), "exact": ["ef" * 32]}, sign=True)   # its key, kept
    _resting({"app": app}, monkeypatch, 10 * 3600 + 20 * 60)
    db = app.state.store.db
    monkeypatch.setattr(db, "may_use", app.state.may_use)        # a use of the database now raises, as on Neon
    reads: list[str] = []
    real = db.query
    monkeypatch.setattr(db, "query", lambda *a, **k: reads.append(a[0]) or real(*a, **k))
    assert http.get("/v1/log/head").status_code == 503             # the API rests
    latest = http.get("/map/latest.json")
    assert latest.status_code == 200 and latest.json()["generation"] == made["generation"]
    r = http.post("/v1/tokens", json={"epoch": epoch_of(), "exact": ["ab" * 32]})
    assert r.status_code == 200 and r.json()["generation"] == made["generation"] and len(r.json()["tokens"]["exact"]) == 1
    assert http.get(f"/map/{made['generation']}/notice.json").status_code == 200
    signed = agent._request("POST", "/v1/tokens", {"epoch": epoch_of(), "exact": ["cd" * 32]}, sign=True)
    assert signed["generation"] == made["generation"]               # a key never seen counts as anonymous meanwhile
    import json as json_

    from grantstamp.httpsig import sign_request
    raw = json_.dumps({"epoch": epoch_of(), "exact": ["cd" * 32]}, separators=(",", ":")).encode()
    headers = {"content-type": "application/json",
               **sign_request("POST", "http://testserver/v1/tokens", raw, known_key)}
    assert http.post("/v1/tokens", content=raw, headers=headers).status_code == 200   # a kept key checks it
    replayed = http.post("/v1/tokens", content=raw, headers=headers)
    assert replayed.status_code == 401 and "nonce" in replayed.text                 # and its nonce, while resting too
    bad = {**headers, "Signature": headers["Signature"][:-6] + "AAAAA:"}
    assert http.post("/v1/tokens", content=raw, headers=bad).status_code == 401      # a kept key, a bad signature
    for pid, (at, limit) in list(app.state.agent_limits.items()):
        app.state.agent_limits[pid] = (at - 120, limit)              # its own limit, last read two minutes ago
    later = known._request("POST", "/v1/tokens", {"epoch": epoch_of(), "exact": ["aa" * 32]}, sign=True)
    assert later["generation"] == made["generation"]               # the last limit known, while resting
    assert reads == []                                             # nothing read, so nothing woken
    for kid, (at, key, who) in list(app.state.token_callers.items()):
        app.state.token_callers[kid] = (at - 601, key, who)          # kept longer than ten minutes
    stale = known._request("POST", "/v1/tokens", {"epoch": epoch_of(), "exact": ["bb" * 32]}, sign=True)
    assert stale["generation"] == made["generation"] and reads == []  # counts as anonymous, unread, while resting

    # after a restart nothing is held yet: the newest map is not known without the database, and the database
    # layer refuses the read before it reaches the database, which rests
    app.state.maps._latest = None
    r = http.get("/map/latest.json")
    assert r.status_code == 503 and "opens again at 10:30 UTC" in r.json()["detail"]


def test_while_resting_with_no_snapshot_status_says_so_and_does_not_call_the_database_down(registry, monkeypatch):
    tick = T0 + 4 * DAY + 10 * 3600 + 30 * 60
    app, db, now = _sleeping(registry, monkeypatch, tick + 600)
    app.state.wake.used(tick + 600)
    app.state.wake.day_seconds = 20 * 3600                       # resting, between windows
    for name in ("status", "status:swept", "stats", "stats:swept"):
        app.state.cache.pop(name, None)                          # and nothing to answer from
    r = registry["http"].get("/v1/status")
    assert r.status_code == 200 and r.json()["resting"]["until"] == tick + 1800
    assert r.json()["database"]["ok"] is None and r.json()["ok"] is None        # not known, and not called down


def test_while_resting_the_jobs_window_is_open(registry, monkeypatch):
    app, _ = _resting(registry, monkeypatch, 10 * 3600 + 31 * 60)
    assert registry["http"].get("/v1/log/head").status_code == 200
    assert registry["http"].get("/v1/status").json()["resting"] is None


@sqlite_only
def test_a_database_file_never_rests(registry, monkeypatch):
    app = registry["app"]
    assert app.state.database_sleeps is False and app.state.store.db.on_use is None
    assert app.state.store.db.may_use is None
    at = T0 + 4 * DAY + 10 * 3600 + 20 * 60                      # between ticks, with the day's share spent
    monkeypatch.setattr(app.state, "clock", lambda: at)
    app.state.wake.used(at)
    app.state.wake.day_seconds = 20 * 3600
    assert registry["http"].get("/v1/log/head").status_code == 200


# ---------------------------------------------------------------- the database layer
def _sleeping(registry, monkeypatch, at):
    """The registry as on Neon, its database layer counting and asking as there, with a clock the test turns."""
    app = registry["app"]
    db = app.state.store.db
    now = [at]
    monkeypatch.setattr(app.state, "database_sleeps", True)
    monkeypatch.setattr(app.state, "clock", lambda: now[0])
    monkeypatch.setattr(app.state, "wake", WakeMeter(app.state.budget.idle))   # a Postgres already counted its start
    monkeypatch.setattr(db, "on_use", app.state.count_use)
    monkeypatch.setattr(db, "may_use", app.state.may_use)
    app.state.cache.pop("work", None)
    app.state.cache["sweep"] = (1e18, [])                        # no sweep: each request uses only what it asks
    return app, db, now


def test_a_request_let_in_at_the_end_of_a_window_may_not_wake_the_database_late(registry, monkeypatch):
    tick = T0 + 4 * DAY + 10 * 3600 + 30 * 60
    app, db, now = _sleeping(registry, monkeypatch, tick + 179)
    app.state.wake.used(tick + 179)
    app.state.wake.day_seconds = 20 * 3600                       # resting
    real = db._ensure_connection

    def first_use_at(t):                                         # let in at 10:32:59, it waits before its first use
        def ensure():
            now[0] = t
            return real()
        return ensure

    monkeypatch.setattr(db, "_ensure_connection", first_use_at(tick + 215))   # past the window and its grace
    r = registry["http"].get("/v1/log/head", headers={"origin": "https://grantstamp.io"})
    assert r.status_code == 503 and r.json()["resting"]["until"] == tick + 1800
    assert r.headers["access-control-allow-origin"] == "*" and r.headers["Retry-After"] == str(1800 - 215)
    now[0] = tick + 179
    monkeypatch.setattr(db, "_ensure_connection", first_use_at(tick + 205))   # within the grace it may
    assert registry["http"].get("/v1/log/head").status_code == 200


def test_a_request_that_has_begun_to_use_the_database_may_finish(registry, monkeypatch):
    tick = T0 + 4 * DAY + 10 * 3600 + 30 * 60
    app, db, now = _sleeping(registry, monkeypatch, tick + 200)
    app.state.wake.used(tick + 200)
    app.state.wake.day_seconds = 20 * 3600                       # resting
    scope = app.state.db_scope.set({})                           # what the middleware does for each request
    try:
        db.one("SELECT 1")                                       # its first use, within the grace
        now[0] = tick + 400                                      # it goes on after the grace
        db.execute("UPDATE meta SET v = v WHERE k = 'none'")
        db.one("SELECT 1")
    finally:
        app.state.db_scope.reset(scope)
    assert app.state.wake.awake_until == tick + 400 + B.idle     # and every use was counted
    with pytest.raises(Resting) as no:                           # anything else is refused
        db.one("SELECT 1")
    assert no.value.until == tick + 1800


def test_a_long_use_is_counted_to_its_end(registry, monkeypatch):
    app, db, now = _sleeping(registry, monkeypatch, T0 + 4 * DAY + 3 * 3600)
    start = now[0]
    with db.transaction():
        db.one("SELECT 1")
        now[0] = start + 900                                     # a use that runs for 15 minutes
    assert app.state.wake.day_seconds == pytest.approx(900 + B.idle)


def test_a_days_flood_through_the_registry_stays_within_the_share(tmp_path, monkeypatch):
    """The registry itself, a request every two minutes for a day, and the jobs at every tick. What the database
    runs is seen apart from the meter, by wrapping the database's own calls."""
    from fastapi.testclient import TestClient

    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings

    many = {k: 10 ** 9 for k in ("anonymous", "registered", "trusted", "owner", "dispute")}
    app = create_app(Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True,
                              require_identity=False, limits=many))
    http, day = TestClient(app), T0                             # the first day of the month: its share is a 30th
    _, db, now = _sleeping({"app": app}, monkeypatch, day)
    app.state.cache.pop("sweep", None)                          # the sweep runs as it does for real
    seen = []

    def timed(*a, real):                                         # each statement takes a moment
        start = now[0]
        now[0] += 0.05
        seen.append((start, now[0]))
        return real(*a)

    for name in ("_raw_execute", "executemany"):
        monkeypatch.setattr(db, name, lambda *a, real=getattr(db, name): timed(*a, real=real))
    arrivals = sorted([(t, "flood") for t in range(day + 7, day + DAY, 120)] +
                      [(day + k * 1800 + s, "job") for k in range(48) for s in (15, 60, 150)])
    answered: dict[str, list[int]] = {"flood": [], "job": []}
    for t, who in arrivals:
        now[0] = t
        answered[who].append(http.get("/v1/log/head").status_code)
    assert set(answered["job"]) == {200}                         # the jobs are never turned away
    assert 503 in answered["flood"] and 200 in answered["flood"]
    neon = awake(seen)
    assert app.state.wake.day_seconds >= neon                    # the meter never counts less than the database
    assert 0.8 * PER_DAY <= neon <= PER_DAY


def test_a_mistyped_budget_setting_is_reported_and_the_default_used(monkeypatch, caplog):
    from grantstamp_server.config import Settings

    for name, value, expected in (("DB_BUDGET_CU_HOURS", "7O", 75.0), ("DB_BUDGET_CU_HOURS", "nan", 75.0),
                                  ("DB_BUDGET_CU_HOURS", "inf", 75.0), ("DB_BUDGET_CU_HOURS", "-5", 75.0),
                                  ("DB_BUDGET_CU_HOURS", "0", 0.0), ("DB_BUDGET_CU_HOURS", "60", 60.0),
                                  ("DB_CU", "0.01", 0.0625), ("DB_CU", "half", 0.25),
                                  ("TICK_MINUTES", "3o", 30), ("TICK_MINUTES", "100000", 1440),
                                  ("OPEN_MINUTES", "2", 2), ("OPEN_MINUTES", "", 3)):
        monkeypatch.setenv("GRANTSTAMP_" + name, value)
        assert getattr(Settings.from_env(), name.lower()) == expected, (name, value)
        monkeypatch.delenv("GRANTSTAMP_" + name)
    assert "GRANTSTAMP_DB_BUDGET_CU_HOURS='7O'" in caplog.text


def test_a_new_generation_of_the_check_map_is_recorded_whole_or_not_at_all(tmp_path, monkeypatch):
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings

    app = create_app(Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True,
                              require_identity=False, map_enabled=True, map_dir=str(tmp_path / "map")))
    store, maps = app.state.store, app.state.maps
    before = (store.meta_get("map_generation"), store.meta_get("map_notice"), store.log_head("x")["seq"])

    def refused(*a, **k):
        raise Resting(0.0)

    monkeypatch.setattr(store, "log_append", refused)              # the log refuses the generation's entry
    with pytest.raises(Resting):
        maps.refresh(force=True)
    monkeypatch.undo()
    assert (store.meta_get("map_generation"), store.meta_get("map_notice"), store.log_head("x")["seq"]) == before


def test_work_left_running_stops_quietly_when_the_registry_rests(registry, caplog):
    def refused():
        raise Resting(0.0)

    def broken():
        raise ValueError("a real fault")

    registry["app"].state.background(refused, "the resting work").join()
    registry["app"].state.background(broken, "the broken work").join()
    assert "the resting work failed" not in caplog.text and "the broken work failed" in caplog.text


def test_a_slow_agent_key_directory_holds_up_no_other_request(registry, monkeypatch):
    import asyncio
    import time

    import httpx

    from grantstamp.crypto import generate_key
    from grantstamp.httpsig import sign_request
    from grantstamp_server import net

    real = httpx.AsyncClient

    def slow(**kw):
        async def body():
            await asyncio.sleep(1.0)
            yield b'{"keys": []}'
        return real(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=body())), **kw)

    monkeypatch.setattr(net.httpx, "AsyncClient", slow)
    app = registry["app"]
    app.state.cache["sweep"] = (1e18, [])
    signed = sign_request("GET", "http://testserver/v1/whoami", None, generate_key(),
                          signature_agent="https://agent.example")

    async def both() -> float:
        async with real(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as c:
            t0 = time.monotonic()
            agent = asyncio.create_task(c.get("/v1/whoami", headers=signed))
            await asyncio.sleep(0.2)                              # the agent's request is in its fetch
            assert (await c.get("/healthz")).status_code == 200
            took = time.monotonic() - t0
            assert (await agent).status_code == 401               # it was fetched, and named no key it signed with
            return took

    assert asyncio.run(both()) < 0.7                              # not the second the fetch takes


def test_the_sweep_is_work_of_its_own_and_lets_no_request_run_on(registry, monkeypatch):
    """A request let in at the end of a window runs the sweep. The sweep's uses must not count as the request's,
    or the request could go on to wake the database long after the window."""
    tick = T0 + 4 * DAY + 10 * 3600 + 30 * 60
    app, db, now = _sleeping(registry, monkeypatch, tick + 179)
    app.state.wake.used(tick + 179)
    app.state.wake.day_seconds = 20 * 3600                       # resting
    app.state.cache.pop("sweep", None)                           # the sweep is due, and runs at 10:32:59
    store, real = app.state.store, app.state.store.log_head

    def late(url):                                               # the request's own first use comes 20 minutes later
        now[0] = tick + 1380
        return real(url)

    monkeypatch.setattr(store, "log_head", late)
    r = registry["http"].get("/v1/log/head")
    assert r.status_code == 503 and r.json()["resting"]["until"] == tick + 1800


def test_a_body_must_arrive_before_the_request_is_let_in(registry, monkeypatch):
    """A body sent slowly must not carry a request past a window: the gate is asked when all of it is in."""
    from fastapi.testclient import TestClient

    tick = T0 + 4 * DAY + 10 * 3600 + 30 * 60
    app, db, now = _sleeping(registry, monkeypatch, tick + 170)
    app.state.wake.used(tick + 170)
    app.state.wake.day_seconds = 20 * 3600                       # resting, in a window

    async def slow_body(scope, receive, send):                   # the body comes in 20 minutes later
        async def later():
            message = await receive()
            if message["type"] == "http.request":
                now[0] = tick + 1370
            return message
        await app(scope, later, send)

    r = TestClient(slow_body).post("/v1/log/cosign", content=b"a cosignature, slowly")
    assert r.status_code == 503 and r.json()["resting"]["until"] == tick + 1800
    assert "work" not in app.state.cache                         # turned away at the door: never let in
    now[0] = tick + 170
    assert TestClient(app).post("/v1/log/cosign", content=b"not a cosignature").status_code == 422


def test_a_failed_commit_still_counts_the_end_of_its_use(registry, monkeypatch):
    app, db, now = _sleeping(registry, monkeypatch, T0 + 4 * DAY + 3 * 3600)
    start = now[0]

    class Broken:
        def __init__(self, conn):
            self.conn = conn

        def __getattr__(self, name):
            return getattr(self.conn, name)

        def commit(self):
            now[0] = start + 900
            raise RuntimeError("the commit failed")

    monkeypatch.setattr(db, "conn", Broken(db.conn))
    with pytest.raises(RuntimeError):
        with db.transaction():   # a single statement on Postgres commits as it runs, with nothing to fail after
            db.execute("UPDATE meta SET v = v WHERE k = 'none'")
    assert app.state.wake.day_seconds == pytest.approx(900 + B.idle)


def test_a_setting_out_of_range_is_reported_and_a_tick_must_divide_the_day(monkeypatch, caplog):
    from grantstamp_server.config import Settings

    monkeypatch.setenv("GRANTSTAMP_DB_CU", "0")
    assert Settings.from_env().db_cu == 0.0625 and "GRANTSTAMP_DB_CU='0' is out of range" in caplog.text
    monkeypatch.setenv("GRANTSTAMP_TICK_MINUTES", "7")
    assert Settings.from_env().tick_minutes == 30 and "does not divide a day" in caplog.text
    monkeypatch.setenv("GRANTSTAMP_TICK_MINUTES", "20")
    assert Settings.from_env().tick_minutes == 20


def test_while_resting_a_stamps_qr_image_is_told_in_plain_text(registry, monkeypatch):
    _resting(registry, monkeypatch, 10 * 3600 + 20 * 60)
    r = registry["http"].get("/s/gs_abc/qr.png")
    assert r.status_code == 503 and r.headers["content-type"].startswith("text/plain")
    assert "opens again at 10:30 UTC" in r.text


def test_the_command_line_says_when_a_resting_registry_opens_and_exits_75(tmp_path, monkeypatch, capsys):
    """A job takes exit code 75 as "leave this to the next run"."""
    import httpx

    from grantstamp import cli, witness
    from grantstamp.client import RegistryError, resting_until

    opens = T0 + 4 * DAY + 11 * 3600
    closed = {"detail": "The registry is resting.", "resting": {"until": opens}}
    assert resting_until(httpx.Response(503, json=closed)) == opens
    for other in (httpx.Response(503, json={"detail": "down"}), httpx.Response(500, json=closed),
                  httpx.Response(503, text="not json"), httpx.Response(503, json={"resting": {"until": True}})):
        assert resting_until(other) is None
    real = httpx.Client

    def answering(**kw):
        return real(transport=httpx.MockTransport(lambda r: httpx.Response(503, json=closed)), **kw)

    monkeypatch.setattr(witness.httpx, "Client", answering)
    cosigned = tmp_path / "cosigned.txt"
    cosigned.write_text("a cosigned checkpoint\n")
    with pytest.raises(SystemExit) as out:
        cli.main(["witness", "submit", "https://registry.example", str(cosigned)])
    assert out.value.code == 75 and "opens again at 11:00 UTC" in capsys.readouterr().err

    def raising(args):
        raise RegistryError(503, "resting", opens)

    monkeypatch.setattr(cli, "build_parser", lambda: _parser_calling(raising))
    with pytest.raises(SystemExit) as out:
        cli.main([])
    assert out.value.code == 75


def _parser_calling(func):
    import argparse

    p = argparse.ArgumentParser()
    p.set_defaults(func=func)
    return p


def test_a_resting_registry_reads_no_body_it_will_turn_away(registry, monkeypatch):
    from fastapi.testclient import TestClient

    tick = T0 + 4 * DAY + 10 * 3600 + 30 * 60
    app, db, now = _sleeping(registry, monkeypatch, tick + 600)
    app.state.wake.used(tick + 600)
    app.state.wake.day_seconds = 20 * 3600                       # resting, between windows
    read = []

    async def counting(scope, receive, send):
        async def counted():
            message = await receive()
            if message["type"] == "http.request":
                read.append(len(message.get("body", b"")))
            return message
        await app(scope, counted, send)

    r = TestClient(counting).post("/v1/check", content=b"x" * 50_000)
    assert r.status_code == 503 and read == []                    # turned away before a byte of it was read


def test_a_body_without_its_length_is_counted_as_it_comes(registry, monkeypatch):
    monkeypatch.setattr(registry["settings"], "max_body", 1000)

    def chunks():
        for _ in range(10):
            yield b"y" * 300                                       # 3000 bytes, sent without a length

    r = registry["http"].post("/v1/check", content=chunks())
    assert r.status_code == 413 and "1000 bytes" in r.json()["detail"]
    ok = registry["http"].post("/v1/log/cosign", content=iter([b"not a ", b"cosignature"]))
    assert ok.status_code == 422                                    # under the limit, the handler gets it all
    r = registry["http"].post("/v1/tokens", content=chunks())      # the token service skips the database gate (0.7)
    assert r.status_code == 413 and "1000 bytes" in r.json()["detail"]   # but not the limit


@pytest.mark.parametrize("path, most", [
    ("/v1/tokens", "TOKENS_BODY"), ("/v1/stamps/stamp_0123456789abcdef/origin", "SMALL_BODY"),
    ("/v1/agents", "SMALL_BODY"), ("/v1/log/cosign", "SMALL_BODY")])
def test_a_route_takes_no_body_larger_than_it_can_need(registry, path, most):
    from grantstamp_server import app

    most = getattr(app, most)
    big = b"x" * (most + 1)
    http = registry["http"]
    assert http.post(path, content=big).status_code == 413                         # by its length
    assert http.post(path, content=iter([big[:most], b"x"])).status_code == 413    # and by what comes
    assert http.post(path, content=big[:most]).status_code != 413
    assert http.post("/v1/check", content=big).status_code != 413                  # a check may hold a large bundle


def test_a_get_with_a_body_is_held_to_the_same_limit(registry, owner):
    """A GET can carry a body, and its signature covers it. One was read whole, whatever its size."""
    from grantstamp_server.app import SMALL_BODY

    http = registry["http"]
    piece = b"x" * 65_536
    r = http.request("GET", "/v1/alerts", content=(piece for _ in range(SMALL_BODY // len(piece) + 1)))
    assert r.status_code == 413
    assert http.request("GET", "/v1/alerts", content=b"x").status_code == 401   # not signed
    assert owner["client"].alerts()["alerts"] == []


def test_a_mirror_that_finds_the_registry_resting_says_so(tmp_path):
    import httpx

    from grantstamp.client import RegistryError
    from grantstamp.mirror import Source

    opens = T0 + 4 * DAY + 11 * 3600
    resting = httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(503, json={"detail": "resting", "resting": {"until": opens}})))
    with pytest.raises(RegistryError) as out:
        Source("https://registry.example/log", http=resting).get("tile/0/000")
    assert out.value.resting == opens
    copy = tmp_path / "copy"
    (copy / "tile" / "0").mkdir(parents=True)
    (copy / "tile" / "0" / "000").write_bytes(b"a tile")
    assert Source("https://registry.example/log", str(copy), http=resting).get("tile/0/000") == b"a tile"


def test_a_kept_token_caller_key_lasts_ten_minutes_from_its_last_confirmation(tmp_path, builds):
    """A revoked key counts as its caller for ten minutes at most, then the database says no (0.7)."""
    from fastapi.testclient import TestClient

    from conftest import FakeVerifier, make_client
    from grantstamp.crypto import generate_key
    from grantstamp.util import now
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.nodemap import epoch_of

    app = create_app(Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True,
                              require_identity=False, map_enabled=True, map_dir=str(tmp_path / "maps")),
                     verifier=FakeVerifier())
    http = TestClient(app)
    key = generate_key()
    agent = make_client({"http": http}, key)
    agent.create_agent("Prober")
    app.state.maps.refresh(force=True)
    body = {"epoch": epoch_of(), "exact": ["ab" * 32]}
    agent._request("POST", "/v1/tokens", body, sign=True)                      # kept
    app.state.store.db.execute("UPDATE keys SET revoked = ? WHERE pid IN (SELECT id FROM agents)", (now(),))
    agent._request("POST", "/v1/tokens", {**body, "exact": ["cd" * 32]}, sign=True)   # still kept: under ten minutes
    for kid, (at, k, who) in list(app.state.token_callers.items()):
        app.state.token_callers[kid] = (at - 601, k, who)
    for kid, (at, *kept) in list(app.state.agent_keys.items()):   # an agent's key, as kept for its checks
        app.state.agent_keys[kid] = (at - 601, *kept)
    from grantstamp.client import RegistryError

    with pytest.raises(RegistryError) as refused:
        agent._request("POST", "/v1/tokens", {**body, "exact": ["ef" * 32]}, sign=True)
    assert refused.value.status == 401 and not app.state.token_callers and not app.state.agent_keys   # nor kept


def test_a_map_request_reads_nothing_while_a_build_could_not_start(tmp_path, monkeypatch, builds):
    """After a build, the next may not start for ten minutes. A map request in a new epoch then leaves the map
    service alone, rather than read the database for nothing every five seconds (0.7)."""
    import time as time_

    from fastapi.testclient import TestClient

    from conftest import FakeVerifier, make_client
    from grantstamp.crypto import generate_key
    from grantstamp_server import nodemap
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings

    app = create_app(Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True,
                              require_identity=False, map_enabled=True, map_dir=str(tmp_path / "maps")),
                     verifier=FakeVerifier())
    http = TestClient(app)
    make_client({"http": http}, generate_key()).create_owner("Studio", "s@example.org", None)
    made = app.state.maps.refresh(force=True)
    monkeypatch.setattr(app.state, "database_sleeps", True)         # map requests run no sweep, as on Postgres
    later = nodemap.epoch_of() + 1
    monkeypatch.setattr(nodemap, "epoch_of", lambda ts=None: later)
    reads: list[str] = []
    real = app.state.store.db.query
    monkeypatch.setattr(app.state.store.db, "query", lambda *a, **k: reads.append(a[0]) or real(*a, **k))
    for _ in range(3):
        assert http.get("/map/latest.json").json()["generation"] == made["generation"]
    time_.sleep(0.3)
    assert reads == []
