# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The wake budget: a free database that sleeps when idle must not be kept awake into a month without service."""

import calendar
import json

from grantstamp_server.wake import DAY, Budget, WakeMeter, gate, share_today, ticks_left_today

T0 = calendar.timegm((2026, 11, 1, 0, 0, 0))     # midnight UTC, the first day of a 30-day month
B = Budget()                                       # 90 CU-hours a month at 0.25 CU: 360 hours awake


def test_each_query_keeps_the_database_awake_for_the_idle_time_after_it():
    m = WakeMeter(300)
    for t in (0, 100, 1000):
        m.used(T0 + t)
    assert m.day_seconds == m.month_seconds == 300 + 100 + 300
    assert m.awake_until == T0 + 1300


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
    again.restore(saved, T0 + DAY + 20)
    assert (again.day_seconds, again.month_seconds) == (300, 300)
    later = WakeMeter(300)
    later.restore(saved, T0 + 2 * DAY)              # the next day: what is saved counts as before today
    assert (later.day_seconds, later.month_seconds, later.before_today) == (0, 300, 300)
    for junk in (json.dumps({**m.state(), "month": "2026-10"}), "not json", None, "[]"):
        fresh = WakeMeter(300)
        fresh.restore(junk, T0 + DAY + 20)
        assert fresh.month_seconds == 0, junk


def test_ticks_and_shares():
    assert ticks_left_today(T0, 1800) == 48
    assert ticks_left_today(T0 + 1, 1800) == 47
    assert ticks_left_today(T0 + DAY - 60, 1800) == 0
    m = WakeMeter(300)
    assert share_today(m, B, T0) == 360 * 3600 / 30            # 12 hours on the first day
    m.before_today = 300 * 3600                                  # 300 hours already spent
    assert share_today(m, B, T0 + 29 * DAY) == 60 * 3600         # the last day gets the rest


def test_an_ordinary_day_never_rests():
    m = WakeMeter(300)
    for tick in range(48):                                       # the jobs, every half hour
        for s in (15, 60, 150):
            t = T0 + tick * 1800 + s
            assert gate(m, B, t) is None
            m.used(t)
    for h in range(8, 20):                                       # and someone checking files every hour
        assert gate(m, B, T0 + h * 3600 + 1234) is None
        m.used(T0 + h * 3600 + 1234)
    assert m.day_seconds < 12 * 3600


def _flood(days: int, every: int = 240):
    """A request every few minutes all month, and the jobs at every tick. Only what the gate lets in is counted."""
    m, closed, jobs_closed = WakeMeter(300), 0, 0
    for t in range(T0, T0 + days * DAY, every):
        jobs = [t + 15, t + 60, t + 150] if t % 1800 == 0 else []
        for when in [t] + jobs:
            if gate(m, B, when) is None:
                m.used(when)
            else:
                closed += 1
                jobs_closed += when in jobs
    return m, closed, jobs_closed


def test_a_flood_is_held_to_each_days_share():
    m, closed, jobs_closed = _flood(1)
    assert closed > 0 and jobs_closed == 0
    assert m.day_seconds <= 12 * 3600 + 600                      # the share, give or take a last window
    assert m.day_seconds >= 11 * 3600                            # and the registry was not shut for no reason


def test_a_month_long_flood_stays_within_the_budget_and_the_jobs_still_run():
    m, closed, jobs_closed = _flood(30)
    assert closed > 0 and jobs_closed == 0                       # the jobs were never turned away
    assert 0.95 * B.month_seconds <= m.month_seconds <= B.month_seconds + 1800


def test_while_resting_requests_wait_for_the_next_tick():
    m = WakeMeter(300)
    m.used(T0 + 10 * 3600)
    m.day_seconds = 20 * 3600                                    # far past the day's share
    assert gate(m, B, T0 + 10 * 3600 + 20 * 60) == T0 + 10 * 3600 + 30 * 60      # 10:20: opens at 10:30
    assert gate(m, B, T0 + 10 * 3600 + 31 * 60) is None                            # 10:31: the jobs' window
    assert gate(m, B, T0 + 10 * 3600 + 37 * 60) == T0 + 11 * 3600                 # 10:37: opens at 11:00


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
    r = http.get("/v1/log/head")
    assert r.status_code == 503 and r.headers["Retry-After"] == "600"
    assert "opens again at 10:30 UTC" in r.json()["detail"] and r.json()["resting"]["until"] == day + 37800
    assert http.head("/v1/log/head").status_code == 503
    assert http.post("/v1/check", json={}).status_code == 503
    assert http.get("/map/latest.json").status_code == 503      # it reads the database too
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


def test_while_resting_the_jobs_window_is_open(registry, monkeypatch):
    app, _ = _resting(registry, monkeypatch, 10 * 3600 + 31 * 60)
    assert registry["http"].get("/v1/log/head").status_code == 200
    assert registry["http"].get("/v1/status").json()["resting"] is None


def test_a_database_file_never_rests(registry, monkeypatch):
    app = registry["app"]
    assert app.state.database_sleeps is False and app.state.store.db.on_use is None
    at = T0 + 4 * DAY + 10 * 3600 + 20 * 60                      # between ticks, with the day's share spent
    monkeypatch.setattr(app.state, "clock", lambda: at)
    app.state.wake.used(at)
    app.state.wake.day_seconds = 20 * 3600
    assert registry["http"].get("/v1/log/head").status_code == 200
