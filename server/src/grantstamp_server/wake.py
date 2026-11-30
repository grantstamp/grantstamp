# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""The database's wake budget.

A hosted Postgres on a free plan sleeps a few minutes after its last query, and is counted by the hour while
it is awake. Neon's free plan gives 100 CU-hours a month, and stops the database for the rest of the month
when they run out. Anyone could get there by sending one request every few minutes.

So the registry counts how long its database has been awake, from its own queries: each query keeps it awake
for the idle time after it ends. It spends the month's budget evenly over the days that are left, and keeps
back enough of each day's share for the project's jobs, which run at every tick (every half hour, on the
hour). When the rest of today's share is spent, the registry rests: requests reach the database only in a
short window after each tick, when the jobs run. Every other request is told when the registry opens again.
A request let in near the end of a window has a little longer to begin, and one that has begun may finish. After
that the database layer refuses every other use: a request that waited before its first use, the sweep, and work
left running in the background. A request runs on only as long as its own work takes, and every call it makes to
a server that a caller named has a deadline (net.within).

The count is only as good as two facts the registry cannot see. The database must not grow past the
compute size counted here, so on Neon its autoscaling maximum is set to that size. And whatever wakes the
database from outside the registry, such as the provider's own maintenance, is not counted. The budget
stays well below the plan's limit to leave room for that.
"""

from __future__ import annotations

import calendar
import json
import math
import threading
import time
from dataclasses import dataclass
from typing import Any

DAY = 86400


@dataclass(frozen=True)
class Budget:
    """How much awake time the registry may spend, and when it opens while it rests."""
    cu_hours: float = 75.0       # a month's budget, well below Neon's free 100 CU-hours
    cu: float = 0.25             # the database's compute size. On Neon, its autoscaling maximum.
    idle: float = 360.0          # seconds counted after each use. Neon sleeps after 5 minutes, then takes a moment.
    tick: float = 1800.0         # the project's jobs run every tick, counted from midnight UTC
    open: float = 180.0          # while resting, how long after each tick requests are let in
    grace: float = 30.0          # and how much longer a request let in may use the database

    @property
    def month_seconds(self) -> float:
        """The month's budget, in seconds awake."""
        return self.cu_hours / self.cu * 3600


class WakeMeter:
    """Counts the seconds a hosted database has been awake, today and this month (UTC)."""

    def __init__(self, idle: float = 300.0):
        self.idle = float(idle)
        self.lock = threading.Lock()
        self.awake_until = 0.0        # when the database falls asleep, unless a query comes first
        self.day = ""                 # YYYY-MM-DD
        self.day_seconds = 0.0
        self.month = ""               # YYYY-MM
        self.month_seconds = 0.0      # this month, today included
        self.before_today = 0.0       # this month, before today

    def _roll(self, t: float) -> None:
        g = time.gmtime(t)
        day, month = time.strftime("%Y-%m-%d", g), time.strftime("%Y-%m", g)
        if month != self.month:
            self.month, self.month_seconds, self.before_today = month, 0.0, 0.0
            self.day, self.day_seconds = day, 0.0
        elif day != self.day:
            self.day, self.day_seconds, self.before_today = day, 0.0, self.month_seconds

    def used(self, t: float | None = None, began: float | None = None) -> None:
        """A use of the database began, or ended at ``t`` after it ``began``: count the awake time it adds. A use
        keeps the database awake from its start until the idle time after its end, however long it runs."""
        t = time.time() if t is None else t
        with self.lock:
            self._roll(t)
            added = max(0.0, t + self.idle - max(t if began is None else min(began, t), self.awake_until))
            self.day_seconds += added
            self.month_seconds += added
            self.awake_until = max(self.awake_until, t + self.idle)

    def state(self) -> dict[str, Any]:
        with self.lock:
            return {"day": self.day, "day_seconds": round(self.day_seconds, 1), "month": self.month,
                    "month_seconds": round(self.month_seconds, 1), "before_today": round(self.before_today, 1),
                    "awake_until": round(self.awake_until, 1)}

    def restore(self, saved: str | None, t: float | None = None) -> bool:
        """Take up the counts saved before a restart, if they are for this month. True if there were any."""
        t = time.time() if t is None else t
        try:
            s = json.loads(saved) if saved else {}
            numbers = [float(s.get(k, 0)) for k in ("month_seconds", "day_seconds", "before_today", "awake_until")]
            if not all(math.isfinite(n) and n >= 0 for n in numbers):
                return False
            with self.lock:
                self._roll(t)
                if s.get("month") != self.month:
                    return False
                self.month_seconds = max(self.month_seconds, float(s.get("month_seconds", 0)))
                if s.get("day") == self.day:
                    self.day_seconds = max(self.day_seconds, float(s.get("day_seconds", 0)))
                    self.before_today = min(float(s.get("before_today", 0)), self.month_seconds)
                else:
                    self.before_today = self.month_seconds
                self.awake_until = max(self.awake_until, min(float(s.get("awake_until", 0)), t + self.idle))
                return True
        except (ValueError, TypeError, AttributeError):
            return False   # nothing usable saved

    def assume_on_track(self, budget: "Budget", t: float | None = None) -> None:
        """With nothing saved, the registry cannot know what this month has used so far. It assumes the
        days before today each used their even share, and today its share up to now, so it never spends more
        than an even share of what is left."""
        t = time.time() if t is None else t
        g = time.gmtime(t)
        per_day = budget.month_seconds / calendar.monthrange(g.tm_year, g.tm_mon)[1]
        with self.lock:
            self._roll(t)
            self.before_today = max(self.before_today, per_day * (g.tm_mday - 1))
            self.day_seconds = max(self.day_seconds, per_day * (t % DAY) / DAY)
            self.month_seconds = max(self.month_seconds, self.before_today + self.day_seconds)


def ticks_left_today(t: float, tick: float) -> int:
    """How many ticks are still to come today, the one starting now included."""
    into_day = t % DAY
    return int(round(DAY / tick)) - math.ceil(into_day / tick)


def share_today(meter: WakeMeter, budget: Budget, t: float) -> float:
    """Today's even share of what is left of the month's budget, in seconds awake."""
    g = time.gmtime(t)
    days_left = calendar.monthrange(g.tm_year, g.tm_mon)[1] - g.tm_mday + 1
    return max(0.0, budget.month_seconds - meter.before_today) / days_left


def gate(meter: WakeMeter, budget: Budget, t: float | None = None, late: float = 0.0) -> float | None:
    """None while the database may be used. Otherwise the time the registry opens again.

    Requests are let in while this says None. ``late`` is for the database layer, which lets a request that
    was let in near the end of a window finish: it passes ``budget.grace``."""
    t = time.time() if t is None else t
    with meter.lock:
        meter._roll(t)
        spent = meter.day_seconds
        cost = max(0.0, t + meter.idle - max(t, meter.awake_until))   # what one more use now would add
    # What today's ticks may still need: each window, the grace after it, and the idle time after that.
    reserve = ticks_left_today(t, budget.tick) * (budget.open + budget.grace + budget.idle)
    if spent + cost + reserve <= share_today(meter, budget, t):
        return None                     # within today's share
    into = t % budget.tick
    if into < budget.open + late:
        return None                     # resting, but this is the window after a tick, when the jobs run
    return t - into + budget.tick       # resting until the next tick
