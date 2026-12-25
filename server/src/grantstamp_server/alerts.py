# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Alerts on their way to owners' webhooks (0.7.8).

Every alert is a row of the database, and ``sent`` says when a server took it to send. So one that waits when a server
stops goes out after the next start, and of two servers on one database only one sends it. An alert is tried once.

A check can find thousands of stamps and make an alert for each, and an address can take seconds to answer. So a few
threads send them, and each owner is served by one thread at a time, in its turn, at the address that it has then. An
owner's rulings go first, then its alerts about cases, keys and co-owners, and those about checks last. An address that
fails twice in a row rests for some minutes. Its owners' alerts wait in the database meanwhile, and are not read again
before it is over.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from typing import Any, Callable, Iterable

from grantstamp.util import now

from .db import Resting
from .store import CHECK_ALERTS, RULINGS, Store

logger = logging.getLogger("grantstamp")

THREADS = 16      # that send at once, each to one address
TAKEN = 8         # the most alerts that a thread takes in one statement. What a killed server had taken is lost
QUICK = 1.0       # seconds in which an address must take some for the thread to take twice as many next, one at first
TURN = 10.0       # seconds after which an owner that has more alerts waits for its next turn
FRESH = 5.0       # seconds for which an owner's address counts as known. Then it is read again before more are sent
WAITING = 1000    # alerts that wait in memory. More wait in the database
FAILURES = 2      # in a row, after which an address rests
FAILED = 10_000   # addresses whose last alert failed, of which that is known
REST = 600.0      # and for how many seconds
OLDEST = 2 * 86400   # an alert that waited longer than this is not sent any more

Alert = dict[str, Any]
Hook = tuple[str, str]   # an owner's address, and the format it takes


class Line:
    """An owner's alerts that wait in memory, each with the title of its stamp. And where they go, as it was read."""

    def __init__(self) -> None:
        # what was decided, then what others did about cases, keys and shared content, then checks (store.KIND_RANK)
        self.parts: tuple[deque[tuple[Alert, str | None]], ...] = (deque(), deque(), deque())
        self.hook: Hook | None = None
        self.read = 0.0

    def add(self, alert: Alert, title: str | None) -> None:
        kind = alert["kind"]
        self.parts[0 if kind in RULINGS else 2 if kind in CHECK_ALERTS else 1].append((alert, title))

    def take(self, most: int) -> dict[str, tuple[Alert, str | None]]:
        some = [next(p for p in self.parts if p).popleft() for _ in range(min(most, sum(map(len, self.parts))))]
        return {alert["id"]: (alert, title) for alert, title in some}


class Sender:
    """``send``: sends one alert to an address, with the title of the stamp it is about. False if that failed."""

    def __init__(self, store: Store, send: Callable[[Alert, Hook, str | None], Any]) -> None:
        self.store, self.send = store, send
        self.lock = threading.Lock()
        self.new: list[Alert] = []   # those whose owner's address nobody looked up yet
        self.lines: dict[str, Line] = {}   # each owner's others
        self.turns: deque[str] = deque()   # the owners whom no thread serves now, the next one first
        self.here: set[str] = set()        # the ids of all of them, those in a thread's hands too
        self.failed: dict[str, int] = {}   # how often in a row an address failed, whichever owner it is of
        self.rest: dict[str, float] = {}   # and until when one rests that failed too often
        self.waiting: dict[str, str] = {}  # the owners whose alerts wait for that, and the address that each waits for
        self.owed: list[str] = []          # taken and not sent, and the database did not have them back yet
        self.threads = 0
        self.stopped = False

    def add(self, alerts: Iterable[Alert]) -> None:
        """Alerts to send as soon as a thread is free. Those past WAITING are left for the sweep."""
        with self.lock:
            for a in alerts:
                if len(self.here) >= WAITING:
                    break
                if a["id"] not in self.here:
                    self.here.add(a["id"])
                    self.new.append(a)
            self._start()

    def sweep(self) -> None:
        """Bring what waits in the database: what a request left, the operator's commands made, or an earlier server."""
        self._give_back()
        self.store.pass_over_alerts()
        at = time.monotonic()
        with self.lock:
            self.waiting = {owner: url for owner, url in self.waiting.items() if self.rest.get(url, 0.0) > at}
            but = list(self.waiting)
        self.add(self.store.undelivered_alerts(now() - OLDEST, WAITING, but))

    def moved(self, owner: str) -> None:
        """An owner named another address, so its alerts wait for no other."""
        with self.lock:
            self.waiting.pop(owner, None)

    def _start(self) -> None:
        """As many threads as there is work for. The caller holds the lock."""
        for _ in range(0 if self.stopped else min(THREADS - self.threads, bool(self.new) + len(self.turns))):
            try:
                threading.Thread(target=self._work, name="grantstamp-alerts", daemon=True).start()
            except RuntimeError:   # the system gives no more threads now. The next call tries again
                logger.warning("no thread could start to send alerts")
                return
            self.threads += 1   # it counts itself out, and only once it has the lock

    def _work(self) -> None:
        while True:
            with self.lock:
                if self.stopped or not (self.new or self.turns):
                    self.threads -= 1
                    return
                new, self.new = self.new, []
                owner = None if new else self.turns.popleft()
            try:
                if owner is None:
                    self._sort(new)
                else:
                    self._serve(owner)
            except Resting:
                pass   # not taken, so a later sweep brings them again
            except Exception:  # noqa: BLE001
                logger.exception("some alerts were not sent")

    def _held_back(self, hook: Hook) -> bool:
        return self.stopped or self.rest.get(hook[0], 0.0) > time.monotonic()

    def _sort(self, new: list[Alert]) -> None:
        """Put alerts into their owners' lines. Those with nowhere to go wait for the sweep, which passes over them."""
        placed: set[str] = set()
        try:
            hooks, at = self.store.webhooks_of(a["owner_id"] for a in new), time.monotonic()
            going = [a for a in new if a["owner_id"] in hooks]
            stamps = self.store.stamps_of(a["stamp_id"] for a in going if a.get("stamp_id"))
            with self.lock:
                self.rest = {url: until for url, until in self.rest.items() if until > at}
                for a in going:
                    owner = a["owner_id"]
                    if self._held_back(hooks[owner]):
                        self.waiting[owner] = hooks[owner][0]
                        continue
                    if owner not in self.lines:
                        self.lines[owner] = Line()
                        self.turns.append(owner)
                    line = self.lines[owner]
                    line.hook, line.read = hooks[owner], at
                    line.add(a, (stamps.get(a["stamp_id"]) or {}).get("title"))
                    placed.add(a["id"])
        finally:
            with self.lock:
                self.here.difference_update(a["id"] for a in new if a["id"] not in placed)
                self._start()

    def _serve(self, owner: str) -> None:
        """Send an owner's alerts for one turn. Its line stays in ``lines`` meanwhile, so no other thread serves it."""
        line, ends, take, whole = self.lines[owner], time.monotonic() + TURN, 1, False
        try:
            while (at := time.monotonic()) < ends:
                if at - line.read > FRESH:   # it may have changed, or gone, meanwhile
                    line.hook, line.read = self.store.webhooks_of([owner]).get(owner), at
                hook = line.hook
                with self.lock:
                    some = {} if hook is None or self._held_back(hook) else line.take(take)
                if not some:
                    break
                try:
                    mine = deque(self.store.take_alerts(list(some)))   # none that another server took
                    while mine and not self._held_back(hook):
                        self._send(*some[mine.popleft()], hook)
                    self._give_back(mine)
                finally:
                    with self.lock:
                        self.here.difference_update(some)
                take = min(2 * take, TAKEN) if time.monotonic() - at < QUICK else 1
            whole = True
        finally:
            with self.lock:
                if whole and line.hook and any(line.parts) and not self._held_back(line.hook):
                    self.turns.append(owner)
                else:   # none is left, or the others wait in the database
                    del self.lines[owner]
                    self.here.difference_update(alert["id"] for part in line.parts for alert, _title in part)
                    if any(line.parts) and line.hook and self._held_back(line.hook):
                        self.waiting[owner] = line.hook[0]

    def _send(self, alert: Alert, title: str | None, hook: Hook) -> None:
        try:
            sent = self.send(alert, hook, title) is not False
        except Exception:  # noqa: BLE001  (the others still go out)
            logger.exception("an alert was not sent")
            sent = False
        with self.lock:
            fails = 0 if sent else self.failed.pop(hook[0], 0) + 1
            if fails == FAILURES:
                self.rest[hook[0]] = time.monotonic() + REST
            elif fails:
                self.failed[hook[0]] = fails
                if len(self.failed) > FAILED:   # some never get another alert. The one that failed first goes
                    del self.failed[next(iter(self.failed))]
            else:
                self.failed.pop(hook[0], None)

    def _give_back(self, ids: Iterable[str] = ()) -> None:
        """Alerts taken and not sent wait again. Those that the database does not have back now, as while it rests, are
        offered again at the next sweep."""
        with self.lock:
            owed, self.owed = [*self.owed, *ids], []
        try:
            if owed:
                self.store.give_back_alerts(owed)
        except Exception as exc:  # noqa: BLE001
            with self.lock:
                self.owed += owed
            if not isinstance(exc, Resting):
                logger.exception("%d alerts wait to be given back", len(owed))

    def idle(self, seconds: float = 20.0) -> bool:
        """Wait until every thread is done, and say whether they were in that time."""
        ends = time.monotonic() + seconds
        while time.monotonic() < ends:
            with self.lock:
                if not self.threads:
                    return True
            time.sleep(0.005)
        return False

    def start(self) -> None:
        """The server runs, for the first time or again."""
        with self.lock:
            self.stopped = False
            self._start()

    def stop(self) -> None:
        """The server stops: take no more, and give back what was taken and not sent."""
        self.stopped = True
        self.idle(5.0)
        self._give_back()
        if self.owed:
            logger.warning("%d alerts were taken and not sent", len(self.owed))
