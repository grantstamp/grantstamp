# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Alerts on their way to owners' webhooks (0.7.8).

Every alert is a row of the database, and ``sent`` says when a server took it to send. So one that waits when a server
stops goes out after the next start, and of two servers on one database only one sends it. An alert is tried once.

A check can find thousands of stamps and make an alert for each, and an address can take seconds to answer. So a few
threads send them, and each address is served by one thread at a time, in its turn. An owner's alerts about cases, keys
and co-owners go before those about checks. An address that fails twice in a row rests for some minutes, and its other
alerts wait in the database meanwhile.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from typing import Any, Callable, Iterable

from grantstamp.util import now

from .db import Resting
from .store import Store

logger = logging.getLogger("grantstamp")

THREADS = 16      # that send at once, each to one address
TAKEN = 8         # the most alerts that a thread takes in one statement. What a killed server had taken is lost
QUICK = 1.0       # seconds in which an address must take some for the thread to take twice as many next, one at first
TURN = 10.0       # seconds after which an address that has more alerts waits for its next turn
WAITING = 1000    # alerts that wait in memory. More wait in the database
FAILURES = 2      # in a row, after which an address rests
REST = 600.0      # and for how many seconds
OLDEST = 2 * 86400   # an alert that waited longer than this is not sent any more

Alert = dict[str, Any]
Hook = tuple[str, str]   # an owner's address, and the format it takes


class Sender:
    """``send``: sends one alert to an address, with the title of the stamp it is about. False if that failed."""

    def __init__(self, store: Store, send: Callable[[Alert, Hook, str | None], Any]) -> None:
        self.store, self.send = store, send
        self.lock = threading.Lock()
        self.new: list[Alert] = []   # those whose owner's address nobody looked up yet
        self.lines: dict[str, deque[tuple[Alert, Hook, str | None]]] = {}   # each owner's others, in order
        self.turns: deque[str] = deque()   # the owners whom no thread serves now, the next one first
        self.here: set[str] = set()        # the ids of all of them, those in a thread's hands too
        self.rest: dict[str, float] = {}   # an owner whose address failed, and until when it rests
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
        self.store.pass_over_alerts()
        self.add(self.store.undelivered_alerts(now() - OLDEST, WAITING))

    def _start(self) -> None:
        """As many threads as there is work for. The caller holds the lock."""
        for _ in range(0 if self.stopped else min(THREADS - self.threads, bool(self.new) + len(self.turns))):
            self.threads += 1
            threading.Thread(target=self._work, name="grantstamp-alerts", daemon=True).start()

    def _work(self) -> None:
        while True:
            with self.lock:
                new, self.new = self.new, []
                owner = self.turns.popleft() if self.turns and not new else None
                if self.stopped or (not new and owner is None):
                    self.threads -= 1
                    return
            try:
                if owner is None:
                    self._sort(new)
                else:
                    self._serve(owner)
            except Resting:
                pass   # not taken, so a later sweep brings them again
            except Exception:  # noqa: BLE001
                logger.exception("some alerts were not sent")

    def _sort(self, new: list[Alert]) -> None:
        """Put alerts into their owners' lines. Those with nowhere to go count as sent."""
        placed: set[str] = set()
        try:
            hooks = self.store.webhooks_of(a["owner_id"] for a in new)
            self.store.mark_alerts_sent([a["id"] for a in new if a["owner_id"] not in hooks])
            going = [a for a in new if a["owner_id"] in hooks]
            stamps = self.store.stamps_of(a["stamp_id"] for a in going if a.get("stamp_id"))
            with self.lock:
                self.rest = {o: until for o, until in self.rest.items() if until > time.monotonic()}
                for a in going:
                    owner = a["owner_id"]
                    if owner in self.rest:
                        continue
                    if owner not in self.lines:
                        self.lines[owner] = deque()
                        self.turns.append(owner)
                    self.lines[owner].append((a, hooks[owner], (stamps.get(a["stamp_id"]) or {}).get("title")))
                    placed.add(a["id"])
        finally:
            with self.lock:
                self.here.difference_update(a["id"] for a in new if a["id"] not in placed)
                self._start()

    def _serve(self, owner: str) -> None:
        """Send an owner's alerts for one turn. Its line stays in ``lines`` meanwhile, so no other thread serves it."""
        line, ends, failed, whole, take = self.lines[owner], time.monotonic() + TURN, 0, False, 1
        try:
            while line and failed < FAILURES and not self.stopped and (at := time.monotonic()) < ends:
                some = {x[0]["id"]: x for x in (line.popleft() for _ in range(min(take, len(line))))}
                try:
                    mine = self.store.take_alerts(list(some))   # none that another server took
                    for n, aid in enumerate(mine):
                        if failed == FAILURES or self.stopped:
                            self.store.give_back_alerts(mine[n:])
                            break
                        failed = 0 if self._sent(*some[aid]) else failed + 1
                finally:
                    with self.lock:
                        self.here.difference_update(some)
                take = min(2 * take, TAKEN) if time.monotonic() - at < QUICK else 1
            whole = failed < FAILURES
        finally:
            with self.lock:
                if line and whole:
                    self.turns.append(owner)
                else:   # none is left, or the others wait in the database
                    del self.lines[owner]
                    self.here.difference_update(x[0]["id"] for x in line)
                if failed == FAILURES:
                    self.rest[owner] = time.monotonic() + REST

    def _sent(self, alert: Alert, hook: Hook, title: str | None) -> bool:
        try:
            return self.send(alert, hook, title) is not False
        except Exception:  # noqa: BLE001  (the others still go out)
            logger.exception("an alert was not sent")
            return False

    def idle(self, seconds: float = 20.0) -> bool:
        """Wait until every thread is done, and say whether they were in that time."""
        ends = time.monotonic() + seconds
        while time.monotonic() < ends:
            with self.lock:
                if not self.threads:
                    return True
            time.sleep(0.005)
        return False

    def stop(self) -> None:
        """The server stops: take no more, and give back what was taken and not sent."""
        self.stopped = True
        self.idle(5.0)
