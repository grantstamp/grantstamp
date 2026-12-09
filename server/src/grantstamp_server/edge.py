# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Copies of stamp pages in a cache in front of the registry, and dropping them when a stamp changes.

Each view of a stamp's page, record or badge would reach the registry and its database. A cache in front of the
registry, such as Cloudflare, keeps copies instead. CDN-Cache-Control says how long: a minute, or an hour when the
registry can ask Cloudflare to drop a copy as soon as its stamp changes. Browsers get Cache-Control: no-cache. So they
ask the cache each time, and never show a page older than the cache's copy.

Each copy is tagged with its stamp and its owner, in a Cache-Tag header that Cloudflare keeps to itself. The registry
reads its own log to learn what changed, whoever wrote it: the server, or `grantstamp admin` on an operator's machine.
An entry about a stamp, its owner or a case about it drops the copies with that tag (docs: Run a registry)."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit

import httpx

from grantstamp import brand

from .db import Resting
from .store import private_subject

logger = logging.getLogger("grantstamp")

API = "https://api.cloudflare.com/client/v4/zones/{zone}/purge_cache"
SEEN = "edge_seen"   # meta: the last log entry read, so a restart goes on from there

Send = Callable[[str, str, list], tuple]


class EdgeCache:
    LONG = 3600        # seconds a cache keeps a copy when the registry can drop it on a change
    SHORT = 60         # seconds it keeps one when the registry cannot
    STALE = 300        # seconds a copy past its time may still go out while the cache fetches a new one
    ON_ERROR = 86400   # seconds a copy may stand in while the registry fails or rests
    SETTLE = 2.0       # seconds from a change to its purge, so a page read just before the change is cached first
    AGAIN = 30.0       # the same purge once more then, for a read that took longer, and the log read once more
    BATCH = 100        # tags in one purge request, the most Cloudflare takes
    PACE = 15.0        # seconds each request costs. Cloudflare's free plan allows 5 a minute
    BURST = 20         # requests that may go at once, below the free plan's 25
    SCAN = 500         # log entries read at a time

    def __init__(self, public_url: str, zone: str = "", token: str = "", *, send: Send | None = None,
                 clock: Callable[[], float] = time.monotonic, wall: Callable[[], float] = time.time):
        self.host = (urlsplit(public_url).hostname or "registry").lower()
        self.zone, self.token = zone.strip(), token.strip()
        self.purges = bool(self.zone and self.token)
        self.send = send or post_purge
        self.clock, self.wall = clock, wall
        self.refused = False      # Cloudflare refused the last purge: new copies are kept for a minute only
        self.store: Any = None
        self.seen = 0             # the last log entry read
        self._due: list[list[Any]] = []   # [when, tag, since]: purges waiting to go
        self._soon: float | None = None   # when to read the log next
        self._later: float | None = None  # and once more, a while after the last change
        self._tokens = float(self.BURST)
        self._filled = clock()
        self._backoff = 0.0
        self._cv = threading.Condition()
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------ what a cacheable response says
    @property
    def ttl(self) -> int:
        return self.LONG if self.purges and not self.refused else self.SHORT

    def tags(self, sid: str, oid: str | None = None) -> list[str]:
        """A stamp's copies, by its id and by the name the public log gives it while it is unlisted, and by its
        owner. Tags are prefixed with the registry's host, so another registry in the same zone drops only its own."""
        return [f"{self.host}/{i}" for i in (sid, private_subject(sid), oid) if i]

    def headers(self, sid: str, oid: str | None = None) -> dict[str, str]:
        edge = f"max-age={self.ttl}"
        if self.ttl == self.LONG:
            edge += f", stale-while-revalidate={self.STALE}"
        return {"cache-control": "no-cache", "cdn-cache-control": f"{edge}, stale-if-error={self.ON_ERROR}",
                "cache-tag": ",".join(self.tags(sid, oid)),
                # the same for every caller, so the copy a cache keeps works for a page on another site too
                "access-control-allow-origin": "*"}

    # ------------------------------------------------------------ following the log
    def attach(self, store: Any) -> None:
        """Follow this store's log from where the last run stopped. The first run starts at the newest entry."""
        self.store = store
        top = _top(store)
        kept = store.meta_get(SEEN) or ""
        self.seen = int(kept) if kept.isdigit() and int(kept) <= top else top
        if kept != str(self.seen):
            store.meta_set(SEEN, str(self.seen))

    def nudge(self) -> None:
        """A log entry was written. Read the log soon, and once more a little later, in case its transaction had
        not committed yet."""
        if not self.purges:
            return
        now = self.clock()
        with self._cv:
            if self._soon is None or self._soon > now + self.SETTLE:
                self._soon = now + self.SETTLE
            self._later = now + self.AGAIN
            self._cv.notify()

    def scan(self) -> set[str]:
        """Read the entries written since the last read, and queue a purge for the copies they change. An entry
        older than a copy can live changes nothing that is still kept."""
        store = self.store
        top = _top(store)
        if top <= self.seen:
            return set()
        rows = store.db.query("SELECT seq, ts, kind, subject FROM log WHERE seq > ? AND seq <= ? ORDER BY seq LIMIT ?",
                              (self.seen, top, self.SCAN))
        last = rows[-1]["seq"] if len(rows) == self.SCAN else top
        oldest = self.wall() - (self.LONG + self.STALE + 60)
        ids: set[str] = set()
        cases: set[str] = set()
        for r in rows:
            subject = str(r["subject"])
            if r["ts"] < oldest:
                continue
            prefix = subject.split("_", 1)[0]
            if prefix in (brand.ID_STAMP, brand.ID_OWNER) \
                    or (subject.startswith("sha256:") and str(r["kind"]).startswith("stamp.")):
                ids.add(subject)   # a stamp, an unlisted one by its hash, or an owner: all their stamps
            elif prefix == brand.ID_DISPUTE:
                cases.add(subject)
        if cases:
            marks = ",".join("?" * len(cases))
            ids.update(r["stamp_id"] for r in store.db.query(f"SELECT stamp_id FROM disputes WHERE id IN ({marks})",
                                                             tuple(sorted(cases))))
        tags = {f"{self.host}/{i}" for i in ids}
        self.queue(tags)
        self.seen = last
        if last < top:   # more to read
            with self._cv:
                self._soon = self.clock()
        try:
            store.meta_set(SEEN, str(last))
        except Resting:
            pass   # kept in memory: a restart reads a few entries twice, which drops nothing it should keep
        return tags

    # ------------------------------------------------------------ purging
    def queue(self, tags: Iterable[str]) -> None:
        """Purge these tags now, and once more after a while."""
        now = self.clock()
        with self._cv:
            for t in tags:
                self._due += [[now, t, now], [now + self.AGAIN, t, now]]
            self._cv.notify()

    def _refill(self, now: float) -> None:
        self._tokens = min(float(self.BURST), self._tokens + max(0.0, now - self._filled) / self.PACE)
        self._filled = now

    def flush(self) -> bool | None:
        """Send the purges that are due, at most BATCH tags, as fast as the plan allows. None when nothing went,
        True when Cloudflare took them, False when it did not. Those then wait longer each time. A purge that
        could not go before its copies ran out is dropped."""
        now = self.clock()
        with self._cv:
            self._refill(now)
            self._due = [e for e in self._due if e[2] >= now - (self.LONG + self.STALE)]
            ready = sorted((e for e in self._due if e[0] <= now), key=lambda e: e[0])
            tags = list(dict.fromkeys(e[1] for e in ready))[:self.BATCH]
            if not tags or self._tokens < 1:
                return None
            self._tokens -= 1
        ok, why = self.send(self.zone, self.token, tags)
        with self._cv:
            sent = set(tags)
            if ok:
                self._backoff, self.refused = 0.0, False
                self._due = [e for e in self._due if not (e[0] <= now and e[1] in sent)]
            else:
                self._backoff = min(600.0, max(30.0, self._backoff * 2))
                if why == "busy":
                    self._tokens = 0.0
                if why == "refused":
                    self.refused = True
                for e in self._due:
                    if e[0] <= now and e[1] in sent:
                        e[0] = now + self._backoff
        return ok

    def pending(self) -> int:
        with self._cv:
            return len({e[1] for e in self._due})

    # ------------------------------------------------------------ the worker
    def start(self) -> None:
        if self.purges and self.store is not None and self._thread is None:
            self._thread = threading.Thread(target=self._run, name="edge-purge", daemon=True)
            self._thread.start()

    def _next(self) -> float:
        """When there is something to do next."""
        now = self.clock()
        times = [t for t in (self._soon, self._later) if t is not None]
        live = [e[0] for e in self._due if e[2] >= now - (self.LONG + self.STALE)]
        if live:
            self._refill(now)
            token = now if self._tokens >= 1 else now + (1 - self._tokens) * self.PACE
            times.append(max(min(live), token))
        return min(times, default=now + 600)

    def step(self) -> None:
        now = self.clock()
        with self._cv:
            due = [t for t in (self._soon, self._later) if t is not None and t <= now]
            if self._soon is not None and self._soon <= now:
                self._soon = None
            if self._later is not None and self._later <= now:
                self._later = None
        if due:
            try:
                self.scan()
            except Resting:
                pass   # the registry rests: the next sweep reads the log again
        while self.flush():
            pass

    def _run(self) -> None:
        while True:
            with self._cv:
                wait = self._next() - self.clock()
                if wait > 0:
                    self._cv.wait(min(wait, 600))
                    continue
            try:
                self.step()
            except Exception:  # noqa: BLE001  (the next change or sweep tries again)
                logger.exception("the purge of cached stamp pages failed")
                time.sleep(5)


def _top(store: Any) -> int:
    row = store.db.one("SELECT MAX(seq) AS m FROM log")
    return int(row["m"] or 0) if row else 0


def post_purge(zone: str, token: str, tags: list[str]) -> tuple[bool, str]:
    """Ask Cloudflare to drop every copy with one of these tags. The reason it failed, if it did: refused (the token),
    busy (too many purges) or failed (anything else)."""
    try:
        r = httpx.post(API.format(zone=zone), json={"tags": tags}, timeout=10,
                       headers={"authorization": f"Bearer {token}", "user-agent": "grantstamp-registry"})
    except httpx.HTTPError as exc:
        logger.warning("the purge of %d cached tags did not reach Cloudflare (%s)", len(tags), type(exc).__name__)
        return False, "failed"
    try:
        body = r.json()
    except ValueError:
        body = {}
    if r.status_code == 200 and isinstance(body, dict) and body.get("success"):
        return True, ""
    errors = body.get("errors") if isinstance(body, dict) else None
    said = ", ".join(f"{e.get('code')} {e.get('message')}" for e in errors or [] if isinstance(e, dict))
    logger.warning("Cloudflare did not purge %d cached tags: HTTP %s %s", len(tags), r.status_code, said[:300])
    if r.status_code in (401, 403):
        return False, "refused"
    if r.status_code == 429:
        return False, "busy"
    return False, "failed"
