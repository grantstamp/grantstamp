# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Copies of stamp pages in a cache in front of the registry, and dropping them when a stamp changes.

Each view of a stamp's page, record or badge would reach the registry and its database. A cache in front of the
registry, such as Cloudflare, keeps copies instead. CDN-Cache-Control says how long: a minute, or an hour once the
registry knows it can make Cloudflare drop a copy as soon as its stamp changes. Browsers get Cache-Control: no-cache.
So they ask the cache each time, and never show a page older than the cache's copy.

The registry reads its own log to learn what changed, whoever wrote it: the server, or `grantstamp admin` on an
operator's machine. An entry about a stamp, its owner or a case about it drops that stamp's copies, by the start of
their addresses. Cloudflare's own headers would be neater: Cache-Tag to name the copies, and
Cloudflare-CDN-Cache-Control for the time. But a host that itself sits behind Cloudflare, as Render does, removes both
before the registry's zone sees them. So the registry uses neither (docs: Run a registry)."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx
from starlette.datastructures import MutableHeaders

from grantstamp import brand

from .db import Resting
from .store import private_subject

logger = logging.getLogger("grantstamp")

API = "https://api.cloudflare.com/client/v4/zones/{zone}/purge_cache"
SEEN = "edge_seen"   # meta: the log entry the cache has caught up to, so a restart goes on from there
# entries about an owner that change nothing a stamp's page, record or badge shows
QUIET = frozenset({"token.revoked", "recipe.published", "owner.recovery_requested", "owner.recovery_approved",
                   "owner.recovery_cancelled"})
PATHS = ("/s/", "/v1/stamps/")   # where the responses a cache may keep are

Send = Callable[[str, str, list], tuple]


class EdgeCache:
    LONG = 3600        # seconds Cloudflare keeps a copy once the registry knows it can drop one on a change
    SHORT = 60         # seconds a cache keeps one otherwise
    HORIZON = LONG + 300   # a copy is never older than this, so an older entry or purge changes nothing kept
    SETTLE = 2.0       # seconds from a change to its purge, so a page read just before the change is cached first
    AGAIN = 30.0       # the same purge once more then, for a read that took longer
    BATCH = 30         # prefixes in one request. Cloudflare takes 100 now, and took 30 before
    ALL = 90           # with more prefixes than this waiting, every stamp's copies are dropped in one go instead
    UNLISTED = 5000    # unlisted stamps read to find the one the log names by its hash
    PACE = 15.0        # seconds each request costs. Cloudflare's free plan allows 5 a minute
    BURST = 20         # requests that may go at once, below the free plan's 25
    SCAN = 500         # log entries read at a time

    def __init__(self, public_url: str, zone: str = "", token: str = "", hosts: str = "", *,
                 send: Send | None = None, clock: Callable[[], float] = time.monotonic,
                 wall: Callable[[], float] = time.time):
        # The names the cache serves the registry under. A copy is kept under the name it was asked for, so a purge
        # must name it too. Empty: the public URL's host.
        named = [_name(h) for h in hosts.split(",") if h.strip()]
        if "" in named:
            logger.warning("a name in GRANTSTAMP_CLOUDFLARE_HOSTS is not a host name, and is left out")
        self.hosts = list(dict.fromkeys(n for n in named if n)) or [_name(public_url) or "registry"]
        self.zone, self.token = zone.strip(), token.strip()
        self.purges = bool(self.zone and self.token)
        self.send = send or post_purge
        self.clock, self.wall = clock, wall
        self.working: bool | None = None   # whether Cloudflare takes this token's purges. None until it answers
        self.store: Any = None
        self.seen = 0              # the last log entry read
        self._kept = 0             # the position saved in the database
        self._first: dict[str, list[Any]] = {}   # prefix: [when, since, seq], purges still to go
        self._again: dict[str, list[Any]] = {}   # prefix: [when, since], the same purges once more
        self._soon: float | None = None          # when to read the log next
        self._tokens = float(self.BURST)
        self._filled = clock()
        self._backoff = 0.0
        self._failing: float | None = None       # since when purges have failed, if they do
        self._stopped = False
        self._cv = threading.Condition()
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------ what a cacheable response says
    @property
    def ttl(self) -> int:
        return self.LONG if self.purges and self.working else self.SHORT

    def prefixes(self, sid: str) -> list[str]:
        """Where a stamp's copies are: its page, badge and QR codes under the first, its record at the second."""
        return [p for h in self.hosts for p in (f"{h}/s/{sid}", f"{h}/v1/stamps/{sid}")]

    def everything(self) -> list[str]:
        """Where every stamp's copies are."""
        return [p for h in self.hosts for p in (f"{h}/s", f"{h}/v1/stamps")]

    def headers(self, asked: Any = None) -> dict[str, str]:
        """What a stamp's page, record or badge says about caching. ``asked`` is the request's headers. A copy asked
        for under a name the registry does not purge is kept a minute, whatever else holds."""
        said = [asked.get("x-forwarded-host"), asked.get("host")] if asked is not None else []
        names = [_name(n) for v in said if v for n in v.split(",")]
        ours = bool(names) and all(n in self.hosts for n in names)   # every name it came under, or a minute
        return {"cache-control": "no-cache",
                "cdn-cache-control": f"max-age={self.ttl if ours else self.SHORT}",
                # the same for every caller, so the copy a cache keeps works for a page on another site too
                "access-control-allow-origin": "*"}

    # ------------------------------------------------------------ following the log
    def attach(self, store: Any) -> None:
        """Follow this store's log from where the last run stopped, but not from further back than a copy can live.
        The first run starts at the newest entry."""
        self.store = store
        top = _top(store)
        kept = store.meta_get(SEEN) or ""
        seen = int(kept) if kept.isdigit() and int(kept) <= top else top
        if seen < top:
            row = store.db.one("SELECT MIN(seq) AS m FROM log WHERE seq > ? AND ts >= ?",
                               (seen, int(self.wall() - self.HORIZON)))
            seen = top if not row or row["m"] is None else max(seen, int(row["m"]) - 1)
        self.seen = self._kept = seen
        if kept != str(seen):
            store.meta_set(SEEN, str(seen))

    def nudge(self) -> None:
        """A new log entry is committed, or the sweep runs. Read the log soon. Not at once, so a page read just
        before the change reaches the cache before the purge does."""
        if not self.purges:
            return
        now = self.clock()
        with self._cv:
            if self._soon is None or self._soon > now + self.SETTLE:
                self._soon = now + self.SETTLE
            self._cv.notify()

    def scan(self) -> set[str]:
        """Read the entries written since the last read, and queue a purge for the copies they change. An entry
        older than a copy can live changes nothing that is still kept."""
        store = self.store
        top = _top(store)
        found: dict[str, int] = {}
        if top > self.seen:
            rows = store.db.query("SELECT seq, ts, kind, subject FROM log WHERE seq > ? AND seq <= ? ORDER BY seq "
                                  "LIMIT ?", (self.seen, top, self.SCAN))
            last = rows[-1]["seq"] if len(rows) == self.SCAN else top
            oldest = self.wall() - self.HORIZON
            stamps: dict[str, int] = {}
            owners: dict[str, int] = {}
            hashed: dict[str, int] = {}
            cases: dict[str, int] = {}
            for r in rows:
                subject, seq = str(r["subject"]), int(r["seq"])
                if r["ts"] < oldest:
                    continue
                kind = subject.split("_", 1)[0]
                if kind == brand.ID_STAMP:
                    stamps.setdefault(subject, seq)
                elif kind == brand.ID_OWNER:
                    if r["kind"] not in QUIET:
                        owners.setdefault(subject, seq)   # all their stamps show the owner
                elif kind == brand.ID_DISPUTE:
                    cases.setdefault(subject, seq)        # the stamp it is about shows the case
                elif subject.startswith("sha256:") and str(r["kind"]).startswith("stamp."):
                    hashed.setdefault(subject, seq)       # an unlisted stamp, as the public log names it
            wide: list[int] = []   # entries that call for every copy to go

            def add(sid: str, seq: int) -> None:
                stamps[sid] = min(stamps.get(sid, seq), seq)

            if cases:
                marks = ",".join("?" * len(cases))
                for r in store.db.query(f"SELECT id, stamp_id FROM disputes WHERE id IN ({marks})",
                                        tuple(sorted(cases))):
                    add(r["stamp_id"], cases[r["id"]])
            if owners:
                marks = ",".join("?" * len(owners))
                theirs = store.db.query(f"SELECT id, owner_id FROM stamps WHERE owner_id IN ({marks}) LIMIT ?",
                                        (*sorted(owners), self.ALL))
                if len(theirs) == self.ALL:
                    wide.append(min(owners.values()))     # too many to name one by one
                else:
                    for r in theirs:
                        add(r["id"], owners[r["owner_id"]])
            if hashed:
                unlisted = store.db.query("SELECT id FROM stamps WHERE listed = 0 LIMIT ?", (self.UNLISTED,))
                names = {private_subject(r["id"]): r["id"] for r in unlisted}
                for name, seq in hashed.items():
                    if name in names:
                        add(names[name], seq)
                    elif len(unlisted) == self.UNLISTED:
                        wide.append(seq)                  # it may be one of those not read
                    # otherwise the stamp is listed by now, and the entry that listed it names it
            found = {p: seq for sid, seq in stamps.items() for p in self.prefixes(sid)}
            if wide or len(found) > self.ALL:
                first = min([*wide, *found.values()])
                found = {p: first for p in self.everything()}
            self.queue(found)
            self.seen = last
            if last < top:   # more to read
                with self._cv:
                    self._soon = self.clock()
        return set(found)

    def keep(self) -> None:
        """Save how far the cache has caught up: up to the oldest entry whose purge has not gone yet. A restart reads
        the log again from there, so a purge still waiting is not lost with the process."""
        with self._cv:
            waiting = [f[2] for f in self._first.values() if f[2] > 0]
        kept = min(self.seen, min(waiting, default=self.seen + 1) - 1)
        if kept != self._kept:
            try:
                self.store.meta_set(SEEN, str(kept))
                self._kept = kept
            except Resting:
                pass   # saved at the next read

    # ------------------------------------------------------------ purging
    def queue(self, prefixes: dict[str, int], again: bool = True) -> None:
        """Purge these prefixes now, and once more after a while. Each comes with the log entry that called for it.
        With too many waiting, every stamp's copies go instead, which takes one request."""
        now = self.clock()
        with self._cv:
            for prefix, seq in prefixes.items():
                first = self._first.get(prefix)
                if first:   # still to go: it covers this entry too, and lives as long as this entry's copies
                    first[1] = now
                    first[2] = min([s for s in (first[2], seq) if s], default=0)   # 0 is no entry, as for check()
                else:
                    self._first[prefix] = [now, now, seq]
                if again:
                    self._again[prefix] = [now + self.AGAIN, now]
            if len(self._first) > self.ALL:
                oldest = min([e[2] for e in self._first.values() if e[2]], default=0)
                when = now + self._backoff if self._failing is not None else now   # no sooner than those it replaces
                self._first = {p: [when, now, oldest] for p in self.everything()}
                self._again = {p: [when + self.AGAIN, now] for p in self.everything()}
            self._cv.notify()

    def check(self) -> None:
        """Purge a prefix that no copy has, to learn whether Cloudflare takes this token's purges for this host.
        Until it does, copies are kept for a minute only."""
        self.queue({f"{h}/s/check": 0 for h in self.hosts}, again=False)

    def _refill(self, now: float) -> None:
        self._tokens = min(float(self.BURST), self._tokens + max(0.0, now - self._filled) / self.PACE)
        self._filled = now

    def _drop_old(self, now: float) -> None:
        for d in (self._first, self._again):
            for prefix in [k for k, e in d.items() if e[1] < now - self.HORIZON]:
                del d[prefix]   # its copies ran out long ago

    def flush(self) -> bool | None:
        """Send the purges that are due, at most BATCH prefixes, as fast as the plan allows. None when nothing went,
        True when Cloudflare took them, False when it did not. Those then wait longer each time. A purge that
        could not go before its copies ran out is dropped."""
        now = self.clock()
        with self._cv:
            self._refill(now)
            self._drop_old(now)
            ready = sorted([(e[0], t) for d in (self._first, self._again) for t, e in d.items() if e[0] <= now])
            batch = list(dict.fromkeys(t for _, t in ready))[:self.BATCH]
            if not batch or self._tokens < 1:
                return None
            self._tokens -= 1
        ok, why = self.send(self.zone, self.token, batch)
        with self._cv:
            if ok:
                self._backoff, self._failing, self.working = 0.0, None, True
                for t in batch:
                    if t in self._first and self._first[t][1] <= now:
                        del self._first[t]   # done, even one that waited longer: this purge covers it
                    if t in self._again and self._again[t][0] <= now:
                        del self._again[t]
            else:
                self._backoff = min(600.0, max(30.0, self._backoff * 2))
                self._failing = now if self._failing is None else self._failing
                if why == "busy":
                    self._tokens = 0.0
                if why == "refused" or now - self._failing > self.SHORT:
                    self.working = False   # new copies are kept a minute until a purge goes through again
                for d in (self._first, self._again):
                    for t in batch:
                        if t in d and d[t][0] <= now:
                            d[t][0] = now + self._backoff
        return ok

    def pending(self) -> int:
        with self._cv:
            return len(set(self._first) | set(self._again))

    # ------------------------------------------------------------ the worker
    def start(self) -> None:
        """Check the token, read what was written while the registry was not running, then follow the log."""
        if self.purges and self.store is not None and self._thread is None:
            self.check()
            with self._cv:
                self._soon = self.clock()
            self._thread = threading.Thread(target=self._run, name="edge-purge", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        with self._cv:
            self._stopped = True
            self._cv.notify()
        if self._thread is not None:
            self._thread.join(5)

    def _next(self) -> float:
        """When there is something to do next. Called with the lock held."""
        now = self.clock()
        times = [self._soon] if self._soon is not None else []
        due = [e[0] for d in (self._first, self._again) for e in d.values() if e[1] >= now - self.HORIZON]
        if due:
            self._refill(now)
            token = now if self._tokens >= 1 else now + (1 - self._tokens) * self.PACE
            times.append(max(min(due), token))
        return min(times, default=now + 600)

    def step(self) -> None:
        now = self.clock()
        with self._cv:
            due = self._soon is not None and self._soon <= now
            if due:
                self._soon = None
        if due:
            try:
                self.scan()
            except Resting:
                due = False   # the registry rests: the next sweep reads the log again
        while self.flush():
            pass
        if due:
            self.keep()   # right after the read, while the database is still awake

    def _run(self) -> None:
        while not self._stopped:
            with self._cv:
                if self._stopped:
                    return
                wait = self._next() - self.clock()
                if wait > 0:
                    self._cv.wait(min(wait, 600))
                    continue
            try:
                self.step()
            except Exception:  # noqa: BLE001  (the next change or sweep tries again)
                logger.exception("the purge of cached stamp pages failed")
                time.sleep(5)


def _name(value: str) -> str:
    """A host name, from a Host header, a URL or a setting: lower case, with no port. Empty if it is not one."""
    v = value.strip()
    try:
        return (urlsplit(v if "://" in v else "//" + v).hostname or "").lower()
    except ValueError:
        return ""


def _top(store: Any) -> int:
    row = store.db.one("SELECT MAX(seq) AS m FROM log")
    return int(row["m"] or 0) if row else 0


def post_purge(zone: str, token: str, prefixes: list[str]) -> tuple[bool, str]:
    """Ask Cloudflare to drop every copy whose address starts with one of these. The reason it failed, if it did:
    refused (the token, the zone or the request will not do), busy (too many purges) or failed (anything else)."""
    try:
        r = httpx.post(API.format(zone=zone), json={"prefixes": prefixes}, timeout=10,
                       headers={"authorization": f"Bearer {token}", "user-agent": "grantstamp-registry"})
    except Exception as exc:  # noqa: BLE001  (a bad character in the zone or token is not an HTTPError)
        logger.warning("the purge of %d cached prefixes did not reach Cloudflare (%s)", len(prefixes), type(exc).__name__)
        return False, "failed"
    try:
        body = r.json()
    except ValueError:
        body = {}
    if r.status_code == 200 and isinstance(body, dict) and body.get("success"):
        return True, ""
    errors = body.get("errors") if isinstance(body, dict) else None
    said = ", ".join(f"{e.get('code')} {e.get('message')}" for e in errors or [] if isinstance(e, dict))
    logger.warning("Cloudflare did not purge %d cached prefixes: HTTP %s %s", len(prefixes), r.status_code, said[:300])
    if r.status_code == 429:
        return False, "busy"
    if 400 <= r.status_code < 500:
        return False, "refused"
    return False, "failed"


class CacheHeaders:
    """The last word on what a cache may keep under the stamp paths. It sits outside the other middleware, so it sees
    each answer as it leaves, a refused body and a resting registry's answer included. An answer that says nothing
    about caching gets no-store, and so does the error sent when a request fails. An answer a cache may keep is the
    same for every caller: its CORS header is *, whatever the request carried, with no credentials, no headers
    exposed for one caller, and no Vary on Origin."""

    def __init__(self, app: Any):
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http" or not scope["path"].startswith(PATHS):
            await self.app(scope, receive, send)
            return
        started = False
        plain = scope["path"].encode()

        async def sending(message: Any) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                message.setdefault("headers", [])
                headers = MutableHeaders(scope=message)
                if "cache-control" not in headers:
                    headers["cache-control"] = "no-store"
                elif "cdn-cache-control" in headers and scope.get("raw_path", plain) != plain:
                    # asked for with an encoded character: a purge by address might not reach a copy kept under it
                    headers["cache-control"] = "no-store"
                    del headers["cdn-cache-control"]
                elif "cdn-cache-control" in headers:
                    headers["access-control-allow-origin"] = "*"
                    del headers["access-control-allow-credentials"]
                    del headers["access-control-expose-headers"]
                    vary = [v.strip() for h in headers.getlist("vary") for v in h.split(",")
                            if v.strip() and v.strip().lower() != "origin"]
                    del headers["vary"]
                    if vary:
                        headers["vary"] = ", ".join(vary)
            await send(message)

        try:
            await self.app(scope, receive, sending)
        except Exception:
            if not started:   # the error page Starlette would send has no Cache-Control: send one that has
                await send({"type": "http.response.start", "status": 500,
                            "headers": [(b"content-type", b"text/plain; charset=utf-8"), (b"cache-control", b"no-store")]})
                await send({"type": "http.response.body", "body": b"Internal Server Error"})
            raise
