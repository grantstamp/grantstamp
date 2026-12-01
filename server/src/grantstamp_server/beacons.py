# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 The Grantstamp Authors
"""Beacons: log entries that name the newest Bitcoin block the registry knows (0.7 design, Section 3).

No one can know a block's hash before the block is found. So every entry logged after a beacon came after its
block. With an anchor in another log, that orders two uploads, by the hash links alone.

The registry follows Bitcoin from a pinned block, through public sources it does not trust: every header is
checked against Bitcoin's rules, and the chain with the most work wins. It keeps the headers it checked, so a
restart needs no source. It logs a beacon right before each upload, and in the sweep at least once an hour.
Each beacon holds every header since the block the beacon before it named, so the headers in the log link up.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx

from grantstamp import bitcoin
from grantstamp.bitcoin import Chain, Header, HeaderError

from .db import Resting

logger = logging.getLogger("grantstamp.beacons")

KIND = "bitcoin.beacon"
HOURLY = 3600 - 120     # the sweep logs a beacon when the last one is about an hour old
STALE = bitcoin.STALE   # a newest block older than this is not named: the registry has lost sight of Bitcoin
SOURCE_SECONDS = 60     # how long one refresh may spend on one source


def shown(url: str) -> str:
    """A source's address as the status shows it: no user, password or query."""
    u = urlsplit(url)
    return f"{u.scheme}://{u.hostname or ''}{f':{u.port}' if u.port else ''}{u.path}"


class Beacons:
    def __init__(self, store: Any, sources: list[str], *, pin: tuple[int, str] = (bitcoin.PIN_HEIGHT, bitcoin.PIN_HEADER),
                 params: bitcoin.Params = bitcoin.MAINNET, open_source: Callable[[str], Any] | None = None,
                 clock: Callable[[], float] = time.time):
        self.store = store
        self.sources = [u.strip().rstrip("/") for u in sources if u.strip()]
        self.pin = (int(pin[0]), Header.from_hex(pin[1]))
        self.params = params
        self.clock = clock
        self._open_source = open_source or self._esplora
        self._http: httpx.Client | None = None
        self._chain: Chain | None = None
        self._stored: set[bytes] = set()      # the headers that are in the database
        self._pin_checked: tuple[bytes, bytes, bool] | None = None
        # Guards the chain in use. It is never held while the database is used: an upload logs its beacon inside
        # the request's transaction, which holds the database's lock, so the two locks must not wait on each other.
        self._lock = threading.Lock()
        self._refreshing = threading.Lock()    # one refresh at a time
        self.report: dict[str, Any] = {}       # what each source said at the last refresh
        self.checked: float | None = None      # when headers last came in, from a source or a feed

    @property
    def enabled(self) -> bool:
        return bool(self.sources)

    def _esplora(self, url: str) -> bitcoin.Esplora:
        if self._http is None:
            # IPv4 only: a host with no IPv6 route would fail before it tried IPv4. Through a proxy, which a
            # transport of its own would bypass, the proxy picks the route.
            proxied = any(os.environ.get(v) for v in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"))
            self._http = httpx.Client(timeout=httpx.Timeout(20, connect=10), headers={"User-Agent": "grantstamp-registry"},
                                      transport=None if proxied else httpx.HTTPTransport(local_address="0.0.0.0"))
        return bitcoin.Esplora(url, self._http)

    # ------------------------------------------------------------ the chain
    def _read(self, base: Chain | None) -> Chain:
        """The stored headers, added to base, or to a new chain from where they start. Nothing is written, so a
        read inside a request that rolls back loses nothing. Stored headers that do not fit are logged and left."""
        rows = self.store.db.query("SELECT height, raw FROM btc_headers ORDER BY height")
        chain = base.copy() if base is not None else None
        if chain is None and rows:
            try:
                chain = Chain(Header.from_hex(rows[0]["raw"]), int(rows[0]["height"]), self.params)
            except HeaderError:
                logger.error("the stored Bitcoin headers do not start at a window of difficulty: starting from the pin")
        if chain is None:
            chain = Chain(self.pin[1], self.pin[0], self.params)
        stored, skipped = set(), 0
        for r in rows:
            h = Header.from_hex(r["raw"])
            try:
                if h.hash != chain.pin.hash:
                    chain.add(h, now=int(self.clock()))
            except HeaderError:
                skipped += 1
                continue
            stored.add(h.hash)
        if skipped:
            logger.warning("%d stored Bitcoin headers did not fit the chain", skipped)
        with self._lock:
            self._stored |= stored
        return chain

    def chain(self) -> Chain:
        """The chain the registry follows, read from the database once. It starts where the stored headers start,
        or at the pinned block when there are none."""
        if self._chain is not None:
            return self._chain
        chain = self._read(None)
        with self._lock:   # two threads may both have read it: the first one in is kept
            if self._chain is None:
                self._chain = chain
            return self._chain

    def _catch_up(self) -> Chain:
        """Add the headers another process stored since this one read them."""
        chain = self._read(self.chain())
        with self._lock:
            self._chain = chain
        return chain

    def _store(self, headers: list[tuple[int, Header]]) -> None:
        with self.store.db.transaction():
            for height, h in headers:
                self.store.db.execute("INSERT INTO btc_headers (hash, height, raw) VALUES (?, ?, ?) "
                                      "ON CONFLICT (hash) DO NOTHING", (h.id, height, h.raw.hex()))
        with self._lock:
            self._stored.update(h.hash for _, h in headers)

    def holds_pin(self, chain: Chain) -> bool:
        """Once the chain reaches the release's pinned block, that block must be on it."""
        height, pin = self.pin
        tip = chain.tip
        if chain.height(tip.hash) < height or chain.pin_height > height:
            return True
        checked = self._pin_checked
        if checked and checked[:2] == (chain.pin.hash, tip.hash):
            return checked[2]
        ok = chain.ancestor(tip.hash, height).header.hash == pin.hash
        self._pin_checked = (chain.pin.hash, tip.hash, ok)
        return ok

    def refresh(self) -> int:
        """Ask every source for new headers. A source that fails, breaks a rule or takes too long is passed over,
        and the report says so. Returns how many headers were stored. The chain in use stays usable meanwhile."""
        if not self._refreshing.acquire(blocking=False):
            return 0
        try:
            work = self.chain().copy()
            report: dict[str, Any] = {}
            for url in self.sources:
                try:
                    new = bitcoin.follow(work, self._open_source(url), now=int(self.clock()),
                                         until=time.monotonic() + SOURCE_SECONDS)
                    report[url] = {"new": new}
                except Exception as e:  # noqa: BLE001  (one source must never stop the others)
                    report[url] = {"error": f"{type(e).__name__}: {e}"[:200]}
                    logger.warning("bitcoin source %s: %s", shown(url), report[url]["error"])
            with self._lock:
                new = [(n, h) for n, h in work.all() if h.hash not in self._stored]
            if new:
                self._store(new)
            self._merge(work)
            self.report, self.checked = report, self.clock()
            return len(new)
        finally:
            self._refreshing.release()

    def _merge(self, work: Chain) -> Chain:
        """Put a working copy's headers into the chain in use, keeping whatever another refresh or a feed added
        meanwhile. All of the copy goes in, not only what was new to it: a header it found already stored may be
        one that another worker stored but has not put in use yet, and the headers after it need it."""
        with self._lock:
            merged = (self._chain or Chain(self.pin[1], self.pin[0], self.params)).copy()
            _, skipped = merged.take(work, now=int(self.clock()))
            self._chain = merged
        if skipped:
            logger.warning("%d Bitcoin headers did not fit the chain in use", skipped)
        return merged

    def feed(self, headers: list[Header]) -> dict[str, Any]:
        """Headers that someone else read from Bitcoin. Each one is checked like a source's: Bitcoin's rules, from the
        pinned block. One that breaks a rule or follows a block this chain does not know is left out and counted.
        So nobody needs to be trusted to feed headers, and a host that cannot reach the sources still follows Bitcoin."""
        work = self.chain().copy()
        added = rejected = 0
        for h in headers:
            try:
                added += work.add(h, now=int(self.clock()))
            except HeaderError:
                rejected += 1
        if added:
            with self._lock:
                new = [(n, h) for n, h in work.all() if h.hash not in self._stored]
            self._store(new)
            merged = self._merge(work)
        else:
            merged = self.chain()
        self.checked = self.clock()
        return {"added": added, "rejected": rejected, "tip": self._tip(merged)}

    def _tip(self, chain: Chain) -> dict[str, Any]:
        tip = chain.tip
        return {"id": tip.id, "height": chain.height(tip.hash), "time": tip.time}

    # ------------------------------------------------------------ the beacons
    def last(self) -> dict[str, Any] | None:
        return self.store.db.one("SELECT seq, ts, subject FROM log WHERE kind = ? ORDER BY seq DESC LIMIT 1", (KIND,))

    def log(self, *, hourly: bool = False) -> dict[str, Any] | None:
        """Log a beacon when the newest block changed since the last one. In the sweep (hourly), only when the
        last beacon is about an hour old. Returns the log entry, or None."""
        with self.store.db.transaction():   # one at a time, and in the same order of locks as an upload
            chain = self.chain()
            if not self.holds_pin(chain):
                logger.error("the chain the registry follows does not hold the pinned block: no beacon")
                return None
            tip = chain.tip
            if self.clock() - tip.time > STALE:
                logger.warning("the newest Bitcoin block the registry knows is from %s: no beacon",
                               time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(tip.time)))
                return None
            last = self.last()
            if last and last["subject"] == tip.id:
                return None
            if hourly and last and self.clock() - float(last["ts"]) < HOURLY:
                return None
            previous = bytes.fromhex(last["subject"])[::-1] if last else None
            if previous is not None and previous not in chain:
                chain = self._catch_up()    # another process may have stored it
                if previous not in chain:
                    logger.error("the block of the last beacon is not on the chain the registry follows: no beacon")
                    return None
            payload = bitcoin.beacon_payload(chain, previous)
            if not payload["headers"]:
                return None   # caught up to the last beacon's block: nothing new to name
            return self.store.log_append(KIND, chain.tip.id, payload)

    def before_upload(self) -> None:
        """Right before an upload is logged. From the headers already kept: an upload never waits for a source.
        A beacon that cannot be logged only makes the upload's place in line less precise, so it never fails one.
        It runs under a savepoint: on Postgres a failed statement would otherwise abort the upload's transaction."""
        try:
            with self.store.db.savepoint():
                self.log()
        except Resting:
            raise   # the upload itself cannot be logged now either
        except Exception:  # noqa: BLE001
            logger.exception("no beacon before this upload")

    def tick(self) -> None:
        """The sweep's work: new headers from the sources, then a beacon if one is due."""
        self.refresh()
        self.log(hourly=True)

    def describe(self) -> dict[str, Any]:
        """What the status can show without the database: the newest block of the chain in use, once it is read,
        and the pinned block, from which a feed starts when the chain holds nothing else."""
        out: dict[str, Any] = {"sources": [shown(u) for u in self.sources],
                               "pin": {"height": self.pin[0], "id": self.pin[1].id}}
        if self._chain is not None:
            out["tip"] = {**self._tip(self._chain), **({"at": int(self.checked)} if self.checked else {})}
        out["failing"] = sorted(shown(u) for u, r in self.report.items() if isinstance(r, dict) and "error" in r)
        return out
