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
import threading
import time
from typing import Any, Callable

import httpx

from grantstamp import bitcoin
from grantstamp.bitcoin import Chain, Header, HeaderError

from .db import Resting

logger = logging.getLogger("grantstamp.beacons")

KIND = "bitcoin.beacon"
HOURLY = 3600 - 120     # the sweep logs a beacon when the last one is about an hour old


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
        self._stored: set[bytes] = set()
        # Guards the chain in use. It is never held while the database is used: an upload logs its beacon inside
        # the request's transaction, which holds the database's lock, so the two locks must not wait on each other.
        self._lock = threading.Lock()
        self._refreshing = threading.Lock()    # one refresh at a time
        self.report: dict[str, Any] = {}       # what each source said at the last refresh

    @property
    def enabled(self) -> bool:
        return bool(self.sources)

    def _esplora(self, url: str) -> bitcoin.Esplora:
        if self._http is None:
            self._http = httpx.Client(timeout=20, headers={"User-Agent": "grantstamp-registry"})
        return bitcoin.Esplora(url, self._http)

    # ------------------------------------------------------------ the chain
    def chain(self) -> Chain:
        """The chain the registry follows, read from the database once. It starts where the stored headers start,
        or at the pinned block when there are none."""
        if self._chain is not None:
            return self._chain
        rows = self.store.db.query("SELECT height, raw FROM btc_headers ORDER BY height")
        if rows:
            chain = Chain(Header.from_hex(rows[0]["raw"]), int(rows[0]["height"]), self.params)
            for r in rows[1:]:
                chain.add(Header.from_hex(r["raw"]), now=int(self.clock()))
        else:
            chain = Chain(self.pin[1], self.pin[0], self.params)
            self._store([(self.pin[0], self.pin[1])])
        with self._lock:   # two threads may both have read it: the first one in is kept
            if self._chain is None:
                self._stored = {h.hash for _, h in chain.all()}
                self._chain = chain
            return self._chain

    def _store(self, headers: list[tuple[int, Header]]) -> None:
        with self.store.db.transaction():
            for height, h in headers:
                self.store.db.execute("INSERT INTO btc_headers (hash, height, raw) VALUES (?, ?, ?) "
                                      "ON CONFLICT (hash) DO NOTHING", (h.id, height, h.raw.hex()))

    def holds_pin(self, chain: Chain) -> bool:
        """Once the chain reaches the release's pinned block, that block must be on it."""
        height, pin = self.pin
        tip = chain.tip
        if chain.height(tip.hash) < height or chain.pin_height > height:
            return True
        return chain.ancestor(tip.hash, height).header.hash == pin.hash

    def refresh(self) -> int:
        """Ask every source for new headers. A source that fails or breaks a rule is passed over, and the report
        says so. Returns how many new headers were kept. The chain in use stays usable while this runs."""
        if not self._refreshing.acquire(blocking=False):
            return 0
        try:
            work = self.chain().copy()
            report: dict[str, Any] = {}
            for url in self.sources:
                try:
                    report[url] = {"new": bitcoin.follow(work, self._open_source(url), now=int(self.clock()))}
                except (httpx.HTTPError, HeaderError, ValueError, KeyError, TypeError) as e:
                    report[url] = {"error": str(e)[:200]}
                    logger.warning("bitcoin source %s: %s", url, e)
            new = [(n, h) for n, h in work.all() if h.hash not in self._stored]
            if new:
                self._store(new)
            with self._lock:
                self._chain = work
                self._stored.update(h.hash for _, h in new)
            report["tip"] = {"id": work.tip.id, "height": work.height(work.tip.hash), "at": int(self.clock())}
            self.report = report
            return len(new)
        finally:
            self._refreshing.release()

    # ------------------------------------------------------------ the beacons
    def last(self) -> dict[str, Any] | None:
        return self.store.db.one(f"SELECT seq, ts, subject FROM log WHERE kind = '{KIND}' ORDER BY seq DESC LIMIT 1")

    def log(self, *, hourly: bool = False) -> dict[str, Any] | None:
        """Log a beacon when the newest block changed since the last one. In the sweep (hourly), only when the
        last beacon is about an hour old. Returns the log entry, or None."""
        with self.store.db.transaction():   # one at a time, and in the same order of locks as an upload
            chain = self.chain()
            if not self.holds_pin(chain):
                logger.error("the chain the registry follows does not hold the pinned block: no beacon")
                return None
            last = self.last()
            if last and last["subject"] == chain.tip.id:
                return None
            if hourly and last and self.clock() - float(last["ts"]) < HOURLY:
                return None
            previous = bytes.fromhex(last["subject"])[::-1] if last else None
            if previous is not None and previous not in chain:
                logger.error("the block of the last beacon is not on the chain the registry follows: no beacon")
                return None
            return self.store.log_append(KIND, chain.tip.id, bitcoin.beacon_payload(chain, previous))

    def before_upload(self) -> None:
        """Right before an upload is logged. From the headers already kept: an upload never waits for a source.
        A beacon that cannot be logged only makes the upload's place in line less precise, so it never fails one."""
        try:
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
        """What the status can show without the database."""
        return {"sources": self.sources, **({"tip": self.report["tip"]} if "tip" in self.report else {}),
                "failing": sorted(u for u, r in self.report.items() if isinstance(r, dict) and "error" in r)}
