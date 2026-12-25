# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""In-memory token buckets per principal, with proof-of-work credit for anonymous callers."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

MOST = 50_000           # buckets kept at once, some 15 MB. Past it, those that are full again are forgotten


@dataclass(slots=True)
class Bucket:
    tokens: float
    updated: float
    cap: float          # what it holds when full, and the seconds in which it fills, as last asked for
    per: float

    def lacks(self, now: float) -> float:
        """The seconds until it is full. None or fewer when it is, or holds more from proof of work."""
        return (self.cap - self.tokens) * self.per / self.cap - (now - self.updated) if self.cap else 0.0


class RateLimiter:
    def __init__(self, limits_per_minute: dict[str, int]):
        self.limits = limits_per_minute
        self._buckets: dict[str, Bucket] = {}
        self._used_pow: dict[str, float] = {}
        self._pow_most = 100_000        # used challenges kept before the old ones are looked for
        self._lock = threading.Lock()

    def _forget(self, now: float) -> None:
        """Make room. A bucket that is full again is as good as none, so those go. When too many still fill, those
        that would be full first go first: a limit by the day outlasts those by the minute."""
        self._buckets = {k: b for k, b in self._buckets.items() if b.tokens > b.cap or b.lacks(now) > 0}
        if len(self._buckets) > MOST * 3 // 4:
            slow = sorted(self._buckets.items(), key=lambda x: x[1].lacks(now), reverse=True)
            self._buckets = dict(slow[:MOST * 3 // 4])

    def _bucket(self, key: str, cls: str, cap: float | None = None, per: float = 60.0) -> Bucket:
        explicit = bool(cap)
        cap = float(cap if cap else self.limits.get(cls, 30))
        b = self._buckets.get(key)
        t = time.monotonic()
        if b is None:
            if len(self._buckets) >= MOST:
                self._forget(t)
            b = self._buckets[key] = Bucket(cap, t, cap, per)
        else:
            refilled = min(cap, b.tokens + (t - b.updated) * cap / per)
            b.tokens = max(b.tokens, refilled)  # proof-of-work credit may exceed the cap
            b.updated, b.cap, b.per = t, cap, per
        if explicit:  # an agent's own limit applies at once, also when it is lower than its class's
            b.tokens = min(b.tokens, cap)
        return b

    def allow(self, key: str, cls: str, cost: float = 1.0, cap: float | None = None,
              charge: bool = True, per: float = 60.0, leave: float = 0.0) -> tuple[bool, int]:
        """``cap`` replaces the class's limit for this caller, for an agent the operator gave its own limit.
        ``charge=False`` only asks whether the caller could pay. ``per``: the seconds in which the limit fills again.
        ``leave``: what must be left of it after this one."""
        with self._lock:
            b = self._bucket(key, cls, cap, per)
            if b.tokens >= cost + leave:
                b.tokens -= cost if charge else 0
                return True, int(b.tokens)
            return False, int(b.tokens)

    def spend(self, key: str, cls: str, cost: float, cap: float | None = None, per: float = 60.0) -> None:
        """Charge what a request turned out to cost, once it is known. A caller can come to owe some."""
        with self._lock:
            self._bucket(key, cls, cap, per).tokens -= cost

    def credit(self, key: str, cls: str, amount: float, challenge_id: str) -> bool:
        """Add tokens once per solved challenge. Returns False if the challenge was used."""
        with self._lock:
            now = time.monotonic()
            if len(self._used_pow) > self._pow_most:
                self._used_pow = {k: v for k, v in self._used_pow.items() if now - v < 600}
                self._pow_most = max(100_000, 2 * len(self._used_pow))
            if challenge_id in self._used_pow:
                return False
            self._used_pow[challenge_id] = now
            b = self._bucket(key, cls)
            b.tokens += amount
            return True
