# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""In-memory token buckets per principal, with proof-of-work credit for anonymous callers."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass


@dataclass
class Bucket:
    tokens: float
    updated: float


class RateLimiter:
    def __init__(self, limits_per_minute: dict[str, int]):
        self.limits = limits_per_minute
        self._buckets: dict[str, Bucket] = {}
        self._used_pow: dict[str, float] = {}
        self._lock = threading.Lock()

    def _bucket(self, key: str, cls: str, cap: float | None = None, per: float = 60.0) -> Bucket:
        explicit = bool(cap)
        cap = float(cap if cap else self.limits.get(cls, 30))
        b = self._buckets.get(key)
        t = time.monotonic()
        if b is None:
            b = Bucket(tokens=cap, updated=t)
            self._buckets[key] = b
        else:
            refilled = min(cap, b.tokens + (t - b.updated) * cap / per)
            b.tokens = max(b.tokens, refilled)  # proof-of-work credit may exceed the cap
            b.updated = t
        if explicit:  # an agent's own limit applies at once, also when it is lower than its class's
            b.tokens = min(b.tokens, cap)
        return b

    def allow(self, key: str, cls: str, cost: float = 1.0, cap: float | None = None,
              charge: bool = True, per: float = 60.0) -> tuple[bool, int]:
        """``cap`` replaces the class's limit for this caller, for an agent the operator gave its own limit.
        ``charge=False`` only asks whether the caller could pay. ``per``: the seconds in which the limit fills again."""
        with self._lock:
            if len(self._buckets) > 100_000:
                self._buckets.clear()
            b = self._bucket(key, cls, cap, per)
            if b.tokens >= cost:
                b.tokens -= cost if charge else 0
                return True, int(b.tokens)
            return False, int(b.tokens)

    def spend(self, key: str, cls: str, cost: float) -> None:
        """Charge what an answer turned out to cost, once it is known. A caller can come to owe some."""
        with self._lock:
            self._bucket(key, cls).tokens -= cost

    def credit(self, key: str, cls: str, amount: float, challenge_id: str) -> bool:
        """Add tokens once per solved challenge. Returns False if the challenge was used."""
        with self._lock:
            now = time.monotonic()
            if len(self._used_pow) > 100_000:
                self._used_pow = {k: v for k, v in self._used_pow.items() if now - v < 600}
            if challenge_id in self._used_pow:
                return False
            self._used_pow[challenge_id] = now
            b = self._bucket(key, cls)
            b.tokens += amount
            return True
