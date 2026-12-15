# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Feature hashing and consistent subsampling shared by every similarity layer.

Every feature (a chunk, a string, a code k-gram) is hashed to 64 bits with
SHA-256 under a per-layer domain string. These domains are protocol constants:
the browser checker (site/assets/grantstamp-check.js) uses the same ones.

When a file has more features than a cap, we keep only hashes whose top ``s``
bits are zero ("rate s"). Because the rule depends only on the hash value, two
files sampled this way stay comparable: filter both to the larger rate and the
overlap is an unbiased estimate of the true overlap.
"""

from __future__ import annotations

import hashlib
import math
from typing import Iterable

DOMAIN_CHUNK = b"dm/chunk/v1"
DOMAIN_STRING = b"dm/str/v1"
DOMAIN_WINNOW = b"dm/win/v1"
DOMAIN_PROSE = b"dm/prose/v1"

MASK64 = (1 << 64) - 1


def h64(domain: bytes, data: bytes) -> int:
    return int.from_bytes(hashlib.sha256(domain + b"\x00" + data).digest()[:8], "big")


def keep(h: int, s: int) -> bool:
    return s <= 0 or (h >> (64 - s)) == 0


def subsample(hashes: Iterable[int], cap: int) -> tuple[int, list[int], int]:
    """Return (rate, sorted kept hashes, original distinct count)."""
    uniq = set(hashes)
    n = len(uniq)
    s = 0
    kept = uniq
    while len(kept) > cap and s < 63:
        s += 1
        kept = {h for h in kept if keep(h, s)}
    return s, sorted(kept), n


def sampled_floor(cap: int) -> int:
    """The fewest different features a layer sampled to fit cap holds: half the cap, less six standard deviations
    for chance (32,000 for the check cap of 65,536, 129,536 for the registration cap of 262,144)."""
    return cap // 2 - 6 * math.isqrt(cap // 4)


def sampled_like_a_client(hashes: Iterable[int], s: int, cap: int) -> bool:
    """Whether a layer stated at rate s could come from subsample() with this cap. A client samples only a layer of
    more than cap features, and the rate it reaches keeps about half of them or more: at least sampled_floor(cap)
    different features, each kept at that rate. A rate stated for a small layer would make every comparison with
    it run at that rate, where the few features it kept may be lucky ones (0.7.5 reviews). At s = 0 any layer can."""
    if s <= 0:
        return True
    kept = set(hashes)
    return len(kept) >= sampled_floor(cap) and all(keep(h, s) for h in kept)


def filter_rate(hashes: Iterable[int], s: int) -> list[int]:
    return [h for h in hashes if keep(h, s)]
