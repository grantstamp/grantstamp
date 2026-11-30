# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Bitcoin block headers, for beacons and order proofs.

A beacon is a log entry that holds the header of the newest Bitcoin block a registry knows, and every header
since its previous beacon. No one can know a block's hash before the block is found, so every later entry in
the log came after that block.

A proof that one upload came before another rests on the links between headers: each header names the hash
of the one before it. Checking those links needs no Bitcoin node, and no proof of work (``links``).

A registry choosing the block for a beacon is a different matter. It must not be fed an old or a fake tip. So
it checks every header against Bitcoin's own rules, from a block pinned in each release, and follows the chain
with the most work (``Chain``).
"""

from __future__ import annotations

import hashlib
import statistics
import time
from dataclasses import dataclass, field

HEADER_SIZE = 80
MAX_FUTURE = 2 * 3600          # Bitcoin refuses a block more than two hours ahead of its own clock


class HeaderError(ValueError):
    pass


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def bits_to_target(bits: int) -> int:
    """The target a block's hash must not exceed, from its compact form (nBits)."""
    exponent, mantissa = bits >> 24, bits & 0x007FFFFF
    if bits & 0x00800000 and mantissa:
        raise HeaderError(f"negative target {bits:#010x}")
    if exponent <= 3:
        return mantissa >> (8 * (3 - exponent))
    return mantissa << (8 * (exponent - 3))


def target_to_bits(target: int) -> int:
    """The compact form of a target, as Bitcoin writes it (GetCompact)."""
    size = (target.bit_length() + 7) // 8
    compact = target << (8 * (3 - size)) if size <= 3 else target >> (8 * (size - 3))
    if compact & 0x00800000:       # the top bit would read as a sign: move one byte along
        compact >>= 8
        size += 1
    return compact | (size << 24)


def work(bits: int) -> int:
    """The expected number of hashes it takes to find a block at this target."""
    return (1 << 256) // (bits_to_target(bits) + 1)


@dataclass(frozen=True)
class Header:
    """One 80-byte block header. Hashes are in Bitcoin's internal byte order. ``id`` is the usual display form."""
    raw: bytes

    def __post_init__(self):
        if len(self.raw) != HEADER_SIZE:
            raise HeaderError(f"a header is {HEADER_SIZE} bytes, not {len(self.raw)}")

    @classmethod
    def from_hex(cls, text: str) -> "Header":
        try:
            return cls(bytes.fromhex(text.strip()))
        except ValueError as e:
            raise HeaderError(f"not a header: {e}") from None

    @property
    def version(self) -> int:
        return int.from_bytes(self.raw[0:4], "little", signed=True)

    @property
    def prev(self) -> bytes:
        return self.raw[4:36]

    @property
    def merkle_root(self) -> bytes:
        return self.raw[36:68]

    @property
    def time(self) -> int:
        return int.from_bytes(self.raw[68:72], "little")

    @property
    def bits(self) -> int:
        return int.from_bytes(self.raw[72:76], "little")

    @property
    def nonce(self) -> int:
        return int.from_bytes(self.raw[76:80], "little")

    @property
    def hash(self) -> bytes:
        return sha256d(self.raw)

    @property
    def id(self) -> str:
        return self.hash[::-1].hex()

    def meets_target(self) -> bool:
        return int.from_bytes(self.hash, "little") <= bits_to_target(self.bits)


def links(headers: list[Header]) -> None:
    """Each header names the hash of the one before it. That is all an order proof needs from Bitcoin: block X
    commits to an anchor, and every later block commits to the one before it."""
    for before, after in zip(headers, headers[1:]):
        if after.prev != before.hash:
            raise HeaderError(f"block {after.id} does not follow block {before.id}")


@dataclass(frozen=True)
class Params:
    """Bitcoin's rules for difficulty. Tests use an easy ``pow_limit`` and a short interval."""
    pow_limit: int = 0xFFFF << 208       # the easiest target there is, nBits 0x1d00ffff
    interval: int = 2016                 # blocks between two changes of difficulty
    timespan: int = 14 * 24 * 3600       # the time those blocks are meant to take


MAINNET = Params()


def retarget(last_bits: int, first_time: int, last_time: int, params: Params = MAINNET) -> int:
    """The bits of the first block of a new window, from the window before it (CalculateNextWorkRequired).
    The span is clamped to a factor of four either way."""
    span = min(max(last_time - first_time, params.timespan // 4), params.timespan * 4)
    target = min(bits_to_target(last_bits) * span // params.timespan, params.pow_limit)
    return target_to_bits(target)


@dataclass
class _Known:
    header: Header
    height: int
    chain_work: int
    parent: bytes | None


@dataclass
class Chain:
    """Headers from a pinned block on, each checked against Bitcoin's rules. The pin must start a window of
    difficulty, so that every later change of difficulty can be checked. Several branches may be known at
    once: ``tip`` is the one with the most work."""
    pin: Header
    pin_height: int
    params: Params = field(default=MAINNET)
    _known: dict[bytes, _Known] = field(default_factory=dict, repr=False)

    def __post_init__(self):
        if self.pin_height % self.params.interval:
            raise HeaderError("the pinned block must start a window of difficulty")
        if not self.pin.meets_target():
            raise HeaderError("the pinned block lacks its proof of work")
        self._known[self.pin.hash] = _Known(self.pin, self.pin_height, work(self.pin.bits), None)

    def ancestor(self, h: bytes, height: int) -> _Known:
        k = self._known[h]
        while k.height > height:
            k = self._known[k.parent]
        return k

    def add(self, header: Header, now: int | None = None) -> bool:
        """Check one header against the rules and keep it. False if it was known already. ``now`` is this
        machine's clock unless the caller gives another, for the rule that no block is dated more than two hours
        ahead."""
        now = int(time.time()) if now is None else now
        h = header.hash
        if h in self._known:
            return False
        parent = self._known.get(header.prev)
        if parent is None:
            raise HeaderError(f"block {header.id} follows a block this chain does not know")
        height = parent.height + 1
        if height % self.params.interval == 0:
            first = self.ancestor(parent.header.hash, height - self.params.interval)
            expected = retarget(parent.header.bits, first.header.time, parent.header.time, self.params)
        else:
            expected = parent.header.bits
        if header.bits != expected:
            raise HeaderError(f"block {header.id} has difficulty bits {header.bits:#010x}, not {expected:#010x}")
        if bits_to_target(header.bits) > self.params.pow_limit or not header.meets_target():
            raise HeaderError(f"block {header.id} lacks its proof of work")
        # Bitcoin's median rule needs the 11 blocks before. For the first 10 blocks after the pin there are fewer,
        # and the rule is skipped there: a later time than a smaller median would not be Bitcoin's rule.
        times, k = [], parent
        while k is not None and len(times) < 11:
            times.append(k.header.time)
            k = self._known.get(k.parent) if k.parent else None
        if header.time <= statistics.median_low(sorted(times)) and len(times) == 11:
            raise HeaderError(f"block {header.id} is not later than the median of the 11 before it")
        if header.time > now + MAX_FUTURE:
            raise HeaderError(f"block {header.id} is dated more than two hours ahead")
        self._known[h] = _Known(header, height, parent.chain_work + work(header.bits), parent.header.hash)
        return True

    def extend(self, headers: list[Header], now: int | None = None) -> int:
        """Add headers in order, as a source sends them. Returns how many were new."""
        return sum(self.add(hd, now) for hd in headers)

    @property
    def tip(self) -> Header:
        """The end of the chain with the most work. Between equals, the first one seen, as Bitcoin does."""
        return max(self._known.values(), key=lambda k: k.chain_work).header

    def height(self, h: bytes) -> int:
        return self._known[h].height

    def fork_point(self, h: bytes) -> Header:
        """Where block h's branch meets the chain with the most work: block h itself when it is on that chain."""
        if h not in self._known:
            raise HeaderError("that block is not known to this chain")
        a, b = self._known[h], self._known[self.tip.hash]
        while b.height > a.height:
            b = self._known[b.parent]
        while a.height > b.height:
            a = self._known[a.parent]
        while a.header.hash != b.header.hash:
            a, b = self._known[a.parent], self._known[b.parent]
        return a.header

    def since(self, h: bytes) -> list[Header]:
        """The headers after block h, up to the tip, oldest first. A beacon logs these, with h the block the
        beacon before it named. After Bitcoin reorganises, h may have left the chain with the most work. Then the
        headers start after the point where the two branches part, which an earlier beacon holds. So the headers in
        a log's beacons always link up, and no reorganisation stops the next beacon."""
        stop = self.fork_point(h).hash
        out, k = [], self._known[self.tip.hash]
        while k.header.hash != stop:
            out.append(k.header)
            k = self._known[k.parent]
        return out[::-1]
