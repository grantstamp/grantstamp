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
import json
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
        if not isinstance(text, str):
            raise HeaderError("a header is given as hex text")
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

# The block a registry's chain starts from: the first block of a window of difficulty. mempool.space and
# blockstream.info gave the same header for it when this release was made. A registry that already follows a
# chain keeps the start it has, and checks that this block is on the chain it follows.
PIN_HEIGHT = 977760
PIN_HEADER = ("0040bf31bfddb3ed4ce890a6cd46f25dfc6c8b324096898e894c01000000000000000000a65c6dc9d964e093e833374e790584"
              "9eef42f34000bc039f960f9e2d8c4d5edc6012096ba3f00117c42a2697")
PIN_ID = "0000000000000000000141189eb49e8b217f8e8dc9871358c4661d9f13f345cc"

# Public Esplora servers that list Bitcoin's blocks, run by two different operators.
SOURCES = ("https://mempool.space/api", "https://blockstream.info/api")
MAX_FEED = 2016   # headers in one hand-over: a window of difficulty
STALE = 6 * 3600  # a newest block older than this means the follower has lost sight of Bitcoin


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
    next_bits: int | None = None   # the bits a block after this one must carry, once worked out


@dataclass
class Chain:
    """Headers from a pinned block on, each checked against Bitcoin's rules. The pin must start a window of
    difficulty, so that every later change of difficulty can be checked. Several branches may be known at
    once: ``tip`` is the one with the most work."""
    pin: Header
    pin_height: int
    params: Params = field(default=MAINNET)
    _known: dict[bytes, _Known] = field(default_factory=dict, repr=False)
    _best: bytes = field(default=b"", repr=False)    # the tip, kept up to date by add()

    def __post_init__(self):
        if self.pin_height % self.params.interval:
            raise HeaderError("the pinned block must start a window of difficulty")
        if not self.pin.meets_target():
            raise HeaderError("the pinned block lacks its proof of work")
        self._known[self.pin.hash] = _Known(self.pin, self.pin_height, work(self.pin.bits), None)
        self._best = self.pin.hash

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
        # The cheap checks first. Working out a new window's difficulty walks back a whole window, so it is done
        # once for each parent, and only for a header that carries the work its own bits claim.
        if bits_to_target(header.bits) > self.params.pow_limit or not header.meets_target():
            raise HeaderError(f"block {header.id} lacks its proof of work")
        height = parent.height + 1
        expected = parent.next_bits
        if expected is None:
            if height % self.params.interval == 0:
                first = self.ancestor(parent.header.hash, height - self.params.interval)
                expected = retarget(parent.header.bits, first.header.time, parent.header.time, self.params)
            else:
                expected = parent.header.bits
            parent.next_bits = expected
        if header.bits != expected:
            raise HeaderError(f"block {header.id} has difficulty bits {header.bits:#010x}, not {expected:#010x}")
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
        if self._known[h].chain_work > self._known[self._best].chain_work:   # more work, not equal: the first seen stays
            self._best = h
        return True

    def __contains__(self, h: bytes) -> bool:
        return h in self._known

    def copy(self) -> "Chain":
        """A chain that knows the same headers, to extend on the side while this one stays in use."""
        twin = Chain.__new__(Chain)
        twin.pin, twin.pin_height, twin.params, twin._known = self.pin, self.pin_height, self.params, dict(self._known)
        twin._best = self._best
        return twin

    def take(self, other: "Chain", now: int | None = None) -> tuple[int, int]:
        """Add every header that another chain knows and this one does not, lowest first, each checked again.
        Returns how many were added and how many did not fit."""
        missing = sorted((other._known[h] for h in other._known.keys() - self._known.keys()), key=lambda k: k.height)
        added = skipped = 0
        for k in missing:
            try:
                added += self.add(k.header, now)
            except HeaderError:
                skipped += 1
        return added, skipped

    def all(self) -> list[tuple[int, Header]]:
        """Every known header with its height, lowest first, on every branch. A chain read back in this order
        accepts each one."""
        return sorted(((k.height, k.header) for k in self._known.values()), key=lambda x: x[0])

    def extend(self, headers: list[Header], now: int | None = None) -> int:
        """Add headers in order, as a source sends them. Returns how many were new."""
        return sum(self.add(hd, now) for hd in headers)

    @property
    def tip(self) -> Header:
        """The end of the chain with the most work. Between equals, the first one seen, as Bitcoin does."""
        return self._known[self._best].header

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


# ---------------------------------------------------------------- where headers come from

def header_from_esplora(block: dict) -> Header:
    """Rebuild a block's 80 bytes from the fields an Esplora server lists for it, and check that they hash to
    the id it gives. So a source cannot send a header that is not the block it names."""
    try:
        raw = (int(block["version"]).to_bytes(4, "little", signed=True)
               + bytes.fromhex(block["previousblockhash"])[::-1] + bytes.fromhex(block["merkle_root"])[::-1]
               + int(block["timestamp"]).to_bytes(4, "little") + int(block["bits"]).to_bytes(4, "little")
               + int(block["nonce"]).to_bytes(4, "little"))
        header = Header(raw)
    except (KeyError, TypeError, ValueError, OverflowError) as e:
        raise HeaderError(f"the source listed a block that cannot be read: {e!r}") from None
    if header.id != block.get("id"):
        raise HeaderError(f"block {block.get('id')} from the source does not hash to its id")
    return header


class Esplora:
    """Block headers from an Esplora server, such as mempool.space or blockstream.info. Nothing it sends is
    trusted: the chain checks every header against Bitcoin's rules. Each answer must arrive whole within
    ``seconds`` and be at most ``limit`` bytes, so a source that trickles or floods cannot hold anything up."""

    def __init__(self, base: str, http, *, seconds: float = 30.0, limit: int = 1 << 20):
        self.base, self.http, self.seconds, self.limit = base.rstrip("/"), http, seconds, limit

    def _get(self, path: str) -> bytes:
        end = time.monotonic() + self.seconds
        body = bytearray()
        with self.http.stream("GET", self.base + path) as r:
            r.raise_for_status()
            for chunk in r.iter_bytes():
                body += chunk
                if len(body) > self.limit:
                    raise HeaderError(f"the source sent more than {self.limit} bytes")
                if time.monotonic() > end:
                    raise HeaderError(f"the source took more than {self.seconds:g} seconds")
        return bytes(body)

    def tip_height(self) -> int:
        return int(self._get("/blocks/tip/height").decode().strip())

    def page(self, height: int) -> list[tuple[int, Header]]:
        """Up to ten blocks, from this height down, as (height, header), lowest first."""
        blocks = json.loads(self._get(f"/blocks/{int(height)}"))
        if not isinstance(blocks, list) or len(blocks) > 50:
            raise HeaderError("the source did not send a list of blocks")
        return sorted(((int(b["height"]), header_from_esplora(b)) for b in blocks), key=lambda x: x[0])


def follow(chain: Chain, source, *, now: int | None = None, pages: int = 100, until: float | None = None) -> int:
    """Add the headers a source has beyond the chain's tip. It starts one page below the tip, so that a short
    reorganisation shows. Returns how many headers were new. Raises HeaderError when the source breaks a rule,
    puts a block at the wrong height, or its chain parts from this one further back than that page. ``until`` is a
    time.monotonic() after which it asks for no more pages: what it has added stays."""
    top = source.tip_height()
    if top < chain.pin_height:
        raise HeaderError(f"the source's newest block, at height {top}, is below the pinned block")
    at = max(chain.height(chain.tip.hash) - 9, chain.pin_height + 1)
    new = 0
    for _ in range(pages):
        if at > top or (until is not None and time.monotonic() > until):
            break
        page = [(n, h) for n, h in source.page(min(at + 9, top)) if n >= at]
        if not page:
            break
        for n, h in page:
            new += chain.add(h, now)
            if chain.height(h.hash) != n:
                raise HeaderError(f"the source puts block {h.id} at height {n}, not {chain.height(h.hash)}")
        at = page[-1][0] + 1
    return new


def pages_from(source, height: int, *, until: float | None = None, pages: int = 210):
    """The pages of headers a source lists from this height up to its newest block, lowest first, as they arrive.
    Nothing is checked here: whoever receives them checks each one against Bitcoin's rules. When the source fails
    part of the way, the pages it already sent stay with the caller."""
    top, at = source.tip_height(), height
    for _ in range(pages):
        if at > top or (until is not None and time.monotonic() > until):
            return
        page = [(n, h) for n, h in source.page(min(at + 9, top)) if n >= at]
        if not page:
            return
        yield page
        at = page[-1][0] + 1


class NoBeacons(Exception):
    """The registry does not follow Bitcoin, so it takes no headers."""


def _start(tip: dict, state: dict) -> int:
    """Where to ask a source from: one page below the registry's newest block, so that a short reorganisation shows.
    With no newest block, right after the registry's own pinned block. Never below that pin, which the registry
    names itself: a client of another release may pin another block."""
    pin = state.get("pin") if isinstance(state.get("pin"), dict) else {}
    pin_height = pin.get("height") if isinstance(pin.get("height"), int) else None
    height = tip.get("height") if isinstance(tip, dict) else None
    if isinstance(height, int):
        return max(height - 9, pin_height + 1) if pin_height is not None else height - 9
    return (pin_height if pin_height is not None else PIN_HEIGHT) + 1


def _hand_in(registry: str, http, headers: list[Header]) -> dict:
    said: dict = {"added": 0, "rejected": 0, "tip": None}
    for i in range(0, len(headers), MAX_FEED):
        r = http.post(f"{registry}/v1/bitcoin/headers", json={"headers": [h.raw.hex() for h in headers[i:i + MAX_FEED]]})
        r.raise_for_status()
        answer = r.json()
        said = {"added": said["added"] + int(answer["added"]), "rejected": said["rejected"] + int(answer["rejected"]),
                "tip": answer.get("tip") or said["tip"]}
    return said


def feed(registry: str, http, sources: tuple[str, ...] = SOURCES, *, seconds: float = 60.0) -> dict:
    """Hand a registry the Bitcoin headers it lacks, read here from public sources. The registry checks every header
    itself, so this needs no trust: it only helps a registry whose own host cannot reach the sources.

    Each source's headers go in on their own, in the order that source lists them, from the registry's newest block
    at that moment. So a source that lists blocks wrongly, or fails part of the way, spoils nothing that another
    source sends, and what it did send still goes in. Returns what the registry said, with any source that failed.
    Raises NoBeacons when the registry does not follow Bitcoin, and httpx.HTTPStatusError when it refuses."""
    registry = registry.rstrip("/")
    r = http.get(f"{registry}/v1/bitcoin/beacons", params={"after": 1 << 62, "limit": 1})
    r.raise_for_status()
    state = (r.json() or {}).get("bitcoin")
    if not isinstance(state, dict):
        raise NoBeacons("this registry does not follow Bitcoin, so it takes no headers")
    report: dict = {"added": 0, "rejected": 0, "sent": 0, "tip": state.get("tip") or {}, "failed": {}}
    for url in sources:
        got: list[tuple[int, Header]] = []
        try:
            for page in pages_from(Esplora(url, http), _start(report["tip"], state), until=time.monotonic() + seconds):
                got += page
        except Exception as e:  # noqa: BLE001  (one source must never stop the others)
            report["failed"][url] = f"{type(e).__name__}: {e}"[:200]
        if got:
            said = _hand_in(registry, http, [h for _, h in got])
            report["added"] += said["added"]
            report["rejected"] += said["rejected"]
            report["sent"] += len(got)
            report["tip"] = said["tip"] or report["tip"]
    return report


# ---------------------------------------------------------------- beacons

FIRST_BEACON = 144   # blocks, about a day: how far back the first beacon of a log starts


def beacon_payload(chain: Chain, previous: bytes | None, *, first: int = FIRST_BEACON) -> dict:
    """What a beacon logs: the newest block the chain knows, and every header since the block that the beacon
    before it named. After a reorganisation the headers start where the two branches part. So the headers in a
    log's beacons always link up. The first beacon of a log starts a day back, or at the pinned block if that is
    nearer. An order proof may take its headers from any log's beacons, because headers check each other."""
    tip = chain.tip
    if previous is None:
        start = chain.ancestor(tip.hash, max(chain.pin_height, chain.height(tip.hash) - first + 1)).header
        headers = [start, *chain.since(start.hash)]
    else:
        headers = chain.since(previous)
    return {"tip": tip.id, "height": chain.height(tip.hash), "headers": [h.raw.hex() for h in headers]}


def check_beacon(payload: dict) -> list[Header]:
    """The headers of a logged beacon, checked to link up and to end at the block it names."""
    try:
        headers = [Header.from_hex(x) for x in payload["headers"]]
        tip = payload["tip"]
    except (KeyError, TypeError) as e:
        raise HeaderError(f"not a beacon: {e!r}") from None
    if not headers or headers[-1].id != tip:
        raise HeaderError("a beacon's headers must end at the block it names")
    links(headers)
    return headers
