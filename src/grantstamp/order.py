# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Which of two log entries came first, from hash links alone (0.7 design, Sections 3 and 4).

Entry a, in one log, came first when a block X that confirms an anchor holding a is block Y, or an ancestor of
Y, and a beacon naming Y is in b's own log, before b. X commits to a's checkpoint, every block commits to the
one before it, and b's log commits to Y before it holds b. So a's checkpoint existed before b, by the hash links
alone. Proof of work adds nothing to that, and it does not matter if Y later falls out of the main chain.

This module answers that for two log entries. Which entries stand for two uploads (an upload counts from its
first map generation), and the openings that tie an upload to the files a check matched, are the caller's.

An anchor counts only when a witness that the registry's operator does not run cosigned the anchored checkpoint,
and the checkpoint the log is read at too when a proof is made (Section 3). Otherwise a registry could keep a
second history that only its own witnesses saw, and anchor that one. An audit of a proof checks that on the
proof's own checkpoints instead (view_outside). Any beacon before b counts, fresh or not.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from . import note, ots, tlog
from .bitcoin import Header, HeaderError, check_beacon
from .util import digest_json

BEACON = "bitcoin.beacon"
INDEX_LIMIT = 4 << 20
ANCHOR_LIMIT = 64 << 10
ANCHOR_NAME = re.compile(r"[0-9]{1,12}\.checkpoint")


class OrderError(ValueError):
    """A proof that cannot hold, or evidence that a log showed two histories. The message says which."""


class Headers:
    """Bitcoin headers, from beacons of any log. They check each other by their links, so where they come from
    does not matter. Each is known by its hash, and by the Merkle root it holds."""

    def __init__(self) -> None:
        self._by_hash: dict[bytes, Header] = {}
        self._by_root: dict[bytes, list[Header]] = defaultdict(list)

    def add(self, headers: Iterable[Header]) -> None:
        for h in headers:
            if h.hash not in self._by_hash:
                self._by_hash[h.hash] = h
                self._by_root[h.merkle_root].append(h)

    def add_beacon(self, payload: Any) -> Header:
        """A beacon's headers, which must link up and end at the block it names. Returns that block's header."""
        try:
            headers = check_beacon(payload)
        except (HeaderError, ValueError, TypeError, AttributeError) as exc:
            raise OrderError(f"a beacon whose headers do not hold: {exc}") from None
        self.add(headers)
        return headers[-1]

    def with_root(self, root: bytes) -> list[Header]:
        return list(self._by_root.get(root, ()))

    def between(self, x: bytes, y: bytes) -> list[Header]:
        """The headers from block x to block y, both included, by the links of the headers held here: what a proof
        carries for the two. Empty when y does not descend from x here."""
        chain, h = [], y
        while len(chain) <= len(self._by_hash):
            header = self._by_hash.get(h)
            if header is None:
                return []
            chain.append(header)
            if h == x:
                return chain[::-1]
            h = header.prev
        return []

    def descends(self, x: bytes, y: bytes) -> bool:
        """Whether block x is block y, or an ancestor of y, by the links of the headers held here."""
        h = y
        seen = 0
        while True:
            if h == x:
                return True
            header = self._by_hash.get(h)
            if header is None or seen > len(self._by_hash):
                return False
            h, seen = header.prev, seen + 1


@dataclass(frozen=True)
class Anchored:
    """Entry a existed before this block: an anchor of size `size`, which holds a, is confirmed in it."""
    block: bytes        # the block's hash, as its header hashes
    size: int
    when: int = 0       # when a witness outside the registry last cosigned the anchored checkpoint
    file: str = ""      # its file in the anchor folder

    @property
    def block_id(self) -> str:
        return self.block[::-1].hex()


@dataclass(frozen=True)
class Beaconed:
    """Entry b came after this block: the beacon at log entry `seq`, before b, names it."""
    block: bytes
    seq: int

    @property
    def block_id(self) -> str:
        return self.block[::-1].hex()


class TwoHistories(OrderError):
    """A log signed a checkpoint that a log it signed does not hold: evidence that it showed two histories. Every
    proof that rests on it is dropped, and the list's maintainers can take it off the list."""

    def __init__(self, registry: str, size: int):
        super().__init__(f"{registry} signed a checkpoint at size {size} that its log no longer holds: "
                         "it showed two histories")
        self.registry, self.size = registry, size


def _outside(view: Any, outside: frozenset[str]) -> None:
    if not set(view.verified.cosigned) & outside:
        raise OrderError("the log is read at a checkpoint that no witness outside its registry cosigned")


@dataclass(frozen=True)
class Anchor:
    """An anchor that counts for an entry, before its block is known: an anchored checkpoint of `size` entries,
    the time an outside witness last cosigned it, its file, and the Merkle roots its timestamp reaches."""
    size: int
    when: int
    file: str
    roots: tuple[bytes, ...]


def anchor_roots(view: Any, seq: int, fetch: Callable[[str, int], bytes], outside: frozenset[str],
                 below: int | None = None, *, view_outside: bool = True) -> list[Anchor]:
    """Every anchor that counts for entry seq of this log, with the Merkle roots its OpenTimestamps proof reaches.
    view: the log, opened under its pinned policy (grantstamp.mirror.open_log). fetch(name, limit) reads a file of
    the log's anchor folder, from any host. outside: the names, in the log's policy, of witnesses its operator does
    not run.

    An anchor counts when its checkpoint holds the entry, carries the log's signature and an outside witness's
    cosignature, and the log the view opened still holds it. A signed checkpoint that the log no longer holds is
    evidence that the log showed two histories. below: only anchors of fewer entries count, and the others are not
    read. view_outside: the view itself must be a checkpoint an outside witness cosigned. An audit of a proof checks
    that of the proof's own checkpoint instead, and reads the log now only to hold it."""
    if view_outside:
        _outside(view, outside)
    try:
        index = json.loads(fetch("index.json", INDEX_LIMIT))
        anchors = index["anchors"]
    except Exception as exc:  # noqa: BLE001  (a host can fail in any way: then no anchor counts here)
        raise OrderError(f"the log's anchors cannot be read: {exc}") from None
    tree = view.tree
    out: list[Anchor] = []
    for a in anchors if isinstance(anchors, list) else []:
        try:
            size, name = int(a["size"]), str(a["file"])
        except (KeyError, TypeError, ValueError):
            continue
        if size < seq or size > tree.size or (below is not None and size >= below) or not ANCHOR_NAME.fullmatch(name):
            continue
        try:
            text = fetch(name, ANCHOR_LIMIT)
            verified = note.verify_checkpoint(text.decode("utf-8"), view.policy)
            proof = ots.read(fetch(name + ".ots", ots.MAX_FILE))
        except Exception:  # noqa: BLE001  (a missing or broken anchor is no anchor)
            continue
        cp = verified.checkpoint
        if cp.size != size or not set(verified.cosigned) & outside or ots.file_digest(proof, text) != proof.digest:
            continue
        if tlog.Tree(size, tree.subtree).root() != cp.root:
            raise TwoHistories(cp.origin, size)
        when = max(t for n, t in verified.cosigned.items() if n in outside)
        roots = tuple(att.msg for att in proof.attestations if att.kind == "bitcoin")
        if roots:
            out.append(Anchor(size, when, name, roots))
    return out


def blocks_of(anchors: list[Anchor], headers: Headers) -> list[Anchored]:
    """The anchors' blocks among these headers: those whose Merkle root a timestamp reaches."""
    return [Anchored(h.hash, a.size, a.when, a.file) for a in anchors for r in a.roots for h in headers.with_root(r)]


def anchors_before(view: Any, seq: int, fetch: Callable[[str, int], bytes], headers: Headers,
                   outside: frozenset[str], below: int | None = None, *, view_outside: bool = True) -> list[Anchored]:
    """Every block before which entry seq of this log existed, by its anchors (anchor_roots), whose timestamp
    reaches a block among the headers."""
    return blocks_of(anchor_roots(view, seq, fetch, outside, below, view_outside=view_outside), headers)


def beacons_before(view: Any, seq: int, payload_of: Callable[[dict[str, Any]], Any],
                   headers: Headers) -> list[Beaconed]:
    """Every beacon in this log before entry seq, each naming a block that the entry came after. view: the log,
    opened at a checkpoint that holds the entry. payload_of(entry) gives the beacon's payload from any host, or
    None. A payload counts only if it is exactly what the log holds, and its headers link up."""
    if seq > view.checkpoint.size:
        raise OrderError(f"the log is read at {view.checkpoint.size} entries, before entry {seq}")
    out: list[Beaconed] = []
    for e in view.entries():
        if e["seq"] >= seq:
            break
        if e.get("kind") != BEACON:
            continue
        try:
            payload = payload_of(e)
        except Exception:  # noqa: BLE001  (a host can fail in any way: then that beacon is not read)
            payload = None
        if payload is None or digest_json(payload) != e.get("digest"):
            continue
        try:
            tip = headers.add_beacon(payload)
        except OrderError:
            continue
        out.append(Beaconed(tip.hash, int(e["seq"])))
    return out


def first(anchored: list[Anchored], beaconed: list[Beaconed], headers: Headers) -> tuple[Anchored, Beaconed] | None:
    """A pair that shows entry a came before entry b: an anchor's block that is the beacon's block, or an ancestor
    of it. None when the headers held here show no such pair: then the two are unordered."""
    for a in anchored:
        for b in beaconed:
            if headers.descends(a.block, b.block):
                return a, b
    return None
