# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Order proofs (0.7, docs/design/0.7-order-proofs.md): whether a check can show that one stamp's claim on a
file could be found before another stamp's upload of it, at another registry. Exact copies first.

The four parts, each read from the two logs and the places that copy them, mirrors first:

1. A's leaf: the file's exact hash opens under the commitment A's upload logged (checkmap.open_leaves).
2. A's first map: generation G, logged at entry M, let a check find A's claim on the file (checkmap.check_first_map).
   A dates from M.
3. The order: an anchor of a checkpoint in which M is the newest map generation is confirmed in block X, a beacon
   in B's log before B's upload names block Y, and X is Y or an ancestor of Y (grantstamp.order). A witness that
   its operator does not run cosigned the anchored checkpoint and the checkpoint each log is read at.
4. B's leaf: the same hash opens under the commitment of B's upload, logged in the very next entry.

Anything that does not hold leaves the pair unordered, and the check asks. Stamps at one registry are ordered by
its own log, and registries of one operator are never ordered against each other.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable

import httpx

from . import order, tlog
from .checkmap import MapError, check_first_map, first_map_docs, token_in
from .mirror import OpenedLog, Source
from .util import digest_json

PAYLOADS_LIMIT = 64 << 20


class ProofError(ValueError):
    """Why a pair cannot be ordered here. The pair stays unordered."""


@dataclass
class Side:
    """One registry as a verifier reads it. opened: its log, under its pinned policy. places: where its map,
    opening data, payloads and first-map documents are read, mirrors first. anchors(name, limit): a file of its
    anchor folder. outside: the witnesses in its policy that its operator does not run. operator: who runs it,
    as the list of registries names them."""
    registry: str
    opened: OpenedLog
    places: Source
    anchors: Callable[[str, int], bytes]
    outside: frozenset[str]
    operator: str
    http: httpx.Client
    _tiles: dict[int, dict[str, Any]] = field(default_factory=dict, repr=False)

    def payload(self, e: dict[str, Any]) -> Any:
        """An entry's public payload, from a copy of its tile or the registry's route, or None. beacons_before
        and the headers keep only a payload whose digest is the entry's."""
        tile = (e["seq"] - 1) // tlog.TILE_WIDTH
        if tile not in self._tiles:
            got: dict[str, Any] = {}
            for base in self.places.where:
                try:
                    raw = self.places._one(base, f"payloads/{tile}.json", limit=PAYLOADS_LIMIT)
                    held = json.loads(raw) if raw else None
                except (httpx.HTTPError, OSError, ValueError):
                    continue
                if isinstance(held, dict):
                    got.update({k: v for k, v in held.items() if k not in got})
            self._tiles[tile] = got
        p = self._tiles[tile].get(str(e["seq"]))
        if p is not None and digest_json(p) == e.get("digest"):
            return p
        if e.get("kind") == order.BEACON:   # not copied yet: the registry's own route
            try:
                r = self.http.get(f"{self.registry.rstrip('/')}/v1/bitcoin/beacons",
                                  params={"after": e["seq"] - 1, "limit": 1})
                r.raise_for_status()
                for b in r.json().get("beacons") or []:
                    if b.get("seq") == e["seq"] and digest_json(b.get("payload")) == e.get("digest"):
                        return b["payload"]
            except (httpx.HTTPError, ValueError, AttributeError):
                return None
        return None


def headers_of(*sides: Side) -> order.Headers:
    """Bitcoin headers from every beacon of these logs. They check each other by their links."""
    headers = order.Headers()
    for side in sides:
        for e in side.opened.entries():
            if e.get("kind") != order.BEACON:
                continue
            p = side.payload(e)
            if p is not None:
                try:
                    headers.add_beacon(p)
                except order.OrderError:
                    continue
    return headers


def _exact(opening: dict[str, Any], sha256: str) -> bool:
    return any(leaf.get("layer") == "file" and leaf.get("value") == sha256 for leaf in opening.get("leaves", []))


def first_map(a: Side, a_open: dict[str, Any], sha256: str, stamp_id: str) -> dict[str, Any]:
    """A's first map: the first generation after A's commitment entry whose evidence names it, checked."""
    for m, doc in first_map_docs(a.opened, a.places, a_open["entry"]):
        if a_open["entry"] in doc.get("uploads", []):
            return check_first_map(doc, a.opened, sha256, stamp_id=stamp_id, commit_entry=a_open["entry"],
                                   place=a_open["place"], token=token_in(a.registry, a.http))
    raise ProofError("no first-map evidence names A's upload")


def _next_map(opened: OpenedLog, m: int) -> int:
    """The entry of the next map generation after m, or past the end of the log as read."""
    for e in opened.entries(m):
        if e["seq"] > m and e.get("kind") == "map.generation":
            return int(e["seq"])
    return opened.checkpoint.size + 1


def order_exact(a: Side, a_open: dict[str, Any], b: Side, b_open: dict[str, Any], sha256: str,
                stamp_id: str) -> dict[str, Any]:
    """Whether A's claim on a file, by its exact hash, could be found before B's upload of it.

    a_open, b_open: the openings of the file at each registry, as checkmap.open_leaves gives them for one file.
    stamp_id: A's stamp, which must be listed. Returns {"first": "a" or None, "why": ..., and the parts}. None
    means unordered."""
    try:
        if a.operator == b.operator:
            raise ProofError("one operator runs both registries: its stamps are not ordered against each other")
        if not _exact(a_open, sha256) or not _exact(b_open, sha256):
            raise ProofError("the file's exact hash did not open at both registries")
        if a_open.get("stamp") != stamp_id:
            raise ProofError("A's stamp is not listed under that id, so it cannot be the earlier side")
        if b_open["entry"] != b_open["upload"] + 1:   # files committed later, or an upload from before 0.7
            raise ProofError("B's upload did not log its commitment in the next entry, so its date is not known")
        headers = headers_of(a, b)
        fm = first_map(a, a_open, sha256, stamp_id)
        m = fm["map_entry"]
        newest = _next_map(a.opened, m)
        anchored = [x for x in order.anchors_before(a.opened, m, a.anchors, headers, a.outside) if x.size < newest]
        order._outside(b.opened, b.outside)
        beaconed = order.beacons_before(b.opened, b_open["upload"], b.payload, headers)
        pair = order.first(anchored, beaconed, headers)
    except (ProofError, MapError, order.OrderError) as exc:
        return {"first": None, "why": str(exc)}
    if pair is None:
        return {"first": None, "why": "no anchor of A's first map is confirmed in a block that a beacon before B's "
                                      "upload names, or in an ancestor of it", "map_entry": m}
    x, y = pair
    return {"first": "a", "why": "A's first map was anchored in a block before B's upload", "map_entry": m,
            "generation": fm["generation"], "anchor": {"size": x.size, "block": x.block_id},
            "beacon": {"seq": y.seq, "block": y.block_id}, "upload": b_open["upload"]}
