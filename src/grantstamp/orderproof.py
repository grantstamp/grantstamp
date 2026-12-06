# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Order proofs (0.7, docs/design/0.7-order-proofs.md): whether a check can show that one stamp's claim on a
file could be found before another stamp's upload of it, at another registry. Exact copies first.

The four parts, each read here from the two logs and the places that copy them, mirrors first:

1. A's leaf: the file's exact hash opens under the commitment A's upload logged.
2. A's first map: a generation G, logged at entry M, let a check find A's claim on the file, and was current at an
   anchored checkpoint that a witness outside A's operator cosigned: the newest map then, unexpired, under the
   token key the log held. A dates from M.
3. The order: that anchor is confirmed in block X, a beacon in B's log before B's upload names block Y, and X is Y
   or an ancestor of Y (grantstamp.order). An outside witness also cosigned B's log as it is read.
4. B's leaves: every record of B's stamp that holds the hash opens under the commitment of its upload, logged in
   the very next entry, and B dates from the earliest. An import of a stamp that moved there dates nothing.

Who holds the hash at each registry, and what opens, is worked out here from that registry's own log, map and
token service, never taken from the caller. Anything that does not hold leaves the pair unordered, and the
check asks. Stamps at one registry are ordered by its own log, and registries of one operator are never ordered
against each other. Only registries on the signed list count: a user's own addition names its own operator and
witnesses.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from typing import Any, Callable

import httpx

from . import note, order, sealmap, tlog
from .checkmap import (MapError, ask_tokens, canonical_subject, check_first_map, first_map_docs, logged_commitment,
                       open_entries, open_leaves, open_map, token_in)
from .mirror import OpenedLog, Source
from .util import digest_json

PAYLOADS_LIMIT = 64 << 20
FIRST_MAPS_TRIED = 32   # first-map documents read for one upload before giving up: evidence comes at the first builds


class ProofError(ValueError):
    """Why a pair cannot be ordered here. The pair stays unordered."""


@dataclass
class OnceLog(OpenedLog):
    """A log opened for one proof: each entry bundle is read once, as the proof walks both logs several times."""
    held: dict[int, list[bytes]] = field(default_factory=dict, repr=False)

    @classmethod
    def of(cls, opened: OpenedLog) -> "OnceLog":
        if isinstance(opened, cls):
            return opened
        return cls(opened.source, opened.policy, opened.note, opened.verified, opened.tiles)

    def bundle(self, index: int) -> list[bytes]:
        if index not in self.held:
            self.held[index] = super().bundle(index)
        return self.held[index]


def operator_id(name: str) -> str:
    """One operator however its name is spelled: case, spaces and punctuation aside."""
    return re.sub(r"[^0-9a-z]+", " ", name.casefold()).strip()


@dataclass
class Side:
    """One registry as a verifier reads it. opened: its log, under the policy the list pins. places: where its
    map, opening data, payloads and first-map documents are read, mirrors first, the registry last. anchors(name,
    limit): a file of its anchor folder. outside: the witnesses in its policy that its operator does not run, as
    the list says. operator: who runs it, as the list says. vetted: on the signed list."""
    registry: str
    opened: OpenedLog
    places: Source
    anchors: Callable[[str, int], bytes]
    outside: frozenset[str]
    operator: str
    http: httpx.Client
    vetted: bool = True
    _tiles: dict[int, dict[str, Any]] = field(default_factory=dict, repr=False)
    _fallback: dict[int, Any] = field(default_factory=dict, repr=False)

    def payload(self, e: dict[str, Any]) -> Any:
        """An entry's public payload, from a copy of its tile or the registry's route, or None. Only a payload whose
        digest is the entry's is given."""
        tile = (e["seq"] - 1) // tlog.TILE_WIDTH
        if tile not in self._tiles:
            got: dict[str, Any] = {}
            for base in self.places.where:
                try:
                    raw = self.places._one(base, f"payloads/{tile}.json", limit=PAYLOADS_LIMIT)
                    held = json.loads(raw) if raw else None
                except (httpx.HTTPError, OSError, ValueError):
                    continue
                if isinstance(held, dict):   # every place's copy: one that is not what the log holds is passed over
                    for k, v in held.items():
                        if isinstance(v, dict):
                            got.setdefault(k, []).append(v)
            self._tiles[tile] = got
        for p in self._tiles[tile].get(str(e["seq"])) or []:
            if digest_json(p) == e.get("digest"):
                return p
        if e.get("kind") == order.BEACON:   # not copied yet: the registry's own route, 50 beacons at a time
            if e["seq"] not in self._fallback:
                self._fallback[e["seq"]] = None
                try:
                    r = self.http.get(f"{self.registry.rstrip('/')}/v1/bitcoin/beacons",
                                      params={"after": e["seq"] - 1, "limit": 50})
                    r.raise_for_status()
                    for b in r.json().get("beacons") or []:
                        if isinstance(b, dict) and isinstance(b.get("seq"), int) and isinstance(b.get("payload"), dict):
                            self._fallback[b["seq"]] = b["payload"]
                except (httpx.HTTPError, ValueError, AttributeError):
                    pass
            p = self._fallback[e["seq"]]
            return p if p is not None and digest_json(p) == e.get("digest") else None
        return None


def side_for(r: Any, opened: OpenedLog, http: httpx.Client) -> Side:
    """A Side from an entry of the list of registries (grantstamp.registries.Registry), its log opened under the
    policy the list pins for it."""
    folder = Source(r.anchors, http=http) if r.anchors else None

    def anchors(name: str, limit: int) -> bytes:
        if folder is None:   # no anchor folder on the list: no anchor counts, and nothing is read from here
            raise FileNotFoundError("the list names no anchor folder for this registry")
        got = folder._one(folder.where[0], name, limit=limit)   # read no further than the limit
        if got is None:
            raise FileNotFoundError(f"{name} is not in the anchor folder")
        return got
    return Side(registry=r.url, opened=opened, places=Source(*r.mirrors, r.url, http=http), anchors=anchors,
                outside=frozenset(r.outside), operator=r.operator, http=http, vetted=bool(r.vetted))


def _once(fetch: Callable[[str, int], bytes]) -> Callable[[str, int], bytes]:
    """A file of an anchor folder, read once for a proof, which reads the folder for each first map it tries."""
    held: dict[tuple[str, int], bytes] = {}

    def get(name: str, limit: int) -> bytes:
        if (name, limit) not in held:
            held[(name, limit)] = fetch(name, limit)
        return held[(name, limit)]
    return get


def _sha256(value: str) -> str:
    v = str(value).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", v):
        raise ProofError("a file's exact hash is 64 hexadecimal digits")
    return v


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


def holders(side: Side, sha256: str) -> dict[str, Any]:
    """Who holds a file's exact hash in a registry's current map, read here from its own log, hosts and token
    service: each holder's record and stamp, and its leaf opened under its upload's commitment in that log.
    Returns {"stamps": {canonical subject: {"listed", "name", "status", "exclusive", "uploads": [opened files]}},
    "errors": [why a holder's leaf did not open]}."""
    sha256 = _sha256(sha256)
    view = open_map(side.opened, side.places)
    notice = view.notice
    key = bytes.fromhex(notice["tokens"]["key"])
    answer = ask_tokens(side.registry, int(notice["epoch"]), {"exact": [sha256]}, side.http, token_key=key)
    if answer.get("key_id") != notice.get("key_id"):
        raise ProofError("the registry's token key is not the one its current map was made with")
    tok = answer["tokens"]["exact"][0]
    out = bytes.fromhex(answer["outputs"]["exact"][0])
    found = view.lookup({tok})
    sealed = open_entries(view, found, {tok: out}, {tok: "exact"})
    handles = [h for h in sealed.holders.get(tok, []) if h in sealed.files]
    mine = sealmap.log_id(side.opened.checkpoint.origin)

    def commitment(log: bytes, seq: int) -> dict[str, Any]:
        if log != mine:
            raise MapError("its upload is in another log: a stamp that moved, ordered with moves")
        return logged_commitment(side.opened, side.places, seq)

    opened = open_leaves(view, sealed, {h: [(tok, "exact", sha256)] for h in handles}, commitment)
    stamps: dict[str, dict[str, Any]] = {}
    for h in handles:
        st = sealed.stamps.get(sealed.files[h]["stamp"])
        f = opened["files"].get(h)
        if st is None or f is None:
            continue
        s = stamps.setdefault(f["subject"], {"listed": bool(st.get("listed")), "name": st.get("name"),
                                             "status": st.get("status"), "exclusive": bool(st.get("exclusive")),
                                             "uploads": []})
        s["uploads"].append(f)
    errors = [opened["errors"][h] for h in handles if h in opened["errors"]]
    errors += [f"the stamp of record {h} did not open" for h in handles
               if sealed.stamps.get(sealed.files[h]["stamp"]) is None]
    return {"stamps": stamps, "errors": errors}


def _next_change(opened: OpenedLog, m: int) -> int:
    """The entry after m at which the map of entry m stopped being the one checks read: the next map generation,
    or a new token key, whichever comes first, or past the end of the log as read."""
    for e in opened.entries(m):
        if e["seq"] > m and e.get("kind") in ("map.generation", "token.key"):
            return int(e["seq"])
    return opened.checkpoint.size + 1


def earlier(a: Side, a_upload: dict[str, Any], sha256: str, stamp_id: str,
            headers: order.Headers) -> tuple[dict[str, Any], list[order.Anchored]]:
    """A's first map that was current at an anchored, outside-cosigned checkpoint, and those anchors: the
    first-map documents after A's commitment entry are tried oldest first."""
    tried, why = 0, "no first-map evidence names A's upload"
    ask, asked = token_in(a.registry, a.http), {}

    def token(notice: dict[str, Any], sha: str) -> tuple[bytes, bytes]:   # one question for each week and key
        k = (notice.get("epoch"), str((notice.get("tokens") or {}).get("key")))
        if k not in asked:
            asked[k] = ask(notice, sha)
        return asked[k]

    for m, doc in first_map_docs(a.opened, a.places, a_upload["entry"]):
        if a_upload["entry"] not in doc.get("uploads", []):
            continue
        tried += 1
        if tried > FIRST_MAPS_TRIED:
            break
        try:
            fm = check_first_map(doc, a.opened, sha256, stamp_id=stamp_id, commit_entry=a_upload["entry"],
                                 place=a_upload["place"], token=token)
        except MapError as exc:
            why = f"first-map evidence that does not hold: {exc}"
            continue
        current = [x for x in order.anchors_before(a.opened, m, a.anchors, headers, a.outside,
                                                   below=_next_change(a.opened, m))
                   if fm["made"] <= x.when < fm["expires"]]
        if current:
            return fm, current
        why = "no anchored, outside-cosigned checkpoint shows A's first map as the one checks read"
    raise ProofError(why)


def later(b: Side, uploads: list[dict[str, Any]], headers: order.Headers) -> tuple[dict[str, Any], list[order.Beaconed]]:
    """B's earliest upload of the file and the beacons before it. Each upload must have logged its commitment in
    the next entry, and none may be an import: otherwise B's date is not known, and the pair stays unordered."""
    for u in uploads:
        if u["moved"]:
            raise ProofError("B's upload is an import of a stamp that moved: ordered with moves")
        if u["kind"] != "stamp.commit" or u["entry"] != u["upload"] + 1:
            raise ProofError("B's upload did not log its commitment in the next entry, so its date is not known")
    first = min(uploads, key=lambda u: u["upload"])
    order._outside(b.opened, b.outside)
    return first, order.beacons_before(b.opened, first["upload"], b.payload, headers)


def order_exact(a: Side, b: Side, sha256: str, stamp_id: str) -> dict[str, Any]:
    """Whether A's claim on a file, by its exact hash, could be found before each other stamp's upload of the
    file at registry B. stamp_id: A's stamp, which must be listed, active and exclusive at A.

    Returns {"first": "a" or None, "why", ...}: "a" when every stamp at B that holds the file came later, with
    each B stamp's result under "b". None means unordered."""
    a = replace(a, opened=OnceLog.of(a.opened), anchors=_once(a.anchors))
    b = replace(b, opened=OnceLog.of(b.opened))
    try:
        sha256 = _sha256(sha256)
        if not (a.vetted and b.vetted):
            raise ProofError("a registry that is not on the signed list: its operator and witnesses are not known")
        if operator_id(a.operator) == operator_id(b.operator):
            raise ProofError("one operator runs both registries: its stamps are not ordered against each other")
        if a.opened.checkpoint.origin == b.opened.checkpoint.origin or \
                {note._raw(v.public) for v in a.opened.policy.logs} & {note._raw(v.public) for v in b.opened.policy.logs}:
            raise ProofError("both sides are one log, or logs under one key")
        at_a, at_b = holders(a, sha256), holders(b, sha256)
        mine = at_a["stamps"].get(canonical_subject(stamp_id))
        if mine is None or not (mine["listed"] and mine["name"] == stamp_id and mine["status"] == "active"
                                and mine["exclusive"]):
            raise ProofError("A's stamp does not hold the file at A, listed, active and exclusive")
        if at_a["errors"] or at_b["errors"]:
            raise ProofError("a holder's leaf did not open: " + "; ".join((at_a["errors"] + at_b["errors"])[:3]))
        if not at_b["stamps"]:
            raise ProofError("no stamp at B holds the file")
        headers = headers_of(a, b)
        a_upload = min(mine["uploads"], key=lambda u: u["entry"])
        fm, anchored = earlier(a, a_upload, sha256, stamp_id, headers)
        results: dict[str, dict[str, Any]] = {}
        for subject, st in sorted(at_b["stamps"].items()):
            try:
                b_upload, beaconed = later(b, st["uploads"], headers)
            except (ProofError, MapError, order.OrderError) as exc:
                results[subject] = {"first": None, "why": str(exc)}
                continue
            pair = order.first(anchored, beaconed, headers)
            if pair is None:
                results[subject] = {"first": None, "why": "no anchor of A's first map is confirmed in a block that "
                                                          "a beacon before B's upload names, or in an ancestor of it"}
                continue
            x, y = pair
            results[subject] = {"first": "a", "upload": b_upload["upload"],
                                "anchor": {"size": x.size, "block": x.block_id},
                                "beacon": {"seq": y.seq, "block": y.block_id}}
    except (ProofError, MapError, order.OrderError) as exc:
        return {"first": None, "why": str(exc)}
    except Exception as exc:  # noqa: BLE001  (a host, a mirror or a token service can fail in any way)
        return {"first": None, "why": f"could not be read: {type(exc).__name__}: {exc}"[:300]}
    failed = [r["why"] for r in results.values() if r["first"] != "a"]
    return {"first": None if failed else "a",
            "why": f"a stamp at B that holds the file is not shown later: {failed[0]}" if failed
            else "A's first map was anchored before every upload of the file at B",
            "map_entry": fm["map_entry"], "generation": fm["generation"], "b": results}
