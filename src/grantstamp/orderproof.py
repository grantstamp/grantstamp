# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Order proofs (0.7, docs/design/0.7-order-proofs.md): whether a check can show that one stamp's claim on a
file could be found before another stamp's upload of it, at another registry. Exact copies first.

The four parts, each read here from the two logs and the places that copy them, each copy checked:

1. A's leaf: the file's exact hash opens under the commitment A's upload logged.
2. A's first map: a generation G, logged at entry M, let a check find A's claim on the file, and was current at an
   anchored checkpoint that a witness outside A's operator cosigned: the newest map then, unexpired, under the
   token key the log held. A dates from M.
3. The order: that anchor is confirmed in block X, a beacon in B's log before B's stamp's first upload names block
   Y, and X is Y or an ancestor of Y (grantstamp.order). An outside witness also cosigned each log as the proof
   reads it, and an audit checks that on the proof's own checkpoints.
4. B's leaves: every record of B's stamp that holds the hash opens under the commitment of its upload, logged in
   the very next entry, and B dates from the stamp's first upload in B's log. An import dates nothing.

Who holds the hash at each registry, and what opens, is worked out here from that registry's own log, map and
token service, never taken from the caller. Anything that does not hold leaves the pair unordered, and the
check asks. Stamps at one registry are ordered by its own log, and registries of one operator are never ordered
against each other. Only registries on the signed list count: a user's own addition names its own operator and
witnesses.
"""

from __future__ import annotations

import base64
import itertools
import json
import re
import time
import unicodedata
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Iterator, Sequence

import httpx

from . import commit, note, ots, order, sealmap, tlog
from .bitcoin import Header
from .checkmap import (FIRST_MAPS_FORMAT, TILE_LIMIT, UPLOAD_KINDS, MapError, MapView, _entry_at, ask_tokens,
                       canonical_subject, check_first_map, check_held, copies, entry_evidence, first_map_copies,
                       latest_entry, logged_commitment, open_entries, open_leaves, open_map, same_stamp, token_in,
                       with_records)
from .mirror import (BEACON_LIMIT, BUNDLE_LIMIT, CHECKPOINT_LIMIT, LogError, OpenedLog, Source, open_log,
                     read_entry, route_page)
from .normalization import nfkd
from .util import digest_json, loads

PAYLOADS_LIMIT = 64 << 20
PROOF_LIMIT = 4 << 20   # a proof is about 25 KB: an audit reads no larger file
BEACON_PAGE = 50        # beacons the registry's route gives at a time
FIRST_MAPS_TRIED = 32   # generations whose first-map copies each place serves are tried for one upload: evidence comes early


class ProofError(ValueError):
    """Why a pair cannot be ordered here. The pair stays unordered."""


@dataclass
class OnceLog(OpenedLog):
    """A log opened for one proof, or for a check that may make one: each entry bundle is read once, and each entry
    parsed once, only when it is read, as a proof walks both logs several times. A check keeps the bundles its
    answer read, the one that ends at its checkpoint among them, so the place that answered cannot withhold them
    from the proof afterwards. also: other places that serve the log. At the checkpoint it was opened at, a bundle
    or tile that its own place does not serve, or serves wrong, is read there instead, each copy checked against
    the signed tree."""
    held: dict[int, list[bytes]] = field(default_factory=dict, repr=False)
    also: tuple[str, ...] = ()
    parsed: dict[int, dict[str, Any]] = field(default_factory=dict, repr=False)

    @classmethod
    def of(cls, opened: OpenedLog, also: Sequence[str] = ()) -> "OnceLog":
        """The log as a OnceLog, which keeps what it has read. also: more places to read it at."""
        log = opened if isinstance(opened, cls) else cls(opened.source, opened.policy, opened.note, opened.verified,
                                                          opened.tiles)
        more = tuple(dict.fromkeys(w.rstrip("/") for w in also
                                   if w.rstrip("/") not in (*log.source.where, *log.also)))
        if more:
            log.also = (*log.also, *more)
            every = Source(*log.source.where, *log.also, http=log.source.http)
            log.tiles.each = lambda p: (data for _base, data in copies(every, p, TILE_LIMIT))
        return log

    def bundle(self, index: int, need: int | None = None) -> list[bytes]:
        """The entries of one bundle, each checked against this log's tree. need: how many of its first entries are
        wanted. Then a copy that holds fewer than the checkpoint's width may do, from a place whose log is smaller
        than this one and still holds them: an audit reads no entry past the proof's checkpoint."""
        width = tlog.tile_width(0, index, self.checkpoint.size)
        want = width if need is None else min(need, width)
        got = self.held.get(index)
        if got is not None and len(got) >= want:
            return got
        try:
            self.held[index] = super().bundle(index)
            return self.held[index]
        except Exception as first:  # noqa: BLE001  (a place can fail in any way: another may serve it)
            for base in self.also:
                try:
                    copy = self._copy_at(base, index, width)
                except Exception:  # noqa: BLE001
                    continue
                if len(copy) >= want:
                    if len(copy) > len(self.held.get(index) or []):
                        self.held[index] = copy
                    return copy
            raise first

    def _copy_at(self, base: str, index: int, width: int) -> list[bytes]:
        """A bundle as another place serves it, as much of it as this log's tree holds, each entry checked against
        that tree: at this checkpoint's width, or at the width the place's own checkpoint gives it, wider or
        narrower. That checkpoint only names the copy to try."""
        place = Source(base, http=self.source.http)
        widths = [width]
        try:
            text = place.get("checkpoint", first_only=True, limit=CHECKPOINT_LIMIT).decode("utf-8")
            theirs = tlog.tile_width(0, index, int(text.split("\n")[1]))
            if theirs and theirs != width:
                widths.append(theirs)
        except Exception:  # noqa: BLE001  (no size from there: its copy at this width may still do)
            pass
        for w in widths:
            try:
                got = tlog.decode_bundle(place.get(tlog.tile_path("entries", index, w), limit=BUNDLE_LIMIT))
            except Exception:  # noqa: BLE001
                continue
            if len(got) == w and all(tlog.leaf_hash(e) == self.tiles.subtree(0, index * tlog.TILE_WIDTH + j)
                                     for j, e in enumerate(got[:width])):
                return got[:width]
        raise LogError(f"{base} serves no copy of entry bundle {index} that this log's tree holds")

    def entry(self, seq: int) -> dict[str, Any]:
        """One entry, parsed once, and no other entry of its bundle parsed for it."""
        if seq not in self.parsed:
            if not 1 <= seq <= self.checkpoint.size:
                raise LogError(f"the log is read at {self.checkpoint.size} entries: no entry {seq}")
            index, j = divmod(seq - 1, tlog.TILE_WIDTH)
            e = read_entry(self.bundle(index, need=j + 1)[j], seq)
            if e.get("seq") != seq:
                raise LogError(f"entry at position {seq} says it is entry {e.get('seq')}")
            self.parsed[seq] = e
        return self.parsed[seq]

    def entries(self, after: int = 0) -> Iterator[dict[str, Any]]:
        """As OpenedLog.entries, each entry parsed once."""
        for seq in range(max(after, 0) + 1, self.checkpoint.size + 1):
            yield self.entry(seq)

    def back(self, before: int) -> Iterator[dict[str, Any]]:
        """The entries before entry `before`, newest first."""
        for seq in range(min(before - 1, self.checkpoint.size), 0, -1):
            yield self.entry(seq)


def operator_id(name: str) -> str:
    """One operator however its name is spelled: case, accents, spaces and punctuation aside, in any script. Two
    names that come to the same count as one operator, which only leaves more pairs unordered."""
    plain = "".join(c for c in nfkd(str(name)) if not unicodedata.combining(c))
    return re.sub(r"[\W_]+", " ", plain.casefold()).strip()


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
    vetted: bool = False
    _tiles: dict[int, dict[str, Any]] = field(default_factory=dict, repr=False)
    _fallback: dict[int, Any] = field(default_factory=dict, repr=False)

    def payload(self, e: dict[str, Any]) -> Any:
        """An entry's public payload, from a copy of its tile or the registry's route, or None. Only a payload whose
        digest is the entry's is given."""
        tile = (e["seq"] - 1) // tlog.TILE_WIDTH
        if tile not in self._tiles:
            got: dict[str, Any] = {}
            for base in [w for w in self.places.where if w != self.registry.rstrip("/")]:   # a registry serves none
                try:
                    raw = self.places._one(base, f"payloads/{tile}.json", limit=PAYLOADS_LIMIT)
                    held = loads(raw) if raw else None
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
                start = e["seq"]   # a proof reads beacons back from an upload: the page that ends at this one
                if isinstance(self.opened, OnceLog):
                    seen = 0
                    for x in self.opened.back(e["seq"]):
                        if x.get("kind") == order.BEACON:
                            if x["seq"] in self._fallback or seen == BEACON_PAGE - 1:
                                break
                            start, seen = x["seq"], seen + 1
                try:
                    page = route_page(self.http, f"{self.registry.rstrip('/')}/v1/bitcoin/beacons",
                                      {"after": start - 1, "limit": BEACON_PAGE}, BEACON_PAGE * BEACON_LIMIT)
                    for b in page.get("beacons") or []:
                        if isinstance(b, dict) and isinstance(b.get("seq"), int) and isinstance(b.get("payload"), dict):
                            self._fallback[b["seq"]] = b["payload"]
                except (httpx.HTTPError, OSError, ValueError, AttributeError):
                    pass
            p = self._fallback[e["seq"]]
            return p if p is not None and digest_json(p) == e.get("digest") else None
        return None


def anchor_folder(url: str, http: httpx.Client) -> Callable[[str, int], bytes]:
    """A registry's anchor folder, as the list names it: each file read no further than its limit. No folder on
    the list: no anchor counts, and nothing is read."""
    folder = Source(url, http=http) if url else None

    def anchors(name: str, limit: int) -> bytes:
        if folder is None:
            raise FileNotFoundError("the list names no anchor folder for this registry")
        got = folder._one(folder.where[0], name, limit=limit)
        if got is None:
            raise FileNotFoundError(f"{name} is not in the anchor folder")
        return got
    return anchors


def _policy_form(p: note.Policy) -> Any:
    return (sorted((v.name, v.vkey) for v in p.logs), sorted((n, v.vkey) for n, v in p.witnesses.items()),
            sorted((g, k, tuple(sorted(m))) for g, (k, m) in p.groups.items()), p.quorum)


def side_for(r: Any, opened: OpenedLog, http: httpx.Client) -> Side:
    """A Side from an entry of the list of registries (grantstamp.registries.Registry). opened: its log, which
    must have been opened under the policy the list pins for it, so that the witnesses the list calls outside are
    the ones whose cosignatures were checked."""
    if _policy_form(opened.policy) != _policy_form(r.policy()):
        raise ProofError(f"{r.url}'s log was not opened under the policy the list pins for it")
    return Side(registry=r.url, opened=opened, places=Source(*r.mirrors, r.url, http=http),
                anchors=anchor_folder(r.anchors, http), outside=frozenset(r.outside), operator=r.operator, http=http,
                vetted=bool(r.vetted))


@dataclass(frozen=True)
class Shown:
    """What one place shows of a registry's log: its signed checkpoint, and the log opened at it, or None where the
    place's tiles do not add up to it. A signed checkpoint alone can still show a second history."""
    place: str
    checkpoint: note.Checkpoint
    log: OnceLog | None


def logs_at(r: Any, http: httpx.Client) -> list[Shown]:
    """A registry's log as each place the list names shows it, under the policy the list pins. A place whose
    checkpoint does not verify, or that does not answer, shows nothing and is left out. One whose tiles do not add
    up to its checkpoint shows the checkpoint alone. Each log that opens reads a tile its own place does not serve
    right at the other places, each copy checked against its tree."""
    places = [*r.mirrors, r.url.rstrip("/") + "/log"]
    out = []
    for where in places:
        source = Source(where, http=http)
        try:
            text = source.get("checkpoint", first_only=True, limit=CHECKPOINT_LIMIT).decode("utf-8")
            cp = note.verify_checkpoint(text, r.policy()).checkpoint
        except Exception:  # noqa: BLE001  (a place can fail in any way: the next one may not)
            continue
        try:
            log: OnceLog | None = OnceLog.of(open_log(source, r.policy(), checkpoint_text=text), also=places)
        except Exception:  # noqa: BLE001
            log = None
        out.append(Shown(where, cp, log))
    return out


def one_history(shown: list[Shown], text: str, registry: str, policy: note.Policy) -> OnceLog:
    """The log an audit reads: the largest a place shows, once each checkpoint any place shows, and the one the
    proof names, is seen to be the start of it. Two signed checkpoints that are not one history raise TwoHistories.
    Where the largest log cannot show whether a checkpoint is part of it, as no place serves the tiles that would,
    or a place shows a larger checkpoint than any log that opens, a second history cannot be ruled out, and the
    audit stops there: LogError. A place that serves a wrong tile of the log is read through the others."""
    logs = [s.log for s in shown if s.log is not None]
    if not logs:
        raise LogError(f"{registry}: no place serves its log in full")
    big = max(logs, key=lambda o: o.checkpoint.size)
    points = [(s.checkpoint.size, s.checkpoint.root, s.place) for s in shown]
    try:
        cp = note.verify_checkpoint(str(text), policy).checkpoint
    except ValueError:
        cp = None   # check_proof says why the proof's checkpoint does not verify
    proof = [(cp.size, cp.root, "the proof")] if cp is not None and cp.origin == big.checkpoint.origin else []
    roots: dict[int, bytes] = {}
    for size, root, _where in points + proof:   # one size, two roots: two histories, whatever the tiles show
        if roots.setdefault(size, root) != root:
            raise TwoHistories(registry, size)
    points += [p for p in proof if p[0] <= big.checkpoint.size]   # one of more entries: check_proof says read fresher
    unknown = []
    for size, root, where in sorted(points):
        if size > big.checkpoint.size:
            unknown.append(f"{where} shows {size} entries, and its tiles do not add up to its checkpoint")
            continue
        try:
            here = tlog.Tree(size, big.tree.subtree).root()
        except Exception as exc:  # noqa: BLE001  (no place serves a tile as the tree has it)
            unknown.append(f"the log of {big.checkpoint.size} entries cannot be read back to {where}'s {size}: {exc}")
            continue
        if here != root:
            raise TwoHistories(registry, size)
    if unknown:
        raise LogError(f"{registry}: whether every place shows one history cannot be told, as {unknown[0]}")
    return big


def grading_shares() -> dict[str, int]:
    """How many shares open a record in a map this grantstamp grades with: a map that gives others is one a
    check of it refuses. From the grading code, which a check through maps runs, and so must a proof. A map of an
    older format gives those of its own layers (sealmap.held_shares)."""
    try:
        from grantstamp_server.matching import THRESHOLDS
    except ImportError:   # pragma: no cover  (no check through maps can run here either)
        raise ProofError("a proof needs the grading code that checks run: pip install grantstamp-server") from None
    return sealmap.thresholds(THRESHOLDS)


def _graded(view: MapView) -> None:
    """A map made with thresholds other than the grading code's is one a check refuses, so no proof reads it."""
    if view.notice["shares"] != sealmap.held_shares(grading_shares(), view.notice["format"]):
        raise MapError("the map's thresholds are not the ones this grantstamp grades with: update one of the two")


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


def holders(side: Side, sha256: str, *, record: bool = False) -> dict[str, Any]:
    """Who holds a file's exact hash in a registry's current map, read here from its own log, hosts and token
    service: each holder's record and stamp, and its leaf opened under its upload's commitment in that log.
    Returns {"stamps": {canonical subject: {"listed", "name", "status", "exclusive", "uploads": [opened files]}},
    "errors": [why a holder's leaf did not open]}. record: also what a proof carries, under "held": the map's
    entry for the hash with the records it names, and each leaf as a portable opening with its payload."""
    sha256 = _sha256(sha256)
    view, why = None, "no place serves the map the log names as current"
    for base in side.places.where:   # each place in turn, as a check does: one a generation behind is passed over
        try:
            view = open_map(side.opened, Source(base, http=side.places.http))
            break
        except (MapError, LogError, httpx.HTTPError, OSError, ValueError) as exc:
            why = f"{base}: {exc}"
    if view is None:
        raise MapError(why)
    _graded(view)
    # the rest of that generation, bundles, tiles and opening data, may come from any place: each copy is checked
    view.read_from(Source(base, *[w for w in side.places.where if w != base], http=side.places.http))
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

    opened = open_leaves(view, sealed, {h: [(tok, "exact", sha256)] for h in handles}, commitment, portable=record)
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
    got: dict[str, Any] = {"stamps": stamps, "errors": errors}
    if record:
        ev = entry_evidence(view, tok)
        if ev is not None:
            named = sealed.holders.get(tok, [])
            got["held"] = {"map_entry": int(latest_entry(side.opened)["seq"]), "notice": view.notice,
                           "index": view.index, **with_records(ev, view, named, sorted(
                               {sealed.files[h]["stamp"] for h in named if h in sealed.files}))}
    return got


def _next_change(opened: OpenedLog, m: int, until: int | None = None) -> int:
    """The entry after m at which the map of entry m stopped being the one checks read: the next map generation,
    or a new token key, whichever comes first, or past the last entry read. until: read no further than that
    entry, as an audit reads nothing past a proof's checkpoint. By default, the end of the log as read."""
    last = opened.checkpoint.size if until is None else min(until, opened.checkpoint.size)
    for e in itertools.islice(opened.entries(m), max(0, last - m)):   # entries m + 1 to last, and no further
        if e.get("kind") in ("map.generation", "token.key"):
            return int(e["seq"])
    return last + 1


def earlier(a: Side, a_upload: dict[str, Any], sha256: str,
            stamp_id: str) -> tuple[dict[str, Any], list[order.Anchor], dict[str, Any]]:
    """A's first map that was current at an anchored, outside-cosigned checkpoint, those anchors with the roots
    their timestamps reach, and the map's evidence as a proof carries it. The first-map documents after A's
    commitment entry are tried oldest first, each place's copy in turn."""
    why = "no first-map evidence names A's upload"
    ask, asked = token_in(a.registry, a.http), {}

    def token(notice: dict[str, Any], sha: str) -> tuple[bytes, bytes]:   # one question for each week and key
        k = (notice.get("epoch"), str((notice.get("tokens") or {}).get("key")))
        if k not in asked:
            asked[k] = ask(notice, sha)
        return asked[k]

    # Each place's copies count toward a cap of their own, so a place that serves documents naming the upload for
    # generations that hold no evidence for it uses up only its own. A generation whose evidence held is not tried
    # again at another place.
    tried_at: dict[str, int] = {}
    held: set[int] = set()
    for m, base, doc in first_map_copies(a.opened, a.places, a_upload["entry"]):
        uploads = doc.get("uploads")
        if not isinstance(uploads, list) or a_upload["entry"] not in uploads or m in held:
            continue
        tried_at[base] = tried_at.get(base, 0) + 1
        if tried_at[base] > FIRST_MAPS_TRIED:
            if all(tried_at.get(w, 0) > FIRST_MAPS_TRIED for w in a.places.where):
                break
            continue
        try:
            fm = check_first_map(doc, a.opened, sha256, stamp_id=stamp_id, commit_entry=a_upload["entry"],
                                 place=a_upload["place"], token=token, shares=grading_shares())
        except MapError as exc:
            why = f"first-map evidence that does not hold: {exc}"
            continue
        held.add(m)
        current = [x for x in order.anchor_roots(a.opened, m, a.anchors, a.outside, below=_next_change(a.opened, m))
                   if fm["made"] <= x.when < fm["expires"]]
        if current:
            _tok, out = token(doc["notice"], sha256)
            name = sealmap.first_map_name(out, fm["generation"], a_upload["entry"])
            carried = {"format": FIRST_MAPS_FORMAT, "map_entry": m, "notice": doc["notice"], "index": doc["index"],
                       "uploads": [a_upload["entry"]], "blobs": {name: fm["blob"]},
                       "bundles": {str(fm["leaf"] // tlog.TILE_WIDTH): fm["bundle"]}}
            return fm, current, carried
        why = "no anchored, outside-cosigned checkpoint shows A's first map as the one checks read"
    raise ProofError(why)


def first_upload(opened: OpenedLog, subject: str) -> int | None:
    """A stamp's first upload in a log, by its subject however the log names it: no map can hide that entry."""
    want = canonical_subject(subject)
    for e in opened.entries():
        if e.get("kind") in UPLOAD_KINDS and canonical_subject(e.get("subject")) == want:
            return int(e["seq"])
    return None


MAX_BEACONS = 24 * 400   # B's beacons read back from an upload: more than a year of hourly beacons


def _first_upload_ok(c: dict[str, Any] | None, first: int) -> None:
    """That a stamp's first upload logged its commitment in the next entry, and is no import: so it is a date."""
    if c is None or c["kind"] != "stamp.commit" or c["upload"] != first or c["moved"]:
        raise ProofError("the stamp's first upload at B is from before 0.7, or an import, so its date is not known")


def newest_map(opened: OnceLog, size: int) -> int | None:
    """The newest map generation's entry among the first `size` entries of a log: the map a check read then."""
    for e in opened.back(size + 1):
        if e.get("kind") == "map.generation":
            return int(e["seq"])
    return None


def later(b: Side, subject: str, uploads: list[dict[str, Any]],
          roots: set[bytes]) -> tuple[int, list[order.Beaconed], order.Headers]:
    """When a stamp at B dates from, the beacons before it, and their headers: the stamp's first upload in B's log,
    whatever upload of the file B's map names, so a map that leaves out an earlier upload of the file hides
    nothing. That upload, and each upload of the file the map names, must have logged its commitment in the next
    entry, and none may be an import: otherwise B's date is not known, and the pair stays unordered. Beacons are
    read back from the upload until their headers reach a block that one of these roots is the Merkle root of."""
    for u in uploads:
        if u["moved"]:
            raise ProofError("B's upload is an import of a stamp that moved: ordered with moves")
        if u["kind"] != "stamp.commit" or u["entry"] != u["upload"] + 1:
            raise ProofError("B's upload did not log its commitment in the next entry, so its date is not known")
    first = first_upload(b.opened, subject)
    if first is None or first > min(u["upload"] for u in uploads):
        raise ProofError("B's log does not hold the stamp's uploads as its map names them")
    c = logged_commitment(b.opened, b.places, first + 1) if first + 1 <= b.opened.checkpoint.size else None
    _first_upload_ok(c, first)
    order._outside(b.opened, b.outside)
    headers, beaconed = order.Headers(), []
    for e in OnceLog.of(b.opened).back(first):
        if e.get("kind") != order.BEACON:
            continue
        payload = b.payload(e)
        if payload is None or digest_json(payload) != e.get("digest"):
            continue
        try:
            tip = headers.add_beacon(payload)
        except order.OrderError:
            continue
        beaconed.append(order.Beaconed(tip.hash, int(e["seq"])))
        if any(headers.with_root(r) for r in roots) or len(beaconed) >= MAX_BEACONS:
            break
    return first, beaconed, headers


def order_exact(a: Side, b: Side, sha256: str, stamp_id: str, *, record: bool = False) -> dict[str, Any]:
    """Whether A's claim on a file, by its exact hash, could be found before each other stamp's upload of the
    file at registry B. stamp_id: A's stamp, which must be listed, active and exclusive at A.

    Returns {"first": "a" or None, "why", ...}: "a" when every stamp at B that holds the file came later, with
    each B stamp's result under "b". None means unordered. record: with "a", the proof as a document
    (grantstamp.order/1) under "proof", which check_proof checks again."""
    try:
        a = replace(a, opened=OnceLog.of(a.opened), anchors=_once(a.anchors))
        b = replace(b, opened=OnceLog.of(b.opened))
        sha256 = _sha256(sha256)
        if not (a.vetted and b.vetted):
            raise ProofError("a registry that is not on the signed list: its operator and witnesses are not known")
        if operator_id(a.operator) == operator_id(b.operator):
            raise ProofError("one operator runs both registries: its stamps are not ordered against each other")
        if a.opened.checkpoint.origin == b.opened.checkpoint.origin or \
                {note._raw(v.public) for v in a.opened.policy.logs} & {note._raw(v.public) for v in b.opened.policy.logs}:
            raise ProofError("both sides are one log, or logs under one key")
        at_a, at_b = holders(a, sha256, record=record), holders(b, sha256, record=record)
        mine = at_a["stamps"].get(canonical_subject(stamp_id))
        if mine is None or not (mine["listed"] and mine["name"] == stamp_id and mine["status"] == "active"
                                and mine["exclusive"]):
            raise ProofError("A's stamp does not hold the file at A, listed, active and exclusive")
        if at_b["errors"]:   # at B every holder counts; at A, only A's own stamp's leaves are read
            raise ProofError("a holder's leaf at B did not open: " + "; ".join(at_b["errors"][:3]))
        if not at_b["stamps"]:
            raise ProofError("no stamp at B holds the file")
        fm = anchors = carried = a_upload = None
        why = "no upload of A's stamp has first-map evidence"
        for up in sorted(mine["uploads"], key=lambda u: u["entry"]):   # the earliest that has evidence
            try:
                fm, anchors, carried = earlier(a, up, sha256, stamp_id)
                a_upload = up
                break
            except ProofError as exc:
                why = str(exc)
        if a_upload is None:
            raise ProofError(why)
        roots = {r for x in anchors for r in x.roots}
        results: dict[str, dict[str, Any]] = {}
        pairs: dict[str, tuple[order.Anchored, order.Beaconed, order.Headers]] = {}
        for subject, st in sorted(at_b["stamps"].items()):
            try:
                b_first, beaconed, headers = later(b, subject, st["uploads"], roots)
            except (ProofError, MapError, order.OrderError) as exc:
                results[subject] = {"first": None, "why": str(exc)}
                continue
            pair = order.first(order.blocks_of(anchors, headers), beaconed, headers)
            if pair is None:
                results[subject] = {"first": None, "why": "no anchor of A's first map is confirmed in a block that "
                                                          "a beacon before B's upload names, or in an ancestor of it"}
                continue
            x, y = pair
            pairs[subject] = (x, y, headers)
            results[subject] = {"first": "a", "upload": b_first,
                                "anchor": {"size": x.size, "block": x.block_id},
                                "beacon": {"seq": y.seq, "block": y.block_id}}
        proof = None
        if record and all(r["first"] == "a" for r in results.values()):
            proof = _document(a, b, sha256, stamp_id, a_upload, carried, at_a, at_b, pairs)
    except (ProofError, MapError, order.OrderError) as exc:
        return {"first": None, "why": str(exc)}
    except Exception as exc:  # noqa: BLE001  (a host, a mirror or a token service can fail in any way)
        return {"first": None, "why": f"could not be read: {type(exc).__name__}: {exc}"[:300]}
    failed = [r["why"] for r in results.values() if r["first"] != "a"]
    return {"first": None if failed else "a",
            "why": f"a stamp at B that holds the file is not shown later: {failed[0]}" if failed
            else "A's first map was anchored before every upload of the file at B",
            "map_entry": fm["map_entry"], "generation": fm["generation"], "b": results,
            "sizes": {"a": a.opened.checkpoint.size, "b": b.opened.checkpoint.size},
            **({"proof": proof} if proof is not None else {})}


# ---------------------------------------------------------------- a proof that travels (grantstamp.order/1)
PROOF_FORMAT = "grantstamp.order/1"


def _upload(f: dict[str, Any]) -> dict[str, Any]:
    """One opened upload of the file, as a proof carries it: its entries, the file's place, the commitment
    entry's payload, and the exact leaf as an opening that payload alone checks."""
    (leaf,) = [x for x in f["leaves"] if x["layer"] == commit.FILE]
    return {"upload": f["upload"], "entry": f["entry"], "place": f["place"], "payload": f["payload"],
            "opening": leaf["opening"]}


def _document(a: Side, b: Side, sha256: str, stamp_id: str, a_upload: dict[str, Any], carried: dict[str, Any],
              at_a: dict[str, Any], at_b: dict[str, Any],
              pairs: dict[str, tuple[order.Anchored, order.Beaconed, order.Headers]]) -> dict[str, Any]:
    """The proof that order_exact found, as a document that check_proof checks again: what it rests on, and
    what hosts may drop (docs/design/0.7-order-proofs.md, A proof)."""
    anchors: dict[int, dict[str, Any]] = {}
    chain: dict[bytes, Any] = {}
    stamps = []
    for subject, (x, y, headers) in sorted(pairs.items()):
        if x.size not in anchors:
            anchors[x.size] = {"file": x.file, "checkpoint": a.anchors(x.file, order.ANCHOR_LIMIT).decode("utf-8"),
                               "ots": base64.b64encode(a.anchors(x.file + ".ots", ots.MAX_FILE)).decode()}
        for h in headers.between(x.block, y.block):
            chain.setdefault(h.hash, h)
        payload = b.payload(_entry_at(b.opened, y.seq))
        first = first_upload(b.opened, subject)
        stamps.append({"subject": subject, "uploads": [_upload(u) for u in at_b["stamps"][subject]["uploads"]],
                       "first": {"upload": first,
                                 "payload": logged_commitment(b.opened, b.places, first + 1)["payload"]},
                       "anchor": x.size, "beacon": {"seq": y.seq, "payload": payload}})
    return {"format": PROOF_FORMAT, "made": int(time.time()), "sha256": sha256,
            "a": {"registry": a.registry, "checkpoint": a.opened.note, "stamp": stamp_id, "upload": _upload(a_upload),
                  "held": at_a["held"], "first_map": carried, "anchors": [anchors[k] for k in sorted(anchors)]},
            "b": {"registry": b.registry, "checkpoint": b.opened.note, "held": at_b["held"], "stamps": stamps},
            "headers": [h.raw.hex() for h in chain.values()]}


TwoHistories = order.TwoHistories


def _held_checkpoint(side: Side, text: str) -> int:
    """That the side's log, as read now under its pinned policy, holds a checkpoint a proof was made at: signed by
    the log, cosigned by a witness outside the registry, and the same root at that size. Returns its size. The log
    read now need not be one an outside witness cosigned: what the proof rests on is in this checkpoint, and a
    registry whose own witness is ahead of the outside one still holds it."""
    try:
        verified = note.verify_checkpoint(str(text), side.opened.policy)
    except ValueError as exc:
        raise ProofError(f"the proof's checkpoint of {side.registry} does not verify: {exc}") from None
    if not set(verified.cosigned) & side.outside:
        raise ProofError(f"the proof's checkpoint of {side.registry} is cosigned by no witness outside it")
    cp = verified.checkpoint
    if cp.origin != side.opened.checkpoint.origin:
        raise ProofError(f"the proof's checkpoint is of another log than {side.registry}'s")
    if cp.size > side.opened.checkpoint.size:
        raise ProofError(f"{side.registry}'s log is read at fewer entries than the proof was made at: read it fresher")
    if tlog.Tree(cp.size, side.opened.tree.subtree).root() != cp.root:
        raise TwoHistories(side.registry, cp.size)
    return cp.size


def _held_then(side: Side, held: Any, size: int, sha256: str) -> dict[str, Any]:
    """Who held the file in the map a check read at the proof's checkpoint: the carried entry must be in the
    newest map generation among the checkpoint's entries, so that the proof's "then" is its checkpoint's."""
    if not isinstance(held, dict) or newest_map(side.opened, size) != held.get("map_entry"):
        raise ProofError(f"the proof's map of {side.registry} is not the newest at the checkpoint it names")
    if _next_change(side.opened, int(held["map_entry"]), size) <= size:   # a new token key: checks then read no map
        raise ProofError(f"a new token key of {side.registry} came between the proof's map and its checkpoint")
    return check_held(held, side.opened, sha256, token_in(side.registry, side.http), grading_shares())


def _leaf(u: dict[str, Any], logged: dict[str, Any], sha256: str) -> None:
    """That a carried opening is the file's exact hash at its place, under the commitment its upload logged, in a
    part shaped as a map's layer has it and within its cap, as the prover's check of the paged opening requires."""
    got = commit.check_opening(u["opening"], logged)
    if (got["layer"], got["value"], got["file"]) != (commit.FILE, sha256, int(u["place"])):
        raise ProofError("an opened leaf that is not the file's exact hash at its place")
    if not commit.grading_ok(got["layer"], got["n"], got["meta"]) or got["n"] > commit.cap(got["layer"], got["meta"]):
        raise ProofError("an opened leaf whose part is not shaped as a map's layer has it")


def _carried_anchors(carried: list[dict[str, Any]]) -> Callable[[str, int], bytes]:
    """An anchor folder that holds only the anchors a proof carries."""
    files: dict[str, bytes] = {}
    index = []
    for x in carried:
        name, text = str(x["file"]), str(x["checkpoint"])
        cp = note.Checkpoint.parse(note.split_note(text)[0])
        index.append({"size": cp.size, "file": name})
        files[name] = text.encode("utf-8")
        files[name + ".ots"] = base64.b64decode(x["ots"], validate=True)
    files["index.json"] = json.dumps({"anchors": index}).encode()

    def fetch(name: str, limit: int) -> bytes:
        if name not in files or len(files[name]) > limit:
            raise FileNotFoundError(name)
        return files[name]
    return fetch


def check_proof(doc: dict[str, Any], a: Side, b: Side) -> dict[str, Any]:
    """Check a proof of order again (grantstamp.order/1), as grantstamp audit does. a and b: the two registries
    as the list names them, with their logs opened now under the policies the list pins. Each log must still
    hold the checkpoint the proof was made at, and every rule of order_exact must hold again, from the logs and
    what the proof carries: A's leaf and first map, its anchor's time and size, who held the file at B in the map
    the check read, each of their leaves and earliest uploads, the beacon before each, and the headers between.
    Token outputs are asked again, blinded. Returns {"ok": True or False, "why", ...}. A log that no longer
    holds the proof's checkpoint is named under "two_histories"."""
    a = replace(a, opened=OnceLog.of(a.opened))
    b = replace(b, opened=OnceLog.of(b.opened))
    try:
        if not isinstance(doc, dict) or doc.get("format") != PROOF_FORMAT:
            raise ProofError("not a proof of order this grantstamp reads")
        sha256 = _sha256(doc["sha256"])
        pa, pb = doc["a"], doc["b"]
        if (pa["registry"], pb["registry"]) != (a.registry, b.registry):
            raise ProofError("the proof is for other registries")
        if not (a.vetted and b.vetted):
            raise ProofError("a registry that is not on the signed list: its operator and witnesses are not known")
        if operator_id(a.operator) == operator_id(b.operator):
            raise ProofError("one operator runs both registries: its stamps are not ordered against each other")
        if a.opened.checkpoint.origin == b.opened.checkpoint.origin or \
                {note._raw(v.public) for v in a.opened.policy.logs} & {note._raw(v.public) for v in b.opened.policy.logs}:
            raise ProofError("both sides are one log, or logs under one key")
        a_size = _held_checkpoint(a, pa["checkpoint"])
        b_size = _held_checkpoint(b, pb["checkpoint"])

        stamp_id, up = str(pa["stamp"]), pa["upload"]           # A's leaf, under its upload's commitment
        logged = logged_commitment(a.opened, None, int(up["entry"]), up["payload"])
        if same_stamp(logged["subject"], stamp_id) is None or logged["upload"] != up["upload"]:
            raise ProofError("A's commitment entry is not for this stamp's upload")
        _leaf(up, logged, sha256)
        held_a = _held_then(a, pa.get("held"), a_size, sha256)   # A's stamp held it then, listed, active, exclusive
        a_log = sealmap.log_id(a.opened.checkpoint.origin)
        ours = [rec for rec in held_a["files"].values() if rec["upload"] and (
            rec["upload"]["log"], rec["upload"]["entry"], rec["upload"]["place"]) == (a_log, int(up["entry"]),
                                                                                   int(up["place"]))]
        st_a = held_a["stamps"].get(ours[0]["stamp"]) if len(ours) == 1 else None
        if st_a is None or not (st_a["listed"] and st_a["status"] == "active" and st_a["exclusive"]
                                and st_a["name"] == stamp_id):
            raise ProofError("at the proof's checkpoint, A's stamp did not hold the file, listed, active and exclusive")
        fm = check_first_map(pa["first_map"], a.opened, sha256, stamp_id=stamp_id, commit_entry=int(up["entry"]),
                             place=int(up["place"]), token=token_in(a.registry, a.http), shares=grading_shares())
        headers = order.Headers()                                 # they check each other by their links
        headers.add(Header.from_hex(h) for h in doc["headers"])
        m = fm["map_entry"]
        if not int(up["entry"]) < m <= a_size:
            raise ProofError("A's first map is not after its commitment and within the proof's checkpoint")
        try:   # only what the proof's checkpoint of A holds: anchors of more entries do not count
            anchored = [x for x in order.anchors_before(a.opened, m, _carried_anchors(pa["anchors"]), headers,
                                                        a.outside, below=_next_change(a.opened, m, a_size),
                                                        view_outside=False)
                        if fm["made"] <= x.when < fm["expires"]]
        except TwoHistories as exc:
            raise TwoHistories(a.registry, exc.size) from None

        held = _held_then(b, pb.get("held"), b_size, sha256)     # who held it at B then
        mine = sealmap.log_id(b.opened.checkpoint.origin)
        named: dict[tuple[int, int], dict[str, Any]] = {}
        for rec in held["files"].values():
            u = rec["upload"]
            if not u or u["log"] != mine:
                raise ProofError("B held the file from an upload in another log: a stamp that moved")
            if not int(u["entry"]) < int(pb["held"]["map_entry"]):   # a map names only uploads logged before it
                raise ProofError("a record at B names an upload logged after the map that holds it")
            if (u["entry"], u["place"]) in named:
                raise ProofError("two records at B name the same place in one upload")
            named[(u["entry"], u["place"])] = rec
        uploads = [(st, u) for st in pb["stamps"] for u in st["uploads"]]
        carried = {(int(u["entry"]), int(u["place"])) for _st, u in uploads}
        if carried != set(named) or len(carried) != len(uploads) \
                or len({st["subject"] for st in pb["stamps"]}) != len(pb["stamps"]):
            raise ProofError("the proof does not account for every file B held, each once")
        results: dict[str, dict[str, Any]] = {}
        for st in pb["stamps"]:
            earliest = None
            for u in st["uploads"]:
                lc = logged_commitment(b.opened, None, int(u["entry"]), u["payload"])
                rec = named[(int(u["entry"]), int(u["place"]))]
                srec = held["stamps"][rec["stamp"]]
                if lc["subject"] != st["subject"] or lc["upload"] != u["upload"]:
                    raise ProofError("a B upload that is not the stamp's the proof names")
                if srec["listed"] and same_stamp(srec["name"], lc["subject"]) is None:
                    raise ProofError("a B record whose commitment entry names another stamp")
                if lc["moved"]:
                    raise ProofError("B's upload is an import of a stamp that moved: ordered with moves")
                if lc["kind"] != "stamp.commit" or lc["entry"] != lc["upload"] + 1:
                    raise ProofError("B's upload did not log its commitment in the next entry, so its date is not known")
                _leaf(u, lc, sha256)
                earliest = lc["upload"] if earliest is None else min(earliest, lc["upload"])
            first = first_upload(b.opened, st["subject"])        # the stamp's date, as order_exact takes it
            if earliest is None or first is None or first > earliest or first != int(st["first"]["upload"]):
                raise ProofError("the proof does not date a B stamp from its first upload in B's log")
            _first_upload_ok(logged_commitment(b.opened, None, first + 1, st["first"]["payload"]), first)
            seq, payload = int(st["beacon"]["seq"]), st["beacon"]["payload"]
            e = _entry_at(b.opened, seq)
            if e.get("kind") != order.BEACON or not seq < first or digest_json(payload) != e.get("digest"):
                raise ProofError("the proof's beacon is not one in B's log before the stamp's earliest upload")
            y = order.Beaconed(headers.add_beacon(payload).hash, seq)
            if order.first([x for x in anchored if x.size == int(st["anchor"])], [y], headers) is None:
                raise ProofError("the proof's anchor of A's first map is not confirmed in the beacon's block, or in "
                                 "an ancestor of it")
            results[st["subject"]] = {"upload": first, "beacon": seq}
    except TwoHistories as exc:
        return {"ok": False, "why": str(exc), "two_histories": exc.registry}
    except (ProofError, MapError, order.OrderError, commit.OpeningError, LookupError, TypeError, ValueError) as exc:
        return {"ok": False, "why": str(exc)[:300] or type(exc).__name__}
    except Exception as exc:  # noqa: BLE001  (a host, a mirror or a token service can fail in any way)
        return {"ok": False, "why": f"could not be read: {type(exc).__name__}: {exc}"[:300]}
    return {"ok": True, "why": "A's first map was anchored before every upload of the file at B that the proof names",
            "map_entry": m, "b": results, "checkpoints": {"a": a_size, "b": b_size}}
