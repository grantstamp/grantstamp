# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Match a query bundle against registered stamps and grade the evidence.

For every query file we collect evidence per registered file:
  exact    identical SHA-256
  chunks   share of content-defined chunks in common (either direction)
  strings  share of strings / literals in common (either direction)
  symbols  share of identifier-like strings in common (stricter thresholds)
  winnow   share of code fingerprints in common (either direction). On a plain-text file it lifts a match
           above low only when strings or chunks agree on the same pair (0.7.4, see PROSE_KINDS)
  prose    share of prose fingerprints in common (either direction): the letters and digits of plain text,
           whatever their case, spacing or line breaks (0.7.5)
  dhash    Hamming distance between image hashes
  marker   an embedded marker or signed manifest naming the stamp

Evidence is graded into bands: exact > high > medium > low > none. The rules
are deliberately conservative and documented in docs/04-implementation.md; the
benchmark in bench/ measures them. Known background features never count.

A feature or an exact hash counts for the files of the first owners to hold it here, in the order their files
came to this registry: the first common_owners - 1 owners, and at most the first MAX_HOLDERS of their files
(0.7.2). Later holders never take anything from earlier ones, so opening accounts or registering many files
cannot erase anyone's match. Third-party files (signed by a key their owner has not proven) hold nothing. A
file registered over an earlier stamp because its owner signed it (cond_key) counts only for a checked file
that the caller reports as signed with that same key.
"""

from __future__ import annotations

import json
import re
import time

from array import array
from dataclasses import dataclass, field
from typing import Any, Callable, Collection, Iterable, Iterator, Mapping, Sequence

import numpy as np

from grantstamp.fingerprint.background import filter_layer
from .bundles import Features, numbers
from .db import Lookup
from .store import LAYER_COLUMNS, LAYER_IDS, Store

BANDS = ("none", "low", "medium", "high", "exact")
RANK = {b: i for i, b in enumerate(BANDS)}
SIM_LAYERS = ("chunks", "strings", "winnow", "symbols", "prose")

# (min hits, min containment) per band, per layer
THRESHOLDS = {
    "chunks": {"high": (4, 0.5), "medium": (4, 0.2), "low": (8, 0.05)},
    "strings": {"high": (20, 0.6), "medium": (6, 0.3), "low": (10, 0.1)},
    "winnow": {"high": (10, 0.5), "medium": (6, 0.25), "low": (6, 0.1)},
    # letters and digits of plain text: about 46 features for each KiB, and none shared by chance (0.7.5). High
    # asks for 20, some 330 letters or 440 characters of text, so a sentence or two that two texts share is never
    # more than medium
    "prose": {"high": (20, 0.5), "medium": (6, 0.25), "low": (6, 0.1)},
    # identifier-like strings: shared by everything that links the same library
    "symbols": {"high": (60, 0.7), "medium": (25, 0.45), "low": (20, 0.15)},
    # features from a procedure the owner defined: the owner chose what counts, so ask for more of it
    "recipe": {"high": (12, 0.6), "medium": (8, 0.35), "low": (8, 0.1)},
}
# A pair that shares fewer features of a layer than its lowest band asks for reaches no band in it. A copy shares one
# hash, and is a match by itself
LEAST = {"exact": 1, **{name: min(hits for hits, _c in bands.values()) for name, bands in THRESHOLDS.items()}}
MAX_QUERY_RECIPES = 64
MAX_FEATURES = 262_144   # of one file's layer or procedure count: the first ones, as a registration keeps
# Winnow suits code: it turns every identifier into one token, so code survives renaming. In plain text most
# words are identifiers, so winnow alone says little there. On a file the checker's client calls plain text, it
# grades a pair low at most, unless strings or chunks agree on the same pair (fewest hits, least containment).
# Code is graded as before (0.7.4). When both files of a pair carry the prose layer and nothing agrees with winnow,
# winnow is left out of the pair: prose is the evidence that fits plain text (0.7.5). Stamps and clients from
# before 0.7.5 keep the rule above.
# When fewer than PROSE_MIN_REF prose features are found in common, some 2 KiB of text, the registered file's own
# side of the prose layer counts at most PROSE_SHORT_C: low at most. Otherwise a passage anyone could register
# first, such as a common notice or a famous speech, would claim through prose every text that quotes it (found in
# review, 15 December 2026). Other layers keep their own rules: a rule across layers was tried and dropped, since a
# registrant can send no prose layer (fifth review). The line is on what was found, so padding a registration does
# not lift it (second review). What was found is counted at the rate the two files are compared at, and never
# scaled up to the line: which features a rate keeps is public, so a registrant can pick, out of a long text, a
# passage whose features a rate keeps far more often than chance (seventh review). So inside a check large enough
# to be sampled, a registered text needs PROSE_MIN_REF features found at the check's rate. A checked file that is
# mostly the passage still matches by its own side. When the registered side set the rate and little was found,
# the part found is taken PROSE_MARGIN standard deviations low in the checked file's share (sixth review), and only
# that part, so a checked file that is all the passage keeps its share (seventh review).
PROSE_MIN_REF = 100
PROSE_SHORT_C = 0.2
PROSE_MARGIN = 3.0
PROSE_KINDS = ("text",)


def _lower(hits: Any, p: Any) -> Any:
    """Counts kept at the rates p, less PROSE_MARGIN standard deviations of each (binomial), at least 0."""
    return np.maximum(0.0, hits - PROSE_MARGIN * np.sqrt(hits * (1 - p)))


CORROBORATE = {"strings": (3, 0.1), "chunks": (3, 0.1)}
# An exact copy of a file this small says nothing about who owns it: empty files, stubs, markers of a package.
# The size is the checked file's own, which the checker measured, so a stamp cannot claim a small file is large.
MIN_EXACT_BYTES = 1024
MAX_QUERY_FILES = 5000   # the most files one bundle may hold: evidence names each, never fewer (0.7)
ROW_BUDGET = 250_000   # the rows, or checked features, that one step makes or counts at once (0.7.7, 0.7.8)
GROUP_COST = 500_000   # the most a group of checked files costs, whose pairs are made together (GROUPS, 0.7.8)
GRADE_PAIRS = 50_000   # about how many of a group's pairs are graded at once, with all their layers (GROUPS, 0.7.8)
READ_ROWS = 250_000   # the most rows of the feature table that one answer of the database holds (READS, 0.7.8)
TABLE_ROWS = 1_000_000   # a layer whose features make fewer rows than this is counted row by row (TABLES, 0.7.8)
TABLE_SHARED = 4         # a feature that fewer checked files hold stays out of the table: it would save too little
TABLE_FEATURES = 8192    # the most features one layer's table holds, 64 to a word
TABLE_WORDS = 2_000_000  # and the most words, of 8 bytes, it takes
MAX_COST = 300_000_000   # the most one request may cost (BOUNDS, 0.7.8). A row that matching makes costs 1, 70 ns here
ASK_COST, READ_COST, FILE_COST = 25, 20, 150   # what a feature asked for, a row read and a registered file read cost
HOLDER_COST, HOLDERS_COST = 20, 100  # a registered file whose holder is asked for, and a group of them (_Holders)
IMAGE_COST = 40                      # a registered image whose hash is read
LAYER_COST, GRADE_COST = 2, 8        # a pair that may reach a band in one layer, and one graded with all its layers
NAME_COST, STAMP_COST = 10, 500      # a file that a stamp matches, and a stamp found
ANSWER_COST = 2500                   # a stamp that an answer reads, judges and tells its owner of (app)
MAX_HELD = 128 << 20     # the most memory that one request may hold besides its features (BOUNDS, 0.7.8)
# What each of these takes of it. A checked file's layer or procedure, besides its features. A registered file that has
# a feature, first while such files are found, and then while the rows that name them are gone through. A file that may
# match, an image near a checked one, and a stamp. An owner who claims a file with a key of its own (_Req.learn_rivals)
HELD_LIST, HELD_FOUND, HELD_PLACED, HELD_FILE, HELD_IMAGE, HELD_STAMP, HELD_CLAIM = 300, 30, 5, 64, 48, 600, 450
HOLDERS_KEPT = 1_000_000   # the files whose holders a request keeps at once, at 19 bytes each (_Holders, 0.7.8)
# A feature or a hash counts for at most this many files, signed-only ones included: the first to hold it here.
# The check map's entries name at most this many files (grantstamp.sealmap.MAX_ITEMS), so matching keeps the same
# ones as the map (0.7.2).
MAX_HOLDERS = 1024
COND_PER_KEY = 64   # signed-only files of one key that a fingerprint counts for (0.7.2)
COND_ALL = 256      # and of all keys together, within MAX_HOLDERS


# An image hash with at most DHASH_FLAT bits set, or at most DHASH_FLAT clear, comes from an image that is flat, or
# nearly so, at the 9 by 8 pixels it is made from: empty images, icons whose shape is only in their alpha channel,
# the dark first frame of a terminal recording. Any two such hashes of one kind, both nearly clear or both nearly
# set, differ in at most 2 * DHASH_FLAT = 10 bits, so they would always match at medium or above, whatever the
# images show. They say nothing, and count for nothing in
# checks or at registration (0.7.7). In the lab's 151 repositories, such hashes made 6,597 of the 6,705 pairs of
# images of different repositories within 4 bits, and 14,832 of the 16,280 within 5 to 10. An exact copy of such an
# image still matches by its bytes.
DHASH_FLAT = 5


def informative(dhash: str) -> bool:
    """Whether an image hash, 16 hex digits, says anything about its image (DHASH_FLAT)."""
    bits = int(dhash, 16).bit_count()
    return DHASH_FLAT < bits < 64 - DHASH_FLAT


class QueryError(ValueError):
    pass


class TooMuch(QueryError):
    """A request past what one may take (BOUNDS)."""


_SHA256 = re.compile(r"[0-9a-f]{64}")
_STAMPS = "SELECT id, owner_id, status, created, seq FROM stamps WHERE id IN ({IN})"   # what a search needs of each
_NEVER = 1 << 62   # after any place of a pair
_TWO_TO = 2.0 ** np.arange(64)


def first_holders(fids: Any, owner_of: dict[int, Any], common_owners: int,
                  cond_of: dict[int, str | None] | None = None) -> list[int]:
    """The files a feature or hash counts for, of the live files that hold it: in the order they came to this
    registry (by id), the files of the first common_owners - 1 owners, and at most MAX_HOLDERS files in all (0.7.2).
    The registry's matching and the check map's builder both use it, so a check through a map grades alike.

    A file that counts only for copies signed with its key (cond_of) has places of its own: the first COND_PER_KEY
    of each key, and COND_ALL of all keys together. They take no owner's place among the first owners, and those
    take none of theirs. Otherwise accounts that took a publisher's files first, with a client that hid the
    signature, would keep its signed copies from it. The first owners' files fill the rest of the MAX_HOLDERS
    places, which is as many as a check map's entry names, so a flood under any key cannot stop a map being made."""
    cond_of = cond_of or {}
    ordered = sorted(set(fids))
    cond: list[int] = []
    per_key: dict[str, int] = {}
    for f in ordered:
        k = cond_of.get(f)
        if k and len(cond) < COND_ALL and per_key.get(k, 0) < COND_PER_KEY:
            per_key[k] = per_key.get(k, 0) + 1
            cond.append(f)
    room = MAX_HOLDERS - len(cond)
    owners: list[str] = []
    plain: list[int] = []
    for f in ordered:
        if cond_of.get(f):
            continue
        if len(plain) >= room:
            break
        o = owner_of[f]
        if o not in owners:
            if len(owners) >= common_owners - 1:
                continue
            owners.append(o)
        plain.append(f)
    return sorted(cond + plain)


HOLDING = ("active", "conflict")   # the stamps whose files hold a fingerprint: those a check and the map count


@dataclass
class QFile:
    idx: int
    path: str
    sha256: str
    size: int = 0
    layers: dict[str, tuple[int, Any]] = field(default_factory=dict)   # its rate, and its features sorted, each once
    dhash: str | None = None
    markers: list[str] = field(default_factory=list)
    manifest_stamp: str | None = None
    recipes: dict[str, tuple[int, Any]] = field(default_factory=dict)   # by procedure, as the layers
    signer: str | None = None   # the key that signs the file, as the caller's client read it (0.7.2)
    signer_read: bool = False   # the caller's client read this file's signature, so no signer means none (0.7.2)
    kind: str = ""              # the file's kind, as the caller's client detected it: "code", "text" and so on (0.7.4)


def _named(x: Any) -> bool:
    """Whether a value can name a stamp: text that a database can take, without control characters such as NUL
    or a lone surrogate, which PostgreSQL refuses (twenty-third review). Every client sends stamp ids."""
    if not isinstance(x, str) or len(x) > 200 or any(ord(c) < 32 or ord(c) == 127 for c in x):
        return False
    try:
        x.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def markers_of(e: dict[str, Any]) -> list[str]:
    """The stamps a file's markers name, as matching reads them: strings that can name a stamp, the first 16."""
    m = e.get("markers")
    return [x for x in m if _named(x)][:16] if isinstance(m, list) else []


def manifest_stamp_of(e: dict[str, Any]) -> str | None:
    """The stamp a file's manifest hint names, as matching reads it."""
    hint = e.get("manifest_hint") or {}
    return hint["stamp"] if isinstance(hint, dict) and _named(hint.get("stamp")) else None


def _first_kept(name: str, raw: Any) -> Any:
    """The first feature of a layer that the background list keeps, read a slice at a time: enough to know that a
    file carries the layer, for a search that leaves its evidence out (nineteenth review)."""
    raw = raw.u64()[:MAX_FEATURES] if isinstance(raw, Features) else list(raw)[:MAX_FEATURES]
    for start in range(0, len(raw), 512):
        part = raw[start:start + 512]
        kept = filter_layer(name, part if isinstance(part, np.ndarray) else numbers(part))
        if len(kept):
            return kept[:1]
    return np.zeros(0, dtype=np.uint64)


def parse_query(bundle: dict[str, Any], presence: tuple[str, ...] = ()) -> list[QFile]:
    """The files of a check. For a layer named in ``presence``, only whether the background list keeps any of its
    features, which is all that a search that leaves the layer's evidence out needs."""
    if not isinstance(bundle, dict) or not isinstance(bundle.get("files"), list):
        raise QueryError("bundle.files must be a list")
    files = bundle["files"]
    if len(files) > MAX_QUERY_FILES:
        raise QueryError(f"at most {MAX_QUERY_FILES} files per check; split the bundle")
    out = []
    for i, e in enumerate(files):
        if not isinstance(e, dict) or not isinstance(e.get("sha256"), str) or len(e["sha256"]) != 64:
            raise QueryError(f"file {i}: sha256 (64 hex chars) is required")
        try:
            size = max(0, int(e.get("size") or 0))
        except (TypeError, ValueError) as exc:
            raise QueryError(f"file {i}: size must be a number") from exc
        q = QFile(idx=i, path=e["path"][:512] if isinstance(e.get("path"), str) else "", sha256=e["sha256"].lower(),
                  size=size,
                  kind=e["kind"][:16] if isinstance(e.get("kind"), str) else "")
        for name in SIM_LAYERS:
            lay = e.get(name)
            if not lay:
                continue
            try:
                s = int(lay.get("s", 0))
                if name in presence:
                    hs = _first_kept(name, lay.get("h", []))
                else:
                    hs = filter_layer(name, numbers(lay.get("h", []))[:MAX_FEATURES])
            except (ValueError, TypeError, AttributeError) as exc:
                raise QueryError(f"file {i}: bad {name} layer") from exc
            if len(hs):
                q.layers[name] = (max(0, min(63, s)), np.unique(hs))
        own = e.get("recipes")
        if isinstance(own, dict):
            for rid, lay in list(own.items())[:MAX_QUERY_RECIPES]:
                try:
                    s = int(lay.get("s", 0))
                    h = lay.get("h", [])
                    hs = np.unique(numbers(h if isinstance(h, Features) else h[:MAX_FEATURES])[:MAX_FEATURES])
                except (ValueError, TypeError, AttributeError, KeyError) as exc:
                    raise QueryError(f"file {i}: bad recipes layer") from exc
                if len(hs) and isinstance(rid, str):
                    q.recipes[rid] = (max(0, min(63, s)), hs)
        d = e.get("dhash")
        if isinstance(d, str) and re.fullmatch(r"[0-9a-fA-F]{16}", d) and informative(d):
            q.dhash = d.lower()
        q.markers = markers_of(e)
        q.manifest_stamp = manifest_stamp_of(e)
        sb = e.get("signed_by")
        if isinstance(sb, dict) and isinstance(sb.get("key"), str) and re.fullmatch(r"[0-9a-f]{64}", sb["key"]):
            q.signer = sb["key"]
        # a client that reads signatures reads those of the Windows executables it reads in full, the only files that
        # can carry one (a signed-only claim names no other kind). A signature whose key it did not give was not
        # read: such a file proves nothing about its signer. Nor does one from a client of before 0.7.9, which says
        # "read": it passes over a signature that stands inside another
        q.signer_read = bundle.get("signers") == "all" and not e.get("truncated") \
            and (sb is None or q.signer is not None)
        out.append(q)
    return out


def _score(band: str, c: float) -> float:
    if band == "exact":
        return 1.0
    if band == "high":
        return round(0.8 + 0.2 * min(1.0, c), 3)
    if band == "medium":
        return round(0.5 + 0.3 * min(1.0, c), 3)
    if band == "low":
        return round(0.2 + 0.3 * min(1.0, c), 3)
    return 0.0


def _round4(x: Any) -> Any:
    """Python's round(v, 4) of each element of a float array: numpy's rounding, and Python's own wherever v * 10**4
    lies near a half, the only place where the two can differ. Bands compare rounded shares, so they must agree."""
    y = x * 1e4
    out = np.rint(y) / 1e4
    near = np.abs((y - np.floor(y)) - 0.5) < 1e-6
    if near.any():
        idx = np.flatnonzero(near)
        out[idx] = [round(float(v), 4) for v in x[idx]]
    return out


def _leading_zeros(h: Any) -> Any:
    """The leading zero bits of each unsigned 64-bit value. keep(h, s) holds exactly when s <= 0 or s is at most
    this count, so a rate keeps the features whose count reaches it."""
    rest = h.astype(np.uint64)
    length = np.zeros(rest.shape, dtype=np.int64)
    for shift in (32, 16, 8, 4, 2, 1):
        big = rest >= (np.uint64(1) << np.uint64(shift))
        length += np.where(big, shift, 0)
        rest = np.where(big, rest >> np.uint64(shift), rest)
    length += (rest != 0).astype(np.int64)
    return 64 - length


def _bands_of(layer: str, hits: Any, c: Any) -> Any:
    """The band of each pair in one layer (THRESHOLDS), as its rank: 0 none, 1 low, 2 medium, 3 high."""
    out = np.zeros(hits.shape, dtype=np.int8)
    for rank, band in ((1, "low"), (2, "medium"), (3, "high")):
        min_hits, min_c = THRESHOLDS[layer][band]
        out = np.where((hits >= min_hits) & (c >= min_c), np.int8(rank), out)
    return out


# The registered files that hold a feature of a layer, and those with an exact hash that are large enough to count
_BY_FEATURE = Lookup("feats", "file_id", "h", "layer = ?")
_BY_HASH = Lookup("files", "id", "sha256", "size >= ? AND COALESCE(third_party, 0) = 0")


class Budget:
    """What one request may still take, in time, as a cost, and in memory. Every search it makes takes from the same one
    (BOUNDS, 0.7.8). ``remedy``: what its caller can do about a request that is too large. ``need``: raises an error of
    its own when the server's process cannot take so many bytes more (memory.Watch). It is asked every LOOK seconds."""

    LOOK = 0.005

    def __init__(self, cost: int | None = None, held: int | None = None,
                 remedy: str = "Check fewer files at a time", need: Callable[[int], None] | None = None) -> None:
        self.max_cost = MAX_COST if cost is None else cost
        self.max_held = MAX_HELD if held is None else held
        self.remedy, self.need = remedy, need
        self.cost = self.held = 0
        self.looked = 0.0

    def spend(self, cost: int) -> None:
        if self.cost + cost > self.max_cost:   # not counted, as it is not done
            raise TooMuch(f"this request is too large to match at once: it costs more than {self.max_cost:,}, the "
                          f"most one request here may. {self.remedy}")
        self.cost += cost

    def hold(self, size: int) -> None:
        self.held += size
        self.room(0)

    def room(self, size: int) -> None:
        """Whether memory that one step takes for a while still fits."""
        if self.held + size > self.max_held:
            raise TooMuch("this request matches too much to answer at once: what it holds and finds takes more than "
                          f"{self.max_held / 2**20:,.0f} MB, the most one request here may. {self.remedy}")
        if self.need is not None and time.monotonic() - self.looked > self.LOOK:
            self.need(max(size, 0), held=self.held)
            self.looked = time.monotonic()


class _Holders:
    """Who holds each file that a request's rows name: its stamp's status, its owner, and the key it counts for if it
    is signed-only. Read for those files alone, so that a feature's first holders are counted before any file's own row
    is read (READS, 0.7.8). A third-party file holds nothing. A file is asked for once, unless a request names more
    than HOLDERS_KEPT of them: then it forgets those it has, and starts again."""

    _SQL = ("SELECT f.owner_id, f.cond_key, s.status, {IDS} FROM files f LEFT JOIN stamps s ON s.id = f.stamp_id "
            "WHERE COALESCE(f.third_party, 0) = 0 AND f.id IN ({IN}) GROUP BY f.owner_id, f.cond_key, s.status")

    def __init__(self, db: Any, budget: Budget, statuses: tuple[str, ...], common_owners: int,
                 registrant: str | None = None) -> None:
        self.db, self.budget, self.statuses, self.registrant = db, budget, statuses, registrant
        self.owners = max(common_owners - 1, 0)
        self.names: dict[tuple[str, Any], int] = {}   # an owner or a key, and its code
        self.of: list[Any] = []
        self._start()

    def _start(self) -> None:
        self.fid = np.zeros(0, dtype=np.int64)   # every file asked for so far, sorted, and the arrays in its order
        self.owner = self.key = np.zeros(0, dtype=np.int32)   # by code. key: -1 for a file that is not signed-only
        self.holds = self.asked = self.known = np.zeros(0, dtype=bool)

    def _code(self, kind: str, x: Any) -> int:
        if (kind, x) not in self.names:
            self.names[(kind, x)] = len(self.of)
            self.of.append(x)
        return self.names[(kind, x)]

    def read(self, fids: Any) -> Any:
        """The place of each of these files in fid, after reading those not asked for yet."""
        at = np.searchsorted(self.fid, fids)
        new = np.ones(len(fids), dtype=bool)
        if len(self.fid):
            new = self.fid[np.minimum(at, len(self.fid) - 1)] != fids
        if not new.any():
            return at
        ids = np.unique(fids[new])
        if len(self.fid) and len(self.fid) + len(ids) > HOLDERS_KEPT:
            self._start()
            ids = np.unique(fids)
        self.budget.spend(HOLDER_COST * len(ids))
        owner, key = (np.full(len(ids), -1, dtype=np.int32) for _ in range(2))
        holds, asked, known = (np.zeros(len(ids), dtype=bool) for _ in range(3))
        for r, of in self.db.grouped(self._SQL, "f.id", ids):
            self.budget.spend(HOLDERS_COST)
            i = np.searchsorted(ids, of)
            owner[i] = self._code("owner", r["owner_id"])
            key[i] = self._code("key", r["cond_key"]) if r["cond_key"] else -1
            holds[i] = r["status"] in HOLDING
            own = r["owner_id"] == self.registrant and r["status"] in HOLDING
            asked[i] = r["status"] in self.statuses and not own
            known[i] = True
        to = np.searchsorted(self.fid, ids)   # one array at a time, so little is held twice
        self.fid = np.insert(self.fid, to, ids)
        self.owner, self.key = np.insert(self.owner, to, owner), np.insert(self.key, to, key)
        self.holds, self.asked = np.insert(self.holds, to, holds), np.insert(self.asked, to, asked)
        self.known = np.insert(self.known, to, known)
        return np.searchsorted(self.fid, fids)

    def still(self, fs: Any) -> Any:
        """Of the files of one feature read so far, by id, those that can still count when the rest are read. Later
        files have larger ids, so each of first_holders()'s limits, taken by itself, keeps only first ones (READS)."""
        fs = np.unique(fs)   # a file counts once, however often an upload listed the feature
        at = self.read(fs)
        fs, at = fs[self.known[at]], at[self.known[at]]
        holds, asked, key = self.holds[at], self.asked[at], self.key[at]
        signed = np.flatnonzero(holds & (key >= 0))
        if len(signed):   # the first of each key, and of those the first of all keys
            k = key[signed]
            o = np.argsort(k, kind="stable")
            first = np.zeros(len(o), dtype=bool)
            first[o] = _nth(k[o]) < COND_PER_KEY
            signed = signed[first][:COND_ALL]
        plain = np.flatnonzero(holds & (key < 0))
        if len(plain):
            who, first_at = np.unique(self.owner[at[plain]], return_index=True)
            firsts = who[np.argsort(first_at, kind="stable")][:self.owners]
            plain = plain[np.isin(self.owner[at[plain]], firsts)][:MAX_HOLDERS]
        more = np.flatnonzero(~holds & asked)[:MAX_HOLDERS]
        return fs[np.sort(np.concatenate([signed, plain, more]))]


class _Reads:
    """The registered files that hold a request's features or have its exact hashes, asked for many values at a time,
    with at most READ_ROWS rows in one answer (READS). Every row that a checked feature has counts once toward the
    request's cost (BOUNDS)."""

    def __init__(self, db: Any, budget: Budget, holders: _Holders) -> None:
        self.db, self.budget, self.holders = db, budget, holders

    def features(self, layer: int, keys: Any, *, whole: bool = True) -> Iterator[tuple[Any, Any]]:
        """(place in keys, file id) of each row of these features, as int64 arrays, the places in order from one batch
        to the next. keys: int64, each once. A batch holds at most READ_ROWS rows. whole: every row of a feature that
        can count comes in one batch. Otherwise a very common one's rows may come in several."""
        return self._gathered(self._read(_BY_FEATURE, keys, [layer], whole))

    def copies(self, shas: list[str]) -> Iterator[tuple[Any, Any]]:
        """(place in shas, file id) of the registered files of 1 KiB or more with these hashes, as features() gives
        its rows."""
        return self._gathered(self._read(_BY_HASH, shas, [MIN_EXACT_BYTES], True))

    @staticmethod
    def _gathered(answers: Iterable[tuple[Any, Any]]) -> Iterator[tuple[Any, Any]]:
        """The answers joined, as many as READ_ROWS rows hold, so that who holds their files is asked for once."""
        got: list[tuple[Any, Any]] = []
        n = 0
        for x in answers:
            if got and n + len(x[0]) > READ_ROWS:
                some, got, n = _joined(got), [], 0   # the answers themselves can go
                yield some
            got.append(x)
            n += len(x[0])
        if n:
            yield _joined(got)

    def _read(self, what: Lookup, values: Any, params: list[Any], whole: bool) -> Iterator[tuple[Any, Any]]:
        """The rows of these values, answer by answer. An answer that would hold more than READ_ROWS rows is not sent.
        Then each value's rows are counted, and runs of values that fit are asked for. Halving until it fits took up
        to forty reads for each very common feature (0.7.8)."""
        i, size = 0, self.db.many
        self.budget.spend(ASK_COST * len(values))
        plan: list[int] = []   # how many values each next read asks for, the last first, once their rows are counted
        while i < len(values):
            n = plan.pop() if plan else min(size, len(values) - i)
            part = values[i:i + n]
            got = self.db.found(what, part, params, READ_ROWS)
            if got is None and n > 1:
                plan.extend(self._runs(self.db.counts(what, part, params))[::-1])
                continue
            if got is None:   # one value with more rows than an answer holds
                yield from self._pages(what, part[0], params, i, whole)
            else:
                self.budget.spend(READ_COST * len(got[0]))
                yield got[0] + i, got[1]
                # as many values next as fill about half of what an answer holds, at the rate these did
                size = min(self.db.many, max(1, READ_ROWS // 2 * n // max(len(got[0]), 1)))
            i += n

    @staticmethod
    def _runs(rows: Any) -> list[int]:
        """The lengths of runs of values whose rows fit one answer. A value that alone has more is a run of its own."""
        ends = np.cumsum(rows)
        out, lo = [], 0
        while lo < len(rows):
            hi = max(lo + 1, int(np.searchsorted(ends, ends[lo] - rows[lo] + READ_ROWS, side="right")))
            out.append(hi - lo)
            lo = hi
        return out

    def _pages(self, what: Lookup, value: Any, params: list[Any], place: int, whole: bool) -> Iterator[tuple[Any, Any]]:
        """The files of one very common value, in the order of their ids, READ_ROWS at a time. whole: only those that
        can still count are kept from one page to the next."""
        kept, after = np.zeros(0, dtype=np.int64), -1
        while True:
            fs = self.db.page(what, value, params, after, READ_ROWS)
            self.budget.spend(READ_COST * len(fs))
            if whole:
                kept = self.holders.still(np.concatenate([kept, fs]))
            elif len(fs):
                yield np.full(len(fs), place, dtype=np.int64), fs
            if len(fs) < READ_ROWS:
                break
            after = int(fs.max())   # no database promises the order in which it packs them
        if whole:
            yield np.full(len(kept), place, dtype=np.int64), kept


def _each_once(parts: list[Any]) -> Any:
    """The numbers of some arrays, in order, each once. A request can send millions, so little is held twice."""
    out = np.concatenate(parts)
    out.sort()
    new = np.ones(len(out), dtype=bool)
    np.not_equal(out[1:], out[:-1], out=new[1:])
    return out if new.all() else out[new]


def _heads(groups: Any) -> Any:
    """Where each group's rows begin. Rows of a group stand together."""
    return np.flatnonzero(np.r_[True, groups[1:] != groups[:-1]]) if len(groups) else np.zeros(0, dtype=np.int64)


def _nth(groups: Any) -> Any:
    """The place of each row among its group's rows, from 0. Rows of a group stand together, groups in order."""
    return np.arange(len(groups)) - np.searchsorted(groups, groups, "left")


def _first_holders_in(ks: Any, fs: Any, holders: _Holders) -> tuple[Any, Any]:
    """Of one batch's rows, (place of a feature or hash, file id), every row of a feature among them, those that
    count, in the order of the places. For each feature: its first holders (first_holders) that the search asks for,
    by id, then the files of stamps asked for that hold nothing, such as suspended ones, by id: at most MAX_HOLDERS
    of them, and in no one's place. Otherwise two suspended stamps would take both places in a conflict check, and
    hide the live stamp behind them. Batches come in the order of the places, so what they give joins in order."""
    none = np.zeros(0, dtype=np.int64)
    o = np.lexsort((fs, ks))
    ks, fs = ks[o], fs[o]
    if len(ks):   # a file counts once for each feature, and a third-party file for none
        once = np.r_[True, (ks[1:] != ks[:-1]) | (fs[1:] != fs[:-1])]
        ks, fs = ks[once], fs[once]
    at = holders.read(fs)
    known = holders.known[at]
    ks, fs, at = ks[known], fs[known], at[known]
    if not len(ks):
        return none, none
    starts = _heads(ks)
    n = len(starts)   # the features here, each a group of rows
    grp = np.repeat(np.arange(n), np.diff(np.r_[starts, len(ks)]))
    holds, asked, key = holders.holds[at], holders.asked[at], holders.key[at]
    # Signed-only files have places of their own: for each feature, the first COND_PER_KEY of each key, and of those the
    # first COND_ALL. The other files have the rest of MAX_HOLDERS
    signed = np.flatnonzero(holds & (key >= 0))
    room = np.full(n, MAX_HOLDERS)
    if len(signed):
        who = grp[signed] * len(holders.of) + key[signed]
        o = np.argsort(who, kind="stable")
        first = np.zeros(len(signed), dtype=bool)
        first[o] = _nth(who[o]) < COND_PER_KEY
        signed = signed[first]
        signed = signed[_nth(grp[signed]) < COND_ALL]
        room -= np.bincount(grp[signed], minlength=n)
    # Each owner's first file for each feature, and the owners of a feature in the order of those. The files of the
    # first common_owners - 1 of them count, as many as there is room for
    rows = np.flatnonzero(holds & (key < 0))
    if len(rows):
        who = grp[rows] * len(holders.of) + holders.owner[at[rows]]
        o = np.argsort(who, kind="stable")
        head = np.r_[True, who[o][1:] != who[o][:-1]]
        first = rows[o][head]                 # the first row of each feature and owner, by feature and owner
        by = np.lexsort((first, grp[first]))  # and by feature and that row
        allowed = np.zeros(len(first), dtype=bool)
        allowed[by] = _nth(grp[first][by]) < holders.owners
        mine = np.zeros(len(rows), dtype=bool)
        mine[o] = allowed[np.cumsum(head) - 1]
        rows = rows[mine]
        rows = rows[_nth(grp[rows]) < room[grp[rows]]]
    count = np.concatenate([signed, rows])
    count = count[asked[count]]   # of those, the ones a search asks for
    # then the files of stamps asked for that hold nothing, MAX_HOLDERS at most, in no one's place
    more = np.flatnonzero(~holds & asked)
    more = more[_nth(grp[more]) < MAX_HOLDERS]
    out = np.concatenate([count, more])
    o = np.lexsort((fs[out], np.r_[np.zeros(len(count), dtype=np.int8), np.ones(len(more), dtype=np.int8)], grp[out]))
    return ks[out[o]], fs[out[o]]


class _Growing:
    """An array of whole numbers that grows a batch at a time. A list of batches, joined at the end, would be held
    twice then. Numbers of four bytes become eight when a batch has one that needs them."""

    def __init__(self, dtype: Any) -> None:
        self.dtype, self.data = np.dtype(dtype), bytearray()

    def add(self, x: Any) -> None:
        if self.dtype == np.int32 and len(x) and int(x.max()) >= 1 << 31:
            wide = self.array().astype(np.int64).tobytes()
            self.dtype, self.data = np.dtype(np.int64), bytearray(wide)
        self.data += x.astype(self.dtype, copy=False).tobytes()

    def array(self) -> Any:
        return np.frombuffer(self.data, dtype=self.dtype)

    def __len__(self) -> int:
        return len(self.data) // self.dtype.itemsize


class _Distinct:
    """The distinct numbers that many batches hold, joined whenever they have doubled. They are counted then, ``size``
    bytes each, so a request that finds too many is refused before it has read them all (BOUNDS)."""

    def __init__(self, size: int, budget: Budget) -> None:
        self.parts: list[Any] = [np.zeros(0, dtype=np.int64)]
        self.waiting, self.size, self.budget = 0, size, budget

    def add(self, ids: Any) -> None:
        self.parts.append(np.unique(ids))
        self.waiting += len(self.parts[-1])
        if self.waiting > max(ROW_BUDGET, len(self.parts[0])):
            self.array()

    def array(self) -> Any:
        before = len(self.parts[0])
        self.parts = [np.unique(np.concatenate(self.parts))]
        self.waiting = 0
        self.budget.hold(self.size * (len(self.parts[0]) - before))
        return self.parts[0]


def _joined(parts: Iterable[tuple[Any, Any]]) -> tuple[Any, Any]:
    """The pairs of several batches as one."""
    got = [x for x in parts if len(x[0])]
    if not got:
        return np.zeros(0, dtype=np.int64), np.zeros(0, dtype=np.int64)
    return np.concatenate([a for a, _b in got]), np.concatenate([b for _a, b in got])


def _slices(cnt: Any) -> Iterator[tuple[int, int, int]]:
    """Runs of values whose rows number at most ROW_BUDGET, one value at least: (first, after the last, rows before)."""
    ends = np.cumsum(cnt)
    lo = 0
    while lo < len(cnt):
        base = int(ends[lo] - cnt[lo])
        hi = min(len(cnt), max(lo + 1, int(np.searchsorted(ends, base + ROW_BUDGET, side="right"))))
        yield lo, hi, base
        lo = hi


def _expand(start: Any, cnt: Any) -> Any:
    """The places of the rows of several values, each value's from its start on."""
    return np.repeat(start - (np.cumsum(cnt) - cnt), cnt) + np.arange(int(cnt.sum()))


def _bands16(hashes: Any) -> Any:
    """The four bands of each image hash, as grantstamp.fingerprint.image.bands() makes them, hash after hash."""
    v = hashes.astype(np.uint64)
    parts = [(i << 16) | ((v >> np.uint64(48 - 16 * i)) & np.uint64(0xFFFF)).astype(np.int64) for i in range(4)]
    return np.stack(parts, axis=1).reshape(-1)


class _Bands:
    """Image hashes by their four bands of 16 bits, to find the ones within 10 bits of others that share a band with
    them. 24 bytes an image, and a megabyte for where the images of each band begin."""

    def __init__(self, hashes: Any) -> None:
        self.hash = hashes
        bands = [self._band(hashes, b) for b in range(4)]
        self.row = [np.argsort(x, kind="stable").astype(np.int32) for x in bands]   # the images, by each of their bands
        self.start = [np.r_[0, np.cumsum(np.bincount(x, minlength=1 << 16))].astype(np.int32) for x in bands]

    @staticmethod
    def _band(hashes: Any, b: int) -> Any:
        return (hashes >> np.uint64(48 - 16 * b)).astype(np.uint16)   # the low 16 bits are kept

    def _in(self, hashes: Any, b: int) -> tuple[Any, Any]:
        """Where the images that share this band with each hash begin, and how many they are."""
        band = self._band(hashes, b).astype(np.int64)
        return self.start[b][band].astype(np.int64), (self.start[b][band + 1] - self.start[b][band]).astype(np.int64)

    def rows(self, hashes: Any) -> Any:
        """How many images here each hash is compared with, once for each band they share."""
        return sum(self._in(hashes, b)[1] for b in range(4))

    def pairs(self, hashes: Any) -> Iterator[tuple[Any, Any, Any]]:
        """(place in hashes, place here, bits apart) of each pair within 10 bits, once each, a slice of rows at a
        time."""
        for b in range(4):
            start, cnt = self._in(hashes, b)
            for lo, hi, _base in _slices(cnt):
                r = self.row[b][_expand(start[lo:hi], cnt[lo:hi])]
                k = np.repeat(np.arange(lo, hi), cnt[lo:hi])
                x = hashes[k] ^ self.hash[r]
                d = np.bitwise_count(x)
                ok = d <= 10
                for before in range(b):   # a pair that shares a band before this one came there
                    ok &= self._band(x, before) != 0
                yield k[ok], r[ok], d[ok]


def _merged(parts: list[tuple[Any, Any, Any]]) -> tuple[Any, Any, Any]:
    """The pairs of several lists of them as one, by key: a pair's hits added, and its first feature kept."""
    parts = [x for x in parts if len(x[0])] or parts[:1]
    if len(parts) == 1:
        return parts[0]
    key, hits, first = (np.concatenate(x) for x in zip(*parts))
    o = np.argsort(key, kind="stable")
    key = key[o]
    head = _heads(key)
    return key[head], np.add.reduceat(hits[o], head), np.minimum.reduceat(first[o], head)


NO_PAIR = 255   # above any rate


def _row_pairs(who: Any, at: Any, zeros: Any, found: tuple[Any, Any, Any, Any], nf: int,
               rate: Callable[[Any, Any], Any], budget: Budget) -> tuple[Any, Any, Any]:
    """The pairs that some features make: (who * nf + registered file, the features both hold that the pair's rate
    keeps, the first feature both hold), by key. ``at``: each feature's place in ``found``, and ``who`` holds it, in
    order. ``zeros``: its leading zeros. ``rate``: the rate that who and a registered file are compared at, or NO_PAIR.

    Each feature and file it counts for is one row. They are made a slice of the features at a time, each slice of at
    most ROW_BUDGET rows, and their pairs are added up across slices. All at once, a check of a few files that list
    features held by a thousand files each took gigabytes (0.7.7 review)."""
    _uh, ustart, ucount, kp = found
    cnt = ucount[at]
    none = np.zeros(0, dtype=np.int64)
    parts: list[tuple[Any, Any, Any]] = [(none, none, none)]
    merged = waiting = 0   # pairs in the first part, merged, and in the parts after it

    def add_up() -> tuple[Any, Any, Any]:
        # 72 bytes for each pair while they are added up. Only one file alone makes more than GROUP_COST of them
        budget.room(72 * (merged + waiting - GROUP_COST))
        return _merged(parts)
    for lo, hi, _base in _slices(cnt):
        c = cnt[lo:hi]
        of = kp[_expand(ustart[at[lo:hi]], c)]
        w = np.repeat(who[lo:hi], c)
        r = rate(w, of)
        kept, key, rows = np.repeat(zeros[lo:hi], c) >= r, w * nf + of, np.flatnonzero(r != NO_PAIR)
        del of, w, r
        if len(rows) < len(key):   # dropped before they are paired: the same numbers under another procedure (0.7.8)
            kept, key = kept[rows], key[rows]
        if not len(key):
            continue
        o = np.argsort(key, kind="stable")   # a pair's rows stay in the order of their features
        key = key[o]
        head = _heads(key)
        parts.append((key[head], np.add.reduceat(kept[o], head, dtype=np.int64),
                      np.repeat(at[lo:hi], c)[rows[o[head]]]))
        waiting += len(head)
        if len(parts) > 2 and waiting > max(2 * ROW_BUDGET, merged):
            # one file's features can make many slices: their pairs are added up as they come, not all at the end
            parts = [add_up()]
            merged, waiting = len(parts[0][0]), 0
    return add_up()


def _keeps(who: Any, zeros: Any, n: int) -> Any:
    """How many features each of n holders has that each rate keeps, by holder and rate."""
    each = np.bincount(who * 65 + zeros, minlength=65 * n).reshape(n, 65)
    return each[:, ::-1].cumsum(axis=1)[:, ::-1]


def _places_in(uh: Any, hashes: Any) -> tuple[Any, Any]:
    """The place in uh, which is sorted and not empty, of each of these features, and whether it is there."""
    at = np.minimum(np.searchsorted(uh, hashes), len(uh) - 1)
    return at, uh[at] == hashes


class _Table:
    """The features that make most of a layer's rows, as bits (TABLES): for each word of 64 features, one number for
    each registered file that holds any of the features, and one for each checked file. ``of``: the column of each of
    the layer's features, or -1. For each checked file, ``cost``: what counting with it costs. ``rows``: the rows it
    saves. ``pairs``: the pairs it counts at once, those that share nothing included."""

    BLOCK = 64   # checked files that are looked at together

    def __init__(self, found: tuple[Any, Any, Any, Any], pick: Any, nf: int) -> None:
        self.uh, self.ustart, self.ucount, self.kp = found
        # Files of one project stand together, and share features that one of its first files was the first to hold.
        # So the features go into words by their first file, and a run of checked files needs few of the words. In
        # each word they stand in their own order, so its lowest bit is the first of them.
        pick = pick[np.lexsort((pick, self.kp[self.ustart[pick]]))]
        self.words = -(-len(pick) // 64)
        self.at = np.concatenate([np.sort(pick[i:i + 64]) for i in range(0, len(pick), 64)])
        self.of = np.full(len(self.uh), -1, dtype=np.int32)
        self.of[self.at] = np.arange(len(self.at))
        there = np.zeros(nf, dtype=bool)
        for _c, r in self._runs():
            there[self.kp[r]] = True
        self.place = np.flatnonzero(there)
        self.line = np.full(nf, -1, dtype=np.int32)   # each registered file's place in the table, or -1
        self.line[self.place] = np.arange(len(self.place))
        self.block: tuple[int, Any, Any] = (-1, None, None)   # the last block looked at, its words and its lines

    def _runs(self) -> Iterator[tuple[Any, Any]]:
        """(column, row) of every row of its features, a slice at a time."""
        cnt = self.ucount[self.at]
        for lo, hi, _base in _slices(cnt):
            yield np.repeat(np.arange(lo, hi), cnt[lo:hi]), _expand(self.ustart[self.at[lo:hi]], cnt[lo:hi])

    def _bits_of(self, parts: Iterable[tuple[Any, Any]], n: int) -> Any:
        """A bit for each (column, line) in ``parts``, by word and line. Within a part, none comes twice."""
        out = np.zeros((self.words, n), dtype=np.uint64)
        for col, line in parts:
            bit = (col & 63).astype(np.uint8)
            o = np.argsort(bit, kind="stable")
            word, line, bit = col[o] >> 6, line[o], bit[o]
            ends = [*_heads(bit).tolist(), len(bit)]
            for lo, hi in zip(ends, ends[1:]):   # one bit of a word at a time, so no word comes twice in an update
                out[word[lo:hi], line[lo:hi]] |= np.uint64(1) << np.uint64(bit[lo])
        return out

    def fill(self, qfiles: list[QFile], name: str, s: Any, rate: Any) -> None:
        """s: the rate of each registered file in this layer. rate: that of each checked file."""
        nq, zeros = len(qfiles), _leading_zeros(self.uh[self.at])

        def held(kept: bool) -> Iterator[tuple[Any, Any]]:
            for col, r in self._runs():
                of = self.kp[r]
                ok = zeros[col] >= s[of] if kept else slice(None)
                yield col[ok], self.line[of[ok]]

        def sent(kept: bool) -> Iterator[tuple[Any, Any]]:
            for QI, QH in _features(qfiles, name, g0=0, g1=nq, budget=ROW_BUDGET):
                at, hit = _places_in(self.uh, QH)
                col = np.where(hit, self.of[at], -1)
                ok = col >= 0
                if kept:
                    ok &= zeros[col] >= rate[QI]
                yield col[ok], QI[ok]

        # each side also with only the features that its own rate keeps: a pair keeps those that both keep
        self.p = self.p_kept = self._bits_of(held(False), len(self.place))
        self.q = self.q_kept = self._bits_of(sent(False), nq)
        if (s[self.place] > 0).any():
            self.p_kept = self._bits_of(held(True), len(self.place))
        if (rate > 0).any():
            self.q_kept = self._bits_of(sent(True), nq)
        self.cost, self.rows, self.pairs = (np.zeros(nq, dtype=np.int64) for _ in range(3))
        for col, line in sent(False):
            self.rows += np.bincount(line, weights=self.ucount[self.at[col]], minlength=nq).astype(np.int64)
        for b0 in range(0, nq, self.BLOCK):
            words, near = self._near(b0)
            some = self.q[:, b0:b0 + self.BLOCK].any(axis=0)
            self.pairs[b0:b0 + self.BLOCK][some] = len(near)
            self.cost[b0:b0 + self.BLOCK][some] = _table_cost(len(near), len(words), len(self.place))

    def _near(self, b0: int) -> tuple[Any, Any]:
        """The words that the block of checked files from b0 on uses, and the lines that share a feature with any."""
        if self.block[0] != b0:
            every = np.bitwise_or.reduce(self.q[:, b0:b0 + self.BLOCK], axis=1)
            words = np.flatnonzero(every)
            near = np.zeros(len(self.place), dtype=bool)
            for w in words.tolist():
                near |= (self.p[w] & every[w]) != 0
            self.block = (b0, words, np.flatnonzero(near))
        return self.block[1:]

    def counts(self, g0: int, g1: int) -> Iterator[tuple[int, Any, Any]]:
        """The checked files g0 to g1 in runs of at most BLOCK: (the first one, the registered files that share a
        feature with any of its block, in order, how many each pair shares that its rate keeps). In the blocks that
        cost was worked out for, so none costs more."""
        for b0 in range(g0 - g0 % self.BLOCK, g1, self.BLOCK):
            lo, hi = max(b0, g0), min(b0 + self.BLOCK, g1)
            words, near = self._near(b0)
            if not len(near):
                continue
            hits = np.zeros((hi - lo, len(near)), dtype=np.int32)
            for w in words.tolist():
                mine, theirs = self.q_kept[w, lo:hi], self.p_kept[w, near]
                some = np.flatnonzero(mine)
                if len(some) == len(mine):
                    hits += np.bitwise_count(mine[:, None] & theirs)
                elif len(some):
                    hits[some] += np.bitwise_count(mine[some, None] & theirs)
            yield lo, self.place[near], hits

    def first(self, q: Any, of: Any) -> Any:
        """The first of its features that each of these pairs shares, or _NEVER."""
        out = np.full(len(q), _NEVER, dtype=np.int64)
        line = self.line[of]
        for w in np.flatnonzero(np.bitwise_or.reduce(self.q[:, int(q.min()):int(q.max()) + 1], axis=1)).tolist():
            both = np.where(line >= 0, self.q[w, q] & self.p[w, line], np.uint64(0))
            hit = np.flatnonzero(both)
            low = np.bitwise_count((both[hit] - np.uint64(1)) & ~both[hit])   # the place of the lowest bit
            out[hit] = np.minimum(out[hit], self.at[64 * w + low.astype(np.int64)])
        return out


def _table_cost(files: int, words: int, lines: int) -> int:
    """What it costs, in rows, to count what a checked file shares with so many registered files over so many words, and
    its part of finding those among the table's lines for its block."""
    return files * (8 + words) // 80 + words * lines // (12 * _Table.BLOCK)


def _worth(table: _Table) -> bool:
    """Whether counting with a table, and filling it, costs less than half of the rows it saves."""
    return 2 * (int(table.cost.sum()) + int(table.ucount[table.at].sum())) < int(table.rows.sum())


def _table(qfiles: list[QFile], name: str, found: tuple[Any, Any, Any, Any], held: Any, s: Any, rate: Any,
           budget: Budget) -> _Table | None:
    """A layer's table, if it is worth its cost (TABLES). ``held``: how many checked files hold each of the layer's
    features. ``s`` and ``rate``: as _Table.fill() takes them."""
    ucount = found[2]
    some = np.flatnonzero(held >= TABLE_SHARED)   # a fourth of them at most, where a check sends each feature once
    rows = held[some].astype(np.int64) * ucount[some]
    if int(rows.sum()) < TABLE_ROWS:
        return None
    k = min(TABLE_FEATURES, int(np.count_nonzero(rows)))
    pick = np.argpartition(-rows, k - 1)[:k]
    pick = some[pick[np.argsort(-rows[pick], kind="stable")]]   # those that make most rows first
    del some, rows
    most = min(TABLE_WORDS, (budget.max_held - budget.held) // 16)   # words, in half of the memory left at most
    pick = pick[:max(1, int(np.searchsorted(np.cumsum(ucount[pick], dtype=np.int64), 4 * most)))]
    while True:
        table = _Table(found, pick, len(s))
        size = table.words * (len(table.place) + len(qfiles)) * (2 if (rate > 0).any() or s.any() else 1)
        if size <= most:
            break
        if len(pick) <= 64:
            return None
        pick = pick[:max(64, len(pick) * most // (2 * size))]
    table.fill(qfiles, name, s, rate)
    if not _worth(table):
        return None
    budget.hold(8 * size)
    return table


def _near_images(db: Any, reads: _Reads, budget: Budget, hashes: Any) -> tuple[Any, _Bands]:
    """The registered images within 10 bits of a checked one, both hashes informative (DHASH_FLAT), that share one of
    their four bands with it: their ids, sorted, and their hashes by band. A band can be common to many images, so
    their rows are read READ_ROWS at a time, and only the near ones' hashes are kept (READS)."""
    mine = np.unique(hashes)
    seen = np.zeros(0, dtype=np.int64)
    fids, theirs = [seen], [np.zeros(0, dtype=np.uint64)]
    for _at, fs in reads.features(LAYER_IDS["dhash"], np.unique(_bands16(mine)), whole=False):
        ids = np.setdiff1d(fs, seen)
        budget.hold(8 * len(ids))
        seen = np.union1d(seen, ids)
        budget.spend(IMAGE_COST * len(ids))
        for rows in db.in_batches_iter("SELECT id, dhash FROM files WHERE COALESCE(third_party, 0) = 0 AND dhash IS "
                                       "NOT NULL AND id IN ({IN})", ids, size=db.wide, raw=True):
            if not rows:
                continue
            h = np.array([int(r["dhash"], 16) for r in rows], dtype=np.uint64)
            n = np.bitwise_count(h)
            says = (n > DHASH_FLAT) & (n < 64 - DHASH_FLAT)
            some = _Bands(h[says])
            budget.spend(int(some.rows(mine).sum()))
            near = np.zeros(len(some.hash), dtype=bool)
            for _k, r, _d in some.pairs(mine):
                near[r] = True
            budget.hold(HELD_IMAGE * int(np.count_nonzero(near)))
            fids.append(np.array([r["id"] for r in rows], dtype=np.int64)[says][near])
            theirs.append(some.hash[near])
    budget.hold(-8 * len(seen))
    fid, h = np.concatenate(fids), np.concatenate(theirs)
    o = np.argsort(fid)
    return fid[o], _Bands(h[o])


class _Files:
    """What match() needs of the registered files that may match, by their place in ``fid``, which is sorted: arrays,
    and dicts for what few files have. A file's row takes some 730 bytes as a dict of its columns, and this about 50
    (0.7.8). A file gone since its row of a feature was read is not live."""

    _SQL = (f"SELECT id, stamp_id, owner_id, {LAYER_COLUMNS}, origin, cond_key, dispute_key, {{twin}} AS twin "
            "FROM files WHERE COALESCE(third_party, 0) = 0 AND id IN ({{IN}})")
    # One signed-only file of the same bytes, for a file that is not one, so that a key can dispute it (_Req.rivals). It
    # stands for the hash, which would take ten times as much
    _TWIN = ("CASE WHEN cond_key IS NULL THEN (SELECT t.id FROM files t WHERE t.sha256 = files.sha256 "
             "AND t.cond_key IS NOT NULL LIMIT 1) END")

    def __init__(self, db: Any, fid: Any, procedures: set[str], holding: Any, budget: Budget, twins: bool) -> None:
        """procedures: those that a checked file has features of. holding: the places of the files that share any.
        twins: whether the search asks which matches are in dispute."""
        n = len(fid)
        self.fid = fid
        self.there = np.zeros(n, dtype=bool)
        self.live = np.zeros(n, dtype=bool)        # its stamp is one this search reports: set by match()
        self.stamp = np.zeros(n, dtype=np.int32)   # its stamp and its owner, by their place in stamps and owners
        self.owner = np.zeros(n, dtype=np.int32)
        self.s = {name: np.zeros(n, dtype=np.int8) for name in SIM_LAYERS}
        self.k = {name: np.zeros(n, dtype=np.int32) for name in SIM_LAYERS}
        self.key = np.full(n, -2, dtype=np.int32)  # the key a signed-only file counts for, by its code. -2: none
        self.confirmed = np.zeros(n, dtype=bool)   # an arbiter confirmed that the file comes from its stamp's owner
        self.twin = np.zeros(n, dtype=np.int64)    # a signed-only file with the very same bytes, or 0
        self.dispute: dict[int, str] = {}          # the key that a check map says disputes a file
        self.keys: dict[str, int] = {}             # a key's code, for registered and checked files alike
        self.codes: dict[str, int] = {}            # the code of each checked procedure that a registered file holds
        stamps: dict[str, int] = {}
        owners: dict[str, int] = {}
        ask = self._SQL.format(twin=self._TWIN if twins else "NULL")
        for rows in db.in_batches_iter(ask, fid, size=db.wide, raw=True):
            i = np.searchsorted(fid, np.fromiter((r["id"] for r in rows), dtype=np.int64, count=len(rows)))
            before = len(stamps)
            self.there[i] = True
            self.stamp[i] = [stamps.setdefault(r["stamp_id"], len(stamps)) for r in rows]
            self.owner[i] = [owners.setdefault(r["owner_id"], len(owners)) for r in rows]
            for name in SIM_LAYERS:
                self.s[name][i] = [r[f"{name}_s"] or 0 for r in rows]
                self.k[name][i] = [r[f"{name}_k"] or 0 for r in rows]
            self.confirmed[i] = [bool(r["origin"]) for r in rows]
            self.twin[i] = [r["twin"] or 0 for r in rows]
            for p, r in zip(i.tolist(), rows):
                if r["cond_key"]:
                    self.key[p] = self.keys.setdefault(r["cond_key"], len(self.keys))
                if r["dispute_key"]:
                    self.dispute[p] = r["dispute_key"]
            budget.hold(HELD_STAMP * (len(stamps) - before))
        self.stamps, self.owners = list(stamps), list(owners)
        # each checked procedure that a registered file holds, by code * n + the file's place: its rate and its count
        held: tuple[Any, ...] = (array("q"), array("b"), array("i"))
        for rows in db.in_batches_iter("SELECT id, recipes FROM files WHERE recipes IS NOT NULL AND id IN ({IN})",
                                       fid[holding] if procedures else [], size=db.wide, raw=True):
            before_ = len(held[0])
            for r in rows:
                p = int(np.searchsorted(fid, r["id"]))
                for rid, ref in json.loads(r["recipes"]).items():
                    if ref and rid in procedures:
                        held[0].append(self.codes.setdefault(rid, len(self.codes)) * n + p)
                        held[1].append(int(ref[0]))
                        held[2].append(int(ref[1]))
            budget.hold(24 * (len(held[0]) - before_))
        o = np.argsort(np.array(held[0], dtype=np.int64))
        self.own_key, self.own_s, self.own_k = (np.array(x)[o] for x in held)


def match(store: Store, bundle: dict[str, Any], *, common_owners: int = 3,
          exclude_owner: str | None = None, statuses: tuple[str, ...] = ("active", "conflict"),
          without: tuple[str, ...] = (), copies: bool = False, registrant: str | None = None,
          places: Sequence[int] | None = None, budget: Budget | None = None,
          alone: Callable[[set[str]], Mapping[str, Collection[str]]] | None = None) -> list["Match"]:
    """``without`` names layers whose evidence the search leaves out, while the files still count as carrying
    them. The search for conflicts at registration leaves prose out so, and still leaves winnow out of a plain-text
    pair whose files both carry prose, as a check does (0.7.5, eighteenth review).

    ``copies`` adds to each stamp's evidence ``copy_idx``: the checked files that are copies of one of its files, the
    same bytes (COPIES below). Only a copy refuses a registration (0.7.7). The search for conflicts asks for it.

    ``registrant``: an owner whose live stamps are left out, while they still hold what they hold. A search for
    conflicts reports only the suspended stamps of the owner who registers. So the owner's earlier versions, which can
    be hundreds, cost only the reading of their rows (0.7.8).

    ``places``: for a search of some of a request's files, the place in the request of each. The evidence names those.

    ``budget`` bounds what the request may still take, its other searches included. A request past it is refused with
    QueryError (BOUNDS below).

    ``alone``: which code-signing keys each of some owners holds alone (Store.codesign_standing). With it, each stamp's
    ``contested`` says whether one of its files at medium or above is in dispute (_Req.learn_rivals, 0.7.2). A search
    for conflicts does not ask.

    The pairs of a checked file and a registered file that share a feature are graded with arrays (0.7.7), a group
    of checked files at a time (0.7.8, GROUPS below). Through 0.7.6 match() graded one pair at a time in Python, so
    a check of 2,000 files that share a little boilerplate with an icon set took over a minute (lab kit 0.1.9). The
    answer is the same in every element, the order of each stamp's layers included: tests/matchref.py keeps the
    earlier matcher, and the tests compare the two."""
    db = store.db
    qfiles = parse_query(bundle, presence=without)
    if not qfiles:
        return []
    nq = len(qfiles)
    if void := store.void_markers((m, q.sha256) for q in qfiles for m in q.markers):   # 0.7.10
        for q in qfiles:
            q.markers = [m for m in q.markers if (m, q.sha256) not in void]
    budget = budget or Budget()
    held_before = budget.held   # by the answers of the request's earlier searches
    budget.hold(HELD_LIST * sum(3 + len(q.layers) + len(q.recipes) for q in qfiles))

    # a text of 64 characters that is no hash matches nothing, and Postgres takes none that holds a NUL (0.7.8)
    shas = sorted({q.sha256 for q in qfiles if q.size >= MIN_EXACT_BYTES and _SHA256.fullmatch(q.sha256)})
    images = [q for q in qfiles if q.dhash]
    q_hash = np.array([int(q.dhash or "0", 16) for q in images], dtype=np.uint64)
    q_image = np.array([q.idx for q in images], dtype=np.int64)
    rows, every, near_fid, near = _holding(
        db, qfiles, shas, q_hash, without, _Holders(db, budget, statuses, common_owners, registrant), budget)

    # ------------------------------------------------------------ the files that may match, and their stamps
    # A file that shares too few features with all the checked files together to match any of them is not read (PAIRS)
    may = np.zeros(len(every), dtype=bool)
    own = np.zeros(len(every), dtype=bool)   # those that share a feature of an owner's procedure
    may[np.searchsorted(every, near_fid)] = True
    for name, (_uh, _ucount, fids) in rows.items():
        held, shares = fids.array(), np.zeros(len(every), dtype=np.int64)
        for lo in range(0, len(held), ROW_BUDGET):   # each file's id becomes its place in every
            held[lo:lo + ROW_BUDGET] = np.searchsorted(every, held[lo:lo + ROW_BUDGET])
            shares += np.bincount(held[lo:lo + ROW_BUDGET], minlength=len(every))
        may |= shares >= LEAST[name]
        if name == "recipe":
            own = shares > 0
        del held, shares
    fid, nf = every[may], int(np.count_nonzero(may))
    del every
    budget.hold((HELD_PLACED - HELD_FOUND) * len(may))
    budget.hold(HELD_FILE * nf)
    budget.spend(FILE_COST * nf)
    F = _Files(db, fid, {rid for q in qfiles for rid in q.recipes}, np.flatnonzero(own[may]), budget, alone is not None)
    stamps_of = _Stamps(db, F, qfiles, places, copies, budget,
                        lambda owner, status: status in statuses and owner != exclude_owner
                        and not (owner == registrant and status in HOLDING))
    if nf:
        F.live = F.there & np.array([x is not None for x in stamps_of.row[:len(F.stamps)]] or [False])[F.stamp]

    # ------------------------------------------------------------ what every group reads (GROUPS below)
    # Each file's place in F, or -1 for one that cannot match, or whose stamp this search does not report, such as the
    # registrant's own live ones
    to = np.full(len(may), -1, dtype=np.int32)
    to[may] = np.where(F.live, np.arange(nf), -1)
    found: dict[str, tuple[Any, Any, Any, Any]] = {}   # layer -> (feature, its first row, its rows, their files)
    for name in list(rows):
        uh, ucount, held = (x.array() for x in rows.pop(name))
        if not len(uh):
            continue
        ustart = np.cumsum(ucount, dtype=np.int32 if len(held) < 1 << 31 else np.int64) - ucount
        live = np.empty(len(held), dtype=bool)
        for lo in range(0, len(held), ROW_BUDGET):
            held[lo:lo + ROW_BUDGET] = to[held[lo:lo + ROW_BUDGET]]
            live[lo:lo + ROW_BUDGET] = held[lo:lo + ROW_BUDGET] >= 0
        if not live.all():
            kept = 0
            for lo in range(0, len(held), ROW_BUDGET):
                part = held[lo:lo + ROW_BUDGET][live[lo:lo + ROW_BUDGET]]
                held[kept:kept + len(part)] = part
                kept += len(part)
            ucount = np.add.reduceat(live, ustart, dtype=np.int32)
            ustart, held = np.cumsum(ucount, dtype=ustart.dtype) - ucount, held[:kept]
        found[name] = (uh, ustart, ucount, held)
        del uh, ustart, ucount, held, live
    budget.hold(-HELD_PLACED * len(may))
    del may, own, to
    none = np.zeros(0, dtype=np.int64)
    sha_at, _start, sha_count, same_place = found.pop("exact", (none, none, none, none))
    same_count = np.zeros(len(shas) + 1, dtype=np.int64)   # by hash, and one place more, for a file with no such hash
    same_count[sha_at.astype(np.int64)] = sha_count
    q_key = np.full(nq, -1, dtype=np.int64)   # the key that signs each checked file, by its code
    q_same = np.full(nq, len(shas), dtype=np.int64)   # each checked file's place in shas
    plain = np.zeros(nq, dtype=bool)
    prosed = np.zeros(nq, dtype=bool)
    sq_of: dict[str, Any] = {name: np.zeros(nq, dtype=np.int64) for name in found}   # layer -> each one's rate
    number = {sha: n for n, sha in enumerate(shas)}
    for q in qfiles:
        if q.signer is not None:
            q_key[q.idx] = F.keys.setdefault(q.signer, len(F.keys))
        if q.size >= MIN_EXACT_BYTES:
            q_same[q.idx] = number.get(q.sha256, len(shas))
        plain[q.idx] = q.kind in PROSE_KINDS
        prosed[q.idx] = q.kind in PROSE_KINDS and "prose" in q.layers
        for name in found:
            if name in q.layers:
                sq_of[name][q.idx] = q.layers[name][0]
    R = _Req(db=db, qfiles=qfiles, nf=nf, F=F, found=found, sq_of=sq_of, plain=plain, prosed=prosed, q_key=q_key,
             q_same=q_same, same_place=same_place, same_count=same_count,
             same_start=np.cumsum(same_count) - same_count, near=near, q_image=q_image, q_hash=q_hash,
             near_place=np.searchsorted(F.fid, near_fid),
             signer_read=np.array([q.signer_read for q in qfiles]), alone=alone, budget=budget)

    # ------------------------------------------------------------ groups of checked files (GROUPS below)
    # What the groups cost for each checked file: its features, the rows they make, and the pairs it makes another way.
    # And how much more it weighs than it costs, when its group is chosen: a copy or an image is a pair that can stand
    # by itself, where a layer needs several rows for one, and a table counts many pairs at once
    cost = same_count[q_same]
    weight = 3 * cost
    for name in SIM_LAYERS:
        if name in found:
            uh, _ustart, ucount, _kp = found[name]
            holds = np.zeros(len(uh), dtype=np.uint16)   # a request holds at most MAX_QUERY_FILES
            for QI, QH in _features(qfiles, name, g0=0, g1=nq, budget=ROW_BUDGET):
                at, hit = _places_in(uh, QH)
                cost += np.bincount(QI, weights=np.where(hit, ucount[at], 0) + 1, minlength=nq).astype(np.int64)
                np.add.at(holds, at[hit], 1)
            table = _table(qfiles, name, found[name], holds, F.s[name], sq_of[name], budget)
            if table is not None:
                R.tables[name] = table
                cost += table.cost - table.rows
                weight += np.maximum(0, 2 * table.pairs - table.cost)
            del holds, table
    if "recipe" in found:
        uh, _ustart, ucount, _kp = found["recipe"]
        for part in _entries(R, 0, nq):
            at, hit = _places_in(uh, np.concatenate([x[3] for x in part]))
            QI = np.repeat([x[0] for x in part], [len(x[3]) for x in part])
            cost += np.bincount(QI, weights=np.where(hit, ucount[at], 0) + 1, minlength=nq).astype(np.int64)
    if near is not None:
        images_near = np.bincount(q_image, weights=near.rows(q_hash), minlength=nq).astype(np.int64)
        cost += images_near
        weight += 3 * images_near
    budget.spend(int(cost.sum()))   # refused before any group is graded (BOUNDS)
    groups: list[tuple[int, int]] = []
    g_start, g_size = 0, 0
    for qi, size in enumerate((cost + weight).tolist()):
        if qi > g_start and g_size + size > GROUP_COST:
            groups.append((g_start, qi))
            g_start, g_size = qi, 0
        g_size += size
    groups.append((g_start, nq))
    for g0, g1 in groups:
        _group_pairs(R, g0, g1, stamps_of)
    del R, F, found, near, near_fid
    budget.held = held_before + stamps_of.size   # all but the answer goes here
    return stamps_of.results(qfiles)


def _holding(db: Any, qfiles: list[QFile], shas: list[str], images: Any, without: tuple[str, ...], holders: _Holders,
             budget: Budget) -> tuple[dict[str, tuple[_Growing, _Growing, _Growing]], Any, Any, _Bands | None]:
    """The registered files that hold the checked files' features, their hashes or images near theirs (READS): for each
    layer, copies among them, its features, how many files each has and the ids of those files. Then the ids of all
    those files, once each. Then those of the images, and their hashes.

    A hash or a feature counts for the files of the first owners to hold it here, as the check map names them:
    later holders never take it from earlier ones (0.7.2). Only live stamps hold one. Suspended and withdrawn stamps
    hold nothing, so they never keep anyone else out. Asked for, as the conflict check asks for suspended ones, they
    come in besides, and take no one's place (_first_holders_in). An exact copy's registered file must be large enough
    too, by its own word, as in the check map: one claimed as small matches nothing exactly, and counts toward no
    one's commonness."""
    reads = _Reads(db, budget, holders)
    files = _Distinct(HELD_FOUND, budget)
    out: dict[str, tuple[_Growing, _Growing, _Growing]] = {}

    def keep(name: str, keys: Any, batches: Iterable[tuple[Any, Any]]) -> None:
        uh, ucount, fids = out[name] = _Growing(np.uint64), _Growing(np.int32), _Growing(np.int32)
        for at, fs in batches:
            at, fs = _first_holders_in(at, fs, holders)
            if len(at):
                first = _heads(at)
                budget.hold(18 * len(first) + 5 * len(fs))   # before they are kept
                uh.add(keys[at[first]])
                ucount.add(np.diff(first, append=len(at)))
                fids.add(fs)
                files.add(fs)
    keep("exact", np.arange(len(shas), dtype=np.uint64), reads.copies(shas))   # a hash is its place in shas
    for name in (*SIM_LAYERS, "recipe"):
        if name == "recipe":
            mine = [hs for q in qfiles for _s, hs in q.recipes.values()]
        else:
            mine = [q.layers[name][1] for q in qfiles if name in q.layers] if name not in without else []
        if mine:
            budget.room(17 * sum(map(len, mine)))
            keys = _each_once(mine)   # in order, as the database is asked for them
            del mine
            budget.hold(8 * len(keys))
            keep(name, keys, reads.features(LAYER_IDS[name], keys.view(np.int64)))
            budget.hold(-8 * len(keys))
            del keys
    fid, near = _near_images(db, reads, budget, images) if len(images) else (np.zeros(0, dtype=np.int64), None)
    files.add(fid)
    return out, files.array(), fid, near


def _features(qfiles: list[QFile], name: str, *, g0: int, g1: int, budget: int) -> Iterator[tuple[Any, Any]]:
    """A layer's features of the checked files g0 to g1, with the file of each: a run of files at a time, of about
    budget features, or all of them at once when budget is 0."""
    q_parts: list[Any] = []
    h_parts: list[Any] = []
    n = 0
    for q in qfiles[g0:g1]:
        lay = q.layers.get(name)
        if not lay:
            continue
        q_parts.append(np.full(len(lay[1]), q.idx, dtype=np.int64))
        h_parts.append(lay[1])
        n += len(lay[1])
        if budget and n >= budget:
            yield np.concatenate(q_parts), np.concatenate(h_parts)
            q_parts, h_parts, n = [], [], 0
    if q_parts:
        yield np.concatenate(q_parts), np.concatenate(h_parts)


# Who registered the bytes of these files as signed-only, and with which key: a row for each owner and key, with those
# of the files that it is about
TWINS = ("SELECT t.owner_id, t.cond_key, {IDS} FROM files f JOIN files t ON t.sha256 = f.sha256 "
         "JOIN stamps s ON s.id = t.stamp_id WHERE t.cond_key IS NOT NULL AND COALESCE(t.third_party, 0) = 0 "
         "AND s.status IN ('active', 'conflict') AND f.id IN ({IN}) GROUP BY t.owner_id, t.cond_key")


@dataclass
class _Req:
    """What every group of a request reads (GROUPS). F: the registered files that count. The arrays named q_, with
    plain, prosed and sq_of, are by checked file, but q_image and q_hash, which are by checked image."""
    db: Any
    qfiles: list[QFile]
    nf: int
    F: _Files
    found: dict[str, tuple[Any, Any, Any, Any]]
    sq_of: dict[str, Any]
    plain: Any
    prosed: Any
    q_key: Any
    q_same: Any
    same_place: Any      # the files with the same bytes as a checked one, hash by hash
    same_count: Any
    same_start: Any
    near: _Bands | None   # the registered images near a checked one, and the place of each among F
    near_place: Any
    q_image: Any
    q_hash: Any
    signer_read: Any
    alone: Callable[[set[str]], Mapping[str, Collection[str]]] | None   # match()
    budget: Budget
    tables: dict[str, _Table] = field(default_factory=dict)   # by layer, where one is worth it (TABLES)
    # For each registered file, two keys that dispute it, by code (_Files.keys), or -1: known once a group needs it
    rivals: Any = None

    def learn_rivals(self) -> None:
        """Who claims the very bytes of a registered file besides its owner: an owner who registered them as
        signed-only, with a key that this owner holds alone. A copy of them, or a changed one, that the key did not
        sign is then claimed by both, and the match is in dispute. Bytes the key holder did not register are disputed
        by no one, so a near copy registered to dispute a file does nothing. A check map names the key that disputes a
        file itself, and whether its holder held it alone was checked when the map was made.

        A checked file is signed by one key at most, and that key's holder has a stamp that decides it. So two such keys
        for a registered file say whether any copy is in dispute, and no more are kept: a file can have very many. They
        are read for every file found, all at once, when a group first has a pair that a key could dispute. So every
        group sees the same registry (0.7.8 reviews)."""
        if self.rivals is not None:
            return
        F, keys = self.F, self.F.keys
        self.budget.hold(8 * self.nf)
        self.rivals = np.full((2, self.nf), -1, dtype=np.int32)
        open_ = F.live & (F.key < 0)
        has = np.flatnonzero(open_ & (F.twin > 0))
        asked, a = np.unique(F.twin[has], return_inverse=True)   # files of the same bytes ask once
        self.budget.spend(ASK_COST * len(asked))
        owners = {o: i for i, o in enumerate(F.owners)}
        said: list[tuple[str, str, Any]] = []
        claims, with_key = _Growing(np.int64), _Growing(np.int32)   # a content and an owner of it, as one number

        def settle() -> None:
            """Of the owners read last, those who hold their key alone claim the contents that they said."""
            alone = self.alone({o for o, _k, _ids in said}) if said and self.alone else {}
            some = [(owners.setdefault(o, len(owners)), keys.setdefault(k, len(keys)), ids) for o, k, ids in said
                    if k in alone.get(o, ())]
            said.clear()
            if some:
                self.budget.hold(HELD_CLAIM * len(some))
                many = [len(x[2]) for x in some]
                claims.add(np.searchsorted(asked, np.concatenate([x[2] for x in some])) << 32 | np.repeat(
                    [x[0] for x in some], many))
                with_key.add(np.repeat([x[1] for x in some], many))
        n = 0
        for r, ids in self.db.grouped(TWINS, "f.id", asked, once=True):
            self.budget.hold(12 * len(ids))
            self.budget.spend(HOLDERS_COST + READ_COST * len(ids))
            n += len(ids)
            said.append((r["owner_id"], r["cond_key"], ids))
            if len(said) == self.db.wide:   # some at a time: a file can have as many as a registry holds
                settle()
        settle()
        by, key = claims.array(), with_key.array()
        if len(by):
            # by content, then by owner and key: where a content's rows start and end, and those of the file's owner
            self.budget.room(24 * len(by))   # for a while
            o = np.lexsort((key, by))
            by, key = by[o], key[o]
            first, end = np.searchsorted(by, a << 32), np.searchsorted(by, (a + 1) << 32)
            mine = a << 32 | F.owner[has]
            lo, hi = np.searchsorted(by, mine), np.searchsorted(by, mine, side="right")
            for i in range(2):   # the next that is not the file's own owner's
                first = np.where((first >= lo) & (first < hi), hi, first)
                there = first < end
                self.rivals[i, has[there]] = key[first[there]]
                first = first + 1
        self.budget.hold(-12 * n)
        for p, k in F.dispute.items():
            code = keys.setdefault(k, len(keys))
            if open_[p] and code not in self.rivals[:, p]:
                self.rivals[int(self.rivals[0, p] >= 0), p] = code

    def disputed(self, q: Any, p: Any) -> Any:
        """Which pairs of a checked and a registered file are in dispute: someone besides the file's owner claims it,
        with another key than the one that signed the checked file."""
        one, two = self.rivals[:, p]
        return (one >= 0) & ((one != self.q_key[q]) | (two >= 0))


class _Pairs:
    """The pairs of the checked files g0 to g1 that share features of one layer, and how many each shares that its rate
    keeps. A table gives blocks of counts, and rows give the pairs that share its other features, one by one. ``size``:
    the bytes of it that the request's budget counts, until its group is graded."""

    def __init__(self, R: _Req, name: str, QI: Any, QH: Any, g0: int, g1: int) -> None:
        nf, found = R.nf, R.found[name]
        self.name, self.nf, self.g0, self.rate, self.s = name, nf, g0, R.sq_of[name], R.F.s[name]
        self.k, self.table = R.F.k[name], R.tables.get(name)
        zeros = _leading_zeros(QH)
        self.keeps = _keeps(QI - g0, zeros, g1 - g0)
        at, hit = _places_in(found[0], QH)
        if self.table is not None:
            hit &= self.table.of[at] < 0
        self.key, self.hits, self.first = _row_pairs(
            QI[hit], at[hit], zeros[hit], found, nf, lambda q, of: np.maximum(self.rate[q], self.s[of]), R.budget)
        self.size = 25 * len(self.key)
        R.budget.hold(self.size)
        self.blocks: list[tuple[int, Any, Any]] = []
        self.alone = np.ones(len(self.key), dtype=bool)   # the pairs from rows that are in no block
        for lo, of, hits in self.table.counts(g0, g1) if self.table is not None else ():
            a, b = np.searchsorted(self.key, (lo * nf, (lo + len(hits)) * nf)).tolist()
            q = self.key[a:b] // nf - lo
            i, has = _places_in(of, self.key[a:b] % nf)
            hits[q[has], i[has]] += self.hits[a:b][has].astype(np.int32)   # a pair comes once
            self.alone[a:b] = ~has
            self.blocks.append((lo, of, hits))

    def least(self, n: int) -> Iterator[tuple[Any, Any, Any]]:
        """The pairs that share at least n: (checked file, registered file, how many), some ROW_BUDGET at a time, or
        those of one block."""
        i = np.flatnonzero((self.hits >= n) & self.alone)
        for lo in range(0, len(i), ROW_BUDGET):
            some = i[lo:lo + ROW_BUDGET]
            q = self.key[some] // self.nf
            yield q, self.key[some] - q * self.nf, self.hits[some]
        for lo, of, hits in self.blocks:
            a, b = np.nonzero(hits >= n)
            yield lo + a, of[b].astype(np.int64), hits[a, b].astype(np.int64)

    def shared(self, q: Any, of: Any) -> Any:
        """How many each of these pairs shares, 0 for a pair with none. In the order of their keys."""
        out = np.zeros(len(q), dtype=np.int64)
        if len(self.key):
            i, has = _places_in(self.key, q * self.nf + of)
            out[has] = self.hits[i[has]]
        for lo, near, hits in self.blocks:
            a, b = np.searchsorted(q, (lo, lo + len(hits))).tolist()
            i, has = _places_in(near, of[a:b])
            out[a:b][has] = hits[q[a:b][has] - lo, i[has]]
        return out

    def share(self, q: Any, of: Any, hits: Any) -> Any:
        """The share of each of these pairs that share something, rounded: the larger of the two sides' shares."""
        sq, sf, kf = self.rate[q], self.s[of], self.k[of]
        s = np.maximum(sq, sf)
        qn = self.keeps[q - self.g0, s]
        rn = kf / _TWO_TO[s - sf]
        hf = hits.astype(np.float64)
        c_q = hf / qn
        c_r = np.where(rn > 0, np.minimum(1.0, hf / np.where(rn > 0, rn, 1.0)), 0.0)
        if self.name == "prose":
            short = hits < PROSE_MIN_REF
            # When the registered side set the rate, and little was found, the few features it kept may be lucky ones,
            # which would raise the checked file's share too (sixth review). Only the part found is taken low, so a
            # checked file that is all the passage keeps its share (seventh review).
            i = np.flatnonzero(short & (sf > sq))
            low = _lower(hf[i], 1 / _TWO_TO[s[i] - sq[i]])
            c_q[i] = np.where(low > 0, low / np.where(low > 0, low + qn[i] - hf[i], 1.0), 0.0)
            c_r = np.where(short, np.minimum(c_r, PROSE_SHORT_C), c_r)
        return _round4(np.maximum(c_q, c_r))

    def met(self, q: Any, of: Any) -> Any:
        """Where match() met each of these pairs, among those of its checked file and stamp in this layer: at the first
        feature it shares, and there at its registered file, by id."""
        first = np.full(len(q), _NEVER, dtype=np.int64)
        if len(self.key):
            i, has = _places_in(self.key, q * self.nf + of)
            first[has] = self.first[i[has]]
        if self.table is not None:
            first = np.minimum(first, self.table.first(q, of))
        return first << 32 | of   # a registry has fewer than 2**32 files


def _entries(R: _Req, g0: int, g1: int) -> Iterator[list[tuple[int, int, int, Any]]]:
    """The checked files' features of owners' procedures, one entry for each file and procedure that a registered file
    holds too: (checked file, the procedure's code, its rate, its features), in the order the files name them. They
    come in lists of some ROW_BUDGET features: one file can have 64 procedures, of 262,144 each."""
    code = R.F.codes
    some: list[tuple[int, int, int, Any]] = []
    n = 0
    for q in R.qfiles[g0:g1]:
        for rid, (sq, own) in q.recipes.items():
            if rid in code:
                if some and n + len(own) > ROW_BUDGET:
                    yield some
                    some, n = [], 0
                some.append((q.idx, code[rid], sq, own))
                n += len(own) + 16   # an entry takes room too
    if some:
        yield some


def _procedure_pairs(R: _Req, g0: int, g1: int) -> tuple[Any, Any, Any, Any]:
    """The pairs of the checked files g0 to g1 that share features of the same procedure, by key: (key, features in
    common, the share, the procedure's code). A pair counts by its best procedure. They are worked out for many entries
    at once (0.7.8: one at a time, each took 0.1 ms)."""
    nf, F = R.nf, R.F
    none = np.zeros(0, dtype=np.int64)
    best: tuple[Any, ...] = (none, none, np.zeros(0), none)
    for own in _entries(R, g0, g1):
        found = R.found["recipe"]
        q_of, code, sq = (np.array(x, dtype=np.int64) for x in zip(*(x[:3] for x in own)))
        E = np.repeat(np.arange(len(own)), [len(x[3]) for x in own])
        H = np.concatenate([x[3] for x in own])
        zeros = _leading_zeros(H)
        ranked = np.sort(E * 128 + zeros)   # each entry's features by leading zeros: a search counts those a rate keeps

        def held(e: Any, of: Any) -> tuple[Any, Any]:
            """Where a registered file's rate and count for the entry's procedure stand, and whether it holds it."""
            return _places_in(F.own_key, code[e] * nf + of)

        def rate(e: Any, of: Any) -> Any:
            i, has = held(e, of)   # another procedure's features can be the same numbers: they are no evidence
            return np.where(has, np.maximum(sq[e], F.own_s[i]), NO_PAIR)

        at, hit = _places_in(found[0], H)
        key, hits, _first = _row_pairs(E[hit], at[hit], zeros[hit], found, nf, rate, R.budget)
        del E, H, zeros, at, hit
        good = np.flatnonzero(hits)   # those that the rate keeps, so the checked file has some that it keeps
        if not len(good):
            continue
        key, hits = key[good], hits[good]
        R.budget.room(200 * (len(key) + len(best[0]) - GROUP_COST))   # what each takes below
        e = key // nf
        of = key - e * nf
        i, _has = held(e, of)
        s, sf, kf = np.maximum(sq[e], F.own_s[i]), F.own_s[i], F.own_k[i]
        ref = kf / _TWO_TO[s - sf]
        n = np.searchsorted(ranked, e * 128 + 128) - np.searchsorted(ranked, e * 128 + s)
        c = np.maximum(hits / n, np.where(ref > 0, np.minimum(1.0, hits / np.where(ref > 0, ref, 1.0)), 0.0))
        # A pair's best so far, then its entries here in order. A later one takes its place when its share is above the
        # kept one's, which is rounded
        c = np.concatenate([best[2], c])
        pair, hits, kept_c, by = (np.concatenate(x) for x in zip(best, (
            q_of[e] * nf + of, hits, _round4(c[len(best[0]):]), code[e])))
        o = np.argsort(pair, kind="stable")
        head = _heads(pair[o])
        many = np.diff(np.r_[head, len(pair)])
        pick = o[head]
        for k in range(1, int(many.max())):
            more = np.flatnonzero(many > k)
            x = o[head[more] + k]
            up = c[x] > kept_c[pick[more]]
            pick[more[up]] = x[up]
        best = (pair[pick], hits[pick], kept_c[pick], by[pick])
    return best   # type: ignore[return-value]


def _group_pairs(R: _Req, g0: int, g1: int, stamps_of: "_Stamps") -> None:
    """The pairs of the checked files g0 to g1 with every registered file, graded, and the ones that stand added to
    each stamp's evidence. Every pair is a checked file and a registered file, so a group of checked files holds all
    the evidence of its pairs, and its pairs are all the pairs of its files (GROUPS)."""
    nf, F, held = R.nf, R.F, 0   # held: what the group takes of the budget, until it is graded

    def hold(size: int) -> None:
        nonlocal held
        held += size
        R.budget.hold(size)
    # ------------------------------------------------------------ the pairs of each layer, and those that reach a band
    layers: dict[str, _Pairs] = {}
    cand: list[Any] = []   # the pairs that reach a band in some layer (PAIRS below)
    for name in SIM_LAYERS:
        features = list(_features(R.qfiles, name, g0=g0, g1=g1, budget=0)) if name in R.found else []
        if not features:
            continue
        layers[name] = P = _Pairs(R, name, *features[0], g0, g1)
        held += P.size
        del features
        for q, of, hits in P.least(LEAST[name]):
            R.budget.spend(LAYER_COST * len(q))
            cand.append((q * nf + of)[_bands_of(name, hits, P.share(q, of, hits)) > 0])
            hold(8 * len(cand[-1]))

    # ------------------------------------------------------------ exact copies, owners' procedures and image hashes
    # each a pair that can stand by itself, made here for the group's files only
    qs = np.arange(g0, g1)
    cnt = R.same_count[R.q_same[qs]]
    hold(12 * int(cnt.sum()))
    e_p = R.same_place[_expand(R.same_start[R.q_same[qs]], cnt)]
    e_k = np.repeat(qs, cnt) * nf + e_p
    none = np.zeros(0, dtype=np.int64)
    own = _procedure_pairs(R, g0, g1) if "recipe" in R.found else (none, none, none, none)
    hold(32 * len(own[0]))
    d_k, d_bits = _Growing(np.int64), _Growing(np.uint8)
    if R.near is not None:
        i0, i1 = (int(np.searchsorted(R.q_image, g)) for g in (g0, g1))
        for k, r, d in R.near.pairs(R.q_hash[i0:i1]):
            p = R.near_place[r]
            ok = F.live[p]
            hold(9 * int(np.count_nonzero(ok)))
            d_k.add(R.q_image[i0:i1][k[ok]] * nf + p[ok])
            d_bits.add(d[ok])

    # ------------------------------------------------------------ every pair that can stand, some at a time
    cand += [e_k, own[0], d_k.array()]
    n = sum(map(len, cand))
    R.budget.room(16 * n)
    allk = np.concatenate(cand)
    del cand
    allk.sort()
    allk = allk[_heads(allk)]
    hold(8 * len(allk))
    for lo in range(0, len(allk), GRADE_PAIRS):
        _grade(R, layers, allk[lo:lo + GRADE_PAIRS], (e_k, e_p), own, (d_k.array(), d_bits.array()), stamps_of)
    R.budget.hold(-held)


def _grade(R: _Req, layers: dict[str, _Pairs], allk: Any, same: tuple[Any, Any], own: tuple[Any, ...],
           near: tuple[Any, Any], stamps_of: "_Stamps") -> None:
    """Grade some pairs of a group, one row each, by key, and add those that stand to their stamps' evidence. ``same``:
    the group's exact copies, by key, and the registered file of each. ``own``: its pairs by an owner's procedure
    (_procedure_pairs). ``near``: its pairs of images, and the bits apart."""
    nf, F = R.nf, R.F
    n = len(allk)
    R.budget.spend(GRADE_COST * n)

    def here(keys: Any) -> tuple[Any, Any]:
        """The places here of the pairs with these keys, and which of the keys they are."""
        i, has = _places_in(allk, keys)
        return i[has], np.flatnonzero(has)
    P_q, P_p = allk // nf, allk % nf
    lay_hits: dict[str, Any] = {}
    lay_c: dict[str, Any] = {}
    for name, P in layers.items():   # each pair that can stand, with all its layers
        lay_hits[name] = P.shared(P_q, P_p)
        has = np.flatnonzero(lay_hits[name])
        lay_c[name] = np.full(n, np.nan)
        lay_c[name][has] = P.share(P_q[has], P_p[has], lay_hits[name][has])
    exact = np.zeros(n, dtype=bool)
    confirmed = np.zeros(n, dtype=bool)
    i_, of_ = here(same[0])
    exact[i_] = True
    confirmed[i_] = F.confirmed[same[1][of_]]   # an arbiter confirmed that it comes from the stamp's owner (0.7.2)
    rec_hits = np.zeros(n, dtype=np.int64)
    rec_c = np.full(n, np.nan)
    rec_code = np.full(n, -1, dtype=np.int64)
    i_, of_ = here(own[0])
    rec_hits[i_], rec_c[i_], rec_code[i_] = (x[of_] for x in own[1:])
    dh = np.full(n, -1, dtype=np.int64)
    i_, of_ = here(near[0])
    dh[i_] = near[1][of_]

    # ------------------------------------------------------------ grade each pair
    corroborated = np.zeros(n, dtype=bool)   # strings or chunks agree on this pair (0.7.4)
    for name, (min_hits, min_c) in CORROBORATE.items():
        if name in lay_c:
            corroborated |= (lay_hits[name] >= min_hits) & (np.nan_to_num(lay_c[name]) >= min_c)
    band = np.where(exact, 4, 0).astype(np.int8)
    best_c = np.where(exact, 1.0, 0.0)
    other = band.copy()   # the band without prose
    winnow_gone = np.zeros(n, dtype=bool)
    for name in (*SIM_LAYERS, "recipe"):
        if name == "recipe":
            hv, cv = rec_hits, rec_c
        elif name in lay_c:
            hv, cv = lay_hits[name], lay_c[name]
        else:
            continue
        present = ~np.isnan(cv)
        cvv = np.nan_to_num(cv)
        b = np.where(present, _bands_of(name, hv, cvv), 0).astype(np.int8)
        if name == "winnow":
            alone = present & R.plain[P_q] & ~corroborated
            # both carry prose, which speaks for plain text (0.7.5). Otherwise winnow alone, in plain text, is low
            winnow_gone = alone & R.prosed[P_q] & (F.k["prose"][P_p] > 0)
            present = present & ~winnow_gone
            b = np.where(winnow_gone, 0, np.where(alone & (b > 1), 1, b)).astype(np.int8)
        if name != "prose":
            other = np.where(present & (b > other), b, other).astype(np.int8)
        up = present & ((b > band) | ((b == band) & (cvv > best_c) & (band != 4)))
        best_c = np.where(up, cvv, best_c)
        band = np.where(present & (b > band), b, band).astype(np.int8)
    image = dh >= 0
    image_band = np.where(dh <= 4, 3, 2).astype(np.int8)
    other = np.where(image & (image_band > other), image_band, other).astype(np.int8)
    lifted = image & (image_band > band)
    best_c = np.where(lifted, 1 - dh / 64, best_c)
    band = np.where(lifted, image_band, band).astype(np.int8)

    # ------------------------------------------------------------ pairs that stand, and files in dispute
    # a claim that counts only for copies signed with its owner's key stands only for a copy so signed
    signed_only = F.key[P_p] >= 0
    stands = (band > 0) & ~(signed_only & (R.q_key[P_q] != F.key[P_p]))
    if R.alone is not None:   # the very bytes, when the caller's client read them, carry no such signature
        i_ = np.flatnonzero(stands & ~signed_only & (band >= 2) & ~(exact & R.signer_read[P_q]))
        if len(i_):
            R.learn_rivals()
            stamps_of.contested[F.stamp[P_p[i_[R.disputed(P_q[i_], P_p[i_])]]]] = True

    sel = np.flatnonzero(stands)

    def met(rows: Any) -> tuple[Any, Any]:
        """Where match() met some of the pairs that stand, among those of their checked files: exact copies first, then
        each layer in turn, then owners' procedures, then images, and the place there. That order is the order of each
        stamp's layers in the answer, so it is asked for only of the pairs that a layer can first appear in. Any order
        will do among the pairs that a procedure or an image alone makes: nothing but those two can first appear there,
        and a procedure is named first."""
        i = sel[rows]
        phase = np.full(len(i), 2 + len(SIM_LAYERS), dtype=np.int64)
        place = P_p[i]
        phase[rec_code[i] >= 0] = 1 + len(SIM_LAYERS)
        for li, name in reversed(list(enumerate(SIM_LAYERS))):
            if name in layers:
                has = np.flatnonzero(lay_hits[name][i])
                phase[has] = 1 + li
        for li, name in enumerate(SIM_LAYERS):
            has = np.flatnonzero((phase == 1 + li) & ~exact[i])
            if len(has):
                place[has] = layers[name].met(P_q[i[has]], P_p[i[has]])
        copy = np.flatnonzero(exact[i])
        phase[copy], place[copy] = 0, P_p[i[copy]]
        return phase, place

    stamps_of.add({
        "q": P_q[sel], "p": P_p[sel], "stamp": F.stamp[P_p[sel]].astype(np.int64), "band": band[sel],
        "c": best_c[sel],
        "support": other[sel] >= 2, "exact": exact[sel], "confirmed": confirmed[sel],
        "layers": {name: (np.where(winnow_gone[sel], np.nan, lay_c[name][sel]) if name == "winnow"
                          else lay_c[name][sel]) for name in lay_c},
        "recipe": rec_c[sel], "dhash": dh[sel], "procedure": rec_code[sel],
    }, met)


# COPIES. A copy, for a registration (0.7.7), is a pair of a checked file and a registered file that are the same
# bytes, of 1 KiB or more on both sides. Only a copy refuses a registration or makes a co-owner, with a file that
# carries the stamp's marker. Every other stamp found high is listed, and its owner told.
#
# Near copies were copies too in the first builds of 0.7.7: files that hold 90% of each other's chunks or strings,
# or one 90% inside the other. Five reviews in turn found that a file registered later could then get its first
# owner's own file refused, the same file registered again (sixth to tenth reviews). Each time the two roles of a
# pair read different numbers. A rule for earlier owners dated stamps, not files. A rule for excerpts and the rule
# for one file inside another worked one way only. A pair's two shares were read one exactly and one estimated,
# which a registrant could raise with features a higher rate keeps. And a feature counts for the first owners that
# hold it, so the features a pair shared depended on other files, and on when the question was asked. Two files
# are the same bytes or not whichever is new. A hash too counts only for its first owners, in the order the files
# came, so an earlier owner's file keeps its place while its stamp is live (eleventh review). So only the same
# bytes refuse, and near copies wait for a rule that reads both files alone, the same way whichever is new, planned
# with the earlier owner's versions. Winnow would make no copy in any case: it reads only structure, which code a
# tool writes from one template shares (third and fourth reviews).
#
# Measured in the lab's replays (20 Dec): of 151 unrelated public repositories, 10 are refused where 0.7.6 refused
# 119, each over a file both hold byte for byte. Of 120 copies of 30 of them, 89 are refused, every one that holds an
# unchanged file of 1 KiB or more. A registry sees only what a client sends, so no refusal stops a copier. A
# refusal warns an honest registrant, and a listing does too: the client asks before it registers.


# PAIRS. A pair stands only if it reaches a band in some layer, or is an exact copy, a match of an owner's procedure
# or an image found near. Any other pair has band 0 in every layer and stands for nothing. So first the pairs that
# share enough features of a layer to reach a band in it are graded there (_Pairs.least). Only those that do are then
# united across layers, and graded with all their layers, and the answer is the same. Every pair is still counted in
# each layer, so this saves the grading, not the counting. Measured on a registry of eight icon sets (20 Dec): a check
# of 1,000 icons made 1.9 million pairs, and 263,000 of them reached a band.
#
# So a registered file that shares fewer features than that (LEAST) with all the checked files together, in every
# layer, is in no pair that stands. It still counts as a holder of what it holds, but its row is not read, and
# nothing is kept of it. Checks of the lab's 151 repositories against all of them left out four in five of the files
# that hold any of their features so (22 Dec).
#
# TABLES. Files that a tool makes from one template share most of their features with each other. In 2,478 headers that
# one project generates, a feature is held by up to 1,024 of them, so one check against an earlier version made 126
# million rows of 11 million pairs (22 Dec). For a layer that would make so many, the features that make most of its
# rows are kept as bits: 64 features to a word, and for each word one number for each registered file and for each
# checked file. What a pair shares is then the set bits of a few words, at about 1 ns a word, and that check takes 0.5
# s to count instead of 5. Search engines choose between lists and bits by density in the same way. A table is made
# only where counting with it, and filling it, costs less than half of the rows it saves. The layer's other features
# are counted row by row, and a pair's two counts are added up. So the answer is the same, whichever way a feature is
# counted.
#
# GROUPS. A request's checked files are taken in groups that weigh at most GROUP_COST, one file at least. A file weighs
# one for each of its features in a layer where some were found, and one for each row they make, of its procedures
# too. A table's pairs weigh two each. A file that holds its bytes, or whose image may be near its own, weighs four,
# since such a pair can stand by itself. Each group's features and pairs are made when the group starts, and freed
# before the next one (0.7.8). The pairs that can stand are graded GRADE_PAIRS at a time, by checked file, since that
# takes 450 to 800 bytes a pair. One checked file can make hundreds of thousands of them, with one stamp or with many.
# So a part can end within a checked file, and the next part adds to what a stamp has for that file (_Stamps). Between
# groups a request keeps what its answer lists: for each stamp, the checked files it was found in, in three bytes each
# (_Stamps, Places), and the files in dispute. It also keeps, for the whole request, its checked files, the features
# found, the registered files that may match, and what it needs of those files (_Files). The free hosted instance has
# 512 MB.
#
# BOUNDS. One request costs at most MAX_COST, all its searches together (Budget). The cost follows the time: each part
# of the work has a weight, in rows that matching makes, some 70 ns each in the lab. They were measured there on 22
# Dec, over 151 public repositories, each checked against all of them. A feature asked for takes about 1.9 us on
# Postgres and 0.3 on SQLite, a row read 1.1 and 1.6, a registered file read 14 and 6, and grading a pair 0.7. The time
# that a check took there was 0.8 to 4.2 times what its cost says, and mostly 1.5 times. The costliest of the 151 cost
# 141 million, and took 9 to 12 s. The cost is counted as the work comes, and what the groups cost is worked out
# before any of them is graded.
#
# A request holds at most MAX_HELD bytes besides the features it sends: its document (bundles, VALUES), what its
# searches find, and its answer. Counted are its lists of features, the features found, the files that hold them, what
# is kept of those that may match, images near its own, and tables. The pairs of a group count while it is graded. So do
# the files each stamp matches, and the stamps, with what the answer keeps of each. Each counts as it comes, by its size
# as measured in the lab. What a step takes for a moment is not counted, since the steps have sizes of their own:
# ROW_BUDGET rows, GRADE_PAIRS pairs, READ_ROWS rows of an answer, HOLDERS_KEPT files. That was 47 MB at most beyond
# what counted, in eleven shapes of request (23 Dec). Only a file that is alone in its group can make longer ones, and
# there what goes beyond GROUP_COST counts too. A count misses what nobody thought of. So a test makes the steps small
# and compares what is taken with what is counted, and the process itself is measured too, now and then while a request
# works (Budget.need, memory.py). The largest of the 151 held 74 MB.
#
# Past either bound, the request is refused with an error that says what its caller can do (0.7.8). The registry's
# operator can raise both. They fit the default quotas, which count what a registry holds in features: a file counts as
# some too, and so do an image's hash and a stamp (store.FILE_FEATURES). So the quotas bound what one checked file can
# meet, whichever way a registry is full: some 440,000 files or images that match it, or 67,000 stamps, or files that
# others claim too with keys of theirs. A check or an upload of one file, as a client makes it, stays below both bounds
# even then (tests/test_request_bounds.py works it out, and it was run in the lab). An operator who raises the quota of
# the whole registry must raise them with it. GitHub's GraphQL API works out a call's load from its arguments before it
# runs, and refuses one of more than 500,000 nodes. Elasticsearch refuses a response of more aggregation buckets than
# its search.max_buckets allows.
#
# READS. A request asks which files hold its features many features at a time (_Reads, Database.found). An answer that
# would hold more than READ_ROWS rows is not sent. Then each feature's rows are counted, and the next statements ask
# for runs of features that fit. A feature that alone has more is read in pages, in the order of the files' ids, and
# only the files that can still count are kept from one page to the next. So no feature is refused for being common.
# Who holds each file is then asked for: one row for each owner, key and status, with its files' ids (_Holders). A
# feature can be held by tens of thousands of files, of which at most MAX_HOLDERS count, and as many of the suspended
# stamps that a search for conflicts asks for. Only the rows that count are kept, and full rows are read only for the
# files among them that may match. In the lab's registry of 151 repositories, one winnow feature was held by 46,134
# files, and real checks read up to 3.4 million rows (20 Dec).
#
# The hosted registry's database is some 57 ms away, and its plan bounds what it sends in a month. Measured on Postgres
# with 33 repositories (22 Dec): a check of 2,829 files makes 40 statements here and receives 4.3 MB, where 0.7.7
# made 1,028 and received 18.8 MB. One of 261 large notebooks makes 78 and receives 29 MB, where it made 2,419 and
# received 97 MB.


class Places(Sequence[int]):
    """Some of a request's files, by their places in it, in order: those that match a stamp in one way. A stamp's lists
    share one array of places and one of flags, some 3 bytes for a file however many lists name it, and each is a
    list only while it is read. As Python lists they took up to 56 (0.7.8). as_lists() makes them lists, for JSON."""

    __slots__ = ("of", "flags", "mask")

    def __init__(self, of: Any, flags: Any, mask: int = 0) -> None:
        self.of, self.flags, self.mask = of, flags, mask   # mask: the flags of which a file has one, or 0 for all

    def array(self) -> Any:
        return self.of[(self.flags & self.mask) != 0] if self.mask else self.of

    def tolist(self) -> list[int]:
        return self.array().tolist()

    def __iter__(self) -> Iterator[int]:
        return iter(self.tolist())

    def __len__(self) -> int:
        return int(np.count_nonzero(self.flags & self.mask)) if self.mask else len(self.of)

    def __getitem__(self, i: Any) -> Any:
        return self.tolist()[i]

    def __eq__(self, other: object) -> bool:
        return self.tolist() == list(other) if isinstance(other, (list, Places)) else NotImplemented

    __hash__ = None   # type: ignore[assignment]

    def __repr__(self) -> str:
        return repr(self.tolist())


def as_lists(evidence: dict[str, Any]) -> dict[str, Any]:
    """A match's evidence with its files as lists, as an answer in JSON has them."""
    return {k: v.tolist() if isinstance(v, Places) else v for k, v in evidence.items()}


def files_in(*lists: Any) -> Any:
    """The files in any of these lists, each once and in order, as an array."""
    return np.unique(np.concatenate([np.asarray(x.array() if isinstance(x, Places) else x, dtype=np.int64)
                                     for x in lists]))


def files_but(these: Any, those: Any) -> Any:
    """The files of one list that are not in another, in order, as an array."""
    return np.setdiff1d(files_in(these), files_in(those), assume_unique=True)


def joined(parts: list[dict[str, Any]]) -> dict[str, Any]:
    """One stamp's evidence from several searches of parts of one request, each of which names the files by their places
    in the request: the first's, with the files of all."""
    lists = [k for k, v in parts[0].items() if isinstance(v, Places)]
    of, flags = (np.concatenate([getattr(ev[lists[0]], x) for ev in parts]) for x in ("of", "flags"))
    return {**parts[0], **{k: Places(of, flags, parts[0][k].mask) for k in lists}}


class Match(Mapping[str, Any]):
    """A stamp that a search found, read as a dict is. Its evidence is made when it is asked for, and not kept: as a
    dict it took 2 KB of each stamp (0.7.8)."""

    __slots__ = ("of", "stamp", "band", "score")
    ROW = {"owner_id": 0, "status": 1, "created": 2, "seq": 3}   # its place in _Stamps.row
    NAMES = ("stamp_id", *ROW, "band", "score", "evidence", "contested")

    def __init__(self, of: "_Stamps", stamp: int, band: str, score: float) -> None:
        self.of, self.stamp, self.band, self.score = of, stamp, band, score

    def __getitem__(self, name: str) -> Any:
        if name == "band":
            return self.band
        if name == "score":
            return self.score
        if name == "stamp_id":
            return self.of.id[self.stamp]
        if name == "evidence":
            return self.of.evidence(self.stamp)
        if name == "contested":   # whether a file of it at medium or above is in dispute (_Req.learn_rivals)
            return bool(self.of.contested[self.stamp])
        return self.of.row[self.stamp][self.ROW[name]]   # type: ignore[index]

    def __iter__(self) -> Iterator[str]:
        return iter(self.NAMES)

    def __len__(self) -> int:
        return len(self.NAMES)

    def __repr__(self) -> str:
        return repr(dict(self))


class _Stamps:
    """The stamps that a search may report, and each one's band and evidence, added up from the pairs that stand, some
    of a group's at a time (GROUPS). For each stamp and checked file it keeps the file's place and a byte of flags. For
    each stamp it keeps its band and share, and each layer's share and where it first appears. The pairs come in the
    order of their checked files, so only the last file of one part can come again, in the next."""

    STRONG, SUPPORT, EXACT, CONFIRMED, HIGH = 1, 2, 4, 8, 16
    LAYERS = (*SIM_LAYERS, "recipe", "dhash_bits")   # the answer names a stamp's layers in this order within a pair

    def __init__(self, db: Any, F: _Files, qfiles: list[QFile], places: Sequence[int] | None, copies: bool,
                 budget: Budget, reported: Callable[[str, str], bool]) -> None:
        """reported: whether the search reports a stamp of this owner with this status."""
        self.copies, self.f_stamp, self.nq, self.budget = copies, F.stamp, len(qfiles), budget
        self.places = None if places is None else np.array(places, dtype=np.int32)
        # The stamps of the files that may match, then those that only a checked file's marker or manifest names. A row
        # holds a stamp's owner, its status, when it was made and the entry that registered it. None: not reported
        self.id = list(F.stamps)
        self.code = {sid: i for i, sid in enumerate(self.id)}
        self.row: list[tuple[str, str, int, int] | None] = [None] * len(self.id)
        self.size = HELD_STAMP * len(self.id)   # the bytes of it that the request's budget counts, these from F on
        named = {m for q in qfiles for m in q.markers} | {q.manifest_stamp for q in qfiles if q.manifest_stamp}
        budget.spend(ASK_COST * len(named))
        once: dict[str, str] = {}   # each owner and status, for all the rows that say it
        for rows in db.in_batches_iter(_STAMPS, sorted({*self.id, *named}), size=db.wide, raw=True):
            for r in rows:
                sid, owner, status = r["id"], r["owner_id"], r["status"]
                if not reported(owner, status):
                    continue
                if sid not in self.code:
                    self.hold(HELD_STAMP)
                    self.code[sid] = len(self.id)
                    self.id.append(sid)
                    self.row.append(None)
                self.row[self.code[sid]] = (once.setdefault(owner, owner), once.setdefault(status, status),
                                            r["created"], int(r["seq"] or 0))
        self.procedures = list(F.codes)   # by code
        ns, layers = len(self.id), len(self.LAYERS)
        self.found = np.zeros(ns, dtype=bool)          # whether a pair of the stamp stands
        self.top = np.full(ns, -1, dtype=np.int8)      # its highest band
        self.c = np.zeros(ns)                          # its largest share at that band
        # the pair each layer first appears in: its checked file, or -1, and where match() met it among that file's
        self.first_q = np.full((layers, ns), -1, dtype=np.int32)
        self.first_phase = np.zeros((layers, ns), dtype=np.int8)
        self.first_place = np.zeros((layers, ns), dtype=np.int64)
        self.best = np.zeros((layers, ns))             # each layer's largest share, and the fewest image bits apart
        self.best[-1] = 64
        # each part's stamps, how many of its checked files each has, those files, stamp after stamp, and their flags
        self.run, self.run_len = _Growing(np.int32), _Growing(np.int32)
        self.files, self.flags = _Growing(np.uint16 if self.nq <= 1 << 16 else np.int32), _Growing(np.uint8)
        # the last checked file so far, and where each stamp's flags for it stand, or -1
        self.last, self.spot = -1, np.zeros(0, dtype=np.int64)
        self.matched = np.zeros(len(F.fid), dtype=bool)   # the registered files of pairs that stand
        self.recipes: Any = _Distinct(8, self)   # type: ignore[arg-type]   # stamp and procedure, as one number
        self.contested = np.zeros(ns, dtype=bool)   # whether a pair at medium or above is in dispute

    def hold(self, size: int) -> None:
        self.size += size
        self.budget.hold(size)

    def add(self, pairs: dict[str, Any], met: Callable[[Any], tuple[Any, Any]]) -> None:
        """Some pairs that stand, in the order of their checked files. met: where match() met some of them."""
        n = len(pairs["q"])
        if not n:
            return
        order = np.argsort(pairs["stamp"], kind="stable")
        st, q = pairs["stamp"][order], pairs["q"][order]
        cut = _heads(st)
        seg = st[cut]   # each stamp here, once
        seg_len = np.diff(np.r_[cut, n])
        band = pairs["band"][order].astype(np.int64)
        top = np.maximum.reduceat(band, cut)
        c = np.maximum.reduceat(np.where(band == np.repeat(top, seg_len), pairs["c"][order], -np.inf), cut)
        old_top, old_c = self.top[seg], self.c[seg]
        self.c[seg] = np.where(top > old_top, c, np.where(top == old_top, np.maximum(old_c, c), old_c))
        self.top[seg] = np.maximum(old_top, top)
        self.found[seg] = True
        # Each layer's largest share, and the pair it first appears in: the answer names the layers in the order they
        # first appear, pair by pair, and in the order of LAYERS within a pair
        may: list[tuple[int, Any, Any, Any, Any]] = []   # by layer: the stamps where it can first appear here, from
        asked = np.zeros(n, dtype=bool)                  # which row on, up to which, and the rows that have the layer
        for k, name in enumerate(self.LAYERS):
            if name == "dhash_bits":
                v = pairs["dhash"][order]
                present = v >= 0
            else:
                got = pairs["recipe"] if name == "recipe" else pairs["layers"].get(name)
                if got is None:
                    continue
                v = got[order]
                present = ~np.isnan(v)
            if not present.any():
                continue
            first = np.minimum.reduceat(np.where(present, np.arange(n), n), cut)   # its row, by checked file
            has = np.flatnonzero(first < n)
            sid = seg[has]
            was = self.first_q[k, sid]
            new = has[(was < 0) | (was == q[first[has]])]   # or in the file that the last part ended in
            if len(new):   # any pair of that checked file and stamp that has the layer can be the first one met
                row = first[new]
                end = np.searchsorted(st * self.nq + q, seg[new] * self.nq + q[row], side="right")
                may.append((k, seg[new], row, end, present))
                rows = _expand(row, end - row)
                asked[rows[present[rows]]] = True
            if name == "dhash_bits":
                self.best[k, sid] = np.minimum(self.best[k, sid],
                                               np.minimum.reduceat(np.where(present, v, 64), cut)[has])
            else:
                self.best[k, sid] = np.maximum(self.best[k, sid],
                                               np.maximum.reduceat(np.where(present, v, -np.inf), cut)[has])
        each = np.flatnonzero(asked)
        phase, place = met(order[each]) if len(each) else (each, each)
        for k, sid, row, end, present in may:   # one layer at a time, since a pair can have them all
            rows = _expand(row, end - row)
            has = present[rows]
            of, rows = np.repeat(np.arange(len(sid)), end - row)[has], rows[has]
            at = np.searchsorted(each, rows)
            o = np.lexsort((place[at], phase[at], of))
            one = o[_heads(of[o])]   # each stamp has one
            row, was, here = rows[one], (self.first_phase[k, sid], self.first_place[k, sid]), at[one]
            sooner = (self.first_q[k, sid] < 0) | (phase[here] < was[0]) | (
                (phase[here] == was[0]) & (place[here] < was[1]))
            sid, row, here = sid[sooner], row[sooner], here[sooner]
            self.first_q[k, sid], self.first_phase[k, sid], self.first_place[k, sid] = q[row], phase[here], place[here]
        b = pairs["band"]
        flags = ((b >= 2) * self.STRONG + pairs["support"] * self.SUPPORT + pairs["exact"] * self.EXACT +
                 pairs["confirmed"] * self.CONFIRMED + (b >= 3) * self.HIGH).astype(np.uint8)
        head = _heads(st * self.nq + q)   # in order, as the pairs came in the order of their checked files
        self._add_files(st[head], q[head], np.bitwise_or.reduceat(flags[order], head), int(pairs["q"][-1]))
        self.matched[pairs["p"]] = True
        by = pairs["procedure"] >= 0
        if by.any():
            self.recipes.add(pairs["stamp"][by] * len(self.procedures) + pairs["procedure"][by])

    def _add_files(self, st: Any, q: Any, flags: Any, last: int) -> None:
        """The checked files that some stamps match, by stamp and file, each with its flags. last: the last one."""
        if len(self.spot):
            again = (q == self.last) & (self.spot[st] >= 0)
            kept = self.flags.array()
            kept[self.spot[st[again]]] |= flags[again]
            del kept   # the array cannot grow while it is read
            st, q, flags = st[~again], q[~again], flags[~again]
        run = _heads(st)
        self.hold(6 * len(st) + 8 * len(run))   # counted as they come (BOUNDS)
        self.budget.spend(NAME_COST * len(st))
        if last != self.last:
            self.last, self.spot = last, np.full(len(self.id), -1, dtype=np.int64)
        here = np.flatnonzero(q == last)
        self.spot[st[here]] = len(self.files) + here
        self.run.add(st[run])
        self.run_len.add(np.diff(run, append=len(st)))
        self.files.add(q)
        self.flags.add(flags)

    def _by_stamp(self) -> tuple[Any, Any, Any]:
        """The checked files of every stamp, one stamp after another, with their flags, and where each stamp's end. Some
        runs at a time: there can be millions, and sorting them all at once took three times what they do."""
        run, n = self.run.array(), self.run_len.array()
        held = [x.array() for x in (self.files, self.flags)]
        size = np.zeros(len(self.id), dtype=np.int64)
        for lo in range(0, len(run), ROW_BUDGET):
            np.add.at(size, run[lo:lo + ROW_BUDGET], n[lo:lo + ROW_BUDGET])
        ends = np.r_[0, np.cumsum(size)]
        to, base = ends[:-1].copy(), 0   # where each stamp's next files go, and where the next runs' files begin
        out = [np.empty(len(x), dtype=x.dtype) for x in held]
        for lo in range(0, len(run), ROW_BUDGET):
            of, k = run[lo:lo + ROW_BUDGET], n[lo:lo + ROW_BUDGET].astype(np.int64)
            o = np.argsort(of, kind="stable")   # each stamp's runs, in the order of the parts
            start, of, k = (base + np.cumsum(k) - k)[o], of[o], k[o]
            before, head = np.cumsum(k) - k, _heads(of)
            into = to[of] + before - np.repeat(before[head], np.diff(np.r_[head, len(of)]))
            for a, b, _rows in _slices(k):
                src, dst = _expand(start[a:b], k[a:b]), _expand(into[a:b], k[a:b])
                for x, y in zip(out, held):
                    x[dst] = y[src]
            np.add.at(to, of, k)
            base += int(k.sum())
        return out[0], out[1], ends

    def results(self, qfiles: list[QFile]) -> list[Match]:
        """The stamps found, the strongest first. The registered files are not needed any more."""
        self.marker = {self.code[m] for q in qfiles for m in q.markers if self._reported(m)}
        self.manifest = {self.code[q.manifest_stamp] for q in qfiles if self._reported(q.manifest_stamp)}
        number: dict[str, int] = {}   # in a dict: an array would take texts that differ in NULs at the end for one
        sha_code = np.array([number.setdefault(q.sha256, len(number)) for q in qfiles], dtype=np.int64)
        self.of, self.of_flags, self.ends = self._by_stamp()
        self.hold(-3 * len(self.of))   # held twice until here
        self.files_of = np.bincount(self.f_stamp[self.matched], minlength=len(self.id)).astype(np.int32)
        self.recipes = self.recipes.array()
        del self.run, self.run_len, self.files, self.flags, self.matched, self.f_stamp, self.spot, self.code
        out = []
        seen = np.flatnonzero(self.found).tolist()
        only_named = sorted((self.marker | self.manifest).difference(seen))   # stamps no pair stands for
        self.budget.spend(STAMP_COST * (len(seen) + len(only_named)))
        for s in [*seen, *only_named]:
            band, c = "none", 0.5
            if self.found[s]:
                band, c = BANDS[int(self.top[s])], float(self.c[s])
            # Several independent files at medium corroborate. Copies of one file are one piece of evidence, and a
            # file at medium through prose alone corroborates nothing: stock text that a project's files all carry,
            # or data written as words, gave unrelated projects many such files (fourteenth review).
            if band == "medium":
                qs, flags = self._files_of(s)
                if len(np.unique(sha_code[qs[(flags & self.SUPPORT) != 0]])) >= 3:
                    band = "high"
            if s in self.marker or s in self.manifest:
                # a marker or signed manifest alone is a claim (medium). With any other evidence it is high
                band = "medium" if band == "none" else band if band == "exact" else "high"
            out.append(Match(self, s, band, _score(band, c)))
        # the same every time. seq: the entry that registered it, known on every path, unlike an id
        out.sort(key=lambda r: (-RANK[r.band], -r.score, r["created"], r["seq"], r["stamp_id"]))
        return out

    def _reported(self, sid: str | None) -> bool:
        return sid in self.code and self.row[self.code[sid]] is not None   # type: ignore[index]

    def _files_of(self, s: int) -> tuple[Any, Any]:
        """The checked files that a stamp matches, by their places in this search, and their flags."""
        some = slice(self.ends[s], self.ends[s + 1])
        return self.of[some], self.of_flags[some]

    def evidence(self, s: int) -> dict[str, Any]:
        qs, flags = self._files_of(s)
        if self.places is not None:
            qs = self.places[qs]
        ks = sorted((int(self.first_q[k, s]), int(self.first_phase[k, s]), int(self.first_place[k, s]), k)
                    for k in np.flatnonzero(self.first_q[:, s] >= 0).tolist())
        layers = {self.LAYERS[k]: int(self.best[k, s]) if self.LAYERS[k] == "dhash_bits" else float(self.best[k, s])
                  for *_first, k in ks}
        n = len(self.procedures)
        lo, hi = np.searchsorted(self.recipes, (s * n, (s + 1) * n)).tolist()
        exact = Places(qs, flags, self.EXACT)
        return {
            "query_files": self.nq,
            "query_idx": Places(qs, flags),
            # the files that match at medium or above: the ones whose signatures speak for origin (0.7.2)
            "strong_idx": Places(qs, flags, self.STRONG),
            # the files that corroborate: at medium or above without prose
            "support_idx": Places(qs, flags, self.SUPPORT),
            "files_matched": len(qs),
            "exact_files": len(exact),
            "exact_idx": exact,
            # exact copies of files whose origin an arbiter confirmed for this stamp (0.7.2)
            "confirmed_idx": Places(qs, flags, self.CONFIRMED),
            "stamp_files_matched": int(self.files_of[s]),
            "layers": layers,
            "marker": s in self.marker,
            "manifest": s in self.manifest,
            **({"recipes": sorted(self.procedures[x % n] for x in self.recipes[lo:hi].tolist())} if hi > lo else {}),
            # a copy is the same bytes (COPIES), so the copies are the exact files. The files that are high on their
            # own come too, so that a registration can grade a part of them (0.7.7)
            **({"copy_idx": exact, "high_idx": Places(qs, flags, self.HIGH)} if self.copies else {}),
        }
