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
import math
import re

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator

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


def _lower(hits: int, p: float) -> float:
    """A count kept at the rate p, less PROSE_MARGIN standard deviations of it (binomial), at least 0."""
    return max(0.0, hits - PROSE_MARGIN * math.sqrt(hits * (1 - p)))


CORROBORATE = {"strings": (3, 0.1), "chunks": (3, 0.1)}
# An exact copy of a file this small says nothing about who owns it: empty files, stubs, markers of a package.
# The size is the checked file's own, which the checker measured, so a stamp cannot claim a small file is large.
MIN_EXACT_BYTES = 1024
MAX_QUERY_FILES = 5000   # the most files one bundle may hold: evidence names each, never fewer (0.7)
ROW_BUDGET = 250_000   # the rows, or checked features, that one step makes or counts at once (0.7.7, 0.7.8)
GROUP_COST = 500_000   # the most a group of checked files costs, whose pairs are graded together (GROUPS, 0.7.8)
READ_ROWS = 250_000   # the most rows of the feature table that one answer of the database holds (READS, 0.7.8)
MAX_COST = 100_000_000   # the most one request may cost, in rows read, features and rows made (BOUNDS, 0.7.8)
MAX_ANSWER = 1_000_000   # the most pairs of a stamp and a checked file one request may name (BOUNDS, 0.7.8)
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
        q = QFile(idx=i, path=str(e.get("path", ""))[:512], sha256=e["sha256"].lower(), size=size,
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
        # read: such a file proves nothing about its signer
        q.signer_read = bundle.get("signers") == "read" and not e.get("truncated") \
            and (sb is None or q.signer is not None)
        out.append(q)
    return out


def _by_owner_and_key(x: tuple[str | None, str]) -> tuple[str, str]:
    """Sorts a stamp's disputes. An owner unknown here, as a check map names a disputing key, sorts first: sorting
    the tuples as they are raised TypeError when such an entry met one with an owner (0.7.7)."""
    return (x[0] or "", x[1])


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
    """What one request may still take. Every search it makes takes from the same one (BOUNDS, 0.7.8). ``remedy``: what
    its caller can do about a request that is too large."""

    def __init__(self, cost: int | None = None, answer: int | None = None,
                 remedy: str = "Check fewer files at a time") -> None:
        self.max_cost = MAX_COST if cost is None else cost
        self.max_answer = MAX_ANSWER if answer is None else answer
        self.remedy = remedy
        self.cost = self.named = 0

    def spend(self, cost: int) -> None:
        self.cost += cost
        if self.cost > self.max_cost:
            raise QueryError(f"this request is too large to match at once: it costs more than {self.max_cost:,}, the "
                             f"most one request here may. {self.remedy}")

    def name(self, pairs: int) -> None:
        self.named += pairs
        if self.named > self.max_answer:
            raise QueryError(f"this request matches too much to answer at once: more than {self.max_answer:,} pairs of "
                             f"a stamp and a file, the most one answer here may name. {self.remedy}")


class _Holders:
    """Who holds each file that a request's rows name: its stamp's status, its owner, and the key it counts for if it
    is signed-only. Read for those files alone, once each, so that a feature's first holders are counted before any
    file's own row is read (READS, 0.7.8). A third-party file holds nothing."""

    _SQL = ("SELECT f.owner_id, f.cond_key, s.status, {IDS} FROM files f LEFT JOIN stamps s ON s.id = f.stamp_id "
            "WHERE COALESCE(f.third_party, 0) = 0 AND f.id IN ({IN}) GROUP BY f.owner_id, f.cond_key, s.status")

    def __init__(self, db: Any, statuses: tuple[str, ...], common_owners: int) -> None:
        self.db, self.statuses, self.owners = db, statuses, max(common_owners - 1, 0)
        empty = np.zeros(0, dtype=np.int64)
        self.fid = empty                      # every file asked for so far, sorted, and the arrays below in its order
        self.owner, self.key = empty, empty   # by code. key: -1 for a file that is not signed-only
        self.holds = self.asked = self.known = np.zeros(0, dtype=bool)
        self.names: dict[tuple[str, Any], int] = {}   # an owner or a key, and its code
        self.of: list[Any] = []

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
        owner = np.full(len(ids), -1, dtype=np.int64)
        key = np.full(len(ids), -1, dtype=np.int64)
        holds, asked, known = (np.zeros(len(ids), dtype=bool) for _ in range(3))
        for r, of in self.db.grouped(self._SQL, "f.id", ids):
            i = np.searchsorted(ids, of)
            owner[i] = self._code("owner", r["owner_id"])
            key[i] = self._code("key", r["cond_key"]) if r["cond_key"] else -1
            holds[i] = r["status"] in HOLDING
            asked[i] = r["status"] in self.statuses
            known[i] = True
        o = np.argsort(np.concatenate([self.fid, ids]), kind="stable")
        self.fid = np.concatenate([self.fid, ids])[o]
        self.owner = np.concatenate([self.owner, owner])[o]
        self.key = np.concatenate([self.key, key])[o]
        self.holds = np.concatenate([self.holds, holds])[o]
        self.asked = np.concatenate([self.asked, asked])[o]
        self.known = np.concatenate([self.known, known])[o]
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
                yield _joined(got)
                got, n = [], 0
            got.append(x)
            n += len(x[0])
        if n:
            yield _joined(got)

    def _read(self, what: Lookup, values: Any, params: list[Any], whole: bool) -> Iterator[tuple[Any, Any]]:
        """The rows of these values, answer by answer. An answer that would hold more than READ_ROWS rows is not sent.
        Then each value's rows are counted, and runs of values that fit are asked for. Halving until it fits took up
        to forty reads for each very common feature (0.7.8)."""
        i, size = 0, self.db.many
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
                self.budget.spend(len(got[0]))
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
            self.budget.spend(len(fs))
            if whole:
                kept = self.holders.still(np.concatenate([kept, fs]))
            elif len(fs):
                yield np.full(len(fs), place, dtype=np.int64), fs
            if len(fs) < READ_ROWS:
                break
            after = int(fs.max())   # no database promises the order in which it packs them
        if whole:
            yield np.full(len(kept), place, dtype=np.int64), kept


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
    starts = np.flatnonzero(np.r_[True, ks[1:] != ks[:-1]])
    grp = np.repeat(np.arange(len(starts)), np.diff(np.r_[starts, len(ks)]))
    holds, asked, key = holders.holds[at], holders.asked[at], holders.key[at]
    signed = np.bincount(grp, weights=key >= 0, minlength=len(starts)) > 0   # features a signed-only file holds
    easy = ~signed[grp]
    # Each owner's first file for each feature, and the owners of a feature in the order of those. The files of the
    # first common_owners - 1 of them count, MAX_HOLDERS at most, and of those the ones a search asks for.
    rows = np.flatnonzero(easy & holds)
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
        rows = rows[_nth(grp[rows]) < MAX_HOLDERS]
        rows = rows[asked[rows]]
    # then the files of stamps asked for that hold nothing, MAX_HOLDERS at most, in no one's place
    more = np.flatnonzero(easy & ~holds & asked)
    more = more[_nth(grp[more]) < MAX_HOLDERS]
    out = [(grp[rows], np.zeros(len(rows), dtype=np.int64), fs[rows]),
           (grp[more], np.ones(len(more), dtype=np.int64), fs[more])]
    for g in np.flatnonzero(signed).tolist():   # signed-only files have places of their own: first_holders() decides
        a, b = int(starts[g]), int(starts[g + 1]) if g + 1 < len(starts) else len(ks)
        row = dict(zip(fs[a:b].tolist(), range(a, b)))
        kept = first_holders([f for f, i in row.items() if holds[i]],
                             {f: int(holders.owner[at[i]]) for f, i in row.items()}, holders.owners + 1,
                             {f: holders.of[key[i]] if key[i] >= 0 else None for f, i in row.items()})
        rest = [f for f, i in row.items() if not holds[i] and asked[i]][:MAX_HOLDERS]
        for then, part in ((0, [f for f in kept if asked[row[f]]]), (1, rest)):
            out.append((np.full(len(part), g, dtype=np.int64), np.full(len(part), then, dtype=np.int64),
                        np.array(part, dtype=np.int64)))
    og, phase, of = (np.concatenate(x) for x in zip(*out))
    o = np.lexsort((of, phase, og))
    return ks[starts[og[o]]], of[o]


def _whole(parts: list[Any]) -> Any:
    """The arrays of a list as one, and the list emptied, so that both forms are never held of more than one."""
    out = np.concatenate(parts)
    parts.clear()
    return out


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


# the set bits of each 16-bit number
_BITS16 = np.array([i.bit_count() for i in range(1 << 16)], dtype=np.uint8)


def _bits(x: Any) -> Any:
    """The set bits of each unsigned 64-bit value."""
    return _BITS16[np.ascontiguousarray(x, dtype=np.uint64).view(np.uint16).reshape(-1, 4)].sum(axis=1, dtype=np.int64)


def _bands16(hashes: Any) -> Any:
    """The four bands of each image hash, as grantstamp.fingerprint.image.bands() makes them, hash after hash."""
    v = hashes.astype(np.uint64)
    parts = [(i << 16) | ((v >> np.uint64(48 - 16 * i)) & np.uint64(0xFFFF)).astype(np.int64) for i in range(4)]
    return np.stack(parts, axis=1).reshape(-1)


class _Bands:
    """Image hashes by their four bands, to find the ones within 10 bits of others that share a band with them."""

    def __init__(self, hashes: Any) -> None:
        self.hash = hashes
        bands = _bands16(hashes)
        o = np.argsort(bands, kind="stable")
        self.row = o // 4
        self.band, self.start, self.count = np.unique(bands[o], return_index=True, return_counts=True)

    def _at(self, hashes: Any) -> tuple[Any, Any]:
        """(place in hashes, place in band) of each band that is here, of each of these hashes."""
        bands = _bands16(hashes)
        if not len(self.band):
            return np.zeros(0, dtype=np.int64), np.zeros(0, dtype=np.int64)
        at = np.minimum(np.searchsorted(self.band, bands), len(self.band) - 1)
        hit = self.band[at] == bands
        return np.repeat(np.arange(len(hashes)), 4)[hit], at[hit]

    def rows(self, hashes: Any) -> Any:
        """How many images here each hash is compared with, once for each band they share."""
        k, at = self._at(hashes)
        return np.bincount(k, weights=self.count[at], minlength=len(hashes)).astype(np.int64)

    def pairs(self, hashes: Any) -> Iterator[tuple[Any, Any, Any]]:
        """(place in hashes, place here, bits apart) of each pair within 10 bits, a slice of rows at a time. A pair
        comes once for each band it shares."""
        k, at = self._at(hashes)
        cnt = self.count[at]
        for lo, hi, _base in _slices(cnt):
            r = self.row[_expand(self.start[at[lo:hi]], cnt[lo:hi])]
            kk = np.repeat(k[lo:hi], cnt[lo:hi])
            d = _bits(hashes[kk] ^ self.hash[r])
            ok = d <= 10
            yield kk[ok], r[ok], d[ok]


def _near_images(db: Any, reads: _Reads, budget: Budget, hashes: Any) -> tuple[Any, _Bands]:
    """The registered images within 10 bits of a checked one, both hashes informative (DHASH_FLAT), that share one of
    their four bands with it: their ids, sorted, and their hashes by band. A band can be common to many images, so
    their rows are read READ_ROWS at a time, and only the near ones' hashes are kept (READS)."""
    mine = np.unique(hashes)
    seen = np.zeros(0, dtype=np.int64)
    fids, theirs = [seen], [np.zeros(0, dtype=np.uint64)]
    for _at, fs in reads.features(LAYER_IDS["dhash"], np.unique(_bands16(mine)), whole=False):
        ids = np.setdiff1d(fs, seen)
        seen = np.union1d(seen, ids)
        for rows in db.in_batches_iter("SELECT id, dhash FROM files WHERE COALESCE(third_party, 0) = 0 AND dhash IS "
                                       "NOT NULL AND id IN ({IN})", ids, size=db.wide, raw=True):
            if not rows:
                continue
            h = np.array([int(r["dhash"], 16) for r in rows], dtype=np.uint64)
            n = _bits(h)
            says = (n > DHASH_FLAT) & (n < 64 - DHASH_FLAT)
            some = _Bands(h[says])
            budget.spend(int(some.rows(mine).sum()))
            near = np.zeros(len(some.hash), dtype=bool)
            for _k, r, _d in some.pairs(mine):
                near[r] = True
            fids.append(np.array([r["id"] for r in rows], dtype=np.int64)[says][near])
            theirs.append(some.hash[near])
    fid, h = np.concatenate(fids), np.concatenate(theirs)
    o = np.argsort(fid)
    return fid[o], _Bands(h[o])


class _Files:
    """What match() needs of the registered files that count, by their place in ``fid``, which is sorted: arrays, and
    dicts for what few files have. A file's row takes some 730 bytes as a dict of its columns, and this about 200
    (0.7.8). A file gone since its row of a feature was read is not live."""

    _SQL = (f"SELECT id, stamp_id, owner_id, {LAYER_COLUMNS}, recipes, origin, cond_key, sha256, dispute_key "
            "FROM files WHERE COALESCE(third_party, 0) = 0 AND id IN ({IN})")

    def __init__(self, db: Any, fid: Any, procedures: set[str]) -> None:
        n = len(fid)
        self.fid = fid
        self.there = np.zeros(n, dtype=bool)
        self.live = np.zeros(n, dtype=bool)        # its stamp is one this search reports: set by match()
        self.stamp = np.zeros(n, dtype=np.int64)   # its stamp and its owner, by their place in stamps and owners
        self.owner = np.zeros(n, dtype=np.int64)
        self.s = {name: np.zeros(n, dtype=np.int64) for name in SIM_LAYERS}
        self.k = {name: np.zeros(n, dtype=np.int64) for name in SIM_LAYERS}
        self.key = np.full(n, -2, dtype=np.int64)  # the key a signed-only file counts for, by its code. -2: none
        self.confirmed = np.zeros(n, dtype=bool)   # an arbiter confirmed that the file comes from its stamp's owner
        self.sha = np.zeros(n, dtype="S64")
        self.dispute: dict[int, str] = {}          # the key that a check map says disputes a file
        self.keys: dict[str, int] = {}             # a key's code, for registered and checked files alike
        # procedure -> the files that hold it, with each one's rate and count: (place, rate, count)
        self.procedures: dict[str, list[tuple[int, int, int]]] = {rid: [] for rid in procedures}
        stamps: dict[str, int] = {}
        owners: dict[str, int] = {}
        for rows in db.in_batches_iter(self._SQL, fid, size=db.wide, raw=True):
            i = np.searchsorted(fid, np.fromiter((r["id"] for r in rows), dtype=np.int64, count=len(rows)))
            self.there[i] = True
            self.stamp[i] = [stamps.setdefault(r["stamp_id"], len(stamps)) for r in rows]
            self.owner[i] = [owners.setdefault(r["owner_id"], len(owners)) for r in rows]
            for name in SIM_LAYERS:
                self.s[name][i] = [r[f"{name}_s"] or 0 for r in rows]
                self.k[name][i] = [r[f"{name}_k"] or 0 for r in rows]
            self.confirmed[i] = [bool(r["origin"]) for r in rows]
            self.sha[i] = [r["sha256"] for r in rows]
            for p, r in zip(i.tolist(), rows):
                if r["cond_key"]:
                    self.key[p] = self.keys.setdefault(r["cond_key"], len(self.keys))
                if r["dispute_key"]:
                    self.dispute[p] = r["dispute_key"]
                if procedures and r["recipes"]:
                    for rid, ref in json.loads(r["recipes"]).items():
                        if ref and rid in procedures:
                            self.procedures[rid].append((p, int(ref[0]), int(ref[1])))
        self.stamps, self.owners = list(stamps), list(owners)


def match(store: Store, bundle: dict[str, Any], *, common_owners: int = 3,
          exclude_owner: str | None = None, statuses: tuple[str, ...] = ("active", "conflict"),
          without: tuple[str, ...] = (), copies: bool = False, budget: Budget | None = None) -> list[dict[str, Any]]:
    """``without`` names layers whose evidence the search leaves out, while the files still count as carrying
    them. The search for conflicts at registration leaves prose out so, and still leaves winnow out of a plain-text
    pair whose files both carry prose, as a check does (0.7.5, eighteenth review).

    ``copies`` adds to each stamp's evidence ``copy_idx``: the checked files that are copies of one of its files, the
    same bytes (COPIES below). Only a copy refuses a registration (0.7.7). The search for conflicts asks for it.

    ``budget`` bounds what the request may still take, its other searches included. A request past it is refused with
    QueryError (BOUNDS below).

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
    budget = budget or Budget()

    # ------------------------------------------------------------ who holds each hash and feature (READS below)
    # A hash or a feature counts for the files of the first owners to hold it here, as the check map names them:
    # later holders never take it from earlier ones (0.7.2). Only live stamps hold one. Suspended and withdrawn stamps
    # hold nothing, so they never keep anyone else out. Asked for, as the conflict check asks for suspended ones, they
    # come in besides, and take no one's place (_first_holders_in). An exact copy's registered file must be large enough
    # too, by its own word, as in the check map: one claimed as small matches nothing exactly, and counts toward no
    # one's commonness.
    holders = _Holders(db, statuses, common_owners)
    reads = _Reads(db, budget, holders)
    shas = sorted({q.sha256 for q in qfiles if q.size >= MIN_EXACT_BYTES})
    same_n, same_f = _joined(_first_holders_in(at, fs, holders) for at, fs in reads.copies(shas))
    candidate = [np.unique(same_f)]
    found: dict[str, tuple[Any, Any, Any, Any]] = {}   # layer -> (feature, its first row, its rows, their files)
    for name in (*SIM_LAYERS, "recipe"):
        if name == "recipe":
            mine = [hs for q in qfiles for _s, hs in q.recipes.values()]
        else:
            mine = [q.layers[name][1] for q in qfiles if name in q.layers] if name not in without else []
        if not mine:
            continue
        keys = np.unique(np.concatenate(mine))   # each feature once, in order, as the database is asked for them
        del mine
        some, counts, files = [], [], []   # by batch: the features that files count for, how many, and which, by id
        for at, fs in reads.features(LAYER_IDS[name], keys.view(np.int64)):
            at, fs = _first_holders_in(at, fs, holders)
            if len(at):
                first = _heads(at)
                some.append(keys[at[first]])
                counts.append(np.diff(first, append=len(at)).astype(np.int32))
                files.append(fs)
                candidate.append(np.unique(fs))
        del keys
        if some:
            uh, ucount = _whole(some), _whole(counts)
            wide = np.int32 if sum(map(len, files)) < 1 << 31 else np.int64
            found[name] = (uh, np.cumsum(ucount, dtype=wide) - ucount, ucount, _whole(files))   # below: places in F
    images = [q for q in qfiles if q.dhash]
    q_hash = np.array([int(q.dhash or "0", 16) for q in images], dtype=np.uint64)
    q_image = np.array([q.idx for q in images], dtype=np.int64)
    near_fid: Any = None
    near: _Bands | None = None
    if images:
        near_fid, near = _near_images(db, reads, budget, q_hash)
        candidate.append(near_fid)
    del holders, reads, images

    # ------------------------------------------------------------ the files that count, and their stamps
    F = _Files(db, np.unique(np.concatenate(candidate)), {rid for q in qfiles for rid in q.recipes})
    del candidate
    nf = len(F.fid)
    marker_stamps = {m for q in qfiles for m in q.markers} | {q.manifest_stamp for q in qfiles if q.manifest_stamp}
    stamps: dict[str, dict[str, Any]] = {}
    for r in db.in_batches("SELECT id, owner_id, status, created, seq FROM stamps WHERE id IN ({IN})",
                           sorted(set(F.stamps) | marker_stamps), size=db.wide):
        if r["status"] in statuses and r["owner_id"] != exclude_owner:
            stamps[r["id"]] = r
    if nf:
        F.live = F.there & np.array([sid in stamps for sid in F.stamps] or [False], dtype=bool)[F.stamp]

    # ------------------------------------------------------------ what every group reads (GROUPS below)
    for name in found:   # 16 bytes for each feature, and 4 for each row
        uh, ustart, ucount, fs = found[name]
        places = np.empty(len(fs), dtype=np.int32)
        for lo in range(0, len(fs), ROW_BUDGET):
            places[lo:lo + ROW_BUDGET] = np.searchsorted(F.fid, fs[lo:lo + ROW_BUDGET])
        found[name] = (uh, ustart, ucount, places)
        del uh, ustart, ucount, fs, places
    same_p = np.searchsorted(F.fid, same_f)
    same_n, same_p = same_n[F.live[same_p]], same_p[F.live[same_p]]
    same_count = np.bincount(same_n, minlength=len(shas) + 1)   # and one place more, for a file with no such hash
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
            q_same[q.idx] = number[q.sha256]
        plain[q.idx] = q.kind in PROSE_KINDS
        prosed[q.idx] = q.kind in PROSE_KINDS and "prose" in q.layers
        for name in found:
            if name in q.layers:
                sq_of[name][q.idx] = q.layers[name][0]
    procedures = {rid: tuple(np.array(x, dtype=np.int64) for x in zip(*sorted(f for f in of if F.live[f[0]])))
                  for rid, of in F.procedures.items() if "recipe" in found and any(F.live[f[0]] for f in of)}
    R = _Req(db=db, qfiles=qfiles, nf=nf, F=F, found=found, sq_of=sq_of, plain=plain, prosed=prosed, q_key=q_key,
             q_same=q_same, same_place=same_p, same_count=same_count, same_start=np.cumsum(same_count) - same_count,
             procedures=procedures, near=near, q_image=q_image, q_hash=q_hash,
             near_place=np.searchsorted(F.fid, near_fid) if near is not None else None,
             signer_of={q.idx: q.signer for q in qfiles}, signer_read={q.idx for q in qfiles if q.signer_read})

    # ------------------------------------------------------------ groups of checked files (GROUPS below)
    cost = same_count[q_same]   # each checked file's features, the rows they make, and its other pairs
    for name in SIM_LAYERS:
        if name in found:
            uh, _ustart, ucount, _kp = found[name]
            for QI, QH in _features(qfiles, name, g0=0, g1=nq, budget=ROW_BUDGET):
                at = np.minimum(np.searchsorted(uh, QH), len(uh) - 1)
                rows = np.where(uh[at] == QH, ucount[at], 0)
                cost += np.bincount(QI, weights=rows + 1, minlength=nq).astype(np.int64)
    if "recipe" in found:
        uh, _ustart, ucount, _kp = found["recipe"]
        for q in qfiles:
            for rid, (_s, hs) in q.recipes.items():
                if rid in procedures:
                    at = np.minimum(np.searchsorted(uh, hs), len(uh) - 1)
                    cost[q.idx] += len(hs) + int(ucount[at][uh[at] == hs].sum())
    if near is not None:
        cost += np.bincount(q_image, weights=near.rows(q_hash), minlength=nq).astype(np.int64)
    budget.spend(int(cost.sum()))   # refused before any group is graded (BOUNDS)
    groups: list[tuple[int, int]] = []
    g_start, g_cost = 0, 0
    for qi in range(nq):
        if qi > g_start and g_cost + int(cost[qi]) > GROUP_COST:
            groups.append((g_start, qi))
            g_start, g_cost = qi, 0
        g_cost += int(cost[qi])
    groups.append((g_start, nq))
    stamps_of = _Stamps(copies, F.stamps, F.stamp, nq, budget)
    disputes: dict[tuple[str, int], set[tuple[str, str]]] = defaultdict(set)   # (stamp, query file) -> (owner, key)
    for g0, g1 in groups:
        _group_pairs(R, g0, g1, stamps_of, disputes)
    return stamps_of.results(qfiles, stamps, disputes)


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


_TWINS = ("SELECT f.sha256, f.owner_id, f.cond_key FROM files f JOIN stamps s ON s.id = f.stamp_id WHERE f.cond_key IS "
          "NOT NULL AND COALESCE(f.third_party, 0) = 0 AND s.status IN ('active', 'conflict') AND f.sha256 IN ({IN})")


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
    procedures: dict[str, tuple[Any, ...]]   # procedure -> the live files that hold it: places, rates and counts
    near: _Bands | None   # the registered images near a checked one, and the place of each among F
    near_place: Any
    q_image: Any
    q_hash: Any
    signer_of: dict[int, Any]
    signer_read: set[int]
    # For each registered file, its place in claims when a key may dispute it, or -1: known once a group needs it
    disputed: Any = None
    claims: list[tuple[str, str, set[tuple[str | None, str]]]] = field(default_factory=list)   # stamp, owner, who, key

    def learn_disputes(self) -> None:
        """The very bytes of a stamp's file that another owner registered as signed-only, with their key, by sha256.
        A copy of them, or a changed one, that the key did not sign is then claimed by both. Bytes the key holder
        did not register are disputed by no one, so a near copy registered to dispute a file does nothing. A check map
        names the key that disputes a file itself, its holder's standing checked when the map was made. Read for
        every live file found, all at once, when a group first has a pair that a key could dispute, so every group
        sees the same registry (0.7.8 review)."""
        if self.disputed is not None:
            return
        F = self.F
        open_ = F.live & (F.key < 0)
        twins: dict[bytes, set[tuple[str | None, str]]] = defaultdict(set)
        for r in self.db.in_batches(_TWINS, [s.decode() for s in np.unique(F.sha[open_]).tolist()], size=self.db.wide):
            twins[r["sha256"].encode()].add((r["owner_id"], r["cond_key"]))
        self.disputed = np.full(self.nf, -1, dtype=np.int64)
        may = np.isin(F.sha, np.array(sorted(twins) or [b""], dtype="S64"))
        may[list(F.dispute)] = True
        seen: dict[tuple[int, bytes, str | None], int] = {}   # files of one stamp with the same bytes are one claim
        for p in np.flatnonzero(may & open_).tolist():
            what = (int(F.stamp[p]), bytes(F.sha[p]), F.dispute.get(p))
            if what not in seen:
                seen[what] = len(self.claims)
                named: set[tuple[str | None, str]] = {(None, what[2])} if what[2] else set()
                self.claims.append((F.stamps[what[0]], F.owners[int(F.owner[p])], twins.get(what[1], set()) | named))
            self.disputed[p] = seen[what]


def _merged(parts: list[tuple[Any, Any, Any, Any]]) -> tuple[Any, Any, Any, Any]:
    """The pairs of several slices of rows as one: a pair's hits added, its first row and its rate kept."""
    K, Hh, Fr, S = (np.concatenate(x) for x in zip(*parts))
    o = np.argsort(K, kind="stable")
    K = K[o]
    cut = np.flatnonzero(np.r_[True, K[1:] != K[:-1]])
    return K[cut], np.add.reduceat(Hh[o], cut), np.minimum.reduceat(Fr[o], cut), S[o][cut]


def _procedure_pairs(R: _Req, rid: str, sq: int, own: Any) -> list[tuple[int, int, float]]:
    """The files that hold an owner's procedure and share features of it with one checked file, whose features of it
    are ``own``, at the rate sq: (place, hits, share), in the order they are first found. Each side's features are
    counted once, however many files hold them (fourth review of 0.7.8)."""
    places, sf, kf = R.procedures[rid]
    uh, ustart, ucount, kp = R.found["recipe"]
    zeros = _leading_zeros(own)
    keeps = np.bincount(zeros, minlength=65)[::-1].cumsum()[::-1]   # how many of them each rate keeps
    at = np.minimum(np.searchsorted(uh, own), len(uh) - 1)
    hit = uh[at] == own
    zeros, at = zeros[hit], at[hit]
    cnt = ucount[at]
    s = np.maximum(sq, sf)   # the rate each file is compared at
    hits = np.zeros(len(places), dtype=np.int64)
    first = np.full(len(places), 1 << 62, dtype=np.int64)
    for lo, hi, base in _slices(cnt):
        rows_p = kp[_expand(ustart[at[lo:hi]], cnt[lo:hi])]
        j = np.minimum(np.searchsorted(places, rows_p), len(places) - 1)
        i = np.flatnonzero(places[j] == rows_p)   # the files that hold this procedure, and not another with the feature
        j = j[i]
        kept = (s[j] <= 0) | (np.repeat(zeros[lo:hi], cnt[lo:hi])[i] >= s[j])
        hits += np.bincount(j, weights=kept, minlength=len(places)).astype(np.int64)
        seen, one = np.unique(j, return_index=True)
        first[seen] = np.minimum(first[seen], base + i[one])
    n = keeps[np.clip(s, 0, 64)]
    good = np.flatnonzero((hits > 0) & (n > 0))
    out = []
    for j in good[np.argsort(first[good], kind="stable")].tolist():
        h_, k_ = int(hits[j]), int(kf[j])
        ref = k_ / (2 ** (int(s[j]) - int(sf[j]))) if k_ else 0
        out.append((int(places[j]), h_, max(h_ / int(n[j]), min(1.0, h_ / ref) if ref else 0.0)))
    return out


def _group_pairs(R: _Req, g0: int, g1: int, stamps_of: "_Stamps",
                 disputes: dict[tuple[str, int], set[tuple[str, str]]]) -> None:
    """The pairs of the checked files g0 to g1 with every registered file, graded, and the ones that stand added to
    each stamp's evidence. Every pair is a checked file and a registered file, so a group of checked files holds all
    the evidence of its pairs, and its pairs are all the pairs of its files (GROUPS)."""
    nf, F = R.nf, R.F
    # ------------------------------------------------------------ the evidence of every pair, layer by layer
    # For each layer, the pairs of a checked file and a registered file with evidence: (checked file, place, hits,
    # rounded share, first row, phase). The first row and the phase place each pair where match() inserted it
    # through 0.7.6: by checked file, then exact rows, then each layer in turn, then by the checked file's features
    # in order and each feature's files in order. That order is the order of each stamp's layers in the answer.
    # Rows are compared only within one checked file, so they are counted from the start of the group.
    lay_ev: dict[str, tuple[Any, ...]] = {}
    cand: list[Any] = []   # the pairs that reach a band in some layer (PAIRS below)
    for li, name in enumerate(SIM_LAYERS):
        if name not in R.found:
            continue
        uh, ustart, ucount, kp = R.found[name]
        sq_of = R.sq_of[name]
        layer = list(_features(R.qfiles, name, g0=g0, g1=g1, budget=0))
        if not layer:
            continue
        QI, QH = layer[0]
        del layer
        # each checked file's features by their leading zeros, so the features a rate keeps are counted by a search
        lz_keys = np.sort(QI * 128 + _leading_zeros(QH))
        at = np.minimum(np.searchsorted(uh, QH), len(uh) - 1)
        hit = uh[at] == QH
        QI, QH, at = QI[hit], QH[hit], at[hit]
        if not len(QI):
            continue
        cnt = ucount[at]
        # Each checked feature and file it counts for is one row. They are made a slice of the checked features at a
        # time, each slice of at most ROW_BUDGET rows, and their pairs are added up across slices. All at once, a
        # check of a few files that list features held by a thousand files each took gigabytes (0.7.7 review)
        parts: list[tuple[Any, Any, Any, Any]] = []
        merged = waiting = 0   # pairs in the first part, merged, and in the parts after it
        for lo, hi, base in _slices(cnt):
            c_ = cnt[lo:hi]
            rows_p = kp[_expand(ustart[at[lo:hi]], c_)]
            rows_q = np.repeat(QI[lo:hi], c_)
            rows_h = np.repeat(QH[lo:hi], c_)
            rows_i = base + np.arange(len(rows_p))
            live = F.live[rows_p]
            rows_p, rows_q, rows_h, rows_i = rows_p[live], rows_q[live], rows_h[live], rows_i[live]
            if not len(rows_p):
                continue
            s = np.maximum(sq_of[rows_q], F.s[name][rows_p])
            kept = (s <= 0) | (_leading_zeros(rows_h) >= s)
            key = rows_q * nf + rows_p
            o = np.argsort(key, kind="stable")
            key_s = key[o]
            cut = np.flatnonzero(np.r_[True, key_s[1:] != key_s[:-1]])
            parts.append((key_s[cut], np.add.reduceat(kept[o].astype(np.int64), cut),
                          np.minimum.reduceat(rows_i[o], cut), s[o][cut]))
            waiting += len(cut)
            if len(parts) > 2 and waiting > max(2 * ROW_BUDGET, merged):
                # one file's features can make many slices: their pairs are added up as they come, not all at the end
                parts = [_merged(parts)]
                merged, waiting = len(parts[0][0]), 0
        del QI, QH, at, cnt
        if not parts:
            continue
        key_u, hits, first_row, ps = parts[0] if len(parts) == 1 else _merged(parts)
        del parts
        pq, pp = key_u // nf, key_u % nf
        # the checked file's features that the pair's rate keeps: those whose leading zeros reach it (all at 0)
        qn = np.searchsorted(lz_keys, pq * 128 + 128) - np.searchsorted(lz_keys, pq * 128 + np.maximum(ps, 0))
        del lz_keys
        good = (hits > 0) & (qn > 0)
        pq, pp, ps, hits, qn, first_row = pq[good], pp[good], ps[good], hits[good], qn[good], first_row[good]
        if not len(pq):
            continue
        sf = F.s[name][pp]
        kf = F.k[name][pp]
        rn = np.where(kf > 0, kf / np.power(2.0, (ps - sf).astype(np.float64)), 0.0)
        hf = hits.astype(np.float64)
        c_q = hf / qn.astype(np.float64)
        c_r = np.where(rn != 0, np.minimum(1.0, hf / np.where(rn != 0, rn, 1.0)), 0.0)
        if name == "prose":
            short = hits < PROSE_MIN_REF
            for i in np.flatnonzero(short & (sf > sq_of[pq])).tolist():
                # the registered side set the rate, and little was found: the few features it kept may be lucky
                # ones, which would raise the checked file's share too (sixth review). Only the part found is taken
                # low, so a checked file that is all the passage keeps its share (seventh review). Few pairs.
                h_, s_, sq_ = int(hits[i]), int(ps[i]), int(sq_of[pq[i]])
                low = _lower(h_, 2.0 ** (sq_ - s_))
                c_q[i] = low / (low + int(qn[i]) - h_) if low > 0 else 0.0
            c = np.where(short, np.maximum(c_q, np.minimum(c_r, PROSE_SHORT_C)), np.maximum(c_q, c_r))
        else:
            c = np.maximum(c_q, c_r)
        c = _round4(c)
        cand.append((pq * nf + pp)[_bands_of(name, hits, c) > 0])
        lay_ev[name] = (pq, pp, hits, c, first_row, 1 + li)

    # ------------------------------------------------------------ exact copies, owners' procedures and image hashes
    # each a pair that can stand by itself, made here for the group's files only
    qs = np.arange(g0, g1)
    cnt = R.same_count[R.q_same[qs]]
    e_ord = _expand(R.same_start[R.q_same[qs]], cnt)   # among the files with one hash, in the order they count in
    e_p = R.same_place[e_ord]
    e_k = np.repeat(qs, cnt) * nf + e_p
    recipe_ev: dict[tuple[int, int], dict[str, Any]] = {}
    recipe_order: dict[tuple[int, int], int] = {}
    for q in R.qfiles[g0:g1]:   # the same procedure on both sides, or nothing
        n_in = 0
        for rid, (sq_, own) in q.recipes.items():
            if rid not in R.procedures:
                continue
            for p, hits_, c_ in _procedure_pairs(R, rid, sq_, own):
                pair = (q.idx, p)
                if pair not in recipe_order:
                    recipe_order[pair] = n_in
                    n_in += 1
                best = recipe_ev.get(pair)
                if not best or c_ > best["c"]:
                    recipe_ev[pair] = {"hits": hits_, "c": round(c_, 4), "recipe": rid}
    r_k = np.array([qi * nf + p for qi, p in recipe_ev], dtype=np.int64)
    d_k = d_bits = np.zeros(0, dtype=np.int64)
    if R.near is not None:
        i0, i1 = (int(np.searchsorted(R.q_image, g)) for g in (g0, g1))
        d_parts = []
        for kk, r, d in R.near.pairs(R.q_hash[i0:i1]):
            p = R.near_place[r]
            ok = F.live[p]
            d_parts.append((R.q_image[i0:i1][kk[ok]] * nf + p[ok], d[ok]))
        if d_parts:   # a pair comes once for each band it shares
            d_k, one = np.unique(np.concatenate([x[0] for x in d_parts]), return_index=True)
            d_bits = np.concatenate([x[1] for x in d_parts])[one]

    # ------------------------------------------------------------ every pair that can stand, one row each
    keys = [k for k in (*cand, e_k, r_k, d_k) if len(k)]
    del cand
    if not keys:
        return
    allk = np.unique(np.concatenate(keys))
    del keys
    n = len(allk)
    P_q, P_p = allk // nf, allk % nf
    rank_phase = np.full(n, 1 << 20, dtype=np.int64)
    rank_sub = np.full(n, 1 << 40, dtype=np.int64)

    def first_place(idx: Any, phase: int, sub: Any) -> None:
        """Each pair at its earliest place: idx names each pair at most once."""
        earlier = (phase < rank_phase[idx]) | ((phase == rank_phase[idx]) & (sub < rank_sub[idx]))
        rank_phase[idx[earlier]] = phase
        rank_sub[idx[earlier]] = sub[earlier]

    lay_hits: dict[str, Any] = {}
    lay_c: dict[str, Any] = {}
    for name in list(lay_ev):
        pq, pp, hh, cc, fr, ph = lay_ev.pop(name)   # each layer's pairs, freed once read
        key = pq * nf + pp
        idx = np.minimum(np.searchsorted(allk, key), n - 1)
        ok = allk[idx] == key   # its pairs that can stand, each with all its layers
        idx = idx[ok]
        hv = np.zeros(n, dtype=np.int64)
        cv = np.full(n, np.nan)
        hv[idx] = hh[ok]
        cv[idx] = cc[ok]
        lay_hits[name], lay_c[name] = hv, cv
        first_place(idx, ph, fr[ok])
    exact = np.zeros(n, dtype=bool)
    confirmed = np.zeros(n, dtype=bool)
    if len(e_k):
        i_ = np.searchsorted(allk, e_k)
        exact[i_] = True
        confirmed[i_] = F.confirmed[e_p]   # an arbiter confirmed that this file comes from the stamp's owner (0.7.2)
        first_place(i_, _PHASE_EXACT, e_ord)
    rec_hits = np.zeros(n, dtype=np.int64)
    rec_c = np.full(n, np.nan)
    rec_name: dict[int, str] = {}
    if len(r_k):
        i_ = np.searchsorted(allk, r_k)
        evs = list(recipe_ev.values())
        rec_hits[i_] = [ev["hits"] for ev in evs]
        rec_c[i_] = [ev["c"] for ev in evs]
        rec_name = {int(i): ev["recipe"] for i, ev in zip(i_.tolist(), evs)}
        first_place(i_, _PHASE_RECIPE, np.array(list(recipe_order[p] for p in recipe_ev), dtype=np.int64))
    dh = np.full(n, -1, dtype=np.int64)
    if len(d_k):
        i_ = np.searchsorted(allk, d_k)
        dh[i_] = d_bits
        first_place(i_, _PHASE_DHASH, np.arange(len(d_k)))   # such pairs name only this layer: any order among them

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
    disputable = stands & ~signed_only & (band >= 2)
    if disputable.any():
        R.learn_disputes()
        disputable &= R.disputed[P_p] >= 0
    ask: list[list[int]] = []
    if disputable.any():   # pairs of one checked file with a stamp's files of the same bytes ask one question
        d_i = np.flatnonzero(disputable)
        ask = np.unique(np.stack([P_q[d_i], R.disputed[P_p[d_i]], exact[d_i]], axis=1), axis=0).tolist()
    for qi, claim, same_ in ask:
        sid, owner, said = R.claims[claim]
        for who, k in said:
            if who == owner or R.signer_of.get(qi) == k:
                continue   # the owner's own, or a copy the key signed: its holder's stamp decides that one
            if same_ and qi in R.signer_read:
                continue   # the very bytes, and the caller's client read them: they carry no such signature
            disputes[(sid, qi)].add((who, k))   # type: ignore[arg-type]

    sel = np.flatnonzero(stands)
    sel = sel[np.lexsort((rank_sub[sel], rank_phase[sel], P_q[sel]))]   # the order match() appended them in
    pairs = {
        "q": P_q[sel], "p": P_p[sel], "stamp": F.stamp[P_p[sel]], "band": band[sel], "c": best_c[sel],
        "support": other[sel] >= 2, "exact": exact[sel], "confirmed": confirmed[sel],
        "layers": {name: (np.where(winnow_gone[sel], np.nan, lay_c[name][sel]) if name == "winnow"
                          else lay_c[name][sel]) for name in lay_c},
        "recipe": rec_c[sel], "dhash": dh[sel],
        "recipes": [(int(F.stamp[P_p[i]]), nm) for i, nm in rec_name.items() if stands[i]],
    }
    stamps_of.add(pairs)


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


# PAIRS. A pair stands only if it reaches a band in some layer, or is an exact copy, a match of an owner's
# procedure or an image found near. Any other pair has band 0 in every layer and stands for nothing, so only these
# pairs are united across layers and graded, and the answer is the same. Every pair is still counted in each
# layer, so this saves the grading, not the counting. Measured on a registry of eight icon sets (20 Dec): a check of
# 1,000 icons made 1.9 million pairs, and 263,000 of them reached a band.
#
# GROUPS. A request's checked files are taken in groups that cost at most GROUP_COST, one file at least. A file
# costs one for each of its features in a layer where some were found, and one for each row they make. It also costs
# at most the pairs it can make another way: one for each file that holds its bytes, and for each file that holds a
# feature of its procedures or a band of its image. Each group's features and pairs are made when the group starts,
# and freed before the next one (0.7.8). Every pair is one checked file and one registered file, so a group holds all
# the evidence of its pairs. Pairs keep the order match() appended them in, so the answer is the same. Between groups
# a request keeps what its answer lists: for each stamp, the checked files it was found in, as a code and a byte of
# flags each (_Stamps), and the files in dispute. It also keeps, for the whole request, its checked files, the
# features found, the registered files they count for, and what it needs of those files (_Files). The free hosted
# instance has 512 MB.
#
# BOUNDS. One request costs at most MAX_COST, all its searches together (Budget). The cost counts each row that the
# feature table holds for a checked feature, once, as the rows come. It also counts what the groups cost, worked out
# before any group is graded. A request's answers name at most MAX_ANSWER pairs of a stamp and a checked file, counted
# as the groups come, and a stamp found by its marker alone counts as one. Past either, the request is refused with an
# error that says what its caller can do, so it never holds or takes more (0.7.8). The registry's operator can raise
# both. GitHub's GraphQL API works out a call's load from its arguments before it runs, and refuses one of more than
# 500,000 nodes. Elasticsearch refuses a response of more aggregation buckets than its search.max_buckets allows.
# Measured in the lab (20 Dec): each of 151 public repositories, checked against all of them, cost at most 25.2
# million and named at most 10,269 pairs. At its bound, an answer and one group took about 170 MB here.
#
# READS. A request asks which files hold its features many features at a time (_Reads, Database.found). An answer that
# would hold more than READ_ROWS rows is not sent. Then each feature's rows are counted, and the next statements ask
# for runs of features that fit. A feature that alone has more is read in pages, in the order of the files' ids, and
# only the files that can still count are kept from one page to the next. So no feature is refused for being common.
# Who holds each file is asked for once: one row for each owner, key and status, with its files' ids (_Holders). A
# feature can be held by tens of thousands of files, of which at most MAX_HOLDERS count, and as many of the suspended
# stamps that a search for conflicts asks for. Only the rows that count are kept, and full rows are read only for
# their files. In the lab's registry of 151 repositories, one winnow feature was held by 46,134 files, and real checks
# read up to 3.4 million rows (20 Dec).
#
# The hosted registry's database is some 57 ms away, and its plan bounds what it sends in a month. Measured on Postgres
# with 33 repositories (22 Dec): a check of 2,829 files makes 41 statements here and receives 5.3 MB, where 0.7.7
# made 1,028 and received 18.8 MB. One of 261 large notebooks makes 79 and receives 29 MB, where it made 2,419 and
# received 97 MB.


_PHASE_EXACT, _PHASE_RECIPE, _PHASE_DHASH = 0, 1 + len(SIM_LAYERS), 2 + len(SIM_LAYERS)


class _Stamps:
    """Each stamp's band and evidence, added up from the pairs that stand, a group of checked files at a time and
    within a group in the order match() appended them in (GROUPS). For each stamp and checked file it keeps a code and
    a byte of flags. For each stamp it keeps its band and share, and each layer's share and the pair it first appears
    in. Groups never share a checked file, so a code never comes twice."""

    STRONG, SUPPORT, EXACT, CONFIRMED, HIGH = 1, 2, 4, 8, 16
    NAMES = (*SIM_LAYERS, "recipe", "dhash_bits")   # the answer names a stamp's layers in this order within a pair

    def __init__(self, copies: bool, stamp_name: list[str], f_stamp: Any, nq: int, budget: Budget) -> None:
        ns = len(stamp_name)
        self.copies, self.stamp_name, self.f_stamp, self.nq, self.budget = copies, stamp_name, f_stamp, nq, budget
        self.n = np.zeros(ns, dtype=np.int64)          # the stamp's pairs so far
        self.top = np.full(ns, -1, dtype=np.int64)     # its highest band
        self.c = np.zeros(ns)                           # its largest share at that band
        self.first = np.full((len(self.NAMES), ns), -1, dtype=np.int64)   # the pair each layer first appears in
        self.best = np.zeros((len(self.NAMES), ns))    # each layer's largest share, and the fewest image bits apart
        self.best[-1] = 64
        self.codes: list[Any] = []    # stamp * nq + checked file, once each, a group's at a time
        self.flags: list[Any] = []
        self.matched = np.zeros(len(f_stamp), dtype=bool)   # the registered files of pairs that stand
        self.recipes: dict[int, set[str]] = defaultdict(set)

    def add(self, pairs: dict[str, Any]) -> None:
        n = len(pairs["q"])
        if not n:
            return
        order = np.argsort(pairs["stamp"], kind="stable")   # keeps each stamp's pairs in their order
        st = pairs["stamp"][order]
        cut = np.flatnonzero(np.r_[True, st[1:] != st[:-1]])
        seg = st[cut]   # each stamp of the group, once
        seg_len = np.diff(np.r_[cut, n])
        at = np.arange(n) - np.repeat(cut, seg_len)   # each pair's place among its stamp's pairs in the group
        band = pairs["band"][order].astype(np.int64)
        top = np.maximum.reduceat(band, cut)
        c = np.maximum.reduceat(np.where(band == np.repeat(top, seg_len), pairs["c"][order], -np.inf), cut)
        old_top, old_c = self.top[seg], self.c[seg]
        self.c[seg] = np.where(top > old_top, c, np.where(top == old_top, np.maximum(old_c, c), old_c))
        self.top[seg] = np.maximum(old_top, top)
        # each layer's largest share, and the pair it first appears in: the answer names the layers in the order
        # they first appear, pair by pair, and in the order of NAMES within a pair
        for k, name in enumerate(self.NAMES):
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
            first = np.minimum.reduceat(np.where(present, at, n), cut)
            has = first < n
            s = seg[has]
            new = self.first[k, s] < 0
            self.first[k, s[new]] = self.n[s[new]] + first[has][new]
            if name == "dhash_bits":
                self.best[k, s] = np.minimum(self.best[k, s], np.minimum.reduceat(np.where(present, v, 64), cut)[has])
            else:
                self.best[k, s] = np.maximum(self.best[k, s],
                                             np.maximum.reduceat(np.where(present, v, -np.inf), cut)[has])
        self.n[seg] += seg_len
        b = pairs["band"]
        flags = ((b >= 2) * self.STRONG + pairs["support"] * self.SUPPORT + pairs["exact"] * self.EXACT +
                 pairs["confirmed"] * self.CONFIRMED + (b >= 3) * self.HIGH).astype(np.uint8)
        code = pairs["stamp"] * self.nq + pairs["q"]
        o = np.argsort(code, kind="stable")
        code = code[o]
        cut = np.flatnonzero(np.r_[True, code[1:] != code[:-1]])
        self.budget.name(len(cut))   # counted as the groups come, so the request never holds more (BOUNDS)
        self.codes.append(code[cut])
        self.flags.append(np.bitwise_or.reduceat(flags[o], cut))
        self.matched[pairs["p"]] = True
        for s_, name in pairs["recipes"]:
            self.recipes[s_].add(name)

    def results(self, qfiles: list[QFile], stamps: dict[str, dict[str, Any]],
                disputes: dict[tuple[str, int], set[tuple[str, str]]]) -> list[dict[str, Any]]:
        marker: set[str] = set()
        manifest: set[str] = set()
        for q in qfiles:
            marker |= {m for m in q.markers if m in stamps}
            if q.manifest_stamp and q.manifest_stamp in stamps:
                manifest.add(q.manifest_stamp)
        nq = self.nq
        _u, sha_code = np.unique([q.sha256 for q in qfiles], return_inverse=True)
        codes = np.concatenate(self.codes) if self.codes else np.zeros(0, dtype=np.int64)
        flags = np.concatenate(self.flags) if self.flags else np.zeros(0, dtype=np.uint8)
        self.codes, self.flags = [], []
        o = np.argsort(codes)
        codes, flags = codes[o], flags[o]
        of = codes // nq
        qs_all = codes - of * nq
        del codes, o
        bounds = np.searchsorted(of, np.arange(len(self.stamp_name) + 1))
        files_of = np.bincount(self.f_stamp[self.matched], minlength=len(self.stamp_name))
        ints = np.arange(nq).astype(object)   # one Python int for each checked file, which every list shares
        in_dispute = {sid for sid, _q in disputes}
        code_of = {sid: n for n, sid in enumerate(self.stamp_name)}
        found = [int(s) for s in np.flatnonzero(self.n > 0)]
        found_ids = [self.stamp_name[s] for s in found]
        results = []
        only_named = sorted((marker | manifest) - set(found_ids))   # stamps no pair stands for
        self.budget.name(len(only_named))
        for sid in [*found_ids, *only_named]:
            s = code_of.get(sid)
            if s is not None and self.n[s] > 0:
                qs, fl = qs_all[bounds[s]:bounds[s + 1]], flags[bounds[s]:bounds[s + 1]]
                band, c = BANDS[int(self.top[s])], float(self.c[s])
                ks = sorted((int(self.first[k, s]), k) for k in range(len(self.NAMES)) if self.first[k, s] >= 0)
                layers = {self.NAMES[k]: (int(self.best[k, s]) if self.NAMES[k] == "dhash_bits"
                                          else float(self.best[k, s])) for _f, k in ks}
                stamp_files = int(files_of[s])
                recipes = self.recipes.get(s, set())
            else:
                qs, fl = qs_all[:0], flags[:0]
                band, c, layers, stamp_files, recipes = "none", 0.5, {}, 0, set()
            strong_q = qs[(fl & self.STRONG) != 0]
            support = qs[(fl & self.SUPPORT) != 0]
            # Several independent files at medium corroborate. Copies of one file are one piece of evidence, and a
            # file at medium through prose alone corroborates nothing: stock text that a project's files all carry,
            # or data written as words, gave unrelated projects many such files (fourteenth review).
            if band == "medium" and len(np.unique(sha_code[support])) >= 3:
                band = "high"
            if sid in marker or sid in manifest:
                # a marker or signed manifest alone is a claim (medium). With any other evidence it is high
                band = "medium" if band == "none" else band if band == "exact" else "high"
            exact_q = qs[(fl & self.EXACT) != 0]
            results.append({
                "stamp_id": sid,
                "owner_id": stamps[sid]["owner_id"],
                "status": stamps[sid]["status"],
                "created": stamps[sid]["created"],
                "seq": int(stamps[sid]["seq"] or 0),   # the entry that registered it: known on every path, unlike an id
                "band": band,
                "score": _score(band, c),
                "evidence": {
                    "query_files": len(qfiles),
                    "query_idx": ints[qs[:MAX_QUERY_FILES]].tolist(),
                    # the files that match at medium or above: the ones whose signatures speak for origin (0.7.2)
                    "strong_idx": ints[strong_q[:MAX_QUERY_FILES]].tolist(),
                    # the files that corroborate: at medium or above without prose
                    "support_idx": ints[support[:MAX_QUERY_FILES]].tolist(),
                    "files_matched": len(qs),
                    "exact_files": len(exact_q),
                    "exact_idx": ints[exact_q[:MAX_QUERY_FILES]].tolist(),
                    # exact copies of files whose origin an arbiter confirmed for this stamp (0.7.2)
                    "confirmed_idx": ints[qs[(fl & self.CONFIRMED) != 0][:MAX_QUERY_FILES]].tolist(),
                    "stamp_files_matched": stamp_files,
                    "layers": layers,
                    "marker": sid in marker,
                    "manifest": sid in manifest,
                    **({"recipes": sorted(recipes)} if recipes else {}),
                    # a copy is the same bytes (COPIES), so the copies are the exact files. The files that are high
                    # on their own come too, so that a registration can grade a part of them (0.7.7)
                    **({"copy_idx": ints[exact_q[:MAX_QUERY_FILES]].tolist(),
                        "high_idx": ints[qs[(fl & self.HIGH) != 0][:MAX_QUERY_FILES]].tolist()}
                       if self.copies else {}),
                },
                # strong files in dispute, with the owners and keys of the signed-only files that dispute them. The
                # caller counts a dispute only while that owner holds the key alone. Never shown to callers.
                "disputes": {q: sorted(disputes[(sid, q)], key=_by_owner_and_key) for q in ints[strong_q].tolist()
                             if disputes.get((sid, q))} if sid in in_dispute else {},
            })
        results.sort(key=lambda r: (-RANK[r["band"]], -r["score"], r["created"], r["seq"],
                                    r["stamp_id"]))   # the same every time
        return results
