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
from typing import Any, Iterator

import numpy as np

from grantstamp.fingerprint.background import filter_layer
from grantstamp.fingerprint.image import bands as dhash_bands, hamming
from grantstamp.fingerprint.sampling import keep
from grantstamp.util import hex_to_u64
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


def _prose_short(hits: int) -> bool:
    """Whether a prose match rests on too little for the registered side to count in full (see PROSE_MIN_REF). hits
    are counted at the rate compared. They are not scaled up by that rate: a registrant who knows which features it
    keeps could choose a passage that the scaled count lifts over the line."""
    return hits < PROSE_MIN_REF


CORROBORATE = {"strings": (3, 0.1), "chunks": (3, 0.1)}
# An exact copy of a file this small says nothing about who owns it: empty files, stubs, markers of a package.
# The size is the checked file's own, which the checker measured, so a stamp cannot claim a small file is large.
MIN_EXACT_BYTES = 1024
MAX_QUERY_FILES = 5000   # the most files one bundle may hold: evidence names each, never fewer (0.7)
ROW_BUDGET = 250_000   # the rows, or checked features, that one step makes or counts at once (0.7.7, 0.7.8)
GROUP_COST = 500_000   # the most a group of checked files costs, whose pairs are graded together (GROUPS, 0.7.8)
READ_ROWS = 250_000   # the most rows of the feature table that one read holds (READS, 0.7.8)
MAX_COST = 100_000_000   # the most one request may cost, counted as a group's cost is (BOUNDS, 0.7.8)
MAX_ANSWER = 1_000_000   # the most pairs of a stamp and a checked file one answer may name (BOUNDS, 0.7.8)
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


def first_holders(fids: Any, owner_of: dict[int, str], common_owners: int,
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


def held_and_more(fids: Any, status: Any, statuses: tuple[str, ...], owner_of: dict[int, str], common_owners: int,
                  cond_of: dict[int, str | None]) -> list[int]:
    """first_holders() among the files of stamps that hold fingerprints (HOLDING), as every check counts them,
    then of those the files whose stamp has one of ``statuses``, and besides them the files of stamps asked for
    that hold nothing, such as suspended ones: at most MAX_HOLDERS of them, and in no one's place. Otherwise two
    suspended stamps would take both places in a conflict check, and hide the live stamp behind them."""
    holding = [f for f in fids if status(f) in HOLDING]
    kept = [f for f in first_holders(holding, owner_of, common_owners, cond_of) if status(f) in statuses]
    more = sorted({f for f in fids if status(f) in statuses and status(f) not in HOLDING})[:MAX_HOLDERS]
    return kept + more


@dataclass
class QFile:
    idx: int
    path: str
    sha256: str
    size: int = 0
    layers: dict[str, tuple[int, list[int]]] = field(default_factory=dict)
    dhash: str | None = None
    markers: list[str] = field(default_factory=list)
    manifest_stamp: str | None = None
    recipes: dict[str, tuple[int, list[int]]] = field(default_factory=dict)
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


def _first_kept(name: str, raw: list[Any]) -> list[int]:
    """The first feature of a layer that the background list keeps, read a slice at a time: enough to know that a
    file carries the layer, for a search that leaves its evidence out (nineteenth review)."""
    for start in range(0, len(raw), 512):
        kept = filter_layer(name, [hex_to_u64(x) for x in raw[start:start + 512]])
        if kept:
            return kept[:1]
    return []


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
                    hs = _first_kept(name, list(lay.get("h", []))[:262_144])
                else:
                    hs = filter_layer(name, [hex_to_u64(x) for x in lay.get("h", [])][:262_144])
            except (ValueError, TypeError, AttributeError) as exc:
                raise QueryError(f"file {i}: bad {name} layer") from exc
            if hs:
                q.layers[name] = (max(0, min(63, s)), sorted(set(hs)))
        own = e.get("recipes")
        if isinstance(own, dict):
            for rid, lay in list(own.items())[:MAX_QUERY_RECIPES]:
                try:
                    s = int(lay.get("s", 0))
                    hs = sorted({hex_to_u64(x) for x in lay.get("h", [])[:262_144]})
                except (ValueError, TypeError, AttributeError) as exc:
                    raise QueryError(f"file {i}: bad recipes layer") from exc
                if hs and isinstance(rid, str):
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


def _layer_band(layer: str, hits: int, c: float) -> str:
    for band in ("high", "medium", "low"):
        min_hits, min_c = THRESHOLDS[layer][band]
        if hits >= min_hits and c >= min_c:
            return band
    return "none"


def _corroborated(ev: dict[str, Any]) -> bool:
    """Strings or chunks agree on this pair, so winnow may count in plain text (0.7.4)."""
    return any(name in ev and ev[name]["hits"] >= hits and ev[name]["c"] >= c
               for name, (hits, c) in CORROBORATE.items())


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
    """_layer_band() of each pair, as its rank: 0 none, 1 low, 2 medium, 3 high."""
    out = np.zeros(hits.shape, dtype=np.int8)
    for rank, band in ((1, "low"), (2, "medium"), (3, "high")):
        min_hits, min_c = THRESHOLDS[layer][band]
        out = np.where((hits >= min_hits) & (c >= min_c), np.int8(rank), out)
    return out


def _first_holders_of(pos: Any, holds: Any, owners: Any, asked: Any, common_owners: int) -> Any:
    """held_and_more() for the files of one feature when none is signed-only, by their places, which are in the
    order of their ids: the files of the first common_owners - 1 owners among those whose stamps hold, at most
    MAX_HOLDERS of them, those a search asks for, and then the asked-for files of stamps that hold nothing, at most
    MAX_HOLDERS of them."""
    h_pos, h_own = pos[holds], owners[holds]
    if len(h_own):
        firsts = np.unique(h_own, return_index=True)
        allowed = firsts[0][np.argsort(firsts[1], kind="stable")][:max(common_owners - 1, 0)]
        plain = h_pos[np.isin(h_own, allowed)][:MAX_HOLDERS]
        kept = plain[asked[np.searchsorted(pos, plain)]]
    else:
        kept = h_pos
    more = pos[~holds & asked][:MAX_HOLDERS]
    return np.concatenate([kept, more])


_FEATS = "SELECT h, file_id FROM feats WHERE layer = ? AND h IN ({IN}) LIMIT ?"


class _Reads:
    """The rows a request reads from the feature table, a batch of features at a time, each batch of at most
    READ_ROWS rows. A batch that would hold more is split, so a request never holds more rows of the database at once.
    The rows read count toward the request's cost (BOUNDS), and a feature that alone is held by more files than a batch
    holds is refused (READS, 0.7.8)."""

    def __init__(self, db: Any, most: int) -> None:
        self.db, self.most, self.n = db, most, 0

    def rows(self, layer: int, values: Any) -> Iterator[tuple[Any, Any]]:
        """(feature, file id) of these features, as int64 arrays, a batch at a time. values: int64, each once."""
        i, size = 0, 900
        while i < len(values):
            part = values[i:i + size]
            got = self.db.query(_FEATS.replace("{IN}", ",".join("?" * len(part))),
                                [layer, *part.tolist(), READ_ROWS + 1], raw=True)
            if len(got) > READ_ROWS:
                if len(part) == 1:
                    raise QueryError(f"a feature of this check is held by more than {READ_ROWS:,} registered files, "
                                     "more than one request may read here")
                size = max(1, len(part) // 2)
                continue
            self.n += len(got)
            if self.n > self.most:
                raise QueryError(f"this check is too large to grade at once: its cost passes {self.most:,}, the "
                                 "most a request here may cost. Check fewer files at a time")
            i += len(part)
            # the next batch is as many features as fill about half a batch's rows, at the rate this one held them
            size = min(900, max(1, int(READ_ROWS // 2 * len(part) / len(got)))) if got else 900
            yield (np.fromiter((r["h"] for r in got), dtype=np.int64, count=len(got)),
                   np.fromiter((r["file_id"] for r in got), dtype=np.int64, count=len(got)))


class _Holders:
    """Who holds each file that a feature's rows name: its stamp's status, its owner, and the key it counts for if it
    is signed-only. Read for those files alone, so that each feature's first holders are counted before any file's
    own row is read (READS, 0.7.8). A third-party file is not read: it holds nothing."""

    _SQL = ("SELECT f.id, f.owner_id, f.cond_key, s.status FROM files f LEFT JOIN stamps s ON s.id = f.stamp_id "
            "WHERE COALESCE(f.third_party, 0) = 0 AND f.id IN ({IN})")

    def __init__(self, db: Any, statuses: tuple[str, ...]) -> None:
        self.db, self.statuses = db, statuses
        self.fid = np.zeros(0, dtype=np.int64)   # sorted, and the arrays below in its order
        self.status = np.zeros(0, dtype=np.int64)
        self.owner = np.zeros(0, dtype=np.int64)
        self.key = np.zeros(0, dtype=np.int64)
        self.names: dict[Any, int] = {}           # a status, an owner or a key, by its code
        self.of: list[Any] = []

    def _code(self, x: Any) -> int:
        if x not in self.names:
            self.names[x] = len(self.of)
            self.of.append(x)
        return self.names[x]

    def read(self, fids: Any) -> Any:
        """The place of each of these files in fid, after reading those not read yet. -1 for a file not found."""
        new = np.setdiff1d(fids, self.fid)
        if len(new):
            rows = self.db.in_batches(self._SQL, new.tolist())
            got = np.array([int(r["id"]) for r in rows], dtype=np.int64)
            status = np.array([self._code(("status", r["status"])) for r in rows], dtype=np.int64)
            owner = np.array([self._code(("owner", r["owner_id"])) for r in rows], dtype=np.int64)
            key = np.array([self._code(("key", r["cond_key"])) if r["cond_key"] else -1 for r in rows],
                           dtype=np.int64)
            o = np.argsort(np.concatenate([self.fid, got]), kind="stable")
            self.fid = np.concatenate([self.fid, got])[o]
            self.status = np.concatenate([self.status, status])[o]
            self.owner = np.concatenate([self.owner, owner])[o]
            self.key = np.concatenate([self.key, key])[o]
        if not len(self.fid):
            return np.full(len(fids), -1, dtype=np.int64)
        at = np.minimum(np.searchsorted(self.fid, fids), len(self.fid) - 1)
        return np.where(self.fid[at] == fids, at, -1)

    def flags(self, at: Any) -> tuple[Any, Any]:
        """For files at these places: whether their stamp holds fingerprints (HOLDING), and whether it is asked for."""
        holding = np.array([self.of[c][1] in HOLDING for c in range(len(self.of))], dtype=bool) if self.of else \
            np.zeros(0, dtype=bool)
        asked = np.array([self.of[c][1] in self.statuses for c in range(len(self.of))], dtype=bool) if self.of else \
            np.zeros(0, dtype=bool)
        return holding[self.status[at]], asked[self.status[at]]


def _first_holders_in(hs: Any, fs: Any, holders: _Holders, statuses: tuple[str, ...],
                      common_owners: int) -> tuple[Any, Any]:
    """The rows of one batch of whole features that count: each feature's first holders, as held_and_more() keeps
    them. Returns (feature, file id), by feature as uint64 and each feature's files in held_and_more's order. A batch
    holds a run of features in that order, so batches read in order join in order."""
    empty = np.zeros(0, dtype=np.int64)
    if not len(hs):
        return empty, empty
    o = np.lexsort((fs, hs))
    hs, fs = hs[o], fs[o]
    once = np.r_[True, (hs[1:] != hs[:-1]) | (fs[1:] != fs[:-1])]   # a file counts once for each feature
    hs, fs = hs[once], fs[once]
    at = holders.read(fs)
    known = at >= 0   # third-party files hold nothing
    hs, fs, at = hs[known], fs[known], at[known]
    if not len(hs):
        return empty, empty
    starts = np.flatnonzero(np.r_[True, hs[1:] != hs[:-1]])
    ng = len(starts)
    grp = np.repeat(np.arange(ng), np.diff(np.r_[starts, len(hs)]))
    holds, asked = holders.flags(at)
    cond = holders.key[at] >= 0
    owner = holders.owner[at]
    n_holding = np.bincount(grp, weights=holds, minlength=ng)
    n_more = np.bincount(grp, weights=(~holds) & asked, minlength=ng)
    any_cond = np.bincount(grp, weights=cond, minlength=ng) > 0
    okey = np.where(holds, owner, -1)
    o = np.lexsort((okey, grp))
    g2, k2 = grp[o], okey[o]
    new_owner = np.r_[True, (g2[1:] != g2[:-1]) | (k2[1:] != k2[:-1])] & (k2 >= 0)
    n_owners = np.bincount(g2, weights=new_owner, minlength=ng)
    # A feature whose files are all live, of at most common_owners - 1 owners, at most MAX_HOLDERS of them and none
    # signed-only, counts for all of them that a search asks for. Others go through held_and_more() itself.
    simple = (~any_cond) & (n_holding <= MAX_HOLDERS) & (n_owners <= common_owners - 1) & (n_more <= MAX_HOLDERS)
    take = simple[grp] & asked
    # held_and_more() lists the holding files first and the others after them, each in the order of their ids
    out_h, out_f = [hs[take]], [fs[take]]
    out_hi, out_lo = [np.where(holds[take], 0, 1)], [fs[take]]
    for g in np.flatnonzero(~simple).tolist():
        a, b = int(starts[g]), int(starts[g + 1]) if g + 1 < ng else len(hs)
        if any_cond[g]:   # signed-only files have places of their own: held_and_more() itself decides
            group = fs[a:b].tolist()
            by = dict(zip(group, at[a:b].tolist()))
            got = np.array(held_and_more(
                group, lambda f: holders.of[holders.status[by[f]]][1], statuses,
                {f: holders.of[holders.owner[by[f]]][1] for f in group}, common_owners,
                {f: holders.of[holders.key[by[f]]][1] if holders.key[by[f]] >= 0 else None for f in group}),
                dtype=np.int64)
        else:
            got = _first_holders_of(fs[a:b], holds[a:b], owner[a:b], asked[a:b], common_owners)
        if len(got):
            out_h.append(np.full(len(got), hs[a], dtype=np.int64))
            out_f.append(got)
            out_hi.append(np.zeros(len(got), dtype=np.int64))
            out_lo.append(np.arange(len(got), dtype=np.int64))
    kh, kf = np.concatenate(out_h), np.concatenate(out_f)
    o = np.lexsort((np.concatenate(out_lo), np.concatenate(out_hi), kh.view(np.uint64)))
    return kh[o], kf[o]


def match(store: Store, bundle: dict[str, Any], *, common_owners: int = 3,
          exclude_owner: str | None = None, statuses: tuple[str, ...] = ("active", "conflict"),
          without: tuple[str, ...] = (), copies: bool = False, max_cost: int | None = None,
          max_answer: int | None = None) -> list[dict[str, Any]]:
    """``without`` names layers whose evidence the search leaves out, while the files still count as carrying
    them. The search for conflicts at registration leaves prose out so, and still leaves winnow out of a plain-text
    pair whose files both carry prose, as a check does (0.7.5, eighteenth review).

    ``copies`` adds to each stamp's evidence ``copy_idx``: the checked files that are copies of one of its files, the
    same bytes (COPIES below). Only a copy refuses a registration (0.7.7). The search for conflicts asks for it.

    ``max_cost`` and ``max_answer`` bound the request, or MAX_COST and MAX_ANSWER when they are None. A request past
    either is refused with QueryError (BOUNDS below).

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

    # ------------------------------------------------------------ exact
    shas = sorted({q.sha256 for q in qfiles if q.size >= MIN_EXACT_BYTES})
    # the registered file must be large enough too, by its own word, as in the check map: one claimed as small
    # matches nothing exactly, and counts toward no one's commonness. A third-party file holds nothing (0.7.2).
    exact_rows = db.in_batches("SELECT id, stamp_id, owner_id, sha256, origin, cond_key FROM files WHERE size >= ? AND "
                               "COALESCE(third_party, 0) = 0 AND sha256 IN ({IN})", shas, prefix=[MIN_EXACT_BYTES])
    # Only live stamps hold a hash, and it counts for the first owners to hold it here (first_holders). Suspended
    # and withdrawn stamps hold nothing, so they never keep anyone else out. Asked for, as the conflict check asks
    # for suspended ones, they come in besides, and take no one's place (held_and_more).
    status_of = {r["id"]: r["status"] for r in db.in_batches("SELECT id, status FROM stamps WHERE id IN ({IN})",
                                                              sorted({r["stamp_id"] for r in exact_rows}))}
    rows_of = {int(r["id"]): r for r in exact_rows}
    by_sha: dict[str, list[dict[str, Any]]] = defaultdict(list)
    grouped: dict[str, list[int]] = defaultdict(list)
    for f, r in rows_of.items():
        grouped[r["sha256"]].append(f)
    for sha in sorted(grouped):
        kept = held_and_more(grouped[sha], lambda f: status_of.get(rows_of[f]["stamp_id"]), statuses,
                             {f: rows_of[f]["owner_id"] for f in grouped[sha]}, common_owners,
                             {f: rows_of[f]["cond_key"] for f in grouped[sha]})
        if kept:
            by_sha[sha] = [rows_of[f] for f in kept]
    del exact_rows, grouped

    # ------------------------------------------------------------ feature lookups, a batch of features at a time
    # Each batch's rows are counted for each feature's first holders at once, with what the Holders read of the files
    # they name, and only the rows that count are kept. Full rows are read only for the files that count. A feature
    # can be held by tens of thousands of files, of which at most MAX_HOLDERS count (0.7.8, READS below).
    most = MAX_COST if max_cost is None else max_cost
    reads = _Reads(db, most)
    reads.n += sum(len(v) for v in by_sha.values())
    holders = _Holders(db, statuses)
    counted: dict[str, tuple[Any, Any]] = {}   # layer -> (feature, file id), in held_and_more's order
    candidate = [np.array([int(r["id"]) for rows in by_sha.values() for r in rows], dtype=np.int64)]
    for name in SIM_LAYERS:
        mine = [np.array(q.layers[name][1], dtype=np.uint64) for q in qfiles if name in q.layers] \
            if name not in without else []
        if not mine:
            continue
        all_h = np.unique(np.concatenate(mine))   # each feature once, in order, as the database is asked for them
        del mine
        parts = [_first_holders_in(hs, fs, holders, statuses, common_owners)
                 for hs, fs in reads.rows(LAYER_IDS[name], all_h.view(np.int64))]
        del all_h
        if not parts:
            continue
        kh, kf = (np.concatenate(x) for x in zip(*parts))
        del parts
        counted[name] = (kh.view(np.uint64), kf)
        candidate.append(kf)
    del holders
    recipe_h = np.array(sorted({h for q in qfiles for _s, hs_ in q.recipes.values() for h in hs_}), dtype=np.uint64)
    recipe_m: dict[int, list[int]] = defaultdict(list)
    for hs, fs in reads.rows(LAYER_IDS["recipe"], recipe_h.view(np.int64)):
        for h, f in zip(hs.view(np.uint64).tolist(), fs.tolist()):
            if f not in recipe_m[h]:
                recipe_m[h].append(f)
        candidate.append(fs)
    del recipe_h
    # the files that share a band with a checked image, by band. Each checked image's are joined when its group comes
    band_to_fids: dict[int, set[int]] = defaultdict(set)
    band_vals = np.array(sorted({b for q in qfiles if q.dhash for b in dhash_bands(q.dhash)}), dtype=np.int64)
    for hs, fs in reads.rows(LAYER_IDS["dhash"], band_vals):
        for h, f in zip(hs.tolist(), fs.tolist()):
            band_to_fids[h].add(f)
        candidate.append(fs)
    marker_stamps = {m for q in qfiles for m in q.markers} | {q.manifest_stamp for q in qfiles if q.manifest_stamp}

    # ------------------------------------------------------------ file and stamp metadata
    cands = np.unique(np.concatenate(candidate))
    del candidate
    meta: dict[int, dict[str, Any]] = {}
    if len(cands):
        for r in db.in_batches(
                f"SELECT id, stamp_id, owner_id, {LAYER_COLUMNS}, dhash, recipes, origin, cond_key, sha256, "
                "dispute_key FROM files WHERE COALESCE(third_party, 0) = 0 AND id IN ({IN})", cands.tolist()):
            meta[int(r["id"])] = r
    del cands
    stamp_ids = {m["stamp_id"] for m in meta.values()} | marker_stamps
    stamps: dict[str, dict[str, Any]] = {}
    status_by_stamp: dict[str, str] = {}
    if stamp_ids:
        for r in db.in_batches("SELECT id, owner_id, status, created, seq FROM stamps WHERE id IN ({IN})",
                               sorted(stamp_ids)):
            status_by_stamp[r["id"]] = r["status"]
            if r["status"] in statuses and r["owner_id"] != exclude_owner:
                stamps[r["id"]] = r
    # an owner's procedure counts for the first owners to hold it, as every feature does (0.7.2). Through 0.7.6
    # match() took it through held_and_more(), and so does this, since the bulk matcher left it out (0.7.7 review)
    for h in list(recipe_m):
        got = [f for f in recipe_m[h] if f in meta]
        recipe_m[h] = held_and_more(got, lambda f: status_by_stamp.get(meta[f]["stamp_id"]), statuses,
                                    {f: meta[f]["owner_id"] for f in got}, common_owners,
                                    {f: meta[f]["cond_key"] for f in got})
        if not recipe_m[h]:
            del recipe_m[h]

    # each registered file by its place in fids, which is sorted
    fids = np.array(sorted(meta), dtype=np.int64)
    nf = len(fids)
    place = {int(f): i for i, f in enumerate(fids.tolist())}
    stamp_code: dict[str, int] = {}
    key_code: dict[str, int] = {}
    f_stamp = np.zeros(nf, dtype=np.int64)
    f_cond = np.zeros(nf, dtype=bool)
    f_key = np.full(nf, -2, dtype=np.int64)   # the key a signed-only file counts for, by its code
    f_live = np.zeros(nf, dtype=bool)      # its stamp is one this search reports
    f_prose_k = np.zeros(nf, dtype=np.int64)
    f_s = {name: np.zeros(nf, dtype=np.int64) for name in SIM_LAYERS}
    f_k = {name: np.zeros(nf, dtype=np.int64) for name in SIM_LAYERS}
    for i, f in enumerate(fids.tolist()):
        fm = meta[f]
        sid = fm["stamp_id"]
        f_stamp[i] = stamp_code.setdefault(sid, len(stamp_code))
        f_cond[i] = bool(fm["cond_key"])
        if fm["cond_key"]:
            f_key[i] = key_code.setdefault(fm["cond_key"], len(key_code))
        f_live[i] = sid in stamps
        f_prose_k[i] = int(fm["prose_k"] or 0)
        for name in SIM_LAYERS:
            f_s[name][i] = int(fm[f"{name}_s"] or 0)
            f_k[name][i] = int(fm[f"{name}_k"] or 0)

    # ------------------------------------------------------------ the files each feature counts for, by place
    held: dict[str, tuple[Any, Any]] = {}   # layer -> (feature, place), each feature's files in held_and_more's order
    for name in list(counted):
        kh, kf = counted.pop(name)
        if not nf:
            continue
        at = np.minimum(np.searchsorted(fids, kf), nf - 1)
        known = fids[at] == kf   # a file gone since its holders were read holds nothing
        if known.any():
            held[name] = (kh[known], at[known])

    # ------------------------------------------------------------ what every group reads (GROUPS below)
    found: dict[str, tuple[Any, Any, Any, Any]] = {}   # layer -> (feature, its first row, its rows, their files)
    for name in SIM_LAYERS:
        if name in held:
            kh, kp = held.pop(name)
            uh, ustart = np.unique(kh, return_index=True)
            found[name] = (uh, ustart, np.diff(np.r_[ustart, len(kh)]), kp)
            del kh
    # each hash's files that a pair can stand with, as (places, confirmed by an arbiter, order among its holders)
    ex_of: dict[str, tuple[Any, Any, Any]] = {}
    for sha, rows_ in by_sha.items():
        got_ = [(place[int(r["id"])], bool(r.get("origin")), j) for j, r in enumerate(rows_)
                if int(r["id"]) in place and meta[int(r["id"])]["stamp_id"] in stamps]
        if got_:
            ex_of[sha] = (np.array([g[0] for g in got_], dtype=np.int64), np.array([g[1] for g in got_], dtype=bool),
                          np.array([g[2] for g in got_], dtype=np.int64))
    del by_sha
    q_key = np.full(nq, -1, dtype=np.int64)   # the key that signs each checked file, by its code
    plain = np.zeros(nq, dtype=bool)
    prosed = np.zeros(nq, dtype=bool)
    for q in qfiles:
        if q.signer is not None:
            q_key[q.idx] = key_code.setdefault(q.signer, len(key_code))
        plain[q.idx] = q.kind in PROSE_KINDS
        prosed[q.idx] = q.kind in PROSE_KINDS and "prose" in q.layers
    sq_of: dict[str, Any] = {}   # layer -> each checked file's rate
    for name in found:
        sq_of[name] = np.zeros(nq, dtype=np.int64)
        for q in qfiles:
            if name in q.layers:
                sq_of[name][q.idx] = q.layers[name][0]
    R = _Req(db=db, qfiles=qfiles, nf=nf, fids=fids, meta=meta, place=place, found=found, sq_of=sq_of, f_s=f_s,
             f_k=f_k, f_live=f_live, f_cond=f_cond, f_key=f_key, f_stamp=f_stamp, f_prose_k=f_prose_k, plain=plain,
             prosed=prosed, q_key=q_key, ex_of=ex_of, recipe_m=recipe_m, band_to_fids=band_to_fids, stamps=stamps,
             signer_of={q.idx: q.signer for q in qfiles}, signer_read={q.idx for q in qfiles if q.signer_read})

    # ------------------------------------------------------------ groups of checked files (GROUPS below)
    cost = np.zeros(nq, dtype=np.int64)   # each checked file's features, the rows they make, and its other pairs
    for name, (uh, _ustart, ucount, _kp) in found.items():
        for QI, QH in _features(qfiles, name, g0=0, g1=nq, budget=ROW_BUDGET):
            at = np.minimum(np.searchsorted(uh, QH), len(uh) - 1)
            cost += np.bincount(QI, weights=np.where(uh[at] == QH, ucount[at], 0) + 1, minlength=nq).astype(np.int64)
    for q in qfiles:
        if q.size >= MIN_EXACT_BYTES and q.sha256 in ex_of:
            cost[q.idx] += len(ex_of[q.sha256][0])
        for _s, hs_ in q.recipes.values():
            cost[q.idx] += sum(len(recipe_m.get(h, ())) for h in hs_)
        if q.dhash:
            cost[q.idx] += sum(len(band_to_fids.get(b, ())) for b in dhash_bands(q.dhash))
    total = int(cost.sum()) + reads.n
    if total > most:   # refused before any group is graded (BOUNDS)
        raise QueryError(f"this check is too large to grade at once: its cost is {total:,}, and a request here may "
                         f"cost at most {most:,}. Check fewer files at a time")
    groups: list[tuple[int, int]] = []
    g_start, g_cost = 0, 0
    for qi in range(nq):
        if qi > g_start and g_cost + int(cost[qi]) > GROUP_COST:
            groups.append((g_start, qi))
            g_start, g_cost = qi, 0
        g_cost += int(cost[qi])
    groups.append((g_start, nq))
    stamps_of = _Stamps(copies, {v: k for k, v in stamp_code.items()}, f_stamp, nq,
                        MAX_ANSWER if max_answer is None else max_answer)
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
        h_parts.append(np.array(lay[1], dtype=np.uint64))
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
    """What every group of a request reads (GROUPS). Arrays named f_ are by a registered file's place in fids. q_key,
    plain, prosed and sq_of are by checked file."""
    db: Any
    qfiles: list[QFile]
    nf: int
    fids: Any
    meta: dict[int, dict[str, Any]]
    place: dict[int, int]
    found: dict[str, tuple[Any, Any, Any, Any]]
    sq_of: dict[str, Any]
    f_s: dict[str, Any]
    f_k: dict[str, Any]
    f_live: Any
    f_cond: Any
    f_key: Any
    f_stamp: Any
    f_prose_k: Any
    plain: Any
    prosed: Any
    q_key: Any
    ex_of: dict[str, tuple[Any, Any, Any]]
    recipe_m: dict[int, list[int]]
    band_to_fids: dict[int, set[int]]
    stamps: dict[str, dict[str, Any]]
    signer_of: dict[int, Any]
    signer_read: set[int]
    twins: dict[str, set[tuple[str | None, str]]] = field(default_factory=lambda: defaultdict(set))
    disputed: Any = None   # for each place, whether a key may dispute its file: known once a group needs it

    def learn_disputes(self) -> None:
        """The very bytes of a stamp's file that another owner registered as signed-only, with their key, by sha256.
        A copy of them, or a changed one, that the key did not sign is then claimed by both. Bytes the key holder
        did not register are disputed by no one, so a near copy registered to dispute a file does nothing. Read for
        every live file found, all at once, when a group first has a pair that a key could dispute. One read keeps
        the round trips of 0.7.7, and every group sees the same registry (0.7.8 review)."""
        if self.disputed is not None:
            return
        shas = sorted({fm["sha256"] for fm in self.meta.values()
                       if not fm.get("cond_key") and fm["stamp_id"] in self.stamps})
        if shas:
            for r in self.db.in_batches(_TWINS, shas):
                self.twins[r["sha256"]].add((r["owner_id"], r["cond_key"]))
        self.disputed = np.array([bool(self.meta[f].get("dispute_key") or self.meta[f]["sha256"] in self.twins)
                                  for f in self.fids.tolist()], dtype=bool)


def _merged(parts: list[tuple[Any, Any, Any, Any]]) -> tuple[Any, Any, Any, Any]:
    """The pairs of several slices of rows as one: a pair's hits added, its first row and its rate kept."""
    K, Hh, Fr, S = (np.concatenate(x) for x in zip(*parts))
    o = np.argsort(K, kind="stable")
    K = K[o]
    cut = np.flatnonzero(np.r_[True, K[1:] != K[:-1]])
    return K[cut], np.add.reduceat(Hh[o], cut), np.minimum.reduceat(Fr[o], cut), S[o][cut]


def _group_pairs(R: _Req, g0: int, g1: int, stamps_of: "_Stamps",
                 disputes: dict[tuple[str, int], set[tuple[str, str]]]) -> None:
    """The pairs of the checked files g0 to g1 with every registered file, graded, and the ones that stand added to
    each stamp's evidence. Every pair is a checked file and a registered file, so a group of checked files holds all
    the evidence of its pairs, and its pairs are all the pairs of its files (GROUPS)."""
    nf = R.nf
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
        ends = np.cumsum(cnt)
        # Each checked feature and file it counts for is one row. They are made a slice of the checked features at a
        # time, each slice of at most ROW_BUDGET rows, and their pairs are added up across slices. All at once, a
        # check of a few files that list features held by a thousand files each took gigabytes (0.7.7 review)
        parts: list[tuple[Any, Any, Any, Any]] = []
        merged = waiting = 0   # pairs in the first part, merged, and in the parts after it
        lo, stop = 0, len(QI)
        while lo < stop:
            base = int(ends[lo] - cnt[lo])
            hi = min(stop, max(lo + 1, int(np.searchsorted(ends, base + ROW_BUDGET, side="right"))))
            c_ = cnt[lo:hi]
            tot = int(c_.sum())
            rows_p = kp[np.repeat(ustart[at[lo:hi]] - (np.cumsum(c_) - c_), c_) + np.arange(tot)]
            rows_q = np.repeat(QI[lo:hi], c_)
            rows_h = np.repeat(QH[lo:hi], c_)
            rows_i = base + np.arange(tot)
            lo = hi
            live = R.f_live[rows_p]
            rows_p, rows_q, rows_h, rows_i = rows_p[live], rows_q[live], rows_h[live], rows_i[live]
            if not len(rows_p):
                continue
            s = np.maximum(sq_of[rows_q], R.f_s[name][rows_p])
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
        del QI, QH, at, cnt, ends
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
        sf = R.f_s[name][pp]
        kf = R.f_k[name][pp]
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
    ek: list[Any] = []
    e_conf: list[Any] = []
    e_ord: list[Any] = []
    for q in R.qfiles[g0:g1]:
        ex = R.ex_of.get(q.sha256) if q.size >= MIN_EXACT_BYTES else None
        if ex is not None:
            ek.append(q.idx * nf + ex[0])
            e_conf.append(ex[1])   # an arbiter confirmed that this exact file comes from the stamp's owner (0.7.2)
            e_ord.append(ex[2])
    recipe_ev: dict[tuple[int, int], dict[str, Any]] = {}
    recipe_order: dict[tuple[int, int], int] = {}
    for q in R.qfiles[g0:g1]:   # the same procedure on both sides, or nothing
        n_in = 0
        for rid, (sq, own_hs) in q.recipes.items():
            per_file: dict[int, list[int]] = defaultdict(list)
            for h in own_hs:
                for f in R.recipe_m.get(h, ()):
                    per_file[f].append(h)
            for f, matched in per_file.items():
                rm = R.meta.get(f)
                ref = json.loads(rm["recipes"] or "{}").get(rid) if rm and rm["stamp_id"] in R.stamps else None
                if not ref:
                    continue
                sf_, kf_ = int(ref[0]), int(ref[1])
                s_ = max(sq, sf_)
                qn_ = sum(1 for h in own_hs if keep(h, s_))
                hits_ = sum(1 for h in matched if keep(h, s_))
                if not hits_ or not qn_:
                    continue
                rn_ = kf_ / (2 ** (s_ - sf_)) if kf_ else 0
                c_q_, c_r_ = hits_ / qn_, (min(1.0, hits_ / rn_) if rn_ else 0.0)
                pair = (q.idx, R.place[f])
                if pair not in recipe_order:
                    recipe_order[pair] = n_in
                    n_in += 1
                best = recipe_ev.get(pair)
                if not best or max(c_q_, c_r_) > best["c"]:
                    recipe_ev[pair] = {"hits": hits_, "c": round(max(c_q_, c_r_), 4), "recipe": rid}
    dk: list[int] = []
    d_bits: list[int] = []
    d_ord: list[int] = []
    for q in R.qfiles[g0:g1]:
        if q.dhash:
            near: set[int] = set()
            for band_v in dhash_bands(q.dhash):
                near |= R.band_to_fids.get(band_v, set())
            n_in = 0
            for f in near:
                im = R.meta.get(f)
                if im and im.get("dhash") and informative(im["dhash"]) and im["stamp_id"] in R.stamps:
                    d = hamming(q.dhash, im["dhash"])
                    if d <= 10:
                        dk.append(q.idx * nf + R.place[f])
                        d_bits.append(d)
                        d_ord.append(n_in)
                        n_in += 1
    e_k = np.concatenate(ek) if ek else np.zeros(0, dtype=np.int64)
    r_k = np.array([qi * nf + p for qi, p in recipe_ev], dtype=np.int64)
    d_k = np.array(dk, dtype=np.int64)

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
        confirmed[i_] = np.concatenate(e_conf)
        first_place(i_, _PHASE_EXACT, np.concatenate(e_ord))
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
        first_place(i_, _PHASE_DHASH, np.array(d_ord, dtype=np.int64))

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
            winnow_gone = alone & R.prosed[P_q] & (R.f_prose_k[P_p] > 0)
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
    stands = (band > 0) & ~(R.f_cond[P_p] & (R.q_key[P_q] != R.f_key[P_p]))
    disputable = stands & ~R.f_cond[P_p] & (band >= 2)
    if disputable.any():
        R.learn_disputes()
        disputable &= R.disputed[P_p]
    for i in np.flatnonzero(disputable).tolist():
        fm = R.meta[int(R.fids[P_p[i]])]
        qi = int(P_q[i])
        # a check map names the key that disputes a file, its holder's standing checked when the map was made
        named = {(None, fm["dispute_key"])} if fm.get("dispute_key") else set()
        for who, k in R.twins.get(fm["sha256"], set()) | named:
            if who == fm["owner_id"] or R.signer_of.get(qi) == k:
                continue   # the owner's own, or a copy the key signed: its holder's stamp decides that one
            if exact[i] and qi in R.signer_read:
                continue   # the very bytes, and the caller's client read them: they carry no such signature
            disputes[(fm["stamp_id"], qi)].add((who, k))   # type: ignore[arg-type]

    sel = np.flatnonzero(stands)
    sel = sel[np.lexsort((rank_sub[sel], rank_phase[sel], P_q[sel]))]   # the order match() appended them in
    pairs = {
        "q": P_q[sel], "p": P_p[sel], "stamp": R.f_stamp[P_p[sel]], "band": band[sel], "c": best_c[sel],
        "support": other[sel] >= 2, "exact": exact[sel], "confirmed": confirmed[sel],
        "layers": {name: (np.where(winnow_gone[sel], np.nan, lay_c[name][sel]) if name == "winnow"
                          else lay_c[name][sel]) for name in lay_c},
        "recipe": rec_c[sel], "dhash": dh[sel],
        "recipes": [(int(R.f_stamp[P_p[i]]), nm) for i, nm in rec_name.items() if stands[i]],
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
# features found, the registered files they count for and those files' rows. So it keeps the files that hold each
# checked file's bytes, procedures and image bands, and the signed-only twins once read. The free hosted instance
# has 512 MB.

#
# BOUNDS. One request costs at most MAX_COST: the rows it reads from the feature table, counted as they come, and
# what its groups cost, worked out before any group is graded. Its answer names at most MAX_ANSWER pairs of a stamp
# and a checked file, counted as the groups come. Past either, it is refused with a clear error, so it never holds or
# takes more (0.7.8). The registry's operator can raise both. GitHub's GraphQL API works out a call's load from its
# arguments before it runs, and refuses one of more than 500,000 nodes. Elasticsearch refuses a response of more
# aggregation buckets than its search.max_buckets allows. Measured in the lab (20 Dec): each of 151 public
# repositories, checked against all of them, cost at most 25.2 million and named at most 10,269 pairs. At its bound,
# an answer and one group took about 170 MB here.
#
# READS. A request reads the feature table's rows for its checked features a batch of features at a time. Each batch
# holds at most READ_ROWS rows, and one that would hold more is split (_Reads). Each feature's rows come in one batch,
# so its first holders are counted as the batch comes, from who holds each file: its stamp's status, its owner and
# its key (_Holders). Only the rows that count are kept, and full rows are read only for their files. A feature
# can be held by tens of thousands of files, of which at most MAX_HOLDERS count. In the lab's registry of 151
# repositories, one winnow feature was held by 46,134 files, and real checks read up to 3.4 million rows. A feature
# held by more files than one read holds is refused, which none there comes near (20 Dec).


_PHASE_EXACT, _PHASE_RECIPE, _PHASE_DHASH = 0, 1 + len(SIM_LAYERS), 2 + len(SIM_LAYERS)


class _Stamps:
    """Each stamp's band and evidence, added up from the pairs that stand, a group of checked files at a time and
    within a group in the order match() appended them in (GROUPS). For each stamp and checked file it keeps a code and
    a byte of flags. For each stamp it keeps its band and share, and each layer's share and the pair it first appears
    in. Groups never share a checked file, so a code never comes twice."""

    STRONG, SUPPORT, EXACT, CONFIRMED, HIGH = 1, 2, 4, 8, 16
    NAMES = (*SIM_LAYERS, "recipe", "dhash_bits")   # the answer names a stamp's layers in this order within a pair

    def __init__(self, copies: bool, stamp_name: dict[int, str], f_stamp: Any, nq: int, most: int) -> None:
        ns = len(stamp_name)
        self.copies, self.stamp_name, self.f_stamp, self.nq = copies, stamp_name, f_stamp, nq
        self.most = most            # the most pairs of a stamp and a checked file the answer may name (BOUNDS)
        self.named = 0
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
        self.named += len(cut)
        if self.named > self.most:   # counted as the groups come, so the request never holds more (BOUNDS)
            raise QueryError(f"this check matches too much to answer at once: it finds more than {self.most:,} "
                             "pairs of a stamp and a file. Check fewer files at a time")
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
        code_of = {v: k for k, v in self.stamp_name.items()}
        found = [int(s) for s in np.flatnonzero(self.n > 0)]
        found_ids = [self.stamp_name[s] for s in found]
        results = []
        for sid in [*found_ids, *sorted((marker | manifest) - set(found_ids))]:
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
