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
from typing import Any

import numpy as np

from grantstamp.fingerprint.background import filter_layer
from grantstamp.fingerprint.image import bands as dhash_bands, hamming
from grantstamp.fingerprint.sampling import keep
from grantstamp.util import hex_to_u64, u64_to_i64, i64_to_u64
from .store import LAYER_COLUMNS, LAYER_IDS, Store

BANDS = ("none", "low", "medium", "high", "exact")
RANK = {b: i for i, b in enumerate(BANDS)}
MAX_QUERY_FILES = 5000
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
ROW_BUDGET = 250_000   # rows of checked features and the files they count for, made at once in a layer (0.7.7)
GROUP_ROWS = 500_000   # rows of a group of checked files, in all layers, whose pairs are graded together (GROUPS)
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


def match(store: Store, bundle: dict[str, Any], *, common_owners: int = 3,
          exclude_owner: str | None = None, statuses: tuple[str, ...] = ("active", "conflict"),
          without: tuple[str, ...] = (), copies: bool = False) -> list[dict[str, Any]]:
    """``without`` names layers whose evidence the search leaves out, while the files still count as carrying
    them. The search for conflicts at registration leaves prose out so, and still leaves winnow out of a plain-text
    pair whose files both carry prose, as a check does (0.7.5, eighteenth review).

    ``copies`` adds to each stamp's evidence ``copy_idx``: the checked files that are copies of one of its files, the
    same bytes (COPIES below). Only a copy refuses a registration (0.7.7). The search for conflicts asks for it.

    Every pair of a checked file and a registered file that share a feature is graded at once, with arrays (0.7.7).
    Through 0.7.6 match() graded one pair at a time in Python, so a check of 2,000 files that share a little
    boilerplate with an icon set took over a minute (lab kit 0.1.9). The answer is the same in every element, the
    order of each stamp's layers included: tests/matchref.py keeps the earlier matcher, and the tests compare the
    two."""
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
    exact_rows = [r for rows in by_sha.values() for r in rows]

    # ------------------------------------------------------------ feature lookups, as arrays
    raw: dict[str, tuple[Any, Any]] = {}   # layer -> (feature as uint64, file id), each pair once
    candidate = [np.array([int(r["id"]) for r in exact_rows], dtype=np.int64)]
    for name in SIM_LAYERS:
        mine = [np.array(q.layers[name][1], dtype=np.uint64) for q in qfiles if name in q.layers] \
            if name not in without else []
        if not mine:
            continue
        all_h = np.unique(np.concatenate(mine))   # each feature once, in order, as the database is asked for them
        del mine
        # the driver's rows take far more memory than these arrays, so each batch is kept as arrays as it comes
        # (third review of 0.7.7, and 0.7.8)
        h_parts, f_parts = [], []
        for rows in db.in_batches_iter("SELECT h, file_id FROM feats WHERE layer = ? AND h IN ({IN})",
                                       all_h.view(np.int64), prefix=[LAYER_IDS[name]], raw=True):
            h_parts.append(np.fromiter((r["h"] for r in rows), dtype=np.int64, count=len(rows)))
            f_parts.append(np.fromiter((r["file_id"] for r in rows), dtype=np.int64, count=len(rows)))
        del all_h
        hs = np.concatenate(h_parts).view(np.uint64)
        fs = np.concatenate(f_parts)
        del h_parts, f_parts
        if not len(hs):
            continue
        o = np.lexsort((fs, hs))
        hs, fs = hs[o], fs[o]
        once = np.r_[True, (hs[1:] != hs[:-1]) | (fs[1:] != fs[:-1])]   # a file counts once for each feature
        raw[name] = (hs[once], fs[once])
        candidate.append(fs[once])
    recipe_h = sorted({h for q in qfiles for _s, hs_ in q.recipes.values() for h in hs_})
    recipe_m: dict[int, list[int]] = defaultdict(list)
    if recipe_h:
        for r in db.in_batches("SELECT h, file_id FROM feats WHERE layer = ? AND h IN ({IN})",
                               [u64_to_i64(h) for h in recipe_h], prefix=[LAYER_IDS["recipe"]]):
            if int(r["file_id"]) not in recipe_m[i64_to_u64(r["h"])]:
                recipe_m[i64_to_u64(r["h"])].append(int(r["file_id"]))
        candidate.append(np.array([f for v in recipe_m.values() for f in v], dtype=np.int64))
    dhash_cands: dict[int, set[int]] = defaultdict(set)  # q.idx -> fids
    band_vals = sorted({b for q in qfiles if q.dhash for b in dhash_bands(q.dhash)})
    if band_vals:
        rows = db.in_batches("SELECT h, file_id FROM feats WHERE layer = ? AND h IN ({IN})", band_vals,
                             prefix=[LAYER_IDS["dhash"]])
        band_to_fids: dict[int, set[int]] = defaultdict(set)
        for r in rows:
            band_to_fids[int(r["h"])].add(int(r["file_id"]))
        candidate.append(np.array([int(r["file_id"]) for r in rows], dtype=np.int64))
        for q in qfiles:
            if q.dhash:
                for b in dhash_bands(q.dhash):
                    dhash_cands[q.idx] |= band_to_fids.get(b, set())
    marker_stamps = {m for q in qfiles for m in q.markers} | {q.manifest_stamp for q in qfiles if q.manifest_stamp}

    # ------------------------------------------------------------ file and stamp metadata
    cands = np.unique(np.concatenate(candidate))
    meta: dict[int, dict[str, Any]] = {}
    if len(cands):
        for r in db.in_batches(
                f"SELECT id, stamp_id, owner_id, {LAYER_COLUMNS}, dhash, recipes, origin, cond_key, sha256, "
                "dispute_key FROM files WHERE COALESCE(third_party, 0) = 0 AND id IN ({IN})", cands.tolist()):
            meta[int(r["id"])] = r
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
    owner_code: dict[str, int] = {}
    f_stamp = np.zeros(nf, dtype=np.int64)
    f_owner = np.zeros(nf, dtype=np.int64)
    f_holds = np.zeros(nf, dtype=bool)     # its stamp holds fingerprints (HOLDING)
    f_asked = np.zeros(nf, dtype=bool)     # its stamp has one of statuses
    f_cond = np.zeros(nf, dtype=bool)
    f_live = np.zeros(nf, dtype=bool)      # its stamp is one this search reports
    f_prose_k = np.zeros(nf, dtype=np.int64)
    f_s = {name: np.zeros(nf, dtype=np.int64) for name in SIM_LAYERS}
    f_k = {name: np.zeros(nf, dtype=np.int64) for name in SIM_LAYERS}
    for i, f in enumerate(fids.tolist()):
        fm = meta[f]
        sid = fm["stamp_id"]
        f_stamp[i] = stamp_code.setdefault(sid, len(stamp_code))
        f_owner[i] = owner_code.setdefault(fm["owner_id"], len(owner_code))
        f_holds[i] = status_by_stamp.get(sid) in HOLDING
        f_asked[i] = status_by_stamp.get(sid) in statuses
        f_cond[i] = bool(fm["cond_key"])
        f_live[i] = sid in stamps
        f_prose_k[i] = int(fm["prose_k"] or 0)
        for name in SIM_LAYERS:
            f_s[name][i] = int(fm[f"{name}_s"] or 0)
            f_k[name][i] = int(fm[f"{name}_k"] or 0)

    # ------------------------------------------------------------ the files each feature counts for
    # a feature counts for the files of the first owners to hold it here, as an exact hash does and as the check map
    # names them: later holders never take it from earlier ones (0.7.2). A feature whose files are all live, of at
    # most common_owners - 1 owners, at most MAX_HOLDERS of them and none signed-only, counts for all of them that a
    # search asks for. Others go through held_and_more() itself.
    held: dict[str, tuple[Any, Any]] = {}   # layer -> (feature, place), each feature's files in held_and_more's order
    for name, (hs, fs) in raw.items():
        if not nf:
            break
        at = np.minimum(np.searchsorted(fids, fs), nf - 1)
        known = fids[at] == fs       # third-party files hold nothing
        all_h, all_f, all_p = hs[known], fs[known], at[known]
        del hs, fs, at, known
        if not len(all_h):
            continue
        out_h, out_p, out_o = [], [], []
        # the rows of whole features, about ROW_BUDGET at a time, so that the counts below take little memory (0.7.8)
        bounds = np.flatnonzero(np.r_[True, all_h[1:] != all_h[:-1]])
        cuts = bounds[np.r_[True, (bounds[1:] // ROW_BUDGET) != (bounds[:-1] // ROW_BUDGET)]]
        for c0, c1 in zip(cuts.tolist(), np.r_[cuts[1:], len(all_h)].tolist()):
            hs, fs, pos = all_h[c0:c1], all_f[c0:c1], all_p[c0:c1]
            starts = np.flatnonzero(np.r_[True, hs[1:] != hs[:-1]])
            ng = len(starts)
            grp = np.repeat(np.arange(ng), np.diff(np.r_[starts, len(hs)]))
            holds = f_holds[pos]
            n_holding = np.bincount(grp, weights=holds, minlength=ng)
            n_more = np.bincount(grp, weights=(~holds) & f_asked[pos], minlength=ng)
            any_cond = np.bincount(grp, weights=f_cond[pos], minlength=ng) > 0
            okey = np.where(holds, f_owner[pos], -1)
            o = np.lexsort((okey, grp))
            g2, k2 = grp[o], okey[o]
            new_owner = np.r_[True, (g2[1:] != g2[:-1]) | (k2[1:] != k2[:-1])] & (k2 >= 0)
            n_owners = np.bincount(g2, weights=new_owner, minlength=ng)
            simple = (~any_cond) & (n_holding <= MAX_HOLDERS) & (n_owners <= common_owners - 1) & \
                (n_more <= MAX_HOLDERS)
            take = simple[grp] & f_asked[pos]
            # held_and_more() lists the holding files first and the others after them, each in the order of their ids
            out_h.append(hs[take])
            out_p.append(pos[take])
            out_o.append(np.where(holds[take], 0, 1 << 40) + pos[take])
            for g in np.flatnonzero(~simple).tolist():
                a, b = int(starts[g]), int(starts[g + 1]) if g + 1 < ng else len(hs)
                if any_cond[g]:   # signed-only files have places of their own: held_and_more() itself decides
                    group = [int(f) for f in fs[a:b]]
                    got = held_and_more(group, lambda f: status_by_stamp.get(meta[f]["stamp_id"]), statuses,
                                        {f: meta[f]["owner_id"] for f in group}, common_owners,
                                        {f: meta[f]["cond_key"] for f in group})
                    got_p = np.array([place[f] for f in got], dtype=np.int64)
                else:
                    got_p = _first_holders_of(pos[a:b], holds[a:b], f_owner[pos[a:b]], f_asked[pos[a:b]],
                                              common_owners)
                if len(got_p):
                    out_h.append(np.full(len(got_p), hs[a], dtype=np.uint64))
                    out_p.append(got_p)
                    out_o.append(np.arange(len(got_p), dtype=np.int64))
        del all_h, all_f, all_p
        kh, kp, ko = np.concatenate(out_h), np.concatenate(out_p), np.concatenate(out_o)
        if len(kh):
            o = np.lexsort((ko, kh))
            held[name] = (kh[o], kp[o])

    # ------------------------------------------------------------ exact copies, owners' procedures and image hashes
    # as match() always found them: few
    exact_ev: dict[tuple[int, int], tuple[bool, int]] = {}   # (checked file, place) -> (confirmed, order)
    for q in qfiles:
        for j, r in enumerate(by_sha.get(q.sha256, []) if q.size >= MIN_EXACT_BYTES else []):
            f = int(r["id"])
            if f in place and meta[f]["stamp_id"] in stamps:
                # an arbiter confirmed that this exact file comes from the stamp's owner (0.7.2)
                exact_ev[(q.idx, place[f])] = (bool(r.get("origin")), j)
    recipe_ev: dict[tuple[int, int], dict[str, Any]] = {}
    recipe_order: dict[tuple[int, int], int] = {}
    for q in qfiles:   # the same procedure on both sides, or nothing
        n_in = 0
        for rid, (sq, own_hs) in q.recipes.items():
            per_file: dict[int, list[int]] = defaultdict(list)
            for h in own_hs:
                for f in recipe_m.get(h, ()):
                    per_file[f].append(h)
            for f, matched in per_file.items():
                rm = meta.get(f)
                ref = json.loads(rm["recipes"] or "{}").get(rid) if rm and rm["stamp_id"] in stamps else None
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
                pair = (q.idx, place[f])
                if pair not in recipe_order:
                    recipe_order[pair] = n_in
                    n_in += 1
                best = recipe_ev.get(pair)
                if not best or max(c_q_, c_r_) > best["c"]:
                    recipe_ev[pair] = {"hits": hits_, "c": round(max(c_q_, c_r_), 4), "recipe": rid}
    dhash_ev: dict[tuple[int, int], tuple[int, int]] = {}   # (checked file, place) -> (bits, order)
    for q in qfiles:
        if q.dhash:
            n_in = 0
            for f in dhash_cands.get(q.idx, ()):
                im = meta.get(f)
                if im and im.get("dhash") and informative(im["dhash"]) and im["stamp_id"] in stamps:
                    d = hamming(q.dhash, im["dhash"])
                    if d <= 10:
                        dhash_ev[(q.idx, place[f])] = (d, n_in)
                        n_in += 1
    extra_of: dict[int, list[tuple[int, int]]] = defaultdict(list)   # checked file -> its pairs of these kinds
    for pair in {*exact_ev, *recipe_ev, *dhash_ev}:
        extra_of[pair[0]].append(pair)

    # ------------------------------------------------------------ files in dispute (0.7.2)
    signer_of = {q.idx: q.signer for q in qfiles}
    signer_read = {q.idx for q in qfiles if q.signer_read}
    # The very bytes of a stamp's file that another owner registered as signed-only, with their key. A copy of them,
    # or a changed one, that the key did not sign is then claimed by both. Bytes the key holder did not register are
    # disputed by no one, so a near copy registered to dispute a file does nothing.
    twins: dict[str, set[tuple[str | None, str]]] = defaultdict(set)   # sha256 -> (owner, key), signed-only, live
    plain_shas = sorted({fm["sha256"] for fm in meta.values() if not fm.get("cond_key") and fm["stamp_id"] in stamps})
    if plain_shas:
        for r in db.in_batches("SELECT f.sha256, f.owner_id, f.cond_key FROM files f JOIN stamps s ON s.id = f.stamp_id "
                               "WHERE f.cond_key IS NOT NULL AND COALESCE(f.third_party, 0) = 0 AND s.status IN "
                               "('active', 'conflict') AND f.sha256 IN ({IN})", plain_shas):
            twins[r["sha256"]].add((r["owner_id"], r["cond_key"]))

    # ------------------------------------------------------------ each layer's checked features, and their rows
    # A row is a checked feature and one file it counts for. The rows of each checked file, in each layer, are made
    # a group of checked files at a time (GROUPS below).
    lays: dict[str, tuple[Any, ...]] = {}
    q_rows = np.zeros(nq, dtype=np.int64)   # the rows each checked file makes, in all layers
    for li, name in enumerate(SIM_LAYERS):
        if name not in held:
            continue
        kh, kp = held[name]
        uh, ustart = np.unique(kh, return_index=True)
        ucount = np.diff(np.r_[ustart, len(kh)])
        q_parts, h_parts = [], []
        sq_of = np.zeros(nq, dtype=np.int64)
        for q in qfiles:
            lay = q.layers.get(name)
            if not lay:
                continue
            sq_of[q.idx] = lay[0]
            q_parts.append(np.full(len(lay[1]), q.idx, dtype=np.int64))
            h_parts.append(np.array(lay[1], dtype=np.uint64))
        if not q_parts:
            continue
        QI, QH = np.concatenate(q_parts), np.concatenate(h_parts)
        # each checked file's features by their leading zeros, so the features a rate keeps are counted by a search
        lz_keys = np.sort(QI * 128 + _leading_zeros(QH))
        at = np.minimum(np.searchsorted(uh, QH), len(uh) - 1)
        hit = uh[at] == QH
        QI, QH, at = QI[hit], QH[hit], at[hit]
        if not len(QI):
            continue
        cnt = ucount[at]
        q_rows += np.bincount(QI, weights=cnt, minlength=nq).astype(np.int64)
        lays[name] = (li, kp, ustart, QI, QH, at, cnt, np.cumsum(cnt), lz_keys, sq_of)
    groups: list[tuple[int, int]] = []
    g_start, g_rows = 0, 0
    for qi in range(nq):
        if qi > g_start and g_rows + int(q_rows[qi]) > GROUP_ROWS:
            groups.append((g_start, qi))
            g_start, g_rows = qi, 0
        g_rows += int(q_rows[qi])
    groups.append((g_start, nq))
    plain = np.zeros(nq, dtype=bool)
    prosed = np.zeros(nq, dtype=bool)
    for q in qfiles:
        plain[q.idx] = q.kind in PROSE_KINDS
        prosed[q.idx] = q.kind in PROSE_KINDS and "prose" in q.layers
    stamps_of = _Stamps(copies, {v: k for k, v in stamp_code.items()})
    disputes: dict[tuple[str, int], set[tuple[str, str]]] = defaultdict(set)   # (stamp, query file) -> (owner, key)
    for g0, g1 in groups:
        _group_pairs(g0, g1, lays, extra_of, exact_ev, recipe_ev, recipe_order, dhash_ev, nf, fids, meta, f_s, f_k,
                     f_live, f_cond, f_stamp, f_prose_k, plain, prosed, twins, signer_of, signer_read, copies,
                     stamps_of, disputes)
    return stamps_of.results(qfiles, stamps, disputes)


def _merged(parts: list[tuple[Any, Any, Any, Any]]) -> tuple[Any, Any, Any, Any]:
    """The pairs of several slices of rows as one: a pair's hits added, its first row and its rate kept."""
    K, Hh, Fr, S = (np.concatenate(x) for x in zip(*parts))
    o = np.argsort(K, kind="stable")
    K = K[o]
    cut = np.flatnonzero(np.r_[True, K[1:] != K[:-1]])
    return K[cut], np.add.reduceat(Hh[o], cut), np.minimum.reduceat(Fr[o], cut), S[o][cut]


def _group_pairs(g0: int, g1: int, lays: dict[str, tuple[Any, ...]], extra_of: dict[int, list[tuple[int, int]]],
                 exact_ev: dict[tuple[int, int], tuple[bool, int]], recipe_ev: dict[tuple[int, int], dict[str, Any]],
                 recipe_order: dict[tuple[int, int], int], dhash_ev: dict[tuple[int, int], tuple[int, int]], nf: int,
                 fids: Any, meta: dict[int, dict[str, Any]], f_s: dict[str, Any], f_k: dict[str, Any], f_live: Any,
                 f_cond: Any, f_stamp: Any, f_prose_k: Any, plain: Any, prosed: Any,
                 twins: dict[str, set[tuple[str | None, str]]], signer_of: dict[int, Any], signer_read: set[int],
                 copies: bool, stamps_of: "_Stamps", disputes: dict[tuple[str, int], set[tuple[str, str]]]) -> None:
    """The pairs of the checked files g0 to g1 with every registered file, graded, and the ones that stand added to
    each stamp's evidence. Every pair is a checked file and a registered file, so a group of checked files holds all
    the evidence of its pairs, and its pairs are all the pairs of its files (GROUPS)."""
    # ------------------------------------------------------------ the evidence of every pair, layer by layer
    # For each layer, the pairs of a checked file and a registered file with evidence: (checked file, place, hits,
    # rounded share, first row, phase). The first row and the phase place each pair where match() inserted it
    # through 0.7.6: by checked file, then exact rows, then each layer in turn, then by the checked file's features
    # in order and each feature's files in order. That order is the order of each stamp's layers in the answer.
    # Rows are counted from the first checked file in every group, so that order holds across groups.
    lay_ev: dict[str, tuple[Any, ...]] = {}
    cand: list[Any] = []   # the pairs that reach a band in some layer: no other pair can stand (PAIRS below)
    for name, (li, kp, ustart, QI, QH, at, cnt, ends, lz_keys, sq_of) in lays.items():
        lo, stop = int(np.searchsorted(QI, g0)), int(np.searchsorted(QI, g1))
        # Each checked feature and file it counts for is one row. They are made a slice of the checked features at a
        # time, each slice of at most ROW_BUDGET rows, and their pairs are added up across slices. All at once, a
        # check of a few files that list features held by a thousand files each took gigabytes (0.7.7 review)
        parts: list[tuple[Any, Any, Any, Any]] = []
        merged = waiting = 0   # pairs in the first part, merged, and in the parts after it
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
            live = f_live[rows_p]
            rows_p, rows_q, rows_h, rows_i = rows_p[live], rows_q[live], rows_h[live], rows_i[live]
            if not len(rows_p):
                continue
            s = np.maximum(sq_of[rows_q], f_s[name][rows_p])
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
        if not parts:
            continue
        key_u, hits, first_row, ps = parts[0] if len(parts) == 1 else _merged(parts)
        del parts
        pq, pp = key_u // nf, key_u % nf
        # the checked file's features that the pair's rate keeps: those whose leading zeros reach it (all at 0)
        qn = np.searchsorted(lz_keys, pq * 128 + 128) - np.searchsorted(lz_keys, pq * 128 + np.maximum(ps, 0))
        good = (hits > 0) & (qn > 0)
        pq, pp, ps, hits, qn, first_row = pq[good], pp[good], ps[good], hits[good], qn[good], first_row[good]
        if not len(pq):
            continue
        sf = f_s[name][pp]
        kf = f_k[name][pp]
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

    # ------------------------------------------------------------ every pair that can stand, one row each
    extra = [pair for qi in range(g0, g1) for pair in extra_of.get(qi, ())]
    keys = [k for k in cand if len(k)]
    if extra:
        keys.append(np.array([qi * nf + p for qi, p in extra], dtype=np.int64))
    if not keys:
        return
    allk = np.unique(np.concatenate(keys))
    n = len(allk)
    P_q, P_p = allk // nf, allk % nf
    rank_phase = np.full(n, 1 << 20, dtype=np.int64)
    rank_sub = np.full(n, 1 << 40, dtype=np.int64)

    def first_place(idx: Any, phase: Any, sub: Any) -> None:
        earlier = (phase < rank_phase[idx]) | ((phase == rank_phase[idx]) & (sub < rank_sub[idx]))
        rank_phase[idx[earlier]] = phase[earlier]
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
        first_place(idx, np.full(len(idx), ph, dtype=np.int64), fr[ok])
    exact = np.zeros(n, dtype=bool)
    confirmed = np.zeros(n, dtype=bool)
    rec_hits = np.zeros(n, dtype=np.int64)
    rec_c = np.full(n, np.nan)
    rec_name: dict[int, str] = {}
    dh = np.full(n, -1, dtype=np.int64)
    one = np.zeros(1, dtype=np.int64)
    for qi, p in extra:
        i = int(np.searchsorted(allk, qi * nf + p))
        if (qi, p) in exact_ev:
            conf, j = exact_ev[(qi, p)]
            exact[i], confirmed[i] = True, conf
            first_place(one + i, one + _PHASE_EXACT, one + j)
        if (qi, p) in recipe_ev:
            ev = recipe_ev[(qi, p)]
            rec_hits[i], rec_c[i], rec_name[i] = ev["hits"], ev["c"], ev["recipe"]
            first_place(one + i, one + _PHASE_RECIPE, one + recipe_order[(qi, p)])
        if (qi, p) in dhash_ev:
            d, j = dhash_ev[(qi, p)]
            dh[i] = d
            first_place(one + i, one + _PHASE_DHASH, one + j)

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
            alone = present & plain[P_q] & ~corroborated
            # both carry prose, which speaks for plain text (0.7.5). Otherwise winnow alone, in plain text, is low
            winnow_gone = alone & prosed[P_q] & (f_prose_k[P_p] > 0)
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
    stands = band > 0
    p_fid = fids[P_p]
    for i in np.flatnonzero(stands & f_cond[P_p]).tolist():
        if signer_of.get(int(P_q[i])) != meta[int(p_fid[i])]["cond_key"]:
            stands[i] = False   # a claim that counts only for copies signed with its owner's key, and this one is not
    for i in np.flatnonzero(stands & ~f_cond[P_p] & (band >= 2)).tolist():
        fm = meta[int(p_fid[i])]
        if not (fm.get("dispute_key") or fm["sha256"] in twins):
            continue
        qi = int(P_q[i])
        # a check map names the key that disputes a file, its holder's standing checked when the map was made
        named = {(None, fm["dispute_key"])} if fm.get("dispute_key") else set()
        for who, k in twins.get(fm["sha256"], set()) | named:
            if who == fm["owner_id"] or signer_of.get(qi) == k:
                continue   # the owner's own, or a copy the key signed: its holder's stamp decides that one
            if exact[i] and qi in signer_read:
                continue   # the very bytes, and the caller's client read them: they carry no such signature
            disputes[(fm["stamp_id"], qi)].add((who, k))   # type: ignore[arg-type]

    sel = np.flatnonzero(stands)
    sel = sel[np.lexsort((rank_sub[sel], rank_phase[sel], P_q[sel]))]   # the order match() appended them in
    pairs = {
        "q": P_q[sel], "file": p_fid[sel], "stamp": f_stamp[P_p[sel]], "band": band[sel], "c": best_c[sel],
        "support": other[sel] >= 2, "exact": exact[sel], "confirmed": confirmed[sel],
        "layers": {name: (np.where(winnow_gone[sel], np.nan, lay_c[name][sel]) if name == "winnow"
                          else lay_c[name][sel]) for name in lay_c},
        "recipe": rec_c[sel], "recipe_name": [rec_name.get(i) for i in sel.tolist()], "dhash": dh[sel],
    }
    if copies:
        pairs["copy"] = exact[sel]   # COPIES below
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
# procedure or an image found near. So only such pairs are united and graded, each with all its layers, and the
# answer is the same. Search engines prune the same way, skipping documents that cannot reach the results (Turtle
# and Flood, 1995, Broder et al., 2003). Measured on a registry of eight icon sets (20 Dec): a check of 1,000 icons
# made 1.9 million pairs, and 263,000 of them reached a band.
#
# GROUPS. A request's checked files are taken in groups that make at most GROUP_ROWS rows in all layers, one file
# at least. Each group's pairs are graded, and the ones that stand are added to each stamp's evidence before the next
# group starts (_Stamps). Every pair is one checked file and one registered file, so a group holds all the evidence
# of its pairs. Rows are numbered across groups, so pairs keep the order match() appended them in, and the answer is
# the same. A request then holds one group's pairs at a time, not all of them. The free hosted instance has 512 MB.


_PHASE_EXACT, _PHASE_RECIPE, _PHASE_DHASH = 0, 1 + len(SIM_LAYERS), 2 + len(SIM_LAYERS)


class _Stamps:
    """Each stamp's band and evidence, added up from the pairs that stand as they come: a group of checked files at
    a time, and within a group in the order match() appended them in (GROUPS). Only sets, largest and smallest values
    and where each layer first appears are kept, so a request holds no pair once its group is done."""

    def __init__(self, copies: bool, stamp_name: dict[int, str]) -> None:
        self.copies = copies
        self.stamp_name = stamp_name
        self.of: dict[str, dict[str, Any]] = {}

    def add(self, pairs: dict[str, Any]) -> None:
        if not len(pairs["q"]):
            return
        order = np.argsort(pairs["stamp"], kind="stable")   # keeps each stamp's pairs in their order
        st = pairs["stamp"][order]
        cut = np.flatnonzero(np.r_[True, st[1:] != st[:-1]])
        names = (*SIM_LAYERS, "recipe")
        for a, b in zip(cut.tolist(), np.r_[cut[1:], len(st)].tolist()):
            rows = order[a:b]
            sid = self.stamp_name[int(st[a])]
            x = self.of.get(sid)
            if x is None:
                x = self.of[sid] = {"n": 0, "top": -1, "c": 0.0, "q": set(), "strong": set(), "support": set(),
                                    "exact": set(), "confirmed": set(), "files": set(), "copy": set(), "high": set(),
                                    "layers": {}, "recipes": set()}
            pb = pairs["band"][rows]
            top = int(pb.max())
            c = float(pairs["c"][rows][pb == top].max())
            if top > x["top"]:
                x["top"], x["c"] = top, c
            elif top == x["top"]:
                x["c"] = max(x["c"], c)
            qs = pairs["q"][rows]
            x["q"].update(qs.tolist())
            x["strong"].update(qs[pb >= 2].tolist())
            x["support"].update(qs[pairs["support"][rows]].tolist())
            x["exact"].update(qs[pairs["exact"][rows]].tolist())
            x["confirmed"].update(qs[pairs["confirmed"][rows]].tolist())
            x["files"].update(pairs["file"][rows].tolist())
            if self.copies:
                x["copy"].update(qs[pairs["copy"][rows]].tolist())
                x["high"].update(qs[pb >= 3].tolist())
            # each layer's largest share, and the pair it first appears in: the answer names the layers in the order
            # they first appear, pair by pair and in this order of names within a pair
            for k, name in enumerate(names):
                if name == "recipe":
                    v = pairs["recipe"][rows]
                elif name in pairs["layers"]:
                    v = pairs["layers"][name][rows]
                else:
                    continue
                present = ~np.isnan(v)
                if present.any():
                    most = float(v[present].max())
                    got = x["layers"].get(name)
                    x["layers"][name] = (got[0], k, max(got[2], most)) if got else \
                        (x["n"] + int(np.argmax(present)), k, max(0.0, most))
            d = pairs["dhash"][rows]
            present = d >= 0
            if present.any():
                least = int(d[present].min())
                got = x["layers"].get("dhash_bits")
                x["layers"]["dhash_bits"] = (got[0], len(names), min(got[2], least)) if got else \
                    (x["n"] + int(np.argmax(present)), len(names), min(64, least))
            for j in rows.tolist():
                if pairs["recipe_name"][j]:
                    x["recipes"].add(pairs["recipe_name"][j])
            x["n"] += len(rows)

    def results(self, qfiles: list[QFile], stamps: dict[str, dict[str, Any]],
                disputes: dict[tuple[str, int], set[tuple[str, str]]]) -> list[dict[str, Any]]:
        marker: set[str] = set()
        manifest: set[str] = set()
        for q in qfiles:
            marker |= {m for m in q.markers if m in stamps}
            if q.manifest_stamp and q.manifest_stamp in stamps:
                manifest.add(q.manifest_stamp)
        sha_of = {q.idx: q.sha256 for q in qfiles}
        results = []
        for sid in [*self.of, *sorted((marker | manifest) - set(self.of))]:
            x = self.of.get(sid)
            if x:
                band, c, strong_q, support = BANDS[x["top"]], x["c"], x["strong"], x["support"]
            else:
                band, c, strong_q, support = "none", 0.5, set(), set()
            # Several independent files at medium corroborate. Copies of one file are one piece of evidence, and a
            # file at medium through prose alone corroborates nothing: stock text that a project's files all carry,
            # or data written as words, gave unrelated projects many such files (fourteenth review).
            if band == "medium" and len({sha_of.get(i, i) for i in support}) >= 3:
                band = "high"
            if sid in marker or sid in manifest:
                # a marker or signed manifest alone is a claim (medium). With any other evidence it is high
                if band == "none":
                    band = "medium"
                elif band != "exact":
                    band = "high"
            if band == "none":
                continue
            layers = {name: v for name, (_first, _k, v) in sorted(x["layers"].items(), key=lambda kv: kv[1][:2])} \
                if x else {}
            q_all = sorted(x["q"]) if x else []
            exact_q = sorted(x["exact"]) if x else []
            confirmed_q = sorted(x["confirmed"]) if x else []
            recipes = x["recipes"] if x else set()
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
                    "query_idx": q_all[:MAX_QUERY_FILES],
                    # the files that match at medium or above: the ones whose signatures speak for origin (0.7.2)
                    "strong_idx": sorted(strong_q)[:MAX_QUERY_FILES],
                    # the files that corroborate: at medium or above without prose
                    "support_idx": sorted(support)[:MAX_QUERY_FILES],
                    "files_matched": len(q_all),
                    "exact_files": len(exact_q),
                    "exact_idx": exact_q[:MAX_QUERY_FILES],
                    # exact copies of files whose origin an arbiter confirmed for this stamp (0.7.2)
                    "confirmed_idx": confirmed_q[:MAX_QUERY_FILES],
                    "stamp_files_matched": len(x["files"]) if x else 0,
                    "layers": layers,
                    "marker": sid in marker,
                    "manifest": sid in manifest,
                    **({"recipes": sorted(recipes)} if recipes else {}),
                    **({"copy_idx": sorted(x["copy"] if x else ())[:MAX_QUERY_FILES],
                        # the files that are high on their own, so that a registration can grade a part of them (0.7.7)
                        "high_idx": sorted(x["high"] if x else ())[:MAX_QUERY_FILES]}
                       if self.copies else {}),
                },
                # strong files in dispute, with the owners and keys of the signed-only files that dispute them. The
                # caller counts a dispute only while that owner holds the key alone. Never shown to callers.
                "disputes": {q: sorted(disputes[(sid, q)], key=_by_owner_and_key) for q in sorted(strong_q)
                             if disputes.get((sid, q))},
            })
        results.sort(key=lambda r: (-RANK[r["band"]], -r["score"], r["created"], r["seq"], r["stamp_id"]))   # the same every time
        return results
