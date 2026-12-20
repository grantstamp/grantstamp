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

    ``copies`` adds to each stamp's evidence ``copy_idx``: the checked files that are copies of one of its files
    (copy_pairs). Only a copy refuses a registration (0.7.7). The search for conflicts asks for it.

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
        all_h = sorted({h for q in qfiles for h in q.layers.get(name, (0, []))[1]}) if name not in without else []
        if not all_h:
            continue
        rows = db.in_batches("SELECT h, file_id FROM feats WHERE layer = ? AND h IN ({IN})",
                             [u64_to_i64(h) for h in all_h], prefix=[LAYER_IDS[name]], raw=True)
        if not rows:
            continue
        hs = np.fromiter((r["h"] for r in rows), dtype=np.int64, count=len(rows)).view(np.uint64)
        fs = np.fromiter((r["file_id"] for r in rows), dtype=np.int64, count=len(rows))
        del rows   # the driver's rows take far more memory than these arrays (third review of 0.7.7)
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
                f"SELECT id, stamp_id, owner_id, size, {LAYER_COLUMNS}, dhash, recipes, origin, cond_key, sha256, "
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
    f_size = np.zeros(nf, dtype=np.int64)   # by the registrant's word, as for exact copies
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
        f_size[i] = int(fm["size"] or 0)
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
        hs, fs, pos = hs[known], fs[known], at[known]
        if not len(hs):
            continue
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
        simple = (~any_cond) & (n_holding <= MAX_HOLDERS) & (n_owners <= common_owners - 1) & (n_more <= MAX_HOLDERS)
        take = simple[grp] & f_asked[pos]
        # held_and_more() lists the holding files first and the others after them, each in the order of their ids
        out_h, out_p, out_o = [hs[take]], [pos[take]], [np.where(holds[take], 0, 1 << 40) + pos[take]]
        for g in np.flatnonzero(~simple).tolist():
            a, b = int(starts[g]), int(starts[g + 1]) if g + 1 < ng else len(hs)
            if any_cond[g]:   # signed-only files have places of their own: held_and_more() itself decides
                group = [int(f) for f in fs[a:b]]
                got = held_and_more(group, lambda f: status_by_stamp.get(meta[f]["stamp_id"]), statuses,
                                    {f: meta[f]["owner_id"] for f in group}, common_owners,
                                    {f: meta[f]["cond_key"] for f in group})
                got_p = np.array([place[f] for f in got], dtype=np.int64)
            else:
                got_p = _first_holders_of(pos[a:b], holds[a:b], f_owner[pos[a:b]], f_asked[pos[a:b]], common_owners)
            if len(got_p):
                out_h.append(np.full(len(got_p), hs[a], dtype=np.uint64))
                out_p.append(got_p)
                out_o.append(np.arange(len(got_p), dtype=np.int64))
        kh, kp, ko = np.concatenate(out_h), np.concatenate(out_p), np.concatenate(out_o)
        if len(kh):
            o = np.lexsort((ko, kh))
            held[name] = (kh[o], kp[o])

    # ------------------------------------------------------------ the evidence of every pair, layer by layer
    # For each layer, the pairs of a checked file and a registered file with evidence: (checked file, place, hits,
    # rounded share, first row, phase). The first row and the phase place each pair where match() inserted it
    # through 0.7.6: by checked file, then exact rows, then each layer in turn, then by the checked file's features
    # in order and each feature's files in order. That order is the order of each stamp's layers in the answer.
    lay_ev: dict[str, tuple[Any, ...]] = {}
    for li, name in enumerate(SIM_LAYERS):
        if name not in held:
            continue
        kh, kp = held[name]
        uh, ustart = np.unique(kh, return_index=True)
        ucount = np.diff(np.r_[ustart, len(kh)])
        q_parts, h_parts = [], []
        sq_of = np.zeros(nq, dtype=np.int64)
        kq_of = np.zeros(nq, dtype=np.int64)   # each checked file's own features in the layer, at its own rate
        for q in qfiles:
            lay = q.layers.get(name)
            if not lay:
                continue
            sq_of[q.idx] = lay[0]
            kq_of[q.idx] = len(lay[1])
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
        ends = np.cumsum(cnt)
        # Each checked feature and file it counts for is one row. They are made a slice of the checked features at a
        # time, each slice of at most ROW_BUDGET rows, and their pairs are added up across slices. All at once, a
        # check of a few files that list features held by a thousand files each took gigabytes (0.7.7 review)
        k_parts, h_parts_, f_parts, s_parts = [], [], [], []
        lo = 0
        while lo < len(QI):
            base = int(ends[lo] - cnt[lo])
            hi = max(lo + 1, int(np.searchsorted(ends, base + ROW_BUDGET, side="right")))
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
            k_parts.append(key_s[cut])
            h_parts_.append(np.add.reduceat(kept[o].astype(np.int64), cut))
            f_parts.append(np.minimum.reduceat(rows_i[o], cut))
            s_parts.append(s[o][cut])
        if not k_parts:
            continue
        key_u, hits, first_row, ps = k_parts[0], h_parts_[0], f_parts[0], s_parts[0]
        if len(k_parts) > 1:   # a pair whose features fell in several slices: its hits added, its first row kept
            K, Hh, Fr, S = (np.concatenate(x) for x in (k_parts, h_parts_, f_parts, s_parts))
            o = np.argsort(K, kind="stable")
            K = K[o]
            cut = np.flatnonzero(np.r_[True, K[1:] != K[:-1]])
            key_u, hits, first_row, ps = K[cut], np.add.reduceat(Hh[o], cut), np.minimum.reduceat(Fr[o], cut), S[o][cut]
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
        # For copies, each side's share as the other side's would be read, from its own features scaled to the pair's
        # rate, so a pair is a copy or not whichever file is new. The checked side's share counted exactly, and the
        # registered side's estimated, could differ, and a registrant who sends only features a rate keeps could
        # raise its file's estimated share later, to refuse an earlier owner (ninth review)
        kq = kq_of[pq].astype(np.float64) / np.power(2.0, (ps - sq_of[pq]).astype(np.float64))
        c_q_copy = np.where(kq > 0, np.minimum(1.0, hf / np.where(kq > 0, kq, 1.0)), 0.0)
        lay_ev[name] = (pq, pp, hits, _round4(c), first_row, np.full(len(pq), 1 + li, dtype=np.int64),
                        _round4(c_q_copy), _round4(c_r))

    # exact copies, owners' procedures and image hashes, as match() always found them: few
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

    # ------------------------------------------------------------ every pair with evidence, one row each
    keys = [v[0] * nf + v[1] for v in lay_ev.values()]
    extra = list(exact_ev) + list(recipe_ev) + list(dhash_ev)
    if extra:
        keys.append(np.array([qi * nf + p for qi, p in extra], dtype=np.int64))
    if not keys:
        return _graded(_no_pairs(copies), qfiles, stamps, {}, {})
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
    lay_sides: dict[str, tuple[Any, Any]] = {}   # each layer's shares, of the checked file and the registered one
    for name, (pq, pp, hh, cc, fr, ph, cq, cr) in lay_ev.items():
        idx = np.searchsorted(allk, pq * nf + pp)
        hv = np.zeros(n, dtype=np.int64)
        cv = np.full(n, np.nan)
        hv[idx] = hh
        cv[idx] = cc
        lay_hits[name], lay_c[name] = hv, cv
        if copies:
            qv, rv = np.zeros(n), np.zeros(n)
            qv[idx], rv[idx] = cq, cr
            lay_sides[name] = (qv, rv)
        first_place(idx, ph, fr)
    exact = np.zeros(n, dtype=bool)
    confirmed = np.zeros(n, dtype=bool)
    rec_hits = np.zeros(n, dtype=np.int64)
    rec_c = np.full(n, np.nan)
    rec_name: dict[int, str] = {}
    dh = np.full(n, -1, dtype=np.int64)
    one = np.zeros(1, dtype=np.int64)
    for (qi, p), (conf, j) in exact_ev.items():
        i = int(np.searchsorted(allk, qi * nf + p))
        exact[i], confirmed[i] = True, conf
        first_place(one + i, one + _PHASE_EXACT, one + j)
    for (qi, p), ev in recipe_ev.items():
        i = int(np.searchsorted(allk, qi * nf + p))
        rec_hits[i], rec_c[i], rec_name[i] = ev["hits"], ev["c"], ev["recipe"]
        first_place(one + i, one + _PHASE_RECIPE, one + recipe_order[(qi, p)])
    for (qi, p), (d, j) in dhash_ev.items():
        i = int(np.searchsorted(allk, qi * nf + p))
        dh[i] = d
        first_place(one + i, one + _PHASE_DHASH, one + j)

    # ------------------------------------------------------------ grade each pair
    plain = np.zeros(nq, dtype=bool)
    prosed = np.zeros(nq, dtype=bool)
    for q in qfiles:
        plain[q.idx] = q.kind in PROSE_KINDS
        prosed[q.idx] = q.kind in PROSE_KINDS and "prose" in q.layers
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
    signer_of = {q.idx: q.signer for q in qfiles}
    signer_read = {q.idx for q in qfiles if q.signer_read}
    # Files in dispute (0.7.2): the very bytes of a stamp's file that another owner registered as signed-only, with
    # their key. A copy of them, or a changed one, that the key did not sign is then claimed by both. Bytes the key
    # holder did not register are disputed by no one, so a near copy registered to dispute a file does nothing.
    twins: dict[str, set[tuple[str | None, str]]] = defaultdict(set)   # sha256 -> (owner, key), signed-only, live
    plain_shas = sorted({fm["sha256"] for fm in meta.values() if not fm.get("cond_key") and fm["stamp_id"] in stamps})
    if plain_shas:
        for r in db.in_batches("SELECT f.sha256, f.owner_id, f.cond_key FROM files f JOIN stamps s ON s.id = f.stamp_id "
                               "WHERE f.cond_key IS NOT NULL AND COALESCE(f.third_party, 0) = 0 AND s.status IN "
                               "('active', 'conflict') AND f.sha256 IN ({IN})", plain_shas):
            twins[r["sha256"]].add((r["owner_id"], r["cond_key"]))
    disputes: dict[tuple[str, int], set[tuple[str, str]]] = defaultdict(set)   # (stamp, query file) -> (owner, key)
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
        # a file under MIN_EXACT_BYTES, on either side, is no copy, as it is no exact one: so small a file says
        # nothing of who owns it (fifth review of 0.7.7)
        q_size = np.zeros(nq, dtype=np.int64)
        for q in qfiles:
            q_size[q.idx] = q.size
        big = (q_size[P_q] >= MIN_EXACT_BYTES) & (f_size[P_p] >= MIN_EXACT_BYTES)
        pairs["copy"] = (copy_pairs(exact, lay_hits, lay_sides) & big)[sel]
    return _graded(pairs, qfiles, stamps, {v: k for k, v in stamp_code.items()}, disputes)


# A copy, for a registration (0.7.7): a pair of a checked file and a registered file that are the same bytes, of 1 KiB
# or more. Or the two hold COPY_SHARE of each other's chunks or strings, with as many found as high asks for in that
# layer. One file found COPY_SHARE inside the other, whichever is new, by COPY_INSIDE chunks or more, is a copy too:
# a copy padded with new text, and an excerpt. By chunks only: lines that many files share can be put together into
# a file that lies inside theirs, so strings make no such copy (seventh review). Each side's share is read the same
# way whichever file is new, so no later file can refuse an earlier one's owner (ninth review). Winnow makes no copy. It reads every name and string as one
# token, so it sees only structure. In JSON and other data that made 17,925 pairs of unrelated notebooks high in the
# lab's 151 repositories. Code a tool writes from one template shares all of it: small Django migrations, settings
# and manage.py, and protobuf's modules, hold 16 to 55 features each (third review). And the features of such code
# stop growing with its size. Two large migrations of unrelated apps hold 90% of each other's, and a file made of
# common structure would refuse others (fourth review). Tools that find plagiarism by such structure, as MOSS and
# JPlag, show what they find to a person, and code from one template is a known kind of clone (Kapser and Godfrey,
# 2008). So a near copy of code is a copy only when 90% of its chunks, of some 6 KiB each, or of its strings, at
# least 20 in double quotes, are unchanged. Others, as a smaller file with a line added, are listed, the client asks
# before it registers, their owner is told, and checks still find them high through winnow. A registry sees only
# what a client sends, so no refusal stops a copier. In the lab, replayed through the registry, this refused every
# byte-for-byte copy and every copy with a line added to each text file. Those were refused over 3,334 of their
# files, where winnow had made 4,704 copies. It refused 24 of 30 copies with a seventh of their lines removed and a
# tenth changed. Of the 151 unrelated repositories, 15 were refused where 119 were, each over files both hold. With
# winnow there was one more, over a Sphinx make.bat of 760 bytes, and with strings inside two more, over a list of
# GitHub's API routes in two Go routers. A file under MIN_EXACT_BYTES, on either side, is no copy, as it is no exact
# one (fifth review).
COPY_SHARE = 0.9
COPY_INSIDE = 100


def copy_pairs(exact: Any, hits: dict[str, Any], sides: dict[str, tuple[Any, Any]]) -> Any:
    """Which pairs are copies (COPY_SHARE), from each layer's hits and both shares, rounded as the bands read them."""
    out = exact.copy()
    for name in ("chunks", "strings"):
        if name not in sides:
            continue
        h, (cq, cr) = hits[name], sides[name]
        out |= (h >= THRESHOLDS[name]["high"][0]) & (cq >= COPY_SHARE) & (cr >= COPY_SHARE)
    if "chunks" in sides:
        # One file inside the other, whichever is new, from COPY_INSIDE chunks: runs of the same bytes, which no one
        # can put together from lines that many files share, as strings can be (seventh review). The same floor both
        # ways, so a pair is a copy or not whichever came first. With a rule one way only, an excerpt registered
        # later refused its original's owner (ninth review), and with a lower floor for the excerpt, a later file
        # that held an owner's files did (eighth review). A cut that loses its first and last chunks still holds
        # 98% of 100.
        h, (cq, cr) = hits["chunks"], sides["chunks"]
        out |= (h >= COPY_INSIDE) & ((cq >= COPY_SHARE) | (cr >= COPY_SHARE))
    return out


_PHASE_EXACT, _PHASE_RECIPE, _PHASE_DHASH = 0, 1 + len(SIM_LAYERS), 2 + len(SIM_LAYERS)


def _no_pairs(copies: bool) -> dict[str, Any]:
    """No pair stands: a stamp can still match through a marker or a manifest."""
    none = np.zeros(0, dtype=np.int64)
    return {"q": none, "file": none, "stamp": none, "band": none.astype(np.int8), "c": none.astype(np.float64),
            "support": none.astype(bool), "exact": none.astype(bool), "confirmed": none.astype(bool), "layers": {},
            "recipe": none.astype(np.float64), "recipe_name": [], "dhash": none,
            **({"copy": none.astype(bool)} if copies else {})}


def _graded(pairs: dict[str, Any], qfiles: list[QFile], stamps: dict[str, dict[str, Any]],
            stamp_name: dict[int, str], disputes: dict[tuple[str, int], set[tuple[str, str]]]) -> list[dict[str, Any]]:
    """Each stamp's band and evidence, from the pairs that stand, as match() always aggregated them."""
    per_stamp: dict[str, dict[str, Any]] = {}

    def stamp_slot(sid: str) -> dict[str, Any]:
        if sid not in per_stamp:
            per_stamp[sid] = {"rows": np.zeros(0, dtype=np.int64), "marker": False, "manifest": False}
        return per_stamp[sid]

    if len(pairs["q"]):
        order = np.argsort(pairs["stamp"], kind="stable")   # keeps each stamp's pairs in their order
        st = pairs["stamp"][order]
        cut = np.flatnonzero(np.r_[True, st[1:] != st[:-1]])
        for a, b in zip(cut.tolist(), np.r_[cut[1:], len(st)].tolist()):
            stamp_slot(stamp_name[int(st[a])])["rows"] = order[a:b]
    for q in qfiles:
        for m in q.markers:
            if m in stamps:
                stamp_slot(m)["marker"] = True
        if q.manifest_stamp and q.manifest_stamp in stamps:
            stamp_slot(q.manifest_stamp)["manifest"] = True

    sha_of = {q.idx: q.sha256 for q in qfiles}
    results = []
    for sid, slot in per_stamp.items():
        rows = slot["rows"]
        if len(rows):
            pb = pairs["band"][rows]
            top = int(pb.max())
            band = BANDS[top]
            c = float(pairs["c"][rows][pb == top].max())
            qs = pairs["q"][rows]
            strong_q = set(qs[pb >= 2].tolist())
            support = set(qs[pairs["support"][rows]].tolist())
        else:
            band, c, qs, strong_q, support = "none", 0.5, np.zeros(0, dtype=np.int64), set(), set()
        # Several independent files at medium corroborate. Copies of one file are one piece of evidence, and a file
        # at medium through prose alone corroborates nothing: stock text that a project's files all carry, or data
        # written as words, gave unrelated projects many such files (fourteenth review).
        if band == "medium" and len({sha_of.get(i, i) for i in support}) >= 3:
            band = "high"
        if slot["marker"] or slot["manifest"]:
            # a marker or signed manifest alone is a claim (medium). With any other evidence it is high
            if band == "none":
                band = "medium"
            elif band != "exact":
                band = "high"
        if band == "none":
            continue
        layers: dict[str, Any] = {}
        recipes: set[str] = set()
        for j in rows.tolist():
            for name in (*SIM_LAYERS, "recipe"):
                v = pairs["recipe"][j] if name == "recipe" else \
                    (pairs["layers"][name][j] if name in pairs["layers"] else np.nan)
                if not np.isnan(v):
                    layers[name] = max(layers.get(name, 0.0), float(v))
            if pairs["recipe_name"][j]:
                recipes.add(pairs["recipe_name"][j])
            d = int(pairs["dhash"][j])
            if d >= 0:
                layers["dhash_bits"] = min(layers.get("dhash_bits", 64), d)
        q_all = sorted(set(qs.tolist()))
        exact_q = sorted(set(qs[pairs["exact"][rows]].tolist())) if len(rows) else []
        confirmed_q = sorted(set(qs[pairs["confirmed"][rows]].tolist())) if len(rows) else []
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
                "stamp_files_matched": len(set(pairs["file"][rows].tolist())) if len(rows) else 0,
                "layers": layers,
                "marker": slot["marker"],
                "manifest": slot["manifest"],
                **({"recipes": sorted(recipes)} if recipes else {}),
                **({"copy_idx": sorted(set(qs[pairs["copy"][rows]].tolist()))[:MAX_QUERY_FILES],
                    # the files that are high on their own, so that a registration can grade a part of them (0.7.7)
                    "high_idx": sorted(set(qs[pairs["band"][rows] >= 3].tolist()))[:MAX_QUERY_FILES]}
                   if "copy" in pairs else {}),
            },
            # strong files in dispute, with the owners and keys of the signed-only files that dispute them. The
            # caller counts a dispute only while that owner holds the key alone. Never shown to callers.
            "disputes": {q: sorted(disputes[(sid, q)], key=_by_owner_and_key) for q in sorted(strong_q)
                         if disputes.get((sid, q))},
        })
    results.sort(key=lambda r: (-RANK[r["band"]], -r["score"], r["created"], r["seq"], r["stamp_id"]))   # the same every time
    return results
