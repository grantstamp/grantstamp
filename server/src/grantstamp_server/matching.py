# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Match a query bundle against registered stamps and grade the evidence.

For every query file we collect evidence per registered file:
  exact    identical SHA-256
  chunks   share of content-defined chunks in common (either direction)
  strings  share of strings / literals in common (either direction)
  symbols  share of identifier-like strings in common (stricter thresholds)
  winnow   share of code fingerprints in common (either direction)
  dhash    Hamming distance between image hashes
  marker   an embedded marker or signed manifest naming the stamp

Evidence is graded into bands: exact > high > medium > low > none. The rules
are deliberately conservative and documented in docs/04-implementation.md; the
benchmark in bench/ measures them. Features shared by many owners and known
background features never count.
"""

from __future__ import annotations

import json

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from grantstamp.fingerprint.background import filter_layer
from grantstamp.fingerprint.image import bands as dhash_bands, hamming
from grantstamp.fingerprint.sampling import keep
from grantstamp.util import hex_to_u64, u64_to_i64, i64_to_u64
from .store import LAYER_IDS, Store

BANDS = ("none", "low", "medium", "high", "exact")
RANK = {b: i for i, b in enumerate(BANDS)}
MAX_QUERY_FILES = 5000
SIM_LAYERS = ("chunks", "strings", "winnow", "symbols")

# (min hits, min containment) per band, per layer
THRESHOLDS = {
    "chunks": {"high": (4, 0.5), "medium": (4, 0.2), "low": (8, 0.05)},
    "strings": {"high": (20, 0.6), "medium": (6, 0.3), "low": (10, 0.1)},
    "winnow": {"high": (10, 0.5), "medium": (6, 0.25), "low": (6, 0.1)},
    # identifier-like strings: shared by everything that links the same library
    "symbols": {"high": (60, 0.7), "medium": (25, 0.45), "low": (20, 0.15)},
    # features from a procedure the owner defined: the owner chose what counts, so ask for more of it
    "recipe": {"high": (12, 0.6), "medium": (8, 0.35), "low": (8, 0.1)},
}
MAX_QUERY_RECIPES = 64
# An exact copy of a file this small says nothing about who owns it: empty files, stubs, markers of a package.
# The size is the checked file's own, which the checker measured, so a stamp cannot claim a small file is large.
MIN_EXACT_BYTES = 1024
# A feature or a file that more live files than this hold says little about any one of them. The check map's
# entries name at most this many files (grantstamp.sealmap.MAX_ITEMS), so matching ignores the rest as the map does.
MAX_QUERY_FILES = 5000   # the most files one bundle may hold: evidence names each, never fewer (0.7)
MAX_HOLDERS = 1024


class QueryError(ValueError):
    pass


def signers_of(rows: list[dict[str, Any]]) -> list[str]:
    """Every publisher that signs one of these registered files, from their stored publisher records, in order.
    A record that does not read counts for nothing. The check map applies the same rule (0.7)."""
    out = set()
    for r in rows:
        try:
            who = json.loads(r["publisher"]).get("publisher") if r.get("publisher") else None
        except (TypeError, ValueError, AttributeError):
            who = None
        if isinstance(who, str) and who:
            out.add(who)
    return sorted(out)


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


def parse_query(bundle: dict[str, Any]) -> list[QFile]:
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
        q = QFile(idx=i, path=str(e.get("path", ""))[:512], sha256=e["sha256"].lower(), size=size)
        for name in SIM_LAYERS:
            lay = e.get(name)
            if not lay:
                continue
            try:
                s = int(lay.get("s", 0))
                hs = [hex_to_u64(x) for x in lay.get("h", [])][:262_144]
            except (ValueError, TypeError, AttributeError) as exc:
                raise QueryError(f"file {i}: bad {name} layer") from exc
            hs = filter_layer(name, hs)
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
        if isinstance(d, str) and len(d) == 16:
            q.dhash = d.lower()
        q.markers = [m for m in (e.get("markers") or []) if isinstance(m, str)][:16]
        hint = e.get("manifest_hint") or {}
        if isinstance(hint, dict) and isinstance(hint.get("stamp"), str):
            q.manifest_stamp = hint["stamp"]
        out.append(q)
    return out


def _layer_band(layer: str, hits: int, c: float) -> str:
    for band in ("high", "medium", "low"):
        min_hits, min_c = THRESHOLDS[layer][band]
        if hits >= min_hits and c >= min_c:
            return band
    return "none"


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


def match(store: Store, bundle: dict[str, Any], *, common_owners: int = 3,
          exclude_owner: str | None = None, statuses: tuple[str, ...] = ("active", "conflict")) -> list[dict[str, Any]]:
    db = store.db
    qfiles = parse_query(bundle)
    if not qfiles:
        return []

    # ------------------------------------------------------------ exact
    shas = sorted({q.sha256 for q in qfiles if q.size >= MIN_EXACT_BYTES})
    # the registered file must be large enough too, by its own word, as in the check map: one claimed as small
    # matches nothing exactly, and counts toward no one's commonness
    exact_rows = db.in_batches("SELECT id, stamp_id, owner_id, sha256, publisher FROM files WHERE size >= ? AND "
                               "sha256 IN ({IN})", shas, prefix=[MIN_EXACT_BYTES])
    by_sha: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in exact_rows:
        by_sha[r["sha256"]].append(r)
    # A file that several owners hold is weak evidence for any one of them (a bundled runtime, say),
    # unless they are declared co-owners: live stamps that all share the content rather than claim it
    # exclusively. Suspended and withdrawn stamps never weaken anyone else's match.
    meta = {r["id"]: r for r in db.in_batches("SELECT id, exclusive, status FROM stamps WHERE id IN ({IN})",
                                              sorted({r["stamp_id"] for r in exact_rows}))}
    shared_sha, common_sha = set(), set()
    for sha, rows in by_sha.items():
        live = [r for r in rows if meta.get(r["stamp_id"], {}).get("status") in statuses]
        crowded = len(live) > MAX_HOLDERS
        signers = signers_of(live)
        if signers and len({r["owner_id"] for r in live}) >= 2:
            # an owner who proved they are the file's signer is not contested by owners who did not. Every
            # publisher that signs a copy counts, so the answer does not hang on which row comes first (0.7)
            names = store.proven_names_of(r["owner_id"] for r in live)   # one read, however many hold it (0.7)
            proven = [r for r in live if any(store.publisher_proof(r["owner_id"], s, names[r["owner_id"]])
                                             for s in signers)]
            live = proven or live
        if len({r["owner_id"] for r in live}) >= common_owners or crowded:
            common_sha.add(sha)   # held by so many owners that it says nothing about any one of them
        elif len({r["owner_id"] for r in live}) >= 2 and any(meta[r["stamp_id"]]["exclusive"] for r in live):
            shared_sha.add(sha)

    # ------------------------------------------------------------ feature lookups
    hits_by_layer: dict[str, dict[int, list[int]]] = {}
    candidate_fids: set[int] = {r["id"] for r in exact_rows}
    for name in SIM_LAYERS:
        all_h = sorted({h for q in qfiles for h in q.layers.get(name, (0, []))[1]})
        if not all_h:
            continue
        rows = db.in_batches("SELECT h, file_id FROM feats WHERE layer = ? AND h IN ({IN})",
                             [u64_to_i64(h) for h in all_h], prefix=[LAYER_IDS[name]])
        m: dict[int, list[int]] = defaultdict(list)
        for r in rows:   # a file counts once for each feature, however often an upload listed it
            if int(r["file_id"]) not in m[i64_to_u64(r["h"])]:
                m[i64_to_u64(r["h"])].append(int(r["file_id"]))
            candidate_fids.add(int(r["file_id"]))
        hits_by_layer[name] = m
    recipe_h = sorted({h for q in qfiles for _s, hs in q.recipes.values() for h in hs})
    if recipe_h:
        m = defaultdict(list)
        for r in db.in_batches("SELECT h, file_id FROM feats WHERE layer = ? AND h IN ({IN})",
                               [u64_to_i64(h) for h in recipe_h], prefix=[LAYER_IDS["recipe"]]):
            if int(r["file_id"]) not in m[i64_to_u64(r["h"])]:
                m[i64_to_u64(r["h"])].append(int(r["file_id"]))
            candidate_fids.add(int(r["file_id"]))
        hits_by_layer["recipe"] = m

    dhash_cands: dict[int, set[int]] = defaultdict(set)  # q.idx -> fids
    band_vals = sorted({b for q in qfiles if q.dhash for b in dhash_bands(q.dhash)})
    if band_vals:
        rows = db.in_batches("SELECT h, file_id FROM feats WHERE layer = ? AND h IN ({IN})", band_vals,
                             prefix=[LAYER_IDS["dhash"]])
        band_to_fids: dict[int, set[int]] = defaultdict(set)
        for r in rows:
            band_to_fids[int(r["h"])].add(int(r["file_id"]))
            candidate_fids.add(int(r["file_id"]))
        for q in qfiles:
            if q.dhash:
                for b in dhash_bands(q.dhash):
                    dhash_cands[q.idx] |= band_to_fids.get(b, set())

    marker_stamps = {m for q in qfiles for m in q.markers} | {q.manifest_stamp for q in qfiles if q.manifest_stamp}

    # ------------------------------------------------------------ file and stamp metadata
    meta: dict[int, dict[str, Any]] = {}
    if candidate_fids:
        for r in db.in_batches(
                "SELECT id, stamp_id, owner_id, chunks_s, chunks_k, strings_s, strings_k, winnow_s, winnow_k, "
                "symbols_s, symbols_k, dhash, recipes "
                "FROM files WHERE id IN ({IN})", sorted(candidate_fids)):
            meta[int(r["id"])] = r
    stamp_ids = {m["stamp_id"] for m in meta.values()} | marker_stamps
    stamps: dict[str, dict[str, Any]] = {}
    live_stamps: set[str] = set()
    if stamp_ids:
        for r in db.in_batches("SELECT id, owner_id, status, created FROM stamps WHERE id IN ({IN})", sorted(stamp_ids)):
            if r["status"] in statuses:
                live_stamps.add(r["id"])
                if r["owner_id"] != exclude_owner:
                    stamps[r["id"]] = r

    # suppress features shared by many owners: owners of live stamps, as for exact copies and in the check map
    for name, m in hits_by_layer.items():
        for h in list(m):
            held = [f for f in m[h] if f in meta and meta[f]["stamp_id"] in live_stamps]
            if len({meta[f]["owner_id"] for f in held}) >= common_owners or len(held) > MAX_HOLDERS:
                del m[h]

    # ------------------------------------------------------------ per query file evidence
    # evidence[(q.idx, fid)] = dict
    evidence: dict[tuple[int, int], dict[str, Any]] = defaultdict(dict)
    for q in qfiles:
        for r in (by_sha.get(q.sha256, []) if q.sha256 not in common_sha else []):
            ev = evidence[(q.idx, int(r["id"]))]
            ev["exact"] = True
            ev["shared"] = q.sha256 in shared_sha
        for name, (sq, hs) in q.layers.items():
            m = hits_by_layer.get(name)
            if not m:
                continue
            per_file: dict[int, list[int]] = defaultdict(list)
            for h in hs:
                for f in m.get(h, ()):
                    per_file[f].append(h)
            qn_cache: dict[int, int] = {}
            for f, matched in per_file.items():
                fm = meta.get(f)
                if not fm or fm["stamp_id"] not in stamps:
                    continue
                sf = int(fm[f"{name}_s"] or 0)
                kf = int(fm[f"{name}_k"] or 0)
                s = max(sq, sf)
                if s not in qn_cache:
                    qn_cache[s] = sum(1 for h in hs if keep(h, s))
                qn = qn_cache[s]
                mh = [h for h in matched if keep(h, s)]
                hits = len(mh)
                if not hits or not qn:
                    continue
                rn = kf / (2 ** (s - sf)) if kf else 0
                c_q = hits / qn
                c_r = min(1.0, hits / rn) if rn else 0.0
                c = max(c_q, c_r)
                ev = evidence[(q.idx, f)]
                ev[name] = {"hits": hits, "c": round(c, 4), "c_query": round(c_q, 4), "c_ref": round(c_r, 4)}
        for rid, (sq, hs) in q.recipes.items():  # the same procedure on both sides, or nothing
            m = hits_by_layer.get("recipe") or {}
            per_file = defaultdict(list)
            for h in hs:
                for f in m.get(h, ()):
                    per_file[f].append(h)
            for f, matched in per_file.items():
                fm = meta.get(f)
                ref = json.loads(fm["recipes"] or "{}").get(rid) if fm and fm["stamp_id"] in stamps else None
                if not ref:
                    continue
                sf, kf = int(ref[0]), int(ref[1])
                s = max(sq, sf)
                qn = sum(1 for h in hs if keep(h, s))
                hits = sum(1 for h in matched if keep(h, s))
                if not hits or not qn:
                    continue
                rn = kf / (2 ** (s - sf)) if kf else 0
                c_q, c_r = hits / qn, (min(1.0, hits / rn) if rn else 0.0)
                best = evidence[(q.idx, f)].get("recipe")
                if not best or max(c_q, c_r) > best["c"]:
                    evidence[(q.idx, f)]["recipe"] = {"hits": hits, "c": round(max(c_q, c_r), 4), "c_query": round(c_q, 4),
                                                      "c_ref": round(c_r, 4), "recipe": rid}
        if q.dhash:
            for f in dhash_cands.get(q.idx, ()):
                fm = meta.get(f)
                if fm and fm.get("dhash") and fm["stamp_id"] in stamps:
                    d = hamming(q.dhash, fm["dhash"])
                    if d <= 10:
                        evidence[(q.idx, f)]["dhash"] = d

    # ------------------------------------------------------------ grade per pair, aggregate per stamp
    per_stamp: dict[str, dict[str, Any]] = {}

    def stamp_slot(sid: str) -> dict[str, Any]:
        if sid not in per_stamp:
            per_stamp[sid] = {"pairs": [], "marker": False, "manifest": False}
        return per_stamp[sid]

    for (qi, f), ev in evidence.items():
        fm = meta.get(f)
        if not fm or fm["stamp_id"] not in stamps:
            continue
        band, best_c = "none", 0.0
        if ev.get("exact"):
            band, best_c = ("low", 1.0) if ev.get("shared") else ("exact", 1.0)
        for name in (*SIM_LAYERS, "recipe"):
            if name in ev:
                b = _layer_band(name, ev[name]["hits"], ev[name]["c"])
                if RANK[b] > RANK[band] or (b == band and ev[name]["c"] > best_c and band != "exact"):
                    band, best_c = b, ev[name]["c"]
        if "dhash" in ev:
            b = "high" if ev["dhash"] <= 4 else "medium"
            if RANK[b] > RANK[band]:
                band, best_c = b, 1 - ev["dhash"] / 64
        if band == "none":
            continue
        stamp_slot(fm["stamp_id"])["pairs"].append({"q": qi, "file": f, "band": band, "c": best_c, "ev": ev})

    for q in qfiles:
        for m in q.markers:
            if m in stamps:
                stamp_slot(m)["marker"] = True
        if q.manifest_stamp and q.manifest_stamp in stamps:
            stamp_slot(q.manifest_stamp)["manifest"] = True

    results = []
    for sid, slot in per_stamp.items():
        pairs = slot["pairs"]
        band = "none"
        best = None
        for p in pairs:
            if RANK[p["band"]] > RANK[band] or (best and p["band"] == band and p["c"] > best["c"]):
                band, best = p["band"], p
        strong_q = {p["q"] for p in pairs if RANK[p["band"]] >= RANK["medium"]}
        if band == "medium" and len(strong_q) >= 3:
            band = "high"  # several independent files corroborate
        if slot["marker"] or slot["manifest"]:
            # a marker or signed manifest alone is a claim (medium); with any other evidence it is high
            if band == "none":
                band = "medium"
            elif band != "exact":
                band = "high"
        if band == "none":
            continue
        layers: dict[str, Any] = {}
        for p in pairs:
            for name in (*SIM_LAYERS, "recipe"):
                if name in p["ev"]:
                    layers[name] = max(layers.get(name, 0.0), p["ev"][name]["c"])
            if "recipe" in p["ev"]:
                slot.setdefault("recipes", set()).add(p["ev"]["recipe"]["recipe"])
            if "dhash" in p["ev"]:
                layers["dhash_bits"] = min(layers.get("dhash_bits", 64), p["ev"]["dhash"])
        c = best["c"] if best else 0.5
        results.append({
            "stamp_id": sid,
            "owner_id": stamps[sid]["owner_id"],
            "status": stamps[sid]["status"],
            "created": stamps[sid]["created"],
            "band": band,
            "score": _score(band, c),
            "evidence": {
                "query_files": len(qfiles),
                "query_idx": sorted({p["q"] for p in pairs})[:MAX_QUERY_FILES],
                "files_matched": len({p["q"] for p in pairs}),
                "exact_files": len({p["q"] for p in pairs if p["ev"].get("exact") and not p["ev"].get("shared")}),
                "exact_idx": sorted({p["q"] for p in pairs if p["ev"].get("exact")})[:MAX_QUERY_FILES],
                "shared_exact_files": len({p["q"] for p in pairs if p["ev"].get("shared")}),
                "stamp_files_matched": len({p["file"] for p in pairs}),
                "layers": layers,
                "marker": slot["marker"],
                "manifest": slot["manifest"],
                **({"recipes": sorted(slot["recipes"])} if slot.get("recipes") else {}),
            },
        })
    results.sort(key=lambda r: (-RANK[r["band"]], -r["score"], r["created"]))
    return results
