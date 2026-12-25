# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""The registry's matcher as it was through 0.7.6, which grades one pair of files at a time, with the rules
added since, such as the one for flat images. Kept as the reference for tests: grantstamp_server.matching.match()
grades pairs with arrays, a group of checked files at a time, and must give the same answer, element for element,
the order of each stamp's layers included (0.7.7, 0.7.8). It reads the module's tunables at call time, as match()
does, so a test that changes one changes it for both."""

from __future__ import annotations

import json
import math
from collections import defaultdict
from typing import Any

from grantstamp.fingerprint.image import bands as dhash_bands, hamming
from grantstamp.fingerprint.sampling import keep
from grantstamp.util import i64_to_u64, u64_to_i64
from grantstamp_server import matching as M
from grantstamp_server.matching import (
    HOLDING, PROSE_KINDS, RANK, SIM_LAYERS, _score, first_holders, informative, parse_query,
)
from grantstamp_server.store import LAYER_COLUMNS, LAYER_IDS, Store


# Rules the server's matcher now applies to arrays, one pair or one feature at a time as they were through 0.7.6
def held_and_more(fids: Any, status: Any, statuses: tuple[str, ...], owner_of: dict[int, str], common_owners: int,
                  cond_of: dict[int, str | None]) -> list[int]:
    """first_holders() among the files of stamps that hold fingerprints (HOLDING), as every check counts them,
    then of those the files whose stamp has one of ``statuses``, and besides them the files of stamps asked for
    that hold nothing, such as suspended ones: at most MAX_HOLDERS of them, and in no one's place. Otherwise two
    suspended stamps would take both places in a conflict check, and hide the live stamp behind them."""
    holding = [f for f in fids if status(f) in HOLDING]
    kept = [f for f in first_holders(holding, owner_of, common_owners, cond_of) if status(f) in statuses]
    more = sorted({f for f in fids if status(f) in statuses and status(f) not in HOLDING})[:M.MAX_HOLDERS]
    return kept + more


def _lower(hits: int, p: float) -> float:
    """A count kept at the rate p, less PROSE_MARGIN standard deviations of it (binomial), at least 0."""
    return max(0.0, hits - M.PROSE_MARGIN * math.sqrt(hits * (1 - p)))


def _prose_short(hits: int) -> bool:
    """Whether a prose match rests on too little for the registered side to count in full (see PROSE_MIN_REF). hits
    are counted at the rate compared. They are not scaled up by that rate: a registrant who knows which features it
    keeps could choose a passage that the scaled count lifts over the line."""
    return hits < M.PROSE_MIN_REF


def _layer_band(layer: str, hits: int, c: float) -> str:
    for band in ("high", "medium", "low"):
        min_hits, min_c = M.THRESHOLDS[layer][band]
        if hits >= min_hits and c >= min_c:
            return band
    return "none"


def _corroborated(ev: dict[str, Any]) -> bool:
    """Strings or chunks agree on this pair, so winnow may count in plain text (0.7.4)."""
    return any(name in ev and ev[name]["hits"] >= hits and ev[name]["c"] >= c
               for name, (hits, c) in M.CORROBORATE.items())


def match_pairwise(store: Store, bundle: dict[str, Any], *, common_owners: int = 3,
          exclude_owner: str | None = None, statuses: tuple[str, ...] = ("active", "conflict"),
          without: tuple[str, ...] = (), copies: bool = False, alone: Any = None) -> list[dict[str, Any]]:
    """``without`` names layers whose evidence the search leaves out, while the files still count as carrying
    them. The search for conflicts at registration leaves prose out so, and still leaves winnow out of a plain-text
    pair whose files both carry prose, as a check does (0.7.5, eighteenth review)."""
    db = store.db
    qfiles = parse_query(bundle, presence=without)
    for q in qfiles:   # features as Python's own numbers, as match() read them through 0.7.7
        q.layers = {name: (s, hs.tolist()) for name, (s, hs) in q.layers.items()}
        q.recipes = {rid: (s, hs.tolist()) for rid, (s, hs) in q.recipes.items()}
    if not qfiles:
        return []

    # ------------------------------------------------------------ exact
    shas = sorted({q.sha256 for q in qfiles if q.size >= M.MIN_EXACT_BYTES})
    # the registered file must be large enough too, by its own word, as in the check map: one claimed as small
    # matches nothing exactly, and counts toward no one's commonness. A third-party file holds nothing (0.7.2).
    exact_rows = db.in_batches("SELECT id, stamp_id, owner_id, sha256, origin, cond_key FROM files WHERE size >= ? AND "
                               "COALESCE(third_party, 0) = 0 AND sha256 IN ({IN})", shas, prefix=[M.MIN_EXACT_BYTES])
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

    # ------------------------------------------------------------ feature lookups
    hits_by_layer: dict[str, dict[int, list[int]]] = {}
    candidate_fids: set[int] = {r["id"] for r in exact_rows}
    for name in SIM_LAYERS:
        all_h = sorted({h for q in qfiles for h in q.layers.get(name, (0, []))[1]}) if name not in without else []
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
                f"SELECT id, stamp_id, owner_id, {LAYER_COLUMNS}, dhash, recipes, origin, cond_key, sha256, "
                "dispute_key FROM files WHERE COALESCE(third_party, 0) = 0 AND id IN ({IN})", sorted(candidate_fids)):
            meta[int(r["id"])] = r
    stamp_ids = {m["stamp_id"] for m in meta.values()} | marker_stamps
    stamps: dict[str, dict[str, Any]] = {}
    live_stamps: set[str] = set()
    status_by_stamp: dict[str, str] = {}
    if stamp_ids:
        for r in db.in_batches("SELECT id, owner_id, status, created, seq FROM stamps WHERE id IN ({IN})",
                               sorted(stamp_ids)):
            status_by_stamp[r["id"]] = r["status"]
            if r["status"] in statuses:
                live_stamps.add(r["id"])
                if r["owner_id"] != exclude_owner:
                    stamps[r["id"]] = r

    # a feature counts for the files of the first owners to hold it here, as an exact hash does and as the check
    # map names them: later holders never take it from earlier ones (0.7.2)
    for name, m in hits_by_layer.items():
        for h in list(m):
            held = [f for f in m[h] if f in meta]
            m[h] = held_and_more(held, lambda f: status_by_stamp.get(meta[f]["stamp_id"]), statuses,
                                 {f: meta[f]["owner_id"] for f in held}, common_owners,
                                 {f: meta[f]["cond_key"] for f in held})
            if not m[h]:
                del m[h]

    # ------------------------------------------------------------ per query file evidence
    # evidence[(q.idx, fid)] = dict
    evidence: dict[tuple[int, int], dict[str, Any]] = defaultdict(dict)
    prosed = {q.idx for q in qfiles if q.kind in PROSE_KINDS and "prose" in q.layers}
    for q in qfiles:
        for r in (by_sha.get(q.sha256, []) if q.size >= M.MIN_EXACT_BYTES else []):
            ev = evidence[(q.idx, int(r["id"]))]
            ev["exact"] = True
            if r.get("origin"):   # an arbiter confirmed that this exact file comes from the stamp's owner (0.7.2)
                ev["confirmed"] = True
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
                short = name == "prose" and _prose_short(hits)
                if short and sf > sq:
                    # the registered side set the rate, and little was found: the few features it kept may be lucky
                    # ones, which would raise the checked file's share too (sixth review). Only the part found is
                    # taken low, so a checked file that is all the passage keeps its share (seventh review). Large
                    # finds keep theirs.
                    low = _lower(hits, 2.0 ** (sq - s))
                    c_q = low / (low + qn - hits) if low > 0 else 0.0
                c = max(c_q, min(c_r, M.PROSE_SHORT_C) if short else c_r)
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
                if fm and fm.get("dhash") and informative(fm["dhash"]) and fm["stamp_id"] in stamps:
                    d = hamming(q.dhash, fm["dhash"])
                    if d <= 10:
                        evidence[(q.idx, f)]["dhash"] = d

    # ------------------------------------------------------------ grade per pair, aggregate per stamp
    per_stamp: dict[str, dict[str, Any]] = {}

    def stamp_slot(sid: str) -> dict[str, Any]:
        if sid not in per_stamp:
            per_stamp[sid] = {"pairs": [], "marker": False, "manifest": False}
        return per_stamp[sid]

    signer_of = {q.idx: q.signer for q in qfiles}
    plain = {q.idx for q in qfiles if q.kind in PROSE_KINDS}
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
    for (qi, f), ev in evidence.items():
        fm = meta.get(f)
        if not fm or fm["stamp_id"] not in stamps:
            continue
        band, best_c = "none", 0.0
        other = "none"   # the band without prose
        if ev.get("exact"):
            band, best_c, other = "exact", 1.0, "exact"
        for name in (*SIM_LAYERS, "recipe"):
            if name in ev:
                b = _layer_band(name, ev[name]["hits"], ev[name]["c"])
                if name == "winnow" and qi in plain and not _corroborated(ev):
                    if qi in prosed and int(fm["prose_k"] or 0) > 0:
                        del ev["winnow"]   # both carry prose, which speaks for plain text (0.7.5)
                        continue
                    if RANK[b] > RANK["low"]:
                        b = "low"   # winnow alone, in plain text (PROSE_KINDS)
                if name != "prose" and RANK[b] > RANK[other]:
                    other = b
                if RANK[b] > RANK[band] or (b == band and ev[name]["c"] > best_c and band != "exact"):
                    band, best_c = b, ev[name]["c"]
        if "dhash" in ev:
            b = "high" if ev["dhash"] <= 4 else "medium"
            if RANK[b] > RANK[other]:
                other = b
            if RANK[b] > RANK[band]:
                band, best_c = b, 1 - ev["dhash"] / 64
        if band == "none":
            continue
        if fm.get("cond_key"):
            if signer_of.get(qi) != fm["cond_key"]:
                continue   # a claim that counts only for copies signed with its owner's key, and this one is not
        elif RANK[band] >= RANK["medium"]:
            # a check map names the key that disputes a file, its holder's standing checked when the map was made
            named = {(None, fm["dispute_key"])} if fm.get("dispute_key") else set()
            for o, k in twins.get(fm["sha256"], set()) | named:
                if o == fm["owner_id"] or signer_of.get(qi) == k:
                    continue   # the owner's own, or a copy the key signed: its holder's stamp decides that one
                if ev.get("exact") and qi in signer_read:
                    continue   # the very bytes, and the caller's client read them: they carry no such signature
                disputes[(fm["stamp_id"], qi)].add((o, k))
        stamp_slot(fm["stamp_id"])["pairs"].append({"q": qi, "file": f, "band": band, "c": best_c, "ev": ev,
                                                    "support": RANK[other] >= RANK["medium"]})

    for q in qfiles:
        for m in q.markers:
            if m in stamps:
                stamp_slot(m)["marker"] = True
        if q.manifest_stamp and q.manifest_stamp in stamps:
            stamp_slot(q.manifest_stamp)["manifest"] = True

    sha_of = {q.idx: q.sha256 for q in qfiles}
    results = []
    for sid, slot in per_stamp.items():
        pairs = slot["pairs"]
        band = "none"
        best = None
        for p in pairs:
            if RANK[p["band"]] > RANK[band] or (best and p["band"] == band and p["c"] > best["c"]):
                band, best = p["band"], p
        strong_q = {p["q"] for p in pairs if RANK[p["band"]] >= RANK["medium"]}
        # Several independent files at medium corroborate. Copies of one file are one piece of evidence, and a file
        # at medium through prose alone corroborates nothing: stock text that a project's files all carry, or data
        # written as words, gave unrelated projects many such files (fourteenth review).
        support = {p["q"] for p in pairs if p["support"]}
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
            "seq": int(stamps[sid]["seq"] or 0),   # the entry that registered it: known on every path, unlike an id
            "band": band,
            "score": _score(band, c),
            "evidence": {
                "query_files": len(qfiles),
                "query_idx": sorted({p["q"] for p in pairs})[:M.MAX_QUERY_FILES],
                # the files that match at medium or above: the ones whose signatures speak for origin (0.7.2)
                "strong_idx": sorted(strong_q)[:M.MAX_QUERY_FILES],
                # the files that corroborate: at medium or above without prose
                "support_idx": sorted(support)[:M.MAX_QUERY_FILES],
                "files_matched": len({p["q"] for p in pairs}),
                "exact_files": len({p["q"] for p in pairs if p["ev"].get("exact")}),
                "exact_idx": sorted({p["q"] for p in pairs if p["ev"].get("exact")})[:M.MAX_QUERY_FILES],
                # exact copies of files whose origin an arbiter confirmed for this stamp (0.7.2)
                "confirmed_idx": sorted({p["q"] for p in pairs if p["ev"].get("confirmed")})[:M.MAX_QUERY_FILES],
                "stamp_files_matched": len({p["file"] for p in pairs}),
                "layers": layers,
                "marker": slot["marker"],
                "manifest": slot["manifest"],
                **({"recipes": sorted(slot["recipes"])} if slot.get("recipes") else {}),
                **({"copy_idx": sorted({p["q"] for p in pairs if p["ev"].get("exact")})[:M.MAX_QUERY_FILES],
                    "high_idx": sorted({p["q"] for p in pairs if RANK[p["band"]] >= RANK["high"]})[:M.MAX_QUERY_FILES]}
                   if copies else {}),
            },
            # whether a strong file is in dispute: through 0.7.7 matching gave the owners and keys of the signed-only
            # files that dispute each, and its caller counted a dispute only while that owner held the key alone
            "contested": alone is not None and any(o is None or k in alone({o}).get(o, ()) for q in strong_q
                                                   for o, k in disputes.get((sid, q), ())),
        })
    results.sort(key=lambda r: (-RANK[r["band"]], -r["score"], r["created"], r["seq"], r["stamp_id"]))   # the same every time
    return results
