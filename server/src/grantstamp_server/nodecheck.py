# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 The Grantstamp Authors
"""Check a file against the check map served by untrusted hosts, and verify every byte.

1. The log: its checkpoint must carry the pinned key and enough fresh witness cosignatures. The newest
   map.generation entry in it says which generation is current and commits to its notice.
2. The notice, the JSON files and the tree must match that entry, byte for byte.
3. Tokens for the file's features come from the registry's token service (rate-limited per feature),
   blinded, with the rest of each feature's output, which opens the entry filed under its token.
4. For each token, the host serves the entry bundle where it would be. The bundle must hash up to the
   notice's root, and its leaves must be sorted, so a missing token is proven absent, not just unseen.
5. The entries found open, and with them the records of the files the check holds enough of, and of
   their stamps (grantstamp.sealmap). The registry's own matching code then runs here, on those records
   and the hits in them, so bands are graded the same way the registry grades them.

A host can refuse or be slow (try another). It cannot invent, change, hide or replay a match.

Not covered by the map, by design: image hashes, owners' own fingerprint procedures, publisher
signatures and licence tokens. A check that needs them should go to the registry.
"""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

from grantstamp import note, sealmap
from grantstamp.checkmap import MapError, Opened, ask_tokens, features, open_entries, open_map
from grantstamp.mirror import LogError, Source, last_seen, open_log, remember
from grantstamp.policy import evaluate
from grantstamp.util import hex_to_u64, u64_to_i64

from .db import Database
from .matching import MIN_EXACT_BYTES, RANK, SIM_LAYERS, THRESHOLDS, QueryError, match, parse_query
from .store import LAYER_IDS, Store

STRICT = {"deny": 3, "ask": 2, "allow": 1, "none": 0}
__all__ = ["MapError", "check"]

def _local_store(opened: Opened, feats: dict[str, list[str]], toks: dict[str, list[str]]) -> Store:
    """An in-memory registry holding only what this check opened: the records of the files it holds enough of,
    their stamps, and the hits it found in those files. A file that did not open had too few hits to grade."""
    store = Store(Database("sqlite:///:memory:"))
    db = store.db
    exact_by_handle: dict[int, str] = {}
    for sha, t in zip(feats["exact"], toks["exact"]):
        for h in opened.holders.get(t, []):
            if h in opened.files:
                exact_by_handle[h] = sha
    feat_rows = []
    for layer in SIM_LAYERS:
        for value, t in zip(feats[layer], toks[layer]):
            for h in opened.holders.get(t, []):
                if h in opened.files:
                    feat_rows.append((LAYER_IDS[layer], u64_to_i64(hex_to_u64(value)), h + 1))
    now = int(time.time())
    for st in opened.stamps.values():
        db.execute("INSERT INTO stamps (id, owner_id, title, version, policy, status, created, updated, exclusive, listed) "
                   "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (st["name"], st["owner"], st.get("title") or "", st.get("version"), json.dumps(st.get("policy") or {}),
                    st.get("status"), st.get("created"), now, 1 if st.get("exclusive") else 0, 1 if st.get("listed") else 0))
    for h, f in sorted(opened.files.items()):
        st = opened.stamps[f["stamp"]]
        # a size the exact rule lets through: the map has an exact entry only for a file of at least that size
        db.execute("INSERT INTO files (id, stamp_id, owner_id, path, size, sha256, chunks_s, chunks_k, strings_s, strings_k, "
                   f"winnow_s, winnow_k, symbols_s, symbols_k) VALUES (?, ?, ?, '', {MIN_EXACT_BYTES}, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (h + 1, st["name"], st["owner"], exact_by_handle.get(h, f"not-matched-{h}"),
                    *[f["layers"][n][i] for n in SIM_LAYERS for i in (0, 1)]))
    if feat_rows:
        db.executemany("INSERT INTO feats (layer, h, file_id) VALUES (?, ?, ?)", feat_rows)
    return store


def _markers_found(e: Any, found: set[str]) -> Any:
    """A file entry with only the markers whose stamps the map found by them. Matching takes a marker for a stamp's
    id. An unlisted stamp opened by its features is named by an alias here, which no marker may borrow."""
    if not isinstance(e, dict):
        return e
    hint = e.get("manifest_hint")
    marks = e.get("markers")
    return {**e, "markers": [m for m in marks if isinstance(m, str) and m in found] if isinstance(marks, list) else [],
            "manifest_hint": hint if isinstance(hint, dict) and hint.get("stamp") in found else None}


def check(bundle: dict[str, Any], use: str, *, registry: str, log: Source, hosts: Source, policy: note.Policy,
          purpose: str | None = None, max_age: int | None = 7200, http: httpx.Client | None = None,
          now: int | None = None, use_last_seen: bool = True, tokens: dict[Any, dict[str, Any]] | None = None
          ) -> dict[str, Any]:
    """Answer a check from one host's copy of the log and the check map, trusting nothing it serves.

    Rollback: the host's log must extend the newest checkpoint this computer accepted before.
    Freshness: the registry's token answer names its current map. The host must serve that map, or one
    made within max_age seconds. With witnesses in the policy, the checkpoint must also have been
    cosigned within max_age seconds. tokens caches token answers by epoch and key, across hosts. When the
    map's notice names its token key (0.7), the features go to the token service blinded, and every answer must
    prove that this key made it.
    """
    http = http or log.http
    now = int(time.time()) if now is None else now
    origin = policy.logs[0].name if policy.logs else ""
    last = last_seen(origin, policy) if use_last_seen else None
    witnessed = policy.quorum != "none"
    opened = open_log(log, policy, max_age=max_age if witnessed else None, last=last, now=now)
    view = open_map(opened, hosts, now=now)
    if view.notice["shares"] != sealmap.thresholds(THRESHOLDS):   # else a record could stay shut on a real match
        raise MapError("the map's thresholds are not the ones this grantstamp grades with: update one of the two")
    try:
        qfiles = parse_query(bundle)   # the markers matching itself would read, read the same way
    except QueryError as exc:
        raise MapError(f"the bundle cannot be checked: {exc}") from None
    named_stamps = {m for q in qfiles for m in q.markers} | {q.manifest_stamp for q in qfiles if q.manifest_stamp}
    marks = {sealmap.marker_value(m).hex(): m for m in sorted(named_stamps)}
    feats = features(bundle)
    feats["exact"] = sorted(set(feats["exact"]) | set(marks))   # asked for with the file hashes, unseen
    tokens = {} if tokens is None else tokens
    epoch = int(view.notice["epoch"])
    named = (view.notice.get("tokens") or {}).get("key") if isinstance(view.notice.get("tokens"), dict) else None
    try:
        token_key = bytes.fromhex(named) if isinstance(named, str) else None
    except ValueError:
        raise MapError("the map's notice names a token key that is not one") from None
    if (epoch, named) not in tokens:
        tokens[(epoch, named)] = ask_tokens(registry, epoch, feats, http, token_key=token_key)
    answer = tokens[(epoch, named)]
    if answer.get("key_id") != view.notice.get("key_id"):
        raise MapError("the host's map was made with a token key the registry no longer uses (it was rotated)")
    current = answer.get("generation")
    if isinstance(current, int) and view.generation < current and max_age is not None \
            and int(view.notice.get("made", 0)) < now - max_age:
        raise MapError(f"the host serves map {view.generation}, made more than {max_age} seconds ago, "
                       f"and the registry is at map {current}")
    if use_last_seen:
        remember(opened)
    toks = answer["tokens"]
    outs = answer.get("outputs")
    if not isinstance(outs, dict) or any(len(outs.get(layer) or []) != len(toks[layer]) for layer in toks):
        raise MapError("the token service's answer does not hold what opens the map's entries")
    layer_of = {t: layer for layer, ts in toks.items() for t in ts}
    output_of = {t: bytes.fromhex(o) for layer in toks for t, o in zip(toks[layer], outs[layer])}
    marker_toks = {t for value, t in zip(feats["exact"], toks["exact"]) if value in marks}
    found = view.lookup(set(layer_of))
    sealed = open_entries(view, found, output_of, layer_of, marker_toks)
    exact_feats = [v for v in feats["exact"] if v not in marks]
    exact_toks = [t for v, t in zip(feats["exact"], toks["exact"]) if v not in marks]
    store = _local_store(sealed, {**feats, "exact": exact_feats}, {**toks, "exact": exact_toks})
    found_by_marker = {sealed.stamps[sh]["name"] for sh in sealed.markers.values() if sh in sealed.stamps}
    graded = {**bundle, "files": [_markers_found(e, found_by_marker) for e in bundle.get("files", [])]}
    results = match(store, graded, common_owners=int(view.notice["common_owners"]))
    by_name = {st["name"]: st for st in sealed.stamps.values()}
    matches = []
    for r in results:
        if RANK[r["band"]] < RANK["medium"]:   # as the registry answers anyone who does not sign: no weak matches
            continue
        s = by_name[r["stamp_id"]]
        if RANK[r["band"]] >= RANK["medium"]:
            decision = evaluate(s["policy"], use, purpose=purpose)
            if s.get("case") == "under_review" and decision["action"] == "deny":
                decision = {**decision, "action": "ask", "via": "case", "owner_action": "deny"}
            elif r["band"] == "medium" and decision["action"] == "deny":
                decision = {**decision, "action": "ask", "via": "evidence", "owner_action": "deny"}
        else:
            decision = {"action": "none", "via": "evidence", "use": use}
        matches.append({"band": r["band"], "decision": decision,
                        "stamp": {"id": r["stamp_id"], "title": s.get("title"), "version": s.get("version"),
                                  "listed": s.get("listed", False), "status": s.get("status"), "case": s.get("case")},
                        "owner": {"id": s["owner"], "verified": bool(s.get("owner_verified")),
                                  "identity": s.get("owner_identity")},
                        "evidence": {"files_matched": r["evidence"]["files_matched"],
                                     "query_files": r["evidence"]["query_files"],
                                     "query_idx": r["evidence"].get("query_idx", []),
                                     "exact_idx": r["evidence"].get("exact_idx", [])}})
    order = {r["stamp_id"]: (r["score"], r["created"]) for r in results}   # the registry's own order
    matches.sort(key=lambda m: (-RANK[m["band"]], not m["owner"]["verified"], -order[m["stamp"]["id"]][0],
                                order[m["stamp"]["id"]][1]))
    strong = [(i, m) for i, m in enumerate(matches) if RANK[m["band"]] >= RANK["medium"]]
    top = max(strong, key=lambda x: (STRICT[x[1]["decision"]["action"]], RANK[x[1]["band"]], -x[0]))[1] if strong \
        else (matches[0] if matches else None)
    return {
        "via": "check map", "generation": view.generation, "log_size": opened.checkpoint.size,
        "map_made": view.notice.get("made"), "registry_generation": current,
        "cosigned_by": sorted(opened.verified.cosigned),
        "verdict": {"decision": top["decision"]["action"] if top else "no-claim",
                    "band": top["band"] if top else "none",
                    "stamp": top["stamp"]["id"] if top else None},
        "matches": matches,
        "not_covered": ["image hashes", "owners' own fingerprint procedures", "publisher signatures", "licence tokens"],
    }


def _from_token_service(exc: BaseException) -> bool:
    """Whether the registry's token service refused the call (rate limited, busy): by the error's own request,
    whichever HTTP library made it."""
    if type(exc).__name__ != "HTTPStatusError":
        return False
    try:
        return str(exc.request.url).split("?")[0].endswith("/v1/tokens")   # type: ignore[attr-defined]
    except (AttributeError, RuntimeError):
        return False


def check_any(bundle: dict[str, Any], use: str, *, registry: str, candidates: list[tuple[Source, Source]],
              policy: note.Policy, **kw: Any) -> dict[str, Any]:
    """Try each (log, map) host in turn until one gives an answer that passes every check. A host that
    fails a check, lacks a file or cannot be reached is skipped, and the reason is reported with the answer."""
    tokens: dict[Any, dict[str, Any]] = {}
    skipped: list[str] = []
    for log, hosts in candidates:
        try:
            res = check(bundle, use, registry=registry, log=log, hosts=hosts, policy=policy, tokens=tokens, **kw)
        except Exception as exc:  # noqa: BLE001  (a host can fail in any way, and the next one may not)
            if _from_token_service(exc):
                raise   # the registry's token service, the same whatever host serves the map
            skipped.append(f"{hosts.where[0] if hosts.where else '?'}: {type(exc).__name__}: {exc}"[:300])
            continue
        res["host"] = hosts.where[0] if hosts.where else None
        res["skipped"] = skipped
        return res
    raise MapError("no host gave an answer that passes every check: " + " | ".join(skipped))


def check_registries(bundle: dict[str, Any], use: str, regs: list[Any], *, purpose: str | None = None,
                     allow_partial: bool = False, max_age: int | None = 7200, skipped: list[str] = (),
                     http: httpx.Client | dict[str, httpx.Client] | None = None) -> dict[str, Any]:
    """A check against every registry on the list, each read through its map from hosts (0.7, Section 2).

    regs: grantstamp.registries.Registry entries, those the list names and those that closed in good standing.
    skipped: registries the list retired, or that closed and are past their last day: never read, and named in
    every answer. A match at a registry that closed leads to "ask", never "deny" or "allow". A registry that does
    not answer, however it fails, counts as not answering, never as clear: the check cannot allow, unless
    allow_partial. Within one registry its own rules apply, as in a check of that registry alone. Across
    registries the most restrictive decision applies. When strong matches at two or more registries hold the
    same checked files, which upload came first cannot be shown yet (order proofs come later in 0.7), so a match
    there that would deny asks instead, and the answer names every owner. A check that reaches no registry at
    all cannot allow either.

    http: one client for all, or one for each registry's address (tests)."""
    per: list[dict[str, Any]] = []
    for r in regs:
        client = http.get(r.url) if isinstance(http, dict) else http
        candidates = [(Source(h, http=client), Source(h, http=client)) for h in r.mirrors]
        candidates.append((Source(r.url + "/log", http=client), Source(r.url, http=client)))
        entry: dict[str, Any] = {"registry": r.url, "operator": r.operator, "closed": r.retired == "closed"}
        try:
            entry["answer"] = check_any(bundle, use, registry=r.url, candidates=candidates, policy=r.policy(),
                                        purpose=purpose, max_age=max_age, http=client)
        except Exception as exc:  # noqa: BLE001  (however one registry fails, the others still count)
            entry["error"] = f"{type(exc).__name__}: {exc}"[:400]
        per.append(entry)
    answered = [p for p in per if "answer" in p]
    missing = [p["registry"] for p in per if "error" in p]

    def strong(p: dict[str, Any]) -> list[dict[str, Any]]:
        return [m for m in p["answer"]["matches"] if RANK[m["band"]] >= RANK["medium"]]

    def files(m: dict[str, Any]) -> set[int]:
        return set(m["evidence"].get("query_idx") or [])

    unordered: set[str] = set()   # registries holding a strong match on files a strong match elsewhere holds too
    decided: list[tuple[str, dict[str, Any]]] = []
    for p in answered:
        others = set().union(*(files(m) for q in answered if q is not p for m in strong(q)))
        best = None
        for m in strong(p):
            d = m["decision"]["action"]
            if p["closed"]:
                d = "ask"                                   # a registry that closed: a match there asks
            elif files(m) & others:
                unordered.add(p["registry"])
                if d == "deny":
                    d = "ask"                               # who came first cannot be shown yet
            best = d if best is None or STRICT[d] > STRICT[best] else best
        if best is not None:
            decided.append((best, p))
    decision = max((d for d, _ in decided), key=lambda d: STRICT[d], default="no-claim")
    reasons = []
    if len(unordered) >= 2:
        reasons.append("strong matches on the same files at " + ", ".join(sorted(unordered))
                       + ", and which came first cannot be shown yet")
    if any(p["closed"] for _, p in decided):
        reasons.append("a match at a registry that closed")
    if not regs and STRICT.get(decision, 0) < STRICT["ask"]:
        decision = "ask"
        reasons.append("no registry to check: the list names none, or all were dropped")
    if missing and not allow_partial and STRICT.get(decision, 0) < STRICT["ask"]:
        decision = "ask"
        reasons.append("no answer from " + ", ".join(missing))
    # A map holds no image hashes. So an image that no registry matched byte for byte, such as a photo saved again,
    # could still be someone's, and only the user's own registry could check it: it asks.
    qfiles = bundle.get("files") or []
    images = {i for i, e in enumerate(qfiles) if isinstance(e, dict) and e.get("dhash")}
    exact = {i for p in answered for m in p["answer"]["matches"] for i in m["evidence"].get("exact_idx", [])}
    unchecked = sorted(images - exact)
    if unchecked and STRICT.get(decision, 0) < STRICT["ask"]:
        decision = "ask"
        reasons.append(f"{len(unchecked)} image files that no map can check: only your own registry checks images")
    owners = sorted({(p["registry"], m["owner"]["id"]) for _, p in decided for m in strong(p)})
    covered = {tuple(p["answer"].get("not_covered") or ()) for p in answered}
    return {"via": "check maps of every registry", "decision": decision, "reasons": reasons,
            "owners": [{"registry": reg, "owner": oid} for reg, oid in owners],
            "missing": missing, "partial": bool(missing) and allow_partial, "skipped": list(skipped),
            "images_unchecked": [qfiles[i].get("path") or i for i in unchecked],
            "not_covered": sorted({x for c in covered for x in c}), "registries": per}
