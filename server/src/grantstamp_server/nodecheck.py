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

Origin is covered (0.7.2): each stamp's record lists the code-signing keys its owner proved that give origin, and
each file's record says whether an arbiter confirmed its origin. The check applies the registry's rules to the
keys it reads in the signatures on its own files. A map of an older format lists no keys, so it shows no origin.

Not covered by the map, by design: image hashes, owners' own fingerprint procedures and licence tokens. Those go
to the user's own registry, and only those (check_registries).
"""

from __future__ import annotations

import json
import re
import secrets
import time
from typing import Any, Callable, Sequence

import httpx

from grantstamp import note, orderproof, sealmap
from grantstamp.checkmap import (MapError, Opened, ask_tokens, features, logged_commitment, matched_features, open_entries,
                                 open_leaves, open_map)
from grantstamp.mirror import Source, last_seen, open_log, remember
from grantstamp.publisher import is_key
from grantstamp.util import hex_to_u64, u64_to_i64

from . import rules
from .db import Database
from .matching import (MAX_QUERY_FILES, MIN_EXACT_BYTES, RANK, SIM_LAYERS, THRESHOLDS, QueryError, as_lists, informative,
                       match, parse_query)
from .store import LAYER_COLUMNS, LAYER_IDS, Store

STRICT = {"deny": 3, "ask": 2, "allow": 1, "none": 0}
__all__ = ["MapError", "check"]

def _local_store(opened: Opened, feats: dict[str, list[str]], toks: dict[str, list[str]]) -> Store:
    """An in-memory registry holding only what this check opened: the records of the files it holds enough of,
    their stamps, and the hits it found in those files. A file that did not open had too few hits to grade. The
    map's entries name only the files each feature counts for, so the files here are those already (0.7.2)."""
    store = Store(Database("sqlite:///:memory:"))
    db = store.db
    exact_by_handle: dict[int, str] = {}
    for sha, t in zip(feats["exact"], toks["exact"]):
        for h in opened.holders.get(t, []):
            if h in opened.files:
                exact_by_handle[h] = sha
    feat_rows = []
    for layer in SIM_LAYERS:   # a map of an older format holds fewer layers: the check asked for those only
        for value, t in zip(feats.get(layer, []), toks.get(layer, [])):
            for h in opened.holders.get(t, []):
                if h in opened.files:
                    feat_rows.append((LAYER_IDS[layer], u64_to_i64(hex_to_u64(value)), h + 1))
    now = int(time.time())
    for st in opened.stamps.values():
        db.execute("INSERT INTO stamps (id, owner_id, title, version, policy, status, created, updated, exclusive, listed, "
                   "seq) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (st["name"], st["owner"], st.get("title") or "", st.get("version"), json.dumps(st.get("policy") or {}),
                    st.get("status"), st.get("created"), now, 1 if st.get("exclusive") else 0, 1 if st.get("listed") else 0,
                    int(st.get("seq") or 0)))
    for h, f in sorted(opened.files.items()):
        st = opened.stamps[f["stamp"]]
        # a size the exact rule lets through: the map has an exact entry only for a file of at least that size
        db.execute(f"INSERT INTO files (id, stamp_id, owner_id, path, size, sha256, {LAYER_COLUMNS}, third_party, "
                   "origin, cond_key, dispute_key) "
                   f"VALUES (?, ?, ?, '', {MIN_EXACT_BYTES}, ?, " + "?, " * (2 * len(SIM_LAYERS)) + "0, ?, ?, ?)",
                   (h + 1, st["name"], st["owner"], exact_by_handle.get(h, f"not-matched-{h}"),
                    *[f["layers"].get(n, (0, 0))[i] for n in SIM_LAYERS for i in (0, 1)],
                    "map" if f.get("confirmed") else None, f.get("signed_only"), f.get("disputed")))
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
          now: int | None = None, use_last_seen: bool = True, tokens: dict[Any, dict[str, Any]] | None = None,
          licences: Callable[[str, str, bool], set[str]] | None = None, openings: Source | None = None,
          keep: dict[str, Any] | None = None) -> dict[str, Any]:
    """Answer a check from one host's copy of the log and the check map, trusting nothing it serves.

    Rollback: the host's log must extend the newest checkpoint this computer accepted before.
    Freshness: the registry's token answer names its current map. The host must serve that map, or one
    made within max_age seconds. With witnesses in the policy, the checkpoint must also have been
    cosigned within max_age seconds. tokens caches token answers by epoch and key, across hosts. When the
    map's notice names its token key (0.7), the features go to the token service blinded, and every answer must
    prove that this key made it. licences(stamp, owner, listed) gives the uses that the caller's licences unlock
    for a strong match, checked at the registry that holds the stamp: only the user's own registry has one (0.7).
    openings: places that copy the log's public payloads, such as mirrors. With them, the answer also opens the
    leaves the check matched in each file whose record opened, under the commitment its upload logged: what an
    order proof needs (0.7, Sections 3 and 4). keep: given, it gets the log as this answer read it, under
    "opened", for an order proof to read further.
    """
    http = http or log.http
    now = int(time.time()) if now is None else now
    origin = policy.logs[0].name if policy.logs else ""
    last = last_seen(origin, policy) if use_last_seen else None
    witnessed = policy.quorum != "none"
    # kept as read: an order proof reads this log further, and finds here every bundle this answer read, so a
    # place that answered cannot withhold one afterwards
    opened = orderproof.OnceLog.of(open_log(log, policy, max_age=max_age if witnessed else None, last=last, now=now))
    view = open_map(opened, hosts, now=now)
    held = sealmap.layers_of(view.notice["format"])   # the layers this map holds: older formats hold fewer (0.7.5)
    if view.notice["shares"] != sealmap.thresholds(THRESHOLDS, view.notice["format"]):   # else a record could stay shut on a real match
        raise MapError("the map's thresholds are not the ones this grantstamp grades with: update one of the two")
    try:
        qfiles = parse_query(bundle)   # the markers matching itself would read, read the same way
    except QueryError as exc:
        raise MapError(f"the bundle cannot be checked: {exc}") from None
    qlist = bundle.get("files") or []
    named_stamps = {m for q in qfiles for m in q.markers} | {q.manifest_stamp for q in qfiles if q.manifest_stamp}
    marks = {sealmap.marker_value(m).hex(): m for m in sorted(named_stamps)}
    feats = {layer: v for layer, v in features(bundle).items() if layer == "exact" or layer in held}
    feats["exact"] = sorted(set(feats["exact"]) | set(marks))   # asked for with the file hashes, unseen
    tokens = {} if tokens is None else tokens
    epoch = int(view.notice["epoch"])
    named = (view.notice.get("tokens") or {}).get("key") if isinstance(view.notice.get("tokens"), dict) else None
    try:
        token_key = bytes.fromhex(named) if isinstance(named, str) else None
    except ValueError:
        raise MapError("the map's notice names a token key that is not one") from None
    # an answer serves only maps that hold the same layers: a map of an older format is asked for fewer (0.7.5)
    asked = (epoch, named, tuple(sorted(feats)))
    if asked not in tokens:
        tokens[asked] = ask_tokens(registry, epoch, feats, http, token_key=token_key)
    answer = tokens[asked]
    if not isinstance(answer.get("tokens"), dict) or any(layer not in answer["tokens"] for layer in feats):
        raise MapError("the token answer lacks layers this map holds")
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
    try:
        results = [{**r, "evidence": as_lists(r["evidence"])}
                   for r in match(store, graded, common_owners=int(view.notice["common_owners"]))]
    except QueryError as exc:   # past a bound on one request (0.7.8)
        raise MapError(f"the bundle cannot be checked: {exc}") from None
    by_name = {st["name"]: st for st in sealed.stamps.values()}
    # the key that signs each of the caller's files, as the caller's own copy of grantstamp read the signature
    signer: dict[int, str] = {}
    signer_name: dict[str, str] = {}
    for i, e in enumerate(qlist[:MAX_QUERY_FILES]):
        sb = e.get("signed_by") if isinstance(e, dict) else None
        if isinstance(sb, dict) and is_key(sb.get("key")):
            signer[i] = sb["key"]
            if isinstance(sb.get("publisher"), str) and sb["publisher"].strip():
                signer_name.setdefault(sb["key"], sb["publisher"].strip()[:200])
    matches = []
    proven_keys: set[str] = set()   # keys that sign matched files and that a matching stamp's owner proved
    keys_of: dict[str, set[str]] = {}   # each owner's keys that give origin, as their stamps' records hold them
    for st in sealed.stamps.values():
        keys_of.setdefault(st["owner"], set()).update(st["codesign_keys"])
    for r in results:
        if RANK[r["band"]] < RANK["medium"]:   # as the registry answers anyone who does not sign: no weak matches
            continue
        s = by_name[r["stamp_id"]]
        # the origin rule, from the facts the stamp's record holds (0.7.2), as the registry applies it
        owned = set(s["codesign_keys"])
        origin, foreign = rules.origin_of(r["evidence"], signer, owned)
        lic = licences(r["stamp_id"], s["owner"], bool(s.get("listed"))) if licences is not None else set()
        decision = rules.decide(r["band"], s["policy"], use, purpose=purpose, licensed_uses=lic, origin=origin,
                                foreign=foreign, under_review=s.get("case") == "under_review",
                                contested=rules.in_dispute(r, lambda o: keys_of.get(o, set())))
        item: dict[str, Any] = {
            "band": r["band"], "decision": decision, "policy": s["policy"],
            "stamp": {"id": r["stamp_id"], "title": s.get("title"), "version": s.get("version"),
                      "listed": s.get("listed", False), "status": s.get("status"), "case": s.get("case")},
            "owner": {"id": s["owner"], "verified": bool(s.get("owner_verified")), "identity": s.get("owner_identity")},
            "evidence": {"files_matched": r["evidence"]["files_matched"], "query_files": r["evidence"]["query_files"],
                         "query_idx": r["evidence"].get("query_idx", []),
                         "strong_idx": r["evidence"].get("strong_idx", []),
                         "exact_idx": r["evidence"].get("exact_idx", []),
                         "confirmed_idx": r["evidence"].get("confirmed_idx", [])}}
        if origin == "key":
            signed = [i for i in r["evidence"].get("strong_idx", []) if signer.get(i) in owned]
            mine = sorted({signer[i] for i in signed})
            item["origin"] = {"by": "key", "keys": mine, "files": len(signed)}
            proven_keys.update(mine)
        elif origin == "arbiter":
            item["origin"] = {"by": "arbiter", "files": len(r["evidence"].get("confirmed_idx", []))}
        if foreign:
            item["publisher_mismatch"] = {"file_signed_by": [signer_name.get(k) or k for k in foreign], "keys": foreign}
        matches.append(item)
    for m in matches:   # a stamp whose owner proved the signing keys outranks one softened only for them
        if rules.outranked(m, proven_keys):
            m["outranked"] = True
    order = {r["stamp_id"]: (r["score"], r["created"], r["seq"]) for r in results}   # the registry's own order
    matches.sort(key=lambda m: (-RANK[m["band"]], not m["owner"]["verified"], -order[m["stamp"]["id"]][0],
                                order[m["stamp"]["id"]][1], order[m["stamp"]["id"]][2], m["stamp"]["id"]))
    strong = [(i, m) for i, m in enumerate(matches) if RANK[m["band"]] >= RANK["medium"] and not m.get("outranked")]
    top = max(strong, key=lambda x: (STRICT[x[1]["decision"]["action"]], RANK[x[1]["band"]], -x[0]))[1] if strong \
        else (matches[0] if matches else None)
    out: dict[str, Any] = {}
    if openings is not None:
        mine = sealmap.log_id(opened.checkpoint.origin)
        read: dict[int, dict[str, Any] | MapError] = {}   # each commitment read once, however many files name it

        def commitment(log: bytes, seq: int) -> dict[str, Any]:
            if log != mine:
                raise MapError("its upload is in another log")   # a stamp moved here: read with the origin's log
            if seq not in read:
                try:
                    read[seq] = logged_commitment(opened, openings, seq)
                except MapError as exc:
                    read[seq] = exc
            got = read[seq]
            if isinstance(got, MapError):
                raise got
            return got
        out["openings"] = open_leaves(view, sealed, matched_features(sealed, {**feats, "exact": exact_feats},
                                                                     {**toks, "exact": exact_toks}), commitment)
    if keep is not None:
        keep["opened"] = opened
    return {
        **out,
        "via": "check map", "generation": view.generation, "log_size": opened.checkpoint.size,
        "map_made": view.notice.get("made"), "registry_generation": current,
        "cosigned_by": sorted(opened.verified.cosigned),
        "verdict": {"decision": top["decision"]["action"] if top else "no-claim",
                    "band": top["band"] if top else "none",
                    "stamp": top["stamp"]["id"] if top else None},
        "matches": matches,
        "not_covered": ["image hashes", "owners' own fingerprint procedures", "licence tokens"]
        if licences is None else ["image hashes", "owners' own fingerprint procedures"],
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


IMAGES = "image hashes"
RECIPES = "owners' own fingerprint procedures"
LICENCES = "licence tokens"
MAX_LICENCES = 8   # licence tokens sent for one check, as the registry reads at most that many


def _image_hash(e: Any) -> bool:
    """Whether a file carries an image hash that can match: 16 hex digits, from an image that is not flat (0.7.7)."""
    d = e.get("dhash") if isinstance(e, dict) else None
    return isinstance(d, str) and re.fullmatch(r"[0-9a-fA-F]{16}", d) is not None and informative(d)


def residual(bundle: dict[str, Any]) -> tuple[dict[str, Any], list[int]]:
    """What only the user's own registry can check, and nothing else (0.7, Section 2): each file's image hash and
    the features of owners' own procedures. No file's hash, size, name, path, markers, signature or other layer
    leaves. A check must carry a hash for each file, so a random one stands in, which matches nothing, and the size
    0 keeps it from being taken for an exact copy. Returns the bundle to send, and the index in the full bundle of
    each file it holds."""
    files, idx = [], []
    for i, e in enumerate((bundle.get("files") or [])[:MAX_QUERY_FILES]):
        if not isinstance(e, dict):
            continue
        part: dict[str, Any] = {}
        if _image_hash(e):   # a flat image's hash counts for nothing anywhere (matching.DHASH_FLAT)
            part["dhash"] = e["dhash"]
        if isinstance(e.get("recipes"), dict) and e["recipes"]:
            part["recipes"] = e["recipes"]
        if part:
            files.append({"sha256": secrets.token_hex(32), "size": 0, **part})
            idx.append(i)
    return {"files": files}, idx


def _licence_check(own: Any, tokens: Sequence[str], report: dict[str, Any]) -> Callable[[str, str, bool], set[str]]:
    """licences(stamp, owner, listed) for a check through the own registry's map: the uses that the caller's licence
    tokens unlock for that stamp. A token goes to the own registry, with the stamp's id, only for a stamp it names
    that matched, or for any matched stamp of its owner when it covers them all. So that registry learns which of
    its stamps matched, for the licences the caller holds. An unlisted stamp is named by an alias in the map, so
    only a token for all of its owner's stamps can reach it. At most MAX_LICENCES tokens go, as the registry reads
    at most that many with a check. The registry checks the signature, the time and revocation, and that the
    token's issuer holds the stamp (0.6.10). The uses come from the token itself, which must be what was checked."""
    from grantstamp.client import token_covers
    from grantstamp.tokens import peek

    seen: dict[tuple[str, str], set[str]] = {}
    sent: list[str] = []

    def licences(sid: str, oid: str, listed: bool) -> set[str]:
        if (sid, oid) in seen:
            return seen[(sid, oid)]
        uses: set[str] = set()
        for t in [t for t in tokens if token_covers(t, sid, oid)]:
            if t not in sent:
                if len(sent) >= MAX_LICENCES:
                    report["kept_back"] += 1
                    continue
                sent.append(t)
                report["sent"] = len(sent)
            try:
                mine = peek(t)
                res = own.verify_token(t, sid if listed else None)
            except Exception as exc:  # noqa: BLE001  (a licence that cannot be checked unlocks nothing)
                report["errors"].append(f"{type(exc).__name__}: {exc}"[:200])
                continue
            if not isinstance(res, dict) or res.get("valid") is not True or res.get("payload") != mine:
                continue
            stamps = mine.get("stamps") if isinstance(mine, dict) else None
            if isinstance(stamps, list) and mine.get("iss") == oid and (sid in stamps or "*" in stamps):
                uses |= {u for u in mine.get("uses") or [] if isinstance(u, str)}
        seen[(sid, oid)] = uses
        return uses

    return licences


def _own_check(own: Any, bundle: dict[str, Any], use: str, purpose: str | None,
               tokens: Sequence[str]) -> dict[str, Any]:
    """The check of what no map holds, at the user's own registry (residual()). Its answer is that registry's word,
    as in a check of it alone. When the answer does not say which files a match holds, the match is taken to hold
    every file sent, so the rule for matches at two registries errs toward asking."""
    sent, idx = residual(bundle)
    out: dict[str, Any] = {"registry": own.base, "sent": {"files": len(idx),
                           "images": sum(1 for f in sent["files"] if "dhash" in f),
                           "recipe_files": sum(1 for f in sent["files"] if "recipes" in f)}, "matches": []}
    if not idx:
        return out
    try:
        res = own.check_with_tokens(sent, use=use, purpose=purpose, tokens=list(tokens))
    except Exception as exc:  # noqa: BLE001  (however it fails, those layers stay unchecked)
        return {**out, "error": f"{type(exc).__name__}: {exc}"[:400], "matches": None}
    items = res.get("matches") if isinstance(res, dict) else None
    if not isinstance(items, list):
        return {**out, "error": "its answer holds no list of matches", "matches": None}
    for it in items:
        # An answer that does not read in full is no answer: dropping one item could hide a deny.
        try:
            band, decision = it["band"], it["decision"]
            action, sid, oid = decision["action"], it["stamp"]["id"], it["owner"]["id"]
            if not (isinstance(band, str) and band in RANK and isinstance(action, str) and action in STRICT
                    and isinstance(sid, str) and isinstance(oid, str)):
                raise TypeError("a match that does not read")
            ev = it.get("evidence")
            q = ev.get("query_idx") if isinstance(ev, dict) else None
            held = sorted({idx[i] for i in q if isinstance(i, int) and 0 <= i < len(idx)}) if isinstance(q, list) \
                else list(idx)
            title, name = it["stamp"].get("title"), it["owner"].get("name")
            out["matches"].append({
                "band": band, "via": "own registry",
                "decision": {"action": action, **{k: decision[k] for k in ("via", "owner_action", "use")
                                                  if isinstance(decision.get(k), str)}},
                "stamp": {"id": sid, "title": title if isinstance(title, str) else None},
                "owner": {"id": oid, "name": name if isinstance(name, str) else None},
                "evidence": {"query_idx": held, "exact_idx": []}})
        except Exception:  # noqa: BLE001
            return {**out, "error": "its answer does not read", "matches": None}
    lt = res.get("license_tokens")
    out["licences"] = lt if isinstance(lt, dict) else None
    return out


MAX_PROOFS = 8   # order proofs one check tries at most: each reads two logs, two maps and two token services


def _ordered(bundle: dict[str, Any], held: dict[int, list[tuple[dict[str, Any], dict[str, Any]]]],
             side_of: Callable[[str], Any], record: bool = False) -> list[dict[str, Any]]:
    """Order proofs for the files that strong matches at two or more registries hold (0.7, Section 2). Exact
    copies only, for now. For each such file, a match can be the earlier one when it holds the file byte for
    byte, names a listed, active stamp, is high or exact, and is no weaker than any other match on the file. The
    proof must show it first against every other registry that holds the file (grantstamp.orderproof). A file
    that the client finds signed with a key that a matching stamp's owner proved is left to the origin rule, until
    0.8. held: file -> (registry's answer, match). record: each proof that holds also comes as a
    document (grantstamp.order/1). Returns, for each file tried, either {"file", "by": {"registry", "stamp"},
    "proofs"} or {"file", "why"}."""
    qfiles = bundle.get("files") or []
    budget = MAX_PROOFS
    out: list[dict[str, Any]] = []
    for i, here in sorted(held.items()):
        regs_here = {p["registry"] for p, _m in here}
        if len(regs_here) < 2:
            continue
        e = qfiles[i] if 0 <= i < len(qfiles) else None
        sha = e.get("sha256") if isinstance(e, dict) else None
        if not isinstance(sha, str):
            out.append({"file": i, "why": "the file has no exact hash to prove an order with"})
            continue
        signer = (e.get("signed_by") or {}).get("key") if isinstance(e.get("signed_by"), dict) else None
        if signer and any(signer in ((m.get("origin") or {}).get("keys") or []) for _p, m in here):
            out.append({"file": i, "why": "it is signed with a key a stamp's owner proved: the origin rule decides, "
                                          "until 0.8"})
            continue
        top = max(RANK[m["band"]] for _p, m in here)
        why = "no match holds it byte for byte for a listed, active stamp, high or exact and as strong as the others"
        won, kept_proofs = None, []   # proofs that held, kept for the record even when another did not
        for p, m in here:
            if i not in (m["evidence"].get("exact_idx") or []) or not m["stamp"].get("listed") \
                    or m["stamp"].get("status") != "active" or RANK[m["band"]] < max(RANK["high"], top):
                continue
            others = sorted(regs_here - {p["registry"]})
            if budget < len(others):
                why = f"more than {MAX_PROOFS} order proofs would be needed in one check"
                break
            proofs = []
            for q in others:
                budget -= 1
                try:
                    got = orderproof.order_exact(side_of(p["registry"]), side_of(q), sha, m["stamp"]["id"],
                                                 record=record)
                except Exception as exc:  # noqa: BLE001  (a side that cannot be read leaves the pair unordered)
                    got = {"first": None, "why": f"{type(exc).__name__}: {exc}"[:300]}
                proofs.append({"registry": q, **{k: got[k] for k in ("first", "why", "map_entry", "b", "sizes", "proof")
                                                 if k in got}})
                if got["first"] != "a":
                    why = got["why"]
                    break
            else:
                won = {"file": i, "by": {"registry": p["registry"], "stamp": m["stamp"]["id"]}, "proofs": proofs}
                break
            kept_proofs += [pr for pr in proofs if pr["first"] == "a"]
        out.append(won or {"file": i, "why": why, **({"proofs": kept_proofs} if kept_proofs else {})})
    return out


def check_registries(bundle: dict[str, Any], use: str, regs: list[Any], *, own: Any = None,
                     tokens: Sequence[str] = (), purpose: str | None = None, allow_partial: bool = False,
                     max_age: int | None = 7200, skipped: list[str] = (), proofs: bool = False,
                     http: httpx.Client | dict[str, httpx.Client] | None = None) -> dict[str, Any]:
    """A check against every registry on the list, each read through its map from hosts (0.7, Section 2).

    regs: grantstamp.registries.Registry entries, those the list names and those that closed in good standing.
    skipped: registries the list retired, or that closed and are past their last day: never read, and named in
    every answer. A match at a registry that closed leads to "ask", never "deny" or "allow". A registry that does
    not answer, however it fails, counts as not answering, never as clear: the check cannot allow, unless
    allow_partial. Within one registry its own rules apply, as in a check of that registry alone, the origin
    rule included. Across registries the most restrictive decision applies. When strong matches at two or more
    registries hold the same checked files, the check tries an order proof for each file held byte for byte
    (0.7). A later stamp that a proof shows came after another registry's stamp, on every file its match holds,
    is set aside, and the answer names it under "preceded". Where no proof holds, a match that would deny asks
    instead, and the answer names every owner. A check that reaches no registry at all cannot allow either.

    own: a grantstamp.client.Client for the user's own registry, which must be on the list. It alone is sent
    anything: the image hashes and procedure features that no map holds, and the licence tokens that cover its
    stamps. Without it, the check keeps to maps. tokens: the caller's licence tokens.

    Every answer names the layers it could not check, and where. A map holds no image hashes. So an image that no
    registry matched byte for byte, such as a photo saved again, asks unless every registry that answered was
    checked for images, which only the own registry can be.

    proofs: each order proof that holds also comes as a document under "order", which grantstamp audit --order
    checks again.

    http: one client for all, or one for each registry's address (tests)."""
    own_url = own.base.rstrip("/") if own is not None else None
    if own_url is not None and own_url not in {r.url.rstrip("/") for r in regs}:
        raise ValueError(f"your own registry {own_url} is not on the list of registries")
    lic_report: dict[str, Any] = {"sent": 0, "kept_back": 0, "errors": []}
    per: list[dict[str, Any]] = []
    kept: dict[str, dict[str, Any]] = {}   # each registry's log as its answer read it, for order proofs
    for r in regs:
        client = http.get(r.url) if isinstance(http, dict) else http
        is_own = own_url == r.url.rstrip("/")
        candidates = [(Source(h, http=client), Source(h, http=client)) for h in r.mirrors]
        candidates.append((Source(r.url + "/log", http=client), Source(r.url, http=client)))
        entry: dict[str, Any] = {"registry": r.url, "operator": r.operator, "closed": r.retired == "closed",
                                 "own": is_own}
        lic = _licence_check(own, tokens, lic_report) if is_own and tokens else None
        try:
            entry["answer"] = check_any(bundle, use, registry=r.url, candidates=candidates, policy=r.policy(),
                                        purpose=purpose, max_age=max_age, http=client, licences=lic,
                                        keep=kept.setdefault(r.url, {}))
        except Exception as exc:  # noqa: BLE001  (however one registry fails, the others still count)
            entry["error"] = f"{type(exc).__name__}: {exc}"[:400]
        if is_own:
            entry["own_check"] = _own_check(own, bundle, use, purpose, tokens)
        per.append(entry)
    missing = [p["registry"] for p in per if "error" in p]
    own_entry = next((p for p in per if p["own"]), None)
    own_ok = own_entry is not None and "error" not in own_entry["own_check"]

    def found(p: dict[str, Any]) -> list[dict[str, Any]]:
        ms = list(p["answer"]["matches"]) if "answer" in p else []
        ms += (p.get("own_check") or {}).get("matches") or []
        return [m for m in ms if not m.get("outranked")]

    def strong(p: dict[str, Any]) -> list[dict[str, Any]]:
        return [m for m in found(p) if RANK[m["band"]] >= RANK["medium"]]

    def files(m: dict[str, Any]) -> set[int]:
        return set(m["evidence"].get("query_idx") or [])

    # Order proofs (0.7): for files that strong matches at two or more registries hold, none of them closed
    held: dict[int, list[tuple[dict[str, Any], dict[str, Any]]]] = {}
    for p in per:
        for m in [] if p["closed"] else strong(p):
            for i in files(m):
                held.setdefault(i, []).append((p, m))
    by_url = {r.url: r for r in regs}
    sides: dict[str, Any] = {}

    def side_of(url: str) -> Any:
        if url not in sides:
            opened = kept.get(url, {}).get("opened")
            if opened is None:
                raise MapError("its log was not read through its map")
            client = (http.get(url) if isinstance(http, dict) else http) or opened.source.http
            # the log as this answer read it, at its checkpoint, and no other: the proof must be about the map the
            # answer matched in. Its entries may come from any place the list names, each checked against it.
            r = by_url[url]
            sides[url] = orderproof.side_for(r, orderproof.OnceLog.of(opened, also=(*r.mirrors, r.url + "/log")),
                                             client)
        return sides[url]

    contested = {i: here for i, here in held.items() if len({p["registry"] for p, _m in here}) >= 2}
    order = _ordered(bundle, contested, side_of, proofs) if contested else []
    later: dict[tuple[str, str], set[int]] = {}   # (registry, stamp) -> files on which a proof shows it later
    read_at = {p["registry"]: p["answer"].get("log_size") for p in per if "answer" in p}
    for o in order:
        if "by" not in o:
            continue
        # every match at a registry on the file is later only if each proof read both logs as the answers did:
        # then its holders are the stamps the answer matched there, unlisted ones included
        if any((pr.get("sizes") or {}) != {"a": read_at.get(o["by"]["registry"]), "b": read_at.get(pr["registry"])}
               for pr in o["proofs"]):
            continue
        for pr in o["proofs"]:
            for p, m in contested[o["file"]]:
                if p["registry"] == pr["registry"] and o["file"] in (m["evidence"].get("exact_idx") or []):
                    later.setdefault((p["registry"], m["stamp"]["id"]), set()).add(o["file"])
    by_file = {o["file"]: o["by"] for o in order if "by" in o}

    def aside(p: dict[str, Any], m: dict[str, Any]) -> bool:
        """A match set aside: a proof shows its stamp later on every file it holds."""
        return files(m) <= later.get((p["registry"], m["stamp"]["id"]), set()) and bool(files(m))

    named = bundle.get("files") or []
    preceded = []
    for p in per:
        for m in strong(p):
            if aside(p, m):
                preceded.append({"registry": p["registry"], "stamp": m["stamp"]["id"], "owner": m["owner"]["id"],
                                 "files": [named[i].get("path") or i if isinstance(named[i], dict) else i
                                           for i in sorted(files(m))],
                                 "by": [{"registry": reg, "stamp": sid}
                                        for reg, sid in sorted({(by_file[i]["registry"], by_file[i]["stamp"])
                                                                for i in files(m)})]})
    live = {id(p): [m for m in strong(p) if not aside(p, m)] for p in per}

    unordered: set[str] = set()   # registries holding a strong match on files a strong match elsewhere holds too
    decided: list[tuple[str, dict[str, Any]]] = []
    for p in per:
        others = set().union(*(files(m) for q in per if q is not p for m in live[id(q)]))
        best = None
        for m in live[id(p)]:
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
    if preceded:
        reasons.append(f"{len(preceded)} later stamps set aside: an order proof shows another registry's stamp first")
    if any(p["closed"] for _, p in decided):
        reasons.append("a match at a registry that closed")
    reached = any("answer" in p for p in per)   # through a map: the own registry alone checks only a few layers
    if not regs and STRICT.get(decision, 0) < STRICT["ask"]:
        decision = "ask"
        reasons.append("no registry to check: the list names none, or all were dropped")
    elif missing and (not allow_partial or not reached) and STRICT.get(decision, 0) < STRICT["ask"]:
        decision = "ask"   # --allow-partial accepts some registries not answering, never all of them
        reasons.append("no answer from " + ", ".join(missing))
    # The layers no map holds were checked at the own registry alone, if at all.
    not_checked = [{"registry": p["registry"], "layers": [IMAGES, RECIPES]} for p in per
                   if "error" not in p and not (p["own"] and own_ok)]
    qfiles = bundle.get("files") or []
    images = {i for i, e in enumerate(qfiles) if _image_hash(e)}
    exact = {i for p in per for m in found(p) for i in m["evidence"].get("exact_idx", [])}
    unchecked = sorted(images - exact) if not_checked else []
    if unchecked and STRICT.get(decision, 0) < STRICT["ask"]:
        decision = "ask"
        where = ", ".join(x["registry"] for x in not_checked)
        reasons.append(f"{len(unchecked)} image files that no map can check, at {where}: "
                       "only your own registry checks images")
    # Features of owners' own procedures go to the own registry alone. A file that has some, when that registry
    # did not answer for them, could match there by them alone: it asks.
    recipe_files = [i for i, e in enumerate(qfiles) if isinstance(e, dict) and e.get("recipes")]
    if recipe_files and not own_ok and STRICT.get(decision, 0) < STRICT["ask"]:
        decision = "ask"
        reasons.append(f"{len(recipe_files)} files that only owners' own procedures could match, and your own "
                       "registry did not check them")
    licences_unchecked = []   # licences the caller holds for a strong match where no licence could be checked
    if tokens:
        from grantstamp.client import token_covers
        from grantstamp.tokens import peek

        def issued_by(oid: str) -> bool:   # a licence its owner issued, naming stamps by their ids
            for t_ in tokens:
                try:
                    pl = peek(t_)
                except Exception:  # noqa: BLE001
                    continue
                if isinstance(pl, dict) and pl.get("iss") == oid and "*" not in (pl.get("stamps") or []):
                    return True
            return False

        for p in per:
            for m in live[id(p)]:
                sid, oid = m["stamp"]["id"], m["owner"]["id"]
                if not p["own"] and any(token_covers(t_, sid, oid) for t_ in tokens):
                    licences_unchecked.append((p["registry"], sid, "only your own registry checks licences"))
                elif p["own"] and m["stamp"].get("listed") is False and m["decision"].get("via") != "license" \
                        and issued_by(oid):
                    licences_unchecked.append((p["registry"], sid, "the map names this unlisted stamp by an alias, "
                                               "so only a licence for all of its owner's stamps can reach it"))
        licences_unchecked = sorted(set(licences_unchecked))
    owners = sorted({(p["registry"], m["owner"]["id"]) for _, p in decided for m in live[id(p)]})
    return {"via": "check maps of every registry", "decision": decision, "reasons": reasons,
            "owners": [{"registry": reg, "owner": oid} for reg, oid in owners],
            "missing": missing, "partial": bool(missing) and allow_partial, "skipped": list(skipped),
            "own": None if own_entry is None else {
                "registry": own_entry["registry"], "answered": own_ok,
                "error": own_entry["own_check"].get("error"), "sent": own_entry["own_check"]["sent"],
                "licences": {**lic_report, **({"direct": own_entry["own_check"].get("licences")}
                                              if own_entry["own_check"].get("licences") else {})}},
            "images_unchecked": [qfiles[i].get("path") or i for i in unchecked],
            "not_checked": not_checked,
            "licences_unchecked": [{"registry": reg, "stamp": sid, "why": why} for reg, sid, why in licences_unchecked],
            "preceded": preceded,
            "order": [{"file": o["file"], **({"by": o["by"]} if "by" in o else {"why": o["why"]}),
                       **({"proofs": [{k: v for k, v in pr.items() if k != "b"} for pr in o["proofs"]]}
                          if o.get("proofs") else {})} for o in order],   # documents too
            "registries": per}
