# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 The Grantstamp Authors
"""Check a file against the check map served by untrusted hosts, and verify every byte.

1. The log: its checkpoint must carry the pinned key and enough fresh witness cosignatures. The newest
   map.generation entry in it says which generation is current and commits to its notice.
2. The notice, the JSON files and the tree must match that entry, byte for byte.
3. Tokens for the file's features come from the registry's token service (rate-limited per feature).
4. For each token, the host serves the entry bundle where it would be. The bundle must hash up to the
   notice's root, and its leaves must be sorted, so a missing token is proven absent, not just unseen.
5. The registry's own matching code then runs here, on the verified rows, so bands are graded the
   same way the registry grades them.

A host can refuse or be slow (try another). It cannot invent, change, hide or replay a match.

Not covered by the map, by design: image hashes, owners' own fingerprint procedures, publisher
signatures and licence tokens. A check that needs them should go to the registry.
"""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

from grantstamp import note
from grantstamp.checkmap import MapError, MapView, ask_tokens, features, open_map
from grantstamp.mirror import LogError, Source, last_seen, open_log, remember
from grantstamp.policy import evaluate
from grantstamp.util import hex_to_u64, u64_to_i64

from .db import Database
from .matching import RANK, SIM_LAYERS, match
from .store import LAYER_IDS, Store

STRICT = {"deny": 3, "ask": 2, "allow": 1, "none": 0}
__all__ = ["MapError", "check"]

def _local_store(view: MapView, bundle: dict[str, Any], feats: dict[str, list[str]],
                 toks: dict[str, list[str]], found: dict[str, list[int]]) -> Store:
    """An in-memory registry holding only the verified rows this check touches."""
    store = Store(Database("sqlite:///:memory:"))
    db = store.db
    refs: set[int] = set()
    exact_by_ref: dict[int, str] = {}
    for sha, t in zip(feats["exact"], toks["exact"]):
        for ref in found.get(t, []):
            refs.add(ref)
            exact_by_ref[ref] = sha
    feat_rows = []
    for layer in SIM_LAYERS:
        for h, t in zip(feats[layer], toks[layer]):
            for ref in found.get(t, []):
                refs.add(ref)
                feat_rows.append((LAYER_IDS[layer], u64_to_i64(hex_to_u64(h)), ref + 1))
    now = int(time.time())
    for sid, s in view.stamps.items():
        db.execute("INSERT INTO stamps (id, owner_id, title, version, policy, status, created, updated, exclusive, listed) "
                   "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (sid, s["owner"], s.get("title") or "", s.get("version"), json.dumps(s["policy"]), s["status"],
                    s["created"], now, 1 if s["exclusive"] else 0, 1 if s["listed"] else 0))
    for ref in sorted(refs):
        f = view.files[ref]
        db.execute("INSERT INTO files (id, stamp_id, owner_id, path, size, sha256, chunks_s, chunks_k, strings_s, strings_k, "
                   "winnow_s, winnow_k, symbols_s, symbols_k) VALUES (?, ?, ?, '', 0, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (ref + 1, f["stamp"], f["owner"], exact_by_ref.get(ref, f"not-matched-{ref}"),
                    *[f[f"{n}_{x}"] for n in ("chunks", "strings", "winnow", "symbols") for x in ("s", "k")]))
    if feat_rows:
        db.executemany("INSERT INTO feats (layer, h, file_id) VALUES (?, ?, ?)", feat_rows)
    return store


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
    feats = features(bundle)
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
    found = view.lookup({t for layer in toks.values() for t in layer})
    store = _local_store(view, bundle, feats, toks, found)
    results = match(store, bundle)
    matches = []
    for r in results:
        s = view.stamps[r["stamp_id"]]
        if RANK[r["band"]] >= RANK["medium"]:
            decision = evaluate(s["policy"], use, purpose=purpose)
            if s.get("case") == "under_review" and decision["action"] == "deny":
                decision = {**decision, "action": "ask", "via": "case", "owner_action": "deny"}
            elif r["band"] == "medium" and decision["action"] == "deny":
                decision = {**decision, "action": "ask", "via": "evidence", "owner_action": "deny"}
        else:
            decision = {"action": "none", "via": "evidence", "use": use}
        owner = view.owners.get(s["owner"], {})
        matches.append({"band": r["band"], "decision": decision,
                        "stamp": {"id": r["stamp_id"], "title": s.get("title"), "version": s.get("version"),
                                  "listed": s["listed"], "status": s["status"], "case": s.get("case")},
                        "owner": {"id": s["owner"], "verified": owner.get("verified", False),
                                  "identity": owner.get("identity")},
                        "evidence": {"files_matched": r["evidence"]["files_matched"],
                                     "query_files": r["evidence"]["query_files"]}})
    strong = [m for m in matches if RANK[m["band"]] >= RANK["medium"]]
    top = max(strong, key=lambda m: (STRICT[m["decision"]["action"]], RANK[m["band"]])) if strong else \
        (matches[0] if matches else None)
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


def check_any(bundle: dict[str, Any], use: str, *, registry: str, candidates: list[tuple[Source, Source]],
              policy: note.Policy, **kw: Any) -> dict[str, Any]:
    """Try each (log, map) host in turn until one gives an answer that passes every check. A host that
    fails a check, lacks a file or cannot be reached is skipped, and the reason is reported with the answer."""
    tokens: dict[Any, dict[str, Any]] = {}
    skipped: list[str] = []
    for log, hosts in candidates:
        try:
            res = check(bundle, use, registry=registry, log=log, hosts=hosts, policy=policy, tokens=tokens, **kw)
        except (MapError, LogError, FileNotFoundError, httpx.TransportError) as exc:
            skipped.append(f"{hosts.where[0] if hosts.where else '?'}: {exc}")
            continue
        res["host"] = hosts.where[0] if hosts.where else None
        res["skipped"] = skipped
        return res
    raise MapError("no host gave an answer that passes every check: " + " | ".join(skipped))
