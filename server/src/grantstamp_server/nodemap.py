# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 The Grantstamp Authors
"""The check map: everything a check needs, in a form untrusted hosts can serve.

Every fingerprint feature is replaced by a *token*: from 0.7, the first 16 bytes of the partly oblivious
function of RFC 9497 under the registry's token key, with the layer and the week's epoch as its public input
(grantstamp.maptokens). A host that stores the map sees tokens, which say nothing about any file and
cannot be computed without asking the registry's token service, which rate-limits and counts every
feature. A client can ask with its features blinded, so the service never sees them, and the service proves
that it used the key the registry signed and logged. Exact SHA-256 hashes are tokens too, so the map cannot
be used to look files up offline.

A *generation* of the map is a sorted list of (token, sealed entry), published as a Merkle tree in the same
tile format as the log, with a few files beside it. The registry writes a notice with the tree's root and the
files' digests into the transparency log. A client checks the notice against the witnessed log, then every
byte it reads against the notice. So a host can refuse to answer. It cannot add, change or hide a match: the
sorted tree proves absence as well as presence.

From 0.7 the map is sealed (grantstamp.sealmap, docs/design/0.7-sealed-map.md). An entry opens only with the
rest of its feature's output, so only for someone who holds the feature. It names the files that have the
feature by their handles, with a share of each file's record key. Enough shares open a file's record, and its
stamp's record, which hold what an answer needs. A host sees tokens, sealed entries and records, and how many.

What the map leaves out, on purpose:
- image hashes (a blinded 16-bit band can be enumerated, so they stay with the registry);
- owner names and contacts (owners appear by id, with their verified-domain flag and identity label);
- titles of unlisted stamps (they appear under an alias that changes with the key);
- files a feature does not count for: an entry names only the files of the first owners to hold its feature here,
  as matching counts them (matching.first_holders, 0.7.2);
- third-party files, which carry no claim (0.7.2), and files that their owner let go of (0.7.10).

    /map/<generation>/notice.json    what the log entry commits to
    /map/<generation>/index.json     the first token of each entry bundle, for finding the right one
    /map/<generation>/files.bin      a sealed record for each file, by handle
    /map/<generation>/stamps.bin     a sealed record for each stamp, by handle
    /map/<generation>/tile/...       the sorted (token, sealed entry) leaves and their tree
"""

from __future__ import annotations

import base64
import bisect
import hashlib
import hmac
import json
import logging
import os
import re
import shutil
import threading
import time
import zlib
from collections import Counter
from collections.abc import Set as AbstractSet
from pathlib import Path
from typing import Any, Callable, Iterable

from grantstamp import commit, maptokens, oprf, sealmap, tlog
from grantstamp.util import canonical_json, digest_json, i64_to_u64, shown

from .beacons import KIND as BEACON
from .matching import MAX_HOLDERS, MIN_EXACT_BYTES, THRESHOLDS, first_holders
from .store import FEATURE_SUM, LAYER_COLUMNS, LAYER_IDS, SIM_LAYER_NAMES, Store

logger = logging.getLogger("grantstamp")
EPOCH_SECONDS = 7 * 86400          # the token key changes weekly
if MAX_HOLDERS != sealmap.MAX_ITEMS:   # matching ignores what one entry of the map cannot name
    raise ImportError("matching.MAX_HOLDERS and sealmap.MAX_ITEMS must agree")
GRACE_SECONDS = 86400              # a client may still use last week's tokens for a day
TOKEN_BYTES = 16
MAP_LAYERS = ("exact", *SIM_LAYER_NAMES)
LAYER_BYTE = {"exact": 0, **{n: LAYER_IDS[n] for n in SIM_LAYER_NAMES}}
MAX_FEATURES = 65_536              # blinded, per call to the token service: one batch, one proof for each layer
MAX_PLAIN = 200_000                # features sent as they are, per call, as before 0.7
MAX_EARLIER = 1_024                # blinded features per call for an earlier week or key, padding included (0.7)
PRICE_EARLIER = 4                  # each costs four times as much: an order proof needs few, and guesses cost
PRICE_EXACT, PRICE_OTHER = 1 / 50, 1 / 250   # rate-limit units for each feature: each now costs about 0.1 ms
TOKEN_SLOTS = 1                    # calls to the token service at work at once: the work is all CPU
TOKEN_WAIT = 20                    # seconds a call waits for its turn before it is told to come back
# The most features of a map that the server builds itself. Each takes some FEATURE_BYTES while the map is made, so
# these take 140 MB beside the requests at work, which can take 330 with the default bounds (0.7.8). A file takes as
# much as FILE_WEIGHT features besides its own, a stamp as STAMP_WEIGHT, and its policy as one for every POLICY_CHARS
# characters (measured in the lab, map_weight). Larger maps: admin build-map
BUILD_LIMIT, FEATURE_BYTES = 150_000, 950
FILE_WEIGHT, STAMP_WEIGHT, POLICY_CHARS = 5, 3, 150
DOC_NAMES = ("notice.json", "index.json", sealmap.FILE_DOC, sealmap.STAMP_DOC, sealmap.OPEN_DOC)
STATUSES = ("active", "conflict")  # what matching counts, as in matching.match


def epoch_of(ts: float | None = None) -> int:
    return int((time.time() if ts is None else ts) // EPOCH_SECONDS)


class TokenKey:
    """The map's token key (0.7 design, Section 5): a key of the partly oblivious function, derived from the
    registry key and the generation in settings. So the token service needs neither the database nor a secret
    of its own. A new generation gives a new key: every token changes, and copies of older maps match nothing
    new. Unlisted stamps appear under aliases, made with a key of their own, derived the same way. The key id
    goes into every notice and every token answer, so a client never mixes tokens and maps of different keys."""

    def __init__(self, store: Store, generation: int = 1):
        self.store = store
        self.generation = generation
        self._keys: tuple[int, bytes, bytes, bytes, str, bytes] | None = None

    def _derive(self) -> tuple[int, bytes, bytes, bytes, str, bytes]:
        if self._keys is None or self._keys[0] != self.generation:
            registry = self.store.registry_key()
            secret, public = maptokens.derive(registry, self.generation)
            self._keys = (self.generation, secret, public, maptokens.alias_key(registry, self.generation),
                          maptokens.statement(registry, public, self.generation),
                          maptokens.seal_secret(registry, self.generation))
        return self._keys

    @property
    def secret(self) -> bytes:
        return self._derive()[1]

    @property
    def public(self) -> bytes:
        return self._derive()[2]

    @property
    def statement(self) -> str:
        """The registry's signed word that this is its token key."""
        return self._derive()[4]

    @property
    def seal_secret(self) -> bytes:
        """What every key of a sealed map comes from (grantstamp.sealmap)."""
        return self._derive()[5]

    def key_id(self) -> str:
        return maptokens.key_id(self.public)

    def outputs(self, epoch: int, layer: str, values: list[bytes]) -> list[bytes]:
        """The function's whole output for features of one layer in one epoch: the token, then what keys an entry."""
        return oprf.evaluate_batch(self.secret, values, maptokens.info(layer, epoch)) if values else []

    def tokens(self, epoch: int, layer: str, values: list[bytes]) -> list[bytes]:
        """The tokens of features of one layer in one epoch."""
        return [maptokens.token(o) for o in self.outputs(epoch, layer, values)]

    def alias(self, epoch: int, sid: str) -> str:
        return "unlisted_" + hmac.new(self._derive()[3], f"alias {epoch} {sid}".encode(), hashlib.sha256).hexdigest()[:16]


def feature_bytes(layer: str, text: str) -> bytes:
    """A feature as the token service receives it: hex SHA-256 for exact, hex u64 for the rest."""
    raw = bytes.fromhex(text)
    if len(raw) != (32 if layer == "exact" else 8):
        raise ValueError(f"bad {layer} feature")
    return raw


def _counted(total: int, n: int, cap: int) -> int:
    total += n
    if total > cap:
        raise ValueError(f"at most {cap} features per request")
    return total


def price(asked: dict[str, Any]) -> float:
    """What a call to the token service costs against the caller's rate limit: one unit for the call, and a part
    of one for each feature, by its layer. Blinded or not, each feature costs the service the same work."""
    count = {layer: len(v) if isinstance(v, list) else 0 for layer, v in asked.items()} if isinstance(asked, dict) else {}
    exact = count.get("exact", 0)
    return 1 + exact * PRICE_EXACT + (sum(count.values()) - exact) * PRICE_OTHER


def tokens_for(key: TokenKey, epoch: int, request: dict[str, Any]) -> dict[str, list[str]]:
    """Tokens for features sent as they are, as clients before 0.7 ask. The service sees the features."""
    out: dict[str, list[str]] = {}
    total = 0
    for layer in MAP_LAYERS:
        values = request.get(layer) or []
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise ValueError(f"{layer} must be a list of features in hex")
        total = _counted(total, len(values), MAX_PLAIN)
        out[layer] = [t.hex() for t in key.tokens(epoch, layer, [feature_bytes(layer, v) for v in values])]
    return out


def blinded_for(key: TokenKey, epoch: int, blinded: Any) -> dict[str, Any]:
    """The service's work on blinded features, layer by layer: the evaluated elements, and one proof for each
    layer that the registry's token key made them. The service never sees a feature."""
    if not isinstance(blinded, dict) or not blinded:
        raise ValueError("blinded must map layers to lists of elements")
    evaluated: dict[str, list[str]] = {}
    proofs: dict[str, str] = {}
    total = 0
    for layer, values in sorted(blinded.items()):
        if layer not in MAP_LAYERS:
            raise ValueError(f"the map has no layer {shown(layer)}")
        if not isinstance(values, list) or not values or not all(isinstance(v, str) for v in values):
            raise ValueError(f"{layer} must be a list of elements in hex")
        total = _counted(total, len(values), MAX_FEATURES)
        got, proof = oprf.blind_evaluate(key.secret, [bytes.fromhex(v) for v in values], maptokens.info(layer, epoch))
        evaluated[layer], proofs[layer] = [e.hex() for e in got], proof.hex()
    return {"evaluated": evaluated, "proofs": proofs}


# ---------------------------------------------------------------- building a generation
def _json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


class Sealer:
    """Every key of one build of a sealed map, from the map secret and the build's salt, which its notice names
    (docs/design/0.7-sealed-map.md, Keys). So building a generation again with the same salt gives the same
    bytes, and two builds never share a polynomial, even under one generation number."""

    def __init__(self, secret: bytes, generation: int, salt: bytes):
        self.secret = hmac.new(secret, b"build " + str(generation).encode() + b" " + salt.hex().encode(),
                               hashlib.sha256).digest()
        self.generation = generation
        self._records: dict[int, int] = {}

    def _mac(self, label: str, digest: Any = hashlib.sha512) -> bytes:
        return hmac.new(self.secret, label.encode(), digest).digest()

    def _number(self, label: str) -> int:
        return int.from_bytes(self._mac(label), "big") % oprf.ORDER

    def record_key(self, fid: int) -> int:
        if fid not in self._records:
            self._records[fid] = self._number(f"record {self.generation} {fid}")
        return self._records[fid]

    def stamp_key(self, sid: str) -> bytes:
        return self._mac(f"stamp {self.generation} {sid}", hashlib.sha256)

    def coefficients(self, fid: int, layer: str, t: int) -> list[int]:
        """A polynomial of degree t-1 whose value at 0 is the file's record key."""
        return [self.record_key(fid)] + [self._number(f"coefficient {self.generation} {fid} {layer} {t} {j}")
                                         for j in range(1, t)]

    def order(self, what: str, ident: Any) -> bytes:
        return self._mac(f"order {self.generation} {what} {ident}", hashlib.sha256)


def _rate_and_count(row: dict[str, Any], layer: str) -> tuple[int, int]:
    """A layer's rate and count as a record holds them. Uploads are checked since 0.7. A row kept before that
    could hold anything, and one row must never stop a build."""
    try:
        s, k = int(row[f"{layer}_s"] or 0), int(row[f"{layer}_k"] or 0)
    except (TypeError, ValueError):
        return 0, 0
    return min(max(s, 0), 63), min(max(k, 0), 2 ** 32 - 1)


def map_weight(db: Any) -> int:
    """How much a map of this registry holds, in features (BUILD_LIMIT). The database counts it, so that nothing is read
    for a map that is too large to build (0.7.8)."""
    live = "s.status IN ('active', 'conflict')"
    stamps = db.one(f"SELECT COUNT(*) AS n, COALESCE(SUM(LENGTH(s.policy)), 0) AS chars FROM stamps s WHERE {live}")
    files = db.one(f"SELECT COUNT(*) AS files, {FEATURE_SUM} FROM files f JOIN stamps s ON s.id = f.stamp_id "
                   f"WHERE {live} AND COALESCE(f.third_party, 0) = 0")
    return int(files["n"]) + FILE_WEIGHT * int(files["files"]) + STAMP_WEIGHT * int(stamps["n"]) \
        + int(stamps["chars"]) // POLICY_CHARS


def build(store: Store, key: TokenKey, out_dir: Path, generation: int, epoch: int,
          now: int | None = None, limit: int = BUILD_LIMIT, common_owners: int = 3,
          salt: bytes | None = None, log_origin: str | None = None,
          open_cache: dict[tuple[int, int], tuple[int, dict[str, tuple[str, int]]]] | None = None,
          open_dir: Path | None = None, evidence_out: dict[str, Any] | None = None,
          need: Callable[[int], None] = lambda size: None,
          quotas: tuple[int, int, int, int] = (0, 0, 0, 0)) -> dict[str, Any]:
    """Write one generation of the sealed map into out_dir/<generation>/ and return its notice
    (docs/design/0.7-sealed-map.md).

    The output depends only on the database, the registry key, the generation, the salt, the log's origin and
    the time in the notice (owners' domains and identities age), so building again with them gives the same
    bytes. A new build takes a new salt.

    With log_origin, each file's opening data for this week goes to open_dir/<epoch>/ (out_dir/open by default),
    named so that a host cannot tell whose it is, and the notice covers their index. They are the same in every
    generation of the week, so open_cache keeps, for each upload and week, what was written, and a later build
    skips them. A file that no notice lists counts for nothing, so they are written in place, even by a restore.

    evidence_out: filled with this generation's first-map evidence for the uploads that have none yet, whose
    stamps are listed, active and exclusive, for their files' exact hashes (docs/design/0.7-order-proofs.md).
    quotas: what bounds it, as EvidenceRoom takes them.

    need: raises an error when the process cannot take so many bytes more (memory.Watch). Asked as the map grows.
    """
    now = int(time.time()) if now is None else now
    salt = os.urandom(16) if salt is None else salt
    db = store.db
    weight = map_weight(db)
    if weight > limit:
        raise RuntimeError(f"a map of this registry takes as much as {weight:,} features do, more than {limit:,}, the "
                           "most to build here. Run `grantstamp admin build-map` on a machine with more memory, or "
                           "raise GRANTSTAMP_MAP_LIMIT.")
    need(FEATURE_BYTES * weight)
    stamp_rows = db.query("SELECT id, owner_id, status, exclusive, listed, created, policy, title, version, seq "
                          "FROM stamps WHERE status IN ('active', 'conflict') ORDER BY id")
    stamp_ids = [r["id"] for r in stamp_rows]
    # a third-party file carries no claim, so the map leaves it out (0.7.2), and one that was let go of (0.7.10)
    file_rows = sorted(db.in_batches(f"SELECT id, stamp_id, owner_id, sha256, size, {LAYER_COLUMNS}, origin, cond_key "
                                     "FROM files WHERE COALESCE(third_party, 0) = 0 AND stamp_id IN ({IN})", stamp_ids),
                       key=lambda r: int(r["id"])) if stamp_ids else []
    owner_of = {int(r["id"]): r["owner_id"] for r in file_rows}
    names = {r["id"]: (r["id"] if r["listed"] else key.alias(epoch, r["id"])) for r in stamp_rows}
    sealer = Sealer(key.seal_secret, generation, salt)
    key_id = key.key_id()
    shares = sealmap.thresholds(THRESHOLDS, sealmap.FORMAT)

    # The files that hold each feature, layer by layer, by their ids. Most features have one file, and those of a file
    # share one set, since a set of their own took a third of the build's memory (0.7.8).
    holders: dict[str, dict[bytes, AbstractSet[int]]] = {layer: {} for layer in MAP_LAYERS}
    alone: dict[int, frozenset[int]] = {}

    def hold(layer: str, value: bytes, f: int) -> None:
        held = holders[layer].get(value)
        if held is None:
            holders[layer][value] = alone.get(f) or alone.setdefault(f, frozenset((f,)))
        elif isinstance(held, set):
            held.add(f)
        elif f not in held:
            holders[layer][value] = {*held, f}

    for r in file_rows:   # a file under MIN_EXACT_BYTES is never an exact copy (matching): its hash stays out
        if int(r["size"] or 0) >= MIN_EXACT_BYTES:
            hold("exact", bytes.fromhex(r["sha256"]), int(r["id"]))
    layer_ids = [LAYER_IDS[n] for n in SIM_LAYER_NAMES]
    by_id = {v: k for k, v in LAYER_IDS.items()}
    in_layers = ", ".join(str(i) for i in sorted(layer_ids))   # numbers from the code, never from a request
    for some in db.in_batches_iter(   # some files' features at a time, which are not kept as rows (0.7.8)
            f"SELECT layer, h, file_id FROM feats WHERE file_id IN ({{IN}}) AND layer IN ({in_layers})",
            sorted(owner_of), size=300, raw=True):
        need(0)
        for f in some:
            hold(by_id[int(f["layer"])], i64_to_u64(int(f["h"])).to_bytes(8, "big"), int(f["file_id"]))
    # Each entry names the files its feature counts for, as matching counts them: the files of the first owners to
    # hold it here, at most MAX_HOLDERS of them, in the order they came (0.7.2). Later holders get nothing from it.
    oids = sorted({r["owner_id"] for r in stamp_rows})
    idents = store.identities_of(oids, at=now)   # as of the notice
    row_of = {int(r["id"]): r for r in file_rows}
    cond_of = {f: r["cond_key"] for f, r in row_of.items() if r["cond_key"]}
    for layer, held_ in holders.items():   # first_holders keeps to what an entry names. Should it not, the map is
        for v, fids in held_.items():      # still made, rather than no map at all
            if len(fids) > 1 or common_owners < 2:   # one file alone is the first holder, if any file counts
                held_[v] = fids = set(first_holders(fids, owner_of, common_owners, cond_of))
            if len(fids) > sealmap.MAX_ITEMS:
                logger.warning("a %s entry held %d files: the first %d are kept", layer, len(fids), sealmap.MAX_ITEMS)
                held_[v] = set(sorted(fids)[:sealmap.MAX_ITEMS])
    ignored: dict[str, set[bytes]] = {layer: set() for layer in holders}   # every held feature counts for someone
    markers = {sealmap.marker_value(r["id"]): r["id"] for r in stamp_rows if r["listed"]}
    for value in set(markers) & set(holders["exact"]):   # no file has such a hash: one claimed it, and loses it
        logger.warning("a registered hash is a listed stamp's marker value: its files' exact entry is left out")
        del holders["exact"][value]

    # The function's whole output for each feature: its token, and the keys of its entry.
    outputs: dict[tuple[str, bytes], bytes] = {}
    for layer in MAP_LAYERS:
        values = sorted(holders[layer]) + (sorted(markers) if layer == "exact" else [])
        outputs.update(zip(((layer, v) for v in values), key.outputs(epoch, layer, values)))
    seen: dict[bytes, int] = {}
    for o in outputs.values():
        seen[o[:TOKEN_BYTES]] = seen.get(o[:TOKEN_BYTES], 0) + 1
    unusable = {t for t, n in seen.items() if n > 1 or not any(t)}   # a token of zeros would hand out the key itself
    del seen

    # Where each file's leaves open (0.7): its upload's commitment entry, its place in that upload, and the key of
    # its opening data for this week. Items carry the salt of the file's leaf for their feature, masked.
    ups: dict[int, dict[str, Any]] = {}       # file id -> what its record names
    seeds: dict[int, tuple[bytes, int]] = {}  # file id -> (its upload's seed, its place)
    opening: dict[str, tuple[str, int]] = {}  # this week's opening files: name -> (sha256, length), for the index
    odir = (open_dir or out_dir / sealmap.OPEN_DIR) / str(epoch)
    if log_origin:
        log = sealmap.log_id(log_origin)
        listed = {r["id"]: bool(r["listed"]) for r in stamp_rows}
        todo = []
        commits_list = store.commitments_for(stamp_ids)
        for c in commits_list:
            # a commitment counts when its entry is public: an unlisted stamp's upload from before 0.7 has none
            if c["entry"] is None or (c["entry"] == c["seq"] and not listed.get(c["stamp_id"])):
                continue
            here = [(place, f) for place, f in enumerate(c["files"]) if f in row_of]
            if not here:
                continue
            for place, f in here:
                seeds[f] = (c["seed"], place)
                ups[f] = {"log": log, "entry": c["entry"], "place": place,
                          "key": sealmap.opening_key(c["seed"], epoch, place)}
            closed, cached = (open_cache or {}).get((c["seq"], epoch), (0, None))
            # written already, the same all week, but for files that were let go of since (0.7.10)
            if cached and closed == c["closed"] and all((odir / n).is_file() for n in cached):
                opening.update(cached)
            else:
                todo.append((c, here))
        batch: list[tuple[dict[str, Any], list[tuple[int, int]]]] = []
        for k, item in enumerate(todo):   # a few hundred files at a time: a few reads, and bounded memory
            batch.append(item)
            if k + 1 < len(todo) and sum(len(c["files"]) for c, _ in batch) + len(todo[k + 1][0]["files"]) <= 900:
                continue
            need(0)
            parts = store.parts_by_file(sorted({f for c, _ in batch for f in c["files"]}))
            gone = store.closed_of([c["seq"] for c, _ in batch if c["closed"]])
            for c, here in batch:
                ids = c["files"]
                paged = None
                if all(f in parts for f in ids):
                    paged = commit.Paged(c["seed"], len(ids), lambda i, ids=ids, closed=gone.get(c["seq"], {}):
                                         closed.get(i) or parts[ids[i]])   # one that was let go of is closed (0.7.10)
                if paged is None or not paged.match(c["root"], c["parts"]):
                    logger.warning("an upload's stored files do not make its logged root: its leaves cannot be opened")
                    for place, f in here:
                        del ups[f], seeds[f]
                    continue
                rows: dict[str, tuple[str, int]] = {}
                for place, f in here:
                    head, pages = paged.file(place)
                    k_ = ups[f]["key"]
                    for what, data in [("head", canonical_json(head))] + [
                            (f"page {layer} {j}", page) for layer, ps in pages.items() for j, page in enumerate(ps)]:
                        name, sealed = sealmap.seal_opening(k_, epoch, what, data)
                        if not (odir / name).is_file():
                            _write(odir / name, sealed)
                        rows[name] = sealmap.opening_row(sealed)
                opening.update(rows)
                if open_cache is not None:
                    open_cache[(c["seq"], epoch)] = c["closed"], rows
            batch = []

    def salt_of(f: int, layer: str, value: bytes, tok: bytes, record_key: int) -> bytes:
        if f not in seeds:
            return bytes(sealmap.SALT_BYTES)
        seed, place = seeds[f]
        leaf_salt = commit.salt(seed, place, commit.FILE if layer == "exact" else layer, value.hex())
        return sealmap.mask(leaf_salt, record_key, layer, tok)

    file_order = sorted(file_rows, key=lambda r: sealer.order("file", int(r["id"])))
    handle = {int(r["id"]): h for h, r in enumerate(file_order)}
    stamp_order = sorted(stamp_rows, key=lambda r: sealer.order("stamp", r["id"]))
    stamp_handle = {r["id"]: h for h, r in enumerate(stamp_order)}

    polys: dict[tuple[int, str], list[int]] = {}
    leaves = []
    for (layer, value), o in outputs.items():
        tok = o[:TOKEN_BYTES]
        if tok in unusable:
            continue
        if layer == "exact" and value in markers:   # a listed stamp, by its marker
            sid = markers[value]
            items = [(stamp_handle[sid] | sealmap.STAMP_ITEM, sealer.stamp_key(sid))]
        elif value in ignored[layer]:
            items = []
        elif layer == "exact":
            items = [(handle[f], sealmap.value_bytes(sealer.record_key(f)),
                      salt_of(f, layer, value, tok, sealer.record_key(f))) for f in holders[layer][value]]
        else:
            x = sealmap.x_of(tok)
            items = []
            for f in holders[layer][value]:
                if (f, layer) not in polys:   # t shares rebuild the key. A file with fewer features never opens here
                    polys[(f, layer)] = sealer.coefficients(f, layer, shares[layer])
                items.append((handle[f], sealmap.value_bytes(sealmap.evaluate(polys[(f, layer)], x)),
                              salt_of(f, layer, value, tok, sealer.record_key(f))))
        items.sort()
        leaves.append(tok + sealmap.seal(sealmap.entry_keys(o, generation),
                                         sealmap.context(key_id, generation, "entry", tok.hex()),
                                         sealmap.encode_entry(items)))
    leaves.sort()
    mem = tlog.MemoryTree(tlog.leaf_hash(x) for x in leaves)
    size = len(leaves)
    root = mem.at(size).root()

    # Files in dispute (0.7.2): another owner registered their very bytes as signed-only, with a key it holds alone
    # now. The record names the key, as the registry's matching finds it by the file's hash, which a map cannot show.
    cond_owners = {r["owner_id"] for r in file_rows if r["cond_key"]}
    holds = store.codesign_standing(cond_owners) if cond_owners else {}
    disputing: dict[str, set[tuple[str, str]]] = {}
    for r in file_rows:
        if r["cond_key"] and r["cond_key"] in holds.get(r["owner_id"], set()):
            disputing.setdefault(r["sha256"], set()).add((r["owner_id"], r["cond_key"]))

    def dispute_of(r: dict[str, Any]) -> bytes | None:
        keys = sorted(k for o, k in disputing.get(r["sha256"], ()) if o != r["owner_id"])
        return bytes.fromhex(keys[0]) if keys and not r["cond_key"] else None

    sealed_files = [
        sealmap.seal(sealmap.file_keys(sealer.record_key(int(r["id"])), generation),
                     sealmap.context(key_id, generation, "file", str(h)),
                     sealmap.encode_file_record(stamp_handle[r["stamp_id"]], sealer.stamp_key(r["stamp_id"]),
                                                {n: _rate_and_count(r, n) for n in SIM_LAYER_NAMES},
                                                bool(r["origin"]), ups.get(int(r["id"])),
                                                bytes.fromhex(r["cond_key"]) if r["cond_key"] else None,
                                                dispute_of(r)))
        for h, r in enumerate(file_order)]
    files_bin = b"".join(sealed_files)
    # owners and cases for every stamp at once: a few reads per build, not a few for each stamp (0.7)
    domains = store.verified_domains_of(oids, at=now)   # as of the notice
    owners = {oid: {"verified": any(not d["new"] for d in domains[oid]),
                    "identity": (store.identity_from(idents[oid]) or {}).get("label") or "Not on record"}
              for oid in domains}
    cases = store.cases_for(r["id"] for r in stamp_order)
    # What the origin rule needs, so that a client applies it as the registry does (0.7.2): the code-signing keys
    # each owner proved and no other owner proved, by the SHA-256 of the public key.
    standing = store.codesign_standing(oids)
    sealed_stamps = []
    for h, r in enumerate(stamp_order):
        case = cases[r["id"]]
        doc = {"name": names[r["id"]], "owner": r["owner_id"], "status": r["status"], "exclusive": bool(r["exclusive"]),
               "created": r["created"], "policy": json.loads(r["policy"]), "listed": bool(r["listed"]),
               "case": "under_review" if case and case.get("status") == "under_review" else None,
               "owner_verified": owners[r["owner_id"]]["verified"], "owner_identity": owners[r["owner_id"]]["identity"],
               "codesign_keys": sorted(standing[r["owner_id"]])[:sealmap.MAX_KEYS], "seq": int(r["seq"] or 0)}
        if r["listed"]:
            doc.update(title=r["title"], version=r["version"])
        sealed_stamps.append(sealmap.seal(sealmap.stamp_keys(sealer.stamp_key(r["id"]), generation),
                                          sealmap.context(key_id, generation, "stamp", str(h)),
                                          sealmap.encode_stamp_record(doc)))
    index = [leaves[i][:TOKEN_BYTES].hex() for i in range(0, size, tlog.TILE_WIDTH)]
    if evidence_out is not None and log_origin:
        need(2 * EVIDENCE_BUILD)
        room = EvidenceRoom(store, {oid for oid, o in owners.items() if o["verified"]}, evidence_rooms(quotas))
        evidence_out.update(_first_map_evidence(store, commits_list, stamp_rows, row_of, ups, holders, ignored, outputs,
                                                unusable, leaves, mem.at(size), index, sealed_files, sealed_stamps,
                                                handle, stamp_handle, generation, room))

    gdir = out_dir / str(generation)
    docs = {"index.json": _json(index), sealmap.FILE_DOC: files_bin, sealmap.STAMP_DOC: sealmap.encode_stamps(sealed_stamps),
            sealmap.OPEN_DOC: sealmap.opening_index(opening)}
    for name, data in docs.items():
        _write(gdir / name, data)
    for level, idx, width in tlog.tile_paths(size):
        _write(gdir / tlog.tile_path(level, idx, width), mem.tile(level, idx, size))
    for idx in range((size + tlog.TILE_WIDTH - 1) // tlog.TILE_WIDTH):
        width = tlog.tile_width(0, idx, size)
        _write(gdir / tlog.tile_path("entries", idx, width), tlog.encode_bundle(leaves[idx * 256:idx * 256 + width]))
    notice = {
        "format": sealmap.FORMAT,
        "generation": generation, "epoch": epoch, "key_id": key_id, "made": now,
        "tokens": {"suite": maptokens.SUITE, "key": key.public.hex(), "key_generation": key.generation},
        "expires": (epoch + 1) * EPOCH_SECONDS + GRACE_SECONDS,
        "token_bytes": TOKEN_BYTES, "layers": list(MAP_LAYERS),
        "shares": shares, "common_owners": common_owners, "seal_salt": salt.hex(),
        "map": {"size": size, "root": base64.b64encode(root).decode()},
        "records": {"files_root": sealmap.records_root(sealmap.decode_files(files_bin)).hex(),
                    "stamps_root": sealmap.records_root(sealed_stamps).hex()},   # one record shown by a path (0.7)
        "digests": {name: "sha256:" + hashlib.sha256(data).hexdigest() for name, data in sorted(docs.items())},
        "sizes": {name: len(data) for name, data in sorted(docs.items())},   # so a reader stops at the right length
        "stamps": len(stamp_rows), "files": len(file_rows),
    }
    _write(gdir / "notice.json", _json(notice))
    return notice


EVIDENCE_PER_UPLOAD = 256    # hashes an upload's first-map evidence covers at most
EVIDENCE_PER_BUILD = 4_096   # and a build: uploads left over get theirs at a later build, and date from it
# The most bytes of evidence, as it is served: for an upload in one build, for a build, and for the builds that one file
# of a mirror holds, those of 256 entries of the log. A hash takes some 7 KB. The bundle of the map that its leaf is in
# comes once for a build. It takes some 40 KB, and megabytes where very many files share their features. A reader takes
# no file or page longer than 64 MiB (0.7.8)
EVIDENCE_UPLOAD, EVIDENCE_BUILD, EVIDENCE_TILE = 4 << 20, 12 << 20, 40 << 20
EVIDENCE_SMALL = 128 << 10   # what is still left to an upload where others have taken the most: a few of its hashes
EVIDENCE_RECORD = 2_500      # what the evidence of a hash takes at least for each record of a file that it names
# And for all that is kept: as many bytes as this for each feature that the quotas allow an owner, the owners without a
# verified domain, and everyone. The database keeps it in half of them. Once half of such a room is taken, its oldest
# evidence goes, when it is so many seconds old. By then every mirror should have it, and mirrors keep it for good
EVIDENCE_PER_FEATURE, EVIDENCE_KEPT = 90, 2 * 86400
EVIDENCE_WINDOW = 6 * 3600   # evidence is written again at every build for this long after an upload's first:
#                              anchors come hourly, so one of its generations is the one checks read at an anchor,
#                              even when a few anchor runs fail. Builds come at most every MIN_INTERVAL
EVIDENCE_GIVE_UP = 7 * 86400  # an upload none of whose hashes could have evidence is tried for this long


def evidence_rooms(quotas: Iterable[int]) -> list[int]:
    """The bytes of evidence kept at most: of an owner without a verified domain, of one with, of all of those without,
    and of everyone. ``quotas``: the features that each may store. 0: as many as there are."""
    return [EVIDENCE_PER_FEATURE * q or 1 << 62 for q in quotas]


class EvidenceRoom:
    """What first-map evidence one build may still write. ``most``: evidence_rooms().

    An upload dates from its first evidence, so one project's must not keep another's waiting. Evidence that is written
    again fills at most half of each room, and the first of an upload three quarters. In the rest an upload has
    EVIDENCE_SMALL, or one hash where that takes more, and many uploads fit. Of the rooms that all share, an eighth is
    left to owners with a verified domain.

    A bundle of the map is public, and any project can make it long. So it counts for a build, a mirror's file and
    everyone, and in no owner's room. The bundles that owners without a verified domain bring count in their pool too,
    so that they take no more than it from what all share. Where bundles are long, a few builds could fill a mirror's
    file, and all others would wait for the next. So half of its room is there at its first entry, and the rest comes
    with its entries (0.7.8)."""

    def __init__(self, store: Store, verified: AbstractSet[str], most: list[int]) -> None:
        self.verified, self.most = verified, most
        by_owner, self.held, self.tile, place, brought = store.evidence_held()
        self.file = EVIDENCE_TILE * (tlog.TILE_WIDTH + place) // (2 * tlog.TILE_WIDTH)
        self.by_owner = Counter(by_owner)
        self.unproven = brought + sum(n for oid, n in by_owner.items() if oid not in verified)
        self.here = 0

    def fits(self, oid: str, had: int, blob: int, bundle: int, again: bool = False) -> bool:
        """Whether there is room for one more hash of an upload that took ``had`` bytes in this build: for its own
        evidence, and for the bundle if no other brought it. ``again``: the upload has evidence from an earlier build.
        In a build those come after all others."""
        proven, size = oid in self.verified, blob + bundle
        small = had + size <= EVIDENCE_SMALL or not (had or again)
        eighths = (6 if small else 4) if again else 8 if small else 6
        shared = eighths if proven or again else eighths - 1
        rooms = [(EVIDENCE_BUILD, 8 if again else shared, self.here + size),
                 (self.file, shared, self.tile + size), (self.most[3], shared, self.held + size),
                 (self.most[proven], eighths, self.by_owner[oid] + blob),
                 *([] if proven else [(self.most[2], eighths, self.unproven + size)])]
        return (had + size <= EVIDENCE_UPLOAD or not had) and all(n <= most * part // 8 for most, part, n in rooms)

    def take(self, oid: str, blob: int, bundle: int) -> None:
        self.by_owner[oid] += blob
        self.unproven += 0 if oid in self.verified else blob + bundle
        self.held += blob + bundle
        self.tile += blob + bundle
        self.here += blob + bundle


def _first_map_evidence(store: Store, commits: list[dict[str, Any]], stamp_rows: list[dict[str, Any]],
                        row_of: dict[int, dict[str, Any]], ups: dict[int, Any],
                        holders: dict[str, dict[bytes, AbstractSet[int]]], ignored: dict[str, set[bytes]],
                        outputs: dict[tuple[str, bytes], bytes], unusable: set[bytes],
                        leaves: list[bytes], view: Any, index: list[str], sealed_files: list[bytes],
                        sealed_stamps: list[bytes], handle: dict[int, int], stamp_handle: dict[str, int],
                        generation: int, room: EvidenceRoom) -> dict[str, Any]:
    """This generation's first-map evidence (docs/design/0.7-order-proofs.md), for each upload whose stamp is
    listed, active and exclusive now, and that has none yet or got its first less than EVIDENCE_WINDOW ago. For
    each of its files' exact hashes: the leaf filed under the hash's token with its path, the records its entry
    names with their paths, and the stamp's record with its path, sealed under keys from the hash's output, so
    only someone who holds the file and asks the token service finds and opens it. A hash that another stamp also
    held here, or that an earlier upload of the stamp already has evidence for, is left out. An upload whose stamp
    does not qualify now gets its evidence at a later build, and so does one for which there is no room. Uploads with
    no evidence yet come first. Each upload's evidence is packed by itself, so that it counts as its owner's, and goes
    with its stamp. The bundles that it needs are packed once for all. The hashes that take least come first, and what
    one takes is known before it is taken (0.7.8)."""
    stamps = {r["id"]: r for r in stamp_rows}
    ok = {sid for sid, r in stamps.items() if r["listed"] and r["status"] == "active" and r["exclusive"]}
    todo = [c for c in commits if c["stamp_id"] in ok and c["entry"] is not None and any(f in ups for f in c["files"])]
    made: dict[str, Any] = {"index": index, "uploads": [], "commits": [], "packed": None, "size": 0, "unproven": 0}
    if not todo:
        return made
    first, tried = store.evidenced(sorted({c["stamp_id"] for c in todo}))
    now = int(time.time())

    def wanted(seq: int) -> bool:   # again within the window of its first evidence, or until it is given up
        if seq in first:
            return now - first[seq] < EVIDENCE_WINDOW
        return seq not in tried or now - tried[seq] < EVIDENCE_GIVE_UP
    # uploads with none yet first. Within each kind, the oldest of every owner before the second of any, so that one
    # owner's many uploads keep no other's waiting (0.7.8)
    turns: Counter[tuple[bool, str]] = Counter()
    ranked = []
    for c in sorted((c for c in todo if wanted(c["seq"])), key=lambda c: c["seq"]):
        kind = (c["seq"] in first, stamps[c["stamp_id"]]["owner_id"])
        ranked.append(((kind[0], turns[kind], c["seq"]), c))
        turns[kind] += 1
    todo = [c for _key, c in sorted(ranked, key=lambda x: x[0])]
    if not todo:
        return made
    done = store.evidence_hashes(sorted({c["stamp_id"] for c in todo}))
    ftree = tlog.MemoryTree(tlog.leaf_hash(x) for x in sealed_files).at()
    stree = tlog.MemoryTree(tlog.leaf_hash(x) for x in sealed_stamps).at()
    n_hashes = 0
    weights: dict[int, int] = {}   # of the bundles that are not packed yet, and 0 of those that are
    packing = zlib.compressobj(1)
    packed = [packing.compress(b'{"bundles":{')]

    def bundle(b: int) -> bytes:   # what a lookup by a token reads, so a verifier can check it as a check does
        return tlog.encode_bundle(leaves[b * tlog.TILE_WIDTH:(b + 1) * tlog.TILE_WIDTH])
    for c in todo:
        sid, places = c["stamp_id"], {}
        for place, f in enumerate(c["files"]):
            r = row_of.get(f)
            if r is not None and f in ups and int(r["size"] or 0) >= MIN_EXACT_BYTES:
                places.setdefault(r["sha256"], []).append(place)
        if n_hashes + min(len(places), EVIDENCE_PER_UPLOAD) > EVIDENCE_PER_BUILD:
            break
        owner, again = stamps[sid]["owner_id"], c["seq"] in first
        sh = stamp_handle[sid]
        stamp_part = {"handle": sh, "sealed": sealed_stamps[sh].hex(),
                      "path": [p.hex() for p in stree.inclusion_proof(sh)]}
        others = set().union(*(h for u, h in done.get(sid, {}).items() if u < c["seq"]))   # earlier uploads' evidence
        found = []
        for sha in places:
            value = bytes.fromhex(sha)
            o = outputs.get(("exact", value))
            tok = o[:TOKEN_BYTES] if o else None
            if sha in others or value not in holders["exact"] or value in ignored["exact"] or tok is None \
                    or tok in unusable:
                continue
            i = bisect.bisect_left(leaves, tok)
            if i == len(leaves) or leaves[i][:TOKEN_BYTES] != tok:
                continue
            if any(row_of[g]["stamp_id"] != sid for g in holders["exact"][value]):   # another stamp held it here
                continue
            b = i // tlog.TILE_WIDTH
            if b not in weights:
                weights[b] = 2 * len(bundle(b))
            least = EVIDENCE_RECORD * len(holders["exact"][value])
            found.append((weights[b] + least, least, b, sha, i, o))
        had, own = 0, 0
        hashes, blobs = [], {}
        for _all, least, b, sha, i, o in sorted(found)[:EVIDENCE_PER_UPLOAD]:
            if not room.fits(owner, had, least, weights[b], again):
                continue
            named = sorted(holders["exact"][bytes.fromhex(sha)], key=lambda g: handle[g])
            body = {"upload": c["seq"], "commit_entry": c["entry"], "stamp_id": sid, "places": places[sha], "leaf": i,
                    "data": leaves[i].hex(), "path": [p.hex() for p in view.inclusion_proof(i)],
                    "records": [{"handle": handle[g], "sealed": sealed_files[handle[g]].hex(),
                                 "path": [p.hex() for p in ftree.inclusion_proof(handle[g])]} for g in named],
                    "stamp": stamp_part}
            name, sealed = sealmap.seal_first_map(o, generation, c["entry"], canonical_json(body))
            blob, weight = len(name) + 2 * len(sealed), weights[b]
            if not room.fits(owner, had, blob, weight, again):
                continue
            room.take(owner, blob, weight)
            had, own = had + blob + weight, own + blob
            if weight:
                packed.append(packing.compress(b'%s"%d":"%s"' % (b"," if made["size"] else b"", b,
                                                                 bundle(b).hex().encode())))
                made["size"], weights[b] = made["size"] + weight, 0
                made["unproven"] += 0 if owner in room.verified else weight
            hashes.append(sha)
            blobs[name] = sealed.hex()
        if hashes:
            made["commits"].append(c["entry"])
        if hashes or (c["seq"] not in tried and not found):   # a row says it was tried: one with none starts no window
            known = done.get(sid, {}).get(c["seq"], set())    # an earlier row of the upload names those
            made["uploads"].append({
                "upload": c["seq"], "stamp_id": sid, "hashes": [h for h in hashes if h not in known],
                "names": list(blobs), "size": own,
                "packed": zlib.compress(_json({"blobs": blobs}), 1) if hashes else None})
        n_hashes += len(hashes)
    if made["size"]:
        made["packed"] = b"".join([*packed, packing.compress(b"}}"), packing.flush()])
    return made


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


class MapService:
    """Keeps a current generation on disk and in the log. Rebuilds when the registry changes."""

    MIN_INTERVAL = 600   # seconds between generations at most

    def __init__(self, store: Store, out_dir: Path, limit: int = BUILD_LIMIT, key_generation: int = 1,
                 common_owners: int = 3, origin: str | None = None,
                 need: Callable[[int], None] = lambda size: None, quotas: tuple[int, int, int, int] = (0, 0, 0, 0)):
        self.store, self.need, self.quotas = store, need, quotas
        self._origin = origin
        # each upload's opening files, by week, with the length of what was kept then of files that were let go of
        self._open_cache: dict[tuple[int, int], tuple[int, dict[str, tuple[str, int]]]] = {}
        self.common_owners = common_owners
        self.key = TokenKey(store, key_generation)
        self.out_dir = out_dir
        self.limit = limit
        self._lock = threading.Lock()
        self._last_try = 0.0
        self._key_lock = threading.Lock()
        self._key_entry: dict[str, Any] | None = None
        self._latest: dict[str, Any] | None = None   # the newest whole generation, once read (0.7)
        self._latest_lock = threading.Lock()
        self._too_large: tuple[int, int] | None = None   # (epoch, log size) at which the map was too large to build
        self._log_size_seen = 0

    def origin(self) -> str | None:
        """The log's origin, which file records name their uploads' log by. The registry notes it at its start,
        so a map built elsewhere (grantstamp admin build-map) names the same log."""
        if self._origin is None:
            self._origin = self.store.meta_get("log_origin")
        return self._origin

    def key_entry(self) -> dict[str, Any]:
        """The log entry that holds the current token key's statement. When the newest such entry names another
        key, the statement is logged first. What is served is that entry's statement, so a client reads what the
        log holds, whenever the registry started."""
        with self._key_lock:
            key_id = self.key.key_id()
            if self._key_entry and self._key_entry["key_id"] == key_id:
                return self._key_entry
            row = self.store.db.one("SELECT l.seq, l.subject, o.payload FROM log l JOIN log_openings o ON o.seq = l.seq "
                                    "WHERE l.kind = ? ORDER BY l.seq DESC LIMIT 1", (maptokens.LOG_KIND,))
            if row and row["subject"] == key_id:
                seq, payload = int(row["seq"]), json.loads(row["payload"])
            else:
                payload = {"jws": self.key.statement, "key": self.key.public.hex(), "generation": self.key.generation}
                seq = int(self.store.log_append(maptokens.LOG_KIND, key_id, payload)["seq"])
            self._key_entry = {"key_id": key_id, "seq": seq, **payload}
            return self._key_entry

    def latest(self, *, fresh: bool = False) -> dict[str, Any] | None:
        """The newest logged notice: (its log entry and the notice itself, if this server still has it).

        Once a whole generation is read, it is kept in memory. Only this server logs new generations, and it
        reads the newest again each time it does. So the token service and /map/latest.json leave the database
        asleep (0.7). The sweep reads it fresh too, so a generation that another server logged, as while a
        deploy runs two, shows up at the next sweep."""
        held = self._latest
        if not fresh and self._whole(held):
            return held
        row = self.store.db.one("SELECT seq, digest FROM log WHERE kind = 'map.generation' ORDER BY seq DESC LIMIT 1")
        if not row:
            return None
        gen = self.store.meta_get("map_generation")
        f = self.out_dir / str(gen) / "notice.json" if gen else None
        notice = json.loads(f.read_bytes()) if f and f.is_file() else None
        if notice and digest_json(notice) != row["digest"]:
            notice = None
        out = {"seq": row["seq"], "digest": row["digest"], "notice": notice}
        with self._latest_lock:   # a read that began before a newer generation was held never puts back an older one
            now_held = self._latest
            if notice and (now_held is None or row["seq"] >= now_held["seq"]):
                self._latest = out
            elif fresh and not notice and now_held is not None and row["seq"] >= now_held["seq"]:
                self._latest = None   # the files of the newest generation are gone: nothing whole is held
        return out

    def held(self) -> dict[str, Any] | None:
        """What latest() gives, when a whole generation is held in memory: no read of the database (0.7.8)."""
        held = self._latest
        return held if self._whole(held) else None

    def _whole(self, held: dict[str, Any] | None) -> bool:
        return held is not None and (self.out_dir / str(held["notice"]["generation"]) / "notice.json").is_file()

    def busy(self) -> bool:
        """Whether a build, a restore or a refresh is running."""
        return self._lock.locked()

    def may_catch_up(self) -> bool:
        """Whether asking for a refresh now could bring anything. Not within MIN_INTERVAL of the last build, and
        not after a map too large to build here until the epoch or the log moves on: either would only read
        the database again for nothing (0.7)."""
        if self._latest is None and not self._last_try:
            return True                                  # nothing held, nothing tried: a restore may do it
        if time.time() - self._last_try < self.MIN_INTERVAL:
            return False
        return self._too_large != (epoch_of(), self._log_size_seen)

    def held_current(self) -> bool:
        """Whether a whole generation of this epoch is held in memory. If not, the map service has work to do:
        bring back the files after a restart, or build the new epoch's map."""
        held = self._latest
        return self._whole(held) and held["notice"].get("epoch") == epoch_of()

    def restore(self) -> dict[str, Any] | None:
        """Write the current generation's files again when this server lost them, without a new log entry.

        A host without a disk of its own (a free web service) starts with an empty folder after every
        restart. The map depends only on the database, the key and the time in its notice, so the same
        files can be built again. They count only if their notice is the one the log already holds.
        """
        row = self.store.db.one("SELECT seq, digest FROM log WHERE kind = 'map.generation' ORDER BY seq DESC LIMIT 1")
        saved = self.store.meta_get("map_notice")
        if not row or not saved:
            return None
        try:
            was = json.loads(saved)
        except ValueError:
            return None
        if digest_json(was) != row["digest"] or was.get("epoch") != epoch_of() or was.get("key_id") != self.key.key_id():
            return None
        if self.changed_since(row["seq"]):
            return None
        gen = int(was["generation"])
        try:
            salt = bytes.fromhex(str(was["seal_salt"]))
        except (KeyError, ValueError):
            return None                               # a map from before 0.7: a new generation is due
        trial = self.out_dir / f".restore-{gen}"      # built apart, so a host never sees files that do not count
        shutil.rmtree(trial, ignore_errors=True)
        try:
            notice = build(self.store, self.key, trial, gen, int(was["epoch"]), now=int(was["made"]), limit=self.limit,
                           common_owners=self.common_owners, salt=salt, log_origin=self.origin(),
                           open_cache=self._open_cache, open_dir=self.out_dir / sealmap.OPEN_DIR, need=self.need)
            if digest_json(notice) != row["digest"]:  # the data moved on without a log entry: a new generation is due
                return None
            shutil.rmtree(self.out_dir / str(gen), ignore_errors=True)
            (trial / str(gen)).rename(self.out_dir / str(gen))
        except RuntimeError:
            return None
        finally:
            shutil.rmtree(trial, ignore_errors=True)
        self.store.meta_set("map_generation", str(gen))
        return notice

    def bring_back(self) -> None:
        """At start: write the current generation's files again if this server lost them, and hold it in memory,
        without building a new one. A host without a disk of its own starts empty after every restart, and map
        and token requests do not run the sweep, so without this the map would wait for other work (0.7)."""
        if not self._lock.acquire(blocking=False):
            return
        try:
            latest = self.latest(fresh=True)
            if latest is not None and latest["notice"] is None and self.restore():
                self.latest(fresh=True)
        finally:
            self._lock.release()

    def needs_build(self) -> bool:
        latest = self.latest(fresh=True)
        if latest is None or latest["notice"] is None:
            return True
        if latest["notice"]["epoch"] != epoch_of():
            return True
        if latest["notice"].get("key_id") != self.key.key_id():   # made before key ids, or under a rotated key
            return True
        if latest["notice"].get("format") != sealmap.FORMAT:   # made by another version: 0.7.4, after a rollback
            return True
        if int(self.store.meta_get("map_outdated") or 0) >= latest["seq"]:   # Store.close_again (0.7.10)
            return True
        return self.changed_since(latest["seq"])

    def changed_since(self, seq: int) -> bool:
        """Whether the log holds anything after seq that a map could hold. A map generation, or the Bitcoin
        beacon every hour, changes nothing a map holds. Before 0.6.8 every beacon made a new generation, which
        mirrors could rarely copy before witnesses cosigned it. Until 0.6.9 a restart after a beacon did the
        same, and every deploy is a restart."""
        later = self.store.db.one("SELECT COUNT(*) AS n FROM log WHERE seq > ? AND kind NOT IN (?, ?)",
                                  (seq, "map.generation", BEACON))
        return bool(later and later["n"])

    def refresh(self, force: bool = False) -> dict[str, Any] | None:
        """Build and log a new generation if the registry changed. Never more often than MIN_INTERVAL.
        A forced build waits for one that is running. Any other call leaves it to that one."""
        if not self._lock.acquire(blocking=force):
            return None
        try:
            latest = self.latest(fresh=True)
            if latest is not None and latest["notice"] is None and not force and self.restore():
                self.latest(fresh=True)   # kept in memory again
                return None       # the files were lost (a restart): the same generation is back, nothing new to log
            if not force and (time.time() - self._last_try < self.MIN_INTERVAL or not self.needs_build()):
                return None
            self._last_try = time.time()
            self.key_entry()                    # the key's statement goes into the log before any map made with it
            gen = int(self.store.meta_get("map_generation") or 0) + 1
            size = self.store.db.one("SELECT COUNT(*) AS n FROM log")
            self._log_size_seen = int(size["n"]) if size else 0
            self.store.drop_evidence(evidence_rooms(self.quotas), int(time.time()) - EVIDENCE_KEPT)
            try:
                evidence: dict[str, Any] = {}
                notice = build(self.store, self.key, self.out_dir, gen, epoch_of(), limit=self.limit,
                               common_owners=self.common_owners, log_origin=self.origin(), open_cache=self._open_cache,
                               open_dir=self.out_dir / sealmap.OPEN_DIR, evidence_out=evidence, need=self.need,
                               quotas=self.quotas)
            except RuntimeError:
                self._too_large = (epoch_of(), self._log_size_seen)   # until the epoch or the log moves on
                raise
            with self.store.db.transaction():   # all three, or none: a generation is never left half recorded
                self.store.meta_set("map_generation", str(gen))
                self.store.meta_set("map_notice", _json(notice).decode())   # so a restart can write the same files again
                logged = self.store.log_append("map.generation", "map", notice)
                if evidence.get("uploads"):   # with the entry that logs the generation, or not at all
                    self.store.keep_first_maps(int(logged["seq"]), notice, evidence)
            for old in self.out_dir.iterdir() if self.out_dir.is_dir() else ():   # keep this one and the last
                if old.is_dir() and old.name.isdigit() and int(old.name) < gen - 1:
                    shutil.rmtree(old, ignore_errors=True)
            self._prune_openings(gen)
            self.latest(fresh=True)   # the new one, kept in memory
            return notice
        finally:
            self._lock.release()

    def _prune_openings(self, gen: int) -> None:
        """Keep the weeks of opening data that the generations kept here still list."""
        weeks = set()
        for g in (gen - 1, gen):
            try:
                weeks.add(int(json.loads((self.out_dir / str(g) / "notice.json").read_bytes())["epoch"]))
            except (OSError, ValueError, KeyError, TypeError):
                continue
        base = self.out_dir / sealmap.OPEN_DIR
        for week in base.iterdir() if base.is_dir() and weeks else ():
            if week.is_dir() and week.name.isdigit() and int(week.name) < min(weeks):
                shutil.rmtree(week, ignore_errors=True)
        for k in [k for k in self._open_cache if weeks and k[1] < min(weeks)]:
            del self._open_cache[k]

    def open_file(self, epoch: int, name: str) -> Path | None:
        """A file of opening data, or None: map/open/<epoch>/<name>, a name of 32 hex digits."""
        if not 0 <= epoch < 1 << 63 or not re.fullmatch(r"[0-9a-f]{32}", name):   # no file name is so long (0.7.8)
            return None
        f = self.out_dir / sealmap.OPEN_DIR / str(epoch) / name
        return f if f.is_file() else None

    def file(self, generation: int, path: str) -> Path | None:
        """A map file, or None. Only the file names a map has, and tile paths spelled exactly as the
        tile format spells them, inside this generation's folder."""
        if not 1 <= generation < 1 << 63:
            return None
        if path not in DOC_NAMES:
            try:
                level, index, width = tlog.parse_tile_path(path)
            except ValueError:
                return None
            if index >= 1 << 40 or tlog.tile_path(level, index, width) != path:
                return None
        base = (self.out_dir / str(generation)).resolve()
        f = (base / path).resolve()
        if not f.is_relative_to(base) or not f.is_file():
            return None
        return f
