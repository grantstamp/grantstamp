# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 The Grantstamp Authors
"""The check map: everything a check needs, in a form untrusted hosts can serve.

Every fingerprint feature is replaced by a *token*: a keyed hash under a key only the registry holds,
changed every week. A host that stores the map sees tokens, which say nothing about any file and
cannot be computed without asking the registry's token service, which rate-limits and counts every
feature. Exact SHA-256 hashes are tokens too, so the map cannot be used to look files up offline.

A *generation* of the map is a sorted list of (token, files that have it), published as a Merkle tree
in the same tile format as the log, with small JSON files beside it. The registry writes a notice
with the tree's root and the files' digests into the transparency log. A client checks the notice
against the witnessed log, then every byte it reads against the notice. So a host can refuse to
answer. It cannot add, change or hide a match: the sorted tree proves absence as well as presence.

What the map leaves out, on purpose:
- image hashes (a blinded 16-bit band can be enumerated, so they stay with the registry);
- owner names and contacts (owners appear by id, with their verified-domain flag and identity label);
- titles of unlisted stamps (they appear under an alias that changes with the key).

    /map/<generation>/notice.json    what the log entry commits to
    /map/<generation>/index.json     the first token of each entry bundle, for finding the right one
    /map/<generation>/files.json     per registered file: stamp, owner, sample rates and sizes
    /map/<generation>/stamps.json    per stamp: owner, status, policy, case, exclusive, title if listed
    /map/<generation>/owners.json    per owner: verified domain, identity label
    /map/<generation>/tile/...       the sorted (token, file references) leaves and their tree
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import shutil
import threading
import time
from pathlib import Path
from typing import Any

from grantstamp import tlog
from grantstamp.util import canonical_json, digest_json, i64_to_u64

from .beacons import KIND as BEACON
from .store import LAYER_IDS, SIM_LAYER_NAMES, Store

EPOCH_SECONDS = 7 * 86400          # the token key changes weekly
GRACE_SECONDS = 86400              # a client may still use last week's tokens for a day
TOKEN_BYTES = 16
MAP_LAYERS = ("exact", *SIM_LAYER_NAMES)
LAYER_BYTE = {"exact": 0, **{n: LAYER_IDS[n] for n in SIM_LAYER_NAMES}}
MAX_FEATURES = 200_000             # per call to the token service
BUILD_LIMIT = 400_000              # features: about what a 512 MB server can build; larger maps: admin build-map
DOC_NAMES = ("notice.json", "index.json", "files.json", "stamps.json", "owners.json")
STATUSES = ("active", "conflict")  # what matching counts, as in matching.match


def epoch_of(ts: float | None = None) -> int:
    return int((time.time() if ts is None else ts) // EPOCH_SECONDS)


class TokenKey:
    """The weekly token keys, derived from one master key kept in the database.

    The master key is read from the database every time, so a rotation made by another process (the
    admin command) takes effect at once. Its id goes into every notice and every token answer, so a
    client never mixes tokens and maps made under different keys.
    """

    def __init__(self, store: Store):
        self.store = store

    def master(self) -> bytes:
        v = self.store.meta_get("map_key")
        if v is None:
            self.store.db.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO NOTHING",
                                  ("map_key", secrets.token_hex(32)))
            v = self.store.meta_get("map_key")
        return bytes.fromhex(v)  # type: ignore[arg-type]

    def key_id(self) -> str:
        return hashlib.sha256(b"grantstamp map key id " + self.master()).hexdigest()[:16]

    def rotate(self) -> None:
        """A new master key: every token changes, and copies of old maps match nothing new."""
        self.store.meta_set("map_key", secrets.token_hex(32))

    def epoch_key(self, epoch: int) -> bytes:
        return hmac.new(self.master(), b"grantstamp map epoch v1" + epoch.to_bytes(8, "big"), hashlib.sha256).digest()

    def token(self, epoch_key: bytes, layer: str, value: bytes) -> bytes:
        return hmac.new(epoch_key, bytes([LAYER_BYTE[layer]]) + value, hashlib.sha256).digest()[:TOKEN_BYTES]

    def alias(self, epoch_key: bytes, sid: str) -> str:
        return "unlisted_" + hmac.new(epoch_key, b"alias " + sid.encode(), hashlib.sha256).hexdigest()[:16]


def feature_bytes(layer: str, text: str) -> bytes:
    """A feature as the token service receives it: hex SHA-256 for exact, hex u64 for the rest."""
    raw = bytes.fromhex(text)
    if len(raw) != (32 if layer == "exact" else 8):
        raise ValueError(f"bad {layer} feature")
    return raw


def tokens_for(key: TokenKey, epoch: int, request: dict[str, Any]) -> dict[str, list[str]]:
    ek = key.epoch_key(epoch)
    out: dict[str, list[str]] = {}
    total = 0
    for layer in MAP_LAYERS:
        values = request.get(layer) or []
        if not isinstance(values, list):
            raise ValueError(f"{layer} must be a list")
        total += len(values)
        if total > MAX_FEATURES:
            raise ValueError(f"at most {MAX_FEATURES} features per request")
        out[layer] = [key.token(ek, layer, feature_bytes(layer, str(v))).hex() for v in values]
    return out


# ---------------------------------------------------------------- building a generation
def _json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def build(store: Store, key: TokenKey, out_dir: Path, generation: int, epoch: int,
          now: int | None = None, limit: int = BUILD_LIMIT) -> dict[str, Any]:
    """Write one generation of the map into out_dir/<generation>/ and return its notice.

    The output depends only on the database and the key, so building again gives the same bytes.
    """
    now = int(time.time()) if now is None else now
    ek = key.epoch_key(epoch)
    db = store.db
    stamp_rows = db.query("SELECT id, owner_id, status, exclusive, listed, created, policy, title, version "
                          "FROM stamps WHERE status IN ('active', 'conflict') ORDER BY id")
    stamp_ids = [r["id"] for r in stamp_rows]
    file_rows = sorted(db.in_batches("SELECT id, stamp_id, owner_id, sha256, chunks_s, chunks_k, strings_s, strings_k, "
                                     "winnow_s, winnow_k, symbols_s, symbols_k, publisher FROM files "
                                     "WHERE stamp_id IN ({IN})", stamp_ids), key=lambda r: int(r["id"])) if stamp_ids else []
    ref_of = {int(r["id"]): i for i, r in enumerate(file_rows)}
    names = {r["id"]: (r["id"] if r["listed"] else key.alias(ek, r["id"])) for r in stamp_rows}

    postings: dict[bytes, set[int]] = {}
    for r in file_rows:
        postings.setdefault(key.token(ek, "exact", bytes.fromhex(r["sha256"])), set()).add(ref_of[int(r["id"])])
    layer_ids = [LAYER_IDS[n] for n in SIM_LAYER_NAMES]
    by_id = {v: k for k, v in LAYER_IDS.items()}
    if ref_of:   # count before loading anything, so a large registry is refused, not run out of memory
        count = sum(int(r["n"]) for r in db.in_batches(
            "SELECT COUNT(*) AS n FROM feats WHERE file_id IN ({IN}) AND layer IN (1, 2, 3, 5)", sorted(ref_of)))
        if count > limit:
            raise RuntimeError(f"the map has {count} features, more than {limit} to build here. "
                               "Run `grantstamp admin build-map` on a machine with more memory.")
        for f in db.in_batches("SELECT layer, h, file_id FROM feats WHERE file_id IN ({IN}) AND layer IN (1, 2, 3, 5)",
                               sorted(ref_of)):
            if int(f["layer"]) not in layer_ids:
                continue
            tok = key.token(ek, by_id[int(f["layer"])], i64_to_u64(int(f["h"])).to_bytes(8, "big"))
            postings.setdefault(tok, set()).add(ref_of[int(f["file_id"])])

    leaves = [canonical_json([t.hex(), sorted(refs)]) for t, refs in sorted(postings.items())]
    mem = tlog.MemoryTree(tlog.leaf_hash(x) for x in leaves)
    size = len(leaves)
    root = mem.at(size).root()

    files = [{"stamp": names[r["stamp_id"]], "owner": r["owner_id"], "signed": bool(r["publisher"]),
              **{f"{n}_{x}": r[f"{n}_{x}"] for n in SIM_LAYER_NAMES for x in ("s", "k")}} for r in file_rows]
    stamps: dict[str, Any] = {}
    for r in stamp_rows:
        case = store.case_for_stamp(r["id"])
        doc = {"owner": r["owner_id"], "status": r["status"], "exclusive": bool(r["exclusive"]),
               "created": r["created"], "policy": json.loads(r["policy"]), "listed": bool(r["listed"]),
               "case": "under_review" if case and case.get("status") == "under_review" else None}
        if r["listed"]:
            doc.update(title=r["title"], version=r["version"])
        stamps[names[r["id"]]] = doc
    owners: dict[str, Any] = {}
    for oid in sorted({r["owner_id"] for r in stamp_rows}):
        o = store.owner_public(oid) or {}
        ident = o.get("identity") or {}
        owners[oid] = {"verified": bool(o.get("verified")), "identity": ident.get("label") or "Not on record"}
    index = [json.loads(leaves[i])[0] for i in range(0, size, tlog.TILE_WIDTH)]

    gdir = out_dir / str(generation)
    docs = {"files.json": _json(files), "stamps.json": _json(stamps), "owners.json": _json(owners),
            "index.json": _json(index)}
    for name, data in docs.items():
        _write(gdir / name, data)
    for level, idx, width in tlog.tile_paths(size):
        _write(gdir / tlog.tile_path(level, idx, width), mem.tile(level, idx, size))
    for idx in range((size + tlog.TILE_WIDTH - 1) // tlog.TILE_WIDTH):
        width = tlog.tile_width(0, idx, size)
        _write(gdir / tlog.tile_path("entries", idx, width), tlog.encode_bundle(leaves[idx * 256:idx * 256 + width]))
    notice = {
        "generation": generation, "epoch": epoch, "key_id": key.key_id(), "made": now,
        "expires": (epoch + 1) * EPOCH_SECONDS + GRACE_SECONDS,
        "token_bytes": TOKEN_BYTES, "layers": list(MAP_LAYERS),
        "map": {"size": size, "root": base64.b64encode(root).decode()},
        "digests": {name: "sha256:" + hashlib.sha256(data).hexdigest() for name, data in sorted(docs.items())},
        "stamps": len(stamps), "files": len(files),
    }
    _write(gdir / "notice.json", _json(notice))
    return notice


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


class MapService:
    """Keeps a current generation on disk and in the log. Rebuilds when the registry changes."""

    MIN_INTERVAL = 600   # seconds between generations at most

    def __init__(self, store: Store, out_dir: Path, limit: int = BUILD_LIMIT):
        self.store = store
        self.key = TokenKey(store)
        self.out_dir = out_dir
        self.limit = limit
        self._lock = threading.Lock()
        self._last_try = 0.0

    def latest(self) -> dict[str, Any] | None:
        """The newest logged notice: (its log entry and the notice itself, if this server still has it)."""
        row = self.store.db.one("SELECT seq, digest FROM log WHERE kind = 'map.generation' ORDER BY seq DESC LIMIT 1")
        if not row:
            return None
        gen = self.store.meta_get("map_generation")
        f = self.out_dir / str(gen) / "notice.json" if gen else None
        notice = json.loads(f.read_bytes()) if f and f.is_file() else None
        if notice and digest_json(notice) != row["digest"]:
            notice = None
        return {"seq": row["seq"], "digest": row["digest"], "notice": notice}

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
            notice = build(self.store, self.key, self.out_dir, gen, int(was["epoch"]), now=int(was["made"]), limit=self.limit)
        except RuntimeError:
            return None
        if digest_json(notice) != row["digest"]:      # the data moved on without a log entry: a new generation is due
            shutil.rmtree(self.out_dir / str(gen), ignore_errors=True)
            return None
        self.store.meta_set("map_generation", str(gen))
        return notice

    def needs_build(self) -> bool:
        latest = self.latest()
        if latest is None or latest["notice"] is None:
            return True
        if latest["notice"]["epoch"] != epoch_of():
            return True
        if latest["notice"].get("key_id") != self.key.key_id():   # made before key ids, or under a rotated key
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
            latest = self.latest()
            if latest is not None and latest["notice"] is None and not force and self.restore():
                return None       # the files were lost (a restart): the same generation is back, nothing new to log
            if not force and (time.time() - self._last_try < self.MIN_INTERVAL or not self.needs_build()):
                return None
            self._last_try = time.time()
            gen = int(self.store.meta_get("map_generation") or 0) + 1
            notice = build(self.store, self.key, self.out_dir, gen, epoch_of(), limit=self.limit)
            with self.store.db.transaction():   # all three, or none: a generation is never left half recorded
                self.store.meta_set("map_generation", str(gen))
                self.store.meta_set("map_notice", _json(notice).decode())   # so a restart can write the same files again
                self.store.log_append("map.generation", "map", notice)
            for old in self.out_dir.iterdir() if self.out_dir.is_dir() else ():   # keep this one and the last
                if old.is_dir() and old.name.isdigit() and int(old.name) < gen - 1:
                    shutil.rmtree(old, ignore_errors=True)
            return notice
        finally:
            self._lock.release()

    def file(self, generation: int, path: str) -> Path | None:
        """A map file, or None. Only the file names a map has, and tile paths spelled exactly as the
        tile format spells them, inside this generation's folder."""
        if generation < 1:
            return None
        if path not in DOC_NAMES:
            try:
                level, index, width = tlog.parse_tile_path(path)
            except ValueError:
                return None
            if tlog.tile_path(level, index, width) != path:
                return None
        base = (self.out_dir / str(generation)).resolve()
        f = (base / path).resolve()
        if not f.is_relative_to(base) or not f.is_file():
            return None
        return f
