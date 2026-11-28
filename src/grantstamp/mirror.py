# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Read the registry's log from anywhere, check it, and copy it.

A mirror is a folder of static files that any web host can serve:

    checkpoint                  the signed tree size and root, with witness cosignatures
    tile/...                    hashes and entries (c2sp.org/tlog-tiles)
    records/<stamp id>.json     the public record of each listed stamp: what /v1/stamps/<id> and
                                /v1/stamps/<id>/proof return
    records/index.json          a short summary of every record, for search pages
    policy                      the log key and witness policy the mirror was checked against

Nothing here trusts the place it reads from. The checkpoint must carry the pinned log key's
signature and enough witness cosignatures. Every tile and entry must hash up to that checkpoint.
Every record must carry its owner's signatures and match the log. A dishonest mirror can only
refuse to answer, or answer with old data, which a freshness limit catches.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any, Iterator

import httpx

from . import note, tlog
from .util import canonical_json, home_dir, sha256_hex

GENESIS = "0" * 64


class LogError(ValueError):
    """The log, a mirror or a record failed a check. The message says which and why."""


# ---------------------------------------------------------------- where files come from
class Source:
    """One or more places that serve the same files: https URL prefixes or local folders.

    Immutable files (tiles, entries, records) are taken from the first place that has them.
    The checkpoint is always read from the first place, which should be the freshest.
    """

    def __init__(self, *where: str, http: httpx.Client | None = None, timeout: float = 30.0):
        if not where:
            raise ValueError("no source given")
        self.where = [w.rstrip("/") for w in where]
        self.http = http or httpx.Client(timeout=timeout, follow_redirects=True,
                                         headers={"accept-encoding": "gzip, identity"})

    def _one(self, base: str, path: str) -> bytes | None:
        if base.startswith(("https://", "http://")):
            r = self.http.get(f"{base}/{path}")
            if r.status_code == 404:
                return None
            r.raise_for_status()
            return r.content
        f = Path(base) / path
        return f.read_bytes() if f.is_file() else None

    def get(self, path: str, *, first_only: bool = False) -> bytes:
        errors = []
        for base in self.where[:1] if first_only else self.where:
            try:
                data = self._one(base, path)
            except (httpx.HTTPError, OSError) as exc:
                errors.append(f"{base}: {exc}")
                continue
            if data is not None:
                return data
        raise FileNotFoundError(f"{path} not found" + (f" ({'; '.join(errors)})" if errors else ""))

    def maybe(self, path: str) -> bytes | None:
        try:
            return self.get(path)
        except FileNotFoundError:
            return None


# ---------------------------------------------------------------- which log to trust
def _safe(origin: str) -> str:
    return "".join(c if c.isalnum() or c in ".-" else "_" for c in origin)


def pinned_policy(origin: str) -> note.Policy | None:
    """The policy pinned for this log: the user's own copy first, then one shipped with the package."""
    mine = home_dir() / "logs" / _safe(origin) / "policy"
    if mine.is_file():
        return note.Policy.parse(mine.read_text())
    shipped = resources.files("grantstamp").joinpath("logs", _safe(origin) + ".policy")
    if shipped.is_file():
        return note.Policy.parse(shipped.read_text())
    return None


def pin(registry: str, http: httpx.Client | None = None) -> note.Policy:
    """Fetch a registry's log policy and pin it (trust on first use). Prefer a policy file you got
    from a source you trust; this is the fallback."""
    h = http or httpx.Client(timeout=30)
    r = h.get(registry.rstrip("/") + "/v1/log/policy")
    r.raise_for_status()
    policy = note.Policy.parse(r.text)
    if len(policy.logs) != 1:
        raise LogError("the registry's policy should name exactly one log key")
    d = home_dir() / "logs" / _safe(policy.logs[0].name)
    d.mkdir(parents=True, exist_ok=True)
    old = d / "policy"
    if old.is_file() and note.Policy.parse(old.read_text()).logs[0].vkey != policy.logs[0].vkey:
        raise LogError("the registry now names a different log key than the one pinned before. "
                       f"If the change is expected, delete {old} and pin again.")
    _write_atomic(old, policy.text().encode())
    return policy


def _last_seen_path(origin: str) -> Path:
    return home_dir() / "logs" / _safe(origin) / "checkpoint"


def last_seen(origin: str, policy: note.Policy) -> note.Checkpoint | None:
    f = _last_seen_path(origin)
    if not f.is_file():
        return None
    try:
        return note.verify_checkpoint(f.read_text(), policy).checkpoint
    except ValueError:
        return None


def remember(opened: "OpenedLog") -> None:
    f = _last_seen_path(opened.checkpoint.origin)
    f.parent.mkdir(parents=True, exist_ok=True)
    old = last_seen(opened.checkpoint.origin, opened.policy)
    if old is None or opened.checkpoint.size >= old.size:
        _write_atomic(f, opened.note.encode())


# ---------------------------------------------------------------- opening a log
@dataclass
class OpenedLog:
    source: Source
    policy: note.Policy
    note: str
    verified: note.VerifiedCheckpoint
    tiles: tlog.TileTree

    @property
    def checkpoint(self) -> note.Checkpoint:
        return self.verified.checkpoint

    @property
    def tree(self) -> tlog.Tree:
        return self.tiles.tree()

    def bundle(self, index: int) -> list[bytes]:
        """The entries of one bundle, each checked against the verified tiles."""
        width = tlog.tile_width(0, index, self.checkpoint.size)
        if width == 0:
            raise LogError("no such entry bundle")
        entries = tlog.decode_bundle(self.source.get(tlog.tile_path("entries", index, width)))
        if len(entries) != width:
            raise LogError(f"entry bundle {index} has {len(entries)} entries, expected {width}")
        for j, e in enumerate(entries):
            if tlog.leaf_hash(e) != self.tiles.subtree(0, index * tlog.TILE_WIDTH + j):
                raise LogError(f"entry {index * tlog.TILE_WIDTH + j + 1} does not match the signed tree")
        return entries

    def entries(self, after: int = 0) -> Iterator[dict[str, Any]]:
        """Log entries with seq > after, in order, each checked against the signed tree."""
        size = self.checkpoint.size
        for index in range(after // tlog.TILE_WIDTH, (size + tlog.TILE_WIDTH - 1) // tlog.TILE_WIDTH):
            for j, raw in enumerate(self.bundle(index)):
                seq = index * tlog.TILE_WIDTH + j + 1
                if seq > after:
                    e = json.loads(raw)
                    if e.get("seq") != seq:
                        raise LogError(f"entry at position {seq} says it is entry {e.get('seq')}")
                    yield e


def open_log(source: Source, policy: note.Policy, *, max_age: int | None = None,
             last: note.Checkpoint | None = None, now: int | None = None,
             checkpoint_from: Source | None = None) -> OpenedLog:
    """Check a source's checkpoint and its tree. With last, also check the source has not rewritten
    the history that was seen before, and is not showing an older view than that.

    checkpoint_from: read the checkpoint there, and tiles from source (for example a local copy first).
    """
    text = (checkpoint_from or source).get("checkpoint", first_only=True).decode("utf-8")
    try:
        verified = note.verify_checkpoint(text, policy, max_age=max_age, now=now)
    except ValueError as exc:
        raise LogError(f"checkpoint: {exc}") from exc
    cp = verified.checkpoint
    tiles = tlog.TileTree(cp.size, lambda p: source.get(p))
    try:
        if tiles.tree().root() != cp.root:
            raise LogError("the tiles do not add up to the signed root")
        if last is not None and last.origin == cp.origin:
            if cp.size < last.size:
                raise LogError(f"this source shows {cp.size} entries, but {last.size} were seen before: it is behind")
            proof = tiles.tree().consistency_proof(last.size)
            if not tlog.verify_consistency(last.size, cp.size, last.root, cp.root, proof):
                raise LogError("this log is not consistent with the one seen before: history was rewritten")
    except (FileNotFoundError, ValueError) as exc:
        if isinstance(exc, LogError):
            raise
        raise LogError(f"tiles: {exc}") from exc
    return OpenedLog(source, policy, text, verified, tiles)


def check_chain(entries: list[dict[str, Any]], prev: str = GENESIS, start: int = 1) -> dict[int, str]:
    """The 0.3 hash chain inside the entries: each entry names the one before. Returns seq -> hash."""
    hash_at = {start - 1: prev}
    for e in entries:
        body = {k: e[k] for k in ("seq", "ts", "kind", "subject", "digest", "prev")}
        if e["seq"] != start or e["prev"] != prev or sha256_hex(canonical_json(body)) != e["hash"]:
            raise LogError(f"the hash chain breaks at entry {e['seq']}")
        prev, start = e["hash"], start + 1
        hash_at[e["seq"]] = prev
    return hash_at


# ---------------------------------------------------------------- copying
def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _write_once(path: Path, data: bytes) -> bool:
    """Tiles never change. A different tile at the same path means two different histories."""
    if path.is_file():
        if path.read_bytes() != data:
            raise LogError(f"{path} already holds different content: two different histories of the log")
        return False
    _write_atomic(path, data)
    return True


def private_subject(sid: str) -> str:
    return "sha256:" + sha256_hex(sid.encode())


def summary(rec: dict[str, Any]) -> dict[str, Any]:
    s, o = rec["stamp"], rec["stamp"].get("owner") or {}
    return {"id": s["id"], "title": s.get("title"), "version": s.get("version"), "kind": s.get("kind"),
            "status": s.get("status"), "files": s.get("files"), "created": s.get("created"),
            "owner": {"id": o.get("id"), "name": o.get("name"), "verified": bool(o.get("verified")),
                      "identity": (o.get("identity") or {}).get("label")}}


def _checkpoint_at(src: Source, policy: note.Policy) -> note.Checkpoint | None:
    try:
        return note.verify_checkpoint(src.get("checkpoint", first_only=True).decode("utf-8"), policy).checkpoint
    except (FileNotFoundError, ValueError, UnicodeDecodeError):
        return None


def pull(source: Source, dest: str | Path, policy: note.Policy, *, also: tuple[str, ...] | list[str] = (),
         registry: str | None = None, max_age: int | None = None, audit_record=None) -> dict[str, Any]:
    """Bring a mirror folder up to date from a source, checking everything on the way.

    The checkpoint comes from source. Files that never change (tiles, full entry bundles) are read from
    the folder itself first, then from the places in also (for example the mirror's own published
    copy), and only then from source, so an update fetches little more than what is new.

    registry: the registry's URL, to fetch records that changed. Without it, records are copied from
    the source (another mirror). audit_record(sid, record, hash_at) returns a list of problems.
    """
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    local = Source(str(dest), http=source.http)
    seeds = [Source(a, http=source.http) for a in also]
    before = _checkpoint_at(local, policy)
    baseline: Source | None = local if before else None
    if before is None:
        for sd in seeds:
            before = _checkpoint_at(sd, policy)
            if before:
                baseline = sd
                break
    files = Source(str(dest), *also, *source.where, http=source.http)
    opened = open_log(files, policy, max_age=max_age, last=before, checkpoint_from=source)
    cp = opened.checkpoint
    report: dict[str, Any] = {"origin": cp.origin, "size": cp.size, "before": before.size if before else 0,
                              "tiles_written": 0, "records": 0, "records_updated": 0, "records_removed": 0,
                              "problems": []}

    # every entry, checked against the signed tree, then the whole tree rebuilt here
    mem = tlog.MemoryTree()
    raw_entries: list[bytes] = []
    for index in range((cp.size + tlog.TILE_WIDTH - 1) // tlog.TILE_WIDTH):
        for raw in opened.bundle(index):
            raw_entries.append(raw)
            mem.append(tlog.leaf_hash(raw))
    if mem.at(cp.size).root() != cp.root:
        raise LogError("the entries do not add up to the signed root")
    entries = [json.loads(r) for r in raw_entries]
    hash_at = check_chain(entries)
    for level, index, width in tlog.tile_paths(cp.size):
        report["tiles_written"] += _write_once(dest / tlog.tile_path(level, index, width), mem.tile(level, index, cp.size))
    for index in range((cp.size + tlog.TILE_WIDTH - 1) // tlog.TILE_WIDTH):
        width = tlog.tile_width(0, index, cp.size)
        start = index * tlog.TILE_WIDTH
        report["tiles_written"] += _write_once(dest / tlog.tile_path("entries", index, width),
                                               tlog.encode_bundle(raw_entries[start:start + width]))

    # records of listed stamps: refresh the ones the new entries touch
    rec_dir = dest / "records"
    rec_dir.mkdir(exist_ok=True)
    held = {p.stem: json.loads(p.read_text()) for p in rec_dir.glob("stamp_*.json")}
    if baseline is not None and baseline is not local:   # start from the published copy's records
        idx = baseline.maybe("records/index.json")
        for s in (json.loads(idx).get("stamps", []) if idx else []):
            raw = baseline.maybe(f"records/{s['id']}.json")
            if raw and s["id"] not in held:
                rec = json.loads(raw)
                if not (audit_record(s["id"], rec, hash_at) if audit_record else []):
                    _write_atomic(rec_dir / f"{s['id']}.json", json.dumps(rec, sort_keys=True).encode())
                    held[s["id"]] = rec
    fresh = entries[(before.size if before else 0):]
    changed = {e["subject"] for e in fresh}
    wanted = {sid for sid, r in held.items()
              if sid in changed or private_subject(sid) in changed or (r["stamp"].get("owner") or {}).get("id") in changed}
    wanted |= {s for s in changed if s.startswith("stamp_")}   # new or newly listed; unlisted ones are skipped below
    for sid in sorted(wanted):
        rec = _fetch_record(source, registry, sid)
        if rec is None or rec["stamp"].get("listed") is False:
            if (rec_dir / f"{sid}.json").exists():
                (rec_dir / f"{sid}.json").unlink()
                report["records_removed"] += 1
            held.pop(sid, None)
            continue
        problems = audit_record(sid, rec, hash_at) if audit_record else []
        if problems:
            report["problems"].append(f"{sid}: " + "; ".join(problems))
            continue
        _write_atomic(rec_dir / f"{sid}.json", json.dumps(rec, sort_keys=True).encode())
        held[sid] = rec
        report["records_updated"] += 1
    report["records"] = len(held)
    index_doc = {"origin": cp.origin, "size": cp.size, "updated": int(time.time()),
                 "stamps": sorted((summary(r) for r in held.values()), key=lambda x: -(x["created"] or 0))}
    _write_atomic(rec_dir / "index.json", json.dumps(index_doc, sort_keys=True).encode())
    _write_atomic(dest / "policy", policy.text().encode())
    _write_atomic(dest / "checkpoint", opened.note.encode())   # last, so it never names tiles not yet written
    return report


def _fetch_record(source: Source, registry: str | None, sid: str) -> dict[str, Any] | None:
    if registry:
        h = source.http
        base = registry.rstrip("/")
        r = h.get(f"{base}/v1/stamps/{sid}")
        if r.status_code == 404:
            return None
        r.raise_for_status()
        p = h.get(f"{base}/v1/stamps/{sid}/proof")
        p.raise_for_status()
        return {"stamp": r.json(), "proof": p.json()}
    data = source.maybe(f"records/{sid}.json")
    return json.loads(data) if data else None



# ---------------------------------------------------------------- auditing from a mirror
def audit(source: Source, policy: note.Policy, stamps: list[str] | tuple[str, ...] = (), *,
          max_age: int | None = None, check_dns: bool = False, dns_lookup=None,
          use_last_seen: bool = True) -> dict[str, Any]:
    """Check the log and some stamps using only a mirror (or the registry's own /log files).

    The log must be signed by the pinned key, cosigned by enough witnesses, add up to its root, and
    extend the last checkpoint this computer saw. Each stamp's record must carry its owner's
    signatures and match the log. Raises LogError when the log itself fails.
    """
    from .client import Client

    origin = policy.logs[0].name if policy.logs else ""
    last = last_seen(origin, policy) if use_last_seen else None
    opened = open_log(source, policy, max_age=max_age, last=last)
    entries = list(opened.entries())
    hash_at = check_chain(entries)
    report: dict[str, Any] = {
        "origin": opened.checkpoint.origin, "ok": True,
        "log": {"entries": opened.checkpoint.size, "root": opened.checkpoint.root.hex(),
                "cosigned_by": sorted(opened.verified.cosigned), "fresh_at": opened.verified.fresh_at,
                "extends_last_seen": last.size if last else None},
        "stamps": [],
    }
    checker = Client("https://mirror.invalid", http=source.http)   # never contacted: records come from the mirror
    for sid in stamps:
        raw = source.maybe(f"records/{sid}.json")
        if raw is None:
            report["stamps"].append({"stamp": sid, "title": None, "status": None, "owner": None, "owner_signed": False,
                                     "claims": 0, "domains": [], "notes": [],
                                     "problems": ["this mirror has no record of the stamp (unlisted, or not copied yet)"]})
            continue
        rec = json.loads(raw)
        report["stamps"].append(checker._audit_stamp(sid, hash_at, dns_lookup, check_dns,
                                                      proof=rec["proof"], pub=rec["stamp"]))
    report["ok"] = not any(s["problems"] for s in report["stamps"])
    if use_last_seen:
        remember(opened)
    return report


def record_problems(sid: str, rec: dict[str, Any], hash_at: dict[int, str]) -> list[str]:
    """The checks a mirror runs on a record before copying it."""
    from .client import Client

    res = Client("https://mirror.invalid")._audit_stamp(sid, hash_at, None, False, proof=rec["proof"], pub=rec["stamp"])
    return res["problems"]
