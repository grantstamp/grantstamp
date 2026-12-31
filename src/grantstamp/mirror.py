# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Read the registry's log from anywhere, check it, and copy it.

A mirror is a folder of static files that any web host can serve:

    checkpoint                  the signed tree size and root, with witness cosignatures
    tile/...                    hashes and entries (c2sp.org/tlog-tiles)
    records/<stamp id>.json     the public record of each listed stamp: what /v1/stamps/<id> and
                                /v1/stamps/<id>/proof return
    records/index.json          a short summary of every record, for search pages
    payloads/<tile>.json        public payloads an order proof reads, exactly as the log holds them, for each
                                tile of 256 entries: each beacon's Bitcoin headers and each upload's commitment (0.7)
    first-maps/<tile>.json      each map generation's first-map evidence, sealed, for each tile of 256 entries (0.7)
    policy                      the log key and witness policy the mirror was checked against

Nothing here trusts the place it reads from. The checkpoint must carry the pinned log key's
signature and enough witness cosignatures. Every tile and entry must hash up to that checkpoint.
Every record must carry its owner's signatures and match the log. A dishonest mirror can only
refuse to answer, or answer with old data, which a freshness limit catches.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlencode

import httpx

from . import note, tlog
from .crypto import SignatureError, jws_decode_unverified
from .util import canonical_json, digest_json, home_dir, loads, sha256_hex

GENESIS = "0" * 64
REGISTRIES_KINDS = ("registries.root", "registries.list")   # the project's signed list of registries (0.7)
REGISTRIES_SUBJECT = re.compile(r"sha256:[0-9a-f]{64}")
REGISTRIES_LIMIT = 1 << 20   # a root or a list is small: a host that sends more is cut off
BEACON_KIND = "bitcoin.beacon"
BEACON_LIMIT = 1 << 20       # a beacon's headers: about 80 bytes for each block since the one before
BEACON_PAGE = 50             # beacons the registry gives in one answer
COMMIT_PAGE = 200            # commitment entries the registry gives in one answer
PAYLOAD_ROUTES = {BEACON_KIND: ("/v1/bitcoin/beacons", "beacons", BEACON_PAGE),
                  "stamp.commit": ("/v1/log/commits", "commits", COMMIT_PAGE),
                  "stamp.roots": ("/v1/log/commits", "commits", COMMIT_PAGE)}   # whose payloads mirrors copy (0.7)
PAYLOADS_LIMIT = 64 << 20    # one tile's payloads, or one page of first-map documents
FIRST_MAPS_PAGE = 50         # first-map documents asked for at a time: one at a time when that is too long to read
CHECKPOINT_LIMIT = 64 << 10  # a signed checkpoint with its cosignatures is well under a kilobyte or two
TILE_LIMIT = 8 << 10         # a full tile is 256 hashes of 32 bytes
BUNDLE_LIMIT = 16 << 20      # 256 entries, each a few hundred bytes: a host that sends more is cut off
COMMIT_LIMIT = 16 << 10      # an upload's commitment entry's payload: a root, a count and an entry
ERROR_LIMIT = 64 << 10       # an error's body, read so that a caller can see why: a registry that rests says until when


class LogError(ValueError):
    """The log, a mirror or a record failed a check. The message says which and why."""


def raise_for_status(r: httpx.Response) -> None:
    """r.raise_for_status() for a response read as it comes. The error's body is read first, up to ERROR_LIMIT, so
    that whoever catches the error can read why: a registry that rests says until when. A longer one is not kept."""
    if r.is_success:
        return
    body = bytearray()
    for part in r.iter_bytes():
        body += part
        if len(body) > ERROR_LIMIT:
            body = bytearray()
            break
    headers = [(k, v) for k, v in r.headers.items()
               if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")]
    httpx.Response(r.status_code, headers=headers, content=bytes(body), request=r.request).raise_for_status()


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

    def _one(self, base: str, path: str, limit: int | None = None) -> bytes | None:
        if base.startswith(("https://", "http://")):
            if limit is None:
                r = self.http.get(f"{base}/{path}")
                if r.status_code == 404:
                    return None
                r.raise_for_status()
                return r.content
            with self.http.stream("GET", f"{base}/{path}") as r:   # decoded as it comes, so a bomb stops early
                if r.status_code == 404:
                    return None
                raise_for_status(r)
                out = bytearray()
                for part in r.iter_bytes():
                    out += part
                    if len(out) > limit:
                        raise OSError(f"{path} is longer than the {limit} bytes it can be")
                return bytes(out)
        f = Path(base) / path
        if not f.is_file():
            return None
        if limit is not None and f.stat().st_size > limit:
            raise OSError(f"{path} is longer than the {limit} bytes it can be")
        return f.read_bytes()

    def get(self, path: str, *, first_only: bool = False, limit: int | None = None) -> bytes:
        from .client import RegistryError, resting_until

        errors, resting = [], None
        for base in self.where[:1] if first_only else self.where:
            try:
                data = self._one(base, path, limit)
            except httpx.HTTPStatusError as exc:
                resting = resting_until(exc.response) or resting
                errors.append(f"{base}: {exc}")
                continue
            except (httpx.HTTPError, OSError) as exc:
                errors.append(f"{base}: {exc}")
                continue
            if data is not None:
                return data
        if resting is not None:   # a registry that rests to stay within its free plan: try again when it opens
            raise RegistryError(503, f"{path}: the registry is resting", resting)
        raise FileNotFoundError(f"{path} not found" + (f" ({'; '.join(errors)})" if errors else ""))

    def maybe(self, path: str, *, limit: int | None = None) -> bytes | None:
        try:
            return self.get(path, limit=limit)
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
    """The newest checkpoint this computer accepted for the log. Only the log's signature is checked
    again: a change to the witness policy must not erase the floor that stops rollbacks."""
    f = _last_seen_path(origin)
    if not f.is_file():
        return None
    try:
        text, _ = note.split_note(f.read_text())
        cp = note.Checkpoint.parse(text)
        note.verify_note(f.read_text(), [v for v in policy.logs if v.name == cp.origin])
        return cp
    except ValueError:
        return None


def remember(opened: "OpenedLog") -> None:
    """Keep the checkpoint as the new floor. open_log has already proven it extends the old one."""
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
        entries = tlog.decode_bundle(self.source.get(tlog.tile_path("entries", index, width), limit=BUNDLE_LIMIT))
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
                    e = read_entry(raw, seq)
                    if e.get("seq") != seq:
                        raise LogError(f"entry at position {seq} says it is entry {e.get('seq')}")
                    yield e


def read_entry(raw: bytes, seq: int) -> dict[str, Any]:
    """A log entry as the protocol writes it: an object that reads as loads reads. The bytes are the ones the signed
    tree holds, so one that does not read is the log's own failing."""
    try:
        e = loads(raw)
    except ValueError as exc:
        raise LogError(f"entry {seq} does not read: {exc}") from None
    if not isinstance(e, dict):
        raise LogError(f"entry {seq} is not an object")
    return e


def open_log(source: Source, policy: note.Policy, *, max_age: int | None = None,
             last: note.Checkpoint | None = None, now: int | None = None,
             checkpoint_from: Source | None = None, checkpoint_text: str | None = None) -> OpenedLog:
    """Check a source's checkpoint and its tree. With last, also check the source has not rewritten
    the history that was seen before, and is not showing an older view than that.

    checkpoint_from: read the checkpoint there, and tiles from source (for example a local copy first).
    checkpoint_text: a checkpoint already read, to open with source's tiles.
    """
    text = checkpoint_text if checkpoint_text is not None else \
        (checkpoint_from or source).get("checkpoint", first_only=True, limit=CHECKPOINT_LIMIT).decode("utf-8")
    try:
        verified = note.verify_checkpoint(text, policy, max_age=max_age, now=now)
    except ValueError as exc:
        raise LogError(f"checkpoint: {exc}") from exc
    cp = verified.checkpoint
    tiles = tlog.TileTree(cp.size, lambda p: source.get(p, limit=TILE_LIMIT), cp.root)
    try:
        tiles.tree()                      # the edge must add up to the signed root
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


STAMP_ID = re.compile(r"^stamp_[0-9a-z]{16}$")
LEAF_FIELDS = ("seq", "ts", "kind", "subject", "digest", "prev", "hash")
# What reading a record that is none can raise. One such record is a problem of its own, and never stops the others
UNREADABLE = (AttributeError, KeyError, TypeError, ValueError, SignatureError)


def _leaf(e: dict[str, Any]) -> dict[str, Any]:
    return {k: e.get(k) for k in LEAF_FIELDS}


def tie_problems(sid: str, rec: dict[str, Any], entries: list[dict[str, Any]]) -> list[str]:
    """Tie a stamp's record to the verified log, so no host can serve a stale, swapped or re-signed one.

    The record must list exactly the log's entries for the stamp and for its owner. What the record
    says now (owner, title, policy, status, listing, the owner's name and identity) must be what the
    log's own digests commit to. Every key that signed a claim must be one the log recorded for the
    owner. The record may carry the payload behind an entry ("openings"). A payload counts only when
    its digest is the logged one, so a host gains nothing by making one up.
    """
    pub, proof = rec.get("stamp") or {}, rec.get("proof") or {}
    if pub.get("id") != sid or (proof.get("stamp") or {}).get("id") != sid:
        return ["the record is for another stamp"]
    names = {sid, private_subject(sid)}
    mine = [e for e in entries if e["subject"] in names]
    if not mine:
        return ["the verified log has no entry for this stamp"]
    problems: list[str] = []
    if [_leaf(e) for e in proof.get("log", []) if e.get("subject") in names] != [_leaf(e) for e in mine]:
        problems.append("the record does not list exactly the log's entries for this stamp "
                        "(a record newer than the log is retried on the next update)")
    owner = proof.get("owner") or {}
    owner_id = (pub.get("owner") or {}).get("id")
    if not isinstance(owner_id, str) or owner.get("id") != owner_id:
        return problems + ["the record names two different owners"]
    owner_entries = [e for e in entries if e["subject"] == owner_id]
    if [_leaf(e) for e in proof.get("owner_log", [])] != [_leaf(e) for e in owner_entries]:
        problems.append("the record does not list exactly the log's entries for its owner")

    openings = proof.get("openings") if isinstance(proof.get("openings"), dict) else {}

    def opened(e: dict[str, Any], candidates: list[Any] = ()) -> Any:   # the payload behind an entry, or None
        for c in ([openings[str(e["seq"])]] if str(e["seq"]) in openings else []) + list(candidates):
            if digest_json(c) == e["digest"]:
                return c
        return None

    salts = {e.get("seq"): e.get("salt") for e in proof.get("owner_log", []) if isinstance(e, dict)}

    def opens_salted(e: dict[str, Any], payload: Any) -> bool:
        s = salts.get(e["seq"])
        return digest_json(payload if not s else {"payload": payload, "salt": s}) == e["digest"]

    claims: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    for c in proof.get("claims", []):
        try:
            h, payload = jws_decode_unverified(c["jws"])
            claims.append((c["jws"], h, payload))
        except (KeyError, ValueError, TypeError, SignatureError):
            problems.append("a claim cannot be read")
    by_hash = {"sha256:" + sha256_hex(j.encode()): (h, payload) for j, h, payload in claims}
    bound: set[str] = set()          # claims the log commits to

    # the registration: who owns the stamp, its title and bundle, and the owner's first claim
    reg = [e for e in mine if e["kind"] == "stamp.registered"]
    if len(reg) != 1:
        return problems + ["the log does not have exactly one registration for this stamp"]
    setters = [e for e in mine if e["kind"] in ("stamp.registered", "stamp.policy")]
    st = proof.get("stamp") or {}
    base = {"owner": owner_id, "title": pub.get("title"), "bundle": st.get("bundle"),
            **({"sent": st["sent"]} if st.get("sent") else {}),
            **({"commit": st["commit"]} if isinstance(st.get("commit"), dict) else {}), "policy": pub.get("policy")}
    # Payloads are read for what they say, never assumed to equal a candidate: a host may add a genuine
    # payload of some other entry, and only its digest decides which entry it belongs to.
    registration = opened(reg[0], [base] + [{**base, "claim": h} for h, (_hd, p) in by_hash.items()
                                            if p.get("act") == "register"])
    owner_tied = False
    if registration is None:
        # without its payload, a registration whose policy changed since cannot be recomputed. The owner
        # is then tied by a claim the log commits to (an attestation), and the title by that claim.
        if setters[-1]["kind"] == "stamp.registered":
            problems.append("the owner, title or policy differs from what the log records")
    else:
        if registration.get("owner") != owner_id:
            problems.append("the log records another owner for this stamp")
        else:
            owner_tied = True
        if registration.get("title") != pub.get("title") or registration.get("bundle") != base["bundle"]:
            problems.append("the title or files differ from what the log records")
        if "claim" in registration:
            if registration["claim"] in by_hash:
                bound.add(registration["claim"])
            else:
                problems.append("the owner's registration claim is missing")
    for e in mine:
        if e["kind"] == "stamp.attested":
            payload = opened(e, [{"claim": h} for h in by_hash])
            if payload is None or payload.get("claim") not in by_hash:
                problems.append("an attestation the log records is missing")
            else:
                bound.add(payload["claim"])
        elif e["kind"] == "stamp.files":
            claim = (opened(e) or {}).get("claim")
            if claim in by_hash:
                bound.add(claim)
    # What the owner signed about files that the stamp let go of (0.7.10): a statement for each entry, an entry for each
    # statement, and as many files as the stamp says
    let_go: list[tuple[str, int, dict[str, Any]]] = []
    for c in proof.get("disclaimers") or []:
        try:
            h, payload = jws_decode_unverified(c["jws"])
            n = payload["n"]
            if payload["act"] != "disclaim" or type(n) is not int:
                raise ValueError("no such statement")
            let_go.append((digest_json({"claim": "sha256:" + sha256_hex(c["jws"].encode()), "files": n}), n, h))
        except UNREADABLE:
            problems.append("a statement about files that are not the owner's cannot be read")
    if len({d for d, _n, _h in let_go}) < len(let_go):
        problems.append("a statement about files that are not the owner's counts more than once")
    if sorted(d for d, _n, _h in let_go) != sorted(e["digest"] for e in mine if e["kind"] == "stamp.disclaimed"):
        problems.append("what the owner signed about files that the stamp let go of differs from what the log records")
    elif type(said := pub.get("disclaimed") or 0) is not int or said != sum(n for _d, n, _h in let_go):
        problems.append("the number of files that the stamp let go of differs from what the log records")

    # what the record says now must be what the latest entries say
    if setters[-1]["kind"] == "stamp.policy":
        if setters[-1]["digest"] != digest_json(pub.get("policy")):
            problems.append("the policy differs from the one the log records")
    elif registration is not None and registration.get("policy") != pub.get("policy"):
        problems.append("the policy differs from the one the log records")
    st = [e for e in mine if e["kind"] == "stamp.status"]
    if st:
        payload = opened(st[-1], [{"status": pub.get("status"), "conflict_with": c}
                                  for c in (None, pub.get("conflict_with"))])
        if payload is None or payload.get("status") != pub.get("status"):
            problems.append("the status differs from the one the log records")
    elif pub.get("status") != "active":
        problems.append("the status differs from the one the log records")
    li = [e for e in mine if e["kind"] == "stamp.listing"]
    listed = (opened(li[-1], [{"listed": True}, {"listed": False}]) or {}).get("listed") if li \
        else reg[0]["subject"] == sid
    if listed is None or listed != bool(pub.get("listed", True)):
        problems.append("the listing differs from what the log records")

    # the owner's keys (current and replaced ones), name and identity
    keys = {k.get("kid"): k.get("jwk") for k in owner.get("keys", []) + proof.get("former_keys", [])
            if isinstance(k, dict)}
    name = owner.get("name")
    logged = {kid for kid, jwk in keys.items() if jwk is not None and any(
        (e["kind"] == "owner.created" and opens_salted(e, {"name": name, "jwk": jwk}))
        or (e["kind"] == "owner.key_replaced" and opens_salted(e, {"jwk": jwk})) for e in owner_entries)}
    # a claim the log commits to proves the key that signed it (its signature is checked with the record's
    # keys, and a key id is the key's own thumbprint). Signed by a key logged for this owner, it ties the owner.
    signed_bound = {str(by_hash[h][0].get("kid")) for h in bound}
    if signed_bound & {str(k) for k in logged}:
        owner_tied = True
    tied = {str(k) for k in logged} | signed_bound
    signers = {str(h.get("kid")) for h in (*(h for _j, h, _p in claims), *(h for _d, _n, h in let_go))}
    for kid in sorted(signers - tied):
        problems.append(f"key {kid[:12]} signed claims but the log never recorded it for this owner")
    if not owner_tied:
        problems.append("the stamp's owner cannot be tied to the log (the owner can fix this with `grantstamp attest`)")
    name_tied = any((e["kind"] == "owner.created" and any(opens_salted(e, {"name": name, "jwk": j})
                                                            for j in keys.values()))
                    or (e["kind"] == "owner.updated" and (opens_salted(e, {"name": name})
                                                          or opens_salted(e, {"name": name, "url": owner.get("url")})))
                    for e in owner_entries)
    if not name_tied:
        problems.append("the owner's name differs from what the log records")
    ident = owner.get("identity") or (pub.get("owner") or {}).get("identity")
    if isinstance(ident, dict):
        want = {"provider": ident.get("provider"), "level": ident.get("level")}
        cands = [want, {**want, "name": ident.get("name")}]
        hits = [e["seq"] for e in owner_entries if e["kind"] == "owner.identity" and any(opens_salted(e, c) for c in cands)]
        erased = [e["seq"] for e in owner_entries if e["kind"] == "owner.identity_erased"
                  and e["digest"] == digest_json({"provider": ident.get("provider")})]
        if not hits or (erased and max(erased) > max(hits)):
            problems.append("the owner's identity differs from what the log records")
    return problems


def summary(rec: dict[str, Any]) -> dict[str, Any]:
    s, o = rec["stamp"], rec["stamp"].get("owner") or {}
    return {"id": s["id"], "title": s.get("title"), "version": s.get("version"), "kind": s.get("kind"),
            "status": s.get("status"), "files": s.get("files"), "created": s.get("created"),
            "owner": {"id": o.get("id"), "name": o.get("name"), "verified": bool(o.get("verified")),
                      "identity": (o.get("identity") or {}).get("label")}}


def _checkpoint_at(src: Source, policy: note.Policy) -> note.Checkpoint | None:
    try:
        return note.verify_checkpoint(src.get("checkpoint", first_only=True, limit=CHECKPOINT_LIMIT).decode("utf-8"),
                                      policy).checkpoint
    except (FileNotFoundError, ValueError, UnicodeDecodeError):
        return None


def pull(source: Source, dest: str | Path, policy: note.Policy, *, also: tuple[str, ...] | list[str] = (),
         registry: str | None = None, max_age: int | None = None, audit_record=None) -> dict[str, Any]:
    """Bring a mirror folder up to date from a source, checking everything on the way.

    The checkpoint comes from source. Files that never change (tiles, full entry bundles) are read from
    the folder itself first, then from the places in also (for example the mirror's own published
    copy), and only then from source, so an update fetches little more than what is new.

    registry: the registry's URL, to fetch records that changed. Without it, records are copied from
    the source (another mirror). audit_record(sid, record, entries) returns a list of problems: use
    record_problems, which ties each record to the verified entries.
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
                              "waiting": 0, "problems": []}

    # every entry, checked against the signed tree, then the whole tree rebuilt here
    mem = tlog.MemoryTree()
    raw_entries: list[bytes] = []
    for index in range((cp.size + tlog.TILE_WIDTH - 1) // tlog.TILE_WIDTH):
        for raw in opened.bundle(index):
            raw_entries.append(raw)
            mem.append(tlog.leaf_hash(raw))
    if mem.at(cp.size).root() != cp.root:
        raise LogError("the entries do not add up to the signed root")
    entries = [read_entry(r, i + 1) for i, r in enumerate(raw_entries)]
    check_chain(entries)                 # each entry's hash covers its fields, and names the one before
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
    held = {p.stem: json.loads(p.read_text()) for p in rec_dir.glob("stamp_*.json") if STAMP_ID.match(p.stem)}
    in_log = {e["subject"] for e in entries}
    index = _index(baseline)
    refetch = {s for s in index["again"] if isinstance(s, str) and s in in_log}   # what the last run could not copy
    if baseline is not None and baseline is not local:   # start from the published copy's records
        for s in index["stamps"]:
            sid = s.get("id") if isinstance(s, dict) else None
            if not isinstance(sid, str) or not STAMP_ID.match(sid) or sid not in in_log or sid in held:
                continue                                   # only well-formed ids that the verified log names
            raw = baseline.maybe(f"records/{sid}.json")
            try:
                rec = loads(raw) if raw else None
            except ValueError:
                rec = None
            if _shaped(rec) and not _problems(audit_record, sid, rec, entries):
                _write_atomic(rec_dir / f"{sid}.json", json.dumps(rec, sort_keys=True).encode())
                held[sid] = rec
            else:
                refetch.add(sid)                           # stale or wrong in the copy: fetch it again
    fresh = entries[(before.size if before else 0):]
    changed = {e["subject"] for e in fresh}
    wanted = {sid for sid, r in held.items()
              if sid in changed or private_subject(sid) in changed or (r["stamp"].get("owner") or {}).get("id") in changed}
    wanted |= {s for s in changed if s.startswith("stamp_")}   # new or newly listed; unlisted ones are skipped below
    wanted = {s for s in wanted | refetch if STAMP_ID.match(s)}
    again: list[str] = []   # stamps that this run could not copy. The next one asks for them once more (0.7.10)
    for sid in sorted(wanted):
        for fresh_one in (False, True):
            try:
                rec = _fetch_record(source, registry, sid, fresh_one)
            except ValueError as exc:   # a copy that does not read: no copy, as for one that does not check
                rec, why = None, [f"the record cannot be read: {exc}"[:300]]
            else:
                why = []
            if rec is not None and not (_shaped(rec) and rec["stamp"].get("listed") is False):
                why = _problems(audit_record, sid, rec, entries)   # one now unlisted is dropped below, unchecked
            if not why or not registry:   # else a cache can have an older one, or it changed between the reads (0.7.10)
                break
        if why:
            again.append(sid)
            if _newer(sid, rec, entries):   # an honest registry's record can be, so it is no problem (0.7.10)
                report["waiting"] += 1
            else:
                report["problems"].append(f"{sid}: " + ". ".join(why))
            if (rec_dir / f"{sid}.json").exists():          # no copy is better than a stale one
                (rec_dir / f"{sid}.json").unlink()
                report["records_removed"] += 1
            held.pop(sid, None)
            continue
        if rec is None or rec["stamp"].get("listed") is False:
            if (rec_dir / f"{sid}.json").exists():
                (rec_dir / f"{sid}.json").unlink()
                report["records_removed"] += 1
            held.pop(sid, None)
            continue
        _write_atomic(rec_dir / f"{sid}.json", json.dumps(rec, sort_keys=True).encode())
        held[sid] = rec
        report["records_updated"] += 1
    report["records"] = len(held)
    index_doc = {"origin": cp.origin, "size": cp.size, "updated": int(time.time()), "again": again,
                 "stamps": sorted((summary(r) for r in held.values()), key=lambda x: -(x["created"] or 0))}
    _write_atomic(rec_dir / "index.json", json.dumps(index_doc, sort_keys=True).encode())
    # roots and lists of registries that the log holds (0.7), by the hash of their signed part, so a client can read
    # them here when the project's own addresses are blocked. A copy counts only if it is exactly what was logged.
    places = [*also, *[w[:-4] if w.endswith("/log") else w for w in source.where]]
    for e in entries:
        if e["kind"] not in REGISTRIES_KINDS or not REGISTRIES_SUBJECT.fullmatch(str(e["subject"])):
            continue
        name = "registries/" + e["subject"].replace(":", "-") + ".json"
        if (dest / name).is_file():
            continue
        found = registries_copy(places, name, e["digest"], source.http)
        if found is not None:
            _write_once(dest / name, canonical_json(found))
        else:
            report["problems"].append(f"{name} not copied: no copy found that matches the log")
    # The public payloads an order proof reads (0.7): each beacon's Bitcoin headers and each upload's commitment,
    # exactly as the log holds them, in one file for each tile of 256 entries. From this folder and the published
    # copies first, and from the registry only what they lack, so a run does not fetch them all again. While the
    # registry rests it cannot give them, so one not found now is tried again on the next run, and is no problem.
    reg_url = registry or (source.where[0][:-4] if source.where[0].endswith("/log") else None)
    report["payloads_written"], report["payloads_missing"] = payloads_copy(
        entries, dest, [str(dest), *also], reg_url, source.http)
    # Each map generation's first-map evidence (0.7), sealed: kept here for good, as an order proof may need it
    # years later.
    report["first_maps_written"], report["first_maps_missing"] = first_maps_copy(
        entries, dest, [str(dest), *also], reg_url, source.http)
    if any(e["kind"] == "map.generation" for e in entries):   # the check map: every mirror can serve checks
        from .checkmap import copy_generation, open_map

        roots = [w[:-4] if w.endswith("/log") else w for w in source.where]
        try:
            # A generation's files never change. So they come from this folder and the published copies first, and
            # from the registry only when new: before 0.6.10 every run fetched the whole map from the registry
            # again, a megabyte each time, against the registry's monthly allowance of outbound traffic. Which
            # generation is newest still comes from the registry. A copy that fails a check is read again from it.
            try:
                view = open_map(opened, Source(str(dest), *also, *roots, http=source.http),
                                pointer=Source(*roots, *also, str(dest), http=source.http))
            except (LogError, FileNotFoundError, httpx.HTTPError):
                view = open_map(opened, Source(*roots, *also, str(dest), http=source.http))
            report["map_files_written"] = copy_generation(view, dest)
            report["map_generation"] = view.generation
        except (LogError, FileNotFoundError, httpx.HTTPError) as exc:
            report["problems"].append(f"check map not copied: {exc}")
    _write_atomic(dest / "policy", policy.text().encode())
    _write_atomic(dest / "checkpoint", opened.note.encode())   # last, so it never names tiles not yet written
    return report


def registries_copy(places: list[str], name: str, logged_digest: str, http: httpx.Client | None) -> Any:
    """The first copy of a logged root or list, among these places, that is exactly what the log holds: its hash
    is the entry's digest, so its signatures are the logged ones too. None if no place has one."""
    from .client import RegistryError

    for place in places:
        try:
            raw = Source(place, http=http).maybe(name, limit=REGISTRIES_LIMIT)
            env = loads(raw) if raw else None
        except (ValueError, httpx.HTTPError, OSError, RegistryError):
            continue
        if env is not None and digest_json(env) == logged_digest:
            return env
    return None


def _beacon_ok(payload: Any, logged_digest: str) -> bool:
    """A payload counts only if it is exactly what the log holds. Whether a beacon's headers link up is for
    whoever reads them to check. A copy keeps even a bad one, as evidence of what the registry logged."""
    return isinstance(payload, dict) and digest_json(payload) == logged_digest


def payload_path(seq: int) -> str:
    """Where a mirror keeps an entry's public payload: one file for each tile of 256 entries."""
    return f"payloads/{(seq - 1) // tlog.TILE_WIDTH}.json"


def payloads_copy(entries: list[dict[str, Any]], dest: Path, places: list[str], registry: str | None,
                  http: httpx.Client | None) -> tuple[int, int]:
    """Bring dest's payload files up to date for these entries: beacons and commitments. Each tile's file comes
    from the first places that hold its payloads exactly, and only what none holds comes from the registry.
    Returns how many payloads were written that dest did not hold, and how many are still missing."""
    from .client import RegistryError

    need: dict[int, dict[int, tuple[str, str]]] = {}
    for e in entries:
        if e.get("kind") in PAYLOAD_ROUTES and isinstance(e.get("seq"), int) and isinstance(e.get("digest"), str):
            need.setdefault((e["seq"] - 1) // tlog.TILE_WIDTH, {})[e["seq"]] = (e["kind"], e["digest"])
    written = missing = 0
    for t, want in sorted(need.items()):
        have: dict[int, Any] = {}
        held: set[int] = set()
        for place in places:
            try:
                raw = Source(place, http=http).maybe(f"payloads/{t}.json", limit=PAYLOADS_LIMIT)
                got = loads(raw) if raw else None
            except (ValueError, httpx.HTTPError, OSError, RegistryError):
                continue
            if not isinstance(got, dict):
                continue
            for s, (_kind, digest) in want.items():
                if s not in have and _beacon_ok(got.get(str(s)), digest):
                    have[s] = got[str(s)]
            if place == str(dest):
                held = set(have)
            if len(have) == len(want):
                break
        lacking = {s: v for s, v in want.items() if s not in have}
        if lacking and registry:
            have.update(_payloads_from_registry(registry, lacking, http))
        written += len(set(have) - held)
        missing += len(want) - len(have)
        if set(have) != held or (have and not (dest / f"payloads/{t}.json").is_file()):
            _write_atomic(dest / f"payloads/{t}.json", canonical_json({str(s): have[s] for s in sorted(have)}))
    return written, missing


def _first_map_ok(doc: Any, entry: dict[str, Any]) -> bool:
    """A first-map document counts for its map entry when it names that entry and, if it holds evidence, the
    notice that entry logs. What it seals, only a verifier with the file can check."""
    return isinstance(doc, dict) and doc.get("format") == "grantstamp.first-maps/1" \
        and doc.get("map_entry") == entry["seq"] and isinstance(doc.get("uploads"), list) \
        and ("notice" not in doc or digest_json(doc["notice"]) == entry.get("digest"))


def first_maps_copy(entries: list[dict[str, Any]], dest: Path, places: list[str], registry: str | None,
                    http: httpx.Client | None) -> tuple[int, int]:
    """Bring dest's first-map documents up to date: one file for each tile of 256 entries, for its map
    generations. From this folder and the published copies first, and only what they lack from the registry."""
    from .client import RegistryError

    need: dict[int, dict[int, dict[str, Any]]] = {}
    for e in entries:
        if e.get("kind") == "map.generation" and isinstance(e.get("seq"), int):
            need.setdefault((e["seq"] - 1) // tlog.TILE_WIDTH, {})[e["seq"]] = e
    written = missing = 0
    for t, want in sorted(need.items()):
        have: dict[int, Any] = {}
        held: set[int] = set()
        for place in places:
            try:
                raw = Source(place, http=http).maybe(f"first-maps/{t}.json", limit=PAYLOADS_LIMIT)
                got = loads(raw) if raw else None
            except (ValueError, httpx.HTTPError, OSError, RegistryError):
                continue
            if not isinstance(got, dict):
                continue
            for s_, e in want.items():
                if s_ not in have and _first_map_ok(got.get(str(s_)), e):
                    have[s_] = got[str(s_)]
            if place == str(dest):
                held = set(have)
            if len(have) == len(want):
                break
        lacking = {s_: e for s_, e in want.items() if s_ not in have}
        if lacking and registry:
            h = http or httpx.Client(timeout=30.0, follow_redirects=False)
            after, per_page = min(lacking) - 1, FIRST_MAPS_PAGE
            while any(s_ not in have for s_ in lacking) and after < max(lacking):
                try:
                    page = route_page(h, f"{registry.rstrip('/')}/v1/log/first-maps",
                                      {"after": after, "limit": per_page}, PAYLOADS_LIMIT).get("first_maps") or []
                except OSError:
                    if per_page == 1:
                        break
                    per_page = 1   # a page too long to read: its documents one at a time
                    continue
                except (ValueError, AttributeError, httpx.HTTPError):
                    break
                seqs = [x.get("seq") for x in page if isinstance(x, dict) and isinstance(x.get("seq"), int)]
                if not seqs or max(seqs) <= after:
                    break
                for x in page:
                    s_ = x.get("seq") if isinstance(x, dict) else None
                    if s_ in lacking and s_ not in have and _first_map_ok(x.get("doc"), lacking[s_]):
                        have[s_] = x["doc"]
                after = max(seqs)
        written += len(set(have) - held)
        missing += len(want) - len(have)
        if set(have) != held or (have and not (dest / f"first-maps/{t}.json").is_file()):
            _write_atomic(dest / f"first-maps/{t}.json", canonical_json({str(s_): have[s_] for s_ in sorted(have)}))
    return written, missing


def route_page(http: httpx.Client, url: str, params: dict[str, Any], limit: int) -> Any:
    """One page of a registry's route, read no further than limit bytes, as loads reads JSON: a page that is
    longer, or does not read, is an OSError or a ValueError."""
    with http.stream("GET", url, params=params) as r:
        raise_for_status(r)
        out = bytearray()
        for part in r.iter_bytes():
            out += part
            if len(out) > limit:
                raise OSError(f"{url} gave more than the {limit} bytes a page can be")
    return loads(bytes(out))


def _payloads_from_registry(registry: str, lacking: dict[int, tuple[str, str]],
                            http: httpx.Client | None) -> dict[int, Any]:
    """The payloads of these entries from the registry's routes, a page at a time, each checked against the log."""
    found: dict[int, Any] = {}
    h = http or httpx.Client(timeout=30.0, follow_redirects=False)
    routes: dict[tuple[str, str, int], dict[int, str]] = {}
    for s, (kind, digest) in lacking.items():
        routes.setdefault(PAYLOAD_ROUTES[kind], {})[s] = digest
    for (path, key, page_size), need in routes.items():
        after = min(need) - 1
        while any(s not in found for s in need) and after < max(need):
            try:
                item = {"beacons": BEACON_LIMIT, "commits": COMMIT_LIMIT}[key]   # how long one of the page can be
                page = route_page(h, f"{registry.rstrip('/')}{path}", {"after": after, "limit": page_size},
                                  page_size * item).get(key) or []
            except (ValueError, AttributeError, httpx.HTTPError, OSError):
                break
            seqs = [b.get("seq") for b in page if isinstance(b, dict) and isinstance(b.get("seq"), int)]
            if not seqs or max(seqs) <= after:
                break
            for b in page:
                s = b.get("seq") if isinstance(b, dict) else None
                if s in need and s not in found and _beacon_ok(b.get("payload"), need[s]):
                    found[s] = b["payload"]
            after = max(seqs)
    return found


def _fetch_record(source: Source, registry: str | None, sid: str, fresh: bool = False) -> dict[str, Any] | None:
    """``fresh``: from the registry itself, and no copy of it in a cache on the way."""
    from .client import past_caches

    if registry:
        h = source.http
        base, only = registry.rstrip("/"), "?" + urlencode(past_caches()) if fresh else ""
        r = h.get(f"{base}/v1/stamps/{sid}{only}")
        if r.status_code == 404:
            return None
        r.raise_for_status()
        p = h.get(f"{base}/v1/stamps/{sid}/proof{only}")
        p.raise_for_status()
        return {"stamp": loads(r.content), "proof": loads(p.content)}
    data = source.maybe(f"records/{sid}.json")
    return loads(data) if data else None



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
        if not STAMP_ID.match(sid):
            raise LogError(f"not a stamp id: {sid!r}")
        raw = source.maybe(f"records/{sid}.json")
        if raw is None:
            report["stamps"].append({"stamp": sid, "title": None, "status": None, "owner": None, "owner_signed": False,
                                     "claims": 0, "domains": [], "notes": [],
                                     "problems": ["this mirror has no record of the stamp (unlisted, or not copied yet)"]})
            continue
        try:
            rec = loads(raw)
            if not _shaped(rec):
                raise ValueError("not a stamp's record")
        except ValueError as exc:
            report["stamps"].append({"stamp": sid, "title": None, "status": None, "owner": None, "owner_signed": False,
                                     "claims": 0, "domains": [], "notes": [],
                                     "problems": [f"the record cannot be read: {exc}"]})
            continue
        try:
            tied = tie_problems(sid, rec, entries)
            res = checker._audit_stamp(sid, hash_at, dns_lookup, check_dns, proof=rec["proof"], pub=rec["stamp"])
        except UNREADABLE as exc:
            tied = []
            res = {"stamp": sid, "title": None, "status": None, "owner": None, "owner_signed": False, "claims": 0,
                   "domains": [], "notes": [], "problems": [f"the record cannot be read: {type(exc).__name__}: {exc}"[:300]]}
        res["problems"] = tied + res["problems"]
        report["stamps"].append(res)
    report["ok"] = not any(s["problems"] for s in report["stamps"])
    if use_last_seen:
        remember(opened)
    return report


def record_problems(sid: str, rec: dict[str, Any], entries: list[dict[str, Any]]) -> list[str]:
    """The checks a mirror runs on a record before copying it: tied to the verified log, and signed. A record that
    is not one, in any way, cannot be read."""
    from .client import Client

    if not _shaped(rec):
        return ["the record cannot be read: not a stamp's record"]
    hash_at = {e["seq"]: e["hash"] for e in entries}
    try:
        tied = tie_problems(sid, rec, entries)
        if tied:
            return tied
        res = Client("https://mirror.invalid")._audit_stamp(sid, hash_at, None, False,
                                                            proof=rec["proof"], pub=rec["stamp"])
    except UNREADABLE as exc:
        return [f"the record cannot be read: {type(exc).__name__}: {exc}"[:300]]
    return res["problems"]


def _newer(sid: str, rec: Any, entries: list[dict[str, Any]]) -> bool:
    """Whether a record lists all that this log holds about its stamp and its owner, and then more that comes after the
    log's end. That is so when either changed while the mirror read, or since the last checkpoint that enough
    witnesses signed. A change that the log holds and the record does not, or tells otherwise, is something else."""
    try:
        proof, more = rec["proof"], False
        for key, about in (("log", {sid, private_subject(sid)}), ("owner_log", {rec["stamp"]["owner"]["id"]})):
            listed = [e for e in proof[key] if key != "log" or e.get("subject") in about]
            here = [e for e in listed if e["seq"] <= len(entries)]
            if [_leaf(e) for e in here] != [_leaf(e) for e in entries if e["subject"] in about]:
                return False
            more = more or len(here) < len(listed)
        return more
    except (AttributeError, KeyError, TypeError):   # it does not read as a record
        return False


def _index(source: Source | None) -> dict[str, list[Any]]:
    """What a mirror's folder says of its records: the stamps that it has a copy of, and those that it could not copy.
    Nothing where there is none, or where it does not read: the records come afresh then."""
    try:
        doc = loads((source.maybe("records/index.json") if source else None) or b"{}")
    except ValueError:
        doc = None
    some = {k: doc.get(k) for k in ("stamps", "again")} if isinstance(doc, dict) else {}
    return {k: some[k] if isinstance(some.get(k), list) else [] for k in ("stamps", "again")}


def _shaped(rec: Any) -> bool:
    """A record has the shape of one: a stamp and its proof, each an object."""
    return isinstance(rec, dict) and isinstance(rec.get("stamp"), dict) and isinstance(rec.get("proof"), dict)


def _problems(audit_record: Any, sid: str, rec: Any, entries: list[dict[str, Any]]) -> list[str]:
    """What audit_record finds wrong with a record. However a record fails, that is a problem, not a crash."""
    if audit_record is None:
        return [] if _shaped(rec) else ["the record cannot be read: not a stamp's record"]
    try:
        return audit_record(sid, rec, entries)
    except UNREADABLE as exc:
        return [f"the record cannot be read: {type(exc).__name__}: {exc}"[:300]]
