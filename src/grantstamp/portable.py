# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Moving stamps between registries: an export with proofs, and the checks a destination makes.

An export (``build_export``) holds, for each of an owner's stamps, every upload: the registration and
each later batch of files. For each upload it carries the log entry and its opening, the owner's signed
claim, the earliest anchored checkpoint that contains the entry with an inclusion proof and its
OpenTimestamps proof (or the newest cosigned checkpoint while no anchor contains it), and the upload
exactly as it was sent, when the client kept it in ``~/.grantstamp/bundles/``.

``check_stamp`` is what a destination runs, with the origin's log policy pinned by its own operator.
Nothing in an export is trusted for its own sake: keys and policies come from the destination.
"""

from __future__ import annotations

import base64
import json
import re
import time
from pathlib import Path
from typing import Any, Callable

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import anchor, claims, note, tlog
from .crypto import SignatureError
from .util import canonical_json, digest_json, sha256_hex, shown

EXPORT_TYPE = "grantstamp-export"
EXPORT_VERSION = 1
MOVE_TYP = "grantstamp-move+jws"
MOVE_SECONDS = 3600   # a ticket lasts an hour: `owner move` asks for one and uses it at once
LEAF_FIELDS = ("seq", "ts", "kind", "subject", "digest", "prev", "hash")
UPLOAD_KINDS = ("stamp.registered", "stamp.files")
LATER_ACTS = ("policy", "listing")   # the owner's claims that change a stamp after its uploads
MAX_LATER = 1000                     # how many of them move with a stamp


class MoveError(ValueError):
    pass


def token_digest(token: str) -> str:
    """How the log and a ticket name a statement that an owner signed."""
    return "sha256:" + sha256_hex(token.encode())


def private_subject(sid: str) -> str:
    return "sha256:" + sha256_hex(sid.encode())


# ---------------------------------------------------------------- export
def build_export(client: Any, owner_id: str, *, anchors: str | None = None, bundles: Path | None = None,
                 stamps: list[str] | None = None, http: httpx.Client | None = None) -> dict[str, Any]:
    """Everything needed to show, elsewhere, where and when each of the owner's stamps was logged."""
    from .mirror import Source

    base = client.base.rstrip("/")
    h = http or client.http
    descriptor = client.descriptor()
    policy_text = h.get(base + "/v1/log/policy").text
    mine = client.owner_stamps(owner_id)["stamps"]
    wanted = [s for s in mine if stamps is None or s["id"] in stamps]
    anchors = anchors or descriptor.get("anchors")
    index: dict[str, Any] = {"anchors": []}
    src = Source(anchors, http=h) if anchors else None
    if src is not None:
        try:
            index = json.loads(src.get(anchor.INDEX))
        except (OSError, ValueError, httpx.HTTPError):
            index = {"anchors": []}
    newest = h.get(base + "/log/checkpoint").text
    try:
        attestation = client.identity_attestation(owner_id)["attestation"]
    except Exception:  # noqa: BLE001  (nothing checked yet: the export is still useful)
        attestation = None
    out: dict[str, Any] = {
        "type": EXPORT_TYPE, "version": EXPORT_VERSION, "created": int(time.time()),
        "registry": {"url": base, "policy": policy_text, "jwks": descriptor.get("jwks"), "anchors": anchors},
        "owner": {"id": owner_id, "attestation": attestation},
        "stamps": [],
    }
    for s in wanted:
        proof = client.proof(s["id"])
        by_claim = {"sha256:" + sha256_hex(c["jws"].encode()): c["jws"] for c in proof.get("claims", [])}
        uploads = []
        for e in [e for e in proof["log"] if e["kind"] in UPLOAD_KINDS]:
            opening = (proof.get("openings") or {}).get(str(e["seq"]))
            contains, _before = anchor.covering(index, e["seq"])
            if contains is not None and src is not None:
                cp_text = src.get(contains["file"]).decode("utf-8")
                try:
                    ots = base64.b64encode(src.get(contains["file"] + ".ots")).decode()
                except (OSError, ValueError, httpx.HTTPError):
                    ots = None
                anchored = {"size": contains["size"], "bitcoin": contains.get("bitcoin"), "ots": ots}
            else:
                cp_text, anchored = newest, None
            size = note.Checkpoint.parse(note.split_note(cp_text)[0]).size
            # the newest checkpoint that the witnesses have signed can be some minutes behind the log (0.7.10)
            inclusion = client._request("GET", f"/v1/log/proof/{e['seq']}?size={size}", sign=False) \
                if e["seq"] <= size else None
            n = len(uploads)
            kept = bundles / s["id"] / f"{n}.json" if bundles else None
            uploads.append({
                "entry": {k: e[k] for k in LEAF_FIELDS}, "opening": opening,
                "claim": by_claim.get((opening or {}).get("claim", "")),
                "checkpoint": cp_text, "inclusion": inclusion, "anchor": anchored,
                "bundle": json.loads(kept.read_text()) if kept and kept.is_file() else None,
            })
        record = client.stamp(s["id"])
        out["stamps"].append({"stamp": s["id"], "title": s["title"], "version": s.get("version"),
                              "status": s["status"], "listed": s.get("listed", True), "policy": record.get("policy"),
                              "kind": record.get("kind"), "description": record.get("description"),
                              "uploads": uploads,
                              # the owner's later changes, as they signed them: the stamp moves as it is now
                              "claims": later_claims(proof.get("claims", [])),
                              # and which files it let go of, which only the owner can see (0.7.10)
                              **({"disclaimers": [{"claim": x["jws"], "salt": x["salt"], "files": x["files"]}
                                                  for x in client.disclaimers(s["id"])]}
                                 if record.get("disclaimed") else {})})
    return out


def not_yet_witnessed(stamp: dict[str, Any]) -> bool:
    """Whether an exported stamp waits for a checkpoint that the witnesses have signed. It cannot move before."""
    return any(u["inclusion"] is None for u in stamp["uploads"])


def later_claims(claimed: list[dict[str, Any]]) -> list[str]:
    """The owner's policy and listing claims, in the order they were made. Of very many, the newest, with the last of
    each kind among them: where they end is how the stamp is now (0.7.8)."""
    later = [c for c in claimed if c.get("act") in LATER_ACTS]
    last = {c["act"]: i for i, c in enumerate(later)}
    kept = {*range(max(0, len(later) - MAX_LATER + len(last)), len(later)), *last.values()}
    return [later[i]["jws"] for i in sorted(kept)]


# ---------------------------------------------------------------- checks a destination makes
def check_upload(up: dict[str, Any], policy: note.Policy, origin_sid: str, kind: str) -> dict[str, Any]:
    """One upload against the origin's pinned policy. Returns its opening, its entry and the checkpoint's
    witness times. Raises MoveError on anything that does not hold."""
    try:
        verified = note.verify_checkpoint(said if isinstance(said := up.get("checkpoint"), str) else "", policy)
    except ValueError as exc:
        raise MoveError(f"the checkpoint does not hold: {exc}") from exc
    cp = verified.checkpoint
    e = up.get("entry") or {}
    if not isinstance(e, dict) or set(e) != set(LEAF_FIELDS):
        raise MoveError("the log entry is incomplete")
    if e["kind"] != kind:
        raise MoveError(f"expected a {kind} entry, found {shown(e['kind'])}")
    if e["subject"] not in (origin_sid, private_subject(origin_sid)):
        raise MoveError("the log entry is about another stamp")
    if e["hash"] != sha256_hex(canonical_json({k: e[k] for k in LEAF_FIELDS if k != "hash"})):
        raise MoveError("the log entry's hash does not match its fields")
    opening = up.get("opening")
    if not isinstance(opening, dict) or digest_json(opening) != e["digest"]:
        raise MoveError("the entry's opening does not match its digest")
    inc = up.get("inclusion") or {}
    try:
        path = [base64.b64decode(p) for p in inc.get("proof", [])]
    except (TypeError, ValueError) as exc:
        raise MoveError("the inclusion proof cannot be read") from exc
    if inc.get("size") != cp.size or inc.get("index") != e["seq"] - 1 or not tlog.verify_inclusion(
            e["seq"] - 1, cp.size, tlog.leaf_hash(canonical_json({k: e[k] for k in LEAF_FIELDS})), path, cp.root):
        raise MoveError("the entry is not in the checkpoint")
    return {"opening": opening, "entry": e, "size": cp.size, "root": base64.b64encode(cp.root).decode(),
            "witnessed": anchor.quorum_time(verified.cosigned, policy), "anchor": up.get("anchor")}


def check_stamp(item: dict[str, Any], policy: note.Policy, owner_key: Callable[[str], Ed25519PublicKey | None],
                digest: Callable[[Any], str] = digest_json) -> dict[str, Any]:
    """Every upload of one exported stamp, with the owner's claims checked against keys the destination
    knows for this owner. Returns what the destination needs to store the stamp. ``digest``: digest_json(), or the
    same for uploads whose features were read as arrays. MoveError for anything that does not hold, or is no export."""
    try:
        return _check_stamp(item, policy, owner_key, digest)
    except MoveError:
        raise
    except (ArithmeticError, AttributeError, LookupError, RecursionError, TypeError, ValueError) as exc:
        raise MoveError(f"the export cannot be read ({type(exc).__name__})") from exc


def _check_stamp(item: dict[str, Any], policy: note.Policy, owner_key: Callable[[str], Ed25519PublicKey | None],
                 digest: Callable[[Any], str]) -> dict[str, Any]:
    sid, uploads = item.get("stamp"), item.get("uploads")
    if not isinstance(sid, str):
        raise MoveError("the export names no stamp")
    if not isinstance(uploads, list) or not uploads:
        raise MoveError("the export holds no upload for this stamp")
    out: dict[str, Any] = {"origin_stamp": sid, "uploads": [], "bundles": []}
    last_seq = 0
    for n, up in enumerate(uploads):
        got = check_upload(up, policy, sid, "stamp.registered" if n == 0 else "stamp.files")
        if got["entry"]["seq"] <= last_seq:    # each upload once, in the order the log holds them
            raise MoveError("the uploads are not distinct entries in log order")
        last_seq = got["entry"]["seq"]
        opening, token, bundle = got["opening"], up.get("claim"), up.get("bundle")
        if not isinstance(bundle, dict) or not isinstance(bundle.get("files"), list):
            raise MoveError("the export lacks an upload as it was sent: it was registered from another computer, "
                            "or before 0.6")
        if not isinstance(token, str) or opening.get("claim") != "sha256:" + sha256_hex(token.encode()):
            raise MoveError("the owner's signed claim for an upload is missing")
        try:
            kid, claimed = claims.verify(token, owner_key, act="register" if n == 0 else "files", stored=True)
        except SignatureError as exc:
            raise MoveError(f"the owner's claim does not verify with this owner's keys here: {exc}. A stamp signed "
                            "with a key you have since replaced moves only to a registry that knew that key as "
                            "yours") from exc
        try:
            sent = digest(bundle)
        except (ValueError, RecursionError) as exc:   # what no registry stores (twenty-second review)
            raise MoveError("an upload holds a value that cannot be digested") from exc
        if opening.get("sent") != sent or claimed.get("sent") != sent:
            raise MoveError("the upload differs from the one the owner signed and the log records")
        try:
            salt = claims.salt_of(bundle)
        except ValueError as exc:
            raise MoveError(f"an upload holds a value that no registry takes: {exc}") from exc
        if claimed.get("files") != claims.files_digest(bundle["files"], salt):
            raise MoveError("the files differ from the ones the owner signed")
        if n == 0:
            if claimed.get("policy") != digest_json(opening.get("policy")) or claimed.get("title") != opening.get("title"):
                raise MoveError("the title or policy differs from what the owner signed")
            out.update(title=claimed["title"], version=claimed.get("version"), policy=opening["policy"],
                       listed=claimed.get("listed", True), exclusive=claimed.get("exclusive", True), claim=token,
                       origin_owner=opening.get("owner"))
        elif claimed.get("stamp") != sid:
            raise MoveError("a files claim names another stamp")
        out["uploads"].append({**got, "claim": token, "kid": kid})
        out["bundles"].append(bundle)
    # the owner's later policy and listing claims, in the order they were made: where they end is the stamp now
    later = item.get("claims") or []
    if not isinstance(later, list) or len(later) > MAX_LATER:
        raise MoveError("claims must list the owner's later policy and listing claims")
    out["later"], policy_now, listed_now = [], digest_json(out["policy"]), out["listed"]
    for token in later:
        try:
            if not isinstance(token, str):
                raise SignatureError("it is no text")
            kid, claimed = claims.verify(token, owner_key, stored=True)
        except SignatureError as exc:
            raise MoveError(f"a later claim of the owner does not verify: {exc}") from exc
        if claimed.get("act") not in LATER_ACTS or claimed.get("stamp") != sid:
            raise MoveError("a later claim is not about this stamp's policy or listing")
        if claimed["act"] == "policy":
            policy_now = claimed.get("policy")
        else:
            listed_now = claimed.get("listed")
        out["later"].append({"kid": kid, "act": claimed["act"], "claim": token})
    out["policy_now"], out["listed_now"] = policy_now, listed_now
    out["disclaimers"] = _let_go(item.get("disclaimers") or [], sid, owner_key,
                                 {str(e["sha256"]).lower() for b in out["bundles"] for e in b["files"]})
    times = [u["witnessed"] for u in out["uploads"]]
    out["witnessed"] = max(times) if all(t is not None for t in times) else None
    return out


def _let_go(said: Any, sid: str, owner_key: Callable[[str], Ed25519PublicKey | None],
            there: set[str]) -> list[dict[str, Any]]:
    """What the owner signed about files that the stamp let go of, each with those files, which its uploads hold
    (``there``). Each file once (0.7.10)."""
    if not isinstance(said, list) or len(said) > MAX_LATER:
        raise MoveError("disclaimers must list what the owner signed about files that the stamp let go of")
    out: list[dict[str, Any]] = []
    gone: set[str] = set()
    for x in said:
        token, salt, files = x["claim"], x["salt"], x["files"]
        if not re.fullmatch(r"[0-9a-f]{32}", salt) or not files or not all(
                re.fullmatch(r"[0-9a-f]{64}", h) for h in files):
            raise MoveError("a statement of the owner about files that are not theirs lacks its salt or those files")
        try:
            kid, claimed = claims.verify(token, owner_key, act="disclaim", stored=True)
        except SignatureError as exc:
            raise MoveError(f"a statement of the owner about files that are not theirs does not verify: {exc}") from exc
        if claimed.get("stamp") != sid or claimed.get("n") != len(files) \
                or claimed.get("files") != claims.disclaimed_digest(files, salt):
            raise MoveError("a statement of the owner is about another stamp, or about other files")
        if not there.issuperset(files) or not gone.isdisjoint(files) or len(set(files)) < len(files):
            raise MoveError("a statement of the owner names a file that the stamp does not hold, or one twice")
        gone.update(files)
        out.append({"kid": kid, "claim": token, "salt": salt, "files": list(files)})
    return out
