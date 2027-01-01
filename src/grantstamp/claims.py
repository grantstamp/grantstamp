# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Owner claims: small statements an owner signs about a stamp.

The registry stores each claim next to the stamp and serves it at
``/v1/stamps/{id}/proof``. Anyone can check the signature with the owner's
public key, so the registry cannot create or change a stamp on its own: it
would need the owner's key to sign the claim.

A claim is a compact JWS (EdDSA, ``typ: grantstamp-claim+jws``) whose payload
names the action (``act``) and the facts it covers:

==========  =================================================================
``act``     payload fields
==========  =================================================================
register    title, version, policy, files, n, listed, exclusive, sent,
            report, shipped
files       stamp, files, n, sent
policy      stamp, policy
listing     stamp, listed
withdraw    stamp
attest      stamp, title, version, policy, n  (for stamps registered
            before claims existed)
disclaim    stamp, files, n  (files that are not the owner's after all)
==========  =================================================================

``policy`` is the digest of the normalized policy, so it can be compared with
the policy the registry publishes. ``files`` is the digest of the sorted
SHA-256 list of the files in that upload. ``sent`` is the digest of the upload
as sent. Claims are public, and these two would confirm a guess at what an
owner claims and what they say is not theirs. So from 0.7.10 the upload holds
a random salt, and both digests cover it. ``shipped`` is how many files the
upload lists as shipped with the owner's and not claimed (0.7.9). Every payload
carries ``iat``.

``report`` is the owner's word on what they were asked before registering
(0.7.9): the ``digest`` of the report's file, how many ``questions`` the owner
answered and how many stayed ``open``, how many of each kind the owner kept
(``mine``), and how many ``names`` in the files the owner said are theirs. A
registry shows it and cannot check it. The report itself stays with the owner.

A ``disclaim`` claim (0.7.10) says that ``n`` different files of a stamp are not the
owner's. Its ``files`` is another digest, disclaimed_digest(), with a salt: claims are
public, and a list of one common file could be guessed. Older programs refuse an act
that they do not know, so these claims stand apart from the others in a stamp's proof.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Iterable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .crypto import SignatureError, jws_sign, jws_verify
from .policy import normalize_policy
from .util import digest_json, now, sha256_hex, shown

CLAIM_TYP = "grantstamp-claim+jws"
REGISTRATION_TYP = "grantstamp-registration+jws"
REFUSAL_TYP = "grantstamp-refusal+jws"  # a registration the registry refused, and the earlier stamps it cites
IDENTITY_TYP = "grantstamp-identity+jws"  # what a registry checked about who stands behind an owner key
DECISION_TYP = "grantstamp-decision+jws"  # an arbiter's signed statement about a case
ACTS = ("register", "files", "policy", "listing", "withdraw", "attest", "disclaim")
MAX_DISCLAIMED = 5000   # different files that one claim lets go of (0.7.10)
MAX_SKEW = 600  # seconds a claim's iat may differ from the registry's clock
MAX_CLAIM = 4096   # characters: a registry takes no longer one


def report_of(payload: dict[str, Any]) -> dict[str, Any] | None:
    """What a registration's claim says of the owner's report, or None when it says nothing well formed: a claim can
    carry any words. Registries, mirrors and audits read it the same way (0.7.9)."""
    said = payload.get("report")
    if not isinstance(said, dict):
        return None
    digest, mine = said.get("digest"), said.get("mine")
    n = {k: said.get(k) for k in ("questions", "open", "names")}
    if not (isinstance(digest, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", digest) and isinstance(mine, dict)
            and len(mine) <= 32 and all(isinstance(k, str) and re.fullmatch(r"[a-z_]{1,20}", k) for k in mine)
            and all(type(x) is int and 0 <= x <= 1_000_000 for x in (*n.values(), *mine.values()))
            and sum(mine.values()) <= n["questions"]):
        return None
    return {"digest": digest, **n, "mine": dict(sorted(mine.items()))}


def shipped_in(payload: dict[str, Any]) -> int:
    """How many files a registration's claim says are shipped and not claimed (0.7.9)."""
    n = payload.get("shipped")
    return n if type(n) is int and n > 0 else 0


def files_digest(files: list[dict[str, Any]], salt: str = "") -> str:
    """Digest of an upload's file list: SHA-256 over the upload's salt, where it has one, and the sorted file hashes,
    newline-joined."""
    hashes = sorted(str(f["sha256"]).lower() for f in files)
    return "sha256:" + sha256_hex("\n".join([salt, *hashes] if salt else hashes).encode("ascii"))


def salt_of(upload: dict[str, Any]) -> str:
    """The salt of an upload: 32 random hex digits, which only the owner and their registries know. "" for one without,
    as from a client before 0.7.10."""
    salt = upload.get("salt")
    if salt is not None and not (isinstance(salt, str) and re.fullmatch(r"[0-9a-f]{32}", salt)):
        raise ValueError("salt: 32 random hex digits in lowercase")
    return salt or ""


def disclaimed_digest(shas: Iterable[str], salt: str) -> str:
    """Digest of the files that a claim lets go of: SHA-256 over the salt and the sorted hashes, newline-joined. The
    salt is 32 hex digits, random, which the owner and the registry keep."""
    return "sha256:" + sha256_hex("\n".join([salt, *sorted(set(shas))]).encode("ascii"))


def policy_digest(policy: dict[str, Any] | None) -> str:
    return digest_json(normalize_policy(policy))


def sign(key: Ed25519PrivateKey, act: str, **fields: Any) -> str:
    if act not in ACTS:
        raise ValueError(f"unknown claim act {act!r}")
    return jws_sign({"act": act, **fields, "iat": now()}, key, typ=CLAIM_TYP)


def sign_statement(key: Ed25519PrivateKey, registry: str, case: str, stamp: str, act: str, **fields: Any) -> str:
    """An arbiter's statement about a case at one registry (see grantstamp_server/arbiter.py)."""
    return jws_sign({"registry": registry.rstrip("/"), "case": case, "stamp": stamp, "act": act, **fields,
                     "iat": now()}, key, typ=DECISION_TYP)


def sign_origin(key: Ed25519PrivateKey, registry: str, stamp: str, act: str, files: list[str], reason: str) -> str:
    """An arbiter's statement that exact files of a stamp come from its owner ("confirm-origin"), or that the
    arbiter takes that back ("withdraw-origin"), at one registry (0.7.2, see grantstamp_server/arbiter.py)."""
    return jws_sign({"registry": registry.rstrip("/"), "stamp": stamp, "act": act,
                     "files": sorted({f.lower() for f in files}), "reason": reason, "iat": now()}, key, typ=DECISION_TYP)


def verify(token: str, resolve_key: Callable[[str], Ed25519PublicKey | None], *, act: str | None = None,
           expect: dict[str, Any] | None = None, at: int | None = None,
           stored: bool = False) -> tuple[str, dict[str, Any]]:
    """Check a claim's signature and contents. Returns ``(kid, payload)``.

    ``expect`` lists payload fields that must match exactly. ``at`` checks that the
    claim was signed within ``MAX_SKEW`` seconds of that time. ``stored``: a claim that a
    registry took earlier, read as it was read then (crypto).
    """
    if len(token) > MAX_CLAIM:   # before any of it is parsed
        raise SignatureError("malformed token: too long for a claim")
    header, payload = jws_verify(token, resolve_key, typ=CLAIM_TYP, stored=stored)
    if payload.get("act") not in ACTS or (act is not None and payload.get("act") != act):
        raise SignatureError(f"claim is for {shown(payload.get('act'))}, expected {act!r}")
    for k, v in (expect or {}).items():
        got = payload.get(k)
        if got != v or not stored and type(got) is not type(v):   # to Python, true is 1 (0.7.9)
            raise SignatureError(f"claim field {k!r} does not match the request")
    if at is not None:
        iat = payload.get("iat")
        if not isinstance(iat, int) or abs(at - iat) > MAX_SKEW:
            raise SignatureError("claim is too old or dated in the future; check this machine's clock")
    return header["kid"], payload
