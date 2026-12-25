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
register    title, version, policy, files, n, listed, exclusive
files       stamp, files, n
policy      stamp, policy
listing     stamp, listed
withdraw    stamp
attest      stamp, title, version, policy, n  (for stamps registered
            before claims existed)
==========  =================================================================

``policy`` is the digest of the normalized policy, so it can be compared with
the policy the registry publishes. ``files`` is the digest of the sorted
SHA-256 list of the files in that upload. Every payload carries ``iat``.
"""

from __future__ import annotations

from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .crypto import SignatureError, jws_sign, jws_verify
from .policy import normalize_policy
from .util import digest_json, now, sha256_hex, shown

CLAIM_TYP = "grantstamp-claim+jws"
REGISTRATION_TYP = "grantstamp-registration+jws"
REFUSAL_TYP = "grantstamp-refusal+jws"  # a registration the registry refused, and the earlier stamps it cites
IDENTITY_TYP = "grantstamp-identity+jws"  # what a registry checked about who stands behind an owner key
DECISION_TYP = "grantstamp-decision+jws"  # an arbiter's signed statement about a case
ACTS = ("register", "files", "policy", "listing", "withdraw", "attest")
MAX_SKEW = 600  # seconds a claim's iat may differ from the registry's clock
MAX_CLAIM = 4096   # characters: a registry takes no longer one


def files_digest(files: list[dict[str, Any]]) -> str:
    """Digest of an upload's file list: SHA-256 over the sorted, newline-joined file hashes."""
    hashes = sorted(str(f["sha256"]).lower() for f in files)
    return "sha256:" + sha256_hex("\n".join(hashes).encode("ascii"))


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
        if payload.get(k) != v:
            raise SignatureError(f"claim field {k!r} does not match the request")
    if at is not None:
        iat = payload.get("iat")
        if not isinstance(iat, int) or abs(at - iat) > MAX_SKEW:
            raise SignatureError("claim is too old or dated in the future; check this machine's clock")
    return header["kid"], payload
