# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Arbiters: the people who decide cases, each with a key of their own.

The operator lists the arbiters' public keys in GRANTSTAMP_ARBITER_KEYS, as a JSON list of Ed25519 JWKs
(or a JWKS object). The registry never holds an arbiter's private key. An arbiter acts on a case by
signing a statement (``typ: grantstamp-decision+jws``) on their own machine:

    {"registry": "<this registry's public URL>", "case": "<case id>", "stamp": "<stamp id>",
     "act": "notice" | "decide" | "appeal" | "decide-appeal", "stage": "<the case's status when signed>",
     "iat": <unix time>, ...}

    notice          days, sent_to (the SHA-256 of the address the notice went to)
    decide          status (upheld | rejected | withdrawn), reason, without_notice (optional)
    appeal          by ("claimant"), statement: an appeal the claimant sent the arbiter
    decide-appeal   status (upheld | rejected), reason

A statement names the registry and the case, so it cannot be replayed elsewhere. It names the stage of the
case it answers, so it cannot be replayed once the case has moved on. It must be recent, and each statement
is used once. The registry stores each statement with the case and
logs its digest, so anyone can check who decided what.

From 0.7.2 an arbiter also confirms where a stamp's exact files come from, and can withdraw that, with a statement
about the stamp rather than a case:

    {"registry": "<this registry's public URL>", "stamp": "<stamp id>", "act": "confirm-origin" | "withdraw-origin",
     "files": ["<SHA-256 of a file of the stamp>", ...], "reason": "<what the arbiter saw>", "iat": <unix time>}

A confirmed file shows origin for its stamp when a check holds an exact copy of it (docs/design/0.7.2-origin.md).
"""

from __future__ import annotations

import json
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from grantstamp.claims import DECISION_TYP
from grantstamp.crypto import SignatureError, jwk_to_public_key, jws_verify, thumbprint
from grantstamp.util import now

ACTS = ("notice", "decide", "appeal", "decide-appeal")
ORIGIN_ACTS = ("confirm-origin", "withdraw-origin")
MAX_ORIGIN_FILES = 1000
FRESH = 86400   # a statement older than a day is refused: sign it again
SKEW = 300


def parse_arbiters(text: str) -> dict[str, Ed25519PublicKey]:
    """GRANTSTAMP_ARBITER_KEYS as kid -> public key. Raises ValueError on anything malformed."""
    if not text.strip():
        return {}
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"GRANTSTAMP_ARBITER_KEYS is not JSON: {exc}") from exc
    items = data.get("keys") if isinstance(data, dict) else data
    if not isinstance(items, list) or not items:
        raise ValueError("GRANTSTAMP_ARBITER_KEYS must list at least one JWK")
    out: dict[str, Ed25519PublicKey] = {}
    for jwk in items:
        if not isinstance(jwk, dict):
            raise ValueError("each arbiter key must be a JWK object")
        pub = {k: jwk[k] for k in ("kty", "crv", "x") if k in jwk}
        out[thumbprint(pub)] = jwk_to_public_key(pub)
    return out


def jwks(arbiters: dict[str, Ed25519PublicKey]) -> dict[str, Any]:
    from grantstamp.crypto import public_jwk

    return {"keys": [{**public_jwk(arbiters[kid]), "kid": kid, "use": "sig", "alg": "EdDSA"} for kid in sorted(arbiters)]}


def verify(token: str, arbiters: dict[str, Ed25519PublicKey], registry: str, case: str) -> tuple[str, dict[str, Any]]:
    """Check an arbiter's statement about ``case`` at ``registry``. Returns (arbiter kid, payload)."""
    if not arbiters:
        raise ValueError("this registry lists no arbiters")
    try:
        header, payload = jws_verify(token, arbiters.get, typ=DECISION_TYP)
    except SignatureError as exc:
        raise ValueError(f"not signed by an arbiter this registry lists: {exc}") from exc
    if str(payload.get("registry", "")).rstrip("/") != registry.rstrip("/"):
        raise ValueError("the statement names another registry")
    if payload.get("case") != case:
        raise ValueError("the statement is about another case")
    if not isinstance(payload.get("stage"), str):
        raise ValueError("the statement does not name the stage of the case it answers")
    if payload.get("act") not in ACTS:
        raise ValueError(f"unknown act; expected one of {', '.join(ACTS)}")
    t, iat = now(), payload.get("iat")
    if not isinstance(iat, int) or iat < t - FRESH or iat > t + SKEW:
        raise ValueError("the statement is not recent: sign it again")
    return str(header["kid"]), payload


def verify_origin(token: str, arbiters: dict[str, Ed25519PublicKey], registry: str,
                  stamp: str) -> tuple[str, dict[str, Any]]:
    """Check an arbiter's statement about the origin of files of ``stamp`` at ``registry`` (0.7.2). Returns
    (arbiter kid, payload), with the files' hashes in lowercase, each once."""
    import re

    if not arbiters:
        raise ValueError("this registry lists no arbiters")
    try:
        header, payload = jws_verify(token, arbiters.get, typ=DECISION_TYP)
    except SignatureError as exc:
        raise ValueError(f"not signed by an arbiter this registry lists: {exc}") from exc
    if str(payload.get("registry", "")).rstrip("/") != registry.rstrip("/"):
        raise ValueError("the statement names another registry")
    if payload.get("stamp") != stamp or "case" in payload:
        raise ValueError("the statement is about another stamp, or about a case")
    if payload.get("act") not in ORIGIN_ACTS:
        raise ValueError(f"unknown act; expected one of {', '.join(ORIGIN_ACTS)}")
    files = payload.get("files")
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_ORIGIN_FILES or not all(
            isinstance(f, str) and re.fullmatch(r"[0-9a-fA-F]{64}", f) for f in files):
        raise ValueError(f"files: 1 to {MAX_ORIGIN_FILES} SHA-256 hashes of the stamp's files")
    if not isinstance(payload.get("reason"), str) or not payload["reason"].strip():
        raise ValueError("a statement about origin says what the arbiter saw, in reason")
    t, iat = now(), payload.get("iat")
    if not isinstance(iat, int) or iat < t - FRESH or iat > t + SKEW:
        raise ValueError("the statement is not recent: sign it again")
    return str(header["kid"]), {**payload, "files": sorted({f.lower() for f in files})}
