# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Licensee tokens: owner-signed permission slips that unblock legitimate work.

A token says: "the owner of these stamps lets <subject> perform <uses> until
<exp>". Agents send tokens with a check; the registry (or any client, offline)
verifies the signature against the owner's registered key.
"""

from __future__ import annotations

import secrets
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .crypto import SignatureError, jws_decode_unverified, jws_sign, jws_verify
from .policy import USES
from .util import now

TOKEN_TYP = "grantstamp-license+jws"


def issue_license(
    key: Ed25519PrivateKey,
    *,
    owner_id: str,
    subject: str,
    stamps: list[str],
    uses: list[str],
    days: int = 90,
    note: str | None = None,
) -> str:
    if not stamps:
        raise ValueError("at least one stamp id (or '*') is required")
    for u in uses:
        if u != "*" and u not in USES:
            raise ValueError(f"unknown use {u!r}")
    t = now()
    payload: dict[str, Any] = {
        "v": 1,
        "iss": owner_id,
        "sub": subject,
        "stamps": sorted(set(stamps)),
        "uses": sorted(set(uses)),
        "iat": t,
        "nbf": t - 60,
        "exp": t + days * 86400,
        "jti": secrets.token_urlsafe(12),
        "aud": "grantstamp",
    }
    if note:
        payload["note"] = note[:500]
    return jws_sign(payload, key, typ=TOKEN_TYP)


def peek(token: str) -> dict[str, Any]:
    """Decode without verifying (for display only)."""
    return jws_decode_unverified(token)[1]


def verify_license(
    token: str,
    resolve_key: Callable[[str], Ed25519PublicKey | None],
    *,
    stamp_id: str | None = None,
    owner_id: str | None = None,
    is_revoked: Callable[[str], bool] | None = None,
    at: int | None = None,
) -> dict[str, Any]:
    """Verify signature, time window, audience, scope. Returns the payload."""
    _h, payload = jws_verify(token, resolve_key, typ=TOKEN_TYP)
    t = at if at is not None else now()
    if not isinstance(payload, dict) or payload.get("aud") != "grantstamp" or payload.get("v") != 1:
        raise SignatureError("not a Grantstamp v1 licence token")
    if not isinstance(payload.get("exp"), int) or payload["exp"] < t:
        raise SignatureError("token expired")
    if isinstance(payload.get("nbf"), int) and payload["nbf"] > t:
        raise SignatureError("token not yet valid")
    if owner_id is not None and payload.get("iss") != owner_id:
        raise SignatureError("token issued by a different owner")
    stamps = payload.get("stamps") or []
    if stamp_id is not None and stamp_id not in stamps and "*" not in stamps:
        raise SignatureError("token does not cover this stamp")
    if is_revoked is not None and is_revoked(str(payload.get("jti"))):
        raise SignatureError("token revoked")
    return payload
