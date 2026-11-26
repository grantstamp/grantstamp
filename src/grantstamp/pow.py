# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Proof-of-work quota relief (the original "math problem" idea, repaired).

A puzzle cannot prove the caller is an LLM: scripts solve it faster. What it
can do is make bulk anonymous probing expensive while costing a legitimate
caller about a second. The registry hands out stateless HMAC-signed challenges;
a solved challenge buys extra anonymous quota once.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time

from .util import b64url, b64url_decode


def _leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        bits += 8 - byte.bit_length()
        break
    return bits


def issue(secret: bytes, bits: int = 20, ttl: int = 300) -> dict:
    body = {"exp": int(time.time()) + ttl, "bits": bits, "rnd": secrets.token_urlsafe(9)}
    raw = b64url(json.dumps(body, separators=(",", ":"), sort_keys=True).encode())
    mac = b64url(hmac.new(secret, raw.encode(), hashlib.sha256).digest()[:16])
    return {"challenge": f"{raw}.{mac}", "bits": bits, "expires": body["exp"],
            "how": "find a decimal nonce n so that sha256(challenge + ':' + n) has `bits` leading zero bits; "
                   "send header Grantstamp-PoW: <challenge>:<n>"}


def solve(challenge: str, bits: int, max_iter: int = 1 << 28) -> str:
    prefix = (challenge + ":").encode()
    for n in range(max_iter):
        if _leading_zero_bits(hashlib.sha256(prefix + str(n).encode()).digest()) >= bits:
            return str(n)
    raise RuntimeError("no solution found")


def verify(secret: bytes, header_value: str) -> tuple[bool, str]:
    """Return (ok, challenge_id). The caller must remember used challenge ids."""
    try:
        challenge, nonce = header_value.rsplit(":", 1)
        raw, mac = challenge.split(".")
        expected = b64url(hmac.new(secret, raw.encode(), hashlib.sha256).digest()[:16])
        if not hmac.compare_digest(mac, expected):
            return False, ""
        body = json.loads(b64url_decode(raw))
        if body["exp"] < time.time():
            return False, ""
        digest = hashlib.sha256((challenge + ":" + nonce).encode()).digest()
        if _leading_zero_bits(digest) < int(body["bits"]):
            return False, ""
        return True, body["rnd"]
    except Exception:  # noqa: BLE001
        return False, ""
