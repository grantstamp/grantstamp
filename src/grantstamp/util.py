# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Small shared helpers: canonical JSON, base64url, identifiers, time, config paths."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any

from . import brand

# Crockford-style base32 alphabet (no i, l, o, u) for human-friendly IDs.
_ID_ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz"


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON encoding used for signing and digests.

    Keys sorted, no whitespace, UTF-8. Equivalent to RFC 8785 (JCS) for the
    value types this protocol signs (strings, integers, booleans, null, lists,
    objects with ASCII keys). Floats are rejected to avoid number-format drift.
    """

    def check(o: Any) -> None:
        if isinstance(o, float):
            raise ValueError("floats are not allowed in signed or digested payloads")
        if isinstance(o, dict):
            for k, v in o.items():
                if not isinstance(k, str):
                    raise ValueError("object keys must be strings")
                check(v)
        elif isinstance(o, (list, tuple)):
            for v in o:
                check(v)

    check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


MAX_JSON_DEPTH = 64   # deeper than any document the protocol has: digests walk values recursively


def _no_float(text: str) -> Any:
    raise ValueError(f"a number that is not whole: {text[:20]}")


def loads(raw: str | bytes) -> Any:
    """JSON that a place which may be hostile served, as the protocol's documents are: no number that is not whole,
    no NaN or Infinity, no text that is not Unicode, and no nesting deeper than MAX_JSON_DEPTH. Anything else is a
    ValueError, as any other JSON that does not read, so that the place is passed over like one that served a wrong
    copy. So whatever reads is something canonical_json, and with it every digest, can take."""
    try:
        value = json.loads(raw, parse_float=_no_float, parse_constant=_no_float)
    except RecursionError:
        raise ValueError("JSON nested too deeply to read") from None
    stack = [(value, 1)]
    while stack:
        v, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise ValueError("JSON nested too deeply to read")
        if isinstance(v, dict):
            for k in v:
                k.encode("utf-8")   # a lone surrogate, which \ud800 gives, is no text: UnicodeEncodeError
            stack.extend((x, depth + 1) for x in v.values())
        elif isinstance(v, list):
            stack.extend((x, depth + 1) for x in v)
        elif isinstance(v, str):
            v.encode("utf-8")
    return value


def digest_json(obj: Any) -> str:
    """sha256 hex of canonical JSON."""
    return sha256_hex(canonical_json(obj))


def new_id(prefix: str, nbytes: int = 10) -> str:
    """Random identifier like ``stamp_0k3x9m2q7v4r8t6w`` (80 bits by default)."""
    n = int.from_bytes(secrets.token_bytes(nbytes), "big")
    chars = []
    for _ in range((nbytes * 8 + 4) // 5):
        chars.append(_ID_ALPHABET[n & 31])
        n >>= 5
    return f"{prefix}_{''.join(reversed(chars))}"


def now() -> int:
    return int(time.time())


def iso(ts: int | None) -> str | None:
    if ts is None:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def env(name: str, default: str | None = None) -> str | None:
    return os.environ.get(brand.ENV_PREFIX + name, default)


def home_dir() -> Path:
    override = env("HOME")
    p = Path(override) if override else Path.home() / brand.HOME_DIRNAME
    p.mkdir(parents=True, exist_ok=True)
    return p


def default_registry() -> str:
    return (env("REGISTRY") or brand.DEFAULT_REGISTRY).rstrip("/")


def u64_to_hex(h: int) -> str:
    return f"{h:016x}"


_HEX16 = re.compile(r"[0-9a-fA-F]{16}")


def hex_to_u64(s: str) -> int:
    """A feature hash: exactly 16 hex digits. int(s, 16) alone would take a sign, a "0x", spaces or underscores, and
    a value below 0 then broke the prose background's search (twelfth review)."""
    if not isinstance(s, str) or not _HEX16.fullmatch(s):
        raise ValueError("feature hash must be 16 hex characters")
    return int(s, 16)


def u64_to_i64(h: int) -> int:
    """Map an unsigned 64-bit hash onto a signed BIGINT for SQL storage."""
    return h - (1 << 64) if h >= (1 << 63) else h


def i64_to_u64(v: int) -> int:
    return v + (1 << 64) if v < 0 else v
