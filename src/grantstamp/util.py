# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Small shared helpers: canonical JSON, base64url, identifiers, time, config paths."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any, Callable

from . import brand

# Crockford-style base32 alphabet (no i, l, o, u) for human-friendly IDs.
_ID_ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz"


def _canonical(o: Any) -> None:
    """Raises ValueError for what canonical JSON has no single form for. Not a function inside canonical_json(): one
    that calls itself is held by itself, until Python looks for such rings."""
    if isinstance(o, float):
        raise ValueError("floats are not allowed in signed or digested payloads")
    if isinstance(o, dict):
        for k, v in o.items():
            if not isinstance(k, str):
                raise ValueError("object keys must be strings")
            _canonical(v)
    elif isinstance(o, (list, tuple)):
        for v in o:
            _canonical(v)


def canonical_json(obj: Any, default: Callable[[Any], Any] | None = None) -> bytes:
    """Deterministic JSON encoding used for signing and digests.

    Keys sorted, no whitespace, UTF-8. Equivalent to RFC 8785 (JCS) for the
    value types this protocol signs (strings, integers, booleans, null, lists,
    objects with ASCII keys). Floats are rejected to avoid number-format drift.
    ``default`` gives what stands for a value of any other type, as for json.dumps.
    """
    _canonical(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=default).encode("utf-8")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


class AnswersError(ValueError):
    """An owner's answers file that cannot be read or written, or that holds an answer nobody can take (report.py)."""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


MAX_JSON_DEPTH = 64   # deeper than any document the protocol has: digests walk values recursively


# In JSON, an escape that may stand for no text: U+0000, or half of a surrogate pair
ODD_ESCAPE = re.compile(rb"\\u(?:0000|[dD][89a-fA-F])")
_ODD_TEXT = re.compile("[\0\ud800-\udfff]")


def holds_odd_text(value: Any) -> bool:
    """Whether parsed JSON holds what no database stores as text. Half of a surrogate pair has no bytes in UTF-8, and
    RFC 7493 forbids it (Section 2.1). PostgreSQL takes no U+0000 (0.7.8)."""
    todo = [value]
    while todo:
        v = todo.pop()
        if isinstance(v, str):
            if _ODD_TEXT.search(v):
                return True
        elif isinstance(v, dict):
            todo += v
            todo += v.values()
        elif isinstance(v, list):
            todo += v
    return False


def shown(*values: Any) -> str:
    """Values that someone sent, as an error says them back: the first three, a text's first 60 characters, and of a
    list or an object only what it is. Any can hold megabytes, and Python writes some characters as four (0.7.8)."""
    said = []
    for v in values[:3]:
        if isinstance(v, str):
            said.append(repr(v[:60]) + ("..." if len(v) > 60 else ""))
        else:
            said.append("an object" if isinstance(v, dict) else "a list" if isinstance(v, (list, tuple))
                        else repr(v)[:60])
    return ", ".join(said) + (f" and {len(values) - 3} more" if len(values) > 3 else "")


def _no_float(text: str) -> Any:
    raise ValueError(f"a number that is not whole: {text[:20]}")


def _fraction(text: str) -> float:
    x = float(text)
    if not math.isfinite(x):   # as 1e999 reads
        raise ValueError(f"a number that is too large: {text[:20]}")
    return x


def loads(raw: str | bytes, *, fractions: bool = False) -> Any:
    """JSON that a place which may be hostile served, as the protocol's documents are: no number that is not whole,
    no NaN or Infinity, no text that is not Unicode, and no nesting deeper than MAX_JSON_DEPTH. Anything else is a
    ValueError, as any other JSON that does not read, so that the place is passed over like one that served a wrong
    copy. So whatever reads is something canonical_json, and with it every digest, can take. ``fractions``: numbers
    that are not whole may come too."""
    try:
        value = json.loads(raw, parse_float=_fraction if fractions else _no_float, parse_constant=_no_float)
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
