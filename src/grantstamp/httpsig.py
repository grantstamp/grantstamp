# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""HTTP Message Signatures (RFC 9421) with Ed25519, the subset Grantstamp needs.

Clients sign every authenticated request. The format is compatible with the
IETF Web Bot Auth drafts: ``keyid`` is the RFC 7638 JWK thumbprint, requests
carry ``created``/``expires``/``nonce``/``tag`` parameters, and an optional
``Signature-Agent`` header points at a key directory.

Covered components:
  "@method" "@authority" "@path" ["@query"] ["content-digest"]
"""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable, Mapping
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import brand
from .crypto import thumbprint, verify_bytes

SIG_LABEL = "sig1"
MAX_SKEW = 300  # seconds


class HttpSigError(Exception):
    pass


def content_digest(body: bytes) -> str:
    """RFC 9530 Content-Digest header value using sha-256."""
    return "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode("ascii") + ":"


def _authority(url_or_host: str) -> str:
    if "://" in url_or_host:
        parts = urlsplit(url_or_host)
        host = (parts.hostname or "").lower()
        port = parts.port
        default = 443 if parts.scheme == "https" else 80
        return f"{host}:{port}" if port and port != default else host
    return url_or_host.lower()


def _serialize_params(components: list[str], params: list[tuple[str, str | int]]) -> str:
    comp = " ".join(f'"{c}"' for c in components)
    out = f"({comp})"
    for k, v in params:
        if isinstance(v, int):
            out += f";{k}={v}"
        else:
            out += f';{k}="{v}"'
    return out


def signature_base(components: list[str], values: Mapping[str, str], params_str: str) -> str:
    lines = [f'"{c}": {values[c]}' for c in components]
    lines.append(f'"@signature-params": {params_str}')
    return "\n".join(lines)


def sign_request(
    method: str,
    url: str,
    body: bytes | None,
    key: Ed25519PrivateKey,
    *,
    ttl: int = MAX_SKEW,
    tag: str = brand.SIG_TAG,
    signature_agent: str | None = None,
    now: int | None = None,
) -> dict[str, str]:
    """Return headers (Content-Digest, Signature-Input, Signature[, Signature-Agent])."""
    parts = urlsplit(url)
    created = int(now if now is not None else time.time())
    values: dict[str, str] = {
        "@method": method.upper(),
        "@authority": _authority(url),
        "@path": parts.path or "/",
    }
    components = ["@method", "@authority", "@path"]
    if parts.query:
        values["@query"] = "?" + parts.query
        components.append("@query")
    headers: dict[str, str] = {}
    if body is not None and len(body) > 0:
        digest = content_digest(body)
        headers["Content-Digest"] = digest
        values["content-digest"] = digest
        components.append("content-digest")
    params: list[tuple[str, str | int]] = [
        ("created", created),
        ("expires", created + ttl),
        ("keyid", thumbprint(key)),
        ("alg", "ed25519"),
        ("nonce", secrets.token_urlsafe(16)),
        ("tag", tag),
    ]
    params_str = _serialize_params(components, params)
    base = signature_base(components, values, params_str)
    sig = key.sign(base.encode("utf-8"))
    headers["Signature-Input"] = f"{SIG_LABEL}={params_str}"
    headers["Signature"] = f"{SIG_LABEL}=:" + base64.b64encode(sig).decode("ascii") + ":"
    if signature_agent:
        headers["Signature-Agent"] = f'"{signature_agent}"'
    return headers


_INPUT_RE = re.compile(r'^\s*([A-Za-z0-9_-]+)=\(([^)]*)\)(.*)$')
_PARAM_RE = re.compile(r';\s*([a-z0-9_-]+)=("([^"]*)"|-?\d+)')
_SIG_RE = re.compile(r'^\s*([A-Za-z0-9_-]+)=:([A-Za-z0-9+/=]+):\s*$')


@dataclass
class ParsedSignature:
    label: str
    components: list[str]
    params: dict[str, str | int]
    params_str: str
    signature: bytes


def parse_signature_headers(signature_input: str, signature: str) -> ParsedSignature:
    m = _INPUT_RE.match(signature_input)
    if not m:
        raise HttpSigError("malformed Signature-Input")
    label, comps, rest = m.group(1), m.group(2), m.group(3)
    components = re.findall(r'"([^"]+)"', comps)
    params: dict[str, str | int] = {}
    for pm in _PARAM_RE.finditer(rest):
        key, raw, quoted = pm.group(1), pm.group(2), pm.group(3)
        params[key] = quoted if raw.startswith('"') else int(raw)
    params_str = f"({comps}){rest}".strip()
    sm = _SIG_RE.match(signature)
    if not sm or sm.group(1) != label:
        raise HttpSigError("malformed Signature or label mismatch")
    try:
        sig = base64.b64decode(sm.group(2))
    except Exception as exc:  # noqa: BLE001
        raise HttpSigError("bad signature encoding") from exc
    return ParsedSignature(label, components, params, params_str, sig)


class NonceCache:
    """In-memory replay protection for nonces within their validity window."""

    def __init__(self) -> None:
        self._seen: dict[str, int] = {}
        self._lock = threading.Lock()

    def check_and_add(self, nonce: str, expires: int) -> bool:
        now = int(time.time())
        with self._lock:
            if len(self._seen) > 50_000:
                self._seen = {k: v for k, v in self._seen.items() if v > now}
            if nonce in self._seen and self._seen[nonce] > now:
                return False
            self._seen[nonce] = expires
            return True


def verify_request(
    *,
    method: str,
    authority: str,
    path: str,
    query: str,
    headers: Mapping[str, str],
    body: bytes,
    resolve_key: Callable[[str], Ed25519PublicKey | None],
    nonce_cache: NonceCache | None = None,
    now: int | None = None,
    require_tag: str | None = None,
) -> str:
    """Verify a signed request. Returns the keyid on success, raises HttpSigError."""
    lower = {k.lower(): v for k, v in headers.items()}
    si, sg = lower.get("signature-input"), lower.get("signature")
    if not si or not sg:
        raise HttpSigError("request is not signed")
    parsed = parse_signature_headers(si, sg)
    p = parsed.params
    now_i = int(now if now is not None else time.time())
    created, expires = p.get("created"), p.get("expires")
    if not isinstance(created, int) or not isinstance(expires, int):
        raise HttpSigError("created and expires are required")
    if created > now_i + MAX_SKEW or expires < now_i or expires - created > 3600:
        raise HttpSigError("signature expired or not yet valid")
    if p.get("alg") not in (None, "ed25519"):
        raise HttpSigError("unsupported alg")
    if require_tag and p.get("tag") != require_tag:
        raise HttpSigError("unexpected signature tag")
    keyid = p.get("keyid")
    if not isinstance(keyid, str):
        raise HttpSigError("missing keyid")
    required = {"@method", "@authority", "@path"}
    if body:
        required.add("content-digest")
    if not required.issubset(parsed.components):
        raise HttpSigError("signature does not cover required components")
    values: dict[str, str] = {}
    for c in parsed.components:
        if c == "@method":
            values[c] = method.upper()
        elif c == "@authority":
            values[c] = authority.lower()
        elif c == "@path":
            values[c] = path or "/"
        elif c == "@query":
            values[c] = "?" + query if query else "?"
        elif c == "content-digest":
            expected = content_digest(body)
            got = lower.get("content-digest")
            if got != expected:
                raise HttpSigError("content-digest mismatch")
            values[c] = got
        elif c.startswith("@"):
            raise HttpSigError(f"unsupported derived component {c}")
        else:
            v = lower.get(c)
            if v is None:
                raise HttpSigError(f"missing covered header {c}")
            values[c] = v.strip()
    base = signature_base(parsed.components, values, parsed.params_str)
    pub = resolve_key(keyid)
    if pub is None:
        raise HttpSigError("unknown key")
    if not verify_bytes(pub, parsed.signature, base.encode("utf-8")):
        raise HttpSigError("bad signature")
    nonce = p.get("nonce")
    if nonce_cache is not None and isinstance(nonce, str):
        if not nonce_cache.check_and_add(nonce, expires):
            raise HttpSigError("replayed nonce")
    return keyid
