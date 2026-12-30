# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Ed25519 keys, JWKs, RFC 7638 thumbprints and compact JWS (EdDSA).

Everything signed in Grantstamp (owner requests, licensee tokens, manifests,
registry receipts, transparency-log heads) uses these primitives.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable, NamedTuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .util import b64url, b64url_decode, canonical_json, holds_odd_text, loads, sha256_hex, shown


class SignatureError(Exception):
    """Raised when a signature or token fails verification."""


# ---------------------------------------------------------------- keys

def generate_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def private_key_to_pem(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def private_key_from_pem(pem: bytes | str) -> Ed25519PrivateKey:
    if isinstance(pem, str):
        pem = pem.encode("ascii")
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("not an Ed25519 private key")
    return key


def save_private_key(key: Ed25519PrivateKey, path: str | Path) -> Path:
    path = Path(os.path.expanduser(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    data = private_key_to_pem(key)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return path


def load_private_key(path: str | Path) -> Ed25519PrivateKey:
    return private_key_from_pem(Path(os.path.expanduser(path)).read_bytes())


def public_jwk(key: Ed25519PrivateKey | Ed25519PublicKey) -> dict[str, str]:
    pub = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "x": b64url(raw)}


def jwk_to_public_key(jwk: dict[str, Any]) -> Ed25519PublicKey:
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or not isinstance(jwk.get("x"), str):
        raise ValueError("only Ed25519 OKP JWKs are supported")
    raw = b64url_decode(jwk["x"])
    if len(raw) != 32:
        raise ValueError("bad Ed25519 public key length")
    return Ed25519PublicKey.from_public_bytes(raw)


def bare_jwk(jwk: dict[str, Any]) -> dict[str, str]:
    """What names a public key, spelled the one way there is, without anything else that its JWK holds. A registry keeps
    and logs no more of a key that it is given (0.7.8)."""
    return public_jwk(jwk_to_public_key(jwk))


def thumbprint(jwk_or_key: dict[str, Any] | Ed25519PrivateKey | Ed25519PublicKey) -> str:
    """RFC 7638 JWK thumbprint (SHA-256, base64url). Used as the key id everywhere."""
    jwk = jwk_or_key if isinstance(jwk_or_key, dict) else public_jwk(jwk_or_key)
    required = {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]}
    data = json.dumps(required, sort_keys=True, separators=(",", ":")).encode("utf-8")
    import hashlib

    return b64url(hashlib.sha256(data).digest())


# ---------------------------------------------------------------- raw sign/verify

def sign_bytes(key: Ed25519PrivateKey, data: bytes) -> bytes:
    return key.sign(data)


def verify_bytes(pub: Ed25519PublicKey, signature: bytes, data: bytes) -> bool:
    try:
        pub.verify(signature, data)
        return True
    except InvalidSignature:
        return False


# ---------------------------------------------------------------- compact JWS

def jws_sign(payload: dict[str, Any], key: Ed25519PrivateKey, *, typ: str, kid: str | None = None) -> str:
    header = {"alg": "EdDSA", "typ": typ, "kid": kid or thumbprint(key)}
    signing_input = b64url(canonical_json(header)) + "." + b64url(canonical_json(payload))
    sig = key.sign(signing_input.encode("ascii"))
    return signing_input + "." + b64url(sig)


def _object_in(raw: bytes, stored: bool) -> dict[str, Any]:
    """What a part of a token says: an object. One that someone sends now is UTF-8 (RFC 7515), its texts can be stored
    and looked up, and it is not nested deeper than any document here (0.7.8). ``stored``: one that a registry keeps,
    or that someone signed earlier, is read as releases before 0.7.8 read it when it came, so that whatever holds it
    can still be audited, copied and moved."""
    if stored:
        value = json.loads(raw)
    else:
        try:
            value = loads(raw.decode("utf-8"), fractions=True)
            odd = holds_odd_text(value)
        except UnicodeEncodeError:   # half of a surrogate pair
            odd = True
        if odd:
            raise ValueError("it holds a text that is not Unicode, or a NUL")
    if not isinstance(value, dict):
        raise ValueError("a part of it is not an object")
    return value


def jws_decode_unverified(token: str, *, stored: bool = True) -> tuple[dict[str, Any], dict[str, Any]]:
    """A token's header and payload, whoever signed it. ``stored``: as in _object_in."""
    try:
        h, p, _s = token.split(".")
        return _object_in(b64url_decode(h), stored), _object_in(b64url_decode(p), stored)
    except Exception as exc:  # noqa: BLE001
        raise SignatureError(f"malformed token: {exc}") from exc


class OpenJws(NamedTuple):
    """A compact JWS that was read, and whose signature nobody has checked yet."""
    header: dict[str, Any]
    payload: dict[str, Any]
    kid: str
    signature: bytes
    signed: bytes   # what the signature covers

    def signed_by(self, pub: Ed25519PublicKey) -> bool:
        return verify_bytes(pub, self.signature, self.signed)


def jws_open(token: str, *, typ: str | None = None, stored: bool = False) -> OpenJws:
    """Read a compact JWS, for a caller that checks one token many times. Raises SignatureError for one that no key
    could make valid."""
    try:
        h_b64, p_b64, s_b64 = token.split(".")
    except ValueError as exc:
        raise SignatureError("token must have three parts") from exc
    try:
        raw = [b64url_decode(part) for part in (h_b64, p_b64, s_b64)]
        header, payload, sig = _object_in(raw[0], stored), _object_in(raw[1], stored), raw[2]
    except Exception as exc:  # noqa: BLE001
        raise SignatureError(f"malformed token: {exc}") from exc
    if [b64url(x) for x in raw] != [h_b64, p_b64, s_b64]:
        # one token, one spelling: otherwise unused bits make many strings of one signed statement
        raise SignatureError("malformed token: not in canonical base64url")
    if header.get("alg") != "EdDSA":
        raise SignatureError("unsupported alg")
    if typ is not None and header.get("typ") != typ:
        raise SignatureError(f"unexpected token type {shown(header.get('typ'))}")
    kid = header.get("kid")
    if not isinstance(kid, str):
        raise SignatureError("missing kid")
    return OpenJws(header, payload, kid, sig, f"{h_b64}.{p_b64}".encode("ascii"))


def jws_verify(
    token: str,
    resolve_key: Callable[[str], Ed25519PublicKey | None],
    *,
    typ: str | None = None,
    stored: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verify a compact JWS. ``resolve_key(kid)`` returns the public key or None. ``stored``: as in _object_in."""
    jws = jws_open(token, typ=typ, stored=stored)
    pub = resolve_key(jws.kid)
    if pub is None:
        raise SignatureError("unknown signing key")
    if not jws.signed_by(pub):
        raise SignatureError("bad signature")
    return jws.header, jws.payload


def key_fingerprint_text(jwk: dict[str, Any]) -> str:
    """Short human-readable fingerprint for display (first 16 hex of sha256 of x)."""
    return sha256_hex(jwk["x"].encode("ascii"))[:16]
