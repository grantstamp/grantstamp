# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""A registry's token key, and what a token is (0.7 design, Section 5).

The token key is a key pair of the partly oblivious function in grantstamp.oprf. A registry derives it from its own
registry key and a public generation number, so it keeps no other secret, and a new generation gives a new key.
The registry signs the public half with its registry key, which the list of registries pins, and logs that
statement. So a client can tell which token key was current, and the key can change without a new list.

A token is the first 16 bytes of the function's output for one feature. The function's public input names the
layer and the epoch. So the token service can still price by layer, and every token changes with the epoch.
"""

from __future__ import annotations

import hashlib
from typing import Any, Callable

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import oprf
from .crypto import SignatureError, jws_sign, jws_verify, thumbprint
from .util import now

SUITE = "POPRF(ristretto255, SHA-512)"
KEY_TYP = "grantstamp-tokenkey+jws"
TOKEN_BYTES = 16
LOG_KIND = "token.key"


def info(layer: str, epoch: int) -> bytes:
    """The function's public input for one layer in one epoch."""
    if not isinstance(layer, str) or not layer.isascii() or not layer.isidentifier():
        raise ValueError("a layer is a short ASCII name")
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 0:
        raise ValueError("an epoch is a whole number")
    return f"grantstamp map {layer} {epoch}".encode()


def _derived(registry_key: Ed25519PrivateKey, generation: int, what: bytes) -> bytes:
    if not isinstance(generation, int) or isinstance(generation, bool) or generation < 1:
        raise ValueError("a generation is a whole number from 1")
    raw = registry_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                     serialization.NoEncryption())
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=what, info=f"generation {generation}".encode()).derive(raw)


def derive(registry_key: Ed25519PrivateKey, generation: int) -> tuple[bytes, bytes]:
    """The token key pair (secret, public) of one generation, from the registry key. Nothing else is kept."""
    return oprf.derive_key_pair(_derived(registry_key, generation, b"grantstamp token key"), b"grantstamp token key")


def alias_key(registry_key: Ed25519PrivateKey, generation: int) -> bytes:
    """The key that names unlisted stamps in the map of one generation: derived the same way, apart from the
    token key, so that knowing one says nothing of the other."""
    return _derived(registry_key, generation, b"grantstamp alias key")


def seal_secret(registry_key: Ed25519PrivateKey, generation: int) -> bytes:
    """The secret that every key of a sealed map comes from (grantstamp.sealmap): derived the same way again, apart
    from the token key and the alias key."""
    return _derived(registry_key, generation, b"grantstamp map seal")


def key_id(public_key: bytes) -> str:
    return hashlib.sha256(b"grantstamp token key id " + public_key).hexdigest()[:16]


def statement(registry_key: Ed25519PrivateKey, public_key: bytes, generation: int, *, at: int | None = None) -> str:
    """The registry's signed word that this is its token key, from now on."""
    oprf.element(public_key)
    return jws_sign({"suite": SUITE, "key": public_key.hex(), "generation": generation,
                     "iat": now() if at is None else at}, registry_key, typ=KEY_TYP)


def check_statement(jws: str, registry_key: Ed25519PublicKey | Callable[[str], Ed25519PublicKey | None]) -> dict[str, Any]:
    """Verify a token key statement against the registry key that the list pins. Returns the key as bytes, with its
    generation and when it was signed. Raises SignatureError for anything else."""
    resolve = registry_key if callable(registry_key) else (lambda kid: registry_key if kid == thumbprint(registry_key) else None)
    _header, payload = jws_verify(jws, resolve, typ=KEY_TYP)
    try:
        if payload.get("suite") != SUITE:
            raise ValueError(f"not a key of {SUITE}")
        key = oprf.element(bytes.fromhex(payload["key"]))
        generation, at = payload["generation"], payload["iat"]
        if not isinstance(generation, int) or isinstance(generation, bool) or generation < 1 \
                or not isinstance(at, int) or isinstance(at, bool):
            raise ValueError("bad generation or time")
    except (KeyError, TypeError, ValueError) as exc:
        raise SignatureError(f"not a token key statement: {exc}") from None
    return {"key": key, "generation": generation, "iat": at, "key_id": key_id(key)}


def token(output: bytes) -> bytes:
    """The token: the first 16 bytes of the function's output. The rest is for keys that only the holder of the
    feature can make (0.7 design, Section 5: openings from hosts)."""
    if len(output) != oprf.OUTPUT_BYTES:
        raise ValueError("not an output of the function")
    return output[:TOKEN_BYTES]
