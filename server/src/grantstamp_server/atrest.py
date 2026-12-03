# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""What the registry keeps sealed in its database: owners' private contacts and webhook addresses, the names,
links and notes from identity checks, agents' contacts, and the names and contacts of people who open cases. The key comes from the registry key. When the settings give that key
(GRANTSTAMP_REGISTRY_KEY), as they should in production, and the database keeps no copy of it, a copy of the
database alone, such as a leaked backup, does not hold them either. Identity subjects, which the registry only
compares and never shows, are kept as keyed hashes.

Sealing keeps these values from whoever reads the database. It does not stop whoever can write to it, who could
change far more than these. So a value kept before sealing began still opens as it is, and the sweep seals it.

This does not hide them from whoever runs the registry, who holds the registry key. A sealed value names the field
and the row it belongs to, so it cannot be moved to another.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SEALED = "sealed1:"   # a value sealed with AES-256-GCM: nonce, then ciphertext and tag, in base64url
INDEXED = "index1:"   # a keyed hash that stands in for a value the registry only compares


class SealError(ValueError):
    """A sealed value that this registry key cannot open."""


def _derive(registry_key: Ed25519PrivateKey, purpose: bytes) -> bytes:
    raw = registry_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                     serialization.NoEncryption())
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"grantstamp at rest", info=purpose).derive(raw)


class AtRest:
    def __init__(self, registry_key: Ed25519PrivateKey):
        self._aead = AESGCM(_derive(registry_key, b"seal v1"))
        self._index = _derive(registry_key, b"index v1")

    @staticmethod
    def _bound(field: str, row: str) -> bytes:
        return f"{field}\0{row}".encode()

    def seal(self, value: str | None, *, field: str, row: str) -> str | None:
        """Seal a value for one field of one row. Nothing and empty text stay as they are."""
        if not value:
            return value
        nonce = os.urandom(12)
        sealed = self._aead.encrypt(nonce, value.encode(), self._bound(field, row))
        return SEALED + base64.urlsafe_b64encode(nonce + sealed).decode().rstrip("=")

    def open(self, value: str | None, *, field: str, row: str) -> str | None:
        """Open a sealed value. A value kept before sealing began comes back as it is, until the migration seals
        it. A sealed value that does not open raises SealError: it was sealed with another registry key, or for
        another field or row."""
        if not value or not value.startswith(SEALED):
            return value
        try:
            body = value[len(SEALED):]
            raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
            return self._aead.decrypt(raw[:12], raw[12:], self._bound(field, row)).decode()
        except (InvalidTag, ValueError) as exc:
            raise SealError(f"a sealed {field} does not open with this registry key") from exc

    def is_sealed(self, value: str | None) -> bool:
        return bool(value) and value.startswith(SEALED)   # type: ignore[union-attr]

    def index(self, value: str, *, field: str) -> str:
        """A keyed hash of a value that is only ever compared, never shown. Always hashed, whatever the value
        looks like, so no one can hand in a value that passes for a stored hash."""
        return INDEXED + hmac.new(self._index, f"{field}\0{value}".encode(), hashlib.sha256).hexdigest()
