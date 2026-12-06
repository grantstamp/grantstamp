# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The sealed check map (0.7): what a host copies tells nothing to anyone who does not hold the content.

Every entry of the map is filed under a token, the first 16 bytes of the partly oblivious function's output for
one feature (grantstamp.maptokens), and sealed with keys from the rest of that output. So only someone who holds
the feature, and asked the token service for it, opens the entry. The entry names, by their handles, the files
that have the feature, and gives for each a share of the file's record key: enough shares rebuild the key, and
the key opens the file's record. A file's exact hash gives the whole key. The file's record holds the key of its
stamp's record, which holds what an answer needs: owner, status, policy and the rest.

This module holds what the registry that builds a map and the client that reads one must agree on. The design
is docs/design/0.7-sealed-map.md.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Sequence

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .oprf import ORDER, OUTPUT_BYTES

FORMAT = "sealed1"
TOKEN_BYTES = 16
HANDLE_BYTES = 4
STAMP_ITEM = 1 << 31                 # the top bit of a handle marks an item that names a stamp, by its marker
VALUE_BYTES = 32
ITEM_BYTES = HANDLE_BYTES + VALUE_BYTES
MAX_ITEMS = 1024                     # files behind one entry at most: one leaf must fit a tile bundle
NONCE_BYTES = 12
TAG_BYTES = 16
SEALED_EXTRA = NONCE_BYTES + TAG_BYTES
FILE_RECORD_BYTES = 96
FILE_SEALED_BYTES = FILE_RECORD_BYTES + SEALED_EXTRA
STAMP_RECORD_MIN = 256
SIM_LAYERS = ("chunks", "strings", "winnow", "symbols")
FILE_DOC, STAMP_DOC = "files.bin", "stamps.bin"


class SealedError(ValueError):
    """Something sealed that does not open with the keys given, or opens to something malformed."""


# ---------------------------------------------------------------- keys and sealing
def _keys(ikm: bytes, salt: bytes, info: str) -> bytes:
    """64 bytes: an AES-256-GCM key, then a key for the nonces."""
    return HKDF(algorithm=hashes.SHA256(), length=64, salt=salt, info=info.encode()).derive(ikm)


def entry_keys(output: bytes, generation: int) -> bytes:
    """The keys of the entry filed under this output's token: from the part of the output after the token, which
    no one learns without asking the token service for the feature itself."""
    if len(output) != OUTPUT_BYTES:
        raise ValueError("not an output of the function")
    return _keys(output[TOKEN_BYTES:], b"grantstamp map entry", f"generation {generation}")


def file_keys(record_key: int, generation: int) -> bytes:
    if not 0 <= record_key < ORDER:
        raise ValueError("a record key is a number below the group's order")
    return _keys(record_key.to_bytes(VALUE_BYTES, "little"), b"grantstamp map record", f"file {generation}")


def stamp_keys(stamp_key: bytes, generation: int) -> bytes:
    if len(stamp_key) != VALUE_BYTES:
        raise ValueError("a stamp key is 32 bytes")
    return _keys(stamp_key, b"grantstamp map record", f"stamp {generation}")


def context(key_id: str, generation: int, what: str, name: str) -> bytes:
    """The associated data: the format, the token key, the generation and the place. So nothing sealed can be
    moved to another place, generation or key and still open."""
    return f"grantstamp map 1 {key_id} {generation} {what} {name}".encode()


def seal(keys: bytes, aad: bytes, plaintext: bytes) -> bytes:
    """Nonce, then ciphertext and tag. The nonce comes from what is sealed, so the same plaintext always seals the
    same way, and a map built again gives the same bytes, while two different plaintexts never share a nonce."""
    nonce = _nonce(keys, aad, plaintext)
    return nonce + AESGCM(keys[:32]).encrypt(nonce, plaintext, aad)


def _nonce(keys: bytes, aad: bytes, plaintext: bytes) -> bytes:
    return hmac.new(keys[32:], len(aad).to_bytes(4, "big") + aad + plaintext, hashlib.sha256).digest()[:NONCE_BYTES]


def unseal(keys: bytes, aad: bytes, sealed: bytes) -> bytes:
    """Open a sealed value. The nonce must also be the one these keys give for what opened. AES-GCM alone lets
    one ciphertext open under two keys to two plaintexts. The nonce, made with the second half of the keys, ties
    the value to the keys that sealed it, so a map cannot show two readers two different records."""
    if len(sealed) < SEALED_EXTRA:
        raise SealedError("too short to be sealed")
    try:
        plaintext = AESGCM(keys[:32]).decrypt(sealed[:NONCE_BYTES], sealed[NONCE_BYTES:], aad)
    except InvalidTag:
        raise SealedError("does not open with these keys") from None
    if not hmac.compare_digest(_nonce(keys, aad, plaintext), sealed[:NONCE_BYTES]):
        raise SealedError("was not sealed with these keys")
    return plaintext


# ---------------------------------------------------------------- shares
def evaluate(coefficients: Sequence[int], x: int) -> int:
    """A polynomial over the integers mod the group's order at x. coefficients[0] is its value at 0."""
    y = 0
    for c in reversed(coefficients):
        y = (y * x + c) % ORDER
    return y


def recover(points: Sequence[tuple[int, int]]) -> int:
    """The value at 0 of the polynomial through these points, by Lagrange. With as many points as the polynomial's
    degree plus one, or more, that is its secret. With fewer it is a number that opens nothing."""
    xs = [x % ORDER for x, _ in points]
    if not xs or 0 in xs or len(set(xs)) != len(xs):
        raise ValueError("points need distinct x, none of them 0")
    secret = 0
    for i, (_x, y) in enumerate(points):
        num, den = 1, 1
        for j, xj in enumerate(xs):
            if j != i:
                num = num * xj % ORDER
                den = den * (xj - xs[i]) % ORDER
        secret = (secret + y * num * pow(den, -1, ORDER)) % ORDER
    return secret


def at(points: Sequence[tuple[int, int]], x: int) -> int:
    """The value at x of the polynomial through these points: a share beyond the first t must give its own y."""
    total = 0
    for i, (xi, yi) in enumerate(points):
        num, den = 1, 1
        for j, (xj, _y) in enumerate(points):
            if j != i:
                num = num * (x - xj) % ORDER
                den = den * (xi - xj) % ORDER
        total = (total + yi * num * pow(den, -1, ORDER)) % ORDER
    return total


def x_of(token: bytes) -> int:
    """Where a token's share lies: the token read as a number."""
    return int.from_bytes(token, "big")


def value_bytes(n: int) -> bytes:
    return (n % ORDER).to_bytes(VALUE_BYTES, "little")


def value_int(b: bytes) -> int:
    return int.from_bytes(b, "little")


def thresholds(table: dict[str, dict[str, tuple[int, float]]]) -> dict[str, int]:
    """For each layer, the fewest hits that any band of it needs: as many shares open a file's record."""
    return {layer: min(hits for hits, _c in table[layer].values()) for layer in SIM_LAYERS}


# ---------------------------------------------------------------- what is sealed
def padded_items(n: int) -> int:
    return 1 << (n - 1).bit_length() if n > 1 else 1


def encode_entry(items: Sequence[tuple[int, bytes]]) -> bytes:
    """A count, then the items (handle, value), padded with zeros to a power of two. An entry without items is a
    feature the registry holds but ignores, because too many owners or files hold it: it is as long as an entry
    with one item."""
    if not 0 <= len(items) <= MAX_ITEMS:
        raise ValueError(f"an entry holds 0 to {MAX_ITEMS} items")
    out = bytearray(len(items).to_bytes(2, "big"))
    for handle, value in items:
        if len(value) != VALUE_BYTES or not 0 <= handle < 2 ** 32:
            raise ValueError("an item is a handle and 32 bytes")
        out += handle.to_bytes(HANDLE_BYTES, "big") + value
    out += bytes(ITEM_BYTES * (padded_items(len(items)) - len(items)))
    return bytes(out)


def decode_entry(plaintext: bytes) -> list[tuple[int, bytes]]:
    if len(plaintext) < 2:
        raise SealedError("an entry without a count")
    n = int.from_bytes(plaintext[:2], "big")
    if not 0 <= n <= MAX_ITEMS or len(plaintext) != 2 + ITEM_BYTES * padded_items(n):
        raise SealedError("an entry of the wrong length")
    items = []
    for i in range(n):
        at = 2 + i * ITEM_BYTES
        items.append((int.from_bytes(plaintext[at:at + HANDLE_BYTES], "big"),
                      plaintext[at + HANDLE_BYTES:at + ITEM_BYTES]))
    return items


def encode_file_record(stamp_handle: int, stamp_key: bytes, layers: dict[str, tuple[int, int]],
                       publisher: bytes | None) -> bytes:
    """The stamp's handle and key, each layer's sampling rate and feature count, a flags byte, and the digest of
    the publisher that signed the file (grantstamp.publisher.party_digest), or zeros (0.7)."""
    out = bytearray(stamp_handle.to_bytes(HANDLE_BYTES, "big") + stamp_key)
    for layer in SIM_LAYERS:
        s, k = layers.get(layer, (0, 0))
        if not 0 <= s < 64 or not 0 <= k < 2 ** 32:
            raise ValueError(f"bad {layer} rate or count")
        out += bytes([s]) + k.to_bytes(4, "big")
    if publisher is not None and (len(publisher) != VALUE_BYTES or not any(publisher)):
        raise ValueError("a publisher's digest is 32 bytes, not all zero")
    out += bytes([1 if publisher is not None else 0]) + (publisher or bytes(VALUE_BYTES))
    if len(stamp_key) != VALUE_BYTES or len(out) > FILE_RECORD_BYTES:
        raise ValueError("a file record is a stamp handle, a 32-byte key, rates and counts, and a publisher")
    return bytes(out.ljust(FILE_RECORD_BYTES, b"\0"))


def decode_file_record(plaintext: bytes) -> dict[str, Any]:
    if len(plaintext) != FILE_RECORD_BYTES:
        raise SealedError("a file record of the wrong length")
    at = HANDLE_BYTES + VALUE_BYTES
    layers = {}
    for i, layer in enumerate(SIM_LAYERS):
        p = at + 5 * i
        if plaintext[p] > 63:
            raise SealedError(f"a file record with a {layer} rate above 63")
        layers[layer] = (plaintext[p], int.from_bytes(plaintext[p + 1:p + 5], "big"))
    flags = at + 5 * len(SIM_LAYERS)
    signed, digest = plaintext[flags], plaintext[flags + 1:flags + 1 + VALUE_BYTES]
    if signed not in (0, 1) or bool(signed) != any(digest) or any(plaintext[flags + 1 + VALUE_BYTES:]):
        raise SealedError("a file record whose publisher does not read one way")
    return {"stamp": int.from_bytes(plaintext[:HANDLE_BYTES], "big"), "stamp_key": plaintext[HANDLE_BYTES:at],
            "layers": layers, "signed": bool(signed), "publisher": digest.hex() if signed else None}


def encode_stamp_record(doc: dict[str, Any]) -> bytes:
    """Canonical JSON, padded with spaces to a power of two, at least STAMP_RECORD_MIN bytes."""
    data = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return data.ljust(max(STAMP_RECORD_MIN, 1 << (len(data) - 1).bit_length()), b" ")


STAMP_FIELDS = {"name": str, "owner": str, "status": str, "exclusive": bool, "created": int, "policy": dict,
                "listed": bool, "case": (str, type(None)), "owner_verified": bool, "owner_identity": str,
                "publishers": list, "signed_by_owner": bool}
PROOF_LEVELS = ("publisher", "operator")
MAX_PUBLISHERS = 256
_DIGEST = re.compile(r"[0-9a-f]{64}")


def decode_stamp_record(plaintext: bytes) -> dict[str, Any]:
    try:
        doc = json.loads(plaintext)
    except ValueError:
        raise SealedError("a stamp record that is not JSON") from None
    if not isinstance(doc, dict):
        raise SealedError("a stamp record that is not an object")
    for field, kind in STAMP_FIELDS.items():
        if not isinstance(doc.get(field), kind) or (kind is int and isinstance(doc.get(field), bool)):
            raise SealedError(f"a stamp record whose {field} is missing or of the wrong kind")
    for field in ("title", "version"):
        if not isinstance(doc.get(field), (str, type(None))):
            raise SealedError(f"a stamp record whose {field} is of the wrong kind")
    # the owner's proven names, as (level, digest of the name): what the publisher rule needs (0.7)
    pubs = doc["publishers"]
    if len(pubs) > MAX_PUBLISHERS or not all(
            isinstance(p, list) and len(p) == 2 and p[0] in PROOF_LEVELS and isinstance(p[1], str)
            and _DIGEST.fullmatch(p[1]) for p in pubs):
        raise SealedError("a stamp record whose publishers are not (level, digest) pairs")
    doc["publishers"] = [(p[0], p[1]) for p in pubs]
    return doc


def encode_stamps(sealed: Sequence[bytes]) -> bytes:
    return b"".join(len(s).to_bytes(4, "big") + s for s in sealed)


def decode_stamps(data: bytes) -> list[bytes]:
    out, i = [], 0
    while i < len(data):
        if i + 4 > len(data):
            raise SealedError("stamp records cut short")
        n = int.from_bytes(data[i:i + 4], "big")
        if n < SEALED_EXTRA or i + 4 + n > len(data):
            raise SealedError("stamp records cut short")
        out.append(data[i + 4:i + 4 + n])
        i += 4 + n
    return out


def decode_files(data: bytes) -> list[bytes]:
    if len(data) % FILE_SEALED_BYTES:
        raise SealedError("file records of the wrong length")
    return [data[i:i + FILE_SEALED_BYTES] for i in range(0, len(data), FILE_SEALED_BYTES)]


def marker_value(stamp_id: str) -> bytes:
    """What the map files a listed stamp under, in the exact layer. It is not a SHA-256 of anything, so no file
    can have it as its hash. Only someone who knows the stamp's id asks for it, such as a file that carries the
    id as a marker, or a signed manifest that names it."""
    return hashlib.sha512(b"grantstamp marker " + stamp_id.encode()).digest()[:VALUE_BYTES]
