# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Key pairs for keys that must outlast a quantum computer: an Ed25519 key and an ML-DSA-65 key (FIPS 204), used
together (docs/design/post-quantum.md). The project's root and list keys are pairs.

A pair signs a document twice, once with each half, and its signature counts only when both halves verify. So it
holds while either algorithm holds: Ed25519 against a flaw found in the much younger ML-DSA, and ML-DSA against a
quantum computer, which would break Ed25519.

Both halves sign the same bytes under one label that says what the signature is for. Ed25519 signs the label, a
newline and the document. ML-DSA signs the document with the label as its context string.

The public half of a pair is written as two JSON Web Keys: an OKP key for Ed25519 (RFC 8037) and an AKP key for
ML-DSA-65 (RFC 9964). Its key id is the SHA-256 of the canonical JSON of both, in base64url. A private pair is kept
in one file: a first line that names the pair's key id, then a PKCS#8 PEM block for each half. A file whose halves
are not the pair it names is refused, so halves from two different pairs cannot be signed with by mistake.

ML-DSA needs the cryptography library from version 48, on an OpenSSL that has it. Where it is missing, nothing
here can make or check a pair, and Unsupported says so. The caller must then refuse what it was asked to check.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .util import b64url, b64url_decode, canonical_json

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa
except ImportError:   # the library before version 47
    _mldsa = None

ED = "ed25519"       # the names of a pair's two halves, in its public form and in each of its signatures
PQ = "ml-dsa-65"
ALG = "ML-DSA-65"
ED_KEY_BYTES, ED_SIG_BYTES = 32, 64
PQ_KEY_BYTES, PQ_SIG_BYTES = 1952, 3309
TOO_OLD = ("this copy of the cryptography library cannot make or check ML-DSA signatures. Install cryptography 48 "
           "or newer, on an OpenSSL that has ML-DSA")
HEADER = b"Grantstamp key pair "
_BLOCK = rb"-----BEGIN PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PRIVATE KEY-----\r?\n?"
_FILE = re.compile(re.escape(HEADER) + rb"([A-Za-z0-9_-]{43})\r?\n(" + _BLOCK + rb")(" + _BLOCK + rb")\s*")
# The encodings of Ed25519's points of small order, with the sign bit cleared, as libsodium lists them. Anyone can
# make a signature that verifies under such a key, so a pair with one would rest on its ML-DSA half alone.
_SMALL_ORDER = {bytes.fromhex(h) for h in (
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
)}


class Unsupported(Exception):
    """ML-DSA is missing from this copy of the cryptography library."""

    def __init__(self) -> None:
        super().__init__(TOO_OLD)


@dataclass(frozen=True)
class Pair:
    """A private pair."""

    ed: Ed25519PrivateKey
    pq: Any   # an MLDSA65PrivateKey


def _ml() -> Any:
    if _mldsa is None:
        raise Unsupported()
    return _mldsa


def generate() -> Pair:
    try:
        return Pair(Ed25519PrivateKey.generate(), _ml().MLDSA65PrivateKey.generate())
    except UnsupportedAlgorithm:
        raise Unsupported() from None


def public(pair: Pair) -> dict[str, Any]:
    """The public half, as a root names it."""
    ed = pair.ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {ED: {"kty": "OKP", "crv": "Ed25519", "x": b64url(ed)},
            PQ: {"kty": "AKP", "alg": ALG, "pub": b64url(pair.pq.public_key().public_bytes_raw())}}


def _bytes(value: Any, size: int, what: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{what} is missing")
    try:
        raw = b64url_decode(value)
    except ValueError:
        raise ValueError(f"{what} is not base64url") from None
    if len(raw) != size or b64url(raw) != value:
        raise ValueError(f"{what} is not {size} bytes in base64url")
    return raw


def normal(value: Any) -> dict[str, Any]:
    """The public half of a pair as it must be written, with nothing else in it, or ValueError. Both halves must
    load as keys."""
    if not isinstance(value, dict) or set(value) != {ED, PQ}:
        raise ValueError(f"a key must be a pair of an Ed25519 key and an {ALG} key, named {ED!r} and {PQ!r}")
    ed, pq = value[ED], value[PQ]
    if not (isinstance(ed, dict) and ed.get("kty") == "OKP" and ed.get("crv") == "Ed25519"):
        raise ValueError(f"the {ED} half must be an Ed25519 key")
    if not (isinstance(pq, dict) and pq.get("kty") == "AKP" and pq.get("alg") == ALG):
        raise ValueError(f"the {PQ} half must be an {ALG} key")
    if "d" in ed or "priv" in pq:   # a root is published: a private key written into one would be too
        raise ValueError("a key with its private part: give only the public half")
    ed_raw, pq_raw = _bytes(ed.get("x"), ED_KEY_BYTES, "the Ed25519 key"), _bytes(pq.get("pub"), PQ_KEY_BYTES, f"the {ALG} key")
    if ed_raw[:31] + bytes([ed_raw[31] & 0x7F]) in _SMALL_ORDER:
        raise ValueError("the Ed25519 key is a point of small order, under which anyone can sign")
    try:
        Ed25519PublicKey.from_public_bytes(ed_raw)
        _ml().MLDSA65PublicKey.from_public_bytes(pq_raw)
    except UnsupportedAlgorithm:
        raise Unsupported() from None
    except ValueError:
        raise ValueError("a half of the pair does not load as a key") from None
    return {ED: {"kty": "OKP", "crv": "Ed25519", "x": ed["x"]}, PQ: {"kty": "AKP", "alg": ALG, "pub": pq["pub"]}}


def key_id(pub: dict[str, Any]) -> str:
    """The key id of a public pair, written as normal() writes it."""
    return b64url(hashlib.sha256(canonical_json(pub)).digest())


def sign(pair: Pair, data: bytes, label: bytes) -> dict[str, str]:
    """A pair's signature: its key id, and one signature from each half."""
    try:
        pq = pair.pq.sign(data, label)
    except UnsupportedAlgorithm:
        raise Unsupported() from None
    return {"keyid": key_id(public(pair)), ED: b64url(pair.ed.sign(label + b"\n" + data)), PQ: b64url(pq)}


def verify(pub: dict[str, Any], sig: Any, data: bytes, label: bytes) -> bool:
    """Whether both halves of this signature verify, with the halves of this public pair, written as normal()
    writes it. Raises Unsupported where ML-DSA is missing, so a caller can never take that for a bad signature."""
    ml = _ml()
    if not isinstance(sig, dict) or sig.get("keyid") != key_id(pub):
        return False
    try:
        ed_sig, pq_sig = _bytes(sig.get(ED), ED_SIG_BYTES, "a signature"), _bytes(sig.get(PQ), PQ_SIG_BYTES, "a signature")
    except ValueError:
        return False
    try:   # the ML-DSA key first, so that a library without ML-DSA always says so
        pq_key = ml.MLDSA65PublicKey.from_public_bytes(b64url_decode(pub[PQ]["pub"]))
    except UnsupportedAlgorithm:
        raise Unsupported() from None
    try:
        Ed25519PublicKey.from_public_bytes(b64url_decode(pub[ED]["x"])).verify(ed_sig, label + b"\n" + data)
        pq_key.verify(pq_sig, data, label)
    except InvalidSignature:
        return False
    except UnsupportedAlgorithm:
        raise Unsupported() from None
    return True


def to_pem(pair: Pair) -> bytes:
    """The file a pair is kept in: a line that names its key id, then a PKCS#8 block for each half."""
    pkcs8 = (serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return (HEADER + key_id(public(pair)).encode("ascii") + b"\n" + pair.ed.private_bytes(*pkcs8)
            + pair.pq.private_bytes(*pkcs8))


def from_pem(data: bytes) -> Pair:
    """A private pair from its file, as to_pem writes it, or ValueError. The two halves must be the pair that the
    file names, so halves from two pairs cannot make a third."""
    m = _FILE.fullmatch(data)
    if m is None:
        raise ValueError("not a key pair file from `grantstamp registries keygen`: a line that names the pair, "
                         "then two private keys")
    ml = _ml()
    try:
        keys = [serialization.load_pem_private_key(b, password=None) for b in (m.group(2), m.group(3))]
    except UnsupportedAlgorithm:
        raise Unsupported() from None
    except (ValueError, TypeError) as exc:
        raise ValueError(f"a private key that does not load ({exc})") from None
    ed = [k for k in keys if isinstance(k, Ed25519PrivateKey)]
    pq = [k for k in keys if isinstance(k, ml.MLDSA65PrivateKey)]
    if len(ed) != 1 or len(pq) != 1:
        raise ValueError(f"a key pair file holds one Ed25519 key and one {ALG} key")
    pair = Pair(ed[0], pq[0])
    if key_id(public(pair)) != m.group(1).decode("ascii"):
        raise ValueError("the two keys in this file are not the pair it names")
    return pair


def load(path: str | Path) -> Pair:
    return from_pem(Path(os.path.expanduser(path)).read_bytes())
