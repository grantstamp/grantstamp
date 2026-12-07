# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The partly oblivious function of RFC 9497 (POPRF), over ristretto255 with SHA-512 (0.7 design, Section 5).

A client blinds each input before it sends it. The server works on the blinded value with its key, and never sees
the input. A public info string tweaks the key, so one key serves many uses, and the outputs of one use say nothing
about another's. With each answer the server proves, for the whole batch at once, that it used the key it
published. So it cannot make an input match an entry that it does not match.

This follows RFC 9497 to the letter, and tests/test_oprf.py checks it against the RFC's test vectors. The group
arithmetic is libsodium's, through rbcl. So is all arithmetic on secret scalars, and every comparison of one, so
that each runs in constant time.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import sys
from dataclasses import dataclass
from typing import Sequence

import rbcl

# rbcl writes its copy of libsodium to a new temporary file each time it is imported, and leaves it there. Once
# loaded, the library no longer needs the file, so on POSIX systems it goes: otherwise every run of the command
# line would leave 2.8 MB behind.
_loader = sys.modules.get("rbcl._sodium")
if os.name == "posix" and isinstance(getattr(_loader, "lib_path", None), str):
    try:
        os.unlink(_loader.lib_path)
    except OSError:
        pass

IDENTIFIER = b"ristretto255-SHA512"
MODE_OPRF, MODE_VOPRF, MODE_POPRF = 0, 1, 2
ORDER = 2**252 + 27742317777372353535851937790883648493
ELEMENT_BYTES = SCALAR_BYTES = 32
PROOF_BYTES = 2 * SCALAR_BYTES
OUTPUT_BYTES = 64
MAX_BATCH = 65536   # an element's place in a batch is framed in two bytes: 0 to 65,535
MAX_INPUT = 65535   # so is the length of each input, and of the info

IDENTITY = bytes(ELEMENT_BYTES)                       # how ristretto255 encodes the identity
ZERO = bytes(SCALAR_BYTES)
GENERATOR = rbcl.crypto_scalarmult_ristretto255_base((1).to_bytes(SCALAR_BYTES, "little"))


class OprfError(ValueError):
    """Something the protocol must refuse: an input, an element, a scalar or a proof."""


def context(mode: int = MODE_POPRF) -> bytes:
    """CreateContextString: what separates this mode and suite from every other."""
    return b"OPRFV1-" + bytes([mode]) + b"-" + IDENTIFIER


def _framed(data: bytes) -> bytes:
    if not isinstance(data, bytes):
        raise OprfError("inputs and info must be bytes")
    if len(data) > MAX_INPUT:
        raise OprfError(f"at most {MAX_INPUT} bytes")
    return len(data).to_bytes(2, "big") + data


def _expand64(msg: bytes, dst: bytes) -> bytes:
    """expand_message_xmd of RFC 9380 with SHA-512, for the 64 bytes that both hashes below need."""
    assert len(dst) <= 255
    dst_prime = dst + bytes([len(dst)])
    b0 = hashlib.sha512(bytes(128) + msg + (64).to_bytes(2, "big") + b"\x00" + dst_prime).digest()
    return hashlib.sha512(b0 + b"\x01" + dst_prime).digest()   # 64 bytes is one block of SHA-512


def hash_to_group(msg: bytes, mode: int = MODE_POPRF) -> bytes:
    """hash_to_ristretto255 of RFC 9380, with this mode's DST."""
    return rbcl.crypto_core_ristretto255_from_hash(_expand64(msg, b"HashToGroup-" + context(mode)))


def hash_to_scalar(msg: bytes, mode: int = MODE_POPRF, *, dst: bytes | None = None) -> bytes:
    """64 uniform bytes, read as a little-endian number, reduced modulo the group's order."""
    if dst is None:
        dst = b"HashToScalar-" + context(mode)
    return rbcl.crypto_core_ristretto255_scalar_reduce(_expand64(msg, dst))


def _zero(s: bytes) -> bool:
    """Whether a scalar is zero, in constant time."""
    return hmac.compare_digest(s, ZERO)


def element(data: bytes) -> bytes:
    """DeserializeElement: a canonical encoding of a group element, and not the identity."""
    if not isinstance(data, bytes) or len(data) != ELEMENT_BYTES or data == IDENTITY \
            or not rbcl.crypto_core_ristretto255_is_valid_point(data):
        raise OprfError("not an element of the group")
    return data


def scalar(data: bytes) -> bytes:
    """DeserializeScalar: 32 bytes, little-endian, below the group's order. A scalar may be secret, so the check
    runs in constant time: libsodium reduces it, and only a scalar already below the order comes back unchanged."""
    if not isinstance(data, bytes) or len(data) != SCALAR_BYTES \
            or not hmac.compare_digest(rbcl.crypto_core_ristretto255_scalar_reduce(data + ZERO), data):
        raise OprfError("not a scalar")
    return data


def _mult(k: bytes, point: bytes) -> bytes:
    try:
        return rbcl.crypto_scalarmult_ristretto255(k, point)
    except RuntimeError:                              # libsodium refuses a zero scalar and an identity result
        raise OprfError("the product would be the identity") from None


def _base(k: bytes) -> bytes:
    try:
        return rbcl.crypto_scalarmult_ristretto255_base(k)
    except RuntimeError:
        raise OprfError("the product would be the identity") from None


def _add(p: bytes, q: bytes) -> bytes:
    return rbcl.crypto_core_ristretto255_add(p, q)


def _random_scalar() -> bytes:
    return rbcl.crypto_core_ristretto255_scalar_random()   # uniform, and never zero


def derive_key_pair(seed: bytes, info: bytes, mode: int = MODE_POPRF) -> tuple[bytes, bytes]:
    """DeriveKeyPair: the same seed and info always give the same key pair (secret key, public key)."""
    if not isinstance(seed, bytes) or len(seed) != SCALAR_BYTES:
        raise OprfError(f"a seed is {SCALAR_BYTES} bytes")
    derive_input = seed + _framed(info)
    dst = b"DeriveKeyPair" + context(mode)
    for counter in range(256):
        sk = hash_to_scalar(derive_input + bytes([counter]), dst=dst)
        if not _zero(sk):
            return sk, _base(sk)
    raise OprfError("no key pair from this seed")


def generate_key_pair() -> tuple[bytes, bytes]:
    sk = _random_scalar()
    return sk, _base(sk)


def _tweak(info: bytes) -> bytes:
    return hash_to_scalar(b"Info" + _framed(info))


def _batch(items: Sequence[bytes], what: str) -> list[bytes]:
    items = list(items)
    if not 1 <= len(items) <= MAX_BATCH:
        raise OprfError(f"a batch holds 1 to {MAX_BATCH} {what}")
    return items


# Proofs (RFC 9497, Section 2.2). One proof covers a whole batch: D[i] = k * C[i] for every i, and B = k * A.

def _composites(B: bytes, C: Sequence[bytes], D: Sequence[bytes], mode: int, k: bytes | None = None):
    seed = hashlib.sha512(_framed(B) + _framed(b"Seed-" + context(mode))).digest()
    M = Z = IDENTITY
    for i, (c, d) in enumerate(zip(C, D)):
        di = hash_to_scalar(_framed(seed) + i.to_bytes(2, "big") + _framed(c) + _framed(d) + b"Composite", mode)
        M = _add(_mult(di, c), M)
        if k is None:
            Z = _add(_mult(di, d), Z)
    if k is not None:                                 # the server knows k, so it needs one product, not m
        Z = _mult(k, M)
    return M, Z


def _challenge(B: bytes, M: bytes, Z: bytes, t2: bytes, t3: bytes, mode: int) -> bytes:
    return hash_to_scalar(b"".join(_framed(x) for x in (B, M, Z, t2, t3)) + b"Challenge", mode)


def _prove(k: bytes, A: bytes, B: bytes, C: Sequence[bytes], D: Sequence[bytes], mode: int,
           r: bytes | None = None) -> bytes:
    M, Z = _composites(B, C, D, mode, k)
    r = _random_scalar() if r is None else scalar(r)
    if _zero(r):
        raise OprfError("a proof's random scalar is never zero")
    t2, t3 = _mult(r, A), _mult(r, M)
    c = _challenge(B, M, Z, t2, t3, mode)
    s = rbcl.crypto_core_ristretto255_scalar_sub(r, rbcl.crypto_core_ristretto255_scalar_mul(c, k))
    return c + s


def _verify(A: bytes, B: bytes, C: Sequence[bytes], D: Sequence[bytes], proof: bytes, mode: int) -> bool:
    if not isinstance(proof, bytes) or len(proof) != PROOF_BYTES or len(C) != len(D):
        return False
    try:
        c, s = scalar(proof[:SCALAR_BYTES]), scalar(proof[SCALAR_BYTES:])
        M, Z = _composites(B, C, D, mode)
        t2 = _add(_mult(s, A), _mult(c, B))
        t3 = _add(_mult(s, M), _mult(c, Z))
    except OprfError:
        return False
    return hmac.compare_digest(_challenge(B, M, Z, t2, t3, mode), c)


# The POPRF protocol (RFC 9497, Section 3.3.3), with batches.

@dataclass(frozen=True)
class Blinded:
    """What a client keeps while the server works. Only `elements` goes to the server."""
    inputs: tuple[bytes, ...]
    info: bytes
    blinds: tuple[bytes, ...]
    elements: tuple[bytes, ...]
    tweaked_key: bytes


def blind(inputs: Sequence[bytes], info: bytes, public_key: bytes, *,
          blinds: Sequence[bytes] | None = None) -> Blinded:
    """Blind: hide each input under a random scalar of its own. `blinds` is for tests only."""
    inputs = _batch(inputs, "inputs")
    pk = element(public_key)
    tweaked_key = _add(_base(_tweak(info)), pk)
    if tweaked_key == IDENTITY:
        raise OprfError("this info does not work with this key")
    if blinds is not None and len(blinds) != len(inputs):
        raise OprfError("one blind for each input")
    rs, elements = [], []
    for i, x in enumerate(inputs):
        _framed(x)
        r = _random_scalar() if blinds is None else scalar(blinds[i])
        if _zero(r):
            raise OprfError("a blind is never zero")
        point = hash_to_group(x)
        if point == IDENTITY:
            raise OprfError("this input maps to the identity")
        rs.append(r)
        elements.append(_mult(r, point))
    return Blinded(tuple(inputs), info, tuple(rs), tuple(elements), tweaked_key)


def blind_evaluate(secret_key: bytes, elements: Sequence[bytes], info: bytes, *,
                   r: bytes | None = None) -> tuple[list[bytes], bytes]:
    """BlindEvaluate, for a whole batch: the evaluated elements, and one proof for all of them. `r` is for tests."""
    sk = scalar(secret_key)
    blinded = [element(e) for e in _batch(elements, "elements")]
    t = rbcl.crypto_core_ristretto255_scalar_add(sk, _tweak(info))
    if _zero(t):          # only someone who knows the secret key can pick such an info. Time for a new key.
        raise OprfError("this info cancels the key")
    t_inverse = rbcl.crypto_core_ristretto255_scalar_invert(t)
    evaluated = [_mult(t_inverse, b) for b in blinded]
    return evaluated, _prove(t, GENERATOR, _base(t), evaluated, blinded, MODE_POPRF, r)


def finalize(state: Blinded, evaluated: Sequence[bytes], proof: bytes) -> list[bytes]:
    """Finalize, for a whole batch: check the server's proof, then unblind. One 64-byte output for each input."""
    evaluated = list(evaluated)
    if len(evaluated) != len(state.elements):
        raise OprfError("one evaluated element for each input")
    evaluated = [element(e) for e in evaluated]
    if not _verify(GENERATOR, state.tweaked_key, evaluated, list(state.elements), proof, MODE_POPRF):
        raise OprfError("the server's proof does not hold for this key and info")
    outputs = []
    for x, r, e in zip(state.inputs, state.blinds, evaluated):
        unblinded = _mult(rbcl.crypto_core_ristretto255_scalar_invert(r), e)
        outputs.append(hashlib.sha512(_framed(x) + _framed(state.info) + _framed(unblinded) + b"Finalize").digest())
    return outputs


def evaluate_batch(secret_key: bytes, inputs: Sequence[bytes], info: bytes) -> list[bytes]:
    """Evaluate for many inputs that share one info: the same outputs, with the tweaked key worked out once."""
    sk = scalar(secret_key)
    t = rbcl.crypto_core_ristretto255_scalar_add(sk, _tweak(info))
    if _zero(t):
        raise OprfError("this info cancels the key")
    t_inverse = rbcl.crypto_core_ristretto255_scalar_invert(t)
    framed_info, outputs = _framed(info), []
    for x in inputs:
        framed_input = _framed(x)
        point = hash_to_group(x)
        if point == IDENTITY:
            raise OprfError("this input maps to the identity")
        issued = _mult(t_inverse, point)
        outputs.append(hashlib.sha512(framed_input + framed_info + _framed(issued) + b"Finalize").digest())
    return outputs


def evaluate(secret_key: bytes, input: bytes, info: bytes) -> bytes:
    """Evaluate: the output for one input, computed by whoever holds the secret key, with nothing blinded."""
    sk = scalar(secret_key)
    framed_input = _framed(input)
    point = hash_to_group(input)
    if point == IDENTITY:
        raise OprfError("this input maps to the identity")
    t = rbcl.crypto_core_ristretto255_scalar_add(sk, _tweak(info))
    if _zero(t):
        raise OprfError("this info cancels the key")
    issued = _mult(rbcl.crypto_core_ristretto255_scalar_invert(t), point)
    return hashlib.sha512(framed_input + _framed(info) + _framed(issued) + b"Finalize").digest()
