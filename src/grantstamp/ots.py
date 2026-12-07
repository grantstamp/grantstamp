# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""OpenTimestamps proofs, read and checked without a Bitcoin node (0.7 design, Sections 3 and 4).

An anchor's .ots file shows that a file existed before a Bitcoin block. From the file's SHA-256, a chain of
appends, prepends and hashes leads to the Merkle root of that block's transactions, which the block's header
holds. So checking it needs the header at that height, and nothing else from Bitcoin. Which headers count is
the caller's to say: an order proof takes them from beacons, whose headers link to each other.

The format is the one the OpenTimestamps client writes (opentimestamps.org): a fixed header, version 1, the
operation that hashed the file, its digest, and a tree of operations whose leaves are attestations. A proof
can hold several paths, to several blocks or to calendars still waiting. This reads every path, and a proof
counts for the lowest block whose header matches.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable, Iterator

MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
BITCOIN = bytes.fromhex("0588960d73d71901")    # a Bitcoin block header attestation: its payload is the height
PENDING = bytes.fromhex("83dfe30d2ef90c8e")    # a calendar still waiting: its payload is the calendar's address
MAX_MSG = 4096        # longest message an operation may make or take, as the reference client allows
MAX_PAYLOAD = 8192    # longest attestation payload
MAX_DEPTH = 256       # deepest tree read
MAX_FILE = 1 << 20    # longest proof read
HASHES = {0x02: ("sha1", 20), 0x03: ("ripemd160", 20), 0x08: ("sha256", 32), 0x67: ("keccak256", 32)}
APPEND, PREPEND, REVERSE, HEXLIFY = 0xF0, 0xF1, 0xF2, 0xF3


class OtsError(ValueError):
    pass


@dataclass(frozen=True)
class Attestation:
    kind: str           # "bitcoin", "pending" or "unknown"
    height: int | None  # for "bitcoin"
    uri: str | None     # for "pending"
    msg: bytes          # what the path made: for "bitcoin", the block's Merkle root as its header holds it


@dataclass(frozen=True)
class Proof:
    hash_op: str        # how the file was hashed
    digest: bytes       # the file's digest
    attestations: tuple[Attestation, ...]


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.at = data, 0

    def bytes(self, n: int) -> bytes:
        if n < 0 or self.at + n > len(self.data):
            raise OtsError("a timestamp cut short")
        out = self.data[self.at:self.at + n]
        self.at += n
        return out

    def byte(self) -> int:
        return self.bytes(1)[0]

    def varuint(self) -> int:
        value, shift = 0, 0
        while True:
            b = self.byte()
            value |= (b & 0x7F) << shift
            if not b & 0x80:
                return value
            shift += 7
            if shift > 63:
                raise OtsError("a number too long")

    def varbytes(self, most: int) -> bytes:
        n = self.varuint()
        if n > most:
            raise OtsError(f"a field of {n} bytes, over the {most} allowed")
        return self.bytes(n)


def _keccak256(data: bytes) -> bytes:
    try:
        from Crypto.Hash import keccak   # type: ignore[import-not-found]
    except ImportError:
        raise OtsError("keccak256 is not available here: install pycryptodome to read this proof") from None
    return keccak.new(digest_bits=256, data=data).digest()


def _hash(name: str, msg: bytes) -> bytes:
    if name == "keccak256":
        return _keccak256(msg)
    if name == "ripemd160":
        try:
            return hashlib.new("ripemd160", msg).digest()
        except ValueError:
            raise OtsError("ripemd160 is not available in this Python") from None
    return hashlib.new(name, msg).digest()


def _apply(tag: int, r: _Reader, msg: bytes) -> bytes:
    if tag in (APPEND, PREPEND):
        arg = r.varbytes(MAX_MSG)
        if not arg:
            raise OtsError("an append or prepend of nothing")
        out = msg + arg if tag == APPEND else arg + msg
    elif tag == REVERSE:
        out = msg[::-1]
    elif tag == HEXLIFY:
        out = msg.hex().encode()
    elif tag in HASHES:
        out = _hash(HASHES[tag][0], msg)
    else:
        raise OtsError(f"an unknown operation {tag:#04x}")
    if len(out) > MAX_MSG:
        raise OtsError("an operation that makes a message too long")
    return out


def _attestation(r: _Reader, msg: bytes) -> Attestation:
    tag = r.bytes(8)
    payload = _Reader(r.varbytes(MAX_PAYLOAD))
    if tag == BITCOIN:
        height = payload.varuint()
        if payload.at != len(payload.data):
            raise OtsError("a Bitcoin attestation with bytes after its height")
        if len(msg) != 32:
            raise OtsError("a Bitcoin attestation must follow a 32-byte message")
        return Attestation("bitcoin", height, None, msg)
    if tag == PENDING:
        uri = payload.varbytes(1000)
        try:
            text = uri.decode("ascii")
        except UnicodeDecodeError:
            raise OtsError("a calendar address that is not text") from None
        return Attestation("pending", None, text, msg)
    return Attestation("unknown", None, None, msg)


def _tree(r: _Reader, msg: bytes, depth: int) -> Iterator[Attestation]:
    """Every attestation under one node. 0xff before a branch means another branch follows it."""
    if depth > MAX_DEPTH:
        raise OtsError("a timestamp nested too deep")
    while True:
        tag = r.byte()
        more = tag == 0xFF
        if more:
            tag = r.byte()
        if tag == 0x00:
            yield _attestation(r, msg)
        else:
            yield from _tree(r, _apply(tag, r, msg), depth + 1)
        if not more:
            return


def read(data: bytes) -> Proof:
    """Read a detached timestamp, as an .ots file holds it."""
    if len(data) > MAX_FILE:
        raise OtsError("a timestamp file too long")
    r = _Reader(data)
    if r.bytes(len(MAGIC)) != MAGIC:
        raise OtsError("not an OpenTimestamps proof")
    if r.varuint() != 1:
        raise OtsError("an OpenTimestamps proof of a version this does not read")
    tag = r.byte()
    if tag not in HASHES:
        raise OtsError("a proof whose file is not hashed by a known operation")
    name, size = HASHES[tag]
    digest = r.bytes(size)
    attestations = tuple(_tree(r, digest, 0))
    if r.at != len(data):
        raise OtsError("a timestamp with bytes after its end")
    return Proof(name, digest, attestations)


def file_digest(proof: Proof, file: bytes) -> bytes:
    return _hash(proof.hash_op, file)


def verify(data: bytes, file: bytes, header_at: Callable[[int], object | None]) -> dict[str, object]:
    """Check that the proof is for these bytes, and that it reaches a Bitcoin block whose header, as header_at
    gives it, holds the Merkle root the proof makes. header_at(height) returns a grantstamp.bitcoin.Header or
    None when the caller holds no header at that height. Returns the lowest such block. Raises OtsError when the
    proof is not for this file, or reaches no block the caller holds a header for."""
    proof = read(data)
    if file_digest(proof, file) != proof.digest:
        raise OtsError("this proof is for another file")
    best = None
    for a in proof.attestations:
        if a.kind != "bitcoin":
            continue
        header = header_at(a.height)
        if header is None or getattr(header, "merkle_root", None) != a.msg:
            continue
        if best is None or a.height < best[0]:
            best = (a.height, header)
    if best is None:
        heights = sorted({a.height for a in proof.attestations if a.kind == "bitcoin"})
        raise OtsError("no Bitcoin block this proof names matches a header held here"
                       + (f" (it names {', '.join(map(str, heights))})" if heights else ", and it names none yet"))
    height, header = best
    return {"height": height, "block": header.id, "pending": sorted({a.uri for a in proof.attestations
                                                                     if a.kind == "pending" and a.uri})}
