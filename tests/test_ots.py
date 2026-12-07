# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""OpenTimestamps proofs, read and checked without a Bitcoin node (0.7, Sections 3 and 4).

The data in tests/data/ots is real: three anchors of the live registry's log, as its anchors branch keeps them,
and the headers of the blocks they name, as the log's own beacons hold them."""

import hashlib
import json
from pathlib import Path

import pytest

from grantstamp import bitcoin, ots

DATA = Path(__file__).resolve().parent / "data" / "ots"
HEADERS = {int(k): bitcoin.Header.from_hex(v) for k, v in json.loads((DATA / "headers.json").read_text()).items()}


def anchor(size):
    return (DATA / f"{size}.checkpoint.ots").read_bytes(), (DATA / f"{size}.checkpoint").read_bytes()


def varuint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def varbytes(b):
    return varuint(len(b)) + b


def detached(file, tree):
    return ots.MAGIC + varuint(1) + b"\x08" + hashlib.sha256(file).digest() + tree


def bitcoin_at(height):
    return b"\x00" + ots.BITCOIN + varbytes(varuint(height))


def test_real_anchors_reach_the_blocks_their_index_names():
    proof, file = anchor(8)
    assert ots.verify(proof, file, HEADERS.get)["height"] == 978152
    read = ots.read(proof)
    assert read.hash_op == "sha256" and read.digest == hashlib.sha256(file).digest()
    assert {a.kind for a in read.attestations} == {"bitcoin", "pending"}
    proof, file = anchor(194)                                    # two blocks: the lower one counts
    assert sorted(a.height for a in ots.read(proof).attestations if a.kind == "bitcoin") == [978957, 978961]
    got = ots.verify(proof, file, HEADERS.get)
    assert got["height"] == 978957 and got["block"] == HEADERS[978957].id
    assert ots.verify(proof, file, lambda h: HEADERS.get(h) if h != 978957 else None)["height"] == 978961


def test_a_proof_counts_only_for_its_own_file_and_the_right_header():
    proof, file = anchor(8)
    with pytest.raises(ots.OtsError, match="another file"):
        ots.verify(proof, file + b"\n", HEADERS.get)
    with pytest.raises(ots.OtsError, match="978152"):           # the block before or after is no match
        ots.verify(proof, file, lambda h: HEADERS[978151] if h == 978152 else None)
    with pytest.raises(ots.OtsError, match="978152"):
        ots.verify(proof, file, lambda h: None)
    pending, pfile = anchor(196)                                 # not confirmed yet
    assert {a.kind for a in ots.read(pending).attestations} == {"pending"}
    with pytest.raises(ots.OtsError, match="names none yet"):
        ots.verify(pending, pfile, HEADERS.get)


def test_a_changed_byte_anywhere_breaks_it():
    proof, file = anchor(8)
    broken = 0
    for i in range(len(ots.MAGIC) + 34, len(proof), 7):        # every seventh byte after the file's digest
        bad = bytearray(proof)
        bad[i] ^= 0x01
        try:
            ots.verify(bytes(bad), file, HEADERS.get)
        except ots.OtsError:
            broken += 1
            continue
        # a change on a path to a calendar still waiting leaves the Bitcoin path as it was: that is no harm
        assert ots.verify(bytes(bad), file, HEADERS.get)["height"] == 978152
    assert broken > 0


def test_malformed_proofs_are_refused_cleanly():
    proof, file = anchor(8)
    for bad in (proof[:-1], proof + b"\x00", b"not a proof" + proof, proof[:20],
                ots.MAGIC + varuint(2) + proof[len(ots.MAGIC) + 1:]):
        with pytest.raises(ots.OtsError):
            ots.read(bad)
    f = b"a file"
    with pytest.raises(ots.OtsError, match="nested too deep"):   # deep, not a RecursionError
        ots.read(detached(f, b"\x08" * 300 + bitcoin_at(1)))
    with pytest.raises(ots.OtsError, match="over the"):
        ots.read(detached(f, b"\xf0" + varbytes(b"x" * 5000) + bitcoin_at(1)))
    with pytest.raises(ots.OtsError, match="too long"):          # each append fits, the message does not
        ots.read(detached(f, b"\xf0" + varbytes(b"x" * 3000) + b"\xf0" + varbytes(b"y" * 3000) + bitcoin_at(1)))
    with pytest.raises(ots.OtsError, match="unknown operation"):
        ots.read(detached(f, b"\x99" + bitcoin_at(1)))
    with pytest.raises(ots.OtsError, match="32-byte"):           # a block's root is 32 bytes
        ots.read(detached(f, b"\x02" + bitcoin_at(1)))
    with pytest.raises(ots.OtsError, match="over the"):
        ots.read(detached(f, b"\x00" + ots.BITCOIN + varuint(9000) + b"\x00" * 9000))
    with pytest.raises(ots.OtsError, match="too long"):
        ots.read(b"\x00" * (ots.MAX_FILE + 1))


def test_a_proof_built_by_hand_reaches_a_block_only_where_the_header_holds_what_its_path_makes():
    """An unknown attestation, a calendar still waiting, and two reverses, which give the digest back, to a
    Bitcoin attestation. No path can be made to reach a real block's root, so a stand-in header holds the digest."""
    header = HEADERS[978152]
    f = b"checkpoint text"
    digest = hashlib.sha256(f).digest()
    tree = b"\xff" + b"\x00" + b"\x01" * 8 + varbytes(b"later") \
        + b"\xff" + b"\x00" + ots.PENDING + varbytes(varbytes(b"https://calendar.example")) \
        + b"\xf2" + b"\xf2" + bitcoin_at(978152)
    read = ots.read(detached(f, tree))
    assert [a.kind for a in read.attestations] == ["unknown", "pending", "bitcoin"]
    assert read.attestations[1].uri == "https://calendar.example" and read.attestations[2].msg == digest
    with pytest.raises(ots.OtsError, match="978152"):
        ots.verify(detached(f, tree), f, HEADERS.get)            # the digest is not that block's root
    assert ots.verify(detached(f, tree), f, lambda h: type("H", (), {"merkle_root": digest, "id": "x"})() if h == 978152
                      else None)["height"] == 978152
    assert header.merkle_root != digest
