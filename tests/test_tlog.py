# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The Merkle log and signed-note formats, checked against RFC 6962 and the C2SP test vectors."""

import base64
import hashlib
import random

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from grantstamp import note, tlog


def reference_root(leaves):
    """MTH straight from the RFC 6962 definition."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return tlog.node_hash(reference_root(leaves[:k]), reference_root(leaves[k:]))


def leaves(n):
    return [tlog.leaf_hash(f"entry {i}".encode()) for i in range(n)]


def test_roots_match_the_rfc_definition():
    for n in list(range(0, 70)) + [255, 256, 257, 511, 513, 1000]:
        ls = leaves(n)
        assert tlog.MemoryTree(ls).at().root() == reference_root(ls), n


def test_every_inclusion_and_consistency_proof_verifies_and_tampering_fails():
    ls = leaves(70)
    t = tlog.MemoryTree(ls)
    for n in range(1, 71):
        tree = t.at(n)
        root = tree.root()
        for m in range(n):
            proof = tree.inclusion_proof(m)
            assert tlog.verify_inclusion(m, n, ls[m], proof, root)
            assert not tlog.verify_inclusion(m, n, ls[(m + 1) % n] if n > 1 else b"x" * 32, proof, root)
            if proof:
                bad = list(proof)
                bad[0] = bytes(32)
                assert not tlog.verify_inclusion(m, n, ls[m], bad, root)
                assert not tlog.verify_inclusion(m, n, ls[m], proof[:-1], root)
                assert not tlog.verify_inclusion(m, n, ls[m], proof + [bytes(32)], root)
        for m in range(0, n + 1):
            old = t.at(m).root()
            proof = tree.consistency_proof(m)
            assert tlog.verify_consistency(m, n, old, root, proof), (m, n)
            if 0 < m < n:
                assert not tlog.verify_consistency(m, n, bytes(32), root, proof)
                assert not tlog.verify_consistency(m, n, old, bytes(32), proof)
                assert not tlog.verify_consistency(m, n, old, root, proof[:-1])
                assert not tlog.verify_consistency(m, n, old, root, [])
    assert not tlog.verify_consistency(5, 4, t.at(5).root(), t.at(4).root(), [])


def test_tile_layout_matches_the_spec_example():
    paths = tlog.tile_paths(70000)
    lvl0 = [p for p in paths if p[0] == 0]
    assert len([p for p in lvl0 if p[2] == 256]) == 273 and lvl0[-1] == (0, 273, 112)
    assert [p for p in paths if p[0] == 1] == [(1, 0, 256), (1, 1, 17)]
    assert [p for p in paths if p[0] == 2] == [(2, 0, 1)]
    assert tlog.tile_paths(256) == [(0, 0, 256), (1, 0, 1)]
    assert tlog.index_path(1234067) == "x001/x234/067" and tlog.index_path(5) == "005"
    assert tlog.tile_path(0, 273, 112) == "tile/0/273.p/112"
    assert tlog.tile_path("entries", 1000, 256) == "tile/entries/x001/000"
    assert tlog.parse_tile_path("tile/2/x001/x234/067.p/7") == (2, 1234067, 7)
    assert tlog.parse_tile_path("tile/entries/005") == ("entries", 5, 256)
    for bad in ("tile/01/000", "tile/0/5", "tile/0/x000/005", "tile/0/000.p/256", "tile/0/000.p/0", "tile/64/000"):
        with pytest.raises(ValueError):
            tlog.parse_tile_path(bad)


def test_proofs_from_tiles_equal_proofs_from_memory():
    rng = random.Random(7)
    for n in (1, 2, 255, 256, 257, 300, 65536 + 513):
        ls = leaves(n)
        mem = tlog.MemoryTree(ls)
        store = {tlog.tile_path(lv, i, w): mem.tile(lv, i, n) for lv, i, w in tlog.tile_paths(n)}
        tiles = tlog.TileTree(n, store.__getitem__, mem.at(n).root()).tree()
        assert tiles.root() == mem.at(n).root() == reference_root(ls) if n < 2000 else tiles.root() == mem.at(n).root()
        for m in {0, n - 1, rng.randrange(n)}:
            assert tiles.inclusion_proof(m) == mem.at(n).inclusion_proof(m)
        for m in {0, 1, n // 2, n - 1, n}:
            if m <= n:
                assert tiles.consistency_proof(m) == mem.at(n).consistency_proof(m)


def test_a_tile_of_the_wrong_length_is_refused():
    ls = leaves(300)
    mem = tlog.MemoryTree(ls)
    store = {tlog.tile_path(lv, i, w): mem.tile(lv, i, 300) for lv, i, w in tlog.tile_paths(300)}
    store["tile/0/001.p/44"] = store["tile/0/001.p/44"][:-32]
    with pytest.raises(ValueError):
        tlog.TileTree(300, store.__getitem__, mem.at(300).root()).tree().root()


def test_a_full_tile_rewritten_with_its_bundle_is_caught_by_its_parent():
    """The root only covers the edge. A full tile must match its parent, up to the edge."""
    for n in (256, 300, 513, 70000):
        ls = leaves(n)
        mem = tlog.MemoryTree(ls)
        root = mem.at(n).root()
        store = {tlog.tile_path(lv, i, w): mem.tile(lv, i, n) for lv, i, w in tlog.tile_paths(n)}
        forged = tlog.MemoryTree([tlog.leaf_hash(b"forged %d" % i) for i in range(256)])
        store["tile/0/000"] = forged.tile(0, 0, 256)           # a consistent rewrite of the first full tile
        tiles = tlog.TileTree(n, store.__getitem__, root)
        tiles.tree()                                            # the edge still adds up
        with pytest.raises(ValueError, match="parent"):
            tiles.subtree(0, 5)
        with pytest.raises(ValueError):
            tlog.TileTree(n, store.__getitem__, bytes(32)).tree()
    with pytest.raises(ValueError):
        tlog.TileTree(0, {}.__getitem__, bytes(32)).tree()
    assert tlog.TileTree(0, {}.__getitem__, tlog.EMPTY_ROOT).tree().size == 0


def test_entry_bundles():
    entries = [b"", b"a", b"x" * 300]
    assert tlog.decode_bundle(tlog.encode_bundle(entries)) == entries
    with pytest.raises(ValueError):
        tlog.decode_bundle(b"\x00\x05ab")


# ---------------------------------------------------------------- signed notes (C2SP and Go vectors)
def test_the_c2sp_example_note_verifies():
    v = note.Verifier.from_vkey("example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k")
    signed = ("This is an example message.\n\n\u2014 example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ON"
              "ncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n")
    text, names = note.verify_note(signed, [v])
    assert text == "This is an example message.\n" and names == {"example.com/foo"}
    with pytest.raises(ValueError):
        note.verify_note(signed.replace("example message", "exemplary message"), [v])


def test_signing_matches_the_go_reference_implementation():
    seed = base64.b64decode("AYEKFALVFGyNhPJEMzD1QIDr+Y7hfZx09iUvxdXHKDFz")[1:]
    signer = note.Signer("PeterNeumann", note.SIG_ED25519, Ed25519PrivateKey.from_private_bytes(seed))
    assert signer.verifier.vkey == "PeterNeumann+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW"
    text = "If you think cryptography is the answer to your problem,\nthen you don't know what your problem is.\n"
    assert note.sign_note(text, signer) == text + (
        "\n\u2014 PeterNeumann x08go/ZJkuBS9UG/SffcvIAQxVBtiFupLLr8pAcElZInNIuGUgYN1FFYC2pZSNXgKvqfqdngotpRZb6KE6R"
        "yyBwJnAM=\n")


def test_unknown_keys_are_ignored_and_a_bad_known_signature_spoils_the_note():
    log = note.Signer("log.example/x", note.SIG_ED25519, Ed25519PrivateKey.generate())
    other = note.Signer("log.example/x", note.SIG_ED25519, Ed25519PrivateKey.generate())
    signed = note.sign_note("hello\n", log)
    extra = note.sign_note("hello\n", other).split("\n\n")[1]
    assert note.verify_note(signed + extra, [log.verifier])[1] == {"log.example/x"}  # same name, other id
    with pytest.raises(ValueError):
        note.verify_note(signed, [other.verifier])                                 # nothing known signed
    forged = signed.replace(signed.split()[-1], base64.b64encode(log.verifier.key_id + bytes(64)).decode())
    with pytest.raises(ValueError):
        note.verify_note(forged, [log.verifier])
    for bad in ("hello", "hello\n\nnot a signature\n", "hel\x01lo\n\n" + extra):
        with pytest.raises(ValueError):
            note.split_note(bad)


def _setup(n_witnesses=3):
    log = note.Signer("registry.example/log", note.SIG_ED25519, Ed25519PrivateKey.generate())
    ws = [note.Signer(f"w{i}.example", note.SIG_COSIGNATURE, Ed25519PrivateKey.generate()) for i in range(n_witnesses)]
    text = "log " + log.verifier.vkey + "\n" + "".join(f"witness W{i} {w.verifier.vkey}\n" for i, w in enumerate(ws))
    text += "group two 2 " + " ".join(f"W{i}" for i in range(n_witnesses)) + "\nquorum two\n"
    return log, ws, note.Policy.parse(text)


def test_checkpoints_need_the_log_signature_and_a_fresh_quorum_of_witnesses():
    log, ws, policy = _setup()
    assert note.Policy.parse(policy.text()).text() == policy.text()
    cp = note.Checkpoint("registry.example/log", 42, bytes(range(32)))
    assert note.Checkpoint.parse(cp.text) == cp
    signed = note.sign_note(cp.text, log)
    with pytest.raises(ValueError, match="enough witnesses"):
        note.verify_checkpoint(signed, policy)
    one = signed + note.cosign(cp, ws[0], 1000)
    with pytest.raises(ValueError):
        note.verify_checkpoint(one, policy, now=1000)
    two = one + note.cosign(cp, ws[2], 2000)
    v = note.verify_checkpoint(two, policy, now=2100)
    assert v.checkpoint == cp and v.cosigned == {"W0": 1000, "W2": 2000} and v.fresh_at == 1000
    note.verify_checkpoint(two, policy, now=2100, max_age=1200)
    with pytest.raises(ValueError, match="recently"):
        note.verify_checkpoint(two, policy, now=2100, max_age=600)
    # a cosignature over another size does not count
    other = note.Checkpoint("registry.example/log", 43, bytes(range(32)))
    with pytest.raises(ValueError):
        note.verify_checkpoint(one + note.cosign(other, ws[1], 1500), policy, now=2000)
    # a cosignature dated in the future is ignored: it neither counts nor spoils the others
    with pytest.raises(ValueError, match="enough witnesses"):
        note.verify_checkpoint(one + note.cosign(cp, ws[1], 9999), policy, now=2000)
    assert note.verify_checkpoint(two + note.cosign(cp, ws[1], 9999), policy, now=2100).cosigned == {"W0": 1000, "W2": 2000}
    # freshness cannot be asked of a policy without witnesses
    p0 = note.Policy.parse(f"log {log.verifier.vkey}\nquorum none\n")
    assert note.verify_checkpoint(signed, p0).checkpoint == cp
    with pytest.raises(ValueError, match="needs witnesses"):
        note.verify_checkpoint(signed, p0, max_age=60)
    # cosignatures cover extension lines
    ext = note.Checkpoint("registry.example/log", 42, bytes(range(32)), ("extra line",))
    line = note.cosign(ext, ws[0], 1000)
    assert note.verify_cosignatures(note.sign_note(ext.text, log) + line, ext, [ws[0].verifier])
    with pytest.raises(ValueError):
        note.verify_cosignatures(note.sign_note(cp.text, log) + line, cp, [ws[0].verifier])
    # a log key whose name is not the origin is not accepted
    stranger = note.Signer("someone.else/log", note.SIG_ED25519, Ed25519PrivateKey.generate())
    p2 = note.Policy.parse(f"log {stranger.verifier.vkey}\nquorum none\n")
    with pytest.raises(ValueError, match="origin"):
        note.verify_checkpoint(note.sign_note(cp.text, stranger), p2)


def test_policy_groups_nest():
    log, ws, _ = _setup(4)
    text = "log " + log.verifier.vkey + "\n" + "".join(f"witness W{i} {w.verifier.vkey}\n" for i, w in enumerate(ws))
    text += "group a any W0 W1\ngroup b all W2 W3\ngroup both all a b\nquorum both\n"
    p = note.Policy.parse(text)
    assert p.satisfied({"W1", "W2", "W3"}) and not p.satisfied({"W0", "W1", "W2"})
    for bad in ("quorum nobody\n", "witness W0 " + log.verifier.vkey + "\nquorum W0\n", "group g 3 W0\nquorum g\n"):
        with pytest.raises(ValueError):
            note.Policy.parse(bad)
    base = "".join(f"witness W{i} {w.verifier.vkey}\n" for i, w in enumerate(ws))
    for bad in ("group g 2 W0 W0\nquorum g\n",                              # one witness counted twice
                "group a any W0 W1\ngroup b any W0 W2\ngroup c all a b\nquorum c\n",   # a member in two groups
                f"witness X {note.Verifier('other.example', note.SIG_COSIGNATURE, ws[0].key.public_key()).vkey}\n"
                "quorum W0\n"):                                             # the same key under another name
        with pytest.raises(ValueError):
            note.Policy.parse(base + bad)
    # only the key named by the checkpoint's origin may sign it
    other = note.Signer("other.example/log", note.SIG_ED25519, Ed25519PrivateKey.generate())
    two_logs = note.Policy.parse(f"log {log.verifier.vkey}\nlog {other.verifier.vkey}\nquorum none\n")
    cp = note.Checkpoint("registry.example/log", 1, bytes(32))
    with pytest.raises(ValueError):
        note.verify_checkpoint(note.sign_note(cp.text, other), two_logs)
    for bad in ("registry.example/log\n\u0661\nAAAA\n", "registry.example/log\n01\n" + "A" * 43 + "=\n"):
        with pytest.raises(ValueError):
            note.Checkpoint.parse(bad)


def test_only_the_one_canonical_spelling_of_anything_is_accepted():
    for bad in ("tile/\u0661/000", "tile/0/000.p/\u0665", "tile/0/x\u0661\u0662/000", "tile/01/000"):
        with pytest.raises(ValueError):
            tlog.parse_tile_path(bad)
    assert note._unb64("AA==") == b"\x00"
    for bad in ("AB==", "AA", "A A=", "AA==\n"):
        with pytest.raises(ValueError):
            note._unb64(bad)
    log = note.Signer("registry.example/log", note.SIG_ED25519, Ed25519PrivateKey.generate())
    ok = f"log {log.verifier.vkey}\n  # a comment line\n\tquorum none\n"
    assert note.Policy.parse(ok).quorum == "none"
    for bad in (f"log {log.verifier.vkey} # not a comment here\nquorum none\n",
                f"log\u00a0{log.verifier.vkey}\nquorum none\n",               # only space and tab separate words
                f"log {log.verifier.vkey}\r\nquorum none\n"):
        with pytest.raises(ValueError):
            note.Policy.parse(bad)
