# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Root and list keys are pairs of an Ed25519 key and an ML-DSA-65 key, and a signature counts only when both
halves verify (docs/design/post-quantum.md)."""

import copy
import json
import subprocess
import sys

import pytest
from cryptography.exceptions import UnsupportedAlgorithm

from grantstamp import hybrid
from grantstamp.crypto import generate_key, private_key_to_pem, public_jwk
from grantstamp.registries import (LABEL, ROOT_TYPE, ListError, Root, first_root, good_signatures, sign)
from grantstamp.util import b64url, canonical_json

PAIRS = [hybrid.generate() for _ in range(3)]


def root_doc(keys, threshold=2):
    return {"_type": ROOT_TYPE, "version": 1, "root_keys": [hybrid.public(k) for k in keys], "root_threshold": threshold,
            "list_keys": [hybrid.public(k) for k in keys], "list_threshold": threshold}


def test_a_signature_counts_only_when_both_halves_verify():
    doc = root_doc(PAIRS)
    root = sign(doc, PAIRS[:2])
    assert first_root(root).root_threshold == 2
    one = sign(doc, PAIRS[:1])["signatures"][0]

    def with_second(sig):
        return {"signed": doc, "signatures": [one, sig]}

    good = sign(doc, PAIRS[1:2])["signatures"][0]
    for broken in ({k: v for k, v in good.items() if k != hybrid.PQ},           # the Ed25519 half alone
                   {k: v for k, v in good.items() if k != hybrid.ED},           # the ML-DSA half alone
                   {**good, hybrid.PQ: sign(doc, PAIRS[2:3])["signatures"][0][hybrid.PQ]},   # another pair's half
                   {**good, hybrid.ED: sign(doc, PAIRS[2:3])["signatures"][0][hybrid.ED]},
                   {**good, hybrid.PQ: sign({**doc, "version": 2}, PAIRS[1:2])["signatures"][0][hybrid.PQ]},  # another document
                   hybrid.sign(PAIRS[1], canonical_json(doc), b"something else"),   # another use
                   {**good, "keyid": hybrid.key_id(hybrid.public(PAIRS[2]))},   # under another pair's id
                   {**good, hybrid.ED: good[hybrid.ED] + "A"}, {**good, hybrid.PQ: 7}):
        with pytest.raises(ListError, match="signed by 1 of the keys it needs, not 2"):
            first_root(with_second(broken))
    assert first_root(with_second(good)).version == 1
    with pytest.raises(ListError, match="signed by 1"):     # one pair twice counts once
        first_root({"signed": doc, "signatures": [one, one]})


def test_a_root_names_pairs_and_no_half_twice():
    pub = hybrid.public(PAIRS[0])
    other = hybrid.public(PAIRS[1])
    bad = [
        (public_jwk(generate_key()), "must be a pair"),                          # an Ed25519 key alone
        ({hybrid.ED: pub[hybrid.ED]}, "must be a pair"),
        ({**pub, "kid": "x"}, "must be a pair"),
        ({**pub, hybrid.PQ: {**pub[hybrid.PQ], "alg": "ML-DSA-44"}}, "must be an ML-DSA-65 key"),
        ({**pub, hybrid.PQ: {**pub[hybrid.PQ], "pub": pub[hybrid.PQ]["pub"][:-4]}}, "1952 bytes"),
        ({**pub, hybrid.ED: {**pub[hybrid.ED], "crv": "X25519"}}, "must be an Ed25519 key"),
        ({**pub, hybrid.ED: {**pub[hybrid.ED], "x": pub[hybrid.ED]["x"] + "="}}, "32 bytes"),
    ]
    for key, why in bad:
        with pytest.raises(ListError, match=why):
            Root.parse({"signed": {**root_doc(PAIRS[1:]), "root_keys": [key, other]}})
    for mixed in ({hybrid.ED: pub[hybrid.ED], hybrid.PQ: other[hybrid.PQ]},     # a half that another pair holds
                  {hybrid.ED: other[hybrid.ED], hybrid.PQ: pub[hybrid.PQ]}):
        with pytest.raises(ListError, match="the same key twice"):
            Root.parse({"signed": {**root_doc(PAIRS[:2]), "list_keys": [hybrid.public(PAIRS[1]), mixed]}})
    # what a root holds is the pair as written, with nothing added: its key id covers both halves
    padded = {hybrid.ED: {**pub[hybrid.ED], "use": "sig"}, hybrid.PQ: {**pub[hybrid.PQ], "kid": "k"}}
    parsed = Root.parse({"signed": {**root_doc(PAIRS[1:]), "root_keys": [padded, other]}})
    assert parsed.root_keys[0] == pub and hybrid.key_id(pub) != hybrid.key_id(other)


def test_the_log_keeps_both_halves_and_nothing_else():
    doc = root_doc(PAIRS)
    env = sign(doc, PAIRS[:2])
    noisy = copy.deepcopy(env)
    noisy["signatures"][0]["who"] = "a phone"
    noisy["signatures"].append({"keyid": "x", "sig": "y"})
    kept = good_signatures(noisy, first_root(env).root_keys)
    assert kept == env["signatures"] and all(set(s) == {"keyid", hybrid.ED, hybrid.PQ} for s in kept)
    assert good_signatures({"no": "signed part"}, first_root(env).root_keys) == []


@pytest.mark.parametrize("how", ["no module", "no backend"])
def test_a_library_without_ml_dsa_accepts_no_root_and_says_why(monkeypatch, how):
    env = sign(root_doc(PAIRS), PAIRS[:2])
    if how == "no module":   # the library before version 47
        monkeypatch.setattr(hybrid, "_mldsa", None)
    else:                    # version 47, or a copy on an OpenSSL without ML-DSA

        class _Key:
            @staticmethod
            def from_public_bytes(raw):
                raise UnsupportedAlgorithm("ML-DSA-65 is not supported by this backend.")

            @staticmethod
            def generate():
                raise UnsupportedAlgorithm("ML-DSA-65 is not supported by this backend.")

        monkeypatch.setattr(hybrid, "_mldsa", type("M", (), {"MLDSA65PublicKey": _Key, "MLDSA65PrivateKey": _Key}))
    with pytest.raises(ListError, match="cryptography 48 or newer"):
        first_root(env)
    with pytest.raises(hybrid.Unsupported):
        hybrid.verify(hybrid.public(PAIRS[0]), env["signatures"][0], canonical_json(env["signed"]), LABEL)
    with pytest.raises(hybrid.Unsupported):
        hybrid.generate()


def test_a_key_pair_file_holds_both_halves_and_names_its_pair(tmp_path):
    pair, other = hybrid.generate(), hybrid.generate()
    data = hybrid.to_pem(pair)
    assert data.startswith(hybrid.HEADER + hybrid.key_id(hybrid.public(pair)).encode() + b"\n")
    assert hybrid.public(hybrid.from_pem(data)) == hybrid.public(pair)
    header, ed_block = data.split(b"\n", 1)[0] + b"\n", private_key_to_pem(pair.ed)
    pq_block = data[len(header) + len(ed_block):]
    assert hybrid.public(hybrid.from_pem(header + pq_block + ed_block)) == hybrid.public(pair)   # either order
    other_pq = hybrid.to_pem(other)[-len(pq_block):]
    plain = private_key_to_pem(generate_key())
    for bad, why in ((header + ed_block + other_pq, "not the pair it names"),     # halves from two pairs
                     (header + ed_block + ed_block, "one Ed25519 key and one"),
                     (header + pq_block + pq_block, "one Ed25519 key and one"),
                     (ed_block + pq_block, "not a key pair file"),               # no line naming the pair
                     (plain, "not a key pair file"), (b"", "not a key pair file"),
                     (data + plain, "not a key pair file"), (b"junk\n" + data, "not a key pair file")):
        with pytest.raises(ValueError, match=why):
            hybrid.from_pem(bad)

    def run(*argv, ok=True):
        r = subprocess.run([sys.executable, "-m", "grantstamp", "registries", *map(str, argv)], capture_output=True,
                           text=True, env={**__import__("os").environ, "GRANTSTAMP_HOME": str(tmp_path / "home")})
        assert (r.returncode == 0) == ok, r.stderr
        return r

    pubs = [json.loads(run("keygen", tmp_path / f"k{i}.pem").stdout) for i in range(3)]
    assert all(set(p) == {hybrid.ED, hybrid.PQ} for p in pubs)
    (tmp_path / "old.pem").write_bytes(plain)
    doc = {"_type": ROOT_TYPE, "version": 1, "root_keys": pubs[:2], "root_threshold": 2, "list_keys": pubs[:2],
           "list_threshold": 1}
    (tmp_path / "root.json").write_text(json.dumps(doc))
    assert "cannot use the key" in run("sign", tmp_path / "root.json", "--key", tmp_path / "old.pem", ok=False).stderr
    assert "note:" not in run("sign", tmp_path / "root.json", "--key", tmp_path / "k0.pem").stderr
    run("sign", tmp_path / "root.json", "--key", tmp_path / "k1.pem")
    assert "is not one of this root's own keys" in run("sign", tmp_path / "root.json", "--key", tmp_path / "k2.pem").stderr
    signed = json.loads((tmp_path / "root.json").read_text())
    assert first_root(signed).root_keys == pubs[:2] and len(signed["signatures"]) == 3
    assert len(b64url(b"\0" * hybrid.PQ_SIG_BYTES)) == len(signed["signatures"][0][hybrid.PQ])


def test_weak_or_private_halves_are_refused():
    pub = hybrid.public(PAIRS[0])
    identity = b64url(bytes([1]) + bytes(31))
    order_eight = b64url(bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"))
    for ed, why in (({**pub[hybrid.ED], "x": identity}, "small order"), ({**pub[hybrid.ED], "x": order_eight}, "small order"),
                    ({**pub[hybrid.ED], "d": "AAAA"}, "private part")):
        with pytest.raises(ValueError, match=why):
            hybrid.normal({**pub, hybrid.ED: ed})
    with pytest.raises(ValueError, match="private part"):
        hybrid.normal({**pub, hybrid.PQ: {**pub[hybrid.PQ], "priv": "AAAA"}})


def test_a_pairs_key_id_covers_both_halves_and_odd_key_ids_are_passed_over():
    a, b = hybrid.public(PAIRS[0]), hybrid.public(PAIRS[1])
    ids = {hybrid.key_id(a), hybrid.key_id(b), hybrid.key_id({hybrid.ED: a[hybrid.ED], hybrid.PQ: b[hybrid.PQ]}),
           hybrid.key_id({hybrid.ED: b[hybrid.ED], hybrid.PQ: a[hybrid.PQ]})}
    assert len(ids) == 4
    doc = root_doc(PAIRS)
    one, two = sign(doc, PAIRS[:2])["signatures"]
    for kid in ([], {}, 7, None, [one["keyid"]]):
        with pytest.raises(ListError, match="signed by 1"):
            first_root({"signed": doc, "signatures": [one, {**two, "keyid": kid}]})


def test_a_root_already_accepted_still_needs_ml_dsa_to_check_a_list(monkeypatch):
    """A root this machine accepted earlier, with a library that had ML-DSA, cannot vouch for a list once the
    library lacks it: checking the list refuses, and never takes a signature for good or bad."""
    from grantstamp.registries import LIST_TYPE, accept
    root = first_root(sign(root_doc(PAIRS), PAIRS[:2]))
    lst = sign({"_type": LIST_TYPE, "version": 1, "previous": None, "issued": 1_796_000_000, "registries": []}, PAIRS[:2])
    assert accept(lst, root, logged=lambda d: True).version == 1
    monkeypatch.setattr(hybrid, "_mldsa", None)
    with pytest.raises(ListError, match="cryptography 48 or newer"):
        accept(lst, root, logged=lambda d: True)
    with pytest.raises(ListError, match="cryptography 48 or newer"):
        good_signatures(lst, root.list_keys)
    with pytest.raises(ListError, match="cryptography 48 or newer"):
        Root.parse(sign(root_doc(PAIRS), PAIRS[:2]))


def test_both_halves_sign_under_the_label_they_are_checked_with():
    pair, data = PAIRS[0], b'{"a document":1}'
    pub = hybrid.public(pair)
    x, y = hybrid.sign(pair, data, b"use x"), hybrid.sign(pair, data, b"use y")
    assert hybrid.verify(pub, x, data, b"use x") and hybrid.verify(pub, y, data, b"use y")
    assert not hybrid.verify(pub, x, data, b"use y") and not hybrid.verify(pub, x, data + b" ", b"use x")
    for half in (hybrid.ED, hybrid.PQ):      # each half is bound to the label on its own
        mixed = {**x, half: y[half]}
        assert not hybrid.verify(pub, mixed, data, b"use x") and not hybrid.verify(pub, mixed, data, b"use y")
