# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The partly oblivious function (RFC 9497), checked against the RFC's own test vectors."""

import hashlib

import pytest
import rbcl

from grantstamp import oprf
from grantstamp.oprf import OprfError

# RFC 9497, Appendix A.1: the ristretto255-SHA512 vectors of all three modes. They match the RFC as published.
# Fields with a comma hold one value for each input of a batch.
VECTORS = {
    0: {
        "seed": "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3",
        "keyInfo": "74657374206b6579",
        "skSm": "5ebcea5ee37023ccb9fc2d2019f9d7737be85591ae8652ffa9ef0f4d37063b0e",
        "vectors": [
            {
                "Batch": 1,
                "Input": "00",
                "Blind": "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
                "BlindedElement": "609a0ae68c15a3cf6903766461307e5c8bb2f95e7e6550e1ffa2dc99e412803c",
                "EvaluationElement": "7ec6578ae5120958eb2db1745758ff379e77cb64fe77b0b2d8cc917ea0869c7e",
                "Output": "527759c3d9366f277d8c6020418d96bb393ba2afb20ff90df23fb7708264e2f3ab9135e3bd69955851de4b1f9fe8a0973396719b7912ba9ee8aa7d0b5e24bcf6",
            },
            {
                "Batch": 1,
                "Input": "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
                "Blind": "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
                "BlindedElement": "da27ef466870f5f15296299850aa088629945a17d1f5b7f5ff043f76b3c06418",
                "EvaluationElement": "b4cbf5a4f1eeda5a63ce7b77c7d23f461db3fcab0dd28e4e17cecb5c90d02c25",
                "Output": "f4a74c9c592497375e796aa837e907b1a045d34306a749db9f34221f7e750cb4f2a6413a6bf6fa5e19ba6348eb673934a722a7ede2e7621306d18951e7cf2c73",
            },
        ],
    },
    1: {
        "seed": "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3",
        "keyInfo": "74657374206b6579",
        "skSm": "e6f73f344b79b379f1a0dd37e07ff62e38d9f71345ce62ae3a9bc60b04ccd909",
        "pkSm": "c803e2cc6b05fc15064549b5920659ca4a77b2cca6f04f6b357009335476ad4e",
        "vectors": [
            {
                "Batch": 1,
                "Input": "00",
                "Blind": "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
                "BlindedElement": "863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945",
                "EvaluationElement": "aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e",
                "Proof": "ddef93772692e535d1a53903db24367355cc2cc78de93b3be5a8ffcc6985dd066d4346421d17bf5117a2a1ff0fcb2a759f58a539dfbe857a40bce4cf49ec600d",
                "ProofRandomScalar": "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
                "Output": "b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7da4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c",
            },
            {
                "Batch": 1,
                "Input": "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
                "Blind": "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
                "BlindedElement": "cc0b2a350101881d8a4cba4c80241d74fb7dcbfde4a61fde2f91443c2bf9ef0c",
                "EvaluationElement": "60a59a57208d48aca71e9e850d22674b611f752bed48b36f7a91b372bd7ad468",
                "Proof": "401a0da6264f8cf45bb2f5264bc31e109155600babb3cd4e5af7d181a2c9dc0a67154fabf031fd936051dec80b0b6ae29c9503493dde7393b722eafdf5a50b02",
                "ProofRandomScalar": "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
                "Output": "8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6",
            },
            {
                "Batch": 2,
                "Input": "00,5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
                "Blind": ("64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706"
                    ",222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e"),
                "BlindedElement": ("863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945"
                    ",90a0145ea9da29254c3a56be4fe185465ebb3bf2a1801f7124bbbadac751e654"),
                "EvaluationElement": ("aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e"
                    ",cc5ac221950a49ceaa73c8db41b82c20372a4c8d63e5dded2db920b7eee36a2a"),
                "Proof": "cc203910175d786927eeb44ea847328047892ddf8590e723c37205cb74600b0a5ab5337c8eb4ceae0494c2cf89529dcf94572ed267473d567aeed6ab873dee08",
                "ProofRandomScalar": "419c4f4f5052c53c45f3da494d2b67b220d02118e0857cdbcf037f9ea84bbe0c",
                "Output": ("b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7da4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c"
                    ",8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6"),
            },
        ],
    },
    2: {
        "seed": "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3",
        "keyInfo": "74657374206b6579",
        "skSm": "145c79c108538421ac164ecbe131942136d5570b16d8bf41a24d4337da981e07",
        "pkSm": "c647bef38497bc6ec077c22af65b696efa43bff3b4a1975a3e8e0a1c5a79d631",
        "vectors": [
            {
                "Batch": 1,
                "Input": "00",
                "Info": "7465737420696e666f",
                "Blind": "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
                "BlindedElement": "c8713aa89241d6989ac142f22dba30596db635c772cbf25021fdd8f3d461f715",
                "EvaluationElement": "1a4b860d808ff19624731e67b5eff20ceb2df3c3c03b906f5693e2078450d874",
                "Proof": "41ad1a291aa02c80b0915fbfbb0c0afa15a57e2970067a602ddb9e8fd6b7100de32e1ecff943a36f0b10e3dae6bd266cdeb8adf825d86ef27dbc6c0e30c52206",
                "ProofRandomScalar": "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
                "Output": "ca688351e88afb1d841fde4401c79efebb2eb75e7998fa9737bd5a82a152406d38bd29f680504e54fd4587eddcf2f37a2617ac2fbd2993f7bdf45442ace7d221",
            },
            {
                "Batch": 1,
                "Input": "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
                "Info": "7465737420696e666f",
                "Blind": "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
                "BlindedElement": "f0f0b209dd4d5f1844dac679acc7761b91a2e704879656cb7c201e82a99ab07d",
                "EvaluationElement": "8c3c9d064c334c6991e99f286ea2301d1bde170b54003fb9c44c6d7bd6fc1540",
                "Proof": "4c39992d55ffba38232cdac88fe583af8a85441fefd7d1d4a8d0394cd1de77018bf135c174f20281b3341ab1f453fe72b0293a7398703384bed822bfdeec8908",
                "ProofRandomScalar": "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
                "Output": "7c6557b276a137922a0bcfc2aa2b35dd78322bd500235eb6d6b6f91bc5b56a52de2d65612d503236b321f5d0bebcbc52b64b92e426f29c9b8b69f52de98ae507",
            },
            {
                "Batch": 2,
                "Input": "00,5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
                "Info": "7465737420696e666f",
                "Blind": ("64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706"
                    ",222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e"),
                "BlindedElement": ("c8713aa89241d6989ac142f22dba30596db635c772cbf25021fdd8f3d461f715"
                    ",423a01c072e06eb1cce96d23acce06e1ea64a609d7ec9e9023f3049f2d64e50c"),
                "EvaluationElement": ("1a4b860d808ff19624731e67b5eff20ceb2df3c3c03b906f5693e2078450d874"
                    ",aa1f16e903841036e38075da8a46655c94fc92341887eb5819f46312adfc0504"),
                "Proof": "43fdb53be399cbd3561186ae480320caa2b9f36cca0e5b160c4a677b8bbf4301b28f12c36aa8e11e5a7ef551da0781e863a6dc8c0b2bf5a149c9e00621f02006",
                "ProofRandomScalar": "419c4f4f5052c53c45f3da494d2b67b220d02118e0857cdbcf037f9ea84bbe0c",
                "Output": ("ca688351e88afb1d841fde4401c79efebb2eb75e7998fa9737bd5a82a152406d38bd29f680504e54fd4587eddcf2f37a2617ac2fbd2993f7bdf45442ace7d221"
                    ",7c6557b276a137922a0bcfc2aa2b35dd78322bd500235eb6d6b6f91bc5b56a52de2d65612d503236b321f5d0bebcbc52b64b92e426f29c9b8b69f52de98ae507"),
            },
        ],
    },
}


def _hex(value):
    return [bytes.fromhex(x) for x in value.split(",")]


def _cases(mode):
    suite = VECTORS[mode]
    for v in suite["vectors"]:
        yield suite, v


def test_key_pairs_derive_as_in_the_rfc():
    for mode, suite in VECTORS.items():
        sk, pk = oprf.derive_key_pair(bytes.fromhex(suite["seed"]), bytes.fromhex(suite["keyInfo"]), mode)
        assert sk.hex() == suite["skSm"]
        assert pk.hex() == suite.get("pkSm", pk.hex())
        assert pk == rbcl.crypto_scalarmult_ristretto255_base(sk)


@pytest.mark.parametrize("mode", [oprf.MODE_OPRF, oprf.MODE_VOPRF])
def test_the_rfc_vectors_of_the_other_two_modes_hold_for_the_shared_parts(mode):
    # The plain and verifiable modes share hashing to the group and to scalars, and proofs, with the partly
    # oblivious one. Their vectors check those parts under other context strings.
    for suite, v in _cases(mode):
        sk = bytes.fromhex(suite["skSm"])
        inputs, blinds = _hex(v["Input"]), _hex(v["Blind"])
        blinded = [rbcl.crypto_scalarmult_ristretto255(r, oprf.hash_to_group(x, mode)) for x, r in zip(inputs, blinds)]
        assert blinded == _hex(v["BlindedElement"])
        evaluated = [rbcl.crypto_scalarmult_ristretto255(sk, b) for b in blinded]
        assert evaluated == _hex(v["EvaluationElement"])
        for x, r, e, out in zip(inputs, blinds, evaluated, _hex(v["Output"])):
            n = rbcl.crypto_scalarmult_ristretto255(rbcl.crypto_core_ristretto255_scalar_invert(r), e)
            assert hashlib.sha512(oprf._framed(x) + oprf._framed(n) + b"Finalize").digest() == out
        if mode == oprf.MODE_VOPRF:
            pk = bytes.fromhex(suite["pkSm"])
            proof = oprf._prove(sk, oprf.GENERATOR, pk, blinded, evaluated, mode, bytes.fromhex(v["ProofRandomScalar"]))
            assert proof.hex() == v["Proof"]
            assert oprf._verify(oprf.GENERATOR, pk, blinded, evaluated, proof, mode)
            assert not oprf._verify(oprf.GENERATOR, pk, blinded, evaluated, proof, oprf.MODE_POPRF)


def test_the_rfc_vectors_of_the_partly_oblivious_mode_hold():
    for suite, v in _cases(oprf.MODE_POPRF):
        sk, pk, info = bytes.fromhex(suite["skSm"]), bytes.fromhex(suite["pkSm"]), bytes.fromhex(v["Info"])
        inputs, outputs = _hex(v["Input"]), _hex(v["Output"])
        state = oprf.blind(inputs, info, pk, blinds=_hex(v["Blind"]))
        assert list(state.elements) == _hex(v["BlindedElement"])
        evaluated, proof = oprf.blind_evaluate(sk, state.elements, info, r=bytes.fromhex(v["ProofRandomScalar"]))
        assert evaluated == _hex(v["EvaluationElement"]) and proof.hex() == v["Proof"]
        assert len(proof) == oprf.PROOF_BYTES                  # one proof, however many inputs
        assert oprf.finalize(state, evaluated, proof) == outputs
        assert [oprf.evaluate(sk, x, info) for x in inputs] == outputs


def test_a_batch_evaluates_as_each_input_alone():
    for suite, v in _cases(oprf.MODE_POPRF):
        sk, info, inputs = bytes.fromhex(suite["skSm"]), bytes.fromhex(v["Info"]), _hex(v["Input"])
        assert oprf.evaluate_batch(sk, inputs, info) == _hex(v["Output"])
    sk = oprf.generate_key_pair()[0]
    inputs = [bytes([i]) * i for i in range(40)]
    assert oprf.evaluate_batch(sk, inputs, b"epoch") == [oprf.evaluate(sk, x, b"epoch") for x in inputs]
    assert oprf.evaluate_batch(sk, [], b"epoch") == []
    with pytest.raises(OprfError):
        oprf.evaluate_batch(sk, [b"x" * (oprf.MAX_INPUT + 1)], b"epoch")


def test_a_new_key_works_end_to_end_and_the_info_changes_every_output():
    sk, pk = oprf.generate_key_pair()
    inputs = [b"feature one", b"feature two", b"", b"\x00" * 300]
    first = oprf.blind(inputs, b"epoch 1", pk)
    again = oprf.blind(inputs, b"epoch 1", pk)
    assert not set(first.elements) & set(again.elements)    # the server cannot tell the same input sent twice
    out = oprf.finalize(first, *oprf.blind_evaluate(sk, first.elements, b"epoch 1"))
    assert out == oprf.finalize(again, *oprf.blind_evaluate(sk, again.elements, b"epoch 1"))
    assert out == [oprf.evaluate(sk, x, b"epoch 1") for x in inputs]
    assert len(set(out)) == len(inputs) and all(len(o) == oprf.OUTPUT_BYTES for o in out)
    other = [oprf.evaluate(sk, x, b"epoch 2") for x in inputs]
    assert not set(out) & set(other)


def test_the_client_refuses_an_answer_from_another_key_or_info_or_one_that_was_changed():
    sk, pk = oprf.generate_key_pair()
    state = oprf.blind([b"a", b"b"], b"info", pk)
    evaluated, proof = oprf.blind_evaluate(sk, state.elements, b"info")
    assert len(oprf.finalize(state, evaluated, proof)) == 2
    wrong = [
        oprf.blind_evaluate(oprf.generate_key_pair()[0], state.elements, b"info"),   # another key
        oprf.blind_evaluate(sk, state.elements, b"other info"),                     # another info
        (evaluated[::-1], proof),                                                     # answers swapped
        (evaluated, proof[:-1] + bytes([proof[-1] ^ 1])),                             # proof changed
        (evaluated, proof[32:] + proof[:32]),
        (evaluated, proof[:32]),
        (evaluated, b""),
        (evaluated, oprf.ZERO + oprf.ZERO),
    ]
    for answer in wrong:
        with pytest.raises(OprfError):
            oprf.finalize(state, *answer)
    with pytest.raises(OprfError):                                                    # one answer short
        oprf.finalize(state, evaluated[:1], proof)
    with pytest.raises(OprfError):                                                    # an element that is not one
        oprf.finalize(state, [evaluated[0], oprf.IDENTITY], proof)
    order = oprf.ORDER.to_bytes(32, "little")                                         # a scalar out of range
    with pytest.raises(OprfError):
        oprf.finalize(state, evaluated, order + proof[32:])


def test_elements_and_scalars_are_checked():
    good = oprf.generate_key_pair()[1]
    assert oprf.element(good) == good
    for bad in (oprf.IDENTITY, b"\xff" * 32, good[:31], good + b"\x00", bytearray(good), good.hex(), None):
        with pytest.raises(OprfError):
            oprf.element(bad)
    assert oprf.scalar((oprf.ORDER - 1).to_bytes(32, "little"))
    for bad in (oprf.ORDER.to_bytes(32, "little"), b"\xff" * 32, bytes(31), bytes(33), None):
        with pytest.raises(OprfError):
            oprf.scalar(bad)
    sk = oprf.generate_key_pair()[0]
    with pytest.raises(OprfError):                       # a bad element from a client is refused, never a crash
        oprf.blind_evaluate(sk, [good, b"\xff" * 32], b"info")
    with pytest.raises(OprfError):
        oprf.blind([b"x"], b"info", b"\xff" * 32)
    with pytest.raises(OprfError):
        oprf.blind([b"x"], b"info", good, blinds=[oprf.ZERO])
    with pytest.raises(OprfError):
        oprf.blind([b"x", b"y"], b"info", good, blinds=[sk])


def test_sizes_are_limited():
    sk, pk = oprf.generate_key_pair()
    element = oprf.blind([b"x"], b"info", pk).elements[0]
    for batch in ([], [element] * (oprf.MAX_BATCH + 1)):
        with pytest.raises(OprfError):
            oprf.blind_evaluate(sk, batch, b"info")
    with pytest.raises(OprfError):
        oprf.blind([], b"info", pk)
    long = b"x" * (oprf.MAX_INPUT + 1)
    with pytest.raises(OprfError):
        oprf.blind([long], b"info", pk)
    with pytest.raises(OprfError):
        oprf.blind([b"x"], long, pk)
    with pytest.raises(OprfError):
        oprf.blind_evaluate(sk, [element], long)
    with pytest.raises(OprfError):
        oprf.evaluate(sk, long, b"info")
    with pytest.raises(OprfError):
        oprf.blind(["text"], b"info", pk)
    for seed in (bytes(31), bytes(33), "a" * 32):
        with pytest.raises(OprfError):
            oprf.derive_key_pair(seed, b"info")


def test_a_batch_holds_up_to_65536_elements():
    # Each element's place is framed in two bytes, so the last of 65,536 is at 65,535, which still fits.
    assert len(oprf._batch([b"x"] * oprf.MAX_BATCH, "inputs")) == 65_536
    with pytest.raises(OprfError):
        oprf._batch([b"x"] * (oprf.MAX_BATCH + 1), "inputs")
    assert (oprf.MAX_BATCH - 1).to_bytes(2, "big") == b"\xff\xff"


def test_scalars_at_the_edge_of_the_order():
    assert oprf.scalar((oprf.ORDER - 1).to_bytes(32, "little"))
    assert oprf.scalar(oprf.ZERO) == oprf.ZERO
    for n in (oprf.ORDER, oprf.ORDER + 1, 2**255 - 1, 2**256 - 1):
        with pytest.raises(OprfError):
            oprf.scalar(n.to_bytes(32, "little"))


def test_importing_leaves_no_copy_of_libsodium_behind(tmp_path):
    import os
    import subprocess
    import sys
    src = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
    env = {**os.environ, "TMPDIR": str(tmp_path), "PYTHONPATH": src}
    subprocess.run([sys.executable, "-c", "import grantstamp.oprf as o; o.generate_key_pair()"], env=env, check=True)
    if os.name == "posix":
        assert list(tmp_path.iterdir()) == []


def test_an_info_that_cancels_the_key_is_refused_on_both_sides():
    # Only someone who knows the secret key can find such an info. The server refuses it, and the client too,
    # since the tweaked key it would check against is the identity.
    info = b"chosen"
    sk = rbcl.crypto_core_ristretto255_scalar_negate(oprf._tweak(info))
    pk = rbcl.crypto_scalarmult_ristretto255_base(sk)
    element = oprf.blind([b"x"], b"another", pk).elements[0]
    with pytest.raises(OprfError):
        oprf.blind_evaluate(sk, [element], info)
    with pytest.raises(OprfError):
        oprf.evaluate(sk, b"x", info)
    with pytest.raises(OprfError):
        oprf.blind([b"x"], info, pk)
