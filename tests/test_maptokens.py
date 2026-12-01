# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The token key of 0.7's blinded tokens: derived from the registry key, signed with it, and logged once."""

import pytest

from grantstamp import maptokens, oprf
from grantstamp.crypto import SignatureError, generate_key, jws_sign

try:
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from fastapi.testclient import TestClient
except ImportError:  # pragma: no cover
    create_app = None


def test_a_generation_gives_one_key_and_a_new_one_another():
    registry = generate_key()
    sk, pk = maptokens.derive(registry, 1)
    assert maptokens.derive(registry, 1) == (sk, pk)                     # nothing to keep: derived again the same
    assert maptokens.derive(registry, 2)[1] != pk and maptokens.derive(generate_key(), 1)[1] != pk
    assert oprf.element(pk) == pk and len(maptokens.key_id(pk)) == 16
    out = oprf.evaluate(sk, b"feature", maptokens.info("chunks", 2900))  # and it works as a key of the function
    assert len(maptokens.token(out)) == maptokens.TOKEN_BYTES == 16
    for bad in (0, -1, True, "1", 1.0):
        with pytest.raises(ValueError):
            maptokens.derive(registry, bad)


def test_the_derivation_never_changes():
    # Every map's tokens depend on it, so a release must never change it. These values pin it.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    registry = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    assert [(sk.hex(), pk.hex()) for sk, pk in (maptokens.derive(registry, 1), maptokens.derive(registry, 2))] == [
        ("45a1bfb6930638ba74bdc44abc2a0abd1b0fd08694f37f7b249c2294f7807805",
         "cea00c014554c51690fd969c1a024ffa4a74360edcacdd7c67ed989d0c85121a"),
        ("6a3070abacc2657681eb3e33276369796f5756036c3014b9109928edbbd7ee0f",
         "46f339c8afffbf941e8ff6b089602e232103027af2c4968b0a7a40c6949b2a1c")]
    assert maptokens.alias_key(registry, 1).hex() == "0656f326bce632de02dd2e025261c824ce2997bbedbfecda4830cfe80cfcf654"
    assert maptokens.alias_key(registry, 1) not in (maptokens.alias_key(registry, 2), maptokens.derive(registry, 1)[0])


def test_the_public_input_names_the_layer_and_the_epoch():
    assert maptokens.info("exact", 0) == b"grantstamp map exact 0"
    assert maptokens.info("chunks", 2900) != maptokens.info("chunks", 2901) != maptokens.info("winnow", 2901)
    for layer, epoch in (("two words", 1), ("", 1), ("chunks", -1), ("chunks", True), ("chunks", "1"), (3, 1)):
        with pytest.raises(ValueError):
            maptokens.info(layer, epoch)
    with pytest.raises(ValueError):
        maptokens.token(b"short")


def test_a_statement_verifies_only_against_its_registry_key():
    registry = generate_key()
    _, pk = maptokens.derive(registry, 3)
    jws = maptokens.statement(registry, pk, 3, at=1_800_000_000)
    said = maptokens.check_statement(jws, registry.public_key())
    assert said == {"key": pk, "generation": 3, "iat": 1_800_000_000, "key_id": maptokens.key_id(pk)}
    with pytest.raises(SignatureError):
        maptokens.check_statement(jws, generate_key().public_key())         # another registry's key
    head, body, sig = jws.split(".")
    with pytest.raises(SignatureError):
        maptokens.check_statement(".".join((head, body[:-2] + ("A" if body[-2] != "A" else "B") + body[-1], sig)),
                                  registry.public_key())
    for payload in ({"suite": "something else", "key": pk.hex(), "generation": 3, "iat": 1},
                    {"suite": maptokens.SUITE, "key": "00" * 32, "generation": 3, "iat": 1},
                    {"suite": maptokens.SUITE, "key": pk.hex(), "generation": 0, "iat": 1},
                    {"suite": maptokens.SUITE, "key": pk.hex(), "generation": 3}):
        forged = jws_sign(payload, registry, typ=maptokens.KEY_TYP)         # signed, but not a token key statement
        with pytest.raises(SignatureError):
            maptokens.check_statement(forged, registry.public_key())
    with pytest.raises(SignatureError):                                      # signed, but as something else
        maptokens.check_statement(jws_sign({"suite": maptokens.SUITE}, registry, typ="grantstamp-other+jws"),
                                  registry.public_key())


@pytest.mark.skipif(create_app is None, reason="grantstamp-server not installed")
def test_the_registry_serves_its_token_key_and_logs_it_once(tmp_path):
    def registry(generation):
        app = create_app(Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True,
                                  require_identity=False, map_enabled=True, map_dir=str(tmp_path / "map"),
                                  token_key_generation=generation))
        return app, TestClient(app)
    app, http = registry(1)
    store = app.state.store
    said = http.get("/v1/tokens/key").json()
    sk, pk = maptokens.derive(store.registry_key(), 1)
    assert said["key"] == pk.hex() and said["generation"] == 1 and said["suite"] == maptokens.SUITE
    assert maptokens.check_statement(said["jws"], store.registry_key().public_key())["key"] == pk
    entries = [e for e in store.log_entries(0, 1000) if e["kind"] == maptokens.LOG_KIND]
    assert [e["seq"] for e in entries] == [said["seq"]] and entries[0]["subject"] == maptokens.key_id(pk)
    assert http.get("/v1/tokens/key").json() == said                          # asked again: logged once
    restarted, http_r = registry(1)                                           # and after a restart, still once
    assert http_r.get("/v1/tokens/key").json()["seq"] == said["seq"]
    assert len([e for e in restarted.state.store.log_entries(0, 1000) if e["kind"] == maptokens.LOG_KIND]) == 1
    app2, http2 = registry(2)                                                 # a new generation: a new key, logged
    again = http2.get("/v1/tokens/key").json()
    assert again["generation"] == 2 and again["key"] != said["key"] and again["seq"] > said["seq"]
    assert len([e for e in app2.state.store.log_entries(0, 1000) if e["kind"] == maptokens.LOG_KIND]) == 2
    import hashlib
    import hmac
    alias = app2.state.maps.key.alias(5, "stamp_x")                           # unlisted stamps: a key of their own
    assert alias == "unlisted_" + hmac.new(maptokens.alias_key(app2.state.store.registry_key(), 2), b"alias 5 stamp_x",
                                           hashlib.sha256).hexdigest()[:16]
    off = create_app(Settings(db_url=f"sqlite:///{tmp_path}/off.db", public_url="http://testserver", dev=True,
                              require_identity=False))
    assert TestClient(off).get("/v1/tokens/key").status_code == 404           # no map, no token key
