# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""What an owner can carry from one registry to another: an identity attestation, and stamps with
their place in line. A registry checks what it is shown against the peers its operator listed."""

import json

import pytest
from fastapi.testclient import TestClient

from conftest import FakeVerifier, make_client
from grantstamp import claims, witness
from grantstamp.crypto import generate_key, jws_sign, private_key_to_pem
from grantstamp.client import RegistryError

try:
    from grantstamp_server import admin
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
except ImportError:  # pragma: no cover
    create_app = None

pytestmark = pytest.mark.skipif(create_app is None, reason="grantstamp-server not installed")


def _registry(tmp_path, name, *, witness_vkey=None, peers=""):
    s = Settings(db_url=f"sqlite:///{tmp_path}/{name}.db", public_url="http://testserver", dev=True,
                 require_identity=False, registry_key_pem=private_key_to_pem(generate_key()).decode(),
                 log_origin=f"{name}.example/log", peers=peers,
                 witness_policy=f"witness G {witness_vkey}; quorum G" if witness_vkey else "")
    app = create_app(s, verifier=FakeVerifier())
    app.state.log_tree.push_client = None
    return {"app": app, "http": TestClient(app), "settings": s, "store": app.state.store}


def peer_entry(reg):
    return {"url": "http://testserver", "policy": reg["http"].get("/v1/log/policy").text,
            "jwks": reg["http"].get("/.well-known/grantstamp").json()["jwks"]}


@pytest.fixture()
def pair(tmp_path):
    w_text, w_vkey = witness.new_key("github.com/x/witness")
    a = _registry(tmp_path, "a", witness_vkey=w_vkey)
    b = _registry(tmp_path, "b", witness_vkey=w_vkey, peers=json.dumps([peer_entry(a)]))
    return {"a": a, "b": b, "witness": witness.load_signer(w_text), "tmp": tmp_path}


def test_an_identity_attestation_travels_with_the_owners_key(pair):
    a, b = pair["a"], pair["b"]
    key = generate_key()
    at_a = make_client(a, key)
    oid_a = at_a.create_owner("Starfall Studio", "legal@starfall.example", None)["owner"]["id"]
    with pytest.raises(RegistryError) as e:
        at_a.identity_attestation(oid_a)
    assert e.value.status == 404                                   # nothing checked yet, nothing to attest
    admin.verify_identity(a["store"], oid_a, "Starfall Studio", "https://starfall.example/about")
    token = at_a.identity_attestation(oid_a)["attestation"]

    at_b = make_client(b, key)
    oid_b = at_b.create_owner("Starfall Studio", "legal@starfall.example", None)["owner"]["id"]
    ident = at_b.present_attestation(oid_b, token)["identity"]
    assert ident["level"] == "operator" and ident["attested_by"] == "http://testserver"
    assert "Attested by" in ident["label"] and ident["name"] == "Starfall Studio"
    with pytest.raises(RegistryError) as e:                        # what B did not check, B does not attest
        at_b.identity_attestation(oid_b)
    assert e.value.status == 404
    assert b["store"].proven_names(oid_b) == []                    # shown, never counted as proof
    b["store"].db.execute("UPDATE identities SET expires = 1 WHERE owner_id = ?", (oid_b,))
    assert b["store"].identity(oid_b) is None                      # an expired attestation stops counting

    other = make_client(b, generate_key())
    oid_other = other.create_owner("Someone Else", "else@example.org", None)["owner"]["id"]
    with pytest.raises(RegistryError) as e:                        # a key the presenter does not hold
        other.present_attestation(oid_other, token)
    assert e.value.status == 403

    t = 2_000_000_000
    stale = jws_sign({"iss": "http://testserver", "sub": "x", "owner": oid_a, "level": "operator", "iat": 1, "exp": 2},
                     a["store"].registry_key(), typ=claims.IDENTITY_TYP)
    with pytest.raises(RegistryError) as e:
        at_b.present_attestation(oid_b, stale)
    assert e.value.status == 400 and "expired" in str(e.value.detail)
    forged = jws_sign({"iss": "http://testserver", "sub": "x", "owner": oid_a, "level": "publisher", "iat": 1, "exp": t},
                      b["store"].registry_key(), typ=claims.IDENTITY_TYP)
    with pytest.raises(RegistryError) as e:                        # signed, but not by the peer's pinned key
        at_b.present_attestation(oid_b, forged)
    assert e.value.status == 400

    lonely = _registry(pair["tmp"], "c")
    at_c = make_client(lonely, key)
    oid_c = at_c.create_owner("Starfall Studio", "legal@starfall.example", None)["owner"]["id"]
    with pytest.raises(RegistryError) as e:                        # a registry that lists no peers accepts none
        at_c.present_attestation(oid_c, token)
    assert e.value.status == 400 and "peer" in str(e.value.detail)
