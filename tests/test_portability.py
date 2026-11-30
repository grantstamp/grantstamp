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


# ---------------------------------------------------------------- moving stamps
from grantstamp import note, portable  # noqa: E402
from grantstamp.fingerprint import fingerprint  # noqa: E402


def _register_and_keep(c, build, bundles, **kw):
    res = c.register(fingerprint(build), **kw)
    sid = res["stamp"]["id"]
    (bundles / sid).mkdir(parents=True)
    for i, part in enumerate(res["sent"]):
        (bundles / sid / f"{i}.json").write_text(json.dumps(part))
    return sid


def _cosign(pair, reg):
    policy = note.Policy.parse(reg["http"].get("/v1/log/policy").text)
    state = witness.State(pair["tmp"] / f"w-{id(reg)}.json")
    witness.cosign_once("http://testserver", policy.logs, state, pair["witness"], http=reg["http"])


def test_a_stamp_moves_with_its_proof_once_and_the_audit_still_ties_it(pair, builds):
    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    key = generate_key()
    at_a = make_client(a, key)
    oid_a = at_a.create_owner("Starfall Studio", "legal@starfall.example", None)["owner"]["id"]
    sid = _register_and_keep(at_a, builds["release"], bundles, title="Starfall Courier", version="0.9.4",
                             policy={"preset": "standard"}, listed=False)
    _cosign(pair, a)
    doc = portable.build_export(at_a, oid_a, bundles=bundles)
    item = doc["stamps"][0]
    assert item["stamp"] == sid and item["uploads"][0]["bundle"] is not None and doc["owner"]["attestation"] is None

    at_b = make_client(b, key)
    at_b.create_owner("Starfall Studio", "legal@starfall.example", None)
    ticket = at_a.move_ticket(oid_a, "http://testserver", [sid])["ticket"]
    res = at_b.import_stamp("http://testserver", ticket, item)
    moved = res["stamp"]
    assert moved["origin"]["stamp"] == sid and moved["origin"]["log"] == "a.example/log" and not moved["listed"]
    assert moved["origin"]["witnessed"] is not None and moved["files"] > 0
    rep = at_b.audit([moved["id"]], witness=None, check_dns=False)
    assert rep["ok"] and rep["stamps"][0]["owner_signed"] and not rep["stamps"][0]["problems"]
    with pytest.raises(RegistryError) as e:                       # once, ever
        at_b.import_stamp("http://testserver", ticket, item)
    assert e.value.status == 409 and "once" in str(e.value.detail)


def test_a_move_needs_a_fresh_ticket_for_the_owners_current_key_and_the_exact_upload(pair, builds):
    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    key = generate_key()
    at_a = make_client(a, key)
    oid_a = at_a.create_owner("Starfall Studio", "legal@starfall.example", None)["owner"]["id"]
    sid = _register_and_keep(at_a, builds["release"], bundles, title="Starfall Courier", policy={"preset": "standard"})
    _cosign(pair, a)
    item = portable.build_export(at_a, oid_a, bundles=bundles)["stamps"][0]
    ticket = at_a.move_ticket(oid_a, "http://testserver", [sid])["ticket"]
    at_b = make_client(b, key)
    at_b.create_owner("Starfall Studio", "legal@starfall.example", None)

    thief = make_client(b, generate_key())                         # someone else, even with the file and the ticket
    thief.create_owner("Thief", "thief@example.org", None)
    with pytest.raises(RegistryError) as e:
        thief.import_stamp("http://testserver", ticket, item)
    assert e.value.status == 403 and "another key" in str(e.value.detail)

    stale = jws_sign({"iss": "http://testserver", "sub": "x", "owner": oid_a, "to": "http://testserver",
                      "stamps": [sid], "iat": 1, "exp": 2}, a["store"].registry_key(), typ=portable.MOVE_TYP)
    with pytest.raises(RegistryError) as e:
        at_b.import_stamp("http://testserver", stale, item)
    assert e.value.status == 403

    tampered = json.loads(json.dumps(item))
    tampered["uploads"][0]["bundle"]["files"][0]["sha256"] = "0" * 64   # another file under the same claim
    with pytest.raises(RegistryError) as e:
        at_b.import_stamp("http://testserver", ticket, tampered)
    assert e.value.status == 400 and "differs" in str(e.value.detail)
    without = json.loads(json.dumps(item))
    without["uploads"][0]["bundle"] = None
    with pytest.raises(RegistryError) as e:
        at_b.import_stamp("http://testserver", ticket, without)
    assert e.value.status == 400 and "as it was sent" in str(e.value.detail)
    forged = json.loads(json.dumps(item))
    forged["uploads"][0]["entry"]["ts"] -= 86400 * 365             # backdated: the entry no longer adds up
    with pytest.raises(RegistryError) as e:
        at_b.import_stamp("http://testserver", ticket, forged)
    assert e.value.status == 400

    admin.set_stamp_status(a["store"], sid, "suspended")           # the origin no longer lets it go
    with pytest.raises(RegistryError) as e:
        at_a.move_ticket(oid_a, "http://testserver", [sid])
    assert e.value.status == 409 and "suspended" in json.dumps(e.value.detail)


def test_a_moved_stamp_that_meets_a_conflict_goes_to_a_case(pair, builds):
    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    key = generate_key()
    at_a = make_client(a, key)
    oid_a = at_a.create_owner("Starfall Studio", "legal@starfall.example", None)["owner"]["id"]
    sid = _register_and_keep(at_a, builds["release"], bundles, title="Starfall Courier", policy={"preset": "standard"})
    _cosign(pair, a)
    item = portable.build_export(at_a, oid_a, bundles=bundles)["stamps"][0]
    ticket = at_a.move_ticket(oid_a, "http://testserver", [sid])["ticket"]

    first_at_b = make_client(b, generate_key())                    # someone registered the same build at B
    first_at_b.create_owner("Early Bird", "early@example.org", None)
    local = first_at_b.register(fingerprint(builds["release"]), title="Courier", policy={"preset": "standard"})["stamp"]["id"]
    at_b = make_client(b, key)
    at_b.create_owner("Starfall Studio", "legal@starfall.example", None)
    with pytest.raises(RegistryError) as e:
        at_b.import_stamp("http://testserver", ticket, item)
    detail = e.value.detail
    assert e.value.status == 409 and detail["cases"] and detail["existing"][0]["stamp"] == local
    case = b["http"].get(f"/v1/disputes/{detail['cases'][0]}").json()
    assert case["stamp_id"] == local and case["status"] == "open"
    assert b["store"].stamp(local)["status"] == "active"           # nothing changes until a person decides
    keys = {k["kid"]: k for k in b["http"].get("/.well-known/grantstamp").json()["jwks"]["keys"]}
    from grantstamp.crypto import jwk_to_public_key, jws_verify
    _h, refusal = jws_verify(detail["refusal"], lambda kid: jwk_to_public_key(keys[kid]) if kid in keys else None,
                             typ=claims.REFUSAL_TYP)
    assert refusal["origin"]["stamp"] == sid and refusal["cases"] == detail["cases"]
    with pytest.raises(RegistryError) as e:                        # trying again opens no second case
        at_b.import_stamp("http://testserver", ticket, item)
    assert e.value.detail["cases"] == detail["cases"]


def test_a_moved_stamp_is_tied_to_the_log_through_a_mirror_too(pair, builds):
    from grantstamp import mirror

    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    key = generate_key()
    at_a = make_client(a, key)
    oid_a = at_a.create_owner("Starfall Studio", "legal@starfall.example", None)["owner"]["id"]
    sid = _register_and_keep(at_a, builds["release"], bundles, title="Starfall Courier", policy={"preset": "standard"})
    _cosign(pair, a)
    item = portable.build_export(at_a, oid_a, bundles=bundles)["stamps"][0]
    ticket = at_a.move_ticket(oid_a, "http://testserver", [sid])["ticket"]
    at_b = make_client(b, key)
    at_b.create_owner("Starfall Studio", "legal@starfall.example", None)
    moved = at_b.import_stamp("http://testserver", ticket, item)["stamp"]["id"]
    _cosign(pair, b)
    policy = note.Policy.parse(b["http"].get("/v1/log/policy").text)
    src = mirror.Source("http://testserver/log", http=b["http"])
    dest = pair["tmp"] / "mirror-b"
    pulled = mirror.pull(src, dest, policy, registry="http://testserver", audit_record=mirror.record_problems)
    assert pulled["problems"] == [] and (dest / "records" / f"{moved}.json").is_file()
    rep = mirror.audit(mirror.Source(str(dest)), policy, [moved], check_dns=False, use_last_seen=False)
    assert rep["ok"] and not rep["stamps"][0]["problems"]
