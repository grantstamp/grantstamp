# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Cases decided by arbiters who hold their own keys, and appeals. The registry holds only their public
keys, checks every statement, and shows each one with the case, so anyone can check who decided what."""

import json

import pytest
from fastapi.testclient import TestClient

from conftest import FakeVerifier, make_client
from grantstamp import claims
from grantstamp.client import Client, RegistryError
from grantstamp.crypto import generate_key, jws_sign, jws_verify, jwk_to_public_key, public_jwk
from grantstamp.fingerprint import fingerprint

try:
    from grantstamp_server import admin
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
except ImportError:  # pragma: no cover
    create_app = None

pytestmark = pytest.mark.skipif(create_app is None, reason="grantstamp-server not installed")


@pytest.fixture()
def court(tmp_path, builds):
    a1, a2 = generate_key(), generate_key()
    s = Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True, require_identity=False,
                 arbiter_keys=json.dumps([public_jwk(a1), public_jwk(a2)]))
    app = create_app(s, verifier=FakeVerifier())
    reg = {"app": app, "http": TestClient(app), "settings": s, "store": app.state.store}
    owner = make_client(reg, generate_key())
    owner.create_owner("Starfall Studio", "legal@starfall.example", None)
    sid = owner.register(fingerprint(builds["release"]), title="Starfall Courier", policy={"preset": "standard"})["stamp"]["id"]
    case = make_client(reg).dispute(sid, "Someone", "someone@example.org", "This build is mine.")["id"]

    def arbiter(key):
        return Client("http://testserver", key, http=reg["http"], solve_pow=True)

    return {"reg": reg, "owner": owner, "sid": sid, "case": case, "a1": arbiter(a1), "a2": arbiter(a2),
            "keys": (a1, a2)}


def test_only_a_listed_arbiter_can_notice_and_decide_and_anyone_can_check_it(court):
    reg, case, sid = court["reg"], court["case"], court["sid"]
    store = reg["store"]
    with pytest.raises(SystemExit, match="must be signed"):
        admin.issue_notice(store, case, 14, "legal@starfall.example", require_signed=True)
    with pytest.raises(SystemExit, match="must be signed"):
        admin.resolve_dispute(store, case, "upheld", "no", without_notice=True, require_signed=True)

    res = court["a1"].arbiter_statement(case, "notice", days=14, sent_to="sha256:" + "0" * 64)
    assert res["case"]["status"] == "noticed" and "notice" in res["case"] and "Subject:" in res["email"]
    court["owner"].respond(case, "It is ours: we wrote it.", ["https://starfall.example/history"])
    res = court["a1"].arbiter_statement(case, "decide", status="upheld", reason="The claimant showed the source history.")
    view = res["case"]
    assert view["status"] == "upheld" and store.stamp(sid)["status"] == "suspended" and not view["final"]
    assert view["appeal_by"] > view["resolved"]

    keys = {k["kid"]: jwk_to_public_key(k) for k in reg["http"].get("/.well-known/grantstamp").json()["arbiters"]["keys"]}
    header, decision = jws_verify(view["decision"], keys.get, typ=claims.DECISION_TYP)
    assert decision["act"] == "decide" and decision["case"] == case and decision["status"] == "upheld"
    entries = reg["http"].get("/v1/log").json()["entries"]
    logged = [e for e in entries if e["kind"] == "dispute.resolved"]
    assert logged and logged[-1]["subject"] == case
    listed = [e for e in entries if e["kind"] == "registry.arbiters"]
    from grantstamp.util import digest_json
    assert len(listed) == 1 and listed[0]["digest"] == digest_json(
        {"arbiters": reg["http"].get("/.well-known/grantstamp").json()["arbiters"]})


def test_a_statement_works_only_for_its_case_its_registry_and_for_a_day(court, builds):
    reg, case, sid = court["reg"], court["case"], court["sid"]
    a1 = court["keys"][0]
    other_sid = court["owner"].register(fingerprint(builds["debug_O0"]), title="Starfall Tools",
                                        policy={"preset": "standard"})["stamp"]["id"]
    other_case = make_client(reg).dispute(other_sid, "Someone", "someone@example.org", "Also mine.")["id"]
    good = claims.sign_statement(a1, "http://testserver", case, sid, "decide", status="withdrawn", reason="r",
                                 stage="open")

    def post(c, token):
        return reg["http"].post(f"/v1/disputes/{c}/arbiter", json={"statement": token})

    assert post(other_case, good).status_code == 403                                  # another case
    assert post(case, claims.sign_statement(a1, "https://elsewhere.example", case, sid, "decide",
                                            status="withdrawn", reason="r", stage="open")).status_code == 403
    assert post(case, claims.sign_statement(a1, "http://testserver", case, other_sid, "decide",
                                            status="withdrawn", reason="r", stage="open")).status_code == 403
    assert post(case, claims.sign_statement(generate_key(), "http://testserver", case, sid, "decide",
                                            status="withdrawn", reason="r", stage="open")).status_code == 403
    assert post(case, claims.sign_statement(a1, "http://testserver", case, sid, "decide",
                                            status="withdrawn", reason="r")).status_code == 403   # no stage
    old = jws_sign({"registry": "http://testserver", "case": case, "stamp": sid, "act": "decide", "stage": "open",
                    "status": "withdrawn", "reason": "r", "iat": 1_000_000_000}, a1, typ=claims.DECISION_TYP)
    assert post(case, old).status_code == 403                                          # too old: sign again
    early = claims.sign_statement(a1, "http://testserver", case, sid, "notice", days=14, sent_to="sha256:x",
                                  stage="answered")
    assert post(case, early).status_code == 409                                        # not the case's stage
    assert post(case, good).status_code == 200
    assert post(case, good).status_code == 409                                         # used before


def test_either_side_appeals_once_and_another_arbiter_decides_for_good(court, builds):
    reg, case, sid = court["reg"], court["case"], court["sid"]
    store = reg["store"]
    court["a1"].arbiter_statement(case, "decide", status="upheld", reason="Agreed by the owner.", without_notice=True)
    assert store.stamp(sid)["status"] == "suspended"
    newcomer = make_client(reg, generate_key())
    newcomer.create_owner("Newcomer", "new@example.org", None)
    with pytest.raises(RegistryError) as e:                      # the case can still be appealed: it still blocks
        newcomer.register(fingerprint(builds["release"]), title="Courier", policy={"preset": "standard"})
    assert e.value.status == 409 and "not final" in json.dumps(e.value.detail)
    proof = reg["http"].get(f"/v1/stamps/{sid}/proof").json()
    status_entries = [e for e in proof["log"] if e["kind"] == "stamp.status"]
    assert proof["openings"][str(status_entries[-1]["seq"])]["case"] == case     # the log cites the case
    with pytest.raises(RegistryError) as e:                                            # only the stamp's owner
        make_client(reg, generate_key()).appeal(case, "not mine to appeal")
    assert e.value.status in (401, 403)
    view = court["owner"].appeal(case, "We never agreed.", ["https://starfall.example/letter"])
    assert view["status"] == "appealed" and view["appeal"]["by"] == "owner" and store.stamp(sid)["status"] == "suspended"
    assert reg["http"].get(f"/v1/stamps/{sid}").json()["case"]["status"] == "under_appeal"
    with pytest.raises(RegistryError) as e:
        court["owner"].appeal(case, "Again.")
    assert e.value.status == 409
    with pytest.raises(RegistryError) as e:                                            # not the arbiter who decided
        court["a1"].arbiter_statement(case, "decide-appeal", status="rejected", reason="On reflection.")
    assert e.value.status == 409 and "another arbiter" in str(e.value.detail)
    res = court["a2"].arbiter_statement(case, "decide-appeal", status="rejected", reason="There was no agreement.")
    assert res["case"]["status"] == "rejected" and res["case"]["final"] and store.stamp(sid)["status"] == "active"
    assert "appeal_decision" in res["case"]
    with pytest.raises(RegistryError) as e:
        court["a2"].arbiter_statement(case, "decide", status="upheld", reason="Once more.")
    assert e.value.status == 409


def test_a_claimant_appeals_through_an_arbiter_within_the_window(court):
    reg, case, sid = court["reg"], court["case"], court["sid"]
    store = reg["store"]
    court["a1"].arbiter_statement(case, "decide", status="rejected", reason="No proof was shown.")
    res = court["a2"].arbiter_statement(case, "appeal", statement="Here is the proof.", evidence=["https://x.example"])
    assert res["case"]["appeal"]["by"] == "claimant" and "appeal_recorded" in res["case"]
    kinds = [a["kind"] for a in court["owner"].alerts()["alerts"]]
    assert "appealed" in kinds

    late = make_client(reg).dispute(sid, "Another", "another@example.org", "Mine too.")["id"]
    court["a1"].arbiter_statement(late, "decide", status="rejected", reason="No proof.")
    store.db.execute("UPDATE disputes SET resolved = resolved - ? WHERE id = ?", (31 * 86400, late))
    with pytest.raises(RegistryError) as e:
        court["owner"].appeal(late, "Too late?")
    assert e.value.status == 409 and "passed" in str(e.value.detail)
    assert reg["http"].get(f"/v1/disputes/{late}").json()["final"] is True
