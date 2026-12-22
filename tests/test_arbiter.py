# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Cases decided by arbiters who hold their own keys, and appeals. The registry holds only their public
keys, checks every statement, and shows each one with the case, so anyone can check who decided what."""

import json
import threading
import time

import pytest
from fastapi.testclient import TestClient

from conftest import FakeVerifier, make_client
from grantstamp import claims
from grantstamp.client import Client, RegistryError
from grantstamp.crypto import generate_key, jws_sign, jws_verify, jwk_to_public_key, public_jwk
from grantstamp.fingerprint import fingerprint

try:
    from grantstamp_server import admin
    from grantstamp_server import app as app_module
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
    # the operator's own commands follow the log, whatever their shell's settings say
    assert store.arbiters_logged() == reg["http"].get("/.well-known/grantstamp").json()["arbiters"]["keys"]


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


def malleate(token):
    """The same signature spelt another way: the last base64url character carries bits nobody reads."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    head, sig = token.rsplit(".", 1)
    return f"{head}.{sig[:-1]}{alphabet[alphabet.index(sig[-1]) ^ 1]}"


def test_a_statement_has_one_spelling_and_counts_once_across_a_second_notice(court):
    reg, case, sid = court["reg"], court["case"], court["sid"]
    a1 = court["keys"][0]

    def post(token):
        return reg["http"].post(f"/v1/disputes/{case}/arbiter", json={"statement": token})

    def notice(stage):
        return claims.sign_statement(a1, "http://testserver", case, sid, "notice", days=14,
                                     sent_to="sha256:" + "0" * 64, stage=stage)

    res = post(notice("open"))
    assert res.status_code == 200 and "legal@starfall.example" not in res.text          # no private contact
    court["owner"].respond(case, "It is ours.")
    second = notice("answered")
    assert post(second).status_code == 200                                 # a second notice, after an answer
    court["owner"].respond(case, "Still ours.")
    assert reg["store"].dispute(case)["status"] == "answered"              # the stage the second notice names
    assert post(second).status_code == 409                                 # used, however often the stage returns
    same = malleate(second)
    assert same != second and post(same).status_code == 403                # the same signature, spelt another way
    assert reg["store"].dispute(case)["status"] == "answered"
    bad_days = claims.sign_statement(a1, "http://testserver", case, sid, "notice", days=400,
                                     sent_to="sha256:" + "0" * 64, stage="answered")
    assert post(bad_days).status_code == 400
    assert not reg["store"].statement_used(                                # refused before it was counted as used
        "sha256:" + __import__("hashlib").sha256(bad_days.rsplit(".", 1)[0].encode()).hexdigest())


def test_the_owner_appeals_once_and_another_arbiter_decides_for_good(court, builds):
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


@pytest.mark.parametrize("how", ["here", "in another process"])
def test_an_appeal_won_during_a_search_does_not_let_a_newcomer_in(court, builds, monkeypatch, how):
    """A suspended stamp holds its content while its case can be appealed. The search for conflicts read the stamp, and
    then its case. An appeal won in between was seen by neither: the stamp was still suspended, and no case held it
    any more. Here a decision waits until the registration is done. One made by the operator's command, in another
    process, is seen in the stamp's status, read again after the case (0.7.8)."""
    reg, sid, case = court["reg"], court["sid"], court["case"]
    store, real, out = reg["store"], app_module.match, {}
    court["a1"].arbiter_statement(case, "decide", status="upheld", reason="Agreed.", without_notice=True)
    court["owner"].appeal(case, "It is ours.")

    def decide():
        out["case"] = court["a2"].arbiter_statement(case, "decide-appeal", status="rejected", reason="None shown.")

    def match(*a, **k):   # the search is on its way when the decision comes
        monkeypatch.setattr(app_module, "match", real)
        found = real(*a, **k)
        if how == "here":
            out["thread"] = threading.Thread(target=decide)
            out["thread"].start()
            time.sleep(0.3)
        else:
            admin.decide_appeal(store, case, "rejected", "None shown.", arbiters=0)
        return found

    monkeypatch.setattr(app_module, "match", match)
    other = make_client(reg, generate_key())
    other.create_owner("Someone Else", "someone@else.example", None)
    with pytest.raises(RegistryError) as e:
        other.register(fingerprint(builds["release"]), title="A copy", policy={"preset": "standard"})
    assert e.value.status == 409 and e.value.detail["existing"][0]["stamp"] == sid
    if how == "here":
        out["thread"].join(20)
        assert out["case"]["case"]["final"]
    assert store.stamp(sid)["status"] == "active"
    assert store.db.query("SELECT COUNT(*) AS n FROM stamps")[0]["n"] == 1


def test_only_the_side_that_lost_appeals_and_only_within_the_window(court):
    reg, case, sid = court["reg"], court["case"], court["sid"]
    store = reg["store"]
    court["a1"].arbiter_statement(case, "decide", status="rejected", reason="No proof was shown.")
    with pytest.raises(RegistryError) as e:              # the owner won: they cannot use up the claimant's appeal
        court["owner"].appeal(case, "Let me appeal first, so the claimant cannot.")
    assert e.value.status == 409 and "lost" in str(e.value.detail)
    res = court["a2"].arbiter_statement(case, "appeal", statement="Here is the proof.", evidence=["https://x.example"])
    assert res["case"]["appeal"]["by"] == "claimant" and res["case"]["appeal_recorded"].startswith("sha256:")
    assert "Here is the proof." not in json.dumps(reg["http"].get(f"/v1/disputes/{case}").json())
    kinds = [a["kind"] for a in court["owner"].alerts()["alerts"]]
    assert "appealed" in kinds

    late = make_client(reg).dispute(sid, "Another", "another@example.org", "Mine too.")["id"]
    court["a1"].arbiter_statement(late, "decide", status="upheld", reason="Both sides agree.", without_notice=True)
    assert store.stamp(sid)["status"] == "suspended"
    store.db.execute("UPDATE disputes SET resolved = resolved - ? WHERE id = ?", (31 * 86400, late))
    with pytest.raises(RegistryError) as e:
        court["owner"].appeal(late, "Too late?")
    assert e.value.status == 409 and "passed" in str(e.value.detail)
    assert reg["http"].get(f"/v1/disputes/{late}").json()["final"] is True


def test_every_case_that_suspended_a_stamp_keeps_it_held_and_suspended(court):
    reg, first, sid = court["reg"], court["case"], court["sid"]
    store = reg["store"]
    second = make_client(reg).dispute(sid, "Another", "another@example.org", "Mine too.")["id"]
    court["a1"].arbiter_statement(first, "decide", status="upheld", reason="Agreed.", without_notice=True)
    court["a1"].arbiter_statement(second, "decide", status="upheld", reason="Agreed too.", without_notice=True)
    court["owner"].appeal(first, "We never agreed.")
    store.db.execute("UPDATE disputes SET resolved = resolved + 5 WHERE id = ?", (second,))   # the newer decision
    court["owner"].appeal(second, "Nor here.")
    court["a2"].arbiter_statement(second, "decide-appeal", status="upheld", reason="It stands.")   # final
    assert store.holding_case(sid, 30)["id"] == first              # the first case's appeal still holds the stamp
    res = court["a2"].arbiter_statement(first, "decide-appeal", status="rejected", reason="There was no agreement.")
    assert store.stamp(sid)["status"] == "suspended"               # the second case still suspends it
    assert "stays suspended" in res["note"]                        # and the arbiter is told


def test_a_late_answer_that_wins_restores_the_stamp_while_the_lapse_holds_it(court):
    reg, case, sid = court["reg"], court["case"], court["sid"]
    store = reg["store"]
    court["a1"].arbiter_statement(case, "notice", days=14, sent_to="sha256:" + "0" * 64)
    store.db.execute("UPDATE disputes SET respond_by = 1 WHERE id = ?", (case,))
    reg["app"].state.sweep()
    assert store.dispute(case)["status"] == "lapsed" and store.stamp(sid)["status"] == "suspended"
    court["a1"].arbiter_statement(case, "decide", status="rejected", reason="The owner answered late, with proof.")
    assert store.stamp(sid)["status"] == "active"


def test_an_answer_that_comes_after_the_decision_changes_nothing(court, monkeypatch):
    """The owner's answer finds the notice open, and the case is decided before the answer is written. It then said
    "answered" over the decision: the stamp stayed suspended with no case that held it, and nothing to appeal."""
    case, sid, store = court["case"], court["sid"], court["reg"]["store"]
    court["a1"].arbiter_statement(case, "notice", days=14, sent_to="sha256:" + "0" * 64)
    real = store.stamp

    def decided_first(x):   # the answer has read the case when it asks whose stamp it is about
        monkeypatch.setattr(store, "stamp", real)
        admin.resolve_dispute(store, case, "upheld", "The owner agreed.", without_notice=True)
        return real(x)

    monkeypatch.setattr(store, "stamp", decided_first)
    with pytest.raises(RegistryError) as e:
        court["owner"].respond(case, "It is ours: we wrote it.")
    assert e.value.status == 409 and "no open notice" in str(e.value.detail)
    assert store.dispute(case)["status"] == "upheld" and store.dispute(case)["response"] is None
    assert store.stamp(sid)["status"] == "suspended"
    assert court["owner"].appeal(case, "We wrote it, and here is how.")["status"] == "appealed"


def test_a_notice_answered_a_moment_before_the_sweep_does_not_lapse(court, monkeypatch):
    case, sid, store = court["case"], court["sid"], court["reg"]["store"]
    court["a1"].arbiter_statement(case, "notice", days=14, sent_to="sha256:" + "0" * 64)
    store.db.execute("UPDATE disputes SET respond_by = 1 WHERE id = ?", (case,))
    real = store._without_claimant

    def answered(rows):   # the sweep has read which notices are overdue
        store.record_response(case, "It is ours: we wrote it.", [])
        return real(rows)

    with monkeypatch.context() as m:
        m.setattr(store, "_without_claimant", answered)
        assert store.lapse_overdue_notices() == []
    assert store.dispute(case)["status"] == "answered" and store.stamp(sid)["status"] == "active"


def lapse(court):
    reg, case, sid = court["reg"], court["case"], court["sid"]
    store = reg["store"]
    court["a1"].arbiter_statement(case, "notice", days=14, sent_to="sha256:" + "0" * 64)
    store.db.execute("UPDATE disputes SET respond_by = 1 WHERE id = ?", (case,))
    reg["app"].state.sweep()
    assert store.dispute(case)["status"] == "lapsed" and store.stamp(sid)["status"] == "suspended"
    return reg, case, sid, store


def test_a_case_restores_only_a_stamp_a_case_suspended(court):
    reg, case, sid, store = lapse(court)
    court["owner"].withdraw(sid)                                   # the owner gives the stamp up, signed
    court["a1"].arbiter_statement(case, "decide", status="rejected", reason="Late answer, with proof.")
    assert store.stamp(sid)["status"] == "withdrawn"               # a decision does not bring it back
    assert not court["owner"].audit([sid], witness=None, check_dns=False)["stamps"][0]["problems"]


def test_the_operator_suspension_stands_whatever_a_case_decides(court):
    reg, case, sid, store = lapse(court)
    admin.set_stamp_status(store, sid, "suspended")                # the operator suspends it, for another reason
    court["a1"].arbiter_statement(case, "decide", status="rejected", reason="Late answer, with proof.")
    assert store.stamp(sid)["status"] == "suspended"


def test_a_lapsed_case_the_claimant_withdraws_restores_the_stamp(court, builds):
    reg, case, sid, store = lapse(court)
    court["a1"].arbiter_statement(case, "decide", status="withdrawn", reason="The claimant withdrew.")
    assert store.stamp(sid)["status"] == "active"                  # nothing stands against it now
    other = make_client(reg, generate_key())
    other.create_owner("Copycat", "copy@example.org", None)
    with pytest.raises(RegistryError) as e:                        # and the content is still the owner's
        other.register(fingerprint(builds["release"]), title="Courier", policy={"preset": "standard"})
    assert e.value.status == 409


def test_a_statement_is_used_only_if_it_took_effect(court, monkeypatch):
    reg, case, sid = court["reg"], court["case"], court["sid"]
    store = reg["store"]
    token = claims.sign_statement(court["keys"][0], "http://testserver", case, sid, "notice", days=14,
                                  sent_to="sha256:" + "0" * 64, stage="open")

    def broken(*args, **kw):
        raise RuntimeError("the database went away half way")

    monkeypatch.setattr(store, "create_alert", broken)             # fails after the notice was written
    with pytest.raises(RuntimeError):
        reg["http"].post(f"/v1/disputes/{case}/arbiter", json={"statement": token})
    assert store.dispute(case)["status"] == "open"                 # nothing of it was kept
    monkeypatch.undo()
    assert reg["http"].post(f"/v1/disputes/{case}/arbiter", json={"statement": token}).status_code == 200
    assert reg["http"].post(f"/v1/disputes/{case}/arbiter", json={"statement": token}).status_code == 409


def test_the_operator_needs_a_signed_statement_once_any_list_of_arbiters_was_logged(tmp_path):
    keys = json.dumps([public_jwk(generate_key())])
    s = Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True,
                 require_identity=False, arbiter_keys=keys)
    store = create_app(s, verifier=FakeVerifier()).state.store
    assert store.arbiters_required()
    # as an older release logged it: the entry, without its contents
    store.db.execute("DELETE FROM log_openings WHERE seq IN (SELECT seq FROM log WHERE kind = 'registry.arbiters')")
    assert store.arbiters_required()                               # unknown contents: fail closed
    store = create_app(s, verifier=FakeVerifier()).state.store     # the upgraded server starts
    assert store.arbiters_logged() and store.arbiters_required()   # and logs the list again, with its contents
    store = create_app(Settings(db_url=s.db_url, public_url=s.public_url, dev=True, require_identity=False),
                       verifier=FakeVerifier()).state.store       # the operator removes them: logged, for all to see
    assert not store.arbiters_required()


def test_a_stamp_suspended_before_the_upgrade_is_restored_when_its_owner_wins(court):
    reg, case, sid, store = lapse(court)
    store.db.execute("UPDATE stamps SET status_cause = NULL WHERE id = ?", (sid,))   # as 0.5 left it: no cause,
    store.db.execute("DELETE FROM meta WHERE k = 'status_causes_inferred'")           # and 0.6 never ran on it
    store = create_app(reg["settings"], verifier=FakeVerifier()).state.store         # the upgraded server starts
    assert json.loads(store.stamp(sid)["status_cause"]) == {"case": case, "inferred": True}
    admin.resolve_dispute(store, case, "rejected", "The owner answered late, with proof.")
    assert store.stamp(sid)["status"] == "active"


def test_the_arbiter_hears_when_a_won_case_leaves_the_stamp_suspended(court):
    reg, case, sid, store = lapse(court)
    admin.set_stamp_status(store, sid, "suspended")                # the operator suspends it, for another reason
    res = court["a1"].arbiter_statement(case, "decide", status="rejected", reason="Late answer, with proof.")
    assert store.stamp(sid)["status"] == "suspended" and "stays suspended" in res["note"]


@pytest.mark.parametrize("how", ["suspend", "purge"])
def test_a_suspension_by_the_operator_is_never_taken_for_a_case_after_a_restart(court, how):
    reg, case, sid, store = lapse(court)                           # suspended because the case lapsed
    if how == "suspend":
        admin.set_stamp_status(store, sid, "suspended")            # then the operator suspends it, for another reason
    else:
        admin.purge_stamp(store, sid, "junk")
    store = create_app(reg["settings"], verifier=FakeVerifier()).state.store   # a later restart or deploy
    assert json.loads(store.stamp(sid)["status_cause"])["by"] == "operator"
    admin.resolve_dispute(store, case, "rejected", "Late answer, with proof.")
    assert store.stamp(sid)["status"] == "suspended"


def test_older_suspensions_are_named_once_at_the_upgrade_and_never_again(court):
    reg, case, sid, store = lapse(court)
    store.db.execute("UPDATE stamps SET status_cause = NULL WHERE id = ?", (sid,))
    store = create_app(reg["settings"], verifier=FakeVerifier()).state.store   # a restart, long after the upgrade
    assert store.stamp(sid)["status_cause"] is None                              # nothing is guessed a second time
