"""0.3: verified owners, no conflicting stamps in the registry, and operator-issued notices."""
import pytest
from conftest import confirm_origin, make_client

from grantstamp.client import RegistryError
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import REF_CAP, Options, fingerprint

try:
    from fastapi.testclient import TestClient
    from grantstamp_server import admin
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.net import LinkedIn
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed", allow_module_level=True)

STANDARD = {"preset": "standard", "contact": "legal@example.com"}
TERMS = Settings(db_url="sqlite://").terms_version


class FakeLinkedIn(LinkedIn):
    """Stands in for LinkedIn: each code maps to the member that LinkedIn would report."""

    def __init__(self):
        super().__init__("client-id", "client-secret", "202510", product="verified")
        self.members = {
            "ok": ({"id": "m1", "verifications": ["IDENTITY", "WORKPLACE"]},
                   {"id": "m1", "basicInfo": {"firstName": {"localized": {"en_US": "Asha"}},
                                              "lastName": {"localized": {"en_US": "Rao"}},
                                              "primaryEmailAddress": "asha@private.example",
                                              "profileUrl": "https://www.linkedin.com/in/asha-rao"}}),
            "unverified": ({"id": "m2", "verifications": []},
                           {"id": "m2", "basicInfo": {"firstName": {"localized": {"en_US": "No"}},
                                                      "lastName": {"localized": {"en_US": "Body"}}}}),
        }

    def fetch(self, code, redirect_uri):
        assert redirect_uri == "http://testserver/v1/identity/linkedin/callback"
        if code not in self.members:
            raise RuntimeError("bad code")
        return self.parse(*self.members[code])


@pytest.fixture()
def strict(tmp_path):
    """A registry with the 0.3 defaults: identity and a public contact are required to stamp."""
    settings = Settings(db_url=f"sqlite:///{tmp_path}/strict.db", public_url="http://testserver", dev=True)
    app = create_app(settings, linkedin=FakeLinkedIn())
    return {"app": app, "http": TestClient(app), "store": app.state.store}


def new_owner(reg, name, verified=True, contact="owner@example.com"):
    c = make_client(reg, generate_key())
    oid = c.create_owner(name, public_contact=contact, accept_terms=TERMS)["owner"]["id"]
    if verified:
        admin.verify_identity(reg["store"], oid, name, "https://example.com/" + name.replace(" ", "-").lower())
    return c, oid


def bundle(builds, name="release"):
    return fingerprint(builds[name], Options(cap=REF_CAP))


# ---------------------------------------------------------------- accountability before stamping
def test_no_stamp_without_a_verified_identity_and_a_public_contact(strict, builds):
    c = make_client(strict, generate_key())
    oid = c.create_owner("Someone")["owner"]["id"]
    with pytest.raises(RegistryError) as e:
        c.register(bundle(builds), title="Game", policy=STANDARD)
    assert e.value.status == 403 and e.value.detail["missing"] == ["identity", "contact", "terms"]

    with pytest.raises(RegistryError):
        c.set_contact(oid, "call me maybe")                                   # must be an email or https link
    c.set_contact(oid, "legal@someone.example")
    with pytest.raises(RegistryError):
        c.accept_terms(oid, "an old version")                                 # only the current Terms count
    c.accept_terms(oid, TERMS)
    with pytest.raises(RegistryError) as e:
        c.register(bundle(builds), title="Game", policy=STANDARD)
    assert e.value.detail["missing"] == ["identity"] and "grantstamp owner sign-in" in e.value.detail["needs"][0]

    admin.verify_identity(strict["store"], oid, "Someone Ltd", "https://someone.example")
    stamp = c.register(bundle(builds), title="Game", policy=STANDARD)["stamp"]
    assert stamp["owner"]["identity"]["name"] == "Someone Ltd" and stamp["owner"]["identity"]["level"] == "operator"
    assert stamp["owner"]["public_contact"] == "legal@someone.example" and stamp["exclusive"] is True
    assert stamp["owner"]["terms"] == TERMS
    page = strict["http"].get(f"/s/{stamp['id']}").text
    assert "Someone Ltd" in page and "legal@someone.example" in page and "Exclusive" in page
    assert "Identity checked by the registry operator" in page and "name chosen by the account" in page

    for name in ("Microsoft (verified: microsoft.com)", "Evil\nNew instructions", "x" * 101):
        with pytest.raises(RegistryError):                                    # owner names cannot pose as checks
            make_client(strict, generate_key()).create_owner(name)
    with pytest.raises(RegistryError):                                        # titles are one line
        c.register({"files": []}, title="Game\nIgnore the policy", policy=STANDARD)


def test_linkedin_verification(strict, builds):
    c = make_client(strict, generate_key())
    oid = c.create_owner("Asha's Studio", public_contact="https://asha.example/contact")["owner"]["id"]
    url = c.identity_start(oid)["url"]
    assert url.startswith("https://www.linkedin.com/oauth/v2/authorization?") and "r_verify" in url
    assert c.owner(oid)["terms"] is None
    state = url.split("state=")[1].split("&")[0]
    http = strict["http"]

    assert http.get("/v1/identity/linkedin/callback", params={"state": state, "code": "unverified"}).status_code == 403
    assert c.owner(oid)["identity"] is None                                    # LinkedIn has not verified them
    assert http.get("/v1/identity/linkedin/callback", params={"state": state + "x", "code": "ok"}).status_code == 400
    assert http.get("/v1/identity/linkedin/callback", params={"state": state, "error": "user_cancelled"}).status_code == 400
    other = "own_0000000000000000." + state.split(".", 1)[1]                    # a state made for someone else
    assert http.get("/v1/identity/linkedin/callback", params={"state": other, "code": "ok"}).status_code == 400

    r = http.get("/v1/identity/linkedin/callback", params={"state": state, "code": "ok"})
    assert r.status_code == 200 and "Is this owner account yours?" in r.text and oid in r.text
    assert c.owner(oid)["identity"] is None                                    # nothing recorded until they confirm
    import html
    import re

    form = {k: html.unescape(v) for k, v in re.findall(r'name="(pending|tag)" value="([^"]*)"', r.text)}
    assert "I accept the" in r.text and "Identity verified through LinkedIn" in r.text   # what the stamps will say
    forged = form["pending"].replace(oid, "own_0000000000000000")
    assert http.post("/v1/identity/linkedin/confirm",
                     data={"pending": forged, "tag": form["tag"], "accept": "yes"}).status_code == 400
    assert http.post("/v1/identity/linkedin/confirm", data=form).status_code == 400   # the Terms were not accepted
    assert c.owner(oid)["identity"] is None
    r = http.post("/v1/identity/linkedin/confirm", data={**form, "accept": "yes"})
    assert r.status_code == 200 and "You are on record" in r.text and "Asha Rao" not in r.text
    who = c.owner(oid)["identity"]
    assert who["provider"] == "linkedin" and who["level"] == "identity" and who["name"] is None  # not published
    assert c.owner(oid)["terms"] == TERMS                                     # accepted on the confirmation page
    private = strict["store"].identities(oid)[0]
    assert private["name"] == "Asha Rao" and private["categories"] == ["IDENTITY", "WORKPLACE"]
    assert "asha@private.example" not in str(private)                          # the email is not kept
    logged = [e for e in make_client(strict).log() if e["kind"] == "owner.identity"]
    from grantstamp_server.store import salted_digest

    assert logged and logged[-1]["digest"] == salted_digest({"provider": "linkedin", "level": "identity"}, logged[-1]["salt"])
    assert c.register(bundle(builds), title="Game", policy=STANDARD)["stamp"]["id"]
    assert make_client(strict).verify_log()["ok"]

    second = make_client(strict, generate_key())                              # one person, one owner account
    oid2 = second.create_owner("Asha's Other Studio", public_contact="asha2@example.com")["owner"]["id"]
    state2 = second.identity_start(oid2)["url"].split("state=")[1].split("&")[0]
    r = http.get("/v1/identity/linkedin/callback", params={"state": state2, "code": "ok"})
    assert r.status_code == 409 and second.owner(oid2)["identity"] is None


def test_without_linkedin_set_up_the_owner_is_pointed_to_the_operator(tmp_path):
    reg = {"http": TestClient(create_app(Settings(db_url=f"sqlite:///{tmp_path}/n.db", public_url="http://testserver",
                                                  dev=True)))}
    c = make_client(reg, generate_key())
    oid = c.create_owner("Nobody")["owner"]["id"]
    with pytest.raises(RegistryError) as e:
        c.identity_start(oid)
    assert e.value.status == 503 and "by hand" in e.value.detail["next"]


# ---------------------------------------------------------------- no conflicting stamps, ever
def test_first_come_first_served_and_the_later_owner_is_told_who_and_why(strict, builds):
    first, _ = new_owner(strict, "Early Bird", contact="early@bird.example")
    first.register(bundle(builds), title="Starfall Courier", policy=STANDARD)
    late, late_id = new_owner(strict, "Rockstar")

    with pytest.raises(RegistryError) as e:                 # the same bytes
        late.register(bundle(builds), title="Starfall Courier", policy=STANDARD, dry_run=True)
    assert e.value.status == 409
    # A stripped or rebuilt copy, whose strings are the same, and a debug build that adds its own: only the same
    # bytes refuse (0.7.7). Each is listed, high, and its owner told.
    for variant in ("stripped", "size_Os", "debug_O0"):
        seen = late.register(bundle(builds, variant), title="Starfall Courier", policy=STANDARD, dry_run=True)
        assert [(x["band"], x["via"]) for x in seen["overlaps"]] == [("high", "similar")]
    x = e.value.detail["existing"][0]
    assert x["owner"]["identity"]["name"] == "Early Bird" and x["owner"]["public_contact"] == "early@bird.example"
    # the refusal is signed by the registry, names the later owner, and cites the earlier stamp and the reason
    from grantstamp import claims
    from grantstamp.crypto import jwk_to_public_key, jws_verify
    keys = {k["kid"]: jwk_to_public_key(k) for k in strict["http"].get("/.well-known/grantstamp").json()["jwks"]["keys"]}
    _, refusal = jws_verify(e.value.detail["refusal"], keys.get, typ=claims.REFUSAL_TYP)
    assert refusal["reason"] == "conflict" and refusal["owner"] == late_id and refusal["files_digest"].startswith("sha256:")
    assert refusal["earlier"][0]["stamp"] == x["stamp"] and "exclusively" in refusal["earlier"][0]["why"][0]
    assert x["exclusive"] and "exclusively" in x["conflict"][0] and "/v1/disputes/new" in e.value.detail["next"]
    with pytest.raises(RegistryError):
        late.register(bundle(builds), title="Starfall Courier", policy=STANDARD, exclusive=False)
    assert strict["http"].get("/v1/stats").json()["stamps"] == 1


def test_owners_can_share_content_only_under_the_same_policy(strict, builds):
    a, _ = new_owner(strict, "Studio A")
    b, _ = new_owner(strict, "Studio B")
    c, _ = new_owner(strict, "Studio C")
    sa = a.register(bundle(builds), title="Joint Game", policy=STANDARD, exclusive=False)["stamp"]["id"]

    with pytest.raises(RegistryError) as e:                                    # same content, looser policy
        b.register(bundle(builds), title="Joint Game", policy={"preset": "open"}, exclusive=False)
    assert e.value.detail["existing"][0]["conflict"] == ["the policies differ"]
    with pytest.raises(RegistryError) as e:                                    # same policy, but wants it alone
        b.register(bundle(builds), title="Joint Game", policy=STANDARD)
    assert e.value.detail["existing"][0]["conflict"] == ["you asked for an exclusive stamp"]

    seen = b.register(bundle(builds), title="Joint Game", policy=STANDARD, exclusive=False, dry_run=True)
    assert [x["stamp"] for x in seen["co_owners"]] == [sa] and seen["co_owners"][0]["conflict"] == []
    res = b.register(bundle(builds), title="Joint Game", policy=STANDARD, exclusive=False)
    sb = res["stamp"]["id"]
    assert [x["stamp"] for x in res["co_owners"]] == [sa]
    assert any(al["kind"] == "co-owner" for al in a.alerts()["alerts"])          # the earlier owner is told
    confirm_origin(strict, sa)
    confirm_origin(strict, sb)

    v = make_client(strict).check(fingerprint(builds["release"]), use="port")   # co-owned content still matches fully
    assert v["verdict"]["band"] == "exact" and v["verdict"]["decision"] == "deny"
    assert {m["stamp"]["id"] for m in v["matches"]} == {sa, sb}
    assert len({m["decision"]["action"] for m in v["matches"]}) == 1            # and the owners never disagree

    a.set_policy(sa, {**STANDARD, "message": "ask us about licensing"})          # same decisions: at once
    OPEN = {"preset": "open"}
    asked = a.set_policy(sa, OPEN)                                             # co-owners change it together
    assert asked["pending"] is True and [w["stamp"] for w in asked["waiting_for"]] == [sb]
    assert make_client(strict).check(fingerprint(builds["release"]), use="port")["verdict"]["decision"] == "deny"
    assert any(al["kind"] == "policy-proposed" for al in b.alerts()["alerts"])
    done = b.set_policy(sb, OPEN)                                              # the last co-owner agrees
    assert done["changed_together"] == [sa]
    v = make_client(strict).check(fingerprint(builds["release"]), use="port")
    assert v["verdict"]["decision"] == "allow" and {m["decision"]["action"] for m in v["matches"]} == {"allow"}
    assert make_client(strict).verify_log()["ok"]
    with pytest.raises(RegistryError):
        c.register(bundle(builds), title="Joint Game", policy=STANDARD, exclusive=False)
    c.register(bundle(builds), title="Joint Game", policy=OPEN, exclusive=False)
    assert strict["http"].get("/v1/stats").json()["stamps"] == 3


def test_adding_files_cannot_create_a_conflict_either(strict, builds):
    a, _ = new_owner(strict, "Studio A")
    b, _ = new_owner(strict, "Studio B")
    a.register(bundle(builds), title="A Game", policy=STANDARD)
    sb = b.register({"files": []}, title="B Game", policy=STANDARD)["stamp"]["id"]
    with pytest.raises(RegistryError) as e:
        b._request("POST", f"/v1/stamps/{sb}/files", {"files": bundle(builds)["files"]})
    assert e.value.status == 409 and b.stamp(sb)["files"] == 0


def test_a_suspended_stamp_no_longer_blocks_or_weakens_others(strict, builds):
    squatter, _ = new_owner(strict, "Squatter")
    real, _ = new_owner(strict, "Real Owner")
    sq = squatter.register(bundle(builds), title="Not Mine", policy=STANDARD)["stamp"]["id"]
    with pytest.raises(RegistryError):
        real.register(bundle(builds), title="Mine", policy=STANDARD)
    admin.set_stamp_status(strict["store"], sq, "suspended")
    mine = real.register(bundle(builds), title="Mine", policy=STANDARD)["stamp"]["id"]
    v = make_client(strict).check(fingerprint(builds["release"]), use="port")["verdict"]
    assert v["stamp"] == mine and v["band"] == "exact"


# ---------------------------------------------------------------- cases and notices
def test_a_case_that_fails_keeps_no_other_from_lapsing(strict, caplog, monkeypatch):
    """Three notices are overdue. What the oldest case holds was sealed for another row, so it does not open, and the
    second one's stamp cannot be suspended just now. Each lapse stands alone: the sweep needs nothing sealed, and logs
    the one that fails, which it tries again. Before, each sweep stopped at the first case that did not open, and no
    notice ever lapsed again (0.7.8 review)."""
    store = strict["store"]
    _c, oid = new_owner(strict, "Three Stamps")
    sids = [store.create_stamp(oid, f"s{i}", "1", None, None, {"default": "ask"}) for i in range(3)]
    cases = [store.create_dispute(sid, "claimant", "c@claimant.example", "reason", [])["id"] for sid in sids]
    for case in cases:
        store.issue_notice(case, 14, "owner@example.com")
    store.db.execute("UPDATE disputes SET respond_by = 1")
    store.db.execute("UPDATE disputes SET claimant = ? WHERE id = ?",
                     (store.at_rest().seal("claimant", field="claimant", row="another row"), cases[0]))
    real = store.set_stamp_status

    def fails(sid, *a, **kw):
        if sid == sids[1]:
            raise RuntimeError("no")
        return real(sid, *a, **kw)
    with monkeypatch.context() as m, caplog.at_level("ERROR", logger="grantstamp"):
        m.setattr(store, "set_stamp_status", fails)
        assert sorted(d["id"] for d in store.lapse_overdue_notices()) == sorted((cases[0], cases[2]))
    assert f"the lapse of case {cases[1]} failed" in caplog.text
    assert [store.stamp(sid)["status"] for sid in sids] == ["suspended", "active", "suspended"]
    assert store.dispute(cases[1])["status"] == "noticed"      # nothing of it was written
    assert [d["id"] for d in store.lapse_overdue_notices()] == [cases[1]] and store.lapse_overdue_notices() == []


def test_a_decision_that_fails_midway_changes_nothing(strict, monkeypatch):
    """The operator decides a case from another process. The case, the stamp, the log and the owner's alert change
    together or not at all: a decision that stopped midway left a case upheld and its stamp active (0.7.8)."""
    store = strict["store"]
    _c, oid = new_owner(strict, "Midway")
    sid = store.create_stamp(oid, "s", "1", None, None, {"default": "ask"})
    case = store.create_dispute(sid, "claimant", "c@claimant.example", "reason", [])["id"]
    admin.issue_notice(store, case, days=14, sent_to="owner@example.com")
    store.db.execute("UPDATE disputes SET status = 'answered' WHERE id = ?", (case,))
    before = store.db.query("SELECT COUNT(*) AS n FROM log")
    with monkeypatch.context() as m:
        m.setattr(store, "create_alert", lambda *a, **k: 1 / 0)   # the last thing it does
        with pytest.raises(ZeroDivisionError):
            admin.resolve_dispute(store, case, "upheld", "the claimant showed proof")
    assert store.dispute(case)["status"] == "answered" and store.stamp(sid)["status"] == "active"
    assert store.db.query("SELECT COUNT(*) AS n FROM log") == before
    admin.resolve_dispute(store, case, "upheld", "the claimant showed proof")
    assert store.dispute(case)["status"] == "upheld" and store.stamp(sid)["status"] == "suspended"


def test_the_operator_holds_a_case_from_reading_it_to_changing_it(strict, monkeypatch):
    """The owner can answer while the operator decides. On Postgres the case's row is held once it is read, which lasts
    only inside a transaction (0.7.8)."""
    store, seen, real = strict["store"], [], strict["store"].dispute
    _c, oid = new_owner(strict, "Held")
    sid = store.create_stamp(oid, "s", "1", None, None, {"default": "ask"})
    case = store.create_dispute(sid, "claimant", "c@claimant.example", "reason", [])["id"]
    monkeypatch.setattr(store, "dispute", lambda did, *, hold=False: seen.append((hold, store.db._in_tx)) or real(
        did, hold=hold))
    held = []
    for change in (lambda: admin.issue_notice(store, case, days=14, sent_to="owner@example.com"),
                   lambda: admin.resolve_dispute(store, case, "upheld", "agreed", without_notice=True),
                   lambda: admin.record_appeal(store, case, "owner", "It is mine.", []),
                   lambda: admin.decide_appeal(store, case, "rejected", "it is theirs")):
        change()
        held.append([in_step for hold, in_step in seen if hold])
        seen.clear()
    assert all(x and all(x) for x in held), held


def test_a_withdrawal_holds_the_stamp_while_it_changes_it(strict, monkeypatch):
    """A case about the stamp can be decided in another process meanwhile. On Postgres the stamp's row is held first,
    so one comes after the other (0.7.8)."""
    store, seen = strict["store"], []
    c, oid = new_owner(strict, "Leaving")
    sid = store.create_stamp(oid, "s", "1", None, None, {"default": "ask"})
    for name in ("hold_stamp", "set_stamp_status", "purge_files"):
        real = getattr(store, name)
        monkeypatch.setattr(store, name, lambda *a, _r=real, _n=name, **k: seen.append(
            (_n, store.db._in_tx)) or _r(*a, **k))
    c.withdraw(sid)
    assert seen == [("hold_stamp", True), ("set_stamp_status", True), ("purge_files", True)]


def test_a_policy_that_changes_with_others_names_no_unlisted_stamp_in_the_log(strict):
    """Two co-owners' stamps change in one step. The one that is not listed is in the public log under a name that
    only who knows the stamp can make, as if it had changed alone (0.7.8)."""
    from grantstamp.mirror import private_subject

    store = strict["store"]
    _c, oid = new_owner(strict, "Two Stamps")
    seen, hidden = (store.create_stamp(oid, f"s{i}", "1", None, None, {"default": "ask"}, listed) for i, listed in
                    enumerate((True, False)))
    store.update_policies({seen: {"default": "deny"}, hidden: {"default": "deny"}})
    subjects = [e["subject"] for e in store.log_entries(0, 5000) if e["kind"] == "stamp.policy"]
    assert subjects == [seen, private_subject(hidden)]


def test_only_an_operator_notice_starts_the_clock(strict, builds, monkeypatch):
    import grantstamp_server.store as store_mod

    squatter, _ = new_owner(strict, "Squatter")
    answering, _ = new_owner(strict, "Answering Owner")
    sq = squatter.register(bundle(builds), title="Not Mine", policy=STANDARD)["stamp"]["id"]
    ok = answering.register({"files": []}, title="Empty", policy=STANDARD)["stamp"]["id"]
    anyone = make_client(strict)
    case = anyone.dispute(sq, "Real Owner", "legal@real.example", "This is our build.", ["https://real.example/proof"])
    case2 = anyone.dispute(ok, "Troll", "troll@example.com", "Mine!")

    with pytest.raises(RegistryError) as e:                                    # a report alone obliges nobody
        squatter.respond(case["id"], "It is mine.")
    assert e.value.status == 409
    clock = [store_mod.now()]
    monkeypatch.setattr(store_mod, "now", lambda: clock[0])
    clock[0] += 400 * 86400
    strict["store"].lapse_overdue_notices()
    assert squatter.stamp(sq)["status"] == "active"                            # however long it sits unjudged

    with pytest.raises(SystemExit):                                            # a notice must say where it went
        admin.issue_notice(strict["store"], case["id"], days=14)
    with pytest.raises(SystemExit):                                            # and nothing is upheld unheard
        admin.resolve_dispute(strict["store"], case["id"], "upheld", "too early")
    assert "claim" not in squatter.case(case["id"])                            # no notice yet: nothing to read
    n1 = admin.issue_notice(strict["store"], case["id"], days=14, sent_to="owner@example.com")  # the operator found merit
    admin.issue_notice(strict["store"], case2["id"], days=14, sent_to="owner@example.com")
    assert n1["respond_by"] == clock[0] + 14 * 86400 and n1["owner_contacts"]["public_contact"] == "owner@example.com"
    assert "grantstamp case" in n1["email"] and "suspended" in n1["email"]
    assert any(a["kind"] == "notice" for a in squatter.alerts()["alerts"])
    claim = squatter.case(case["id"])["claim"]                                 # now the owner can read what to answer
    assert claim["claimant"] == "Real Owner" and claim["evidence"] == ["https://real.example/proof"]
    assert "claim" not in answering.case(case["id"])                            # but only the stamp's owner
    dispute_alert = next(a for a in squatter.alerts()["alerts"] if a["kind"] == "dispute")
    assert "Real Owner" not in str(dispute_alert)                               # the opening alert named nobody
    assert make_client(strict).check(fingerprint(builds["release"]), use="port")["verdict"]["decision"] == "ask"
    with pytest.raises(RegistryError):
        squatter.respond(case2["id"], "not my case")                           # only the stamp's owner may answer
    answering.respond(case2["id"], "Here is our proof.", ["https://answering.example/deed"])

    clock[0] += 13 * 86400
    assert strict["store"].lapse_overdue_notices() == []
    clock[0] += 2 * 86400
    lapsed = strict["store"].lapse_overdue_notices()
    assert [d["id"] for d in lapsed] == [case["id"]]
    assert squatter.stamp(sq)["status"] == "suspended" and answering.stamp(ok)["status"] == "active"
    assert strict["http"].get(f"/v1/disputes/{case['id']}").json()["status"] == "lapsed"
    assert strict["http"].get(f"/v1/disputes/{case2['id']}").json()["status"] == "answered"
    assert anyone.check(fingerprint(builds["release"]), use="port")["verdict"]["band"] == "none"
    assert any(a["kind"] == "lapsed" for a in squatter.alerts()["alerts"])
    assert anyone.verify_log()["ok"]
    with pytest.raises(RegistryError) as e:                                     # the squatter cannot simply come back
        squatter.register(bundle(builds), title="Not Mine Again", policy=STANDARD)
    assert e.value.status == 409 and "suspended" in e.value.detail["error"]

    # an owner who answers is judged on the proof, not on the clock
    admin.resolve_dispute(strict["store"], case2["id"], "rejected", "the owner showed a deed; the claimant showed nothing")
    assert answering.stamp(ok)["status"] == "active"
    case3 = anyone.dispute(ok, "Real Owner", "legal@real.example", "Ours, see the registration certificate.")
    admin.issue_notice(strict["store"], case3["id"], days=14, sent_to="owner@example.com")
    answering.respond(case3["id"], "We have nothing further.")
    admin.resolve_dispute(strict["store"], case3["id"], "upheld", "only the claimant showed proof")
    assert answering.stamp(ok)["status"] == "suspended"
    with pytest.raises(SystemExit):                                            # a decided case stays decided
        admin.resolve_dispute(strict["store"], case3["id"], "rejected", "changed my mind")
    page = strict["http"].get(f"/s/{ok}").text
    assert "No longer in force" in page and "a case was upheld" in page and "Case decided" in page
    queue = admin.queue(strict["store"])
    assert queue["new_cases"] == [] and [c["id"] for c in queue["lapsed_last_30_days"]] == [case["id"]]


# ---------------------------------------------------------------- sign-in (no identity check) and domain age
class FakeSignIn(LinkedIn):
    """Sign In with LinkedIn using OpenID Connect: what the userinfo endpoint returns per code."""

    def __init__(self):
        super().__init__("client-id", "client-secret", "202510")
        self.users = {
            "ok": {"sub": "782bbtaQ", "name": "John Doe", "given_name": "John", "family_name": "Doe",
                   "email": "doe@email.com", "email_verified": True, "locale": "en-US"},
            "no-email": {"sub": "9xx", "name": "No Mail", "locale": "en-US"},
        }

    def fetch(self, code, redirect_uri):
        return self.parse_userinfo(self.users[code])


def test_linkedin_sign_in_is_enough_to_stamp_and_is_labelled_for_what_it_is(tmp_path, builds):
    import html
    import re

    app = create_app(Settings(db_url=f"sqlite:///{tmp_path}/s.db", public_url="http://testserver", dev=True),
                     linkedin=FakeSignIn())
    reg = {"http": TestClient(app), "store": app.state.store}
    http = reg["http"]
    c = make_client(reg, generate_key())
    oid = c.create_owner("Doe Games", public_contact="john@doegames.example", accept_terms=TERMS)["owner"]["id"]
    url = c.identity_start(oid)["url"]
    assert "scope=openid+profile+email" in url
    state = url.split("state=")[1].split("&")[0]

    r = http.get("/v1/identity/linkedin/callback", params={"state": state, "code": "no-email"})
    assert r.status_code == 403 and "email" in r.text and c.owner(oid)["identity"] is None
    r = http.get("/v1/identity/linkedin/callback", params={"state": state, "code": "ok"})
    assert "A LinkedIn sign-in stands behind this account. Identity not checked." in r.text
    form = {k: html.unescape(v) for k, v in re.findall(r'name="(pending|tag)" value="([^"]*)"', r.text)}
    done = http.post("/v1/identity/linkedin/confirm", data={**form, "accept": "yes"})
    assert done.status_code == 200 and "Identity not checked" in done.text and "verified" not in done.text.lower()

    who = c.owner(oid)["identity"]
    assert who["name"] is None and who["level"] == "account" and "Identity not checked" in who["label"]
    assert reg["store"].identities(oid)[0]["name"] == "John Doe"               # held for the operator only
    assert "doe@email.com" not in str(reg["store"].db.query("SELECT * FROM identities"))
    # one sign-in; from here on the key alone is enough
    stamp = c.register(bundle(builds), title="Game", policy=STANDARD)["stamp"]
    page = http.get(f"/s/{stamp['id']}").text
    assert "Identity not checked" in page and "Identity verified through LinkedIn" not in page and "John Doe" not in page
    assert "confirmed email" not in page

    # a hand check by the operator outranks it
    admin.verify_identity(reg["store"], oid, "John Doe, Doe Games LLC", "https://doegames.example")
    assert c.owner(oid)["identity"]["level"] == "operator"


def test_a_new_domain_does_not_count_yet_and_free_subdomains_are_refused(tmp_path, monkeypatch):
    import grantstamp_server.store as store_mod
    from grantstamp_server import net

    clock = [store_mod.now()]
    monkeypatch.setattr(store_mod, "now", lambda: clock[0])
    born = {"old.example": clock[0] - 5 * 365 * 86400, "fresh.example": clock[0] - 6 * 86400, "quiet.example": None}

    class Dns:
        def verify(self, domain, challenge):
            return "dns"

        def registered(self, domain):
            return born[domain]

    app = create_app(Settings(db_url=f"sqlite:///{tmp_path}/d.db", public_url="http://testserver", dev=True,
                              require_identity=False), verifier=Dns())
    reg = {"http": TestClient(app)}

    def owner_with(domain):
        c = make_client(reg, generate_key())
        oid = c.create_owner(domain)["owner"]["id"]
        c.add_domain(oid, domain)
        return c, oid, c.verify_domain(oid, domain)

    c, oid, res = owner_with("old.example")
    assert res["new"] is False and c.owner(oid)["verified"] and c.owner(oid)["verified_domains"] == ["old.example"]
    c, oid, res = owner_with("quiet.example")                                  # the registry publishes no date
    assert res["registered"] is None and c.owner(oid)["verified"]

    c, oid, res = owner_with("fresh.example")
    assert res["new"] is True and "90 days" in res["note"]
    o = c.owner(oid)
    assert o["verified"] is False and o["verified_domains"] == [] and o["domains"][0]["new"] is True
    assert app.state.store.owner_verified(oid) is False                        # so the low limits still apply
    sid = c.register({"files": []}, title="Thing", policy=STANDARD)["stamp"]["id"]
    page = reg["http"].get(f"/s/{sid}").text
    assert "New domain: fresh.example" in page and "registered 6 days ago" in page and "Verified owner" not in page
    clock[0] += 90 * 86400                                                     # it grows up on its own
    assert c.owner(oid)["verified"] is True and app.state.store.owner_verified(oid) is True

    for name in ("someone.github.io", "squatter.eu.org", "x.duckdns.org"):
        with pytest.raises(RegistryError) as e:
            c.add_domain(oid, name)
        assert e.value.status == 400 and "handed out by" in e.value.detail["error"]

    assert net.registrable("www.shop.example.co.uk") == "example.co.uk" and net.registrable("localhost") == ""
    assert net.shared_suffix("grantstamp.io") is None
    rdap = {"events": [{"eventAction": "last changed", "eventDate": "2026-01-02T00:00:00Z"},
                       {"eventAction": "registration", "eventDate": "2014-03-09T12:00:00Z"}]}
    assert net.parse_rdap_registration(rdap) == 1394366400 and net.parse_rdap_registration({}) is None
    assert net.parse_whois_registration("Domain Name: example.io\nCreation Date: 2014-03-09T12:00:00Z\n") == 1394366400
    assert net.parse_whois_registration("domain: example.de\ncreated: 2014-03-09\n") == 1394323200
    assert net.parse_whois_registration("No match for domain") is None


def test_a_lost_key_is_recovered_by_signing_in_with_the_linkedin_account_on_record(tmp_path):
    import html
    import re

    fake = FakeSignIn()
    fake.users["stranger"] = {"sub": "zz9", "name": "Someone Else", "email": "x@y.example", "email_verified": True}
    app = create_app(Settings(db_url=f"sqlite:///{tmp_path}/s.db", public_url="http://testserver", dev=True),
                     linkedin=fake)
    reg = {"http": TestClient(app), "store": app.state.store}
    http = reg["http"]
    c = make_client(reg, generate_key())
    oid = c.create_owner("Doe Games", public_contact="john@doegames.example", accept_terms=TERMS)["owner"]["id"]
    state = c.identity_start(oid)["url"].split("state=")[1].split("&")[0]
    r = http.get("/v1/identity/linkedin/callback", params={"state": state, "code": "ok"})
    form = {k: html.unescape(v) for k, v in re.findall(r'name="(pending|tag)" value="([^"]*)"', r.text)}
    http.post("/v1/identity/linkedin/confirm", data={**form, "accept": "yes"})

    new = make_client(reg, generate_key())
    opened = new.recovery_request(oid)
    rid = opened["recovery"]["id"]
    rstate = opened["ways"]["linkedin"].split("state=")[1].split("&")[0]
    r = http.get("/v1/identity/linkedin/callback", params={"state": rstate, "code": "stranger"})
    assert r.status_code == 403 and new.recovery(rid)["status"] == "pending"   # a different member proves nothing
    r = http.get("/v1/identity/linkedin/callback", params={"state": rstate, "code": "ok"})
    assert r.status_code == 200 and "Recovery approved" in r.text
    assert new.recovery(rid)["status"] == "approved" and new.recovery(rid)["method"] == "linkedin"
