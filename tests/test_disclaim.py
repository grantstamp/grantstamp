"""0.7.10: an owner lets go of files that are not theirs after all, and is asked about those that others list so."""

import json
import re
import threading

import httpx
import pytest

import test_report
from conftest import make_client
from grantstamp import claims, commit, letgo, mirror, sealmap
from grantstamp.client import Client, RegistryError
from grantstamp.crypto import generate_key, public_jwk, thumbprint
from grantstamp.fingerprint import REF_CAP, Options
from grantstamp.fingerprint.bundle import entry_from_bytes
from grantstamp.util import digest_json, sha256_hex

try:
    from grantstamp_server import admin, app as app_module, nodemap, store as store_module
    from grantstamp_server.app import MAX_DISCLAIMERS
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed", allow_module_level=True)

shell, THEIRS, last_stamp = test_report.shell, test_report.THEIRS, test_report.last_stamp   # a terminal and a project
ALL_MINE = ["", "", "m", "m", "m"]   # typed at the same questions as THEIRS: no name is theirs, and every file is
ALIKE = {"preset": "standard", "contact": "legal@x.example"}


def code(seed: int) -> bytes:
    return ("\n\n".join(f"def step_{seed}_{j}(value, other):\n    return (value * {seed * 37 + j} + other) % "
                        f"{9000 + seed * j}" for j in range(40)) + "\n").encode()


def made(seed, path=None):
    return entry_from_bytes(code(seed), path or f"f{seed}.py", Options(cap=REF_CAP))


def own(registry, name="Moon Harbor Games"):
    limits = registry["settings"].limits   # these tests change many stamps a minute
    limits.update(dict.fromkeys(limits, 100_000))
    c = make_client(registry, generate_key())
    c.oid = c.create_owner(name, "a@moon.example", "https://moon.example")["owner"]["id"]
    return c


def stamped(c, *seeds, title="Moonrise", shipped=(), **kw):
    files = [made(s) for s in seeds]
    bundle = {"files": files, "shipped": [made(s)["sha256"] for s in shipped]}
    return c.register(bundle, title=title, **kw)["stamp"]["id"]


def sha(seed):
    return made(seed)["sha256"]


def found(registry, seed):
    """The stamps that a check of this file finds, with their bands."""
    res = make_client(registry).check({"files": [made(seed)]}, use="port")
    return {m["stamp"]["id"]: m["band"] for m in res["matches"]}


def a_week_passes(registry):
    """All that was registered so far is of an earlier week now, and the registry does what it does once a week."""
    store = registry["app"].state.store
    store.db.execute("UPDATE stamps SET created = created - ?", (store_module.WEEK,))
    store.db.execute("UPDATE disclaimers SET ts = ts - ?", (store_module.WEEK,))
    store.db.execute("DELETE FROM meta WHERE k = 'lists_shown'")
    return store.renew_lists()


def problems(c, sid):
    return c.audit([sid], witness=None, check_dns=False)["stamps"][0]["problems"]


# ---------------------------------------------------------------- letting go
def test_a_file_that_is_let_go_of_claims_nothing_and_the_others_stay(registry):
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 1, 2, 3)
    assert found(registry, 2) == {sid: "exact"}
    room, features = c.room()["features"]["used"], store.db.one(
        "SELECT COUNT(*) AS n FROM feats WHERE file_id = (SELECT id FROM files WHERE sha256 = ?)", (sha(2),))["n"]
    res = c.disclaim(sid, [sha(2)])
    assert res["disclaimed"] == 1 and res["stamp"]["disclaimed"] == 1 and "repeated" not in res
    # signed numbers stay: how many files there are, and how many were listed as not claimed
    assert res["stamp"]["files"] == 3 and res["stamp"]["shipped"] == 0 and res["stamp"]["status"] == "active"
    assert found(registry, 2) == {} and found(registry, 1) == {sid: "exact"} and found(registry, 3) == {sid: "exact"}
    # nothing is kept of it but its hash, so the room of its features is free again
    row = store.db.one("SELECT * FROM files WHERE sha256 = ?", (sha(2),))
    kept = {k for k, v in row.items() if v is not None}
    assert kept == {"id", "stamp_id", "owner_id", "path", "size", "kind", "sha256", "commit_seq",
                    "third_party"} and row["third_party"] == 2
    assert store.db.one("SELECT COUNT(*) AS n FROM feats WHERE file_id = ?", (row["id"],))["n"] == 0
    assert features and c.room()["features"]["used"] == room - features   # and it counts as one file, as before
    # others can register it now, and nobody finds it by its hash
    prefix = sha(2)[:5]
    assert sha(2)[5:] not in registry["http"].get(f"/v1/range/{prefix}").json()["suffixes"]
    other = own(registry, "Real Maker")
    theirs = stamped(other, 2, title="Library")
    assert found(registry, 2) == {theirs: "exact"}


def test_the_files_beside_it_can_still_be_opened(registry):
    """An upload's tree has a branch for each of its files. The one that is let go of keeps the hash of its branch."""
    c, store = own(registry), registry["app"].state.store
    sid, other = stamped(c, 1, 2, 3), stamped(c, 4)
    seq = store.db.one("SELECT seq FROM upload_commits WHERE stamp_id = ?", (sid,))["seq"]
    before = store.upload_commitment(seq, sid)
    c.disclaim(sid, [sha(1), sha(3)])
    after = store.upload_commitment(seq, sid)
    assert after.root() == before.root() and after.parts == before.parts
    assert after.open(1, commit.FILE, sha(2)) == before.open(1, commit.FILE, sha(2))
    commit.check_openings([after.open(1, commit.FILE, sha(2))], after.logged())
    for i, s in ((0, 1), (2, 3)):
        with pytest.raises(commit.OpeningError):
            after.open(i, commit.FILE, sha(s))
    held = store.closed_of([seq])[seq]
    assert store.commitments_for([sid])[0]["closed"] and store.commitments_for([other])[0]["closed"] == 0
    assert store.closed_of([store.commitments_for([other])[0]["seq"]]) == store.closed_of([]) == {}
    assert sorted(held) == [0, 2] and all(isinstance(x, commit.Closed) and x for x in held.values())


def test_the_next_map_is_without_it_and_opens_the_others(registry, tmp_path, caplog):
    c, app = own(registry), registry["app"]
    sid = stamped(c, 1, 2, 3)
    key, cache = nodemap.TokenKey(app.state.store), {}

    def built(generation):
        """The map's notice, and what it says can be opened."""
        said = nodemap.build(app.state.store, key, tmp_path / "map", generation, nodemap.epoch_of(),
                             log_origin="x.example/log", open_cache=cache)
        listed = (tmp_path / "map" / str(generation) / sealmap.OPEN_DOC).read_bytes()
        return said, set(sealmap.read_opening_index(listed))
    (first, opens), (again, still) = built(1), built(2)
    assert still == opens and again["files"] == 3
    c.disclaim(sid, [sha(2)])
    second, fewer = built(3)
    assert (first["files"], second["files"]) == (3, 2) and second["map"]["size"] < first["map"]["size"]
    assert fewer < opens and len(fewer) == len(opens) * 2 // 3   # each of the three is as large
    assert "do not make its logged root" not in caplog.text


def test_the_owners_statement_is_signed_logged_and_audited(registry):
    c, http = own(registry), registry["http"]
    sid = stamped(c, 1, 2, 3, 4)
    kept = []
    c.disclaim(sid, [sha(2), sha(3)], keep=kept.append)
    c.disclaim(sid, [sha(4)], keep=kept.append)
    proof = http.get(f"/v1/stamps/{sid}/proof").json()
    assert [x["jws"] for x in proof["disclaimers"]] == [x["claim"] for x in kept]
    assert {x["act"] for x in proof["claims"]} == {"register"}   # an older audit refuses an act it does not know
    said = [claims.verify(x["claim"], lambda _k: c.key.public_key(), act="disclaim")[1] for x in kept]
    assert [x["n"] for x in said] == [2, 1] and {x["stamp"] for x in said} == {sid}
    assert said[0]["files"] == claims.disclaimed_digest([sha(3), sha(2)], kept[0]["salt"])
    logged = [e for e in proof["log"] if e["kind"] == "stamp.disclaimed"]
    assert [proof["openings"][str(e["seq"])] for e in logged] == [
        {"claim": "sha256:" + sha256_hex(x["claim"].encode()), "files": len(x["files"])} for x in kept]
    # nothing public says which files, and the salt keeps it from being guessed
    text = json.dumps(proof) + http.get(f"/v1/stamps/{sid}").text + http.get(f"/s/{sid}").text
    assert not any(x in text for x in (sha(2), sha(3), sha(4), kept[0]["salt"], kept[1]["salt"]))
    assert "3 files. The owner signed later that they are not theirs." in http.get(f"/s/{sid}").text
    assert "Files let go of" in http.get(f"/s/{sid}").text
    # the owner sees which, and can show that the statement covers them
    whole = c.disclaimers(sid)
    assert [(x["files"], x["salt"]) for x in whole] == [(x["files"], x["salt"]) for x in kept]
    with pytest.raises(RegistryError) as e:
        own(registry, "Someone Else").disclaimers(sid)
    assert e.value.status == 403
    res = c.audit([sid], witness=None, check_dns=False)["stamps"][0]
    assert res["problems"] == [] and res["let_go"] == 3


def test_an_audit_and_a_mirror_see_a_registry_that_lies_about_it(registry):
    c = own(registry)
    waits, c.sleep = [], lambda seconds: waits.append(seconds)
    sid = stamped(c, 1, 2, 3)
    c.disclaim(sid, [sha(2)])
    real_stamp, real_proof = c.stamp, c.proof
    entries = registry["http"].get("/v1/log").json()["entries"]

    def says(change):
        """What an audit says of this record, and a mirror."""
        pub, proof = real_stamp(sid), json.loads(json.dumps(real_proof(sid)))
        change(pub, proof)
        c.stamp, c.proof = lambda _s, **_k: pub, lambda _s, **_k: proof
        try:
            return problems(c, sid), mirror.tie_problems(sid, {"stamp": pub, "proof": proof}, entries)
        finally:
            c.stamp, c.proof = real_stamp, real_proof
    assert says(lambda pub, proof: None) == ([], [])
    other = claims.sign(c.key, "disclaim", stamp=sid, files="sha256:" + "1" * 64, n=1)
    more = claims.sign(c.key, "disclaim", stamp=sid, files="sha256:" + "1" * 64, n=9)
    forged = claims.sign(generate_key(), "disclaim", stamp=sid, files="sha256:" + "1" * 64, n=1)
    for change in (
            lambda pub, proof: pub.update(disclaimed=2),
            lambda pub, proof: pub.update(disclaimed=True),
            lambda pub, proof: pub.pop("disclaimed"),
            lambda pub, proof: proof.pop("disclaimers"),
            lambda pub, proof: (proof.pop("disclaimers"), pub.update(disclaimed=0)),
            lambda pub, proof: proof["disclaimers"].append({"jws": other}),
            lambda pub, proof: proof.update(disclaimers=[{"jws": more}]),
            lambda pub, proof: proof.update(disclaimers=[{"jws": forged}]),
            lambda pub, proof: proof["disclaimers"].append(dict(proof["disclaimers"][0])),
            # as if the log held it, when only the number was changed to fit
            lambda pub, proof: (proof["disclaimers"].append({"jws": other}), pub.update(disclaimed=2))):
        audit, tied = says(change)
        assert audit and tied, change
    # a registry that says nothing of it at all: the log that everybody can read still holds it
    def hide(pub, proof):
        proof.pop("disclaimers")
        pub["disclaimed"] = 0
        proof["log"] = [e for e in proof["log"] if e["kind"] != "stamp.disclaimed"]
    audit, tied = says(hide)
    seq = next(e["seq"] for e in entries if e["kind"] == "stamp.disclaimed")
    assert audit == [f"the registry leaves out what its log records of this stamp: entry {seq}"] and tied
    # a copy from before in a cache is no lie, once everybody is shown the new one
    pubs, proofs = [], []
    for change in (hide, lambda pub, proof: None, lambda pub, proof: None):
        pub, proof = real_stamp(sid), json.loads(json.dumps(real_proof(sid)))
        change(pub, proof)
        pubs.append(pub)
        proofs.append(proof)
    c.stamp, c.proof = lambda _s, **_k: pubs.pop(0), lambda _s, **_k: proofs.pop(0)
    try:
        assert problems(c, sid) == [] and not pubs and not proofs
    finally:
        c.stamp, c.proof = real_stamp, real_proof
    # an entry whose digest was changed to fit is not the one that the log holds
    def refit(pub, proof):
        proof["disclaimers"] = [{"jws": more}]
        pub["disclaimed"] = 9
        for e in proof["log"]:
            if e["kind"] == "stamp.disclaimed":
                e["digest"] = digest_json({"claim": "sha256:" + sha256_hex(more.encode()), "files": 9})
    audit, tied = says(refit)
    assert any("is not as the verified log holds it" in p for p in audit) and tied


def test_an_audit_and_a_mirror_check_what_a_registry_itself_logged(registry):
    """It logs and counts what the owner never signed about this stamp. So nothing is missing, and nothing is hidden."""
    c, store, http = own(registry), registry["app"].state.store, registry["http"]
    other, salt, stranger = stamped(c, 9), "0" * 32, generate_key()
    files, kid = claims.disclaimed_digest([sha(1)], salt), thumbprint(public_jwk(c.key))

    def logs(key=c.key, act="disclaim", stamp=None, times=1):
        """What an audit and a mirror say, once it logged such a statement so many times. And what a mirror sees by
        itself, before it runs an audit's checks too."""
        sid = stamped(c, 1, 2, 3, title="One more")
        jws = claims.sign(key, act, stamp=stamp or sid, files=files, n=1)
        for _ in range(times):
            store.keep_disclaimers(sid, c.oid, [([sha(1)], kid, jws, salt)])
        rec = {"stamp": http.get(f"/v1/stamps/{sid}").json(), "proof": http.get(f"/v1/stamps/{sid}/proof").json()}
        entries = http.get("/v1/log?limit=1000").json()["entries"]
        said = problems(c, sid), mirror.record_problems(sid, rec, entries), mirror.tie_problems(sid, rec, entries)
        c.withdraw(sid)
        return said
    assert logs() == ([], [], [])
    twice = ["a statement about files that are not the owner's counts more than once"]
    assert logs(times=2) == (twice, twice, twice)
    for (audit, mirrored, tied), why, by_itself in (
            (logs(stamp=other), "belongs to a different stamp", None),   # which the audit's checks see
            (logs(act="attest"), "does not verify", "cannot be read"),
            (logs(key=stranger), "does not verify", "but the log never recorded it")):
        assert any(why in p for p in audit), audit
        assert any(by_itself in p for p in tied) and mirrored == tied if by_itself else tied == [] and any(
            why in p for p in mirrored), (tied, mirrored)


def test_a_change_during_an_audit_is_no_problem(registry, monkeypatch):
    """An audit reads the log, and then one stamp after the other. One that changes in between has an entry which the
    log did not have yet when it was read."""
    c = own(registry)
    holds = {stamped(c, k, k + 1, k + 2): sha(k) for k in (1, 4, 7)}
    sids, reads, real = list(holds), [], Client._verified_log

    def read(self, about=None):
        keys, head, hash_at = real(self, about)
        reads.append(len(hash_at))
        if len(reads) == 1:
            c.disclaim(sids[1], [holds[sids[1]]])
        return keys, head, hash_at if lies is None or len(reads) > 1 else {**hash_at, max(hash_at): lies}
    monkeypatch.setattr(Client, "_verified_log", read)
    lies = None
    assert c.audit(sids, witness=None, check_dns=False)["ok"] and reads == [reads[0], reads[0] + 1]
    # what it held before, it has to hold still
    reads.clear()
    lies = "0" * 64
    sids.append(sids.pop(0))
    with pytest.raises(ValueError, match="the log changed what it held"):
        c.audit(sids, witness=None, check_dns=False)


def test_what_a_registry_refuses(registry):
    c = own(registry)
    sid = stamped(c, 1, 2, 3)

    def refused(status, says, shas=None, stamp=sid, **body):
        with pytest.raises(RegistryError) as e:
            if body:
                good = {"files": [sha(1)], "salt": "0" * 32}
                body = {k: v for k, v in {**good, **body}.items() if v is not None}
                c._request("POST", f"/v1/stamps/{stamp}/disclaim", body, sign=True)
            else:
                c.disclaim(stamp, shas)
        detail = e.value.detail
        assert e.value.status == status and says in (detail["error"] if isinstance(detail, dict) else detail), detail
    signed = claims.sign(c.key, "disclaim", stamp=sid, files=claims.disclaimed_digest([sha(1)], "0" * 32), n=1)
    assert refused(400, "does not claim 1 of these files", [sha(1), sha(9)]) is None
    refused(409, "would claim nothing any more", [sha(1), sha(2), sha(3)])
    refused(400, "claim is required", claim=None, note="x")
    for files in ([], "x", [sha(1)] * 2, [sha(1).upper()], [1], [sha(1)[:-1]], None):
        refused(400, "different SHA-256 hashes", files=files, claim=signed)
    for salt in ("", "0" * 31, "0" * 33, "G" * 32, 7, None):
        refused(400, "salt", salt=salt, claim=signed)
    refused(400, "does not match the request", files=[sha(2)], claim=signed)
    refused(400, "does not match the request", salt="1" * 32, claim=signed)
    refused(400, "expected 'disclaim'", claim=claims.sign(c.key, "withdraw", stamp=sid))
    refused(400, "claim rejected", claim=claims.sign(generate_key(), "disclaim", stamp=sid, n=1, files=claims.
                                                     disclaimed_digest([sha(1)], "0" * 32)))
    stranger = own(registry, "Someone Else")
    with pytest.raises(RegistryError) as e:
        stranger.disclaim(sid, [sha(1)])
    assert e.value.status == 403
    assert found(registry, 1) == {sid: "exact"} and c.stamp(sid)["disclaimed"] == 0
    # a stamp that claims nothing has nothing to let go of
    store = registry["app"].state.store
    admin.set_stamp_status(store, sid, "suspended")
    refused(409, "is suspended", [sha(1)])
    admin.set_stamp_status(store, sid, "active")
    c.disclaim(sid, [sha(1)])
    c.withdraw(sid)
    refused(409, "was withdrawn", [sha(2)])
    # what was signed stays, as the entry in the log does, and the audit still adds up
    assert c.stamp(sid)["disclaimed"] == 1 and problems(c, sid) == []


def test_sent_again_it_is_done_once_and_it_cannot_come_back(registry):
    c = own(registry)
    sid = stamped(c, 1, 2, 3)
    c.disclaim(sid, [sha(1)])
    again = c.disclaim(sid, [sha(1)])
    assert again["repeated"] and again["stamp"]["disclaimed"] == 1 and problems(c, sid) == []
    with pytest.raises(RegistryError) as e:
        c._request("POST", f"/v1/stamps/{sid}/files", {"files": [made(1), made(5)]}, sign=True)
    assert e.value.status == 409 and "you let go of 1 of these files" in e.value.detail
    assert c.stamp(sid)["files"] == 3
    c._request("POST", f"/v1/stamps/{sid}/files", {"files": [made(5)]}, sign=True)
    # a new stamp takes it, with its own place in line
    new = stamped(c, 1, title="Mine after all")
    assert found(registry, 1) == {new: "exact"}


def add(c, sid, *files):
    return c._request("POST", f"/v1/stamps/{sid}/files", {"files": list(files)}, sign=True)


def test_no_other_way_leads_back_into_the_stamp(registry):
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 1, 2, 3)
    c.disclaim(sid, [sha(2)])
    for odd in (made(2), {**made(2), "sha256": sha(2).upper()}):
        with pytest.raises(RegistryError) as e:
            add(c, sid, made(8), odd)
        assert e.value.status == 409 and "you let go of 1 of these files" in e.value.detail
    # the operator deleted what the registry held of it, but for which files the stamp let go of (0.7.10, the last
    # look), and set the stamp free again
    admin.purge_stamp(store, sid, "to free the space")
    admin.set_stamp_status(store, sid, "active")
    with pytest.raises(RegistryError) as e:
        add(c, sid, made(2))
    assert e.value.status == 409 and "you let go of 1 of these files" in e.value.detail
    add(c, sid, made(1))
    assert found(registry, 2) == {} and list(found(registry, 1)) == [sid] and c.stamp(sid)["disclaimed"] == 1
    # where the registry no longer knows them, as after a registry from before 0.7.10 deleted them, it takes nothing
    store.db.execute("DELETE FROM shipped WHERE stamp_id = ?", (sid,))
    with pytest.raises(RegistryError) as e:
        add(c, sid, made(3))
    assert e.value.status == 409 and "no longer holds which ones" in e.value.detail
    # one that let go of nothing takes them, as before
    plain = stamped(c, 5)
    admin.purge_stamp(store, plain, "to free the space")
    admin.set_stamp_status(store, plain, "active")
    add(c, plain, made(2))
    assert found(registry, 2) == {plain: "exact"}


def test_a_marker_counts_for_nothing_in_a_file_that_its_stamp_let_go_of(registry):
    """The owner signed that the file is not theirs. A marker that they once put into it does not say otherwise."""
    from grantstamp import markers

    c, other = own(registry), own(registry, "Real Maker")
    sid = stamped(c, 1, 2)
    marked, also = (entry_from_bytes(code(s) + f"\n# {markers.marker(sid)}\n".encode(), "x.py", Options(cap=REF_CAP))
                    for s in (3, 4))
    assert marked["markers"] == [sid]
    add(c, sid, marked)

    def checked(*files):
        res = make_client(registry).check({"files": list(files)}, use="port")
        return {m["stamp"]["id"]: m["band"] for m in res["matches"]}
    assert checked(marked) == {sid: "exact"}
    c.disclaim(sid, [marked["sha256"]])
    assert checked(marked) == {}
    # it still counts in a file that the stamp never held, and beside one that it let go of
    assert set(checked(also)) == {sid} == set(checked(marked, also))
    # nor does a refusal over another file name this one
    with pytest.raises(RegistryError) as e:
        other.register({"files": [made(1), marked, also]}, title="Library")
    assert e.value.status == 409 and [(x["copy_files"], x["marker_files"]) for x in e.value.detail["existing"]] == [
        (["#0", "#2"], ["#2"])]
    # so its real owner can register it, and hears of no stamp that matches it
    res = other.register({"files": [made(9), marked]}, title="Library")
    assert res["co_owners"] == [] and res["overlaps"] == []
    assert checked(marked) == {res["stamp"]["id"]: "exact"}


def lose(monkeypatch, times):
    """The registry's answers to so many statements are lost on their way back. Gives what was sent."""
    sent, real = [], Client._request

    def request(self, method, path, body=None, **kw):
        res = real(self, method, path, body, **kw)
        if path.endswith("/disclaim"):
            sent.append(body)
            if len(sent) <= times:
                raise httpx.ReadError("cut")
        return res
    monkeypatch.setattr(Client, "_request", request)
    return sent


def test_after_a_lost_answer_the_same_statement_is_sent_again(registry, monkeypatch):
    c = own(registry)
    waits, c.sleep = [], lambda s: waits.append(s)
    sid = stamped(c, 1, 2, 3)
    with monkeypatch.context() as m:
        sent = lose(m, 1)
        res = c.disclaim(sid, [sha(1)])
    assert res["repeated"] and len(sent) == 2 and sent[0] == sent[1] and len(waits) == 1
    assert len(c.disclaimers(sid)) == 1 and problems(c, sid) == []
    with monkeypatch.context() as m, pytest.raises(httpx.ReadError):
        sent = lose(m, 9)
        c.disclaim(sid, [sha(2)])
    assert len(sent) == 3 and c.disclaim(sid, [sha(2)])["repeated"] and c.stamp(sid)["disclaimed"] == 2


def test_statements_have_the_limits_of_other_changes(registry, monkeypatch):
    """Each is an entry in the public log for good."""
    c, store = own(registry), registry["app"].state.store
    sid, held, c.sleep = stamped(c, *range(1, 7)), [], lambda seconds: None
    monkeypatch.setitem(registry["settings"].limits, "change", 5)

    def refused(says):
        with pytest.raises(RegistryError) as e:
            c.disclaim(sid, [sha(1)])
        assert e.value.status == 429 and says in str(e.value.detail)
        assert found(registry, 1) == {sid: "exact"}
    real = store.hold_stamp
    monkeypatch.setattr(store, "hold_stamp", lambda s: (held.append((s, threading.current_thread().name)), real(s))[1])
    for s in (4, 5):
        c.disclaim(sid, [sha(s)])
    # held, as two servers on one database would take the same one twice. And in the one thread for what reads much
    assert held == [(sid, "grantstamp-matching_0")] * 2
    with monkeypatch.context() as m:
        m.setattr(app_module, "CHANGES_A_DAY", 2)
        refused("changed 2 times in the last 24 hours")
        assert c.disclaim(sid, [sha(5)])["repeated"]   # that changes nothing
    with monkeypatch.context() as m:   # what stays for good has a limit by the day
        m.setattr(app_module, "KEPT_UNVERIFIED", 1)
        refused("no more may be added")
    refused("at most 5 a minute are answered")


def test_there_is_an_end_to_how_often(registry, monkeypatch):
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, *range(1, 5))
    c.disclaim(sid, [sha(1)])
    store.db.execute("INSERT INTO disclaimers (stamp_id, seq, kid, jws, salt, n, ts) SELECT stamp_id, seq + 1000 + "
                     "x.i, kid, jws, salt, n, ts FROM disclaimers, (" + " UNION ALL ".join(
                         f"SELECT {i} AS i" for i in range(MAX_DISCLAIMERS - 1)) + ") x")
    with pytest.raises(RegistryError) as e:
        c.disclaim(sid, [sha(2)])
    assert e.value.status == 409 and "the most there can be" in e.value.detail


def test_copies_of_one_file_in_a_stamp_go_together(registry):
    c = own(registry)
    files = [made(1, "a.py"), made(2, "b.py"), made(2, "copy/b.py"), made(3, "c.py")]
    sid = c.register({"files": files}, title="Moonrise")["stamp"]["id"]
    res = c.disclaim(sid, [sha(2)])
    assert res["stamp"]["disclaimed"] == 1 and found(registry, 2) == {} and problems(c, sid) == []
    assert registry["app"].state.store.db.one("SELECT COUNT(*) AS n FROM files WHERE third_party = 2")["n"] == 2


def test_marks_of_a_marker_and_of_an_arbiter_go_with_it(registry):
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 1, 2)
    store.set_origin(sid, [sha(1), sha(2)], "sha256:" + "0" * 64)
    fid = store.db.one("SELECT id FROM files WHERE sha256 = ?", (sha(1),))["id"]
    store.db.execute("INSERT INTO stamp_markers (stamp_id, file_id) VALUES (?, ?)", (sid, fid))
    store.db.execute("UPDATE files SET publisher = '{}', cond_key = 'k' WHERE id = ?", (fid,))
    assert c.disclaim(sid, [sha(1)])["stamp"]["origin_confirmed_files"] == 1
    assert store.db.one("SELECT COUNT(*) AS n FROM stamp_markers")["n"] == 0
    row = store.db.one("SELECT * FROM files WHERE id = ?", (fid,))
    assert {k for k, v in row.items() if v} == {"id", "stamp_id", "owner_id", "size", "kind", "sha256", "third_party",
                                                "commit_seq"}


def test_a_stamp_that_lists_a_file_which_it_claims(registry):
    """No client of ours sends that, and a registry can get it. The claim stands, and nobody is asked whether it is
    theirs because of the same stamp. It is one list, also once the owner lets go of the file."""
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 1, 2, shipped=[1])
    assert c.questions() == [] and store.db.query("SELECT * FROM questions") == [] and found(registry, 1) == {
        sid: "exact"}
    c.disclaim(sid, [sha(1)])
    row = store.db.one("SELECT n, let_go FROM lists WHERE owner_id = ? AND sha256 = ?", (c.oid, sha(1)))
    assert (row["n"], row["let_go"]) == (1, 1) and found(registry, 1) == {} and problems(c, sid) == []


def test_a_suspended_stamp_claims_nothing(registry):
    c, store = own(registry), registry["app"].state.store
    first, second = stamped(c, 1, 2), stamped(c, 1, 3)
    stamped(c, 4, shipped=[1, 2])
    assert {f["sha256"]: f["stamps"] for f in c.questions()} == {sha(1): 2, sha(2): 1}
    assert store.disowned(c.oid, [sha(1), sha(2)]) == {}   # it is claimed, so it is a question and no answer
    admin.set_stamp_status(store, first, "suspended")
    assert [(f["sha256"], f["stamps"], f["stamp"]) for f in c.questions()] == [(sha(1), 1, second)]
    assert store.disowned(c.oid, [sha(1), sha(2)]) == {sha(2): 0}
    assert c.claiming([sha(1), sha(2)]) == {sha(1): [second]}


# ---------------------------------------------------------------- the question
def asked(c):
    return [a for a in c.alerts()["alerts"] if a["kind"] == "asked"]


def test_the_earlier_owner_is_asked_once(registry):
    first, store = own(registry, "First Come"), registry["app"].state.store
    old, new = stamped(first, 1, 2, 3, title="Game 1.0"), stamped(first, 1, 2, 4, title="Game 1.1")
    second = own(registry, "Second Come")
    theirs = stamped(second, 10, shipped=[1, 9])
    a_week_passes(registry)
    got = asked(first)
    assert [(a["stamp_id"], a["detail"]) for a in got] == [(None, {"files": 1, "owners": 1})]
    assert second.oid not in json.dumps(got) and theirs not in json.dumps(got) and asked(second) == []
    q = first.questions()
    assert q == [{"sha256": sha(1), "owners": 1, "own": False, "stamps": 2, "stamp": max(old, new)}]
    # the same file from another owner: it was asked about, so the list says two, and nobody is told again
    stamped(own(registry, "Third Come"), 11, shipped=[1])
    assert a_week_passes(registry) == [] and len(asked(first)) == 1 and first.questions()[0]["owners"] == 2
    # other files, all in one alert
    fourth = own(registry, "Fourth Come")
    stamped(fourth, 12, shipped=[2])
    stamped(fourth, 13, shipped=[3])
    assert [a["detail"] for a in a_week_passes(registry)] == [{"files": 2, "owners": 1}]
    assert store.renew_lists() == [] and a_week_passes(registry) == []
    # nor about the same file in their next release, whoever lists it
    newest = stamped(first, 1, 2, 5, title="Game 1.2")
    stamped(own(registry, "Fifth Come"), 14, shipped=[1])
    assert a_week_passes(registry) == [] and len(asked(first)) == 2
    assert first.questions()[0] == {
        "sha256": sha(1), "owners": 3, "own": False, "stamps": 3, "stamp": max(newest, new, old)}
    first.withdraw(newest)
    # a list changes nothing by itself
    assert found(registry, 1) == {old: "exact", new: "exact"}
    held = lambda: {r["sha256"] for r in store.db.query("SELECT sha256 FROM questions WHERE owner_id = ?",  # noqa: E731
                                                        (first.oid,))}
    first.disclaim(old, [sha(1)])
    assert held() == {sha(1), sha(2), sha(3)}
    first.disclaim(new, [sha(1)])
    assert sha(1) not in {f["sha256"] for f in first.questions()} and found(registry, 1) == {}
    # nothing is kept of a question about a file that no stamp of theirs claims any more
    assert held() == {sha(2), sha(3)}
    assert [r["sha256"] for r in admin.export_owner(store, first.oid)["asked_about"]] == sorted([sha(2), sha(3)])
    first.withdraw(old)
    assert held() == {sha(2)}


def test_no_moment_tells_who_lists_a_file(registry):
    """The log is public, and gives the second of each registration. An alert that came with one, or a number that
    changed with one, would tell whose list it is. So it all changes together, once a week."""
    c, store = own(registry, "Real Maker"), registry["app"].state.store
    stamped(c, 1, 2, 3)
    lists, other, curious = (own(registry, n) for n in ("Ships It", "Ships It Too", "Asks Every Day"))

    def seen():
        """All that somebody can see of the lists: who claims the files, and who asks about others in a dry run."""
        dry = curious.register({"files": [made(4), made(5)]}, title="X", dry_run=True)
        return c.questions(), len(asked(c)), dry["listed_by_others"]
    nothing = seen()
    assert nothing == ([], 0, {})
    sid = stamped(lists, 10, shipped=[1, 4])
    assert seen() == nothing
    theirs = stamped(other, 11, 12, shipped=[1, 2, 4])
    other.disclaim(theirs, [sha(12)])
    store.renew_lists()
    assert seen() == nothing
    a_week_passes(registry)
    now = seen()
    assert {f["sha256"]: f["owners"] for f in now[0]} == {sha(1): 2, sha(2): 1} and now[1:] == (1, {"0": 2})
    assert asked(c)[0]["detail"] == {"files": 2, "owners": 2}
    # nor does the end of a list tell it, until the next week
    lists.withdraw(sid)
    store.renew_lists()
    assert seen() == now
    a_week_passes(registry)
    now = seen()
    assert {f["sha256"]: f["owners"] for f in now[0]} == {sha(1): 1, sha(2): 1} and now[1:] == (1, {"0": 1})
    assert store.db.one("SELECT COUNT(*) AS n FROM lists WHERE owner_id = ?", (lists.oid,))["n"] == 0


def test_what_is_told_once_a_week_adds_up_however_it_is_done(registry, monkeypatch):
    """In parts, by the hashes, and all of it again when something stopped it."""
    c, store = own(registry, "Real Maker"), registry["app"].state.store
    seeds = list(range(1, 9))
    stamped(c, *seeds)
    a, b, gone = own(registry, "One"), own(registry, "Two"), own(registry, "Gone")
    stamped(a, 20, shipped=seeds)
    stamped(a, 21, shipped=seeds[:4])
    let = stamped(b, 22, 23, shipped=seeds[2:6])
    b.disclaim(let, [sha(23)])
    stamped(gone, 24, shipped=seeds)
    store.db.execute("UPDATE owners SET status = 'suspended' WHERE id = ?", (gone.oid,))
    by_hand = {(r["owner_id"], r["sha256"]): (r["n"], r["let_go"]) for r in store.db.query("SELECT * FROM lists")}
    assert by_hand[a.oid, sha(1)] == (2, 0) and by_hand[a.oid, sha(8)] == (1, 0) and by_hand[b.oid, sha(23)] == (1, 1)
    # an older registry on the same database knows nothing of this table
    store.db.execute("DELETE FROM lists WHERE owner_id = ?", (b.oid,))
    store.db.execute("UPDATE lists SET n = 7")
    real, calls = store._renew, []

    def stops(start, end, week):
        n = store.db.one("SELECT COUNT(DISTINCT sha256) AS n FROM shipped WHERE sha256 >= ? AND sha256 < ?", (
            start, end))["n"]
        calls.append((start, end))
        assert n <= 3   # the first one, and as many rows after it as may be in one part
        if len(calls) == 4:
            raise RuntimeError("stopped")
        real(start, end, week)
    monkeypatch.setattr(store_module, "ROWS_AT_ONCE", 2)
    monkeypatch.setattr(store, "_renew", stops)
    with pytest.raises(RuntimeError):
        a_week_passes(registry)
    assert asked(c) == [] and [a["detail"] for a in store.renew_lists()] == [{"files": 8, "owners": 2}]
    whole, n = calls[4:], len(calls)
    assert whole[0][0] == "" and whole[-1][1] == "g" and [a for a, _b in whole[1:]] == [b for _a, b in whole[:-1]]
    assert whole[:4] == calls[:4] and store.renew_lists() == [] and len(calls) == n > 8
    rows = store.db.query("SELECT * FROM lists")
    assert {(r["owner_id"], r["sha256"]): (r["n"], r["let_go"]) for r in rows} == by_hand
    assert {r["owner_id"] for r in rows if r["shown"]} == {a.oid, b.oid}   # nothing of who is suspended


def test_a_late_step_tells_of_nothing_from_this_week(registry):
    """The registry can be asleep as the week begins, and a registration wakes it. The list that this one brings waits
    for the next week, and so does what somebody signs about a stamp from before. Else the alert would come within the
    hour, and tell who it was."""
    c, store = own(registry, "Real Maker"), registry["app"].state.store
    stamped(c, 1, 2)
    other = own(registry, "Ships It")
    before = stamped(other, 10, 11, shipped=[1])
    store.db.execute("UPDATE stamps SET created = created - ?", (store_module.WEEK,))
    store.db.execute("DELETE FROM meta WHERE k = 'lists_shown'")   # the week turns
    stamped(other, 12, shipped=[2])
    other.disclaim(before, [sha(11)])

    def told():
        return store.listed_elsewhere(c.oid, map(sha, (1, 2, 11)))
    assert [a["detail"] for a in store.renew_lists()] == [{"files": 1, "owners": 1}]
    assert told() == {sha(1): 1}
    a_week_passes(registry)
    assert told() == {sha(1): 1, sha(2): 1, sha(11): 1}


def test_the_alert_says_what_there_is_to_do(registry, monkeypatch):
    """Also in a webhook, where nobody sees the command line."""
    sent, alerts = [], registry["app"].state.alerts
    monkeypatch.setattr(app_module, "post_webhook", lambda url, payload, headers, dev=False: not sent.append(
        payload["text"]))
    a = own(registry, "One")
    a.set_webhook(a.oid, "https://hooks.example/x", "slack")
    stamped(a, 1, 2, title="Game 1.0")
    stamped(a, 1, 3, title="Game 1.1")
    stamped(own(registry, "Two"), 9, shipped=[1, 3])
    a_week_passes(registry)
    alerts.sweep()
    assert alerts.idle() and sent == [
        "Grantstamp alert (asked): 1 other owner(s) ship 2 file(s) that you claim, and say that they are not theirs. "
        "If you made these files, there is nothing to do. If they are not yours, let go of them: `grantstamp disclaim` "
        "shows them."]


def test_who_is_not_asked(registry):
    c, store = own(registry, "Real Maker"), registry["app"].state.store
    sid = stamped(c, 1, 2, 3, 4)
    store.db.execute("INSERT INTO codesign_keys (owner_id, key, publisher, proven_at) VALUES (?, ?, 'Real', 1)",
                     (c.oid, "a" * 64))
    store.db.execute("UPDATE files SET publisher = ? WHERE sha256 = ?", (json.dumps({"key": "a" * 64}), sha(1)))
    store.db.execute("UPDATE files SET publisher = ? WHERE sha256 = ?", (json.dumps({"key": "b" * 64}), sha(4)))
    store.set_origin(sid, [sha(2)], "sha256:" + "0" * 64)
    other = own(registry, "Ships It")
    stamped(other, 10, shipped=[1, 2, 3, 4])
    # nor for a stamp that claims nothing
    gone = own(registry, "Gone")
    stamp = stamped(gone, 5, 6)
    gone.withdraw(stamp)
    held = own(registry, "Held")
    stamp = stamped(held, 7, 8)
    admin.set_stamp_status(store, stamp, "suspended")
    stamped(other, 11, shipped=[5, 7])
    a_week_passes(registry)
    assert asked(gone) == asked(held) == [] and held.questions() == []
    # neither about files signed with a proven key nor about those that an arbiter confirmed
    assert {f["sha256"] for f in c.questions()} == {sha(3), sha(4)} and asked(c)[0]["detail"]["files"] == 2


def test_a_list_that_ends_asks_nothing_more(registry):
    c, store = own(registry, "First"), registry["app"].state.store
    stamped(c, 1, 2, 3)
    fake, real = own(registry, "Fake"), own(registry, "Real")
    s1 = stamped(fake, 10, shipped=[1])
    stamped(fake, 11, shipped=[2])
    stamped(real, 12, shipped=[2, 3])
    fake.withdraw(s1)
    store.db.execute("UPDATE owners SET status = 'suspended' WHERE id = ?", (fake.oid,))
    assert [a["detail"] for a in a_week_passes(registry)] == [{"files": 2, "owners": 1}]
    assert [f["owners"] for f in c.questions()] == [1, 1]
    # what nobody lists now is asked about when somebody does
    stamped(real, 13, shipped=[1])
    assert [a["detail"]["files"] for a in a_week_passes(registry)] == [1] and len(c.questions()) == 3


def test_a_question_that_waits_ends_with_what_it_is_about(registry):
    """It was noted that an owner is to be asked. By the time that this is done, nobody lists the file, or they claim
    it no more."""
    c, store = own(registry, "First"), registry["app"].state.store
    sid = stamped(c, 1, 2, 3)
    store.mark_asked({(c.oid, sha(s)): 0 for s in (1, 2)})
    stamped(own(registry, "Ships It"), 10, shipped=[2])
    c.disclaim(sid, [sha(2)])
    assert a_week_passes(registry) == [] and asked(c) == [] and c.questions() == []
    assert store.db.query("SELECT * FROM questions") == []
    # a stamp that is suspended meanwhile claims nothing, and is asked about once it does again
    sid = stamped(c, 4, 5)
    stamped(own(registry, "Ships It Too"), 11, shipped=[4])
    store.mark_asked({(c.oid, sha(4)): 0})
    admin.set_stamp_status(store, sid, "suspended")
    assert a_week_passes(registry) == [] and store.db.query("SELECT * FROM questions") == []
    admin.set_stamp_status(store, sid, "active")
    assert [a["detail"] for a in a_week_passes(registry)] == [{"files": 1, "owners": 1}]


def test_the_later_owner_is_told_before_signing(registry):
    lists = own(registry, "Ships It")
    stamped(lists, 10, shipped=[1, 2, 21, 22])
    stamped(own(registry, "Ships It Too"), 11, shipped=[2])
    a_week_passes(registry)
    c = own(registry, "Claims It")
    files = [made(5), made(1), made(6), made(2)]
    dry = c.register({"files": files}, title="Mine", dry_run=True)
    assert dry["listed_by_others"] == {"1": 1, "3": 2}
    assert c.registered_before({"files": files}, title="Mine")[2] == {1: 1, 3: 2}
    res = c.register({"files": files}, title="Mine", shows_listed=True)
    assert res["listed_by_others"] == {"1": 1, "3": 2}
    assert {f["sha256"] for f in c.questions()} == {sha(1), sha(2)}
    # an older client shows nothing, so its owner hears of it by an alert. And so for the files of a later upload
    old, late = own(registry, "Old Client"), own(registry, "Late Upload")
    stamped(old, 20, 21)
    sid = stamped(late, 23)
    got = late._request("POST", f"/v1/stamps/{sid}/files", {"files": [made(24), made(22)]}, sign=True)
    assert got["listed_by_others"] == {"1": 1}
    a_week_passes(registry)
    assert [[a["detail"]["files"] for a in asked(x)] for x in (old, late, c)] == [[1], [1], []]   # c's client showed it


def test_what_an_owner_said_before_comes_back_in_the_answer(registry):
    c = own(registry)
    old = stamped(c, 1, 2, 3)
    stamped(c, 4, shipped=[5, 1])
    files = [made(s) for s in (5, 1, 2, 6)]

    def before(c=c, **kw):
        res = c.register({"files": files}, title="New", **kw)
        entry = max([e["seq"] for e in c.log() if e["kind"] == "stamp.disclaimed"], default=0)
        assert set(res["let_go_before"].values()) <= {entry}   # each with the entry of the statement
        return res["listed_before"], sorted(map(int, res["let_go_before"]))
    assert before(dry_run=True) == ([0], [])   # 1 is claimed in a stamp still
    c.disclaim(old, [sha(1), sha(2)])
    assert before(dry_run=True) == ([0], [1, 2])   # the list has 1 too, and what was signed counts
    assert before(own(registry, "Another"), dry_run=True) == ([], [])
    # a later claim does not end what was signed: a program from before 0.7.10 makes one without a word. Only the
    # owner's answer, when told of the statement, counts over it (0.7.10, the last look)
    assert before() == ([0], [1, 2]) and before(dry_run=True) == ([], [1, 2])


def test_a_withdrawn_stamp_says_nothing_any_more_of_what_it_only_listed(registry):
    c, store = own(registry), registry["app"].state.store
    listed, let = stamped(c, 1, shipped=[5]), stamped(c, 2, 3)
    c.disclaim(let, [sha(2)])
    files = {"files": [made(5), made(2)]}
    res = c.register(files, title="New", dry_run=True)
    assert (res["listed_before"], list(res["let_go_before"])) == ([0], ["1"])
    c.withdraw(listed)
    c.withdraw(let)
    res = c.register(files, title="New", dry_run=True)
    assert (res["listed_before"], list(res["let_go_before"])) == ([], ["1"])   # what was signed holds (0.7.10)
    assert store.db.one("SELECT COUNT(*) AS n FROM lists")["n"] == 1


def test_an_owners_stamps_come_in_the_order_of_the_log(registry):
    """A path means the file as the newest stamp has it. Two that were made within one second came in any order, on a
    database that writes a changed row in another place."""
    c, store = own(registry), registry["app"].state.store
    sids = [stamped(c, k, version=str(k)) for k in range(1, 7)]
    store.db.execute("UPDATE stamps SET created = 1800000000")
    for sid in (sids[4], sids[0], sids[2]):
        store.db.execute("UPDATE stamps SET updated = updated + 1, title = 'Another' WHERE id = ?", (sid,))
    assert [d["id"] for d in store.stamps_for_owner(c.oid)] == sids
    assert list(letgo.titles(c, c.oid)) == sids[::-1]


def test_places_add_up_over_several_uploads(registry, monkeypatch):
    import grantstamp.client as client_mod

    stamped(own(registry, "Ships It"), 10, shipped=[1, 4, 5])
    a_week_passes(registry)
    monkeypatch.setattr(client_mod, "UPLOAD_MAX_FILES", 2)
    c = own(registry)
    files = [made(s) for s in (7, 1, 8, 9, 4, 5)]
    others = "listed_by_others"
    assert client_mod.by_places(c.register({"files": files}, title="Six", dry_run=True), others) == {1: 1, 4: 1, 5: 1}
    assert c.registered_before({"files": files}, title="Six")[2] == {1: 1, 4: 1, 5: 1}
    assert client_mod.by_places(c.register({"files": files}, title="Six"), others) == {1: 1, 4: 1, 5: 1}


def test_places_of_what_an_owner_said_before_add_up_too(registry, monkeypatch):
    import grantstamp.client as client_mod

    c, store = own(registry), registry["app"].state.store
    c.disclaim(stamped(c, 30, 4, 1, shipped=[7, 9, 5]), [sha(4), sha(1)])
    held = stamped(c, 31, 8, 6)
    case(store, held)
    c.disclaim(held, [sha(8), sha(6)])
    monkeypatch.setattr(client_mod, "UPLOAD_MAX_FILES", 2)
    files = [made(s) for s in (7, 1, 8, 9, 4, 5, 6)]
    res = c.register({"files": files}, title="Seven", dry_run=True)
    assert client_mod.said_before(res, "listed_before") == [0, 3, 5]
    one, two = (e["seq"] for e in c.log() if e["kind"] == "stamp.disclaimed")
    assert client_mod.by_places(res, "let_go_before") == {1: one, 2: two, 4: one, 6: two}
    assert client_mod.said_before(res, "held_by_case") == [2, 6]
    res = c.register({"files": [f for f in files if f["sha256"] not in (sha(8), sha(6))]}, title="Five")
    assert client_mod.said_before(res, "listed_before") == [0, 2, 4]
    assert client_mod.by_places(res, "let_go_before") == {1: one, 3: one} and "held_by_case" not in res


def test_an_owners_own_later_list_counts_too(registry):
    """That is no news of somebody else, so it is a question at once, though no alert: the client shows it."""
    c = own(registry)
    old = stamped(c, 1, 2, title="Game 1.0")
    stamped(c, 3, title="Game 1.1", shipped=[1])
    assert c.questions() == [{"sha256": sha(1), "owners": 0, "own": True, "stamps": 1, "stamp": old}]
    assert asked(c) == [] and c.claiming([sha(1), sha(9)]) == {sha(1): [old]}
    newer = stamped(c, 1, 5, title="Game 1.2")   # and claimed once more
    assert c.questions()[0]["stamps"] == 2 and [f["stamps"] for f in c.questions(newer)] == [1]
    # what a stamp lets go of is a question where another one claims it still
    c.disclaim(stamped(c, 6, 2, title="Other"), [sha(2)])
    assert {f["sha256"]: (f["own"], f["stamp"]) for f in c.questions(old)} == {
        sha(1): (True, old), sha(2): (True, old)}


def test_an_answer_holds_so_much_at_most_and_the_client_asks_for_the_rest(registry, monkeypatch):
    c, store = own(registry), registry["app"].state.store
    sids = sorted(stamped(c, 1, 2, 3 + k, title=f"Game 1.{k}") for k in range(4))
    only = store.db.one("SELECT stamp_id FROM files WHERE sha256 = ?", (sha(3),))["stamp_id"]
    stamped(own(registry, "Two"), 20, shipped=[1, 2, 3])
    stamped(own(registry, "Three"), 21, shipped=[3])
    a_week_passes(registry)
    claimed = {sha(1): sids, sha(2): sids, sha(3): [only]}
    whole = c.questions()
    assert [f["sha256"] for f in whole] == [sha(3), *sorted([sha(1), sha(2)])]   # what most owners list comes first
    assert {f["sha256"]: (f["stamps"], f["stamp"]) for f in whole} == {
        h: (len(some), some[-1]) for h, some in claimed.items()}
    assert c.claiming([sha(1), sha(2), sha(3), sha(99)]) == claimed
    asks, real = [], Client._request

    def request(self, method, path, *args, **kw):
        asks.append(path)
        return real(self, method, path, *args, **kw)
    monkeypatch.setattr(Client, "_request", request)
    for most, times in ((1, 10), (3, 4), (4, 3), (9, 2)):   # the last one finds nothing more, or says that it is one
        asks.clear()
        monkeypatch.setattr(store_module, "CLAIMS_LISTED", most)
        assert c.claiming([sha(1), sha(2), sha(3), sha(99)]) == claimed and len(asks) == times, most
    for most, times in ((1, 3), (2, 2), (3, 1)):
        asks.clear()
        monkeypatch.setattr(store_module, "QUESTIONS_READ", most)
        assert c.questions() == whole and len(asks) == times, most
    assert [f["sha256"] for f in c.questions(only)] == [f["sha256"] for f in whole]
    assert c.questions("stamp_0000000000000000") == []
    # parts that hold nothing for a stamp come before the one that does
    last = max((1, 2, 3), key=sha)
    late = stamped(c, last, 30, title="Late")
    monkeypatch.setattr(store_module, "QUESTIONS_READ", 1)
    asks.clear()
    assert [f["sha256"] for f in c.questions(late)] == [sha(last)] and len(asks) == 3
    for bad in ("x", ["a"], ["a", 1], ["a" * 65, ""], {}, None):
        with pytest.raises(RegistryError) as e:
            c._request("POST", "/v1/claiming", {"files": [sha(1)], "after": bad}, sign=True)
        assert e.value.status == 400


def test_what_was_signed_comes_in_parts_to_its_owner(registry, monkeypatch):
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, *range(1, 10))
    for some in ([1, 2], [3], [4, 5, 6], [7]):
        c.disclaim(sid, [sha(s) for s in some])
    whole = c.disclaimers(sid)
    assert [len(x["files"]) for x in whole] == [2, 1, 3, 1]
    monkeypatch.setattr(claims, "MAX_DISCLAIMED", 3)
    parts, after = [], 0
    while after is not None:
        some, after = store.disclaimers_whole(sid, after)
        parts.append([len(x["files"]) for x in some])
    assert parts == [[2, 1], [3], [1]] and c.disclaimers(sid) == whole
    # and so in a copy of the account's data, with what shows that the statement covers them
    kept = admin.export_owner(store, c.oid)["let_go_of"][sid]
    assert [(x["files"], x["salt"], x["jws"]) for x in kept] == [(x["files"], x["salt"], x["jws"]) for x in whole]
    monkeypatch.setattr(claims, "MAX_DISCLAIMED", 2)   # always one at least
    assert c.disclaimers(sid) == whole


def test_letting_go_asks_others_who_claim_it(registry):
    a, b = own(registry, "One"), own(registry, "Two")
    s1 = stamped(a, 1, 2, policy=ALIKE, exclusive=False)
    stamped(b, 1, 3, policy=ALIKE, exclusive=False)
    a_week_passes(registry)
    a.disclaim(s1, [sha(1)])
    assert b.questions() == []   # the log tells the second of that too
    a_week_passes(registry)
    assert len(asked(b)) == 1 and b.questions()[0]["owners"] == 1


def test_lists_from_before_are_asked_about_once_the_registry_starts_anew(registry):
    c, store = own(registry, "First"), registry["app"].state.store
    stamped(c, 1, 2)
    stamped(own(registry, "Second"), 10, shipped=[2])
    store.db.execute("DELETE FROM lists")   # a table that 0.7.9 does not have
    assert [a["detail"]["files"] for a in a_week_passes(registry)] == [1]
    store.db.execute("DELETE FROM questions")
    assert store.renew_lists() == [] and a_week_passes(registry) != []


# ---------------------------------------------------------------- what a case holds
def case(store, sid, status="noticed"):
    did = store.create_dispute(sid, "claimant", "c@claimant.example", "reason", [])["id"]
    store.db.execute("UPDATE disputes SET status = ?, appeal = ? WHERE id = ?", (
        status, json.dumps({"from": "upheld", "by": 9}) if status == "appealed" else None, did))
    return did


def test_what_a_case_holds_does_not_come_back_in_another_stamp(registry):
    c, store = own(registry), registry["app"].state.store

    def refused(seed):
        with pytest.raises(RegistryError) as e:
            stamped(c, 90, seed, title="Again")
        assert e.value.status == 409 and "you took these files out of your own stamp" in e.value.detail["error"]
        assert e.value.detail["existing"][0]["matched_files"] == ["file 2"] or \
            e.value.detail["existing"][0]["matched_files"] == ["#1"]
        return e.value.detail["existing"][0]["stamp"]
    # by withdrawing a stamp that a case suspended
    lost = stamped(c, 1, 2)
    did = case(store, lost, "upheld")
    store.set_stamp_status(lost, "suspended", cause={"case": did})
    c.withdraw(lost)
    assert refused(1) == lost
    # by letting go of a file while a notice is open, and by withdrawing then
    noticed = stamped(c, 3, 4, 5)
    did2 = case(store, noticed)
    c.disclaim(noticed, [sha(3)])
    assert refused(3) == noticed
    c.withdraw(noticed)
    assert refused(4) == noticed
    # another account is another matter, and so is a file that no case held
    stamped(own(registry, "Another"), 1, title="Theirs")
    free = stamped(c, 6, 7)
    c.withdraw(free)
    stamped(c, 6, title="Again")
    # once the case ends for the owner, nothing holds it any more
    store.db.execute("UPDATE disputes SET status = 'rejected' WHERE id = ?", (did2,))
    stamped(c, 3, 4, title="Back")


def test_which_cases_hold_and_what(registry):
    """One that nobody has looked at yet holds nothing: anybody can open one. What it holds is every file, also one that
    is too small to be a copy of another, however its hash is written."""
    c, store = own(registry), registry["app"].state.store
    small = entry_from_bytes(b"int small(void) { return 42; }\n" * 4, "small.c", Options(cap=REF_CAP))
    assert small["size"] < 1024
    for n, (status, holds) in enumerate((("open", False), ("noticed", True), ("answered", True), ("appealed", True),
                                         ("upheld", True), ("lapsed", True), ("rejected", False))):
        kept, gone = made(100 + n), {**small, "sha256": sha256_hex(b"%d" % n)}
        sid = c.register({"files": [kept, gone, made(200 + n)]}, title="Moonrise")["stamp"]["id"]
        case(store, sid, status)
        c.disclaim(sid, [gone["sha256"], sha(200 + n)])
        for f in (gone, {**gone, "sha256": gone["sha256"].upper()}, made(200 + n)):
            files = {"files": [made(300), f]}
            dry = c.register(files, title="Again", dry_run=True)
            assert dry.get("held_by_case") == ([1] if holds else None), status
            if holds:
                with pytest.raises(RegistryError) as e:
                    c.register(files, title="Again")
                assert e.value.status == 409 and "you took these files out of your own stamp" in str(e.value.detail)
            else:
                c.withdraw(c.register(files, title="Again")["stamp"]["id"])


def test_a_dry_run_looks_past_what_a_case_holds(registry):
    """The rest has its own conflicts, which the answer names by the places of the files that were sent."""
    c, store, other = own(registry), registry["app"].state.store, own(registry, "Someone Else")
    sid = stamped(c, 1, 2)
    case(store, sid)
    c.withdraw(sid)
    theirs = stamped(other, 1, 7, policy=ALIKE, exclusive=False)
    files = {"files": [made(s) for s in (1, 6, 7)]}
    dry = c.register(files, title="Again", policy=ALIKE, exclusive=False, dry_run=True)
    assert dry["held_by_case"] == [0]
    assert [(x["stamp"], x["copy_idx"]) for x in dry["co_owners"]] == [(theirs, [2])]


def test_the_operator_can_free_what_an_owner_took_out(registry):
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 1, 2)
    admin.set_stamp_status(store, sid, "suspended")   # with no case
    c.withdraw(sid)
    for _ in range(2):
        with pytest.raises(RegistryError):
            stamped(c, 1, title="Again")
        admin.set_stamp_status(store, sid, "suspended")   # said once more, it frees nothing
    admin.set_stamp_status(store, sid, "withdrawn")
    stamped(c, 1, title="Again")


# ---------------------------------------------------------------- numbers of files
def test_the_numbers_of_the_other_files_stay(registry):
    """A policy that cannot change names the files by their numbers among all of the stamp's."""
    a, b, store = own(registry, "One"), own(registry, "Two"), registry["app"].state.store
    s1 = stamped(a, 1, 2, 3, policy=ALIKE, exclusive=False)
    a.disclaim(s1, [sha(1)])
    stamped(b, 3, 4, policy=ALIKE, exclusive=False)
    shared = store.shared_contents(s1, a.oid, 3)
    assert [(f["sha256"], int(p)) for f, p in zip(shared, shared.place)] == [(sha(3), 2)]
    assert re.fullmatch(r"[0-9a-f]{64}", sha(3)) and isinstance(a, Client)


# ---------------------------------------------------------------- the command line
def at_terminal(shell, *argv, typed=()):
    return shell["run"]("disclaim", *argv, typed=list(typed))


def body_of(shell, path):
    return (shell["game"] / path).read_bytes()


def entry_of(shell, path):
    return entry_from_bytes(body_of(shell, path), path, Options(cap=REF_CAP))


def lister(registry, shell, *paths, name="Ships It", seed=70):
    """Another owner, whose stamp lists these files of the project as shipped and not theirs, since last week."""
    c = own(registry, name)
    sid = c.register({"files": [made(seed)], "shipped": [entry_of(shell, p)["sha256"] for p in paths]},
                     title="Other")["stamp"]["id"]
    a_week_passes(registry)
    return sid


def test_the_owner_answers_the_question_at_a_terminal(shell, registry):
    assert shell["register"](typed=THEIRS)[0] == 0
    first = shell["last"][-1]
    assert shell["register"]("--version", "2", typed=[])[0] == 0
    second = shell["last"][-1]
    done, out = at_terminal(shell)
    assert done == 0 and "Nobody lists a file that you claim as not theirs." in out
    lister(registry, shell, "src/util.py", "src/c.py")
    lister(registry, shell, "src/c.py", name="Ships It Too", seed=71)
    done, out = shell["run"]("alerts")
    assert "2 other owner(s) ship" not in out   # each was told of as it came
    assert "1 other owner(s) ship 2 file(s) that you claim, and say that they are not theirs. If you made them, " \
           "there is nothing to do." in out and "see which: grantstamp disclaim" in out
    done, out = at_terminal(shell, typed=[""])   # later
    assert done == 0 and "Other owners ship 2 files that you claim, and say that they are not theirs:" in out
    assert "\n    src/c.py   (2 other owners)\n    src/util.py   (1 other owner)\n" in out
    assert "If you made them, there is nothing to do: many projects ship what one made." in out
    assert "about to sign" not in out and last_stamp(shell, registry)["disclaimed"] == 0
    # one is theirs, and the other is not
    done, out = at_terminal(shell, typed=["o", "y", "n", "y"])
    assert done == 0 and "You are about to sign that this file is not yours. 2 stamps of yours let go of it:\n\n" \
        f"  Moonrise 2 ({second}); Moonrise ({first}):\n    src/util.py\n\nThat is for good there." in out
    assert f"  Moonrise 2 ({second}) let go of 1 file\n" in out
    for sid in (first, second):
        assert make_client(registry).stamp(sid)["disclaimed"] == 1
    kept = [json.loads(p.read_text()) for p in sorted((shell["home"] / "disclaimed").glob("*.json"))]
    assert {x["stamp"] for x in kept} == {first, second}
    assert all(x["files"] == [["src/util.py", entry_of(shell, "src/util.py")["sha256"]]] for x in kept)
    # what they said is theirs is not asked about again, unless they want to see it
    done, out = at_terminal(shell)
    assert done == 0 and "Others ship 1 file that you said is yours, and do not claim them." in out
    done, out = at_terminal(shell, "--all", typed=[""])
    assert "src/c.py   (2 other owners)" in out
    got = json.loads(shell["run"]("disclaim", "--json")[1])
    assert [(f["paths"], f["said_mine"], f["owners"], f["stamps"]) for f in got["files"]] == [
        (["src/c.py"], True, 2, 2)]


def test_nothing_is_signed_without_a_yes(shell, registry):
    assert shell["register"](typed=THEIRS)[0] == 0
    lister(registry, shell, "src/util.py")
    done, out = at_terminal(shell, typed=["n", "n"])
    assert done == 0 and "Nothing was signed." in out and last_stamp(shell, registry)["disclaimed"] == 0
    done, out = at_terminal(shell, typed=["n"])   # the terminal closes at the last question
    assert "Nothing was signed." in out and last_stamp(shell, registry)["disclaimed"] == 0
    done, out = at_terminal(shell)
    assert "Stopped. Nothing was signed." in out
    # where nobody is there, it shows them, and signs only what was named, with --yes
    done, out = shell["run"]("disclaim")
    assert done == 0 and "src/util.py" in out and "To let go of some, name them" in out
    done, out = shell["run"]("disclaim", "src/util.py")
    assert done == "nothing was signed: there is nobody to ask. To sign it, run this again with --yes"
    done, out = shell["run"]("disclaim", "src/util.py", "--json", "--yes")
    assert done == "--json only lists what others say is not theirs. Leave it out to let go of files"
    assert last_stamp(shell, registry)["disclaimed"] == 0
    done, out = shell["run"]("disclaim", "src/util.py", "--yes")
    assert done == 0 and last_stamp(shell, registry)["disclaimed"] == 1
    assert "2 files" not in out and "3 files, 1 of them no longer claimed" in shell["run"](
        "show", shell["last"][-1])[1]


def test_files_are_named_by_a_path_a_pattern_a_hash_or_a_file(shell, registry, tmp_path, monkeypatch):
    done, out = shell["register"](typed=["", "", "m", "m", "m"])
    assert done == 0, out
    sid = shell["last"][-1]
    assert last_stamp(shell, registry)["files"] == 6
    done, out = shell["run"]("disclaim", "third_party", "--yes")
    assert done == 0 and "these 2 files are not yours. A stamp of yours lets go of them:\n\n" \
        f"  Moonrise ({sid}):\n    third_party/README.txt\n    third_party/zlib.c\n" in out
    done, out = shell["run"]("disclaim", "*.pdb", "nothing.c")
    assert done.startswith('nothing was signed: no file is called "*.pdb", "nothing.c".')
    done, out = shell["run"]("disclaim", entry_of(shell, "src/shade.py")["sha256"].upper(), "--yes", "--stamp", sid)
    assert done == 0 and "src/shade.py" in out
    # on another computer nothing is kept of the paths: a file on this disk is found by its bytes
    monkeypatch.setattr("grantstamp.letgo.kept_lists", dict)
    done, out = shell["run"]("disclaim", str(shell["game"] / "src" / "c.py"), "--yes")
    assert done == 0 and f"  Moonrise ({sid}):\n    {shell['game']}/src/c.py, as it is called here\n" in out
    done, out = shell["run"]("disclaim", "src/util.py", "--path", str(shell["game"]), "--yes")
    assert done == 0 and "    src/util.py, as it is called here\n" in out
    # the last one stays, and that is said
    done, out = shell["run"]("disclaim", str(shell["game"] / "src" / "main.py"), "--yes")
    assert done == 1 and "NOT DONE for Moonrise" in out and "Withdraw it instead" in out
    assert last_stamp(shell, registry)["disclaimed"] == 5
    done, out = shell["run"]("disclaim", str(shell["game"] / "src" / "c.py"), "--yes")
    assert done == "nothing was signed: no stamp of yours claims any of those files"
    named = entry_of(shell, "src/main.py")["sha256"]
    assert f"  Moonrise ({sid}):\n    sha256 {named[:16]}...\n" in shell["run"]("disclaim", named)[1]
    done, out = shell["run"]("disclaim", "--stamp", "stamp_0000000000000000")
    assert done == "stamp_0000000000000000 is no stamp of yours here that claims anything"


def test_a_registry_without_it_cannot(shell, registry, monkeypatch):
    """One from before 0.7.10, and one whose operator has not turned it on (test_let_go_off.py)."""
    assert shell["register"](typed=THEIRS)[0] == 0
    real = Client.supports
    monkeypatch.setattr(Client, "supports", lambda self, f: f != "disclaim" and real(self, f))
    done, out = shell["run"]("disclaim")
    assert done == ("a stamp at this registry cannot let go of single files. `grantstamp withdraw <stamp>` takes a "
                    "whole stamp back")
    # and a registration tells of earlier stamps as before
    done, out = shell["register"]("--version", "2", typed=["src/util.py"])
    assert done == 0 and "`grantstamp withdraw <stamp>` takes a whole stamp back, with all of its files:" in out
    assert "src/util.py" in out and "Let go of" not in out


def test_a_registration_asks_about_what_others_list(shell, registry):
    lister(registry, shell, "src/util.py", "src/c.py", "src/main.py")
    lister(registry, shell, "src/c.py", name="Ships It Too", seed=71)
    done, out = shell["register"](typed=[*THEIRS, "o", "m", "u"])
    assert done == 0, out
    # main.py names them, so that others ship it says nothing new
    head = "Other owners ship 2 files of these too, and say that they are not theirs. If you made them, keep them"
    assert head in out and "They are shipped by up to 2 other owners too, who say that they are not theirs." in out
    assert "It is shipped by 2 other owners too, who say that it is not theirs." in out
    assert "It is shipped by another owner too, who says that it is not theirs." in out
    # by the order of their paths: c.py is theirs, and of util.py they are not sure
    stamp = last_stamp(shell, registry)
    assert stamp["files"] == 2 and stamp["shipped"] == 3
    assert stamp["report"]["questions"] == 4 and stamp["report"]["mine"] == {"files": 1}
    assert {f["sha256"]: f["said_mine"] for f in own_questions(shell)} == {
        entry_of(shell, p)["sha256"]: True for p in ("src/c.py", "src/main.py")}
    # the next release asks about what they were not sure of, and not again about the others
    done, out = shell["register"]("--version", "2", typed=["m"])
    assert done == 0 and head[:12] not in out and "It was asked about before, and you were not sure." in out
    assert last_stamp(shell, registry)["files"] == 3
    # nor where the answers file is all that is there, as in a checkout on another computer
    (shell["home"] / "mine.json").unlink()
    done, out = shell["register"]("--version", "3")
    assert done == 0 and head[:12] not in out and last_stamp(shell, registry)["files"] == 3


def test_an_own_part_that_others_list_is_asked_about_once(shell, registry):
    """The owner makes steam_api64.dll, though it has the name of a well-known part. What they said when they were told
    that others ship it too was not looked at again. So each release at a terminal asked it anew, and a "not mine"
    counted for nothing at the next one."""
    part, told = "steam_api64.dll", "Other owners ship 1 file of these too"
    for path in ("src/shade.py", "third_party/zlib.c", "third_party/README.txt"):
        (shell["game"] / path).unlink()
    lister(registry, shell, part)

    def releases(*versions, files):
        for version in versions:
            (shell["home"] / "mine.json").unlink(missing_ok=True)   # as on another computer
            done, out = shell["register"]("--version", version, typed=[])
            assert done == 0 and told not in out and last_stamp(shell, registry)["files"] == files

    def kept():
        return json.loads(shell["answers"].read_text())["parts"]
    done, out = shell["register"](typed=["1", "n"])
    assert done == 0 and told in out and last_stamp(shell, registry)["files"] == 3 and kept() == {part: "not mine"}
    releases("2", "3", files=3)   # it is left out by its name from then on
    shell["answers"].unlink()
    done, out = shell["register"]("--version", "4", typed=["1", "m"])
    assert done == 0 and told in out and last_stamp(shell, registry)["files"] == 4 and kept() == {part: "mine"}
    releases("5", "6", files=4)
    # and when they change that answer in the file, as any other
    doc = json.loads(shell["answers"].read_text())
    [question] = [q for q in doc["questions"] if q["about"] == part]
    question["answer"] = "not mine"
    shell["answers"].write_text(json.dumps(doc))
    releases("7", "8", files=3)
    assert kept() == {part: "not mine"}


def test_who_registers_at_a_terminal_hears_of_the_open_questions(shell, registry):
    """Few owners read their alerts, and the registry sends no mail."""
    assert shell["register"](typed=THEIRS)[0] == 0
    lister(registry, shell, "src/util.py")
    done, out = shell["register"]("--version", "2", typed=["u"])   # not sure about it now, and 1.0 claims it
    told = "Other owners ship 1 file that your stamps claim, and say that it is not theirs. `grantstamp disclaim` " \
           "asks you about it"
    assert done == 0 and told in out
    done, out = shell["register"]("--version", "3", typed=["m"])   # it is theirs, so nobody asks again
    assert done == 0 and told not in out
    # and when the registry cannot say it, the stamp is registered all the same
    lister(registry, shell, "src/c.py", name="Ships C", seed=72)
    shell["fail"]["/v1/questions"] = 503
    done, out = shell["register"]("--version", "4", typed=["m"])
    assert done == 0 and "registered stamp" in out and told not in out


def own_questions(shell):
    return json.loads(shell["run"]("disclaim", "--json")[1])["files"]


def test_what_others_list_stops_no_build_job(shell, registry):
    assert shell["register"](typed=THEIRS)[0] == 0
    first = shell["last"][-1]
    lister(registry, shell, "src/util.py")
    for more in ((), ("--leave-out-open",), ("--yes",), ("--batch",)):
        done, out = shell["register"]("--version", "2", *more)
        assert done == 0 and last_stamp(shell, registry)["files"] == 3, more
        assert "note: other owners ship 1 file of these too, and say that it is not theirs." in out
        assert "\n    src/util.py\n" in out
    done, out = shell["register"]("--version", "3", "--dry-run")
    assert done == 0 and "note: other owners ship 1 file of these too" in out
    # nobody may read that, so an alert says it too, once for a file
    c = own_client(shell, registry)
    assert [a["detail"]["files"] for a in asked(c)] == [1]
    for sid in {first, *shell["last"]}:
        c.withdraw(sid)
    lister(registry, shell, "src/c.py", name="Ships C", seed=72)   # who claims it now?
    assert len(asked(c)) == 1 and shell["register"]("--version", "4")[0] == 0 and len(asked(c)) == 1
    a_week_passes(registry)
    assert sorted(a["detail"]["files"] for a in asked(c)) == [1, 2]


def test_a_registry_that_goes_away_leaves_the_rest_for_the_next_time(shell, registry, monkeypatch):
    import grantstamp.client as client_mod

    assert shell["register"](typed=THEIRS)[0] == 0
    first = shell["last"][-1]
    assert shell["register"]("--version", "2", typed=[])[0] == 0
    second = shell["last"][-1]
    monkeypatch.setattr(client_mod, "GONE_WAIT", 0)
    with monkeypatch.context() as m:
        lose(m, 9)
        done, out = shell["run"]("disclaim", "src/util.py", "--yes")
    assert done == 1 and f"NOT DONE for Moonrise 2 ({second}): the registry could not be reached, or its answer was " \
        "lost. Nor for the 1 after it, which was not sent. Run this again: what was done stays done" in out
    assert make_client(registry).stamp(second)["disclaimed"] == 1
    done, out = shell["run"]("disclaim", "src/util.py", "--yes")
    assert done == 0 and f"Moonrise ({first}) let go of 1 file" in out and second not in out
    assert make_client(registry).stamp(first)["disclaimed"] == 1


def test_a_long_list_goes_in_parts_and_never_all_but_the_last_part(shell, registry, monkeypatch):
    monkeypatch.setattr(claims, "MAX_DISCLAIMED", 2)   # as 5,000 are for a stamp of more files than that
    sid = project(shell, "Long", **{f"f{i}": code(400 + i) for i in range(6)})

    def let_go():
        return make_client(registry).stamp(sid)["disclaimed"]
    refused = f"NOT DONE for Long ({sid}): the stamp would claim nothing any more. Withdraw it instead: `grantstamp " \
        f"withdraw {sid}`"
    done, out = shell["run"]("disclaim", "src", "--yes")
    assert done == 1 and refused in out and let_go() == 0
    done, out = shell["run"]("disclaim", "f[0-2].py", "--yes")
    assert done == 0 and f"Long ({sid}) let go of 3 files" in out and let_go() == 3
    assert [len(x["files"]) for x in own_client(shell, registry).disclaimers(sid)] == [2, 1]
    # what it let go of before is no claim that stays
    done, out = shell["run"]("disclaim", "f[3-5].py", "--yes")
    assert done == 1 and refused in out and let_go() == 3


def test_an_owner_of_many_stamps_waits_for_their_turn(shell, registry, monkeypatch):
    """Each stamp takes a statement of its own, and a registry takes so many a minute."""
    import grantstamp.client as client_mod

    for v in "123":
        assert shell["register"]("--version", v, typed=THEIRS if v == "1" else [])[0] == 0
    waits, limits = [], registry["settings"].limits
    monkeypatch.setattr(client_mod.time, "sleep", waits.append)
    monkeypatch.setitem(limits, "change", 1)
    done, out = shell["run"]("disclaim", "src/util.py", "--yes")
    third, second, first = reversed(shell["last"])
    assert waits == [client_mod.RATE_WAIT] * client_mod.RATE_TRIES
    assert done == 1 and f"Moonrise 3 ({third}) let go of 1 file" in out
    assert f"NOT DONE for Moonrise 2 ({second}): rate limit exceeded. Nor for the 1 after it, which was not sent. " \
        "Run this again later: what was done stays done" in out
    # with the registry's own patience it is done by itself
    monkeypatch.setattr(client_mod.time, "sleep", lambda s: limits.update(change=100_000))
    limits["change"] = 1
    done, out = shell["run"]("disclaim", "src/util.py", "--yes")
    assert done == 0 and third not in out and "2 stamps of yours let go of it" in out
    assert [make_client(registry).stamp(x)["disclaimed"] for x in (first, second, third)] == [1, 1, 1]


def own_client(shell, registry):
    from grantstamp.crypto import load_private_key

    return make_client(registry, load_private_key(shell["cli"].key_path("owner")))


def changed(shell, path="src/shade.py"):
    """The next release has another version of a file."""
    at = shell["game"] / path
    at.write_bytes(at.read_bytes() + b"\n# changed\n")


OLDER = "Earlier stamps of this project claim 1 file with other contents, at the same path as what is not yours now."


ASKS_OLDER = "Earlier stamps claim 1 file with other contents, at the same path as what is not yours. That can be an " \
             "older version of it, or a file of your own that was there before:"


def test_after_a_registration_earlier_stamps_can_let_go_too(shell, registry):
    assert shell["register"](typed=["", "", "n", "m"])[0] == 0   # shade.py is theirs, they say
    first, was = shell["last"][-1], entry_of(shell, "src/shade.py")["sha256"]
    changed(shell)
    assert shell["register"]("--version", "2", typed=["m"])[0] == 0
    second = shell["last"][-1]
    # they find that it is not. The same file goes with one word, and what was there before is asked about apart
    done, out = shell["register"]("--version", "3", typed=["src/shade.py", "y", "y", "n", "y"], last="")
    assert done == 0, out
    assert "You are asked about them once this is registered:\n" \
        f"  Moonrise 2 ({second})  1 file: src/shade.py\n\n{OLDER} You are asked about it once this is " \
        "registered.\n" in out
    assert "Earlier stamps of yours still claim 1 file that you say is not yours. Let go of it there too? [y/n]" in out
    assert f"{ASKS_OLDER}\n\n    src/shade.py   (in Moonrise ({first}))\n\nIs it yours? [y n, Enter to leave it for " \
        "now]" in out
    assert "You are about to sign that these 2 files are not yours. 2 stamps of yours let go of them:\n\n" \
        f"  Moonrise 2 ({second}):\n    src/shade.py\n\n" \
        f"  Moonrise ({first}):\n    src/shade.py   (with other contents than above)\n\nThat is for good" in out
    for sid in (first, second):
        assert make_client(registry).stamp(sid)["disclaimed"] == 1
    assert last_stamp(shell, registry)["disclaimed"] == 0
    kept = {x["stamp"]: x["files"] for x in map(json.loads, (p.read_text() for p in (
        shell["home"] / "disclaimed").glob("*.json")))}
    assert kept[first] == [["src/shade.py", was]] != kept[second]
    # nothing is asked where nothing is left to say
    done, out = shell["register"]("--version", "4", typed=["y"], last="")
    assert done == 0 and "Earlier stamps of" not in out


def test_what_lay_at_the_same_path_before_can_be_the_owners_own(shell, registry):
    """A library took the place of their own file. Nobody but them knows, so nothing says that it is not theirs, and
    Enter leaves it."""
    assert shell["register"](typed=THEIRS)[0] == 0
    (shell["game"] / "src/util.py").write_bytes(b"# Copyright (c) 2015 Rival Works\n" + code(90))
    done, out = shell["register"]("--version", "2", typed=["", "n", "y", ""], last="")
    assert done == 0 and f"{OLDER} You are asked about it once" in out and "about to sign" not in out
    assert "that you say is not yours. Let go" not in out   # no stamp claims the same file
    assert make_client(registry).stamp(shell["last"][0])["disclaimed"] == 0
    # asked again at the next release, until they say
    done, out = shell["register"]("--version", "3", typed=["y"], last="y")
    assert done == 0 and OLDER in out and ASKS_OLDER in out and "about to sign" not in out
    done, out = shell["register"]("--version", "4", typed=["y"], last="")
    assert done == 0 and "Earlier stamps of" not in out
    assert make_client(registry).stamp(shell["last"][0])["disclaimed"] == 0
    # a script only hears that it is so
    (shell["home"] / "mine.json").unlink()
    done, out = shell["register"]("--version", "5")
    assert done == 0 and "that you now say are not yours" not in out
    assert f"{OLDER} If that was not yours either, `grantstamp disclaim FILE` lets go of it.\n" in out


def test_a_copy_of_the_owners_file_in_a_folder_that_is_not_theirs(shell, registry):
    """What the owner says of the folder takes nothing from the file, neither now nor in an earlier stamp."""
    game = shell["game"]
    (game / "third_party" / "util.py").write_bytes((game / "src" / "util.py").read_bytes())
    assert shell["register"](typed=[*THEIRS, "m", "y"])[0] == 0
    assert last_stamp(shell, registry)["files"] == 3
    done, out = shell["register"]("--version", "2", typed=["y"])
    assert done == 0 and "Earlier stamps" not in out and own_questions(shell) == []


def test_a_path_means_the_file_as_the_newest_stamp_has_it(shell, registry):
    """What an earlier release had there can be the owner's own, so that is a question of its own."""
    sids = []
    for v in "123":
        assert shell["register"]("--version", v, typed=ALL_MINE if v == "1" else ["m"] if v == "2" else [])[0] == 0
        sids.append(shell["last"][-1])
        if v == "1":
            changed(shell)

    def let_go():
        return [make_client(registry).stamp(x)["disclaimed"] for x in sids]
    # a script lets go of what it named, in each stamp that has the same bytes, and is told of the rest
    done, out = shell["run"]("disclaim", "src/shade.py", "--yes")
    more = "note: earlier stamps claim 1 file with other contents, at the same path, and go on claiming it. If that " \
           "was not yours either, add --older\n"
    assert done == 0 and more in out and "2 stamps of yours let go of it" in out and let_go() == [0, 1, 1]
    # and not of the older one just because it is run again
    done, out = shell["run"]("disclaim", "src/shade.py", "--yes")
    assert done == "nothing was signed: no stamp of yours claims any of those files" and more in out
    assert let_go() == [0, 1, 1]
    # at a terminal it is a question
    done, out = at_terminal(shell, "src/shade.py", typed=[""])
    assert done == "nothing was signed: no stamp of yours claims any of those files"
    assert f"{ASKS_OLDER}\n\n    src/shade.py   (in Moonrise 1 ({sids[0]}))\n\nIs it yours? [y n, Enter to" in out
    done, out = at_terminal(shell, "src/shade.py", typed=["n", "n"])
    assert done == 0 and f"  Moonrise 1 ({sids[0]}):\n    src/shade.py\n" in out and "Nothing was signed." in out
    done, out = shell["run"]("disclaim", "src/shade.py", "--older", "--yes")
    assert done == 0 and "A stamp of yours lets go of it" in out and let_go() == [1, 1, 1]
    # a pattern means each path as the newest stamp that has it. One stamp alone has nothing older
    changed(shell, "src/util.py")
    (shell["game"] / "src" / "c.py").unlink()
    assert shell["register"]("--version", "4", typed=["n"])[0] == 0   # shade.py is still not theirs
    sids.append(shell["last"][-1])
    done, out = shell["run"]("disclaim", "src/u*.py", "src/c.py", "--stamp", sids[0])
    assert "note:" not in out and f"A stamp of yours lets go of them:\n\n  Moonrise 1 ({sids[0]}):\n" in out
    done, out = shell["run"]("disclaim", "src/u*.py", "src/c.py", "--yes")
    assert done == 0 and more in out and f"  Moonrise 4 ({sids[3]}):\n    src/util.py\n" in out
    assert f"  Moonrise 3 ({sids[2]}); Moonrise 2 ({sids[1]})" in out and "    src/c.py\n" in out


def project(shell, name, **files):
    """Another project of the same owner, registered by a script. Gives its stamp."""
    folder = shell["game"].parent / name.lower()
    for path, data in files.items():
        at = folder / "src" / f"{path}.py"
        at.parent.mkdir(parents=True, exist_ok=True)
        at.write_bytes(data)
    done, out = shell["run"]("register", str(folder), "--title", name, "--yes")
    assert done == 0, out
    return shell["last"][-1]


def test_a_file_of_another_project_at_the_same_path_is_another_file(shell, registry):
    """Both have a src/util.py. In one of them it is not theirs."""
    alpha = project(shell, "Alpha", util=code(91), main=code(92))
    assert shell["register"](typed=["", "", "n", "n", "src/util.py", "y"], last="")[0] == 0   # in Moonrise it is not
    assert "Earlier stamps" not in shell["register"]("--version", "2", typed=["y"], last="")[1]
    beta = project(shell, "Beta", util=code(93), app=code(94))
    # so a script has to say which, by the project's name or by a stamp
    done, out = shell["run"]("disclaim", "src/util.py", "--yes")
    assert done == 'nothing was signed: "src/util.py" names different files in 2 of your projects:\n\n' \
        f"    1  Beta ({beta})\n    2  Alpha ({alpha})\n\n" \
        "Say which project with --title, or name one stamp with --stamp"
    # and a person is asked
    done, out = at_terminal(shell, "src/util.py", typed=["7", ""])
    assert done == "Nothing was signed." and out.count("Which one do you mean?") == 2
    done, out = at_terminal(shell, "src/util.py", typed=["2", "n"])
    assert done == 0 and f"  Alpha ({alpha}):\n    src/util.py\n\nThat is for good" in out and "Beta (" in out
    assert "A stamp of yours lets go of it" in out and "Nothing was signed." in out
    done, out = shell["run"]("disclaim", "src/util.py", "--title", " BETA", "--yes")
    assert done == 0 and f"Beta ({beta}) let go of 1 file" in out and "Alpha" not in out
    # now one project alone has a file of that name that it claims, but the list of the other one still names it
    assert make_client(registry).stamp(alpha)["disclaimed"] == 0
    done, out = shell["run"]("disclaim", "src/util.py", "--stamp", alpha, "--yes")
    assert done == 0 and make_client(registry).stamp(alpha)["disclaimed"] == 1
    for argv, says in (
            (("--title", "Gamma"), 'no stamp of yours here that claims anything is called "Gamma"'),
            (("--title", "Beta", "--stamp", alpha), f'{alpha} is not called "Beta"'),
            (("--title", "Beta", "src/main.py"), 'nothing was signed: no file is called "src/main.py". The paths are'),
            (("--title", "Beta", "src/util.py"), "nothing was signed: no stamp of that project claims any of those"),
            (("--stamp", alpha, "src/util.py"), f"nothing was signed: {alpha} does not claim any of those files")):
        assert str(shell["run"]("disclaim", *argv)[0]).startswith(says), argv


def test_a_stamp_that_cannot_let_go_holds_up_no_other(shell, registry):
    older = project(shell, "Alpha", util=code(50), more=code(51))
    newer = project(shell, "Beta", util=code(50))
    done, out = shell["run"]("disclaim", "src/util.py", "--yes")
    assert done == 1 and f"NOT DONE for Beta ({newer}): the stamp would claim nothing any more" in out, out
    assert f"Alpha ({older}) let go of 1 file\n" in out and f"Beta ({newer}) let go" not in out
    c = own_client(shell, registry)
    assert (c.stamp(older)["disclaimed"], c.stamp(newer)["disclaimed"]) == (1, 0)


def test_a_file_with_the_same_bytes_goes_from_every_project(shell, registry):
    """The owner signs about a file, not about its place. The last page says what each stamp calls it."""
    a, b = project(shell, "Alpha", util=code(91), main=code(92)), project(shell, "Beta", tool=code(91), app=code(94))
    done, out = shell["run"]("disclaim", "src/util.py", "--yes")
    assert done == 0 and "sign that this file is not yours. 2 stamps of yours let go of it:\n\n" \
        f"  Beta ({b}):\n    src/tool.py\n\n  Alpha ({a}):\n    src/util.py\n" in out
    assert [make_client(registry).stamp(x)["disclaimed"] for x in (a, b)] == [1, 1]
    c = project(shell, "Gamma", util=code(95), main=code(96)), project(shell, "Delta", util=code(95), app=code(97))
    done, out = shell["run"]("disclaim", "src/util.py", "--stamp", c[0], "--yes")   # or from one stamp alone
    assert done == 0 and [make_client(registry).stamp(x)["disclaimed"] for x in c] == [1, 0]


def zipped(at, **files):
    import zipfile

    at.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(at, "w") as z:
        for name, data in files.items():
            z.writestr(f"{name}.py", data)


def test_every_copy_is_named_and_an_archive_goes_with_the_last_of_its_files(shell, registry, monkeypatch):
    game = shell["game"].parent / "pack"
    zipped(game / "pack.zip", inside=code(41), more=code(42))
    zipped(game / "part.zip", inside=code(41), own=code(43))
    sid = project(shell, "Pack", main=code(44), ours=code(41), tool=code(41), last=code(45))
    done, out = shell["run"]("disclaim", "src/tool.py")
    assert "    pack.zip!/inside.py, and its copies part.zip!/inside.py, src/ours.py and 1 more\n" in out
    # on another computer, by the folder: the bytes lie at each of these places
    with monkeypatch.context() as m:
        m.setattr("grantstamp.letgo.kept_lists", dict)
        for word in ("src/tool.py", "src/ours.py", "part.zip!/inside.py", "part.zip/inside.py"):
            done, out = shell["run"]("disclaim", word, "--path", str(game))
            assert "inside.py, and its copies" in out and "this file is not yours" in out, word
    # as it is printed, so it can be typed
    done, out = shell["run"]("disclaim", "pack.zip!/inside.py", "--yes")
    assert done == 0 and make_client(registry).stamp(sid)["disclaimed"] == 1 and "    pack.zip\n" not in out
    # with the rest of it the archive goes too, which holds nothing else that is claimed. Not so the other one
    done, out = shell["run"]("disclaim", "pack.zip/more.py", "--yes")
    assert done == 0 and "these 2 files are not yours" in out and "    pack.zip\n    pack.zip!/more.py\n" in out
    assert make_client(registry).stamp(sid)["disclaimed"] == 3
    done, out = shell["run"]("disclaim", "pack.zip", "--yes")
    assert done == "nothing was signed: no stamp of yours claims any of those files"
    done, out = shell["run"]("disclaim", "part.zip", "--yes")   # the archive itself, and all that is in it
    assert done == 0 and "    part.zip\n    part.zip!/own.py\n" in out


def test_a_long_last_page_shows_all_of_it_when_asked(shell, registry):
    sid = project(shell, "Many", **{f"f{i:02d}": code(200 + i) for i in range(60)}, own=code(300))
    done, out = at_terminal(shell, "f*.py", typed=["s", "n"])
    assert done == 0 and "    and 22 more\n" in out and "Sign that? [y n, s to see all] " in out
    assert out.count("    src/f59.py\n") == 1 and out.count("    src/f00.py\n") == 2 and "Nothing was signed." in out
    assert shell["run"]("disclaim", "f*.py")[1].count("    src/f59.py\n") == 1   # a script gets all of it at once
    assert make_client(registry).stamp(sid)["disclaimed"] == 0


HELD = "left out, as a case holds it: 1 file that you took out of a stamp of yours while a case about it was open"


def test_a_release_goes_on_without_what_a_case_holds(shell, registry):
    """An owner who is told that a file is somebody else's lets go of it. The next release must not fail for that."""
    assert shell["register"](typed=THEIRS)[0] == 0
    store, answers = registry["app"].state.store, shell["answers"].read_text()
    did = case(store, shell["last"][-1])
    assert shell["run"]("disclaim", "src/util.py", "--yes")[0] == 0
    done, out = shell["register"]("--version", "2", "--dry-run")
    assert done == 0 and HELD in out and "\n    src/util.py\n" in out and "2 files would be registered" in out
    assert "another stamp of yours says" not in out and shell["answers"].read_text() == answers
    done, out = shell["register"]("--version", "2")   # nobody is there
    assert done == 0 and HELD in out and out.index(HELD) < out.index("registered stamp")
    second = last_stamp(shell, registry)
    assert second["files"] == 2 and second["shipped"] == 4   # it is not theirs, as they signed
    # which the answers file knows from now on
    done, out = shell["register"]("--version", "3")
    assert done == 0 and HELD not in out and last_stamp(shell, registry)["files"] == 2
    # at a terminal too there is nothing to ask
    shell["answers"].write_text(answers)
    done, out = shell["register"]("--version", "4", typed=[])
    assert done == 0 and HELD in out and "Whose" not in out and last_stamp(shell, registry)["files"] == 2
    # and once the case has ended for them, it is asked about as any file that they let go of
    store.db.execute("UPDATE disputes SET status = 'rejected' WHERE id = ?", (did,))
    shell["answers"].write_text(answers)
    done, out = shell["register"]("--version", "5", typed=["m"])
    assert done == 0 and HELD not in out and last_stamp(shell, registry)["files"] == 3


def test_what_went_with_a_whole_stamp_is_neither_claimed_nor_listed(shell, registry):
    """The owner withdrew the stamp while a case about it was open. They never said that its files are not theirs."""
    assert shell["register"](typed=THEIRS)[0] == 0
    store, first = registry["app"].state.store, shell["last"][-1]
    did = case(store, first)
    assert shell["run"]("withdraw", first)[0] == 0
    held = "left out, as a case holds them: 3 files that you took out of a stamp of yours while a case about it was " \
           "open"
    for typed in (None, []):
        done, out = shell["register"]("--version", "2", typed=typed)
        assert done == "nothing was registered: no file is left to register" and held in out
    answers = shell["answers"].read_text()
    (shell["game"] / "src" / "new.py").write_bytes(b"# Copyright (c) 2026 Moon Harbor Games\n" + code(95))
    for version, typed in (("2", None), ("3", [])):
        done, out = shell["register"]("--version", version, *(["--yes"] if typed is None else []), typed=typed)
        assert done == 0 and held in out and "\n    src/c.py\n    src/main.py\n    src/util.py\n" in out
        now = last_stamp(shell, registry)
        assert now["files"] == 1 and now["shipped"] == 3
        listing = json.loads((shell["home"] / "reports" / f"{now['id']}.files.json").read_text())["files"]
        assert listing == {"#0": ["src/new.py", entry_of(shell, "src/new.py")["sha256"]]}
    assert "disowned" not in shell["answers"].read_text() and "disowned" not in answers
    store.db.execute("UPDATE disputes SET status = 'rejected' WHERE id = ?", (did,))
    done, out = shell["register"]("--version", "4", typed=[])
    assert done == 0 and held not in out and last_stamp(shell, registry)["files"] == 4


def test_places_stay_right_when_a_case_takes_files_out(shell, registry):
    """What the registry says of the others is by their places among all that it was asked about."""
    assert shell["register"](typed=THEIRS)[0] == 0
    case(registry["app"].state.store, shell["last"][-1])
    assert shell["run"]("disclaim", "src/c.py", "--yes")[0] == 0   # the first of them
    c = own(registry, "Someone Else")
    c.register({"files": [made(77)], "shipped": [entry_of(shell, "src/util.py")["sha256"]]}, title="Lists")
    a_week_passes(registry)
    (shell["home"] / "mine.json").unlink(missing_ok=True)
    done, out = shell["register"]("--version", "2")
    assert done == 0 and HELD in out
    assert "\n    src/c.py\n" in out.partition(HELD)[2].partition("note:")[0]
    assert "note: other owners ship 1 file of these too" in out
    assert "\n    src/util.py\n" in out.partition("note: other owners")[2]


def test_a_build_that_cannot_keep_its_answers_goes_on(shell, registry, monkeypatch):
    """As in a checkout that nobody may write to. The registry says it again at the next run."""
    from grantstamp import report

    assert shell["register"](typed=THEIRS)[0] == 0
    answers = shell["answers"].read_text()
    assert shell["run"]("disclaim", "src/util.py", "--yes")[0] == 0

    def save(self):
        raise report.AnswersError("the answers cannot be kept in /x: Read-only file system")
    monkeypatch.setattr(report.Answers, "save", save)
    for version in "23":
        done, out = shell["register"]("--version", version)
        assert done == 0 and "left out without asking: 1 file that another stamp of yours let go of." in out
        assert "note: the answers cannot be kept in /x: Read-only file system" in out
        assert last_stamp(shell, registry)["files"] == 2 and shell["answers"].read_text() == answers


def test_the_next_release_does_not_claim_again_what_was_let_go_of(shell, registry, monkeypatch, tmp_path):
    """Signed on one computer, it has to count for the release that a build job makes on another one, whose answers
    file knows nothing of it."""
    assert shell["register"](typed=THEIRS)[0] == 0
    answers = shell["answers"].read_text()
    assert shell["run"]("disclaim", "src/util.py", "--yes")[0] == 0
    done, out = shell["register"]("--version", "2", "--dry-run")
    told = "left out without asking: 1 file that another stamp of yours let go of."
    assert done == 0 and told in out and "2 files would be registered" in out
    assert shell["answers"].read_text() == answers
    done, out = shell["register"]("--version", "2")
    assert done == 0 and told in out and "\n    src/util.py\n" in out
    second = last_stamp(shell, registry)
    assert second["files"] == 2 and second["shipped"] == 4
    # the answers file has learned it, so the next one needs no registry for that
    done, out = shell["register"]("--version", "3")
    assert done == 0 and told not in out and last_stamp(shell, registry)["files"] == 2
    # at a terminal the owner is asked, and can take it back in a new stamp. The answers file keeps that, and the next
    # release follows it. One that knows nothing of it leaves the file out again, and names it (0.7.10, the last look)
    shell["answers"].write_text(answers)
    done, out = shell["register"]("--version", "4", typed=["m"])
    assert done == 0 and "It is not yours, as another stamp of yours says." in out
    assert "Other owners ship" not in out and last_stamp(shell, registry)["files"] == 3
    done, out = shell["register"]("--version", "5")
    assert done == 0 and told not in out and last_stamp(shell, registry)["files"] == 3
    shell["answers"].write_text(answers)
    done, out = shell["register"]("--version", "6")
    assert done == 0 and told in out and "\n    src/util.py\n" in out and last_stamp(shell, registry)["files"] == 2


def test_a_signed_word_counts_over_an_older_answer(shell, registry):
    """The answers file says "mine" of a folder. A file in it that the owner let go of since must not come back with the
    next release, though that file knows nothing of it."""
    zlib, told = "third_party/zlib.c", "left out without asking: 1 file that another stamp of yours let go of."
    assert shell["register"](typed=ALL_MINE)[0] == 0
    kept = shell["answers"].read_text()
    assert last_stamp(shell, registry)["shipped"] == 0 and shell["run"]("disclaim", zlib, "--yes")[0] == 0
    done, out = shell["register"]("--version", "2")
    assert done == 0 and told in out and f"\n    {zlib}\n" in out and last_stamp(shell, registry)["shipped"] == 1
    assert 'If it is yours after all, write "mine" for it into the answers file.' in out
    assert "2 files stay in as yours, as you said." in out                   # and not three, with that one
    # what that release wrote into the answers file can be answered there
    said = [x for x in json.loads(shell["answers"].read_text())["questions"] if "disowned: " in " ".join(x["why"])]
    assert [(x["about"], x["answer"]) for x in said] == [(zlib, "not mine")]
    doc = json.loads(shell["answers"].read_text())
    next(x for x in doc["questions"] if x["id"] == said[0]["id"])["answer"] = "mine"
    shell["answers"].write_text(json.dumps(doc))
    done, out = shell["register"]("--version", "3")
    assert done == 0 and told not in out and last_stamp(shell, registry)["shipped"] == 0
    # and at a terminal, on a computer whose answers file is the old one
    for sid in shell["last"]:
        assert shell["run"]("withdraw", sid)[0] == 0
    assert shell["register"]("--version", "4")[0] == 0 and shell["run"]("disclaim", zlib, "--yes")[0] == 0
    shell["answers"].write_text(kept)
    done, out = shell["register"]("--version", "5", typed=["m"])
    assert done == 0 and "    It names Mark Adler.\n" in out
    assert "    It is not yours, as another stamp of yours says.\n" in out
    assert last_stamp(shell, registry)["shipped"] == 0


def test_a_list_from_before_counts_less_than_what_the_owner_changed_since(shell, registry):
    """A stamp lists files as not theirs. Then the owner writes "mine" into the answers file, as the documents say."""
    assert shell["register"](typed=THEIRS)[0] == 0 and last_stamp(shell, registry)["files"] == 3
    test_report.answer(shell, folder="mine")
    assert shell["register"]("--version", "2")[0] == 3   # one file there names somebody by itself
    test_report.answer(shell, folder="mine", names="mine")
    done, out = shell["register"]("--version", "2")
    assert done == 0 and "another stamp of yours says" not in out and last_stamp(shell, registry)["files"] == 6


def test_that_others_list_a_file_is_news_to_a_folder_that_was_kept(shell, registry):
    assert shell["register"](typed=ALL_MINE)[0] == 0
    first = last_stamp(shell, registry)["files"]
    lister(registry, shell, "third_party/README.txt", "third_party/zlib.c")
    note = "note: other owners ship 2 files of these too, and say that they are not theirs."
    done, out = shell["register"]("--version", "2")   # nobody is there
    assert done == 0 and note in out and last_stamp(shell, registry)["files"] == first
    done, out = shell["register"]("--version", "3", typed=["o", "n", "m"])
    assert done == 0 and "Other owners ship 2 files of these too" in out
    assert "    They are shipped by another owner too, who says that they are not theirs.\n" in out
    assert "    It is shipped by another owner too, who says that it is not theirs.\n" in out
    assert last_stamp(shell, registry)["files"] == first - 1
    for more in ([], ["--batch"]):   # both are answered now, in the answers file too
        (shell["home"] / "mine.json").unlink(missing_ok=True)
        done, out = shell["register"]("--version", "4", *more, typed=None if more else [])
        assert done == 0 and "ther owners ship" not in out and last_stamp(shell, registry)["files"] == first - 1


def test_what_others_list_is_asked_of_the_right_file_after_a_late_answer(shell, registry):
    """The registry names files by their places among those that it was asked about. What the owner left out since then
    moved them, as the rest of a library of which somebody had registered two files first."""
    lib = shell["game"] / "ext" / "zlib"
    lib.mkdir(parents=True)
    for n in "abc":
        (lib / f"{n}.py").write_bytes(b"# Copyright (c) 2019 Rival Works\n" * (n != "c") + code(80 + ord(n)))
    own(registry, "Rival Works").register({"files": [entry_of(shell, f"ext/zlib/{n}.py") for n in "ab"]}, title="Lib")
    lister(registry, shell, "src/c.py")
    done, out = shell["register"](typed=["", "", "n", "m", "n", "n", "n", "m"])
    assert done == 0 and "\next/zlib/c.py\n    It lies in ext/zlib with files that you said are not yours.\n" in out
    asked = out.partition("Other owners ship 1 file of these too")[2]
    assert "\nsrc/c.py\n    It is shipped by another owner too, who says that it is not theirs.\n" in asked
    assert last_stamp(shell, registry)["files"] == 3


def test_who_lets_go_of_a_file_is_not_remembered_as_its_owner(shell, registry):
    from grantstamp import letgo

    assert shell["register"](typed=THEIRS)[0] == 0
    lister(registry, shell, "src/util.py", "src/c.py")
    assert at_terminal(shell, typed=["y"])[0] == 0 and len(letgo.said_mine()) == 2
    assert shell["run"]("disclaim", "src/util.py", "--yes")[0] == 0
    assert letgo.said_mine() == {entry_of(shell, "src/c.py")["sha256"]}


def test_nothing_is_left_when_all_of_it_was_let_go_of(shell, registry):
    assert shell["register"](typed=THEIRS)[0] == 0
    c, sid = own_client(shell, registry), shell["last"][-1]
    c.disclaim(sid, [entry_of(shell, p)["sha256"] for p in ("src/util.py", "src/c.py")])
    registry["app"].state.store.db.execute("INSERT INTO shipped (stamp_id, sha256) VALUES (?, ?)", (
        sid, entry_of(shell, "src/main.py")["sha256"]))
    c.withdraw(sid)   # which forgets its lists
    assert shell["register"]("--version", "2")[0] == 0
    c.register({"files": [made(77)], "shipped": [entry_of(shell, p)["sha256"] for p in (
        "src/util.py", "src/c.py", "src/main.py")]}, title="Other")
    c.withdraw(shell["last"][-1])
    done, out = shell["register"]("--version", "3")
    assert done == "nothing was registered: no file is left to register"


def test_a_word_taken_back_is_remembered(shell, registry):
    """Said to be theirs once more, it is not asked about again here, whoever lists it."""
    assert shell["register"](typed=THEIRS)[0] == 0
    answers = shell["answers"].read_text()
    assert shell["run"]("disclaim", "src/util.py", "--yes")[0] == 0
    shell["answers"].write_text(answers)
    assert shell["register"]("--version", "2", typed=["m"])[0] == 0 and last_stamp(shell, registry)["files"] == 3
    lister(registry, shell, "src/util.py")
    done, out = at_terminal(shell)
    assert done == 0 and "Others ship 1 file that you said is yours, and do not claim them." in out


def test_the_copy_of_an_accounts_data_holds_it(registry):
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 1, 2, 3, shipped=[9])
    c.disclaim(sid, [sha(1)])
    case(store, sid)
    c.disclaim(sid, [sha(2)])
    held = admin.export_owner(store, c.oid)
    assert held["shipped"] == {sid: sorted([sha(9), sha(1), sha(2)])} and len(held["let_go_of"][sid]) == 2
    assert held["barred"] == [{"stamp_id": sid, "sha256": sha(2)}]


def test_the_registry_hears_of_no_file_that_the_owner_keeps_to_themselves(shell, registry, monkeypatch):
    """With --no-shipped-list the registry gets nothing of a file that is not the owner's, not even its hash. The
    question about earlier stamps must not tell it either, but for those that it holds already."""
    heard, real = [], Client.claiming

    def claiming(self, shas):
        shas = set(shas)
        heard.append(shas)
        return real(self, shas)
    monkeypatch.setattr(Client, "claiming", claiming)
    (shell["game"] / "third_party" / "small.c").write_bytes(b"int small(void) { return 42; }\n" * 12)
    zlib, small = (entry_of(shell, f"third_party/{n}.c")["sha256"] for n in ("zlib", "small"))
    assert shell["register"]("--no-shipped-list", typed=THEIRS)[0] == 0
    assert heard == []
    assert shell["register"]("--version", "2", typed=[])[0] == 0
    # nor of one that is too small for the list, which says nothing of whose it is
    assert heard and all(zlib in x and small not in x for x in heard)
    assert last_stamp(shell, registry)["shipped"] == 3
    # nor of one that only a stamp at another registry claims, by the list that is kept of it here
    heard.clear()
    kept = json.loads(next((shell["home"] / "reports").glob("*.files.json")).read_text())
    other = {"stamp": "stamp_0000000000000009", "files": {"#0": ["third_party/zlib.c", zlib]}}
    (shell["home"] / "reports" / f"{other['stamp']}.files.json").write_text(json.dumps(other))
    assert kept["files"] and shell["register"]("--version", "3", "--no-shipped-list", typed=[])[0] == 0
    assert heard == []
