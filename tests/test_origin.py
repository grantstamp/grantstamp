# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""0.7.2: a stamp makes an agent refuse only when something ties the checked files to its owner (origin). What a
registrant or a checker says, a name in a certificate, and how many accounts hold a fingerprint can each take a
claim away. None of them can make one, or take one from someone else. docs/design/0.7.2-origin.md."""
import json
import time

import pytest

import pubtools as P
from conftest import make_client
from grantstamp import publisher
from grantstamp.client import Client, RegistryError
from grantstamp.claims import DECISION_TYP
from grantstamp.crypto import generate_key, jws_decode_unverified, jws_sign, public_jwk
from grantstamp.fingerprint import REF_CAP, Options, fingerprint

try:
    from fastapi.testclient import TestClient

    from grantstamp_server import admin
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.matching import COND_ALL, COND_PER_KEY, MAX_HOLDERS, first_holders, match
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed", allow_module_level=True)

POLICY = {"preset": "standard", "contact": "legal@example.com"}        # decompiling is denied
OPEN = {"preset": "open", "contact": "legal@example.com"}


@pytest.fixture(scope="module")
def ca():
    return P.Authority()


@pytest.fixture(scope="module")
def studio(ca):
    return ca.issue("Starfall Studio, Inc.")


@pytest.fixture()
def reg(tmp_path, ca, monkeypatch):
    monkeypatch.setattr(publisher, "_roots", ca.roots())                        # clients trust the test CA too
    arbiter = generate_key()
    settings = Settings(db_url=f"sqlite:///{tmp_path}/o.db", public_url="http://testserver", dev=True,
                        codesign_roots=ca.pem(tmp_path / "roots.pem"), arbiter_keys=json.dumps([public_jwk(arbiter)]))
    settings.limits = {k: v * 8 for k, v in settings.limits.items()}           # these tests open many accounts
    app = create_app(settings)
    r = {"app": app, "http": TestClient(app), "store": app.state.store}
    r["arbiter"] = Client("http://testserver", arbiter, http=r["http"], solve_pow=True)
    return r


def new_owner(reg, name, identity=None):
    c = make_client(reg, generate_key())
    oid = c.create_owner(name, public_contact="owner@example.com",
                         accept_terms=Settings(db_url="sqlite://").terms_version)["owner"]["id"]
    admin.verify_identity(reg["store"], oid, identity or name)
    return c, oid


def prove(client, oid, key, cert, ca):
    """The owner signs a fresh challenge with the certificate's key: proof that they control it."""
    return client.publisher_verify(oid, P.sign_text(client.publisher_challenge(oid)["challenge"], key, cert, [ca.mid]))


def game(tmp_path, ca, signer, folder, seed):
    d = tmp_path / folder
    d.mkdir()
    key, cert = signer
    (d / "game.exe").write_bytes(P.sign_pe(P.minimal_pe((seed * 4000).encode()), key, cert, [ca.mid]))
    (d / "notes.txt").write_text("".join(f"{seed} routine {i} moves parcel {i * 7} to depot {i % 13}\n" for i in range(400)))
    return d


def plain(tmp_path, folder, seed="indie"):
    d = tmp_path / folder
    d.mkdir()
    (d / "notes.txt").write_text("".join(f"{seed} routine {i} moves parcel {i * 7} to depot {i % 13}\n" for i in range(900)))
    (d / "tool.bin").write_bytes(b"".join(f"{seed} blob {i} {i * 31}\x00".encode() for i in range(3000)))
    return d


def programs(tmp_path, folder, seed="indie"):
    """Two Windows programs that carry no signature: the only kind of file a signed-only claim can name."""
    d = tmp_path / folder
    d.mkdir()
    for name, n in (("tool.exe", 600), ("lib.dll", 500)):
        (d / name).write_bytes(P.minimal_pe(b"".join(f"{seed} {name} routine {i} {i * 31}\x00".encode() for i in range(n))))
    return d


def flipped(src, dest):
    """A changed copy of a program: one byte of its code, so it is still a Windows program."""
    data = bytearray(src.read_bytes())
    data[700] ^= 1
    dest.write_bytes(bytes(data))
    return dest


def key_of(path):
    return publisher.read_pe(path.read_bytes())["key"]


def receipt(res):
    return jws_decode_unverified(res["receipt"])[1]


# ---------------------------------------------------------------- registration
def test_a_signature_sent_with_someone_elses_files_sets_no_earlier_stamp_aside(reg, tmp_path, ca):
    first_owner, _ = new_owner(reg, "Indie Dev")
    d = programs(tmp_path, "indie")
    first = first_owner.register(fingerprint(d, Options(cap=REF_CAP)), title="Indie", policy=OPEN)["stamp"]

    skey, scert = ca.issue("Squat Software LLC")                                # any certificate will do
    squatter, sid_ = new_owner(reg, "Squat Software", identity="Jo Squatter")
    prove(squatter, sid_, skey, scert, ca)
    x = tmp_path / "x"
    x.mkdir()
    (x / "own.exe").write_bytes(P.sign_pe(P.minimal_pe(b"squat filler " * 900), skey, scert, [ca.mid]))
    own = fingerprint(x, Options(cap=REF_CAP, signatures=True))["files"][0]
    for old_client in (False, True):
        b = fingerprint(d, Options(cap=REF_CAP))
        for e in b["files"]:      # the squatter's own signature on another owner's files: nothing ties it to them
            e["signature"] = own["signature"]
            if not old_client:
                e["signed_by"] = dict(own["signed_by"])
        res = squatter.register(b, title=f"Mine {old_client}", policy=POLICY)
        # taken at its word, and so held to it: the files count only for copies signed with the squatter's key
        assert res["signed_only"] == 2 and res["stamp"]["signed_only_files"] == 2 and not res["outranked"]

    c = make_client(reg)
    res = c.check(fingerprint(d), use="decompile")
    assert res["verdict"]["stamp"] == first["id"] and res["verdict"]["decision"] == "allow"
    assert res["matches_total"] == 1                       # no copy the squatter's key did not sign matches its stamps
    # the bytes the squatter sent carry no signature, which this client read: the claim is shown false for them.
    # A changed copy cannot show that, so there the dispute stands, and agents ask
    changed = flipped(d / "tool.exe", tmp_path / "changed.exe")
    res = c.check(fingerprint(changed), use="decompile")
    assert res["verdict"]["decision"] == "ask" and res["matches"][0]["decision"]["via"] == "contested"
    texts = plain(tmp_path, "texts", seed="texts")         # files that are not programs carry no signature to read:
    first_owner.register(fingerprint(texts, Options(cap=REF_CAP)), title="Texts", policy=OPEN)
    b = fingerprint(texts, Options(cap=REF_CAP))           # a signer sent with them is dropped, and the claim conflicts
    for e in b["files"]:
        e["signature"], e["signed_by"] = own["signature"], dict(own["signed_by"])
    with pytest.raises(RegistryError) as err:
        squatter.register(b, title="Mine too", policy=POLICY)
    assert err.value.status == 409
    q = fingerprint(d)                                     # a checker that names the squatter's key gets the squatter's
    for e in q["files"]:                                   # stamp too, for this bundle alone, and the receipt says so
        e["signed_by"] = {"key": own["signed_by"]["key"]}
    res = c.check(q, use="decompile")
    assert res["matches_total"] == 3 and receipt(res)["reported"] == {"signers": [own["signed_by"]["key"]]}


def test_one_signed_file_shows_origin_for_itself_and_for_no_other_file(reg, tmp_path, ca, studio):
    skey, scert = ca.issue("Squat Software LLC")
    squatter, sqid = new_owner(reg, "Squat Software", identity="Jo Squatter")
    prove(squatter, sqid, skey, scert, ca)
    build = game(tmp_path, ca, studio, "build", "courier-engine")            # the studio's signed build
    d = tmp_path / "sq"
    d.mkdir()
    (d / "game.exe").write_bytes((build / "game.exe").read_bytes())
    (d / "own.exe").write_bytes(P.sign_pe(P.minimal_pe(b"squat filler " * 900), skey, scert, [ca.mid]))
    b = fingerprint(d, Options(cap=REF_CAP, signatures=True))
    for e in b["files"]:
        if e["path"] == "game.exe":                 # a modified client hides whose signature the studio's file holds
            e.pop("signature", None)
            e.pop("signed_by", None)
    st = squatter.register(b, title="My Game", policy=POLICY)["stamp"]

    c = make_client(reg)
    res = c.check(fingerprint(build / "game.exe"), use="decompile")
    top = res["matches"][0]
    assert top["stamp"]["id"] == st["id"] and top["band"] == "exact"
    assert res["verdict"]["decision"] == "ask" and top["decision"]["via"] == "publisher"
    assert top["decision"]["origin"] is None and top["publisher_mismatch"]["keys"] == [key_of(build / "game.exe")]
    res = c.check(fingerprint(d / "own.exe"), use="decompile")                 # the squatter's own file is theirs
    assert res["verdict"]["decision"] == "deny" and res["matches"][0]["decision"]["origin"] == "key"

    # the studio proves its key and registers its build: the squatter's earlier stamp does not block files the
    # studio signed. They count for copies signed with the studio's key, which the studio's stamp now decides
    key, cert = studio
    real, rid = new_owner(reg, "Starfall Studio")
    prove(real, rid, key, cert, ca)
    (build / "notes.txt").unlink()
    mine = real.register(fingerprint(build, Options(cap=REF_CAP, signatures=True)), title="Courier", policy=OPEN)
    assert mine["signed_only"] == 1 and not mine["outranked"]
    res = c.check(fingerprint(build / "game.exe"), use="decompile")
    assert res["verdict"]["stamp"] == mine["stamp"]["id"] and res["verdict"]["decision"] == "allow"
    assert {m["stamp"]["id"]: m["decision"]["via"] for m in res["matches"]}[st["id"]] == "publisher"
    # a copy the studio did not sign still follows the earlier stamp, until a case decides: it asks
    changed = bytearray((build / "game.exe").read_bytes())
    changed[700] ^= 1                                       # one bit of the program: the signature no longer holds
    (tmp_path / "patched.exe").write_bytes(bytes(changed))
    res = c.check(fingerprint(tmp_path / "patched.exe"), use="decompile")
    assert res["verdict"]["stamp"] == st["id"] and res["verdict"]["decision"] == "ask"
    assert mine["stamp"]["id"] not in {m["stamp"]["id"] for m in res["matches"]}
    assert "copies signed" in reg["http"].get(f"/s/{mine['stamp']['id']}").text


def test_an_earlier_stamps_allow_asks_on_copies_a_publisher_claims_and_did_not_sign(reg, tmp_path, ca, studio):
    build = game(tmp_path, ca, studio, "build", "courier-engine")
    (build / "notes.txt").unlink()
    squatter, _ = new_owner(reg, "Squat", identity="Jo Squat")
    b = fingerprint(build, Options(cap=REF_CAP))
    for e in b["files"]:                                    # the studio's build, its signature hidden, all allowed
        e.pop("signed_by", None)
    early = squatter.register(b, title="Courier (free)", policy=OPEN)["stamp"]["id"]
    c = make_client(reg)
    changed = bytearray((build / "game.exe").read_bytes())
    changed[700] ^= 1
    (tmp_path / "patched.exe").write_bytes(bytes(changed))
    assert c.check(fingerprint(tmp_path / "patched.exe"), use="decompile")["verdict"]["decision"] == "allow"

    key, cert = studio
    real, rid = new_owner(reg, "Starfall Studio")
    prove(real, rid, key, cert, ca)
    mine = real.register(fingerprint(build, Options(cap=REF_CAP, signatures=True)), title="Courier", policy=POLICY)
    assert mine["signed_only"] == 1
    assert c.check(fingerprint(build / "game.exe"), use="decompile")["verdict"]["decision"] == "deny"
    old = fingerprint(build / "game.exe")                   # a client before 0.7.2 sends the name, and no key
    old.pop("signers")
    for e in old["files"]:
        e["signed_by"] = {"publisher": e["signed_by"]["publisher"]}
    for q in (old, fingerprint(tmp_path / "patched.exe")):  # copies the studio's key did not sign: in dispute
        res = c.check(q, use="decompile")
        assert res["verdict"]["stamp"] == early and res["verdict"]["decision"] == "ask"
        dec = res["matches"][0]["decision"]
        assert dec["via"] == "contested" and dec["owner_action"] == "allow"
        assert "in dispute" in res["verdict"]["guidance"] and receipt(res)["via"] == "contested"
    # a client from 0.7.2 to 0.7.8 passes over a signature inside another, and says that it read the file's. So its
    # word that there is none counts for nothing. That of a client that read them all does (0.7.9)
    unsigned = {**fingerprint(build / "game.exe"), "signers": "read"}
    unsigned["files"] = [{k: v for k, v in e.items() if k != "signed_by"} for e in unsigned["files"]]
    assert c.check(unsigned, use="decompile")["verdict"]["decision"] == "ask"
    assert c.check({**unsigned, "signers": "all"}, use="decompile")["verdict"]["decision"] == "allow"
    unsigned["files"] = [{**e, "signature_not_counted": True} for e in unsigned["files"]]   # it has one, of whomever
    assert c.check({**unsigned, "signers": "all"}, use="decompile")["verdict"]["decision"] == "ask"
    other = plain(tmp_path, "other", seed="other")          # the squatter's allow elsewhere is untouched
    squatter.register(fingerprint(other, Options(cap=REF_CAP)), title="Other", policy=OPEN)
    assert c.check(fingerprint(other / "tool.bin"), use="decompile")["verdict"]["decision"] == "allow"


def test_only_the_very_bytes_a_key_holder_registered_are_in_dispute(reg, tmp_path, ca):
    owner, _ = new_owner(reg, "Indie Dev")
    d = programs(tmp_path, "indie")
    first = owner.register(fingerprint(d, Options(cap=REF_CAP)), title="Indie", policy=OPEN)["stamp"]["id"]
    skey, scert = ca.issue("Squat Software LLC")
    sq, sqid = new_owner(reg, "Squat Software", identity="Jo Squatter")
    prove(sq, sqid, skey, scert, ca)
    k = publisher.read_pe(P.sign_pe(P.minimal_pe(b"x" * 64), skey, scert, [ca.mid]))["key"]
    near = tmp_path / "near"                                # slightly changed copies, sent as signed with its key
    near.mkdir()
    for f in d.iterdir():
        flipped(f, near / f.name)
    b = fingerprint(near, Options(cap=REF_CAP))
    for e in b["files"]:
        e["signed_by"] = {"key": k}
    r = sq.register(b, title="Mine", policy=POLICY)
    # Only the same bytes are copies (0.7.7), so near copies are no longer made signed-only. They are listed, and
    # the owner is told. Nothing is in dispute: checks of either file find the owner's stamp, which allows, and the
    # other, which can only ask, since nothing ties the files to its key. The verdict asks, as for any near copy.
    assert r["signed_only"] == 0 and r["in_dispute"] == 0
    assert [(x["stamp"], x["via"]) for x in r["overlaps"]] == [(first, "similar")]
    told = [a["detail"]["new_stamp"] for a in owner.alerts()["alerts"] if a["kind"] == "overlap"]
    assert told == [r["stamp"]["id"]]
    c = make_client(reg)
    for q in (fingerprint(d / "tool.exe"), fingerprint(near / "tool.exe")):   # neither the bytes it registered
        res = c.check(q, use="decompile")                                     # nor the owner's: nothing in dispute
        by = {m["stamp"]["id"]: m["decision"] for m in res["matches"]}
        assert by.pop(first)["action"] == "allow"
        assert [(v["action"], v["via"]) for v in by.values()] == [("ask", "origin")]
        assert res["verdict"]["decision"] == "ask"


def test_a_later_signed_copy_never_refuses_its_first_owner_again(reg, tmp_path, ca, studio):
    """The very bytes, registered later as signed with another account's key, are signed-only files. The first
    owner's own files, registered again, are not refused over them, and are in dispute as checks of them are
    (eleventh review of 0.7.7)."""
    owner, _ = new_owner(reg, "Indie Dev")
    d = programs(tmp_path, "indie")
    owner.register(fingerprint(d, Options(cap=REF_CAP)), title="Indie", policy=OPEN)
    key, cert = studio
    other, oid = new_owner(reg, "Starfall Studio", identity="Jo Other")
    k = prove(other, oid, key, cert, ca)["key"]
    b = fingerprint(d, Options(cap=REF_CAP))
    for e in b["files"]:                                    # the very bytes, sent as signed with that key
        e["signed_by"] = {"key": k}
    assert other.register(b, title="Mine", policy=POLICY)["signed_only"] == 2
    again = owner.register(fingerprint(d, Options(cap=REF_CAP)), title="Indie", version="2", policy=OPEN)
    assert again["stamp"]["id"] and (again["in_dispute"], again["co_owners"], again["overlaps"]) == (2, [], [])


def test_a_dispute_ends_when_the_disputing_account_no_longer_holds_the_key(reg, tmp_path, ca, studio):
    owner, _ = new_owner(reg, "Indie Dev")
    d = programs(tmp_path, "indie")
    owner.register(fingerprint(d, Options(cap=REF_CAP)), title="Indie", policy=OPEN)
    key, cert = studio
    thief, tid = new_owner(reg, "Starfall Studio", identity="Jo Thief")   # holds the studio's key, somehow
    k = prove(thief, tid, key, cert, ca)["key"]
    b = fingerprint(d, Options(cap=REF_CAP))
    for e in b["files"]:                                    # the very bytes, sent as signed with that key
        e["signed_by"] = {"key": k}
    assert thief.register(b, title="Mine", policy=POLICY)["signed_only"] == 2
    changed = flipped(d / "tool.exe", tmp_path / "changed.exe")
    c = make_client(reg)
    assert c.check(fingerprint(changed), use="decompile")["matches"][0]["decision"]["via"] == "contested"
    real, rid = new_owner(reg, "Starfall Studio")
    prove(real, rid, key, cert, ca)
    assert c.check(fingerprint(changed), use="decompile")["verdict"]["decision"] == "allow"   # two hold it: no one's
    admin.withdraw_key(reg["store"], tid, k, "the certificate's holder confirmed the studio's account")
    res = c.check(fingerprint(changed), use="decompile")    # the account ruled against disputes nothing now
    assert res["verdict"]["decision"] == "allow"


def test_a_licence_on_files_in_dispute_asks_and_says_so(reg, tmp_path, ca, studio):
    from grantstamp.tokens import issue_license

    build = game(tmp_path, ca, studio, "build", "courier-engine")
    (build / "notes.txt").unlink()
    first, fid = new_owner(reg, "Early Bird", identity="Jo Early")
    b = fingerprint(build, Options(cap=REF_CAP))
    for e in b["files"]:
        e.pop("signed_by", None)
    sid_ = first.register(b, title="Courier", policy=POLICY)["stamp"]["id"]
    key, cert = studio
    real, rid = new_owner(reg, "Starfall Studio")
    prove(real, rid, key, cert, ca)
    assert real.register(fingerprint(build, Options(cap=REF_CAP, signatures=True)), title="Courier",
                         policy=POLICY)["signed_only"] == 1
    token = issue_license(first.key, owner_id=fid, subject="Someone", stamps=[sid_], uses=["decompile"])
    changed = bytearray((build / "game.exe").read_bytes())
    changed[700] ^= 1
    (tmp_path / "patched.exe").write_bytes(bytes(changed))
    res = make_client(reg).check(fingerprint(tmp_path / "patched.exe"), use="decompile", license_tokens=[token])
    dec = res["matches"][0]["decision"]
    assert res["verdict"]["decision"] == "ask" and dec["via"] == "contested" and dec["owner_via"] == "license"
    assert "licence the user presented" in res["verdict"]["guidance"] and "policy allows" not in res["verdict"]["guidance"]


def test_a_later_stamp_on_disputed_bytes_and_the_key_holder_are_told(reg, tmp_path, ca, studio):
    build = game(tmp_path, ca, studio, "build", "courier-engine")
    (build / "notes.txt").unlink()
    key, cert = studio
    real, rid = new_owner(reg, "Starfall Studio")
    prove(real, rid, key, cert, ca)
    early, _ = new_owner(reg, "Early Bird", identity="Jo Early")
    hidden = fingerprint(build, Options(cap=REF_CAP))
    for e in hidden["files"]:
        e.pop("signed_by", None)
    early.register(hidden, title="Courier", policy=OPEN, exclusive=False)
    assert real.register(fingerprint(build, Options(cap=REF_CAP, signatures=True)), title="Courier",
                         policy=POLICY)["signed_only"] == 1
    late, _ = new_owner(reg, "Late Bird", identity="Jo Late")
    pre = late.register(hidden, title="Courier too", policy=OPEN, exclusive=False, dry_run=True)
    assert pre["in_dispute"] == 1                           # told before, and again in the answer
    got = late.register(hidden, title="Courier too", policy=OPEN, exclusive=False)
    assert got["in_dispute"] == 1
    told = [a for a in real.alerts()["alerts"] if a["kind"] == "in-dispute"]
    assert [a["detail"]["new_stamp"] for a in told] == [got["stamp"]["id"]]


def test_names_prove_nothing_and_a_file_signed_by_someone_else_carries_no_claim(reg, tmp_path, ca, studio):
    build = game(tmp_path, ca, studio, "build", "courier-engine")             # signed by Starfall Studio, Inc.
    gkey, gcert = ca.issue("Starfall Studio GmbH")                              # another company, nearly one name
    impostor, iid = new_owner(reg, "Starfall Studio", identity="Jo Impostor")
    prove(impostor, iid, gkey, gcert, ca)
    res = impostor.register(fingerprint(build, Options(cap=REF_CAP, signatures=True)), title="Courier", policy=POLICY)
    c = make_client(reg)
    assert c.check(fingerprint(build / "game.exe"), use="decompile")["verdict"]["decision"] == "no-claim"
    st = res["stamp"]
    assert res["third_party"] == 1 and st["third_party"] == {"files": 1, "publishers": ["Starfall Studio, Inc."]}
    assert "Third-party files" in reg["http"].get(f"/s/{st['id']}").text
    pre = impostor.register(fingerprint(build, Options(cap=REF_CAP, signatures=True)), title="Courier again",
                            policy=POLICY, dry_run=True)
    assert pre["third_party"] == 1 and pre["signed_by_others"] == ["Starfall Studio, Inc."]
    # the studio is not kept out by a third-party file, and its own file shows origin for it
    key, cert = studio
    real, rid = new_owner(reg, "Starfall Studio")
    prove(real, rid, key, cert, ca)
    (build / "notes.txt").unlink()                  # the impostor claimed the notes first: first come stays for them
    mine = real.register(fingerprint(build, Options(cap=REF_CAP, signatures=True)), title="Courier", policy=POLICY)
    res = c.check(fingerprint(build / "game.exe"), use="decompile")
    assert res["verdict"]["stamp"] == mine["stamp"]["id"] and res["verdict"]["decision"] == "deny"
    assert res["matches"][0]["origin"] == {"by": "key", "keys": [key_of(build / "game.exe")], "files": 1}


def test_a_stamp_whose_owner_proved_the_key_outranks_one_that_did_not(reg, tmp_path, ca, studio):
    key, cert = studio
    real, rid = new_owner(reg, "Starfall Studio")
    prove(real, rid, key, cert, ca)
    build = game(tmp_path, ca, studio, "build", "courier-engine")
    shared = dict(POLICY)
    sa = real.register(fingerprint(build, Options(cap=REF_CAP, signatures=True)), title="Courier", policy=shared,
                       exclusive=False)["stamp"]["id"]
    other, _ = new_owner(reg, "Courier Fans")                                   # a co-owner under the same policy
    b = fingerprint(build, Options(cap=REF_CAP))
    for e in b["files"]:              # a modified client hides the studio's signature, to claim the file as its own
        e.pop("signed_by", None)
    sb = other.register(b, title="Courier", policy=shared, exclusive=False)["stamp"]["id"]
    res = make_client(reg).check(fingerprint(build / "game.exe"), use="decompile")
    by = {m["stamp"]["id"]: m for m in res["matches"]}
    assert by[sa]["decision"]["action"] == "deny" and by[sb]["decision"]["via"] == "publisher"
    assert res["verdict"]["stamp"] == sa and res["verdict"]["decision"] == "deny"


def test_a_key_two_accounts_proved_shows_origin_for_neither(reg, tmp_path, ca, studio):
    key, cert = studio
    a, aid = new_owner(reg, "Starfall Studio")
    assert prove(a, aid, key, cert, ca)["standing"] is True
    build = game(tmp_path, ca, studio, "build", "courier-engine")
    a.register(fingerprint(build, Options(cap=REF_CAP, signatures=True)), title="Courier", policy=POLICY)
    c = make_client(reg)
    assert c.check(fingerprint(build / "game.exe"), use="decompile")["verdict"]["decision"] == "deny"

    b, bid = new_owner(reg, "Starfall Again", identity="Jo Insider")            # holds the same key, somehow
    assert prove(b, bid, key, cert, ca)["standing"] is False
    res = c.check(fingerprint(build / "game.exe"), use="decompile")
    assert res["verdict"]["decision"] == "ask" and res["matches"][0]["decision"]["origin"] is None
    assert any(al["kind"] == "key-contested" for al in a.alerts()["alerts"])
    assert any(al["kind"] == "key-contested" for al in b.alerts()["alerts"])
    standing = lambda: [e for e in reg["store"].log_for(aid) if e["kind"] == "owner.key_standing"]   # noqa: E731
    assert len(standing()) == 1         # logged under A too, so cached copies of A's stamp pages are dropped
    k = key_of(build / "game.exe")
    assert a.owner(aid)["codesign_keys"][0] == {**a.owner(aid)["codesign_keys"][0], "key": k, "standing": False}

    b.withdraw_codesign_key(bid, k)                                             # the account itself settles it
    assert a.owner(aid)["codesign_keys"][0]["standing"] is True and len(standing()) == 2
    assert c.check(fingerprint(build / "game.exe"), use="decompile")["verdict"]["decision"] == "deny"
    assert b.owner(bid)["codesign_keys"] == [] and (b.owner(bid).get("identity") or {}).get("level") != "publisher"

    prove(b, bid, key, cert, ca)                                                # or the operator does
    assert c.check(fingerprint(build / "game.exe"), use="decompile")["verdict"]["decision"] == "ask"
    with pytest.raises(SystemExit):
        admin.withdraw_key(reg["store"], bid, "not a key", "checked")
    got = admin.withdraw_key(reg["store"], bid, k, "the certificate's holder confirmed account A")
    assert got["settled_on"] == aid
    assert c.check(fingerprint(build / "game.exe"), use="decompile")["verdict"]["decision"] == "deny"
    withdrawn = [e for e in reg["store"].log_for(bid) if e["kind"] == "owner.key_withdrawn"]
    assert len(withdrawn) == 2
    # the operator's decision holds: the key's thief cannot contest it again from a new account
    fresh, fid = new_owner(reg, "Starfall Once More", identity="Jo Insider Again")
    with pytest.raises(RegistryError) as err:
        prove(fresh, fid, key, cert, ca)
    assert err.value.status == 409
    assert c.check(fingerprint(build / "game.exe"), use="decompile")["verdict"]["decision"] == "deny"
    assert any(e["kind"] == "owner.key_settled" for e in reg["store"].log_for(aid))
    a.withdraw_codesign_key(aid, k)                             # the holder gives it up: anyone may prove it
    assert prove(fresh, fid, key, cert, ca)["standing"] is True


def test_an_account_proves_at_most_as_many_keys_as_a_map_carries(reg, tmp_path, ca, studio):
    from grantstamp.sealmap import MAX_KEYS

    key, cert = studio
    a, aid = new_owner(reg, "Starfall Studio")
    for i in range(MAX_KEYS):
        reg["store"].add_codesign_key(aid, format(i, "064x"), "Some Studio", None)
    with pytest.raises(RegistryError) as err:
        prove(a, aid, key, cert, ca)
    assert err.value.status == 429                          # an account changes at most 100 times a day (0.7.8)
    reg["store"].db.execute("UPDATE log SET ts = ts - 86500")
    with pytest.raises(RegistryError) as err:
        prove(a, aid, key, cert, ca)
    assert err.value.status == 409
    a.withdraw_codesign_key(aid, format(0, "064x"))
    assert prove(a, aid, key, cert, ca)["standing"] is True


def test_an_upgrade_keeps_the_claims_of_files_registered_before_0_7_2(reg, tmp_path, ca, studio):
    key, cert = studio
    build = game(tmp_path, ca, studio, "build", "courier-engine")
    real, rid = new_owner(reg, "Starfall Studio")
    b = fingerprint(build, Options(cap=REF_CAP))
    for e in b["files"]:                                    # registered as 0.7.1 did: a claim, signature checked
        e.pop("signed_by", None)
    sid = real.register(b, title="Courier", policy=POLICY)["stamp"]["id"]
    store = reg["store"]
    entry = store.db.one("SELECT seq FROM stamps WHERE id = ?", (sid,))["seq"]
    assert entry
    # the database as 0.7.1 left it: its signed files carry the name 0.7.1 checked, and none of the new columns
    store.db.execute("UPDATE files SET publisher = ? WHERE stamp_id = ?",
                     (json.dumps({"publisher": "Starfall Studio, Inc.", "verified": True}), sid))
    store.db.execute("DROP INDEX files_signed")   # an index of a column that such a registry did not have
    for table, column in (("files", "third_party"), ("files", "origin"), ("files", "cond_key"), ("stamps", "seq")):
        store.db.execute(f"ALTER TABLE {table} DROP COLUMN {column}")
    settings = reg["app"].state.settings
    again = create_app(Settings(db_url=settings.db_url, public_url="http://testserver", dev=True,
                                codesign_roots=settings.codesign_roots, arbiter_keys=settings.arbiter_keys))
    http = TestClient(again)
    c = Client("http://testserver", None, http=http, solve_pow=True)
    res = c.check(fingerprint(build / "game.exe"), use="decompile")
    assert res["verdict"]["stamp"] == sid and res["verdict"]["decision"] == "ask"     # still a claim, with no origin
    assert again.state.store.db.one("SELECT seq FROM stamps WHERE id = ?", (sid,))["seq"] == entry
    owner = Client("http://testserver", real.key, http=http, solve_pow=True)
    prove(owner, rid, key, cert, ca)                        # proving the key is enough: nothing registered again
    assert c.check(fingerprint(build / "game.exe"), use="decompile")["verdict"]["decision"] == "deny"


# ---------------------------------------------------------------- checks
def test_the_checker_reports_its_files_signers_and_the_receipt_says_so(reg, tmp_path, ca, studio):
    key, cert = studio
    real, rid = new_owner(reg, "Starfall Studio")
    prove(real, rid, key, cert, ca)
    build = game(tmp_path, ca, studio, "build", "courier-engine")
    real.register(fingerprint(build, Options(cap=REF_CAP, signatures=True)), title="Courier", policy=POLICY)
    c = make_client(reg)

    q = fingerprint(build / "game.exe")
    q["files"][0]["signed_by"] = {"publisher": "Anybody At All Inc.", "issuer": "x"}   # a name alone counts for nothing
    res = c.check(q, use="decompile")
    top = res["matches"][0]
    assert res["verdict"]["decision"] == "ask" and top["decision"]["via"] == "origin" and "publisher_mismatch" not in top
    assert receipt(res)["origin"] is None and "reported" not in receipt(res)
    assert "nothing ties the files you hold to the owner" in res["verdict"]["guidance"]

    k = key_of(build / "game.exe")
    res = c.check(fingerprint(build / "game.exe"), use="decompile")
    assert res["verdict"]["decision"] == "deny"
    assert receipt(res)["origin"] == {"by": "key", "key": k} and receipt(res)["reported"] == {"signers": [k]}

    q["files"][0]["signed_by"] = {"key": "ab" * 32, "publisher": "Anybody At All Inc."}
    res = c.check(q, use="decompile")
    assert res["verdict"]["decision"] == "ask" and res["matches"][0]["decision"]["via"] == "publisher"
    assert receipt(res)["origin"] is None and receipt(res)["reported"] == {"signers": ["ab" * 32]}
    assert res["matches"][0]["publisher_mismatch"]["file_signed_by"] == ["Anybody At All Inc."]


def test_a_receipt_names_every_reported_signer_that_could_change_the_answer(reg, tmp_path, ca, studio):
    build = game(tmp_path, ca, studio, "build", "courier-engine")
    squatter, _ = new_owner(reg, "Squat", identity="Jo Squat")
    b = fingerprint(build / "game.exe", Options(cap=REF_CAP))
    for e in b["files"]:                                    # a modified client hides the studio's signature
        e.pop("signed_by", None)
    early = squatter.register(b, title="Mine", policy=POLICY)["stamp"]["id"]
    notes, _ = new_owner(reg, "Notes Author", identity="Jo Notes")
    nid = notes.register(fingerprint(build / "notes.txt", Options(cap=REF_CAP)), title="Notes", policy=OPEN)["stamp"]
    time.sleep(1.1)                                         # the notes' stamp comes first, so the verdict names it
    key, cert = studio
    real, rid = new_owner(reg, "Starfall Studio")
    prove(real, rid, key, cert, ca)
    assert real.register(fingerprint(build / "game.exe", Options(cap=REF_CAP, signatures=True)), title="Courier",
                         policy=OPEN)["signed_only"] == 1
    c = make_client(reg)
    # the reported key sets the squatter's stamp aside, so the folder is allowed. The stamp the verdict names is
    # the notes', which no signature touches: the receipt still names the key that the answer rested on
    res = c.check(fingerprint(build), use="decompile")
    assert res["verdict"]["decision"] == "allow" and res["verdict"]["stamp"] == nid["id"]
    assert receipt(res)["reported"] == {"signers": [key_of(build / "game.exe")]}
    assert receipt(res)["outranked"] == [early] and {m["stamp"]["id"] for m in res["matches"] if m.get("outranked")} == {early}
    hidden = fingerprint(build)
    for e in hidden["files"]:
        e.pop("signed_by", None)
    res = c.check(hidden, use="decompile")
    assert res["verdict"]["decision"] == "ask" and "reported" not in receipt(res) and "outranked" not in receipt(res)


def test_a_receipt_names_first_the_keys_that_the_verdict_rested_on(reg, tmp_path, ca, studio):
    """A receipt names at most 64 of the keys a caller reported. Those on the verdict's own files, and those that set a
    stamp aside, come before the others, so that a folder padded with files cannot push them out."""
    build = game(tmp_path, ca, studio, "build", "courier-engine")
    (build / "tool.bin").write_bytes(b"".join(f"tool blob {i} {i * 31}\x00".encode() for i in range(3000)))
    squatter, _ = new_owner(reg, "Squat", identity="Jo Squat")
    b = fingerprint(build / "game.exe", Options(cap=REF_CAP))
    for e in b["files"]:
        e.pop("signed_by", None)
    squatter.register(b, title="Mine", policy=POLICY)
    notes, _ = new_owner(reg, "Notes Author", identity="Jo Notes")   # the verdict: it asks, and stands first
    nid = notes.register(fingerprint(build / "notes.txt", Options(cap=REF_CAP)), title="Notes",
                         policy=POLICY)["stamp"]["id"]
    tools, _ = new_owner(reg, "Tool Author", identity="Jo Tool")
    tools.register(fingerprint(build / "tool.bin", Options(cap=REF_CAP)), title="Tool", policy=OPEN)
    key, cert = studio
    real, rid = new_owner(reg, "Starfall Studio")
    prove(real, rid, key, cert, ca)
    real.register(fingerprint(build / "game.exe", Options(cap=REF_CAP, signatures=True)), title="Courier", policy=OPEN)
    checked = fingerprint(build)
    next(e for e in checked["files"] if e["path"] == "tool.bin")["signed_by"] = {"key": "0" * 64}   # proven by no one
    res = make_client(reg).check(checked, use="decompile")
    assert res["verdict"]["stamp"] == nid and res["verdict"]["decision"] == "ask" and res["matches_total"] == 4
    assert len(receipt(res)["outranked"]) == 1
    assert receipt(res)["reported"] == {"signers": [key_of(build / "game.exe"), "0" * 64]}


def test_a_claim_with_no_origin_asks_where_its_owner_denies_and_still_allows(reg, tmp_path):
    owner, _ = new_owner(reg, "Indie Dev")
    d = plain(tmp_path, "indie")
    st = owner.register(fingerprint(d, Options(cap=REF_CAP)), title="Indie", policy=POLICY)["stamp"]
    c = make_client(reg)
    res = c.check(fingerprint(d / "tool.bin"), use="decompile")
    dec = res["matches"][0]["decision"]
    assert res["verdict"]["decision"] == "ask" and dec["via"] == "origin" and dec["owner_action"] == "deny"
    res = c.check(fingerprint(d / "tool.bin"), use="analyze")                  # the standard policy allows reading
    assert res["verdict"]["decision"] == "allow" and res["matches"][0]["decision"]["origin"] is None
    assert "has not confirmed that this content comes from the owner" in res["verdict"]["guidance"]
    assert st["id"] == res["verdict"]["stamp"]


# ---------------------------------------------------------------- arbiters
def test_an_arbiter_confirms_the_origin_of_exact_files_and_can_take_it_back(reg, tmp_path):
    owner, _ = new_owner(reg, "Indie Dev")
    d = plain(tmp_path, "indie")
    b = fingerprint(d, Options(cap=REF_CAP))
    sid = owner.register(b, title="Indie", policy=POLICY)["stamp"]["id"]
    tool = next(e["sha256"] for e in b["files"] if e["path"] == "tool.bin")
    c, arb = make_client(reg), reg["arbiter"]
    assert c.check(fingerprint(d / "tool.bin"), use="decompile")["verdict"]["decision"] == "ask"

    with pytest.raises(RegistryError) as err:                                   # only files the stamp claims
        arb.arbiter_origin(sid, "confirm-origin", ["0" * 64], "The source history matches.")
    assert err.value.status == 400
    with pytest.raises(RegistryError) as err:                                   # only listed arbiters
        Client("http://testserver", generate_key(), http=reg["http"], solve_pow=True).arbiter_origin(
            sid, "confirm-origin", [tool], "Trust me.")
    assert err.value.status == 403
    res = arb.arbiter_origin(sid, "confirm-origin", [tool], "The source history matches.")
    assert res["changed"] == 1 and res["origin_confirmed_files"] == 1
    res = c.check(fingerprint(d / "tool.bin"), use="decompile")
    assert res["verdict"]["decision"] == "deny" and res["matches"][0]["origin"] == {"by": "arbiter", "files": 1}
    assert receipt(res)["origin"] == {"by": "arbiter"}
    assert "Origin confirmed" in reg["http"].get(f"/s/{sid}").text
    changed = bytearray((d / "tool.bin").read_bytes())                          # a modified copy is not confirmed
    changed[:8] = b"CHANGED!"
    (tmp_path / "copy.bin").write_bytes(bytes(changed))
    assert c.check(fingerprint(tmp_path / "copy.bin"), use="decompile")["verdict"]["decision"] == "ask"

    public = reg["http"].get(f"/v1/stamps/{sid}/origin").json()["statements"]
    assert [s_["act"] for s_ in public] == ["confirm-origin"] and "jws" not in public[0]    # no exact file in public
    assert tool not in json.dumps(public) and public[0]["count"] == 1
    statements = owner._request("GET", f"/v1/stamps/{sid}/origin")["statements"]           # the owner gets them whole
    with pytest.raises(RegistryError) as err:                                   # a statement counts once
        arb._request("POST", f"/v1/stamps/{sid}/origin", {"statement": statements[0]["jws"]}, sign=False)
    assert err.value.status == 409
    logged = [e for e in reg["store"].log_for(sid) if e["kind"] == "stamp.origin"]
    assert len(logged) == 1

    # statements take effect in the order they were signed: one held back cannot undo a later one
    t = jws_decode_unverified(statements[0]["jws"])[1]["iat"]

    def statement(act, iat):
        return jws_sign({"registry": "http://testserver", "stamp": sid, "act": act, "files": [tool],
                         "reason": "Checked again.", "iat": iat}, arb.key, typ=DECISION_TYP)

    held_back = statement("confirm-origin", t + 1)
    with pytest.raises(RegistryError) as err:                       # older than the confirmation already applied
        arb._request("POST", f"/v1/stamps/{sid}/origin", {"statement": statement("withdraw-origin", t - 60)},
                     sign=False)
    assert err.value.status == 409
    arb._request("POST", f"/v1/stamps/{sid}/origin", {"statement": statement("withdraw-origin", t + 2)}, sign=False)
    assert c.check(fingerprint(d / "tool.bin"), use="decompile")["verdict"]["decision"] == "ask"
    with pytest.raises(RegistryError) as err:                       # signed before the withdrawal, sent after it
        arb._request("POST", f"/v1/stamps/{sid}/origin", {"statement": held_back}, sign=False)
    assert err.value.status == 409
    assert c.check(fingerprint(d / "tool.bin"), use="decompile")["verdict"]["decision"] == "ask"
    assert [s_["act"] for s_ in reg["http"].get(f"/v1/stamps/{sid}/origin").json()["statements"]] == [
        "confirm-origin", "withdraw-origin"]


# ---------------------------------------------------------------- common fingerprints
def test_later_accounts_cannot_make_an_earlier_owners_fingerprints_common(reg, tmp_path):
    owner, _ = new_owner(reg, "Indie Dev")
    lines = [f"indie routine {i} moves parcel {i * 7} to depot {i % 13}\n" for i in range(900)]
    d = tmp_path / "indie"
    d.mkdir()
    (d / "notes.txt").write_text("".join(lines))
    sid = owner.register(fingerprint(d, Options(cap=REF_CAP)), title="Indie", policy=POLICY)["stamp"]["id"]
    near = tmp_path / "near.txt"                            # a copy with every tenth line changed: a near match
    near.write_text("".join(f"edited line {i}\n" if i % 10 == 0 else x for i, x in enumerate(lines)))
    c = make_client(reg)
    before = c.check(fingerprint(near), use="decompile")["matches"][0]
    assert before["stamp"]["id"] == sid and before["band"] == "high"

    for k in range(5):        # five accounts, each holding two fifths of the lines and plenty of its own
        other, _ = new_owner(reg, f"Account {k}", identity=f"Jo {k}")
        f = tmp_path / f"a{k}.txt"
        mine = [x for i, x in enumerate(lines) if i % 5 in (k, (k + 1) % 5)]
        f.write_text("".join(mine) + "".join(f"account {k} filler {j} {j * 13} {j % 7}\n" for j in range(1200)))
        other.register(fingerprint(f, Options(cap=REF_CAP)), title=f"Mine {k}", policy=POLICY)
    after = c.check(fingerprint(near), use="decompile")["matches"]
    assert after[0]["stamp"]["id"] == sid and after[0]["band"] == "high"


def test_a_fingerprint_counts_for_the_first_owners_and_files_to_hold_it():
    owner_of = {1: "a", 2: "b", 3: "b", 4: "c", 5: "a", 6: "d"}
    assert first_holders(owner_of, owner_of, 3) == [1, 2, 3, 5]                 # a and b came first
    assert first_holders(owner_of, owner_of, 2) == [1, 5]
    many = {i: ("victim" if i == 7 else "flood") for i in range(1, MAX_HOLDERS + 900)}
    held = first_holders(many, many, 3)
    assert 7 in held and len(held) == MAX_HOLDERS                               # a flood comes after, and stops there
    # files that count only for copies signed with their key are in a lane of their own, one for each key: they
    # take no one's place, no one takes theirs, and a flood under one key leaves another key's files alone
    assert first_holders(owner_of, owner_of, 3, {4: "k1"}) == [1, 2, 3, 4, 5]
    assert first_holders(owner_of, owner_of, 3, {1: "k1", 2: "k1"}) == [1, 2, 3, 4]      # then b and c come first
    flood = {i: "flood" for i in range(1, MAX_HOLDERS + 900)} | {MAX_HOLDERS + 950: "studio", MAX_HOLDERS + 960: "x"}
    cond = {i: "kx" for i in range(1, MAX_HOLDERS + 900)} | {MAX_HOLDERS + 950: "ks"}
    held = first_holders(flood, flood, 3, cond)
    assert MAX_HOLDERS + 950 in held and MAX_HOLDERS + 960 in held and len(held) == COND_PER_KEY + 2
    # and never more files than a map's entry names, however many keys and copies there are
    many = {i: "first" for i in range(1, 5000)}
    keys = {i: f"k{i % 40}" for i in range(1, 5000) if i % 3}
    held = first_holders(many, many, 3, keys)
    assert len(held) == MAX_HOLDERS and len([f for f in held if f in keys]) == COND_ALL


def test_accounts_that_took_a_publishers_files_first_cannot_keep_its_signed_copies_from_it(reg, tmp_path, ca,
                                                                                        studio):
    build = game(tmp_path, ca, studio, "build", "courier-engine")             # the studio's signed build
    (build / "notes.txt").unlink()
    taken, squatters = [], []
    for k in range(2):          # two accounts take both first places, with a client that hides the signature
        sq, _ = new_owner(reg, f"Squat {k}", identity=f"Jo Squatter {k}")
        b = fingerprint(build, Options(cap=REF_CAP, signatures=True))
        for e in b["files"]:
            e.pop("signature", None)
            e.pop("signed_by", None)
        taken.append(sq.register(b, title=f"My Game {k}", policy=POLICY, exclusive=False)["stamp"]["id"])
        squatters.append(sq)
    key, cert = studio
    real, rid = new_owner(reg, "Starfall Studio")
    prove(real, rid, key, cert, ca)
    mine = real.register(fingerprint(build, Options(cap=REF_CAP, signatures=True)), title="Courier", policy=POLICY)
    assert mine["signed_only"] == 1
    for sq, sid_ in zip(squatters, taken):                  # each earlier owner is told
        told = [a for a in sq.alerts()["alerts"] if a["kind"] == "signed-only"]
        assert [(a["stamp_id"], a["detail"]["new_stamp"]) for a in told] == [(sid_, mine["stamp"]["id"])]
    c = make_client(reg)
    res = c.check(fingerprint(build / "game.exe"), use="decompile")             # a copy the studio signed
    assert res["verdict"]["stamp"] == mine["stamp"]["id"] and res["verdict"]["decision"] == "deny"
    assert receipt(res)["origin"] == {"by": "key", "key": key_of(build / "game.exe")}
    changed = bytearray((build / "game.exe").read_bytes())
    changed[700] ^= 1                         # a copy it did not sign follows the earlier stamps, and only asks
    (tmp_path / "patched.exe").write_bytes(bytes(changed))
    res = c.check(fingerprint(tmp_path / "patched.exe"), use="decompile")
    assert res["verdict"]["stamp"] in taken and res["verdict"]["decision"] == "ask"
    assert mine["stamp"]["id"] not in {m["stamp"]["id"] for m in res["matches"]}


def test_a_flood_of_copies_cannot_keep_a_publishers_signed_copies_from_it(reg, tmp_path, ca, studio):
    build = game(tmp_path, ca, studio, "build", "courier-engine")
    (build / "notes.txt").unlink()
    sq, _ = new_owner(reg, "Squat", identity="Jo Squat")
    one = fingerprint(build, Options(cap=REF_CAP))["files"][0]
    one.pop("signed_by", None)                              # hidden, and sent as many copies as a fingerprint holds
    sq.register({"files": [{**one, "path": f"copy{i}/game.exe"} for i in range(MAX_HOLDERS)]}, title="Courier",
                policy=POLICY)
    key, cert = studio
    real, rid = new_owner(reg, "Starfall Studio")
    prove(real, rid, key, cert, ca)
    mine = real.register(fingerprint(build, Options(cap=REF_CAP, signatures=True)), title="Courier", policy=POLICY)
    res = make_client(reg).check(fingerprint(build / "game.exe"), use="decompile")
    assert res["verdict"]["stamp"] == mine["stamp"]["id"] and res["verdict"]["decision"] == "deny"


def test_signed_only_files_take_no_place_from_a_later_co_owner(reg, tmp_path, ca):
    d = programs(tmp_path, "indie")
    first, _ = new_owner(reg, "Indie Dev")
    first.register(fingerprint(d, Options(cap=REF_CAP)), title="Indie", policy=POLICY, exclusive=False)
    skey, scert = ca.issue("Squat Software LLC")
    x, xid = new_owner(reg, "Squat Software", identity="Jo Squatter")
    prove(x, xid, skey, scert, ca)
    b = fingerprint(d, Options(cap=REF_CAP))
    for e in b["files"]:                    # sent as signed with its own key: signed-only, for that key's copies
        e["signed_by"] = {"key": publisher.read_pe(P.sign_pe(P.minimal_pe(b"x" * 64), skey, scert, [ca.mid]))["key"]}
    assert x.register(b, title="Mine", policy=OPEN)["signed_only"] == 2
    co, _ = new_owner(reg, "Co Owner", identity="Jo Co")    # a co-owner under the same policy, still second
    co_sid = co.register(fingerprint(d, Options(cap=REF_CAP)), title="Indie too", policy=POLICY,
                         exclusive=False)["stamp"]["id"]
    res = make_client(reg).check(fingerprint(d / "tool.exe"), use="decompile")
    assert co_sid in [m["stamp"]["id"] for m in res["matches"]]


def test_a_policy_change_waits_for_a_co_owner_of_any_file_however_many_the_stamp_holds(reg, tmp_path):
    import hashlib
    import os

    d = tmp_path / "shared"
    d.mkdir()
    (d / "lib.bin").write_bytes(b"".join(f"shared blob {i} {i * 17}\x00".encode() for i in range(2000)))
    co, _ = new_owner(reg, "Co Owner")
    co.register(fingerprint(d, Options(cap=REF_CAP)), title="Shared", policy=OPEN, exclusive=False)
    big, _ = new_owner(reg, "Big Owner")
    filler = [{"path": f"f{i}", "size": 4096, "kind": "binary", "sha256": hashlib.sha256(os.urandom(16)).hexdigest()}
              for i in range(5000)]
    shared = fingerprint(d, Options(cap=REF_CAP))["files"][0]           # its 5,001st file is the shared one
    sid_ = big.register({"files": filler + [shared]}, title="Big", policy=OPEN, exclusive=False)["stamp"]["id"]
    assert big.set_policy(sid_, POLICY).get("pending") is True


def test_suspended_stamps_take_no_place_from_a_live_stamp_in_the_conflict_check(reg, tmp_path):
    d = plain(tmp_path, "indie")
    for k in range(2):                                      # two early stamps, both suspended after a case
        sq, _ = new_owner(reg, f"Squat {k}", identity=f"Jo Squat {k}")
        sid_ = sq.register(fingerprint(d, Options(cap=REF_CAP)), title=f"Indie {k}", policy=POLICY,
                           exclusive=False)["stamp"]["id"]
        admin.set_stamp_status(reg["store"], sid_, "suspended")
    author, _ = new_owner(reg, "Indie Dev")
    mine = author.register(fingerprint(d, Options(cap=REF_CAP)), title="Indie", policy=OPEN)["stamp"]["id"]
    late, _ = new_owner(reg, "Squat 3", identity="Jo Squat 3")
    with pytest.raises(RegistryError) as err:               # the author's exclusive stamp still blocks a newcomer
        late.register(fingerprint(d, Options(cap=REF_CAP)), title="Mine now", policy=POLICY)
    assert err.value.status == 409 and [x["stamp"] for x in err.value.detail["existing"]] == [mine]
    res = make_client(reg).check(fingerprint(d / "tool.bin"), use="decompile")
    assert res["verdict"]["stamp"] == mine and res["verdict"]["decision"] == "allow"


def test_third_party_files_neither_hold_nor_weaken_anything(reg, tmp_path, ca, studio):
    owner, _ = new_owner(reg, "Indie Dev")
    d = programs(tmp_path, "indie")
    sid = owner.register(fingerprint(d, Options(cap=REF_CAP)), title="Indie", policy=POLICY)["stamp"]["id"]
    build = game(tmp_path, ca, studio, "build", "courier-engine")
    sig = fingerprint(build / "game.exe", Options(cap=REF_CAP, signatures=True))["files"][0]
    third = []
    for k in range(3):           # copies sent as someone else's signed files are listed, and claim nothing
        other, _ = new_owner(reg, f"Account {k}", identity=f"Jo {k}")
        b = fingerprint(d, Options(cap=REF_CAP))
        for e in b["files"]:
            e["signature"], e["signed_by"] = sig["signature"], dict(sig["signed_by"])
        third.append(other.register(b, title=f"Copy {k}", policy=OPEN))
    res = make_client(reg).check(fingerprint(d / "tool.exe"), use="decompile")
    assert [m["stamp"]["id"] for m in res["matches"]] == [sid] and res["matches"][0]["band"] == "exact"
    assert match(reg["store"], fingerprint(d / "tool.exe"))[0]["evidence"]["exact_files"] == 1
    assert [x["third_party"] for x in third] == [2, 2, 2]
