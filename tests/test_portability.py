# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""What an owner can carry from one registry to another: an identity attestation, and stamps with
their place in line. A registry checks what it is shown against the peers its operator listed.

Each registry here has an address of its own, so every check that compares addresses is tested."""

import base64
import json
import re
import shutil

import pytest
from fastapi.testclient import TestClient

from conftest import FakeVerifier
from grantstamp import claims, note, portable, witness
from grantstamp.client import Client, RegistryError
from grantstamp.crypto import (generate_key, jwk_to_public_key, jws_sign, jws_verify, private_key_to_pem, public_jwk,
                               thumbprint)
from grantstamp.fingerprint import fingerprint
from grantstamp.httpsig import sign_request
from grantstamp.util import canonical_json, digest_json, now, sha256_hex

try:
    from grantstamp_server import admin
    from grantstamp_server import app as app_module
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
except ImportError:  # pragma: no cover
    create_app = None

pytestmark = pytest.mark.skipif(create_app is None, reason="grantstamp-server not installed")


def _registry(tmp_path, name, *, witness_vkey=None, peers=""):
    url = f"http://{name}.test"
    s = Settings(db_url=f"sqlite:///{tmp_path}/{name}.db", public_url=url, dev=True,
                 require_identity=False, registry_key_pem=private_key_to_pem(generate_key()).decode(),
                 log_origin=f"{name}.example/log", peers=peers,
                 witness_policy=f"witness G {witness_vkey}; quorum G" if witness_vkey else "")
    app = create_app(s, verifier=FakeVerifier())
    app.state.log_tree.push_client = None
    return {"app": app, "http": TestClient(app, base_url=url), "settings": s, "store": app.state.store, "url": url}


def at(reg, key=None):
    """A client of this registry, at the registry's own address."""
    return Client(reg["url"], key, http=reg["http"], solve_pow=True)


def owner_at(reg, key, name="Starfall Studio"):
    c = at(reg, key)
    return c, c.create_owner(name, "legal@starfall.example", None)["owner"]["id"]


def peer_entry(reg):
    return {"url": reg["url"], "policy": reg["http"].get("/v1/log/policy").text,
            "jwks": reg["http"].get("/.well-known/grantstamp").json()["jwks"]}


@pytest.fixture()
def pair(tmp_path):
    w_text, w_vkey = witness.new_key("github.com/x/witness")
    a = _registry(tmp_path, "a", witness_vkey=w_vkey)
    b = _registry(tmp_path, "b", witness_vkey=w_vkey, peers=json.dumps([peer_entry(a)]))
    return {"a": a, "b": b, "witness": witness.load_signer(w_text), "tmp": tmp_path}


def register_and_keep(c, path, bundles, **kw):
    def keep(sid, i, upload):
        (bundles / sid).mkdir(parents=True, exist_ok=True)
        (bundles / sid / f"{i}.json").write_text(json.dumps(upload))

    return c.register(fingerprint(path), keep=keep, **kw)["stamp"]["id"]


def cosign(pair, reg):
    policy = note.Policy.parse(reg["http"].get("/v1/log/policy").text)
    state = witness.State(pair["tmp"] / f"w-{reg['url'].split('//')[1]}.json")
    witness.cosign_once(reg["url"], policy.logs, state, pair["witness"], http=reg["http"])


def ticket_for(reg, key, oid, to, stamps, *, iat=None, exp=None, iss=None):
    """A ticket signed with a registry's own key, to test what a destination refuses."""
    t = now()
    payload = {"iss": iss or reg["url"], "sub": thumbprint(key), "owner": oid, "to": to, "stamps": stamps,
               "iat": t if iat is None else iat, "exp": t + 3600 if exp is None else exp}
    return jws_sign(payload, reg["store"].registry_key(), typ=portable.MOVE_TYP)


def ticket_stamps(reg, ticket):
    return jws_verify(ticket, lambda kid: reg["store"].registry_key().public_key(), typ=portable.MOVE_TYP)[1]["stamps"]


def game_folder(tmp, builds):
    folder = tmp / "game"
    folder.mkdir()
    for name in ("release", "debug_O0", "size_Os"):
        shutil.copy(builds[name], folder / f"starfall_{name}")
    return folder


# ---------------------------------------------------------------- identity
def test_an_identity_attestation_travels_with_the_owners_key(pair):
    a, b = pair["a"], pair["b"]
    key = generate_key()
    at_a, oid_a = owner_at(a, key)
    with pytest.raises(RegistryError) as e:
        at_a.identity_attestation(oid_a)
    assert e.value.status == 404                                   # nothing checked yet, nothing to attest
    admin.verify_identity(a["store"], oid_a, "Starfall Studio", "https://starfall.example/about")
    token = at_a.identity_attestation(oid_a)["attestation"]

    at_b, oid_b = owner_at(b, key)
    ident = at_b.present_attestation(oid_b, token)["identity"]
    assert ident["level"] == "attested" and ident["attested_level"] == "operator" and ident["attested_by"] == a["url"]
    assert ident["name"] == "Starfall Studio" and ident["label"].endswith("This registry did not check it.")
    assert b["http"].get(f"/v1/owners/{oid_b}").json()["identity"]["level"] == "attested"
    with pytest.raises(RegistryError) as e:                        # what B did not check, B does not attest
        at_b.identity_attestation(oid_b)
    assert e.value.status == 404
    assert b["store"].codesign_keys(oid_b) == []                   # shown, never counted as proof
    b["store"].db.execute("UPDATE identities SET expires = 1 WHERE owner_id = ?", (oid_b,))
    assert b["store"].identity(oid_b) is None                      # an expired attestation stops counting
    assert b["store"].erase_identity(oid_b) == 1                   # and an erasure still reaches it
    assert b["store"].db.one("SELECT 1 AS x FROM identities WHERE owner_id = ?", (oid_b,)) is None

    other, oid_other = owner_at(b, generate_key(), "Someone Else")
    with pytest.raises(RegistryError) as e:                        # a key the presenter does not hold
        other.present_attestation(oid_other, token)
    assert e.value.status == 403

    t = 2_000_000_000
    stale = jws_sign({"iss": a["url"], "sub": thumbprint(key), "owner": oid_a, "level": "operator", "iat": 1, "exp": 2},
                     a["store"].registry_key(), typ=claims.IDENTITY_TYP)
    with pytest.raises(RegistryError) as e:
        at_b.present_attestation(oid_b, stale)
    assert e.value.status == 400 and "expired" in str(e.value.detail)
    forged = jws_sign({"iss": a["url"], "sub": thumbprint(key), "owner": oid_a, "level": "publisher", "iat": 1, "exp": t},
                      b["store"].registry_key(), typ=claims.IDENTITY_TYP)
    with pytest.raises(RegistryError) as e:                        # signed, but not by the peer's pinned key
        at_b.present_attestation(oid_b, forged)
    assert e.value.status == 400
    relayed = jws_sign({"iss": a["url"], "sub": thumbprint(key), "owner": oid_a, "level": "attested", "iat": now(),
                        "exp": now() + 3600}, a["store"].registry_key(), typ=claims.IDENTITY_TYP)
    with pytest.raises(RegistryError) as e:                        # an attestation of an attestation counts for nothing
        at_b.present_attestation(oid_b, relayed)
    assert e.value.status == 400

    lonely = _registry(pair["tmp"], "c")
    at_c, oid_c = owner_at(lonely, key)
    with pytest.raises(RegistryError) as e:                        # a registry that lists no peers accepts none
        at_c.present_attestation(oid_c, token)
    assert e.value.status == 400 and "peer" in str(e.value.detail)


# ---------------------------------------------------------------- moving stamps
def test_a_stamp_moves_as_it_is_now_with_every_upload_once(pair, builds, monkeypatch):
    import grantstamp.client as client_mod

    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    monkeypatch.setattr(client_mod, "UPLOAD_MAX_FILES", 1)         # one file an upload: a stamp of three uploads
    key = generate_key()
    at_a, oid_a = owner_at(a, key)
    sid = register_and_keep(at_a, game_folder(pair["tmp"], builds), bundles, title="Starfall Courier", version="0.9.4",
                            kind="game", description="A courier game.", policy={"preset": "standard"}, listed=False)
    assert sorted(p.name for p in (bundles / sid).iterdir()) == ["0.json", "1.json", "2.json"]
    at_a.set_policy(sid, {"preset": "open"})                       # the owner's later changes move with the stamp
    at_a.set_listed(sid, True)
    cosign(pair, a)
    doc = portable.build_export(at_a, oid_a, bundles=bundles)
    item = doc["stamps"][0]
    assert item["stamp"] == sid and len(item["uploads"]) == 3 and len(item["claims"]) == 2
    assert doc["owner"]["attestation"] is None

    at_b, oid_b = owner_at(b, key)
    ticket = at_a.move_ticket(oid_a, b["url"], [sid])["ticket"]
    moved = at_b.import_stamp(a["url"], ticket, item)["stamp"]
    origin = moved["origin"]
    assert origin["stamp"] == sid and origin["log"] == "a.example/log" and origin["registry"] == a["url"]
    assert origin["witnessed"] is not None and "bitcoin" not in origin and origin["anchored"] is False
    assert moved["listed"] and moved["kind"] == "game" and moved["description"] == "A courier game."
    assert moved["policy"] == a["store"].stamp(sid)["policy"] and moved["files"] == 3
    assert b["store"].moved_here("a.example/log", sid) == moved["id"]   # kept by the log, whatever its address
    later = [json.loads(r["payload"])["origin"] for r in b["store"].db.query(
        "SELECT o.payload FROM log l JOIN log_openings o ON o.seq = l.seq WHERE l.kind = 'stamp.files' AND l.subject = ?",
        (moved["id"],))]
    assert len(later) == 2 and all(o["witnessed"] for o in later)    # each upload keeps its own time
    rep = at_b.audit([moved["id"]], witness=None, check_dns=False)
    assert rep["ok"] and rep["stamps"][0]["owner_signed"] and not rep["stamps"][0]["problems"]
    with pytest.raises(RegistryError) as e:                        # once, ever
        at_b.import_stamp(a["url"], ticket, item)
    assert e.value.status == 409 and "once" in str(e.value.detail)
    with pytest.raises(RegistryError) as e:                        # and a stamp that moved in does not move on
        at_b.move_ticket(oid_b, a["url"], [moved["id"]])
    assert e.value.status == 409 and "moves once" in json.dumps(e.value.detail)

    fresh = _registry(pair["tmp"], "d", peers=json.dumps([peer_entry(a)]))
    at_d, _ = owner_at(fresh, key)
    ticket_d = at_a.move_ticket(oid_a, fresh["url"], [sid])["ticket"]
    reverted = json.loads(json.dumps(item))
    reverted["claims"] = reverted["claims"][:1]                     # without the later change of listing
    with pytest.raises(RegistryError) as e:
        at_d.import_stamp(a["url"], ticket_d, reverted)
    assert e.value.status == 400 and "do not end" in str(e.value.detail)
    older = json.loads(json.dumps(item))
    older["policy"] = {"preset": "standard"}                        # the policy at registration
    with pytest.raises(RegistryError) as e:
        at_d.import_stamp(a["url"], ticket_d, older)
    assert e.value.status == 400 and "differs" in str(e.value.detail)


def test_a_stamp_moves_with_what_it_lists_as_shipped_and_what_it_says_of_the_report(pair, builds):
    """Both stand on the owner's word (0.7.9): the list is in the upload that they signed, and the claim counts it."""
    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    key = generate_key()
    at_a, oid_a = owner_at(a, key)
    said = {"digest": "sha256:" + "a" * 64, "questions": 2, "open": 0, "mine": {"names": 1}, "names": 0}

    def keep(sid, i, upload):
        (bundles / sid).mkdir(parents=True, exist_ok=True)
        (bundles / sid / f"{i}.json").write_text(json.dumps(upload))
    bundle = {**fingerprint(game_folder(pair["tmp"], builds)), "shipped": ["b" * 64, "c" * 64]}
    sid = at_a.register(bundle, title="Starfall Courier", report=said, keep=keep)["stamp"]["id"]
    cosign(pair, a)
    item = portable.build_export(at_a, oid_a, bundles=bundles)["stamps"][0]
    assert item["uploads"][0]["bundle"]["shipped"] == ["b" * 64, "c" * 64]
    at_b, _ = owner_at(b, key)
    ticket = at_a.move_ticket(oid_a, b["url"], [sid])["ticket"]
    for wrong in (["b" * 64], ["b" * 64, "d" * 64], None):         # taken from, or changed, on the way
        odd = json.loads(json.dumps(item))
        odd["uploads"][0]["bundle"]["shipped"] = wrong
        with pytest.raises(RegistryError) as e:
            at_b.import_stamp(a["url"], ticket, odd)
        assert e.value.status == 400
    moved = at_b.import_stamp(a["url"], ticket, item)["stamp"]
    assert moved["shipped"] == 2 and moved["report"] == said and moved["files"] == 3
    rows = b["store"].db.query("SELECT sha256 FROM shipped ORDER BY sha256")
    assert [r["sha256"] for r in rows] == ["b" * 64, "c" * 64]
    assert at_b.audit([moved["id"]], witness=None, check_dns=False)["ok"]


def _made(seed):
    from grantstamp.fingerprint import REF_CAP, Options
    from grantstamp.fingerprint.bundle import entry_from_bytes

    text = "\n\n".join(f"def step_{seed}_{j}(a, b):\n    return (a * {seed * 37 + j} + b) % {9000 + seed * j}"
                       for j in range(40))
    return entry_from_bytes(text.encode(), f"f{seed}.py", Options(cap=REF_CAP))


def test_a_stamp_moves_without_what_its_owner_let_go_of(pair, monkeypatch):
    """What the owner signed about files that are not theirs moves along, and the ticket names it. So the new registry
    does not claim those files again, whatever the exact uploads hold (0.7.10)."""
    import grantstamp.client as client_mod

    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    for reg in (a, b):   # it asks more often than an owner may
        reg["settings"].limits.update(dict.fromkeys(reg["settings"].limits, 100_000))
    monkeypatch.setattr(client_mod, "UPLOAD_MAX_FILES", 2)
    key = generate_key()
    at_a, oid_a = owner_at(a, key)
    files = [_made(s) for s in range(1, 6)]
    shas = [f["sha256"] for f in files]

    def keep(sid, i, upload):
        (bundles / sid).mkdir(parents=True, exist_ok=True)
        (bundles / sid / f"{i}.json").write_text(json.dumps(upload))
    sid = at_a.register({"files": files}, title="Starfall Courier", keep=keep)["stamp"]["id"]
    plain = at_a.register({"files": [_made(9)]}, title="Plain", keep=keep)["stamp"]["id"]
    at_a.disclaim(sid, [shas[1]])
    at_a.disclaim(sid, [shas[2], shas[4]])
    cosign(pair, a)
    doc = {x["stamp"]: x for x in portable.build_export(at_a, oid_a, bundles=bundles)["stamps"]}
    item = doc[sid]
    assert [x["files"] for x in item["disclaimers"]] == [[shas[1]], sorted([shas[2], shas[4]])]
    assert "disclaimers" not in doc[plain]
    got = at_a.move_ticket(oid_a, b["url"], [sid, plain])
    said = jws_verify(got["ticket"], lambda kid: a["store"].registry_key().public_key(), typ=portable.MOVE_TYP)[1]
    # a registry from before 0.7.10 reads "stamps" alone, so it says that the ticket does not name this one
    assert set(said["stamps"]) == {plain} and set(said["reduced"]) == {sid} and got["refused"] == {}
    assert said["reduced"][sid]["disclaimers"] == [portable.token_digest(x["claim"]) for x in item["disclaimers"]]
    # and a client from before does not say that it sends them along, so it gets no ticket for it
    old = at_a._request("POST", f"/v1/owners/{oid_a}/move", {"to": b["url"], "stamps": [sid, plain]}, sign=True)
    assert "only grantstamp 0.7.10 or later moves such a stamp" in old["refused"][sid]

    at_b, _ = owner_at(b, key)
    one, two = item["disclaimers"]
    for wrong, why in (([], "does not hold all that the owner signed"), ([one], "does not hold all"),
                       ([two, one], "does not hold all"), ([one, two, two], "or one twice"),
                       ([one, {**two, "files": [shas[2]]}], "about other files"),
                       ([one, {**two, "files": [shas[2], shas[3]]}], "about other files"),
                       ([one, {**two, "salt": "0" * 32}], "about other files"),
                       ([one, {**two, "salt": "x" * 32}], "lacks its salt"), ([one, {**two, "files": []}], "lacks"),
                       ([one, {**two, "claim": one["claim"]}], "about other files"),
                       ([one, {**two, "claim": item["uploads"][0]["claim"]}], "does not verify"),
                       ([one, {**two, "claim": 7}], "cannot be read"), ("x", "must list"), ([7], "cannot be read")):
        odd = json.loads(json.dumps({**item, "disclaimers": wrong}))
        with pytest.raises(RegistryError) as e:
            at_b.import_stamp(a["url"], got["ticket"], odd)
        assert e.value.status == 400 and why in str(e.value.detail), (wrong, e.value.detail)
    moved = at_b.import_stamp(a["url"], got["ticket"], item)["stamp"]
    assert moved["disclaimed"] == 3 and moved["files"] == 5
    store = b["store"]
    rows = {r["sha256"]: r for r in store.db.query("SELECT * FROM files WHERE stamp_id = ?", (moved["id"],))}
    assert [s for s in shas if rows[s]["third_party"] == 2] == [shas[1], shas[2], shas[4]]
    assert store.db.one("SELECT COUNT(*) AS n FROM feats WHERE file_id = ?", (rows[shas[1]]["id"],))["n"] == 0
    for i, f in enumerate(files):
        hit = at_b.check({"files": [f]}, use="port")["matches"]
        assert [m["stamp"]["id"] for m in hit] == ([] if i in (1, 2, 4) else [moved["id"]])
    assert at_b.disclaimers(moved["id"])[0]["files"] == [shas[1]]
    rep = at_b.audit([moved["id"]], witness=None, check_dns=False)
    assert rep["ok"] and rep["stamps"][0]["let_go"] == 3 and not rep["stamps"][0]["problems"]
    seq = store.db.one("SELECT seq FROM upload_commits WHERE stamp_id = ?", (moved["id"],))["seq"]
    assert store.upload_commitment(seq, moved["id"]) is not None   # its leaves open there
    assert at_b.import_stamp(a["url"], got["ticket"], doc[plain])["stamp"]["disclaimed"] == 0
    # there, the owner can let go of more
    assert at_b.disclaim(moved["id"], [shas[0]])["stamp"]["disclaimed"] == 4
    assert at_b.audit([moved["id"]], witness=None, check_dns=False)["ok"]


def test_a_move_takes_no_statement_about_another_stamp_or_about_files_that_it_never_held(pair):
    """As from a registry that logged such a one itself. So its log and its ticket name it, and only what the owner
    signed, and the exact uploads, tell."""
    a, b, bundles, key, salt = pair["a"], pair["b"], pair["tmp"] / "bundles", generate_key(), "0" * 32
    for reg in (a, b):
        reg["settings"].limits.update(dict.fromkeys(reg["settings"].limits, 100_000))
    at_a, oid = owner_at(a, key)
    at_b, _ = owner_at(b, key)

    def keep(sid, i, upload):
        (bundles / sid).mkdir(parents=True, exist_ok=True)
        (bundles / sid / f"{i}.json").write_text(json.dumps(upload))

    def stamp(*seeds):
        return at_a.register({"files": [_made(s) for s in seeds]}, title=f"Of {seeds[0]}", keep=keep)["stamp"]["id"]
    other = stamp(9)
    for n, (sid, sha, about) in enumerate((
            (stamp(1, 2), _made(1)["sha256"], None), (stamp(3, 4), _made(3)["sha256"], other),
            (stamp(5, 6), "f" * 64, None))):
        jws = claims.sign(key, "disclaim", stamp=about or sid, files=claims.disclaimed_digest([sha], salt), n=1)
        a["store"].keep_disclaimers(sid, oid, [([sha], thumbprint(public_jwk(key)), jws, salt)])
        cosign(pair, a)
        item = next(x for x in portable.build_export(at_a, oid, bundles=bundles)["stamps"] if x["stamp"] == sid)
        assert len(item["disclaimers"]) == 1
        ticket = at_a.move_ticket(oid, b["url"], [sid])["ticket"]
        if n == 0:
            assert at_b.import_stamp(a["url"], ticket, item)["stamp"]["disclaimed"] == 1
            continue
        why = "about another stamp" if about else "names a file that the stamp does not hold"
        with pytest.raises(RegistryError) as e:
            at_b.import_stamp(a["url"], ticket, item)
        assert e.value.status == 400 and why in str(e.value.detail)


def test_a_move_needs_a_valid_ticket_for_the_owners_current_key_and_the_exact_upload(pair, builds):
    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    key = generate_key()
    at_a, oid_a = owner_at(a, key)
    sid = register_and_keep(at_a, builds["release"], bundles, title="Starfall Courier", policy={"preset": "standard"})
    cosign(pair, a)
    item = portable.build_export(at_a, oid_a, bundles=bundles)["stamps"][0]
    ticket = at_a.move_ticket(oid_a, b["url"], [sid])["ticket"]
    bound = ticket_stamps(a, ticket)
    at_b, _ = owner_at(b, key)

    thief, _ = owner_at(b, generate_key(), "Thief")                 # someone else, even with the file and the ticket
    with pytest.raises(RegistryError) as e:
        thief.import_stamp(a["url"], ticket, item)
    assert e.value.status == 403 and "another key" in str(e.value.detail)

    t = now()
    for bad, words in (
            (ticket_for(a, key, oid_a, b["url"], bound, iat=t - 9 * 86400, exp=t - 86400), "expired"),
            (ticket_for(a, key, oid_a, b["url"], bound, exp=t + 2 * 3600), "not valid"),       # over an hour
            (ticket_for(a, key, oid_a, b["url"], bound, iat=t + 3600, exp=t + 7200), "not valid"),   # from the future
            (ticket_for(a, key, oid_a, b["url"], bound, iss="http://elsewhere.test"), "another registry"),
            (ticket_for(a, key, oid_a, "http://c.test", bound), "another destination"),
            (ticket_for(a, key, oid_a, b["url"], {"stm_other": bound[sid]}), "does not name this stamp"),
            (ticket_for(b, key, oid_a, b["url"], bound), "does not verify")):              # not the peer's key
        with pytest.raises(RegistryError) as e:
            at_b.import_stamp(a["url"], bad, item)
        assert e.value.status == 403 and words in str(e.value.detail), (words, e.value.detail)
    with pytest.raises(RegistryError) as e:                         # a registry it does not list
        at_b.import_stamp("http://c.test", ticket, item)
    assert e.value.status == 400 and "peer" in str(e.value.detail)

    tampered = json.loads(json.dumps(item))
    tampered["uploads"][0]["bundle"]["files"][0]["sha256"] = "0" * 64   # another file under the same claim
    with pytest.raises(RegistryError) as e:
        at_b.import_stamp(a["url"], ticket, tampered)
    assert e.value.status == 400 and "differs" in str(e.value.detail)
    without = json.loads(json.dumps(item))
    without["uploads"][0]["bundle"] = None
    with pytest.raises(RegistryError) as e:
        at_b.import_stamp(a["url"], ticket, without)
    assert e.value.status == 400 and "as it was sent" in str(e.value.detail)
    forged = json.loads(json.dumps(item))
    forged["uploads"][0]["entry"]["ts"] -= 86400 * 365             # backdated: the entry no longer adds up
    with pytest.raises(RegistryError) as e:
        at_b.import_stamp(a["url"], ticket, forged)
    assert e.value.status == 400

    second = register_and_keep(at_a, builds["debug_O0"], bundles, title="Starfall Courier (debug)",
                               policy={"preset": "standard"})
    case = at(a).dispute(second, "Someone", "someone@example.org", "This build is mine.")["id"]
    got = at_a.move_ticket(oid_a, b["url"], [sid, second])           # anyone can open a case: that alone blocks nothing
    assert sorted(ticket_stamps(a, got["ticket"])) == sorted([sid, second]) and not got["refused"]
    assert ticket_stamps(a, got["ticket"])[second]["open_cases"] == [case]   # but the destination is told of it
    admin.issue_notice(a["store"], case, 14, "legal@starfall.example")
    got = at_a.move_ticket(oid_a, b["url"], [sid, second])           # once an arbiter acts on it, the stamp stays
    assert list(ticket_stamps(a, got["ticket"])) == [sid] and "under way" in got["refused"][second]
    at_a.respond(case, "It is ours.")
    admin.resolve_dispute(a["store"], case, "rejected", "No proof was shown.")
    assert not at_a.move_ticket(oid_a, b["url"], [sid, second])["refused"]   # decided for the owner
    admin.set_stamp_status(a["store"], sid, "suspended")           # the origin no longer lets it go
    with pytest.raises(RegistryError) as e:
        at_a.move_ticket(oid_a, b["url"], [sid])
    assert e.value.status == 409 and "suspended" in json.dumps(e.value.detail)


def recover(reg, oid, new, *, wait=False):
    """Replace an owner's key, as an operator who checked who asks would. With wait, the recovery is approved
    and waits to take effect. The request goes straight to the store: asking through the API is rate-limited
    for anyone, and is tested elsewhere."""
    c = at(reg, new)
    rid = reg["store"].create_recovery(oid, thumbprint(new), public_jwk(new))["id"]
    admin.approve_recovery(reg["store"], rid, "video call, showed the studio's registration", days=1 if wait else 0)
    if not wait:
        reg["app"].state.sweep()
        assert c.recovery(rid)["status"] == "done"
    return c, rid


def test_stamps_signed_before_a_key_recovery_move_only_where_the_old_key_was_known(pair, builds):
    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    old, new = generate_key(), generate_key()
    at_a, oid_a = owner_at(a, old)
    _, oid_b = owner_at(b, old)                                     # an account at B too, before the key was lost
    sid = register_and_keep(at_a, builds["release"], bundles, title="Starfall Courier", policy={"preset": "standard"})
    cosign(pair, a)
    at(a, generate_key()).recovery_request(oid_a)                   # anyone can ask: that alone blocks nothing
    assert at_a.move_ticket(oid_a, b["url"], [sid])["ticket"]
    _, rid = recover(a, oid_a, new, wait=True)                      # proven, and waiting to take effect: blocks
    with pytest.raises(RegistryError) as e:
        at_a.move_ticket(oid_a, b["url"], [sid])
    assert e.value.status == 409 and "recovery" in str(e.value.detail)
    at_a.recovery_cancel(rid)                                       # the current key cancels it: it may be a thief
    with pytest.raises(RegistryError) as e:
        at_a.move_ticket(oid_a, b["url"], [sid])
    assert e.value.status == 409 and "cancelled" in str(e.value.detail)
    a["store"].db.execute("UPDATE recoveries SET cancelled = cancelled - 8 * 86400 WHERE id = ?", (rid,))
    assert at_a.move_ticket(oid_a, b["url"], [sid])["ticket"]       # a week later the stamps may move again
    _, rid = recover(a, oid_a, new, wait=True)
    a["store"].db.execute("UPDATE recoveries SET effective = 1 WHERE id = ?", (rid,))
    a["app"].state.sweep()
    replacing = at(a, new)
    assert replacing.recovery(rid)["status"] == "done"
    recover(b, oid_b, new)                                          # B saw the old key replaced too

    item = portable.build_export(replacing, oid_a, bundles=bundles)["stamps"][0]
    moved = at(b, new).import_stamp(a["url"], replacing.move_ticket(oid_a, b["url"], [sid])["ticket"], item)["stamp"]
    assert "keys" not in moved["origin"]
    rep = at(b, new).audit([moved["id"]], witness=None, check_dns=False)
    assert rep["ok"] and rep["stamps"][0]["owner_signed"] and not rep["stamps"][0]["problems"]

    third = _registry(pair["tmp"], "c", peers=json.dumps([peer_entry(a)]))
    owner_at(third, new)                                            # C never knew the old key as this owner's
    with pytest.raises(RegistryError) as e:
        at(third, new).import_stamp(a["url"], replacing.move_ticket(oid_a, third["url"], [sid])["ticket"], item)
    assert e.value.status == 400 and "knew that key" in str(e.value.detail)


def test_a_peer_cannot_give_an_owners_stamp_to_another_account(pair, builds):
    """What a malicious or compromised peer could sign: a ticket for the thief's key, for the owner's stamp."""
    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    victim, thief = generate_key(), generate_key()
    at_a, victim_oid = owner_at(a, victim)
    sid = register_and_keep(at_a, builds["release"], bundles, title="Starfall Courier", policy={"preset": "standard"})
    cosign(pair, a)
    item = portable.build_export(at_a, victim_oid, bundles=bundles)["stamps"][0]
    bound = ticket_stamps(a, at_a.move_ticket(victim_oid, b["url"], [sid])["ticket"])
    thief_at_b, _ = owner_at(b, thief, "Not Starfall")
    forged = ticket_for(a, thief, victim_oid, b["url"], bound)
    forged_keys = jws_sign({**json.loads(base64.urlsafe_b64decode(forged.split(".")[1] + "==")),
                            "keys": [{**public_jwk(victim), "kid": thumbprint(victim)}]},
                           a["store"].registry_key(), typ=portable.MOVE_TYP)
    for ticket in (forged, forged_keys):                            # keys a peer names count for nothing
        with pytest.raises(RegistryError) as e:
            thief_at_b.import_stamp(a["url"], ticket, item)
        assert e.value.status == 400 and "does not verify with this owner's keys here" in str(e.value.detail)
    victim_at_b, _ = owner_at(b, victim)                            # and the owner can still move it there
    assert victim_at_b.import_stamp(a["url"], at_a.move_ticket(victim_oid, b["url"], [sid])["ticket"], item)["stamp"]


def test_each_upload_moves_once_and_in_log_order(pair, builds, monkeypatch):
    import grantstamp.client as client_mod

    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    monkeypatch.setattr(client_mod, "UPLOAD_MAX_FILES", 1)
    key = generate_key()
    at_a, oid_a = owner_at(a, key)
    sid = register_and_keep(at_a, game_folder(pair["tmp"], builds), bundles, title="Starfall Courier",
                            policy={"preset": "standard"})
    cosign(pair, a)
    item = portable.build_export(at_a, oid_a, bundles=bundles)["stamps"][0]
    at_b, _ = owner_at(b, key)
    ticket = at_a.move_ticket(oid_a, b["url"], [sid])["ticket"]
    for uploads in (item["uploads"] + [item["uploads"][1]], [item["uploads"][0], item["uploads"][2], item["uploads"][1]]):
        changed = {**item, "uploads": json.loads(json.dumps(uploads))}
        with pytest.raises(RegistryError) as e:
            at_b.import_stamp(a["url"], ticket, changed)
        assert e.value.status == 400 and "log order" in str(e.value.detail)
    assert at_b.import_stamp(a["url"], ticket, item)["stamp"]["files"] == 3


def test_a_moved_stamp_that_meets_a_conflict_goes_to_a_case(pair, builds):
    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    key = generate_key()
    at_a, oid_a = owner_at(a, key)
    sid = register_and_keep(at_a, builds["release"], bundles, title="Starfall Courier", policy={"preset": "standard"})
    cosign(pair, a)
    item = portable.build_export(at_a, oid_a, bundles=bundles)["stamps"][0]
    first = item["uploads"][0]                                     # as if anchored, with a block number nobody checked
    first["anchor"] = {"size": first["inclusion"]["size"], "bitcoin": 123456, "ots": base64.b64encode(b"x").decode()}
    ticket = at_a.move_ticket(oid_a, b["url"], [sid])["ticket"]

    early, _ = owner_at(b, generate_key(), "Early Bird")            # someone registered the same build at B
    local = early.register(fingerprint(builds["release"]), title="Courier", policy={"preset": "standard"})["stamp"]["id"]
    at_b, _ = owner_at(b, key)
    with pytest.raises(RegistryError) as e:
        at_b.import_stamp(a["url"], ticket, item)
    detail = e.value.detail
    assert e.value.status == 409 and detail["cases"] and detail["existing"][0]["stamp"] == local
    case = b["http"].get(f"/v1/disputes/{detail['cases'][0]}").json()
    assert case["stamp_id"] == local and case["status"] == "open"
    reason = b["store"].dispute(detail["cases"][0])["reason"]
    assert "123456" not in reason and "did not check" in reason     # no claim the registry cannot back
    assert b["store"].stamp(local)["status"] == "active"           # nothing changes until a person decides
    keys = {k["kid"]: k for k in b["http"].get("/.well-known/grantstamp").json()["jwks"]["keys"]}
    _h, refusal = jws_verify(detail["refusal"], lambda kid: jwk_to_public_key(keys[kid]) if kid in keys else None,
                             typ=claims.REFUSAL_TYP)
    assert refusal["origin"]["stamp"] == sid and refusal["cases"] == detail["cases"]
    assert refusal["origin"]["anchored"] is True and "bitcoin" not in refusal["origin"]
    with pytest.raises(RegistryError) as e:                        # trying again opens no second case
        at_b.import_stamp(a["url"], ticket, item)
    assert e.value.detail["cases"] == detail["cases"]


def test_a_moved_stamp_that_only_prose_finds_is_stored_and_its_owner_told(pair):
    """Prose does not by itself refuse a registration (0.7.5), nor a move: a moved stamp that only prose finds high
    in an earlier stamp opens no case. The earlier owner is told, and the answer lists it (fifteenth review)."""
    import random
    import textwrap

    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    rng = random.Random(5)
    words = ["river", "stone", "lantern", "harbour", "meadow", "orchard", "candle", "window", "silver", "thunder",
             "willow", "garden", "anchor", "letter", "mirror", "valley", "feather", "copper", "winter", "harvest"]
    text = "\n".join(textwrap.wrap(" ".join(rng.choice(words) + str(rng.randrange(1000)) for _ in range(3000)), 72))
    early, _ = owner_at(b, generate_key(), "Early Bird")
    book = pair["tmp"] / "early" / "book.txt"
    book.parent.mkdir()
    book.write_text(text)
    local = early.register(fingerprint(book), title="Book", policy={"preset": "standard"})["stamp"]["id"]
    copy = pair["tmp"] / "copy" / "copy.txt"
    copy.parent.mkdir()
    copy.write_text(textwrap.fill(" ".join(text.split()), 61))      # reflowed: every line changes
    key = generate_key()
    at_a, oid_a = owner_at(a, key)
    sid = register_and_keep(at_a, copy, bundles, title="Copy", policy={"preset": "standard"})
    cosign(pair, a)
    item = portable.build_export(at_a, oid_a, bundles=bundles)["stamps"][0]
    at_b, _ = owner_at(b, key)
    res = at_b.import_stamp(a["url"], at_a.move_ticket(oid_a, b["url"], [sid])["ticket"], item)
    assert [(x["stamp"], x["via"]) for x in res["overlaps"]] == [(local, "prose")]
    assert [al["detail"]["new_stamp"] for al in early.alerts()["alerts"] if al["kind"] == "prose-overlap"] == \
        [res["stamp"]["id"]]
    assert not b["store"].db.query("SELECT id FROM disputes WHERE stamp_id = ?", (local,))


def test_a_moved_stamp_with_more_files_than_one_check_holds_still_meets_its_conflicts(pair, monkeypatch):
    from grantstamp_server.matching import MAX_QUERY_FILES

    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    files = [{"path": f"f{i}", "sha256": "%064x" % (i + 7), "size": 4096} for i in range(MAX_QUERY_FILES + 200)]
    early, _ = owner_at(b, generate_key(), "Early Bird")
    local = early.register({"files": files[-1:]}, title="One file", policy={"preset": "standard"})["stamp"]["id"]

    def keep(sid_, i, upload):
        (bundles / sid_).mkdir(parents=True, exist_ok=True)
        (bundles / sid_ / f"{i}.json").write_text(json.dumps(upload))

    key = generate_key()
    at_a, oid_a = owner_at(a, key)
    sid = at_a.register({"files": files}, title="Big", policy={"preset": "open"}, keep=keep)["stamp"]["id"]
    cosign(pair, a)
    item = portable.build_export(at_a, oid_a, bundles=bundles)["stamps"][0]
    assert len(item["uploads"]) >= 2
    at_b, _ = owner_at(b, key)
    may_cost, real = [], app_module.match
    monkeypatch.setattr(app_module, "match", lambda *a, budget, **k: may_cost.append(budget.max_cost) or real(
        *a, budget=budget, **k))
    with pytest.raises(RegistryError) as e:              # the matching file is in the second part
        at_b.import_stamp(a["url"], at_a.move_ticket(oid_a, b["url"], [sid])["ticket"], item)
    assert e.value.status == 409 and e.value.detail["existing"][0]["stamp"] == local
    assert may_cost == [2 * b["settings"].max_cost] * 2  # as much for each part of its files (0.7.8)


def test_a_case_cites_the_upload_that_holds_the_matching_files(pair, builds, monkeypatch):
    import os
    import grantstamp.client as client_mod

    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    monkeypatch.setattr(client_mod, "UPLOAD_MAX_FILES", 1)
    folder = pair["tmp"] / "game"
    folder.mkdir()
    shutil.copy(builds["release"], folder / "a_starfall")
    (folder / "z_levels.dat").write_bytes(os.urandom(48_000))     # added in the second upload
    key = generate_key()
    at_a, oid_a = owner_at(a, key)
    sid = register_and_keep(at_a, folder, bundles, title="Starfall Courier", policy={"preset": "standard"})
    cosign(pair, a)
    item = portable.build_export(at_a, oid_a, bundles=bundles)["stamps"][0]
    assert len(item["uploads"]) >= 2
    early, _ = owner_at(b, generate_key(), "Early Bird")            # someone registered only the second file at B
    early.register(fingerprint(folder / "z_levels.dat"), title="Levels", policy={"preset": "standard"})
    at_b, _ = owner_at(b, key)
    with pytest.raises(RegistryError) as e:
        at_b.import_stamp(a["url"], at_a.move_ticket(oid_a, b["url"], [sid])["ticket"], item)
    reason = b["store"].dispute(e.value.detail["cases"][0])["reason"]
    second_seq = item["uploads"][1]["entry"]["seq"]
    assert f"in entry {second_seq} of" in reason and "no later than" in reason


def test_a_case_cites_every_upload_of_a_conflict_however_short_its_list_is(pair, monkeypatch):
    """An answer that names many stamps lists only the first files that match each. The case is for a person to
    decide, so it names every log entry that holds one (0.7.8)."""
    import grantstamp.client as client_mod
    import grantstamp_server.app as app_module

    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    monkeypatch.setattr(client_mod, "UPLOAD_MAX_FILES", 25)
    monkeypatch.setattr(app_module, "MAX_LISTED", 1)
    files = [{"path": f"f{i}", "sha256": "%064x" % (i + 7), "size": 4096} for i in range(70)]

    def keep(sid_, i, upload):
        (bundles / sid_).mkdir(parents=True, exist_ok=True)
        (bundles / sid_ / f"{i}.json").write_text(json.dumps(upload))
    key = generate_key()
    at_a, oid_a = owner_at(a, key)
    sid = at_a.register({"files": files}, title="Big", policy={"preset": "standard"}, keep=keep)["stamp"]["id"]
    cosign(pair, a)
    item = portable.build_export(at_a, oid_a, bundles=bundles)["stamps"][0]
    early, _ = owner_at(b, generate_key(), "Early Bird")
    early.register({"files": files[:24] + files[60:]}, title="Some", policy={"preset": "standard"})
    at_b, _ = owner_at(b, key)
    with pytest.raises(RegistryError) as e:
        at_b.import_stamp(a["url"], at_a.move_ticket(oid_a, b["url"], [sid])["ticket"], item)
    assert e.value.detail["existing"][0]["copy_idx"] == list(range(20))   # the list is cut before the third upload
    first, _second, third = (u["entry"]["seq"] for u in item["uploads"])
    assert f"in entries {first}, {third} of" in b["store"].dispute(e.value.detail["cases"][0])["reason"]


def test_a_refused_move_opens_a_few_cases_and_their_owners_are_told_later(pair, monkeypatch):
    """A move that meets very many stamps would open a case about each, some statements for every one. It opens them
    on the first few it names. A refusal runs no tasks after it, so the sweep sends the owners' alerts (0.7.8)."""
    import grantstamp_server.app as app_module

    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    monkeypatch.setattr(app_module, "MAX_CASES", 3)
    sent = []
    monkeypatch.setattr(app_module, "post_webhook",
                        lambda url, payload, headers, dev=False: sent.append(payload["alert"]) or True)
    files = [{"path": "f", "sha256": "%064x" % 7, "size": 4096}]

    def keep(sid_, i, upload):
        (bundles / sid_).mkdir(parents=True, exist_ok=True)
        (bundles / sid_ / f"{i}.json").write_text(json.dumps(upload))
    key = generate_key()
    at_a, oid_a = owner_at(a, key)
    sid = at_a.register({"files": files}, title="Big", policy={"preset": "standard"}, keep=keep)["stamp"]["id"]
    cosign(pair, a)
    item = portable.build_export(at_a, oid_a, bundles=bundles)["stamps"][0]
    early, early_id = owner_at(b, generate_key(), "Early Bird")
    early.set_webhook(early_id, "http://127.0.0.1/hook", "json")
    here = [early.register({"files": files}, title=f"v{i}")["stamp"]["id"] for i in range(5)]
    at_b, _ = owner_at(b, key)
    with pytest.raises(RegistryError) as e:
        at_b.import_stamp(a["url"], at_a.move_ticket(oid_a, b["url"], [sid])["ticket"], item)
    detail = e.value.detail
    assert [x["stamp"] for x in detail["existing"]] == here and len(detail["cases"]) == 3
    assert [b["store"].dispute(c)["stamp_id"] for c in detail["cases"]] == here[:3]
    assert not sent and len(b["store"].undelivered_alerts(0)) == 3
    b["app"].state.sweep()
    assert b["app"].state.alerts.idle()
    assert sorted(x["stamp_id"] for x in sent) == sorted(here[:3]) and b["store"].undelivered_alerts(0) == []


def test_a_case_says_when_no_witness_vouched_for_the_entry(tmp_path, builds):
    lone = _registry(tmp_path, "lone")                              # a peer whose log no witness cosigns
    dest = _registry(tmp_path, "dest", peers=json.dumps([peer_entry(lone)]))
    key, bundles = generate_key(), tmp_path / "bundles"
    at_lone, oid = owner_at(lone, key)
    sid = register_and_keep(at_lone, builds["release"], bundles, title="Starfall Courier", policy={"preset": "standard"})
    item = portable.build_export(at_lone, oid, bundles=bundles)["stamps"][0]
    early, _ = owner_at(dest, generate_key(), "Early Bird")
    early.register(fingerprint(builds["release"]), title="Courier", policy={"preset": "standard"})
    at_dest, _ = owner_at(dest, key)
    with pytest.raises(RegistryError) as e:
        at_dest.import_stamp(lone["url"], at_lone.move_ticket(oid, dest["url"], [sid])["ticket"], item)
    reason = dest["store"].dispute(e.value.detail["cases"][0])["reason"]
    assert "no witness had cosigned" in reason and "unknown time" not in reason


def _as_0_7_7_took_them(monkeypatch, c):
    """The client signs claims that hold a text with a NUL, and a registry takes them, as 0.7.7 did."""
    from grantstamp.util import b64url

    def odd(act, **fields):
        header = {"alg": "EdDSA", "kid": thumbprint(c.key), "typ": claims.CLAIM_TYP}
        body = {"act": act, **fields, "iat": now(), "note": "a\0b"}
        said = ".".join(b64url(json.dumps(x, separators=(",", ":")).encode()) for x in (header, body))
        return f"{said}.{b64url(c.key.sign(said.encode()))}"
    monkeypatch.setattr(c, "_claim", odd)
    real = claims.verify
    monkeypatch.setattr(claims, "verify", lambda *a, **k: real(*a, **{**k, "stored": True}))
    return real


def test_a_stamp_whose_claims_0_7_7_took_still_moves_and_passes_an_audit(pair, builds, monkeypatch):
    """From 0.7.8 a signed statement holds no text with a NUL. Those that a registry took before stay readable, for a
    move and an audit (0.7.8)."""
    a, b = pair["a"], pair["b"]
    key, bundles = generate_key(), pair["tmp"] / "bundles"
    at_a, oid_a = owner_at(a, key)
    real = _as_0_7_7_took_them(monkeypatch, at_a)
    sid = register_and_keep(at_a, game_folder(pair["tmp"], builds), bundles, title="Courier")
    at_a.set_policy(sid, {"preset": "open"})
    monkeypatch.setattr(claims, "verify", real)
    with pytest.raises(RegistryError) as e:                        # none is taken any more
        at_a.set_listed(sid, False)
    assert e.value.status == 400 and "claim rejected" in str(e.value.detail)
    cosign(pair, a)
    assert at_a.audit([sid], check_dns=False)["stamps"][0]["problems"] == []
    at_b, oid_b = owner_at(b, key)
    doc = portable.build_export(at_a, oid_a, bundles=bundles)
    ticket = at_a.move_ticket(oid_a, b["url"], [sid])["ticket"]
    moved = at_b.import_stamp(a["url"], ticket, doc["stamps"][0])["stamp"]
    assert moved["policy"] == at_a.stamp(sid)["policy"] and at_b.audit([moved["id"]], check_dns=False)["ok"]


def test_of_very_many_changes_the_newest_move_with_the_last_of_each_kind(monkeypatch):
    """A destination takes 1,000 later claims at most. Where they end is how the stamp is now."""
    listing = [{"act": "listing", "jws": f"l{i}"} for i in range(2)]
    many = [{"act": "policy", "jws": f"p{i}"} for i in range(1500)]
    rest = [{"act": act, "jws": act} for act in ("register", "files", "attest", "withdraw")]
    got = portable.later_claims([*rest, *listing, *many])
    assert got == ["l1", *(f"p{i}" for i in range(502, 1500))] and len(got) == 999
    assert portable.later_claims([*rest, *listing, *many[:3]]) == ["l0", "l1", "p0", "p1", "p2"]
    assert portable.later_claims([*many, *listing])[-3:] == ["p1499", "l0", "l1"] and portable.later_claims(rest) == []


def test_what_a_move_adds_counts_in_the_day(pair, builds, monkeypatch):
    a, b = pair["a"], pair["b"]
    key, bundles = generate_key(), pair["tmp"] / "bundles"
    at_a, oid_a = owner_at(a, key)
    sid = register_and_keep(at_a, game_folder(pair["tmp"], builds), bundles, title="Courier")
    cosign(pair, a)
    at_b, oid_b = owner_at(b, key)
    doc = portable.build_export(at_a, oid_a, bundles=bundles)
    ticket = at_a.move_ticket(oid_a, b["url"], [sid])["ticket"]
    monkeypatch.setattr(app_module, "KEPT_UNVERIFIED", 1)
    with pytest.raises(RegistryError) as e:
        at_b.import_stamp(a["url"], ticket, doc["stamps"][0])
    assert e.value.status == 429 and at_b.owner_stamps(oid_b)["stamps"] == []


def test_two_peers_for_one_log_are_refused(pair):
    from grantstamp_server.peers import parse_peers

    entry = peer_entry(pair["a"])
    with pytest.raises(ValueError, match="same log"):
        parse_peers(json.dumps([entry, {**entry, "url": "http://a-again.test"}]))
    with pytest.raises(ValueError, match="twice"):
        parse_peers(json.dumps([entry, entry]))


def test_a_moved_stamp_is_tied_to_the_log_through_a_mirror_too(pair, builds):
    from grantstamp import mirror

    a, b, bundles = pair["a"], pair["b"], pair["tmp"] / "bundles"
    key = generate_key()
    at_a, oid_a = owner_at(a, key)
    sid = register_and_keep(at_a, builds["release"], bundles, title="Starfall Courier", policy={"preset": "standard"})
    at_a.set_policy(sid, {"preset": "open"})
    cosign(pair, a)
    item = portable.build_export(at_a, oid_a, bundles=bundles)["stamps"][0]
    ticket = at_a.move_ticket(oid_a, b["url"], [sid])["ticket"]
    at_b, _ = owner_at(b, key)
    moved = at_b.import_stamp(a["url"], ticket, item)["stamp"]["id"]
    cosign(pair, b)
    policy = note.Policy.parse(b["http"].get("/v1/log/policy").text)
    src = mirror.Source(b["url"] + "/log", http=b["http"])
    dest = pair["tmp"] / "mirror-b"
    pulled = mirror.pull(src, dest, policy, registry=b["url"], audit_record=mirror.record_problems)
    assert pulled["problems"] == [] and (dest / "records" / f"{moved}.json").is_file()
    rep = mirror.audit(mirror.Source(str(dest)), policy, [moved], check_dns=False, use_last_seen=False)
    assert rep["ok"] and not rep["stamps"][0]["problems"]


def test_the_cli_keeps_each_upload_and_asks_the_destination_first(pair, builds, monkeypatch, capsys):
    import grantstamp.client as client_mod
    from grantstamp import cli

    a, b = pair["a"], pair["b"]
    lonely = _registry(pair["tmp"], "c")                            # lists no peers
    routes = {r["url"]: r["http"] for r in (a, b, lonely)}
    real = client_mod.Client
    monkeypatch.setattr(client_mod, "Client",
                        lambda base, key=None, **kw: real(base, key, http=routes[base.rstrip("/")], solve_pow=True))
    monkeypatch.setattr(client_mod, "UPLOAD_MAX_FILES", 1)
    cli.main(["keygen"])
    for reg in (a, b):
        cli.main(["--registry", reg["url"], "owner", "create", "--name", "Starfall Studio",
                  "--contact", "legal@starfall.example", "--accept-terms"])
    cli.main(["--registry", a["url"], "register", str(game_folder(pair["tmp"], builds)), "--title", "Starfall Courier",
              "--kind", "game", "--yes"])
    sid = next(iter(cli.load_config()["stamps"]))
    assert len(list((cli.home_dir() / "bundles" / sid).glob("*.json"))) == 3
    cosign(pair, a)

    def kinds():
        return [e["kind"] for e in a["http"].get("/v1/log").json()["entries"]]

    with pytest.raises(SystemExit) as e:
        cli.main(["--registry", a["url"], "owner", "move", "--to", lonely["url"]])
    assert "does not list" in str(e.value) and "owner.move" not in kinds()   # nothing was asked of the origin
    capsys.readouterr()
    cli.main(["--registry", a["url"], "owner", "move", "--to", b["url"]])
    assert f"{sid} moved" in capsys.readouterr().out and "owner.move" in kinds()
    cli.main(["--registry", a["url"], "owner", "move", "--to", b["url"]])   # again: nothing moves twice
    assert f"{sid} moved already" in capsys.readouterr().out
    moved = [s for s in b["store"].db.query("SELECT id, origin FROM stamps") if s["origin"]]
    assert len(moved) == 1 and json.loads(moved[0]["origin"])["stamp"] == sid


def _commands(pair, monkeypatch, capsys):
    """The command line at both registries, for an owner with an account at each. Gives ``run(registry, *argv)``, which
    returns what was printed, and ``project(title, *seeds)``, which registers one at the first and gives its stamp."""
    import grantstamp.client as client_mod
    from grantstamp import cli

    routes, real = {r["url"]: r["http"] for r in (pair["a"], pair["b"])}, client_mod.Client
    for reg in (pair["a"], pair["b"]):
        reg["settings"].limits.update(dict.fromkeys(reg["settings"].limits, 100_000))
    monkeypatch.setattr(client_mod, "Client",
                        lambda base, key=None, **kw: real(base, key, http=routes[base.rstrip("/")], solve_pow=True))

    def run(reg, *argv):
        capsys.readouterr()
        cli.main(["--registry", reg["url"], *argv])
        return capsys.readouterr().out

    def project(title, *seeds):
        for n in seeds:
            path = pair["tmp"] / title / "src" / f"f{n}.py"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("\n\n".join(f"def step_{n}_{j}(a, b):\n    return (a * {n * 37 + j} + b) % {9000 + n * j}"
                                        for j in range(40)))
        out = run(pair["a"], "register", str(pair["tmp"] / title), "--title", title, "--yes")
        return re.search(r"registered stamp (\S+)", out)[1]
    run(pair["a"], "keygen")
    for reg in (pair["b"], pair["a"]):
        run(reg, "owner", "create", "--name", "Starfall Studio", "--contact", "legal@starfall.example",
            "--accept-terms")
    return run, project


def test_the_cli_moves_what_was_let_go_of_and_still_knows_the_files_by_their_names(pair, monkeypatch, capsys):
    from grantstamp import cli

    a, b = pair["a"], pair["b"]
    run, project = _commands(pair, monkeypatch, capsys)
    courier, plain = project("Courier", 1, 2, 3), project("Plain", 4, 5)
    assert "let go of 1 file" in run(a, "disclaim", "src/f1.py", "--yes")
    cosign(pair, a)
    supports = Client.supports
    with monkeypatch.context() as m:   # an older registry would claim that file again, so it does not get the stamp
        m.setattr(Client, "supports", lambda self, f: supports(self, f) and (f != "disclaim" or self.base == a["url"]))
        m.setattr(Client, "import_stamp", lambda *_a: pytest.fail("nothing was to be sent"))
        with pytest.raises(SystemExit) as e:
            run(a, "owner", "move", "--to", b["url"], "--stamp", courier)
        said = f"{courier} cannot move: you let go of files of it, and {b['url']} runs a version before 0.7.10"
        assert e.value.code == "no active stamp to move" and said in capsys.readouterr().out
    out = run(a, "owner", "move", "--to", b["url"])
    ids = dict(re.findall(r"(\S+) moved: it is (\S+) at", out))
    assert set(ids) == {courier, plain}
    # the lists that were kept of the first ones name the files of the new ones, and so do the reports
    reports = cli.home_dir() / "reports"
    for old, new in ids.items():
        was, now_ = (json.loads((reports / f"{x}.files.json").read_text()) for x in (old, new))
        assert now_["files"] == was["files"] and (now_["stamp"], was["stamp"]) == (new, old)
        assert (reports / f"{new}.json").read_bytes() == (reports / f"{old}.json").read_bytes()
    out = run(b, "disclaim", "src/f2.py", "--yes")
    assert f"  Courier ({ids[courier]}):\n    src/f2.py\n" in out and courier not in out
    assert at(b).stamp(ids[courier])["disclaimed"] == 2


def test_a_stamp_that_no_witness_has_signed_for_yet_holds_up_no_other(pair, monkeypatch, capsys):
    """The checkpoint that a registry serves is the newest one with its witnesses' signatures. Half an hour can lie
    between that and a registration. All of an export failed meanwhile, with "no such entry at that size"."""
    a, b = pair["a"], pair["b"]
    run, project = _commands(pair, monkeypatch, capsys)
    old = project("Courier", 1, 2)
    cosign(pair, a)
    late = project("Late", 3, 4)
    path = pair["tmp"] / "export.json"
    out = run(a, "owner", "export", "--out", str(path))
    assert f"exported 2 stamps to {path}" in out
    assert f"note: the witnesses of the log have not signed for {late} yet, which can take half an hour." in out
    got = {s["stamp"]: s["uploads"][0]["inclusion"] is not None for s in json.loads(path.read_text())["stamps"]}
    assert got == {old: True, late: False}
    out = run(a, "owner", "move", "--to", b["url"])
    waits = f"{late} cannot move yet: the witnesses of the log have not signed for it, which can take half an hour."
    assert f"{old} moved: it is" in out and waits in out and f"{late} NOT moved" not in out
    with pytest.raises(SystemExit) as e:
        run(a, "owner", "move", "--to", b["url"], "--stamp", late)
    assert e.value.code == "no active stamp to move"
    cosign(pair, a)
    assert "have not signed" not in run(a, "owner", "export", "--out", str(path))
    assert f"{late} moved: it is" in run(a, "owner", "move", "--to", b["url"])


def _places(value, at=()):
    """Every place in a document, the first element standing for all of a list."""
    yield at
    if isinstance(value, dict):
        for k in value:
            yield from _places(value[k], (*at, k))
    elif isinstance(value, list) and value:
        yield from _places(value[0], (*at, 0))


def _with(value, at, odd):
    if not at:
        return odd
    value = json.loads(json.dumps(value))
    inner = value
    for k in at[:-1]:
        inner = inner[k]
    inner[at[-1]] = odd
    return value


def test_a_move_whose_values_are_odd_is_refused_and_is_never_an_error(pair):
    """An owner with a valid ticket sends an export in which one value is of another kind, each value in turn. Where a
    log entry's digest or hash covers it, it is made again too, since anyone can. The registry refuses the move, or
    takes it where nothing rests on the value. In some two hundred ways it failed instead (0.7.8 review)."""
    a, b = pair["a"], pair["b"]
    for r in (a, b):
        r["app"].state.cache["sweep"] = (float("inf"), [])
        for k in r["settings"].limits:
            r["settings"].limits[k] = 10**9
    for quota in ("quota_stamps_unverified", "quota_features_unverified", "quota_features_unverified_total"):
        object.__setattr__(b["settings"], quota, 0)
    key = generate_key()
    at_a, oid = owner_at(a, key)
    files = [{"path": f"f{i}", "sha256": f"{i + 7:064x}", "size": 4096,
              "chunks": {"s": 0, "h": [f"{j + 99:016x}" for j in range(12)]}} for i in range(3)]
    bundles = pair["tmp"] / "bundles"

    def keep(sid, i, upload):
        (bundles / sid).mkdir(parents=True, exist_ok=True)
        (bundles / sid / f"{i}.json").write_text(json.dumps(upload))
    sid = at_a.register({"files": files}, title="t", policy={"preset": "standard"}, keep=keep)["stamp"]["id"]
    at_a.set_policy(sid, {"preset": "open"})
    cosign(pair, a)
    export = portable.build_export(at_a, oid, bundles=bundles)["stamps"][0]
    owner_at(b, key)
    ticket = at_a.move_ticket(oid, b["url"], [sid])["ticket"]
    whole = {"registry": a["url"], "ticket": ticket, "stamp": export}

    def sealed(doc):
        """The digest of each entry's payload, where the payload changed, and the hash of each entry, made again."""
        for up, was in zip(doc["stamp"]["uploads"], export["uploads"]):
            e = up["entry"]
            if up["opening"] != was["opening"]:
                e["digest"] = digest_json(up["opening"])
            e["hash"] = sha256_hex(canonical_json({k: e[k] for k in portable.LEAF_FIELDS if k != "hash"}))
        return doc
    seen, tried = {}, 0
    for place in _places(whole):
        for odd in (None, "x", 1.5, [1], {"a": 1}):
            if place == ("ticket",):
                continue
            doc = _with(whole, place, odd)
            docs = [doc]
            try:
                docs.append(sealed(json.loads(json.dumps(doc))))
            except (KeyError, TypeError, ValueError, AttributeError, IndexError):   # nothing there to seal any more
                pass
            for x in docs:
                raw = json.dumps(x).encode()
                signed = sign_request("POST", b["url"] + "/v1/stamps/import", raw, key)
                r = b["http"].post("/v1/stamps/import", content=raw,   # an error in the registry is raised here
                                   headers={"content-type": "application/json", **signed})
                assert r.status_code in (201, 400, 403, 409), (place, odd, r.status_code, r.text[:200])
                seen[r.status_code] = seen.get(r.status_code, 0) + 1
                tried += 1
                if r.status_code == 201:
                    b["store"].db.execute("DELETE FROM moves")
    assert tried > 500 and seen[400] > 300, seen
    assert at(b, key).import_stamp(a["url"], ticket, export)["stamp"]["title"] == "t"
