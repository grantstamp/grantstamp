# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The tiled log, mirrors and witnesses. Every mirror and every source is treated as untrusted."""

import base64
import json
import shutil
import time

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from conftest import FakeVerifier, make_client, sqlite_only
from grantstamp import claims, crypto, mirror, note, tlog, witness
from grantstamp.crypto import generate_key, private_key_to_pem, thumbprint
from grantstamp.fingerprint import REF_CAP, Options, fingerprint
from grantstamp.policy import normalize_policy
from grantstamp.util import b64url, digest_json

try:
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
except ImportError:  # pragma: no cover
    create_app = None

POLICY = {"preset": "standard", "contact": "legal@starfall.example"}


def register(owner, builds, title="Starfall Courier", listed=True):
    b = fingerprint(builds["release"], Options(cap=REF_CAP))
    return owner["client"].register(b, title=title, version="0.9.4", policy=POLICY, listed=listed)["stamp"]


def policy_of(registry):
    return note.Policy.parse(registry["http"].get("/v1/log/policy").text)


def source(registry):
    return mirror.Source("http://testserver/log", http=registry["http"])


def test_the_registry_serves_a_tiled_log_that_matches_its_hash_chain(registry, owner, builds):
    register(owner, builds)
    http = registry["http"]
    policy = policy_of(registry)
    assert policy.logs[0].name == "testserver/log" and policy.quorum == "none"
    opened = mirror.open_log(source(registry), policy)
    size = opened.checkpoint.size
    chained = make_client(registry).log(limit=5000)
    assert size == len(chained) >= 3
    assert [e["hash"] for e in opened.entries()] == [e["hash"] for e in chained]
    # an inclusion proof from the API checks out against the signed root
    p = http.get(f"/v1/log/proof/{size}").json()
    leaf = tlog.leaf_hash(opened.bundle((size - 1) // 256)[(size - 1) % 256])
    assert tlog.verify_inclusion(p["index"], p["size"], leaf, [base64.b64decode(x) for x in p["proof"]],
                                 opened.checkpoint.root)
    # tiles and the descriptor
    r = http.get("/log/" + tlog.tile_path(0, 0, size))
    assert r.headers["cache-control"].endswith("immutable") and len(r.content) == 32 * size
    assert http.get("/log/tile/0/000.p/255").status_code == 404
    assert http.get("/log/tile/0/../../etc/passwd").status_code == 404
    desc = make_client(registry).descriptor()
    assert desc["log"]["vkey"] == policy.logs[0].vkey and "tiled-log" in desc["features"]
    # the log grows, and the new view is consistent with the old one
    make_client(registry, generate_key()).create_owner("Another Studio", "a@b.example", None)
    grown = mirror.open_log(source(registry), policy, last=opened.checkpoint)
    assert grown.checkpoint.size > size


def test_a_mirror_copies_the_log_and_listed_records_and_an_audit_needs_nothing_else(registry, owner, builds, tmp_path):
    sid = register(owner, builds)["id"]
    policy = policy_of(registry)
    dest = tmp_path / "mirror"
    rep = mirror.pull(source(registry), dest, policy, registry="http://testserver",
                      audit_record=mirror.record_problems)
    assert rep["problems"] == [] and rep["records"] == 1 and (dest / "records" / f"{sid}.json").is_file()
    index = json.loads((dest / "records" / "index.json").read_text())
    assert index["stamps"][0]["id"] == sid and index["stamps"][0]["owner"]["verified"]
    # an audit from the folder alone: the registry is not asked anything
    offline = mirror.Source(str(dest), http=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(599))))
    report = mirror.audit(offline, policy, [sid])
    assert report["ok"] and report["stamps"][0]["owner_signed"] and report["log"]["entries"] == rep["size"]
    # pulling again copies only what is new, and refuses a source that is behind
    owner["client"].set_policy(sid, {"preset": "open"})
    again = mirror.pull(source(registry), dest, policy, registry="http://testserver", audit_record=mirror.record_problems)
    assert again["before"] == rep["size"] and again["size"] > rep["size"] and again["records_updated"] == 1
    assert json.loads((dest / "records" / f"{sid}.json").read_text())["stamp"]["policy"]["uses"]["decompile"] == "allow"
    stale = tmp_path / "stale"
    shutil.copytree(dest, stale)
    owner["client"].set_policy(sid, {"preset": "standard", "contact": "legal@starfall.example"})
    mirror.pull(source(registry), dest, policy, registry="http://testserver", audit_record=mirror.record_problems)
    with pytest.raises(mirror.LogError, match="behind"):
        mirror.pull(mirror.Source(str(stale)), dest, policy)


def test_unlisted_stamps_are_not_named_in_the_log_and_not_mirrored(registry, owner, builds, tmp_path):
    sid = register(owner, builds, listed=False)["id"]
    entries = make_client(registry).log(limit=5000)
    assert sid not in {e["subject"] for e in entries}
    assert mirror.private_subject(sid) in {e["subject"] for e in entries}
    proof = make_client(registry).proof(sid)
    assert any(e["kind"] == "stamp.registered" for e in proof["log"])           # still found by its id
    assert make_client(registry).audit([sid], check_dns=False)["ok"]
    policy = policy_of(registry)
    dest = tmp_path / "m"
    mirror.pull(source(registry), dest, policy, registry="http://testserver", audit_record=mirror.record_problems)
    assert not (dest / "records" / f"{sid}.json").exists()
    owner["client"].set_listed(sid, True)                                      # listing publishes it
    mirror.pull(source(registry), dest, policy, registry="http://testserver", audit_record=mirror.record_problems)
    assert (dest / "records" / f"{sid}.json").exists()
    owner["client"].set_listed(sid, False)                                     # and unlisting removes it again
    rep = mirror.pull(source(registry), dest, policy, registry="http://testserver", audit_record=mirror.record_problems)
    assert rep["records_removed"] == 1 and not (dest / "records" / f"{sid}.json").exists()


def test_a_dishonest_mirror_is_caught_whatever_it_changes(registry, owner, builds, tmp_path):
    sid = register(owner, builds)["id"]
    policy = policy_of(registry)
    good = tmp_path / "good"
    rep = mirror.pull(source(registry), good, policy, registry="http://testserver", audit_record=mirror.record_problems)
    size = rep["size"]

    def copy(name):
        d = tmp_path / name
        shutil.copytree(good, d)
        return d

    # a changed entry
    d = copy("entry")
    b = d / tlog.tile_path("entries", 0, size)
    raw = tlog.decode_bundle(b.read_bytes())
    raw[2] = raw[2].replace(b'"ts":', b'"ts":1')
    b.write_bytes(tlog.encode_bundle(raw))
    with pytest.raises(mirror.LogError, match="does not match"):
        list(mirror.open_log(mirror.Source(str(d)), policy).entries())
    # a changed hash tile
    d = copy("tile")
    t = d / tlog.tile_path(0, 0, size)
    t.write_bytes(bytes(32) + t.read_bytes()[32:])
    with pytest.raises(mirror.LogError, match="root"):
        mirror.open_log(mirror.Source(str(d)), policy)
    # a checkpoint signed by some other key
    d = copy("key")
    forger = note.Signer("testserver/log", note.SIG_ED25519, Ed25519PrivateKey.generate())
    cp = note.Checkpoint.parse(note.split_note((d / "checkpoint").read_text())[0])
    (d / "checkpoint").write_text(note.sign_note(cp.text, forger))
    with pytest.raises(mirror.LogError, match="checkpoint"):
        mirror.open_log(mirror.Source(str(d)), policy)
    # a changed record: the owner's signature no longer fits
    d = copy("record")
    rec = json.loads((d / "records" / f"{sid}.json").read_text())
    rec["stamp"]["policy"]["uses"]["port"] = "allow"
    (d / "records" / f"{sid}.json").write_text(json.dumps(rec))
    assert not mirror.audit(mirror.Source(str(d)), policy, [sid], use_last_seen=False)["ok"]
    # a missing record is reported, not trusted
    d = copy("missing")
    (d / "records" / f"{sid}.json").unlink()
    assert "no record" in mirror.audit(mirror.Source(str(d)), policy, [sid], use_last_seen=False)["stamps"][0]["problems"][0]


def _registry_with(tmp_path, name, key_pem, witness_policy="", origin="testserver/log", push=None):
    settings = Settings(db_url=f"sqlite:///{tmp_path}/{name}.db", public_url="http://testserver", dev=True,
                        require_identity=False, registry_key_pem=key_pem, witness_policy=witness_policy,
                        log_origin=origin)
    app = create_app(settings, verifier=FakeVerifier())
    app.state.log_tree.push_client = push   # never the real network
    return {"app": app, "http": TestClient(app), "verifier": app.state.settings, "settings": settings}


@pytest.mark.skipif(create_app is None, reason="grantstamp-server not installed")
def test_witnesses_cosign_only_a_history_that_extends_what_they_saw(tmp_path):
    reg_key = generate_key()
    pem = private_key_to_pem(reg_key).decode()
    w1_text, w1_vkey = witness.new_key("w1.example/witness")
    w2_text, w2_vkey = witness.new_key("w2.example/witness")
    wpol = f"witness W1 {w1_vkey} http://w1.example; witness W2 {w2_vkey}; group both all W1 W2; quorum both"
    wiring: dict = {}

    def w1_transport(request):
        if "logs" not in wiring:           # the sweep may push before the test has set the witness up
            return httpx.Response(503)
        status, ctype, body = witness.add_checkpoint(request.content.decode(), wiring["logs"], wiring["s1"], wiring["w1"])
        return httpx.Response(status, text=body, headers={"content-type": ctype})

    push_client = httpx.Client(transport=httpx.MockTransport(w1_transport))
    reg = _registry_with(tmp_path, "a", pem, wpol, push=push_client)
    tree = reg["app"].state.log_tree
    policy = note.Policy.parse(reg["http"].get("/v1/log/policy").text)
    assert set(policy.witnesses) == {"W1", "W2"} and policy.quorum == "both"
    logs = policy.logs
    s1, s2 = witness.State(tmp_path / "w1.json"), witness.State(tmp_path / "w2.json")
    w1, w2 = witness.load_signer(w1_text), witness.load_signer(w2_text)
    assert witness.private_text(w1) == w1_text
    wiring.update(logs=logs, s1=s1, w1=w1)
    make_client(reg, generate_key()).create_owner("Studio One", "one@example.org", None)
    tree._pushed.clear()
    assert tree.push(push_client) == {"W1": "cosigned"}                       # the log pushes to W1
    out = witness.cosign_once("http://testserver", logs, s2, w2, http=reg["http"])  # W2 pulls on a schedule
    assert out["submitted"] and out["from"] == 0
    served = reg["http"].get("/log/checkpoint").text
    v = note.verify_checkpoint(served, policy, max_age=600)
    assert set(v.cosigned) == {"W1", "W2"} and v.checkpoint.size == tree.size()

    # the log grows: until both have cosigned again, the served checkpoint stays the cosigned one
    make_client(reg, generate_key()).create_owner("Studio Two", "two@example.org", None)
    assert note.verify_checkpoint(reg["http"].get("/log/checkpoint").text, policy).checkpoint.size == v.checkpoint.size
    tree._pushed.clear()
    assert tree.push(push_client) == {"W1": "cosigned"}
    witness.cosign_once("http://testserver", logs, s2, w2, http=reg["http"])
    assert note.verify_checkpoint(reg["http"].get("/log/checkpoint").text, policy).checkpoint.size == tree.size()

    # the same key and origin, but a different history: neither witness cosigns it
    fork = _registry_with(tmp_path, "fork", pem, wpol, push=httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(503))))
    for i in range(5):
        make_client(fork, generate_key()).create_owner(f"Other {i}", f"o{i}@example.org", None)
    fork_tree = fork["app"].state.log_tree
    assert fork_tree.size() >= tree.size()

    def w1_fork(request):
        status, ctype, body = witness.add_checkpoint(request.content.decode(), logs, s1, w1)
        return httpx.Response(status, text=body, headers={"content-type": ctype})
    assert fork_tree.push(httpx.Client(transport=httpx.MockTransport(w1_fork))) == {"W1": "refused (422)"}
    with pytest.raises(ValueError, match="rewrote history|NOT cosigning"):
        witness.cosign_once("http://testserver", logs, s2, w2, http=fork["http"])
    # and the registry does not accept cosignatures on checkpoints it never made
    other_cp = note.Checkpoint("testserver/log", 1, bytes(32))
    signed = note.sign_note(other_cp.text, note.Signer("testserver/log", note.SIG_ED25519, reg_key))
    assert reg["http"].post("/v1/log/cosign", content=(signed + note.cosign(other_cp, w2)).encode()).status_code == 422


@pytest.mark.skipif(create_app is None, reason="grantstamp-server not installed")
def test_serving_the_checkpoint_reads_the_database_twice_however_many_cosignatures_it_keeps(tmp_path, monkeypatch):
    """Before 0.6.9 each cosignature kept cost a read. With 96 kept, the live registry took 17 seconds to serve
    its checkpoint, and mirror jobs that read it on the half hour timed out."""
    from grantstamp_server.beacons import KIND as BEACON

    pem = private_key_to_pem(generate_key()).decode()
    w_text, w_vkey = witness.new_key("w2.example/witness")
    reg = _registry_with(tmp_path, "a", pem, f"witness W2 {w_vkey}; quorum W2")
    tree, store = reg["app"].state.log_tree, reg["app"].state.store
    policy = note.Policy.parse(reg["http"].get("/v1/log/policy").text)
    state, signer = witness.State(tmp_path / "w2.json"), witness.load_signer(w_text)
    for i in range(12):   # twelve sizes, each cosigned
        store.log_append(BEACON, f"{i:064x}", {"height": 800000 + i})
        witness.cosign_once("http://testserver", policy.logs, state, signer, http=reg["http"])
    assert store.db.one("SELECT COUNT(*) AS n FROM log_cosigs")["n"] >= 12
    size = tree.sync()
    reads: list[str] = []
    for name in ("one", "query"):
        real = getattr(store.db, name)
        monkeypatch.setattr(store.db, name, lambda sql, *a, _real=real, **k: reads.append(sql) or _real(sql, *a, **k))
    served = tree.served()
    assert len(reads) <= 2, reads   # the new entries, if any, and the cosignatures
    assert note.verify_checkpoint(served, policy).checkpoint.size == size


def test_the_witness_endpoint_follows_the_spec(tmp_path):
    log = note.Signer("example.com/log", note.SIG_ED25519, Ed25519PrivateKey.generate())
    w = witness.load_signer(witness.new_key("witness.example/w")[0])
    state = witness.State(tmp_path / "state.json")
    leaves = [tlog.leaf_hash(bytes([i])) for i in range(20)]
    mem = tlog.MemoryTree(leaves)

    def req(old, size, proof=None, signer=log, root=None):
        cp = note.Checkpoint("example.com/log", size, root or mem.at(size).root())
        pf = mem.at(size).consistency_proof(old) if proof is None else proof
        body = f"old {old}\n" + "".join(base64.b64encode(h).decode() + "\n" for h in pf) + "\n" + note.sign_note(cp.text, signer)
        return witness.add_checkpoint(body, [log.verifier], state, w)

    assert req(0, 0, root=tlog.EMPTY_ROOT)[0] == 200
    assert req(0, 10)[0] == 200
    status, ctype, body = req(0, 12)
    assert status == 409 and ctype == "text/x.tlog.size" and body == "10\n"
    assert req(10, 12, proof=[bytes(32)])[0] == 422
    assert req(12, 10, proof=[])[0] == 400
    assert req(10, 10, root=bytes(32))[0] == 422
    assert req(10, 15, signer=note.Signer("example.com/log", note.SIG_ED25519, Ed25519PrivateKey.generate()))[0] == 403
    other = note.Signer("other.example/log", note.SIG_ED25519, Ed25519PrivateKey.generate())
    cp = note.Checkpoint("other.example/log", 1, leaves[0])
    assert witness.add_checkpoint("old 0\n\n" + note.sign_note(cp.text, other), [log.verifier], state, w)[0] == 404
    status, _, body = req(10, 15)
    assert status == 200
    cp = note.Checkpoint("example.com/log", 15, mem.at(15).root())
    assert note.verify_cosignatures(note.sign_note(cp.text, log) + body, cp, [w.verifier])
    assert witness.add_checkpoint("nonsense", [log.verifier], state, w)[0] == 400


def test_a_new_mirror_starts_from_the_published_copy_and_fetches_only_what_is_new(registry, owner, builds, tmp_path):
    sid = register(owner, builds)["id"]
    policy = policy_of(registry)
    published = tmp_path / "published"
    mirror.pull(source(registry), published, policy, registry="http://testserver", audit_record=mirror.record_problems)
    make_client(registry, generate_key()).create_owner("New Studio", "n@example.org", None)
    asked = []

    def counting(request):
        asked.append(request.url.path)
        r = registry["http"].request(request.method, str(request.url), content=request.content)
        return httpx.Response(r.status_code, content=r.content, headers={"content-type": r.headers.get("content-type", "")})
    http = httpx.Client(transport=httpx.MockTransport(counting))
    fresh = tmp_path / "fresh"   # an empty folder, as on every scheduled run
    rep = mirror.pull(mirror.Source("http://testserver/log", http=http), fresh, policy, also=[str(published)],
                      registry="http://testserver", audit_record=mirror.record_problems)
    assert rep["before"] < rep["size"] and (fresh / "records" / f"{sid}.json").is_file()
    assert not any("/v1/stamps/" in p for p in asked)               # unchanged records came from the copy
    assert "/log/checkpoint" in asked


# ---------------------------------------------------------------- every record is tied to the verified log
def _pull(registry, dest, **kw):
    return mirror.pull(source(registry), dest, policy_of(registry), registry="http://testserver",
                       audit_record=mirror.record_problems, **kw)


def _audit(dest, policy, sid):
    return mirror.audit(mirror.Source(str(dest)), policy, [sid], use_last_seen=False)["stamps"][0]


def test_a_host_cannot_serve_an_old_swapped_or_re_signed_record(registry, owner, builds, tmp_path):
    from grantstamp import claims
    from grantstamp.crypto import public_jwk, thumbprint
    from grantstamp.util import digest_json

    c = owner["client"]
    sid = c.register(fingerprint(builds["release"], Options(cap=REF_CAP)), title="Starfall Courier", version="0.9.4",
                     policy={"preset": "open"})["stamp"]["id"]
    other = c.register(fingerprint(builds["debug_O0"], Options(cap=REF_CAP)), title="Other Build", version="1",
                       policy=POLICY)["stamp"]["id"]
    policy = policy_of(registry)
    dest = tmp_path / "m"
    path = dest / "records" / f"{sid}.json"
    assert _pull(registry, dest)["problems"] == []
    first = path.read_text()
    assert _audit(dest, policy, sid)["problems"] == []

    # a policy change: the fresh record passes, the record from before does not
    c.set_policy(sid, POLICY)
    assert _pull(registry, dest)["problems"] == [] and _audit(dest, policy, sid)["problems"] == []
    path.write_text(first)
    assert any("policy" in p for p in _audit(dest, policy, sid)["problems"])

    # a withdrawal: the same
    c.withdraw(sid)
    assert _pull(registry, dest)["problems"] == []
    now = json.loads(path.read_text())
    assert now["stamp"]["status"] == "withdrawn" and _audit(dest, policy, sid)["problems"] == []
    path.write_text(first)
    assert any("status" in p for p in _audit(dest, policy, sid)["problems"])

    # another stamp's record under this id
    shutil.copy(dest / "records" / f"{other}.json", path)
    assert _audit(dest, policy, sid)["problems"] == ["the record is for another stamp"]

    # a record re-signed with a key the host made up, and a rewritten digest in a copied log entry
    rec = json.loads((dest / "records" / f"{other}.json").read_text())
    k = generate_key()
    jwk = public_jwk(k.public_key())
    rec["stamp"]["title"] = "Anything"
    rec["stamp"]["policy"] = {"preset": "open"}
    rec["proof"]["owner"]["keys"] = [{"kid": thumbprint(jwk), "jwk": jwk}]
    rec["proof"]["claims"] = [{"jws": claims.sign(k, "register", title="Anything", version="1",
                                                  policy=digest_json(rec["stamp"]["policy"]))}]
    rec["proof"]["openings"] = {}
    for e in rec["proof"]["owner_log"]:
        if e["kind"] == "owner.created":
            e.pop("salt", None)
            e["digest"] = digest_json({"name": rec["proof"]["owner"]["name"], "jwk": jwk})
    forged = dest / "records" / f"{other}.json"
    forged.write_text(json.dumps(rec))
    problems = _audit(dest, policy, other)["problems"]
    assert any("entries for its owner" in p for p in problems)
    assert any("never recorded" in p for p in problems)
    assert any("owner, title or policy" in p for p in problems)

    # a pull never keeps a record that fails, and removes the copy it had
    assert _pull(registry, dest)["problems"] == []          # nothing changed at the registry: nothing refetched
    forged.write_text(json.dumps(rec))
    assert mirror.record_problems(other, rec, list(mirror.open_log(source(registry), policy).entries()))


def test_the_owner_and_their_name_are_tied_to_the_log_too(registry, owner, builds, tmp_path):
    from grantstamp_server import admin

    c = owner["client"]
    sid = register(owner, builds)["id"]
    policy = policy_of(registry)
    dest = tmp_path / "m"
    assert _pull(registry, dest)["problems"] == []
    path = dest / "records" / f"{sid}.json"
    honest = json.loads(path.read_text())

    # a famous name put on the owner
    rec = json.loads(json.dumps(honest))
    rec["stamp"]["owner"]["name"] = rec["proof"]["owner"]["name"] = "A Famous Company"
    path.write_text(json.dumps(rec))
    assert any("owner's name" in p for p in _audit(dest, policy, sid)["problems"])

    # an identity the owner never had
    rec = json.loads(json.dumps(honest))
    rec["stamp"]["owner"]["identity"] = rec["proof"]["owner"]["identity"] = {
        "provider": "operator", "level": "operator", "name": "A Famous Company", "label": "checked by the operator"}
    path.write_text(json.dumps(rec))
    assert any("identity" in p for p in _audit(dest, policy, sid)["problems"])

    # another owner put on the stamp
    c2 = make_client(registry, generate_key())
    oid2 = c2.create_owner("Someone Else", "else@example.org", None)["owner"]["id"]
    rec = json.loads(json.dumps(honest))
    rec["stamp"]["owner"]["id"] = rec["proof"]["owner"]["id"] = oid2
    path.write_text(json.dumps(rec))
    assert _audit(dest, policy, sid)["problems"]

    # the honest changes all pass: an operator renames the owner and records an identity
    store = registry["app"].state.store
    admin.edit_owner(store, owner["id"], name="Starfall Games", url="https://games.starfall.example")
    admin.verify_identity(store, owner["id"], "Starfall Games Ltd")
    c.set_policy(sid, {"preset": "open"})
    assert _pull(registry, dest)["problems"] == []
    rec = json.loads(path.read_text())
    assert rec["stamp"]["owner"]["name"] == "Starfall Games" and rec["stamp"]["owner"]["identity"]["level"] == "operator"
    assert _audit(dest, policy, sid)["problems"] == []


def test_a_stamp_logged_before_payloads_were_kept_is_still_tied(registry, owner, builds, tmp_path):
    """Before 0.4 the registry kept no payloads. A record is then tied by recomputing the digests from
    what it says now. When that is not possible, the owner's attestation ties it again."""
    c = owner["client"]
    sid = register(owner, builds)["id"]
    store = registry["app"].state.store
    store.db.execute("DELETE FROM log_openings")
    policy = policy_of(registry)
    dest = tmp_path / "m"
    assert _pull(registry, dest)["problems"] == [] and _audit(dest, policy, sid)["problems"] == []
    # the policy changed back then, and the registration's payload is lost
    store.update_policies({sid: {"preset": "open"}})
    store.db.execute("DELETE FROM log_openings")
    rep = _pull(registry, dest)
    assert any("cannot be tied" in p for p in rep["problems"]) and not (dest / "records" / f"{sid}.json").exists()
    c.attest(sid)
    assert _pull(registry, dest)["problems"] == [] and _audit(dest, policy, sid)["problems"] == []


def test_the_payload_behind_a_replaced_policy_is_kept_where_none_was(registry, owner, builds):
    """A registry from before 0.4 kept no payloads. When a policy that was set then is replaced, what is kept is the
    payload behind the entry that set it, the last one, and it is what the entry's digest names."""
    c = owner["client"]
    sid, store = register(owner, builds)["id"], registry["app"].state.store
    for preset in ("open", "standard"):
        c.set_policy(sid, {"preset": preset})
    was = c.stamp(sid)["policy"]
    store.db.execute("DELETE FROM log_openings")
    c.set_policy(sid, {"preset": "open"})
    proof = c.proof(sid)
    setters = [str(e["seq"]) for e in proof["log"] if e["kind"] in ("stamp.registered", "stamp.policy")]
    assert len(setters) == 4 and proof["openings"][setters[2]] == was
    assert set(proof["openings"]) == set(setters[2:])


def test_a_seed_copy_cannot_write_outside_the_folder_or_plant_stale_records(registry, owner, builds, tmp_path):
    c = owner["client"]
    sid = register(owner, builds)["id"]
    seed = tmp_path / "seed"
    assert _pull(registry, seed)["problems"] == []
    old = (seed / "records" / f"{sid}.json").read_text()
    c.set_policy(sid, {"preset": "open"})
    assert _pull(registry, seed)["problems"] == []
    (seed / "records" / f"{sid}.json").write_text(old)            # the published copy is stale
    index = json.loads((seed / "records" / "index.json").read_text())
    index["stamps"] += [{"id": "../../outside/pwned"}, {"id": "stamp_aaaaaaaaaaaaaaaa"}, {"id": 7}]
    (seed / "records" / "index.json").write_text(json.dumps(index))
    (tmp_path / "outside").mkdir()
    dest = tmp_path / "new" / "mirror"                              # records/../../outside is tmp_path/new/outside
    rep = _pull(registry, dest, also=(str(seed),))
    assert rep["problems"] == []
    assert not (tmp_path / "new" / "outside").exists() and not list((tmp_path / "outside").iterdir())
    assert not (dest / "records" / "stamp_aaaaaaaaaaaaaaaa.json").exists()
    current = registry["http"].get(f"/v1/stamps/{sid}").json()["policy"]
    assert json.loads((dest / "records" / f"{sid}.json").read_text())["stamp"]["policy"] == current
    assert json.loads(old)["stamp"]["policy"] != current


# ---------------------------------------------------------------- witnesses and the view a computer saw
@sqlite_only
def test_the_scheduled_witness_saves_its_state_before_any_cosignature_leaves(tmp_path):
    """cosign.yml cosigns without handing in, saves the state, then hands in. If the hand-in fails after
    the registry kept the cosignature, the saved state already covers it: no other history gets one."""
    import sqlite3

    pem = private_key_to_pem(generate_key()).decode()
    w_text, w_vkey = witness.new_key("github.com/x/witness")
    w = witness.load_signer(w_text)

    def app_for(db):
        s = Settings(db_url=f"sqlite:///{db}", public_url="http://testserver", dev=True, require_identity=False,
                     registry_key_pem=pem, witness_policy=f"witness G {w_vkey}; quorum G")
        return {"http": TestClient(create_app(s, verifier=FakeVerifier()))}

    if create_app is None:
        pytest.skip("grantstamp-server not installed")
    real = app_for(tmp_path / "real.db")
    branch = tmp_path / "branch.json"
    branch.write_text("{}")
    logs = note.Policy.parse(real["http"].get("/v1/log/policy").text).logs

    def run(reg, fail_hand_in=False):
        work = tmp_path / "work.json"
        shutil.copy(branch, work)

        def transport(request):
            if request.method == "POST":
                assert not fail_hand_in or request.url.path == "/v1/log/cosign"
            r = reg["http"].request(request.method, str(request.url), content=request.content)
            if fail_hand_in and request.method == "POST":
                return httpx.Response(500)                          # kept by the registry, but the step fails
            return httpx.Response(r.status_code, content=r.content, headers=dict(r.headers))
        http = httpx.Client(transport=httpx.MockTransport(transport))
        res = witness.cosign_once("http://testserver", logs, witness.State(work), w, submit=False, http=http)
        shutil.copy(work, branch)                                   # "Save the state", before the hand-in
        try:
            witness.submit_cosigned("http://testserver", res["cosigned"], http)
        except httpx.HTTPStatusError:
            pass
        return res

    make_client(real, generate_key()).create_owner("A", "a@example.org", None)
    run(real)
    src, dst = sqlite3.connect(tmp_path / "real.db"), sqlite3.connect(tmp_path / "fork.db")
    src.backup(dst)
    src.close(), dst.close()
    make_client(real, generate_key()).create_owner("B", "b@example.org", None)
    second = run(real, fail_hand_in=True)
    assert json.loads(branch.read_text())["testserver/log"]["size"] == second["size"]
    fork = app_for(tmp_path / "fork.db")
    make_client(fork, generate_key()).create_owner("Not B", "c@example.org", None)
    with pytest.raises(ValueError):
        run(fork)                                                    # a different history: refused


def test_the_witness_server_refuses_a_body_without_a_sane_length(tmp_path):
    import socket
    import threading
    from http.server import ThreadingHTTPServer

    log = note.Signer("example.com/log", note.SIG_ED25519, Ed25519PrivateKey.generate())
    w = witness.load_signer(witness.new_key("witness.example/w")[0])
    srv = ThreadingHTTPServer(("127.0.0.1", 0), witness.handler_for([log.verifier], witness.State(tmp_path / "s.json"), w))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        for length in (b"-1", b"", b"1e9", b"999999999"):
            s = socket.create_connection(srv.server_address)
            s.sendall(b"POST /add-checkpoint HTTP/1.1\r\nHost: x\r\n"
                      + (b"Content-Length: " + length + b"\r\n" if length else b"") + b"\r\n")
            resp = s.recv(64)
            s.close()
            assert resp.split(b" ")[1] in (b"411", b"413"), (length, resp)
    finally:
        srv.shutdown()


def test_a_change_of_witnesses_keeps_the_floor_against_rollbacks(tmp_path):
    log = note.Signer("example.com/log", note.SIG_ED25519, Ed25519PrivateKey.generate())
    w1 = note.Signer("w1.example", note.SIG_COSIGNATURE, Ed25519PrivateKey.generate())
    w2 = note.Signer("w2.example", note.SIG_COSIGNATURE, Ed25519PrivateKey.generate())
    p1 = note.Policy.parse(f"log {log.verifier.vkey}\nwitness W1 {w1.verifier.vkey}\nquorum W1\n")
    p2 = note.Policy.parse(f"log {log.verifier.vkey}\nwitness W1 {w1.verifier.vkey}\nwitness W2 {w2.verifier.vkey}\n"
                           "group g all W1 W2\nquorum g\n")
    data = [b'{"n":%d}' % i for i in range(20)]
    mem = tlog.MemoryTree([tlog.leaf_hash(x) for x in data])

    def folder(d, n, *ws):
        for lv, i, wd in tlog.tile_paths(n):
            (d / tlog.tile_path(lv, i, wd)).parent.mkdir(parents=True, exist_ok=True)
            (d / tlog.tile_path(lv, i, wd)).write_bytes(mem.tile(lv, i, n))
        (d / tlog.tile_path("entries", 0, n)).parent.mkdir(parents=True, exist_ok=True)
        (d / tlog.tile_path("entries", 0, n)).write_bytes(tlog.encode_bundle(data[:n]))
        cp = note.Checkpoint(log.name, n, mem.at(n).root())
        import time as _t
        (d / "checkpoint").write_text(note.sign_note(cp.text, log) + "".join(note.cosign(cp, x, int(_t.time())) for x in ws))
    folder(tmp_path / "new", 20, w1)
    folder(tmp_path / "old", 10, w1, w2)
    mirror.remember(mirror.open_log(mirror.Source(str(tmp_path / "new")), p1))
    assert mirror.last_seen("example.com/log", p2).size == 20            # still there with the new policy
    with pytest.raises(mirror.LogError, match="behind"):
        mirror.open_log(mirror.Source(str(tmp_path / "old")), p2, last=mirror.last_seen("example.com/log", p2))


def test_a_genuine_payload_cannot_vouch_for_a_changed_record(registry, owner, builds, tmp_path):
    """Payloads in a record are read for what they say. A host that keeps them but changes the record
    around them is caught."""
    from grantstamp import claims
    from grantstamp.crypto import public_jwk, thumbprint

    c = owner["client"]
    sid = register(owner, builds)["id"]
    c.attest(sid)
    c.withdraw(sid)
    policy = policy_of(registry)
    dest = tmp_path / "m"
    assert _pull(registry, dest)["problems"] == []
    path = dest / "records" / f"{sid}.json"
    honest = json.loads(path.read_text())
    assert len(honest["proof"]["openings"]) == len([e for e in honest["proof"]["log"] if e["subject"] == sid])

    def problems_with(change):
        rec = json.loads(json.dumps(honest))
        change(rec)
        path.write_text(json.dumps(rec))
        return _audit(dest, policy, sid)["problems"]

    def active(rec):
        rec["stamp"]["status"] = "active"
    assert any("status" in p for p in problems_with(active))

    def open_policy(rec):
        rec["stamp"]["policy"] = {**rec["stamp"]["policy"], "uses": {u: "allow" for u in rec["stamp"]["policy"]["uses"]}}
    assert any("policy" in p for p in problems_with(open_policy))

    def swapped_attestation(rec):
        k = generate_key()
        jwk = public_jwk(k.public_key())
        rec["proof"]["owner"]["keys"].append({"kid": thumbprint(jwk), "jwk": jwk})
        rec["proof"]["claims"] = [x for x in rec["proof"]["claims"] if x["act"] != "attest"] + [
            {"act": "attest", "jws": claims.sign(k, "attest", stamp=sid, title="Anything")}]
    got = problems_with(swapped_attestation)
    assert any("attestation" in p for p in got) and any("never recorded" in p for p in got)


DEEP = '{"x":' * 2_000 + "1" + "}" * 2_000


@pytest.mark.parametrize("bad", ['{"x": 1.5}', '{"x": "\\ud800"}', DEEP], ids=["float", "surrogate", "deep"])
@pytest.mark.parametrize("what", ["payloads", "first-maps"])
def test_a_published_copy_that_does_not_read_is_passed_over(tmp_path, bad, what):
    """A mirror run reads payloads and first-map documents from its own folder and its published copies first. A
    copy that parses but that no digest takes, or JSON nested too deep, is passed over for the next."""
    import json

    from grantstamp.util import digest_json
    payload = {"headers": ["00"]}
    e = {"seq": 5, "kind": "bitcoin.beacon" if what == "payloads" else "map.generation", "digest": digest_json(payload)}
    good, hostile, dest = tmp_path / "good", tmp_path / "hostile", tmp_path / "dest"
    dest.mkdir()
    doc = payload if what == "payloads" else {"format": "grantstamp.first-maps/1", "map_entry": 5, "uploads": []}
    wrong = bad if what == "payloads" else \
        '{"format": "grantstamp.first-maps/1", "map_entry": 5, "uploads": [], "notice": %s}' % bad
    for d, text in ((good, json.dumps({"5": doc})), (hostile, '{"5": %s}' % wrong)):
        (d / what).mkdir(parents=True)
        (d / what / "0.json").write_text(text)
    copy = mirror.payloads_copy if what == "payloads" else mirror.first_maps_copy
    assert copy([e], dest, [str(dest), str(hostile), str(good)], None, None) == (1, 0)


@pytest.mark.parametrize("answer", ["right", "too long", "deep", "float"])
@pytest.mark.parametrize("what", ["payloads", "first-maps"])
def test_a_registry_page_too_long_or_that_does_not_read_stops_the_copy_and_nothing_else(tmp_path, answer, what):
    """The registry's routes are read a page at a time, each page no longer than a page can be, and as JSON a digest
    takes. A page that is not is where the copy stops: what is missing is copied on a later run."""
    import httpx

    from grantstamp.util import digest_json
    payload = {"headers": ["00"]}
    doc = {"format": "grantstamp.first-maps/1", "map_entry": 5, "uploads": []}
    page = {"beacons": [{"seq": 5, "payload": payload}], "first_maps": [{"seq": 5, "doc": doc}]}
    body = {"right": json.dumps(page).encode(), "too long": json.dumps({**page, "more": "a" * (2 << 10)}).encode(),
            "deep": DEEP.encode(), "float": json.dumps({**page, "x": 1.5}).encode()}[answer]
    asked = []

    def handler(request):
        asked.append(request.url.path)
        return httpx.Response(200, content=body)
    http = httpx.Client(transport=httpx.MockTransport(handler))
    dest = tmp_path / "dest"
    dest.mkdir()
    e = {"seq": 5, "kind": "bitcoin.beacon" if what == "payloads" else "map.generation", "digest": digest_json(payload)}
    copy = mirror.payloads_copy if what == "payloads" else mirror.first_maps_copy
    limit = "BEACON_LIMIT" if what == "payloads" else "PAYLOADS_LIMIT"
    with pytest.MonkeyPatch.context() as m:
        m.setattr(mirror, limit, 1 << 10 if what == "first-maps" else (1 << 10) // mirror.BEACON_PAGE)
        assert copy([e], dest, [str(dest)], "https://registry.test", http) == ((1, 0) if answer == "right" else (0, 1))
    assert asked and set(asked) <= {"/v1/bitcoin/beacons", "/v1/log/first-maps"}


def test_first_map_documents_come_one_at_a_time_when_a_page_is_too_long(tmp_path, monkeypatch):
    """A page of first-map documents may hold large ones. When a page is longer than a page can be read, the copy
    asks for one document at a time, and stops only at one that is itself too long."""
    import httpx

    docs = {5: {"format": "grantstamp.first-maps/1", "map_entry": 5, "uploads": [], "pad": "a" * 600},
            6: {"format": "grantstamp.first-maps/1", "map_entry": 6, "uploads": [], "pad": "b" * 600}}
    asked = []

    def handler(request):
        after, limit = int(request.url.params["after"]), int(request.url.params["limit"])
        asked.append(limit)
        page = [{"seq": n, "doc": docs[n]} for n in sorted(docs) if n > after][:limit]
        return httpx.Response(200, json={"first_maps": page})
    http = httpx.Client(transport=httpx.MockTransport(handler))
    dest = tmp_path / "dest"
    dest.mkdir()
    entries = [{"seq": 5, "kind": "map.generation", "digest": "ab" * 32},
               {"seq": 6, "kind": "map.generation", "digest": "cd" * 32}]
    monkeypatch.setattr(mirror, "PAYLOADS_LIMIT", 1_000)   # two documents are longer: one is not
    assert mirror.first_maps_copy(entries, dest, [str(dest)], "https://registry.test", http) == (2, 0)
    assert asked[0] == mirror.FIRST_MAPS_PAGE and set(asked[1:]) == {1}, asked
    monkeypatch.setattr(mirror, "PAYLOADS_LIMIT", 500)      # each document is longer: none is copied, and no crash
    (dest / "first-maps" / "0.json").unlink()
    assert mirror.first_maps_copy(entries, dest, [str(dest)], "https://registry.test", http) == (0, 2)


def test_an_error_read_as_it_comes_can_be_read_by_whoever_catches_it(tmp_path):
    """A place read as it comes, with a limit, that answers an error: what it says is read, up to a limit, so a
    registry that rests is known to rest, and until when. An error's body longer than that says nothing."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from grantstamp.client import RegistryError

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            pad = "x" * (100 << 10) if self.path.endswith("/long") else ""
            body = json.dumps({"detail": "resting", "resting": {"until": 1_999_999_999}, "pad": pad}).encode()
            self.send_response(503)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        place = mirror.Source(f"http://127.0.0.1:{server.server_address[1]}/log", http=httpx.Client(timeout=10))
        with pytest.raises(RegistryError) as rests:
            place.get("checkpoint", limit=mirror.CHECKPOINT_LIMIT)
        assert rests.value.resting == 1_999_999_999
        with pytest.raises(FileNotFoundError):              # longer than an error's body is read: it says nothing
            place.get("long", limit=mirror.CHECKPOINT_LIMIT)
        with pytest.raises(httpx.HTTPStatusError) as refused:
            mirror.route_page(place.http, f"http://127.0.0.1:{server.server_address[1]}/v1/log/commits", {}, 1 << 20)
        assert refused.value.response.json()["resting"]["until"] == 1_999_999_999
    finally:
        server.shutdown()


def test_a_record_a_mirror_serves_that_does_not_read_is_a_problem_of_its_stamp(registry, owner, builds, tmp_path):
    """An audit from a mirror whose copy of a record is not JSON, holds a number no digest takes, or is not shaped
    as a record, names that stamp's record as one that cannot be read, and raises nothing."""
    sid = register(owner, builds)["id"]
    dest = tmp_path / "mirror"
    policy = policy_of(registry)
    mirror.pull(source(registry), dest, policy, registry="http://testserver", audit_record=mirror.record_problems)
    good = (dest / "records" / f"{sid}.json").read_text()
    assert mirror.audit(mirror.Source(str(dest)), policy, [sid], use_last_seen=False)["ok"]
    rec = json.loads(good)
    rec["stamp"]["kept_for"] = 1.5                       # a field no check reads, with a number no digest takes
    for text in ("not json", json.dumps(rec), "[]", '{"stamp": [1], "proof": {}}',
                 json.dumps({"stamp": {"id": sid}, "proof": {"stamp": {"id": sid}, "log": [1]}})):
        (dest / "records" / f"{sid}.json").write_text(text)
        rep = mirror.audit(mirror.Source(str(dest)), policy, [sid], use_last_seen=False)
        (st,) = rep["stamps"]
        assert not rep["ok"] and any("cannot be read" in p for p in st["problems"]), (text[:40], st)
        assert mirror.record_problems(sid, json.loads(text) if text != "not json" else None, []), text[:40]


@pytest.mark.parametrize("bad", ["1.5", DEEP, "shape"], ids=["float", "deep", "shape"])
def test_a_mirror_copying_a_mirror_passes_a_record_that_does_not_read_over(registry, owner, builds, tmp_path, bad):
    """A mirror run that copies from another mirror reads its records too. One whose opening holds a number no
    digest takes, or JSON nested too deep, or whose stamp is not an object, is reported and not copied: the run
    goes on. (An opening of the wrong shape that still reads is no problem: it counts only if it is the logged one.)"""
    sid = register(owner, builds)["id"]
    first, second = tmp_path / "first", tmp_path / "second"
    policy = policy_of(registry)
    mirror.pull(source(registry), first, policy, registry="http://testserver", audit_record=mirror.record_problems)
    rec = json.loads((first / "records" / f"{sid}.json").read_text())
    if bad == "shape":
        rec["stamp"] = [rec["stamp"]]
        text = json.dumps(rec)
    else:
        seq = next(e["seq"] for e in rec["proof"]["log"] if e["kind"] == "stamp.registered")
        rec["proof"]["openings"][str(seq)] = "__BAD__"
        text = json.dumps(rec).replace('"__BAD__"', bad, 1)
    (first / "records" / f"{sid}.json").write_text(text)
    rep = mirror.pull(mirror.Source(str(first)), second, policy, audit_record=mirror.record_problems)
    assert any(sid in p for p in rep["problems"]) and not (second / "records" / f"{sid}.json").exists(), rep
    if bad == "shape":   # with no check of records at all, one that is not shaped as a record is still no copy
        rep = mirror.pull(mirror.Source(str(first)), tmp_path / "third", policy)
        assert any(sid in p for p in rep["problems"]) and not (tmp_path / "third" / "records" / f"{sid}.json").exists()


FILES = [{"path": "f", "kind": "code", "size": 5000, "sha256": "ab" * 32}]
# What a claim's other fields could hold and be stored, through 0.7.7, for a client that is not the project's
ODD_CLAIMS = {"a fraction": "1.5", "no number": "NaN", "nested deep": "[" * 90 + "]" * 90, "a NUL": '"a\\u0000b"',
              "half a pair": '"\\ud800"', "a long number": "9" * 400}


def _stamp_with(owner, extra: str, title: str = "t") -> str:
    """A stamp whose registration claim holds one more field, with this JSON as its value."""
    c, key = owner["client"], owner["client"].key
    policy, bundle = {"preset": "standard"}, {"files": [{**FILES[0], "sha256": crypto.sha256_hex(title.encode())}]}
    said = json.dumps({"act": "register", "title": title, "version": "1",
                       "policy": digest_json(normalize_policy(policy)),
                       "files": claims.files_digest(bundle["files"]), "n": 1, "listed": True,
                       "sent": digest_json(bundle), "iat": int(time.time())})
    parts = [json.dumps({"alg": "EdDSA", "kid": thumbprint(key), "typ": claims.CLAIM_TYP}),
             f'{said[:-1]}, "tool": {extra}}}']
    signed = ".".join(b64url(x.encode()) for x in parts)
    return c._request("POST", "/v1/stamps", {"title": title, "version": "1", "policy": policy, "bundle": bundle,
                                             "claim": f"{signed}.{b64url(key.sign(signed.encode()))}"},
                      sign=True)["stamp"]["id"]


@pytest.mark.parametrize("odd", ODD_CLAIMS)
def test_a_claim_that_an_earlier_release_took_is_still_copied_audited_and_moved(registry, owner, tmp_path, monkeypatch,
                                                                                odd):
    """A claim that comes now must read as every document here does. One that a registry keeps from before 0.7.8 was
    read more freely when it came. If it stopped reading now, no mirror would copy a record past it, and its stamp
    could neither be audited nor moved (0.7.8 review)."""
    with monkeypatch.context() as m:
        m.setattr(crypto, "_object_in", lambda raw, stored: json.loads(raw))   # as through 0.7.7
        sid = _stamp_with(owner, ODD_CLAIMS[odd])
    after = _stamp_with(owner, "1", title="after it")
    rep = mirror.pull(source(registry), tmp_path / "copy", policy_of(registry), registry="http://testserver",
                      audit_record=mirror.record_problems)
    assert rep["problems"] == [] and rep["records"] == 2, rep
    c = owner["client"]
    assert c.audit([sid, after], check_dns=False)["ok"]
    got = c.move_ticket(c.stamp(sid)["owner"]["id"], "https://other.example", [sid, after])
    assert got["refused"] == {} and got["ticket"]


def test_a_claim_that_comes_now_must_read_as_every_document_does(registry, owner):
    from grantstamp.client import RegistryError

    for name, extra in ODD_CLAIMS.items():
        if name in ("a fraction", "a long number"):   # numbers that any JSON may hold
            assert _stamp_with(owner, extra, title=name)
            continue
        with pytest.raises(RegistryError) as e:
            _stamp_with(owner, extra, title=name)
        assert e.value.status == 400, name


def test_a_claim_in_a_record_that_does_not_read_is_a_problem_of_that_record(registry, owner, builds, tmp_path):
    """Whatever a host serves in a record, or a check of it raises, is said of that record. It ends nothing else."""
    from grantstamp.crypto import SignatureError

    sid = register(owner, builds)["id"]
    mirror.pull(source(registry), tmp_path / "m", policy_of(registry), registry="http://testserver")
    rec = json.loads((tmp_path / "m" / "records" / f"{sid}.json").read_text())
    entries = [{k: e[k] for k in mirror.LEAF_FIELDS} for e in make_client(registry).log()]
    assert mirror.tie_problems(sid, rec, entries) == []
    for odd in ("not.a.token", "e30.e30", 7, None):
        bad = json.loads(json.dumps(rec))
        bad["proof"]["claims"][0]["jws"] = odd
        assert "a claim cannot be read" in mirror.tie_problems(sid, bad, entries), odd

    def refuses(*_a):
        raise SignatureError("malformed token")
    said = mirror._problems(refuses, sid, rec, entries)
    assert said == ["the record cannot be read: SignatureError: malformed token"]


def test_a_statement_that_no_longer_reads_keeps_no_other_stamp_from_moving(registry, owner):
    """A claim that is damaged in the database counts as one that says nothing. The owner's other stamps move."""
    c, store = owner["client"], registry["app"].state.store
    sids = [_stamp_with(owner, "1", title=t) for t in ("one", "two")]
    store.db.execute("UPDATE claims SET jws = ? WHERE stamp_id = ?", ("not.a.token", sids[0]))
    got = c.move_ticket(c.stamp(sids[0])["owner"]["id"], "https://other.example", sids)
    assert list(got["refused"]) == [sids[0]] and got["ticket"]


def test_a_proof_holds_what_ties_the_stamp_to_its_owner_then_the_newest(registry, owner, builds, tmp_path, monkeypatch):
    """A stamp can change a hundred times a day, and each change leaves a claim and a payload. A proof lists every log
    entry, and holds the claims and payloads of the registration and of attestations, then the newest, up to a size.
    It says how many it leaves out, and an audit and a mirror take it (0.7.8)."""
    from grantstamp_server import app as app_module

    c = owner["client"]
    stamp = register(owner, builds)
    sid = stamp["id"]
    c.attest(sid)
    whole = c.proof(sid)
    assert "omitted" not in whole and [x["act"] for x in whole["claims"]] == ["register", "attest"]
    for i in range(6):
        c.set_policy(sid, {"preset": "standard", "message": f"{i} " + "m" * 300})
    every = c.proof(sid)
    assert "omitted" not in every and len(every["claims"]) == 8
    # what each entry says, but the last policy, which is the stamp's own, and none in another's place
    entries = {str(e["seq"]): e for e in every["log"]}
    assert all(digest_json(said) == entries[seq]["digest"] for seq, said in every["openings"].items())
    policies = [seq for seq, e in entries.items() if e["kind"] == "stamp.policy"]
    assert set(policies[:-1]) <= set(every["openings"]) and entries[policies[-1]]["digest"] == every["stamp"]["policy"]
    sizes = [len(x["jws"]) for x in every["claims"]]
    monkeypatch.setattr(app_module, "PROOF_BYTES", sizes[0] + sizes[1] + sizes[-1] + sizes[-2] + 5)
    some = c.proof(sid)
    assert some["claims"] == [*every["claims"][:2], *every["claims"][-2:]] and some["log"] == every["log"]
    kept = [k for k in every["openings"] if k in some["openings"]]
    assert list(some["openings"].values()) == [every["openings"][k] for k in kept]
    first = [str(e["seq"]) for e in every["log"] if e["kind"] in ("stamp.registered", "stamp.attested")]
    assert set(first) <= set(kept) and list(every["openings"])[-1] in kept and len(kept) < len(every["openings"])
    assert some["omitted"] == {"claims": 4, "openings": len(every["openings"]) - len(kept)}
    assert c.audit([sid], check_dns=False)["ok"]
    rep = mirror.pull(source(registry), tmp_path / "copy", policy_of(registry), registry="http://testserver",
                      audit_record=mirror.record_problems)
    assert rep["problems"] == [] and rep["records"] == 1, rep


# ---------------------------------------------------------------- a record that is newer than the log
def _from_a_log_of_before(registry, checkpoint):
    """The registry, whose newest checkpoint that enough witnesses signed is this one, as for half an hour."""
    src = source(registry)
    real = registry["http"]

    def answer(request):
        path = request.url.raw_path.decode()
        if path == "/log/checkpoint":
            return httpx.Response(200, content=checkpoint)
        got = real.request(request.method, path, content=request.content)
        return httpx.Response(got.status_code, content=got.content, headers={
            "content-type": got.headers.get("content-type", "application/json")})
    src.http = httpx.Client(transport=httpx.MockTransport(answer))
    return src


def _waits(registry, checkpoint, dest, **kw):
    return mirror.pull(_from_a_log_of_before(registry, checkpoint), dest, policy_of(registry),
                       registry="http://testserver", audit_record=mirror.record_problems, **kw)


@pytest.mark.parametrize("fresh_folder", [False, True], ids=["the same folder", "from the published copy"])
@pytest.mark.parametrize("held", [False, True], ids=["no copy yet", "a copy"])
@pytest.mark.parametrize("change", ["owner", "stamp"])
def test_a_record_newer_than_the_log_is_no_problem_and_comes_with_the_next_run(registry, owner, builds, tmp_path,
                                                                               change, held, fresh_folder):
    """A checkpoint waits for its witnesses for up to half an hour, and a record says at once what changed. A mirror
    called that a problem, and never asked for the stamp again (0.7.10)."""
    sid, c, dest = register(owner, builds)["id"], owner["client"], tmp_path / "m"

    def changes(how):
        if change == "owner":
            c.revoke(how)   # an entry about the owner alone
        else:
            c.set_policy(sid, POLICY | {"message": how})
    if held:
        assert _pull(registry, dest)["records"] == 1
        changes("in the log")   # so the copy no longer says what the log does, and the record is read again
    before = registry["http"].get("/log/checkpoint").content
    changes("after it")
    rep = _waits(registry, before, dest)
    assert rep["problems"] == [] and rep["waiting"] == 1 and rep["records"] == 0 and rep["records_removed"] == held
    assert json.loads((dest / "records" / "index.json").read_text())["again"] == [sid]
    # the witnesses signed since: the stamp comes, though none of the log's new entries may name it
    also, dest = ([str(dest)], tmp_path / "next") if fresh_folder else ([], dest)
    rep = _pull(registry, dest, also=also)
    assert rep["problems"] == [] and rep["waiting"] == 0 and rep["records"] == rep["records_updated"] == 1
    assert json.loads((dest / "records" / "index.json").read_text())["again"] == []


@pytest.mark.parametrize("how", ["an entry left out", "an entry told otherwise", "no list"])
def test_newer_entries_excuse_nothing_that_the_log_holds(registry, owner, builds, tmp_path, monkeypatch, how):
    """A record is only newer than the log if it lists all that the log holds, and then more. Any other one is a problem
    of its stamp, on each run until it is right (0.7.10)."""
    sid, real, wrong = register(owner, builds)["id"], mirror._fetch_record, [True]

    def fetch(*args):
        rec = real(*args)
        if wrong[0]:
            listed = rec["proof"]["owner_log"]
            later = {**listed[-1], "seq": 10_000}
            rec["proof"]["owner_log"] = {"an entry left out": [*listed[1:], later], "no list": 7,
                                         "an entry told otherwise": [{**listed[0], "digest": "sha256:" + "0" * 64},
                                                                     *listed[1:], later]}[how]
        return rec
    monkeypatch.setattr(mirror, "_fetch_record", fetch)
    for run in range(2):   # it is asked for again, though the log did not grow
        rep = _pull(registry, tmp_path / "m")
        assert len(rep["problems"]) == 1 and sid in rep["problems"][0] and rep["waiting"] == rep["records"] == 0, run
    wrong[0] = False
    rep = _pull(registry, tmp_path / "m")
    assert rep["problems"] == [] and rep["records"] == rep["records_updated"] == 1


def test_a_copy_cannot_name_what_the_log_does_not(registry, owner, builds, tmp_path):
    """What a published copy says it could not copy is asked for only where the verified log names it."""
    sid = register(owner, builds)["id"]
    policy, published = policy_of(registry), tmp_path / "published"
    assert _pull(registry, published)["records"] == 1
    index = json.loads((published / "records" / "index.json").read_text())
    odd = ["stamp_0000000000000000", "../../x", 7, None, {}, owner["id"], sid]
    (published / "records" / "index.json").write_text(json.dumps({**index, "again": odd}))
    asked, real = [], registry["http"]

    def counting(request):
        asked.append(request.url.path)
        r = real.request(request.method, str(request.url), content=request.content)
        return httpx.Response(r.status_code, content=r.content, headers={
            "content-type": r.headers.get("content-type", "")})
    src = mirror.Source("http://testserver/log", http=httpx.Client(transport=httpx.MockTransport(counting)))
    rep = mirror.pull(src, tmp_path / "m", policy, also=[str(published)], registry="http://testserver",
                      audit_record=mirror.record_problems)
    assert rep["problems"] == [] and rep["records"] == 1
    assert {p for p in asked if p.startswith("/v1/stamps/")} == {f"/v1/stamps/{sid}", f"/v1/stamps/{sid}/proof"}


@pytest.mark.parametrize("newer", [False, True])
def test_the_command_says_which_records_wait_and_ends_well(registry, owner, builds, tmp_path, monkeypatch, capsys,
                                                           newer):
    """A job that copies a registry takes any other end for a failure, and keeps its last copy."""
    from grantstamp import cli

    register(owner, builds)
    before = registry["http"].get("/log/checkpoint").content
    if newer:
        owner["client"].revoke("after it")
    src, policy = _from_a_log_of_before(registry, before), tmp_path / "policy"
    policy.write_text(registry["http"].get("/v1/log/policy").text)
    monkeypatch.setattr(mirror, "Source", lambda *where, http=None: src if where == ("http://testserver/log",) else
                        _Source(*where, http=http))
    with pytest.raises(SystemExit) as end:
        cli.main(["mirror", "http://testserver/log", str(tmp_path / "m"), "--policy", str(policy)])
    said = capsys.readouterr().out
    assert end.value.code == 0 and "PROBLEM" not in said
    assert ("(0 updated, 0 removed, 1 newer than the log, for the next run)" if newer else
            "(1 updated, 0 removed)") in said


_Source = mirror.Source
