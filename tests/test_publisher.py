"""0.3: publisher signatures. Who signed a file is one fact; holding the signing key is another."""
import pytest

import pubtools as P
from conftest import make_client
from grantstamp import publisher
from grantstamp.client import RegistryError
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import REF_CAP, Options, fingerprint

try:
    from fastapi.testclient import TestClient

    from grantstamp_server import admin
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed", allow_module_level=True)

POLICY = {"preset": "standard", "contact": "legal@example.com"}
TERMS = Settings(db_url="sqlite://").terms_version


@pytest.fixture(scope="module")
def ca():
    return P.Authority()


@pytest.fixture(scope="module")
def studio(ca):
    return ca.issue("Starfall Studio, Inc.")


def test_reading_a_signed_executable(ca, studio):
    key, cert = studio
    plain = P.minimal_pe(b"game code " * 400)
    signed = P.sign_pe(plain, key, cert, [ca.mid])
    assert publisher.read_pe(plain, roots=ca.roots()) is None
    who = publisher.read_pe(signed, roots=ca.roots())
    assert who["publisher"] == "Starfall Studio, Inc." and who["issuer"] == "Test Trust Services" and not who["expired"]
    assert publisher.pe_digest(signed) == publisher.pe_digest(plain)             # the hash ignores the signature itself

    changed = bytearray(signed)
    changed[700] ^= 1                                                            # one bit of the program
    assert publisher.read_pe(bytes(changed), roots=ca.roots()) is None
    assert publisher.read_pe(signed) is None                                     # our test CA is not a trusted root
    rogue = P.Authority("Honest Certificates")                                   # anyone can make a CA and write any name
    k, c = rogue.issue("Starfall Studio, Inc.")
    assert publisher.read_pe(P.sign_pe(plain, k, c, [rogue.mid]), roots=ca.roots()) is None
    old_key, old_cert = ca.issue("Starfall Studio, Inc.", days=(-900, -30))      # a file signed years ago still reads
    assert publisher.read_pe(P.sign_pe(plain, old_key, old_cert, [ca.mid]), roots=ca.roots())["expired"] is True

    assert publisher.same_party("Rockstar Games, Inc.", "rockstar games") and publisher.same_party("Starfall Studio Ltd", "Starfall Studio, Inc.")
    assert not publisher.same_party("Rockstar Games, Inc.", "John Doe") and not publisher.same_party("", "Inc.")
    assert not publisher.same_party("Rockstar Games, Inc.", "Games") and not publisher.same_party("Microsoft Corporation", "Micro")


def test_proof_of_possession_needs_a_valid_certificate_and_the_exact_challenge(ca, studio):
    from cryptography.x509.oid import ExtendedKeyUsageOID

    key, cert = studio
    blob = P.sign_text("challenge-1", key, cert, [ca.mid])
    assert publisher.verify_challenge(blob, "challenge-1", roots=ca.roots())["publisher"] == "Starfall Studio, Inc."

    def refused(blob, text="challenge-1", roots=None):
        with pytest.raises(publisher.SignatureInvalid):
            publisher.verify_challenge(blob, text, roots=roots or ca.roots())

    refused(blob, "challenge-2")                                                 # a signature over something else
    refused(blob, roots=P.Authority().roots())                                   # a CA we do not trust
    refused(P.sign_text("challenge-1", *ca.issue("Old Co", days=(-900, -30)), [ca.mid]))            # expired
    refused(P.sign_text("challenge-1", *ca.issue("Web Co", eku=ExtendedKeyUsageOID.SERVER_AUTH), [ca.mid]))  # a TLS certificate
    refused(blob[:-20] + bytes(20))                                              # a damaged signature
    refused(b"not a signature at all")


@pytest.fixture()
def reg(tmp_path, ca):
    settings = Settings(db_url=f"sqlite:///{tmp_path}/p.db", public_url="http://testserver", dev=True,
                        codesign_roots=ca.pem(tmp_path / "roots.pem"))
    settings.limits = {k: v * 4 for k, v in settings.limits.items()}           # these tests create many owners
    app = create_app(settings)
    return {"app": app, "http": TestClient(app), "store": app.state.store}


def new_owner(reg, name, identity=None):
    c = make_client(reg, generate_key())
    oid = c.create_owner(name, public_contact="owner@example.com", accept_terms=TERMS)["owner"]["id"]
    admin.verify_identity(reg["store"], oid, identity or name)
    return c, oid


def game(tmp_path, ca, studio, folder, seed):
    d = tmp_path / folder
    d.mkdir()
    key, cert = studio
    (d / "game.exe").write_bytes(P.sign_pe(P.minimal_pe((seed * 4000).encode()), key, cert, [ca.mid]))
    (d / "readme.txt").write_text("Starfall Courier, build notes. " + seed * 20)
    return d


def test_the_registry_verifies_who_signed_the_files_and_flags_a_stamp_held_by_someone_else(reg, tmp_path, ca, studio, monkeypatch):
    monkeypatch.setattr(publisher, "_roots", ca.roots())                         # the client trusts the same test CA
    real, _ = new_owner(reg, "Starfall Studio")
    build = game(tmp_path, ca, studio, "build", "courier-engine-")
    b = fingerprint(build, Options(cap=REF_CAP, signatures=True))
    exe = next(e for e in b["files"] if e["path"] == "game.exe")
    assert exe["signed_by"]["publisher"] == "Starfall Studio, Inc." and exe["signature"]
    stamp = real.register(b, title="Starfall Courier", policy=POLICY)["stamp"]
    assert stamp["signed_by"] == [{"publisher": "Starfall Studio, Inc.", "issuer": "Test Trust Services",
                                   "files": 1, "is_owner": True, "proven_by": "operator"}]
    assert stamp["publisher_mismatch"] is False and stamp["signed_by_owner"] is False
    page = reg["http"].get(f"/s/{stamp['id']}").text
    assert "Files signed by" in page and "matches the identity the registry checked" in page
    assert "Includes files signed by another publisher" not in page

    # a squatter stamps another of the studio's builds before the studio does
    squatter, _ = new_owner(reg, "Totally Real Games", identity="Jo Squatter")
    other = game(tmp_path, ca, studio, "other", "sequel-engine-")
    sb = fingerprint(other, Options(cap=REF_CAP, signatures=True))
    sq = squatter.register(sb, title="My Game", policy=POLICY)["stamp"]
    assert sq["publisher_mismatch"] is True and sq["signed_by"][0]["is_owner"] is False
    page = reg["http"].get(f"/s/{sq['id']}").text
    assert "Includes files signed by another publisher" in page and "not a publisher this owner has proven" in page

    # the studio arrives later: a stamp whose owner never proved the signature does not keep the publisher out
    late = real.register(sb, title="Starfall Sequel", policy=POLICY)
    assert [x["stamp"] for x in late["outranked"]] == [sq["id"]] and late["co_owners"] == []
    assert any(al["kind"] == "outranked" for al in squatter.alerts()["alerts"])
    v = make_client(reg).check(fingerprint(other / "game.exe"), use="decompile")
    assert v["verdict"]["stamp"] == late["stamp"]["id"] and v["verdict"]["decision"] == "deny"
    assert {sq["id"], late["stamp"]["id"]} <= {m["stamp"]["id"] for m in v["matches"]}
    assert real.set_policy(late["stamp"]["id"], {"preset": "open"})["stamp"]["policy"]["uses"]["decompile"] == "allow"
    with pytest.raises(RegistryError):                                          # the squatter's stamp stays held
        squatter.set_policy(sq["id"], {"preset": "open"})
    real.set_policy(late["stamp"]["id"], POLICY)
    assert next(m for m in v["matches"] if m["stamp"]["id"] == late["stamp"]["id"])["band"] == "exact"

    # naming the account after the publisher proves nothing, and neither does part of a name
    for name in ("Starfall Studio", "Starfall", "Studio"):
        imp, _ = new_owner(reg, name, identity="Jo Impostor")
        other = fingerprint(game(tmp_path, ca, studio, f"imp-{name}", f"{name}-build-"), Options(cap=REF_CAP, signatures=True))
        st = imp.register(other, title="Totally Mine", policy=POLICY)["stamp"]
        assert st["publisher_mismatch"] is True, name

    # a client cannot invent a publisher: the registry believes only signatures it verified itself
    liar, _ = new_owner(reg, "Liar Ltd")
    fake = fingerprint(game(tmp_path, ca, studio, "third", "unrelated-tool-"), Options(cap=REF_CAP))
    for e in fake["files"]:
        e["publisher_verified"] = {"publisher": "Liar Ltd", "issuer": "Trust Me"}
        e["signature"] = "bm90IGEgc2lnbmF0dXJl"
    assert "signed_by" not in liar.register(fake, title="Tool", policy=POLICY)["stamp"]


def test_an_agent_is_told_when_its_file_is_signed_by_someone_other_than_the_stamp_owner(reg, tmp_path, ca, studio, monkeypatch):
    monkeypatch.setattr(publisher, "_roots", ca.roots())
    squatter, _ = new_owner(reg, "Totally Real Games", identity="Jo Squatter")
    build = game(tmp_path, ca, studio, "build", "courier-engine-")
    squatter.register(fingerprint(build, Options(cap=REF_CAP)), title="My Game", policy=POLICY)   # signatures left out

    res = make_client(reg).check(fingerprint(build / "game.exe"), use="decompile")
    top = res["matches"][0]
    assert top["band"] == "exact" and top["publisher_mismatch"]["file_signed_by"] == ["Starfall Studio, Inc."]
    # the stamp's owner may not be entitled to forbid (or allow) anything: the agent is told to ask
    assert res["verdict"]["decision"] == "ask" and top["decision"]["via"] == "publisher"
    assert top["decision"]["owner_action"] == "deny"
    assert "has not proven to be" in res["verdict"]["guidance"] and "Starfall" not in res["verdict"]["guidance"]
    # a third-party file elsewhere in the folder does not count against the owner of a stamp
    folder = tmp_path / "folder"
    folder.mkdir()
    (folder / "game.exe").write_bytes((build / "game.exe").read_bytes())
    k2, c2 = ca.issue("Runtime Vendor Corp")
    (folder / "runtime.dll").write_bytes(P.sign_pe(P.minimal_pe(b"runtime " * 500), k2, c2, [ca.mid]))

    real, _ = new_owner(reg, "Starfall Studio")                                  # and when it is the same party, no note
    other = game(tmp_path, ca, studio, "other", "sequel-engine-")
    real.register(fingerprint(other, Options(cap=REF_CAP, signatures=True)), title="Sequel", policy=POLICY)
    res = make_client(reg).check(fingerprint(other / "game.exe"), use="decompile")
    assert res["matches"][0]["publisher_match"] is True and res["matches"][0]["publisher_proven_by"] == "operator"
    assert res["verdict"]["decision"] == "deny" and "has not proven" not in res["verdict"]["guidance"]
    (other / "runtime.dll").write_bytes((folder / "runtime.dll").read_bytes())
    res = make_client(reg).check(fingerprint(other), use="decompile")         # the owner's own file still decides
    assert res["verdict"]["decision"] == "deny"


def test_an_owner_proves_they_are_the_publisher_by_signing_a_challenge(reg, ca, studio):
    key, cert = studio
    c, oid = new_owner(reg, "Starfall Studio")
    challenge = c.publisher_challenge(oid)["challenge"]
    assert challenge.startswith(f"grantstamp-publisher:{oid}:")

    other, other_id = new_owner(reg, "Totally Real Games")
    with pytest.raises(RegistryError) as e:                                      # a challenge is bound to one owner
        other.publisher_verify(other_id, P.sign_text(challenge, key, cert, [ca.mid]))
    assert e.value.status == 400 and "challenge" in e.value.detail["detail"]
    rogue = P.Authority("Honest Certificates")
    with pytest.raises(RegistryError):                                           # a home-made certificate proves nothing
        c.publisher_verify(oid, P.sign_text(challenge, *rogue.issue("Starfall Studio, Inc."), [rogue.mid]))
    with pytest.raises(RegistryError):                                           # a signed file is not a signed challenge
        c.publisher_verify(oid, publisher.pe_signature(P.sign_pe(P.minimal_pe(b"x" * 64), key, cert, [ca.mid])))
    assert c.owner(oid)["identity"]["level"] == "operator"

    who = c.publisher_verify(oid, P.sign_text(challenge + "\n", key, cert, [ca.mid]))["owner"]["identity"]
    assert who["level"] == "publisher" and who["name"] == "Starfall Studio, Inc." and who["issuer"] == "Test Trust Services"
    sid = c.register({"files": []}, title="Courier", policy=POLICY)["stamp"]["id"]
    page = reg["http"].get(f"/s/{sid}").text
    assert "Publisher proven with a code-signing certificate from Test Trust Services" in page
    assert "GRANTSTAMPED • STARFALL STUDIO, INC." in page                      # the seal names only what was checked
    assert make_client(reg).verify_log()["ok"]


def test_a_revoked_certificate_is_refused_and_a_forged_or_stale_list_clears_nobody(reg, ca, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric import rsa

    key, cert = ca.issue("Stolen Key Ltd")
    served = {"crl": ca.crl()}
    monkeypatch.setattr(publisher, "_fetch_crl", lambda url: served["crl"] if url == P.CRL_URL else None)

    def status():
        publisher._crl_cache.clear()
        return publisher.verify_blob(P.sign_text("x", key, cert, [ca.mid]), roots=ca.roots(), check_revocation=True)["revocation"]

    assert status() == "good"
    served["crl"] = ca.crl([cert])
    assert status() == "revoked"
    served["crl"] = ca.crl(signer=rsa.generate_private_key(65537, 2048))         # a list the issuer did not sign
    assert status() == "unknown"
    served["crl"] = ca.crl(stale=True)                                           # an old list from before the revocation
    assert status() == "unknown"
    served["crl"] = None                                                         # the issuer cannot be reached
    assert status() == "unknown"

    c, oid = new_owner(reg, "Stolen Key Ltd")
    served["crl"] = ca.crl([cert])
    publisher._crl_cache.clear()
    with pytest.raises(RegistryError) as e:                                      # the thief cannot become the publisher
        c.publisher_verify(oid, P.sign_text(c.publisher_challenge(oid)["challenge"], key, cert, [ca.mid]))
    assert "revoked" in e.value.detail["detail"] and c.owner(oid)["identity"]["level"] == "operator"

    # a file signed with it still names its publisher, and the stamp page says the certificate was revoked
    signed = P.sign_pe(P.minimal_pe(b"tool " * 900), key, cert, [ca.mid])
    import base64

    entry = {"path": "tool.exe", "size": len(signed), "kind": "pe", "sha256": "ab" * 32,
             "signature": base64.b64encode(publisher.pe_signature(signed)).decode()}
    stamp = c.register({"files": [entry]}, title="Tool", policy=POLICY)["stamp"]
    assert stamp["signed_by"][0]["revoked"] is True
    assert "has since been revoked" in reg["http"].get(f"/s/{stamp['id']}").text


def test_a_signature_without_signed_attributes_and_a_self_signed_test_certificate(tmp_path):
    """What Windows PowerShell produces for a locally made test certificate."""
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs7
    from cryptography.x509.oid import ExtendedKeyUsageOID

    key = rsa.generate_private_key(65537, 2048)
    who = P.name("Grantstamp Test Publisher")
    cert = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(P.NOW - dt.timedelta(days=1))
            .not_valid_after(P.NOW + dt.timedelta(days=30))
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
            .sign(key, hashes.SHA256()))
    der = tmp_path / "root.cer"
    der.write_bytes(cert.public_bytes(serialization.Encoding.DER))               # a .cer export is DER, not PEM
    roots = publisher.trusted_roots(str(der))
    blob = (pkcs7.PKCS7SignatureBuilder().set_data(b"challenge\r\n").add_signer(cert, key, hashes.SHA256())
            .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary, pkcs7.PKCS7Options.NoAttributes]))
    got = publisher.verify_challenge(blob, "challenge", roots=roots)
    assert got["publisher"] == "Grantstamp Test Publisher" and got["revocation"] == "unknown"
    with pytest.raises(publisher.SignatureInvalid):
        publisher.verify_challenge(blob, "challenge")                            # and of course not against the real roots


def test_an_unreachable_revocation_list_is_not_fetched_again_for_every_file(ca, monkeypatch):
    key, cert = ca.issue("Busy Studio Ltd")
    calls = []
    monkeypatch.setattr(publisher, "_fetch_crl", lambda url: calls.append(url))  # nothing comes back
    publisher._crl_cache.clear()
    blob = P.sign_text("x", key, cert, [ca.mid])
    for _ in range(5):
        assert publisher.verify_blob(blob, roots=ca.roots(), check_revocation=True)["revocation"] == "unknown"
    assert calls == [P.CRL_URL]
    when, _ = publisher._crl_cache[P.CRL_URL]
    publisher._crl_cache[P.CRL_URL] = (when - publisher.CRL_FAIL_TTL - 1, None)   # 15 minutes later: tried again
    publisher.verify_blob(blob, roots=ca.roots(), check_revocation=True)
    assert calls == [P.CRL_URL] * 2
    publisher._crl_cache.clear()


def test_a_signed_third_party_runtime_never_locks_other_owners_out(reg, tmp_path, ca, monkeypatch):
    monkeypatch.setattr(publisher, "_roots", ca.roots())
    vkey, vcert = ca.issue("Runtime Vendor Corp")
    runtime = P.sign_pe(P.minimal_pe(b"shared physics runtime " * 300), vkey, vcert, [ca.mid])

    def build(name):
        d = tmp_path / name
        d.mkdir()
        (d / "engine_rt.dll").write_bytes(runtime)
        (d / "game.exe").write_bytes(P.minimal_pe(f"{name} quest logic, {name} save format ".encode() * 300))
        return fingerprint(d, Options(cap=REF_CAP, signatures=True))

    a, _ = new_owner(reg, "Studio A")
    b, _ = new_owner(reg, "Studio B")
    assert a.register(build("alpha"), title="Alpha", policy=POLICY)["stamp"]["signed_by"][0]["is_owner"] is False
    beta = build("beta")
    pre = b.register(beta, title="Beta", policy=POLICY, dry_run=True)
    assert pre["signed_by_others"] == ["Runtime Vendor Corp"] and pre["co_owners"] == []
    assert b.register(beta, title="Beta", policy=POLICY)["stamp"]["id"]


def test_a_softened_match_about_another_publisher_still_counts_in_a_folder(reg, tmp_path, ca, studio, monkeypatch):
    monkeypatch.setattr(publisher, "_roots", ca.roots())
    real, _ = new_owner(reg, "Starfall Studio")
    game_dir = game(tmp_path, ca, studio, "studio", "open-engine-")
    real.register(fingerprint(game_dir, Options(cap=REF_CAP, signatures=True)), title="Open Game",
                  policy={"preset": "open"})
    vkey, vcert = ca.issue("Runtime Vendor Corp")
    tool = P.sign_pe(P.minimal_pe(b"vendor tool, vendor licence " * 300), vkey, vcert, [ca.mid])
    holder, _ = new_owner(reg, "Tool Holder", identity="Jo Holder")
    tdir = tmp_path / "tool"
    tdir.mkdir()
    (tdir / "tool.dll").write_bytes(tool)
    holder.register(fingerprint(tdir, Options(cap=REF_CAP, signatures=True)), title="Tool", policy=POLICY)
    (game_dir / "tool.dll").write_bytes(tool)
    res = make_client(reg).check(fingerprint(game_dir), use="decompile")
    assert {m["decision"]["action"] for m in res["matches"]} >= {"allow", "ask"}
    assert res["verdict"]["decision"] == "ask"                                  # not hidden by the studio's allow


def test_a_re_signed_copy_of_a_proven_publishers_build_still_follows_the_owner(reg, tmp_path, ca, studio, monkeypatch):
    monkeypatch.setattr(publisher, "_roots", ca.roots())
    key, cert = studio
    c, oid = new_owner(reg, "Starfall Studio")
    c.publisher_verify(oid, P.sign_text(c.publisher_challenge(oid)["challenge"], key, cert, [ca.mid]))
    body = P.minimal_pe(b"".join(f"courier routine {i} moves parcel {i * 7} to depot {i % 13}\x00".encode()
                                  for i in range(600)))
    d = tmp_path / "build"
    d.mkdir()
    (d / "game.exe").write_bytes(P.sign_pe(body, key, cert, [ca.mid]))
    c.register(fingerprint(d, Options(cap=REF_CAP, signatures=True)), title="Courier", policy=POLICY)
    rkey, rcert = ca.issue("Repack Distributors LLC")
    copy = tmp_path / "repack.exe"
    copy.write_bytes(P.sign_pe(body, rkey, rcert, [ca.mid]))
    res = make_client(reg).check(fingerprint(copy), use="decompile")
    top = res["matches"][0]
    assert top["publisher_mismatch"]["stamp_files_signed_by_owner"] is True
    assert res["verdict"]["decision"] == "deny" and "signed by a different publisher" in res["verdict"]["guidance"]
