"""0.3: publisher signatures. Who signed a file is one fact; holding the signing key is another. From 0.7.2 keys are
compared by the digest of the public key, never by name, and only the checker's own reading of its own file's
signature counts (docs/design/0.7.2-origin.md, and test_origin.py)."""
import struct

import pytest
from asn1crypto import x509 as ax509
from cryptography.hazmat.primitives import serialization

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

    # the key, by the SHA-256 of its public key, is what is compared: one name can stand for two keys
    assert publisher.is_key(who["key"]) and who["key"] == publisher.read_pe(signed, roots=ca.roots())["key"]
    twin = ca.issue("Starfall Studio, Inc.")
    assert publisher.read_pe(P.sign_pe(plain, *twin, [ca.mid]), roots=ca.roots())["key"] != who["key"]
    blob = publisher.pe_signature(signed)
    assert publisher.signer_key(blob) == who["key"]                              # read, not checked: for marking only
    assert publisher.signer_key(b"not a signature") is None and publisher.signer_key(blob[:40]) is None


def test_a_file_signed_twice_is_read_by_the_newer_signature_inside_the_older(ca, studio):
    """For old versions of Windows, a file was signed with SHA-1, which proves nothing now, and again with SHA-256,
    inside the first signature. 16 of 288 signed public libraries were (0.7.9)."""
    plain, roots = P.minimal_pe(b"game code " * 400), ca.roots()
    older, newer, other = studio, ca.issue("Starfall Studio, Inc."), ca.issue("Moon Tools GmbH")

    def sha1(*nested):
        return P.sign_pe(plain, *older, [ca.mid], "sha1", nested)

    inner = P.signature_of(plain, *newer, [ca.mid])
    who = publisher.read_pe(sha1(inner), roots=roots)
    key = publisher.read_pe(P.sign_pe(plain, *newer, [ca.mid]), roots=roots)["key"]
    assert who["publisher"] == "Starfall Studio, Inc." and who["key"] == key     # the key of the one that holds
    assert publisher.read_pe(sha1(), roots=roots) is None                        # SHA-1 alone is no proof, as before
    blob = publisher.pe_signature(sha1())
    assert publisher.signer_name(blob) == "Starfall Studio, Inc."                # but it still names someone
    assert publisher.signer_name(b"not a signature") == ""

    elsewhere = P.signature_of(P.minimal_pe(b"another program " * 300), *newer, [ca.mid])
    assert publisher.read_pe(sha1(elsewhere), roots=roots) is None               # a signature of some other file
    assert publisher.read_pe(sha1(inner)) is None                                # our test CA is not a trusted root
    assert publisher.read_pe(sha1(elsewhere, inner), roots=roots)["key"] == key  # the first one that holds
    many = publisher.pe_signature(sha1(*[inner] * (publisher.MAX_NESTED + 2)))
    assert len(publisher.nested_signatures(many)) == publisher.MAX_NESTED        # so many are read, and no more

    # the outer signature decides when it holds, so nobody becomes the signer of a file by adding one inside it
    outer = P.sign_pe(plain, *older, [ca.mid], nested=[P.signature_of(plain, *other, [ca.mid])])
    assert publisher.read_pe(outer, roots=roots)["publisher"] == "Starfall Studio, Inc."


def test_a_signature_counts_only_when_its_table_holds_nothing_else(ca, studio):
    """The table that holds a signature is the end of the file and holds the signature alone. All 748 signed programs
    and libraries that were looked at are made so (0.7.9)."""
    from asn1crypto import cms, core

    signed, roots = P.sign_pe(P.minimal_pe(b"game code " * 400), *studio, [ca.mid]), ca.roots()
    lay = publisher._pe_layout(signed)
    off, table, extra = lay[2], signed[lay[2]:], b"someone else's engine " * 800

    def with_table(new, at=off, size=None):
        out = bytearray(signed[:at] + new + signed[at:off])
        struct.pack_into("<II", out, lay[1], at, len(new) if size is None else size)
        return bytes(out)

    def entry(blob):
        blob += b"\0" * (-len(blob) % 8)
        return struct.pack("<IHH", len(blob) + 8, 0x200, 2) + blob

    def changed(change):
        """The signature with something in it that it does not cover."""
        info = cms.ContentInfo.load(publisher.pe_signature(signed))
        change(info["content"])
        return with_table(entry(info.dump(force=True)))

    blob = publisher.pe_signature(signed)
    assert publisher.read_pe(with_table(table), roots=roots)["publisher"] == "Starfall Studio, Inc."
    pad = b"\0" * (-len(extra) % 8)
    for what, data in {
        "after the signature, in the table": with_table(table + extra + pad),
        "in the signature's own entry": with_table(entry(blob + extra)),
        "a second entry": with_table(table + entry(extra)),
        "a table in the middle of the file": with_table(table, at=0x400),
        "with bytes in it": with_table(table + extra + pad, at=0x400),
        "after the table": signed + extra + pad,
        "a few bytes that are not zero": with_table(entry(blob + b"\1")),
    }.items():
        assert publisher.pe_signature(data) is None or publisher.read_pe(data, roots=roots) is None, what

    def attribute(sd):
        sd["signer_infos"][0]["unsigned_attrs"] = [{"type": "1.3.6.1.4.1.99999.1", "values": [core.OctetString(extra)]}]

    def certificates(n):
        def add(sd):
            more = (P.Authority(f"Trust Services {i}").root for i in range(n))
            sd["certificates"] = [*sd["certificates"], *(cms.CertificateChoices("certificate", ax509.Certificate.load(
                c.public_bytes(serialization.Encoding.DER))) for c in more)]
        return add
    assert publisher.read_pe(changed(lambda sd: None), roots=roots) is not None
    assert publisher.read_pe(changed(certificates(1)), roots=roots) is not None    # some room, as for a timestamp
    assert publisher.read_pe(changed(attribute), roots=roots) is None
    assert publisher.read_pe(changed(certificates(24)), roots=roots) is None

    # an outer signature that cannot be read is not passed over for one inside it, unless it is made with SHA-1
    other, plain = ca.issue("Moon Tools GmbH"), P.minimal_pe(b"game code " * 400)
    inner = P.signature_of(plain, *other, [ca.mid])
    for algorithm, who in (("sha256", None), ("sha1", "Moon Tools GmbH")):
        data = P.sign_pe(plain, *studio, [ca.mid], algorithm, [inner])
        at = data.rfind(studio[1].signature)   # the publisher's certificate, damaged. No signature covers it
        got = publisher.read_pe(data[:at] + b"\0" * 40 + data[at + 40:], roots=roots)
        assert (got and got["publisher"]) == who, algorithm


def test_an_installer_with_room_for_a_tag_keeps_its_signature(ca, studio):
    """Installers of browsers carry a certificate of 9 KB that only makes room for a tag, which the page that they are
    downloaded from fills in. Their publishers' signatures count as before (0.7.9)."""
    plain, key = P.minimal_pe(b"installer " * 400), studio[0]

    def read(room):
        who = P.name("Dummy certificate")
        tag = P._cert(who, who, key.public_key(), key, ca=False, room=room)
        got = publisher.read_pe(P.sign_pe(plain, *studio, [ca.mid, tag]), roots=ca.roots())
        return got and got["publisher"]
    assert read(8206) == "Starfall Studio, Inc." and read(17_000) is None


def test_a_signature_that_does_not_count_is_told_to_the_owner_and_in_a_check(ca, studio, monkeypatch):
    """So the file is not taken for one that nobody signed. To a registration it is a file like any other: the owner
    said whose it is (0.7.9)."""
    from grantstamp.client import private_bundle, registration_bundle
    from grantstamp.fingerprint import Options
    from grantstamp.fingerprint.bundle import entry_from_bytes

    monkeypatch.setattr(publisher, "trusted_roots", lambda *a: ca.roots())
    plain = P.minimal_pe(b"library " * 400)
    signed = P.sign_pe(plain, *studio, [ca.mid])
    _, entry, off, size = publisher._pe_layout(signed)
    more = bytearray(signed + b"campaign")   # a tag after the signature, in its table
    struct.pack_into("<I", more, entry + 4, size + 8)
    struct.pack_into("<I", more, off, size + 8)
    old = P.sign_pe(plain, *studio, [ca.mid], "sha1")
    for data, signer, counts in ((signed, "Starfall Studio, Inc.", True), (bytes(more), "Starfall Studio, Inc.", False),
                                 (old, "Starfall Studio, Inc.", False), (plain, None, None)):
        e = entry_from_bytes(data, "lib.dll", Options(hints=True))
        assert (e.get("signed_by") or {}).get("publisher") == (signer if counts else None)
        assert e.get("signature_not_counted") is (True if counts is False else None)
        assert (e.get("local") or {}).get("old_signer") == (signer if counts is False else None)
        checked, sent = private_bundle({"files": [e]})["files"][0], registration_bundle({"files": [e]})["files"][0]
        assert checked.get("signed_by") == ({"key": e["signed_by"]["key"], "publisher": signer} if counts else
                                            {} if counts is False else None)
        assert "signature_not_counted" not in {**checked, **sent} and ("signed_by" in sent) is bool(counts)


def test_what_a_signature_may_hold_beside_what_its_publisher_signed(ca, studio, monkeypatch):
    """Genuine signatures hold more certificates than their own chain: those of a timestamp, and those by which one
    authority vouches for another. All that lead to a trusted root count, each once. What a copy of the signature holds
    does not, nor what another key signed, nor certificates that are not for code or timestamps (0.7.9)."""
    from asn1crypto import core
    from cryptography.x509.oid import ExtendedKeyUsageOID as Use

    monkeypatch.setattr(publisher, "MAX_SPARE", 8 * 1024)   # so that fewer certificates pass it
    plain, roots, pub = P.minimal_pe(b"game code " * 400), ca.roots(), studio[0].public_key()
    many = 1 + (publisher.MAX_SPARE * 2) // 800

    def certificates(use, signer=None, **kw):
        signer = signer or ca
        return [P._cert(P.name(f"Holder {i}"), signer.mid.subject, pub, signer.mid_key, ca=use is None, eku=use, **kw)
                for i in range(many)]

    def read(*more, **kw):
        got = publisher.read_pe(P.sign_pe(plain, *studio, [ca.mid, *more], **kw), roots=roots)
        return got and got["publisher"]

    me, stamps = "Starfall Studio, Inc.", certificates(Use.TIME_STAMPING)
    assert sum(len(c.public_bytes(serialization.Encoding.DER)) for c in stamps) > publisher.MAX_SPARE * 2
    assert read(*stamps) == read(*certificates(Use.CODE_SIGNING)) == read(*certificates(None)) == me
    assert read(*certificates(Use.TIME_STAMPING, days=(-900, -500))) == me                # each when it was valid
    assert read(timestamp=P.signature_of(plain, studio[0], stamps[0], [*stamps[1:], ca.mid])) == me
    inside = P.signature_of(plain, *studio, [ca.mid], timestamp=P.signature_of(plain, studio[0], stamps[0], stamps[1:]))
    assert read(nested=[inside]) == me                                                    # also in one inside it
    assert read(*stamps[:1] * many) is None                                               # each counts once
    assert read(*certificates(Use.SERVER_AUTH)) is None                                   # for a website
    assert read(*certificates(Use.TIME_STAMPING, P.Authority("Honest Certificates"))) is None

    # what the publisher signed may be of any size. Copies of it are not, nor what someone else signed
    long = [{"type": "1.3.6.1.4.1.99999.1", "values": [core.OctetString(b"x" * publisher.MAX_SPARE * 2)]}]
    other = ca.issue("Moon Tools GmbH")
    assert read(says=long) == me
    mine, theirs = (P.signature_of(plain, *who, [ca.mid], says=long) for who in (studio, other))
    assert read(nested=[mine]) == me and read(nested=[mine, mine]) is None and read(nested=[theirs]) is None
    small = [P.signature_of(plain, *who, [ca.mid]) for who in (studio, other)]
    assert read(nested=small[:1]) == read(nested=small[1:]) == read(nested=small) == me   # some room, for a timestamp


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


def prove(c, oid, ca, signer):
    key, cert = signer
    return c.publisher_verify(oid, P.sign_text(c.publisher_challenge(oid)["challenge"], key, cert, [ca.mid]))


def test_a_file_signed_with_a_key_its_owner_has_not_proven_is_a_third_party_file(reg, tmp_path, ca, studio, monkeypatch):
    monkeypatch.setattr(publisher, "_roots", ca.roots())                         # the client trusts the same test CA
    real, rid = new_owner(reg, "Starfall Studio")                               # the operator checked the name only
    build = game(tmp_path, ca, studio, "build", "courier-engine-")
    b = fingerprint(build, Options(cap=REF_CAP, signatures=True))
    exe = next(e for e in b["files"] if e["path"] == "game.exe")
    assert exe["signed_by"]["publisher"] == "Starfall Studio, Inc." and exe["signature"] and exe["signed_by"]["key"]
    stamp = real.register(b, title="Starfall Courier", policy=POLICY)["stamp"]   # a name proves no key
    assert stamp["third_party"] == {"files": 1, "publishers": ["Starfall Studio, Inc."]}
    page = reg["http"].get(f"/s/{stamp['id']}").text
    assert "Third-party files" in page and "carry no claim" in page

    prove(real, rid, ca, studio)                                                 # the key itself, proven
    keys = real.owner(rid)["codesign_keys"]
    assert [k["key"] for k in keys] == [exe["signed_by"]["key"]] and keys[0]["standing"] is True
    other = game(tmp_path, ca, studio, "other", "sequel-engine-")
    st = real.register(fingerprint(other, Options(cap=REF_CAP, signatures=True)), title="Sequel", policy=POLICY)["stamp"]
    assert "third_party" not in st and "Code-signing keys" in reg["http"].get(f"/s/{st['id']}").text
    v = make_client(reg).check(fingerprint(other / "game.exe"), use="decompile")
    assert v["verdict"]["stamp"] == st["id"] and v["verdict"]["decision"] == "deny"

    # an account named after the publisher, or after part of its name, proves nothing
    for name in ("Starfall Studio", "Starfall", "Studio"):
        imp, _ = new_owner(reg, name, identity="Jo Impostor")
        files = fingerprint(game(tmp_path, ca, studio, f"imp-{name}", f"{name}-build-"), Options(cap=REF_CAP, signatures=True))
        assert imp.register(files, title="Totally Mine", policy=POLICY)["third_party"] == 1, name

    # what a client says can only take its own claim away: a signature that does not read marks its program. One
    # sent with a file that is not a program is dropped, as no signature is read from such a file
    liar, _ = new_owner(reg, "Liar Ltd")
    fake = fingerprint(game(tmp_path, ca, studio, "third", "unrelated-tool-"), Options(cap=REF_CAP))
    for e in fake["files"]:
        e["publisher_verified"] = {"publisher": "Liar Ltd", "issuer": "Trust Me"}
        e["third_party"] = False
        e["signature"] = "bm90IGEgc2lnbmF0dXJl"
        e.pop("signed_by", None)
    assert liar.register(fake, title="Tool", policy=POLICY)["stamp"]["third_party"]["files"] == 1


def test_an_agent_is_told_when_its_file_is_signed_by_someone_other_than_the_stamp_owner(reg, tmp_path, ca, studio, monkeypatch):
    monkeypatch.setattr(publisher, "_roots", ca.roots())
    squatter, _ = new_owner(reg, "Totally Real Games", identity="Jo Squatter")
    build = game(tmp_path, ca, studio, "build", "courier-engine-")
    b = fingerprint(build, Options(cap=REF_CAP))
    for e in b["files"]:                         # a modified client hides the signature, to claim the file
        e.pop("signed_by", None)
    squatter.register(b, title="My Game", policy=POLICY)

    res = make_client(reg).check(fingerprint(build / "game.exe"), use="decompile")
    top = res["matches"][0]
    assert top["band"] == "exact" and top["publisher_mismatch"]["file_signed_by"] == ["Starfall Studio, Inc."]
    assert top["publisher_mismatch"]["keys"] == [publisher.read_pe((build / "game.exe").read_bytes())["key"]]
    # the stamp's owner may not be entitled to forbid (or allow) anything: the agent is told to ask
    assert res["verdict"]["decision"] == "ask" and top["decision"]["via"] == "publisher"
    assert top["decision"]["owner_action"] == "deny"
    assert "has not proven" in res["verdict"]["guidance"] and "Starfall" not in res["verdict"]["guidance"]
    # a third-party file elsewhere in the folder does not count against the owner of a stamp
    folder = tmp_path / "folder"
    folder.mkdir()
    (folder / "game.exe").write_bytes((build / "game.exe").read_bytes())
    k2, c2 = ca.issue("Runtime Vendor Corp")
    (folder / "runtime.dll").write_bytes(P.sign_pe(P.minimal_pe(b"runtime " * 500), k2, c2, [ca.mid]))

    real, rid = new_owner(reg, "Starfall Studio")                                # and when it is the key's owner, no note
    prove(real, rid, ca, studio)
    other = game(tmp_path, ca, studio, "other", "sequel-engine-")
    real.register(fingerprint(other, Options(cap=REF_CAP, signatures=True)), title="Sequel", policy=POLICY)
    res = make_client(reg).check(fingerprint(other / "game.exe"), use="decompile")
    assert res["matches"][0]["origin"]["by"] == "key" and res["matches"][0]["decision"]["origin"] == "key"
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
    assert "GRANTSTAMPED / STARFALL STUDIO, INC." in page                      # the seal names only what was checked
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

    # a file signed with it is someone else's to this owner: listed, with no claim
    signed = P.sign_pe(P.minimal_pe(b"tool " * 900), key, cert, [ca.mid])
    import base64

    entry = {"path": "tool.exe", "size": len(signed), "kind": "pe", "sha256": "ab" * 32,
             "signature": base64.b64encode(publisher.pe_signature(signed)).decode()}
    assert c.register({"files": [entry]}, title="Tool", policy=POLICY)["stamp"]["third_party"]["files"] == 1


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
    assert a.register(build("alpha"), title="Alpha", policy=POLICY)["third_party"] == 1
    beta = build("beta")
    pre = b.register(beta, title="Beta", policy=POLICY, dry_run=True)
    assert pre["signed_by_others"] == ["Runtime Vendor Corp"] and pre["co_owners"] == []
    assert b.register(beta, title="Beta", policy=POLICY)["stamp"]["id"]
    res = make_client(reg).check(fingerprint(tmp_path / "beta" / "engine_rt.dll"), use="decompile")
    assert res["verdict"]["decision"] == "no-claim"                             # and it claims nothing for anyone


def test_a_softened_match_about_another_publisher_still_counts_in_a_folder(reg, tmp_path, ca, studio, monkeypatch):
    monkeypatch.setattr(publisher, "_roots", ca.roots())
    real, rid = new_owner(reg, "Starfall Studio")
    prove(real, rid, ca, studio)
    game_dir = game(tmp_path, ca, studio, "studio", "open-engine-")
    real.register(fingerprint(game_dir, Options(cap=REF_CAP, signatures=True)), title="Open Game",
                  policy={"preset": "open"})
    vkey, vcert = ca.issue("Runtime Vendor Corp")
    tool = P.sign_pe(P.minimal_pe(b"vendor tool, vendor licence " * 300), vkey, vcert, [ca.mid])
    holder, _ = new_owner(reg, "Tool Holder", identity="Jo Holder")
    tdir = tmp_path / "tool"
    tdir.mkdir()
    (tdir / "tool.dll").write_bytes(tool)
    tb = fingerprint(tdir, Options(cap=REF_CAP))
    for e in tb["files"]:                        # claimed as the holder's own: its client hid the vendor's signature
        e.pop("signed_by", None)
    holder.register(tb, title="Tool", policy=POLICY)
    (game_dir / "tool.dll").write_bytes(tool)
    res = make_client(reg).check(fingerprint(game_dir), use="decompile")
    assert {m["decision"]["action"] for m in res["matches"]} >= {"allow", "ask"}
    assert res["verdict"]["decision"] == "ask"                                  # not hidden by the studio's allow


def test_a_re_signed_copy_of_a_proven_publishers_build_asks(reg, tmp_path, ca, studio, monkeypatch):
    """A copy signed by someone else names someone else as its publisher. Nothing ties it to the owner, whose own
    signature is gone, so the owner's word alone cannot forbid it (0.7.2)."""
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
    assert top["publisher_mismatch"]["keys"] == [publisher.read_pe(copy.read_bytes())["key"]]
    assert res["verdict"]["decision"] == "ask" and top["decision"]["via"] == "publisher"
    res = make_client(reg).check(fingerprint(d / "game.exe"), use="decompile")  # the owner's own signed build
    assert res["verdict"]["decision"] == "deny"
