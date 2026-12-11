# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""0.7, Section 2: the user's own registry. It alone is sent what no map holds: image hashes, the features of
owners' own procedures, and licences. Origin (0.7.2) is checked through maps, at every registry, by the same rule
the registry applies."""

import json

import pytest

import pubtools as P
from conftest import confirm_origin, make_client
from grantstamp import publisher, recipes
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import REF_CAP, Options, fingerprint
from grantstamp.tokens import issue_license
from test_registries_check import Reg, _picture, _work

try:
    from grantstamp_server import admin
    from grantstamp_server.nodecheck import IMAGES, RECIPES, check_registries, residual
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed", allow_module_level=True)

NOT_IN_MAPS = [IMAGES, RECIPES]


def own_of(r, key=None):
    c = make_client({"http": r.http}, key)
    c.base = r.url
    return c


def owner_at(r, name, identity=None):
    c = own_of(r, generate_key())
    oid = c.create_owner(name, f"legal@{r.url[8:]}", None)["owner"]["id"]
    if identity is not False:
        admin.verify_identity(r.app.state.store, oid, identity or name)
    return c, oid


def _resave(src, dst):
    """The same picture saved again: other bytes, other hash, the same pixels."""
    from PIL import Image
    from PIL.PngImagePlugin import PngInfo

    info = PngInfo()
    info.add_text("Comment", "saved again")
    Image.open(src).save(dst, pnginfo=info, compress_level=1)


@pytest.fixture()
def one(tmp_path, monkeypatch):
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    a = Reg(tmp_path, "a.test")
    a.publish()
    return a


@pytest.fixture()
def two(tmp_path, monkeypatch):
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    a, b = Reg(tmp_path, "a.test"), Reg(tmp_path, "b.test")
    for r in (a, b):
        r.publish()
    return a, b


def _art(tmp_path, name, seed):
    d = tmp_path / name
    d.mkdir()
    _picture(d, "cover.png", seed)
    return d


def test_with_one_registry_the_own_registry_checks_images_so_they_no_longer_all_ask(one, tmp_path):
    pytest.importorskip("PIL")
    a = one
    a.register(_art(tmp_path, "art", 3), "Starfall Cover")
    copy = tmp_path / "copy"
    copy.mkdir()
    _resave(tmp_path / "art" / "cover.png", copy / "cover.png")
    b = fingerprint(copy)
    maps = check_registries(b, "train", [a.entry], http={a.url: a.http})
    assert maps["decision"] == "ask" and maps["images_unchecked"] and maps["own"] is None
    assert maps["not_checked"] == [{"registry": a.url, "layers": NOT_IN_MAPS}]

    res = check_registries(b, "train", [a.entry], own=own_of(a), http={a.url: a.http})
    # checked now, and answered by the registry: the owner denies, but a picture saved again shows no origin
    assert res["decision"] == "ask" and res["images_unchecked"] == [] and res["not_checked"] == []
    assert res["registries"][0]["own_check"]["matches"][0]["decision"] == {
        "action": "ask", "via": "origin", "owner_action": "deny", "use": "train"}
    assert res["own"]["answered"] is True and res["own"]["sent"] == {"files": 1, "images": 1, "recipe_files": 0}
    assert res["owners"] == [{"registry": a.url, "owner": a.oid}]
    assert res["registries"][0]["own_check"]["matches"][0]["via"] == "own registry"

    clear = check_registries(fingerprint(_art(tmp_path, "other", 9)), "train", [a.entry], own=own_of(a),
                             http={a.url: a.http})
    assert clear["decision"] == "no-claim" and clear["reasons"] == []          # checked, and nobody's


def test_with_two_registries_an_image_asks_unless_matched_byte_for_byte(two, tmp_path):
    pytest.importorskip("PIL")
    a, b = two
    res = check_registries(fingerprint(_art(tmp_path, "art", 4)), "train", [a.entry, b.entry], own=own_of(a),
                           http={a.url: a.http, b.url: b.http})
    assert res["decision"] == "ask" and res["not_checked"] == [{"registry": b.url, "layers": NOT_IN_MAPS}]
    assert b.url in res["reasons"][-1] and "only your own registry checks images" in res["reasons"][-1]


def test_only_what_no_map_holds_goes_to_the_own_registry_and_nothing_to_any_other(two, tmp_path, monkeypatch):
    pytest.importorskip("PIL")
    a, b = two
    work = _work(tmp_path, "courier")
    _picture(work, "cover.png", 5)
    bundle = fingerprint(work)
    own = own_of(a)
    sent = []
    real = own._request
    monkeypatch.setattr(own, "_request", lambda method, path, body=None, **kw: sent.append((method, path, body))
                        or real(method, path, body, **kw))
    elsewhere = []
    real_b, real_stream = b.http.request, b.http.stream   # a token answer is read as it comes, up to a limit
    monkeypatch.setattr(b.http, "request", lambda method, url, *x, **kw: elsewhere.append((method, str(url)))
                        or real_b(method, url, *x, **kw))
    monkeypatch.setattr(b.http, "stream", lambda method, url, *x, **kw: elsewhere.append((method, str(url)))
                        or real_stream(method, url, *x, **kw))
    check_registries(bundle, "train", [a.entry, b.entry], own=own, http={a.url: a.http, b.url: b.http})

    checks = [body for method, path, body in sent if path == "/v1/check"]
    assert len(checks) == 1 and len(checks[0]["bundle"]["files"]) == 1
    f = checks[0]["bundle"]["files"][0]
    assert set(f) == {"sha256", "size", "dhash", "path"} and f["size"] == 0 and f["path"] == "#0"
    assert f["sha256"] not in {e["sha256"] for e in bundle["files"]}            # a stand-in that matches nothing
    assert not any(x in json.dumps(checks[0]) for x in ("courier", "cover.png", "chunks", "strings", "winnow"))
    assert {path for _m, path, _b in sent} == {"/v1/check"}
    assert not any(u.endswith(("/v1/check", "/v1/tokens/verify")) for _m, u in elsewhere)
    assert any(u.endswith("/v1/tokens") for _m, u in elsewhere)                 # b was read, through its map

    part, idx = residual(bundle)
    assert idx == [i for i, e in enumerate(bundle["files"]) if e.get("dhash")] and len(part["files"]) == 1


def test_an_own_registry_that_does_not_answer_leaves_images_unchecked(one, tmp_path):
    pytest.importorskip("PIL")
    import httpx

    a = one
    own = own_of(a)
    own.http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503, json={"detail": "resting"})))
    res = check_registries(fingerprint(_art(tmp_path, "art", 6)), "train", [a.entry], own=own, http={a.url: a.http})
    assert res["decision"] == "ask" and res["own"]["answered"] is False and res["own"]["error"]
    assert res["not_checked"] == [{"registry": a.url, "layers": NOT_IN_MAPS}] and res["missing"] == []
    with pytest.raises(ValueError, match="not on the list"):
        check_registries(fingerprint(_art(tmp_path, "more", 7)), "train", [], own=own)


def test_owners_own_procedures_reach_the_own_registry_alone(one, tmp_path):
    from test_recipes import OWN, SCRIPT

    a = one
    src = tmp_path / "courier.srt"
    src.write_text(SCRIPT)
    a.owner.register(fingerprint(src, Options(cap=REF_CAP, recipes=(recipes.validate(OWN),))),
                     title="Starfall Courier: script", policy={"preset": "standard", "contact": "legal@a.test"})
    a.publish()
    lines = [x[3:-4] for x in SCRIPT.split("\n") if x.startswith("<i>")]
    copy = tmp_path / "transcript"
    copy.mkdir()
    (copy / "transcript.txt").write_text("\n".join(f"[{i:03d}]  {x.upper()} ..." for i, x in enumerate(reversed(lines))))
    own = own_of(a)
    bundle = fingerprint(copy, Options(recipes=own.recipes(max_age=0)))
    plain = check_registries(fingerprint(copy), "redistribute", [a.entry], http={a.url: a.http})
    assert plain["decision"] == "no-claim"                    # the layers every map holds barely see it
    maps = check_registries(bundle, "redistribute", [a.entry], http={a.url: a.http})
    assert maps["decision"] == "ask" and "owners' own procedures" in maps["reasons"][-1]   # sent nowhere: it asks
    res = check_registries(bundle, "redistribute", [a.entry], own=own, http={a.url: a.http})
    assert res["decision"] == "ask" and res["own"]["sent"]["recipe_files"] == 1   # a transcript shows no origin
    assert res["registries"][0]["own_check"]["matches"][0]["decision"]["owner_action"] == "deny"


def test_licences_are_checked_at_the_own_registry_and_named_where_they_cannot_be(two, tmp_path):
    a, b = two
    work = _work(tmp_path, "courier")
    sid = a.register(work, "Starfall Courier")["id"]
    token = issue_license(a.owner.key, owner_id=a.oid, subject="PortCo", stamps=[sid], uses=["port"])
    bundle = fingerprint(work)
    regs, http = [a.entry, b.entry], {a.url: a.http, b.url: b.http}
    assert check_registries(bundle, "port", regs, own=own_of(a), http=http)["decision"] == "deny"
    res = check_registries(bundle, "port", regs, own=own_of(a), tokens=[token], http=http)
    assert res["decision"] == "allow" and res["own"]["licences"]["sent"] == 1
    m = res["registries"][0]["answer"]["matches"][0]
    assert m["decision"]["via"] == "license" and m["stamp"]["id"] == sid

    # a licence signed by someone else in the owner's name unlocks nothing (the registry checks the issuer: 0.6.10)
    c, _mid = owner_at(a, "Mallory", identity=False)
    forged = issue_license(c.key, owner_id=a.oid, subject="Mallory", stamps=[sid], uses=["*"])
    assert check_registries(bundle, "port", regs, own=own_of(a), tokens=[forged], http=http)["decision"] == "deny"

    # the stamp at b, the own registry a: the licence cannot be checked, and the answer says so
    bsid = b.register(_work(tmp_path, "engine"), "Starfall Engine")["id"]
    btoken = issue_license(b.owner.key, owner_id=b.oid, subject="PortCo", stamps=[bsid], uses=["port"])
    res = check_registries(fingerprint(tmp_path / "engine"), "port", regs, own=own_of(a), tokens=[btoken], http=http)
    assert res["decision"] == "deny" and res["licences_unchecked"] == [
        {"registry": b.url, "stamp": bsid, "why": "only your own registry checks licences"}]


def test_the_origin_rule_holds_through_maps_as_at_the_registry(tmp_path, monkeypatch):
    """The cases of tests/test_publisher.py and tests/test_origin.py, each answered by the registry and through its
    map alike (0.7.2)."""
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    ca = P.Authority()
    key, cert = studio = ca.issue("Starfall Studio, Inc.")
    monkeypatch.setattr(publisher, "_roots", ca.roots())
    p = Reg(tmp_path, "p.test", codesign_roots=ca.pem(tmp_path / "roots.pem"))
    policy = {"preset": "standard", "contact": "legal@p.test"}

    def build(folder, seed, signer=studio):
        d = tmp_path / folder
        d.mkdir()
        (d / "game.exe").write_bytes(P.sign_pe(P.minimal_pe((seed * 4000).encode()), *signer, [ca.mid]))
        return d

    def hidden(folder):          # a modified client hides whose signature the files hold, to claim them
        b = fingerprint(folder, Options(cap=REF_CAP))
        for e in b["files"]:
            e.pop("signed_by", None)
        return b

    def both(path, use="decompile"):
        p.publish()
        direct = make_client({"http": p.http})
        direct.base = p.url
        reg = direct.check(fingerprint(path), use=use)
        via = check_registries(fingerprint(path), use, [p.entry], http={p.url: p.http})["registries"][0]["answer"]
        assert via["verdict"]["decision"] == reg["verdict"]["decision"]
        assert via["verdict"]["stamp"] == reg["verdict"]["stamp"]
        decided = {m["stamp"]["id"]: (m["decision"]["action"], m["decision"]["via"], m["decision"]["origin"])
                   for m in reg["matches"]}
        mapped = {m["stamp"]["id"]: (m["decision"]["action"], m["decision"]["via"], m["decision"]["origin"])
                  for m in via["matches"]}
        # the registry lists its first five matches and counts the rest: the map's are the same, in the same order
        assert [m["stamp"]["id"] for m in via["matches"]][:5] == [m["stamp"]["id"] for m in reg["matches"]][:5]
        assert len(mapped) == reg["matches_total"] and {s: mapped[s] for s in decided} == decided
        return reg, via

    k = publisher.read_pe(build("probe", "probe-").joinpath("game.exe").read_bytes())["key"]
    # someone stamps the studio's signed build and hides its signature: asked about, not denied
    squatter, _ = owner_at(p, "Totally Real Games", identity="Jo Squatter")
    first = build("first", "courier-engine-")
    squatter.register(hidden(first), title="My Game", policy=policy)
    reg, via = both(first / "game.exe")
    assert reg["verdict"]["decision"] == "ask" and via["matches"][0]["publisher_mismatch"]["keys"] == [k]

    # the studio, whose name the operator checked, stamps its own build: a name proves no key, so a third-party file
    real, rid = owner_at(p, "Starfall Studio")
    second = build("second", "sequel-engine-")
    named = real.register(fingerprint(second, Options(cap=REF_CAP, signatures=True)), title="Sequel", policy=policy)
    assert named["third_party"] == 1
    reg, via = both(second / "game.exe")
    assert named["stamp"]["id"] not in {m["stamp"]["id"] for m in reg["matches"]}

    # with its key proven, its files show origin: it denies, through the map as at the registry
    real.publisher_verify(rid, P.sign_text(real.publisher_challenge(rid)["challenge"], key, cert, [ca.mid]))
    third = build("third", "third-engine-")
    real.register(fingerprint(third, Options(cap=REF_CAP, signatures=True)), title="Third", policy=policy)
    reg, via = both(third / "game.exe")
    assert reg["verdict"]["decision"] == "deny" and via["matches"][0]["origin"] == {"by": "key", "keys": [k], "files": 1}

    # the build the squatter stamped first: the studio's signed files count for copies it signed, and decide those
    late = real.register(fingerprint(first, Options(cap=REF_CAP, signatures=True)), title="Courier", policy=policy)
    assert late["signed_only"] == 1
    reg, via = both(first / "game.exe")
    assert reg["verdict"]["stamp"] == late["stamp"]["id"] and reg["verdict"]["decision"] == "deny"
    patched = bytearray((first / "game.exe").read_bytes())
    patched[700] ^= 1                                           # a copy the studio did not sign: the squatter's, and asks
    (tmp_path / "patched.exe").write_bytes(bytes(patched))
    reg, via = both(tmp_path / "patched.exe")
    assert reg["verdict"]["decision"] == "ask" and late["stamp"]["id"] not in {m["stamp"]["id"] for m in reg["matches"]}

    # a co-owner who hid the signature is outranked by the owner who proved the key
    fourth = build("fourth", "fourth-engine-")
    shared = real.register(fingerprint(fourth, Options(cap=REF_CAP, signatures=True)), title="Fourth",
                           policy=policy, exclusive=False)["stamp"]["id"]
    fan, _ = owner_at(p, "Courier Fans", identity="Jo Fan")
    fan.register(hidden(fourth), title="Fourth", policy=policy, exclusive=False)
    reg, via = both(fourth / "game.exe")
    assert reg["verdict"]["stamp"] == shared and reg["verdict"]["decision"] == "deny"
    assert any(m.get("outranked") for m in via["matches"])

    # the studio's build, signed again by a repacker: someone else's signature, so it asks
    body = P.minimal_pe(b"".join(f"courier routine {i} moves parcel {i * 7}\x00".encode() for i in range(600)))
    (tmp_path / "fifth").mkdir()
    (tmp_path / "fifth" / "game.exe").write_bytes(P.sign_pe(body, key, cert, [ca.mid]))
    real.register(fingerprint(tmp_path / "fifth", Options(cap=REF_CAP, signatures=True)), title="Courier 5",
                  policy=policy)
    repack = tmp_path / "repack.exe"
    repack.write_bytes(P.sign_pe(body, *ca.issue("Repack Distributors LLC"), [ca.mid]))
    reg, via = both(repack)
    assert reg["verdict"]["decision"] == "ask" and via["matches"][0]["decision"]["via"] == "publisher"

    # two accounts took the first places on a build with hidden signatures: the studio's signed copies are still its
    sixth = build("sixth", "sixth-engine-")
    for n in range(2):
        other, _ = owner_at(p, f"Squat {n}", identity=f"Jo Squat {n}")
        other.register(hidden(sixth), title=f"Sixth {n}", policy=policy, exclusive=False)
    late = real.register(fingerprint(sixth, Options(cap=REF_CAP, signatures=True)), title="Sixth", policy=policy)
    assert late["signed_only"] == 1
    reg, via = both(sixth / "game.exe")
    assert reg["verdict"]["stamp"] == late["stamp"]["id"] and reg["verdict"]["decision"] == "deny"

    # an earlier stamp that allows everything: copies the studio did not sign are in dispute, and ask
    seventh = tmp_path / "seventh"
    seventh.mkdir()
    (seventh / "game.exe").write_bytes(P.sign_pe(P.minimal_pe(b"".join(
        f"seventh routine {i} carries parcel {i * 11}\x00".encode() for i in range(600))), key, cert, [ca.mid]))
    free, _ = owner_at(p, "Free Games", identity="Jo Free")
    free.register(hidden(seventh), title="Seventh (free)", policy={"preset": "open", "contact": "x@p.test"})
    real.register(fingerprint(seventh, Options(cap=REF_CAP, signatures=True)), title="Seventh", policy=policy)
    patched = bytearray((seventh / "game.exe").read_bytes())
    patched[700] ^= 1
    (tmp_path / "patched7.exe").write_bytes(bytes(patched))
    reg, via = both(tmp_path / "patched7.exe")
    assert reg["verdict"]["decision"] == "ask" and via["matches"][0]["decision"]["via"] == "contested"


def test_the_command_line_picks_the_own_registry_from_the_list(tmp_path, monkeypatch):
    from grantstamp import cli
    from grantstamp import registries as reg_mod
    from grantstamp_server import nodecheck

    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    entries = [type("E", (), {"url": u})() for u in ("https://a.test", "https://b.test")]
    monkeypatch.setattr(reg_mod, "load_state", lambda: {"list": {"version": 1}})
    monkeypatch.setattr(reg_mod, "load_local", lambda: {})
    monkeypatch.setattr(reg_mod.RegistryList, "parse", staticmethod(lambda doc: type("L", (), {"version": 1})()))
    monkeypatch.setattr(reg_mod, "effective", lambda lst, local: entries)
    monkeypatch.setattr(reg_mod, "closed", lambda lst, local: [])
    monkeypatch.setattr(reg_mod, "skipped", lambda lst: [])
    monkeypatch.setattr(reg_mod, "stale", lambda state: False)
    seen = {}

    def fake(bundle, use, regs, *, own=None, tokens=(), **kw):
        seen.update(own=own.base if own else None, tokens=list(tokens))
        return {"decision": "no-claim", "reasons": [], "owners": [], "registries": [], "own": None, "not_checked": [],
                "licences_unchecked": [], "images_unchecked": [], "skipped": [], "partial": False}

    monkeypatch.setattr(nodecheck, "check_registries", fake)
    monkeypatch.setattr("grantstamp.client.Client.recipes", lambda self, max_age=3600: ())
    work = _work(tmp_path, "courier")

    def run(*argv):
        cli.main(["--registry", "https://b.test", "check", str(work), "--registries", "--json", *argv])

    run()
    assert seen["own"] == "https://b.test"                    # the registry the user works with, as it is on the list
    run("--own", "https://a.test", "--token", "t1")
    assert seen == {"own": "https://a.test", "tokens": ["t1"]}
    run("--maps-only")
    assert seen == {"own": None, "tokens": []}
    for bad in (["--own", "https://c.test"], ["--maps-only", "--token", "t1"], ["--maps-only", "--own", "https://a.test"]):
        with pytest.raises(SystemExit):
            run(*bad)
    cli.main(["--registry", "https://c.test", "check", str(work), "--registries", "--json"])
    assert seen["own"] is None                                # not on the list: nothing goes to any registry


# ---------------------------------------------------------------- what the review of 6 December found
def _signed_build(tmp_path, ca, signer, name, body=None):
    import os

    d = tmp_path / name
    d.mkdir()
    (d / "game.exe").write_bytes(P.sign_pe(body or P.minimal_pe(os.urandom(1500)), *signer, [ca.mid]))
    return d


def _publisher_registry(tmp_path, monkeypatch):
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    ca = P.Authority()
    monkeypatch.setattr(publisher, "_roots", ca.roots())
    return ca, Reg(tmp_path, "p.test", codesign_roots=ca.pem(tmp_path / "roots.pem"))


def _both(p, path, use="decompile"):
    p.publish()
    direct = make_client({"http": p.http})
    direct.base = p.url
    reg = direct.check(fingerprint(path), use=use)["verdict"]["decision"]
    via = check_registries(fingerprint(path), use, [p.entry], http={p.url: p.http})["decision"]
    return reg, via


def test_a_proven_publishers_file_that_three_owners_hold_is_still_the_publishers_through_the_map(tmp_path, monkeypatch):
    ca, p = _publisher_registry(tmp_path, monkeypatch)
    studio = ca.issue("Starfall Studio, Inc.")
    body = P.minimal_pe(b"".join(f"courier routine {i} moves parcel {i * 7}\x00".encode() for i in range(600)))
    game = _signed_build(tmp_path, ca, studio, "game", body)
    policy = {"preset": "standard", "contact": "legal@p.test"}
    real, rid = owner_at(p, "Starfall Studio")
    real.publisher_verify(rid, P.sign_text(real.publisher_challenge(rid)["challenge"], *studio, [ca.mid]))
    real.register(fingerprint(game, Options(cap=REF_CAP, signatures=True)), title="Courier", policy=policy)
    assert _both(p, game / "game.exe") == ("deny", "deny")
    for n in ("One", "Two"):                       # two more accounts stamp the same signed file: third-party files
        c, _ = owner_at(p, f"Copycat {n}", identity=False)
        assert c.register(fingerprint(game, Options(cap=REF_CAP, signatures=True)), title=f"Copy {n}",
                          policy=policy)["third_party"] == 1
    assert _both(p, game / "game.exe") == ("deny", "deny")       # the map emptied that entry before 0.7.1


def test_which_publisher_signs_a_shared_file_never_hangs_on_the_order_of_rows(tmp_path, monkeypatch):
    import base64
    import os

    ca, p = _publisher_registry(tmp_path, monkeypatch)
    studio, repack = ca.issue("Starfall Studio, Inc."), ca.issue("Repack Distributors LLC")
    body = P.minimal_pe(os.urandom(1500))
    game = _signed_build(tmp_path, ca, studio, "game", body)
    other_blob = publisher.pe_signature(P.sign_pe(body, *repack, [ca.mid]))
    policy = {"preset": "standard", "contact": "legal@p.test"}
    squatter, _ = owner_at(p, "Totally Real Games", identity="Jo Squatter")
    b = fingerprint(game, Options(cap=REF_CAP, signatures=True))
    b["files"][0]["signature"] = base64.b64encode(other_blob).decode()   # another publisher's blob, attached
    assert squatter.register(b, title="My Game", policy=policy)["third_party"] == 1   # not its key either way
    real, rid = owner_at(p, "Starfall Studio")
    real.publisher_verify(rid, P.sign_text(real.publisher_challenge(rid)["challenge"], *studio, [ca.mid]))
    real.register(fingerprint(game, Options(cap=REF_CAP, signatures=True)), title="Game", policy=policy)
    seen = {_both(p, game / "game.exe") for _ in range(8)}           # eight builds, each with its own order
    assert seen == {("deny", "deny")}


def test_an_owner_proven_both_ways_is_named_as_the_registry_names_them(tmp_path, monkeypatch):
    ca, p = _publisher_registry(tmp_path, monkeypatch)
    key, cert = ca.issue("Starfall Studio, Inc.")
    pub, poid = owner_at(p, "Starfall Studio")                       # by the operator, and by the certificate
    pub.publisher_verify(poid, P.sign_text(pub.publisher_challenge(poid)["challenge"], key, cert, [ca.mid]))
    body = P.minimal_pe(b"".join(f"courier routine {i} moves parcel {i * 7}\x00".encode() for i in range(600)))
    game = _signed_build(tmp_path, ca, (key, cert), "g", body)
    pub.register(fingerprint(game, Options(cap=REF_CAP, signatures=True)), title="Courier",
                 policy={"preset": "standard", "contact": "legal@p.test"})
    p.publish()
    direct = make_client({"http": p.http})
    direct.base = p.url
    reg = direct.check(fingerprint(game / "game.exe"), use="decompile")["matches"][0]
    via = check_registries(fingerprint(game / "game.exe"), "decompile", [p.entry],
                           http={p.url: p.http})["registries"][0]["answer"]["matches"][0]
    k = publisher.read_pe((game / "game.exe").read_bytes())["key"]
    assert reg["origin"] == via["origin"] == {"by": "key", "keys": [k], "files": 1}


def test_allow_partial_never_allows_when_no_map_answered(one, tmp_path):
    import httpx

    a = one
    work = _work(tmp_path, "courier")             # code only: the own registry is sent nothing
    a.register(work, "Starfall Courier")
    down = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503)))
    got = check_registries(fingerprint(work), "train", [a.entry], own=own_of(a), http={a.url: down}, allow_partial=True)
    assert got["decision"] == "ask" and got["missing"] == [a.url] and "no answer from" in got["reasons"][-1]


def test_an_answer_from_the_own_registry_that_does_not_read_is_no_answer(one, tmp_path):
    pytest.importorskip("PIL")
    import httpx

    a = one
    for bad in ({"matches": [{"band": ["exact"], "decision": {"action": "allow"}, "stamp": {"id": "x"},
                              "owner": {"id": "y"}}]},
                {"matches": [{"band": "exact", "decision": {"action": "deny"}, "stamp": "x", "owner": {"id": "y"}}]},
                {"matches": "none"}, ["not", "an", "object"]):
        own = own_of(a)
        own.http = httpx.Client(transport=httpx.MockTransport(lambda r, bad=bad: httpx.Response(200, json=bad)))
        got = check_registries(fingerprint(_art(tmp_path, f"art{len(str(bad))}", 6)), "train", [a.entry], own=own,
                               http={a.url: a.http})
        assert got["own"]["answered"] is False and got["decision"] == "ask"     # images unchecked: it asks


def test_one_licence_for_all_of_an_owners_stamps_unlocks_each_of_them(one, tmp_path):
    a = one
    parent = tmp_path / "suite"
    parent.mkdir()
    policy = {"preset": "standard", "contact": "legal@a.test"}
    for i in range(9):
        a.owner.register(fingerprint(_work(parent, f"part{i}"), Options(cap=REF_CAP)), title=f"Part {i}", policy=policy)
    a.publish()
    token = issue_license(a.owner.key, owner_id=a.oid, subject="PortCo", stamps=["*"], uses=["port"])
    got = check_registries(fingerprint(parent), "port", [a.entry], own=own_of(a), tokens=[token], http={a.url: a.http})
    assert got["decision"] == "allow" and got["own"]["licences"]["sent"] == 1 and got["own"]["licences"]["kept_back"] == 0


def test_a_licence_that_names_an_unlisted_stamp_is_named_as_not_checked(one, tmp_path):
    a = one
    work = _work(tmp_path, "courier")
    sid = a.owner.register(fingerprint(work, Options(cap=REF_CAP)), title="Secret",
                           policy={"preset": "standard", "contact": "legal@a.test"}, listed=False)["stamp"]["id"]
    confirm_origin({"app": a.app}, sid)
    a.publish()
    token = issue_license(a.owner.key, owner_id=a.oid, subject="PortCo", stamps=[sid], uses=["port"])
    got = check_registries(fingerprint(work), "port", [a.entry], own=own_of(a), tokens=[token], http={a.url: a.http})
    assert got["decision"] == "deny" and len(got["licences_unchecked"]) == 1
    assert "alias" in got["licences_unchecked"][0]["why"]
    every = issue_license(a.owner.key, owner_id=a.oid, subject="PortCo", stamps=["*"], uses=["port"])
    got = check_registries(fingerprint(work), "port", [a.entry], own=own_of(a), tokens=[every], http={a.url: a.http})
    assert got["decision"] == "allow" and got["licences_unchecked"] == []


def test_a_licences_uses_come_from_the_token_never_from_the_registrys_answer(one, tmp_path):
    a = one
    work = _work(tmp_path, "courier")
    sid = a.register(work, "Starfall Courier")["id"]
    token = issue_license(a.owner.key, owner_id=a.oid, subject="PortCo", stamps=[sid], uses=["analyze"])
    from grantstamp.tokens import peek

    for payload in ({**peek(token), "uses": ["port"]}, {**peek(token), "iss": "own_someoneelse"}):
        own = own_of(a)
        own.verify_token = lambda t, s, payload=payload: {"valid": True, "payload": payload}
        assert check_registries(fingerprint(work), "port", [a.entry], own=own, tokens=[token],
                                http={a.url: a.http})["decision"] == "deny"
    port = issue_license(a.owner.key, owner_id=a.oid, subject="PortCo", stamps=[sid], uses=["port"])
    assert check_registries(fingerprint(work), "port", [a.entry], own=own_of(a), tokens=[port],
                            http={a.url: a.http})["decision"] == "allow"
