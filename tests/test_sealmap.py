# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The sealed map (0.7): a file's record opens only for a check that holds enough of the file to grade it, and
everything a host copies stays sealed. The design is docs/design/0.7-sealed-map.md."""

import hashlib
import json
import random
import secrets

import pytest
from fastapi.testclient import TestClient

from conftest import FakeVerifier, make_client
from grantstamp import checkmap, mirror, note, sealmap
from grantstamp.crypto import generate_key
from grantstamp.oprf import ORDER

try:
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.matching import THRESHOLDS, match
    from grantstamp_server.nodecheck import check as node_check
except ImportError:  # pragma: no cover
    create_app = None

pytestmark = pytest.mark.skipif(create_app is None, reason="grantstamp-server not installed")
POLICY = {"preset": "standard", "contact": "licensing@starfall.example"}


@pytest.fixture()
def reg(tmp_path):
    settings = Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True,
                        require_identity=False, map_enabled=True, map_dir=str(tmp_path / "maps"))
    app = create_app(settings, verifier=FakeVerifier())
    r = {"app": app, "http": TestClient(app), "maps": app.state.maps, "tmp": tmp_path}
    r["owners"] = []
    for name in ("Starfall Studio", "Second Owner", "Third Owner"):
        c = make_client(r, generate_key())
        oid = c.create_owner(name, f"legal@{name.split()[0].lower()}.example", None)["owner"]["id"]
        r["owners"].append({"client": c, "id": oid})
    return r


def _values(seed, n):
    rnd = random.Random(seed)
    return ["%016x" % rnd.getrandbits(64) for _ in range(n)]


def _file(strings=(), chunks=(), sha=None, **extra):
    e = {"path": "a.txt", "size": 4096, "kind": "text", "sha256": sha or secrets.token_hex(32)}
    if strings:
        e["strings"] = {"s": 0, "n": len(strings), "h": sorted(strings)}
    if chunks:
        e["chunks"] = {"s": 0, "n": len(chunks), "h": sorted(chunks)}
    return {**e, **extra}


def register(reg, files, who=0, listed=True, title="Courier", exclusive=True):
    return reg["owners"][who]["client"].register({"files": files}, title=title, policy=POLICY, listed=listed,
                                                 exclusive=exclusive)["stamp"]


def via_hosts(reg, bundle, use="port"):
    http = reg["http"]
    return node_check(bundle, use, registry="http://testserver", log=mirror.Source("http://testserver/log", http=http),
                      hosts=mirror.Source("http://testserver", http=http),
                      policy=note.Policy.parse(http.get("/v1/log/policy").text), http=http, use_last_seen=False)


def opened(reg, bundle):
    """What a check holding this bundle opens in the current map, step by step as nodecheck does it."""
    http = reg["http"]
    log = mirror.open_log(mirror.Source("http://testserver/log", http=http),
                          note.Policy.parse(http.get("/v1/log/policy").text))
    view = checkmap.open_map(log, mirror.Source("http://testserver", http=http))
    feats = checkmap.features(bundle)
    answer = checkmap.ask_tokens("http://testserver", view.notice["epoch"], feats, http,
                                 token_key=bytes.fromhex(view.notice["tokens"]["key"]))
    toks, outs = answer["tokens"], answer["outputs"]
    layer_of = {t: layer for layer, ts in toks.items() for t in ts}
    output_of = {t: bytes.fromhex(o) for layer in toks for t, o in zip(toks[layer], outs[layer])}
    found = view.lookup(set(layer_of))
    return view, found, checkmap.open_entries(view, found, output_of, layer_of)


def _outputs_of(reg, view, feats):
    feats = {"exact": [], "chunks": [], "winnow": [], "symbols": [], "strings": [], **feats}
    answer = checkmap.ask_tokens("http://testserver", view.notice["epoch"], feats, reg["http"],
                                 token_key=bytes.fromhex(view.notice["tokens"]["key"]))
    return {t: bytes.fromhex(o) for layer in answer["tokens"] for t, o in zip(answer["tokens"][layer],
                                                                               answer["outputs"][layer])}


def test_a_record_opens_with_as_many_hits_as_a_band_needs_and_not_one_fewer(reg):
    t = sealmap.thresholds(THRESHOLDS)
    assert t == {"chunks": 4, "strings": 6, "winnow": 6, "symbols": 20, "prose": 6}
    held = _values(1, 40)
    register(reg, [_file(strings=held)])
    notice = reg["maps"].refresh(force=True)
    assert notice["shares"] == t and notice["common_owners"] == 3
    view, found, few = opened(reg, {"files": [_file(strings=held[:t["strings"] - 1])]})
    assert len(found) == t["strings"] - 1 and few.files == {} and few.stamps == {}   # entries open, the record not
    assert len({h for hs in few.holders.values() for h in hs}) == 1                   # only that some file has them
    points, gen = [], view.generation                         # and the shares those entries hold open nothing
    outs = _outputs_of(reg, view, {"strings": sorted(held[:t["strings"] - 1])})
    for tok, sealed in found.items():
        out = outs[tok]
        (h, value, _salt), = sealmap.decode_entry(sealmap.unseal(sealmap.entry_keys(out, gen),
                                                          sealmap.context(view.notice["key_id"], gen, "entry", tok), sealed))
        points.append((sealmap.x_of(bytes.fromhex(tok)), sealmap.value_int(value)))
    with pytest.raises(sealmap.SealedError):
        sealmap.unseal(sealmap.file_keys(sealmap.recover(points), gen),
                       sealmap.context(view.notice["key_id"], gen, "file", str(h)), view.files[h])
    _view, _found, enough = opened(reg, {"files": [_file(strings=held[:t["strings"]])]})
    assert len(enough.files) == 1 and [s["name"] for s in enough.stamps.values()] != []
    got = via_hosts(reg, {"files": [_file(strings=held[:t["strings"]])]})
    want = make_client(reg).check({"files": [_file(strings=held[:t["strings"]])]}, use="port")["verdict"]
    assert (got["verdict"]["band"], got["verdict"]["decision"]) == (want["band"], want["decision"]) == ("medium", "ask")


def test_each_layer_opens_on_its_own_and_a_file_too_small_to_grade_never_opens(reg):
    strings, chunks = _values(2, 40), _values(3, 3)          # 3 chunks: fewer than any chunks band needs
    register(reg, [_file(strings=strings, chunks=chunks)])
    reg["maps"].refresh(force=True)
    _v, found, got = opened(reg, {"files": [_file(chunks=chunks, strings=strings[:5])]})
    assert len(found) == 8 and got.files == {}               # 3 chunks and 5 strings do not add up
    _v, _f, got = opened(reg, {"files": [_file(chunks=chunks)]})
    assert got.files == {}                                   # the whole of a layer too small to grade opens nothing
    _v, _f, got = opened(reg, {"files": [_file(strings=strings[10:16])]})
    assert len(got.files) == 1


def test_an_exact_hash_opens_the_record_and_names_every_owner_of_the_file(reg):
    sha = hashlib.sha256(b"a runtime many ship").hexdigest()
    register(reg, [_file(sha=sha)], who=0, exclusive=False)                 # co-owners of a shared file
    register(reg, [_file(sha=sha)], who=1, listed=False, title="Their Build", exclusive=False)
    reg["maps"].refresh(force=True)
    _v, _f, got = opened(reg, {"files": [_file(sha=sha)]})
    assert len(got.files) == 2 and {s["owner"] for s in got.stamps.values()} == {reg["owners"][0]["id"],
                                                                                 reg["owners"][1]["id"]}
    a = via_hosts(reg, {"files": [_file(sha=sha)]})
    b = make_client(reg).check({"files": [_file(sha=sha)]}, use="port")
    assert sorted((m["band"], m["owner"]["id"]) for m in a["matches"]) == \
        sorted((m["band"], m["owner"]["id"]) for m in b["matches"])


def test_a_feature_many_owners_hold_names_its_first_two_owners_and_grading_is_unchanged(reg):
    """0.7.2: before, a feature three owners held named no one, so three accounts could erase anyone's match. Now
    an entry names the files of the first two owners to hold it, as matching counts them, and no later ones."""
    shared, own = _values(4, 12), [_values(5 + i, 30) for i in range(3)]
    for who in range(3):
        register(reg, [_file(strings=shared + own[who])], who=who, title=f"Build {who}")
    notice = reg["maps"].refresh(force=True)
    _v, found, got = opened(reg, {"files": [_file(strings=shared)]})
    assert len(found) == 12 and got.common == set()
    assert {s_["owner"] for s_ in got.stamps.values()} == {reg["owners"][0]["id"], reg["owners"][1]["id"]}
    _v, found, _got = opened(reg, {"files": [_file(strings=own[0][:8])]})
    assert len(found) == 8
    for q in ({"files": [_file(strings=shared + own[1][:10])]}, {"files": [_file(strings=shared + own[2][:10])]}):
        got, want = via_hosts(reg, q), make_client(reg).check(q, use="port")
        assert [(m["band"], m["owner"]["id"]) for m in got["matches"]] == \
            [(m["band"], m["owner"]["id"]) for m in want["matches"]]
    assert notice["files"] == 3


def test_two_owners_of_a_feature_keep_it_in_the_map(reg):
    shared = _values(9, 10)
    register(reg, [_file(strings=shared + _values(10, 20))], who=0)
    register(reg, [_file(strings=shared + _values(11, 20))], who=1, title="Other")
    reg["maps"].refresh(force=True)
    _v, found, got = opened(reg, {"files": [_file(strings=shared)]})
    assert len(found) == 10 and len(got.files) == 2


def test_a_listed_stamp_is_found_by_its_marker_and_an_unlisted_one_is_not(reg):
    listed = register(reg, [_file(strings=_values(12, 30))])
    unlisted = register(reg, [_file(strings=_values(13, 30))], listed=False, title="Hidden")
    reg["maps"].refresh(force=True)
    got = via_hosts(reg, {"files": [_file(markers=[listed["id"]])]})
    assert got["verdict"]["stamp"] == listed["id"] and got["verdict"]["band"] == "medium"
    want = make_client(reg).check({"files": [_file(markers=[listed["id"]])]}, use="port")["verdict"]
    assert (got["verdict"]["band"], got["verdict"]["decision"]) == (want["band"], want["decision"])
    assert via_hosts(reg, {"files": [_file(markers=[unlisted["id"]])]})["verdict"]["stamp"] is None   # as before 0.7


def test_an_entry_names_the_first_so_many_files_and_matching_ignores_the_rest(reg, monkeypatch):
    from grantstamp_server import matching
    monkeypatch.setattr(sealmap, "MAX_ITEMS", 2)
    monkeypatch.setattr(matching, "MAX_HOLDERS", 2)
    crowded = _values(14, 10)
    register(reg, [_file(strings=crowded + _values(15 + i, 5)) for i in range(3)])
    reg["maps"].refresh(force=True)
    probe = {"files": [_file(strings=crowded)]}
    _v, found, got = opened(reg, probe)
    assert len(found) == 10 and got.common == set() and len(got.files) == 2   # the first two files, not the third
    got, want = via_hosts(reg, probe), make_client(reg).check(probe, use="port")
    assert got["verdict"]["band"] == want["verdict"]["band"] != "none"
    store = reg["app"].state.store
    first_two = sorted(int(r["id"]) for r in store.db.query("SELECT id FROM files"))[:2]
    assert match(store, probe)[0]["evidence"]["stamp_files_matched"] == len(first_two)


def test_a_small_file_has_no_exact_entry_and_a_large_one_does(reg):
    small, large = hashlib.sha256(b"small").hexdigest(), hashlib.sha256(b"large").hexdigest()
    register(reg, [_file(sha=small, size=100), _file(sha=large)])
    reg["maps"].refresh(force=True)
    _v, found, _got = opened(reg, {"files": [_file(sha=small, size=100)]})
    assert found == {}
    _v, found, got = opened(reg, {"files": [_file(sha=large)]})
    assert len(found) == 1 and len(got.files) == 1


def test_no_file_can_take_a_markers_place(reg):
    listed = register(reg, [_file(strings=_values(18, 30))])
    as_before = hashlib.sha256(b"grantstamp marker " + listed["id"].encode()).hexdigest()   # 0.7 drafts used this
    register(reg, [_file(sha=as_before)], who=1, title="Squatter")
    reg["maps"].refresh(force=True)
    got = via_hosts(reg, {"files": [_file(markers=[listed["id"]])]})
    assert got["verdict"]["stamp"] == listed["id"] and got["verdict"]["band"] == "medium"


def test_every_build_takes_a_new_salt_and_a_restore_reuses_its_own(reg):
    from grantstamp_server.nodemap import build
    register(reg, [_file(strings=_values(19, 30))])
    maps = reg["maps"]
    a = build(maps.store, maps.key, reg["tmp"] / "a", 7, 100, now=1)
    b = build(maps.store, maps.key, reg["tmp"] / "b", 7, 100, now=1)
    assert a["seal_salt"] != b["seal_salt"] and a["digests"] != b["digests"]   # one number, two builds: unrelated
    again = build(maps.store, maps.key, reg["tmp"] / "c", 7, 100, now=1, salt=bytes.fromhex(a["seal_salt"]))
    assert again == a


def test_a_check_needs_the_whole_output_to_open_anything(reg, monkeypatch):
    held = _values(16, 30)
    register(reg, [_file(strings=held)])
    reg["maps"].refresh(force=True)
    real = checkmap.ask_tokens

    def tokens_only(*a, **kw):
        answer = real(*a, **kw)
        return {k: v for k, v in answer.items() if k != "outputs"}
    monkeypatch.setattr("grantstamp_server.nodecheck.ask_tokens", tokens_only)
    with pytest.raises(checkmap.MapError, match="opens the map"):
        via_hosts(reg, {"files": [_file(strings=held)]})

    def wrong_outputs(*a, **kw):
        answer = real(*a, **kw)
        answer["outputs"] = {layer: [secrets.token_hex(64) for _ in v] for layer, v in answer["outputs"].items()}
        return answer
    monkeypatch.setattr("grantstamp_server.nodecheck.ask_tokens", wrong_outputs)
    with pytest.raises(checkmap.MapError, match="does not open"):
        via_hosts(reg, {"files": [_file(strings=held)]})


def _stamp_doc(**kw):
    return {"name": "stp_1", "owner": "own_1", "status": "active", "exclusive": True, "created": 1, "policy": {},
            "listed": True, "case": None, "owner_verified": False, "owner_identity": "Not on record",
            "codesign_keys": [], "seq": 2, **kw}


def _fake_view(files, stamps, generation=3, need=None):
    return checkmap.MapView(generation, {"key_id": "k", "format": sealmap.FORMAT,
                                         "shares": need or {"chunks": 4, "strings": 2, "winnow": 6, "symbols": 20}},
                            files, stamps, [], None, None)


def test_a_record_that_should_open_and_does_not_is_a_bad_map():
    gen, record_key, stamp_key = 3, 12345, secrets.token_bytes(32)
    stamp = sealmap.seal(sealmap.stamp_keys(stamp_key, gen), sealmap.context("k", gen, "stamp", "0"),
                         sealmap.encode_stamp_record(_stamp_doc()))
    rec = sealmap.encode_file_record(0, stamp_key, {}, False)
    good = sealmap.seal(sealmap.file_keys(record_key, gen), sealmap.context("k", gen, "file", "0"), rec)
    out = secrets.token_bytes(64)
    tok = out[:16].hex()

    def entry(value):
        return sealmap.seal(sealmap.entry_keys(out, gen), sealmap.context("k", gen, "entry", tok),
                            sealmap.encode_entry([(0, value)]))
    got = checkmap.open_entries(_fake_view([good], [stamp]), {tok: entry(sealmap.value_bytes(record_key))},
                                {tok: out}, {tok: "exact"})
    assert got.stamps[0]["name"] == "stp_1"
    with pytest.raises(checkmap.MapError, match="does not open"):          # the entry gives another key
        checkmap.open_entries(_fake_view([good], [stamp]), {tok: entry(sealmap.value_bytes(record_key + 1))},
                              {tok: out}, {tok: "exact"})


def test_shares_that_do_not_lie_on_one_line_are_a_bad_map():
    gen, rnd = 3, random.Random(20)
    poly = [rnd.randrange(ORDER), rnd.randrange(ORDER)]                     # t = 2
    outs = [secrets.token_bytes(64) for _ in range(3)]
    found, layers, outputs = {}, {}, {}
    for i, o in enumerate(outs):
        tok = o[:16].hex()
        y = sealmap.evaluate(poly, sealmap.x_of(o[:16])) + (1 if i == 2 else 0)   # the third is off the line
        found[tok] = sealmap.seal(sealmap.entry_keys(o, gen), sealmap.context("k", gen, "entry", tok),
                                  sealmap.encode_entry([(0, sealmap.value_bytes(y))]))
        layers[tok], outputs[tok] = "strings", o
    with pytest.raises(checkmap.MapError, match="do not agree"):
        checkmap.open_entries(_fake_view([b"x" * sealmap.FILE_SEALED_BYTES], []), found, outputs, layers)


def test_sealed_values_open_only_in_their_place():
    keys = secrets.token_bytes(64)
    sealed = sealmap.seal(keys, sealmap.context("k", 3, "entry", "aa"), b"x" * 38)
    assert sealed == sealmap.seal(keys, sealmap.context("k", 3, "entry", "aa"), b"x" * 38)       # built again: same
    assert sealed[:12] != sealmap.seal(keys, sealmap.context("k", 3, "entry", "aa"), b"y" * 38)[:12]
    for other in (("k", 4, "entry", "aa"), ("k", 3, "entry", "ab"), ("j", 3, "entry", "aa"), ("k", 3, "file", "aa")):
        with pytest.raises(sealmap.SealedError):
            sealmap.unseal(keys, sealmap.context(*other), sealed)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM   # sealed with the key, but not by the rule
    aad = sealmap.context("k", 3, "entry", "aa")
    odd = b"\0" * 12 + AESGCM(keys[:32]).encrypt(b"\0" * 12, b"x" * 38, aad)
    with pytest.raises(sealmap.SealedError, match="not sealed with these keys"):
        sealmap.unseal(keys, aad, odd)


def test_shares_rebuild_the_key_from_enough_points_and_from_no_fewer():
    rnd = random.Random(17)
    for t in (1, 4, 6, 20):
        secret = rnd.randrange(ORDER)
        poly = [secret] + [rnd.randrange(ORDER) for _ in range(t - 1)]
        points = [(x, sealmap.evaluate(poly, x)) for x in (rnd.getrandbits(128) for _ in range(t + 4))]
        assert sealmap.recover(points[:t]) == secret and sealmap.recover(points[3:3 + t]) == secret
        assert sealmap.recover(points) == secret
        if t > 1:
            assert sealmap.recover(points[:t - 1]) != secret
    with pytest.raises(ValueError):
        sealmap.recover([(0, 5)])


def test_the_records_and_entries_keep_their_shape():
    items = [(5, b"\1" * 32, b"\4" * 16), (2, b"\2" * 32, b"\5" * 16), (9, b"\3" * 32, b"\6" * 16)]
    plain = sealmap.encode_entry(items)
    assert len(plain) == 2 + 52 * 4 and sealmap.decode_entry(plain) == items      # each item holds a salt (0.7)
    assert len(sealmap.encode_entry(items[:1])) == 54
    assert sealmap.decode_entry(sealmap.encode_entry([(5, b"\1" * 32)])) == [(5, b"\1" * 32, bytes(16))]   # a marker's
    rec = sealmap.encode_file_record(3, b"\7" * 32, {"strings": (2, 1234), "symbols": (63, 2 ** 18), "prose": (1, 99)},
                                     True)
    assert len(rec) == 160 and sealmap.decode_file_record(rec) == {
        "stamp": 3, "stamp_key": b"\7" * 32, "confirmed": True, "upload": None, "signed_only": None, "disputed": None,
        "layers": {"chunks": (0, 0), "strings": (2, 1234), "winnow": (0, 0), "symbols": (63, 2 ** 18), "prose": (1, 99)}}
    flags = 4 + 32 + 5 * 5                                                         # sealed3: five layers (0.7.5)
    key = bytes.fromhex("ab" * 32)                                                 # counts for copies signed with it only
    both = sealmap.encode_file_record(3, b"\7" * 32, {}, True, None, key)
    assert sealmap.decode_file_record(both)["signed_only"] == key.hex() and sealmap.decode_file_record(both)["confirmed"]
    with pytest.raises(ValueError):
        sealmap.encode_file_record(3, b"\7" * 32, {}, False, None, bytes(32))
    disputed = sealmap.decode_file_record(sealmap.encode_file_record(3, b"\7" * 32, {}, False, None, None, key))
    assert disputed["disputed"] == key.hex() and disputed["signed_only"] is None       # in dispute, by that key
    with pytest.raises(ValueError):                                                # one key: never both
        sealmap.encode_file_record(3, b"\7" * 32, {}, False, None, key, key)
    up = {"log": sealmap.log_id("registry.example/log"), "entry": 2 ** 40, "place": 7, "key": b"\x09" * 32}
    assert sealmap.decode_file_record(sealmap.encode_file_record(3, b"\7" * 32, {}, False, up))["upload"] == up
    for bad_up in ({**up, "entry": 0}, {**up, "log": bytes(16)}, {**up, "key": b"\x09" * 31}, {**up, "place": -1}):
        with pytest.raises(ValueError):
            sealmap.encode_file_record(3, b"\7" * 32, {}, False, bad_up)
    for at, value in ((flags + 33, 1), (flags + 49, 1), (flags + 93, 1)):        # an upload that reads two ways
        bad = bytearray(sealmap.encode_file_record(3, b"\7" * 32, {}, False))
        bad[at] = value
        with pytest.raises(sealmap.SealedError, match="upload"):
            sealmap.decode_file_record(bytes(bad))
    assert sealmap.decode_file_record(sealmap.encode_file_record(3, b"\7" * 32, {}, False))["confirmed"] is False
    for flag, field in ((2, bytes(32)), (3, bytes(32)), (0, b"\1" * 32), (1, b"\1" * 32), (4, bytes(32)),
                        (6, b"\1" * 32), (8, bytes(32))):                       # flags that read two ways
        bad = bytearray(rec)
        bad[flags:flags + 33] = bytes([flag]) + field
        with pytest.raises(sealmap.SealedError, match="flags"):
            sealmap.decode_file_record(bytes(bad))
    for count, reads in ((2 ** 31 - 1, True), (2 ** 31, False), (2 ** 32 - 1, False)):   # what matching can hold
        odd = rec[:42] + count.to_bytes(4, "big") + rec[46:]
        if reads:
            assert sealmap.decode_file_record(odd)["layers"]["strings"] == (2, count)
        else:
            with pytest.raises(sealmap.SealedError, match="strings count"):
                sealmap.decode_file_record(odd)
    # a record of a map from before 0.7.5 gives four layers, and its flags right after them
    old2 = rec[:56] + rec[61:] + bytes(5)
    assert sealmap.decode_file_record(old2, "sealed2") == {
        "stamp": 3, "stamp_key": b"\7" * 32, "confirmed": True, "upload": None, "signed_only": None, "disputed": None,
        "layers": {"chunks": (0, 0), "strings": (2, 1234), "winnow": (0, 0), "symbols": (63, 2 ** 18)}}
    for at, value in ((89, 1), (105, 1), (149, 1)):                               # an upload that reads two ways
        bad = bytearray(sealmap.encode_file_record(3, b"\7" * 32, {}, False))
        bad = bad[:56] + bad[61:] + bytes(5)
        bad[at] = value
        with pytest.raises(sealmap.SealedError, match="upload"):
            sealmap.decode_file_record(bytes(bad), "sealed2")
    # a sealed1 record names a publisher by a digest of its name: read, and never used (0.7.2)
    old = bytearray(old2)
    old[56:89] = b"\1" + b"\5" * 32
    assert sealmap.decode_file_record(bytes(old), "sealed1")["confirmed"] is False
    with pytest.raises(sealmap.SealedError, match="publisher"):
        sealmap.decode_file_record(bytes(old2[:56] + b"\1" + bytes(32) + old2[89:]), "sealed1")
    with pytest.raises(sealmap.SealedError):
        sealmap.decode_file_record(rec, "sealed9")
    doc = _stamp_doc(policy={"preset": "standard"})
    assert len(sealmap.encode_stamp_record(doc)) == 256 and sealmap.decode_stamp_record(sealmap.encode_stamp_record(doc)) == doc
    assert len(sealmap.encode_stamp_record({**doc, "title": "x" * 250})) == 512
    for bad in ({"created": True}, {"policy": "open"}, {"status": None}, {"title": 5}, {"codesign_keys": None},
                {"codesign_keys": ["Starfall"]}, {"codesign_keys": ["b" * 64, "a" * 64]}, {"codesign_keys": ["a" * 64] * 2},
                {"codesign_keys": [f"{i:064x}" for i in range(257)]}, {"seq": None}, {"seq": -1}, {"seq": True},
                {"seq": 2 ** 63}, {"created": 2 ** 63}, {"created": -1}, {"title": "a\ud800b"}):
        with pytest.raises(sealmap.SealedError):
            sealmap.decode_stamp_record(sealmap.encode_stamp_record({**doc, **bad}))
    keyed = {**doc, "codesign_keys": ["a" * 64, "b" * 64]}                       # digests of keys, never names
    assert sealmap.decode_stamp_record(sealmap.encode_stamp_record(keyed))["codesign_keys"] == ["a" * 64, "b" * 64]
    legacy = {k: v for k, v in doc.items() if k not in ("codesign_keys", "seq")}  # a sealed1 record: no keys at all
    legacy.update(publishers=[["publisher", "a" * 64]], signed_by_owner=True)
    got = sealmap.decode_stamp_record(sealmap.encode_stamp_record(legacy), "sealed1")
    assert got["codesign_keys"] == [] and got["seq"] == 0 and "publishers" not in got and "signed_by_owner" not in got
    with pytest.raises(sealmap.SealedError):                                     # each format reads its own fields
        sealmap.decode_stamp_record(sealmap.encode_stamp_record(legacy))
    with pytest.raises(sealmap.SealedError):
        sealmap.decode_stamp_record(sealmap.encode_stamp_record(doc), "sealed1")
    assert sealmap.marker_value("stp_1") != hashlib.sha256(b"grantstamp marker stp_1").digest()
    assert len(sealmap.encode_entry([])) == len(sealmap.encode_entry(items[:1])) and sealmap.decode_entry(
        sealmap.encode_entry([])) == []
    assert sealmap.decode_stamps(sealmap.encode_stamps([b"a" * 30, b"b" * 40])) == [b"a" * 30, b"b" * 40]
    with pytest.raises(sealmap.SealedError):
        sealmap.decode_entry(plain[:-1])


def _same(reg, bundle, use="port"):
    got, want = via_hosts(reg, bundle, use), make_client(reg).check(bundle, use=use)
    pair = (got["verdict"]["band"], got["verdict"]["decision"]), (want["verdict"]["band"], want["verdict"]["decision"])
    assert pair[0] == pair[1], pair
    return got


def test_no_one_row_stops_a_build(reg):
    listed = register(reg, [_file(strings=_values(30, 30))])
    register(reg, [_file(sha=sealmap.marker_value(listed["id"]).hex())], who=1, title="Taker")   # a marker's value
    store = reg["app"].state.store
    fid = store.db.one("SELECT id FROM files WHERE stamp_id = ?", (listed["id"],))["id"]
    store.db.execute("UPDATE files SET strings_s = 99 WHERE id = ?", (fid,))       # a rate no upload may send now
    notice = reg["maps"].refresh(force=True)
    assert notice and notice["files"] == 2
    got = via_hosts(reg, {"files": [_file(markers=[listed["id"]])]})
    assert got["verdict"]["stamp"] == listed["id"]                                 # the marker still finds its stamp


def test_hosts_and_the_registry_agree_where_they_used_to_part(reg):
    one = "%016x" % 7
    register(reg, [_file(strings=[one] * 20)])                                       # one string, twenty times
    big_as_small = hashlib.sha256(b"five thousand bytes, said to be ten").hexdigest()
    register(reg, [_file(sha=big_as_small, size=10)], who=1, title="Said small")
    reg["maps"].refresh(force=True)
    _same(reg, {"files": [_file(strings=[one])]})
    _same(reg, {"files": [_file(sha=big_as_small, size=5000)]})


def test_three_holders_with_one_said_small_agree_too(reg):
    shared = hashlib.sha256(b"three hold this one").hexdigest()
    for who, size in ((0, 4096), (1, 4096), (2, 10)):
        register(reg, [_file(sha=shared, size=size)], who=who, exclusive=False, title=f"Holder {who}")
    reg["maps"].refresh(force=True)
    got = _same(reg, {"files": [_file(sha=shared)]})
    assert sorted(m["owner"]["id"] for m in got["matches"]) == sorted(o["id"] for o in reg["owners"][:2])


def test_a_map_whose_thresholds_are_not_the_clients_is_refused(reg, monkeypatch):
    from grantstamp_server import nodemap
    held = _values(31, 30)
    register(reg, [_file(strings=held)])
    raised = {k: v + 1 for k, v in sealmap.thresholds(THRESHOLDS).items()}
    monkeypatch.setattr(nodemap.sealmap, "thresholds", lambda table, fmt=None: raised)
    reg["maps"].refresh(force=True)
    monkeypatch.undo()
    with pytest.raises(checkmap.MapError, match="thresholds"):
        via_hosts(reg, {"files": [_file(strings=held[:10])]})


def test_markers_count_through_hosts_as_they_count_at_the_registry(reg):
    listed = register(reg, [_file(strings=_values(32, 30))])
    reg["maps"].refresh(force=True)
    _same(reg, {"files": [_file(markers=[1] * 16 + [listed["id"]])]})              # read as matching reads them
    _same(reg, {"files": [_file(sha=sealmap.marker_value(listed["id"]).hex())]})  # a hash that is a marker's value


def test_an_alias_is_no_marker(reg):
    register(reg, [_file(strings=_values(33, 40))], who=1, listed=False, title="Hidden")
    reg["maps"].refresh(force=True)
    feats = _values(33, 40)[:8]
    alias = next(m["stamp"]["id"] for m in via_hosts(reg, {"files": [_file(strings=feats)]})["matches"])
    assert alias.startswith("unlisted_")
    _same(reg, {"files": [_file(strings=feats, markers=[alias])]})


def test_weak_matches_are_left_out_as_the_registry_leaves_them_out(reg):
    held = _values(34, 200)
    register(reg, [_file(strings=held)])
    reg["maps"].refresh(force=True)
    probe = {"files": [_file(strings=held[:20] + _values(35, 60))]}                # 20 hits: a low band
    got, want = via_hosts(reg, probe), make_client(reg).check(probe, use="port")
    assert got["matches"] == [] and want["matches"] == []
    store = reg["app"].state.store                                                 # low it is, at the registry
    from grantstamp_server.matching import match
    assert [r["band"] for r in match(store, probe)] == ["low"]


def test_what_a_bad_map_holds_stops_the_check_with_a_map_error():
    bad = bytearray(sealmap.encode_file_record(0, b"\1" * 32, {}, False))
    bad[36] = 99                                                                   # the chunks rate byte
    with pytest.raises(sealmap.SealedError, match="above 63"):
        sealmap.decode_file_record(bytes(bad))
    with pytest.raises(sealmap.SealedError):
        sealmap.decode_stamps(b"\0\0\0\5abc")


def test_a_host_that_serves_too_much_or_a_broken_bundle_is_skipped(reg, tmp_path):
    import json as _json
    import shutil
    from grantstamp import tlog
    from grantstamp_server.nodecheck import check_any
    held = _values(36, 30)
    register(reg, [_file(strings=held)])
    reg["maps"].refresh(force=True)
    gen = _json.loads(reg["http"].get("/map/latest.json").text)["generation"]
    def host(name):
        d = tmp_path / name
        shutil.copytree(reg["tmp"] / "maps" / str(gen), d / "map" / str(gen))
        (d / "map" / "latest.json").write_text(_json.dumps({"generation": gen}))
        return d
    long = host("long")
    (long / "map" / str(gen) / "files.bin").write_bytes(b"\0" * (10 << 20))        # far longer than its notice says
    cut = host("cut")
    size = _json.loads((cut / "map" / str(gen) / "notice.json").read_text())["map"]["size"]
    entries = cut / "map" / str(gen) / tlog.tile_path("entries", 0, tlog.tile_width(0, 0, size))
    entries.write_bytes(entries.read_bytes()[:-3])
    http = reg["http"]
    log = mirror.Source("http://testserver/log", http=http)
    got = check_any({"files": [_file(strings=held[:10])]}, "port", registry="http://testserver",
                    candidates=[(log, mirror.Source(str(long))), (log, mirror.Source(str(cut))),
                                (log, mirror.Source("http://testserver", http=http))],
                    policy=note.Policy.parse(http.get("/v1/log/policy").text), http=http, use_last_seen=False)
    assert len(got["skipped"]) == 2 and got["verdict"]["band"] in ("medium", "high")
    assert "longer than" in got["skipped"][0] and "cannot be read" in got["skipped"][1]


def test_static_paths_refuse_a_query_so_a_cache_keeps_one_copy(reg):
    register(reg, [_file(strings=_values(41, 40))])
    reg["maps"].refresh(force=True)
    http = reg["http"]
    latest = http.get("/map/latest.json").json()
    tile = "/log/tile/0/000.p/" + str(int(http.get("/log/checkpoint").text.splitlines()[1]) % 256 or 256)
    for path in ("/log/checkpoint", tile, "/map/latest.json", f"/map/{latest['generation']}/manifest.json"):
        assert http.get(path).status_code in (200, 404)          # the path itself is unchanged
        r = http.get(path + "?x=1")
        assert r.status_code == 400 and r.headers["cache-control"] == "no-store", path
    assert http.get("/v1/log/head?x=1").status_code == 200      # routes of the API are not static


def test_first_map_pages_are_the_ones_clients_ask_for_and_a_cache_may_keep_them(reg, monkeypatch):
    import grantstamp_server.app as app_mod
    register(reg, [_file(strings=_values(42, 40))])
    reg["maps"].refresh(force=True)
    register(reg, [_file(strings=_values(43, 40))], who=1, title="Second")
    reg["maps"].refresh(force=True)
    http = reg["http"]
    gens = [r["seq"] for r in reg["app"].state.store.db.query(
        "SELECT seq FROM log WHERE kind = 'map.generation' ORDER BY seq")]
    assert len(gens) >= 2
    first = http.get("/v1/log/first-maps")                      # after 0, a page of 50: every generation
    assert first.status_code == 200 and [x["seq"] for x in first.json()["first_maps"]] == gens
    assert first.headers["cache-control"] == "public, max-age=86400"
    for g in gens:                                               # what mirrors and checks send
        for after, limit in ((g - 1, 1), (g - 1, 50), (g, 50)):
            r = http.get("/v1/log/first-maps", params={"after": after, "limit": limit})
            assert r.status_code == 200, (after, limit)
        one = http.get("/v1/log/first-maps", params={"after": g - 1, "limit": 1}).json()["first_maps"]
        assert [x["seq"] for x in one] == [g]
    last = http.get("/v1/log/first-maps", params={"after": gens[-1], "limit": 50})
    assert last.json()["first_maps"] == [] and last.headers["cache-control"] == "public, max-age=600"
    elsewhere = next(s for s in range(1, gens[-1] + 9) if s not in gens and s + 1 not in gens)
    for params in ({"limit": 2}, {"limit": 49}, {"limit": 0}, {"after": elsewhere}, {"after": gens[-1] + 7},
                   {"after": -1}, {"after": 0, "limit": 50, "x": 1}):
        assert http.get("/v1/log/first-maps", params=params).status_code == 400, params
    # a page stops before it passes the size it may reach, after its first document, and paging still reaches all
    monkeypatch.setattr(app_mod, "FIRST_MAPS_BYTES", 1)
    seen, after = [], 0
    while True:
        page = http.get("/v1/log/first-maps", params={"after": after, "limit": 50}).json()["first_maps"]
        if not page:
            break
        assert len(page) == 1
        seen.append(page[0]["seq"])
        after = page[0]["seq"]
    assert seen == gens
