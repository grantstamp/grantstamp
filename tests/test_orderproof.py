# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Order proofs for exact copies (0.7, docs/design/0.7-order-proofs.md). Registries follow one Bitcoin chain in
memory. A's owner registers a file, A's map holds it, an outside witness cosigns, and the checkpoint is anchored
in a block. Later, after a beacon on a later block, B's owner registers the same file at B. Who holds the file at
each registry, and what opens, the proof works out from each registry's own log, map and token service."""

import dataclasses
import json
import types

import httpx
import pytest

from grantstamp import checkmap, claims, mirror, orderproof, portable
from grantstamp.client import Client, registration_bundle
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import fingerprint
from grantstamp.util import digest_json
from test_order import World, Reg, anchor_files, with_proof

try:
    from grantstamp_server import nodemap
    from test_portability import register_and_keep
except ImportError:  # pragma: no cover
    nodemap = None

pytestmark = pytest.mark.skipif(nodemap is None, reason="grantstamp-server not installed")


@pytest.fixture()
def pair(tmp_path, monkeypatch):
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    world = World()
    regs = [Reg(tmp_path, host, world, monkeypatch, map_enabled=True, map_dir=str(tmp_path / f"{host}-maps"))
            for host in ("a.test", "b.test")]
    return world, *regs


def side(reg, files, operator, *, places=None, outside=frozenset({"W"}), vetted=True):
    return orderproof.Side(registry=reg.url, opened=reg.view(), places=places or mirror.Source(reg.url, http=reg.http),
                           anchors=lambda name, limit: files[name], outside=outside, operator=operator, http=reg.http,
                           vetted=vetted)


def anchor(world, reg):
    """Cosign the registry's log, anchor that checkpoint in the next block, and bury it under two more."""
    cp, digest, files = anchor_files(reg.cosign())
    x = world.grow(1, root=digest)[0]
    world.grow(2)
    return x, with_proof(files, cp, digest, world.miner.height(x.hash))


def stamp_of(reg, seq):
    return next(e["subject"] for e in reg.owner.log() if e["kind"] == "stamp.registered" and e["seq"] == seq)


def sha_of(path):
    return fingerprint(path)["files"][0]["sha256"]


def newest_map(reg):
    return int(reg.app.state.store.db.one("SELECT MAX(seq) AS s FROM log WHERE kind = 'map.generation'")["s"])


def world_of(pair, tmp_path):
    world, a, b = pair
    a_seq = a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)                  # A's first map holds it
    x, files = anchor(world, a)                           # the block that confirms A's anchor
    b_seq = b.upload(tmp_path, "courier")                 # the same bytes, after a beacon on a later block
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    return types.SimpleNamespace(world=world, a=a, b=b, path=tmp_path / "courier.bin", files=files,
                                 stamp=stamp_of(a, a_seq), a_seq=a_seq, b_seq=b_seq, x=x)


def add_files(reg, sid, path):
    """The owner adds a file to a stamp it has, as a second upload."""
    part = registration_bundle(fingerprint(path))["files"]
    reg.beacons.refresh()
    return reg.owner._request("POST", f"/v1/stamps/{sid}/files", {
        "files": part, "recipes": None,
        "claim": reg.owner._claim("files", stamp=sid, files=claims.files_digest(part), n=len(part),
                                  sent=digest_json({"files": part, "recipes": None}))}, sign=True)


def test_a_claim_found_in_an_anchored_map_comes_before_a_later_upload_elsewhere(pair, tmp_path):
    w = world_of(pair, tmp_path)
    sha = sha_of(w.path)
    got = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"), sha, w.stamp)
    assert got["first"] == "a", got
    (res,) = got["b"].values()
    assert res["anchor"]["block"] == w.x.hash[::-1].hex() and res["upload"] == w.b_seq
    assert got["map_entry"] > w.a_seq + 1                 # after the upload's commitment

    # the other way round there is no proof, though B's map is anchored too: its block came after A's upload
    b_stamp = stamp_of(w.b, w.b_seq)
    _bx, b_files = anchor(w.world, w.b)
    w.a.upload(tmp_path, "sequel")                        # a beacon on a block after B's anchor
    w.a.cosign()
    back = orderproof.order_exact(side(w.b, b_files, "Studio B"), side(w.a, w.files, "Studio A"), sha, b_stamp)
    assert back["first"] is None and "no anchor of A's first map" in back["why"], back

    # one operator's two registries are never ordered against each other, however its name is spelled
    same = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, " studio-a "), sha, w.stamp)
    assert same["first"] is None and "one operator" in same["why"]
    one = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.a, w.files, "Studio B"), sha, w.stamp)
    assert one["first"] is None and "one log" in one["why"]

    # a registry a user added: its operator and witnesses are only what the user says
    own = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B", vetted=False), sha, w.stamp)
    assert own["first"] is None and "signed list" in own["why"]

    # without an outside witness on either side, a log could be another history
    for a_out, b_out in (({"X"}, {"W"}), ({"W"}, {"X"})):
        inside = orderproof.order_exact(side(w.a, w.files, "Studio A", outside=frozenset(a_out)),
                                        side(w.b, {}, "Studio B", outside=frozenset(b_out)), sha, w.stamp)
        assert inside["first"] is None and "witness" in inside["why"], inside

    # a stamp that is not A's, and a file A does not hold
    assert "A's stamp" in orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"), sha,
                                                 "stamp_0000000000000000")["why"]
    assert "A's stamp" in orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"),
                                                 "ab" * 32, w.stamp)["why"]


@pytest.mark.parametrize("window", [True, False])
def test_evidence_counts_only_from_a_map_that_was_newest_at_an_anchor(pair, tmp_path, monkeypatch, window):
    """The proof's anchor must be of a checkpoint in which the map with the evidence is the newest: a map that a
    later one replaced before any checkpoint named it may never have been served. So a registry writes the
    evidence again at each build for two hours after the first, and one of those maps is the one anchored."""
    if not window:
        monkeypatch.setattr(nodemap, "EVIDENCE_WINDOW", 0)
    world, a, b = pair
    a_seq = a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)                  # the first map, holding the claim
    a.upload(tmp_path, "sequel")
    a.app.state.maps.refresh(force=True)                  # replaced at once, before any cosigned checkpoint
    second = newest_map(a)
    _x, files = anchor(world, a)
    b.upload(tmp_path, "courier")
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    got = orderproof.order_exact(side(a, files, "Studio A"), side(b, {}, "Studio B"), sha_of(tmp_path / "courier.bin"),
                                 stamp_of(a, a_seq))
    if window:
        assert got["first"] == "a" and got["map_entry"] == second, got
    else:
        assert got["first"] is None and "no anchored, outside-cosigned checkpoint" in got["why"], got


def test_an_anchor_counts_only_while_the_first_map_was_current(pair, tmp_path, monkeypatch):
    """A check reads a map only from when it was made until it expires: the anchored checkpoint's outside
    cosignature must fall in that time."""
    w = world_of(pair, tmp_path)
    sha = sha_of(w.path)
    a_side = side(w.a, w.files, "Studio A")
    doc = next(d for _m, d in checkmap.first_map_docs(a_side.opened, a_side.places, 0) if "notice" in d)
    made, expires = int(doc["notice"]["made"]), int(doc["notice"]["expires"])
    real = orderproof.order.anchors_before
    for when, first in ((made - 1, None), (made, "a"), (expires - 1, "a"), (expires, None)):
        monkeypatch.setattr(orderproof.order, "anchors_before", lambda *args, _t=when, **kw: [
            dataclasses.replace(x, when=_t) for x in real(*args, **kw)])
        got = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"), sha, w.stamp)
        assert got["first"] == first, (when, got)


@pytest.mark.parametrize("rekey", [False, True])
def test_a_new_token_key_ends_the_time_a_first_map_was_current(pair, tmp_path, monkeypatch, rekey):
    """Checks ask the token service, which answers with the key the log holds now. So once the log holds a new
    token key, a map made with the old one is not what checks read, even before the next map is made."""
    monkeypatch.setattr(nodemap, "EVIDENCE_WINDOW", 0)    # the evidence in the first map alone
    world, a, b = pair
    a_seq = a.upload(tmp_path, "courier")
    maps = a.app.state.maps
    maps.refresh(force=True)
    if rekey:
        maps.key.generation = 2
        maps.key_entry()                                  # the new key's statement, logged
    _x, files = anchor(world, a)
    maps.refresh(force=True)                              # the next map, after the anchored checkpoint
    a.cosign()
    sha = sha_of(tmp_path / "courier.bin")
    if not rekey:
        b.cosign()
        none = orderproof.order_exact(side(a, files, "Studio A"), side(b, {}, "Studio B"), sha, stamp_of(a, a_seq))
        assert none["first"] is None and "no stamp at B holds the file" in none["why"]
    b.upload(tmp_path, "courier")
    b.app.state.maps.refresh(force=True)
    b.cosign()
    got = orderproof.order_exact(side(a, files, "Studio A"), side(b, {}, "Studio B"), sha, stamp_of(a, a_seq))
    if rekey:
        assert got["first"] is None and "no anchored, outside-cosigned checkpoint" in got["why"], got
    else:
        assert got["first"] == "a", got


def test_a_later_upload_whose_commitment_came_later_has_no_known_date(pair, tmp_path):
    """B dates only from an upload that logged its commitment in the next entry. One logged later, such as for an
    upload from before 0.7, could be named for another upload than the one that brought the file."""
    w = world_of(pair, tmp_path)
    store = w.b.app.state.store
    store.db.execute("UPDATE upload_commits SET entry = NULL")
    assert store.commit_old_uploads()                     # its commitment again, in a later entry
    w.b.app.state.maps.refresh(force=True)
    w.b.cosign()
    held = orderproof.holders(side(w.b, {}, "Studio B"), sha_of(w.path))
    ((up,),) = [st["uploads"] for st in held["stamps"].values()]
    assert up["entry"] > up["upload"] + 1
    got = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"), sha_of(w.path), w.stamp)
    assert got["first"] is None and "next entry" in got["why"]


def test_an_upload_elsewhere_before_the_block_that_confirms_the_anchor_is_unordered(pair, tmp_path):
    """A close call: B's upload follows A's anchored checkpoint, but its beacon names a block before the one that
    confirms the anchor. Nothing shows A's map was public first."""
    world, a, b = pair
    a_seq = a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)
    cp, digest, files = anchor_files(a.cosign())
    b.upload(tmp_path, "courier")                         # its beacon names a block before X
    x = world.grow(1, root=digest)[0]
    world.grow(2)
    files = with_proof(files, cp, digest, world.miner.height(x.hash))
    b.upload(tmp_path, "sequel")                          # a later beacon, so X is known
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    got = orderproof.order_exact(side(a, files, "Studio A"), side(b, {}, "Studio B"), sha_of(tmp_path / "courier.bin"),
                                 stamp_of(a, a_seq))
    assert got["first"] is None and "no anchor of A's first map" in got["why"], got


def test_a_stamp_elsewhere_dates_from_its_earliest_upload_of_the_file(pair, tmp_path):
    """B's owner held the file before A's claim, and uploads the same bytes again after A's anchored map. B's
    stamp dates from its earlier upload, so nothing is ordered."""
    world, a, b = pair
    path = tmp_path / "courier.bin"
    b_early = b.upload(tmp_path, "courier")               # B first
    a_seq = a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)
    _x, files = anchor(world, a)
    add_files(b, stamp_of(b, b_early), path)              # the same bytes again, in a later upload of B's stamp
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    held = orderproof.holders(side(b, {}, "Studio B"), sha_of(path))
    (st,) = held["stamps"].values()
    assert sorted(u["upload"] for u in st["uploads"])[0] == b_early and not held["errors"]
    got = orderproof.order_exact(side(a, files, "Studio A"), side(b, {}, "Studio B"), sha_of(path), stamp_of(a, a_seq))
    assert got["first"] is None and "no anchor of A's first map" in got["why"], got


def test_an_import_of_a_stamp_that_moved_dates_nothing(tmp_path, monkeypatch):
    """The owner registers at R0 first. A copier registers the same bytes at A, whose first map is anchored. The
    owner then moves the stamp to B. B's import is not B's upload of the file: its files are older, so this
    pair is not ordered here, and the move's own proof decides."""
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    world = World()
    r0 = Reg(tmp_path, "r0.test", world, monkeypatch, map_enabled=True, map_dir=str(tmp_path / "r0-maps"))
    a = Reg(tmp_path, "a.test", world, monkeypatch, map_enabled=True, map_dir=str(tmp_path / "a-maps"))
    peer = {"url": r0.url, "policy": r0.http.get("/v1/log/policy").text,
            "jwks": r0.http.get("/.well-known/grantstamp").json()["jwks"]}
    b = Reg(tmp_path, "b.test", world, monkeypatch, map_enabled=True, map_dir=str(tmp_path / "b-maps"),
            peers=json.dumps([peer]))
    path = tmp_path / "courier.bin"
    path.write_bytes(b"courier" * 4096)
    key = generate_key()                                  # the real owner, at R0 first
    at_r0 = Client(r0.url, key, http=r0.http, solve_pow=True)
    oid = at_r0.create_owner("Starfall", "legal@starfall.example", None)["owner"]["id"]
    r0.beacons.refresh()
    sid = register_and_keep(at_r0, path, tmp_path / "bundles", title="Courier", policy={"preset": "standard"})
    r0.cosign()
    a_seq = a.upload(tmp_path, "courier")                 # the copier, at A
    a.app.state.maps.refresh(force=True)
    _x, files = anchor(world, a)
    item = portable.build_export(at_r0, oid, bundles=tmp_path / "bundles")["stamps"][0]
    at_b = Client(b.url, key, http=b.http, solve_pow=True)
    at_b.create_owner("Starfall", "legal@starfall.example", None)
    b.beacons.refresh()
    at_b.import_stamp(r0.url, at_r0.move_ticket(oid, b.url, [sid])["ticket"], item)
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    held = orderproof.holders(side(b, {}, "Registry B"), sha_of(path))
    assert [u["moved"] for st in held["stamps"].values() for u in st["uploads"]] == [True]
    got = orderproof.order_exact(side(a, files, "Copier"), side(b, {}, "Registry B"), sha_of(path), stamp_of(a, a_seq))
    assert got["first"] is None and "moved" in got["why"], got


def test_a_proof_reads_mirrors_first_and_an_empty_copy_hides_nothing(pair, tmp_path):
    """Mirrors' copies of the map, the payloads and the first-map documents are enough. The registries' own
    routes for them are not read. A place listed first that serves an empty document hides nothing."""
    w = world_of(pair, tmp_path)
    sha = sha_of(w.path)
    copies = {}
    for reg in (w.a, w.b):
        dest = tmp_path / f"mirror-{reg.url.split('//')[1]}"
        opened = reg.view()
        checkmap.copy_generation(checkmap.open_map(opened, mirror.Source(reg.url, http=reg.http)), dest)
        entries = list(opened.entries())
        assert mirror.payloads_copy(entries, dest, [], reg.url, reg.http)[1] == 0
        assert mirror.first_maps_copy(entries, dest, [], reg.url, reg.http)[1] == 0
        copies[reg.url] = dest
    asked = []
    for reg in (w.a, w.b):
        real = reg.http.send

        def send(request, _real=real, **kw):
            p = request.url.path
            if p.startswith(("/v1/log/first-maps", "/v1/log/commits", "/v1/bitcoin/beacons", "/map/")):
                asked.append(p)
            return _real(request, **kw)
        reg.http.send = send
    sides = [side(reg, files, name, places=mirror.Source(str(copies[reg.url]), http=reg.http))
             for reg, files, name in ((w.a, w.files, "Studio A"), (w.b, {}, "Studio B"))]
    got = orderproof.order_exact(*sides, sha, w.stamp)
    assert got["first"] == "a" and not asked, (got, asked)

    m = got["map_entry"]
    empty = tmp_path / "empty-mirror"
    (empty / "first-maps").mkdir(parents=True)
    (empty / "first-maps" / f"{(m - 1) // 256}.json").write_text(json.dumps(
        {str(m): {"format": checkmap.FIRST_MAPS_FORMAT, "map_entry": m, "uploads": []}}))
    first = side(w.a, w.files, "Studio A", places=mirror.Source(str(empty), str(copies[w.a.url]), http=w.a.http))
    assert orderproof.order_exact(first, sides[1], sha, w.stamp)["first"] == "a"


def test_a_side_comes_from_the_list_of_registries(tmp_path):
    """The operator, the outside witnesses, the mirrors and the anchor folder come from the list's entry, and a
    user's own addition is never vetted. Anchor files are read no further than their limit."""
    from grantstamp.registries import Registry
    served = {"/anchors/index.json": b'{"anchors": []}', "/anchors/big.checkpoint": b"x" * 100}

    def handler(request):
        body = served.get(request.url.path)
        return httpx.Response(200, content=body) if body is not None else httpx.Response(404)
    http = httpx.Client(transport=httpx.MockTransport(handler))
    r = Registry(url="https://reg.example", operator="Studio", log={}, outside=("W",), keys=[], next_keys=[],
                 anchors="https://reg.example/anchors", retired=None, mirrors=("https://m.example",), vetted=False)
    s = orderproof.side_for(r, opened=None, http=http)
    assert (s.operator, s.outside, s.vetted) == ("Studio", frozenset({"W"}), False)
    assert s.places.where == ["https://m.example", "https://reg.example"]
    assert s.anchors("index.json", 1024) == b'{"anchors": []}'
    with pytest.raises(OSError, match="longer"):
        s.anchors("big.checkpoint", 10)
    with pytest.raises(FileNotFoundError):
        s.anchors("1.checkpoint", 10)
    bare = orderproof.side_for(dataclasses.replace(r, anchors=""), opened=None, http=http)
    with pytest.raises(FileNotFoundError, match="no anchor folder"):
        bare.anchors("index.json", 1024)
    assert orderproof.operator_id(" Studio-A, Inc. ") == orderproof.operator_id("studio a inc")
    assert orderproof.operator_id("Studio A") != orderproof.operator_id("Studio B")


def test_what_cannot_be_read_leaves_the_pair_unordered(pair, tmp_path):
    """A token service that turns the caller away, an entry bundle no host serves, or anchors that cannot be
    read: each leaves the pair unordered, with a reason, and raises nothing."""
    w = world_of(pair, tmp_path)
    sha = sha_of(w.path)

    busy = side(w.a, w.files, "Studio A")
    real_post = w.a.http.post
    w.a.http.post = lambda url, **kw: httpx.Response(429, json={"detail": "slow down"},
                                                     request=httpx.Request("POST", url)) \
        if "/v1/tokens" in str(url) else real_post(url, **kw)
    try:
        got = orderproof.order_exact(busy, side(w.b, {}, "Studio B"), sha, w.stamp)
    finally:
        w.a.http.post = real_post
    assert got["first"] is None and got["why"]

    lost = side(w.b, {}, "Studio B")
    real_get = lost.opened.source.get
    lost.opened.source.get = lambda p, **kw: (_ for _ in ()).throw(FileNotFoundError(p)) \
        if p.startswith("tile/entries") else real_get(p, **kw)
    got = orderproof.order_exact(side(w.a, w.files, "Studio A"), lost, sha, w.stamp)
    assert got["first"] is None and got["why"]

    def broken(name, limit):
        raise httpx.ConnectError("no route to the anchors")
    no_anchors = dataclasses.replace(side(w.a, w.files, "Studio A"), anchors=broken)
    got = orderproof.order_exact(no_anchors, side(w.b, {}, "Studio B"), sha, w.stamp)
    assert got["first"] is None and "anchors cannot be read" in got["why"]
