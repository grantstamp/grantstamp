# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Order proofs for exact copies (0.7, docs/design/0.7-order-proofs.md). Registries follow one Bitcoin chain in
memory. A's owner registers a file, A's map holds it, an outside witness cosigns, and the checkpoint is anchored
in a block. Later, after a beacon on a later block, B's owner registers the same file at B. Who holds the file at
each registry, and what opens, the proof works out from each registry's own log, map and token service."""

import base64
import contextlib
import dataclasses
import json
import shutil
import sys
import types

import httpx
import pytest

from grantstamp import checkmap, claims, mirror, note, orderproof, portable, sealmap, tlog
from grantstamp.client import Client, registration_bundle
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import fingerprint
from grantstamp.util import digest_json
from test_order import POLICY, World, Reg, anchor_files, with_proof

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
    real = orderproof.order.anchor_roots
    for when, first in ((made - 1, None), (made, "a"), (expires - 1, "a"), (expires, None)):
        monkeypatch.setattr(orderproof.order, "anchor_roots", lambda *args, _t=when, **kw: [
            dataclasses.replace(x, when=_t) for x in real(*args, **kw)])
        got = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"), sha, w.stamp)
        assert got["first"] == first, (when, got)
    monkeypatch.setattr(orderproof.order, "anchor_roots", real)

    # a map whose thresholds are not this grantstamp's is one its checks refuse
    shares = orderproof.grading_shares()
    monkeypatch.setattr(orderproof, "grading_shares", lambda: {k: v + 1 for k, v in shares.items()})
    got = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"), sha, w.stamp)
    assert got["first"] is None and "thresholds" in got["why"], got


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


def test_an_anchor_folder_reads_no_further_than_its_limit_and_operators_are_one_however_spelled(tmp_path):
    """The anchor folder the list names: each file read no further than its limit, and nothing read when the list
    names none. One operator's names, however spelled, in any script."""
    served = {"/anchors/index.json": b'{"anchors": []}', "/anchors/big.checkpoint": b"x" * 100}

    def handler(request):
        body = served.get(request.url.path)
        return httpx.Response(200, content=body) if body is not None else httpx.Response(404)
    http = httpx.Client(transport=httpx.MockTransport(handler))
    folder = orderproof.anchor_folder("https://reg.example/anchors", http)
    assert folder("index.json", 1024) == b'{"anchors": []}'
    with pytest.raises(OSError, match="longer"):
        folder("big.checkpoint", 10)
    with pytest.raises(FileNotFoundError):
        folder("1.checkpoint", 10)
    with pytest.raises(FileNotFoundError, match="no anchor folder"):
        orderproof.anchor_folder("", http)("index.json", 1024)
    assert orderproof.operator_id(" Studio-A, Inc. ") == orderproof.operator_id("studio a inc")
    assert orderproof.operator_id("Caf\u00e9 Studio") == orderproof.operator_id("cafe studio")
    cyrillic_a, cyrillic_b = "\u0421\u0442\u0443\u0434\u0438\u044f \u0410", "\u0421\u0442\u0443\u0434\u0438\u044f \u0411"
    assert orderproof.operator_id(cyrillic_a) == orderproof.operator_id(cyrillic_a.lower()) != orderproof.operator_id(cyrillic_b)
    assert orderproof.operator_id(cyrillic_a) != ""
    assert orderproof.operator_id("Studio A") != orderproof.operator_id("Studio B")
    assert orderproof.Side(registry="https://x", opened=None, places=None, anchors=None, outside=frozenset(),
                           operator="x", http=http).vetted is False   # vetted only when the list says so


def test_what_cannot_be_read_leaves_the_pair_unordered(pair, tmp_path):
    """A token service that turns the caller away, an entry bundle no host serves, or anchors that cannot be
    read: each leaves the pair unordered, with a reason, and raises nothing."""
    w = world_of(pair, tmp_path)
    sha = sha_of(w.path)

    busy = side(w.a, w.files, "Studio A")
    real_stream = w.a.http.stream
    w.a.http.stream = lambda method, url, **kw: contextlib.nullcontext(
        httpx.Response(429, json={"detail": "slow down"}, request=httpx.Request(method, url))) \
        if "/v1/tokens" in str(url) else real_stream(method, url, **kw)
    try:
        got = orderproof.order_exact(busy, side(w.b, {}, "Studio B"), sha, w.stamp)
    finally:
        w.a.http.stream = real_stream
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


# ---------------------------------------------------------------- what the second review found (6 December 2026)
def test_a_first_map_no_check_could_read_does_not_count(pair, tmp_path, monkeypatch):
    """A dishonest A logs a first map G whose index has one bundle too many, so every check through hosts refuses
    G while it is the newest map. Its evidence must not count: a check made then could not find the claim."""
    world, a, b = pair
    real = nodemap._first_map_evidence

    def broken(*args):
        args[11].append("f" * 32)        # the index, before index.json and the notice's digest are written
        return real(*args)
    monkeypatch.setattr(nodemap, "_first_map_evidence", broken)
    a_seq = a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)
    m = newest_map(a)
    a.cosign()
    with pytest.raises(checkmap.MapError, match="index"):
        checkmap.open_map(a.view(), mirror.Source(a.url, http=a.http))   # no check could read G
    monkeypatch.setattr(nodemap, "_first_map_evidence", real)
    _x, files = anchor(world, a)                                          # G is the newest map here
    b.upload(tmp_path, "courier")
    b.app.state.maps.refresh(force=True)
    a.upload(tmp_path, "sequel")
    a.app.state.maps.refresh(force=True)                                  # a readable map again
    b.cosign()
    a.cosign()
    got = orderproof.order_exact(side(a, files, "Studio A"), side(b, {}, "Studio B"),
                                 sha_of(tmp_path / "courier.bin"), stamp_of(a, a_seq))
    assert got["first"] is None and got.get("map_entry") != m, got


def test_a_stamp_elsewhere_that_held_the_file_first_is_not_hidden_by_its_map(pair, tmp_path):
    """B's stamp uploaded the file before A's claim and again after A's anchor. B's registry leaves the first
    upload's record out of the exact entry. Both of the first upload's entries stay in B's log, and the stamp
    dates from there: nothing is ordered."""
    world, a, b = pair
    path = tmp_path / "courier.bin"
    b_early = b.upload(tmp_path, "courier")
    a_seq = a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)
    _x, files = anchor(world, a)
    add_files(b, stamp_of(b, b_early), path)
    store = b.app.state.store
    first_ids = json.loads(store.db.one("SELECT files FROM upload_commits WHERE seq = ?", (b_early,))["files"])
    store.db.execute(f"UPDATE files SET size = 10 WHERE id IN ({','.join(map(str, first_ids))})")   # out of the entry
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    held = orderproof.holders(side(b, {}, "Studio B"), sha_of(path))
    assert [u["upload"] for st in held["stamps"].values() for u in st["uploads"]] != [b_early]   # the map hides it
    got = orderproof.order_exact(side(a, files, "Studio A"), side(b, {}, "Studio B"), sha_of(path), stamp_of(a, a_seq))
    assert got["first"] is None and "no anchor of A's first map" in got["why"], got


def test_reads_do_not_grow_with_every_map_generation(pair, tmp_path, monkeypatch):
    """The registry's first-map route is read 50 documents at a time, not once for each map generation."""
    world, a, b = pair
    monkeypatch.setattr(nodemap, "EVIDENCE_PER_BUILD", 0)   # an upload with no evidence: every generation is read
    a_seq = a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)
    _x, files = anchor(world, a)
    b.upload(tmp_path, "courier")
    b.app.state.maps.refresh(force=True)
    b.cosign()
    asked = []
    for extra in (0, 10):
        for i in range(extra):
            a.upload(tmp_path, f"more{i}")
            a.app.state.maps.refresh(force=True)
        a.cosign()
        routes = []
        real = a.http.send

        def send(request, _real=real, **kw):
            if request.url.path.startswith("/v1/log/first-maps"):
                routes.append(request.url.path)
            return _real(request, **kw)
        a.http.send = send
        try:
            got = orderproof.order_exact(side(a, files, "Studio A"), side(b, {}, "Studio B"),
                                         sha_of(tmp_path / "courier.bin"), stamp_of(a, a_seq))
        finally:
            a.http.send = real
        assert got["first"] is None
        asked.append(len(routes))
    assert asked == [1, 1], asked


def test_a_mirror_a_generation_behind_is_passed_over(pair, tmp_path):
    """Places are read in turn, as a check reads hosts: a mirror whose map is a generation behind the log is
    passed over for the next place."""
    w = world_of(pair, tmp_path)
    sha = sha_of(w.path)
    dest = tmp_path / "mirror-a"
    checkmap.copy_generation(checkmap.open_map(w.a.view(), mirror.Source(w.a.url, http=w.a.http)), dest)
    w.a.upload(tmp_path, "sequel")
    w.a.app.state.maps.refresh(force=True)
    w.a.cosign()
    behind = side(w.a, w.files, "Studio A", places=mirror.Source(str(dest), w.a.url, http=w.a.http))
    got = orderproof.order_exact(behind, side(w.b, {}, "Studio B"), sha, w.stamp)
    assert got["first"] == "a", got


def test_a_wrong_copy_of_the_evidence_in_the_first_place_hides_nothing(pair, tmp_path):
    w = world_of(pair, tmp_path)
    sha = sha_of(w.path)
    bad = tmp_path / "bad"
    opened = w.a.view()
    entries = list(opened.entries())
    mirror.first_maps_copy(entries, bad, [], w.a.url, w.a.http)
    for f in (bad / "first-maps").glob("*.json"):
        docs = json.loads(f.read_text())
        for d in docs.values():
            d["blobs"] = {k: "00" * (len(v) // 2) for k, v in (d.get("blobs") or {}).items()}
        f.write_text(json.dumps(docs))
    got = orderproof.order_exact(side(w.a, w.files, "Studio A", places=mirror.Source(str(bad), w.a.url, http=w.a.http)),
                                 side(w.b, {}, "Studio B"), sha, w.stamp)
    assert got["first"] == "a", got


def test_a_side_whose_log_did_not_open_leaves_the_pair_unordered():
    http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404)))
    s = orderproof.Side(registry="https://r.example", opened=None, places=mirror.Source("https://r.example", http=http),
                        anchors=lambda n, lim: b"", outside=frozenset({"W"}), operator="R", http=http, vetted=True)
    got = orderproof.order_exact(s, s, "ab" * 32, "stamp_x")
    assert got["first"] is None and got["why"]


def test_a_leaf_at_b_that_does_not_open_and_a_stamp_at_a_that_left_leave_the_pair_unordered(pair, tmp_path,
                                                                                              monkeypatch):
    w = world_of(pair, tmp_path)
    sha = sha_of(w.path)
    b_log = sealmap.log_id(w.b.view().checkpoint.origin)
    real = orderproof.logged_commitment

    def lost(opened, places, seq, payload=None):   # B's commitment cannot be read from any place
        if sealmap.log_id(opened.checkpoint.origin) == b_log:
            raise checkmap.MapError(f"no place served the payload of entry {seq} as the log holds it")
        return real(opened, places, seq, payload)
    monkeypatch.setattr(orderproof, "logged_commitment", lost)
    got = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"), sha, w.stamp)
    assert got["first"] is None and "leaf at B did not open" in got["why"], got
    monkeypatch.setattr(orderproof, "logged_commitment", real)

    w.a.app.state.store.db.execute("UPDATE stamps SET status = 'suspended' WHERE id = ?", (w.stamp,))
    w.a.app.state.maps.refresh(force=True)
    w.a.cosign()
    got = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"), sha, w.stamp)
    assert got["first"] is None and "A's stamp does not hold the file" in got["why"], got


# ---------------------------------------------------------------- a proof that travels (grantstamp.order/1)
def test_a_proof_document_checks_again_and_every_part_is_bound(pair, tmp_path):
    """docs/design/0.7-order-proofs.md, A proof: what order_exact found, as a document, checks again from the two
    logs and what it carries. Changing any part of it, or reading it against other registries, fails."""
    w = world_of(pair, tmp_path)
    sha = sha_of(w.path)
    w.b.beacons.refresh()
    again = w.b.owner.register(fingerprint(w.path), title="Again", policy=POLICY)["stamp"]["id"]   # two stamps at B
    w.b.app.state.maps.refresh(force=True)
    w.b.cosign()
    got = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"), sha, w.stamp, record=True)
    assert got["first"] == "a" and len(got["b"]) == 2, got
    doc = json.loads(json.dumps(got["proof"]))                # a plain JSON document
    assert doc["format"] == "grantstamp.order/1" and len(json.dumps(doc)) < 64 << 10

    def check(d, a=None, b=None):
        return orderproof.check_proof(d, a or side(w.a, w.files, "Studio A"), b or side(w.b, {}, "Studio B"))
    ok = check(doc)
    assert ok["ok"] and ok["map_entry"] == got["map_entry"], ok
    assert sorted(x["upload"] for x in ok["b"].values()) == sorted(x["upload"] for x in got["b"].values())
    assert w.b_seq in [x["upload"] for x in ok["b"].values()] and again

    def flip(h):
        return h[:-2] + format(int(h[-2:], 16) ^ 1, "02x")
    pa, pb = doc["a"], doc["b"]
    st = pb["stamps"][0]
    name = next(iter(pa["first_map"]["blobs"]))
    bad = {
        "another file": {**doc, "sha256": "ab" * 32},
        "another stamp at A": {**doc, "a": {**pa, "stamp": "stamp_0000000000000000"}},
        "A's opening changed": {**doc, "a": {**pa, "upload": {**pa["upload"], "opening": {
            **pa["upload"]["opening"], "salt": flip(pa["upload"]["opening"]["salt"])}}}},
        "A's payload changed": {**doc, "a": {**pa, "upload": {**pa["upload"], "payload": {
            **pa["upload"]["payload"], "upload": pa["upload"]["payload"]["upload"] + 1}}}},
        "A's evidence changed": {**doc, "a": {**pa, "first_map": {**pa["first_map"], "blobs": {
            name: flip(pa["first_map"]["blobs"][name])}}}},
        "no anchor": {**doc, "a": {**pa, "anchors": []}},
        "no headers": {**doc, "headers": []},
        "a record left out at B": {**doc, "b": {**pb, "held": {**pb["held"], "records": pb["held"]["records"][1:]}}},
        "an upload left out at B": {**doc, "b": {**pb, "stamps": [{**st, "uploads": []}]}},
        "B's stamp named as another": {**doc, "b": {**pb, "stamps": [{**st, "subject": "sha256:" + "00" * 32}]}},
        "a beacon after the upload": {**doc, "b": {**pb, "stamps": [{**st, "beacon": {**st["beacon"],
                                                                                     "seq": w.b_seq + 1}}]}},
        "B's checkpoint from A": {**doc, "b": {**pb, "checkpoint": pa["checkpoint"]}},
        "another format": {**doc, "format": "grantstamp.order/0"},
        "a stamp at B left out": {**doc, "b": {**pb, "stamps": pb["stamps"][1:]}},
        "B's opening changed": {**doc, "b": {**pb, "stamps": [{**st, "uploads": [{**st["uploads"][0], "opening": {
            **st["uploads"][0]["opening"], "salt": flip(st["uploads"][0]["opening"]["salt"])}}]},
            *pb["stamps"][1:]]}},
        "B's bundle changed": {**doc, "b": {**pb, "held": {**pb["held"], "bundle": tlog.encode_bundle(
            tlog.decode_bundle(bytes.fromhex(pb["held"]["bundle"]))[::-1]).hex()}}},
    }
    for why, d in bad.items():
        res = check(d)
        assert res["ok"] is False and res["why"], (why, res)
    assert check(doc, a=side(w.b, {}, "Studio B"), b=side(w.a, w.files, "Studio A"))["ok"] is False   # swapped
    assert check(doc, b=side(w.b, {}, "Studio B", outside=frozenset({"X"})))["ok"] is False   # no outside witness

    # the anchor counts only while A's first map was current, as order_exact counts it
    real = orderproof.order.anchor_roots
    fm = doc["a"]["first_map"]["notice"]
    for when, ok_ in ((int(fm["made"]), True), (int(fm["expires"]), False)):
        with pytest.MonkeyPatch.context() as m:
            m.setattr(orderproof.order, "anchor_roots", lambda *args, _t=when, **kw: [
                dataclasses.replace(x, when=_t) for x in real(*args, **kw)])
            assert check(doc)["ok"] is ok_, when
    assert check(doc, b=side(w.b, {}, "Studio A"))["ok"] is False                                      # one operator

    # a real beacon of B's, but one after the stamp's first upload
    w.world.grow(1)
    w.b.upload(tmp_path, "sequel")
    w.b.cosign()
    later_seq, later_payload = max(w.b.beacon_payloads().items())
    assert later_seq > max(x["upload"] for x in ok["b"].values())
    res = check({**doc, "b": {**pb, "stamps": [{**st, "beacon": {"seq": later_seq, "payload": later_payload}},
                                               *pb["stamps"][1:]]}})
    assert res["ok"] is False and "before the stamp's earliest upload" in res["why"], res

    # a log that signed the proof's checkpoint and no longer holds it showed two histories
    cp = note.Checkpoint.parse(note.split_note(pa["checkpoint"])[0])
    forged_text = f"{cp.origin}\n{cp.size}\n{base64.b64encode(b'x' * 32).decode()}\n"
    signed = note.sign_note(forged_text, w.a.app.state.log_tree.signer)
    forged = signed + note.cosign(note.Checkpoint.parse(forged_text), w.a.wsigner)
    res = check({**doc, "a": {**pa, "checkpoint": forged}})
    assert res["ok"] is False and res["two_histories"] == w.a.url, res


def test_beacons_are_read_back_from_the_registry_in_pages(pair, tmp_path, monkeypatch):
    """With no mirror to read from, B's beacons come from its route, read back from the upload a page at a time,
    not one request for each beacon. Here a page is 5 beacons, not 50."""
    monkeypatch.setattr(orderproof, "BEACON_PAGE", 5)
    world, a, b = pair
    a_seq = a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)
    _x, files = anchor(world, a)
    world.grow(1)
    filler = stamp_of(b, b.upload(tmp_path, "filler"))
    for i in range(11):                                   # a beacon on a new block before each upload
        world.grow(1)
        more = tmp_path / f"filler-{i}.bin"
        more.write_bytes(f"filler {i} ".encode() * 512)
        add_files(b, filler, more)
    b.upload(tmp_path, "courier")
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    asked = []
    real = b.http.send

    def send(request, _real=real, **kw):
        if request.url.path.startswith("/v1/bitcoin/beacons"):
            asked.append(request.url.params.get("after"))
        return _real(request, **kw)
    b.http.send = send
    try:
        got = orderproof.order_exact(side(a, files, "Studio A"), side(b, {}, "Studio B"),
                                     sha_of(tmp_path / "courier.bin"), stamp_of(a, a_seq))
    finally:
        b.http.send = real
    assert got["first"] == "a", got
    walked = sum(1 for e in b.view().entries() if e["kind"] == "bitcoin.beacon" and e["seq"] < got["b"][
        next(iter(got["b"]))]["upload"])
    assert walked == 12 and len(asked) == 3, (walked, asked)   # back to the anchor's block, 5 at a time


# ---------------------------------------------------------------- what the third review found (6 December 2026)
def test_an_audit_dates_each_later_stamp_from_its_first_upload_too(pair, tmp_path, monkeypatch):
    """A prover whose own code dates B from a later upload, as order_exact did before the second review, makes a
    proof that check_proof must refuse: it takes B's first upload from B's log itself."""
    world, a, b = pair
    path = tmp_path / "courier.bin"
    b_early = b.upload(tmp_path, "courier")               # B's stamp holds the file first
    a_seq = a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)
    _x, files = anchor(world, a)
    add_files(b, stamp_of(b, b_early), path)              # and again after A's anchor
    late = max(e["seq"] for e in b.owner.log() if e["kind"] == "stamp.files")
    store = b.app.state.store
    ids = json.loads(store.db.one("SELECT files FROM upload_commits WHERE seq = ?", (b_early,))["files"])
    store.db.execute(f"UPDATE files SET size = 10 WHERE id IN ({','.join(map(str, ids))})")   # B's map hides it
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    sha, stamp = sha_of(path), stamp_of(a, a_seq)
    with monkeypatch.context() as m:
        m.setattr(orderproof, "first_upload", lambda opened, subject: late)
        got = orderproof.order_exact(side(a, files, "Studio A"), side(b, {}, "Studio B"), sha, stamp, record=True)
    assert got["first"] == "a" and "proof" in got           # the forger's own proof
    res = orderproof.check_proof(json.loads(json.dumps(got["proof"])), side(a, files, "Studio A"),
                                 side(b, {}, "Studio B"))
    assert res["ok"] is False and "first upload" in res["why"], res


def test_a_proof_is_about_the_maps_its_checkpoints_name(pair, tmp_path):
    """A proof's "then" is its checkpoints. Its maps must be the newest at them: a newer checkpoint with an older
    map, at A after its stamp was suspended or at B after an earlier holder came back, is refused."""
    world, a, b = pair
    path = tmp_path / "courier.bin"
    s1 = stamp_of(b, b.upload(tmp_path, "courier"))      # B's first holder, before A
    a_seq = a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)
    _x, files = anchor(world, a)
    b.beacons.refresh()
    b.owner.register(fingerprint(path), title="Later", policy=POLICY)   # a later holder at B
    bs = b.app.state.store
    bs.set_stamp_status(s1, "suspended", cause={"case": "y"})          # out of B's map for now
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    sha, stamp = sha_of(path), stamp_of(a, a_seq)
    got = orderproof.order_exact(side(a, files, "Studio A"), side(b, {}, "Studio B"), sha, stamp, record=True)
    assert got["first"] == "a", got
    doc = json.loads(json.dumps(got["proof"]))
    assert orderproof.check_proof(doc, side(a, files, "Studio A"), side(b, {}, "Studio B"))["ok"]

    bs.set_stamp_status(s1, "active", cause={"case": "y", "restored": True})   # the earlier holder is back
    b.app.state.maps.refresh(force=True)
    newer_b = b.cosign()
    res = orderproof.check_proof({**doc, "b": {**doc["b"], "checkpoint": newer_b}}, side(a, files, "Studio A"),
                                 side(b, {}, "Studio B"))
    assert res["ok"] is False and "newest at the checkpoint" in res["why"], res

    a.app.state.store.set_stamp_status(stamp, "suspended", cause={"case": "x"})
    a.app.state.maps.refresh(force=True)
    newer_a = a.cosign()
    res = orderproof.check_proof({**doc, "a": {**doc["a"], "checkpoint": newer_a}}, side(a, files, "Studio A"),
                                 side(b, {}, "Studio B"))
    assert res["ok"] is False and "newest at the checkpoint" in res["why"], res
    assert orderproof.check_proof(doc, side(a, files, "Studio A"), side(b, {}, "Studio B"))["ok"]   # still true then


@pytest.mark.parametrize("hostile", [False, True])
def test_copies_of_first_map_documents_do_not_use_up_the_cap(pair, tmp_path, monkeypatch, hostile):
    """The cap on first-map documents counts map generations, not each place's copy of one: a mirror listed first,
    honest or not, cannot leave an honest pair unordered by serving copies."""
    world, a, b = pair
    a_seq = a.upload(tmp_path, "courier")
    for _ in range(3):                                    # three builds with evidence: the anchor shows the third
        a.app.state.maps.refresh(force=True)
    _x, files = anchor(world, a)
    b.upload(tmp_path, "courier")
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    sha, stamp = sha_of(tmp_path / "courier.bin"), stamp_of(a, a_seq)
    monkeypatch.setattr(orderproof, "FIRST_MAPS_TRIED", 4)
    dest = tmp_path / "mirror"
    entries = list(a.view().entries())
    if hostile:   # a document that names the upload, and holds nothing, for every generation
        tiles: dict[int, dict] = {}
        for e in entries:
            if e["kind"] == "map.generation":
                tiles.setdefault((e["seq"] - 1) // 256, {})[str(e["seq"])] = {
                    "format": checkmap.FIRST_MAPS_FORMAT, "map_entry": e["seq"], "uploads": [a_seq + 1]}
        (dest / "first-maps").mkdir(parents=True)
        for t, docs in tiles.items():
            (dest / "first-maps" / f"{t}.json").write_text(json.dumps(docs))
    else:
        mirror.first_maps_copy(entries, dest, [], a.url, a.http)
    two = side(a, files, "Studio A", places=mirror.Source(str(dest), a.url, http=a.http))
    got = orderproof.order_exact(two, side(b, {}, "Studio B"), sha, stamp)
    assert got["first"] == "a", got


def test_an_audit_refuses_an_anchor_of_a_checkpoint_where_a_later_map_was_newest(pair, tmp_path, monkeypatch):
    """A prover whose own code drops the bound of the next map makes a proof whose anchor is of a checkpoint in
    which a later map was the newest. check_proof applies the bound itself."""
    monkeypatch.setattr(nodemap, "EVIDENCE_WINDOW", 0)    # the evidence in the first map alone
    world, a, b = pair
    a_seq = a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)                  # the first map, with the evidence
    a.upload(tmp_path, "sequel")
    a.app.state.maps.refresh(force=True)                  # newest when the checkpoint is anchored
    _x, files = anchor(world, a)
    b.upload(tmp_path, "courier")
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    sha, stamp = sha_of(tmp_path / "courier.bin"), stamp_of(a, a_seq)
    assert orderproof.order_exact(side(a, files, "Studio A"), side(b, {}, "Studio B"), sha, stamp)["first"] is None
    with monkeypatch.context() as m:
        m.setattr(orderproof, "_next_change", lambda opened, mm, until=None: opened.checkpoint.size + 1)   # the forger's code
        got = orderproof.order_exact(side(a, files, "Studio A"), side(b, {}, "Studio B"), sha, stamp, record=True)
    assert got["first"] == "a"
    res = orderproof.check_proof(json.loads(json.dumps(got["proof"])), side(a, files, "Studio A"),
                                 side(b, {}, "Studio B"))
    assert res["ok"] is False and "anchor" in res["why"], res


def test_a_proof_opens_leaves_from_another_place_when_the_first_lacks_them(pair, tmp_path):
    """The first place that serves the current map need not serve its opening data. Each piece is checked, so it
    may come from any place, as a check reads it."""
    w = world_of(pair, tmp_path)
    sha = sha_of(w.path)
    dest = tmp_path / "mirror-a"
    checkmap.copy_generation(checkmap.open_map(w.a.view(), mirror.Source(w.a.url, http=w.a.http)), dest)
    shutil.rmtree(dest / "map" / sealmap.OPEN_DIR)
    first = side(w.a, w.files, "Studio A", places=mirror.Source(str(dest), w.a.url, http=w.a.http))
    got = orderproof.order_exact(first, side(w.b, {}, "Studio B"), sha, w.stamp)
    assert got["first"] == "a", got


def test_an_audit_refuses_a_proof_made_after_a_stamp_was_unlisted(pair, tmp_path, monkeypatch):
    """A prover whose own code skips the rule that A's stamp is listed, active and exclusive makes a proof from
    a checkpoint after the owner unlisted it. check_proof reads A's stamp in the carried map itself."""
    w = world_of(pair, tmp_path)
    sha = sha_of(w.path)
    w.a.owner.set_listed(w.stamp, False)
    w.a.app.state.maps.refresh(force=True)
    w.a.cosign()
    got = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"), sha, w.stamp)
    assert got["first"] is None and "listed, active and exclusive" in got["why"], got
    real = orderproof.holders

    def forged(s, sha256, *, record=False):   # the forger's code: A's stamp reads as listed, under its name
        held = real(s, sha256, record=record)
        st = held["stamps"].get(orderproof.canonical_subject(w.stamp))
        if st is not None:
            st.update(listed=True, name=w.stamp)
        return held
    with monkeypatch.context() as m:
        m.setattr(orderproof, "holders", forged)
        got = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"), sha, w.stamp,
                                     record=True)
    assert got["first"] == "a", got
    res = orderproof.check_proof(json.loads(json.dumps(got["proof"])), side(w.a, w.files, "Studio A"),
                                 side(w.b, {}, "Studio B"))
    assert res["ok"] is False and "listed, active and exclusive" in res["why"], res


def test_a_proof_needs_the_grading_code_and_the_shares_it_gives(pair, tmp_path, monkeypatch):
    """A map is read as a check reads it, with the shares the grading code gives. Without that code there is no
    proof and no audit, and a map read with other shares does not hold."""
    w = world_of(pair, tmp_path)
    sha = sha_of(w.path)
    sides = lambda: (side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"))   # noqa: E731
    got = orderproof.order_exact(*sides(), sha, w.stamp, record=True)
    doc = json.loads(json.dumps(got["proof"]))
    assert orderproof.check_proof(doc, *sides())["ok"] is True
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "grantstamp_server.matching", None)   # a client without the grading code
        res = orderproof.check_proof(doc, *sides())
        assert res["ok"] is False and "grading code" in res["why"], res
        again = orderproof.order_exact(*sides(), sha, w.stamp)
        assert again["first"] is None and "grading code" in again["why"], again
    shares = orderproof.grading_shares()
    with monkeypatch.context() as m:
        m.setattr(orderproof, "grading_shares", lambda: {k: v + 1 for k, v in shares.items()})
        assert orderproof.check_proof(doc, *sides())["ok"] is False
        assert orderproof.order_exact(*sides(), sha, w.stamp)["first"] is None


def odd_thresholds():
    """The grading table with one more hit in every band: a map made with it gives other shares."""
    from grantstamp_server.matching import THRESHOLDS
    return {layer: {band: (hits + 1, c) for band, (hits, c) in t.items()} for layer, t in THRESHOLDS.items()}


def test_an_audit_reads_the_current_map_with_the_grading_shares(pair, tmp_path, monkeypatch):
    """A's map at the proof's checkpoint was made with other thresholds, so a check refuses it. The prover does
    not read it, and an audit refuses a proof whose forger read it."""
    w = world_of(pair, tmp_path)
    sha = sha_of(w.path)
    with monkeypatch.context() as m:
        m.setattr(nodemap, "THRESHOLDS", odd_thresholds())
        w.a.app.state.maps.refresh(force=True)
    w.a.cosign()
    sides = lambda: (side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"))   # noqa: E731
    got = orderproof.order_exact(*sides(), sha, w.stamp)
    assert got["first"] is None and "thresholds" in got["why"], got
    with monkeypatch.context() as m:
        m.setattr(orderproof, "_graded", lambda view: None)   # the forger's code
        got = orderproof.order_exact(*sides(), sha, w.stamp, record=True)
    assert got["first"] == "a", got
    res = orderproof.check_proof(json.loads(json.dumps(got["proof"])), *sides())
    assert res["ok"] is False and "thresholds" in res["why"], res


def test_an_audit_reads_the_first_map_with_the_grading_shares(pair, tmp_path, monkeypatch):
    """A's first map, the one anchored, was made with other thresholds. Its evidence does not hold for a prover,
    and an audit refuses a proof whose forger graded it with those thresholds."""
    monkeypatch.setattr(nodemap, "EVIDENCE_WINDOW", 0)   # the evidence in the first map alone
    world, a, b = pair
    with monkeypatch.context() as m:
        m.setattr(nodemap, "THRESHOLDS", odd_thresholds())
        a_seq = a.upload(tmp_path, "courier")
        a.app.state.maps.refresh(force=True)
    _x, files = anchor(world, a)
    b.upload(tmp_path, "courier")
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.app.state.maps.refresh(force=True)                  # the current map, made with the grading thresholds
    a.cosign()
    sha, stamp = sha_of(tmp_path / "courier.bin"), stamp_of(a, a_seq)
    sides = lambda: (side(a, files, "Studio A"), side(b, {}, "Studio B"))   # noqa: E731
    got = orderproof.order_exact(*sides(), sha, stamp)
    assert got["first"] is None and "thresholds" in got["why"], got
    odd = sealmap.thresholds(odd_thresholds())
    with monkeypatch.context() as m:   # the forger's code grades the first map with its own thresholds
        m.setattr(orderproof, "_graded", lambda view: None)
        m.setattr(orderproof, "grading_shares", lambda: odd)
        got = orderproof.order_exact(*sides(), sha, stamp, record=True)
    assert got["first"] == "a", got
    res = orderproof.check_proof(json.loads(json.dumps(got["proof"])), *sides())
    assert res["ok"] is False and "thresholds" in res["why"], res


def test_a_bad_bundle_at_the_first_place_is_passed_over_for_the_next(pair, tmp_path):
    """A mirror listed first copies B's map but serves one entries bundle with a bit changed. The proof reads that
    bundle from the next place, as a check reads it, and the pair is ordered."""
    w = world_of(pair, tmp_path)
    sha = sha_of(w.path)
    dest = tmp_path / "mirror-b"
    view = checkmap.open_map(w.b.view(), mirror.Source(w.b.url, http=w.b.http))
    checkmap.copy_generation(view, dest)
    target = next(p for p in sorted((dest / "map" / str(view.generation) / "tile" / "entries").rglob("*")) if p.is_file())
    raw = bytearray(target.read_bytes())
    raw[-1] ^= 1
    target.write_bytes(bytes(raw))
    b2 = side(w.b, {}, "Studio B", places=mirror.Source(str(dest), w.b.url, http=w.b.http))
    got = orderproof.order_exact(side(w.a, w.files, "Studio A"), b2, sha, w.stamp)
    assert got["first"] == "a", got
    alone = side(w.b, {}, "Studio B", places=mirror.Source(str(dest), http=w.b.http))   # with no other place
    assert orderproof.order_exact(side(w.a, w.files, "Studio A"), alone, sha, w.stamp)["first"] is None


def test_an_audit_refuses_a_file_hash_in_a_part_shaped_unlike_a_map_layer():
    """A part of the file layer holds one leaf and nothing else, as the prover's paged check requires. The audit's
    check of a carried opening requires it too."""
    from grantstamp import commit
    s1, s2 = "11" * 32, "22" * 32
    up = commit.Upload(commit.new_seed(), [{commit.FILE: ([s1, s2], {})}])
    opening = up.open(0, commit.FILE, s1)
    with pytest.raises(orderproof.ProofError, match="shaped"):
        orderproof._leaf({"opening": opening, "place": 0}, up.logged(), s1)
    one = commit.Upload(commit.new_seed(), [{commit.FILE: ([s1], {})}])
    orderproof._leaf({"opening": one.open(0, commit.FILE, s1), "place": 0}, one.logged(), s1)


def test_an_audit_refuses_a_beacon_between_the_stamps_first_upload_and_the_files(pair, tmp_path, monkeypatch):
    """B's stamp was first uploaded before A's map, and the file came in a later upload. A forger names the stamp's
    true first upload, with its payload, but keeps the beacon before the later one. The beacon must come before
    the stamp's first upload."""
    world, a, b = pair
    path = tmp_path / "courier.bin"
    b_early = b.upload(tmp_path, "courier")
    a_seq = a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)
    _x, files = anchor(world, a)
    add_files(b, stamp_of(b, b_early), path)
    late = max(e["seq"] for e in b.owner.log() if e["kind"] == "stamp.files")
    store = b.app.state.store   # the early upload's copy no longer counts as the file: B's map names the later one
    ids = json.loads(store.db.one("SELECT files FROM upload_commits WHERE seq = ?", (b_early,))["files"])
    store.db.execute(f"UPDATE files SET size = 10 WHERE id IN ({','.join(map(str, ids))})")
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    sha, stamp = sha_of(path), stamp_of(a, a_seq)
    assert orderproof.order_exact(side(a, files, "Studio A"), side(b, {}, "Studio B"), sha, stamp)["first"] is None
    with monkeypatch.context() as m:
        m.setattr(orderproof, "first_upload", lambda opened, subject: late)   # the forger's code
        got = orderproof.order_exact(side(a, files, "Studio A"), side(b, {}, "Studio B"), sha, stamp, record=True)
    doc = json.loads(json.dumps(got["proof"]))
    st = doc["b"]["stamps"][0]
    assert st["beacon"]["seq"] > b_early
    st["first"] = {"upload": b_early, "payload": checkmap.logged_commitment(
        b.view(), mirror.Source(b.url, http=b.http), b_early + 1)["payload"]}
    res = orderproof.check_proof(doc, side(a, files, "Studio A"), side(b, {}, "Studio B"))
    assert res["ok"] is False and "before the stamp's earliest upload" in res["why"], res


@pytest.mark.parametrize("hostile", [False, True])
def test_a_place_that_names_the_upload_everywhere_uses_up_only_its_own_tries(pair, tmp_path, monkeypatch, hostile):
    """A stamp unlisted at its first build gets evidence at a later one. A place listed first serves a document
    naming the upload for every generation, with nothing else. Each place's copies count toward a cap of their
    own, here 1, so the registry's real evidence is still read."""
    world, a, b = pair
    monkeypatch.setattr(orderproof, "FIRST_MAPS_TRIED", 1)
    a_seq = a.upload(tmp_path, "courier")
    sid = stamp_of(a, a_seq)
    a.owner.set_listed(sid, False)
    a.app.state.maps.refresh(force=True)                  # a generation with no evidence for the upload
    a.owner.set_listed(sid, True)
    a.app.state.maps.refresh(force=True)                  # the first with evidence
    _x, files = anchor(world, a)
    b.upload(tmp_path, "courier")
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    places = mirror.Source(a.url, http=a.http)
    if hostile:
        dest = tmp_path / "hostile"
        tiles = {}
        for e in a.view().entries():
            if e["kind"] == "map.generation":
                tiles.setdefault((e["seq"] - 1) // 256, {})[str(e["seq"])] = {
                    "format": checkmap.FIRST_MAPS_FORMAT, "map_entry": e["seq"], "uploads": [a_seq + 1]}
        (dest / "first-maps").mkdir(parents=True)
        for t, docs in tiles.items():
            (dest / "first-maps" / f"{t}.json").write_text(json.dumps(docs))
        places = mirror.Source(str(dest), a.url, http=a.http)
    got = orderproof.order_exact(side(a, files, "Studio A", places=places), side(b, {}, "Studio B"),
                                 sha_of(tmp_path / "courier.bin"), sid)
    assert got["first"] == "a", got


@pytest.mark.parametrize("change", ["status", "exclusive"])
def test_an_audit_refuses_a_proof_made_while_the_stamp_was_not_active_or_exclusive(pair, tmp_path, monkeypatch,
                                                                                change):
    """After A's first map, A's stamp is held in a conflict, or stops claiming the content exclusively, and the map
    shows it (a suspended stamp leaves the map). A prover whose code reads it as before makes a proof. The audit
    reads A's stamp in the carried map itself."""
    w = world_of(pair, tmp_path)
    sha = sha_of(w.path)
    set_to = "status = 'conflict'" if change == "status" else "exclusive = 0"
    w.a.app.state.store.db.execute(f"UPDATE stamps SET {set_to} WHERE id = ?", (w.stamp,))
    w.a.app.state.maps.refresh(force=True)
    w.a.cosign()
    got = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"), sha, w.stamp)
    assert got["first"] is None and "listed, active and exclusive" in got["why"], got
    real = orderproof.holders

    def forged(s, sha256, *, record=False):   # the forger's code: A's stamp reads as it was
        held = real(s, sha256, record=record)
        st = held["stamps"].get(orderproof.canonical_subject(w.stamp))
        if st is not None:
            st.update(status="active", exclusive=True)
        return held
    with monkeypatch.context() as m:
        m.setattr(orderproof, "holders", forged)
        got = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"), sha, w.stamp,
                                     record=True)
    assert got["first"] == "a", got
    res = orderproof.check_proof(json.loads(json.dumps(got["proof"])), side(w.a, w.files, "Studio A"),
                                 side(w.b, {}, "Studio B"))
    assert res["ok"] is False and "listed, active and exclusive" in res["why"], res


@pytest.mark.parametrize("which", ["a", "b"])
def test_an_audit_refuses_two_records_naming_one_place_of_one_upload(pair, tmp_path, monkeypatch, which):
    """In the map a proof carries, two records name one place of one upload: at A, which of them is A's stamp is
    not known, and at B, one file would be counted twice. The audit refuses both, as opening them would."""
    w = world_of(pair, tmp_path)
    got = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"), sha_of(w.path), w.stamp,
                                 record=True)
    doc = json.loads(json.dumps(got["proof"]))
    real = orderproof._held_then
    target = w.a.url if which == "a" else w.b.url

    def twice(s, held, size, sha256):   # the map as read, with one record copied under a new handle
        got = real(s, held, size, sha256)
        if s.registry == target:
            h, rec = next(iter(got["files"].items()))
            got["files"][max(got["files"]) + 1] = dict(rec)
        return got
    monkeypatch.setattr(orderproof, "_held_then", twice)
    res = orderproof.check_proof(doc, side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"))
    want = "did not hold the file" if which == "a" else "two records at B name the same place"
    assert res["ok"] is False and want in res["why"], res


def test_an_audit_refuses_a_stamp_at_b_whose_first_upload_is_an_import(tmp_path, monkeypatch):
    """The owner registers at R0, moves the stamp to B, and adds the file there in an upload of B's own. B's map
    names that upload, but the stamp's first upload in B's log is the import, which dates nothing. A prover whose
    code takes the import as a date makes a proof. The audit refuses it, as the prover's own code does."""
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    world = World()
    r0 = Reg(tmp_path, "r0.test", world, monkeypatch, map_enabled=True, map_dir=str(tmp_path / "r0-maps"))
    a = Reg(tmp_path, "a.test", world, monkeypatch, map_enabled=True, map_dir=str(tmp_path / "a-maps"))
    peer = {"url": r0.url, "policy": r0.http.get("/v1/log/policy").text,
            "jwks": r0.http.get("/.well-known/grantstamp").json()["jwks"]}
    b = Reg(tmp_path, "b.test", world, monkeypatch, map_enabled=True, map_dir=str(tmp_path / "b-maps"),
            peers=json.dumps([peer]))
    other, path = tmp_path / "manual.bin", tmp_path / "courier.bin"
    other.write_bytes(b"manual" * 4096)
    path.write_bytes(b"courier" * 4096)
    key = generate_key()
    at_r0 = Client(r0.url, key, http=r0.http, solve_pow=True)
    oid = at_r0.create_owner("Starfall", "legal@starfall.example", None)["owner"]["id"]
    r0.beacons.refresh()
    sid = register_and_keep(at_r0, other, tmp_path / "bundles", title="Courier", policy={"preset": "standard"})
    r0.cosign()
    a_seq = a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)
    _x, files = anchor(world, a)
    item = portable.build_export(at_r0, oid, bundles=tmp_path / "bundles")["stamps"][0]
    at_b = Client(b.url, key, http=b.http, solve_pow=True)
    at_b.create_owner("Starfall", "legal@starfall.example", None)
    b.beacons.refresh()
    sid_b = at_b.import_stamp(r0.url, at_r0.move_ticket(oid, b.url, [sid])["ticket"], item)["stamp"]["id"]
    part = registration_bundle(fingerprint(path))["files"]   # the file, in B's own upload to the moved stamp
    b.beacons.refresh()
    at_b._request("POST", f"/v1/stamps/{sid_b}/files", {
        "files": part, "recipes": None,
        "claim": at_b._claim("files", stamp=sid_b, files=claims.files_digest(part), n=len(part),
                             sent=digest_json({"files": part, "recipes": None}))}, sign=True)
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    sha, stamp = sha_of(path), stamp_of(a, a_seq)
    held = orderproof.holders(side(b, {}, "Registry B"), sha)
    assert [u["moved"] for st in held["stamps"].values() for u in st["uploads"]] == [False]
    got = orderproof.order_exact(side(a, files, "Copier"), side(b, {}, "Registry B"), sha, stamp)
    assert got["first"] is None and "or an import" in got["why"], got
    with monkeypatch.context() as m:
        m.setattr(orderproof, "_first_upload_ok", lambda c, first: None)   # the forger's code
        got = orderproof.order_exact(side(a, files, "Copier"), side(b, {}, "Registry B"), sha, stamp, record=True)
    assert got["first"] == "a", got
    res = orderproof.check_proof(json.loads(json.dumps(got["proof"])), side(a, files, "Copier"),
                                 side(b, {}, "Registry B"))
    assert res["ok"] is False and "or an import" in res["why"], res


class _Held:
    """A log as an audit holds one, in memory: its checkpoint, and a tree that cannot give the hashes in `missing`,
    as when no place serves a tile as the tree has it."""

    def __init__(self, leaves, missing=()):
        self.mem = tlog.MemoryTree([tlog.leaf_hash(x) for x in leaves])
        self.checkpoint = note.Checkpoint("log.test", len(leaves), self.mem.at().root())
        self.missing = set(missing)

    @property
    def tree(self):
        def subtree(level, index):
            if (level, index) in self.missing:
                raise ValueError("no place serves tile tile/0/000 as its parent has it")
            return self.mem.subtree(level, index)
        return tlog.Tree(self.checkpoint.size, subtree)


def _shown(place, log, *, alone=False):
    return orderproof.Shown(place, log.checkpoint, None if alone else log)


def test_every_checkpoint_a_place_shows_must_be_the_start_of_the_log_an_audit_reads():
    """The audit reads the largest log a place shows, and each checkpoint any place shows, and the proof's, must
    be the start of it. Two at one size with other roots are two histories, tiles or not. A place whose tiles do not
    add up shows its checkpoint alone, which can still show another history. Where the largest log cannot be read
    back to a checkpoint, or a checkpoint is larger than any log that opens, a second history cannot be ruled
    out, and the audit stops."""
    honest = [b"entry %d" % i for i in range(40)]
    other = honest[:12] + [b"other %d" % i for i in range(20)]
    big, small, fork = _Held(honest), _Held(honest[:25]), _Held(other)
    policy = note.Policy()
    assert orderproof.one_history([_shown("m", small), _shown("r", big)], "", "https://b.test", policy) is big
    assert orderproof.one_history([_shown("m", small, alone=True), _shown("r", big)], "", "https://b.test",
                                  policy) is big
    with pytest.raises(orderproof.TwoHistories) as two:      # a smaller second history, its checkpoint alone
        orderproof.one_history([_shown("f", fork, alone=True), _shown("r", big)], "", "https://b.test", policy)
    assert two.value.registry == "https://b.test" and two.value.size == 32
    with pytest.raises(orderproof.TwoHistories):             # one listed before the largest, opened in full
        orderproof.one_history([_shown("f", fork), _shown("m", small), _shown("r", big)], "", "https://b.test", policy)
    same_size = _Held(honest[:31] + [b"other"] + honest[32:])
    for alone in (False, True):                              # one size, two roots: no tile needed to tell
        with pytest.raises(orderproof.TwoHistories):
            orderproof.one_history([_shown("r", big), _shown("f", same_size, alone=alone)], "", "https://b.test",
                                   policy)
    with pytest.raises(orderproof.TwoHistories):             # even where no log that opens is as large
        orderproof.one_history([_shown("m", small), _shown("r", big, alone=True), _shown("f", same_size, alone=True)],
                               "", "https://b.test", policy)
    blind = _Held(honest, missing={(0, 24)})                 # the largest cannot be read back to 25 entries
    with pytest.raises(orderproof.LogError, match="cannot be told"):
        orderproof.one_history([_shown("m", small), _shown("r", blind)], "", "https://b.test", policy)
    with pytest.raises(orderproof.LogError, match="cannot be told"):   # more than any log that opens shows
        orderproof.one_history([_shown("m", small), _shown("r", big, alone=True)], "", "https://b.test", policy)
    with pytest.raises(orderproof.LogError, match="no place"):
        orderproof.one_history([_shown("r", big, alone=True)], "", "https://b.test", policy)


def test_the_proofs_own_checkpoint_must_be_the_start_of_the_log_an_audit_reads():
    """A proof's checkpoint that is not the start of the largest log is a second history, even where every place
    agrees. One of more entries than any place shows is left to check_proof, which says to read the log fresher."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    signer = note.Signer("log.test", note.SIG_ED25519, Ed25519PrivateKey.generate())
    policy = note.Policy.parse(f"log {signer.verifier.vkey}\nquorum none\n")
    honest = [b"entry %d" % i for i in range(40)]
    big = _Held(honest)
    forked = _Held(honest[:9] + [b"other"] + honest[10:20])
    shown = [_shown("m", _Held(honest[:30])), _shown("r", big)]
    assert orderproof.one_history(shown, note.sign_note(_Held(honest[:20]).checkpoint.text, signer),
                                  "https://b.test", policy) is big
    with pytest.raises(orderproof.TwoHistories) as two:
        orderproof.one_history(shown, note.sign_note(forked.checkpoint.text, signer), "https://b.test", policy)
    assert two.value.size == 20
    ahead = _Held(honest + [b"more"])
    assert orderproof.one_history(shown, note.sign_note(ahead.checkpoint.text, signer), "https://b.test",
                                  policy) is big
    other = _Held(honest[:35] + [b"other %d" % i for i in range(5)])   # 40 entries, as a place shows alone
    with pytest.raises(orderproof.TwoHistories) as two:    # one size, two roots, though no log that opens is as large
        orderproof.one_history([_shown("m", _Held(honest[:30])), _shown("r", big, alone=True)],
                               note.sign_note(other.checkpoint.text, signer), "https://b.test", policy)
    assert two.value.size == 40
    forged = note.Checkpoint("log.test", 20, bytes(32)).text   # no signature: it shows nothing
    assert orderproof.one_history(shown, forged, "https://b.test", policy) is big


def test_a_log_read_for_a_proof_gives_the_entries_an_opened_log_gives(pair, tmp_path):
    """A proof reads each entry once, and only the entries it reads are parsed. It gives the same entries in the
    same order as the log it was opened from, at every bundle's edge, and no entry outside the log."""
    w = world_of(pair, tmp_path)
    for i in range(600):
        w.b.app.state.store.log_append("owner.updated", "own_other", {"note": i})
    w.b.cosign()
    opened = w.b.view()
    size = opened.checkpoint.size
    ref = [e["seq"] for e in opened.entries()]
    assert ref == list(range(1, size + 1))
    once = orderproof.OnceLog.of(w.b.view())
    for after in (0, 1, 255, 256, 257, 511, 512, size - 1, size, size + 5):
        assert [e["seq"] for e in once.entries(after)] == [x for x in ref if x > after], after
    for before in (1, 2, 256, 257, 258, 513, size, size + 1, size + 7):
        assert [e["seq"] for e in once.back(before)] == [x for x in reversed(ref) if x < before], before
    assert list(once.entries()) == list(opened.entries())
    for seq in (0, -1, size + 1, size + 300):
        with pytest.raises(mirror.LogError):
            once.entry(seq)


def test_an_entry_reads_only_as_the_protocol_writes_one():
    assert mirror.read_entry(b'{"seq": 5, "kind": "x"}', 5) == {"seq": 5, "kind": "x"}
    for raw in (b"[5]", b'"5"', b'{"seq": 5, "x": 1.5}', b"{", b'{"x": "\\ud800"}'):
        with pytest.raises(mirror.LogError):
            mirror.read_entry(raw, 5)


@pytest.mark.parametrize("page", ["too long", "float", "deep"])
def test_a_beacons_page_from_the_registry_is_read_as_a_page_can_be(tmp_path, page, monkeypatch):
    """A beacon no place has copied is read from the registry's route. A page longer than a page can be, or one
    that does not read as the protocol writes it, gives nothing, and raises nothing."""
    payload = {"headers": ["00" * 80]}
    body = {"too long": json.dumps({"beacons": [{"seq": 5, "payload": payload}], "pad": "a" * 4_000}),
            "float": json.dumps({"beacons": [{"seq": 5, "payload": {**payload, "x": 1.5}}]}),
            "deep": DEEP}[page]
    http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=body.encode())))
    s = orderproof.Side(registry="https://b.test", opened=None, places=mirror.Source(str(tmp_path)),
                        anchors=lambda n, lim: b"", outside=frozenset({"W"}), operator="B", http=http, vetted=True)
    monkeypatch.setattr(orderproof, "BEACON_LIMIT", 40)   # a page of 50 beacons: 2,000 bytes
    e = {"seq": 5, "kind": "bitcoin.beacon", "digest": digest_json(payload)}
    assert s.payload(e) is None
    if page == "too long":
        monkeypatch.setattr(orderproof, "BEACON_LIMIT", 1 << 20)
        fresh = orderproof.Side(registry="https://b.test", opened=None, places=mirror.Source(str(tmp_path)),
                                anchors=lambda n, lim: b"", outside=frozenset({"W"}), operator="B", http=http,
                                vetted=True)
        assert fresh.payload(e) == payload   # the same page, within what a page can be


def test_an_audit_refuses_a_map_followed_by_a_new_token_key_before_the_checkpoint():
    """A new token key logged after the proof's map and before its checkpoint: checks then asked the token service
    under the new key, so they read no map until the next was built. The prover refuses that, and so does the
    audit."""
    entries = [{"seq": 5, "kind": "map.generation"}, {"seq": 6, "kind": "token.key"}, {"seq": 7, "kind": "stamp.files"}]
    opened = types.SimpleNamespace(checkpoint=types.SimpleNamespace(size=7),
                                   back=lambda n: iter([e for e in reversed(entries) if e["seq"] < n]),
                                   entries=lambda after=0: iter([e for e in entries if e["seq"] > after]))
    s = types.SimpleNamespace(registry="https://a.test", opened=opened)
    with pytest.raises(orderproof.ProofError, match="new token key"):
        orderproof._held_then(s, {"map_entry": 5}, 7, "ab" * 32)
    with pytest.raises(orderproof.ProofError, match="not the newest"):
        orderproof._held_then(s, {"map_entry": 4}, 7, "ab" * 32)


def test_an_audit_refuses_evidence_that_names_two_stamps_alike(pair, tmp_path, monkeypatch):
    """Two stamps at B hold the file. A map that names them alike is one a check refuses, and so is evidence of it."""
    w = world_of(pair, tmp_path)
    w.b.beacons.refresh()
    again = w.b.owner.register(fingerprint(w.path), title="Again", policy=POLICY)["stamp"]["id"]
    w.b.app.state.maps.refresh(force=True)
    w.b.cosign()
    got = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"), sha_of(w.path), w.stamp,
                                 record=True)
    assert got["first"] == "a" and len(got["b"]) == 2, got
    doc = json.loads(json.dumps(got["proof"]))
    first_b = stamp_of(w.b, w.b_seq)
    real = checkmap.sealmap.decode_stamp_record
    monkeypatch.setattr(checkmap.sealmap, "decode_stamp_record",
                        lambda raw, *fmt: {**real(raw, *fmt), "name": first_b} if real(raw, *fmt).get("name") == again
                        else real(raw, *fmt))
    res = orderproof.check_proof(doc, side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"))
    assert res["ok"] is False and "two stamps alike" in res["why"], res


def test_a_bad_tile_at_the_first_place_is_passed_over_for_the_next(pair, tmp_path):
    """B's map is large enough for whole tiles, which a lookup reads as it needs them. A mirror listed first serves
    each of them with a bit changed. The proof reads them from the next place, as it reads bundles."""
    w = world_of(pair, tmp_path)
    sha = sha_of(w.path)
    big = tmp_path / "big.txt"
    big.write_text("\n".join(f"courier_symbol_{i:05d}_{(i * 7919) % 100003:06d} = route({i})" for i in range(3000)))
    w.b.beacons.refresh()
    w.b.owner.register(fingerprint(big), title="Routes", policy=POLICY)
    w.b.app.state.maps.refresh(force=True)
    w.b.cosign()
    view = checkmap.open_map(w.b.view(), mirror.Source(w.b.url, http=w.b.http))
    assert view.notice["map"]["size"] > 2 * tlog.TILE_WIDTH, view.notice["map"]["size"]
    dest = tmp_path / "mirror-b"
    checkmap.copy_generation(view, dest)
    whole = [p for p in (dest / "map" / str(view.generation) / "tile" / "0").iterdir() if p.is_file()]
    assert whole
    for p in whole:
        raw = bytearray(p.read_bytes())
        raw[0] ^= 1
        p.write_bytes(bytes(raw))
    b2 = side(w.b, {}, "Studio B", places=mirror.Source(str(dest), w.b.url, http=w.b.http))
    assert orderproof.order_exact(side(w.a, w.files, "Studio A"), b2, sha, w.stamp)["first"] == "a"
    alone = side(w.b, {}, "Studio B", places=mirror.Source(str(dest), http=w.b.http))
    assert orderproof.order_exact(side(w.a, w.files, "Studio A"), alone, sha, w.stamp)["first"] is None


@pytest.mark.parametrize("kind", ["uploads not a list", "nested too deep"])
def test_a_first_map_document_that_does_not_read_is_passed_over(pair, tmp_path, kind):
    """A place listed first serves first-map documents whose uploads are not a list, or a file nested too deeply
    to read. Each is a wrong copy, passed over for the registry's."""
    w = world_of(pair, tmp_path)
    dest = tmp_path / "hostile"
    tiles = {}
    for e in w.a.view().entries():
        if e["kind"] == "map.generation":
            tiles.setdefault((e["seq"] - 1) // 256, {})[str(e["seq"])] = {
                "format": checkmap.FIRST_MAPS_FORMAT, "map_entry": e["seq"], "uploads": None}
    (dest / "first-maps").mkdir(parents=True)
    for t, docs in tiles.items():
        (dest / "first-maps" / f"{t}.json").write_text(json.dumps(docs) if kind == "uploads not a list" else "[" * 100_000)
    places = mirror.Source(str(dest), w.a.url, http=w.a.http)
    got = orderproof.order_exact(side(w.a, w.files, "Studio A", places=places), side(w.b, {}, "Studio B"),
                                 sha_of(w.path), w.stamp)
    assert got["first"] == "a", got


def test_a_place_that_served_a_wrong_bundle_is_read_no_more_for_that_map(pair, tmp_path, monkeypatch):
    """A mirror listed first serves every bundle of B's map with a bit changed. After the first, it is not asked
    for the others, so it cannot make the proof read junk for each bundle."""
    w = world_of(pair, tmp_path)
    big = tmp_path / "big.txt"
    big.write_text("\n".join(f"courier_symbol_{i:05d}_{(i * 7919) % 100003:06d} = route({i})" for i in range(3000)))
    w.b.beacons.refresh()
    w.b.owner.register(fingerprint(big), title="Routes", policy=POLICY)
    w.b.app.state.maps.refresh(force=True)
    w.b.cosign()
    view = checkmap.open_map(w.b.view(), mirror.Source(w.b.url, http=w.b.http))
    dest = tmp_path / "mirror-b"
    checkmap.copy_generation(view, dest)
    bundles = [p for p in (dest / "map" / str(view.generation) / "tile" / "entries").rglob("*") if p.is_file()]
    assert len(bundles) > 2
    for p in bundles:
        raw = bytearray(p.read_bytes())
        raw[-1] ^= 1
        p.write_bytes(bytes(raw))
    asked, real = [], mirror.Source._one

    def one(self, base, path, limit=None):
        if base == str(dest) and "/tile/entries/" in path:
            asked.append(path)
        return real(self, base, path, limit)
    monkeypatch.setattr(mirror.Source, "_one", one)
    b2 = side(w.b, {}, "Studio B", places=mirror.Source(str(dest), w.b.url, http=w.b.http))
    assert orderproof.order_exact(side(w.a, w.files, "Studio A"), b2, sha_of(w.path), w.stamp)["first"] == "a"
    assert len(asked) == 1, asked


DEEP = '{"x":' * 2_000 + "1" + "}" * 2_000   # as text: newer parsers read it, older ones give up, and either way
# a digest's walk could not
FLOAT = '{"x": 1.5}'                          # parses, but no digest takes it
SURROGATE = '{"x": "\\ud800"}'               # parses to text that is not Unicode: no digest takes it either


def test_json_from_a_place_reads_only_as_the_protocol_writes_it():
    """What a place serves reads only if every digest can take it: whole numbers, Unicode text, no NaN or
    Infinity, and nesting no deeper than a document of the protocol goes. Anything else is a ValueError, as JSON
    that does not parse is, so the place is passed over."""
    from grantstamp.util import MAX_JSON_DEPTH, digest_json, loads
    good = {"seq": 7, "kind": "map.generation", "names": ["\u00e9t\u00e9", "\U0001f600"], "x": None, "ok": True,
            "deep": [[[[{"y": -12}]]]]}
    assert loads(json.dumps(good)) == good and digest_json(loads(json.dumps(good).encode()))
    assert loads("[" * MAX_JSON_DEPTH + "]" * MAX_JSON_DEPTH) is not None
    for bad in (DEEP, "[" * (MAX_JSON_DEPTH + 1) + "]" * (MAX_JSON_DEPTH + 1), FLOAT, '{"x": 1e3}', '[NaN]',
                '{"x": Infinity}', '[-Infinity]', SURROGATE, '{"\\udc00": 1}', '["a", ["\\ud83d"]]', "not json",
                b"\xff\xfe"):
        with pytest.raises(ValueError):
            loads(bad)


@pytest.mark.parametrize("where,bad", [("a first-map notice", DEEP), ("a payload", DEEP), ("a map notice", DEEP),
                                       ("a first-map notice", FLOAT), ("a payload", FLOAT),
                                       ("a first-map notice", SURROGATE), ("a payload", SURROGATE)])
def test_json_no_digest_takes_at_the_first_place_is_passed_over(pair, tmp_path, where, bad):
    """JSON nested deeper than any document of the protocol, or holding a number or text no digest takes, at a
    place listed first, is a wrong copy like any other: passed over for the registry's, not a reason the proof
    fails. A payload holds it for every beacon and every commitment of B."""
    DEEP = bad   # noqa: N806  (each kind of bad copy, where the deep one went)
    w = world_of(pair, tmp_path)
    dest = tmp_path / "hostile"
    a_places, b_places = None, None
    if where == "a first-map notice":
        tiles = {}
        for e in w.a.view().entries():
            if e["kind"] == "map.generation":
                tiles.setdefault((e["seq"] - 1) // 256, []).append(
                    f'"{e["seq"]}": {{"format": "{checkmap.FIRST_MAPS_FORMAT}", "map_entry": {e["seq"]}, '
                    f'"uploads": [], "notice": {DEEP}}}')
        (dest / "first-maps").mkdir(parents=True)
        for t, docs in tiles.items():
            (dest / "first-maps" / f"{t}.json").write_text("{" + ", ".join(docs) + "}")
        a_places = mirror.Source(str(dest), w.a.url, http=w.a.http)
    elif where == "a payload":
        (dest / "payloads").mkdir(parents=True)
        size = w.b.view().checkpoint.size
        for t in range((size + 255) // 256):
            (dest / "payloads" / f"{t}.json").write_text(
                "{" + ", ".join(f'"{n}": {DEEP}' for n in range(t * 256 + 1, min(size, t * 256 + 256) + 1)) + "}")
        b_places = mirror.Source(str(dest), w.b.url, http=w.b.http)
    else:
        gen = json.loads(w.b.http.get("/map/latest.json").text)["generation"]
        (dest / "map" / str(gen)).mkdir(parents=True)
        (dest / "map" / "latest.json").write_text(json.dumps({"generation": gen}))
        (dest / "map" / str(gen) / "notice.json").write_text(DEEP)
        b_places = mirror.Source(str(dest), w.b.url, http=w.b.http)
    got = orderproof.order_exact(side(w.a, w.files, "Studio A", places=a_places),
                                 side(w.b, {}, "Studio B", places=b_places), sha_of(w.path), w.stamp)
    assert got["first"] == "a", got


def test_an_audit_refuses_a_record_at_b_naming_an_upload_after_its_map(pair, tmp_path, monkeypatch):
    """A map names only uploads logged before it. A record at B that names a later one would make the audit read
    B's log past the proof's checkpoint, where only B's own witness may have cosigned it. The audit refuses it."""
    w = world_of(pair, tmp_path)
    got = orderproof.order_exact(side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"), sha_of(w.path), w.stamp,
                                 record=True)
    doc = json.loads(json.dumps(got["proof"]))
    real = orderproof._held_then

    def later(s, held, size, sha256):   # the map as read, with its record naming an entry after the map
        got = real(s, held, size, sha256)
        if s.registry == w.b.url:
            for rec in got["files"].values():
                rec["upload"] = {**rec["upload"], "entry": int(held["map_entry"]) + 1}
        return got
    monkeypatch.setattr(orderproof, "_held_then", later)
    res = orderproof.check_proof(doc, side(w.a, w.files, "Studio A"), side(w.b, {}, "Studio B"))
    assert res["ok"] is False and "after the map that holds it" in res["why"], res
