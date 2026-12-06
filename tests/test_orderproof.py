# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Order proofs for exact copies (0.7, docs/design/0.7-order-proofs.md). Registries follow one Bitcoin chain in
memory. A's owner registers a file, A's map holds it, an outside witness cosigns, and the checkpoint is anchored
in a block. Later, after a beacon on a later block, B's owner registers the same file at B. Who holds the file at
each registry, and what opens, the proof works out from each registry's own log, map and token service."""

import base64
import dataclasses
import json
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
        "B's bundle changed": {**doc, "b": {**pb, "held": {**pb["held"], "bundle": tlog.encode_bundle(
            tlog.decode_bundle(bytes.fromhex(pb["held"]["bundle"]))[::-1]).hex()}}},
    }
    for why, d in bad.items():
        res = check(d)
        assert res["ok"] is False and res["why"], (why, res)
    assert check(doc, a=side(w.b, {}, "Studio B"), b=side(w.a, w.files, "Studio A"))["ok"] is False   # swapped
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
