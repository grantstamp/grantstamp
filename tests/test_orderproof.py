# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Order proofs for exact copies (0.7, docs/design/0.7-order-proofs.md). Two registries follow one Bitcoin chain
in memory. A's owner registers a file, A's map holds it, an outside witness cosigns, and the checkpoint is
anchored in a block. Later, after a beacon on a later block, B's owner registers the same file at B."""

import pytest

from grantstamp import mirror, orderproof
from grantstamp.fingerprint import fingerprint
from test_order import World, Reg, anchor_files, with_proof

try:
    from grantstamp_server.nodecheck import check as node_check
except ImportError:  # pragma: no cover
    node_check = None

pytestmark = pytest.mark.skipif(node_check is None, reason="grantstamp-server not installed")


@pytest.fixture()
def pair(tmp_path, monkeypatch):
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    world = World()
    regs = [Reg(tmp_path, host, world, monkeypatch, map_enabled=True, map_dir=str(tmp_path / f"{host}-maps"))
            for host in ("a.test", "b.test")]
    return world, *regs


def side(reg, files, operator):
    src = mirror.Source(reg.url, http=reg.http)
    return orderproof.Side(registry=reg.url, opened=reg.view(), places=src, anchors=lambda name, limit: files[name],
                           outside=frozenset({"W"}), operator=operator, http=reg.http)


def opening(reg, path):
    """What a check of the file through the registry's hosts opened for its exact hash."""
    got = node_check(fingerprint(path), "port", registry=reg.url, log=mirror.Source(reg.url + "/log", http=reg.http),
                     hosts=mirror.Source(reg.url, http=reg.http), policy=reg.policy, http=reg.http,
                     use_last_seen=False, openings=mirror.Source(reg.url, http=reg.http))
    files = [f for f in got["openings"]["files"].values()
             if any(leaf["layer"] == "file" for leaf in f["leaves"])]
    assert len(files) == 1, got["openings"]
    return files[0]


def world_of(pair, tmp_path):
    world, a, b = pair
    path = tmp_path / "courier.bin"
    a_seq = a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)                  # A's first map holds it
    text = a.cosign()
    cp, digest, files = anchor_files(text)
    x = world.grow(1, root=digest)[0]                     # the block that confirms A's anchor
    world.grow(2)
    files = with_proof(files, cp, digest, world.miner.height(x.hash))
    b_seq = b.upload(tmp_path, "courier")                 # the same bytes, after a beacon on a later block
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    stamp = next(e["subject"] for e in a.owner.log() if e["kind"] == "stamp.registered" and e["seq"] == a_seq)
    return world, a, b, path, files, stamp, b_seq, x


def test_a_claim_found_in_an_anchored_map_comes_before_a_later_upload_elsewhere(pair, tmp_path):
    world, a, b, path, files, stamp, b_seq, x = world_of(pair, tmp_path)
    sha = fingerprint(path)["files"][0]["sha256"]
    a_open, b_open = opening(a, path), opening(b, path)
    got = orderproof.order_exact(side(a, files, "Studio A"), a_open, side(b, {}, "Studio B"), b_open, sha, stamp)
    assert got["first"] == "a", got
    assert got["anchor"]["block"] == x.hash[::-1].hex() and got["upload"] == b_seq
    assert got["map_entry"] > a_open["entry"]

    # the other way round there is no proof: B's first map came after A's anchor
    back = orderproof.order_exact(side(b, {}, "Studio B"), b_open, side(a, files, "Studio A"), a_open, sha,
                                  b_open["stamp"])
    assert back["first"] is None

    # one operator's two registries are never ordered against each other
    same = orderproof.order_exact(side(a, files, "Studio"), a_open, side(b, {}, "Studio"), b_open, sha, stamp)
    assert same["first"] is None and "one operator" in same["why"]

    # without an outside witness on B's side, B's log could be another history
    inside = orderproof.order_exact(side(a, files, "Studio A"), a_open,
                                    orderproof.Side(registry=b.url, opened=b.view(), places=mirror.Source(b.url, http=b.http),
                                                    anchors=lambda n, lim: b"", outside=frozenset({"X"}),
                                                    operator="Studio B", http=b.http), b_open, sha, stamp)
    assert inside["first"] is None and "witness" in inside["why"]

    # a near copy: B's upload holds other leaves, not the file's exact hash
    near = {**b_open, "leaves": [leaf for leaf in b_open["leaves"] if leaf["layer"] != "file"]}
    got = orderproof.order_exact(side(a, files, "Studio A"), a_open, side(b, {}, "Studio B"), near, sha, stamp)
    assert got["first"] is None and "exact hash" in got["why"]

    # a stamp id that is not A's listed stamp
    assert orderproof.order_exact(side(a, files, "Studio A"), a_open, side(b, {}, "Studio B"), b_open, sha,
                                  "stamp_0000000000000000")["first"] is None


def test_an_anchor_of_a_checkpoint_where_a_later_map_was_newest_does_not_count(pair, tmp_path):
    """The proof's anchor must be of a checkpoint in which A's first map is the newest: a map that a later one
    replaced before any checkpoint named it may never have been served."""
    world, a, b = pair
    path = tmp_path / "courier.bin"
    a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)                  # the first map, holding the claim
    a.upload(tmp_path, "sequel")
    a.app.state.maps.refresh(force=True)                  # replaced at once, before any cosigned checkpoint
    text = a.cosign()
    cp, digest, files = anchor_files(text)
    x = world.grow(1, root=digest)[0]
    world.grow(2)
    files = with_proof(files, cp, digest, world.miner.height(x.hash))
    b.upload(tmp_path, "courier")
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    stamp = next(e["subject"] for e in a.owner.log() if e["kind"] == "stamp.registered")
    sha = fingerprint(path)["files"][0]["sha256"]
    got = orderproof.order_exact(side(a, files, "Studio A"), opening(a, path), side(b, {}, "Studio B"),
                                 opening(b, path), sha, stamp)
    assert got["first"] is None and "anchor" in got["why"]


def test_a_later_upload_whose_commitment_came_later_has_no_known_date(pair, tmp_path):
    """B dates only from an upload that logged its commitment in the next entry. One logged later, such as for an
    upload from before 0.7, could make B look later than it was."""
    world, a, b, path, files, stamp, b_seq, x = world_of(pair, tmp_path)
    store = b.app.state.store
    store.db.execute("UPDATE upload_commits SET entry = NULL")
    assert store.commit_old_uploads()                     # its commitment again, in a later entry
    b.app.state.maps.refresh(force=True)
    b.cosign()
    sha = fingerprint(path)["files"][0]["sha256"]
    b_open = opening(b, path)
    assert b_open["entry"] > b_open["upload"] + 1
    got = orderproof.order_exact(side(a, files, "Studio A"), opening(a, path), side(b, {}, "Studio B"), b_open, sha,
                                 stamp)
    assert got["first"] is None and "next entry" in got["why"]
