# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""An exact copy counts only where it says something about who owns a file. Before 0.6.6 an empty file, or a
licence text that many projects carry, matched any stamp that held the same file, and every check of a folder
that held it was told to stop."""

import hashlib
import secrets

import pytest
from fastapi.testclient import TestClient

from conftest import FakeVerifier, make_client
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import fingerprint
from grantstamp.fingerprint.bundle import Options, is_boilerplate

try:
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.matching import MIN_EXACT_BYTES
except ImportError:  # pragma: no cover
    create_app = None

pytestmark = pytest.mark.skipif(create_app is None, reason="grantstamp-server not installed")
POLICY = {"preset": "standard"}
EMPTY = hashlib.sha256(b"").hexdigest()


@pytest.fixture()
def reg(tmp_path):
    app = create_app(Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True,
                              require_identity=False), verifier=FakeVerifier())
    r = {"app": app, "http": TestClient(app), "owners": []}
    for i in range(3):
        c = make_client(r, generate_key())
        r["owners"].append({"client": c, "id": c.create_owner(f"Owner {i}", f"o{i}@example.org", None)["owner"]["id"]})
    return r


def _file(sha=None, size=4096, **extra):
    return {"path": "a", "size": size, "kind": "text", "sha256": sha or secrets.token_hex(32), **extra}


def register(reg, files, who=0, exclusive=True):
    return reg["owners"][who]["client"].register({"files": files}, title=f"Build {who}", policy=POLICY,
                                                 exclusive=exclusive)["stamp"]


def verdict(reg, files):
    return make_client(reg).check({"files": files}, use="port")["verdict"]


def test_a_small_file_is_never_an_exact_copy(reg):
    big = hashlib.sha256(b"a file of its own").hexdigest()
    register(reg, [_file(EMPTY, size=0), _file(big)])
    assert verdict(reg, [_file(EMPTY, size=0)])["band"] == "none"                 # an empty file says nothing
    assert verdict(reg, [_file(EMPTY, size=MIN_EXACT_BYTES - 1)])["band"] == "none"
    assert verdict(reg, [_file(big)])["band"] == "exact"                          # a file of its own still does
    small = hashlib.sha256(b"a stub").hexdigest()
    register(reg, [_file(small, size=50_000)], who=1)                             # a stamp's word on size is not enough
    assert verdict(reg, [_file(small, size=6)])["band"] == "none"


def test_a_small_file_no_longer_blocks_another_owners_exclusive_stamp(reg):
    register(reg, [_file(EMPTY, size=0), _file()])
    assert register(reg, [_file(EMPTY, size=0), _file()], who=1)["id"]         # was refused as a conflict


def test_a_file_many_owners_hold_counts_for_the_first_two_and_no_later_one(reg):
    """0.7.2: before, a third holder made a file count for none of them, so three accounts could erase anyone's
    match. Now it counts for the first two owners to hold it here, and later holders take nothing away."""
    shared = hashlib.sha256(b"a runtime every build ships").hexdigest()
    first = register(reg, [_file(shared)], who=0, exclusive=False)["id"]
    second = register(reg, [_file(shared)], who=1, exclusive=False)["id"]
    got = make_client(reg).check({"files": [_file(shared)]}, use="port")
    assert sorted(m["band"] for m in got["matches"]) == ["exact", "exact"]        # two co-owners: both
    third = register(reg, [_file(shared)], who=2, exclusive=False)["id"]
    got = make_client(reg).check({"files": [_file(shared)]}, use="port")
    assert {m["stamp"]["id"] for m in got["matches"]} == {first, second} and third not in str(got["matches"])


def test_only_live_stamps_hold_a_feature(reg):
    shared = ["%016x" % secrets.randbits(64) for _ in range(30)]
    sids = [register(reg, [_file(strings={"s": 0, "n": 30, "h": sorted(shared)})], who=i, exclusive=False)["id"]
            for i in range(3)]
    probe = [_file(strings={"s": 0, "n": 30, "h": sorted(shared)})]
    got = make_client(reg).check({"files": probe}, use="port")
    assert {m["stamp"]["id"] for m in got["matches"]} == set(sids[:2])           # the first two owners
    from grantstamp_server import admin
    store = reg["app"].state.store
    for sid in sids[:2]:
        admin.set_stamp_status(store, sid, "suspended")
    got = make_client(reg).check({"files": probe}, use="port")                     # suspended stamps hold nothing,
    assert [m["stamp"]["id"] for m in got["matches"]] == [sids[2]]                 # so the third is now first


def test_a_folder_leaves_out_what_many_projects_carry_word_for_word(tmp_path):
    root = tmp_path / "project"
    (root / "pkg").mkdir(parents=True)
    (root / "LICENSE").write_text("Apache License\nVersion 2.0, January 2004\n" * 40)
    (root / "COPYING.LESSER").write_text("GNU LESSER GENERAL PUBLIC LICENSE\n" * 40)
    (root / ".gitignore").write_text("__pycache__/\n*.pyc\n" * 60)
    (root / "pkg" / "py.typed").write_text("")
    (root / "pkg" / "core.py").write_text("\n".join(f"def f{i}(x): return x * {i}" for i in range(100)))
    b = fingerprint(root)
    assert [e["path"] for e in b["files"]] == ["pkg/core.py"] and b["stats"]["excluded"] == 4
    assert len(fingerprint(root, Options(boilerplate=False))["files"]) == 5      # when asked, all of it
    assert len(fingerprint(root / "LICENSE")["files"]) == 1                      # a file checked on its own
    assert is_boilerplate("a.zip!/LICENSE.txt") and is_boilerplate("docs/CODE_OF_CONDUCT.md")
    assert not is_boilerplate("src/license_check.py") and not is_boilerplate("EULA.txt")
    # code of those names is a project's own (0.7.9)
    assert not any(map(is_boilerplate, ("src/license.py", "License.cs", "scripts/license.mts", "copying.c")))
    assert is_boilerplate("license.md") and is_boilerplate("LICENSE-MIT") and is_boilerplate("COPYING.LESSER")


def test_a_feature_listed_many_times_counts_once(reg):
    from grantstamp.util import hex_to_u64, u64_to_i64
    one = "%016x" % secrets.randbits(64)
    sid = register(reg, [_file(strings={"s": 0, "n": 20, "h": [one] * 20})])["id"]
    store = reg["app"].state.store
    fid = store.db.one("SELECT id FROM files WHERE stamp_id = ?", (sid,))["id"]
    assert store.db.one("SELECT COUNT(*) AS n FROM feats WHERE file_id = ?", (fid,))["n"] == 1   # kept once
    assert verdict(reg, [_file(strings={"s": 0, "n": 1, "h": [one]})])["band"] == "none"   # was high: 20 hits
    store.db.executemany("INSERT INTO feats (layer, h, file_id) VALUES (2, ?, ?)",   # as a registry before kept it
                         [(u64_to_i64(hex_to_u64(one)), fid)] * 19)
    assert verdict(reg, [_file(strings={"s": 0, "n": 1, "h": [one]})])["band"] == "none"   # and counted once


def test_a_late_claim_cannot_borrow_weight_by_repeating_features(reg):
    chunks = sorted("%016x" % secrets.randbits(64) for _ in range(40))
    victim = register(reg, [_file(chunks={"s": 0, "n": 40, "h": chunks})], who=0)
    register(reg, [_file(chunks={"s": 0, "n": 4, "h": [chunks[0]] * 4})], who=1)     # one chunk, four times
    got = make_client(reg).check({"files": [_file(chunks={"s": 0, "n": 40, "h": chunks})]}, use="port")
    assert [m["stamp"]["id"] for m in got["matches"] if m["band"] in ("medium", "high", "exact")] == [victim["id"]]


def test_an_upload_with_a_bad_rate_size_or_hash_is_refused(reg):
    from grantstamp.client import RegistryError
    one = ["%016x" % 1]
    for bad in ({"strings": {"s": 64, "n": 1, "h": one}}, {"strings": {"s": -1, "n": 1, "h": one}},
                {"chunks": {"s": 0, "n": 1, "h": ["not hex at all!"]}}, {"sha256": "zz" * 32}, {"size": -5},
                {"winnow": {"s": True, "n": 1, "h": one}}):
        with pytest.raises(RegistryError) as e:
            register(reg, [_file(**bad)])
        assert e.value.status == 400, bad
