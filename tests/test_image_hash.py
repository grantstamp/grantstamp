# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""An image hash of a flat image says nothing (0.7.7). Any two hashes with at most 5 bits set, or any two with at
most 5 clear, differ in at most 10 bits, so they would always match. They count for nothing in checks, at registration and in a
check through maps, and an exact copy still matches by its bytes."""

import pytest

from conftest import make_client
from grantstamp.crypto import generate_key

try:
    from grantstamp_server import matching, nodecheck
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed (pip install -e ./server)", allow_module_level=True)

SHAPED = "a5c3f00f3c5a96e1"   # 32 bits set, as a picture's hash has


def _image(sha: str, dhash: str, size: int = 4000) -> dict:
    return {"path": "a.png", "kind": "image", "size": size, "sha256": sha, "dhash": dhash}


def _flip(h: str, *bits: int) -> str:
    v = int(h, 16)
    for b in bits:
        v ^= 1 << b
    return f"{v:016x}"


def test_flat_hashes_are_the_ones_any_two_of_which_match():
    flat = [0, 1, 0b11111, (1 << 64) - 1, ((1 << 64) - 1) ^ 0b11111]
    shaped = [0b111111, ((1 << 64) - 1) ^ 0b111111, int(SHAPED, 16)]
    for v in flat:
        assert not matching.informative(f"{v:016x}")
    for v in shaped:
        assert matching.informative(f"{v:016x}")
    # two hashes of at most 5 bits set are never more than 10 bits apart: the medium band
    assert bin(0b11111 ^ (0b11111 << 59)).count("1") == 2 * matching.DHASH_FLAT


def test_a_flat_image_matches_only_by_its_bytes(registry, owner):
    c = owner["client"]
    stamp = c.register({"files": [_image("11" * 32, "0000000000000000"), _image("22" * 32, SHAPED)]},
                       title="pictures", version="1")["stamp"]["id"]
    anon = make_client(registry, generate_key())

    def band(files):
        res = anon.check({"files": files}, use="analyze", sign=False)
        return [m["band"] for m in res.get("matches", []) if m["stamp"]["id"] == stamp]

    assert band([_image("33" * 32, "0000000000000001")]) == []          # another flat image: nothing
    assert band([_image("33" * 32, _flip(SHAPED, 3, 40))]) == ["high"]  # the picture, re-encoded: still found
    assert band([_image("11" * 32, "0000000000000000")]) == ["exact"]   # the flat image's own bytes: found


def test_a_flat_image_refuses_no_registration(registry, owner):
    owner["client"].register({"files": [_image("11" * 32, "0000000000000000")]}, title="first", version="1")
    other = make_client(registry, generate_key())
    other.create_owner("Someone else", "x@other.example", "https://other.example")
    res = other.register({"files": [_image("44" * 32, "8000000000000000")]}, title="second", version="1")
    assert res["stamp"]["id"]


def test_a_check_through_maps_sends_no_flat_image_hash():
    sent, idx = nodecheck.residual({"files": [_image("11" * 32, "0000000000000000"), _image("22" * 32, SHAPED),
                                              {"sha256": "33" * 32, "size": 9, "dhash": "not hex"}]})
    assert idx == [1]
    assert [f["dhash"] for f in sent["files"]] == [SHAPED]


def test_a_flat_image_stores_no_bands(registry, owner):
    """Its bands would make every flat image a candidate of any check with a blank band, to be dropped there. Bands
    a registry stored before are deleted once, when it starts (0.7.7 review)."""
    from grantstamp_server.store import LAYER_IDS

    store = registry["app"].state.store
    owner["client"].register({"files": [_image("11" * 32, "0000000000000000"), _image("22" * 32, SHAPED)]},
                             title="pictures", version="1")
    bands = {r["sha256"]: r["n"] for r in store.db.query(
        "SELECT f.sha256, COUNT(t.h) AS n FROM files f LEFT JOIN feats t ON t.file_id = f.id AND t.layer = ? "
        "GROUP BY f.sha256", (LAYER_IDS["dhash"],))}
    assert bands == {"11" * 32: 0, "22" * 32: 4}
    flat = store.db.one("SELECT id FROM files WHERE sha256 = ?", ("11" * 32,))["id"]
    store.db.executemany("INSERT INTO feats (layer, h, file_id) VALUES (?, ?, ?)",   # as a registry before kept them
                         [(LAYER_IDS["dhash"], b, flat) for b in range(4)])
    store.db.execute("DELETE FROM meta WHERE k = 'flat_image_bands_dropped'")
    assert store.drop_flat_image_bands() == 1 and store.drop_flat_image_bands() == 0
    assert store.db.one("SELECT COUNT(*) AS n FROM feats WHERE file_id = ? AND layer = ?",
                        (flat, LAYER_IDS["dhash"]))["n"] == 0


def test_an_empty_image_hash_kept_from_before_stops_nothing(registry, owner):
    """Before 0.6.4 an image hash was stored unchecked, and an empty one made no bands. The registry still starts,
    and drops the bands of flat hashes only (second review of 0.7.7)."""
    store = registry["app"].state.store
    owner["client"].register({"files": [_image("44" * 32, SHAPED)]}, title="picture", version="1")
    store.db.execute("UPDATE files SET dhash = '' WHERE sha256 = ?", ("44" * 32,))   # as a registry before kept it
    store.db.execute("DELETE FROM meta WHERE k = 'flat_image_bands_dropped'")
    assert store.drop_flat_image_bands() == 0
