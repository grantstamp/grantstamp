# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Per-upload commitments: one root per upload, and openings of single leaves that show nothing else."""

import hashlib

import pytest

from grantstamp import tlog
from grantstamp.commit import (FILE, OpeningError, Upload, check_opening, feature_value, leaf, new_seed, part_leaf,
                               salt)

SEED = bytes(range(32))
GAME = hashlib.sha256(b"the game").hexdigest()
TOOL = hashlib.sha256(b"the tool").hexdigest()


def features(*xs):
    return [feature_value(x) for x in xs]


def upload(seed=SEED):
    return Upload(seed, [{FILE: [GAME], "chunks": features(5, 1, 9, 3, 3), "strings": features(7)},
                         {FILE: [TOOL], "winnow": features(2, 4)}])


def test_an_opened_leaf_checks_against_the_logged_root():
    u = upload()
    assert u.parts == 5 and u.logged() == {"root": u.root().hex(), "parts": 5}
    for file, layer, value in [(0, FILE, GAME), (0, "chunks", feature_value(9)), (1, "winnow", feature_value(4)),
                               (0, "strings", feature_value(7))]:
        got = check_opening(u.open(file, layer, value), u.logged())
        assert got[:3] == (file, layer, value)
    assert check_opening(u.open(0, "chunks", feature_value(3)), u.logged())[3] == 4      # duplicates count once


def test_an_opening_that_was_changed_in_any_way_fails():
    u = upload()
    good = u.open(0, "chunks", feature_value(9))
    changes = {"value": feature_value(8), "salt": "00" * 16, "file": 1, "layer": "strings", "n": 5, "leaf": 0,
               "part": 0, "part_root": "00" * 32, "path": good["path"][:-1], "part_path": good["part_path"][::-1]}
    for key, bad in changes.items():
        if good[key] == bad:
            continue
        with pytest.raises(OpeningError):
            check_opening({**good, key: bad}, u.logged())
    with pytest.raises(OpeningError):
        check_opening(good, upload(new_seed()).logged())              # another upload's root
    with pytest.raises(OpeningError, match="not an opening"):
        check_opening({k: v for k, v in good.items() if k != "salt"}, u.logged())


def test_the_upload_holds_only_what_it_holds():
    u = upload()
    with pytest.raises(OpeningError, match="no such value"):
        u.open(0, "chunks", feature_value(2))
    with pytest.raises(OpeningError, match="no such file and layer"):
        u.open(1, "chunks", feature_value(5))


def test_the_root_depends_on_every_value_and_the_seed_and_on_nothing_else():
    same = Upload(SEED, [{"strings": features(7), FILE: [GAME], "chunks": features(3, 9, 1, 5)},
                         {"winnow": features(4, 2), FILE: [TOOL]}])
    assert same.root() == upload().root()                             # order and duplicates do not matter
    assert Upload(SEED, [{FILE: [GAME], "chunks": features(5, 1, 9, 3, 6), "strings": features(7)},
                         {FILE: [TOOL], "winnow": features(2, 4)}]).root() != upload().root()
    assert upload(new_seed()).root() != upload().root()


def test_an_opening_shows_nothing_about_other_values():
    """The siblings in a path are hashes of other leaves, each with a salt of its own. The place of a leaf follows
    its hash, not its value."""
    u = Upload(SEED, [{"chunks": features(*range(1, 200))}])
    places = [u.open(0, "chunks", feature_value(x))["leaf"] for x in range(1, 200)]
    assert sorted(places) == list(range(199)) and places != sorted(places)
    opening = u.open(0, "chunks", feature_value(50))
    assert set(opening) == {"file", "layer", "value", "salt", "leaf", "n", "path", "part", "part_root", "part_path"}
    assert all(len(bytes.fromhex(h)) == 32 for h in opening["path"])    # other leaves appear only as hashes
    assert salt(SEED, "chunks", feature_value(50)) != salt(SEED, "chunks", feature_value(51))
    assert salt(new_seed(), "chunks", feature_value(50)) != salt(SEED, "chunks", feature_value(50))


def test_a_count_cannot_be_claimed_lower_than_it_is():
    """The count of leaves is in the part leaf, so a prover cannot claim fewer to stay under a layer's cap."""
    u = Upload(SEED, [{"chunks": features(*range(1, 9))}])
    good = u.open(0, "chunks", feature_value(3))
    assert check_opening(good, u.logged())[3] == 8
    for n in (1, 4, 7, 9):
        with pytest.raises(OpeningError):
            check_opening({**good, "n": n}, u.logged())
    small = Upload(SEED, [{"chunks": features(3)}])                    # a tree of one leaf: the leaf is the root
    one = small.open(0, "chunks", feature_value(3))
    assert one["path"] == [] and bytes.fromhex(one["part_root"]) == leaf("chunks", feature_value(3), salt(SEED, "chunks", feature_value(3)))
    assert part_leaf(0, "chunks", bytes.fromhex(one["part_root"]), 1) != tlog.leaf_hash(bytes.fromhex(one["part_root"]))


def test_seeds_are_fresh_and_the_size_is_checked():
    assert len({new_seed() for _ in range(8)}) == 8
    with pytest.raises(ValueError, match="32 bytes"):
        Upload(b"short", [{FILE: [GAME]}])
