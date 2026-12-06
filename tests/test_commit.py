# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Per-upload commitments: one root per upload, and openings of single leaves that show nothing else."""

import hashlib

import pytest

from grantstamp import tlog
from grantstamp.commit import (FILE, IMAGE, MAX_LEAVES, OpeningError, Upload, _root, cap, check_opening,
                               check_openings, feature_value, leaf, new_seed, part_leaf, root_and_parts, salt)

SEED = bytes(range(32))
GAME = hashlib.sha256(b"the game").hexdigest()
TOOL = hashlib.sha256(b"the tool").hexdigest()


def features(*xs):
    return [feature_value(x) for x in xs]


def files():
    return [{FILE: ([GAME], {}), "chunks": (features(5, 1, 9, 3, 3), {"s": 4, "k": 6}),
             "strings": (features(7), {"s": 1, "k": 1})},
            {FILE: ([TOOL], {}), IMAGE: (["00ff00ff00ff00ff"], {}), "winnow": (features(2, 4), {"s": 2, "k": 2}),
             "recipe": (features(11, 12), {"recipes": {"sha256:aa": [1, 1], "sha256:bb": [1, 1]}})}]


def upload(seed=SEED):
    return Upload(seed, files())


def test_an_opened_leaf_checks_against_the_logged_root():
    u = upload()
    assert u.parts == 7 and u.logged() == {"root": u.root().hex(), "parts": 7}
    assert root_and_parts(SEED, files()) == (u.root(), 7)            # the lean way gives the same root
    for file, layer, value in [(0, FILE, GAME), (0, "chunks", feature_value(9)), (1, "winnow", feature_value(4)),
                               (0, "strings", feature_value(7)), (1, IMAGE, "00ff00ff00ff00ff"),
                               (1, "recipe", feature_value(12))]:
        got = check_opening(u.open(file, layer, value), u.logged())
        assert (got["file"], got["layer"], got["value"]) == (file, layer, value)
    got = check_opening(u.open(0, "chunks", feature_value(3)), u.logged())
    assert got["n"] == 4 and got["meta"] == {"s": 4, "k": 6}         # duplicates count once, and grading is shown


def test_the_lean_root_is_the_tree_root_for_every_size():
    for n in range(1, 70):
        leaves = [tlog.leaf_hash(bytes([n, i])) for i in range(n)]
        assert _root(leaves) == tlog.MemoryTree(leaves).at().root()


def test_an_opening_that_was_changed_in_any_way_fails():
    u = Upload(SEED, [{FILE: ([GAME], {}), "winnow": (features(*range(1, 40)), {"s": 1, "k": 39})},
                      {FILE: ([TOOL], {})}])
    good = u.open(0, "winnow", feature_value(20))                       # part 1, between two others
    assert good["leaf"] > 0 and good["before"] is not None and good["after"] is not None
    changes = {"value": feature_value(21), "salt": "00" * 16, "file": 1, "layer": "strings", "n": 38,
               "leaf": good["leaf"] - 1, "part": 0, "part_root": "00" * 32, "meta": {"s": 2, "k": 39},
               "path": good["path"][:-1], "part_path": good["part_path"][::-1], "before": None, "after": None}
    for key, bad in changes.items():
        assert good[key] != bad, key
        with pytest.raises(OpeningError):
            check_opening({**good, key: bad}, u.logged())
    with pytest.raises(OpeningError):
        check_opening(good, Upload(new_seed(), [{FILE: ([GAME], {})}]).logged())   # another upload's root
    for broken in ({k: v for k, v in good.items() if k != "salt"}, {**good, "value": "\ud800"},
                   {**good, "layer": "Chunks"}, {**good, "file": "0"}):
        with pytest.raises(OpeningError):
            check_opening(broken, u.logged())


def test_the_upload_holds_only_what_it_holds():
    u = upload()
    with pytest.raises(OpeningError, match="no such value"):
        u.open(0, "chunks", feature_value(2))
    with pytest.raises(OpeningError, match="no such file and layer"):
        u.open(1, "chunks", feature_value(5))


def test_the_root_depends_on_every_value_the_numbers_and_the_seed_and_on_nothing_else():
    same = [{"strings": (features(7), {"k": 1, "s": 1}), FILE: ([GAME], {}),
             "chunks": (features(3, 9, 1, 5), {"s": 4, "k": 6})}, files()[1]]
    assert Upload(SEED, same).root() == upload().root()                # order and duplicates do not matter
    changed_value, changed_rate = files(), files()
    changed_value[0]["chunks"] = (features(5, 1, 9, 3, 6), {"s": 4, "k": 6})
    changed_rate[0]["chunks"] = (features(5, 1, 9, 3), {"s": 8, "k": 6})
    for other in (changed_value, changed_rate):
        assert Upload(SEED, other).root() != upload().root()
    assert upload(new_seed()).root() != upload().root()


def test_an_opening_shows_nothing_about_other_values_in_any_file():
    u = Upload(SEED, [{"chunks": (features(*range(1, 200)), {})}, {"chunks": (features(*range(1, 200)), {})}])
    places = [u.open(0, "chunks", feature_value(x))["leaf"] for x in range(1, 200)]
    assert sorted(places) == list(range(199)) and places != sorted(places)   # a leaf's place follows its hash
    a, b = u.open(0, "chunks", feature_value(50)), u.open(1, "chunks", feature_value(50))
    assert a["salt"] != b["salt"] and a["part_root"] != b["part_root"]       # the same value in two files: unlinked
    assert not set(a["path"]) & set(b["path"])
    assert all(len(bytes.fromhex(h)) == 32 for h in a["path"])               # other leaves appear only as hashes


def test_a_count_cannot_be_claimed_lower_than_it_is():
    u = Upload(SEED, [{"chunks": (features(*range(1, 9)), {})}])
    good = u.open(0, "chunks", feature_value(3))
    assert check_opening(good, u.logged())["n"] == 8
    for n in (1, 4, 7, 9):
        with pytest.raises(OpeningError):
            check_opening({**good, "n": n}, u.logged())


def test_one_file_and_layer_cannot_hide_a_second_part():
    """A dishonest registry logs two parts for one file and layer, each under the cap. The neighbouring parts an
    opening shows give it away, whichever of the two the leaf is in."""
    values = features(*range(1, 9))
    hs = [leaf(0, "chunks", v, salt(SEED, 0, "chunks", v)) for v in values]
    parts = [(0, FILE, [leaf(0, FILE, GAME, salt(SEED, 0, FILE, GAME))]), (0, "chunks", hs[:4]), (0, "chunks", hs[4:])]
    tree = tlog.MemoryTree(part_leaf(f, layer, tlog.MemoryTree(x).at().root(), len(x), {}) for f, layer, x in parts)
    logged = {"root": tree.at().root().hex(), "parts": 3}

    def shown(j):
        if not 0 <= j < 3:
            return None
        nf, nl, nhs = parts[j]
        return {"file": nf, "layer": nl, "root": tlog.MemoryTree(nhs).at().root().hex(), "n": len(nhs), "meta": {},
                "path": [p.hex() for p in tree.at().inclusion_proof(j)]}

    def opening(k):
        f, layer, leaves = parts[k]
        sub, v = tlog.MemoryTree(leaves).at(), values[(k - 1) * 4]
        return {"file": f, "layer": layer, "value": v, "salt": salt(SEED, 0, "chunks", v).hex(), "leaf": 0,
                "n": len(leaves), "path": [p.hex() for p in sub.inclusion_proof(0)], "part": k,
                "part_root": sub.root().hex(), "meta": {}, "part_path": [p.hex() for p in tree.at().inclusion_proof(k)],
                "before": shown(k - 1), "after": shown(k + 1)}
    for k in (1, 2):
        with pytest.raises(OpeningError, match="more than one part"):
            check_opening(opening(k), logged)
    with pytest.raises(OpeningError):
        check_opening({**opening(1), "after": None}, logged)               # hiding the neighbour does not help


def test_caps_are_held_across_openings():
    assert cap(FILE, {}) == cap(IMAGE, {}) == 1 and cap("chunks", {}) == MAX_LEAVES
    assert cap("recipe", {"recipes": {"a": [1, 1], "b": [1, 1]}}) == 2              # what grading counts, at most
    assert cap("recipe", {"recipes": {"a": [1, 10 ** 9], "b": [1, 1]}}) == 2 * MAX_LEAVES
    u = Upload(SEED, [{FILE: ([GAME, TOOL], {})}])                     # a file with two hashes breaks the cap
    with pytest.raises(OpeningError, match="over its cap"):
        check_openings([u.open(0, FILE, GAME)], u.logged())
    ok = upload()
    got = check_openings([ok.open(0, "chunks", feature_value(1)), ok.open(0, "chunks", feature_value(9)),
                          ok.open(1, FILE, TOOL)], ok.logged())
    assert [g["layer"] for g in got] == ["chunks", "chunks", FILE]


def test_seeds_are_fresh_and_inputs_are_checked():
    assert len({new_seed() for _ in range(8)}) == 8
    with pytest.raises(ValueError, match="32 bytes"):
        Upload(b"short", [{FILE: ([GAME], {})}])
    with pytest.raises(OpeningError):
        Upload(SEED, [{FILE: (["not hex"], {})}])
    with pytest.raises(ValueError, match="holds only"):
        Upload(SEED, [{"chunks": (features(1), {"x": 1})}])


def test_a_part_may_never_hold_more_leaves_than_grading_counts_it_has():
    """0.7, found in review: a part of 20,000 leaves that claims k = 4 would grade a file "high" on 4 shared
    features. Leaves are what the upload held, and k what grading divides by."""
    catch_all = Upload(SEED, [{"chunks": (features(*range(1, 50)), {"s": 0, "k": 4})}])
    with pytest.raises(OpeningError, match="over its cap"):
        check_openings([catch_all.open(0, "chunks", feature_value(7))], catch_all.logged())
    honest = Upload(SEED, [{"chunks": (features(*range(1, 50)), {"s": 0, "k": 60})}])   # repeats sent, kept once
    assert check_openings([honest.open(0, "chunks", feature_value(7))], honest.logged())
    many = Upload(SEED, [{"recipe": (features(*range(1, 9)), {"recipes": {"sha256:aa": [1, 3], "sha256:bb": [1, 4]}})}])
    with pytest.raises(OpeningError, match="over its cap"):
        check_openings([many.open(0, "recipe", feature_value(2))], many.logged())
    for odd in ({"k": -1}, {"k": "9"}, {"k": True}, {"recipes": {"sha256:aa": [1]}}):
        assert cap("recipe" if "recipes" in odd else "chunks", odd) == 0
    assert cap("dhash", {}) == MAX_LEAVES
