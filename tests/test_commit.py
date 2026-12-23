# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Per-upload commitments: one root per upload, and openings of single leaves that show nothing else."""

import hashlib

import pytest

from grantstamp import tlog
from grantstamp.commit import (FILE, IMAGE, MAX_LEAVES, PAGE, OpeningError, Paged, Upload, _root, cap, check_opening,
                               check_openings, check_paged, feature_value, find_page, leaf, new_seed, part_leaf,
                               portable, root_and_parts, salt)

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
    assert u.parts == 8 and u.logged() == {"root": u.root().hex(), "parts": 8}   # 7 parts, padded to 8 (0.7)
    assert root_and_parts(SEED, files()) == (u.root(), 8)            # the lean way gives the same root
    assert root_and_parts(SEED, files(), pad=False)[1] == 7 == Upload(SEED, files(), pad=False).parts   # before 0.7
    for file, layer, value in [(0, FILE, GAME), (0, "chunks", feature_value(9)), (1, "winnow", feature_value(4)),
                               (0, "strings", feature_value(7)), (1, IMAGE, "00ff00ff00ff00ff"),
                               (1, "recipe", feature_value(12))]:
        got = check_opening(u.open(file, layer, value), u.logged())
        assert (got["file"], got["layer"], got["value"]) == (file, layer, value)
    got = check_opening(u.open(0, "chunks", feature_value(3)), u.logged())
    assert got["n"] == 4 and got["meta"] == {"s": 4, "k": 6}         # duplicates count once, and grading is shown


def test_the_lean_root_is_the_tree_root_for_every_size():
    for n in range(70):
        leaves = [tlog.leaf_hash(bytes([n, i])) for i in range(n)]
        assert _root(leaves) == tlog.MemoryTree(leaves).at().root()


def test_a_root_takes_the_hashes_of_one_layer_and_not_its_values():
    """The root of a file with very many features comes from their hashes, packed one after another. Texts and lists of
    them would take five times as much (0.7.8)."""
    import tracemalloc

    values = [feature_value(x * 0x9E3779B97F4A7C15) for x in range(30_000)]
    layers = {FILE: ([GAME], {}), "chunks": (values[::-1], {"s": 0, "k": 30_000}), "strings": ([], {})}
    root_and_parts(SEED, files())   # what is loaded once comes before what is measured
    tracemalloc.start()
    try:
        got = root_and_parts(SEED, [layers])
        taken = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert got == (Upload(SEED, [layers]).root(), 8) and taken < 45 * 30_000, taken
    assert root_and_parts(SEED, [{**layers, "chunks": (iter([*values, *values[:99]]), layers["chunks"][1])}]) == got
    with pytest.raises(OpeningError):
        root_and_parts(SEED, [{**layers, "chunks": ([*values, "no hex"], {"s": 0, "k": 30_000})}])


def test_an_opening_that_was_changed_in_any_way_fails():
    u = Upload(SEED, [{FILE: ([GAME], {}), "winnow": (features(*range(1, 40)), {"s": 1, "k": 39})},
                      {FILE: ([TOOL], {})}])
    good = u.open(0, "winnow", feature_value(20))                       # part 1, between two others
    assert good["leaf"] > 0 and "before" not in good and "after" not in good   # no neighbours shown (0.7)
    changes = {"value": feature_value(21), "salt": "00" * 16, "file": 1, "layer": "strings", "n": 38,
               "leaf": good["leaf"] - 1, "part": 0, "part_root": "00" * 32, "meta": {"s": 2, "k": 39},
               "path": good["path"][:-1], "part_path": good["part_path"][::-1]}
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


def test_a_second_part_for_one_file_and_layer_gains_nothing():
    """A dishonest registry logs two parts for one file and layer, each under the cap. Grading counts only opened
    leaves, so each part counts only what is opened from it, and openings of both in one proof are refused. So
    openings show no neighbouring parts (revised on 6 December 2026)."""
    values = features(*range(1, 9))
    hs = sorted(leaf(0, "chunks", v, salt(SEED, 0, "chunks", v)) for v in values)
    by_hash = {leaf(0, "chunks", v, salt(SEED, 0, "chunks", v)): v for v in values}
    parts = [(0, FILE, [leaf(0, FILE, GAME, salt(SEED, 0, FILE, GAME))]), (0, "chunks", hs[:4]), (0, "chunks", hs[4:])]
    meta = {"s": 0, "k": 4}
    tree = tlog.MemoryTree(part_leaf(f, layer, tlog.MemoryTree(x).at().root(), len(x), meta if layer != FILE else {})
                           for f, layer, x in parts)
    logged = {"root": tree.at().root().hex(), "parts": 3}

    def opening(k):
        f, layer, leaves = parts[k]
        sub, v = tlog.MemoryTree(leaves).at(), by_hash[leaves[0]]
        return {"file": f, "layer": layer, "value": v, "salt": salt(SEED, 0, "chunks", v).hex(), "leaf": 0,
                "n": len(leaves), "path": [p.hex() for p in sub.inclusion_proof(0)], "part": k,
                "part_root": sub.root().hex(), "meta": meta, "part_path": [p.hex() for p in tree.at().inclusion_proof(k)]}
    for k in (1, 2):
        assert check_openings([opening(k)], logged)[0]["n"] == 4         # each alone counts what it holds
    with pytest.raises(OpeningError, match="more than one part"):
        check_openings([opening(1), opening(2)], logged)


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


def big_files():
    return [{FILE: ([GAME], {}), "chunks": (features(*range(1, 5001)), {"s": 0, "k": 5000}),
             IMAGE: (["00ff00ff00ff00ff"], {}), "recipe": (features(11, 12), {"recipes": {"sha256:aa": [1, 2]}})},
            {FILE: ([TOOL], {}), "strings": (features(7, 8, 9), {"s": 1, "k": 3})}]


def opened(paged, i, layer, value):
    """Open one leaf the way a verifier does: from the file's head and the one page that would hold it."""
    head, pages = paged.file(i)
    hl = head["layers"][layer]
    h = leaf(i, layer, value, salt(paged.seed, i, layer, value))
    j = find_page(hl, h)
    return hl, j, pages[layer][j]


def test_hosts_serve_pages_that_open_any_leaf_under_the_logged_root():
    """0.7: a file's opening data is a head and pages of 2,048 leaf hashes, each page a whole subtree. A verifier
    fetches the one page its leaf is in, and checks it up to the root the upload's commitment entry holds."""
    fs = big_files()
    paged = Paged(SEED, len(fs), lambda i: fs[i])
    assert paged.root() == Upload(SEED, fs).root() and paged.logged() == Upload(SEED, fs).logged()
    head, pages = paged.file(0)
    assert sorted(head["layers"]) == ["chunks", FILE]                 # image hashes and recipes are not served
    assert len(pages["chunks"]) == 3 and [len(p) // 32 for p in pages["chunks"]] == [PAGE, PAGE, 5000 - 2 * PAGE]
    for x in (1, 777, 2500, 4999, 5000):
        hl, j, page = opened(paged, 0, "chunks", feature_value(x))
        got = check_paged(hl, j, page, file=0, layer="chunks", value=feature_value(x),
                          salt_=salt(SEED, 0, "chunks", feature_value(x)), logged=paged.logged())
        assert (got["n"], got["meta"]) == (5000, {"s": 0, "k": 5000})
    hl, j, page = opened(paged, 1, FILE, TOOL)
    assert check_paged(hl, j, page, file=1, layer=FILE, value=TOOL, salt_=salt(SEED, 1, FILE, TOOL),
                       logged=paged.logged())["n"] == 1


def test_a_leaf_opened_from_pages_becomes_an_opening_the_commitment_alone_checks():
    """0.7: a proof carries what was opened from the map's weekly opening data in a form that the upload's logged
    commitment alone checks, with a path through the page and then the pages."""
    fs = big_files()
    paged = Paged(SEED, len(fs), lambda i: fs[i])
    for i, layer, value in [(0, "chunks", feature_value(x)) for x in (1, 777, 2047, 2048, 2049, 2500, 4096, 5000)] \
            + [(1, FILE, TOOL)]:
        hl, j, page = opened(paged, i, layer, value)
        s_ = salt(SEED, i, layer, value)
        check_paged(hl, j, page, file=i, layer=layer, value=value, salt_=s_, logged=paged.logged())
        op = portable(hl, j, page, file=i, layer=layer, value=value, salt_=s_)
        assert check_opening(op, paged.logged())["value"] == value
        assert op == {**Upload(SEED, fs).open(i, layer, value), "meta": op["meta"]}   # as the whole upload opens it
    hl, j, page = opened(paged, 0, "chunks", feature_value(1))
    absent = feature_value(10 ** 9)                       # a value the file does not hold
    with pytest.raises(OpeningError, match="not in its page"):
        portable(hl, j, page, file=0, layer="chunks", value=absent, salt_=salt(SEED, 0, "chunks", absent))


def test_a_page_or_head_that_was_changed_in_any_way_fails():
    fs = big_files()
    paged = Paged(SEED, len(fs), lambda i: fs[i])
    v = feature_value(2500)
    hl, j, page = opened(paged, 0, "chunks", v)
    good = dict(file=0, layer="chunks", value=v, salt_=salt(SEED, 0, "chunks", v), logged=paged.logged())
    check_paged(hl, j, page, **good)
    other = 1 - j if j < 2 else 0
    hs = [page[x:x + 32] for x in range(0, len(page), 32)]
    bad_pages = {"one hash changed": bytes([page[0] ^ 1]) + page[1:], "one hash dropped": page[:-32],
                 "two swapped": b"".join([hs[1], hs[0], *hs[2:]]), "another page": paged.file(0)[1]["chunks"][other]}
    for why, bad in bad_pages.items():
        with pytest.raises(OpeningError):
            check_paged(hl, j, bad, **good)
    first_other_j = j if j != other else 0
    bad_heads = {"fewer leaves": {**hl, "n": hl["n"] - 1}, "a lower k": {**hl, "meta": {"s": 0, "k": 10}},
                 "another part": {**hl, "part": hl["part"] + 1}, "a page root changed": {**hl, "pages": [
                     [f, ("00" * 32 if k == j else r)] for k, (f, r) in enumerate(hl["pages"])]},
                 "a path cut short": {**hl, "path": hl["path"][:-1]}, "no pages": {**hl, "pages": []}}
    for why, bad in bad_heads.items():
        with pytest.raises(OpeningError):
            check_paged(bad, j, page, **good)
    for key, bad in {"value": feature_value(5001), "salt_": bytes(16), "file": 1, "layer": "strings",
                     "logged": Paged(new_seed(), len(fs), lambda i: fs[i]).logged()}.items():
        with pytest.raises(OpeningError):
            check_paged(hl, j, page, **{**good, key: bad})
    with pytest.raises(OpeningError):
        check_paged(hl, first_other_j + (1 if first_other_j == j else 0), page, **good)   # the page under another number


def test_pages_hold_the_cap_and_say_nothing_of_other_files():
    catch_all = [{"chunks": (features(*range(1, 50)), {"s": 0, "k": 4})}]
    paged = Paged(SEED, 1, lambda i: catch_all[i])
    hl, j, page = opened(paged, 0, "chunks", feature_value(7))
    with pytest.raises(OpeningError, match="grading numbers"):
        check_paged(hl, j, page, file=0, layer="chunks", value=feature_value(7),
                    salt_=salt(SEED, 0, "chunks", feature_value(7)), logged=paged.logged())
    two = [{"chunks": (features(*range(1, 100)), {"s": 0, "k": 99})}, {"chunks": (features(*range(1, 100)), {"s": 0, "k": 99})}]
    p2 = Paged(SEED, 2, lambda i: two[i])
    a, b = p2.file(0), p2.file(1)
    assert not set(a[1]["chunks"][0][x:x + 32] for x in range(0, 99 * 32, 32)) & \
        set(b[1]["chunks"][0][x:x + 32] for x in range(0, 99 * 32, 32))   # the same values in two files: unlinked


def test_a_part_must_say_what_grading_uses_in_the_shape_its_layer_has():
    """Found in review: a part committed without k escaped the cap, so a registry could commit 4,999 leaves and
    grade with k = 4. Through a map, a similarity layer must hold exactly its rate and count, with no fewer leaves
    than its count, and a file's hash is one leaf with nothing else."""
    for meta in ({}, {"s": 0}, {"s": 99, "k": 5000}, {"s": 0, "k": 5000, "recipes": {}}, {"s": 0, "k": "5000"},
                 {"s": True, "k": 5000}, {"s": 0, "k": 4999}):
        fs = [{"chunks": (features(*range(1, 5001)), meta)}]
        paged = Paged(SEED, 1, lambda i, fs=fs: fs[i])
        hl, j, page = opened(paged, 0, "chunks", feature_value(9))
        with pytest.raises(OpeningError):
            check_paged(hl, j, page, file=0, layer="chunks", value=feature_value(9),
                        salt_=salt(SEED, 0, "chunks", feature_value(9)), logged=paged.logged())
    two = [{FILE: ([GAME, TOOL], {})}]
    paged = Paged(SEED, 1, lambda i: two[i])
    hl, j, page = opened(paged, 0, FILE, GAME)
    with pytest.raises(OpeningError):
        check_paged(hl, j, page, file=0, layer=FILE, value=GAME, salt_=salt(SEED, 0, FILE, GAME), logged=paged.logged())
    for odd in (float("inf"), 2.0, True, "3", None):                   # a head's numbers are whole numbers
        fs = big_files()
        p2 = Paged(SEED, len(fs), lambda i: fs[i])
        hl, j, page = opened(p2, 0, "chunks", feature_value(9))
        with pytest.raises(OpeningError):
            check_paged({**hl, "n": odd}, j, page, file=0, layer="chunks", value=feature_value(9),
                        salt_=salt(SEED, 0, "chunks", feature_value(9)), logged=p2.logged())


def test_uploads_before_0_7_were_not_padded_and_still_open():
    fs = big_files()
    old_root, old_parts = root_and_parts(SEED, fs, pad=False)
    paged = Paged(SEED, len(fs), lambda i: fs[i])
    assert paged.parts == 8 and paged.match(old_root.hex(), old_parts) and paged.parts == old_parts == 6
    hl, j, page = opened(paged, 1, FILE, TOOL)
    assert check_paged(hl, j, page, file=1, layer=FILE, value=TOOL, salt_=salt(SEED, 1, FILE, TOOL),
                       logged={"root": old_root.hex(), "parts": old_parts})["n"] == 1
    assert not paged.match(old_root.hex(), 8) and not paged.match("00" * 32, old_parts)
    assert paged.match(*[(r.hex(), n) for r, n in [root_and_parts(SEED, fs)]][0]) and paged.parts == 8
