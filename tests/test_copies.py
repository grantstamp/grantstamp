# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Only a copy refuses a registration (0.7.7). A copy is a file that is one of the earlier stamp's files byte for
byte, or that holds 90% of its chunks or strings and they of it, or of its winnow fingerprints when it is code, or
that holds 90% of the earlier file inside it. Another owner's stamp that the older layers find high without a copy
is listed under overlaps, and its owner is told. Checks grade as before."""

import random

import pytest

from conftest import make_client
from grantstamp.client import RegistryError
from grantstamp.crypto import generate_key

pytest.importorskip("grantstamp_server")

RNG = random.Random(77)
POOL = [RNG.getrandbits(64) for _ in range(400)]


def _hexes(values):
    return [f"{v:016x}" for v in sorted(set(values))]


def _file(sha: str, *, kind: str = "text", **layers) -> dict:
    e = {"path": "f", "kind": kind, "size": 3000, "sha256": sha}
    for name, values in layers.items():
        e[name] = {"s": 0, "h": _hexes(values)}
    return e


def _newcomer(registry, name: str = "Second owner"):
    c = make_client(registry, generate_key())
    c.create_owner(name, "x@second.example", "https://second.example")
    return c


def _first(owner, files, **kw) -> str:
    return owner["client"].register({"files": files}, title="first", version="1", **kw)["stamp"]["id"]


def test_a_byte_for_byte_copy_is_refused(registry, owner):
    _first(owner, [_file("11" * 32, strings=POOL[:40])])
    with pytest.raises(RegistryError) as exc:
        _newcomer(registry).register({"files": [_file("11" * 32, strings=POOL[:40])]}, title="copy", version="1")
    assert exc.value.status == 409


def test_a_near_copy_is_refused_and_a_similar_file_is_listed(registry, owner):
    sid = _first(owner, [_file("11" * 32, strings=POOL[:40])])
    near = _file("22" * 32, strings=POOL[:38] + POOL[300:302])            # 38 of 40 in common: 95% both ways
    with pytest.raises(RegistryError) as exc:
        _newcomer(registry).register({"files": [near]}, title="near", version="1")
    assert exc.value.status == 409
    similar = _file("33" * 32, strings=POOL[:28] + POOL[300:312])          # 28 of 40: high, and no copy
    other = _newcomer(registry, "Third owner")
    res = other.register({"files": [similar]}, title="similar", version="1")
    assert [(x["stamp"], x["via"]) for x in res["overlaps"]] == [(sid, "similar")]
    told = [a for a in owner["client"].alerts()["alerts"] if a["kind"] == "overlap"]
    assert [a["detail"]["new_stamp"] for a in told] == [res["stamp"]["id"]]
    # checks grade as before: the earlier stamp is still found high in the similar file
    anon = make_client(registry, generate_key())
    found = {m["stamp"]["id"]: m["band"] for m in anon.check({"files": [similar]}, sign=False)["matches"]}
    assert found[sid] == "high"


def test_a_padded_copy_is_still_a_copy(registry, owner):
    _first(owner, [_file("11" * 32, strings=POOL[:120])])
    padded = _file("44" * 32, strings=POOL[:120] + POOL[200:380])          # all 120 inside, 40% of the new file
    with pytest.raises(RegistryError) as exc:
        _newcomer(registry).register({"files": [padded]}, title="padded", version="1")
    assert exc.value.status == 409


def test_winnow_alone_makes_a_copy_of_code_only(registry, owner):
    sid = _first(owner, [_file("11" * 32, kind="code", winnow=POOL[:60]), _file("12" * 32, winnow=POOL[100:160],
                                                                                   strings=POOL[200:204])])
    with pytest.raises(RegistryError):
        _newcomer(registry).register({"files": [_file("21" * 32, kind="code", winnow=POOL[:59])]},
                                     title="code", version="1")
    # the same shares in text: winnow reads structure there, so it is no copy (strings agree, so it is high)
    res = _newcomer(registry, "Third owner").register(
        {"files": [_file("22" * 32, winnow=POOL[100:159], strings=POOL[200:204])]}, title="text", version="1")
    assert [x["stamp"] for x in res["overlaps"]] == [sid]


def test_files_at_medium_that_add_up_refuse_nothing(registry, owner):
    sid = _first(owner, [_file(f"{i:02d}" * 32, strings=POOL[i * 20:i * 20 + 20]) for i in range(1, 4)])
    files = [_file(f"{i + 50:02d}" * 32, strings=POOL[i * 20:i * 20 + 8] + POOL[390 - i:391 - i]) for i in range(1, 4)]
    res = _newcomer(registry).register({"files": files}, title="three mediums", version="1")
    assert [(x["stamp"], x["band"]) for x in res["overlaps"]] == [(sid, "high")]


def test_shared_content_makes_co_owners_only_through_a_copy(registry, owner):
    sid = _first(owner, [_file("11" * 32, strings=POOL[:40])], exclusive=False)
    res = _newcomer(registry).register({"files": [_file("33" * 32, strings=POOL[:28] + POOL[300:312])]},
                                       title="similar", version="1", exclusive=False)
    assert res["co_owners"] == [] and [x["stamp"] for x in res["overlaps"]] == [sid]
    res = _newcomer(registry, "Third owner").register({"files": [_file("11" * 32, strings=POOL[:40])]},
                                                      title="same", version="1", exclusive=False)
    assert [x["stamp"] for x in res["co_owners"]] == [sid]


def test_signed_copies_are_decided_on_the_copies_alone(registry, owner):
    """A newcomer's copies signed with its own proven key count only for copies it signed (0.7.2). A file that is
    only similar refuses nothing, so it does not stop that either: it is listed (0.7.7 review)."""
    store = registry["app"].state.store
    key = "cd" * 32
    sid = _first(owner, [_file("aa" * 32, kind="pe", strings=POOL[:40]), _file("bb" * 32, strings=POOL[100:140])])
    c = make_client(registry, generate_key())
    nid = c.create_owner("Second owner", "x@second.example", "https://second.example")["owner"]["id"]
    store.add_codesign_key(nid, key, "N", None)
    copy = {**_file("aa" * 32, kind="pe", strings=POOL[:40]), "signed_by": {"key": key, "publisher": "N"}}
    similar = _file("cc" * 32, strings=POOL[100:128] + POOL[300:312])      # 28 of 40: high, and no copy
    res = c.register({"files": [copy, similar]}, title="both", version="1", dry_run=True)
    assert res.get("signed_only") == 1
    # listed for the similar file alone, at its own band (second review of 0.7.7)
    assert [(x["stamp"], x["via"], x["band"], x["matched_files"]) for x in res["overlaps"]] == \
        [(sid, "similar", "high", ["#1"])]


def test_a_signed_copy_beside_a_file_at_medium_lists_nothing(registry, owner):
    """The other files are graded on their own, as a stamp is. One at medium is not high, so the stamp is not listed
    and its owner is not told of an overlap with no copy (second review of 0.7.7)."""
    store = registry["app"].state.store
    key = "cd" * 32
    _first(owner, [_file("aa" * 32, kind="pe", strings=POOL[:40]), _file("bb" * 32, strings=POOL[100:140])])
    c = make_client(registry, generate_key())
    nid = c.create_owner("Second owner", "x@second.example", "https://second.example")["owner"]["id"]
    store.add_codesign_key(nid, key, "N", None)
    copy = {**_file("aa" * 32, kind="pe", strings=POOL[:40]), "signed_by": {"key": key, "publisher": "N"}}
    medium = _file("cc" * 32, strings=POOL[100:114] + POOL[300:326])      # 14 of 40: medium, and no copy
    res = c.register({"files": [copy, medium]}, title="both", version="1", dry_run=True)
    assert res.get("signed_only") == 1
    assert not res.get("overlaps")


def test_the_copies_of_every_upload_are_kept_when_answers_merge():
    """A registration of many files is sent in uploads, and the client merges their answers. The copies a co-owner's
    entry names are shifted to their places and kept, as the files that match it are (second review of 0.7.7)."""
    from grantstamp.client import _merge_answers

    res = {"co_owners": [{"stamp": "s1", "matched_files": ["#0", "#1"], "matched_idx": [0, 1],
                          "copy_files": ["#0"], "copy_idx": [0]}]}
    more = {"co_owners": [{"stamp": "s1", "matched_files": ["#2000"], "matched_idx": [0],
                           "copy_files": ["#2000"], "copy_idx": [0]},
                          {"stamp": "s2", "matched_files": ["#2001"], "matched_idx": [1],
                           "copy_files": ["#2001"], "copy_idx": [1]}]}
    _merge_answers(res, more, start=2000)
    one, two = res["co_owners"]
    assert one["copy_idx"] == [0, 2000] and one["copy_files"] == ["#0", "#2000"]
    assert one["matched_idx"] == [0, 1, 2000]
    assert two["copy_idx"] == [2001] and two["matched_idx"] == [2001]


def test_a_refusal_names_the_copies_first(registry, owner):
    """Only a copy refuses, so a refusal names its copies, first and apart, whatever else matches (0.7.7 review)."""
    rng = random.Random(1)
    pool = [rng.getrandbits(64) for _ in range(2000)]
    common = pool[:10]
    mine = [_file(f"{i:064x}", strings=common + pool[100 + 30 * i:130 + 30 * i]) for i in range(1, 30)]
    _first(owner, mine + [_file("ff" * 32, strings=pool[1500:1540])])
    theirs = [_file(f"{i + 1000:064x}", strings=common + pool[1600 + 10 * i:1610 + 10 * i]) for i in range(25)]
    theirs.append(_file("ff" * 32, strings=pool[1500:1540]))   # the copy, file 26
    with pytest.raises(RegistryError) as exc:
        _newcomer(registry).register({"files": theirs}, title="second", version="1", dry_run=True)
    x = exc.value.detail["existing"][0]
    assert x["copy_idx"] == [25] and x["matched_idx"][0] == 25
    assert x["copy_files"] == ["#25"] and x["matched_files"][0] == "#25"   # the client sends places, not paths
