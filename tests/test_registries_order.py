# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""A check against every registry sets a later stamp aside when an order proof shows another registry's stamp
first, and only then (0.7, Section 2). Two registries follow one Bitcoin chain in memory, as in
test_orderproof: A's owner registers a file, A's map holds it and is anchored, and B's owner registers the same
file later."""

import dataclasses

import pytest

from grantstamp.fingerprint import fingerprint
from grantstamp.registries import Registry
from test_orderproof import anchor, pair, stamp_of  # noqa: F401  (fixture)

try:
    from grantstamp_server import nodecheck
except ImportError:  # pragma: no cover
    nodecheck = None

pytestmark = pytest.mark.skipif(nodecheck is None, reason="grantstamp-server not installed")


def entry(reg, operator, anchors, *, outside=("W",)):
    """The registry as the list names it: its log and witnesses, which of them are outside, and its anchor
    folder, here a folder on disk."""
    policy = reg.policy
    return Registry(url=reg.url, operator=operator,
                    log={"origin": policy.logs[0].name, "vkey": policy.logs[0].vkey,
                         "witnesses": {n: v.vkey for n, v in policy.witnesses.items()}, "quorum": 1},
                    outside=tuple(outside), keys=[], next_keys=[], anchors=str(anchors), retired=None)


def folder(tmp_path, name, files):
    d = tmp_path / name
    d.mkdir()
    for k, v in files.items():
        (d / k).write_bytes(v)
    return d


def setup(pair, tmp_path):
    world, a, b = pair
    a_seq = a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)                  # A's first map holds it
    _x, files = anchor(world, a)
    b_seq = b.upload(tmp_path, "courier")                 # the same bytes at B, after a beacon on a later block
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    return a, b, files, stamp_of(a, a_seq), stamp_of(b, b_seq)


def check(path, regs, http):
    return nodecheck.check_registries(fingerprint(path), "train", regs, http=http)


def test_a_later_stamp_elsewhere_is_set_aside_when_an_order_proof_holds(pair, tmp_path):
    a, b, files, a_stamp, b_stamp = setup(pair, tmp_path)
    path = tmp_path / "courier.bin"
    http = {a.url: a.http, b.url: b.http}
    ea, eb = entry(a, "Studio A", folder(tmp_path, "a-anchors", files)), entry(b, "Studio B", tmp_path / "none")
    got = check(path, [ea, eb], http)
    assert got["decision"] == "deny", got["reasons"]   # A's own decision, no longer softened to ask
    (pre,) = got["preceded"]
    assert (pre["registry"], pre["stamp"], pre["by"]) == (b.url, b_stamp, [{"registry": a.url, "stamp": a_stamp}])
    assert [o["registry"] for o in got["owners"]] == [a.url]   # B's owner is named under "preceded" instead
    assert any("set aside" in r for r in got["reasons"]) and not any("cannot be shown" in r for r in got["reasons"])
    (o,) = got["order"]
    assert o["by"] == {"registry": a.url, "stamp": a_stamp} and o["proofs"][0]["first"] == "a"

    # without an anchor folder, or with no witness outside A's operator, nothing is set aside: it asks
    for regs in ([dataclasses.replace(ea, anchors=str(tmp_path / "none")), eb],
                 [dataclasses.replace(ea, outside=()), eb]):
        got = check(path, regs, http)
        assert got["decision"] == "ask" and not got["preceded"], got["order"]
        assert any("cannot be shown" in r for r in got["reasons"]) and "why" in got["order"][0]

    # one operator runs both, or a user added B: never ordered
    for regs in ([ea, dataclasses.replace(eb, operator="studio a")], [ea, dataclasses.replace(eb, vetted=False)]):
        got = check(path, regs, http)
        assert got["decision"] == "ask" and not got["preceded"]

    # a registry that closed: its match asks whatever an order proof would say
    got = check(path, [ea, dataclasses.replace(eb, retired="closed")], http)
    assert got["decision"] == "ask" and not got["preceded"] and not got["order"]


def test_no_more_proofs_than_the_limit_and_a_publishers_file_is_left_alone(pair, tmp_path, monkeypatch):
    a, b, files, a_stamp, b_stamp = setup(pair, tmp_path)
    path = tmp_path / "courier.bin"
    http = {a.url: a.http, b.url: b.http}
    regs = [entry(a, "Studio A", folder(tmp_path, "a-anchors", files)), entry(b, "Studio B", tmp_path / "none")]
    monkeypatch.setattr(nodecheck, "MAX_PROOFS", 0)
    got = check(path, regs, http)
    assert got["decision"] == "ask" and "more than 0 order proofs" in got["order"][0]["why"]
    monkeypatch.setattr(nodecheck, "MAX_PROOFS", 8)

    real = nodecheck.check_any

    def weaker(*args, **kw):   # as if A's match were weaker than B's: A cannot be the earlier one then
        res = real(*args, **kw)
        for m in res["matches"] if kw.get("registry") == a.url else []:
            m["band"] = "medium"
        return res
    monkeypatch.setattr(nodecheck, "check_any", weaker)
    got = check(path, regs, http)   # only B is tried as the earlier one, and B has no anchors
    assert got["decision"] == "ask" and not got["preceded"] and "anchors cannot be read" in got["order"][0]["why"]

    def signed(*args, **kw):   # as if a matching stamp's owner had proven the publisher that signs the file
        res = real(*args, **kw)
        for m in res["matches"]:
            m["publisher_match"] = True
        return res
    monkeypatch.setattr(nodecheck, "check_any", signed)
    got = check(path, regs, http)
    assert got["decision"] == "ask" and "publisher" in got["order"][0]["why"]


def test_the_command_line_names_a_stamp_set_aside_and_why_others_were_not(tmp_path, monkeypatch, capsys):
    from grantstamp import cli
    from grantstamp import registries as reg_mod
    from test_registries_check import _work

    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    entries = [type("E", (), {"url": u})() for u in ("https://a.test", "https://b.test")]
    monkeypatch.setattr(reg_mod, "load_state", lambda: {"list": {"version": 1}})
    monkeypatch.setattr(reg_mod, "load_local", lambda: {})
    monkeypatch.setattr(reg_mod.RegistryList, "parse", staticmethod(lambda doc: type("L", (), {"version": 1})()))
    monkeypatch.setattr(reg_mod, "effective", lambda lst, local: entries)
    monkeypatch.setattr(reg_mod, "closed", lambda lst, local: [])
    monkeypatch.setattr(reg_mod, "skipped", lambda lst: [])
    monkeypatch.setattr(reg_mod, "stale", lambda state: False)
    monkeypatch.setattr("grantstamp.client.Client.recipes", lambda self, max_age=3600: ())
    work = _work(tmp_path, "courier")

    def fake(bundle, use, regs, **kw):
        return {"decision": "deny", "reasons": ["1 later stamps set aside: an order proof shows another registry's "
                                                "stamp first"], "owners": [], "registries": [], "own": None,
                "not_checked": [], "licences_unchecked": [], "images_unchecked": [], "skipped": [], "partial": False,
                "preceded": [{"registry": "https://b.test", "stamp": "stamp_b", "owner": "owner_b", "files": [0],
                              "by": [{"registry": "https://a.test", "stamp": "stamp_a"}]}],
                "order": [{"file": 0, "by": {"registry": "https://a.test", "stamp": "stamp_a"}, "proofs": []},
                          {"file": 1, "why": "no anchor of A's first map is confirmed in a block"}]}
    monkeypatch.setattr(nodecheck, "check_registries", fake)
    cli.main(["--registry", "https://b.test", "check", str(work), "--registries", "--maps-only"])
    text = capsys.readouterr().out
    assert "set aside: stamp_b at https://b.test, which an order proof shows came after stamp_a at https://a.test" \
        in text
    second = fingerprint(work)["files"][1]["path"]          # files are named by their paths, as the check read them
    assert f"no order shown for {second}: no anchor of A's first map" in text
