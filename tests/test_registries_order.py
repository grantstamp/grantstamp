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


def test_a_side_needs_its_log_opened_under_the_policy_the_list_pins(pair, tmp_path):
    """The witnesses the list calls outside count only in a log opened under the list's own policy: one opened
    under another, such as a user's own pin, could give those names to the operator's own keys."""
    from grantstamp import mirror, orderproof
    a, b, files, a_stamp, b_stamp = setup(pair, tmp_path)
    ea = entry(a, "Studio A", folder(tmp_path, "a-anchors", files))
    with pytest.raises(orderproof.ProofError, match="policy the list pins"):
        orderproof.side_for(ea, a.view(), a.http)              # opened under the registry's own policy file
    opened = mirror.open_log(mirror.Source(a.url + "/log", http=a.http), ea.policy())
    assert orderproof.side_for(ea, opened, a.http).outside == frozenset({"W"})


class _Hosts:
    """One HTTP transport for several in-memory registries, by host."""

    def __init__(self, regs):
        import httpx
        self.by_host = {r.url.split("//")[1]: r.http for r in regs}
        self.client = httpx.Client(transport=self)

    def handle_request(self, request):
        import httpx
        got = self.by_host[request.url.host].request(request.method, str(request.url), content=request.read(),
                                                     headers={k: v for k, v in request.headers.items()
                                                              if k.lower() not in ("host", "content-length")})
        return httpx.Response(got.status_code, content=got.content, headers=[
            (k, v) for k, v in got.headers.items() if k.lower() not in ("content-encoding", "content-length")])


def test_a_check_writes_its_proofs_and_audit_checks_one_again_from_the_list(pair, tmp_path, monkeypatch, capsys):
    import json

    from grantstamp import cli
    from grantstamp import registries as reg_mod
    a, b, files, a_stamp, b_stamp = setup(pair, tmp_path)
    path = tmp_path / "courier.bin"
    ea, eb = entry(a, "Studio A", folder(tmp_path, "a-anchors", files)), entry(b, "Studio B", tmp_path / "none")
    got = nodecheck.check_registries(fingerprint(path), "train", [ea, eb], http={a.url: a.http, b.url: b.http},
                                     proofs=True)
    (pr,) = got["order"][0]["proofs"]
    proof = tmp_path / "proof.json"
    proof.write_text(json.dumps(pr["proof"]))
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(reg_mod, "load_state", lambda: {"list": {"version": 1}})
    monkeypatch.setattr(reg_mod, "load_local", lambda: {})
    monkeypatch.setattr(reg_mod.RegistryList, "parse", staticmethod(lambda doc: type("L", (), {"version": 1})()))
    monkeypatch.setattr(reg_mod, "effective", lambda lst, local: [ea, eb])
    monkeypatch.setattr(reg_mod, "closed", lambda lst, local: [])
    monkeypatch.setattr(cli, "_order_http", lambda: _Hosts([a, b]).client)
    with pytest.raises(SystemExit) as done:
        cli.main(["audit", "--order", str(proof)])
    text = capsys.readouterr().out
    assert done.value.code == 0 and "order: OK" in text and b_stamp not in text, text

    changed = {**pr["proof"], "sha256": "ab" * 32}
    proof.write_text(json.dumps(changed))
    with pytest.raises(SystemExit) as done:
        cli.main(["audit", "--order", str(proof), "--json"])
    assert done.value.code == 1 and json.loads(capsys.readouterr().out)["ok"] is False

    monkeypatch.setattr(reg_mod, "effective", lambda lst, local: [ea])    # B left the list
    with pytest.raises(SystemExit, match="not on the list"):
        cli.main(["audit", "--order", str(proof)])


def test_audit_refuses_what_is_not_a_proof(tmp_path, monkeypatch):
    from grantstamp import cli
    from grantstamp import registries as reg_mod
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(reg_mod, "load_state", lambda: {"list": {"version": 1}})
    monkeypatch.setattr(reg_mod, "load_local", lambda: {})
    monkeypatch.setattr(reg_mod.RegistryList, "parse", staticmethod(lambda doc: type("L", (), {"version": 1})()))
    monkeypatch.setattr(reg_mod, "effective", lambda lst, local: [])
    monkeypatch.setattr(reg_mod, "closed", lambda lst, local: [])
    p = tmp_path / "p.json"
    for text in ("[]", '{"a": "x"}', '{"a": {}, "b": 3}', "not json"):
        p.write_text(text)
        with pytest.raises(SystemExit) as done:
            cli.main(["audit", "--order", str(p)])
        assert isinstance(done.value.code, str), text      # a message, not a crash
    import importlib.util
    real = importlib.util.find_spec
    monkeypatch.setattr(importlib.util, "find_spec", lambda name, *a: None if name == "grantstamp_server" else real(name, *a))
    p.write_text('{"a": {}, "b": {}}')
    with pytest.raises(SystemExit, match="grading code"):   # a client alone does not grade as checks do
        cli.main(["audit", "--order", str(p)])


def test_a_later_match_that_holds_a_file_no_proof_covers_is_not_set_aside(pair, tmp_path):
    """B's stamp holds the file A came first with, and another file. A match is one claim: it is set aside only
    when proofs show it later on every file it holds, so here it still counts, and the pair asks."""
    from test_order import POLICY
    world, a, b = pair
    a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)
    _x, files = anchor(world, a)
    work = tmp_path / "work"
    work.mkdir()
    (work / "courier.bin").write_bytes(b"courier" * 4096)
    (work / "extra.bin").write_bytes(b"extra, only at B " * 512)
    b.beacons.refresh()
    b.owner.register(fingerprint(work), title="Both", policy=POLICY)
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    regs = [entry(a, "Studio A", folder(tmp_path, "a-anchors", files)), entry(b, "Studio B", tmp_path / "none")]
    got = nodecheck.check_registries(fingerprint(work), "train", regs, http={a.url: a.http, b.url: b.http})
    assert any(o.get("by") for o in got["order"]), got["order"]   # the shared file's order is shown
    assert got["preceded"] == [] and got["decision"] == "ask", got["reasons"]
    assert sorted(o["registry"] for o in got["owners"]) == sorted([a.url, b.url])


def test_audit_and_a_check_read_a_log_where_an_outside_witness_cosigned_it(pair, tmp_path, monkeypatch, capsys):
    """B's own witness cosigns a newer checkpoint than the outside one, as it may at any time, so B's newest is
    cosigned by no outside witness. A mirror still holds the outside-cosigned one. The audit, and a check's order
    proof, read B's log there: a registry cannot keep its uploads from being shown later that way."""
    import json

    from grantstamp import cli, mirror, orderproof, witness
    from grantstamp import registries as reg_mod
    world, _a, _b = pair
    a, b, files, a_stamp, b_stamp = setup(pair, tmp_path)
    path = tmp_path / "courier.bin"
    ea, eb = entry(a, "Studio A", folder(tmp_path, "a-anchors", files)), entry(b, "Studio B", tmp_path / "none")
    got = nodecheck.check_registries(fingerprint(path), "train", [ea, eb], http={a.url: a.http, b.url: b.http},
                                     proofs=True)
    (pr,) = got["order"][0]["proofs"]
    proof = tmp_path / "proof.json"
    proof.write_text(json.dumps(pr["proof"]))
    mb = tmp_path / "mirror-b"                            # a mirror, while B's newest is cosigned outside
    mirror.pull(mirror.Source(b.url + "/log", http=b.http), mb, eb.policy())
    outside_size = mirror.open_log(mirror.Source(str(mb), http=b.http), eb.policy()).checkpoint.size
    world.grow(1)
    b.upload(tmp_path, "unrelated")                       # B grows, and only its own witness cosigns that
    witness.cosign_once(b.url, b.policy.logs, witness.State(tmp_path / "b-inside.json"), b.isigner, http=b.http)
    assert "i.b.test" in b.http.get("/log/checkpoint").text and "w.b.test" not in b.http.get("/log/checkpoint").text
    eb_m = dataclasses.replace(eb, mirrors=(str(mb),))
    newest = orderproof.log_for(eb_m, b.http)
    assert newest.checkpoint.size == outside_size and orderproof.cosigned_outside(newest, frozenset(eb.outside))

    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(reg_mod, "load_state", lambda: {"list": {"version": 1}})
    monkeypatch.setattr(reg_mod, "load_local", lambda: {})
    monkeypatch.setattr(reg_mod.RegistryList, "parse", staticmethod(lambda doc: type("L", (), {"version": 1})()))
    monkeypatch.setattr(reg_mod, "effective", lambda lst, local: [ea, eb_m])
    monkeypatch.setattr(reg_mod, "closed", lambda lst, local: [])
    monkeypatch.setattr(cli, "_order_http", lambda: _Hosts([a, b]).client)
    with pytest.raises(SystemExit) as done:
        cli.main(["audit", "--order", str(proof), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert done.value.code == 0 and res["ok"] is True, res

    # a check reads B through its registry, whose newest checkpoint no outside witness cosigned: the proof still
    # holds, from the mirror's log
    (mb / "map").rename(tmp_path / "no-map")              # the mirror holds the log only
    again = nodecheck.check_registries(fingerprint(path), "train", [ea, eb_m], http={a.url: a.http, b.url: b.http})
    assert any(o.get("by") for o in again["order"]), again["order"]
    assert [x["stamp"] for x in again["preceded"]] == [b_stamp], again["reasons"]


def test_audit_refuses_a_file_too_large_or_too_deep_to_be_a_proof(tmp_path, monkeypatch):
    from grantstamp import cli, orderproof
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    p = tmp_path / "p.json"
    p.write_text("[" * 200_000)
    with pytest.raises(SystemExit) as done:
        cli.main(["audit", "--order", str(p)])
    assert isinstance(done.value.code, str) and "cannot read" in done.value.code
    monkeypatch.setattr(orderproof, "PROOF_LIMIT", 10)
    p.write_text('{"a": {}, "b": {}}')
    with pytest.raises(SystemExit, match="too large"):
        cli.main(["audit", "--order", str(p)])


def test_a_check_writes_each_proof_that_holds_one_file_for_each_registry(tmp_path, monkeypatch, capsys):
    """Two registries on one host get a proof file each. A proof that held against one registry is written even
    when the file stayed unordered because a proof against another did not hold."""
    import json

    from grantstamp import cli
    from grantstamp import registries as reg_mod
    from test_registries_check import _work

    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    entries = [type("E", (), {"url": u})() for u in ("https://r.test/one", "https://r.test/two", "https://c.test")]
    monkeypatch.setattr(reg_mod, "load_state", lambda: {"list": {"version": 1}})
    monkeypatch.setattr(reg_mod, "load_local", lambda: {})
    monkeypatch.setattr(reg_mod.RegistryList, "parse", staticmethod(lambda doc: type("L", (), {"version": 1})()))
    monkeypatch.setattr(reg_mod, "effective", lambda lst, local: entries)
    monkeypatch.setattr(reg_mod, "closed", lambda lst, local: [])
    monkeypatch.setattr(reg_mod, "skipped", lambda lst: [])
    monkeypatch.setattr(reg_mod, "stale", lambda state: False)
    work = _work(tmp_path, "courier")

    def doc(n):
        return {"format": "grantstamp.order/1", "sha256": f"{n:02x}" * 32, "a": {}, "b": {}}

    def fake(bundle, use, regs, **kw):
        assert kw["proofs"] is True
        return {"decision": "ask", "reasons": [], "owners": [], "registries": [], "own": None, "not_checked": [],
                "licences_unchecked": [], "images_unchecked": [], "skipped": [], "partial": False, "preceded": [],
                "order": [{"file": 0, "by": {"registry": "https://c.test", "stamp": "stamp_c"}, "proofs": [
                              {"registry": "https://r.test/one", "first": "a", "proof": doc(1)},
                              {"registry": "https://r.test/two", "first": "a", "proof": doc(1)}]},
                          {"file": 1, "why": "no anchor", "proofs": [
                              {"registry": "https://r.test/one", "first": "a", "proof": doc(2)}]}]}
    monkeypatch.setattr(nodecheck, "check_registries", fake)
    out = tmp_path / "proofs"
    cli.main(["--registry", "https://c.test", "check", str(work), "--registries", "--maps-only", "--proofs", str(out)])
    written = sorted(p.name for p in out.iterdir())
    assert len(written) == 3 and len({n.rsplit("-", 1)[0] for n in written}) == 2, written
    assert all(json.loads((out / n).read_text())["format"] == "grantstamp.order/1" for n in written)
    assert capsys.readouterr().out.count("proof written to") == 3


def test_a_proof_that_held_is_kept_when_another_for_the_file_did_not(monkeypatch):
    """A's match holds the file byte for byte, as do matches at B and C. The proof against B holds and the one
    against C does not, so the file stays unordered, and the proof against B is still in the answer."""
    from grantstamp_server import nodecheck as nc

    def order_exact(a, b, sha, stamp, record=False):
        if (a, b) == ("https://a.test", "https://b.test"):
            return {"first": "a", "why": "first", "proof": {"format": "grantstamp.order/1"}}
        return {"first": None, "why": "no anchor"}
    monkeypatch.setattr(nc.orderproof, "order_exact", order_exact)

    def match(sid):
        return {"band": "exact", "evidence": {"exact_idx": [0], "query_idx": [0]},
                "stamp": {"id": sid, "listed": True, "status": "active"}}
    held = {0: [({"registry": f"https://{x}.test"}, match(f"stamp_{x}")) for x in "abc"]}
    (o,) = nc._ordered({"files": [{"sha256": "ab" * 32}]}, held, lambda url: url, record=True)
    assert "by" not in o and o["why"] == "no anchor", o
    assert [p["registry"] for p in o["proofs"]] == ["https://b.test"] and o["proofs"][0]["proof"], o
