# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""A check against every registry sets a later stamp aside when an order proof shows another registry's stamp
first, and only then (0.7, Section 2). Two registries follow one Bitcoin chain in memory, as in
test_orderproof: A's owner registers a file, A's map holds it and is anchored, and B's owner registers the same
file later."""

import dataclasses

import pytest

from conftest import confirm_origin, sqlite_only
from grantstamp.crypto import generate_key, public_jwk
from grantstamp.fingerprint import fingerprint
from grantstamp.registries import Registry
from test_orderproof import anchor, pair, stamp_of  # noqa: F401  (fixture)

try:
    from grantstamp_server import nodecheck
except ImportError:  # pragma: no cover
    nodecheck = None

pytestmark = pytest.mark.skipif(nodecheck is None, reason="grantstamp-server not installed")


def entry(reg, operator, anchors, *, outside=("W",), quorum=None):
    """The registry as a signed list names it, read as clients read lists: its log and witnesses, which of them are
    outside, and its anchor folder, here a folder on disk. Its quorum is more than the witnesses its operator runs,
    as a list must set it, so every checkpoint a check accepts is one an outside witness cosigned. quorum: another,
    which no list may set, for tests of what a proof checks by itself."""
    policy = reg.policy
    log = {"origin": policy.logs[0].name, "vkey": policy.logs[0].vkey,
           "witnesses": {n: v.vkey for n, v in policy.witnesses.items()}}
    if quorum is not None:
        return Registry(url=reg.url, operator=operator, log={**log, "quorum": quorum}, outside=tuple(outside), keys=[],
                        next_keys=[], anchors=str(anchors), retired=None)
    parsed = Registry.parse({"url": reg.url, "operator": operator, "outside": list(outside),
                             "log": {**log, "quorum": len(log["witnesses"]) - len(outside) + 1},
                             "keys": [public_jwk(generate_key())]})
    return dataclasses.replace(parsed, anchors=str(anchors))   # a list names an https address: here, a folder


def folder(tmp_path, name, files):
    d = tmp_path / name
    d.mkdir()
    for k, v in files.items():
        (d / k).write_bytes(v)
    return d


def setup(pair, tmp_path):
    world, a, b = pair
    a_seq = a.upload(tmp_path, "courier")
    confirm_origin({"app": a.app}, stamp_of(a, a_seq))    # an arbiter confirmed A's file (0.7.2), so A's own deny holds
    a.app.state.maps.refresh(force=True)                  # A's first map holds it
    _x, files = anchor(world, a)
    b_seq = b.upload(tmp_path, "courier")                 # the same bytes at B, after a beacon on a later block
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    return a, b, files, stamp_of(a, a_seq), stamp_of(b, b_seq)


def check(path, regs, http):
    return nodecheck.check_registries(fingerprint(path), "train", regs, http=http)


def cosign_fork(reg, fork, tmp_path, tag):
    """Both of a registry's witnesses cosign a second history, each with a state that has seen only it: a split
    view, which a list's quorum lets through, as the outside witness cosigned it."""
    from grantstamp import witness
    for name, signer in (("w", reg.wsigner), ("i", reg.isigner)):
        witness.cosign_once(reg.url, reg.policy.logs, witness.State(tmp_path / f"{tag}-{name}.json"), signer, http=fork)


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

    def signed(*args, **kw):   # as if the file were signed with a key a matching stamp's owner proved (0.7.2)
        res = real(*args, **kw)
        for m in res["matches"]:
            m["origin"] = {"by": "key", "keys": ["ab" * 32]}
        return res
    monkeypatch.setattr(nodecheck, "check_any", signed)
    got = check(path, regs, http)        # a match shows origin through some other file: this one still gets a proof
    assert "origin rule" not in got["order"][0].get("why", "")
    b_ = fingerprint(path)
    for e in b_["files"]:                # the file itself is signed with that key: the origin rule decides it
        e["signed_by"] = {"key": "ab" * 32}
    got = nodecheck.check_registries(b_, "train", regs, http=http)
    assert got["decision"] == "ask" and "origin rule" in got["order"][0]["why"]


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


def test_an_audit_holds_while_the_registry_is_ahead_of_its_outside_witness(pair, tmp_path, monkeypatch, capsys):
    """B's own witness cosigns a newer checkpoint than the outside one. A list must not let that checkpoint through,
    and with the list as it must be, the audit says it cannot read B. With a list that does, which the parser
    refuses, what a proof checks by itself still holds: the proof's own checkpoint of B was cosigned outside, so
    an audit holds, reading B now only to see that it still holds it. A check, which reads B as B serves it, makes
    no proof from an inside-only checkpoint, and sets nothing aside."""
    import json

    from grantstamp import cli, witness
    from grantstamp import registries as reg_mod
    world, _a, _b = pair
    a, b, files, a_stamp, b_stamp = setup(pair, tmp_path)
    path = tmp_path / "courier.bin"
    strict = [entry(a, "Studio A", folder(tmp_path, "a-anchors", files)), entry(b, "Studio B", tmp_path / "none")]
    ea, eb = (dataclasses.replace(e, log={**e.log, "quorum": 1}) for e in strict)   # an inside cosignature enough
    got = nodecheck.check_registries(fingerprint(path), "train", [ea, eb], http={a.url: a.http, b.url: b.http},
                                     proofs=True)
    (pr,) = got["order"][0]["proofs"]
    proof = tmp_path / "proof.json"
    proof.write_text(json.dumps(pr["proof"]))
    world.grow(1)
    for reg in (a, b):                                    # each grows, and only its own witness cosigns that
        reg.upload(tmp_path, "unrelated")
        witness.cosign_once(reg.url, reg.policy.logs, witness.State(tmp_path / f"{reg.url[8]}-inside.json"),
                            reg.isigner, http=reg.http)
    assert "i.b.test" in b.http.get("/log/checkpoint").text and "w.b.test" not in b.http.get("/log/checkpoint").text
    assert "i.a.test" in a.http.get("/log/checkpoint").text and "w.a.test" not in a.http.get("/log/checkpoint").text

    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(reg_mod, "load_state", lambda: {"list": {"version": 1}})
    monkeypatch.setattr(reg_mod, "load_local", lambda: {})
    monkeypatch.setattr(reg_mod.RegistryList, "parse", staticmethod(lambda doc: type("L", (), {"version": 1})()))
    monkeypatch.setattr(reg_mod, "effective", lambda lst, local: [ea, eb])
    monkeypatch.setattr(reg_mod, "closed", lambda lst, local: [])
    monkeypatch.setattr(cli, "_order_http", lambda: _Hosts([a, b]).client)
    monkeypatch.setattr(reg_mod, "effective", lambda lst, local: [ea, strict[1]])
    with pytest.raises(SystemExit, match=f"{b.url}: no place served its log"):   # B, under the list as it must be
        cli.main(["audit", "--order", str(proof), "--json"])
    monkeypatch.setattr(reg_mod, "effective", lambda lst, local: [ea, eb])
    with pytest.raises(SystemExit) as done:
        cli.main(["audit", "--order", str(proof), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert done.value.code == 0 and res["ok"] is True, res
    assert res["checkpoints"]["b"] < b.view().checkpoint.size

    again = nodecheck.check_registries(fingerprint(path), "train", [ea, eb], http={a.url: a.http, b.url: b.http})
    assert again["preceded"] == [] and again["decision"] == "ask", (again["order"], again["reasons"])
    assert "no witness outside" in again["order"][0]["why"], again["order"]

    inside = dict(pr["proof"])   # a proof whose own checkpoint of B no outside witness cosigned is no proof
    inside["b"] = {**inside["b"], "checkpoint": b.view().note}
    proof.write_text(json.dumps(inside))
    with pytest.raises(SystemExit) as done:
        cli.main(["audit", "--order", str(proof), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert done.value.code == 1 and "cosigned by no witness outside" in res["why"], res


def test_a_check_sets_aside_only_stamps_its_proofs_read_as_its_answer_did(pair, tmp_path):
    """X, a stamp at B registered before A's claim, later adds the file. Y, a later copy at B, holds it too. B's
    newest checkpoint is cosigned only by its own witness, while a mirror still has an older, outside-cosigned one
    from before X added the file. A proof read at the mirror's checkpoint would cover Y alone. The check's proof
    reads B as its answer did, so nothing at B is set aside on a proof that did not cover what the answer matched.
    The list here lets B's inside-only checkpoint through, which no list may: the rule holds without that."""
    from grantstamp import mirror, witness
    from test_orderproof import add_files
    world, a, b = pair
    path = tmp_path / "courier.bin"
    x_seq = b.upload(tmp_path, "early")
    a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)
    _x, files = anchor(world, a)
    y_seq = b.upload(tmp_path, "courier")
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    ea, eb = (entry(a, "Studio A", folder(tmp_path, "a-anchors", files), quorum=1),
              entry(b, "Studio B", tmp_path / "none", quorum=1))
    mb = tmp_path / "mirror-b"
    mirror.pull(mirror.Source(b.url + "/log", http=b.http), mb, eb.policy())
    (mb / "map").rename(tmp_path / "no-map")
    add_files(b, stamp_of(b, x_seq), path)
    b.app.state.maps.refresh(force=True)
    witness.cosign_once(b.url, b.policy.logs, witness.State(tmp_path / "b-inside.json"), b.isigner, http=b.http)
    eb_m = dataclasses.replace(eb, mirrors=(str(mb),))
    got = nodecheck.check_registries(fingerprint(path), "train", [ea, eb_m], http={a.url: a.http, b.url: b.http})
    x, y = stamp_of(b, x_seq), stamp_of(b, y_seq)
    at_b = [m["stamp"]["id"] for p in got["registries"] if p["registry"] == b.url for m in p["answer"]["matches"]]
    assert sorted(at_b) == sorted([x, y]), at_b
    assert got["preceded"] == [] and got["decision"] == "ask", (got["order"], got["reasons"])


def test_a_check_sets_nothing_aside_on_a_proof_that_read_other_logs_than_its_answers(monkeypatch):
    """Each proof says at what sizes it read the two logs. A file is set aside only when they are the sizes the
    check's answers read: then the stamps the proof covered at B are those the answer matched there."""
    import types

    from grantstamp_server import nodecheck as nc
    urls = ["https://a.test", "https://b.test"]
    regs = [types.SimpleNamespace(url=u, operator=u, mirrors=(), retired=None, policy=lambda: None) for u in urls]

    def check_any(bundle, use, *, registry, keep=None, **kw):
        keep["opened"] = registry
        m = {"band": "exact", "decision": {"action": "deny"}, "owner": {"id": "owner_" + registry[8]},
             "stamp": {"id": "stamp_" + registry[8], "listed": True, "status": "active"},
             "evidence": {"query_idx": [0], "exact_idx": [0]}}
        return {"matches": [m], "log_size": 10 if registry == urls[0] else 20,
                "verdict": {"decision": "deny", "band": "exact", "stamp": m["stamp"]["id"]}}
    monkeypatch.setattr(nc, "check_any", check_any)
    monkeypatch.setattr(nc.orderproof, "side_for", lambda r, opened, http: r.url)
    monkeypatch.setattr(nc.orderproof, "OnceLog", types.SimpleNamespace(of=lambda o, also=(): o))
    for sizes, aside in (({"a": 10, "b": 20}, ["stamp_b"]), ({"a": 10, "b": 19}, []), ({"a": 9, "b": 20}, [])):
        monkeypatch.setattr(nc.orderproof, "order_exact", lambda a, b, sha, stamp, record=False, _n=sizes: (
            {"first": "a", "why": "first", "sizes": _n} if (a, b) == tuple(urls)
            else {"first": None, "why": "no anchor"}))
        got = nc.check_registries({"files": [{"sha256": "ab" * 32}]}, "train", regs, http=object())
        assert [x["stamp"] for x in got["preceded"]] == aside, (sizes, got["preceded"])


def test_a_proof_that_held_reaches_the_answer_when_its_file_stays_unordered(monkeypatch):
    import types

    from grantstamp_server import nodecheck as nc
    urls = ["https://a.test", "https://b.test", "https://c.test"]
    regs = [types.SimpleNamespace(url=u, operator=u, mirrors=(), retired=None, policy=lambda: None) for u in urls]

    def check_any(bundle, use, *, registry, keep=None, **kw):
        keep["opened"] = registry
        m = {"band": "exact", "decision": {"action": "deny"}, "owner": {"id": "owner_" + registry[8]},
             "stamp": {"id": "stamp_" + registry[8], "listed": True, "status": "active"},
             "evidence": {"query_idx": [0], "exact_idx": [0]}}
        return {"matches": [m], "log_size": 5, "verdict": {"decision": "deny", "band": "exact", "stamp": m["stamp"]["id"]}}

    def order_exact(a, b, sha, stamp, record=False):
        if (a, b) == (urls[0], urls[1]):
            return {"first": "a", "why": "first", "sizes": {"a": 5, "b": 5}, "proof": {"format": "grantstamp.order/1"}}
        return {"first": None, "why": "no anchor"}
    monkeypatch.setattr(nc, "check_any", check_any)
    monkeypatch.setattr(nc.orderproof, "side_for", lambda r, opened, http: r.url)
    monkeypatch.setattr(nc.orderproof, "OnceLog", types.SimpleNamespace(of=lambda o, also=(): o))
    monkeypatch.setattr(nc.orderproof, "order_exact", order_exact)
    got = nc.check_registries({"files": [{"sha256": "ab" * 32}]}, "train", regs, http=object(), proofs=True)
    (o,) = got["order"]
    assert "by" not in o and [p["registry"] for p in o["proofs"]] == [urls[1]] and o["proofs"][0]["proof"], o
    assert got["preceded"] == []


@sqlite_only
def test_an_audit_reports_a_place_that_shows_another_history(pair, tmp_path, monkeypatch, capsys):
    """B's operator keeps a copy of its database from before B's upload, and serves a second history from it,
    signed with the same log key and cosigned by both witnesses, each shown only that history, at a place the list
    names. The audit reads every place, and reports the second history, whichever place shows it."""
    import json
    import sqlite3

    from fastapi.testclient import TestClient

    from conftest import FakeVerifier
    from grantstamp import cli, mirror
    from grantstamp import registries as reg_mod
    from grantstamp_server.app import create_app
    world, a, b = pair
    path = tmp_path / "courier.bin"
    a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)
    _x, files = anchor(world, a)
    fork_db = tmp_path / "b-fork.db"
    src, dst = sqlite3.connect(tmp_path / "b.test.db"), sqlite3.connect(fork_db)
    src.backup(dst)
    src.close(), dst.close()
    b.upload(tmp_path, "courier")
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    ea, eb = entry(a, "Studio A", folder(tmp_path, "a-anchors", files)), entry(b, "Studio B", tmp_path / "none")
    got = nodecheck.check_registries(fingerprint(path), "train", [ea, eb], http={a.url: a.http, b.url: b.http},
                                     proofs=True)
    proof = tmp_path / "proof.json"
    proof.write_text(json.dumps(got["order"][0]["proofs"][0]["proof"]))
    for i in range(30):                                   # B's honest log grows past the second history
        b.app.state.store.log_append("owner.updated", "own_other", {"note": i})
    b.cosign()
    s = b.app.state.settings
    fork = TestClient(create_app(dataclasses.replace(s, db_url=f"sqlite:///{fork_db}", map_enabled=False),
                                 verifier=FakeVerifier()), base_url=b.url)
    for i in range(12):
        fork.app.state.store.log_append("owner.updated", "own_other", {"note": i})
    cosign_fork(b, fork, tmp_path, "fork")
    mf = tmp_path / "mirror-fork"
    mirror.pull(mirror.Source(b.url + "/log", http=fork), mf, eb.policy())
    doc_size = int(json.loads(proof.read_text())["b"]["checkpoint"].split("\n")[1])
    fork_size = mirror.open_log(mirror.Source(str(mf)), eb.policy()).checkpoint.size
    assert doc_size <= fork_size < b.view().checkpoint.size   # the largest place shows the true history
    for places in ((str(mf),), ()):   # the second history at a mirror, or nowhere
        monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
        monkeypatch.setattr(reg_mod, "load_state", lambda: {"list": {"version": 1}})
        monkeypatch.setattr(reg_mod, "load_local", lambda: {})
        monkeypatch.setattr(reg_mod.RegistryList, "parse", staticmethod(lambda doc: type("L", (), {"version": 1})()))
        monkeypatch.setattr(reg_mod, "effective", lambda lst, local, _p=places: [ea, dataclasses.replace(eb, mirrors=_p)])
        monkeypatch.setattr(reg_mod, "closed", lambda lst, local: [])
        monkeypatch.setattr(cli, "_order_http", lambda: _Hosts([a, b]).client)
        with pytest.raises(SystemExit):
            cli.main(["audit", "--order", str(proof), "--json"])
        res = json.loads(capsys.readouterr().out)
        if places:
            assert res["ok"] is False and res.get("two_histories") == b.url, res
        else:
            assert res["ok"] is True, res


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

    import os
    import threading
    fifo = tmp_path / "proof.fifo"   # a pipe has no size to look at first: the read itself stops at the limit
    os.mkfifo(fifo)
    threading.Thread(target=lambda: fifo.write_bytes(b'{"a": {}, "b": {}, "pad": "' + b"x" * 1000 + b'"}'),
                     daemon=True).start()
    with pytest.raises(SystemExit, match="too large"):
        cli.main(["audit", "--order", str(fifo)])


def test_a_check_writes_each_proof_that_holds_one_file_for_each_registry(tmp_path, monkeypatch, capsys):
    """Two registries on one host get a proof file each. A proof that held against one registry is written even
    when the file stayed unordered because a proof against another did not hold. Two earlier registries that each
    came before one later one, for one file, get a file each too."""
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

    def doc(n, first="https://c.test", then="https://r.test/one"):
        return {"format": "grantstamp.order/1", "sha256": f"{n:02x}" * 32, "a": {"registry": first},
                "b": {"registry": then}}

    def fake(bundle, use, regs, **kw):
        assert kw["proofs"] is True
        return {"decision": "ask", "reasons": [], "owners": [], "registries": [], "own": None, "not_checked": [],
                "licences_unchecked": [], "images_unchecked": [], "skipped": [], "partial": False, "preceded": [],
                "order": [{"file": 0, "by": {"registry": "https://c.test", "stamp": "stamp_c"}, "proofs": [
                              {"registry": "https://r.test/one", "first": "a", "proof": doc(1)},
                              {"registry": "https://r.test/two", "first": "a",
                               "proof": doc(1, then="https://r.test/two")}]},
                          {"file": 1, "why": "no anchor", "proofs": [
                              {"registry": "https://r.test/one", "first": "a", "proof": doc(2)}]},
                          {"file": 2, "why": "unordered", "proofs": [   # d and e each came before r.test/one
                              {"registry": "https://r.test/one", "first": "a", "proof": doc(3, "https://d.test")},
                              {"registry": "https://r.test/one", "first": "a", "proof": doc(3, "https://e.test")}]},
                          {"file": 3, "why": "unordered", "proofs": [   # two on one host, with a port and a user
                              {"registry": "https://u@p.test:8443/x", "first": "a",
                               "proof": doc(4, "https://q.test:8443/one", "https://u@p.test:8443/x")},
                              {"registry": "https://u@p.test:8443/x", "first": "a",
                               "proof": doc(4, "https://q.test:8443/two", "https://u@p.test:8443/x")}]}]}
    monkeypatch.setattr(nodecheck, "check_registries", fake)
    out = tmp_path / "proofs"
    cli.main(["--registry", "https://c.test", "check", str(work), "--registries", "--maps-only", "--proofs", str(out)])
    written = sorted(p.name for p in out.iterdir())
    assert len(written) == 7 and len({n.split("-")[1] for n in written}) == 4, written
    assert not any(c in n for n in written for c in ":@/[]"), written
    assert all(json.loads((out / n).read_text())["format"] == "grantstamp.order/1" for n in written)
    assert {json.loads((out / n).read_text())["a"]["registry"] for n in written if "-d.test-" in n or "-e.test-" in n} \
        == {"https://d.test", "https://e.test"}
    assert {json.loads((out / n).read_text())["a"]["registry"] for n in written if "q.test" in n} \
        == {"https://q.test:8443/one", "https://q.test:8443/two"}
    assert capsys.readouterr().out.count("proof written to") == 7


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


def _audit_env(monkeypatch, tmp_path, regs, a, b):
    from grantstamp import cli
    from grantstamp import registries as reg_mod
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(reg_mod, "load_state", lambda: {"list": {"version": 1}})
    monkeypatch.setattr(reg_mod, "load_local", lambda: {})
    monkeypatch.setattr(reg_mod.RegistryList, "parse", staticmethod(lambda doc: type("L", (), {"version": 1})()))
    monkeypatch.setattr(reg_mod, "effective", lambda lst, local: regs)
    monkeypatch.setattr(reg_mod, "closed", lambda lst, local: [])
    monkeypatch.setattr(cli, "_order_http", lambda: _Hosts([a, b]).client)
    return cli


def _proof_of(pair, tmp_path):
    import json
    a, b, files, a_stamp, b_stamp = setup(pair, tmp_path)
    ea, eb = entry(a, "Studio A", folder(tmp_path, "a-anchors", files)), entry(b, "Studio B", tmp_path / "none")
    got = nodecheck.check_registries(fingerprint(tmp_path / "courier.bin"), "train", [ea, eb],
                                     http={a.url: a.http, b.url: b.http}, proofs=True)
    proof = tmp_path / "proof.json"
    proof.write_text(json.dumps(got["order"][0]["proofs"][0]["proof"]))
    return a, b, ea, eb, proof, b_stamp, files


@pytest.mark.parametrize("damage", ["missing", "corrupt"])
def test_a_mirror_with_a_bad_tile_does_not_stop_an_audit(pair, tmp_path, monkeypatch, capsys, damage):
    """A mirror behind the registry lacks one interior tile of B's log, or serves it changed. It shows no second
    history, so the audit passes it over and holds, from the registry."""
    import json

    from grantstamp import mirror, tlog
    a, b, ea, eb, proof, _sb, _f = _proof_of(pair, tmp_path)
    for i in range(300):
        b.app.state.store.log_append("owner.updated", "own_other", {"note": i})
    b.cosign()
    mb = tmp_path / "mirror-b"
    mirror.pull(mirror.Source(b.url + "/log", http=b.http), mb, eb.policy())
    for i in range(5):
        b.app.state.store.log_append("owner.updated", "own_other", {"note": 1000 + i})
    b.cosign()
    tile = mb / tlog.tile_path(0, 0, tlog.TILE_WIDTH)
    if damage == "missing":
        tile.unlink()
    else:
        raw = bytearray(tile.read_bytes())
        raw[0] ^= 1
        tile.write_bytes(bytes(raw))
    cli = _audit_env(monkeypatch, tmp_path, [ea, dataclasses.replace(eb, mirrors=(str(mb),))], a, b)
    with pytest.raises(SystemExit) as done:
        cli.main(["audit", "--order", str(proof), "--json"])
    out = capsys.readouterr().out
    assert done.value.code == 0 and json.loads(out)["ok"] is True, out


def test_an_audit_reads_the_largest_log_whatever_place_is_listed_first(pair, tmp_path, monkeypatch, capsys):
    """A mirror listed first copied B's log before the proof was made. The audit reads the largest log the places
    serve, so the stale copy neither stops it nor stands for B."""
    import json

    from grantstamp import mirror
    _world, _a, b = pair
    b.cosign()
    stale = tmp_path / "stale-b"
    eb0 = entry(b, "Studio B", tmp_path / "none")
    mirror.pull(mirror.Source(b.url + "/log", http=b.http), stale, eb0.policy())   # before anything at B
    a, b, ea, eb, proof, _sb, _f = _proof_of(pair, tmp_path)
    cli = _audit_env(monkeypatch, tmp_path, [ea, dataclasses.replace(eb, mirrors=(str(stale),))], a, b)
    with pytest.raises(SystemExit) as done:
        cli.main(["audit", "--order", str(proof), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert done.value.code == 0 and res["ok"] is True, res


def _fork_of(b, db, n, tmp_path):
    from fastapi.testclient import TestClient

    from conftest import FakeVerifier
    from grantstamp_server.app import create_app
    s = b.app.state.settings
    fork = TestClient(create_app(dataclasses.replace(s, db_url=f"sqlite:///{db}", map_enabled=False),
                                 verifier=FakeVerifier()), base_url=b.url)
    for i in range(n):
        fork.app.state.store.log_append("owner.updated", "own_other", {"note": f"fork {i}"})
    cosign_fork(b, fork, tmp_path, f"fork-{n}")
    return fork


@sqlite_only
@pytest.mark.parametrize("where", ["after the proof, and largest", "after the proof, at the second place"])
def test_a_second_history_after_the_proof_is_reported_whichever_place_shows_it(pair, tmp_path, monkeypatch, capsys,
                                                                                where):
    """B's operator copies its database at the proof's checkpoint and grows another history from it, signed with
    its log key and cosigned by both witnesses, each shown only that history, at a place the list names. It holds
    the proof's checkpoint, but not the history other places show. The audit compares every place's checkpoint
    with the largest log, and reports it."""
    import json
    import sqlite3

    from grantstamp import mirror
    a, b, ea, eb, proof, _sb, _f = _proof_of(pair, tmp_path)
    fork_db = tmp_path / "b-fork.db"
    src, dst = sqlite3.connect(tmp_path / "b.test.db"), sqlite3.connect(fork_db)
    src.backup(dst)
    src.close(), dst.close()
    for i in range(5):
        b.app.state.store.log_append("owner.updated", "own_other", {"note": i})
    b.cosign()
    honest = tmp_path / "mirror-b"
    mirror.pull(mirror.Source(b.url + "/log", http=b.http), honest, eb.policy())
    fork = _fork_of(b, fork_db, 40, tmp_path)
    mf = tmp_path / "mirror-fork"
    mirror.pull(mirror.Source(b.url + "/log", http=fork), mf, eb.policy())
    places = (str(mf),) if where == "after the proof, and largest" else (str(honest), str(mf))
    cli = _audit_env(monkeypatch, tmp_path, [ea, dataclasses.replace(eb, mirrors=places)], a, b)
    with pytest.raises(SystemExit):
        cli.main(["audit", "--order", str(proof), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert res["ok"] is False and res.get("two_histories") == b.url, res


@pytest.mark.parametrize("withheld", [False, True])
def test_a_mirror_that_withholds_old_bundles_leaves_no_honest_pair_unordered(pair, tmp_path, withheld):
    """A mirror listed first answers B's part of a check, but does not serve B's older entry bundles. The proof
    reads the log at the checkpoint the answer read, with the bundles from any place, each checked against it."""
    from grantstamp import mirror, tlog
    a, b, files, a_stamp, b_stamp = setup(pair, tmp_path)
    for i in range(300):
        b.app.state.store.log_append("owner.updated", "own_other", {"note": i})
    b.app.state.maps.refresh(force=True)
    b.cosign()
    eb = entry(b, "Studio B", tmp_path / "none")
    mb = tmp_path / "mirror-b"
    mirror.pull(mirror.Source(b.url + "/log", http=b.http), mb, eb.policy())
    if withheld:
        (mb / tlog.tile_path("entries", 0, tlog.TILE_WIDTH)).unlink()
    ea = entry(a, "Studio A", folder(tmp_path, "a-anchors", files))
    got = nodecheck.check_registries(fingerprint(tmp_path / "courier.bin"), "train",
                                     [ea, dataclasses.replace(eb, mirrors=(str(mb),))],
                                     http={a.url: a.http, b.url: b.http})
    at_b = next(p for p in got["registries"] if p["registry"] == b.url)
    assert at_b["answer"]["host"] == str(mb)
    assert [p["stamp"] for p in got["preceded"]] == [b_stamp], (got["decision"], got["order"])


def test_audit_reads_no_more_of_a_device_than_a_proof_can_be(tmp_path, monkeypatch):
    from grantstamp import cli, orderproof
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(orderproof, "PROOF_LIMIT", 1000)
    with pytest.raises(SystemExit, match="too large"):   # an endless file: read whole, it would never end
        cli.main(["audit", "--order", "/dev/zero"])


def _flip(path):
    raw = bytearray(path.read_bytes())
    raw[0] ^= 1
    path.write_bytes(bytes(raw))


class _Resting(_Hosts):
    """As _Hosts, but these registries rest: their logs are not served, while the rest of each is."""

    def __init__(self, regs, resting):
        super().__init__(regs)
        self.resting = {r.url.split("//")[1] for r in resting}

    def handle_request(self, request):
        import httpx
        if request.url.host in self.resting and request.url.path.startswith("/log/"):
            return httpx.Response(503, json={"resting": {"until": 0}})
        return super().handle_request(request)


@pytest.mark.parametrize("damage", ["tile", "bundle"])
def test_a_mirror_at_the_newest_size_with_a_bad_tile_or_bundle_does_not_stop_an_audit(pair, tmp_path, monkeypatch,
                                                                                       capsys, damage):
    """A mirror listed first holds just what the registry holds, but serves one interior tile changed, or lacks an
    entry bundle. The audit reads the largest log, here the mirror's, with tiles and bundles from every place, each
    checked against it."""
    import json

    from grantstamp import mirror, tlog
    a, b, ea, eb, proof, _sb, _f = _proof_of(pair, tmp_path)
    for i in range(300):
        b.app.state.store.log_append("owner.updated", "own_other", {"note": i})
    b.cosign()
    mb = tmp_path / "mirror-b"
    mirror.pull(mirror.Source(b.url + "/log", http=b.http), mb, eb.policy())   # the size the registry has
    if damage == "tile":
        _flip(mb / tlog.tile_path(0, 0, tlog.TILE_WIDTH))
    else:
        (mb / tlog.tile_path("entries", 0, tlog.TILE_WIDTH)).unlink()
    cli = _audit_env(monkeypatch, tmp_path, [ea, dataclasses.replace(eb, mirrors=(str(mb),))], a, b)
    with pytest.raises(SystemExit) as done:
        cli.main(["audit", "--order", str(proof), "--json"])
    out = capsys.readouterr().out
    assert done.value.code == 0 and json.loads(out)["ok"] is True, out


def test_an_audit_reads_no_entry_past_the_proofs_checkpoints(pair, tmp_path, monkeypatch, capsys):
    """Both logs grow by hundreds of entries after the proof. The audit reads each only to see that it holds the
    proof's checkpoint, and reads no entry past it, so what either logged since cannot stop it."""
    import json

    from grantstamp import orderproof
    a, b, ea, eb, proof, _sb, _f = _proof_of(pair, tmp_path)
    doc = json.loads(proof.read_text())
    size = {reg.policy.logs[0].name: int(doc[part]["checkpoint"].split("\n")[1]) for part, reg in (("a", a), ("b", b))}
    for reg in (a, b):
        for i in range(600):
            reg.app.state.store.log_append("owner.updated", "own_other", {"note": i})
        reg.cosign()
    read, real = [], orderproof.OnceLog.entry

    def entry_(self, seq):
        read.append((self.checkpoint.origin, seq))
        return real(self, seq)
    monkeypatch.setattr(orderproof.OnceLog, "entry", entry_)
    cli = _audit_env(monkeypatch, tmp_path, [ea, eb], a, b)
    with pytest.raises(SystemExit) as done:
        cli.main(["audit", "--order", str(proof), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert done.value.code == 0 and res["ok"], res
    assert {o for o, _s in read} == set(size)
    assert not [(o, s) for o, s in read if s > size[o]], (size, sorted(set(read)))


def test_an_audit_needs_no_bundle_after_a_checkpoint_that_ends_one(pair, tmp_path, monkeypatch, capsys):
    """B's checkpoint in the proof ends an entry bundle. While B's registry rests, a mirror serves B's log without
    the bundle after it, which nothing in the proof needs. The audit holds."""
    import json

    from grantstamp import mirror, tlog
    a, b, files, a_stamp, b_stamp = setup(pair, tmp_path)
    s = b.app.state.store.db.one("SELECT MAX(seq) AS s FROM log")["s"]
    for i in range((-s) % 256):
        b.app.state.store.log_append("owner.updated", "own_other", {"pad": i})
    b.cosign()
    ea, eb = entry(a, "Studio A", folder(tmp_path, "a-anchors", files)), entry(b, "Studio B", tmp_path / "none")
    got = nodecheck.check_registries(fingerprint(tmp_path / "courier.bin"), "train", [ea, eb],
                                     http={a.url: a.http, b.url: b.http}, proofs=True)
    pr = got["order"][0]["proofs"][0]
    assert int(pr["proof"]["b"]["checkpoint"].split("\n")[1]) == 256
    proof = tmp_path / "proof.json"
    proof.write_text(json.dumps(pr["proof"]))
    for i in range(10):
        b.app.state.store.log_append("owner.updated", "own_other", {"after": i})
    b.cosign()
    mb = tmp_path / "mirror-b"
    mirror.pull(mirror.Source(b.url + "/log", http=b.http), mb, eb.policy())
    (mb / tlog.tile_path("entries", 1, 10)).unlink()
    cli = _audit_env(monkeypatch, tmp_path, [ea, dataclasses.replace(eb, mirrors=(str(mb),))], a, b)
    monkeypatch.setattr(cli, "_order_http", lambda: _Resting([a, b], [b]).client)
    with pytest.raises(SystemExit) as done:
        cli.main(["audit", "--order", str(proof), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert done.value.code == 0 and res["ok"] is True, res


def test_an_audit_reads_what_a_mirror_ahead_withholds_from_a_smaller_one(pair, tmp_path, monkeypatch, capsys):
    """While B's registry rests, a mirror ahead of the others serves good tiles but not its own last entry bundle,
    where the proof's checkpoint lies. A smaller mirror holds those entries, and its copy is checked against the
    larger log's tree: the audit holds."""
    import json

    from grantstamp import mirror, tlog
    a, b, ea, eb, proof, _sb, _f = _proof_of(pair, tmp_path)
    smaller, ahead = tmp_path / "mirror-smaller", tmp_path / "mirror-ahead"
    for d in (smaller, ahead):
        for i in range(3):
            b.app.state.store.log_append("owner.updated", "own_other", {"note": i})
        b.cosign()
        mirror.pull(mirror.Source(b.url + "/log", http=b.http), d, eb.policy())
    size = mirror.open_log(mirror.Source(str(ahead)), eb.policy()).checkpoint.size
    assert size < 256
    (ahead / tlog.tile_path("entries", 0, size)).unlink()
    cli = _audit_env(monkeypatch, tmp_path, [ea, dataclasses.replace(eb, mirrors=(str(smaller), str(ahead)))], a, b)
    monkeypatch.setattr(cli, "_order_http", lambda: _Resting([a, b], [b]).client)
    with pytest.raises(SystemExit) as done:
        cli.main(["audit", "--order", str(proof), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert done.value.code == 0 and res["ok"] is True, res


def test_a_proof_whose_checkpoint_is_made_up_does_not_name_a_second_history(pair, tmp_path, monkeypatch, capsys):
    """A proof file whose checkpoint of B has another root and no valid signature: the audit refuses the proof,
    and does not report that B showed two histories, which would wrong an honest registry."""
    import json

    from grantstamp import note
    a, b, ea, eb, proof, _sb, _f = _proof_of(pair, tmp_path)
    doc = json.loads(proof.read_text())
    text, _sigs = note.split_note(doc["b"]["checkpoint"])
    cp = note.Checkpoint.parse(text)
    doc["b"]["checkpoint"] = note.Checkpoint(cp.origin, cp.size, bytes(32)).text + "\n" + \
        doc["b"]["checkpoint"].split("\n\n", 1)[1]
    proof.write_text(json.dumps(doc))
    cli = _audit_env(monkeypatch, tmp_path, [ea, eb], a, b)
    with pytest.raises(SystemExit) as done:
        cli.main(["audit", "--order", str(proof), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert done.value.code == 1 and res["ok"] is False and "two_histories" not in res, res


@sqlite_only
@pytest.mark.parametrize("hidden", [False, True])
def test_a_second_history_at_the_largest_place_cannot_hide_behind_a_bad_tile(pair, tmp_path, monkeypatch, capsys,
                                                                             hidden):
    """A place shows a second history grown from the proof's checkpoint, larger than the true one. Hidden, it
    serves one interior tile changed: the one needed to read its log back to the true checkpoint, which no other
    place serves as its tree has it. Then whether the places show one history cannot be told, and the audit
    stops: it does not read that log as the one history. Not hidden, the audit reports the second history."""
    import json
    import sqlite3

    from grantstamp import mirror, tlog
    a, b, ea, eb, proof, _sb, _f = _proof_of(pair, tmp_path)
    fork_db = tmp_path / "b-fork.db"
    src, dst = sqlite3.connect(tmp_path / "b.test.db"), sqlite3.connect(fork_db)
    src.backup(dst)
    src.close(), dst.close()
    for i in range(300):
        b.app.state.store.log_append("owner.updated", "own_other", {"note": i})
    b.cosign()
    honest = tmp_path / "mirror-b"
    mirror.pull(mirror.Source(b.url + "/log", http=b.http), honest, eb.policy())
    fork = _fork_of(b, fork_db, 600, tmp_path)
    mf = tmp_path / "mirror-fork"
    mirror.pull(mirror.Source(b.url + "/log", http=fork), mf, eb.policy())
    if hidden:
        _flip(mf / tlog.tile_path(0, 1, tlog.TILE_WIDTH))
    cli = _audit_env(monkeypatch, tmp_path, [ea, dataclasses.replace(eb, mirrors=(str(honest), str(mf)))], a, b)
    with pytest.raises(SystemExit) as done:
        cli.main(["audit", "--order", str(proof), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert done.value.code == 1 and res["ok"] is False, res
    if hidden:
        assert "cannot be told" in res["why"] and "two_histories" not in res, res
    else:
        assert res.get("two_histories") == b.url, res


@sqlite_only
@pytest.mark.parametrize("edge", ["whole", "changed"])
def test_a_smaller_second_history_shows_though_its_tiles_do_not_add_up(pair, tmp_path, monkeypatch, capsys, edge):
    """A place shows a second history smaller than the true one. With its edge tile changed, its log does not open,
    but its signed checkpoint alone, read back from the true log, shows the second history."""
    import json
    import sqlite3

    from grantstamp import mirror, tlog
    a, b, ea, eb, proof, _sb, _f = _proof_of(pair, tmp_path)
    fork_db = tmp_path / "b-fork.db"
    src, dst = sqlite3.connect(tmp_path / "b.test.db"), sqlite3.connect(fork_db)
    src.backup(dst)
    src.close(), dst.close()
    for i in range(300):
        b.app.state.store.log_append("owner.updated", "own_other", {"note": i})
    b.cosign()
    fork = _fork_of(b, fork_db, 40, tmp_path)
    mf = tmp_path / "mirror-fork"
    mirror.pull(mirror.Source(b.url + "/log", http=fork), mf, eb.policy())
    size = mirror.open_log(mirror.Source(str(mf)), eb.policy()).checkpoint.size
    assert size < 256
    if edge == "changed":
        _flip(mf / tlog.tile_path(0, 0, size))
    cli = _audit_env(monkeypatch, tmp_path, [ea, dataclasses.replace(eb, mirrors=(str(mf),))], a, b)
    with pytest.raises(SystemExit):
        cli.main(["audit", "--order", str(proof), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert res["ok"] is False and res.get("two_histories") == b.url, res


@pytest.mark.parametrize("edge", ["whole", "changed"])
def test_a_checkpoint_larger_than_any_log_that_opens_stops_an_audit(pair, tmp_path, monkeypatch, capsys, edge):
    """While B's registry rests, the newest copy of its log is a mirror's. With its edge tile changed, that log does
    not open, and no log that does is as large as its checkpoint. Whether that checkpoint is the same history cannot
    be told, so the audit stops rather than read the smaller log as the one history."""
    import json

    from grantstamp import mirror, tlog
    a, b, ea, eb, proof, _sb, _f = _proof_of(pair, tmp_path)
    older, newer = tmp_path / "mirror-1", tmp_path / "mirror-2"
    mirror.pull(mirror.Source(b.url + "/log", http=b.http), older, eb.policy())
    for i in range(20):
        b.app.state.store.log_append("owner.updated", "own_other", {"note": i})
    b.cosign()
    mirror.pull(mirror.Source(b.url + "/log", http=b.http), newer, eb.policy())
    size = mirror.open_log(mirror.Source(str(newer)), eb.policy()).checkpoint.size
    assert size < 256
    if edge == "changed":
        _flip(newer / tlog.tile_path(0, 0, size))
    cli = _audit_env(monkeypatch, tmp_path, [ea, dataclasses.replace(eb, mirrors=(str(older), str(newer)))], a, b)
    monkeypatch.setattr(cli, "_order_http", lambda: _Resting([a, b], [b]).client)
    with pytest.raises(SystemExit) as done:
        cli.main(["audit", "--order", str(proof), "--json"])
    res = json.loads(capsys.readouterr().out)
    if edge == "whole":
        assert done.value.code == 0 and res["ok"] is True, res
    else:
        assert done.value.code == 1 and "cannot be told" in res["why"], res


def _sides(*pairs):
    """Each registry as an audit reads it now: its log at the registry, under the policy the list pins."""
    from grantstamp import mirror, orderproof
    return [orderproof.side_for(e, mirror.open_log(mirror.Source(reg.url + "/log", http=reg.http), e.policy()),
                                reg.http) for e, reg in pairs]


def test_an_audit_counts_no_anchor_of_more_entries_than_the_proofs_checkpoint(pair, tmp_path):
    """A's first map was the one checks read at an earlier checkpoint too, and a proof is changed to name that
    checkpoint as A's. Its only anchor is of more entries, so it shows nothing that checkpoint holds, and the audit
    refuses it."""
    import json

    from grantstamp import orderproof
    world, a, b = pair
    a.upload(tmp_path, "courier")
    a.app.state.maps.refresh(force=True)
    early = a.cosign()                                     # A's map is the one checks read, with no anchor yet
    for i in range(3):
        a.app.state.store.log_append("owner.updated", "own_other", {"note": i})
    _x, files = anchor(world, a)                           # of more entries than the early checkpoint
    b.upload(tmp_path, "courier")
    b.app.state.maps.refresh(force=True)
    b.cosign()
    a.cosign()
    ea, eb = entry(a, "Studio A", folder(tmp_path, "a-anchors", files)), entry(b, "Studio B", tmp_path / "none")
    got = nodecheck.check_registries(fingerprint(tmp_path / "courier.bin"), "train", [ea, eb],
                                     http={a.url: a.http, b.url: b.http}, proofs=True)
    doc = json.loads(json.dumps(got["order"][0]["proofs"][0]["proof"]))
    assert orderproof.check_proof(doc, *_sides((ea, a), (eb, b)))["ok"] is True
    res = orderproof.check_proof({**doc, "a": {**doc["a"], "checkpoint": early}}, *_sides((ea, a), (eb, b)))
    assert res["ok"] is False and "anchor" in res["why"], res


def test_an_audit_refuses_a_first_map_of_more_entries_than_the_proofs_checkpoint(pair, tmp_path):
    """A's map is built again after the proof, and that generation holds evidence for A's upload too. A proof
    changed to carry it as A's first map names a map its own checkpoint of A does not hold: refused for that."""
    import json

    from grantstamp import checkmap, orderproof, sealmap, tlog
    a, b, ea, eb, proof, _sb, _f = _proof_of(pair, tmp_path)
    doc = json.loads(proof.read_text())
    a_size = int(doc["a"]["checkpoint"].split("\n")[1])
    a.app.state.maps.refresh(force=True)                   # a later generation, within hours of the first
    a.cosign()
    side_a, side_b = _sides((ea, a), (eb, b))
    up, sha = doc["a"]["upload"], doc["sha256"]
    later = [(m, d) for m, _base, d in checkmap.first_map_copies(side_a.opened, side_a.places, up["entry"])
             if m > a_size]
    m, fdoc = later[0]
    fm = checkmap.check_first_map(fdoc, side_a.opened, sha, stamp_id=doc["a"]["stamp"], commit_entry=up["entry"],
                                  place=up["place"], token=checkmap.token_in(a.url, a.http),
                                  shares=orderproof.grading_shares())
    _tok, out = checkmap.token_in(a.url, a.http)(fdoc["notice"], sha)
    carried = {"format": checkmap.FIRST_MAPS_FORMAT, "map_entry": m, "notice": fdoc["notice"], "index": fdoc["index"],
               "uploads": [up["entry"]], "blobs": {sealmap.first_map_name(out, fm["generation"], up["entry"]): fm["blob"]},
               "bundles": {str(fm["leaf"] // tlog.TILE_WIDTH): fm["bundle"]}}
    assert orderproof.check_proof(doc, side_a, side_b)["ok"] is True
    res = orderproof.check_proof({**doc, "a": {**doc["a"], "first_map": carried}}, side_a, side_b)
    assert res["ok"] is False and "within the proof's checkpoint" in res["why"], res


def _a_with_tiles_only_a_proof_reads(world, a, tmp_path):
    """A whose first map, and the anchor of it, sit in an entry bundle that a check's answer does not read: a
    newer map follows hundreds of entries later, and the answer reads only from there on."""
    a.upload(tmp_path, "courier")
    for i in range(300):
        a.app.state.store.log_append("owner.updated", "own_other", {"note": i})
    a.app.state.maps.refresh(force=True)                   # the first map, in bundle 1
    _x, files = anchor(world, a)
    for i in range(300):
        a.app.state.store.log_append("owner.updated", "own_other", {"note": 1000 + i})
    a.app.state.maps.refresh(force=True)                   # the newest map, in bundle 2
    a.cosign()
    return files


def test_a_proof_reads_a_tile_the_place_that_answered_serves_wrong_from_another(pair, tmp_path):
    """The mirror that answered A's part of a check serves a tile of A's log changed, one its answer did not need
    but the proof does. The proof reads that tile from another place the list names, checked against the tree."""
    from grantstamp import mirror, tlog
    world, a, b = pair
    files = _a_with_tiles_only_a_proof_reads(world, a, tmp_path)
    b_seq = b.upload(tmp_path, "courier")
    b.app.state.maps.refresh(force=True)
    b.cosign()
    ea, eb = entry(a, "Studio A", folder(tmp_path, "a-anchors", files)), entry(b, "Studio B", tmp_path / "none")
    ma = tmp_path / "mirror-a"
    mirror.pull(mirror.Source(a.url + "/log", http=a.http), ma, ea.policy())
    _flip(ma / tlog.tile_path(0, 1, tlog.TILE_WIDTH))
    got = nodecheck.check_registries(fingerprint(tmp_path / "courier.bin"), "train",
                                     [dataclasses.replace(ea, mirrors=(str(ma),)), eb],
                                     http={a.url: a.http, b.url: b.http})
    at_a = next(p for p in got["registries"] if p["registry"] == a.url)
    assert at_a["answer"]["host"] == str(ma)
    assert [p["stamp"] for p in got["preceded"]] == [stamp_of(b, b_seq)], got["order"]


def test_a_proof_refuses_a_bundle_another_place_serves_changed(pair, tmp_path):
    """The mirror that answered B's part of a check lacks an older entry bundle. The next place the list names
    serves it changed, and the registry serves it right. Each copy is checked against the tree before it is read,
    so the changed one is passed over."""
    from grantstamp import mirror, tlog
    a, b, files, a_stamp, b_stamp = setup(pair, tmp_path)
    for i in range(300):
        b.app.state.store.log_append("owner.updated", "own_other", {"note": i})
    b.app.state.maps.refresh(force=True)
    b.cosign()
    eb = entry(b, "Studio B", tmp_path / "none")
    lacking, changed = tmp_path / "mirror-1", tmp_path / "mirror-2"
    for d in (lacking, changed):
        mirror.pull(mirror.Source(b.url + "/log", http=b.http), d, eb.policy())
    path = tlog.tile_path("entries", 0, tlog.TILE_WIDTH)
    (lacking / path).unlink()
    raw = (changed / path).read_bytes()
    assert raw.count(b'"stamp.registered"') >= 1
    (changed / path).write_bytes(raw.replace(b'"stamp.registered"', b'"stamp.registerez"'))   # same length
    got = nodecheck.check_registries(fingerprint(tmp_path / "courier.bin"), "train",
                                     [entry(a, "Studio A", folder(tmp_path, "a-anchors", files)),
                                      dataclasses.replace(eb, mirrors=(str(lacking), str(changed)))],
                                     http={a.url: a.http, b.url: b.http})
    at_b = next(p for p in got["registries"] if p["registry"] == b.url)
    assert at_b["answer"]["host"] == str(lacking)
    assert [p["stamp"] for p in got["preceded"]] == [b_stamp], got["order"]


def test_a_proof_keeps_the_bundles_the_answer_read(pair, tmp_path, monkeypatch):
    """While B's registry rests, a mirror answers B's part of a check, reading the entry bundle that ends at its
    checkpoint, and then serves it no more. No other place has that bundle as wide. The proof reads the copy the
    answer kept, which was checked against the tree when it was read."""
    from grantstamp import mirror, tlog
    a, b, files, a_stamp, b_stamp = setup(pair, tmp_path)
    for i in range(300):
        b.app.state.store.log_append("owner.updated", "own_other", {"note": i})
    b.cosign()
    eb = entry(b, "Studio B", tmp_path / "none")
    mb = tmp_path / "mirror-b"
    mirror.pull(mirror.Source(b.url + "/log", http=b.http), mb, eb.policy())
    size = mirror.open_log(mirror.Source(str(mb)), eb.policy()).checkpoint.size
    last = tlog.tile_path("entries", (size - 1) // 256, tlog.tile_width(0, (size - 1) // 256, size))
    served, real = [], mirror.Source._one

    def one(self, base, path, limit=None):
        if base == str(mb) and path == last:
            served.append(path)
            if len(served) > 1:
                return None   # gone, once read
        return real(self, base, path, limit)
    monkeypatch.setattr(mirror.Source, "_one", one)
    got = nodecheck.check_registries(fingerprint(tmp_path / "courier.bin"), "train",
                                     [entry(a, "Studio A", folder(tmp_path, "a-anchors", files)),
                                      dataclasses.replace(eb, mirrors=(str(mb),))],
                                     http={a.url: a.http, b.url: _Resting([b], [b]).client})
    at_b = next(p for p in got["registries"] if p["registry"] == b.url)
    assert at_b["answer"]["host"] == str(mb) and served == [last]
    assert [p["stamp"] for p in got["preceded"]] == [b_stamp], got["order"]
