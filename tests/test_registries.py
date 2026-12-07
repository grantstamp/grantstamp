# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The signed list of registries: k of n keys, roots that rotate only with old and new keys, and lists that never
go backwards."""

import copy

import pytest

from grantstamp import hybrid
from grantstamp.crypto import generate_key, public_jwk
from grantstamp.registries import (LIST_TYPE, ROOT_TYPE, ListError, Registry, RegistryList, Root, accept, closed, digest,
                                   effective, first_root, sign, walk_roots)

ROOT_KEYS = [hybrid.generate() for _ in range(3)]
LIST_KEYS = [hybrid.generate() for _ in range(3)]


def root_doc(version, root_keys, list_keys, root_threshold=2, list_threshold=2):
    return {"_type": ROOT_TYPE, "version": version, "root_keys": [hybrid.public(k) for k in root_keys],
            "root_threshold": root_threshold, "list_keys": [hybrid.public(k) for k in list_keys],
            "list_threshold": list_threshold}


def entry(host, **extra):
    return {"url": f"https://{host}", "operator": f"the people at {host}",
            "log": {"origin": f"{host}/log", "vkey": f"{host}+abcd+key", "witnesses": {"w1": "w1+abcd+key"}, "quorum": 1},
            "keys": [public_jwk(generate_key())], "anchors": f"https://{host}/anchors", **extra}


def logged(*envelopes):
    """What the project's witnessed log holds: these, and nothing else."""
    held = {digest(e) for e in envelopes}
    return lambda d: d in held


ANY = lambda d: True   # noqa: E731  (for tests about something else)


def list_doc(version, previous, registries, issued=1_796_000_000):
    return {"_type": LIST_TYPE, "version": version, "previous": previous, "issued": issued, "registries": registries}


ROOT1 = sign(root_doc(1, ROOT_KEYS, LIST_KEYS), ROOT_KEYS[:2])
REGS = [entry("registry.example"), entry("second.example")]


_CHAIN: list = []


def lists(n):
    """A chain of n lists, each naming the one before. ML-DSA signs with fresh randomness each time, so the chain is
    signed once and kept, and every call sees the same lists."""
    while len(_CHAIN) < n:
        _CHAIN.append(sign(list_doc(len(_CHAIN) + 1, digest(_CHAIN[-1]) if _CHAIN else None, REGS), LIST_KEYS[:2]))
    return copy.deepcopy(_CHAIN[:n])


def test_a_root_needs_enough_of_its_own_keys():
    root = first_root(ROOT1)
    assert (root.version, root.root_threshold, root.list_threshold) == (1, 2, 2)
    with pytest.raises(ListError, match="signed by 1"):
        first_root(sign(root_doc(1, ROOT_KEYS, LIST_KEYS), ROOT_KEYS[:1]))
    doubled = sign(root_doc(1, ROOT_KEYS, LIST_KEYS), ROOT_KEYS[:1])
    doubled["signatures"] *= 2                                   # one key twice still counts once
    with pytest.raises(ListError):
        first_root(doubled)
    with pytest.raises(ListError, match="threshold"):
        Root.parse(sign(root_doc(1, ROOT_KEYS, LIST_KEYS, root_threshold=4), ROOT_KEYS))


def test_a_new_root_needs_the_old_keys_and_its_own():
    root1 = first_root(ROOT1)
    new_keys = [hybrid.generate() for _ in range(3)]
    doc2 = root_doc(2, new_keys, LIST_KEYS)
    root2 = walk_roots(root1, [sign(doc2, ROOT_KEYS[:2] + new_keys[:2])], logged=ANY)
    assert root2.version == 2 and root2.root_keys == [hybrid.public(k) for k in new_keys]
    with pytest.raises(ListError, match="by root 1"):
        walk_roots(root1, [sign(doc2, new_keys)], logged=ANY)    # the new keys alone: a thief's root
    with pytest.raises(ListError, match="by itself"):
        walk_roots(root1, [sign(doc2, ROOT_KEYS)], logged=ANY)   # the old keys alone
    with pytest.raises(ListError, match="does not follow"):
        walk_roots(root1, [sign(root_doc(3, new_keys, LIST_KEYS), ROOT_KEYS[:2] + new_keys[:2])], logged=ANY)


def test_one_stolen_key_cannot_sign_a_list():
    root = first_root(ROOT1)
    with pytest.raises(ListError, match="signed by 1"):
        accept(sign(list_doc(1, None, REGS), LIST_KEYS[:1]), root, logged=ANY)
    with pytest.raises(ListError, match="signed by 0"):
        accept(sign(list_doc(1, None, REGS), ROOT_KEYS), root, logged=ANY)  # root keys do not sign lists
    assert accept(sign(list_doc(1, None, REGS), LIST_KEYS[1:]), root, logged=ANY).version == 1


def test_lists_never_go_backwards_and_must_follow_on():
    root = first_root(ROOT1)
    l1, l2, l3 = lists(3)
    seen = accept(l1, root, logged=ANY)
    assert accept(l3, root, seen, between=[l2], logged=ANY).version == 3
    with pytest.raises(ListError, match="does not follow"):
        accept(l3, root, seen, logged=ANY)                                   # the list between is missing
    forged = sign(list_doc(2, digest(l1), [entry("evil.example")]), LIST_KEYS[:2])
    with pytest.raises(ListError, match="does not follow"):
        accept(l3, root, seen, between=[forged], logged=ANY)                 # another list 2 than the one l3 names
    newest = accept(l3, root, seen, between=[l2], logged=ANY)
    with pytest.raises(ListError, match="older than list 3"):
        accept(l2, root, newest, logged=ANY)
    with pytest.raises(ListError, match="two different lists"):
        accept(sign(list_doc(3, digest(l2), REGS[:1]), LIST_KEYS[:2]), root, newest, logged=ANY)
    assert accept(l3, root, newest, logged=ANY) is newest
    with pytest.raises(ListError, match="this release knows"):
        accept(l1, root, newest_known=2, logged=ANY)


def test_entries_are_checked():
    for bad, why in ((entry("plain.example", url="http://plain.example"), "https"),
                     ({**entry("nolog.example"), "log": {}}, "origin"),
                     ({**entry("rsa.example"), "keys": [{"kty": "RSA", "n": "x", "e": "AQAB"}]}, "Ed25519"),
                     ({**entry("http-anchors.example"), "anchors": "http://x.example"}, "anchors")):
        with pytest.raises(ListError, match=why):
            Registry.parse(bad)
    with pytest.raises(ListError, match="twice"):
        RegistryList.parse(sign(list_doc(1, None, [REGS[0], REGS[0]]), LIST_KEYS[:2]))


def test_the_users_own_changes_sit_on_top_of_the_signed_list():
    lst = RegistryList.parse(sign(list_doc(1, None, [*REGS, entry("old.example", retired="closed")]), LIST_KEYS[:2]))
    assert [r.url for r in effective(lst)] == ["https://registry.example", "https://second.example"]
    mine = {"drop": ["https://second.example/"], "add": [entry("mine.example"), entry("registry.example"),
                                                        entry("second.example")]}
    assert [r.url for r in effective(lst, mine)] == ["https://registry.example", "https://mine.example"]
    # a user's own addition names its own operator and witnesses: its uploads are never ordered (0.7)
    assert [r.vetted for r in effective(lst, mine)] == [True, False]


def test_a_root_or_a_list_must_be_in_the_projects_witnessed_log():
    """Signatures alone would let the project show one list to some users and another to the rest."""
    root1 = first_root(ROOT1)
    new_keys = [hybrid.generate() for _ in range(3)]
    root2 = sign(root_doc(2, new_keys, LIST_KEYS), ROOT_KEYS[:2] + new_keys[:2])
    with pytest.raises(ListError, match="root 2 is not in the project's witnessed log"):
        walk_roots(root1, [root2], logged=logged())
    assert walk_roots(root1, [root2], logged=logged(root2)).version == 2
    l1 = sign(list_doc(1, None, REGS), LIST_KEYS[:2])
    with pytest.raises(ListError, match="list 1 is not in the project's witnessed log"):
        accept(l1, root1, logged=logged(root2))
    assert accept(l1, root1, logged=logged(l1)).version == 1


def test_a_registry_is_known_by_its_log_which_needs_its_witnesses():
    for bad, why in (({**entry("nw.example"), "log": {"origin": "nw.example/log", "vkey": "k", "quorum": 1}}, "witnesses"),
                     ({**entry("q0.example"), "log": {**entry("q0.example")["log"], "quorum": 0}}, "quorum"),
                     ({**entry("q2.example"), "log": {**entry("q2.example")["log"], "quorum": 2}}, "quorum")):
        with pytest.raises(ListError, match=why):
            Registry.parse(bad)
    twin = {**entry("twin.example"), "log": REGS[0]["log"]}          # another address, the same log
    with pytest.raises(ListError, match="by its address or by its log"):
        RegistryList.parse(sign(list_doc(1, None, [REGS[0], twin]), LIST_KEYS[:2]))
    lst = RegistryList.parse(sign(list_doc(1, None, REGS), LIST_KEYS[:2]))
    assert [r.url for r in effective(lst, {"add": [twin]})] == ["https://registry.example", "https://second.example"]


def test_the_list_says_who_runs_a_registry_and_which_witnesses_are_outside_it():
    with pytest.raises(ListError, match="who runs it"):
        Registry.parse({k: v for k, v in entry("anon.example").items() if k != "operator"})
    with pytest.raises(ListError, match="outside"):
        Registry.parse(entry("o.example", outside=["w9"]))             # not one of its witnesses
    with pytest.raises(ListError, match="outside"):
        Registry.parse(entry("o.example", outside=["w1", "w1"]))
    r = Registry.parse(entry("o.example", outside=["w1"]))
    assert r.operator == "the people at o.example" and r.outside == ("w1",)
    assert Registry.parse(entry("p.example")).outside == ()                 # no outside witness yet
    # every checkpoint a check accepts must be one an outside witness cosigned: the quorum is more than the
    # witnesses its operator runs, or the list pins the outside ones alone
    two = {"witnesses": {"w1": "w1+00000000+AAAA", "own": "own+00000000+AAAA"}}
    with pytest.raises(ListError, match="quorum must be more"):
        Registry.parse(entry("q.example", outside=["w1"], log={**entry("q.example")["log"], **two, "quorum": 1}))
    assert Registry.parse(entry("q.example", outside=["w1"], log={**entry("q.example")["log"], **two,
                                                                  "quorum": 2})).outside == ("w1",)


def test_a_registry_that_closed_is_still_read_and_one_retired_for_misbehaviour_is_not():
    with pytest.raises(ListError, match="retired must be"):
        Registry.parse(entry("x.example", retired=True))
    lst = RegistryList.parse(sign(list_doc(1, None, [*REGS, entry("closed.example", retired="closed"),
                                                     entry("bad.example", retired="misbehaviour")]), LIST_KEYS[:2]))
    assert [r.url for r in effective(lst)] == ["https://registry.example", "https://second.example"]
    assert [r.url for r in closed(lst)] == ["https://closed.example"]
    assert closed(lst, {"drop": ["https://closed.example"]}) == []


def test_every_list_between_must_be_in_the_log_too():
    root = first_root(ROOT1)
    l1, l2, l3 = lists(3)
    seen = accept(l1, root, logged=ANY)
    with pytest.raises(ListError, match="list 2 is not in the project's witnessed log"):
        accept(l3, root, seen, between=[l2], logged=logged(l1, l3))
    assert accept(l3, root, seen, between=[l2], logged=logged(l1, l2, l3)).version == 3


def test_a_users_own_addition_cannot_bring_back_a_registry_the_list_retired():
    bad, gone = entry("bad.example", retired="misbehaviour"), entry("gone.example", retired="closed")
    lst = RegistryList.parse(sign(list_doc(1, None, [*REGS, bad, gone]), LIST_KEYS[:2]))
    back = {"add": [{**bad, "retired": None}, {**entry("other.example"), "log": bad["log"]}, {**gone, "retired": None}]}
    assert [r.url for r in effective(lst, back)] == ["https://registry.example", "https://second.example"]
    assert [r.url for r in closed(lst, back)] == ["https://gone.example"]       # read only as closed


# ---------------------------------------------------------------- the project's log holds every root and list (0.7)
try:
    from fastapi.testclient import TestClient

    from conftest import FakeVerifier
    from grantstamp_server import admin
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
except ImportError:  # pragma: no cover
    create_app = None

server = pytest.mark.skipif(create_app is None, reason="grantstamp-server not installed")


def _registry(tmp_path):
    app = create_app(Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True,
                              require_identity=False), verifier=FakeVerifier())
    return app, TestClient(app)


def _name(env):
    return "registries/" + digest(env).replace(":", "-") + ".json"


@server
def test_the_log_takes_roots_and_lists_only_in_order(tmp_path):
    import json

    app, http = _registry(tmp_path)
    store = app.state.store
    chain = lists(3)
    with pytest.raises(SystemExit, match="log a root before any list"):
        admin.log_registries(store, chain[0])
    assert admin.log_registries(store, ROOT1)["version"] == 1
    assert admin.log_registries(store, chain[0])["version"] == 1
    with pytest.raises(SystemExit, match="does not follow"):
        admin.log_registries(store, chain[2])                       # list 2 is missing
    with pytest.raises(SystemExit, match="in the log already"):
        admin.log_registries(store, chain[0])
    forged = sign(list_doc(2, digest(chain[0]), REGS), [LIST_KEYS[0], hybrid.generate()])
    with pytest.raises(SystemExit, match="list 2"):                 # one list key is not enough
        admin.log_registries(store, forged)
    assert admin.log_registries(store, chain[1])["version"] == 2
    new_keys = [hybrid.generate() for _ in range(3)]
    with pytest.raises(SystemExit, match="root 2"):                 # a new root needs the old root's keys too
        admin.log_registries(store, sign(root_doc(2, new_keys, LIST_KEYS), new_keys[:2]))
    assert admin.log_registries(store, sign(root_doc(2, new_keys, LIST_KEYS), ROOT_KEYS[:2] + new_keys[:2]))["version"] == 2
    with pytest.raises(SystemExit, match="neither a root nor a list"):
        admin.log_registries(store, {"signed": {"_type": "something else"}, "signatures": []})
    r = http.get("/" + _name(chain[1]))                             # served by its hash, exactly as logged
    assert r.status_code == 200 and json.loads(r.content) == chain[1]
    assert http.get("/registries/sha256-" + "0" * 64 + ".json").status_code == 404
    assert http.get("/registries/list.json").status_code == 404


@server
def test_a_mirror_copies_every_logged_root_and_list_and_only_exact_copies(tmp_path):
    import json

    from grantstamp import mirror, note
    from grantstamp.util import canonical_json

    app, http = _registry(tmp_path)
    chain = lists(2)
    for env in (ROOT1, *chain):
        admin.log_registries(app.state.store, env)
    policy = note.Policy.parse(http.get("/v1/log/policy").text)
    bad = tmp_path / "bad"                                          # a copy whose signatures were changed
    (bad / "registries").mkdir(parents=True)
    tampered = {"signed": chain[1]["signed"], "signatures": chain[1]["signatures"][:1]}
    (bad / _name(chain[1])).write_bytes(canonical_json(tampered))
    report = mirror.pull(mirror.Source("http://testserver/log", http=http), tmp_path / "copy", policy, also=[str(bad)])
    assert report["problems"] == []
    for env in (ROOT1, *chain):
        assert json.loads((tmp_path / "copy" / _name(env)).read_text()) == env   # the logged one, not the tampered one
    # a copy that finds no exact copy anywhere says so, and writes nothing
    app.state.store.db.execute("UPDATE log_openings SET payload = ? WHERE seq = (SELECT MAX(seq) FROM log)",
                               (canonical_json(tampered).decode(),))
    report = mirror.pull(mirror.Source("http://testserver/log", http=http), tmp_path / "copy2", policy)
    assert any("not copied" in p for p in report["problems"]) and not (tmp_path / "copy2" / _name(chain[1])).exists()


DEEP = '{"x":' * 2_000 + "1" + "}" * 2_000
NOT_DIGESTED = ['{"signed": {"x": 1.5}, "signatures": []}', '{"signed": {"x": "\\ud800"}, "signatures": []}', DEEP]


@pytest.mark.parametrize("bad", NOT_DIGESTED, ids=["float", "surrogate", "deep"])
def test_a_place_whose_copy_of_a_list_does_not_read_is_passed_over(tmp_path, bad):
    """A copy that parses but that no digest takes, or JSON nested too deep, is a wrong copy: the next place's
    exact copy is taken."""
    import json

    from grantstamp import mirror
    from grantstamp.util import digest_json
    env = {"signed": {"_type": "x", "version": 1}, "signatures": []}
    name = "registries/sha256-" + "ab" * 32 + ".json"
    good, hostile = tmp_path / "good", tmp_path / "hostile"
    for d, text in ((good, json.dumps(env)), (hostile, bad)):
        (d / "registries").mkdir(parents=True)
        (d / name).write_text(text)
    assert mirror.registries_copy([str(hostile), str(good)], name, digest_json(env), None) == env


@server
@pytest.mark.parametrize("bad", NOT_DIGESTED, ids=["float", "surrogate", "deep"])
def test_a_place_named_first_that_serves_a_list_that_does_not_read_cannot_hold_a_client_back(tmp_path, bad):
    from grantstamp import registries
    app, http = _registry(tmp_path)
    log = {"policy": http.get("/v1/log/policy").text, "urls": ["https://registry.example/log"]}
    root1 = sign({**root_doc(1, ROOT_KEYS, LIST_KEYS), "log": log}, ROOT_KEYS[:2])
    chain = lists(2)
    for env in (root1, *chain):
        admin.log_registries(app.state.store, env)
    hostile = tmp_path / "hostile"
    (hostile / "registries").mkdir(parents=True)
    (hostile / _name(chain[1])).write_text(bad)
    got = registries.update(root1, {}, places=[str(hostile), "http://testserver/log"], http=http)
    assert got["list"] == chain[1]


@server
def test_a_client_walks_the_logged_roots_and_lists_from_the_root_its_release_ships(tmp_path):
    from grantstamp import registries
    from grantstamp.util import canonical_json

    app, http = _registry(tmp_path)
    store = app.state.store
    log = {"policy": http.get("/v1/log/policy").text, "urls": ["https://registry.example/log"]}
    root1 = sign({**root_doc(1, ROOT_KEYS, LIST_KEYS), "log": log}, ROOT_KEYS[:2])
    chain = lists(5)
    for env in (root1, chain[0], chain[1]):
        admin.log_registries(store, env)
    here = ["http://testserver/log"]
    state = registries.update(root1, {}, places=here, http=http)
    assert state["list"] == chain[1] and state["root"] == root1 and state["log_size"] == 3
    assert registries.stale(state)                                  # this log has no witnesses: never fresh
    for env in chain[2:]:
        admin.log_registries(store, env)
    later = registries.update(root1, state, places=here, http=http)
    assert later["list"] == chain[4]                                # through lists 3 and 4, each in the log

    # a new root, signed by the old keys and its own, with new list keys: the next list must use them
    new_root, new_list = [hybrid.generate() for _ in range(3)], [hybrid.generate() for _ in range(3)]
    root2 = sign({**root_doc(2, new_root, new_list), "log": log}, ROOT_KEYS[:2] + new_root[:2])
    admin.log_registries(store, root2)
    list6 = sign(list_doc(6, digest(chain[4]), REGS), new_list[:2])
    admin.log_registries(store, list6)
    newest = registries.update(root1, later, places=here, http=http)
    assert newest["root"] == root2 and newest["list"] == list6

    # a list this machine accepted that the log does not hold: a fork, or the wrong log
    other = sign(list_doc(9, None, REGS), LIST_KEYS[:2])
    with pytest.raises(ListError, match="accepted before, is not in the project's log"):
        registries.update(root1, {"list": other}, places=here, http=http)

    # a place that serves a changed copy is passed over for one that matches the log
    bad = tmp_path / "bad"
    (bad / "registries").mkdir(parents=True)
    (bad / _name(list6)).write_bytes(canonical_json({"signed": list6["signed"], "signatures": []}))
    assert registries.update(root1, {}, places=[str(bad), *here], http=http)["list"] == list6


def test_a_list_is_stale_when_the_projects_log_was_last_seen_cosigned_long_ago():
    from grantstamp import registries

    now = 1_800_000_000
    assert registries.stale({"fresh_at": now - 3600}, now) is False
    assert registries.stale({"fresh_at": now - registries.STALE_AFTER - 1}, now) is True
    assert registries.stale({}, now) is True


def test_a_root_that_names_the_projects_log_must_name_it_fully():
    from grantstamp import note
    from grantstamp.registries import Root

    policy = "log " + note.Signer("a.example/log", note.SIG_ED25519, generate_key()).verifier.vkey + "\nquorum none"
    base = root_doc(1, ROOT_KEYS, LIST_KEYS)
    for log, why in (({"urls": ["https://a.example/log"]}, "witness policy"),
                     ({"policy": "not a policy", "urls": ["https://a.example/log"]}, "does not read"),
                     ({"policy": policy, "urls": ["http://a.example/log"]}, "https"),
                     ({"policy": policy, "urls": []}, "https")):
        with pytest.raises(ListError, match=why):
            Root.parse(sign({**base, "log": log}, ROOT_KEYS[:2]))
    assert Root.parse(sign({**base, "log": {"policy": policy, "urls": ["https://a.example/log/"]}},
                           ROOT_KEYS[:2])).log_urls == ("https://a.example/log",)


@server
def test_a_place_that_is_behind_cannot_hold_a_client_back_and_a_log_that_went_back_is_refused(tmp_path):
    from grantstamp import mirror, note, registries
    from grantstamp.crypto import private_key_to_pem

    pem = private_key_to_pem(generate_key()).decode()

    def registry(name):
        app = create_app(Settings(db_url=f"sqlite:///{tmp_path}/{name}.db", public_url="http://testserver", dev=True,
                                  require_identity=False, registry_key_pem=pem, log_origin="testserver/log"),
                         verifier=FakeVerifier())
        return app, TestClient(app)

    app, http = registry("a")
    log = {"policy": http.get("/v1/log/policy").text, "urls": ["https://registry.example/log"]}
    root1 = sign({**root_doc(1, ROOT_KEYS, LIST_KEYS), "log": log}, ROOT_KEYS[:2])
    chain = lists(2)
    for env in (root1, chain[0]):
        admin.log_registries(app.state.store, env)
    old = tmp_path / "old"                                          # a mirror that stopped at list 1
    mirror.pull(mirror.Source("http://testserver/log", http=http), old, note.Policy.parse(log["policy"]))
    admin.log_registries(app.state.store, chain[1])
    state = registries.update(root1, {}, places=[str(old), "http://testserver/log"], http=http)
    assert state["list"] == chain[1] and state["log_size"] == 3      # the newest checkpoint any place shows

    # the same key and origin, another history: a client that saw it refuses this one
    other, other_http = registry("b")
    for env in (root1, chain[0]):
        admin.log_registries(other.state.store, env)
    for i in range(3):
        other.state.store.log_append("bitcoin.beacon", f"{i:064x}", {"height": i})
    seen = registries.update(root1, {}, places=["http://testserver/log"], http=other_http)
    with pytest.raises(ListError, match="seen at 5 entries before, and shows only 3 now"):
        registries.update(root1, seen, places=["http://testserver/log"], http=http)


@server
def test_the_command_line_makes_keys_signs_and_follows_the_list_from_a_copy_of_the_log(tmp_path, monkeypatch):
    """What the project's key holders and its users run. Keys are made and used offline. A user's machine takes the
    list from a mirror's copy of the log, and keeps its own changes on top."""
    import json
    import subprocess
    import sys

    from grantstamp import mirror, note

    def run(*argv, ok=True):
        r = subprocess.run([sys.executable, "-m", "grantstamp", "registries", *map(str, argv)], capture_output=True,
                           text=True, env={**__import__("os").environ, "GRANTSTAMP_HOME": str(tmp_path / "home")})
        assert (r.returncode == 0) == ok, r.stderr
        return r

    pubs = {}
    for name in ("r1", "r2", "l1"):
        pubs[name] = json.loads(run("keygen", tmp_path / f"{name}.pem").stdout)
    assert run("keygen", tmp_path / "r1.pem", ok=False).returncode == 1        # never over a key
    app, http = _registry(tmp_path)
    log = {"policy": http.get("/v1/log/policy").text, "urls": ["https://registry.example/log"]}
    root = {"_type": ROOT_TYPE, "version": 1, "root_keys": [pubs["r1"], pubs["r2"]], "root_threshold": 2,
            "list_keys": [pubs["l1"]], "list_threshold": 1, "log": log}
    (tmp_path / "root.json").write_text(json.dumps(root))
    run("sign", tmp_path / "root.json", "--key", tmp_path / "r1.pem")
    run("sign", tmp_path / "root.json", "--key", tmp_path / "r2.pem")
    run("sign", tmp_path / "root.json", "--key", tmp_path / "r2.pem")       # signing twice keeps one signature
    signed_root = json.loads((tmp_path / "root.json").read_text())
    assert len(signed_root["signatures"]) == 2
    (tmp_path / "list.json").write_text(json.dumps(list_doc(1, None, REGS)))
    run("sign", tmp_path / "list.json", "--key", tmp_path / "l1.pem")
    for f in ("root.json", "list.json"):
        admin.log_registries(app.state.store, json.loads((tmp_path / f).read_text()))
    copy = tmp_path / "copy"
    mirror.pull(mirror.Source("http://testserver/log", http=http), copy, note.Policy.parse(log["policy"]))

    assert "no list of registries yet" in run("show").stdout
    assert "ships no root" in run("update", ok=False).stderr
    shown = json.loads(run("update", "--root", tmp_path / "root.json", "--from", copy, "--json").stdout)
    assert shown["list"] == 1 and shown["registries"] == ["https://registry.example", "https://second.example"]
    run("drop", "https://second.example")
    extra = entry("third.example")
    (tmp_path / "third.json").write_text(json.dumps(extra))
    run("add", tmp_path / "third.json")
    shown = json.loads(run("show", "--json").stdout)
    assert shown["registries"] == ["https://registry.example", "https://third.example"] and shown["stale"] is True
    assert "may be out of date" in run("show").stdout


@server
def test_two_runs_at_once_log_one_list_2_and_the_other_is_refused(tmp_path, monkeypatch):
    """The check and the entry are one transaction, with other writers to the log held off. On Postgres two
    operators who log different lists 2 at once get one in the log and a refusal, never both (0.7)."""
    import os
    import threading
    import time as time_
    import uuid

    pg = os.environ.get("GRANTSTAMP_TEST_PG")
    if not pg:
        pytest.skip("set GRANTSTAMP_TEST_PG to a Postgres URL to run")
    import psycopg

    from grantstamp import registries as reg_mod
    from grantstamp_server.store import Store
    from grantstamp_server.db import Database

    schema = "t_" + uuid.uuid4().hex[:8]
    with psycopg.connect(pg, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    url = pg + ("&" if "?" in pg else "?") + f"options=-csearch_path%3D{schema}"
    stores = []
    try:
        stores = [Store(Database(url)), Store(Database(url))]
        chain = lists(1)
        for env in (ROOT1, chain[0]):
            admin.log_registries(stores[0], env)
        real = reg_mod.accept

        def slow(*a, **k):   # widen the window between the check and the entry
            out = real(*a, **k)
            time_.sleep(0.4)
            return out

        monkeypatch.setattr(reg_mod, "accept", slow)
        twos = [sign(list_doc(2, digest(chain[0]), REGS), LIST_KEYS[:2]),
                sign(list_doc(2, digest(chain[0]), REGS[:1]), LIST_KEYS[:2])]
        outcome: list[str] = []

        def run(i):
            try:
                admin.log_registries(stores[i], twos[i])
                outcome.append("logged")
            except SystemExit as exc:
                outcome.append(f"refused: {exc}")

        threads = [threading.Thread(target=run, args=(i,)) for i in (0, 1)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        assert sorted(o.split(":")[0] for o in outcome) == ["logged", "refused"], outcome
        kinds = [r["kind"] for r in stores[0].db.query("SELECT kind FROM log ORDER BY seq")]
        assert kinds.count("registries.list") == 2
    finally:
        for st in stores:
            st.db.close()
        with psycopg.connect(pg, autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA {schema} CASCADE")


# ---------------------------------------------------------------- what the second review found (0.7)
def _with_root(tmp_path):
    app, http = _registry(tmp_path)
    log = {"policy": http.get("/v1/log/policy").text, "urls": ["https://registry.example/log"]}
    return app, http, log, sign({**root_doc(1, ROOT_KEYS, LIST_KEYS), "log": log}, ROOT_KEYS[:2])


@server
def test_one_wrong_tile_at_one_place_cannot_hold_a_client_on_an_older_list(tmp_path):
    from grantstamp import mirror, note, registries

    app, http, log, root1 = _with_root(tmp_path)
    chain = lists(2)
    for env in (root1, chain[0]):
        admin.log_registries(app.state.store, env)
    old = tmp_path / "old"                                          # a mirror at list 1, honest but behind
    mirror.pull(mirror.Source("http://testserver/log", http=http), old, note.Policy.parse(log["policy"]))
    admin.log_registries(app.state.store, chain[1])
    (old / "tile/0/000.p/3").write_bytes(b"\x00" * 96)              # one wrong file, at a path the newer tree has
    got = registries.update(root1, {}, places=[str(old), "http://testserver/log"], http=http)
    assert got["list"] == chain[1] and got["log_size"] == 3          # the newest checkpoint, from the place that has it
    import httpx

    (old / "checkpoint").write_bytes(http.get("/log/checkpoint").content)   # it shows the newest checkpoint,
    gone = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404)))   # and nobody else answers
    with pytest.raises(ListError, match="could not be opened from any place"):   # never an older one instead
        registries.update(root1, {}, places=[str(old)], http=gone)


@server
def test_a_newer_root_names_the_policy_the_log_is_read_with(tmp_path):
    from grantstamp import note, registries

    app, http, log, root1 = _with_root(tmp_path)
    w = note.Signer("witness.example", note.SIG_COSIGNATURE, generate_key()).verifier.vkey
    strict = {"policy": log["policy"].split("\n")[0] + f"\nwitness w {w}\nquorum w\n", "urls": ["https://new.example"]}
    new_keys = [hybrid.generate() for _ in range(3)]
    root2 = sign({**root_doc(2, new_keys, LIST_KEYS), "log": strict}, ROOT_KEYS[:2] + new_keys[:2])
    for env in (root1, root2, lists(1)[0]):
        admin.log_registries(app.state.store, env)
    with pytest.raises(ListError):        # root 2 wants a witness that never cosigned: the log does not open with it
        registries.update(root1, {}, places=["http://testserver/log"], http=http)


@server
def test_a_root_with_new_list_keys_leaves_the_list_logged_before_it_good(tmp_path):
    from grantstamp import registries

    app, http, log, root1 = _with_root(tmp_path)
    chain = lists(1)
    for env in (root1, chain[0]):
        admin.log_registries(app.state.store, env)
    new_keys, new_lists = [hybrid.generate() for _ in range(3)], [hybrid.generate() for _ in range(3)]
    root2 = sign({**root_doc(2, new_keys, new_lists), "log": log}, ROOT_KEYS[:2] + new_keys[:2])
    admin.log_registries(app.state.store, root2)
    got = registries.update(root1, {}, places=["http://testserver/log"], http=http)
    assert got["root"] == root2 and got["list"] == chain[0]          # signed under the root in force when logged
    list2 = sign(list_doc(2, digest(chain[0]), REGS), new_lists[:2])
    admin.log_registries(app.state.store, list2)                     # the next one, under the new keys
    assert registries.update(root1, got, places=["http://testserver/log"], http=http)["list"] == list2
    with pytest.raises(SystemExit, match="list 3"):                  # the old list keys sign nothing more
        admin.log_registries(app.state.store, sign(list_doc(3, digest(list2), REGS), LIST_KEYS[:2]))


@server
def test_the_log_keeps_only_the_signed_part_and_the_signatures_that_count(tmp_path):
    app, http, log, root1 = _with_root(tmp_path)
    junk = {**root1, "note": "a private remark",
            "signatures": root1["signatures"] + [{"keyid": "x", "sig": "y", "who": "a phone"}]}
    admin.log_registries(app.state.store, junk)
    served = http.get("/" + _name(root1)).json()
    assert served == {"signed": root1["signed"], "signatures": root1["signatures"]}


def test_a_retired_registry_cannot_come_back_under_a_new_name_with_its_log_key():
    from grantstamp import registries

    bad = entry("bad.example", retired="misbehaviour")
    lst = registries.RegistryList.parse(sign(list_doc(1, None, [entry("registry.example"), bad]), LIST_KEYS[:2]))
    again = {**entry("bad2.example"), "log": {**bad["log"], "origin": "bad2.example/log"}, "keys": bad["keys"]}
    assert "https://bad2.example" not in [r.url for r in registries.effective(lst, {"add": [again]})]


def test_a_closed_registry_is_read_until_its_last_day_and_then_skipped_and_named():
    from grantstamp import registries

    gone = entry("gone.example", retired="closed", until=1_800_000_000)
    bad = entry("bad.example", retired="misbehaviour")
    lst = registries.RegistryList.parse(sign(list_doc(1, None, [entry("registry.example"), gone, bad]), LIST_KEYS[:2]))
    assert [r.url for r in registries.closed(lst, now=1_799_999_999)] == ["https://gone.example"]
    assert registries.skipped(lst, now=1_799_999_999) == ["https://bad.example"]
    assert registries.closed(lst, now=1_800_000_001) == []
    assert registries.skipped(lst, now=1_800_000_001) == ["https://gone.example", "https://bad.example"]
    with pytest.raises(ListError, match="only a registry that closed has a last day"):
        Registry.parse(entry("open.example", until=1_800_000_000))


@server
def test_a_root_can_refuse_lists_from_before_a_theft_of_list_keys(tmp_path):
    from grantstamp import registries

    app, http, log, root1 = _with_root(tmp_path)
    chain = lists(1)
    for env in (root1, chain[0]):
        admin.log_registries(app.state.store, env)
    new_keys, new_lists = [hybrid.generate() for _ in range(3)], [hybrid.generate() for _ in range(3)]
    root2 = sign({**root_doc(2, new_keys, new_lists), "log": log, "min_list": 2}, ROOT_KEYS[:2] + new_keys[:2])
    admin.log_registries(app.state.store, root2)
    with pytest.raises(ListError, match="accepts lists from 2 on"):
        registries.update(root1, {}, places=["http://testserver/log"], http=http)
    list2 = sign(list_doc(2, digest(chain[0]), REGS), new_lists[:2])
    admin.log_registries(app.state.store, list2)
    assert registries.update(root1, {}, places=["http://testserver/log"], http=http)["list"] == list2


@server
def test_a_checkpoint_seen_before_counts_only_against_the_same_log(tmp_path):
    from grantstamp import registries
    from grantstamp.crypto import private_key_to_pem

    app, http, log, root1 = _with_root(tmp_path)
    for env in (root1, lists(1)[0]):
        admin.log_registries(app.state.store, env)
    other = create_app(Settings(db_url=f"sqlite:///{tmp_path}/other.db", public_url="http://elsewhere.test",
                                dev=True, require_identity=False, log_origin="elsewhere.test/log",
                                registry_key_pem=private_key_to_pem(generate_key()).decode()),
                       verifier=FakeVerifier())
    for i in range(6):
        other.state.store.log_append("bitcoin.beacon", f"{i:064x}", {"height": i})
    elsewhere = TestClient(other).get("/log/checkpoint").text         # a bigger log, with another origin
    got = registries.update(root1, {"checkpoint": elsewhere}, places=["http://testserver/log"], http=http)
    assert got["list"] == lists(1)[0]
