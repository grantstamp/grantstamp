# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The signed list of registries: k of n keys, roots that rotate only with old and new keys, and lists that never
go backwards."""

import pytest

from grantstamp.crypto import generate_key, public_jwk
from grantstamp.registries import (LIST_TYPE, ROOT_TYPE, ListError, Registry, RegistryList, Root, accept, closed, digest,
                                   effective, first_root, sign, walk_roots)

ROOT_KEYS = [generate_key() for _ in range(3)]
LIST_KEYS = [generate_key() for _ in range(3)]


def root_doc(version, root_keys, list_keys, root_threshold=2, list_threshold=2):
    return {"_type": ROOT_TYPE, "version": version, "root_keys": [public_jwk(k) for k in root_keys],
            "root_threshold": root_threshold, "list_keys": [public_jwk(k) for k in list_keys],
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


def lists(n):
    """A chain of n lists, each naming the one before."""
    out, prev = [], None
    for v in range(1, n + 1):
        env = sign(list_doc(v, prev, REGS), LIST_KEYS[:2])
        out.append(env)
        prev = digest(env)
    return out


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
    new_keys = [generate_key() for _ in range(3)]
    doc2 = root_doc(2, new_keys, LIST_KEYS)
    root2 = walk_roots(root1, [sign(doc2, ROOT_KEYS[:2] + new_keys[:2])], logged=ANY)
    assert root2.version == 2 and root2.root_keys == [public_jwk(k) for k in new_keys]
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


def test_a_root_or_a_list_must_be_in_the_projects_witnessed_log():
    """Signatures alone would let the project show one list to some users and another to the rest."""
    root1 = first_root(ROOT1)
    new_keys = [generate_key() for _ in range(3)]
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
    forged = sign(list_doc(2, digest(chain[0]), REGS), [LIST_KEYS[0], generate_key()])
    with pytest.raises(SystemExit, match="list 2"):                 # one list key is not enough
        admin.log_registries(store, forged)
    assert admin.log_registries(store, chain[1])["version"] == 2
    new_keys = [generate_key() for _ in range(3)]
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
