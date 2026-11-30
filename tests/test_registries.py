# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The signed list of registries: k of n keys, roots that rotate only with old and new keys, and lists that never
go backwards."""

import pytest

from grantstamp.crypto import generate_key, public_jwk
from grantstamp.registries import (LIST_TYPE, ROOT_TYPE, ListError, Registry, RegistryList, Root, accept, digest,
                                   effective, first_root, sign, walk_roots)

ROOT_KEYS = [generate_key() for _ in range(3)]
LIST_KEYS = [generate_key() for _ in range(3)]


def root_doc(version, root_keys, list_keys, root_threshold=2, list_threshold=2):
    return {"_type": ROOT_TYPE, "version": version, "root_keys": [public_jwk(k) for k in root_keys],
            "root_threshold": root_threshold, "list_keys": [public_jwk(k) for k in list_keys],
            "list_threshold": list_threshold}


def entry(host, **extra):
    return {"url": f"https://{host}", "log": {"origin": f"{host}/log", "vkey": f"{host}+abcd+key"},
            "keys": [public_jwk(generate_key())], "anchors": f"https://{host}/anchors", **extra}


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
    root2 = walk_roots(root1, [sign(doc2, ROOT_KEYS[:2] + new_keys[:2])])
    assert root2.version == 2 and root2.root_keys == [public_jwk(k) for k in new_keys]
    with pytest.raises(ListError, match="by root 1"):
        walk_roots(root1, [sign(doc2, new_keys)])                # the new keys alone: a thief's root
    with pytest.raises(ListError, match="by itself"):
        walk_roots(root1, [sign(doc2, ROOT_KEYS)])               # the old keys alone
    with pytest.raises(ListError, match="does not follow"):
        walk_roots(root1, [sign(root_doc(3, new_keys, LIST_KEYS), ROOT_KEYS[:2] + new_keys[:2])])


def test_one_stolen_key_cannot_sign_a_list():
    root = first_root(ROOT1)
    with pytest.raises(ListError, match="signed by 1"):
        accept(sign(list_doc(1, None, REGS), LIST_KEYS[:1]), root)
    with pytest.raises(ListError, match="signed by 0"):
        accept(sign(list_doc(1, None, REGS), ROOT_KEYS), root)  # root keys do not sign lists
    assert accept(sign(list_doc(1, None, REGS), LIST_KEYS[1:]), root).version == 1


def test_lists_never_go_backwards_and_must_follow_on():
    root = first_root(ROOT1)
    l1, l2, l3 = lists(3)
    seen = accept(l1, root)
    assert accept(l3, root, seen, between=[l2]).version == 3
    with pytest.raises(ListError, match="does not follow"):
        accept(l3, root, seen)                                   # the list between is missing
    forged = sign(list_doc(2, digest(l1), [entry("evil.example")]), LIST_KEYS[:2])
    with pytest.raises(ListError, match="does not follow"):
        accept(l3, root, seen, between=[forged])                 # another list 2 than the one l3 names
    newest = accept(l3, root, seen, between=[l2])
    with pytest.raises(ListError, match="older than list 3"):
        accept(l2, root, newest)
    with pytest.raises(ListError, match="two different lists"):
        accept(sign(list_doc(3, digest(l2), REGS[:1]), LIST_KEYS[:2]), root, newest)
    assert accept(l3, root, newest) is newest
    with pytest.raises(ListError, match="this release knows"):
        accept(l1, root, newest_known=2)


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
    lst = RegistryList.parse(sign(list_doc(1, None, [*REGS, entry("old.example", retired=True)]), LIST_KEYS[:2]))
    assert [r.url for r in effective(lst)] == ["https://registry.example", "https://second.example"]
    mine = {"drop": ["https://second.example/"], "add": [entry("mine.example"), entry("registry.example"),
                                                        entry("second.example")]}
    assert [r.url for r in effective(lst, mine)] == ["https://registry.example", "https://mine.example"]
