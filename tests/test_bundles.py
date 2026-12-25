# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""A check's or an upload's features are read into arrays, 8 bytes each (0.7.8, bundles.py). What is read, and its
digest, are what plain JSON gives, however the body is written."""

import json
import random
import tracemalloc

import numpy as np
import pytest

try:
    from grantstamp_server import bundles, store
    from grantstamp_server.bundles import Features, digest, numbers
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed (pip install -e ./server)", allow_module_level=True)

from grantstamp import commit
from grantstamp.fingerprint.background import filter_layer, prose_array, strings_set
from grantstamp.util import digest_json

rng = random.Random(8)


def loads(body: bytes):
    """The document alone."""
    return bundles.loads(body)[0]


def _feats(n: int) -> list[str]:
    return [f"{rng.getrandbits(64):016x}" for _ in range(n)]


def _plain(o):
    if isinstance(o, Features):
        return list(o)
    if isinstance(o, dict):
        return {k: _plain(v) for k, v in o.items()}
    return [_plain(v) for v in o] if isinstance(o, list) else o


def _holds(o) -> bool:
    """Whether features were read into arrays anywhere in a document."""
    return isinstance(o, Features) or any(map(_holds, o.values() if isinstance(o, dict) else
                                              o if isinstance(o, list) else ()))


ODD = ["ABCDEF0123456789", "0123456789abcde", "0123456789abcdef0", "01234567 9abcdef", "g" * 16, "\u0660" * 16, "", "]",
       '"h":[', 1, None, True, ["0" * 16], {"h": ["0" * 16]}]


def _value(depth: int):
    r = rng.random()
    if depth > 4 or r < 0.25:
        return rng.choice([0, -5, 2**70, None, False, 'a"h":[', '\\"h":["' + "0" * 16 + '"]', "\u00e9", ""])
    if r < 0.6:
        return {rng.choice(["s", "h", "h", "files", "chunks", 'x"h', "\u00e9"]):
                (_list() if rng.random() < 0.6 else _value(depth + 1)) for _ in range(rng.randrange(5))}
    return [_value(depth + 1) for _ in range(rng.randrange(4))] if r < 0.8 else _list()


def _list() -> list:
    out: list = _feats(rng.choice([0, 1, 2, 3, 40]))
    if out and rng.random() < 0.3:
        out[rng.randrange(len(out))] = rng.choice(ODD)
    return out


def _said(f, *a):
    try:
        return f(*a)
    except (ValueError, RecursionError) as exc:
        return type(exc)


def test_a_body_reads_and_digests_as_plain_json_does():
    """Random documents, with lists of features in every place, some with an odd entry, written with and without
    spaces, and one in six broken somewhere."""
    lifted = 0
    for _ in range(6000):
        doc = {"bundle": _value(0), "h": _list(), "z": _value(1)}
        body = json.dumps(doc, separators=rng.choice([(",", ":"), (",", ":"), (", ", ": "), (", ", ":")]),
                          ensure_ascii=rng.random() < 0.5).encode()
        if rng.random() < 0.16:
            k = rng.randrange(len(body))
            body = body[:k] + rng.choice([b"", b"]", b'"', b",", b"\xff", b"["]) + body[k + rng.randrange(3):]
        want, got = _said(lambda: json.loads(body.decode())), _said(loads, body)
        if isinstance(want, type):
            assert got is want, body
            continue
        assert json.dumps(_plain(got)) == json.dumps(want), body
        assert _said(digest, got) == _said(digest_json, want), body
        lifted += _holds(got)
    assert lifted > 3000


@pytest.mark.parametrize("short", [0, 10, 64])
def test_a_long_list_is_read_in_steps(monkeypatch, short):
    monkeypatch.setattr(bundles, "_ROWS", 7)
    monkeypatch.setattr(bundles, "_SHORT", short)   # and one of at most this many as text
    for n in (1, 6, 7, 8, 14, 50):
        for feats in (_feats(n), [f.upper() for f in _feats(n)]):
            body = json.dumps({"s": 0, "h": feats}, separators=(",", ":")).encode()
            got = loads(body)
            assert isinstance(got["h"], Features) and list(got["h"]) == feats and len(got["h"]) == n
            assert digest(got) == digest_json({"s": 0, "h": feats})
            assert numbers(got["h"]).tolist() == numbers(feats).tolist() == [int(f, 16) for f in feats]


def test_lists_never_become_texts_with_a_space_after_each_comma_or_without(monkeypatch):
    """Both ways that JSON libraries write a list are lifted out of the body. Any other is read as JSON."""
    asked = []
    real = Features.of.__func__
    monkeypatch.setattr(Features, "of", classmethod(lambda cls, texts: asked.append(len(texts)) or real(cls, texts)))
    doc = {"files": [{"chunks": {"s": 0, "h": _feats(n)}} for n in (1, 2, 70)]}
    for seps in ((",", ":"), (", ", ": "), (", ", ":"), (",", ": ")):
        for steps in (65_536, 7):
            monkeypatch.setattr(bundles, "_ROWS", steps)
            assert _plain(loads(json.dumps(doc, separators=seps).encode())) == doc and not asked, seps
    odd = json.dumps(doc, separators=(",", ":")).replace('","', '" ,"').encode()
    assert _plain(loads(odd)) == doc and asked == [2, 70]


E = "\U0001f600"


@pytest.mark.parametrize("name, doc, raw", [
    ("pairs", {f"k{i}": f"v{i}" for i in range(20_000)}, False),
    ("dicts with keys of their own", [{f"k{i}": f"v{i}"} for i in range(20_000)], False),
    ("the same in Bengali", [{f"\u0995{i}": f"\u0996{i}"} for i in range(20_000)], True),
    ("with an emoji each", [{f"{E}{i}": f"{E}{i}"} for i in range(20_000)], True),
    ("dicts in dicts", [{"a": {"a": {"a": {"a": {}}}}}] * 5_000, False),
    ("lists", [[]] * 40_000, False),
    ("one long text", ["a" * 1_000_000], False),
    ("one with an emoji", ["a" * 1_000_000 + E], True),
    ("one with an escape for it", ["a" * 1_000_000 + E], False),
    ("one of escapes alone", [E * 100_000], False),
    ("one with quotes and an emoji", ['a"' * 300_000 + E], True),
    ("Latin letters", ["\u00e9" * 500_000], True),
    ("a document that turns wider twice", ["\u0100", "a" * 1_000_000, E], True),
    ("a text that turns wider twice", ["a" * 500_000 + "\u0100" + "a" * 500_000 + E], False),
    ("backslashes that only look like escapes", ["\\u" * 300_000 + E], False),
    ("small texts with an escape each", [E + str(i) for i in range(20_000)], False)])
def test_a_document_takes_no_more_memory_than_was_worked_out(name, doc, raw):
    """What JSON takes as Python objects depends on its shape and on its widest characters. The registry works out the
    most it can take before it parses anything, and that is never less than what it takes, nor far more."""
    body = json.dumps(doc, separators=(",", ":"), ensure_ascii=not raw).encode()
    while_parsing, after = bundles.weigh(body)
    tracemalloc.start()
    try:
        got, held = bundles.loads(body)
        now, most = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert got == doc and held == after
    assert most <= while_parsing + 50_000 and now <= after + 50_000, (most, while_parsing, now, after)
    assert while_parsing < 6 * most, (most, while_parsing)


def test_a_document_that_could_take_too_much_is_not_parsed(monkeypatch):
    def fits(doc, most):
        body = json.dumps(doc, separators=(",", ":")).encode()
        assert bundles.weigh(body)[0] == most and _plain(bundles.loads(body, most)[0]) == doc
        assert bundles.plain(body, most) == doc
        with monkeypatch.context() as m:
            m.setattr(bundles.json, "loads", lambda *a, **k: pytest.fail("parsed"))
            for read in (bundles.loads, bundles.plain):
                with pytest.raises(bundles.TooMuch, match="more than 0 MB of memory besides its features"):
                    read(body, most - 1)
    each = bundles.VALUE
    fits([1] * 100, 100 * each + 2 * 201)               # its text counts twice, once whole and once in its values
    fits([[]] * 50, 100 * each + 2 * 151)
    fits([{"a": 1}] * 10, 30 * each + 2 * 81)
    fits({"a": "x" * 1000}, 2 * each + 2 * 1008)
    many = {"files": [{"h": _feats(5000)}, {"h": _feats(5000)}]}
    body = json.dumps(many).encode()
    assert _plain(bundles.loads(body, 4000)[0]) == many   # features count for nothing here
    with pytest.raises(bundles.TooMuch, match="more than 25 lists"):   # and it stops there, not at the body's end
        bundles.loads(b'{"h":["0123456789abcdef"]},' * 1000, 25 * 4 * each)


def test_the_registry_says_what_is_too_much(registry, monkeypatch):
    http = registry["http"]
    most = (128 << 20) // (bundles.VALUE + 4)   # numbers of one digit. Python 3.10's values count for more
    r = http.post("/v1/check", json={"bundle": {"files": []}, "x": [0] * (most * 21 // 20)})
    assert r.status_code == 413 and "more than 128 MB of memory besides its features" in r.json()["detail"]
    assert http.post("/v1/check", json={"bundle": {"files": []}, "x": [0] * (most * 19 // 20)}).status_code == 200
    r = http.post("/v1/agents", content=b'{"x":[' + b"0," * 400_000 + b"0]}")
    assert r.status_code == 413 and "more than 40 MB" in r.json()["detail"]
    # the largest calls that a token service takes: 200,000 features as they are, and 65,536 blinded elements
    for calls in ({"strings": _feats(1) * 200_000}, {"blinded": {"strings": ["ab" * 32] * 65_536}}):
        assert bundles.plain(json.dumps(calls).encode()) == calls
    # a procedure's features that are no list were a 500, and so was a number of more than 4,300 digits, which json.loads
    # refuses with an error that is no JSONDecodeError
    odd = {"sha256": "1" * 64, "recipes": {"r": {"h": {}}}}
    assert http.post("/v1/check", json={"bundle": {"files": [odd]}}).status_code == 400
    for path in ("/v1/check", "/v1/agents"):
        assert http.post(path, content=b'{"x":' + b"9" * 5000 + b"}").status_code == 400


def test_reading_and_digesting_a_body_takes_less_than_its_own_size():
    """As Python texts, its features take five times the body, and their digest twice the body on top."""
    body = json.dumps({"files": [{"chunks": {"s": 0, "h": _feats(60_000)}, "strings": {"s": 1, "h": _feats(60_000)}}
                                 for _ in range(4)]}, separators=(",", ":")).encode()
    want = digest_json(json.loads(body))
    tracemalloc.start()
    try:
        assert digest(loads(body)) == want
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < len(body), peak / len(body)


def test_features_that_are_no_list_of_16_hex_digits_are_none():
    good = _feats(3)
    assert Features.of(good) == good and Features.of([]) == [] and Features.of(Features.of(good)) == good
    for bad in (None, "0" * 16, {"0" * 16: 1}, 5, *([*good, x] for x in ODD if x != ODD[0])):
        assert Features.of(bad) is None, bad
    with pytest.raises(ValueError):
        numbers([*good, "0x0123456789abcd"])


@pytest.mark.parametrize("layer", ["strings", "symbols", "chunks", "winnow", "prose"])
def test_the_background_list_leaves_an_array_as_it_leaves_a_list(layer):
    some = [*rng.sample(sorted(strings_set()), 50), *prose_array()[1000:1050].tolist(),
            *(rng.getrandbits(64) for _ in range(60)), 0, 2**64 - 1]
    rng.shuffle(some)
    assert filter_layer(layer, np.array(some, dtype=np.uint64)).tolist() == filter_layer(layer, some)
    assert filter_layer(layer, np.zeros(0, dtype=np.uint64)).tolist() == []


def test_an_upload_commits_to_the_leaves_it_did():
    """Leaves are hashed many at a time from arrays. The hashes are those of commit.leaf() with commit.salt()."""
    seed = commit.new_seed()
    feats = _feats(300)
    for file, layer in ((0, "chunks"), (12, "recipe")):
        want = sorted((commit.leaf(file, layer, v, commit.salt(seed, file, layer, v)), v) for v in feats)
        assert commit.leaves(seed, file, layer, feats) == want
    e = {"sha256": "AB" * 32, "dhash": "0f1e2d3c4b5a6978", "chunks": {"s": 2, "h": [*feats, *feats[:5]]},
         "recipes": {"sha256:" + "1" * 64: {"s": 0, "h": feats[:9]}}}
    parts = store.file_parts(e)
    assert set(parts) == {"file", "image", "chunks", "recipe", "dhash"}
    assert sorted(parts["chunks"][0]) == sorted(feats) and parts["chunks"][1] == {"s": 2, "k": 305}
    assert sorted(parts["recipe"][0]) == sorted(feats[:9])
    as_read = {**e, "chunks": {"s": 2, "h": Features.of(e["chunks"]["h"])}}
    assert commit.root_and_parts(seed, [store.file_parts(as_read)]) == commit.root_and_parts(seed, [parts])
