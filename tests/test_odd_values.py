# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Values that no client sends (0.7.8). Each value of a request is replaced by odd ones, one at a time: a text that no
database stores, a number past what one counts, a list where a text belongs. The registry answers each request, with a
refusal or without it, and never fails."""

import copy
import json
import tracemalloc

import pytest

try:
    from fastapi.routing import APIRoute
    from fastapi.testclient import TestClient

    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed (pip install -e ./server)", allow_module_level=True)

from grantstamp.client import Client, RegistryError
from grantstamp import note, util
from grantstamp.crypto import SignatureError, b64url, generate_key, jws_decode_unverified, jws_open, public_jwk
from grantstamp.httpsig import sign_request
from grantstamp.tokens import issue_license, peek
from grantstamp.util import holds_odd_text, shown

ODD = ["a\0b", "a\ud800b", "0" * 63 + "\0", "x" * 5000, "\u00e9", True, None, -1, 10**30, 2**63 - 1, 1.5, float("inf"),
       [], [1], {"a": 1}, ["a\0b"], {"a\ud800b": 1}]


def _layer(n: int) -> dict:
    h = sorted(f"{((n * 7919 + i * 104729 + 1) * 2654435761) % (1 << 64):016x}" for i in range(12))
    return {"s": 0, "n": 12, "h": h}


def _entry(n: int, **more) -> dict:
    return {"path": f"src/f{n}.py", "sha256": f"{n + 1:064x}", "size": 5000 + n, "kind": "code", "dhash": None,
            "chunks": _layer(n), "winnow": _layer(n + 2000), "prose": _layer(n + 4000), **more}


def _image() -> dict:
    return {"path": "i.png", "sha256": "cd" * 32, "size": 9000, "kind": "image", "dhash": "0f1e2d3c4b5a6978"}


def _places(value, at=()):
    """Every value inside a value, by the keys that lead to it, of a list only the first."""
    yield at
    if isinstance(value, dict):
        for k in value:
            yield from _places(value[k], (*at, k))
    elif isinstance(value, list) and value:
        yield from _places(value[0], (*at, 0))


def _put(value, at, odd):
    if not at:
        return odd
    value = copy.deepcopy(value)
    inner = value
    for k in at[:-1]:
        inner = inner[k]
    inner[at[-1]] = odd
    return value


@pytest.fixture()
def open_registry(tmp_path):
    """A registry without limits on how often it is asked, one owner, and a stamp."""
    s = Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True, require_identity=False,
                 pow_bits=1, quota_stamps_unverified=0, quota_features_unverified=0)
    for k in s.limits:
        s.limits[k] = 10**9
    http = TestClient(create_app(s), follow_redirects=False)   # an error in the registry is raised here
    c = Client("http://testserver", generate_key(), http=http, solve_pow=True)
    oid = c.create_owner("o", "a@o.example", "https://o.example")["owner"]["id"]
    sid = c.register({"files": [_entry(1), _image()]}, title="t", version="1", policy={"preset": "standard"},
                     exclusive=False)["stamp"]["id"]
    return http, c, oid, sid


def _signed(key, head, payload) -> str:
    """A token that says what it is given, whatever that is, with a signature that holds."""
    parts = ".".join(b64url(json.dumps(x).encode()) for x in (head, payload))
    return f"{parts}.{b64url(key.sign(parts.encode()))}"


def _bodies(c, oid, sid) -> list[tuple[str, str, dict]]:
    """A valid body for each route that takes one."""
    lic = issue_license(c.key, owner_id=oid, subject="x", stamps=["*"], uses=["analyze"])
    signed = _entry(50, kind="binary", signed_by={"key": "ab" * 32, "publisher": "Acme", "issuer": "CA"})
    named = _entry(60, markers=["stamp_0123456789abcdef"], manifest_stamp="stamp_0123456789abcdef")
    recipe = {"format": "grantstamp.recipe/1", "name": "lines", "about": "the lines of a text", "applies": {},
              "steps": [{"op": "decode", "encoding": "utf-8"}, {"op": "split", "by": "lines"}]}
    return [
        ("POST", "/v1/check", {"use": "analyze", "purpose": "interoperability", "license_tokens": [lic],
                               "bundle": {"v": 1, "files": [_entry(1), signed, named], "signers": [], "recipes": []}}),
        ("POST", "/v1/check", {"bundle": {"files": [signed]}}),
        ("POST", "/v1/check", {"bundle": {"files": [named]}}),
        ("POST", "/v1/stamps", {"title": "t", "version": "2", "kind": "code", "description": "d", "listed": True,
                                "exclusive": False, "dry_run": True, "policy": {"default": "ask", "message": "m"},
                                "bundle": {"v": 1, "files": [_entry(7), _image()], "recipes": []}}),
        ("POST", "/v1/stamps", {"title": "t", "dry_run": True, "policy": {"preset": "open", "uses": {"train": "deny"}},
                                "bundle": {"recipes": [recipe], "files": [
                                    {**_entry(8), "recipes": {"ab" * 32: {"s": 0, "h": ["ab" * 8]}}}, signed]}}),
        ("POST", f"/v1/stamps/{sid}/files", {"files": [_entry(9)], "recipes": []}),
        ("PUT", f"/v1/stamps/{sid}/policy", {"policy": {"default": "ask", "message": "m", "contact": "a@o.example",
                                                        "uses": {"train": "deny"}, "accept_purposes": []}}),
        ("POST", "/v1/disputes", {"stamp_id": sid, "claimant": "c", "contact": "c@c.example", "reason": "r",
                                  "evidence": ["e"]}),
        ("POST", "/v1/tokens/revoke", {"jti": "j"}),
        ("POST", "/v1/agents", {"name": "n", "jwk": public_jwk(generate_key()), "contact": "a@a.example"}),
        ("POST", "/v1/owners", {"name": "n", "contact": "a@a.example", "url": "https://n.example",
                                "jwk": public_jwk(generate_key())}),
        ("POST", f"/v1/owners/{oid}/domains", {"domain": "d.example"}),
        ("PUT", f"/v1/owners/{oid}/webhook", {"url": "https://127.0.0.1/x", "format": "json"}),
        ("PUT", f"/v1/owners/{oid}/contact", {"public_contact": "a@o.example"}),
        ("POST", f"/v1/owners/{oid}/recovery", {"jwk": public_jwk(c.key)}),
        ("POST", f"/v1/owners/{oid}/move", {"to": "https://other.example", "stamps": [sid]}),
        ("POST", "/v1/tokens/verify", {"token": lic, "stamp": sid}),
        ("POST", "/v1/stamps/import", {"registry": "https://other.example", "ticket": "a.b.c",
                                       "stamp": {"stamp": sid}}),
        ("PUT", f"/v1/stamps/{sid}/listing", {"listed": True, "claim": "a.b.c"}),
    ]


def test_no_value_of_a_request_makes_the_registry_fail(open_registry):
    http, c, oid, sid = open_registry
    odd_text = 0
    for method, path, body in _bodies(c, oid, sid):
        for at in _places(body):
            for odd in ODD:
                raw = json.dumps(_put(body, at, odd)).encode()
                r = http.request(method, path, content=raw, headers={
                    "content-type": "application/json", **sign_request(method, "http://testserver" + path, raw, c.key)})
                assert r.status_code < 500, (method, path, at, odd, r.text)
                if odd in ("a\0b", "a\ud800b"):
                    assert (r.status_code, r.json()["detail"]) == (
                        400, "the request holds a text that is not Unicode, or a NUL"), (path, at, r.text)
                    odd_text += 1
    assert odd_text > 200


def test_no_value_is_written_out_at_length(open_registry):
    """A value can hold megabytes, and Python writes some characters as four. An error says no more of one than a short
    text shows, and a list or an object where a text belongs is never made into one."""
    http, c, oid, sid = open_registry
    long = "\x7f" * 60_000
    for method, path, body in _bodies(c, oid, sid):
        for at in _places(body):
            for big in (long, [long], {long: 1}, {"a": long}, [long[:50]] * 1500,
                        {f"{long[:50]}{i}": 1 for i in range(1000)}):
                raw = json.dumps(_put(body, at, big)).encode() if at else b"{}"
                r = http.request(method, path, content=raw, headers={
                    "content-type": "application/json", **sign_request(method, "http://testserver" + path, raw, c.key)})
                assert r.status_code < 500 and len(r.content) < 10_000, (path, at, len(r.content), r.text[:300])


@pytest.mark.parametrize("letter, most_of", [("\x7f", 5), ("a", 7)])   # the first is six bytes in the body
def test_a_long_value_is_not_copied_out_on_the_way_to_a_refusal(open_registry, letter, most_of):
    http, c, _oid, _sid = open_registry
    long = letter * 2_000_000
    for path, body in (("/v1/check", {"use": [long], "bundle": {"files": [_entry(1)]}}),
                       ("/v1/check", {"bundle": {"files": [{**_entry(1), "path": [long]}]}}),
                       ("/v1/stamps", {"title": "t", "policy": {"preset": long}, "bundle": {"files": []}}),
                       ("/v1/stamps", {"title": "t", "policy": {"uses": {long: "ask"}}, "bundle": {"files": []}}),
                       ("/v1/stamps", {"title": "t", "policy": [long], "bundle": {"files": []}}),
                       ("/v1/stamps", {"title": "t" + " " * 2_000_000, "bundle": {"files": []}}),
                       ("/v1/stamps", {"title": "t", "bundle": {"files": [
                           {**_entry(1), "signed_by": {"key": "ab" * 32, "publisher": [long]}}]}}),
                       ("/v1/stamps/import", {"registry": [long], "stamp": {"stamp": [long]}, "ticket": [long]})):
        raw = json.dumps(body).encode()
        head = {"content-type": "application/json", **sign_request("POST", "http://testserver" + path, raw, c.key)}
        tracemalloc.start()
        try:
            r = http.post(path, content=raw, headers=head)
            most = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert r.status_code < 500 and most < most_of * len(raw), (path, most / len(raw), r.text[:200])


def test_what_an_error_says_of_a_value_is_short():
    assert shown("abc") == "'abc'" and shown(5) == "5" and shown(None) == "None"
    assert shown("\x7f" * 10**6) == repr("\x7f" * 60) + "..."
    assert shown(["a" * 10**6]) == "a list" and shown({"a" * 10**6: 1}) == "an object"
    assert shown(*"abcde") == "'a', 'b', 'c' and 2 more"
    with pytest.raises(ValueError, match="at most 1,048,576 characters"):
        note.split_note("a\n" * 600_000)


@pytest.mark.parametrize("kid", ["a\0b", "a\ud800b"])
def test_a_licence_token_whose_key_has_an_odd_name_is_no_token(open_registry, kid):
    """No key has such a name, and no database looks for one. The report says so, and the check goes on."""
    http, c, oid, _sid = open_registry
    said = peek(issue_license(c.key, owner_id=oid, subject="x", stamps=["*"], uses=["analyze"]))
    token = _signed(c.key, {"alg": "EdDSA", "typ": "grantstamp-license+jws", "kid": kid}, said)
    for read in (jws_open, jws_decode_unverified):
        with pytest.raises(SignatureError, match="not Unicode, or a NUL"):
            read(token, stored=False)
    r = http.post("/v1/check", json={"use": "analyze", "license_tokens": [token], "bundle": {"files": [_entry(1)]}})
    report = r.json()["matches"][0]["licenses"]
    assert r.status_code == 200 and not report[0]["valid"] and "not Unicode, or a NUL" in report[0]["reason"]


@pytest.mark.parametrize("payload, reason", [
    ([], "a part of it is not an object"), ({"nbf": float("inf")}, "not whole"), ({"sub": 1.5}, None),
    ({"iat": 1_790_000_000.25}, None), ({"stamps": 5}, None), ({"stamps": [5, None, ["x"]]}, None),
    ({"uses": {"a": 1}, "note": ["x"]}, None)])
def test_an_odd_licence_token_gets_a_reason_or_is_taken(open_registry, payload, reason):
    """A token may come from another issuer's tool, which can write a time with a fraction, as through 0.7.7."""
    http, c, oid, _sid = open_registry
    good = issue_license(c.key, owner_id=oid, subject="x", stamps=["*"], uses=["analyze"])
    payload = {**peek(good), **payload} if payload else payload
    token = _signed(c.key, jws_decode_unverified(good)[0], payload)
    r = http.post("/v1/tokens/verify", json={"token": token})
    assert r.status_code == 200 and r.json()["valid"] == (reason is None)
    assert (reason or "") in r.json().get("reason", "")
    assert http.post("/v1/check", json={"license_tokens": [token], "bundle": {"files": [_entry(1)]}}).status_code == 200


def test_a_signed_statement_that_is_no_object_is_refused(open_registry):
    http, c, oid, sid = open_registry
    odd = "e30.W10.AA"   # {} and []
    for method, path, body in (("POST", "/v1/stamps", {"title": "t", "bundle": {"files": []}, "claim": odd}),
                               ("POST", f"/v1/stamps/{sid}/files", {"files": [_entry(2)], "claim": odd}),
                               ("POST", f"/v1/stamps/{sid}/withdraw", {"claim": odd}),
                               ("POST", f"/v1/owners/{oid}/identity/attestation", {"attestation": odd})):
        raw = json.dumps(body).encode()
        r = http.request(method, path, content=raw, headers={
            "content-type": "application/json", **sign_request(method, "http://testserver" + path, raw, c.key)})
        assert r.status_code == 400, (path, r.text)


def test_a_sign_in_that_did_not_begin_here_is_refused(open_registry):
    http = open_registry[0]
    for state in ("\u00e9.5.\u00e9", "R.rcv_1.5.\u00e9", "own_1.\u0665.x"):
        assert http.get("/v1/identity/linkedin/callback", params={"state": state, "code": "x"}).status_code == 400
    r = http.post("/v1/identity/linkedin/confirm", data={"pending": "{}", "tag": "\u00e9"})
    assert r.status_code == 400


def test_the_sizes_of_files_add_up_to_what_a_database_counts(open_registry):
    _http, c, _oid, sid = open_registry
    with pytest.raises(RegistryError) as e:
        c._request("POST", f"/v1/stamps/{sid}/files", {"files": [_entry(20, size=2**63 - 1)]}, sign=True)
    assert e.value.status == 400 and e.value.detail == "size: a whole number of bytes"
    c._request("POST", f"/v1/stamps/{sid}/files", {"files": [_entry(n, size=1 << 46) for n in (20, 21)]}, sign=True)
    assert c.stamp(sid)["bytes"] >= 1 << 47


def test_a_part_of_a_token_is_utf8():
    """Python's json reads bytes in UTF-16 too, and bytes that stand for half of a surrogate pair."""
    key = generate_key()
    for raw in ('{"alg":"EdDSA","kid":"k"}'.encode("utf-16"), b'{"alg":"EdDSA","kid":"\xed\xa0\x80"}'):
        parts = b64url(raw) + "." + b64url(b"{}")
        with pytest.raises(SignatureError, match="malformed token"):
            jws_open(f"{parts}.{b64url(key.sign(parts.encode()))}")


def test_a_number_too_large_to_hold_is_no_number():
    """Python reads 1e999 as infinity, which no digest takes. A fraction may come where statements that were taken
    before are read."""
    assert util.loads("[0.5, 1e3]", fractions=True) == [0.5, 1000.0]
    for text in ("1e999", "-1e999", "NaN", "Infinity"):
        with pytest.raises(ValueError):
            util.loads(text, fractions=True)
    for text in ("0.5", "1e3"):
        with pytest.raises(ValueError):
            util.loads(text)


def test_a_text_that_only_looks_odd_is_a_text():
    for text in ("\\u0000", "\\ud800", "\U0001F600", "\u0986", ""):
        assert not holds_odd_text({text: [text]})
        assert not holds_odd_text(json.loads(json.dumps({text: [text]})))
    for text in ("\0", "\ud800", "\udfff", "a\U0001F600\udc00"):
        assert holds_odd_text([{"a": text}]) and holds_odd_text([{text: 1}])


def test_evidence_is_a_list_of_short_texts_or_one_text(open_registry):
    http, c, _oid, sid = open_registry
    store = http.app.state.store
    case = {"stamp_id": sid, "claimant": "c", "contact": "c@c.example", "reason": "r"}
    for sent, kept in ((["a", 1, "b" * 600], ["a", "1", "b" * 500]), ("https://c.example", ["https://c.example"]),
                       (None, []), (["x"] * 30, ["x"] * 20)):
        r = http.post("/v1/disputes", json={**case, "evidence": sent})
        assert r.status_code == 201 and store.dispute(r.json()["id"])["evidence"] == kept
    for sent in (True, 5, {"a": 1}):
        r = http.post("/v1/disputes", json={**case, "evidence": sent})
        assert (r.status_code, r.json()["detail"]) == (400, "evidence must be a list of texts")
    for k in ("claimant", "contact", "reason"):   # null is no text either
        assert http.post("/v1/disputes", json={**case, k: None}).status_code == 400


def test_no_path_or_query_makes_the_registry_fail(open_registry):
    http, _c, oid, sid = open_registry
    texts = ["%00", "a%00b", "%ED%A0%80", "%FF", "", "x" * 3000, "-1", "9223372036854775808", "1" * 30, "1.5", "true"]
    asked = 0
    for r in http.app.routes:
        if not isinstance(r, APIRoute) or "GET" not in r.methods:
            continue
        names = [p.name for p in r.dependant.path_params]
        fill = {n: sid if n in ("sid", "stamp") else oid if n == "oid" else "1" for n in names}

        def path(**over):
            p = r.path
            for n in names:
                p = p.replace("{" + n + "}", {**fill, **over}[n]).replace("{" + n + ":path}", {**fill, **over}[n])
            return p
        tries = [path(**{n: t}) for n in names for t in texts]
        tries += [f"{path()}?{q.name}={t}" for q in r.dependant.query_params for t in texts]
        for p in tries:
            assert http.get(p).status_code < 500, p
            asked += 1
    assert asked > 400


def test_a_place_in_the_log_is_one_that_a_database_counts(open_registry):
    """SQLite takes a limit below zero for none, and neither counts past 2 ** 63."""
    http, c, _oid, _sid = open_registry
    assert c._request("GET", "/v1/alerts", params={"since": 2**63}, sign=True)["alerts"] == []
    every = len(http.get("/v1/log").json()["entries"])
    assert every > 2
    for query, n in (("limit=-1", 0), ("limit=2", 2), ("after=-5", every), (f"after={2 ** 63}", 0),
                     (f"after={-2 ** 70}", every)):
        assert len(http.get(f"/v1/log?{query}").json()["entries"]) == n, query
