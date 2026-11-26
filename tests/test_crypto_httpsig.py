import time

import pytest

from grantstamp.crypto import SignatureError, generate_key, jws_sign, jws_verify, public_jwk, thumbprint
from grantstamp.httpsig import HttpSigError, NonceCache, content_digest, sign_request, verify_request


def test_rfc8037_thumbprint_vector():
    # RFC 8037, Appendix A.3
    jwk = {"crv": "Ed25519", "kty": "OKP", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
    assert thumbprint(jwk) == "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"


def test_jws_roundtrip_and_tamper():
    key = generate_key()
    tok = jws_sign({"a": 1, "b": "x"}, key, typ="test+jws")
    pub = key.public_key()
    h, p = jws_verify(tok, lambda kid: pub if kid == thumbprint(key) else None, typ="test+jws")
    assert p == {"a": 1, "b": "x"} and h["alg"] == "EdDSA"
    parts = tok.split(".")
    bad = parts[0] + "." + parts[1][:-2] + "AA" + "." + parts[2]
    with pytest.raises(SignatureError):
        jws_verify(bad, lambda kid: pub)
    with pytest.raises(SignatureError):
        jws_verify(tok, lambda kid: pub, typ="other+jws")
    with pytest.raises(SignatureError):
        jws_verify(tok, lambda kid: generate_key().public_key())


def _verify(headers, body, key, method="POST", authority="registry.example", path="/v1/check", query="",
            cache=None, now=None):
    pub = key.public_key()
    return verify_request(method=method, authority=authority, path=path, query=query, headers=headers, body=body,
                          resolve_key=lambda kid: pub if kid == thumbprint(key) else None, nonce_cache=cache, now=now)


def test_httpsig_roundtrip():
    key = generate_key()
    body = b'{"x":1}'
    h = sign_request("POST", "https://registry.example/v1/check", body, key)
    assert h["Content-Digest"] == content_digest(body)
    assert _verify(h, body, key) == thumbprint(key)


def test_httpsig_rejects_tampering_replay_and_expiry():
    key = generate_key()
    body = b'{"x":1}'
    h = sign_request("POST", "https://registry.example/v1/check", body, key)
    with pytest.raises(HttpSigError):
        _verify(h, b'{"x":2}', key)                      # body changed
    with pytest.raises(HttpSigError):
        _verify(h, body, key, path="/v1/stamps")          # path changed
    with pytest.raises(HttpSigError):
        _verify(h, body, key, authority="evil.example")  # host changed
    cache = NonceCache()
    _verify(h, body, key, cache=cache)
    with pytest.raises(HttpSigError):
        _verify(h, body, key, cache=cache)               # replay
    old = sign_request("POST", "https://registry.example/v1/check", body, key, now=int(time.time()) - 3600)
    with pytest.raises(HttpSigError):
        _verify(old, body, key)                          # expired


def test_httpsig_get_with_query():
    key = generate_key()
    h = sign_request("GET", "https://registry.example/v1/alerts?since=5", None, key)
    assert "Content-Digest" not in h
    assert _verify(h, b"", key, method="GET", path="/v1/alerts", query="since=5")
    with pytest.raises(HttpSigError):
        _verify(h, b"", key, method="GET", path="/v1/alerts", query="since=6")


def test_public_jwk_shape():
    jwk = public_jwk(generate_key())
    assert jwk["kty"] == "OKP" and jwk["crv"] == "Ed25519" and len(jwk["x"]) == 43
