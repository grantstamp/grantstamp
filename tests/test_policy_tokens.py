import pytest

from grantstamp.crypto import SignatureError, generate_key, jws_sign, thumbprint
from grantstamp.util import b64url
from grantstamp.policy import PRESETS, PURPOSE_USES, PURPOSES, USES, PolicyError, evaluate, normalize_policy
from grantstamp.tokens import MAX_TOKEN, TOKEN_TYP, License, issue_license, verify_license


def test_normalize_and_presets():
    p = normalize_policy({"preset": "standard", "contact": "legal@x.example"})
    assert p["uses"]["port"] == "deny" and p["uses"]["analyze"] == "allow" and p["contact"] == "legal@x.example"
    with pytest.raises(PolicyError):
        normalize_policy({"uses": {"hack": "allow"}})
    with pytest.raises(PolicyError):
        normalize_policy({"default": "maybe"})


def test_evaluate_license_and_purpose():
    p = normalize_policy({"preset": "standard"})
    assert evaluate(p, "port")["action"] == "deny"
    assert evaluate(p, "port", licensed_uses={"port"}) == {"action": "allow", "via": "license", "use": "port"}
    r = evaluate(p, "decompile", purpose="interoperability")
    assert r["action"] == "allow" and r["via"] == "purpose"
    assert evaluate(p, "port", purpose="preservation")["action"] == "deny"



def test_a_purpose_unlocks_only_the_uses_it_needs():
    standard = normalize_policy({"preset": "standard"})
    # the leak case: declaring interoperability must not let a port through
    r = evaluate(standard, "port", purpose="interoperability")
    assert r["action"] == "deny" and r["via"] == "policy" and r["purpose_covers_use"] is False
    # nor may "security research" patch a build the owner forbids changing
    assert evaluate(standard, "modify", purpose="security-research")["action"] == "deny"
    assert evaluate(standard, "decompile", purpose="security-research")["via"] == "purpose"
    # a purpose the owner does not accept is not flagged as out of scope: it was never in play
    assert "purpose_covers_use" not in evaluate(standard, "port", purpose="preservation")
    modding = normalize_policy({"preset": "modding-friendly"})
    r = evaluate(modding, "extract", purpose="preservation")
    assert r["action"] == "ask" and r["purpose_covers_use"] is False
    assert evaluate(modding, "decompile", purpose="accessibility")["via"] == "purpose"
    # open asks before training, and no purpose changes that
    open_ = normalize_policy({"preset": "open"})
    assert all(evaluate(open_, "train", purpose=x)["action"] == "ask" for x in PURPOSES)
    # a use the policy already allows stays allowed, with no out-of-scope flag
    r = evaluate(open_, "port", purpose="interoperability")
    assert r["action"] == "allow" and r["via"] == "policy" and "purpose_covers_use" not in r
    # a licence token still opens what no purpose can
    assert evaluate(standard, "port", purpose="interoperability", licensed_uses={"port"})["via"] == "license"


def test_purpose_scopes_cover_every_purpose_and_never_the_hard_uses():
    assert set(PURPOSE_USES) == set(PURPOSES)
    for purpose, uses in PURPOSE_USES.items():
        assert set(uses) <= set(USES) and "analyze" in uses, purpose
        assert not {"extract", "port", "redistribute", "train"} & set(uses), purpose
        assert "modify" not in uses or purpose == "accessibility", purpose
    assert all(set(p["accept_purposes"]) <= set(PURPOSES) for p in PRESETS.values())


def test_scopes_only_ever_take_permission_away():
    order = {"deny": 0, "ask": 1, "allow": 2}
    for name in PRESETS:
        p = normalize_policy({"preset": name})
        for use in USES:
            for purpose in PURPOSES:
                old = "allow" if purpose in p["accept_purposes"] else p["uses"][use]   # the rule before scopes
                new = evaluate(p, use, purpose=purpose)["action"]
                assert order[new] <= order[old], (name, use, purpose)
                if use in ("extract", "port", "redistribute", "train"):
                    assert new == p["uses"][use], (name, use, purpose)

def test_tokens():
    key = generate_key()
    pub = key.public_key()
    resolve = lambda kid: pub if kid == thumbprint(key) else None  # noqa: E731
    tok = issue_license(key, owner_id="own_x", subject="PortCo", stamps=["stamp_a"], uses=["port", "modify"], days=30)
    p = verify_license(tok, resolve, stamp_id="stamp_a", owner_id="own_x")
    assert p["sub"] == "PortCo" and p["uses"] == ["modify", "port"]
    with pytest.raises(SignatureError):
        verify_license(tok, resolve, stamp_id="stamp_b")
    with pytest.raises(SignatureError):
        verify_license(tok, resolve, owner_id="own_y")
    with pytest.raises(SignatureError):
        verify_license(tok, resolve, is_revoked=lambda jti: True)
    with pytest.raises(SignatureError):
        verify_license(tok, resolve, at=p["exp"] + 1)
    with pytest.raises(ValueError):
        issue_license(key, owner_id="own_x", subject="x", stamps=["stamp_a"], uses=["fly"])


def test_a_token_names_a_bounded_number_of_stamps():
    """A registry reads a caller's tokens for every check, so none may be long. "*" stands for all of an owner's."""
    key = generate_key()
    kw = {"owner_id": "own_1", "subject": "Acme", "uses": ["port"]}
    many = [f"stamp_{i:016d}" for i in range(1700)]
    token = issue_license(key, stamps=many, **kw)
    assert len(token) <= MAX_TOKEN and verify_license(token, {thumbprint(key): key.public_key()}.get,
                                                      stamp_id=many[-1])["sub"] == "Acme"
    with pytest.raises(ValueError, match="name fewer, or '\\*' for all of yours"):
        issue_license(key, stamps=[f"stamp_{i:016d}" for i in range(2200)], **kw)
    long = jws_sign({"aud": "grantstamp", "v": 1, "note": "x" * MAX_TOKEN}, key, typ=TOKEN_TYP)
    with pytest.raises(SignatureError, match="longer than 65,536 characters"):
        verify_license(long, {thumbprint(key): key.public_key()}.get)


def test_an_odd_token_is_refused_and_never_an_error():
    key = generate_key()
    find = {thumbprint(key): key.public_key()}.get
    for odd in ("", "a.b", "a.b.c", ".".join(b64url(x) for x in (b"[]", b"[]", b"x")),
                ".".join(b64url(x) for x in (b"5", b"{}", b"x")), "\u00e9.a.b"):
        with pytest.raises(SignatureError):
            verify_license(odd, find)
    for payload in ([], "text", 5, None):   # signed, and no licence
        with pytest.raises(SignatureError, match="a part of it is not an object"):
            verify_license(jws_sign(payload, key, typ=TOKEN_TYP), find)
    with pytest.raises(SignatureError, match="not a Grantstamp v1 licence token"):
        verify_license(jws_sign({"aud": "other", "v": 1}, key, typ=TOKEN_TYP), find)
    good = {"aud": "grantstamp", "v": 1, "iss": "own_1", "exp": 2_000_000_000}
    for stamps, uses in ((5, {"a": 1}), ("stamp_2", "port"), ([["stamp_1"], {}], [["port"], {}, "port", "fly"])):
        read = License(jws_sign({**good, "stamps": stamps, "uses": uses}, key, typ=TOKEN_TYP))
        assert read.uses == ({"port"} if isinstance(uses, list) else set())
        with pytest.raises(SignatureError, match="does not cover this stamp"):
            read.allows(stamp_id="stamp_1", owner_id="own_1", at=1_900_000_000)
    for stamps in ("stamp_1", "*"):   # one name instead of a list, as other issuers may write it
        read = License(jws_sign({**good, "stamps": stamps}, key, typ=TOKEN_TYP))
        assert read.allows(stamp_id="stamp_1", owner_id="own_1", at=1_900_000_000)["stamps"] == stamps
