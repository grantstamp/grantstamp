import pytest

from grantstamp.crypto import SignatureError, generate_key, thumbprint
from grantstamp.policy import PRESETS, PURPOSE_USES, PURPOSES, USES, PolicyError, evaluate, normalize_policy
from grantstamp.tokens import issue_license, verify_license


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
    assert evaluate(standard, "modify", purpose="security-research")["via"] == "purpose"
    assert evaluate(standard, "extract", purpose="interoperability")["action"] == "deny"
    # a purpose the owner does not accept is not flagged as out of scope: it was never in play
    assert "purpose_covers_use" not in evaluate(standard, "port", purpose="preservation")
    modding = normalize_policy({"preset": "modding-friendly"})
    assert evaluate(modding, "extract", purpose="preservation")["via"] == "purpose"
    assert evaluate(modding, "port", purpose="preservation")["action"] == "deny"
    # open asks before training, and no purpose changes that
    assert all(evaluate(normalize_policy({"preset": "open"}), "train", purpose=x)["action"] == "ask" for x in PURPOSES)
    # an allowed use stays allowed, with no out-of-scope flag
    assert "purpose_covers_use" not in evaluate(standard, "analyze", purpose="education")


def test_purpose_scopes_cover_every_purpose_and_never_the_hard_uses():
    assert set(PURPOSE_USES) == set(PURPOSES)
    for purpose, uses in PURPOSE_USES.items():
        assert set(uses) <= set(USES) and "analyze" in uses, purpose
        assert not {"port", "redistribute", "train"} & set(uses), purpose
    assert all(set(p["accept_purposes"]) <= set(PURPOSES) for p in PRESETS.values())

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
