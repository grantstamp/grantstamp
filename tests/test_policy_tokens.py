import pytest

from grantstamp.crypto import SignatureError, generate_key, thumbprint
from grantstamp.policy import PolicyError, evaluate, normalize_policy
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
