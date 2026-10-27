# S1: Core types & canonicalization
# Tests: test_canonicalize_rsa_suffix, test_canonicalize_pqc_unchanged, test_finding_to_dict
from pqblocks_policy.policy import canonicalize, Finding, Verdict, UsageClass


def test_canonicalize_rsa_suffix():
    """Strip trailing -<digits> suffix when the stem is a known classical family."""
    assert canonicalize("RSA-2048") == "RSA"
    assert canonicalize("RSA-4096") == "RSA"
    assert canonicalize("ECDSA-2048") == "ECDSA"
    assert canonicalize("ECDSA-P256") == "ECDSA-P256"


def test_canonicalize_pqc_unchanged():
    """All other identifiers (including exact PQC labels) pass through unchanged."""
    assert canonicalize("ML-KEM-768") == "ML-KEM-768"
    assert canonicalize("ML-KEM-1024") == "ML-KEM-1024"
    assert canonicalize("ML-DSA-65") == "ML-DSA-65"
    assert canonicalize("SLH-DSA-SHA2-128f") == "SLH-DSA-SHA2-128f"
    assert canonicalize("ML-KEM-768+X25519") == "ML-KEM-768+X25519"
    assert canonicalize("ML-KEM-1024+X25519") == "ML-KEM-1024+X25519"


def test_finding_to_dict():
    """Finding.to_dict() returns a dict with all required fields."""
    f = Finding(
        asset_ref="test",
        usage_class=UsageClass.KEY_EXCHANGE,
        algorithm="ML-KEM-768",
        rule_id="r1.key_exchange.hybrid-only",
        verdict=Verdict.PASS,
        detail="ok",
        severity="low",
    )
    d = f.to_dict()
    assert "asset_ref" in d
    assert "usage_class" in d
    assert "algorithm" in d
    assert "rule_id" in d
    assert "verdict" in d
    assert "detail" in d
    assert "severity" in d
    assert d["verdict"] == "pass"
    assert d["asset_ref"] == "test"