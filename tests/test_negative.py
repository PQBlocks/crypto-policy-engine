"""Negative tests: garbage in raises loud, typed errors (spec 2.5, E16,
E19-E22). No silent defaults, no swallowed failures."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from pqblocks_policy.policy import (
    Asset,
    PolicyEngine,
    Profile,
    ProfileRule,
    ScanError,
    ContradictoryRuleError,
    PolicyConfigError,
    ProfileError,
    UnknownProfileError,
    UsageClass,
    Verdict,
    assets_from_cbom,
    cnsa20_default,
    parse_profile_dict,
)


def _base_rules() -> dict:
    return {
        "key_exchange": {
            "mode": "hybrid-only",
            "allowed": ["ML-KEM-768+X25519"],
        }
    }


def test_unknown_profile_name_raises():
    with pytest.raises(UnknownProfileError):
        parse_profile_dict({"profile": "", "version": "1.0", "rules": {}})


def test_unknown_top_level_key_raises_e16():
    with pytest.raises(ProfileError, match="unknown profile key"):
        parse_profile_dict(
            {"profile": "x", "version": "1.0", "rules": {}, "bogus": 1}
        )


def test_unknown_usage_class_raises_e16():
    with pytest.raises(ProfileError, match="unknown usage class"):
        parse_profile_dict(
            {
                "profile": "x",
                "version": "1.0",
                "rules": {"telepathy": {"mode": "allow-list"}},
            }
        )


def test_bad_mode_raises():
    with pytest.raises(ProfileError, match="bad mode"):
        parse_profile_dict(
            {
                "profile": "x",
                "version": "1.0",
                "rules": {"hash": {"mode": "sometimes"}},
            }
        )


def test_contradictory_rule_raises_e21():
    with pytest.raises(ContradictoryRuleError):
        parse_profile_dict(
            {
                "profile": "x",
                "version": "1.0",
                "rules": {
                    "hash": {
                        "mode": "deny-list",
                        "allowed": ["MD5"],
                        "forbidden": ["MD5"],
                    }
                },
            }
        )


def test_non_hybrid_under_hybrid_only_raises_e22():
    with pytest.raises(PolicyConfigError):
        parse_profile_dict(
            {
                "profile": "x",
                "version": "1.0",
                "rules": {
                    "key_exchange": {
                        "mode": "hybrid-only",
                        "allowed": ["ML-KEM-768"],
                    }
                },
            }
        )


def test_unknown_identifier_in_profile_raises():
    with pytest.raises(PolicyConfigError):
        parse_profile_dict(
            {
                "profile": "x",
                "version": "1.0",
                "rules": {
                    "signature": {
                        "mode": "allow-list",
                        "allowed": ["CRYSTALS-Fantasy-99"],
                    }
                },
            }
        )


def test_adversarial_four_components_rejected_e20():
    engine = PolicyEngine(cnsa20_default())
    asset = Asset(
        ref="k1",
        alg="ML-KEM-768+X25519+JUNK+EXTRA",
        use=UsageClass.KEY_EXCHANGE,
    )
    finding = engine.classify_asset(asset)
    assert finding.verdict == Verdict.VIOLATION


def test_adversarial_empty_component_rejected_e20():
    engine = PolicyEngine(cnsa20_default())
    asset = Asset(
        ref="k1", alg="ML-KEM-768++X25519", use=UsageClass.KEY_EXCHANGE
    )
    finding = engine.classify_asset(asset)
    assert finding.verdict == Verdict.VIOLATION


def test_nan_strength_treated_absent_e19():
    # Spec 1.2 guards the strength block on min_strength_bits being set, so
    # the absent-field note is observable on key_exchange (min 192), not on
    # signature (no minimum). NaN is non-int, hence absent (E19).
    engine = PolicyEngine(cnsa20_default())
    assets = assets_from_cbom(
        {
            "cbom": {
                "components": [
                    {
                        "bom-ref": "k1",
                        "name": "ML-KEM-768+X25519",
                        "usage": "key_exchange",
                        "strength_bits": float("nan"),
                    }
                ]
            }
        }
    )
    report = engine.evaluate(list(assets))
    assert report.verdict == Verdict.PASS
    assert report.findings[0].detail == "strength_bits absent; not evaluated"
    assert report.findings[0].severity == "low"


def test_malformed_cbom_not_mapping_raises():
    with pytest.raises(ScanError):
        assets_from_cbom(["not", "a", "mapping"])  # type: ignore[arg-type]


def test_malformed_cbom_bad_components_raises():
    with pytest.raises(ScanError):
        assets_from_cbom({"cbom": {"components": "kem-1"}})


def test_malformed_cbom_unknown_usage_raises():
    with pytest.raises(ScanError):
        assets_from_cbom(
            {
                "cbom": {
                    "components": [
                        {
                            "bom-ref": "x",
                            "name": "ML-KEM-768",
                            "usage": "teleport",
                        }
                    ]
                }
            }
        )


def test_malformed_cbom_missing_name_raises():
    with pytest.raises(ScanError):
        assets_from_cbom(
            {"cbom": {"components": [{"bom-ref": "x", "usage": "hash"}]}}
        )


def test_profile_and_engine_importable():
    assert Profile is not None and ProfileRule is not None


# --- NEW TESTS FOR Check 5 (adversarial review) FIXES ---


def test_cbom_sign_cbom_none_key_raises():
    """cbom_sign_cbom(key=None) must raise PolicyConfigError per docstring contract."""
    from pqblocks_policy.policy import cbom_sign_cbom, PolicyConfigError

    with pytest.raises(PolicyConfigError, match="cbom_sign_cbom requires an Ed25519 private key"):
        cbom_sign_cbom({"foo": 1}, None)


def test_scan_container_image_returns_failed():
    """scan_container_image stub must return passed=False until real scanner is implemented."""
    from pqblocks_policy.policy import scan_container_image, cnsa20_default, PolicyEngine

    profile = cnsa20_default()
    engine = PolicyEngine(profile)
    result = scan_container_image("nginx:latest", engine)

    assert result.passed is False, "scan_container_image should return passed=False for unimplemented scanner"
    assert result.summary["total_assets"] == 0
    assert "note" in result.summary


def test_deny_list_case_insensitive_bypass_fixed():
    """Deny-list matching must be case-insensitive to prevent bypass via lowercase alg."""
    from pqblocks_policy.policy import cnsa20_default, PolicyEngine, Asset, UsageClass, Verdict
    
    engine = PolicyEngine(cnsa20_default())
    
    # Test 1: Uppercase RSA-2048 is caught by deny-list (existing behavior via canonicalize stripping)
    asset_upper = Asset(ref="t2", alg="RSA-2048", use=UsageClass.KEY_GENERATION)
    finding_upper = engine.classify_asset(asset_upper)
    assert finding_upper.verdict == Verdict.VIOLATION
    assert finding_upper.severity == "critical"
    
    # Test 2: Lowercase rsa-2048 with forbidden entry including version suffix (case-folding fix)
    #
    # forbidden=("RSA-2048",) yields VIOLATION
    engine2 = PolicyEngine(
        Profile(
            name="test",
            version="1.0",
            rules={
                UsageClass.KEY_GENERATION: ProfileRule(
                    usage_class=UsageClass.KEY_GENERATION,
                    mode="deny-list",
                    forbidden=("RSA-2048",),
                )
            },
        )
    )
    asset_lower = Asset(ref="t1", alg="rsa-2048", use=UsageClass.KEY_GENERATION)
    finding_lower = engine2.classify_asset(asset_lower)
    assert finding_lower.verdict == Verdict.VIOLATION, \
        f"rsa-2048 with forbidden=('RSA-2048',) should be VIOLATION, got {finding_lower.verdict}"
    assert finding_lower.severity == "critical"


def test_negative_min_strength_bits_rejected_at_load():
    """Profile loading must reject negative min_strength_bits values."""
    from pqblocks_policy.policy import parse_profile_dict, ProfileError

    profile_dict = {
        "profile": "test",
        "version": "1.0",
        "rules": {
            "key_exchange": {
                "mode": "hybrid-only",
                "allowed": ["ML-KEM-768+X25519"],
                "min_strength_bits": -5
            }
        }
    }

    with pytest.raises(ProfileError, match="min_strength_bits.*must be non-negative"):
        parse_profile_dict(profile_dict)