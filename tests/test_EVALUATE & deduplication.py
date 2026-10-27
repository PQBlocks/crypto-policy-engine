"""S5 EVALUATE & deduplication — PolicyEngine.evaluate per spec/spec.md section 1.2 E1-E2, E11-E12."""

from pqblocks_policy.policy import (
    Asset,
    AssetPar,
    PolicyEngine,
    Profile,
    ProfileRule,
    UsageClass,
    Verdict,
    cnsa20_default,
    load_profile,
    load_cbom,
)
from pathlib import Path
import json


TESTS_DIR = Path(__file__).resolve().parent
FIXTURES_DIR = TESTS_DIR / "fixtures"
GOLDEN = FIXTURES_DIR / "golden" if (FIXTURES_DIR / "golden").exists() else TESTS_DIR.parent / "verification" / "golden"
SPEC_YAML = FIXTURES_DIR / "spec" / "cnsa20.yaml" if (FIXTURES_DIR / "spec").exists() else TESTS_DIR.parent / "spec" / "cnsa20.yaml"


def _tls_profile(required_groups=("mlkem768x25519",)):
    """Helper: minimal profile for E11/E12 TLS group checks."""
    return Profile(
        name="t",
        version="1.0",
        rules={
            UsageClass.TLS: ProfileRule(
                usage_class=UsageClass.TLS,
                mode="allow-list",
                allowed=("TLS13",),
                required_groups=required_groups,
            )
        },
        required_groups=required_groups,
    )


# -------------------------- E1-E2: deduplication & empty inventory --------------------------

def test_E1_empty_inventory_passes():
    """E1: Empty asset inventory → verdict PASS, asset_count=0, findings=[empty-inventory finding]."""
    engine = PolicyEngine(cnsa20_default())
    report = engine.evaluate([])
    assert report.verdict == Verdict.PASS
    assert report.asset_count == 0
    assert len(report.findings) == 1
    assert report.findings[0].detail == "empty inventory"


def test_E2_deduplication_by_alg_use_ref():
    """E2: Duplicate assets (same alg, use, ref) → only one finding per unique (alg, use, ref)."""
    engine = PolicyEngine(cnsa20_default())
    a1 = Asset(ref="k1", alg="ML-DSA-65", use=UsageClass.SIGNATURE)
    a2 = Asset(ref="k1", alg="ML-DSA-65", use=UsageClass.SIGNATURE)  # exact duplicate
    a3 = Asset(ref="k2", alg="ML-DSA-65", use=UsageClass.SIGNATURE)  # same alg/use, diff ref
    a4 = Asset(ref="k1", alg="ML-DSA-65", use=UsageClass.KEY_EXCHANGE)  # same alg/ref, diff use
    report = engine.evaluate([a1, a2, a3, a4])
    # Expect three unique: (k1,sig), (k2,sig), (k1,key_exchange)
    assert report.asset_count == 3
    assert len(report.findings) == 3
    # sig duplicates collapse; k1/sig PASS, k2/sig PASS; k1/key_exchange FAILS
    # because ML-DSA-65 is not a valid key_exchange under hybrid-only
    sig_findings = [f for f in report.findings if f.usage_class == UsageClass.SIGNATURE]
    ke_findings = [f for f in report.findings if f.usage_class == UsageClass.KEY_EXCHANGE]
    assert len(sig_findings) == 2
    assert all(f.verdict == Verdict.PASS for f in sig_findings)
    assert len(ke_findings) == 1
    assert ke_findings[0].verdict == Verdict.VIOLATION


# -------------------------- E11-E12: TLS group via evaluate --------------------------

def test_E11_evaluate_rolls_up_tls_violation():
    """E11 through EVALUATE: violating TLS asset makes rolled-up report VIOLATION."""
    profile = _tls_profile()
    engine = PolicyEngine(profile)
    violating = Asset(ref="t1", alg="TLS13", use=UsageClass.TLS, par=AssetPar(group="rsa2048"))
    report = engine.evaluate([violating])
    assert report.verdict == Verdict.VIOLATION
    assert report.violation_count == 1
    assert report.asset_count == 1
    assert report.findings[-1].rule_id == "t.tls.groups"
    assert report.findings[-1].detail == "group not in required groups"


def test_E12_evaluate_tls_required_group_passes():
    """E12 through EVALUATE: compliant TLS asset leaves inventory PASS."""
    profile = _tls_profile()
    engine = PolicyEngine(profile)
    compliant = Asset(ref="t1", alg="TLS13", use=UsageClass.TLS, par=AssetPar(group="mlkem768x25519"))
    report = engine.evaluate([compliant])
    assert report.verdict == Verdict.PASS
    assert report.violation_count == 0
    assert report.asset_count == 1
    # CLASSIFY runs and yields PASS; CHECK_TLS adds no violation finding
    assert len(report.findings) == 1
    assert report.findings[0].verdict == Verdict.PASS


# -------------------------- Golden fixture evaluation (from spec contract) --------------------------

def test_golden_cnsa20_pass_json_evaluates_to_pass():
    """Golden fixture cnsa20_pass.json → PASS."""
    profile = load_profile(str(SPEC_YAML))
    engine = PolicyEngine(profile)
    cbom = load_cbom(str(GOLDEN / "cnsa20_pass.json"))
    report = engine.evaluate(cbom)
    assert report.verdict == Verdict.PASS
    assert report.asset_count == 2
    assert report.violation_count == 0
    assert all(f.verdict == Verdict.PASS for f in report.findings)


def test_golden_cnsa20_violation_rsa_json_evaluates_to_violation():
    """Golden fixture cnsa20_violation_rsa.json → VIOLATION (RSA-2048 in key_generation)."""
    profile = load_profile(str(SPEC_YAML))
    engine = PolicyEngine(profile)
    cbom = load_cbom(str(GOLDEN / "cnsa20_violation_rsa.json"))
    report = engine.evaluate(cbom)
    assert report.verdict == Verdict.VIOLATION
    assert report.asset_count == 1
    assert report.violation_count == 1
    f = report.findings[0]
    assert f.algorithm == "RSA-2048"
    assert f.verdict == Verdict.VIOLATION
    assert f.detail == "forbidden by policy"
    assert f.severity == "critical"


def test_golden_empty_cbom_json_evaluates_to_pass():
    """Golden fixture empty_cbom.json → PASS + empty-inventory finding."""
    profile = load_profile(str(SPEC_YAML))
    engine = PolicyEngine(profile)
    cbom = load_cbom(str(GOLDEN / "empty_cbom.json"))
    report = engine.evaluate(cbom)
    assert report.verdict == Verdict.PASS
    assert report.asset_count == 0
    assert report.violation_count == 0
    assert len(report.findings) == 1
    assert report.findings[0].detail == "empty inventory"


def test_golden_hybrid_only_bare_mlkem_json_evaluates_to_violation():
    """Golden fixture hybrid_only_bare_mlkem.json → VIOLATION (bare ML-KEM-768 under hybrid-only)."""
    profile = load_profile(str(SPEC_YAML))
    engine = PolicyEngine(profile)
    cbom = load_cbom(str(GOLDEN / "hybrid_only_bare_mlkem.json"))
    report = engine.evaluate(cbom)
    assert report.verdict == Verdict.VIOLATION
    assert report.asset_count == 1
    assert report.violation_count == 1
    f = report.findings[0]
    assert f.algorithm == "ML-KEM-768"
    assert f.verdict == Verdict.VIOLATION
    assert f.detail == "identifier not present in profile vocabulary"
    assert f.rule_id == "cnsa20.key_exchange.hybrid-only"