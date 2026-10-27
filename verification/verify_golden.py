"""Golden-fixture verification for pqblocks-policy (spec 1.4).

Resolves all paths from the repository root (this file's parent's parent), so the
script passes regardless of the caller's cwd:
  python3 <package>/verification/verify_golden.py
"""
import sys
from pathlib import Path

LANE_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LANE_ROOT / "src"))

from pqblocks_policy.policy import PolicyEngine, load_profile, load_cbom, Verdict


def verify_golden():
    profile = load_profile(str(LANE_ROOT / "spec" / "cnsa20.yaml"))
    engine = PolicyEngine(profile)
    golden = LANE_ROOT / "verification" / "golden"

    # hybrid_only_bare_mlkem.json: bare ML-KEM-768 under hybrid-only -> VIOLATION
    cbom = load_cbom(str(golden / "hybrid_only_bare_mlkem.json"))
    report = engine.evaluate(cbom)
    assert report.verdict == Verdict.VIOLATION, report.to_dict()
    assert len(report.findings) == 1, report.to_dict()
    assert report.findings[0].algorithm == "ML-KEM-768", report.to_dict()
    assert report.findings[0].verdict == Verdict.VIOLATION, report.to_dict()
    assert report.findings[0].detail == (
        "identifier not present in profile vocabulary"
    ), report.to_dict()
    assert report.findings[0].rule_id == (
        "cnsa20.key_exchange.hybrid-only"
    ), report.to_dict()
    assert report.asset_count == 1 and report.violation_count == 1

    # cnsa20_pass.json: hybrid KEM + ML-DSA-65 -> PASS, 2 findings
    cbom = load_cbom(str(golden / "cnsa20_pass.json"))
    report = engine.evaluate(cbom)
    assert report.verdict == Verdict.PASS, report.to_dict()
    assert len(report.findings) == 2, report.to_dict()
    assert all(f.verdict == Verdict.PASS for f in report.findings)
    assert report.asset_count == 2 and report.violation_count == 0

    # cnsa20_violation_rsa.json: RSA-2048 in key_generation -> VIOLATION
    cbom = load_cbom(str(golden / "cnsa20_violation_rsa.json"))
    report = engine.evaluate(cbom)
    assert report.verdict == Verdict.VIOLATION, report.to_dict()
    assert len(report.findings) == 1, report.to_dict()
    assert report.findings[0].algorithm == "RSA-2048", report.to_dict()
    assert report.findings[0].verdict == Verdict.VIOLATION, report.to_dict()
    assert report.findings[0].detail == "forbidden by policy", report.to_dict()
    assert report.findings[0].severity == "critical", report.to_dict()

    # empty_cbom.json -> PASS + low informational finding
    cbom = load_cbom(str(golden / "empty_cbom.json"))
    report = engine.evaluate(cbom)
    assert report.verdict == Verdict.PASS, report.to_dict()
    assert len(report.findings) == 1, report.to_dict()
    assert report.findings[0].detail == "empty inventory", report.to_dict()

    print("All golden fixtures verified successfully.")


if __name__ == "__main__":
    verify_golden()
