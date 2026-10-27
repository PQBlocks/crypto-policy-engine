"""Property tests for CLASSIFY totality and mode semantics (spec 1.2, 6.1).

- CLASSIFY is total: every (asset, rule) yields exactly one Finding, never
  an exception for well-typed inputs.
- allow-list accepts exactly its members (no strength constraint active).
- hybrid-only never accepts a bare (non-composite) identifier.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from hypothesis import given, settings, strategies as st

from pqblocks_policy.policy import (
    Asset,
    AssetPar,
    Finding,
    PolicyEngine,
    Profile,
    ProfileRule,
    UsageClass,
    Verdict,
    cnsa20_default,
)

ALGS = st.sampled_from(
    [
        "ML-KEM-768+X25519",
        "ML-KEM-1024+X25519",
        "ML-KEM-768",
        "ML-DSA-65",
        "ML-DSA-87",
        "RSA-2048",
        "RSA",
        "ECDSA",
        "X25519",
        "UNKNOWN-ALG",
        "ML-KEM-768+X25519+JUNK",
        "",
    ]
)
USES = st.sampled_from(list(UsageClass))
MODES = st.sampled_from(["allow-list", "deny-list", "hybrid-only"])


def _engine(mode: str) -> PolicyEngine:
    profile = Profile(
        name="prop",
        version="1.0",
        rules={
            UsageClass.KEY_EXCHANGE: ProfileRule(
                usage_class=UsageClass.KEY_EXCHANGE,
                mode=mode,  # type: ignore[arg-type]
                allowed=("ML-KEM-768+X25519", "ML-DSA-65"),
                forbidden=("RSA", "ECDSA"),
            )
        },
    )
    return PolicyEngine(profile)


@given(alg=ALGS, use=USES, mode=MODES)
@settings(max_examples=150)
def test_classify_totality(alg: str, use: UsageClass, mode: str):
    engine = _engine(mode)
    asset = Asset(ref="p1", alg=alg, use=use)
    finding = engine.classify_asset(asset)
    assert isinstance(finding, Finding)
    assert finding.verdict in (Verdict.PASS, Verdict.VIOLATION)
    assert finding.severity in ("critical", "high", "medium", "low")
    assert finding.asset_ref == "p1" and finding.algorithm == alg


@given(alg=ALGS)
@settings(max_examples=60)
def test_allow_list_iff_member(alg: str):
    engine = _engine("allow-list")
    asset = Asset(ref="p1", alg=alg, use=UsageClass.KEY_EXCHANGE)
    finding = engine.classify_asset(asset)
    assert (finding.verdict == Verdict.PASS) == (
        alg in ("ML-KEM-768+X25519", "ML-DSA-65")
    )


@given(
    bare=st.sampled_from(
        ["ML-KEM-768", "ML-KEM-1024", "ML-DSA-65", "X25519", "RSA-2048"]
    )
)
@settings(max_examples=30)
def test_hybrid_only_rejects_bare(bare: str):
    engine = PolicyEngine(cnsa20_default())
    asset = Asset(ref="k1", alg=bare, use=UsageClass.KEY_EXCHANGE)
    finding = engine.classify_asset(asset)
    assert finding.verdict == Verdict.VIOLATION


def test_regression_empty_alg_allow_list():
    engine = _engine("allow-list")
    finding = engine.classify_asset(
        Asset(ref="p1", alg="", use=UsageClass.KEY_EXCHANGE)
    )
    assert finding.verdict == Verdict.VIOLATION
    assert finding.detail == "identifier not present in profile vocabulary"
