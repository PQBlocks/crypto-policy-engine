# Regression tests for deny-list normalization bypass (Check 5 (adversarial review) HIGH finding)
# Tests that case, whitespace, and family suffix variants are all caught.
import pytest
from pqblocks_policy.policy import PolicyEngine, Profile, ProfileRule, Asset, AssetPar, UsageClass, Verdict


@pytest.fixture
def deny_profile():
    """Profile with deny-list for KEY_GENERATION testing."""
    return Profile(
        name="test-deny",
        version="1.0",
        rules={
            UsageClass.KEY_GENERATION: ProfileRule(
                usage_class=UsageClass.KEY_GENERATION,
                mode="deny-list",
                forbidden=("RSA", "ECDSA", "ECDH", "DH"),
            ),
            UsageClass.HASH: ProfileRule(
                usage_class=UsageClass.HASH,
                mode="deny-list",
                forbidden=("SHA-1", "MD5"),
            ),
        },
    )


@pytest.fixture
def engine(deny_profile):
    return PolicyEngine(deny_profile)


class TestDenyListCaseInsensitiveMatching:
    """VERIFIES: Case-insensitive deny-list matching per spec 1.3."""

    @pytest.mark.parametrize("alg", ["RSA-2048", "rsa-2048", "Rsa-2048"])
    def test_rsz_2048_variants_violation(self, engine, alg):
        """RSA-2048 variants (case) must all be VIOLATION."""
        asset = Asset(
            ref="t1", alg=alg, use=UsageClass.KEY_GENERATION, par=AssetPar()
        )
        result = engine.classify_asset(asset)
        assert result.verdict == Verdict.VIOLATION, f"{alg} should violate"

    @pytest.mark.parametrize("alg", [" RSA-2048", "RSA-2048 ", "  rsa-2048  "])
    def test_whitespace_variants_violation(self, engine, alg):
        """Whitespace-stripped RSA variants must be VIOLATION."""
        asset = Asset(
            ref="t2", alg=alg, use=UsageClass.KEY_GENERATION, par=AssetPar()
        )
        result = engine.classify_asset(asset)
        assert result.verdict == Verdict.VIOLATION, f"{alg!r} should violate"

    @pytest.mark.parametrize("alg", ["RSA", "rsa", "Rsa"])
    def test_bare_rsa_variants_violation(self, engine, alg):
        """Bare RSA (no digits) must be VIOLATION."""
        asset = Asset(
            ref="t3", alg=alg, use=UsageClass.KEY_GENERATION, par=AssetPar()
        )
        result = engine.classify_asset(asset)
        assert result.verdict == Verdict.VIOLATION, f"{alg} should violate"

    def test_ecdsa_p256_variant(self, engine):
        """ECDSA-P256 lowercase must be VIOLATION."""
        asset = Asset(
            ref="t4", alg="ecdsa-p256", use=UsageClass.KEY_GENERATION, par=AssetPar()
        )
        result = engine.classify_asset(asset)
        assert result.verdict == Verdict.VIOLATION

    def test_dh_1024_variant(self, engine):
        """DH-1024 variant must be VIOLATION."""
        asset = Asset(
            ref="t5", alg="DH-1024", use=UsageClass.KEY_GENERATION, par=AssetPar()
        )
        result = engine.classify_asset(asset)
        assert result.verdict == Verdict.VIOLATION


class TestDenyListNonViolations:
    """VERIFIES: Non-forbidden identifiers pass."""

    def test_ml_kem_768_passes(self, engine):
        """ML-KEM-768 must PASS (not in deny-list)."""
        asset = Asset(
            ref="t6", alg="ML-KEM-768", use=UsageClass.KEY_GENERATION, par=AssetPar()
        )
        result = engine.classify_asset(asset)
        assert result.verdict == Verdict.PASS

    def test_ml_dsa_65_passes(self, engine):
        """ML-DSA-65 must PASS (not in deny-list)."""
        asset = Asset(
            ref="t7", alg="ML-DSA-65", use=UsageClass.KEY_GENERATION, par=AssetPar()
        )
        result = engine.classify_asset(asset)
        assert result.verdict == Verdict.PASS

    def test_kyber_custom_passes(self, engine):
        """Unknown identifier must PASS (E3 semantics)."""
        asset = Asset(
            ref="t8", alg="kyber-custom", use=UsageClass.KEY_GENERATION, par=AssetPar()
        )
        result = engine.classify_asset(asset)
        assert result.verdict == Verdict.PASS


class TestHashDenyList:
    """VERIFIES: Hash deny-list is also normalized."""

    def test_sha1_variants_violation(self, engine):
        """SHA-1 and lowercase sha-1 must be VIOLATION."""
        for alg in ["SHA-1", "sha-1", "Sha-1"]:
            asset = Asset(ref="t1", alg=alg, use=UsageClass.HASH, par=AssetPar())
            result = engine.classify_asset(asset)
            assert result.verdict == Verdict.VIOLATION, f"{alg} should violate"

    def test_md5_variants_violation(self, engine):
        """MD5 variants must be VIOLATION."""
        for alg in ["MD5", "md5"]:
            asset = Asset(ref="t2", alg=alg, use=UsageClass.HASH, par=AssetPar())
            result = engine.classify_asset(asset)
            assert result.verdict == Verdict.VIOLATION, f"{alg} should violate"


class TestInvertedProfileRule:
    """VERIFIES: Even with sized forbidden entry, normalization works."""

    @pytest.fixture
    def inverted_profile(self):
        """Profile with sized forbidden entry."""
        return Profile(
            name="inverted",
            version="1.0",
            rules={
                UsageClass.KEY_GENERATION: ProfileRule(
                    usage_class=UsageClass.KEY_GENERATION,
                    mode="deny-list",
                    forbidden=("RSA-2048",),
                ),
            },
        )

    def test_sized_forbidden_case_variant(self, inverted_profile):
        """SIZED forbidden entry must match case variants."""
        eng = PolicyEngine(inverted_profile)
        for alg in ["RSA-2048", "rsa-2048", "RSA"]:
            asset = Asset(
                ref=f"t_{alg}", alg=alg, use=UsageClass.KEY_GENERATION, par=AssetPar()
            )
            result = eng.classify_asset(asset)
            assert result.verdict == Verdict.VIOLATION, (
                f"with forbidden=('RSA-2048',), {alg} should violate"
            )