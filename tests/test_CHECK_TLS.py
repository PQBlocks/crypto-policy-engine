"""S4 CHECK_TLS — PolicyEngine.check_tls per spec/spec.md section 1.2 E11-E12."""

from pqblocks_policy.policy import (
    Asset,
    AssetPar,
    PolicyEngine,
    Profile,
    ProfileRule,
    UsageClass,
    Verdict,
    cnsa20_default,
)

# The minimal profile under test: TLS is allow-listed and one named group
# (mlkem768x25519, the CNSA 2.0 ML-KEM-768 + X25519 hybrid) is required.
_REQUIRED_GROUPS = ("mlkem768x25519",)


def _tls_profile(required_groups=_REQUIRED_GROUPS):
    """Build a Profile whose TLS rule and profile-level required_groups agree.

    The per-rule and profile-level settings are kept identical on purpose:
    ProfileEngine.check_tls reads the profile-level tuple, so a divergence
    between the two would make CHECK_TLS judge against a different set than
    the one the profile declares.
    """
    return Profile(
        name="t",
        version="1.0",
        rules={
            UsageClass.TLS: ProfileRule(
                usage_class=UsageClass.TLS,
                mode="allow-list",
                allowed=("TLS13",),
                min_tls_version="1.3",
                required_groups=required_groups,
            )
        },
        min_tls_version="1.3",
        required_groups=required_groups,
    )


def test_check_tls_group_not_required_violates():
    """E11: a TLS asset whose group is not in required_groups yields exactly
    one VIOLATION finding, rule_id "<profile>.tls.groups", severity high."""
    profile = _tls_profile()
    engine = PolicyEngine(profile)
    asset = Asset("t1", "TLS13", UsageClass.TLS, par=AssetPar(group="rsa2048"))

    findings = engine.check_tls([asset])

    assert len(findings) == 1
    assert findings[0].verdict == Verdict.VIOLATION
    assert findings[0].rule_id == "t.tls.groups"
    assert findings[0].detail == "group not in required groups"
    assert findings[0].severity == "high"
    assert findings[0].asset_ref == "t1"
    assert findings[0].usage_class == UsageClass.TLS


def test_check_tls_required_group_passes():
    """E12: a TLS asset whose group is in required_groups produces no finding."""
    profile = _tls_profile()
    engine = PolicyEngine(profile)
    asset = Asset(
        "t1", "TLS13", UsageClass.TLS, par=AssetPar(group="mlkem768x25519")
    )

    assert engine.check_tls([asset]) == []


def test_check_tls_non_tls_assets_ignored():
    """CHECK_TLS inspects usage class TLS only; key-exchange assets are skipped
    even under the default CNSA 2.0 profile (worked example, spec 1.4)."""
    engine = PolicyEngine(cnsa20_default())
    asset = Asset("k1", "ML-KEM-768+X25519", UsageClass.KEY_EXCHANGE)

    assert engine.check_tls([asset]) == []


def test_check_tls_empty_inventory_passes():
    """E12: an empty asset list yields no findings (vacuous check)."""
    engine = PolicyEngine(_tls_profile())

    assert engine.check_tls([]) == []


def test_check_tls_absent_group_is_a_violation():
    """A TLS asset with par.group absent (None) is not a member of
    required_groups, so it violates — the check never silently defaults."""
    profile = _tls_profile()
    engine = PolicyEngine(profile)
    asset = Asset("t1", "TLS13", UsageClass.TLS, par=AssetPar())

    findings = engine.check_tls([asset])

    assert len(findings) == 1
    assert findings[0].verdict == Verdict.VIOLATION
    assert findings[0].detail == "group not in required groups"
    assert findings[0].severity == "high"


def test_check_tls_mixed_assets():
    """Non-TLS assets do not contribute findings; each TLS asset is judged
    independently, so a passing TLS asset and a failing one yield one finding."""
    profile = _tls_profile()
    engine = PolicyEngine(profile)
    tls_ok = Asset(
        "t1", "TLS13", UsageClass.TLS, par=AssetPar(group="mlkem768x25519")
    )
    tls_bad = Asset(
        "t2", "TLS13", UsageClass.TLS, par=AssetPar(group="rsa2048")
    )
    non_tls = Asset("k1", "ML-KEM-768+X25519", UsageClass.KEY_EXCHANGE)

    findings = engine.check_tls([tls_ok, tls_bad, non_tls])

    assert len(findings) == 1
    assert findings[0].asset_ref == "t2"
    assert findings[0].verdict == Verdict.VIOLATION
    assert findings[0].detail == "group not in required groups"


def test_check_tls_multiple_violations_one_per_asset():
    """Every offending TLS asset gets its own finding; passing assets are
    skipped, so two bad groups in a batch produce two findings."""
    profile = _tls_profile()
    engine = PolicyEngine(profile)
    bad_a = Asset("a", "TLS13", UsageClass.TLS, par=AssetPar(group="x25519"))
    ok = Asset(
        "b", "TLS13", UsageClass.TLS, par=AssetPar(group="mlkem768x25519")
    )
    bad_b = Asset("c", "TLS13", UsageClass.TLS, par=AssetPar(group="secp256r1"))

    findings = engine.check_tls([bad_a, ok, bad_b])

    assert [f.asset_ref for f in findings] == ["a", "c"]
    assert all(f.verdict == Verdict.VIOLATION for f in findings)
    assert all(f.rule_id == "t.tls.groups" for f in findings)


def test_check_tls_judges_against_profile_level_required_groups():
    """The group set come from the profile (Profile.required_groups), not from
    the TLS rule: a profile whose profile-level tuple differs from the rule's
    is judged against the profile-level one (single source of truth)."""
    rule_groups = ("mlkem768x25519",)
    profile_level_groups = ("mlkem1024x25519",)
    profile = Profile(
        name="t",
        version="1.0",
        rules={
            UsageClass.TLS: ProfileRule(
                usage_class=UsageClass.TLS,
                mode="allow-list",
                required_groups=rule_groups,
            )
        },
        required_groups=profile_level_groups,
    )
    engine = PolicyEngine(profile)
    # In the rule's tuple but not the profile's -> violation, proving which
    # set the check consults.
    asset = Asset(
        "t1", "TLS13", UsageClass.TLS, par=AssetPar(group=rule_groups[0])
    )
    asset_ok = Asset(
        "t2", "TLS13", UsageClass.TLS, par=AssetPar(group=profile_level_groups[0])
    )

    findings = engine.check_tls([asset, asset_ok])

    assert [f.asset_ref for f in findings] == ["t1"]


def test_evaluate_rolls_up_tls_violation():
    """E11 through EVALUATE: a violating TLS asset makes the rolled-up report
    VIOLATION with exactly one violation over one asset."""
    profile = _tls_profile()
    engine = PolicyEngine(profile)
    violating = Asset(
        "t1", "TLS13", UsageClass.TLS, par=AssetPar(group="rsa2048")
    )

    report = engine.evaluate([violating])

    assert report.verdict == Verdict.VIOLATION
    assert report.violation_count == 1
    assert report.asset_count == 1
    assert report.findings[-1].rule_id == "t.tls.groups"


def test_evaluate_tls_required_group_passes():
    """E12 through EVALUATE: a compliant TLS asset leaves the inventory PASS."""
    profile = _tls_profile()
    engine = PolicyEngine(profile)
    compliant = Asset(
        "t1", "TLS13", UsageClass.TLS, par=AssetPar(group="mlkem768x25519")
    )

    report = engine.evaluate([compliant])

    assert report.verdict == Verdict.PASS
    assert report.violation_count == 0


def test_check_tls_is_deterministic():
    """Same inputs in the same order produce identical findings twice
    (spec 4 equivalence criterion: seeded bit-identity, no RNG here)."""
    profile = _tls_profile()
    engine = PolicyEngine(profile)
    batch = [
        Asset("a", "TLS13", UsageClass.TLS, par=AssetPar(group="x25519")),
        Asset(
            "b",
            "TLS13",
            UsageClass.TLS,
            par=AssetPar(group="mlkem768x25519"),
        ),
        Asset("c", "ML-KEM-768+X25519", UsageClass.KEY_EXCHANGE),
    ]

    first = [f.to_dict() for f in engine.check_tls(batch)]
    second = [f.to_dict() for f in engine.check_tls(list(batch))]

    assert first == second
    assert len(first) == 1
    assert first[0]["asset_ref"] == "a"
