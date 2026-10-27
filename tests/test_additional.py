from pqblocks_policy.policy import PolicyEngine, UsageClass, Asset, AssetPar, ProfileRule, Profile, Verdict, Finding

def test_empty_inventory():
    profile = Profile(name="cnsa20", version="1.0", rules={})
    engine = PolicyEngine(profile)
    report = engine.evaluate([])
    assert report.verdict == Verdict.PASS
    assert len(report.findings) == 1
    assert report.findings[0].detail == "empty inventory"
    assert report.asset_count == 0

def test_classify_totality():
    profile = Profile(name="cnsa20", version="1.0", rules={
        UsageClass.KEY_EXCHANGE: ProfileRule(usage_class=UsageClass.KEY_EXCHANGE, mode="allow-list", allowed=("ML-KEM-768+X25519",))
    })
    engine = PolicyEngine(profile)
    asset = Asset(ref="a1", alg="ML-KEM-768+X25519", use=UsageClass.KEY_EXCHANGE)
    finding = engine.classify_asset(asset)
    assert isinstance(finding, Finding)
    assert finding.verdict == Verdict.PASS

def test_negative_unknown_identifier():
    profile = Profile(name="cnsa20", version="1.0", rules={
        UsageClass.KEY_EXCHANGE: ProfileRule(usage_class=UsageClass.KEY_EXCHANGE, mode="allow-list", allowed=("ML-KEM-768+X25519",))
    })
    engine = PolicyEngine(profile)
    asset = Asset(ref="a1", alg="UNKNOWN-ALG", use=UsageClass.KEY_EXCHANGE)
    finding = engine.classify_asset(asset)
    assert finding.verdict == Verdict.VIOLATION
    assert finding.detail == "identifier not present in profile vocabulary"

def test_determinism():
    profile = Profile(name="cnsa20", version="1.0", rules={
        UsageClass.SIGNATURE: ProfileRule(usage_class=UsageClass.SIGNATURE, mode="allow-list", allowed=("ML-DSA-65",))
    })
    engine = PolicyEngine(profile)
    asset = Asset(ref="s1", alg="ML-DSA-65", use=UsageClass.SIGNATURE)
    r1 = engine.evaluate([asset])
    r2 = engine.evaluate([asset])
    assert r1.to_dict() == r2.to_dict()
