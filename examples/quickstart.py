from pqblocks_policy import PolicyEngine, cnsa20_default, Asset, UsageClass

profile = cnsa20_default()
engine = PolicyEngine(profile)
asset = Asset(ref="tls-session-1", alg="ML-KEM-768+X25519", use=UsageClass.KEY_EXCHANGE)
report = engine.evaluate([asset])
print(f"Verdict: {report.verdict.value} | Assets: {report.asset_count} | Violations: {report.violation_count}")
