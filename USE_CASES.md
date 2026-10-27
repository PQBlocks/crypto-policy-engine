# Deployment Use Cases for pqblocks-policy

Practical recipes and automation scripts for integrating `pqblocks-policy` into CI/CD pipelines, security gates, and compliance workflows.

---

## 1. CI/CD Cryptographic Gating (Build Failure on Violation)

Enforce cryptographic compliance during build time, failing pipelines if deprecated classical algorithms are introduced.

```python
import sys
from pqblocks_policy import PolicyEngine, cnsa20_default, Asset, UsageClass, Verdict

def run_compliance_check(detected_assets: list[dict]):
    engine = PolicyEngine(cnsa20_default())

    # Map raw scan findings to typed Asset objects
    asset_models = [
        Asset(ref=a["id"], alg=a["algorithm"], use=UsageClass[a["usage"].upper()])
        for a in detected_assets
    ]

    report = engine.evaluate(asset_models)
    print(f"Compliance Evaluation: {report.verdict.value.upper()}")
    print(f"Scanned {report.asset_count} assets, found {report.violation_count} violations.")

    if report.verdict == Verdict.VIOLATION:
        print("\n❌ Build rejected due to cryptographic policy violations:")
        for finding in report.findings:
            if finding.verdict == Verdict.VIOLATION:
                print(f"  - [{finding.asset_ref}] {finding.algorithm}: {finding.detail}")
        sys.exit(1)

    print("✅ All cryptographic assets comply with policy.")
    sys.exit(0)

# Example usage
test_assets = [
    {"id": "token-signer", "algorithm": "ML-DSA-87", "usage": "SIGNATURE"},
    {"id": "tls-ingress", "algorithm": "ML-KEM-768+X25519", "usage": "KEY_EXCHANGE"},
]
run_compliance_check(test_assets)
```

---

## 2. CycloneDX CBOM Ingestion & Compliance Auditing

Audit an existing CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) file directly against CNSA 2.0.

```python
import json
from pqblocks_policy import PolicyEngine, cnsa20_default, Verdict
from pqblocks_policy.policy import assets_from_cbom, load_cbom

def audit_cbom_file(cbom_path: str):
    # Load and parse CycloneDX CBOM JSON
    cbom_data = load_cbom(cbom_path)
    assets = assets_from_cbom(cbom_data)

    engine = PolicyEngine(cnsa20_default())
    report = engine.evaluate(assets)

    print(f"CBOM Audit for '{cbom_path}':")
    print(f"  - Verdict: {report.verdict.value}")
    print(f"  - Assets Analyzed: {report.asset_count}")
    print(f"  - Violations: {report.violation_count}")

    return report
```

---

## 3. Defining Custom Enterprise Security Profiles

Create organization-specific policies that mandate hybrid transition modes or custom allow-lists.

```python
from pqblocks_policy import PolicyEngine, Profile, ProfileRule, Asset, UsageClass, Verdict

# Define a custom profile mandating hybrid KEMs for key exchange
custom_rules = [
    ProfileRule(
        usage_class=UsageClass.KEY_EXCHANGE,
        allow_algorithms=["ML-KEM-768+X25519", "ML-KEM-1024+X448"],
        deny_algorithms=["*"]  # Deny all others
    ),
    ProfileRule(
        usage_class=UsageClass.SIGNATURE,
        allow_algorithms=["ML-DSA-65", "ML-DSA-87", "Ed25519"],
        deny_algorithms=["RSA-*", "ECDSA-P-256"]
    )
]

enterprise_profile = Profile(
    name="enterprise-pqc-transitional",
    version="1.0",
    rules=custom_rules
)

engine = PolicyEngine(enterprise_profile)

# Evaluate an asset
asset = Asset(ref="internal-api", alg="ML-KEM-768+X25519", use=UsageClass.KEY_EXCHANGE)
report = engine.evaluate([asset])
assert report.verdict == Verdict.PASS
print(f"Custom profile verdict: {report.verdict.value}")
```

---

## 4. TLS Handshake Named Group Governance

Verify whether TLS server endpoints strictly enforce post-quantum hybrid named groups in accordance with SP 800-52 and CNSA 2.0.

```python
from pqblocks_policy import PolicyEngine, cnsa20_default, Verdict

engine = PolicyEngine(cnsa20_default())

# Check TLS server endpoint offering supported groups
server_groups = ["mlkem768x25519", "x25519"]
verdict = engine.check_tls(
    endpoint="api.service.internal:443",
    supported_groups=server_groups,
    cipher="TLS_AES_256_GCM_SHA384"
)

if verdict == Verdict.PASS:
    print("TLS configuration is quantum-safe compliant.")
else:
    print("TLS endpoint does not meet post-quantum governance standards.")
```
