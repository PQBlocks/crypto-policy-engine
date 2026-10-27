#!/usr/bin/env python3
"""Example 2: Auditing Cryptographic Assets against CNSA 2.0 Policy."""

from pqblocks_policy import PolicyEngine, cnsa20_default, Asset, UsageClass, Verdict


def main():
    engine = PolicyEngine(cnsa20_default())

    # Mixed asset inventory
    assets = [
        # Quantum-safe hybrid key exchange -> PASS
        Asset(ref="ingress-tls", alg="ML-KEM-1024", use=UsageClass.KEY_EXCHANGE),
        # Quantum-safe digital signature -> PASS
        Asset(ref="service-auth-sig", alg="ML-DSA-87", use=UsageClass.SIGNATURE),
        # Legacy RSA key exchange -> VIOLATION under strict CNSA 2.0
        Asset(ref="legacy-db-link", alg="RSA-2048", use=UsageClass.KEY_EXCHANGE),
    ]

    report = engine.evaluate(assets)

    print(f"Policy Evaluation Summary:")
    print(f"  - Overall Verdict: {report.verdict.value}")
    print(f"  - Total Assets Scanned: {report.asset_count}")
    print(f"  - Violations Detected: {report.violation_count}")

    violations = [f for f in report.findings if f.verdict == Verdict.VIOLATION]
    if violations:
        print("  - Detailed Violations:")
        for v in violations:
            print(f"    * Asset '{v.asset_ref}' ({v.algorithm}): {v.detail}")


if __name__ == "__main__":
    main()
