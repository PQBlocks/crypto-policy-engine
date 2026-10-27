# Agent Guidelines: pqblocks-policy

Structured context for AI agents generating or modifying code that uses `pqblocks-policy`.

---

## Package Role & Mission

`pqblocks-policy` evaluates cryptographic posture against post-quantum standards (such as NSA CNSA 2.0 and NIST FIPS 203/204/205). It evaluates whether detected cryptographic algorithms, key lengths, and cipher suites comply with codified organizational or regulatory policies.

---

## Primary Public API

All core classes and functions are exported from the top-level `pqblocks_policy` package:

```python
from pqblocks_policy import (
    PolicyEngine,
    Profile,
    ProfileRule,
    Asset,
    UsageClass,
    Verdict,
    ComplianceReport,
    Finding,
    cnsa20_default,
    load_profile,
)
```

### Core Data Models

1. **`UsageClass` Enum**:
   - `UsageClass.KEY_EXCHANGE`: Key encapsulation, KEMs, and key agreement protocols.
   - `UsageClass.SIGNATURE`: Digital signature algorithms (ML-DSA, LMS, XMSS, RSA, ECDSA).
   - `UsageClass.KEY_GENERATION`: Asymmetric and symmetric key generation.
   - `UsageClass.TLS`: Transport Layer Security endpoints and cipher suites.
   - `UsageClass.HASH`: Cryptographic hash functions (SHA-384, SHA-512).

2. **`Verdict` Enum**:
   - Values: `Verdict.PASS` (`"pass"`), `Verdict.VIOLATION` (`"violation"`), `Verdict.WARNING` (`"warning"`), `Verdict.NOT_APPLICABLE` (`"not_applicable"`).

3. **`Asset`**:
   - Constructor: `Asset(ref: str, alg: str, use: UsageClass, params: dict | None = None)`

4. **`ComplianceReport`**:
   - Attributes:
     - `.verdict`: `Verdict` (overall report determination)
     - `.findings`: `list[Finding]` (all evaluated findings)
     - `.asset_count`: `int` (total assets evaluated)
     - `.violation_count`: `int` (number of findings with `Verdict.VIOLATION`)
     - `.elapsed_ms`: `float` (execution time in milliseconds)
     - `.profile`: `Profile` (evaluated profile instance)

5. **`Finding`**:
   - Attributes: `.asset_ref`, `.usage_class`, `.algorithm`, `.rule_id`, `.verdict`, `.detail`, `.severity`

---

## Critical Invariants

1. **`UsageClass` Enum Names**:
   - Use `UsageClass.SIGNATURE` (do NOT use `DIGITAL_SIGNATURE`).
   - Use `UsageClass.KEY_EXCHANGE` (do NOT use `KEM`).
2. **Accessing Violations**:
   - `ComplianceReport` does **not** have a `.violations` attribute.
   - Filter violations using list comprehension:
     ```python
     violations = [f for f in report.findings if f.verdict == Verdict.VIOLATION]
     ```
3. **Verdict Comparison**:
   - Always compare with enum `report.verdict == Verdict.PASS` or string value `report.verdict.value == "pass"`.

---

## Common AI Assistant Mistakes

| Mistake | Why it fails | Correct approach |
| :--- | :--- | :--- |
| `report.violations` | `ComplianceReport` has `.findings`, not `.violations` | `[f for f in report.findings if f.verdict == Verdict.VIOLATION]` |
| `UsageClass.DIGITAL_SIGNATURE` | Enum member does not exist | Use `UsageClass.SIGNATURE` |
| `report.verdict == "pass"` | `report.verdict` is a `Verdict` enum | Compare with `Verdict.PASS` or `report.verdict.value == "pass"` |
| Passing unknown algorithm strings | Vocabulary mismatch flags violation | Ensure standard naming (e.g. `"ML-KEM-768+X25519"`, `"ML-DSA-87"`) |

---

## Minimal Canonical Example

```python
from pqblocks_policy import PolicyEngine, cnsa20_default, Asset, UsageClass, Verdict

engine = PolicyEngine(cnsa20_default())
asset = Asset(ref="tls-ingress", alg="ML-KEM-768+X25519", use=UsageClass.KEY_EXCHANGE)

report = engine.evaluate([asset])
assert report.verdict == Verdict.PASS
print(f"Status: {report.verdict.value} (violations: {report.violation_count})")
```
