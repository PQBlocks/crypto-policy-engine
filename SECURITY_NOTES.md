# Security Notes & Operating Posture for pqblocks-policy

This document outlines the security architecture, threat model assumptions, and operating posture of `pqblocks-policy`.

---

## 1. Operational Role & Threat Model

`pqblocks-policy` operates as a declarative rule evaluator. It compares structured descriptions of cryptographic assets against codified security profiles to produce compliance determinations.

### Scope and Boundaries
- **Metadata Evaluation**: The engine analyzes metadata records (e.g. algorithm names, key lengths, usage classes, TLS parameters). It does not analyze binary executable memory, assess algorithmic side-channel leakage, or verify private key generation randomness.
- **Upstream Scanner Fidelity**: Determination accuracy relies entirely on the correctness of input data (such as CycloneDX CBOM files or scanner output). False negatives in asset discovery upstream will lead to omitted violations.
- **Rule Precedence**: In conflicts between overlapping rules, explicit `deny` directives take strict precedence over `allow` directives.

---

## 2. Safe Parsing & Deserialization

- **Safe YAML Processing**: All profile loading from external configuration files utilizes `yaml.safe_load`. Arbitrary Python object instantiation via `yaml.load` is strictly prohibited to prevent remote code execution (RCE) via malicious profile configurations.
- **Schema Validation**: Profile dictionaries undergo strict structure validation (`parse_profile_dict`) to catch contradictory rules, missing fields, or unrecognized usage classes prior to evaluation execution.

---

## 3. Dependency Posture

- **`PyYAML`**: Hardened for configuration ingestion using safe parsing modes only.
- **`cryptography`**: Utilized for hashing and canonicalization routines.

---

## 4. Formal Non-Claims

> [!IMPORTANT]
> - `pqblocks-policy` is an engineering and compliance assessment tool.
> - It is **not** certified under FIPS 140-3 and has not undergone CMVP validation.
> - An evaluation report indicating `verdict: pass` indicates alignment with the rules of the selected profile; it does not constitute formal verification or official accreditation by the United States National Security Agency or any government body.
