# Regulatory Evidence & Standards Mapping

This document details the standards, mandates, and external frameworks implemented in `pqblocks-policy`.

---

## Regulatory Frameworks and Standards

| Specification | Issuing Body | Scope in Engine | Implementation Mapping |
| :--- | :--- | :--- | :--- |
| **CNSA 2.0** | US National Security Agency (NSA) | Post-quantum algorithm mandates for National Security Systems | `cnsa20_default()` rule profile, hybrid requirements |
| **NIST FIPS 203** | NIST | Module-Lattice-Based Key-Encapsulation (ML-KEM) | `UsageClass.KEY_EXCHANGE` evaluation for ML-KEM-1024, ML-KEM-768 |
| **NIST FIPS 204** | NIST | Module-Lattice-Based Digital Signature (ML-DSA) | `UsageClass.SIGNATURE` evaluation for ML-DSA-87, ML-DSA-65 |
| **NIST FIPS 205** | NIST | Stateless Hash-Based Digital Signature (SLH-DSA) | `UsageClass.SIGNATURE` evaluation for SLH-DSA parameters |
| **NIST SP 800-52 Rev. 2** | NIST | TLS Implementation Guidelines | `UsageClass.TLS` and `PolicyEngine.check_tls()` verification |
| **CycloneDX 1.6** | OWASP / CycloneDX | Cryptographic Bill of Materials (CBOM) | `load_cbom()` and `assets_from_cbom()` canonical extraction |
| **OMB M-23-02** | Executive Office of the President | Federal PQC Migration Directives | Deprecation timeline checks and legacy algorithm violation flags |

---

## Default CNSA 2.0 Profile Mapping

The built-in `cnsa20_default()` profile enforces the following rules across usage classes:

| Usage Class | Permitted Algorithms (Allow-List) | Deprecated / Prohibited (Deny-List) |
| :--- | :--- | :--- |
| **Key Exchange** | `ML-KEM-1024`, `ML-KEM-768`, `ML-KEM-768+X25519` | `RSA-2048`, `RSA-4096`, `ECDH-P-256`, `ECDH-P-384`, `X25519` |
| **Signature** | `ML-DSA-87`, `ML-DSA-65`, `SLH-DSA-SHAKE-256`, `LMS`, `XMSS` | `RSA-2048`, `RSA-3072`, `ECDSA-P-256`, `Ed25519` |
| **TLS Key Exchange** | `mlkem768x25519`, `mlkem1024x448` | `x25519`, `secp256r1`, `secp384r1` |
| **Encryption** | `AES-256-GCM`, `AES-256-CBC` | `AES-128`, `3DES`, `RC4` |
| **Hash** | `SHA-384`, `SHA-512`, `SHAKE-256` | `MD5`, `SHA-1`, `SHA-224`, `SHA-256` |

---

## Evidence Mapping by Test Suite

| Standard / Requirement | Test Module | Verification Method |
| :--- | :--- | :--- |
| **CNSA 2.0 Profile Semantics** | `tests/test_Profile loader & validation.py` | Validates `cnsa20_default()` equals golden YAML `spec/cnsa20.yaml` |
| **TLS Named Group Governance** | `tests/test_CHECK_TLS.py` | Enforces mandatory hybrid TLS groups (`mlkem768x25519`) |
| **CycloneDX CBOM Parsing** | `tests/test_CBOM adapter.py` | Golden fixture testing against valid and invalid CBOMs |
| **Deny-List Precedence** | `tests/test_deny_list_normalization.py` | Wildcard and exact match denial enforcement |
| **Deduplication Invariance** | `tests/test_EVALUATE & deduplication.py` | Repeated asset evaluation produces consistent count |
| **Property-Based Invariants** | `tests/test_property.py` | Hypothesis fuzzing across arbitrary asset matrices |
| **Official Vectors** | `tests/test_official_vectors.py` | Regression against published vector datasets |
