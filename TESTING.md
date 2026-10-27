# Testing Guide for pqblocks-policy

This document outlines the test methodology, execution instructions, component test suites, and coverage metrics for `pqblocks-policy`.

---

## Test Execution

Run the complete test suite with `pytest`:

```bash
pytest -v
```

To run with coverage reporting:

```bash
pytest --cov=pqblocks_policy --cov-report=term-missing
```

---

## Test Suite Summary

- **Total Collected**: 234 tests
- **Passing**: 234 passed
- **Failures / Errors**: 0
- **Execution Time**: ~0.75 seconds
- **Statement Coverage**: 90% across 492 statements (49 missed)

### Coverage by Component

| Module | Statements | Missing | Coverage | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `__init__.py` | 2 | 0 | 100% | Top-level exports and public symbols |
| `policy.py` | 490 | 49 | 90% | Core policy engine, rule evaluation, profiles |
| **Total** | **492** | **49** | **90%** | |

---

## Detailed Test Modules

1. **Rule Engine & Evaluation**:
   - `tests/test_EVALUATE & deduplication.py`: Asserts asset deduplication, rule evaluation precedence, and overall report verdict determination.
   - `tests/test_Core types & canonicalization.py`: Tests data structures (`Asset`, `Finding`, `ProfileRule`, `ComplianceReport`) and canonicalization of algorithm identifiers.
   - `tests/test_deny_list_normalization.py`: Verifies deny-list matching, exact match vs. wildcard expansion, and priority handling.
   - `tests/test_CHECK_TLS.py`: Tests TLS-specific policy evaluation, cipher suite restrictions, and mandatory hybrid key exchange group enforcement.

2. **CBOM & CycloneDX Integration**:
   - `tests/test_CBOM adapter.py`: Validates CycloneDX 1.6 CBOM ingestion against golden fixture files (`verification/golden/`).
   - `tests/test_CLI scan command & exit codes.py`: Tests command-line scanning, output reporting, and exit code mappings.

3. **Profile Loading & Validation**:
   - `tests/test_Profile loader & validation.py`: Tests parsing of YAML profiles (`spec/cnsa20.yaml`), detection of contradictory rules, unknown profiles, and schema validation.
   - `tests/test_determinism.py`: Verifies that evaluation outputs and verdicts are bit-identical and deterministic across repeated executions.

4. **Negative & Property Testing**:
   - `tests/test_negative.py`: Comprehensive error handling verification for invalid asset references, malformed profiles, and unsupported usage classes.
   - `tests/test_property.py`: Hypothesis property-based testing generating arbitrary asset combinations and asserting evaluation invariants.
   - `tests/test_official_vectors.py`: Validates evaluation against standard NIST and CNSA 2.0 reference vector matrices.
