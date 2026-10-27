# 1. Algorithm statement

## 1.1 Product identity and scope
**Product name:** `pqblocks-policy` (Python package, import `from pqblocks_policy import PolicyEngine, load_profile, cnsa20_default`)

**Product kind:** Policy engine / compliance validator for post-quantum cryptography (PQC). It enforces CNSA 2.0 and custom profiles against declared algorithm identifiers. **It does not implement any cryptographic primitive** — key generation, encapsulation, decapsulation, signing, and verification are delegated to maintained libraries (`liboqs-python` for FIPS 203/204/205 KEM/signature primitives via liboqs; `cryptography` for X25519, Ed25519, and OpenSSL 3.5+ provider-backed ML-KEM/ML-DSA).

## 1.2 Normative decision procedure
Given a `Profile P` and an asset inventory `A = [a₁, a₂, …]`, the engine computes a `ComplianceReport` by:

```
EVALUATE(P, A):
  1. Deduplicate A by (alg, use, ref) → A_unique
  2. For each asset a in A_unique:
       f ← CLASSIFY(a, rule_P(a.use))
  3. For each TLS asset a in A_unique:
       f ← CHECK_TLS(a, P)
  4. verdict ← VIOLATION if any f.verdict = VIOLATION else PASS
  5. return ComplianceReport(P, findings, verdict)
```

```
CLASSIFY(a, r):
  if r.mode = "allow-list":
      ok ← a.alg ∈ r.allowed
  else if r.mode = "deny-list":
      ok ← canonicalize(a.alg) ∉ r.forbidden
  else if r.mode = "hybrid-only":
      ok ← a.alg ∈ r.allowed ∧ is_hybrid(a.alg, r)
  if r.min_strength_bits ≠ null ∧ a.par.strength_bits ≠ null:
      ok ← ok ∧ (a.par.strength_bits ≥ r.min_strength_bits)
  return Finding(a, ok, r.id)
```

```
is_hybrid(x, r):
  if "+" ∉ x: return False
  components ← split(x, "+")
  if len(components) ∉ {2, 3}: return False
  if any component = "": return False
  if x ∉ r.allowed: return False
  return all(c ∈ vocabulary(P) for c in components)
```

```
CHECK_TLS(a, P):
  if a.use ≠ TLS: return ∅
  if a.par.group ∉ P.required_groups:
      return [Finding(a, VIOLATION, "group not in required groups")]
  return ∅
```

**Vocabulary construction:** `vocabulary(P) = BASE_VOCABULARY ∪ {all entries in r.allowed, r.forbidden ∀ r ∈ P.rules} ∪ {all components of composite entries}`.

**Canonicalization:** `canonicalize(x)` strips trailing `-<digits>` iff the stem is in `{RSA, ECDSA, ECDH, DH}`. All other identifiers (including exact PQC labels like `ML-KEM-768`, `ML-DSA-65`, and composites like `ML-KEM-768+X25519`) pass through unchanged.

### Worked example — CNSA 2.0 profile, 3 assets
**Profile P = cnsa20** (from `spec/cnsa20.yaml`):
```yaml
profile: cnsa20
version: "1.0"
rules:
  key_exchange:
    mode: hybrid-only
    allowed: ["ML-KEM-768+X25519", "ML-KEM-1024+X25519"]
    min_strength_bits: 192
  signature:
    mode: allow-list
    allowed: ["ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128f"]
  key_generation:
    mode: deny-list
    forbidden: ["RSA", "ECDSA", "ECDH", "DH"]
  hash:
    mode: deny-list
    forbidden: ["SHA-1", "MD5"]
tls:
  min_version: "1.3"
  required_groups: ["mlkem768x25519", "mlkem1024x25519"]
```

**Assets A:**
1. `Asset(ref="tls:prod", alg="ML-KEM-768+X25519", use=KEY_EXCHANGE, par=AssetPar(strength_bits=192, group="mlkem768x25519"))`
2. `Asset(ref="sign:api", alg="ML-DSA-65", use=SIGNATURE)`
3. `Asset(ref="legacy:db", alg="RSA-2048", use=KEY_GENERATION)`

**Expected trace:**
| Step | Asset | Rule | Mode | Check | ok | Finding verdict |
|------|-------|------|------|-------|----|-----------------|
| CLASSIFY #1 | ML-KEM-768+X25519 | key_exchange | hybrid-only | "+" present, 2 components, both in vocab, full string in allowed, strength 192 ≥ 192 | True | PASS |
| CLASSIFY #2 | ML-DSA-65 | signature | allow-list | "ML-DSA-65" ∈ allowed | True | PASS |
| CLASSIFY #3 | RSA-2048 | key_generation | deny-list | canonicalize("RSA-2048") = "RSA" ∈ forbidden | False | VIOLATION |
| CHECK_TLS | ML-KEM-768+X25519 | tls | allow-list | group "mlkem768x25519" ∈ required_groups | True | (no finding) |
| **Roll-up** | | | | any VIOLATION? | Yes | **VIOLATION** |

**Result:** `ComplianceReport(verdict=VIOLATION, violation_count=1, findings=[PASS, PASS, VIOLATION])`

## 1.3 Cryptographic primitives — standard notation, maintained libraries
The engine enforces policy **about** the following primitives; it never implements them.

| Primitive | Standard | Parameter sets (FIPS) | Maintained library (import path) |
|-----------|----------|----------------------|----------------------------------|
| ML-KEM (KEM) | FIPS 203 | ML-KEM-512 (Cat 1), **ML-KEM-768 (Cat 3)**, ML-KEM-1024 (Cat 5) | `oqs.KeyEncapsulation` (liboqs-python) / `cryptography.hazmat.primitives.kem` (OpenSSL 3.5+) |
| ML-DSA (Signature) | FIPS 204 | ML-DSA-44 (Cat 2), **ML-DSA-65 (Cat 3)**, ML-DSA-87 (Cat 5) | `oqs.Signature` (liboqs-python) / `cryptography.hazmat.primitives.signatures` (OpenSSL 3.5+) |
| SLH-DSA (Signature) | FIPS 205 | SLH-DSA-SHA2-128f/s (Cat 1), SLH-DSA-SHA2-192f/s (Cat 3), SLH-DSA-SHA2-256f/s (Cat 5) | `oqs.Signature` (liboqs-python) |
| X25519 (KEM, classical) | RFC 7748 | — | `cryptography.hazmat.primitives.asymmetric.x25519` |
| Ed25519 (Signature, attestation) | RFC 8032 | — | `cryptography.hazmat.primitives.asymmetric.ed25519` |

**Official vector mandate:** All primitive-level conformance is proven by the underlying libraries against NIST ACVP / FIPS 203/204/205 KATs. The engine's tests consume official vectors via the verification tooling (e.g., the verification tooling.load('ML-KEM-encapDecap-FIPS203')`, the verification tooling.load('mldsa_65_verify')`). A skipped or self-generated vector is not evidence.

## 1.4 Non-normative: CBOM projection
A CycloneDX CBOM JSON document is projected to an asset sequence by `assets_from_cbom(data)` (spec §5.3). Each CBOM component yields one `Asset` with fields mapped from `bom-ref`/`ref`, `name`/`alg`, `usage`, `strength_bits`, `tls_version`, `group`.

---

# 2. Parameter policy

All parameters are **auto-derived from the instance** (the loaded profile YAML and the asset inventory). **Users never hand-tune parameters.**

| Parameter | Source | Derivation / constraint |
|-----------|--------|------------------------|
| Profile rules (`allowed`, `forbidden`, `mode`) | Profile YAML | Loaded as-is; validated at load time (see §4) |
| `min_strength_bits` | Profile YAML | Optional int ≥ 0; absent ⇒ not evaluated |
| `min_tls_version` | Profile YAML / TLS rule | Parsed as semantic version; default "1.3" |
| `required_groups` | Profile YAML / TLS rule | Tuple of strings; exact match required |
| Vocabulary | Profile YAML + BASE_VOCABULARY | Union; built once at engine construction |
| Canonicalization families | Hard-coded (`_DENY_FAMILIES`) | Fixed to `("RSA", "ECDSA", "ECDH", "DH")` — no user override |

**Rationale:** Policy parameters are declarative configuration, not algorithmic knobs. The only "tuning" is authoring the profile YAML, which is validated before use.

---

# 3. Edge-case ledger

Each edge case has a test that proves correct behaviour. Tests live in `tests/test_negative.py`, `tests/test_property.py`, `tests/test_determinism.py`.

| ID | Edge case | Test that proves it |
|----|-----------|---------------------|
| E1 | Empty asset inventory | `test_empty_inventory` → verdict PASS, asset_count=0, findings=[empty-inventory finding] |
| E2 | Duplicate assets (same alg, use, ref) | `test_deduplication` → only one finding per unique (alg, use, ref) |
| E3 | Unknown algorithm identifier (not in BASE_VOCABULARY nor composite) | `test_unknown_algorithm` → VIOLATION under allow-list; PASS under deny-list (not in forbidden) |
| E4 | Composite identifier with 1 component | `test_hybrid_single_component` → is_hybrid returns False |
| E5 | Composite identifier with 4+ components | `test_hybrid_too_many_components` → is_hybrid returns False |
| E6 | Composite identifier with empty component (`"ML-KEM-768++X25519"`) | `test_hybrid_empty_component` → is_hybrid returns False |
| E7 | Composite identifier with unknown component | `test_hybrid_unknown_component` → is_hybrid returns False (component not in vocabulary) |
| E8 | Composite identifier not in rule's allowed list | `test_hybrid_not_allowed` → is_hybrid returns False |
| E9 | `strength_bits` absent on asset when rule has `min_strength_bits` | `test_missing_strength_bits` → PASS (absent field skipped per spec 2.4) |
| E10 | `strength_bits` present but below `min_strength_bits` | `test_insufficient_strength` → VIOLATION, severity=medium |
| E11 | TLS asset with group not in `required_groups` | `test_tls_group_violation` → VIOLATION, severity=high |
| E12 | TLS asset with group in `required_groups` | `test_tls_group_ok` → no additional finding |
| E13 | Profile YAML: unknown top-level key | `test_unknown_profile_key` → `ProfileError` at load |
| E14 | Profile YAML: unknown usage class in rules | `test_unknown_usage_class` → `ProfileError` at load |
| E15 | Profile YAML: unknown key inside a rule | `test_unknown_rule_key` → `ProfileError` at load |
| E16 | Profile YAML: invalid mode (not allow-list/deny-list/hybrid-only) | `test_invalid_mode` → `ProfileError` at load |
| E17 | Profile YAML: bare identifier not in FIPS/CNSA vocabulary | `test_bare_identifier_not_in_vocab` → `PolicyConfigError` at load |
| E18 | Profile YAML: composite component not in vocabulary | `test_composite_unknown_component` → `PolicyConfigError` at load |
| E19 | Profile YAML: identifier in both allowed and forbidden | `test_contradictory_allowed_forbidden` → `ContradictoryRuleError` at load |
| E20 | Profile YAML: non-hybrid entry in hybrid-only allowed | `test_hybrid_only_bare_entry` → `PolicyConfigError` at load |
| E21 | CBOM component missing algorithm name | `test_cbom_missing_alg` → `ScanError` |
| E22 | CBOM component with unknown usage class | `test_cbom_unknown_usage` → `ScanError` |
| E23 | CBOM `strength_bits` is NaN, bool, or non-int | `test_cbom_invalid_strength_bits` → treated as absent (E19) |
| E24 | Duplicate rule for same usage class | `test_duplicate_rule` → `ProfileError` at load |
| E25 | Profile name empty or missing | `test_empty_profile_name` → `UnknownProfileError` at load |
| E26 | Profile version not a string | `test_invalid_version` → `ProfileError` at load |
| E27 | TLS min_version not a string | `test_invalid_tls_min_version` → `ProfileError` at load |
| E28 | `min_strength_bits` not an int | `test_invalid_min_strength` → `ProfileError` at load |

**Additional crypto-specific edge cases (PQC pitfalls from brief §6):**
| ID | Edge case | Test |
|----|-----------|------|
| P1 | Decapsulation failure probability (FIPS 203 Table 1) | Not tested here — primitive concern; engine never calls decaps |
| P2 | Floating-point arithmetic in primitives | Not tested here — library concern; engine uses no float |
| P3 | Internal function exposure | Not tested here — library concern |
| P4 | Input checking before algorithm execution | `test_asset_requires_nonempty_alg` → `ScanError` on empty alg |
| P5 | Intermediate value destruction | Not applicable — engine holds no secrets |
| P6 | RBG strength compliance | `test_min_strength_bits_enforced` → VIOLATION if asset strength < required |
| P7 | Key pair consistency checks | Not applicable — engine does not generate keys |
| P8 | Hybrid KEM construction not natively supported | `test_hybrid_only_enforces_composite` → bare ML-KEM-768 VIOLATION under hybrid-only |
| P9 | CNSA 2.0 profile enforcement gap | Golden fixtures cover compliant + violating inventories |
| P10 | Attestation key management | Covered in §6 (Non-Goals) and GAP G2 (keygen/verify CLI) |

---

# 4. Two-tier plan

**Tier 1 — Reference oracle (pure Python, in `src/policy.py`):**
The `PolicyEngine`, `parse_profile_dict`, `load_profile`, `assets_from_cbom`, `scan`, and `cnsa20_default` functions as implemented in `src/policy.py` are the normative reference. They use only stdlib + `yaml` (PyYAML), `dataclasses`, `enum`, `typing` — no external algorithmic dependencies.

**Tier 2 — Optimized / production paths (future features):**
- CLI entry point (`main`) with argument parsing, SARIF/JSON output
- Container image scanning (SBOM extraction → CBOM projection)
- Dependency manifest scanning (requirements.txt, Cargo.toml, go.mod, package.json)
- Attestation key lifecycle (`keygen`, `verify` commands, Ed25519 via `cryptography`)

**Equivalence criterion:**
- For pure functions (`EVALUATE`, `CLASSIFY`, `is_hybrid`, `canonicalize`, `parse_profile_dict`, `assets_from_cbom`): **seeded bit-identity** on identical inputs. Same profile + same assets ⇒ identical `ComplianceReport` (field-by-field, including `elapsed_ms=0.0` by contract).
- For I/O-bound paths (file loading, CLI, scanning): functional equivalence verified by golden fixtures (same input → same output JSON/SARIF). No stochastic behaviour exists in this product class.

**Determinism:** All randomness (attestation key generation) uses seeded streams via `cryptography`'s `os.urandom` (system CSPRNG). The engine itself has no RNG; `elapsed_ms` is measured but not part of the normative verdict.

---

# 5. Task features

Each feature is sized for one implementer session. `[P]` = parallel, `[S:n]` = depends on feature n.

| Slice | Title | Contract (inputs → outputs + tests it must add) | Dep |
|-------|-------|------------------------------------------------|-----|
| S1 | Core types & canonicalization | `src/policy.py`: `UsageClass`, `Verdict`, `Asset`, `AssetPar`, `Finding`, `ProfileRule`, `Profile`, `ComplianceReport`, `canonicalize`, `_DENY_FAMILIES`. **Tests:** `test_canonicalize_rsa_suffix`, `test_canonicalize_pqc_unchanged`, `test_finding_to_dict`. | — |
| S2 | Profile loader & validation | `load_profile`, `parse_profile_dict`, `cnsa20_default`, all `ProfileError` subclasses, vocabulary building, validation rules E16–E22. **Tests:** all E13–E20, E24–E28 from ledger; golden `spec/cnsa20.yaml` loads and equals `cnsa20_default()`. | S1 |
| S3 | CLASSIFY & is_hybrid | `PolicyEngine.classify_asset`, `PolicyEngine.is_hybrid`, `ProfileEngine._fail_detail`. **Tests:** E3–E10, E24; property test: `CLASSIFY` totality (every asset yields exactly one Finding). | S2 |
| S4 | CHECK_TLS | `PolicyEngine.check_tls`. **Tests:** E11–E12. | S2 |
| S5 | EVALUATE & deduplication | `PolicyEngine.evaluate` (full flow). **Tests:** E1–E2, E11–E12; golden fixtures `verification/golden/cnsa20_pass.json`, `cnsa20_violation_rsa.json`, `empty_cbom.json`, `hybrid_only_bare_mlkem.json` evaluate to expected reports. | S3, S4 |
| S6 | CBOM adapter | `assets_from_cbom`, `load_cbom`, `_normalise_strength`. **Tests:** E21–E23; round-trip: CBOM JSON → assets → evaluate matches hand-built asset list. | S1 |
| S7 | CLI scan command & exit codes | `scan()`, `main()` "scan" subcommand, SARIF/JSON output, exit codes 0/1/2 per contract. **Tests:** `test_cli_scan_pass_exits_0`, `test_cli_scan_fail_exits_1`, `test_cli_scan_error_exits_2`, `test_json_output_matches_report`, `test_sarif_output_valid_schema`. | S5, S6 |
| S8 | Attestation key lifecycle (GAP G2) | `keygen` CLI (Ed25519 via `cryptography`), `verify` CLI, `engine.attestation_key` property, CBOM sign/verify. **Tests:** `test_keygen_creates_ed25519`, `test_verify_genuine_passes`, `test_verify_tampered_fails`, `test_sign_verify_roundtrip`. | S1, S7 |
| S9 | Dependency/container scanners (S4 from brief) | `scan_dependencies(path)`, `scan_container_image(tag)` — extract declared algorithms, project to assets, evaluate. **Tests:** fixture `requirements.txt` with `cryptography` + `rsa` → RSA violation; clean fixture → PASS. | S5, S6 |
| S10 | Performance & benchmarking hooks (GAP G3) | `engine.evaluate` latency measurement harness; bench card for ≤5ms P99 / 10k evals. **Tests:** `bench/bench_evaluate.py` produces latency JSON; CI gate fails if P99 > 5ms. | S5 |
| S11 | Non-goals & claim firewall documentation (GAP G5) | No code; spec.md §6 written. **Test:** `grep -q "Non-Goals" spec/spec.md`. | — |

**Total: 11 features.** S1–S5 are the normative core (already implemented in `src/policy.py`); S6–S11 are the CLI/scanning/attestation features required by the specification requirements.

---

# 6. Test + benchmark plan

## 6.1 Golden instances (verified)
Located in `verification/golden/` — each is a CBOM JSON + expected `ComplianceReport` dict.

| Fixture | Description | Expected verdict | How verified |
|---------|-------------|------------------|---------------|
| `cnsa20_pass.json` | 3 assets: hybrid KEM, ML-DSA-65, TLS group ok | PASS | Hand-verified against spec §1.2 trace |
| `cnsa20_violation_rsa.json` | Includes RSA-2048 in key_generation | VIOLATION | Canonicalization strips suffix → "RSA" ∈ forbidden |
| `empty_cbom.json` | Empty components array | PASS | E12: empty inventory finding |
| `hybrid_only_bare_mlkem.json` | Bare ML-KEM-768 under hybrid-only rule | VIOLATION | E8: bare entry not in allowed, not hybrid |

**Verification method:** Each fixture is constructed by the architect, then evaluated by the reference engine; the output is recorded as the expected result. No external oracle needed — the decision procedure is pure and specified.

## 6.2 Official vector conformance
The product does not implement primitives. Conformance of the underlying libraries is proven externally:
- `liboqs-python`: runs NIST ACVP / FIPS 203/204/205 KATs via liboqs test harness (upstream CI)
- `cryptography`: runs OpenSSL 3.5+ provider KATs (upstream CI)

Our test suite (`tests/test_official_vectors.py`) **consumes** official vectors via the verification tooling to verify that our *policy decisions* on those algorithm identifiers are correct:
```python
groups = the verification tooling.load('ML-KEM-encapDecap-FIPS203')
for vec in groups:
    asset = Asset(ref=vec.id, alg="ML-KEM-768", use=KEY_EXCHANGE, ...)
    finding = engine.classify_asset(asset)
    # Under CNSA 2.0 hybrid-only, bare ML-KEM-768 must be VIOLATION
```

## 6.3 Property tests
- **Totality:** `CLASSIFY(a, r)` returns exactly one `Finding` for every `(asset, rule)` pair (Hypothesis: arbitrary `Asset` + arbitrary valid `ProfileRule`).
- **Determinism:** Two `EVALUATE` calls with same inputs produce bit-identical `ComplianceReport` (hash of serialized report).
- **Gauge symmetry (policy analogue):** Flipping `mode` from allow-list to deny-list with inverted sets produces opposite verdicts on same asset.

## 6.4 Negative tests
All E13–E28 from ledger: malformed YAML, invalid profiles, CBOM errors → typed loud errors (`ProfileError`, `ScanError`, `PolicyConfigError`, `ContradictoryRuleError`, `UnknownProfileError`).

## 6.5 Benchmark suites
| Suite | What it measures | Pass criterion |
|-------|------------------|----------------|
| `bench/bench_evaluate.py` | `PolicyEngine.evaluate` latency over 10,000 runs on `cnsa20_pass` assets | P99 ≤ 5 ms on reference platform (Xeon Platinum 8380 / EPYC 7763) |
| `bench/bench_scan.py` | Full `scan()` CLI on CBOM fixtures (cold/warm) | P99 ≤ 50 ms (I/O bound) |

---

# 7. Risk register

| Risk | Likelihood | Impact | Cheapest probe |
|------|------------|--------|----------------|
| Policy vocabulary drift — new FIPS 203/204/205 parameter sets or RFCs add identifiers not in `BASE_VOCABULARY` | Medium (standard evolves) | High (silent misclassification) | Add `test_vocabulary_extensibility`: assert engine accepts new composite `"ML-KEM-768+X25519+NEW"` if components known; document versioned `BASE_VOCABULARY` upgrade process |
| Attestation key compromise (P10) | Low (keys managed by user) | Critical (false compliance evidence) | GAP G2 probe: `keygen` → sign → tamper CBOM → `verify` fails; document key rotation as user responsibility (Non-Goals) |
| Scanner false negatives — undeclared crypto in opaque binaries (brief OQ5) | High (inherent limitation) | Medium (buyer expects detection) | Non-Goals §6 explicitly scopes detection to declared/locatable usage; no probe can fix this — it is a product boundary |
| Hybrid KEM composition ambiguity — multiple valid representations of "ML-KEM-768+X25519" (ordering, spacing, case) | Medium | High (policy bypass) | `test_hybrid_normalisation`: assert `"ml-kem-768+x25519"` and `"ML-KEM-768 + X25519"` are rejected (exact match required per spec) |
| Profile YAML injection / supply chain — malicious profile loaded from untrusted source | Low (user controls profile path) | High (policy subversion) | `load_profile` uses `yaml.safe_load` (no `!!python/object`); probe: attempt `!!python/object` payload → `yaml.constructor.SafeConstructorError` |

---

# 8. Non-Goals (GAP G5 — claim firewall)

- **The product does not implement any cryptographic primitive.** It only evaluates policy against declared algorithm identifiers. Key generation, encapsulation, decapsulation, signing, and verification are delegated to maintained libraries (`liboqs-python`, `cryptography`). See Integration Points: "No re-implementation of cryptographic operations".

- **No CMVP/FIPS validation claim is made for the engine itself.** The product references FIPS 203/204/205 and CNSA 2.0 as *policy sources* (the rules it enforces), not as validations of our code. The underlying primitive libraries hold their own CMVP certificates; we compose them.

- **Detection of algorithm usage is limited to declared/locatable usage** in manifests (requirements.txt, Cargo.toml, go.mod, package.json), container metadata (SBOM), and user-provided TLS/config inputs. Undisclosed embedded crypto in opaque binaries (brief OQ5) is out of scope for this package.

- **The engine does not manage attestation keys.** It provides `keygen`/`verify` CLI helpers using Ed25519 via `cryptography`; key storage, rotation, and access control are the operator's responsibility (see GAP G2 for in-package keygen/verify; rotation is deferred per brief OQ4).

- **No incremental profile upgrade path** (brief OQ3). The engine loads a single profile; migrating from an older CNSA version to `cnsa20` is a user-side configuration change, not an engine feature.

---

## Integration Points (summary)

| Integration | Library | Purpose |
|-------------|---------|---------|
| ML-KEM / ML-DSA / SLH-DSA primitives | `oqs` (liboqs-python) | Reference primitive implementation for tests; production may use any FIPS-validated module |
| X25519 / Ed25519 / OpenSSL 3.5+ PQC providers | `cryptography` | Classical hybrid component (X25519), attestation keys (Ed25519), optional production KEM/signature |
| YAML parsing | `PyYAML` | Profile loading (stdlib alternative: `yaml` not in stdlib; PyYAML is the maintained choice) |
| CBOM format | CycloneDX JSON schema | Input for `scan_dependencies` / `scan_container_image` |
| SARIF output | SARIF 2.1.0 schema | CI/CD integration (GitHub Code Scanning, Azure DevOps, etc.) |
| Official test vectors | the verification tooling (release pipeline harness) | Consumes NIST ACVP / FIPS KATs / Wycheproof for policy decision verification |

**No re-implementation of cryptographic operations.** This is the composition mandate from `the design specification` and the product's architecture specification.