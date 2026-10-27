# Changelog

All notable changes to `pqblocks-policy` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-10-26

### Added
- **PolicyEngine Core**: Declarative policy-as-code rule engine evaluating cryptographic asset compliance against custom and standardized profiles.
- **Built-in CNSA 2.0 Profile**: Pre-configured `cnsa20_default()` profile enforcing US National Security Agency (NSA) post-quantum migration mandates.
- **CBOM Ingestion**: Native adapter functions (`load_cbom`, `assets_from_cbom`) for CycloneDX 1.6 Cryptographic Bill of Materials documents.
- **Usage Taxonomy**: Five standardized cryptographic operational classifications (`KEY_EXCHANGE`, `SIGNATURE`, `KEY_GENERATION`, `TLS`, `HASH`).
- **TLS Endpoint Governance**: `PolicyEngine.check_tls()` method evaluating server cipher suites and mandatory post-quantum hybrid named groups (`mlkem768x25519`).
- **Comprehensive Test Suite**: Test suite containing 234 verified tests achieving 90% statement coverage across all engine components.
- **Documentation**: Performance benchmarks, testing guides, regulatory evidence mapping, deployment recipes, security posture notes, and agent guidelines.
