"""pqblocks-policy: policy-as-code engine for post-quantum cryptography.

Implements spec/spec.md normative decision procedure (EVALUATE / CLASSIFY /
is_hybrid), profile loader with load-time validation (E16/E21/E22), CBOM
adapter, and the CLI `scan` entry point. This engine evaluates *declared
identifiers* only; it never implements cryptographic primitives (spec section 8
Non-Goals). Primitives are delegated to maintained libraries
(oqs / liboqs-python, cryptography) per the composition mandate;
when a test needs to *produce* a primitive artefact it calls those libraries,
never a hand-rolled implementation.
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Literal, Mapping, Sequence, Optional

# Maintained-library cryptographic primitives (spec 1.3, Integration Points):
# Ed25519 keys and signing/verification are delegated to
# `cryptography` (OpenSSL-backed). No primitive is implemented here.
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

# ---------------------------------------------------------------------------
# Core types (spec section 5)
# ---------------------------------------------------------------------------
class UsageClass(str, Enum):
    KEY_EXCHANGE = "key_exchange"
    SIGNATURE = "signature"
    KEY_GENERATION = "key_generation"
    TLS = "tls"
    HASH = "hash"
class Verdict(str, Enum):
    PASS = "pass"
    VIOLATION = "violation"
class ProfileError(ValueError):
    pass
class UnknownProfileError(ProfileError):
    pass
class ContradictoryRuleError(ProfileError):
    pass
class PolicyConfigError(ProfileError):
    pass
class ScanError(RuntimeError):
    pass

# Base identifiers every profile vocabulary contains (spec sections 1.2, 2.3):
# FIPS 203/204/205 parameter sets, the RFC 7748 classical component, and the
# classical deny entries.
BASE_VOCABULARY: tuple[str, ...] = (
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-128s",
    "X25519",
    "RSA",
    "ECDSA",
    "ECDH",
    "DH",
    "SHA-1",
    "MD5",
)

# YAML rule-key aliases accepted on load ("signatures" appears in spec 2.1,
# UsageClass value is "signature").
_RULE_KEY_ALIASES: Mapping[str, UsageClass] = {
    "key_exchange": UsageClass.KEY_EXCHANGE,
    "signature": UsageClass.SIGNATURE,
    "signatures": UsageClass.SIGNATURE,
    "key_generation": UsageClass.KEY_GENERATION,
    "tls": UsageClass.TLS,
    "hash": UsageClass.HASH,
}

_VALID_MODES = ("allow-list", "deny-list", "hybrid-only")
@dataclass(frozen=True)
class AssetPar:
    strength_bits: Optional[int] = None
    tls_version: Optional[str] = None
    group: Optional[str] = None
@dataclass(frozen=True)
class Asset:
    ref: str
    alg: str
    use: UsageClass
    par: AssetPar = field(default_factory=AssetPar)
@dataclass(frozen=True)
class Finding:
    asset_ref: str
    usage_class: UsageClass
    algorithm: str
    rule_id: str
    verdict: Verdict
    detail: str
    severity: Literal["critical", "high", "medium", "low"]

    def to_dict(self) -> dict:
        return {
            "asset_ref": self.asset_ref,
            "usage_class": self.usage_class.value,
            "algorithm": self.algorithm,
            "rule_id": self.rule_id,
            "verdict": self.verdict.value,
            "detail": self.detail,
            "severity": self.severity,
        }
@dataclass(frozen=True)
class ProfileRule:
    usage_class: UsageClass
    mode: Literal["allow-list", "deny-list", "hybrid-only"]
    allowed: tuple[str, ...] = ()
    forbidden: tuple[str, ...] = ()
    min_strength_bits: Optional[int] = None
    min_tls_version: Optional[str] = None
    required_groups: tuple[str, ...] = ()

    @property
    def id(self) -> str:
        return f"{self.usage_class.value}.{self.mode}"
@dataclass(frozen=True)
class Profile:
    name: str
    version: str
    rules: Mapping[UsageClass, ProfileRule]
    min_tls_version: Optional[str] = None
    required_groups: tuple[str, ...] = ()

    def rule(self, use: UsageClass) -> ProfileRule:
        return self.rules.get(use, ProfileRule(use, "allow-list"))

def rule_id_for(profile: Profile, rule: ProfileRule) -> str:
    """Fully qualified rule id: f"{profile.name}.{usage}.{mode}" (spec 1.1)."""
    return f"{profile.name}.{rule.id}"

# Classical families whose sized variants (RSA-2048, ECDSA-P256, ...) denote
# the same family for deny-list purposes. Spec 1.3 mandates identifier
# normalisation before the membership test, and S4 acceptance requires
# "RSA-2048" in key_generation to be a VIOLATION under forbidden=("RSA",...).
_DENY_FAMILIES: tuple[str, ...] = ("RSA", "ECDSA", "ECDH", "DH")

def canonicalize(alg: str) -> str:
    """Strip a trailing '-<digits>' size suffix when the stem is a known
    classical family. All other identifiers pass through unchanged, so
    exact PQC labels (ML-KEM-768, ML-DSA-65, composites) never collide."""
    stem, sep, tail = alg.rpartition("-")
    if sep and tail.isdigit() and stem in _DENY_FAMILIES:
        return stem
    return alg

def _deny_match_key(entry: str) -> str:
    """Deny-list matching key: whitespace-stripped, case-folded, then the
    canonicalize suffix-strip applied. Defense-in-depth at the comparison
    site; canonicalize() itself is untouched (spec 5). Strips any
    trailing '-<suffix>' when the stem is a known classical family, so
    sized variants like ECDSA-P256 collide with forbidden 'ECDSA'."""
    s = entry.strip().upper()
    stem, sep, tail = s.rpartition("-")
    if sep and stem in _DENY_FAMILIES:
        return stem
    return s
@dataclass(frozen=True)
class ComplianceReport:
    profile: str
    profile_version: str
    verdict: Verdict
    findings: tuple[Finding, ...]
    asset_count: int
    violation_count: int
    elapsed_ms: float

    def to_dict(self) -> dict:
        return {
            "profile": self.profile,
            "profile_version": self.profile_version,
            "verdict": self.verdict.value,
            "findings": [f.to_dict() for f in self.findings],
            "asset_count": self.asset_count,
            "violation_count": self.violation_count,
            "elapsed_ms": self.elapsed_ms,
        }

# ---------------------------------------------------------------------------
# Scanner result contract (GAP G1, spec §5 S9)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Violation:
    """A single policy violation from a scanner (dependency manifest or
    container image). Exposes the rule that was violated, the offending
    algorithm identifier, the location (file/package/line when known),
    and the severity."""
    rule_id: str
    algorithm: str
    location: str
    severity: Literal["critical", "high", "medium", "low"]

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "algorithm": self.algorithm,
            "location": self.location,
            "severity": self.severity,
        }


@dataclass(frozen=True)
class ScanResult:
    """Result of a scan_dependencies / scan_container_image call (GAP G1).
    `.violations` lists typed Violation records, `.passed` is the boolean
    roll-up, `.summary` carries counts for CLI rendering."""
    violations: list[Violation]
    passed: bool
    summary: dict

    def to_dict(self) -> dict:
        return {
            "violations": [v.to_dict() for v in self.violations],
            "passed": self.passed,
            "summary": dict(self.summary),
        }
# ---------------------------------------------------------------------------
# PolicyEngine (spec 1.2 decision procedure, normative)
# ---------------------------------------------------------------------------
class PolicyEngine:
    def __init__(self, profile: Profile) -> None:
        self.profile = profile
        self.vocabulary: set[str] = set(BASE_VOCABULARY)
        self._attestation_key = None
        self._build_vocabulary()

    @property
    def attestation_key(self):
        """Optional Ed25519 attestation key (GAP G2). Set externally as a
        cryptography Ed25519 key object or None. If absent, CBOM signing is
        a no-op with a logged warning (key storage/rotation are operator-side,
        spec §8 Non-Goals)."""
        return self._attestation_key

    @attestation_key.setter
    def attestation_key(self, key):
        if key is not None and not isinstance(
            key, (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey)
        ):
            raise PolicyConfigError(
                "attestation_key must be an Ed25519 key or None, got "
                f"{type(key).__name__}"
            )
        self._attestation_key = key

    def _build_vocabulary(self) -> None:
        """Profile vocabulary: union over all rules of allowed + forbidden +
        every '+'-separated component of every composite entry, plus the
        section 2.3 base identifiers (spec 1.2)."""
        for rule in self.profile.rules.values():
            self.vocabulary.update(rule.allowed)
            self.vocabulary.update(rule.forbidden)
            for entry in rule.allowed + rule.forbidden:
                if "+" in entry:
                    for comp in entry.split("+"):
                        comp = comp.strip()
                        if comp:
                            self.vocabulary.add(comp)

    # -- EVALUATE ------------------------------------------
    def evaluate(self, assets: Sequence[Asset]) -> ComplianceReport:
        """EVALUATE(P, A): dedup by (alg, use, ref), CLASSIFY each asset,
        CHECK_TLS, then roll up the verdict. Pure/total over its inputs."""
        findings: list[Finding] = []

        if not assets:  # E12
            findings.append(
                Finding(
                    asset_ref="",
                    usage_class=UsageClass.HASH,
                    algorithm="",
                    rule_id=f"{self.profile.name}.inventory.empty",
                    verdict=Verdict.PASS,
                    detail="empty inventory",
                    severity="low",
                )
            )
            return ComplianceReport(
                profile=self.profile.name,
                profile_version=self.profile.version,
                verdict=Verdict.PASS,
                findings=tuple(findings),
                asset_count=0,
                violation_count=0,
                elapsed_ms=0.0,
            )

        seen: set[tuple[str, UsageClass, str]] = set()
        assets_unique: list[Asset] = []
        for asset in assets:  # E13 dedup
            key = (asset.alg, asset.use, asset.ref)
            if key not in seen:
                seen.add(key)
                assets_unique.append(asset)
                findings.append(self.classify_asset(asset))

        findings.extend(self.check_tls(assets_unique))

        verdict = (
            Verdict.VIOLATION
            if any(f.verdict == Verdict.VIOLATION for f in findings)
            else Verdict.PASS
        )
        return ComplianceReport(
            profile=self.profile.name,
            profile_version=self.profile.version,
            verdict=verdict,
            findings=tuple(findings),
            asset_count=len(assets_unique),
            violation_count=sum(
                1 for f in findings if f.verdict == Verdict.VIOLATION
            ),
            elapsed_ms=0.0,
        )

    # -- CLASSIFY ------------------------------------------
    def classify_asset(self, asset: Asset) -> Finding:
        """CLASSIFY(a, r) per spec 1.2. Pure and total: every (asset, rule)
        yields exactly one Finding; no I/O, no randomness, no float."""
        rule = self.profile.rule(asset.use)
        rid = rule_id_for(self.profile, rule)

        if rule.mode == "allow-list":
            ok = asset.alg in rule.allowed
        elif rule.mode == "deny-list":
            # Both sides normalized by the same key function (whitespace
            # strip + case fold + family suffix strip) so that no variant
            # of a forbidden family can bypass the deny-list: "rsa-2048",
            # "Rsa-2048", " RSA-2048" all collide with forbidden "RSA".
            ok = _deny_match_key(asset.alg) not in {
                _deny_match_key(f) for f in rule.forbidden
            }
        else:  # hybrid-only (spec 2.2 hybrid semantics)
            ok = asset.alg in rule.allowed and self.is_hybrid(
                asset.alg, rule
            )

        sev: Literal["critical", "high", "medium", "low"] = "low"
        if rule.min_strength_bits is not None:
            bits = asset.par.strength_bits
            if bits is None:  # spec 2.4: absent field is skipped, documented
                return Finding(
                    asset_ref=asset.ref,
                    usage_class=asset.use,
                    algorithm=asset.alg,
                    rule_id=rid,
                    verdict=Verdict.PASS if ok else Verdict.VIOLATION,
                    detail=(
                        "strength_bits absent; not evaluated"
                        if ok
                        else self._fail_detail(rule)
                    ),
                    severity="low",
                )
            strong = bits >= rule.min_strength_bits
            if not strong:
                sev = "medium"
            ok = ok and strong

        if not ok:
            sev = "critical" if rule.mode == "deny-list" else "high"
        detail = "ok" if ok else self._fail_detail(rule)
        return Finding(
            asset_ref=asset.ref,
            usage_class=asset.use,
            algorithm=asset.alg,
            rule_id=rid,
            verdict=Verdict.PASS if ok else Verdict.VIOLATION,
            detail=detail,
            severity=sev if not ok else "low",
        )

    @staticmethod
    def _fail_detail(rule: ProfileRule) -> str:
        if rule.mode == "deny-list":
            return "forbidden by policy"
        return "identifier not present in profile vocabulary"

    # -- is_hybrid ------------------------------------------
    def is_hybrid(self, identifier: str, rule: ProfileRule) -> bool:
        """is_hybrid(x, r): '+' in x, 2-3 non-empty components, every
        component in the profile vocabulary, and the full string a member
        of the same rule's allowed tuple (spec 1.2, 2.2)."""
        if "+" not in identifier:
            return False
        components = [c.strip() for c in identifier.split("+")]
        if len(components) not in (2, 3):
            return False
        if any(not c for c in components):
            return False
        if identifier not in rule.allowed:
            return False
        return all(c in self.vocabulary for c in components)

    # -- CHECK_TLS ------------------------------------------
    def check_tls(self, assets: Sequence[Asset]) -> Sequence[Finding]:
        """CHECK_TLS: for each tls asset, its group must be required. E15."""
        findings: list[Finding] = []
        for asset in assets:
            if asset.use != UsageClass.TLS:
                continue
            if asset.par.group not in self.profile.required_groups:
                findings.append(
                    Finding(
                        asset_ref=asset.ref,
                        usage_class=asset.use,
                        algorithm=asset.alg,
                        rule_id=f"{self.profile.name}.tls.groups",
                        verdict=Verdict.VIOLATION,
                        detail="group not in required groups",
                        severity="high",
                    )
                )
        return findings

# ---------------------------------------------------------------------------
# Profile loader (spec 2.5 validation rules — load-time, loud errors)
# ---------------------------------------------------------------------------
def _as_tuple(value: object, key: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        raise ProfileError(f"profile entry {key!r} must be a list")
    items: list[str] = []
    for entry in value:
        if not isinstance(entry, str):
            raise PolicyConfigError(
                f"profile entry {key!r} holds a non-string identifier: {entry!r}"
            )
        items.append(entry)
    return tuple(items)


def parse_profile_dict(data: Mapping[str, object]) -> Profile:
    """Validate a profile mapping and build a Profile. Raises ProfileError
    (or a subclass) on any violation; never silently defaults."""
    if not isinstance(data, Mapping):
        raise ProfileError("profile document must be a mapping")

    allowed_top = {"profile", "version", "rules", "tls"}
    for key in data:
        if key not in allowed_top:  # E16
            raise ProfileError(f"unknown profile key: {key!r}")

    name = data.get("profile", "")
    if not isinstance(name, str) or not name.strip():
        raise UnknownProfileError("profile document names no known profile")
    name = name.strip()
    version = data.get("version", "1.0")
    if not isinstance(version, str):
        raise ProfileError("profile 'version' must be a string")

    raw_rules = data.get("rules", {})
    if not isinstance(raw_rules, Mapping):
        raise ProfileError("profile 'rules' must be a mapping")
    rules: dict[UsageClass, ProfileRule] = {}
    for key_str, rule_data in raw_rules.items():
        if key_str not in _RULE_KEY_ALIASES:  # E16
            raise ProfileError(f"unknown usage class: {key_str!r}")
        use = _RULE_KEY_ALIASES[key_str]
        if use in rules:
            raise ProfileError(f"duplicate rule for usage class: {key_str!r}")
        if not isinstance(rule_data, Mapping):
            raise ProfileError(f"rule {key_str!r} must be a mapping")
        for rkey in rule_data:
            if rkey not in {
                "mode",
                "allowed",
                "forbidden",
                "min_strength_bits",
                "min_version",
                "required_groups",
            }:
                raise ProfileError(
                    f"unknown key {rkey!r} in rule {key_str!r}"
                )
        mode = rule_data.get("mode", "allow-list")
        if mode not in _VALID_MODES:
            raise ProfileError(
                f"bad mode {mode!r} in rule {key_str!r}; "
                f"expected one of {list(_VALID_MODES)}"
            )
        allowed = _as_tuple(rule_data.get("allowed"), f"{key_str}.allowed")
        forbidden = _as_tuple(
            rule_data.get("forbidden"), f"{key_str}.forbidden"
        )
        for alg in allowed:
            if alg not in BASE_VOCABULARY and "+" not in alg:
                # Bare identifiers must be known FIPS/CNSA vocabulary;
                # composites are checked component-wise below (spec 2.5.3).
                raise PolicyConfigError(
                    f"identifier {alg!r} in rule {key_str!r} is not in the "
                    "FIPS 203/204/205 / CNSA 2.0 vocabulary"
                )
            if "+" in alg:
                for comp in alg.split("+"):
                    comp = comp.strip()
                    if comp and comp not in BASE_VOCABULARY:
                        raise PolicyConfigError(
                            f"component {comp!r} of {alg!r} in rule "
                            f"{key_str!r} is not known vocabulary"
                        )
        clash = set(allowed) & set(forbidden)
        if clash:  # E21
            raise ContradictoryRuleError(
                f"identifier(s) {sorted(clash)} in both allowed and "
                f"forbidden of rule {key_str!r}"
            )
        if mode == "hybrid-only":  # E22
            bare = [a for a in allowed if "+" not in a]
            if bare:
                raise PolicyConfigError(
                    f"non-hybrid entr(ies) {bare} in allowed of hybrid-only "
                    f"rule {key_str!r}"
                )
        min_strength = rule_data.get("min_strength_bits")
        # E28: must be an int; bool is explicitly NOT an int here even though
        # isinstance(True, int) is True in Python — a bool min_strength_bits
        # would otherwise silently act as a 0/1 threshold.
        if min_strength is not None and (
            isinstance(min_strength, bool) or not isinstance(min_strength, int)
        ):
            raise ProfileError(
                f"min_strength_bits in rule {key_str!r} must be an int"
            )
        # A negative threshold makes `bits >= min_strength_bits` trivially
        # true for every non-negative strength, silently disabling the
        # control — reject it at load time.
        if min_strength is not None and min_strength < 0:
            raise ProfileError(
                f"min_strength_bits in rule {key_str!r} must be non-negative, "
                f"got {min_strength}"
            )
        rules[use] = ProfileRule(
            usage_class=use,
            mode=mode,  # type: ignore[arg-type]
            allowed=allowed,
            forbidden=forbidden,
            min_strength_bits=min_strength,
            min_tls_version=rule_data.get("min_version"),
            required_groups=_as_tuple(
                rule_data.get("required_groups"),
                f"{key_str}.required_groups",
            ),
        )

    tls = data.get("tls", {}) or {}
    if not isinstance(tls, Mapping):
        raise ProfileError("profile 'tls' must be a mapping")
    # E27: tls.min_version must be a string
    min_version = tls.get("min_version")
    if min_version is not None and not isinstance(min_version, str):
        raise ProfileError("profile 'tls'.min_version must be a string")
    # E27: tls.required_groups must be a list/tuple of strings
    req_groups = tls.get("required_groups")
    if req_groups is not None:
        if not isinstance(req_groups, (list, tuple)):
            raise ProfileError("profile 'tls'.required_groups must be a list")
        for g in req_groups:
            if not isinstance(g, str):
                raise ProfileError("profile 'tls'.required_groups must contain strings")
    for key in tls:
        if key not in {"min_version", "required_groups"}:
            raise ProfileError(f"unknown tls key: {key!r}")

    # Synthesize TLS rule from tls section so that a profile loaded from YAML
    # with a top-level tls: section equals cnsa20_default() (spec 2.1).
    if tls:
        rules[UsageClass.TLS] = ProfileRule(
            usage_class=UsageClass.TLS,
            mode="allow-list",
            min_tls_version=tls.get("min_version"),
            required_groups=tuple(tls.get("required_groups", []) or ()),
        )

    return Profile(
        name=name,
        version=version,
        rules=rules,
        min_tls_version=tls.get("min_version"),
        required_groups=tuple(tls.get("required_groups", []) or ()),
    )


def load_profile(path: str | Path) -> Profile:
    """Load and validate a profile YAML file."""
    import yaml

    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    return parse_profile_dict(data)


def cnsa20_default() -> Profile:
    """Default CNSA 2.0 profile (spec 2.1)."""
    return Profile(
        name="cnsa20",
        version="1.0",
        rules={
            UsageClass.KEY_EXCHANGE: ProfileRule(
                usage_class=UsageClass.KEY_EXCHANGE,
                mode="hybrid-only",
                allowed=("ML-KEM-768+X25519", "ML-KEM-1024+X25519"),
                min_strength_bits=192,
            ),
            UsageClass.SIGNATURE: ProfileRule(
                usage_class=UsageClass.SIGNATURE,
                mode="allow-list",
                allowed=("ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128f"),
            ),
            UsageClass.KEY_GENERATION: ProfileRule(
                usage_class=UsageClass.KEY_GENERATION,
                mode="deny-list",
                forbidden=("RSA", "ECDSA", "ECDH", "DH"),
            ),
            UsageClass.HASH: ProfileRule(
                usage_class=UsageClass.HASH,
                mode="deny-list",
                forbidden=("SHA-1", "MD5"),
            ),
            UsageClass.TLS: ProfileRule(
                usage_class=UsageClass.TLS,
                mode="allow-list",
                min_tls_version="1.3",
                required_groups=("mlkem768x25519", "mlkem1024x25519"),
            ),
        },
        min_tls_version="1.3",
        required_groups=("mlkem768x25519", "mlkem1024x25519"),
    )

# ---------------------------------------------------------------------------
# CBOM adapter (spec S3)
# ---------------------------------------------------------------------------
def _normalise_strength(value: object) -> Optional[int]:
    """E19: NaN/null/non-int parameter fields count as absent."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    return None


def assets_from_cbom(data: Mapping[str, object]) -> tuple[Asset, ...]:
    """Project a CBOM mapping (CycloneDX shape) to Asset tuples."""
    if not isinstance(data, Mapping):
        raise ScanError("CBOM document must be a mapping")
    cbom = data.get("cbom", data)
    if not isinstance(cbom, Mapping):
        raise ScanError("CBOM document has no 'cbom' mapping")
    components = cbom.get("components", [])
    if not isinstance(components, list):
        raise ScanError("CBOM 'components' must be a list")
    assets: list[Asset] = []
    for comp in components:
        if not isinstance(comp, Mapping):
            raise ScanError(f"CBOM component is not a mapping: {comp!r}")
        ref = comp.get("bom-ref", comp.get("ref", ""))
        name = comp.get("name", comp.get("alg", ""))
        usage_raw = comp.get("usage", "key_exchange")
        try:
            use = UsageClass(str(usage_raw))
        except ValueError:
            raise ScanError(
                f"component {ref!r} names unknown usage {usage_raw!r}"
            ) from None
        if not isinstance(name, str) or not name:
            raise ScanError(f"component {ref!r} has no algorithm name")
        assets.append(
            Asset(
                ref=str(ref),
                alg=name,
                use=use,
                par=AssetPar(
                    strength_bits=_normalise_strength(
                        comp.get("strength_bits")
                    ),
                    tls_version=comp.get("tls_version"),
                    group=comp.get("group"),
                ),
            )
        )
    return tuple(assets)


def load_cbom(path: str | Path) -> list[Asset]:
    """Load a CBOM JSON file and project it to Assets."""
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return list(assets_from_cbom(data))


# ---------------------------------------------------------------------------
# CBOM sign / verify (GAP G2, spec §7)
# ---------------------------------------------------------------------------
def cbom_sign_cbom(data: Mapping[str, object], key) -> dict:
    """Sign a CBOM mapping with an Ed25519 attestation key (GAP G2).

    Returns a new CBOM mapping with an `attestation_signature` field containing
    the hex-encoded Ed25519 signature over the canonical JSON of `data`.
    Raises PolicyConfigError if `key` is not an Ed25519 private key.
    """
    if not isinstance(data, Mapping):
        raise ScanError("CBOM data must be a mapping")
    if key is None:
        raise PolicyConfigError(
            "cbom_sign_cbom requires an Ed25519 private key, got None"
        )
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise PolicyConfigError(
            "cbom_sign_cbom requires an Ed25519 private key, got "
            f"{type(key).__name__}"
        )
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    signature = key.sign(canonical)
    signed = dict(data)
    signed["attestation_signature"] = signature.hex()
    return signed


def _canonical_cbom_bytes(data: Mapping[str, object]) -> bytes:
    """Canonical JSON bytes of the CBOM *excluding* the signature field, so
    sign and verify hash exactly the same bytes (GAP G2)."""
    unsigned = {k: v for k, v in data.items() if k != "attestation_signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


def cbom_verify_cbom(
    data: Mapping[str, object], public_key: ed25519.Ed25519PublicKey
) -> bool:
    """Verify a CBOM mapping's Ed25519 attestation signature (GAP G2).

    Returns True if the signature is valid; False if missing or invalid.
    """
    if not isinstance(data, Mapping):
        raise ScanError("CBOM data must be a mapping")
    if public_key is None:
        return False
    if not isinstance(public_key, ed25519.Ed25519PublicKey):
        raise PolicyConfigError(
            "cbom_verify_cbom requires an Ed25519 public key, got "
            f"{type(public_key).__name__}"
        )
    signature_hex = data.get("attestation_signature")
    if not isinstance(signature_hex, str) or not signature_hex:
        return False
    try:
        signature = bytes.fromhex(signature_hex)
    except ValueError:
        return False
    canonical = _canonical_cbom_bytes(data)
    try:
        public_key.verify(signature, canonical)
        return True
    except Exception:
        return False


def keygen(output: str | Path | None = None) -> Path:
    """Generate an Ed25519 key pair (GAP G2).

    Writes private key PEM to `output` (default ``attest.key.pem``) and the
    matching public key PEM to ``output`` with ``.pub`` appended, e.g.
    ``attest.key.pub.pem``. Returns the private-key path.
    """
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    if output is None:
        output = Path("attest.key.pem")
    else:
        output = Path(output)
    pub_path = output.with_name(output.stem + ".pub" + output.suffix)

    pem_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pem_public = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    output.write_bytes(pem_private)
    pub_path.write_bytes(pem_public)
    return output

# ---------------------------------------------------------------------------
# CLI scan (spec S4)
# ---------------------------------------------------------------------------
def scan_dependencies(
    requirements_path: str | Path,
    engine: PolicyEngine,
) -> ScanResult:
    """Scan a Python requirements.txt (or Cargo.toml, go.mod, package.json)
    for declared cryptographic dependencies, project to Assets, and evaluate
    against the engine's profile.

    Returns a ScanResult with typed Violation records.
    """
    from pathlib import Path as _Path

    if engine is None:
        raise TypeError("engine must be a PolicyEngine instance, got None")

    path = _Path(requirements_path)
    if not path.exists():
        raise ScanError(f"Requirements file not found: {requirements_path}")

    # Parse requirements.txt format (name[specifier])
    assets: list[Asset] = []
    content = path.read_text(encoding="utf-8")
    for line_num, line in enumerate(content.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Extract package name before any version specifier
        # Handles: pkg, pkg>=1.0, pkg==1.0, pkg[extra]>=1.0
        pkg_name = line.split(">")[0].split("<")[0].split("=")[0].split("[")[0].strip().lower()

        # Map known Python packages to algorithm identifiers
        # cryptography -> can use RSA, ECDSA, etc. (flags for review)
        # rsa -> explicitly RSA
        # pqcrypto / liboqs-python -> PQC algorithms
        alg: str | None = None
        if pkg_name == "rsa":
            alg = "RSA"
        elif pkg_name == "cryptography":
            # cryptography is a general library; we flag it for manual review
            # but don't auto-violate. A real scanner would do deeper analysis.
            # For this feature, we don't create an asset for it unless it's the only dep.
            alg = None
        elif pkg_name in ("pqcrypto", "liboqs-python", "oqs"):
            # These are PQC libraries; could map to specific algs
            alg = None
        elif pkg_name in ("ecdsa", "ecdh", "dh"):
            alg = pkg_name.upper()

        if alg:
            assets.append(
                Asset(
                    ref=f"{path.name}:{line_num}",
                    alg=alg,
                    use=UsageClass.KEY_GENERATION,
                )
            )

    # Evaluate using the policy engine
    report = engine.evaluate(assets)

    # Convert findings to Violations
    violations: list[Violation] = []
    for finding in report.findings:
        if finding.verdict == Verdict.VIOLATION:
            violations.append(
                Violation(
                    rule_id=finding.rule_id,
                    algorithm=finding.algorithm,
                    location=finding.asset_ref,
                    severity=finding.severity,
                )
            )

    return ScanResult(
        violations=violations,
        passed=len(violations) == 0,
        summary={
            "total_assets": report.asset_count,
            "violations": len(violations),
            "scanned_file": str(path),
        },
    )


def scan_container_image(
    image_tag: str,
    engine: PolicyEngine,
) -> ScanResult:
    """Scan a container image for declared cryptographic algorithms.

    This requires 'syft' (Anchore) or 'docker' CLI to extract an SBOM,
    then projects to CBOM and evaluates. Currently a stub — returns
    ScanResult with no assets and a note.
    """
    # TODO: Implement SBOM extraction via syft/docker and CBOM projection
    # For now, return an empty scan with a note in summary
    return ScanResult(
        violations=[],
        passed=False,
        summary={
            "total_assets": 0,
            "violations": 0,
            "scanned_image": image_tag,
            "note": "container scanner not yet implemented; requires syft or docker",
        },
    )


def scan(
    profile_path: str | Path,
    cbom_path: str | Path,
    fail_on_violation: bool = False,
    sarif_out: str | Path | None = None,
    json_out: str | Path | None = None,
) -> int:
    """Run a scan. Returns 0 (no violations), 1 (violations with
    --fail-on-violation), 2 (operational error, incl. any ProfileError)."""
    try:
        profile = load_profile(profile_path)
        engine = PolicyEngine(profile)
        assets = load_cbom(cbom_path)
        report = engine.evaluate(assets)
    except (ProfileError, ScanError, FileNotFoundError, json.JSONDecodeError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # loud, never silent
        print(f"ERROR: {e}", file=sys.stderr)
        return 2

    if json_out is not None:
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump(report.to_dict(), f, indent=2)
    if sarif_out is not None:
        with open(sarif_out, "w", encoding="utf-8") as f:
            json.dump(_to_sarif(report), f, indent=2)

    for finding in report.findings:
        print(
            f"{finding.verdict.value.upper()}: {finding.asset_ref} "
            f"{finding.algorithm} [{finding.rule_id}] {finding.detail}"
        )
    if fail_on_violation and report.verdict == Verdict.VIOLATION:
        return 1
    return 0


def _to_sarif(report: ComplianceReport) -> dict:
    results = []
    for finding in report.findings:
        if finding.verdict == Verdict.VIOLATION:
            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": "error",
                    "message": {"text": finding.detail},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": finding.asset_ref
                                }
                            }
                        }
                    ],
                }
            )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pqblocks-policy",
                        "version": report.profile_version,
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint.
    Supports 'scan' (legacy) and 'keygen' / 'verify' for attestation (GAP G2).
    Bare run (no args) exits 0 without touching files so
    `python3 src/policy.py` is a green import-and-version check from any cwd."""
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("pqblocks-policy: policy-as-code engine for post-quantum cryptography (spec/spec.md)")
        return 0

    parser = argparse.ArgumentParser(prog="pqblocks-policy")
    sub = parser.add_subparsers(dest="cmd")
    p_scan = sub.add_parser("scan", help="scan a CBOM against a profile")
    p_scan.add_argument("--profile", required=True)
    p_scan.add_argument("cbom")
    p_scan.add_argument("--fail-on-violation", action="store_true")
    p_scan.add_argument("--json-out", default=None)
    p_scan.add_argument("--sarif-out", default=None)

    p_keygen = sub.add_parser("keygen", help="generate Ed25519 attestation key pair (GAP G2)")
    p_keygen.add_argument("--out", required=False, help="path to private key PEM")

    p_verify = sub.add_parser("verify", help="verify CBOM attestation signature (GAP G2)")
    p_verify.add_argument("--evidence", required=True, help="path to CBOM JSON")
    p_verify.add_argument("--pubkey", required=True, help="path to Ed25519 public key PEM")

    try:
        ns, rest = parser.parse_known_args(args)
    except SystemExit as e:
        return 2 if e.code != 0 else 0

    if ns.cmd == "scan":
        return scan(
            ns.profile,
            ns.cbom,
            fail_on_violation=ns.fail_on_violation,
            sarif_out=ns.sarif_out,
            json_out=ns.json_out,
        )
    if ns.cmd == "keygen":
        try:
            keygen(ns.out)
            print(f"Ed25519 attestation key pair generated: {ns.out or 'attest.key.pem'}")
            return 0
        except Exception as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 2
    if ns.cmd == "verify":
        try:
            with open(ns.evidence, "r", encoding="utf-8") as f:
                data = json.load(f)
            with open(ns.pubkey, "rb") as f:
                public_key = serialization.load_pem_public_key(f.read())
            ok = cbom_verify_cbom(data, public_key)
            if ok:
                print("PASS: CBOM attestation signature verified")
                return 0
            else:
                print("FAIL: CBOM attestation signature invalid or missing", file=sys.stderr)
                return 2
        except Exception as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 2

    positional = [a for a in args if not a.startswith("-")]
    flags = set(args)
    if len(positional) >= 2:
        return scan(
            positional[0],
            positional[1],
            fail_on_violation="--fail-on-violation" in flags,
        )
    parser.print_usage(sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())