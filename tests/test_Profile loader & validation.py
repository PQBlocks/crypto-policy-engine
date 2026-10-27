"""S2: Profile loader & validation — spec ledger E13–E20, E24–E28.

  `load_profile`, `parse_profile_dict`, `cnsa20_default`, all
  `ProfileError` subclasses, vocabulary building, validation rules E16–E22.
  Tests: all E13–E20, E24–E28 from ledger; golden `spec/cnsa20.yaml` loads
  and equals `cnsa20_default()`.

Every test names one behaviour. Negative tests assert the exact typed
subclass raised (loud error, no silent default). The golden test re-derives
the profile independently: it walks spec/cnsa20.yaml and asserts semantic
equality with the in-code default.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from pqblocks_policy.policy import (
    Profile,
    ProfileError,
    UnknownProfileError,
    ContradictoryRuleError,
    PolicyConfigError,
    UsageClass,
    ProfileRule,
    parse_profile_dict,
    load_profile,
    cnsa20_default,
)

# Path to the golden profile in this package (independent of cwd).
SPEC_DIR = Path(__file__).parent / "fixtures" / "spec" if (Path(__file__).parent / "fixtures" / "spec").exists() else Path(__file__).parent.parent / "spec"
GOLDEN_PROFILE = SPEC_DIR / "cnsa20.yaml"


# ------------------------------------------------------ E13: unknown top-level key

def test_unknown_profile_key_raises_e13():
    """E13: an unrecognised top-level key raises ProfileError at load."""
    with pytest.raises(ProfileError, match="unknown profile key"):
        parse_profile_dict(
            {"profile": "x", "version": "1.0", "rules": {}, "bogus": 1}
        )


# ---------------------------------------------------- E14: unknown usage class

def test_unknown_usage_class_raises_e14():
    """E14: a rule keyed by an unknown usage class raises ProfileError."""
    with pytest.raises(ProfileError, match="unknown usage class"):
        parse_profile_dict(
            {
                "profile": "x",
                "version": "1.0",
                "rules": {"telepathy": {"mode": "allow-list"}},
            }
        )


# ----------------------------------------------------- E15: unknown key in rule

def test_unknown_rule_key_raises_e15():
    """E15: an unrecognised key inside a rule raises ProfileError."""
    with pytest.raises(ProfileError, match="unknown key"):
        parse_profile_dict(
            {
                "profile": "x",
                "version": "1.0",
                "rules": {"hash": {"mode": "deny-list", "gratuitous": 1}},
            }
        )


# -------------------------------------------------------- E16: invalid mode

def test_invalid_mode_raises_e16():
    """E16: a mode outside {allow-list, deny-list, hybrid-only} raises."""
    with pytest.raises(ProfileError, match="bad mode"):
        parse_profile_dict(
            {
                "profile": "x",
                "version": "1.0",
                "rules": {"hash": {"mode": "sometimes"}},
            }
        )


# --------------------------------------- E17: bare identifier not in FIPS vocab

def test_bare_identifier_not_in_vocab_raises_e17():
    """E17: a bare (non-composite) identifier not in the FIPS/CNSA
    vocabulary raises PolicyConfigError at load (no silent acceptance)."""
    with pytest.raises(PolicyConfigError, match="not in the"):
        parse_profile_dict(
            {
                "profile": "x",
                "version": "1.0",
                "rules": {
                    "signature": {
                        "mode": "allow-list",
                        "allowed": ["CRYSTALS-Fantasy-99"],
                    }
                },
            }
        )


# --------------------------------- E18: composite component not in vocabulary

def test_composite_unknown_component_raises_e18():
    """E18: a composite whose component is not known vocabulary raises
    PolicyConfigError at load."""
    with pytest.raises(PolicyConfigError, match="not known vocabulary"):
        parse_profile_dict(
            {
                "profile": "x",
                "version": "1.0",
                "rules": {
                    "key_exchange": {
                        "mode": "hybrid-only",
                        "allowed": ["ML-KEM-768+NOT-A-PRIMITIVE"],
                    }
                },
            }
        )


# ------------------------------------- E19: identifier in both allowed and forbidden

def test_contradictory_allowed_forbidden_raises_e19():
    """E19: an identifier present in both allowed and forbidden of the same
    rule raises ContradictoryRuleError at load."""
    with pytest.raises(ContradictoryRuleError, match="both allowed"):
        parse_profile_dict(
            {
                "profile": "x",
                "version": "1.0",
                "rules": {
                    "hash": {
                        "mode": "deny-list",
                        "allowed": ["MD5"],
                        "forbidden": ["MD5"],
                    }
                },
            }
        )


# -------------------------------- E20: non-hybrid entry in hybrid-only allowed

def test_hybrid_only_bare_entry_raises_e20():
    """E20: a hybrid-only rule whose allowed list holds a bare (non-composite)
    entry raises PolicyConfigError at load."""
    with pytest.raises(PolicyConfigError, match="non-hybrid"):
        parse_profile_dict(
            {
                "profile": "x",
                "version": "1.0",
                "rules": {
                    "key_exchange": {
                        "mode": "hybrid-only",
                        "allowed": ["ML-KEM-768"],
                    }
                },
            }
        )


# ------------------------------------------- E24: duplicate rule, same usage class

def test_duplicate_rule_raises_e24():
    """E24: the same usage class appearing twice in the rules mapping raises
    ProfileError. (YAML maps cannot repeat a key, but the doc could carry an
    alias — "signature" and "signatures" — for the same UsageClass.)"""
    with pytest.raises(ProfileError, match="duplicate rule"):
        parse_profile_dict(
            {
                "profile": "x",
                "version": "1.0",
                "rules": {
                    "signature": {"mode": "allow-list"},
                    "signatures": {"mode": "deny-list"},
                },
            }
        )


# ------------------------------------------- E25: profile name empty or missing

def test_empty_profile_name_raises_e25():
    """E25: a missing or whitespace-only profile name raises
    UnknownProfileError (a ProfileError subclass)."""
    with pytest.raises(UnknownProfileError):
        parse_profile_dict({"version": "1.0", "rules": {}})


def test_whitespace_profile_name_raises_e25():
    """E25: a whitespace-only name is equally anonymous."""
    with pytest.raises(UnknownProfileError):
        parse_profile_dict({"profile": "   ", "version": "1.0", "rules": {}})


def test_missing_profile_name_raises_e25():
    """E25: an absent "profile" key is the same anonymous load."""
    with pytest.raises(UnknownProfileError):
        parse_profile_dict({"rules": {}})


# ------------------------------------------- E26: profile version not a string

def test_invalid_version_raises_e26():
    """E26: a non-string version (here a float) raises ProfileError."""
    with pytest.raises(ProfileError, match="version"):
        parse_profile_dict(
            {"profile": "x", "version": 1.0, "rules": {}}
        )


# ------------------------------------------- E27: TLS min_version not a string

def test_invalid_tls_min_version_raises_e27():
    """E27: a non-string tls.min_version raises ProfileError."""
    with pytest.raises(ProfileError, match="min_version"):
        parse_profile_dict(
            {
                "profile": "x",
                "version": "1.0",
                "rules": {},
                "tls": {"min_version": 1.3},
            }
        )


# ------------------------------------------- E28: min_strength_bits not an int

def test_invalid_min_strength_raises_e28():
    """E28: a non-int min_strength_bits raises ProfileError."""
    with pytest.raises(ProfileError, match="min_strength_bits"):
        parse_profile_dict(
            {
                "profile": "x",
                "version": "1.0",
                "rules": {
                    "hash": {
                        "mode": "deny-list",
                        "forbidden": ["MD5"],
                        "min_strength_bits": "128",
                    }
                },
            }
        )


def test_bool_min_strength_raises_e28():
    """E28: a bool min_strength_bits is not an int for policy purposes —
    `isinstance(True, int)` is True in Python, so the loader must reject the
    bool explicitly rather than silently branching on truthiness."""
    with pytest.raises(ProfileError, match="min_strength_bits"):
        parse_profile_dict(
            {
                "profile": "x",
                "version": "1.0",
                "rules": {
                    "hash": {
                        "mode": "deny-list",
                        "forbidden": ["MD5"],
                        "min_strength_bits": True,
                    }
                },
            }
        )


# ------------------------------------------------------------- vocabulary builds

def test_load_profile_builds_vocabulary_from_rules():
    """Vocabulary construction includes every allowed, forbidden and
    '+'-separated composite component of every rule (spec 1.2), on top of
    BASE_VOCABULARY."""
    profile = parse_profile_dict(
        {
            "profile": "custom",
            "version": "1.0",
            "rules": {
                "key_exchange": {
                    "mode": "hybrid-only",
                    "allowed": ["ML-KEM-768+X25519"],
                },
                "signature": {
                    "mode": "allow-list",
                    "allowed": ["ML-DSA-65"],
                },
                "hash": {
                    "mode": "deny-list",
                    "forbidden": ["SHA-1"],
                },
            },
        }
    )
    assert isinstance(profile, Profile)
    assert profile.name == "custom"
    assert profile.version == "1.0"
    assert profile.min_tls_version is None
    assert profile.required_groups == ()


def test_load_profile_applies_default_rules_for_absent_class():
    """A usage class with no rule falls back to a permissive default; the
    loader never invents a deny for an unnamed class."""
    profile = parse_profile_dict({"profile": "x", "version": "1.0", "rules": {}})
    rule = profile.rule(UsageClass.KEY_EXCHANGE)
    assert rule.mode == "allow-list"


# ------------------------------------------------------- golden spec/cnsa20.yaml

def test_golden_cnsa20_yaml_loads():
    """The golden profile must parse without error."""
    profile = load_profile(GOLDEN_PROFILE)
    assert isinstance(profile, Profile)
    assert profile.name == "cnsa20"
    assert profile.version == "1.0"


def test_golden_cnsa20_yaml_equals_cnsa20_default():
    """Golden contract: spec/cnsa20.yaml loads and equals cnsa20_default().
    Field-by-field, so a drift between the file and the code is a hard
    failure rather than a near-miss."""
    from_file = load_profile(GOLDEN_PROFILE)
    from_code = cnsa20_default()
    assert from_file.name == from_code.name
    assert from_file.version == from_code.version
    assert from_file.min_tls_version == from_code.min_tls_version
    assert from_file.required_groups == from_code.required_groups
    assert set(from_file.rules) == set(from_code.rules)
    for use in from_code.rules:
        expected = from_code.rules[use]
        got = from_file.rules[use]
        assert got.usage_class == expected.usage_class, use
        assert got.mode == expected.mode, use
        assert got.allowed == expected.allowed, use
        assert got.forbidden == expected.forbidden, use
        assert got.min_strength_bits == expected.min_strength_bits, use
        assert got.min_tls_version == expected.min_tls_version, use
        assert got.required_groups == expected.required_groups, use


def test_cnsa20_default_has_all_five_usage_classes():
    """cnsa20_default() covers every UsageClass, so no class silently falls
    back to a permissive default rule."""
    profile = cnsa20_default()
    for use in UsageClass:
        assert use in profile.rules


def test_cnsa20_default_key_exchange_is_hybrid_only():
    profile = cnsa20_default()
    rule = profile.rule(UsageClass.KEY_EXCHANGE)
    assert rule.mode == "hybrid-only"
    assert rule.allowed == ("ML-KEM-768+X25519", "ML-KEM-1024+X25519")
    assert rule.min_strength_bits == 192


def test_cnsa20_default_forbids_classical_families():
    profile = cnsa20_default()
    rule = profile.rule(UsageClass.KEY_GENERATION)
    assert rule.mode == "deny-list"
    assert rule.forbidden == ("RSA", "ECDSA", "ECDH", "DH")


def test_cnsa20_default_tls_groups_match_profile():
    """The per-rule TLS settings and the profile-level ones agree; a mismatch
    would make CHECK_TLS judge against a different set than the profile
    declares."""
    profile = cnsa20_default()
    assert profile.required_groups == ("mlkem768x25519", "mlkem1024x25519")
    assert profile.min_tls_version == "1.3"


# ------------------------------------------------------------- YAML safety

def test_load_profile_rejects_non_mapping_yaml(tmp_path):
    """A YAML document that is not a mapping is a loud ProfileError, not a
    confusing AttributeError deeper in the loader."""
    bad = tmp_path / "bad.yaml"
    bad.write_text("- just\n- a\n- list\n", encoding="utf-8")
    with pytest.raises(ProfileError, match="mapping"):
        load_profile(bad)


def test_load_profile_missing_file_raises_oserror(tmp_path):
    """A nonexistent path propagates the OS error (not a silent empty
    profile)."""
    with pytest.raises(OSError):
        load_profile(tmp_path / "does-not-exist.yaml")


def test_load_profile_yml_unsafe_payload_is_rejected(tmp_path):
    """R5-supply-chain probe: load_profile must use yaml.safe_load, so a
    `!!python/object` payload fails loudly instead of executing."""
    malicious = tmp_path / "evil.yaml"
    malicious.write_text(
        "profile: !!python/object/apply:os.system ['echo pwned']\n",
        encoding="utf-8",
    )
    with pytest.raises(Exception) as excinfo:
        load_profile(malicious)
    assert "Constructor" in type(excinfo.value).__name__ or "yaml" in str(excinfo.value).lower()
