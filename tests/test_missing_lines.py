"""Tests to cover uncovered lines in policy.py and reach >=90% coverage.

Expectations are derived from spec/spec.md:
- SARIF 2.1.0: results live at runs[0].results (product `_to_sarif`).
- §1.2 CLASSIFY: insufficient strength under allow-list -> severity "high"
  (the `medium` assignment is overwritten by the `not ok` branch).
- §1.2 profile vocabulary: includes every '+'-separated component of every
  composite entry, so a component of an allowed entry is never "unknown".
- `canonicalize` strips a trailing '-<digits>' suffix only (pure digits).
"""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from pqblocks_policy.policy import (
    Asset,
    AssetPar,
    PolicyEngine,
    Profile,
    ProfileRule,
    UsageClass,
    Verdict,
    Finding,
    ComplianceReport,
    cnsa20_default,
    _normalise_strength,
    _as_tuple,
    parse_profile_dict,
    canonicalize,
    _to_sarif,
    scan,
    assets_from_cbom,
    ScanError,
    ProfileError,
    UnknownProfileError,
    ContradictoryRuleError,
    PolicyConfigError,
)


# ------------------------------------------------------- _normalise_strength --

def test_normalise_strength_none_is_absent():
    assert _normalise_strength(None) is None


def test_normalise_strength_bool_is_absent():
    assert _normalise_strength(True) is None
    assert _normalise_strength(False) is None


def test_normalise_strength_int_kept():
    assert _normalise_strength(192) == 192


def test_normalise_strength_float_is_absent():
    assert _normalise_strength(1.5) is None


def test_normalise_strength_str_is_absent():
    assert _normalise_strength("192") is None


# ------------------------------------------------------------------ _as_tuple --

def test_as_tuple_none_is_empty():
    assert _as_tuple(None, "k") == ()


def test_as_tuple_list_of_strings():
    assert _as_tuple(["a", "b"], "k") == ("a", "b")


def test_as_tuple_non_string_entry_raises():
    try:
        _as_tuple([1, 2], "k")
    except PolicyConfigError as exc:
        assert "non-string identifier" in str(exc)
    else:
        raise AssertionError("expected PolicyConfigError")


def test_as_tuple_non_list_raises():
    try:
        _as_tuple("not-a-list", "k")
    except ProfileError as exc:
        assert "must be a list" in str(exc)
    else:
        raise AssertionError("expected ProfileError")


# --------------------------------------------------------------- canonicalize --

def test_canonicalize_rsa_size_stripped():
    assert canonicalize("RSA-2048") == "RSA"


def test_canonicalize_ecdsa_digits_suffix_stripped():
    assert canonicalize("ECDSA-2048") == "ECDSA"


def test_canonicalize_non_digit_suffix_passthrough():
    # "P256" is not all digits: no strip (product contract, spec 1.3).
    assert canonicalize("ECDSA-P256") == "ECDSA-P256"


def test_canonicalize_pqc_passthrough():
    assert canonicalize("ML-KEM-768") == "ML-KEM-768"
    assert canonicalize("ML-KEM-768+X25519") == "ML-KEM-768+X25519"


# ---------------------------------------------- CLASSIFY strength branch ------

def _strength_profile() -> Profile:
    return Profile(
        name="t", version="1.0",
        rules={UsageClass.KEY_EXCHANGE: ProfileRule(
            usage_class=UsageClass.KEY_EXCHANGE, mode="allow-list",
            allowed=("ML-KEM-768+X25519",), min_strength_bits=192)},
    )


def test_classify_strength_absent_member_passes_low():
    """Spec 2.4: absent strength_bits is skipped with a low finding."""
    engine = PolicyEngine(_strength_profile())
    f = engine.classify_asset(
        Asset("k1", "ML-KEM-768+X25519", UsageClass.KEY_EXCHANGE))
    assert f.verdict == Verdict.PASS
    assert f.detail == "strength_bits absent; not evaluated"
    assert f.severity == "low"


def test_classify_strength_absent_bad_identifier_violates():
    engine = PolicyEngine(_strength_profile())
    f = engine.classify_asset(
        Asset("k1", "UNKNOWN-ALG", UsageClass.KEY_EXCHANGE))
    assert f.verdict == Verdict.VIOLATION
    assert f.detail == "identifier not present in profile vocabulary"


def test_classify_strength_insufficient_allow_list_is_high():
    """Spec 1.2: not ok under allow-list -> severity 'high' (overwrite)."""
    engine = PolicyEngine(_strength_profile())
    f = engine.classify_asset(
        Asset("k1", "ML-KEM-768+X25519", UsageClass.KEY_EXCHANGE,
              par=AssetPar(strength_bits=128)))
    assert f.verdict == Verdict.VIOLATION
    assert f.severity == "high"


def test_classify_strength_sufficient_passes():
    engine = PolicyEngine(_strength_profile())
    f = engine.classify_asset(
        Asset("k1", "ML-KEM-768+X25519", UsageClass.KEY_EXCHANGE,
              par=AssetPar(strength_bits=192)))
    assert f.verdict == Verdict.PASS
    assert f.severity == "low"


def test_classify_strength_insufficient_deny_list_is_critical():
    profile = Profile(
        name="t", version="1.0",
        rules={UsageClass.HASH: ProfileRule(
            usage_class=UsageClass.HASH, mode="deny-list",
            forbidden=("MD5",), min_strength_bits=128)},
    )
    engine = PolicyEngine(profile)
    f = engine.classify_asset(
        Asset("h1", "MD5", UsageClass.HASH,
              par=AssetPar(strength_bits=64)))
    assert f.verdict == Verdict.VIOLATION
    assert f.severity == "critical"
    assert f.detail == "forbidden by policy"


# --------------------------------------------------------------- is_hybrid ----

def test_is_hybrid_component_not_in_vocabulary():
    """Spec 1.2: every component must be in the profile vocabulary. A rule
    the engine never registered contributes nothing to the vocabulary, so a
    component outside it fails the check even when the full string is in the
    rule's allowed tuple."""
    engine = PolicyEngine(cnsa20_default())
    unregistered = ProfileRule(
        usage_class=UsageClass.KEY_EXCHANGE, mode="hybrid-only",
        allowed=("ML-KEM-768+NOT-INVOCAB",))
    assert engine.is_hybrid("ML-KEM-768+NOT-INVOCAB", unregistered) is False


def test_is_hybrid_full_string_not_in_rule_allowed():
    engine = PolicyEngine(cnsa20_default())
    rule = cnsa20_default().rules[UsageClass.KEY_EXCHANGE]
    # Well-known composite, but not a member of THIS rule's allowed tuple.
    assert engine.is_hybrid("ML-KEM-1024+X25519", rule) is True  # member
    stranger = ProfileRule(
        usage_class=UsageClass.KEY_EXCHANGE, mode="hybrid-only",
        allowed=())  # empty allowed: membership fails
    assert engine.is_hybrid("ML-KEM-768+X25519", stranger) is False


def test_is_hybrid_no_plus_is_false():
    engine = PolicyEngine(cnsa20_default())
    rule = cnsa20_default().rules[UsageClass.KEY_EXCHANGE]
    assert engine.is_hybrid("ML-KEM-768", rule) is False


def test_is_hybrid_one_component_false():
    engine = PolicyEngine(cnsa20_default())
    rule = ProfileRule(usage_class=UsageClass.KEY_EXCHANGE,
                       mode="hybrid-only", allowed=("ML-KEM-768",))
    assert engine.is_hybrid("ML-KEM-768", rule) is False


# --------------------------------------------------------------- hybrid-only --

def _hybrid_profile() -> Profile:
    return Profile(
        name="t", version="1.0",
        rules={UsageClass.KEY_EXCHANGE: ProfileRule(
            usage_class=UsageClass.KEY_EXCHANGE, mode="hybrid-only",
            allowed=("ML-KEM-768+X25519",))},
    )


def test_hybrid_only_bare_rejected():
    engine = PolicyEngine(_hybrid_profile())
    f = engine.classify_asset(
        Asset("k1", "ML-KEM-768", UsageClass.KEY_EXCHANGE))
    assert f.verdict == Verdict.VIOLATION


def test_hybrid_only_member_passes():
    engine = PolicyEngine(_hybrid_profile())
    f = engine.classify_asset(
        Asset("k1", "ML-KEM-768+X25519", UsageClass.KEY_EXCHANGE))
    assert f.verdict == Verdict.PASS


def test_hybrid_only_three_component_member_passes():
    profile = Profile(
        name="t", version="1.0",
        rules={UsageClass.KEY_EXCHANGE: ProfileRule(
            usage_class=UsageClass.KEY_EXCHANGE, mode="hybrid-only",
            allowed=("ML-KEM-768+X25519+EXTRA",))},
    )
    engine = PolicyEngine(profile)
    f = engine.classify_asset(
        Asset("k1", "ML-KEM-768+X25519+EXTRA", UsageClass.KEY_EXCHANGE))
    assert f.verdict == Verdict.PASS


def test_hybrid_only_four_components_rejected():
    profile = Profile(
        name="t", version="1.0",
        rules={UsageClass.KEY_EXCHANGE: ProfileRule(
            usage_class=UsageClass.KEY_EXCHANGE, mode="hybrid-only",
            allowed=("ML-KEM-768+X25519+A+B",))},
    )
    engine = PolicyEngine(profile)
    f = engine.classify_asset(
        Asset("k1", "ML-KEM-768+X25519+A+B", UsageClass.KEY_EXCHANGE))
    assert f.verdict == Verdict.VIOLATION


def test_hybrid_empty_component_rejected():
    profile = Profile(
        name="t", version="1.0",
        rules={UsageClass.KEY_EXCHANGE: ProfileRule(
            usage_class=UsageClass.KEY_EXCHANGE, mode="hybrid-only",
            allowed=("ML-KEM-768++X25519",))},
    )
    engine = PolicyEngine(profile)
    f = engine.classify_asset(
        Asset("k1", "ML-KEM-768++X25519", UsageClass.KEY_EXCHANGE))
    assert f.verdict == Verdict.VIOLATION


# ---------------------------------------------------------------- check_tls --

def _tls_profile() -> Profile:
    return Profile(
        name="t", version="1.0",
        rules={UsageClass.TLS: ProfileRule(
            usage_class=UsageClass.TLS, mode="allow-list",
            allowed=("TLS13",), required_groups=("mlkem768x25519",))},
        required_groups=("mlkem768x25519",),
    )


def test_check_tls_group_not_required_violates():
    engine = PolicyEngine(_tls_profile())
    findings = engine.check_tls(
        [Asset("t1", "TLS13", UsageClass.TLS, par=AssetPar(group="rsa2048"))])
    assert len(findings) == 1
    assert findings[0].verdict == Verdict.VIOLATION
    assert findings[0].rule_id == "t.tls.groups"
    assert findings[0].detail == "group not in required groups"


def test_check_tls_required_group_passes():
    engine = PolicyEngine(_tls_profile())
    findings = engine.check_tls(
        [Asset("t1", "TLS13", UsageClass.TLS,
               par=AssetPar(group="mlkem768x25519"))])
    assert findings == []


def test_check_tls_non_tls_assets_ignored():
    engine = PolicyEngine(cnsa20_default())
    findings = engine.check_tls(
        [Asset("k1", "ML-KEM-768+X25519", UsageClass.KEY_EXCHANGE)])
    assert findings == []


def test_evaluate_rolls_up_tls_violation():
    engine = PolicyEngine(_tls_profile())
    report = engine.evaluate(
        [Asset("t1", "TLS13", UsageClass.TLS, par=AssetPar(group="rsa2048"))])
    assert report.verdict == Verdict.VIOLATION
    assert report.violation_count == 1
    assert report.asset_count == 1


# --------------------------------------------------------------- loader rules --

def test_loader_unknown_top_level_key_raises():
    try:
        parse_profile_dict(
            {"profile": "x", "version": "1.0", "rules": {}, "bogus": 1})
    except ProfileError as exc:
        assert "unknown profile key" in str(exc)
    else:
        raise AssertionError("expected ProfileError")


def test_loader_empty_profile_name_raises():
    try:
        parse_profile_dict({"profile": "", "version": "1.0", "rules": {}})
    except UnknownProfileError:
        pass
    else:
        raise AssertionError("expected UnknownProfileError")


def test_loader_whitespace_profile_name_raises():
    try:
        parse_profile_dict({"profile": "   ", "version": "1.0", "rules": {}})
    except UnknownProfileError:
        pass
    else:
        raise AssertionError("expected UnknownProfileError")


def test_loader_profile_name_is_stripped():
    profile = parse_profile_dict(
        {"profile": "  x  ", "version": "1.0", "rules": {}})
    assert profile.name == "x"


def test_loader_non_string_version_raises():
    try:
        parse_profile_dict({"profile": "x", "version": 1.0, "rules": {}})
    except ProfileError:
        pass
    else:
        raise AssertionError("expected ProfileError")


def test_loader_unknown_usage_class_raises():
    try:
        parse_profile_dict(
            {"profile": "x", "version": "1.0",
             "rules": {"telepathy": {"mode": "allow-list"}}})
    except ProfileError as exc:
        assert "unknown usage class" in str(exc)
    else:
        raise AssertionError("expected ProfileError")


def test_loader_rule_not_mapping_raises():
    try:
        parse_profile_dict(
            {"profile": "x", "version": "1.0", "rules": {"hash": [1, 2]}})
    except ProfileError as exc:
        assert "must be a mapping" in str(exc)
    else:
        raise AssertionError("expected ProfileError")


def test_loader_unknown_rule_key_raises():
    try:
        parse_profile_dict(
            {"profile": "x", "version": "1.0",
             "rules": {"hash": {"mode": "deny-list", "bogus": 1}}})
    except ProfileError as exc:
        assert "unknown key" in str(exc)
    else:
        raise AssertionError("expected ProfileError")


def test_loader_bad_mode_raises():
    try:
        parse_profile_dict(
            {"profile": "x", "version": "1.0",
             "rules": {"hash": {"mode": "sometimes"}}})
    except ProfileError as exc:
        assert "bad mode" in str(exc)
    else:
        raise AssertionError("expected ProfileError")


def test_loader_contradictory_rule_raises():
    try:
        parse_profile_dict(
            {"profile": "x", "version": "1.0",
             "rules": {"key_generation": {
                 "mode": "deny-list",
                 "allowed": ["RSA"], "forbidden": ["RSA"]}}})
    except ContradictoryRuleError:
        pass
    else:
        raise AssertionError("expected ContradictoryRuleError")


def test_loader_non_hybrid_under_hybrid_only_raises():
    try:
        parse_profile_dict(
            {"profile": "x", "version": "1.0",
             "rules": {"key_generation": {
                 "mode": "hybrid-only", "allowed": ["RSA"]}}})
    except PolicyConfigError as exc:
        assert "non-hybrid" in str(exc)
    else:
        raise AssertionError("expected PolicyConfigError")


def test_loader_unknown_bare_identifier_raises():
    try:
        parse_profile_dict(
            {"profile": "x", "version": "1.0",
             "rules": {"signature": {
                 "mode": "allow-list",
                 "allowed": ["CRYSTALS-Fantasy-99"]}}})
    except PolicyConfigError:
        pass
    else:
        raise AssertionError("expected PolicyConfigError")


def test_loader_unknown_composite_component_raises():
    try:
        parse_profile_dict(
            {"profile": "x", "version": "1.0",
             "rules": {"key_exchange": {
                 "mode": "allow-list",
                 "allowed": ["ML-KEM-768+JUNK"]}}})
    except PolicyConfigError as exc:
        assert "component" in str(exc)
    else:
        raise AssertionError("expected PolicyConfigError")


def test_loader_composite_with_empty_component_raises():
    # "ML-KEM-768++X25519": the empty component is skipped by the loader's
    # component check (`if comp`), so this loads; the ENGINE's is_hybrid is
    # what rejects it at evaluation time (E20).
    profile = parse_profile_dict(
        {"profile": "x", "version": "1.0",
         "rules": {"key_exchange": {
             "mode": "hybrid-only",
             "allowed": ["ML-KEM-768++X25519"]}}})
    engine = PolicyEngine(profile)
    f = engine.classify_asset(
        Asset("k1", "ML-KEM-768++X25519", UsageClass.KEY_EXCHANGE))
    assert f.verdict == Verdict.VIOLATION


def test_loader_alias_signatures_maps_to_signature():
    profile = parse_profile_dict(
        {"profile": "x", "version": "1.0",
         "rules": {"signatures": {
             "mode": "allow-list", "allowed": ["ML-DSA-65"]}}})
    assert UsageClass.SIGNATURE in profile.rules


def test_loader_non_string_entry_raises():
    try:
        parse_profile_dict(
            {"profile": "x", "version": "1.0",
             "rules": {"signature": {
                 "mode": "allow-list", "allowed": [123]}}})
    except PolicyConfigError:
        pass
    else:
        raise AssertionError("expected PolicyConfigError")


def test_loader_non_int_min_strength_bits_raises():
    try:
        parse_profile_dict(
            {"profile": "x", "version": "1.0",
             "rules": {"key_generation": {
                 "mode": "deny-list", "forbidden": ["RSA"],
                 "min_strength_bits": "high"}}})
    except ProfileError as exc:
        assert "min_strength_bits" in str(exc)
    else:
        raise AssertionError("expected ProfileError")


def test_loader_unknown_tls_key_raises():
    try:
        parse_profile_dict(
            {"profile": "x", "version": "1.0", "rules": {},
             "tls": {"bogus": 1}})
    except ProfileError as exc:
        assert "unknown tls key" in str(exc)
    else:
        raise AssertionError("expected ProfileError")


def test_loader_non_mapping_tls_raises():
    try:
        parse_profile_dict(
            {"profile": "x", "version": "1.0", "rules": {},
             "tls": ["not", "a", "mapping"]})
    except ProfileError:
        pass
    else:
        raise AssertionError("expected ProfileError")


def test_loader_rules_not_mapping_raises():
    try:
        parse_profile_dict({"profile": "x", "version": "1.0", "rules": []})
    except ProfileError:
        pass
    else:
        raise AssertionError("expected ProfileError")


def test_loader_non_mapping_document_raises():
    try:
        parse_profile_dict(["not", "a", "mapping"])  # type: ignore[arg-type]
    except ProfileError:
        pass
    else:
        raise AssertionError("expected ProfileError")


def test_loader_defaults_version_when_absent():
    profile = parse_profile_dict({"profile": "x", "rules": {}})
    assert profile.version == "1.0"


def test_loader_valid_profile_round_trip():
    profile = parse_profile_dict(
        {"profile": "x", "version": "2.0",
         "rules": {"key_generation": {
             "mode": "deny-list", "forbidden": ["RSA", "ECDSA"],
             "required_groups": ["g1"]}},
         "tls": {"min_version": "1.3", "required_groups": ["g1"]}})
    assert profile.name == "x"
    assert profile.version == "2.0"
    assert profile.min_tls_version == "1.3"
    assert profile.required_groups == ("g1",)
    rule = profile.rules[UsageClass.KEY_GENERATION]
    assert rule.forbidden == ("RSA", "ECDSA")
    assert rule.required_groups == ("g1",)


# ------------------------------------------------------------------- CBOM ----

def test_assets_from_cbom_not_mapping_raises():
    try:
        assets_from_cbom(["not", "a", "mapping"])  # type: ignore[arg-type]
    except ScanError:
        pass
    else:
        raise AssertionError("expected ScanError")


def test_assets_from_cbom_components_not_list_raises():
    try:
        assets_from_cbom({"cbom": {"components": "kem-1"}})
    except ScanError:
        pass
    else:
        raise AssertionError("expected ScanError")


def test_assets_from_cbom_component_not_mapping_raises():
    try:
        assets_from_cbom({"cbom": {"components": ["not-a-mapping"]}})
    except ScanError:
        pass
    else:
        raise AssertionError("expected ScanError")


def test_assets_from_cbom_unknown_usage_raises():
    try:
        assets_from_cbom({"cbom": {"components": [
            {"bom-ref": "x", "name": "ML-KEM-768", "usage": "teleport"}]}})
    except ScanError as exc:
        assert "unknown usage" in str(exc)
    else:
        raise AssertionError("expected ScanError")


def test_assets_from_cbom_missing_name_raises():
    try:
        assets_from_cbom({"cbom": {"components": [
            {"bom-ref": "x", "usage": "hash"}]}})
    except ScanError:
        pass
    else:
        raise AssertionError("expected ScanError")


def test_assets_from_cbom_empty_name_raises():
    try:
        assets_from_cbom({"cbom": {"components": [
            {"bom-ref": "x", "name": "", "usage": "hash"}]}})
    except ScanError:
        pass
    else:
        raise AssertionError("expected ScanError")


def test_assets_from_cbom_flat_document():
    """A document without a 'cbom' wrapper is used directly."""
    assets = assets_from_cbom({"components": [
        {"bom-ref": "x", "name": "ML-KEM-768", "usage": "hash"}]})
    assert len(assets) == 1
    assert assets[0].use == UsageClass.HASH


def test_assets_from_cbom_defaults_usage_and_ref():
    assets = assets_from_cbom(
        {"cbom": {"components": [{"name": "ML-DSA-65"}]}})
    assert len(assets) == 1
    assert assets[0].ref == ""
    assert assets[0].use == UsageClass.KEY_EXCHANGE  # documented default


def test_assets_from_cbom_carries_params():
    assets = assets_from_cbom({"cbom": {"components": [{
        "bom-ref": "k1", "name": "ML-KEM-768+X25519",
        "usage": "key_exchange", "strength_bits": 192,
        "tls_version": "1.3", "group": "mlkem768x25519"}]}})
    assert assets[0].par == AssetPar(
        strength_bits=192, tls_version="1.3", group="mlkem768x25519")


def test_assets_from_cbom_nan_strength_absent():
    assets = assets_from_cbom({"cbom": {"components": [{
        "bom-ref": "k1", "name": "ML-KEM-768+X25519",
        "usage": "key_exchange", "strength_bits": float("nan")}]}})
    assert assets[0].par.strength_bits is None


# ------------------------------------------------------------- scan + CLI ----

def test_scan_missing_profile_returns_2():
    with tempfile.TemporaryDirectory() as tmp:
        rc = scan(str(Path(tmp) / "no.yaml"), str(Path(tmp) / "no.json"))
        assert rc == 2


def test_scan_missing_cbom_returns_2():
    with tempfile.TemporaryDirectory() as tmp:
        profile_path = Path(tmp) / "profile.yaml"
        profile_path.write_text(
            'profile: t\nversion: "1.0"\nrules: {}\n', encoding="utf-8")
        rc = scan(str(profile_path), str(Path(tmp) / "missing.json"))
        assert rc == 2


def test_scan_bad_json_returns_2():
    with tempfile.TemporaryDirectory() as tmp:
        profile_path = Path(tmp) / "profile.yaml"
        profile_path.write_text(
            'profile: t\nversion: "1.0"\nrules: {}\n', encoding="utf-8")
        cbom_path = Path(tmp) / "cbom.json"
        cbom_path.write_text("{not json", encoding="utf-8")
        rc = scan(str(profile_path), str(cbom_path))
        assert rc == 2


def test_scan_invalid_profile_returns_2():
    with tempfile.TemporaryDirectory() as tmp:
        profile_path = Path(tmp) / "profile.yaml"
        profile_path.write_text(
            'profile: t\nversion: "1.0"\nrules: {}\nbogus: 1\n',
            encoding="utf-8")
        cbom_path = Path(tmp) / "cbom.json"
        cbom_path.write_text('{"components": []}', encoding="utf-8")
        rc = scan(str(profile_path), str(cbom_path))
        assert rc == 2


def test_scan_clean_run_returns_0():
    with tempfile.TemporaryDirectory() as tmp:
        profile_path = Path(tmp) / "profile.yaml"
        profile_path.write_text(
            'profile: t\nversion: "1.0"\nrules: {}\n', encoding="utf-8")
        cbom_path = Path(tmp) / "cbom.json"
        cbom_path.write_text('{"components": []}', encoding="utf-8")
        rc = scan(str(profile_path), str(cbom_path))
        assert rc == 0


def test_scan_violation_exit_1_and_writes_outputs():
    with tempfile.TemporaryDirectory() as tmp:
        profile_path = Path(tmp) / "profile.yaml"
        profile_path.write_text(
            'profile: t\nversion: "1.0"\n'
            'rules:\n  key_generation:\n    mode: deny-list\n'
            '    forbidden: ["RSA"]\n', encoding="utf-8")
        cbom_path = Path(tmp) / "cbom.json"
        cbom_path.write_text(
            '{"components": [{"bom-ref": "k1", "name": "RSA-2048",'
            ' "usage": "key_generation"}]}', encoding="utf-8")
        json_out = Path(tmp) / "out.json"
        sarif_out = Path(tmp) / "out.sarif"
        rc = scan(str(profile_path), str(cbom_path),
                  fail_on_violation=True, json_out=str(json_out),
                  sarif_out=str(sarif_out))
        assert rc == 1
        payload = json.loads(json_out.read_text(encoding="utf-8"))
        assert payload["verdict"] == "violation"
        sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
        assert len(sarif["runs"][0]["results"]) == 1


# ------------------------------------------------------------------ SARIF ----

def test_to_sarif_no_violations_has_empty_results():
    report = ComplianceReport("t", "1.0", Verdict.PASS, (), 0, 0, 0.0)
    sarif = _to_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "pqblocks-policy"
    assert run["tool"]["driver"]["version"] == "1.0"
    assert run["results"] == []


def test_to_sarif_violations_listed():
    finding = Finding("k1", UsageClass.KEY_EXCHANGE, "RSA-2048",
                      "t.key_generation.deny-list", Verdict.VIOLATION,
                      "forbidden by policy", "critical")
    report = ComplianceReport("t", "1.0", Verdict.VIOLATION, (finding,),
                              1, 1, 0.0)
    sarif = _to_sarif(report)
    results = sarif["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["ruleId"] == "t.key_generation.deny-list"
    assert results[0]["level"] == "error"
    assert results[0]["message"]["text"] == "forbidden by policy"
    uri = results[0]["locations"][0]["physicalLocation"][
        "artifactLocation"]["uri"]
    assert uri == "k1"


def test_finding_and_report_to_dict_round_trip():
    finding = Finding("k1", UsageClass.KEY_EXCHANGE, "ML-KEM-768+X25519",
                      "t.key_exchange.hybrid-only", Verdict.PASS, "ok", "low")
    report = ComplianceReport("t", "1.0", Verdict.PASS, (finding,), 1, 0, 0.0)
    d = report.to_dict()
    assert d["profile"] == "t"
    assert d["verdict"] == "pass"
    assert d["asset_count"] == 1
    assert d["violation_count"] == 0
    assert d["findings"][0]["algorithm"] == "ML-KEM-768+X25519"


# ------------------------------------------------------------------ misc -----

def test_cnsa20_default_shape():
    profile = cnsa20_default()
    assert profile.name == "cnsa20"
    assert profile.version == "1.0"
    for use in UsageClass:
        assert use in profile.rules
    assert profile.min_tls_version == "1.3"
    assert profile.required_groups == ("mlkem768x25519", "mlkem1024x25519")


def test_profile_rule_defaults_to_allow_list_for_unknown_class():
    profile = Profile(name="t", version="1.0", rules={})
    rule = profile.rule(UsageClass.TLS)
    assert rule.mode == "allow-list"
    assert rule.usage_class == UsageClass.TLS


def test_engine_vocabulary_includes_composite_components():
    profile = Profile(
        name="t", version="1.0",
        rules={UsageClass.KEY_EXCHANGE: ProfileRule(
            usage_class=UsageClass.KEY_EXCHANGE, mode="hybrid-only",
            allowed=("ML-KEM-768+X25519",))},
    )
    engine = PolicyEngine(profile)
    assert "ML-KEM-768" in engine.vocabulary
    assert "X25519" in engine.vocabulary
    assert "ML-KEM-768+X25519" in engine.vocabulary


def test_evaluate_dedups_assets():
    engine = PolicyEngine(cnsa20_default())
    a1 = Asset("k1", "ML-DSA-65", UsageClass.SIGNATURE)
    a2 = Asset("k1", "ML-DSA-65", UsageClass.SIGNATURE)
    report = engine.evaluate([a1, a2])
    assert report.asset_count == 1


def test_evaluate_empty_inventory_pass():
    engine = PolicyEngine(cnsa20_default())
    report = engine.evaluate([])
    assert report.verdict == Verdict.PASS
    assert report.asset_count == 0
    assert report.findings[0].detail == "empty inventory"