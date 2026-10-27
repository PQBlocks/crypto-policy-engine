"""S6 CBOM adapter — assets_from_cbom / load_cbom / _normalise_strength.

Slice contract (spec/spec.md §5 feature table, S6):
    assets_from_cbom, load_cbom, _normalise_strength.
    Tests: E21–E23; round-trip: CBOM JSON → assets → evaluate matches
    hand-built asset list.

E21  CBOM component missing algorithm name  -> ScanError
E22  CBOM component with unknown usage      -> ScanError
E23  CBOM strength_bits NaN/bool/non-int    -> treated as absent (E19)

The negative structural cases (document not a mapping, components not a
list, component not a mapping) live in tests/test_negative.py; this file
proves the feature contract's named edges plus the round-trip equivalence
criterion (spec §4: seeded bit-identity for pure functions).
"""
import json
import math
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from pqblocks_policy.policy import (
    Asset,
    AssetPar,
    PolicyEngine,
    ScanError,
    UsageClass,
    Verdict,
    _normalise_strength,
    assets_from_cbom,
    cnsa20_default,
    load_cbom,
)

TESTS_DIR = Path(__file__).resolve().parent
GOLDEN = TESTS_DIR / "fixtures" / "golden" if (TESTS_DIR / "fixtures" / "golden").exists() else TESTS_DIR.parent / "verification" / "golden"


# ------------------------------------------------------------------ E21 ----

def test_cbom_missing_alg_raises_e21():
    """E21: a component with neither 'name' nor 'alg' raises ScanError."""
    with pytest.raises(ScanError, match="no algorithm name"):
        assets_from_cbom(
            {"cbom": {"components": [{"bom-ref": "x", "usage": "hash"}]}}
        )


def test_cbom_empty_alg_raises_e21():
    """E21: an empty-string algorithm name is 'missing', not 'anything'."""
    with pytest.raises(ScanError, match="no algorithm name"):
        assets_from_cbom(
            {
                "cbom": {
                    "components": [
                        {"bom-ref": "x", "name": "", "usage": "hash"}
                    ]
                }
            }
        )


def test_cbom_non_string_alg_raises_e21():
    """E21: a non-string algorithm name (e.g. int from a malformed doc)
    must raise loudly, not be coerced into an Asset."""
    with pytest.raises(ScanError):
        assets_from_cbom(
            {
                "cbom": {
                    "components": [
                        {"bom-ref": "x", "name": 2048, "usage": "hash"}
                    ]
                }
            }
        )


# ------------------------------------------------------------------ E22 ----

def test_cbom_unknown_usage_raises_e22():
    """E22: usage not in UsageClass raises ScanError naming the component."""
    with pytest.raises(ScanError, match="unknown usage"):
        assets_from_cbom(
            {
                "cbom": {
                    "components": [
                        {
                            "bom-ref": "c1",
                            "name": "ML-KEM-768",
                            "usage": "teleport",
                        }
                    ]
                }
            }
        )


def test_cbom_missing_usage_defaults_key_exchange():
    """A component without a 'usage' field defaults to key_exchange —
    the most common CBOM projection; it must not raise (E22 covers only
    *unknown* usage values)."""
    assets = assets_from_cbom(
        {"cbom": {"components": [{"bom-ref": "c1", "name": "ML-DSA-65"}]}}
    )
    assert assets[0].use == UsageClass.KEY_EXCHANGE


# ------------------------------------------------------------------ E23 ----

def test_cbom_strength_bits_nan_treated_absent_e23():
    """E23: NaN strength_bits is treated as absent (None)."""
    assets = assets_from_cbom(
        {
            "cbom": {
                "components": [
                    {
                        "bom-ref": "k1",
                        "name": "ML-KEM-768+X25519",
                        "usage": "key_exchange",
                        "strength_bits": float("nan"),
                    }
                ]
            }
        }
    )
    assert assets[0].par.strength_bits is None


def test_cbom_strength_bits_bool_treated_absent_e23():
    """E23: bool strength_bits is treated as absent — bool is an int in
    Python, so without the guard True would silently act as 1 bit."""
    for truthy in (True, False):
        assets = assets_from_cbom(
            {
                "cbom": {
                    "components": [
                        {
                            "bom-ref": "k1",
                            "name": "ML-KEM-768+X25519",
                            "usage": "key_exchange",
                            "strength_bits": truthy,
                        }
                    ]
                }
            }
        )
        assert assets[0].par.strength_bits is None


def test_cbom_strength_bits_non_int_treated_absent_e23():
    """E23: string/float strength_bits is treated as absent."""
    for bad in ("192", 1.5, None):
        assets = assets_from_cbom(
            {
                "cbom": {
                    "components": [
                        {
                            "bom-ref": "k1",
                            "name": "ML-KEM-768+X25519",
                            "usage": "key_exchange",
                            "strength_bits": bad,
                        }
                    ]
                }
            }
        )
        assert assets[0].par.strength_bits is None


def test_cbom_strength_bits_int_kept():
    """The valid case: a real int strength_bits survives the projection."""
    assets = assets_from_cbom(
        {
            "cbom": {
                "components": [
                    {
                        "bom-ref": "k1",
                        "name": "ML-KEM-768+X25519",
                        "usage": "key_exchange",
                        "strength_bits": 192,
                    }
                ]
            }
        }
    )
    assert assets[0].par.strength_bits == 192


# ------------------------------------------------------- _normalise_strength ----

def test_normalise_strength_direct_nan():
    assert _normalise_strength(float("nan")) is None


def test_normalise_strength_direct_bool():
    assert _normalise_strength(True) is None
    assert _normalise_strength(False) is None


def test_normalise_strength_direct_int():
    assert _normalise_strength(256) == 256


# ------------------------------------------------------------------ mapping ----

def test_cbom_component_not_mapping_raises():
    with pytest.raises(ScanError, match="not a mapping"):
        assets_from_cbom({"cbom": {"components": ["RSA"]}})


def test_cbom_components_not_list_raises():
    with pytest.raises(ScanError, match="must be a list"):
        assets_from_cbom({"cbom": {"components": {"a": 1}}})


def test_cbom_document_not_mapping_raises():
    with pytest.raises(ScanError, match="must be a mapping"):
        assets_from_cbom(["nope"])  # type: ignore[arg-type]


def test_cbom_bare_components_form():
    """A CycloneDX BOM has components at the top level; the adapter accepts
    the bare form as well as the {'cbom': {...}} wrapper."""
    assets = assets_from_cbom(
        {"components": [{"bom-ref": "c1", "name": "ML-DSA-65",
                         "usage": "signature"}]}
    )
    assert len(assets) == 1
    assert assets[0].alg == "ML-DSA-65"
    assert assets[0].use == UsageClass.SIGNATURE


def test_cbom_ref_fallback_and_tls_fields():
    """'ref' is accepted when 'bom-ref' is absent; tls_version and group
    flow into AssetPar."""
    assets = assets_from_cbom(
        {
            "cbom": {
                "components": [
                    {
                        "ref": "tls-1",
                        "name": "TLS13",
                        "usage": "tls",
                        "tls_version": "1.3",
                        "group": "mlkem768x25519",
                    }
                ]
            }
        }
    )
    assert assets[0].ref == "tls-1"
    assert assets[0].par.tls_version == "1.3"
    assert assets[0].par.group == "mlkem768x25519"


def test_cbom_empty_components_empty_assets():
    assert assets_from_cbom({"cbom": {"components": []}}) == ()


# ------------------------------------------------------------- load_cbom ----

def test_load_cbom_reads_golden_fixture():
    """load_cbom: file -> JSON -> assets, over an existing golden fixture."""
    assets = load_cbom(str(GOLDEN / "cnsa20_pass.json"))
    assert [a.ref for a in assets] == ["kem-1", "sig-1"]
    assert assets[0].alg == "ML-KEM-768+X25519"
    assert assets[1].alg == "ML-DSA-65"


def test_load_cbom_missing_file_raises():
    with pytest.raises(FileNotFoundError):
        load_cbom(str(GOLDEN / "does_not_exist.json"))


def test_load_cbom_invalid_json_raises():
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "broken.json"
        p.write_text("{not json", encoding="utf-8")
        with pytest.raises(json.JSONDecodeError):
            load_cbom(str(p))


def test_load_cbom_roundtrip_write_then_read():
    """Write a CBOM document to disk and read it back through load_cbom:
    the asset tuple must equal the in-memory projection (determinism)."""
    doc = {
        "cbom": {
            "components": [
                {
                    "bom-ref": "kem-1",
                    "name": "ML-KEM-768+X25519",
                    "usage": "key_exchange",
                    "strength_bits": 192,
                }
            ]
        }
    }
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "doc.json"
        p.write_text(json.dumps(doc), encoding="utf-8")
        from_file = load_cbom(str(p))
    in_memory = assets_from_cbom(doc)
    assert tuple(from_file) == in_memory


# ------------------------------------------------- round-trip equivalence ----

def test_roundtrip_cbom_to_assets_matches_hand_built_list():
    """Slice contract: CBOM JSON -> assets -> evaluate matches the
    hand-built asset list (spec §4 equivalence criterion: seeded
    bit-identity on identical inputs, field-by-field)."""
    engine = PolicyEngine(cnsa20_default())

    cbom_assets = assets_from_cbom(
        {
            "cbom": {
                "components": [
                    {
                        "bom-ref": "tls:prod",
                        "name": "ML-KEM-768+X25519",
                        "usage": "key_exchange",
                        "strength_bits": 192,
                        "group": "mlkem768x25519",
                    },
                    {
                        "bom-ref": "sign:api",
                        "name": "ML-DSA-65",
                        "usage": "signature",
                    },
                    {
                        "bom-ref": "legacy:db",
                        "name": "RSA-2048",
                        "usage": "key_generation",
                    },
                ]
            }
        }
    )
    hand_built = [
        Asset(
            "tls:prod",
            "ML-KEM-768+X25519",
            UsageClass.KEY_EXCHANGE,
            par=AssetPar(strength_bits=192, group="mlkem768x25519"),
        ),
        Asset("sign:api", "ML-DSA-65", UsageClass.SIGNATURE),
        Asset("legacy:db", "RSA-2048", UsageClass.KEY_GENERATION),
    ]

    # 1) The projection equals the hand-built list field by field.
    assert cbom_assets == tuple(hand_built)

    # 2) Evaluating both inventories yields identical reports.
    report_cbom = engine.evaluate(cbom_assets)
    report_hand = engine.evaluate(hand_built)
    assert report_cbom.to_dict() == report_hand.to_dict()

    # 3) And the report matches the spec §1.2 worked-example trace:
    #    hybrid KEM PASS, ML-DSA-65 PASS, RSA-2048 VIOLATION.
    assert report_cbom.verdict == Verdict.VIOLATION
    assert report_cbom.violation_count == 1
    assert [f.verdict for f in report_cbom.findings[:3]] == [
        Verdict.PASS,
        Verdict.PASS,
        Verdict.VIOLATION,
    ]


def test_roundtrip_cbom_file_to_evaluate_matches_hand_built():
    """Same equivalence through the file path (load_cbom), on a temp file."""
    doc = {
        "cbom": {
            "components": [
                {
                    "bom-ref": "sig-1",
                    "name": "ML-DSA-65",
                    "usage": "signature",
                }
            ]
        }
    }
    engine = PolicyEngine(cnsa20_default())
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "doc.json"
        p.write_text(json.dumps(doc), encoding="utf-8")
        assets = load_cbom(str(p))
    hand_built = [Asset("sig-1", "ML-DSA-65", UsageClass.SIGNATURE)]
    report_file = engine.evaluate(assets)
    report_hand = engine.evaluate(hand_built)
    assert report_file.to_dict() == report_hand.to_dict()
    assert report_file.verdict == Verdict.PASS


def test_roundtrip_golden_fixture_assets_are_deterministic():
    """Calling assets_from_cbom twice on the golden fixture yields
    identical tuples (no hidden RNG/ordering in the adapter)."""
    a1 = assets_from_cbom(json.loads((GOLDEN / "cnsa20_pass.json").read_text()))
    a2 = assets_from_cbom(json.loads((GOLDEN / "cnsa20_pass.json").read_text()))
    assert a1 == a2
    assert len(a1) == 2
