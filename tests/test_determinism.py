"""Determinism: same input bytes yield byte-identical reports (spec 6.1).

The engine is pure (no I/O, no randomness, no float in the hot path), so
100 repeated evaluations must produce identical verdicts, counts, and
finding payloads.
"""
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from pqblocks_policy.policy import Asset, AssetPar, PolicyEngine, UsageClass, cnsa20_default


def _inventory() -> list:
    return [
        Asset(
            ref="kem-1",
            alg="ML-KEM-768+X25519",
            use=UsageClass.KEY_EXCHANGE,
            par=AssetPar(strength_bits=192),
        ),
        Asset(ref="sig-1", alg="ML-DSA-65", use=UsageClass.SIGNATURE),
        Asset(ref="kg-1", alg="RSA-2048", use=UsageClass.KEY_GENERATION),
    ]


def _digest(report) -> str:
    payload = json.dumps(report.to_dict(), sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()


def test_determinism_same_inputs():
    engine = PolicyEngine(cnsa20_default())
    first = _digest(engine.evaluate(_inventory()))
    for _ in range(100):
        assert _digest(engine.evaluate(_inventory())) == first


def test_determinism_hash():
    engine = PolicyEngine(cnsa20_default())
    assert _digest(engine.evaluate(_inventory())) == _digest(
        engine.evaluate(_inventory())
    )


def test_determinism_different_assets():
    engine = PolicyEngine(cnsa20_default())
    full = _digest(engine.evaluate(_inventory()))
    subset = _digest(engine.evaluate(_inventory()[:1]))
    assert full != subset


def test_determinism_empty_inventory():
    engine = PolicyEngine(cnsa20_default())
    assert _digest(engine.evaluate([])) == _digest(engine.evaluate([]))
