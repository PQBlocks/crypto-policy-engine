import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

import pytest
from pqblocks_policy.policy import cbom_verify_cbom


def test_cbom_verify_cbom_public_key_none_returns_false():
    """When public_key is None, cbom_verify_cbom returns False."""
    data = {"attestation_signature": "deadbeef"}
    assert cbom_verify_cbom(data, None) is False


def test_cbom_verify_cbom_invalid_hex_returns_false():
    """When signature_hex is not valid hex, returns False."""
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives import serialization
    
    # Generate a valid key
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    
    # Data with invalid hex signature
    data = {"attestation_signature": "not-hex"}
    assert cbom_verify_cbom(data, public_key) is False