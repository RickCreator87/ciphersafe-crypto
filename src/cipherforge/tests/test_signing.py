"""Tests for Ed25519 signing."""

import os
from cipherforge.operations.signing import Signer


def test_generate_keypair(tmp_path):
    signer = Signer()
    result = signer.generate_keypair(str(tmp_path))
    assert result["algorithm"] == "ed25519"
    assert os.path.exists(result["private_key"])
    assert os.path.exists(result["public_key"])


def test_sign_and_verify(tmp_path):
    signer = Signer()
    result = signer.generate_keypair(str(tmp_path))
    data = b"message to sign"
    sig_result = signer.sign(data, result["private_key"])
    assert sig_result["algorithm"] == "ed25519"
    assert "signature_b64" in sig_result


def test_verify_valid(tmp_path):
    signer = Signer()
    result = signer.generate_keypair(str(tmp_path))
    data = b"important data"
    import base64
    sig_b64 = signer.sign(data, result["private_key"])["signature_b64"]
    sig = base64.b64decode(sig_b64)
    verify = signer.verify(data, sig, result["public_key"])
    assert verify["valid"] is True


def test_verify_invalid(tmp_path):
    signer = Signer()
    result = signer.generate_keypair(str(tmp_path))
    data = b"important data"
    wrong_data = b"tampered data"
    import base64
    sig_b64 = signer.sign(data, result["private_key"])["signature_b64"]
    sig = base64.b64decode(sig_b64)
    verify = signer.verify(wrong_data, sig, result["public_key"])
    assert verify["valid"] is False
