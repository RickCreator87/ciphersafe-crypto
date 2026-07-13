"""Tests for symmetric encryption."""

import json
from cipherforge.operations.encryption import SymmetricCipher


def test_encrypt_decrypt_string():
    cipher = SymmetricCipher()
    password = "test-password-123"
    plaintext = "This is a secret message"
    enc = cipher.encrypt_string(plaintext, password)
    assert enc["algorithm"] == "aes-256-gcm"
    assert enc["kdf_iterations"] == 600_000
    assert "ciphertext_b64" in enc


def test_different_encryptions_differ():
    cipher = SymmetricCipher()
    enc1 = cipher.encrypt_string("same", "pw")
    enc2 = cipher.encrypt_string("same", "pw")
    assert enc1["ciphertext_b64"] != enc2["ciphertext_b64"]
    assert enc1["nonce_b64"] != enc2["nonce_b64"]
    assert enc1["salt_b64"] != enc2["salt_b64"]


def test_encrypt_file(tmp_path):
    cipher = SymmetricCipher()
    src = tmp_path / "secret.txt"
    src.write_text("top secret data")
    enc = cipher.encrypt_file(src, "my-password")
    assert "output_file" in enc
    assert enc["input_size"] == 15


def test_decrypt_file(tmp_path):
    cipher = SymmetricCipher()
    src = tmp_path / "secret.txt"
    src.write_text("top secret data")
    enc = cipher.encrypt_file(src, "my-password")
    enc_path = enc["output_file"]
    dec = cipher.decrypt_file(enc_path, "my-password")
    assert dec.get("error") is None
    assert dec["bytes_written"] == 15
    assert dec["output_file"].endswith(".decrypted")
