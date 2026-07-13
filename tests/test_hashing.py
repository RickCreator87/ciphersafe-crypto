"""Tests for safe hashing operations."""

import hashlib
from cipherforge.operations.hashing import Hasher


def test_sha256_string():
    h = Hasher()
    result = h.hash_string("hello world", "sha256")
    expected = hashlib.sha256(b"hello world").hexdigest()
    assert result["hash"] == expected
    assert result["algorithm"] == "sha256"
    assert result["length_bits"] == 256


def test_sha512_string():
    h = Hasher()
    result = h.hash_string("test", "sha512")
    assert result["algorithm"] == "sha512"
    assert result["length_bits"] == 512


def test_blake2b_string():
    h = Hasher()
    result = h.hash_string("test", "blake2b")
    assert result["algorithm"] == "blake2b"
    assert result["length_bits"] == 512


def test_banned_md5_raises():
    h = Hasher()
    try:
        h.hash_string("test", "md5")
        assert False, "Should have raised ValueError"
    except ValueError as e:
        assert "BANNED" in str(e)


def test_banned_sha1_raises():
    h = Hasher()
    try:
        h.hash_string("test", "sha1")
        assert False, "Should have raised ValueError"
    except ValueError as e:
        assert "BANNED" in str(e)


def test_banned_des_raises():
    h = Hasher()
    try:
        h.hash_string("test", "des")
        assert False, "Should have raised ValueError"
    except ValueError as e:
        assert "BANNED" in str(e)


def test_unknown_algo_raises():
    h = Hasher()
    try:
        h.hash_string("test", "unknown")
        assert False, "Should have raised ValueError"
    except ValueError:
        pass


def test_file_hash(tmp_path):
    test_file = tmp_path / "test.txt"
    test_file.write_text("hello world")
    h = Hasher()
    result = h.hash_file(test_file, "sha256")
    assert result["algorithm"] == "sha256"
    assert result["file_size"] == 11
    expected = hashlib.sha256(b"hello world").hexdigest()
    assert result["hash"] == expected


def test_hmac_sign_and_verify():
    h = Hasher()
    key = b"my-secret-key"
    data = b"message to authenticate"
    mac_result = h.hmac_sign(data, key)
    assert h.hmac_verify(data, key, mac_result["mac"]) is True
    assert h.hmac_verify(data, key, "wrongmac") is False
