"""Tests for privacy tools."""

from cipherforge.privacy.tools import PrivacyTools


def test_token_generate():
    result = PrivacyTools.token_generate(32)
    assert len(result["token_hex"]) == 64
    assert result["entropy_bits"] == 256


def test_anonymize_identifier():
    r1 = PrivacyTools.anonymize_identifier("user@example.com")
    r2 = PrivacyTools.anonymize_identifier("user@example.com")
    assert r1["hash"] != r2["hash"]  # different salts


def test_anonymize_with_known_salt():
    r1 = PrivacyTools.anonymize_identifier("user@example.com", "fixed-salt")
    r2 = PrivacyTools.anonymize_identifier("user@example.com", "fixed-salt")
    assert r1["hash"] == r2["hash"]  # same salt = same hash


def test_deterministic_id():
    r1 = PrivacyTools.generate_deterministic_id("test", "ns")
    r2 = PrivacyTools.generate_deterministic_id("test", "ns")
    assert r1["id"] == r2["id"]
    assert len(r1["id"]) == 16


def test_secure_compare():
    assert PrivacyTools.secure_compare("abc", "abc") is True
    assert PrivacyTools.secure_compare("abc", "abd") is False
    assert PrivacyTools.secure_compare("", "") is True


def test_generate_salt():
    result = PrivacyTools.generate_salt(32)
    assert len(result["salt_hex"]) == 64
