"""Privacy-preserving utility functions."""

from __future__ import annotations

import os
import hashlib
import secrets
import base64


class PrivacyTools:
    """Privacy-preserving cryptographic utilities."""

    @staticmethod
    def token_generate(length: int = 32) -> dict:
        """Generate a cryptographically secure random token."""
        token = secrets.token_bytes(length)
        return {
            "token_hex": token.hex(),
            "token_b64": base64.urlsafe_b64encode(token).decode().rstrip("="),
            "length_bytes": length,
            "entropy_bits": length * 8,
        }

    @staticmethod
    def anonymize_identifier(identifier: str, salt: str | None = None) -> dict:
        """One-way hash an identifier for privacy-preserving lookups."""
        if salt is None:
            salt = secrets.token_hex(16)
        h = hashlib.sha256(f"{salt}:{identifier}".encode()).hexdigest()
        return {
            "hash": h,
            "salt": salt,
            "algorithm": "sha256",
            "method": "salted-hmac",
        }

    @staticmethod
    def generate_deterministic_id(data: str, namespace: str = "default") -> dict:
        """Generate a deterministic, privacy-preserving ID from data."""
        h = hashlib.sha256(f"{namespace}:{data}".encode()).hexdigest()
        return {
            "id": h[:16],
            "full_hash": h,
            "namespace": namespace,
            "algorithm": "sha256",
        }

    @staticmethod
    def secure_compare(a: str, b: str) -> bool:
        """Constant-time string comparison to prevent timing attacks."""
        return secrets.compare_digest(a.encode(), b.encode())

    @staticmethod
    def generate_salt(length: int = 32) -> dict:
        """Generate a cryptographic salt."""
        salt = secrets.token_bytes(length)
        return {
            "salt_hex": salt.hex(),
            "salt_b64": base64.b64encode(salt).decode(),
            "length_bytes": length,
        }
