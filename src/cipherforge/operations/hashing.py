"""Safe hashing operations — only allows approved algorithms."""

from __future__ import annotations

import hashlib
import hmac
import base64
from pathlib import Path

from cipherforge.core.config import BANNED_ALGORITHMS, SAFE_HASH


class Hasher:
    """Provides safe hashing with only approved algorithms."""

    SAFE_ALGORITHMS = {
        "sha256": hashlib.sha256,
        "sha384": hashlib.sha384,
        "sha512": hashlib.sha512,
        "blake2b": lambda: hashlib.blake2b(digest_size=64),
    }

    def hash_string(self, data: str, algorithm: str = "sha256") -> dict:
        """Hash a string with a safe algorithm."""
        self._validate_algorithm(algorithm)
        h = self.SAFE_ALGORITHMS[algorithm]()
        h.update(data.encode("utf-8"))
        return {
            "algorithm": algorithm,
            "hash": h.hexdigest(),
            "hash_b64": base64.b64encode(h.digest()).decode(),
            "length_bits": h.digest_size * 8,
        }

    def hash_bytes(self, data: bytes, algorithm: str = "sha256") -> dict:
        """Hash raw bytes."""
        self._validate_algorithm(algorithm)
        h = self.SAFE_ALGORITHMS[algorithm]()
        h.update(data)
        return {
            "algorithm": algorithm,
            "hash": h.hexdigest(),
            "hash_b64": base64.b64encode(h.digest()).decode(),
            "length_bits": h.digest_size * 8,
        }

    def hash_file(self, path: Path, algorithm: str = "sha256", chunk_size: int = 8192) -> dict:
        """Hash a file in chunks (memory-safe)."""
        self._validate_algorithm(algorithm)
        h = self.SAFE_ALGORITHMS[algorithm]()
        with open(path, "rb") as f:
            while chunk := f.read(chunk_size):
                h.update(chunk)
        size = path.stat().st_size
        return {
            "algorithm": algorithm,
            "hash": h.hexdigest(),
            "hash_b64": base64.b64encode(h.digest()).decode(),
            "file": str(path),
            "file_size": size,
            "length_bits": h.digest_size * 8,
        }

    def hmac_sign(self, data: bytes, key: bytes, algorithm: str = "sha256") -> dict:
        """Generate HMAC for data authentication."""
        self._validate_algorithm(algorithm)
        mac = hmac.new(key, data, getattr(hashlib, algorithm))
        return {
            "algorithm": f"hmac-{algorithm}",
            "mac": mac.hexdigest(),
            "mac_b64": base64.b64encode(mac.digest()).decode(),
        }

    def hmac_verify(self, data: bytes, key: bytes, expected_mac: str, algorithm: str = "sha256") -> bool:
        """Verify HMAC (constant-time comparison)."""
        result = self.hmac_sign(data, key, algorithm)
        return hmac.compare_digest(result["mac"], expected_mac)

    @staticmethod
    def _validate_algorithm(algorithm: str) -> None:
        if algorithm in BANNED_ALGORITHMS:
            raise ValueError(
                f"Algorithm '{algorithm}' is BANNED and insecure. "
                f"Use one of: {', '.join(Hasher.SAFE_ALGORITHMS.keys())}"
            )
        if algorithm not in Hasher.SAFE_ALGORITHMS:
            raise ValueError(
                f"Algorithm '{algorithm}' is not in the approved list. "
                f"Approved: {', '.join(Hasher.SAFE_ALGORITHMS.keys())}"
            )
