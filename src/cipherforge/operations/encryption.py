"""Safe symmetric encryption — AES-256-GCM only, with proper key derivation."""

from __future__ import annotations

import os
import json
import base64
import hashlib
from pathlib import Path

from cipherforge.core.config import SAFE_SYMMETRIC

# PBKDF2 parameters aligned with NIST SP 800-132
PBKDF2_ITERATIONS = 600_000  # OWASP 2024 recommendation
SALT_SIZE = 32
NONCE_SIZE = 12  # GCM standard


class SymmetricCipher:
    """AES-256-GCM encryption with proper key derivation and safe defaults."""

    def encrypt_string(self, plaintext: str, password: str) -> dict:
        """Encrypt a string with AES-256-GCM."""
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:
            return {"error": "Install cryptography: pip install cryptography"}

        salt = os.urandom(SALT_SIZE)
        key = self._derive_key(password, salt)
        nonce = os.urandom(NONCE_SIZE)
        aesgcm = AESGCM(key)
        ct = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)

        return {
            "algorithm": "aes-256-gcm",
            "ciphertext_b64": base64.b64encode(ct).decode(),
            "nonce_b64": base64.b64encode(nonce).decode(),
            "salt_b64": base64.b64encode(salt).decode(),
            "kdf": "pbkdf2",
            "kdf_iterations": PBKDF2_ITERATIONS,
        }

    def encrypt_file(self, path: Path, password: str, output: Path | None = None) -> dict:
        """Encrypt a file."""
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:
            return {"error": "Install cryptography: pip install cryptography"}

        data = path.read_bytes()
        salt = os.urandom(SALT_SIZE)
        key = self._derive_key(password, salt)
        nonce = os.urandom(NONCE_SIZE)
        aesgcm = AESGCM(key)
        ct = aesgcm.encrypt(nonce, data, None)

        out = output or path.with_suffix(path.suffix + ".encrypted")
        envelope = {
            "algorithm": "aes-256-gcm",
            "salt": base64.b64encode(salt).decode(),
            "nonce": base64.b64encode(nonce).decode(),
        }
        with open(out, "wb") as f:
            f.write(base64.b64encode(json.dumps(envelope).encode()) + b"\n")
            f.write(ct)

        return {
            "algorithm": "aes-256-gcm",
            "input_file": str(path),
            "output_file": str(out),
            "input_size": len(data),
            "ciphertext_size": len(ct),
        }

    def decrypt_file(self, path, password: str, output: Path | None = None) -> dict:
        """Decrypt an AES-256-GCM encrypted file."""
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:
            return {"error": "Install cryptography: pip install cryptography"}

        try:
            path = Path(path)
            with open(path, "rb") as f:
                envelope_b64, ct = f.read().split(b"\n", 1)
            envelope = json.loads(base64.b64decode(envelope_b64))
            salt = base64.b64decode(envelope["salt"])
            nonce = base64.b64decode(envelope["nonce"])
            key = self._derive_key(password, salt)
            aesgcm = AESGCM(key)
            pt = aesgcm.decrypt(nonce, ct, None)

            out = output or path.with_suffix("").with_suffix(".decrypted")
            out.write_bytes(pt)
            return {"algorithm": "aes-256-gcm", "bytes_written": len(pt), "output_file": str(out)}
        except Exception as e:
            return {"error": str(e)}

    @staticmethod
    def _derive_key(password: str, salt: bytes) -> bytes:
        """Derive a 256-bit key using PBKDF2-SHA512."""
        return hashlib.pbkdf2_hmac("sha512", password.encode(), salt, PBKDF2_ITERATIONS, dklen=32)
