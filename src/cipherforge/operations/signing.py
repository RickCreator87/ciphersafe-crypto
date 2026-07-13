"""Safe digital signatures — Ed25519 for classical, Dilithium for post-quantum."""

from __future__ import annotations

import base64
from pathlib import Path

from cipherforge.core.config import SAFE_ASYMMETRIC


class Signer:
    """Ed25519 signing with safe defaults."""

    def generate_keypair(self, output_dir: str = ".") -> dict:
        """Generate an Ed25519 key pair."""
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization
        except ImportError:
            return {"error": "Install cryptography: pip install cryptography"}

        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key()

        out = Path(output_dir)
        (out / "private.pem").write_bytes(
            private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        (out / "public.pem").write_bytes(
            public_key.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

        return {
            "algorithm": "ed25519",
            "private_key": str(out / "private.pem"),
            "public_key": str(out / "public.pem"),
        }

    def sign(self, data: bytes, private_key_path: str) -> dict:
        """Sign data with Ed25519."""
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization
        except ImportError:
            return {"error": "Install cryptography: pip install cryptography"}

        key_data = Path(private_key_path).read_bytes()
        private_key = serialization.load_pem_private_key(key_data, password=None)
        signature = private_key.sign(data)

        return {
            "algorithm": "ed25519",
            "signature_b64": base64.b64encode(signature).decode(),
            "data_size": len(data),
        }

    def verify(self, data: bytes, signature: bytes, public_key_path: str) -> dict:
        """Verify an Ed25519 signature."""
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            from cryptography.hazmat.primitives import serialization
        except ImportError:
            return {"error": "Install cryptography: pip install cryptography"}

        try:
            key_data = Path(public_key_path).read_bytes()
            public_key = serialization.load_pem_public_key(key_data)
            public_key.verify(signature, data)
            return {"valid": True, "algorithm": "ed25519"}
        except Exception as e:
            return {"valid": False, "error": str(e)}
