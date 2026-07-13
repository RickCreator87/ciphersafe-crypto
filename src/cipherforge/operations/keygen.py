"""Cryptographic key generation with safe defaults."""

from __future__ import annotations

from pathlib import Path


class KeyGenerator:
    """Generate cryptographic key pairs."""

    def generate(self, algorithm: str, output_dir: str = ".", name: str = "keypair") -> dict:
        """Generate a key pair for the specified algorithm."""
        if algorithm == "ed25519":
            return self._gen_ed25519(output_dir, name)
        elif algorithm == "x25519":
            return self._gen_x25519(output_dir, name)
        elif algorithm == "pqc-dilithium":
            return self._gen_pqc_dilithium(output_dir, name)
        elif algorithm == "pqc-kyber":
            return self._gen_pqc_kyber(output_dir, name)
        return {"error": f"Unsupported algorithm: {algorithm}"}

    @staticmethod
    def _gen_ed25519(output_dir: str, name: str) -> dict:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization
        except ImportError:
            return {"error": "Install cryptography: pip install cryptography"}

        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key()
        out = Path(output_dir)
        (out / f"{name}-private.pem").write_bytes(
            private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        )
        (out / f"{name}-public.pem").write_bytes(
            public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        )
        return {"algorithm": "ed25519", "private_key": str(out / f"{name}-private.pem"), "public_key": str(out / f"{name}-public.pem")}

    @staticmethod
    def _gen_x25519(output_dir: str, name: str) -> dict:
        try:
            from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
            from cryptography.hazmat.primitives import serialization
        except ImportError:
            return {"error": "Install cryptography: pip install cryptography"}

        private_key = X25519PrivateKey.generate()
        public_key = private_key.public_key()
        out = Path(output_dir)
        (out / f"{name}-private.pem").write_bytes(
            private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        )
        (out / f"{name}-public.pem").write_bytes(
            public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        )
        return {"algorithm": "x25519", "private_key": str(out / f"{name}-private.pem"), "public_key": str(out / f"{name}-public.pem")}

    @staticmethod
    def _gen_pqc_dilithium(output_dir: str, name: str) -> dict:
        """Generate Dilithium key pair (requires pqcrypto or liboqs)."""
        return {
            "algorithm": "ml-dsa-65",
            "status": "requires_liboqs",
            "message": "Install liboqs-python: pip install liboqs-python",
            "nist_level": 3,
        }

    @staticmethod
    def _gen_pqc_kyber(output_dir: str, name: str) -> dict:
        """Generate Kyber key pair (requires pqcrypto or liboqs)."""
        return {
            "algorithm": "ml-kem-768",
            "status": "requires_liboqs",
            "message": "Install liboqs-python: pip install liboqs-python",
            "nist_level": 3,
        }
