"""Post-quantum cryptography operations — NIST ML-KEM, ML-DSA, SLH-DSA."""

from __future__ import annotations

import json
from cipherforge.core.config import PQC_ALGORITHMS


class PQCCrypto:
    """Post-quantum cryptographic operations."""

    def algorithm_info(self) -> dict:
        """Return information about all PQC algorithms."""
        return {
            "title": "Post-Quantum Cryptography Algorithms (NIST 2024 Standards)",
            "standard": "FIPS 203, 204, 205",
            "algorithms": PQC_ALGORITHMS,
            "recommendations": {
                "key_encapsulation": "ML-KEM-768 (NIST Level 3) for general use; ML-KEM-1024 for long-term secrets",
                "signatures": "ML-DSA-65 (NIST Level 3) for general use; ML-DSA-87 for critical infrastructure",
                "hash_signatures": "SLH-DSA for defense-in-depth when lattice assumptions are a concern",
                "migration": "Start hybrid classical+PQC now. CNSA 2.0 requires PQC-only by 2035.",
            },
            "timeline": {
                "2024": "NIST finalized FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA)",
                "2025": "Major libraries adding PQC support (liboqs, BoringSSL, AWS-LC)",
                "2026": "Browser and TLS stack hybrid PQC support rolling out",
                "2030": "CNSA 2.0 recommends PQC for all classified systems",
                "2035": "CNSA 2.0 deadline for PQC-only (no classical fallback)",
            },
        }

    def generate_keypair(self) -> dict:
        """Generate a PQC key pair (requires liboqs)."""
        try:
            import oqs
            sig = oqs.Signature("Dilithium3")
            pk = sig.generate_keypair()
            return {
                "algorithm": "ml-dsa-65",
                "public_key_b64": __import__("base64").b64encode(pk).decode(),
                "status": "generated",
            }
        except ImportError:
            return {
                "status": "requires_liboqs",
                "message": "Install liboqs-python: pip install liboqs-python",
                "algorithm": "ml-dsa-65",
            }
        except Exception as e:
            return {"status": "error", "message": str(e)}
