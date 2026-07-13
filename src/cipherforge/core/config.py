"""CipherForge configuration."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

# Algorithms explicitly banned by NIST/CNSA 2.0
BANNED_ALGORITHMS = {
    "md5", "sha1", "des", "3des", "rc4", "rc2", "blowfish",
    "idea", "seed", "cast5", "md4", "md2",
}

# Algorithms that are safe for general use (2025+)
SAFE_SYMMETRIC = {"aes-256-gcm", "aes-256-gcm-siv", "chacha20-poly1305"}
SAFE_HASH = {"sha256", "sha384", "sha512", "blake2b", "blake3"}
SAFE_ASYMMETRIC = {"ed25519", "x25519", "curve25519", "rsa-4096", "ecdsa-p384"}
SAFE_MAC = {"hmac-sha256", "hmac-sha512", "poly1305"}

# Post-quantum algorithms (NIST finalized 2024)
PQC_ALGORITHMS = {
    "ml-kem-768": {"type": "kem", "nist_level": 3, "status": "standardized", "desc": "Module-Lattice Key Encapsulation (Kyber)"},
    "ml-kem-1024": {"type": "kem", "nist_level": 5, "status": "standardized", "desc": "Module-Lattice Key Encapsulation (Kyber) - highest security"},
    "ml-dsa-65": {"type": "signature", "nist_level": 3, "status": "standardized", "desc": "Module-Lattice Digital Signature (Dilithium)"},
    "ml-dsa-87": {"type": "signature", "nist_level": 5, "status": "standardized", "desc": "Module-Lattice Digital Signature (Dilithium) - highest security"},
    "slh-dsa-sha2-128s": {"type": "signature", "nist_level": 1, "status": "standardized", "desc": "Stateless Hash-Based Digital Signature (SPHINCS+)"},
    "slh-dsa-sha2-256f": {"type": "signature", "nist_level": 5, "status": "standardized", "desc": "Stateless Hash-Based Digital Signature (SPHINCS+) - highest security"},
}


@dataclass
class Config:
    project_path: Path = field(default_factory=lambda: Path.cwd())
    banned_algorithms: set[str] = field(default_factory=lambda: set(BANNED_ALGORITHMS))
    min_rsa_bits: int = 4096
    min_ecdsa_bits: int = 384
    enforce_pqc: bool = False

    @classmethod
    def from_file(cls, path: str | Path = ".") -> Config:
        project_path = Path(path).resolve()
        config_file = project_path / "cipherforge.json"
        if config_file.exists():
            data = json.loads(config_file.read_text())
            return cls(
                project_path=project_path,
                banned_algorithms=set(data.get("banned_algorithms", BANNED_ALGORITHMS)),
                min_rsa_bits=data.get("min_rsa_bits", 4096),
                min_ecdsa_bits=data.get("min_ecdsa_bits", 384),
                enforce_pqc=data.get("enforce_pqc", False),
            )
        return cls(project_path=project_path)
