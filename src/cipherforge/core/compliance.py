"""Crypto compliance checker — NIST SP 800-57, CNSA 2.0, GDPR data protection."""

from __future__ import annotations

import re
from pathlib import Path

from cipherforge.core.config import BANNED_ALGORITHMS


class ComplianceChecker:
    """Checks crypto usage against compliance standards."""

    def check(self, path: Path) -> dict:
        """Run all compliance checks."""
        checks = [
            self._check_banned_algorithms(path),
            self._check_key_strength(path),
            self._check_password_hashing(path),
            self._check_random_generation(path),
            self._check_tls_usage(path),
            self._check_data_at_rest(path),
            self._check_pqc_readiness(path),
        ]

        return {
            "passed": all(c["passed"] for c in checks),
            "checks": checks,
            "total": len(checks),
            "passed_count": sum(1 for c in checks if c["passed"]),
            "failed_count": sum(1 for c in checks if not c["passed"]),
        }

    def _check_banned_algorithms(self, path: Path) -> dict:
        """NIST SP 800-57: No use of banned algorithms."""
        found = []
        banned_pattern = re.compile(r"\b(" + "|".join(BANNED_ALGORITHMS) + r")\b", re.IGNORECASE)

        for f in self._iter_files(path):
            try:
                content = f.read_text(errors="ignore")
                for i, line in enumerate(content.split("\n"), 1):
                    if banned_pattern.search(line):
                        found.append(f"{f.name}:{i}")
            except Exception:
                pass

        return {
            "standard": "NIST SP 800-57",
            "name": "Banned algorithms",
            "passed": len(found) == 0,
            "detail": f"{len(found)} uses of banned algorithms" if found else "No banned algorithms found",
            "recommendation": "Replace with approved algorithms (AES-256-GCM, SHA-256, Ed25519)",
            "violations": found[:10],
        }

    def _check_key_strength(self, path: Path) -> dict:
        """Check for weak key sizes."""
        weak_keys = []

        rsa_pattern = re.compile(r"(?:RSA|rsa)\s*\(\s*(\d+)")
        for f in self._iter_files(path):
            try:
                content = f.read_text(errors="ignore")
                for match in rsa_pattern.finditer(content):
                    bits = int(match.group(1))
                    if bits < 4096:
                        weak_keys.append(f"{f.name}: RSA-{bits}")
            except Exception:
                pass

        return {
            "standard": "NIST SP 800-57",
            "name": "Key strength",
            "passed": len(weak_keys) == 0,
            "detail": f"{len(weak_keys)} weak key configurations" if weak_keys else "Key strengths OK",
            "recommendation": "Use RSA-4096+ or migrate to Ed25519/ECDSA-P384",
            "violations": weak_keys[:10],
        }

    def _check_password_hashing(self, path: Path) -> dict:
        """Check for proper password hashing."""
        plain_hash = []
        good_hash = []

        for f in self._iter_files(path):
            try:
                content = f.read_text(errors="ignore")
                for i, line in enumerate(content.split("\n"), 1):
                    if re.search(r"(?:SHA256|sha256|MD5|md5)\s*\(\s*(?:password|pwd|pass)", line):
                        plain_hash.append(f"{f.name}:{i}")
                    if re.search(r"(?:bcrypt|scrypt|argon2)", line):
                        good_hash.append(f"{f.name}:{i}")
            except Exception:
                pass

        if plain_hash:
            return {
                "standard": "OWASP ASVS",
                "name": "Password hashing",
                "passed": False,
                "detail": f"{len(plain_hash)} plain hashes, {len(good_hash)} proper hashes",
                "recommendation": "Use bcrypt, scrypt, or Argon2id for password hashing",
                "violations": plain_hash[:10],
            }
        return {
            "standard": "OWASP ASVS",
            "name": "Password hashing",
            "passed": True,
            "detail": f"No plain password hashes ({len(good_hash)} proper hashes found)" if good_hash else "No password hashing detected (OK)",
        }

    def _check_random_generation(self, path: Path) -> dict:
        """Check for cryptographic randomness."""
        weak = []

        for f in self._iter_files(path):
            try:
                content = f.read_text(errors="ignore")
                for i, line in enumerate(content.split("\n"), 1):
                    if re.search(r"random\.(?:random|randint|choice|uniform)\s*\(", line):
                        weak.append(f"{f.name}:{i}")
            except Exception:
                pass

        return {
            "standard": "NIST SP 800-90A",
            "name": "Cryptographic randomness",
            "passed": len(weak) == 0,
            "detail": f"{len(weak)} uses of non-crypto RNG" if weak else "No weak RNG usage detected",
            "recommendation": "Use os.urandom() or secrets module for crypto operations",
            "violations": weak[:10],
        }

    def _check_tls_usage(self, path: Path) -> dict:
        """Check for TLS usage in code."""
        insecure_tls = []

        for f in self._iter_files(path):
            try:
                content = f.read_text(errors="ignore")
                for i, line in enumerate(content.split("\n"), 1):
                    if re.search(r"verify\s*=\s*False|CERT_NONE|ssl\.PROTOCOL_TLSv1[^_]|PROTOCOL_SSLv", line):
                        insecure_tls.append(f"{f.name}:{i}")
            except Exception:
                pass

        return {
            "standard": "NIST SP 800-52",
            "name": "TLS configuration",
            "passed": len(insecure_tls) == 0,
            "detail": f"{len(insecure_tls)} insecure TLS configurations" if insecure_tls else "TLS configuration looks OK",
            "recommendation": "Always verify TLS certificates and use TLS 1.2+",
            "violations": insecure_tls[:10],
        }

    def _check_data_at_rest(self, path: Path) -> dict:
        """Check for encrypted data at rest patterns."""
        patterns_found = []

        for f in self._iter_files(path):
            try:
                content = f.read_text(errors="ignore")
                if re.search(r"(?:encrypt|decrypt|cipher|AES|GCM)", content, re.IGNORECASE):
                    patterns_found.append(f.name)
            except Exception:
                pass

        return {
            "standard": "GDPR Art. 32",
            "name": "Data encryption at rest",
            "passed": True,
            "detail": f"Encryption patterns found in {len(patterns_found)} files" if patterns_found else "No explicit encryption patterns detected",
        }

    def _check_pqc_readiness(self, path: Path) -> dict:
        """Check if project is preparing for post-quantum transition."""
        pqc_ready = []

        for f in self._iter_files(path):
            try:
                content = f.read_text(errors="ignore")
                if re.search(r"(?:Dilithium|Kyber|SPHINCS|ML-DSA|ML-KEM|liboqs|pqc|post.quantum)", content, re.IGNORECASE):
                    pqc_ready.append(f.name)
            except Exception:
                pass

        return {
            "standard": "NIST FIPS 203/204/205",
            "name": "Post-quantum readiness",
            "passed": True,
            "detail": f"PQC references found in {len(pqc_ready)} files" if pqc_ready else "No PQC references found (consider adding PQC migration plan)",
            "recommendation": "Consider adding hybrid PQC support for long-term data protection",
        }

    @staticmethod
    def _iter_files(path: Path):
        skip = {".git", "node_modules", "vendor", "__pycache__", "dist", "build", ".venv", "venv"}
        skip_ext = {".lock", ".min.js", ".map", ".png", ".jpg", ".gif", ".pyc", ".so", ".pdf", ".zip"}
        if path.is_file():
            yield path
        elif path.is_dir():
            for item in path.rglob("*"):
                if item.is_dir() and item.name in skip:
                    continue
                if item.is_file() and item.suffix not in skip_ext:
                    yield item
