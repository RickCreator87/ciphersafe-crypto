"""Crypto auditor — scans code for insecure crypto usage patterns."""

from __future__ import annotations

import re
from pathlib import Path

from cipherforge.core.config import BANNED_ALGORITHMS
from cipherforge.core.models import AuditFinding, AuditResult, Severity

# Patterns that indicate crypto misuse
INSECURE_PATTERNS = [
    {
        "pattern": re.compile(r"""(?:MD5|md5)\s*[=(]"""),
        "rule_id": "CRYPTO-MD5",
        "message": "MD5 is cryptographically broken",
        "severity": Severity.CRITICAL,
        "recommendation": "Replace MD5 with SHA-256 or BLAKE2b",
    },
    {
        "pattern": re.compile(r"""(?:SHA1|sha1)\s*[=(]"""),
        "rule_id": "CRYPTO-SHA1",
        "message": "SHA-1 is deprecated for security use",
        "severity": Severity.HIGH,
        "recommendation": "Replace SHA-1 with SHA-256 or SHA-384",
    },
    {
        "pattern": re.compile(r"""(?:DES|des)\s*[=(]"""),
        "rule_id": "CRYPTO-DES",
        "message": "DES is broken (56-bit key)",
        "severity": Severity.CRITICAL,
        "recommendation": "Replace DES with AES-256-GCM",
    },
    {
        "pattern": re.compile(r"""(?:3DES|TripleDES|triple_des|triple\.des)"""),
        "rule_id": "CRYPTO-3DES",
        "message": "3DES is deprecated (NIST SP 800-67)",
        "severity": Severity.CRITICAL,
        "recommendation": "Replace 3DES with AES-256-GCM",
    },
    {
        "pattern": re.compile(r"""(?:RC4|rc4|ARC4|arc4)"""),
        "rule_id": "CRYPTO-RC4",
        "message": "RC4 is broken and prohibited",
        "severity": Severity.CRITICAL,
        "recommendation": "Replace RC4 with AES-256-GCM or ChaCha20-Poly1305",
    },
    {
        "pattern": re.compile(r"""ECB\s"""),
        "rule_id": "CRYPTO-ECB",
        "message": "ECB mode leaks patterns in plaintext",
        "severity": Severity.HIGH,
        "recommendation": "Use GCM, CCM, or ChaCha20-Poly1305 instead of ECB",
    },
    {
        "pattern": re.compile(r"""(?:RSA|rsa)\s*[=(]\s*\d{3,4}\b"""),
        "rule_id": "CRYPTO-WEAK-RSA",
        "message": "RSA key size may be too small",
        "severity": Severity.HIGH,
        "recommendation": "Use RSA-4096 or migrate to Ed25519/ECDSA-P384",
    },
    {
        "pattern": re.compile(r"""random\.random\(\)"""),
        "rule_id": "CRYPTO-WEAK-RNG",
        "message": "random.random() is not cryptographically secure",
        "severity": Severity.CRITICAL,
        "recommendation": "Use os.urandom() or secrets.token_bytes() for crypto operations",
    },
    {
        "pattern": re.compile(r"""(?:randint|choice|shuffle|sample)\s*\("""),
        "rule_id": "CRYPTO-WEAK-RNG-2",
        "message": "random module functions are not cryptographically secure",
        "severity": Severity.HIGH,
        "recommendation": "Use the secrets module for cryptographic randomness",
    },
    {
        "pattern": re.compile(r"""(?:Base64\.encode|base64\.b64encode)\s*\(\s*(?:password|secret|key)"""),
        "rule_id": "CRYPTO-ENCODE-SECRET",
        "message": "Base64 encoding is NOT encryption — secrets are visible",
        "severity": Severity.HIGH,
        "recommendation": "Use proper encryption (AES-256-GCM) for sensitive data",
    },
    {
        "pattern": re.compile(r"""(?:SHA256|sha256)\s*\(\s*(?:password|secret|key)\s*\)"""),
        "rule_id": "CRYPTO-WEAK-HASH-PASSWORD",
        "message": "Raw SHA-256 is not suitable for password hashing",
        "severity": Severity.HIGH,
        "recommendation": "Use bcrypt, scrypt, or Argon2id for password hashing",
    },
    {
        "pattern": re.compile(r"""(?:bcrypt|scrypt|argon2)\s*\(\s*(?:password|secret)"""),
        "rule_id": "CRYPTO-GOOD-HASH",
        "message": "Good: Using password-specific hashing",
        "severity": Severity.INFO,
        "recommendation": "",
    },
]

SKIP_DIRS = {".git", "node_modules", "vendor", "__pycache__", "dist", "build", ".venv", "venv", ".tox"}
SKIP_EXTENSIONS = {".lock", ".min.js", ".map", ".png", ".jpg", ".gif", ".ico", ".svg", ".woff", ".ttf", ".pdf", ".zip", ".pyc", ".so"}


class CryptoAuditor:
    """Scans code for insecure cryptographic usage patterns."""

    def __init__(self) -> None:
        pass

    def audit(self, path: Path) -> dict:
        """Audit a file or directory for crypto issues."""
        result = AuditResult()

        if path.is_file():
            self._scan_file(path, result)
        elif path.is_dir():
            for item in sorted(path.rglob("*")):
                if item.is_dir() and item.name in SKIP_DIRS:
                    continue
                if item.is_file() and item.suffix not in SKIP_EXTENSIONS:
                    if not any(part.startswith(".") for part in item.parts):
                        self._scan_file(item, result)

        return result.to_dict()

    def _scan_file(self, path: Path, result: AuditResult) -> None:
        try:
            content = path.read_text(errors="ignore")
        except (PermissionError, OSError):
            return

        lines = content.split("\n")
        for line_num, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue

            for rule in INSECURE_PATTERNS:
                if rule["pattern"].search(line):
                    result.findings.append(AuditFinding(
                        severity=rule["severity"],
                        message=f"{rule['message']}",
                        file_path=str(path),
                        line=line_num,
                        rule_id=rule["rule_id"],
                        recommendation=rule["recommendation"],
                    ))
