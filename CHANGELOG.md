# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Added
- Safe symmetric encryption (AES-256-GCM with PBKDF2-SHA512)
- Safe hashing (SHA-256/384/512, BLAKE2b) with banned algorithm enforcement
- Ed25519 digital signatures and X25519 key exchange
- Cryptographic key generation (Ed25519, X25519, PQC placeholders)
- HMAC with constant-time verification
- Crypto codebase auditing (12 insecure patterns)
- NIST SP 800-57, CNSA 2.0, OWASP compliance checking
- Post-quantum cryptography algorithm information and status
- Privacy tools (tokens, anonymization, secure comparison, salt generation)
- CLI with 9 commands
- Comprehensive documentation and governance
