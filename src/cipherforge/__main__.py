"""CipherForge CLI entry point."""

import sys
import json
import argparse
import hashlib
from pathlib import Path

from cipherforge import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cipherforge",
        description="CipherForge - Safe Cryptographic Primitives for Developers",
        epilog="For more information: https://github.com/cipherforge/cipherforge",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", help="Available commands")

    # --- hash ---
    hash_p = sub.add_parser("hash", help="Generate cryptographic hashes")
    hash_p.add_argument("input", help="File path or string to hash")
    hash_p.add_argument("--algo", choices=["sha256", "sha384", "sha512", "blake2b", "blake3"], default="sha256")
    hash_p.add_argument("--file", action="store_true", help="Treat input as file path")

    # --- encrypt / decrypt ---
    enc_p = sub.add_parser("encrypt", help="Encrypt data with safe defaults (AES-256-GCM)")
    enc_p.add_argument("input", nargs="?", help="File or string to encrypt")
    enc_p.add_argument("-o", "--output", help="Output file")
    enc_p.add_argument("-p", "--password", help="Password for key derivation")

    dec_p = sub.add_parser("decrypt", help="Decrypt AES-256-GCM encrypted data")
    dec_p.add_argument("input", nargs="?", help="File to decrypt")
    dec_p.add_argument("-o", "--output", help="Output file")
    dec_p.add_argument("-p", "--password", help="Password for key derivation")

    # --- sign / verify ---
    sign_p = sub.add_parser("sign", help="Sign data with Ed25519")
    sign_p.add_argument("input", nargs="?", help="File or string to sign")
    sign_p.add_argument("--key", required=True, help="Private key file (PEM)")

    verify_p = sub.add_parser("verify", help="Verify Ed25519 signature")
    verify_p.add_argument("input", nargs="?", help="File to verify")
    verify_p.add_argument("--key", required=True, help="Public key file (PEM)")
    verify_p.add_argument("--signature", required=True, help="Signature file")

    # --- keygen ---
    keygen_p = sub.add_parser("keygen", help="Generate cryptographic key pairs")
    keygen_p.add_argument("--algo", choices=["ed25519", "x25519", "pqc-dilithium", "pqc-kyber"], default="ed25519")
    keygen_p.add_argument("-o", "--output", default=".", help="Output directory")
    keygen_p.add_argument("--name", default="keypair", help="Key file name prefix")

    # --- audit ---
    audit_p = sub.add_parser("audit", help="Audit code for crypto usage issues")
    audit_p.add_argument("path", nargs="?", default=".", help="Path to scan")
    audit_p.add_argument("-f", "--format", choices=["json", "text"], default="text")

    # --- pqc ---
    pqc_p = sub.add_parser("pqc", help="Post-quantum cryptography operations")
    pqc_sub = pqc_p.add_subparsers(dest="pqc_command")
    pqc_sub.add_parser("info", help="Show PQC algorithm status and recommendations")
    pqc_sub.add_parser("keygen", help="Generate PQC key pair")

    # --- compliance ---
    comp_p = sub.add_parser("compliance", help="Check crypto compliance (NIST, CNSA 2.0)")
    comp_p.add_argument("path", nargs="?", default=".", help="Path to check")
    comp_p.add_argument("-f", "--format", choices=["json", "text"], default="text")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    if args.command == "hash":
        return cmd_hash(args)
    elif args.command == "encrypt":
        return cmd_encrypt(args)
    elif args.command == "decrypt":
        return cmd_decrypt(args)
    elif args.command == "sign":
        return cmd_sign(args)
    elif args.command == "verify":
        return cmd_verify(args)
    elif args.command == "keygen":
        return cmd_keygen(args)
    elif args.command == "audit":
        return cmd_audit(args)
    elif args.command == "pqc":
        return cmd_pqc(args)
    elif args.command == "compliance":
        return cmd_compliance(args)

    parser.print_help()
    return 1


def cmd_hash(args) -> int:
    from cipherforge.operations.hashing import Hasher
    hasher = Hasher()
    if args.file:
        result = hasher.hash_file(Path(args.input), args.algo)
    else:
        result = hasher.hash_string(args.input, args.algo)
    print(json.dumps(result, indent=2))
    return 0


def cmd_encrypt(args) -> int:
    from cipherforge.operations.encryption import SymmetricCipher
    cipher = SymmetricCipher()
    if not args.password:
        print("Error: --password required")
        return 1
    if args.file or (args.input and Path(args.input).exists()):
        result = cipher.encrypt_file(Path(args.input), args.password, Path(args.output) if args.output else None)
    else:
        result = cipher.encrypt_string(args.input or "", args.password)
    print(json.dumps(result, indent=2))
    return 0


def cmd_decrypt(args) -> int:
    from cipherforge.operations.encryption import SymmetricCipher
    cipher = SymmetricCipher()
    if not args.password:
        print("Error: --password required")
        return 1
    result = cipher.decrypt_file(Path(args.input), args.password, Path(args.output) if args.output else None)
    if result.get("error"):
        print(f"Error: {result['error']}")
        return 1
    print(f"Decrypted successfully: {result.get('bytes_written', 0)} bytes")
    return 0


def cmd_sign(args) -> int:
    from cipherforge.operations.signing import Signer
    signer = Signer()
    data = Path(args.input).read_bytes() if args.input and Path(args.input).exists() else (args.input or "").encode()
    result = signer.sign(data, args.key)
    print(json.dumps(result, indent=2))
    return 0


def cmd_verify(args) -> int:
    from cipherforge.operations.signing import Signer
    signer = Signer()
    data = Path(args.input).read_bytes() if args.input and Path(args.input).exists() else (args.input or "").encode()
    sig = Path(args.signature).read_bytes()
    result = signer.verify(data, sig, args.key)
    print(json.dumps(result, indent=2))
    return 0 if result["valid"] else 1


def cmd_keygen(args) -> int:
    from cipherforge.operations.keygen import KeyGenerator
    gen = KeyGenerator()
    result = gen.generate(args.algo, args.output, args.name)
    print(json.dumps(result, indent=2))
    return 0


def cmd_audit(args) -> int:
    from cipherforge.core.auditor import CryptoAuditor
    auditor = CryptoAuditor()
    result = auditor.audit(Path(args.path))
    if args.format == "json":
        print(json.dumps(result, indent=2))
    else:
        for finding in result["findings"]:
            sym = "!!" if finding["severity"] == "critical" else "! " if finding["severity"] == "high" else "- "
            print(f"  {sym}{finding['severity'].upper():8s} {finding['message']}")
            print(f"           {finding.get('recommendation', '')}")
        print(f"\n  {result['total']} findings ({result['critical']} critical, {result['high']} high)")
    return 1 if result["critical"] > 0 else 0


def cmd_pqc(args) -> int:
    from cipherforge.operations.pqc import PQCCrypto
    pqc = PQCCrypto()
    if args.pqc_command == "info":
        info = pqc.algorithm_info()
        print(json.dumps(info, indent=2))
    elif args.pqc_command == "keygen":
        result = pqc.generate_keypair()
        print(json.dumps(result, indent=2))
    else:
        print("Use: cipherforge pqc info | cipherforge pqc keygen")
    return 0


def cmd_compliance(args) -> int:
    from cipherforge.core.compliance import ComplianceChecker
    checker = ComplianceChecker()
    result = checker.check(Path(args.path))
    if args.format == "json":
        print(json.dumps(result, indent=2))
    else:
        for check in result["checks"]:
            status = "PASS" if check["passed"] else "FAIL"
            print(f"  [{status}] {check['standard']}: {check['name']}")
            if not check["passed"]:
                print(f"    -> {check.get('recommendation', '')}")
        print(f"\n  Verdict: {'PASS' if result['passed'] else 'FAIL'}")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
