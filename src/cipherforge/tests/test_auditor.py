"""Tests for crypto auditor."""

from pathlib import Path
from cipherforge.core.auditor import CryptoAuditor


def test_detect_md5(sample_code_dir: Path):
    auditor = CryptoAuditor()
    result = auditor.audit(sample_code_dir)
    md5_findings = [f for f in result["findings"] if f["rule_id"] == "CRYPTO-MD5"]
    assert len(md5_findings) >= 1


def test_detect_weak_rng(sample_code_dir: Path):
    auditor = CryptoAuditor()
    result = auditor.audit(sample_code_dir)
    rng_findings = [f for f in result["findings"] if "WEAK-RNG" in f["rule_id"]]
    assert len(rng_findings) >= 1


def test_detect_sha_password_hash(sample_code_dir: Path):
    auditor = CryptoAuditor()
    result = auditor.audit(sample_code_dir)
    hash_findings = [f for f in result["findings"] if "HASH-PASSWORD" in f["rule_id"]]
    assert len(hash_findings) >= 1


def test_clean_code_no_findings(clean_code_dir: Path):
    auditor = CryptoAuditor()
    result = auditor.audit(clean_code_dir)
    critical = [f for f in result["findings"] if f["severity"] == "critical"]
    assert len(critical) == 0


def test_audit_single_file(tmp_path: Path):
    (tmp_path / "bad.py").write_text('hashlib.md5(data)\n')
    auditor = CryptoAuditor()
    result = auditor.audit(tmp_path / "bad.py")
    assert result["total"] >= 1
