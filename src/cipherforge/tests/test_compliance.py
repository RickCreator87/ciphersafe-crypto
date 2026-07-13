"""Tests for compliance checker."""

from pathlib import Path
from cipherforge.core.compliance import ComplianceChecker


def test_banned_algorithms_detected(tmp_path: Path):
    (tmp_path / "bad.py").write_text('result = md5(data)\nresult2 = des_encrypt(key, data)\n')
    checker = ComplianceChecker()
    result = checker.check(tmp_path)
    banned = next(c for c in result["checks"] if c["name"] == "Banned algorithms")
    assert not banned["passed"]


def test_clean_project_passes(tmp_path: Path):
    (tmp_path / "good.py").write_text('result = hashlib.sha256(data).hexdigest()\n')
    checker = ComplianceChecker()
    result = checker.check(tmp_path)
    assert result["passed"]


def test_weak_rng_detected(tmp_path: Path):
    (tmp_path / "bad.py").write_text('import random\nx = random.random()\n')
    checker = ComplianceChecker()
    result = checker.check(tmp_path)
    rng = next(c for c in result["checks"] if c["name"] == "Cryptographic randomness")
    assert not rng["passed"]


def test_pqc_readiness(tmp_path: Path):
    (tmp_path / "pqc.py").write_text('# Using Dilithium3 for post-quantum safety\n')
    checker = ComplianceChecker()
    result = checker.check(tmp_path)
    pqc = next(c for c in result["checks"] if c["name"] == "Post-quantum readiness")
    assert "PQC references found" in pqc["detail"]
