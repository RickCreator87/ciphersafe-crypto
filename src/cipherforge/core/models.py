"""Data models for CipherForge."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class AuditFinding:
    severity: Severity
    message: str
    file_path: str | None = None
    line: int | None = None
    rule_id: str = ""
    recommendation: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


@dataclass
class AuditResult:
    findings: list[AuditFinding] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    @property
    def passed(self) -> bool:
        return all(f.severity not in (Severity.CRITICAL, Severity.HIGH) for f in self.findings)

    @property
    def critical(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def total(self) -> int:
        return len(self.findings)

    def to_dict(self) -> dict:
        return {
            "passed": self.passed,
            "total": self.total,
            "critical": self.critical,
            "high": self.high,
            "timestamp": self.timestamp,
            "findings": [f.to_dict() for f in self.findings],
        }
