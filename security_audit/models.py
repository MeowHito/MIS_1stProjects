"""Shared data models for the audit toolkit."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any


SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
SEVERITY_WEIGHTS = {"Critical": 20, "High": 10, "Medium": 5, "Low": 2, "Info": 0}


@dataclass
class Finding:
    """A single security finding.

    Kept dict-compatible (via ``as_dict`` / ``from_dict``) with the original
    tool so existing checks and the report can share one shape.
    """

    issue: str
    severity: str
    category: str
    impact: str = ""
    recommendation: str = ""
    # Where the finding was observed (URL / parameter / header).
    location: str = ""
    # 0.0-1.0 confidence that this is a true positive.
    confidence: float = 0.5
    # How the finding was produced: "passive", "active", "agent", "cve", "browser".
    source: str = "passive"
    # Free-form evidence (matched payload, response snippet, cURL PoC, ...).
    evidence: str = ""
    # Validation verdict from the PoC agent: "unverified" | "confirmed" | "false_positive".
    validation: str = "unverified"
    # Optional structured extras (CVE id, EPSS score, references, ...).
    meta: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        known = {f: data.get(f) for f in cls.__dataclass_fields__ if f in data}
        # Preserve unknown keys inside meta so nothing is silently lost.
        extra = {k: v for k, v in data.items() if k not in cls.__dataclass_fields__}
        if extra:
            known.setdefault("meta", {})
            known["meta"] = {**(known.get("meta") or {}), **extra}
        return cls(**known)  # type: ignore[arg-type]


@dataclass
class Endpoint:
    """A crawled URL plus the input surface discovered on it."""

    url: str
    method: str = "GET"
    # Query/body parameter names.
    params: list[str] = field(default_factory=list)
    # Forms as {action, method, inputs:[names]}.
    forms: list[dict[str, Any]] = field(default_factory=list)
    status: int = 0
    content_type: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TargetResult:
    """Everything learned about a single target."""

    url: str
    findings: list[Finding] = field(default_factory=list)
    endpoints: list[Endpoint] = field(default_factory=list)
    technologies: list[dict[str, Any]] = field(default_factory=list)
    scanned_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    # Populated by the history module after comparing with the previous scan.
    regression: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "findings": [f.as_dict() for f in self.findings],
            "endpoints": [e.as_dict() for e in self.endpoints],
            "technologies": self.technologies,
            "scanned_at": self.scanned_at,
            "regression": self.regression,
        }


def calculate_security_score(findings: list[Finding]) -> int:
    """Security score 0-100 (higher is safer)."""
    if not findings:
        return 100
    deduction = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    return max(0, 100 - deduction)


def get_risk_level(score: int) -> tuple[str, str]:
    """Return (label, hex_color) for a score."""
    if score >= 90:
        return "Low Risk", "#22c55e"
    if score >= 70:
        return "Medium Risk", "#f59e0b"
    if score >= 50:
        return "High Risk", "#f97316"
    return "Critical Risk", "#ef4444"


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts
