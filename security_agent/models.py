"""Common, normalised finding model shared across all scanners."""
from __future__ import annotations
import hashlib
from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class Finding:
    # Identity
    tool: str                      # bandit | semgrep | pip-audit
    rule_id: str                   # scanner rule/test id (e.g. B608, python.lang...)
    title: str
    file: str
    line_start: int
    line_end: int
    message: str

    # Normalised assessment (filled by the pipeline)
    severity: str = "unknown"      # critical | high | medium | low | info
    confidence: str = "unknown"    # high | medium | low
    stride: list = field(default_factory=list)   # e.g. ["Information Disclosure"]
    stride_reason: str = ""
    impact: str = ""
    remediation: str = ""
    evidence: str = ""             # the offending source line(s)

    # Workflow
    on_changed_line: bool = False
    sources: list = field(default_factory=list)  # tools that corroborate (correlation)
    status: str = "needs-review"   # needs-review | suppressed-false-positive
    fp_reason: str = ""

    finding_id: str = ""           # stable, human-facing id (e.g. SA-ab12cd)
    fingerprint: str = ""          # stable hash for correlation + FP matching

    def compute_fingerprint(self) -> str:
        """Stable across runs: tool-independent location + rule identity.

        Deliberately excludes the exact line number's surrounding churn so that a
        finding keeps the same fingerprint if unrelated lines shift. We hash the
        file, the rule id and the evidence text (normalised)."""
        basis = f"{self.file}|{self.rule_id}|{(self.evidence or self.title).strip()}"
        self.fingerprint = hashlib.sha1(basis.encode("utf-8", "ignore")).hexdigest()[:12]
        if not self.finding_id:
            self.finding_id = "SA-" + self.fingerprint[:6]
        return self.fingerprint

    def to_dict(self) -> dict:
        return asdict(self)


# Canonical severity ordering for sorting / reporting.
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


def normalise_severity(raw: Optional[str]) -> str:
    if not raw:
        return "unknown"
    r = str(raw).strip().lower()
    return {
        "error": "high", "warning": "medium", "info": "low", "note": "low",
        "critical": "critical", "high": "high", "medium": "medium",
        "moderate": "medium", "low": "low", "blocker": "critical",
    }.get(r, r if r in SEVERITY_ORDER else "unknown")


def normalise_confidence(raw: Optional[str]) -> str:
    if not raw:
        return "medium"
    r = str(raw).strip().lower()
    return {"high": "high", "medium": "medium", "low": "low"}.get(r, "medium")
