"""Assign a final severity and confidence from scanner data + context signals."""
from __future__ import annotations
from .models import SEVERITY_ORDER

# STRIDE categories that tend to be higher impact when confirmed.
HIGH_IMPACT = {"Elevation of Privilege", "Information Disclosure"}


def finalise(finding) -> None:
    """Adjust severity/confidence using correlation and STRIDE in place."""
    # Corroboration by multiple tools → at least high confidence.
    if len(finding.sources) >= 2 and finding.confidence != "high":
        finding.confidence = "high"

    # Elevation of Privilege / RCE-style issues on changed lines → bump severity.
    if set(finding.stride) & HIGH_IMPACT and finding.on_changed_line:
        if SEVERITY_ORDER.get(finding.severity, 9) > SEVERITY_ORDER["high"]:
            finding.severity = "high"

    # Out-of-scope findings are informational regardless of raw severity.
    if not finding.on_changed_line and finding.severity in ("critical", "high"):
        finding.severity = finding.severity  # keep raw, but report marks it out-of-scope

    if finding.severity == "unknown":
        finding.severity = "medium"
