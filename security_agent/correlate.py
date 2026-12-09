"""Correlate duplicate / related findings reported by different scanners.

Two findings are considered the same issue when they are in the same file, their
line ranges overlap (or sit within a small window), and they map to the same
STRIDE category. The merged finding keeps the highest severity/confidence and
records every tool that reported it in `sources` (used to raise confidence).
"""
from __future__ import annotations
from .models import SEVERITY_ORDER

WINDOW = 3  # lines of slack when matching two findings' locations


def _overlap(a, b) -> bool:
    if a.file != b.file:
        return False
    # Dependency findings (pip-audit) are not line-based (line 0). Only merge
    # them when they are literally the same advisory, never by location.
    if a.line_start == 0 or b.line_start == 0:
        return a.rule_id == b.rule_id and a.evidence == b.evidence
    return not (a.line_end + WINDOW < b.line_start or b.line_end + WINDOW < a.line_start)


def _same_category(a, b) -> bool:
    return bool(set(a.stride) & set(b.stride))


def _more_severe(a, b):
    return a if SEVERITY_ORDER.get(a.severity, 9) <= SEVERITY_ORDER.get(b.severity, 9) else b


def correlate(findings: list) -> list:
    """Merge corroborating findings; return the deduplicated list."""
    merged: list = []
    for f in findings:
        f.sources = sorted(set(f.sources) | {f.tool})
        placed = False
        for m in merged:
            if _overlap(f, m) and (_same_category(f, m) or f.rule_id == m.rule_id):
                keep = _more_severe(m, f)
                drop = f if keep is m else m
                keep.sources = sorted(set(keep.sources) | set(drop.sources) | {f.tool, m.tool})
                # Corroboration by an independent tool raises confidence.
                if len(keep.sources) >= 2:
                    keep.confidence = "high"
                keep.message = keep.message or drop.message
                keep.evidence = keep.evidence or drop.evidence
                if keep is f and m in merged:
                    merged[merged.index(m)] = keep
                placed = True
                break
        if not placed:
            merged.append(f)
    return merged
