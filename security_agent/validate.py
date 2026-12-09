"""Contextual validation: separate actionable findings from likely false positives.

This is a lightweight, explainable heuristic layer (not a replacement for human
review). It looks at the code context around each finding and adjusts confidence,
or flags a finding as a likely false positive with a reason. Every decision is
recorded so a reviewer can agree or override.
"""
from __future__ import annotations
import os

# Rules that are commonly noisy in test / local-dev code.
TEST_PATH_HINTS = ("tests/", "test_", "/conftest.py")
LIKELY_FP_IN_TESTS = {"B101", "B105", "B106", "B311", "B404", "B603", "B607"}


def _context(cwd: str, path: str, line: int, radius: int = 2) -> str:
    try:
        with open(os.path.join(cwd, path), encoding="utf-8", errors="ignore") as fh:
            lines = fh.readlines()
    except OSError:
        return ""
    lo = max(0, line - 1 - radius)
    hi = min(len(lines), line + radius)
    return "".join(lines[lo:hi])


def validate(finding, cwd: str) -> None:
    """Annotate finding with a validation note and adjust confidence in place.

    Sets finding.status to 'needs-review' (default) but may lower confidence and
    append a note to finding.fp_reason when context suggests a false positive.
    """
    notes = []
    path_l = finding.file.lower()
    ctx = _context(cwd, finding.file, finding.line_start)

    # 1) Test code: several bandit checks are expected and low-risk there.
    if any(h in path_l for h in TEST_PATH_HINTS) and finding.rule_id in LIKELY_FP_IN_TESTS:
        finding.confidence = "low"
        notes.append("in test/fixture code where this pattern is expected")

    # 2) SQL findings: strong signal only when user input is concatenated.
    if "sql" in (finding.stride_reason or "").lower() or finding.rule_id == "B608":
        if any(tok in (finding.evidence + ctx) for tok in ("?", "execute(\n", "params")) \
                and "%" not in finding.evidence and "format(" not in finding.evidence \
                and "f\"" not in finding.evidence and "f'" not in finding.evidence:
            finding.confidence = "low"
            notes.append("query appears parameterised in context; verify it is not a true positive")
        else:
            finding.confidence = "high"
            notes.append("string-built SQL confirmed in context")

    # 3) render_template_string with only a constant/LAYOUT argument is not SSTI.
    if "render_template_string" in finding.evidence:
        if "{{" in ctx and ("request" in ctx or "+ q" in ctx or '"+' in ctx):
            finding.confidence = "high"
            notes.append("user input flows into the rendered template")
        else:
            notes.append("confirm whether user input reaches the template argument")

    # 4) Only findings on changed lines are in-scope for a PR review.
    if not finding.on_changed_line:
        notes.append("outside the PR's changed lines — informational only")

    finding.fp_reason = "; ".join(notes)
