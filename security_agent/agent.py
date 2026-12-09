"""Orchestrate the review pipeline.

Pipeline: scope → scan → normalise → correlate → STRIDE map → validate →
severity/confidence → false-positive suppression → report.
The agent only reads and reports. It never writes to the reviewed code.
"""
from __future__ import annotations
import os

from . import scanners, correlate as corr, stride as stride_mod, validate as validate_mod
from . import severity as sev_mod, false_positives as fp_mod, report as report_mod
from .pr_context import resolve_scope


def review(args, cwd="."):
    cwd = os.path.abspath(cwd)
    base, head, changed, scope = resolve_scope(args, cwd)
    changed_paths = [cf.path for cf in changed]

    # 1) Run scanners (graceful failure inside).
    raw, statuses = scanners.run_all(changed_paths, cwd,
                                     semgrep_config=getattr(args, "semgrep_config", None))

    # 2) Mark which findings fall on the PR's changed lines.
    changed_map = {cf.path: cf for cf in changed}
    for f in raw:
        cf = changed_map.get(f.file)
        f.on_changed_line = bool(cf and cf.covers(f.line_start, f.line_end))
        f.compute_fingerprint()

    # 3) STRIDE mapping (needed before correlation, which uses categories).
    for f in raw:
        stride_mod.map_stride(f)

    # 4) Correlate duplicates across scanners.
    findings = corr.correlate(raw)

    # 5) Contextual validation + severity/confidence finalisation.
    for f in findings:
        validate_mod.validate(f, cwd)
        sev_mod.finalise(f)

    # 6) Human-approved false-positive suppression.
    fp_entries = fp_mod.load(getattr(args, "fp_store", fp_mod.DEFAULT_STORE))
    for f in findings:
        suppressed, reason = fp_mod.is_suppressed(f, fp_entries)
        if suppressed:
            f.status = "suppressed-false-positive"
            f.fp_reason = reason

    # 7) Optionally restrict the report to PR-scope only.
    if getattr(args, "changed_only", False):
        # Keep in-scope findings, suppressed FPs, and dependency findings
        # (pip-audit is repo-level, not tied to a changed source line).
        findings = [f for f in findings
                    if f.on_changed_line or f.status == "suppressed-false-positive"
                    or f.tool == "pip-audit"]

    meta = {
        "base": base, "head": head,
        "changed_files": changed_paths,
        "pr": os.environ.get("GITHUB_REF_NAME") or getattr(args, "pr", None),
        "repo": os.environ.get("GITHUB_REPOSITORY", ""),
    }
    out_dir = getattr(args, "out", "security_reports")
    md_path, js_path = report_mod.write_reports(findings, statuses, scope, meta, out_dir)

    summary = report_mod._summary(findings)
    return {
        "md": md_path, "json": js_path,
        "summary": summary,
        "statuses": statuses,
        "findings": findings,
    }
