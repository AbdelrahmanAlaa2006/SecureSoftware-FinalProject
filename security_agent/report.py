"""Render the review as Markdown and JSON."""
from __future__ import annotations
import json
import os
from datetime import datetime, timezone

from .models import SEVERITY_ORDER

SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}


def _sort_key(f):
    return (SEVERITY_ORDER.get(f.severity, 9),
            0 if f.on_changed_line else 1,
            f.file, f.line_start)


def build_json(findings, statuses, scope, meta) -> dict:
    return {
        "schema": "cyberrange-security-agent/1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scope": scope,
        "meta": meta,
        "scanners": [s.__dict__ for s in statuses],
        "summary": _summary(findings),
        "findings": [f.to_dict() for f in sorted(findings, key=_sort_key)],
    }


def _summary(findings) -> dict:
    actionable = [f for f in findings if f.status == "needs-review" and f.on_changed_line]
    suppressed = [f for f in findings if f.status == "suppressed-false-positive"]
    by_sev = {}
    for f in actionable:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    return {
        "total": len(findings),
        "actionable_in_scope": len(actionable),
        "suppressed_false_positives": len(suppressed),
        "by_severity": by_sev,
    }


def build_markdown(findings, statuses, scope, meta) -> str:
    s = _summary(findings)
    out = []
    out.append("# 🛡️ CyberRange Security Review Agent — Report\n")
    out.append(f"*Generated {datetime.now(timezone.utc).isoformat(timespec='seconds')} · "
               f"scope: `{scope}`*\n")

    # Human-in-the-loop banner.
    out.append("> **Human review required.** This agent assists review; it does not "
               "modify, commit, or merge code. A reviewer must confirm each finding and "
               "approve any false positive.\n")

    # Scanner status (graceful-failure reporting).
    out.append("## Scanners\n")
    out.append("| Scanner | Ran | OK | Detail |")
    out.append("|---|---|---|---|")
    for st in statuses:
        out.append(f"| {st.name} | {'yes' if st.ran else 'no'} | "
                   f"{'✅' if st.ok else '⚠️'} | {st.detail} |")
    not_scanned = [st.name for st in statuses if not st.ran or not st.ok]
    if not_scanned:
        out.append(f"\n> ⚠️ **Not fully scanned:** {', '.join(not_scanned)}. "
                   "Findings below may be incomplete.\n")

    # Summary.
    out.append("\n## Summary\n")
    out.append(f"- Actionable findings in changed lines: **{s['actionable_in_scope']}**")
    out.append(f"- Suppressed (approved false positives): {s['suppressed_false_positives']}")
    out.append(f"- Total raw (incl. out-of-scope/informational): {s['total']}")
    if s["by_severity"]:
        sev = ", ".join(f"{SEV_EMOJI.get(k,'')} {k}: {v}"
                        for k, v in sorted(s["by_severity"].items(),
                                           key=lambda kv: SEVERITY_ORDER.get(kv[0], 9)))
        out.append(f"- By severity: {sev}")

    actionable = [f for f in findings if f.status == "needs-review" and f.on_changed_line]
    other = [f for f in findings if not (f.status == "needs-review" and f.on_changed_line)]

    out.append("\n## Findings (in PR scope)\n")
    if not actionable:
        out.append("_No actionable findings on the changed lines._\n")
    for f in sorted(actionable, key=_sort_key):
        out.append(_finding_md(f))

    if other:
        out.append("\n<details><summary>Out-of-scope & suppressed findings "
                   f"({len(other)})</summary>\n")
        for f in sorted(other, key=_sort_key):
            tag = ("suppressed FP" if f.status == "suppressed-false-positive"
                   else "out-of-scope")
            out.append(f"\n- `{f.finding_id}` **{f.title}** — {f.file}:{f.line_start} "
                       f"({tag}: {f.fp_reason or 'n/a'})")
        out.append("\n</details>\n")

    out.append("\n---\n*Reviewer workflow:* confirm each finding, then either open a fix "
               "or, for a false positive, run "
               "`python -m security_agent approve-fp --fingerprint <id> --file <path> "
               "--reason \"...\" --by <name>` to record an approved suppression.\n")
    return "\n".join(out)


def _finding_md(f) -> str:
    emoji = SEV_EMOJI.get(f.severity, "")
    lines = [
        f"### {emoji} `{f.finding_id}` {f.title}",
        "",
        f"- **File / line:** `{f.file}:{f.line_start}"
        + (f"-{f.line_end}" if f.line_end and f.line_end != f.line_start else "") + "`",
        f"- **Severity / confidence:** {f.severity} / {f.confidence}",
        f"- **STRIDE:** {', '.join(f.stride)}",
        f"- **Detected by:** {', '.join(f.sources)} (rule `{f.rule_id}`)",
        f"- **Why:** {f.stride_reason}",
        f"- **Potential impact:** {f.impact or 'see message'}",
        f"- **Recommended remediation:** {f.remediation or 'see message'}",
    ]
    if f.evidence:
        lines += ["- **Evidence:**", "", "  ```python", f"  {f.evidence.strip()[:200]}", "  ```"]
    if f.fp_reason:
        lines.append(f"- **Validation note:** {f.fp_reason}")
    lines.append(f"- **Human-review status:** {f.status}")
    lines.append("")
    return "\n".join(lines)


def write_reports(findings, statuses, scope, meta, out_dir="security_reports"):
    os.makedirs(out_dir, exist_ok=True)
    md = build_markdown(findings, statuses, scope, meta)
    js = build_json(findings, statuses, scope, meta)
    md_path = os.path.join(out_dir, "security-review.md")
    js_path = os.path.join(out_dir, "security-review.json")
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(md)
    with open(js_path, "w", encoding="utf-8") as fh:
        json.dump(js, fh, indent=2)
        fh.write("\n")
    return md_path, js_path
