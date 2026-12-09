"""Command-line entry point.

Examples:
    # Review the current branch against origin/main (local)
    python -m security_agent review --base origin/main

    # In GitHub Actions (base comes from GITHUB_BASE_REF automatically)
    python -m security_agent review --changed-only

    # Record a human-approved false positive
    python -m security_agent approve-fp --fingerprint ab12cd34 \
        --file app.py --reason "parameterised; scanner heuristic" --by maya
"""
from __future__ import annotations
import argparse
import sys

from . import agent as agent_mod
from . import false_positives as fp_mod


def _add_review(sub):
    p = sub.add_parser("review", help="review a PR / branch diff")
    p.add_argument("--base", default=None,
                   help="base ref (default: origin/<GITHUB_BASE_REF> or origin/main)")
    p.add_argument("--head", default="HEAD", help="head ref (default: HEAD)")
    p.add_argument("--repo-path", default=".", help="path to the repository root")
    p.add_argument("--out", default="security_reports", help="report output directory")
    p.add_argument("--changed-only", action="store_true",
                   help="report only findings on changed lines (+ suppressed)")
    p.add_argument("--semgrep-config", default=None,
                   help="semgrep --config value (default: p/python or $SEMGREP_CONFIG)")
    p.add_argument("--fp-store", default=fp_mod.DEFAULT_STORE,
                   help="path to the approved false-positive store")
    p.add_argument("--fail-on", default="none",
                   choices=["none", "critical", "high", "medium"],
                   help="exit non-zero if an actionable finding at/above this severity exists")
    p.add_argument("--pr", default=None, help="PR number (metadata only)")


def _add_approve(sub):
    p = sub.add_parser("approve-fp", help="record a human-approved false positive")
    p.add_argument("--fingerprint", required=True)
    p.add_argument("--file", required=True)
    p.add_argument("--reason", required=True)
    p.add_argument("--by", required=True, help="name of the human approving")
    p.add_argument("--fp-store", default=fp_mod.DEFAULT_STORE)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="security_agent",
                                     description="CyberRange security review agent")
    sub = parser.add_subparsers(dest="cmd", required=True)
    _add_review(sub)
    _add_approve(sub)
    args = parser.parse_args(argv)

    if args.cmd == "approve-fp":
        entry = fp_mod.approve(args.fingerprint, args.file, args.reason, args.by,
                               store_path=args.fp_store)
        print(f"Recorded approved false positive {entry['fingerprint']} "
              f"for {entry['file']} by {entry['approved_by']}.")
        return 0

    # review
    result = agent_mod.review(args, cwd=args.repo_path)
    s = result["summary"]
    print(f"Report: {result['md']}  |  {result['json']}")
    print(f"Actionable in scope: {s['actionable_in_scope']}  "
          f"(suppressed FPs: {s['suppressed_false_positives']}, total raw: {s['total']})")
    for st in result["statuses"]:
        if not (st.ran and st.ok):
            print(f"  scanner not fully run: {st.name} — {st.detail}")

    # Gate (never auto-fixes; only signals the human/CI).
    order = {"critical": 0, "high": 1, "medium": 2}
    if args.fail_on != "none":
        threshold = order[args.fail_on]
        worst = min((order.get(f.severity, 9) for f in result["findings"]
                     if f.status == "needs-review" and f.on_changed_line), default=9)
        if worst <= threshold:
            print(f"::warning::actionable finding at/above '{args.fail_on}' present.")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
