# CyberRange Security Review Agent

An AI-assisted, **human-in-the-loop** agent that reviews the **changed lines of a
Pull Request** for the CyberRange Flask app. It runs several scanners, normalises
and correlates their output, validates findings against code context, maps them
to **STRIDE**, assigns severity/confidence, and writes **Markdown + JSON**
reports. It helps reviewers find, validate and prioritise issues — it does **not**
replace human review, and it never modifies, commits, or merges code.

## Pipeline

```
scope (PR diff) → scan (bandit, semgrep, pip-audit) → normalise →
correlate duplicates → STRIDE map → contextual validate →
severity/confidence → human-approved false-positive suppression → report
```

| Module | Responsibility |
|--------|----------------|
| `pr_context.py` | Parse `git diff --unified=0` → changed files and added line numbers. |
| `scanners.py` | Run Bandit, Semgrep, pip-audit via `python -m <tool>`; graceful failure; normalise to `Finding`. |
| `models.py` | The common `Finding` schema + stable fingerprint. |
| `correlate.py` | Merge findings from different tools at the same location/category; corroboration raises confidence. |
| `stride.py` | Explainable rule→STRIDE mapping with reason, impact, remediation. |
| `validate.py` | Context heuristics: lower confidence for likely false positives (e.g. test code, parameterised SQL). |
| `severity.py` | Finalise severity/confidence from correlation + STRIDE + scope. |
| `false_positives.py` | Human-approved, file-scoped FP store (`false_positives.json`). |
| `report.py` | Render Markdown + JSON. |
| `agent.py` / `__main__.py` | Orchestration + CLI. |

## Setup

```bash
pip install -r requirements.txt                 # app
pip install -r security_agent/requirements.txt  # scanners (bandit, semgrep, pip-audit)
```

## Usage

```bash
# Review the current branch against origin/main
python -m security_agent review --base origin/main --changed-only

# Review a specific range, write reports to a folder
python -m security_agent review --base origin/main --head HEAD --out security_reports

# Record a human-approved false positive (scoped to a file + fingerprint)
python -m security_agent approve-fp --fingerprint ab12cd \
    --file app.py --reason "query is parameterised; scanner heuristic" --by maya
```

Key options: `--changed-only` (report only findings on changed lines, plus
dependency findings and suppressed FPs), `--semgrep-config` (default `p/python`),
`--fp-store`, `--fail-on {none,critical,high,medium}` (exit non-zero as a signal;
it never edits code).

Reports are written to `security_reports/security-review.md` and `.json`. A
committed example is in `security_reports/sample-security-review.md`.

## GitHub Actions

`.github/workflows/security-review.yml` runs the agent on every `pull_request`,
uploads the report as an artifact, and posts/updates a sticky PR comment. It is
advisory: `--fail-on none`, so it never blocks a merge — a human decides.

## False-positive handling

A finding is suppressed in future reviews only when a human has recorded it in
`false_positives.json` with `approved: true`, a reason, an approver and a file
scope. The agent never approves on its own. Matching is by stable fingerprint
**and** file, so an approval does not leak to unrelated files.

## Limitations

- Static analysis: it reports *potential* issues; a human must confirm each one.
- Changed-line scoping relies on the PR diff; whole-file logic flaws spanning
  unchanged lines may be missed.
- Scanner coverage is only as good as the installed rulesets; Semgrep's
  `p/python` needs network access in CI. Missing/failed scanners are reported,
  not hidden.
- STRIDE mapping is heuristic (rule/keyword based); unmapped findings are flagged
  for manual classification.
- It does not execute the app or perform dynamic/DAST testing.
