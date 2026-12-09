# CyberRange — Security Review Agent&nbsp;

## Objective

Build an AI-assisted security review agent that analyzes GitHub Pull Requests (PRs) for the CyberRange Flask application. It should help reviewers identify, validate, and prioritize security issues—not replace human review.

## Requirements

- Review only files and lines changed in the PR.  
- Run at least two security scanners, such as Bandit, Semgrep, and `pip-audit`.  
- Normalize scanner results into a common finding format and correlate duplicate or related findings.  
- Validate findings using code context; distinguish actionable issues from likely false positives.  
- Map validated findings to STRIDE categories and explain the reasoning.  
- Assign severity and confidence, with supporting evidence.  
- Keep a record of reviewed false positives so they can be recognized in future reviews. False-positive decisions must be human-approved and scoped appropriately.  
- Handle scanner errors or unavailable tools gracefully and report what was not scanned.  
- Generate both Markdown and JSON reports.  
- Integrate with GitHub Actions to run on PR events and upload the report as an artifact. A PR comment or summary may also be provided.  
- Require human review and approval. The agent must not automatically modify, commit, or merge source code.

## Report Contents

Each finding should include:

- Finding ID and title  
- File and line number(s)  
- Severity and confidence  
- Security category / STRIDE mapping  
- Evidence and explanation  
- Potential impact  
- Recommended remediation  
- Human-review status

## Deliverables

- Agent implementation under `security_agent/`  
- GitHub Actions workflow under `.github/workflows/security-review.yml`  
- Generated reports under `security_reports/`  
- Completed `AGENT_CHALLENGE.md`  
- README documentation describing setup, execution, limitations, and how reviewers use the results

## Evaluation Focus

The solution should demonstrate meaningful scanner integration, PR-change awareness, finding correlation, contextual validation, explainable STRIDE mapping, false-positive handling, useful reports, graceful failure handling, and a clear human-in-the-loop workflow.
---

# Implementation (completed)

Package: `security_agent/` · CLI: `python -m security_agent review` ·
Workflow: `.github/workflows/security-review.yml` · Reports: `security_reports/`.

## How each requirement is met

| Requirement | Where | How |
|---|---|---|
| Review only PR-changed files/lines | `pr_context.py` | Parses `git diff --unified=0` into changed files + added line numbers; findings are flagged `on_changed_line`; `--changed-only` limits the report to them. |
| ≥2 scanners (Bandit, Semgrep, pip-audit) | `scanners.py` | All three run via `python -m <tool>` (robust on PATH-less venvs and CI). |
| Normalise to a common format | `models.Finding` | Every scanner result is mapped to one `Finding` dataclass with a stable fingerprint. |
| Correlate duplicates/related | `correlate.py` | Same file + overlapping lines + same STRIDE → merged; corroboration by ≥2 tools raises confidence to high. Dependency findings are never merged by location. |
| Validate with code context | `validate.py` | Reads lines around each finding; lowers confidence for test-code noise and apparently-parameterised SQL; confirms SSTI only when user input reaches the template. |
| STRIDE mapping + reasoning | `stride.py` | Explainable rule/keyword → STRIDE with a reason, impact and remediation per family. |
| Severity + confidence + evidence | `severity.py`, `models.py` | Normalised severity/confidence, bumped by scope and corroboration; the exact offending source line is attached as evidence. |
| False-positive memory, human-approved, scoped | `false_positives.py` + `false_positives.json` | Suppression only when a human recorded `approved: true` with reason/approver; matched by fingerprint **and** file. The agent never self-approves. |
| Graceful scanner failure / report gaps | `scanners.py`, `report.py` | Missing tool, crash, timeout or bad JSON → `ScannerStatus(ok=False)`; the report shows a "Not fully scanned" banner. |
| Markdown + JSON reports | `report.py` | `security-review.md` and `security-review.json`. |
| GitHub Actions on PR + artifact + comment | `security-review.yml` | Runs on `pull_request`, uploads the report artifact, posts/updates a sticky PR comment. |
| Human-in-the-loop; no auto-modify/commit/merge | whole agent | Read-only; `--fail-on` only signals (default `none`), it never edits code. |

## Report contents (per finding)
Finding ID, title, file+line(s), severity, confidence, STRIDE + reason, detecting
tool(s)+rule, evidence line, potential impact, recommended remediation, validation
note, and human-review status. See `security_reports/sample-security-review.md`.

## Demonstration
Run against the vulnerable baseline, the agent flags the real issues on the
changed lines (e.g. the `% `-built SQL in `/login` and `/search`, `debug=True`),
maps them to STRIDE, and lists known-vulnerable dependencies from pip-audit —
while marking test-code hits as low-confidence. Reproduce:

```bash
python -m security_agent review --base "$(git hash-object -t tree /dev/null)" \
    --head <first-commit> --changed-only --out security_reports
```

## Limitations
Static analysis only (no DAST); changed-line scoping can miss cross-line logic
flaws; STRIDE mapping is heuristic; Semgrep's `p/python` needs network in CI.
Missing/failed scanners are reported, never hidden. A human confirms every finding.
