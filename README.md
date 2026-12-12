# CyberRange — Secure Software Development Final Project

Product security review of **CyberRange**, a deliberately vulnerable Flask CTF
platform. This repository contains the vulnerable app, a full threat model and
findings report, the fixes (each on its own branch / PR with regression tests),
CI, and an AI-assisted **Security Review Agent**.

> ⚠️ **Run locally only.** The app in its original form is intentionally insecure.
> Use only on localhost or an isolated teaching VM. Never deploy it publicly and
> never commit real credentials or personal data.

## Repository layout

| Path | What |
|------|------|
| `app.py` | The CyberRange Flask application (being hardened). |
| `docs/threat-model.md` | Assets, entry points, trust boundaries, Level 1 DFD, STRIDE table. |
| `docs/findings.md` | 15 findings with reproduction, STRIDE, severity, remediation, regression refs. |
| `docs/evidence/` | `prove_findings.py` PoC + captured before-fix validation output. |
| `docs/ms-tmt/` | Microsoft Threat Modeling Tool model + review notes. |
| `tests/` | Smoke test + one regression test file per fixed finding. |
| `security_agent/` | The PR security review agent (see its own README). |
| `security_reports/` | Generated reports (`sample-security-review.md` is a committed example). |
| `.github/workflows/` | `tests.yml` (pytest on push/PR) and `security-review.yml` (agent on PRs). |

## Setup

Requires Python 3.10+.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python app.py        # http://127.0.0.1:5000  (SQLite DB auto-created)
```

### Demo accounts
| Username | Password | Role |
|---|---|---|
| admin | AdminPass!2026 | admin |
| maya | MayaPass!2026 | player |
| omar | OmarPass!2026 | player |
| sara | SaraPass!2026 | author |

## Running the tests

```bash
pip install pytest
pytest -q          # smoke + all regression tests for the fixed findings
```

## Validating findings (reproducible evidence)

```bash
python app.py                                   # terminal 1
python docs/evidence/prove_findings.py          # terminal 2 — prints PASS per reproduced issue
```

## Security review agent

```bash
pip install -r security_agent/requirements.txt
python -m security_agent review --base origin/main --changed-only
```

Runs Bandit + Semgrep + pip-audit on the PR's changed lines, correlates and
validates findings, maps them to STRIDE, and writes `security_reports/`. See
[`security_agent/README.md`](security_agent/README.md). It is **advisory and
human-in-the-loop**: it never modifies, commits, or merges code.

## How reviewers use this

1. Read `docs/threat-model.md` and `docs/findings.md`.
2. For each finding: confirm it (PoC / the agent's report), then fix it on a
   branch with an Issue + PR + regression test.
3. The agent comments on each PR; a human confirms every finding and approves any
   false positive (`python -m security_agent approve-fp ...`). The agent never
   merges — a maintainer does, after review.

## Fix workflow (branches → issues → PRs)

Each finding (or group) is fixed on a dedicated branch with a GitHub Issue, a
Pull Request that closes it, and regression tests. A PR is merged only after a
team member has reviewed it.
See the repository's Issues and Pull Requests for the full history.
