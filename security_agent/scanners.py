"""Run security scanners and normalise their output into Finding objects.

Each scanner is wrapped so that a missing tool, a crash, or malformed output is
caught and reported as a ScannerStatus rather than aborting the review
(requirement: handle scanner errors / unavailable tools gracefully).
"""
from __future__ import annotations
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass

from .models import Finding, normalise_severity, normalise_confidence


@dataclass
class ScannerStatus:
    name: str
    ran: bool
    ok: bool
    detail: str = ""


# Map a scanner's CLI name to its importable module (for `python -m <module>`).
_MODULES = {"bandit": "bandit", "semgrep": "semgrep", "pip-audit": "pip_audit"}


def _tool_available(name: str) -> bool:
    if shutil.which(name):
        return True
    mod = _MODULES.get(name)
    return bool(mod and importlib.util.find_spec(mod))


def _venv_script(name: str) -> str | None:
    """The tool's console script installed next to the running Python, if any."""
    exe = name + (".exe" if os.name == "nt" else "")
    path = os.path.join(os.path.dirname(sys.executable), exe)
    return path if os.path.isfile(path) else None


def _cmd(name: str) -> list[str]:
    """Prefer the console script on PATH, then the one in this venv, then
    `python -m <module>`.

    The venv lookup matters when the venv is not activated: newer Semgrep
    releases refuse `python -m semgrep` (exit 2, empty output), so the console
    script is the only form that runs.
    """
    if shutil.which(name):
        return [name]
    script = _venv_script(name)
    if script:
        return [script]
    return [sys.executable, "-m", _MODULES.get(name, name)]


def _no_output(name: str, proc) -> ScannerStatus | None:
    """A scanner that printed no JSON did not run properly, whatever its exit
    code. Report it as a failure instead of as a clean scan with 0 results."""
    if (proc.stdout or "").strip():
        return None
    err = (proc.stderr or "").strip().splitlines()
    why = err[-1] if err else "no output"
    return ScannerStatus(name, ran=True, ok=False,
                         detail=f"exit code {proc.returncode}, no JSON output: {why}"[:300])


def _read_source_line(cwd: str, path: str, line: int) -> str:
    try:
        with open(os.path.join(cwd, path), encoding="utf-8", errors="ignore") as fh:
            lines = fh.readlines()
        if 1 <= line <= len(lines):
            return lines[line - 1].rstrip("\n")
    except OSError:
        pass
    return ""


# ---------------------------------------------------------------- Bandit ------
def run_bandit(files: list[str], cwd: str) -> tuple[list[Finding], ScannerStatus]:
    name = "bandit"
    if not files:
        return [], ScannerStatus(name, ran=False, ok=True, detail="no Python files in scope")
    if not _tool_available(name):
        return [], ScannerStatus(name, ran=False, ok=False, detail="tool not installed")
    try:
        proc = subprocess.run(
            [*_cmd(name), "-f", "json", "-q", *files],
            cwd=cwd, capture_output=True, text=True, timeout=300,
        )
        # Bandit exits 1 when issues are found; JSON is still on stdout.
        failed = _no_output(name, proc)
        if failed:
            return [], failed
        data = json.loads(proc.stdout)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as e:
        return [], ScannerStatus(name, ran=True, ok=False, detail=f"{type(e).__name__}: {e}")

    findings = []
    for r in data.get("results", []):
        line = r.get("line_number", 0)
        f = Finding(
            tool=name,
            rule_id=r.get("test_id", ""),
            title=r.get("test_name", r.get("test_id", "bandit issue")),
            file=r.get("filename", "").replace("\\", "/").lstrip("./"),
            line_start=line,
            line_end=max(line, (r.get("line_range") or [line])[-1]),
            message=r.get("issue_text", ""),
            severity=normalise_severity(r.get("issue_severity")),
            confidence=normalise_confidence(r.get("issue_confidence")),
            # Use the exact offending source line as evidence (bandit's `code`
            # field bundles neighbouring lines, which is less precise).
            evidence=_read_source_line(cwd, r.get("filename", "").replace("\\", "/")
                                       .lstrip("./"), line),
        )
        if not f.evidence:
            first = (r.get("code") or "").strip().splitlines()
            f.evidence = first[0].strip() if first else ""
        findings.append(f)
    return findings, ScannerStatus(name, ran=True, ok=True,
                                   detail=f"{len(findings)} raw result(s)")


# --------------------------------------------------------------- Semgrep ------
def run_semgrep(files: list[str], cwd: str, config: str | None = None
                ) -> tuple[list[Finding], ScannerStatus]:
    name = "semgrep"
    if not files:
        return [], ScannerStatus(name, ran=False, ok=True, detail="no Python files in scope")
    if not _tool_available(name):
        return [], ScannerStatus(name, ran=False, ok=False, detail="tool not installed")
    cfg = config or os.environ.get("SEMGREP_CONFIG", "p/python")
    try:
        proc = subprocess.run(
            [*_cmd(name), "--config", cfg, "--json", "--quiet", "--disable-version-check",
             "--metrics=off", *files],
            cwd=cwd, capture_output=True, text=True, timeout=600,
        )
        failed = _no_output(name, proc)
        if failed:
            return [], failed
        data = json.loads(proc.stdout)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as e:
        return [], ScannerStatus(name, ran=True, ok=False, detail=f"{type(e).__name__}: {e}")

    findings = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        start = r.get("start", {}).get("line", 0)
        end = r.get("end", {}).get("line", start)
        path = (r.get("path", "") or "").replace("\\", "/").lstrip("./")
        f = Finding(
            tool=name,
            rule_id=r.get("check_id", ""),
            title=(extra.get("metadata", {}).get("shortDescription")
                   or (r.get("check_id", "").split(".")[-1]) or "semgrep rule"),
            file=path,
            line_start=start,
            line_end=end,
            message=extra.get("message", ""),
            severity=normalise_severity(extra.get("severity")),
            confidence=normalise_confidence(
                extra.get("metadata", {}).get("confidence", "medium")),
            # The offending source line from the file itself: without a Semgrep
            # login, `extra.lines` is only the placeholder "requires login",
            # which would give unrelated findings the same fingerprint.
            evidence=(_read_source_line(cwd, path, start)
                      or _usable_lines(extra.get("lines", ""))).strip(),
        )
        findings.append(f)
    return findings, ScannerStatus(name, ran=True, ok=True,
                                   detail=f"{len(findings)} raw result(s)")


def _usable_lines(text: str) -> str:
    return "" if (text or "").strip().lower() == "requires login" else (text or "")


# -------------------------------------------------------------- pip-audit -----
def run_pip_audit(cwd: str, requirements: str = "requirements.txt"
                  ) -> tuple[list[Finding], ScannerStatus]:
    name = "pip-audit"
    if not _tool_available(name):
        return [], ScannerStatus(name, ran=False, ok=False, detail="tool not installed")
    req_path = os.path.join(cwd, requirements)
    args = [*_cmd(name), "-f", "json", "--progress-spinner", "off"]
    if os.path.isfile(req_path):
        args += ["-r", requirements]
    try:
        proc = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=300)
        failed = _no_output(name, proc)
        if failed:
            return [], failed
        data = json.loads(proc.stdout)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as e:
        return [], ScannerStatus(name, ran=True, ok=False, detail=f"{type(e).__name__}: {e}")

    deps = data.get("dependencies", data) if isinstance(data, dict) else data
    findings = []
    for dep in (deps or []):
        pkg = dep.get("name", "?")
        ver = dep.get("version", "?")
        for v in dep.get("vulns", []) or []:
            ids = v.get("id", "VULN")
            fix = ", ".join(v.get("fix_versions", []) or []) or "no fix listed"
            f = Finding(
                tool=name,
                rule_id=ids,
                title=f"Vulnerable dependency {pkg} {ver}",
                file=requirements,
                line_start=0, line_end=0,
                message=(v.get("description", "") or "")[:400],
                severity="high",
                confidence="high",
                remediation=f"Upgrade {pkg} to {fix}.",
                evidence=f"{pkg}=={ver}",
            )
            findings.append(f)
    return findings, ScannerStatus(name, ran=True, ok=True,
                                   detail=f"{len(findings)} vulnerable dependency finding(s)")


def run_all(files: list[str], cwd: str, semgrep_config: str | None = None):
    """Run every scanner, collecting findings and per-scanner status."""
    all_findings, statuses = [], []
    for fn in (
        lambda: run_bandit(files, cwd),
        lambda: run_semgrep(files, cwd, semgrep_config),
        lambda: run_pip_audit(cwd),
    ):
        fnd, st = fn()
        all_findings.extend(fnd)
        statuses.append(st)
    return all_findings, statuses
