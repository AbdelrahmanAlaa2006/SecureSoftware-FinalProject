"""Offline unit tests for the security review agent pipeline (no scanners run)."""
from security_agent.models import Finding
from security_agent import stride as stride_mod
from security_agent import correlate as corr
from security_agent import false_positives as fp_mod
from security_agent import report as report_mod
from security_agent.scanners import ScannerStatus


def _f(tool, rule_id, title, file="app.py", line=142, msg="", evidence=""):
    f = Finding(tool=tool, rule_id=rule_id, title=title, file=file,
                line_start=line, line_end=line, message=msg, evidence=evidence)
    f.compute_fingerprint()
    stride_mod.map_stride(f)
    return f


def test_stride_mapping_sqli():
    f = _f("bandit", "B608", "hardcoded_sql_expressions",
           evidence="sql = \"... %s\" % x")
    assert "Information Disclosure" in f.stride
    assert f.remediation and "parameter" in f.remediation.lower()


def test_fingerprint_stable():
    a = _f("bandit", "B608", "sql", evidence="same")
    b = _f("semgrep", "python.sqli", "sql", evidence="same")
    # Same file+evidence but different rule_id → different fingerprints by design.
    assert a.fingerprint != b.fingerprint
    c = _f("bandit", "B608", "sql", evidence="same")
    assert a.fingerprint == c.fingerprint  # deterministic


def test_correlation_merges_same_location_category():
    a = _f("bandit", "B608", "sql", line=142, evidence="x")
    b = _f("semgrep", "python.sqli", "sql", line=143, evidence="x")
    merged = corr.correlate([a, b])
    assert len(merged) == 1
    assert set(merged[0].sources) >= {"bandit", "semgrep"}
    assert merged[0].confidence == "high"  # corroborated by two tools


def test_dependency_findings_not_merged_by_location():
    a = _f("pip-audit", "CVE-1", "Vulnerable dependency flask 1",
           file="requirements.txt", line=0, evidence="flask==1")
    b = _f("pip-audit", "CVE-2", "Vulnerable dependency jinja 1",
           file="requirements.txt", line=0, evidence="jinja==1")
    merged = corr.correlate([a, b])
    assert len(merged) == 2  # different advisories stay separate


def test_false_positive_suppression(tmp_path):
    f = _f("bandit", "B101", "assert_used", file="tests/x.py", line=5)
    store = tmp_path / "fp.json"
    fp_mod.approve(f.fingerprint, f.file, "test asserts are fine", "maya",
                   store_path=str(store))
    entries = fp_mod.load(str(store))
    suppressed, reason = fp_mod.is_suppressed(f, entries)
    assert suppressed and "maya" in reason


def test_false_positive_requires_approval(tmp_path):
    f = _f("bandit", "B101", "assert_used", file="tests/x.py", line=5)
    store = tmp_path / "fp.json"
    fp_mod.save([{"fingerprint": f.fingerprint, "file": f.file,
                  "approved": False, "reason": "pending"}], str(store))
    suppressed, _ = fp_mod.is_suppressed(f, fp_mod.load(str(store)))
    assert not suppressed  # not approved → not suppressed


def test_report_builds_markdown_and_json():
    f = _f("bandit", "B608", "sql")
    f.on_changed_line = True
    statuses = [ScannerStatus("bandit", True, True, "1"),
                ScannerStatus("semgrep", False, False, "not installed")]
    md = report_mod.build_markdown([f], statuses, "scope", {})
    js = report_mod.build_json([f], statuses, "scope", {})
    assert "Human review required" in md
    assert "Not fully scanned" in md  # graceful-failure note for semgrep
    assert js["summary"]["actionable_in_scope"] == 1
