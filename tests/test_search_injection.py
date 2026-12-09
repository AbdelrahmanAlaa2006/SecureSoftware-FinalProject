"""Regression tests for F-02 (SQLi), F-03 (SSTI) and F-08 (reflected XSS) in /search."""
from tests.conftest import login


def _logged_in(client):
    login(client, "maya", "MayaPass!2026")
    return client


def test_search_sqli_blocked(client):
    _logged_in(client)
    r = client.get("/search?q=zzz%25' UNION SELECT username, password_hash, role, 1 FROM users -- ")
    assert r.status_code != 500
    body = r.get_data(as_text=True)
    # No password hash should ever appear in search output.
    assert "pbkdf2:" not in body and "scrypt:" not in body


def test_search_ssti_blocked(client):
    _logged_in(client)
    r = client.get("/search?q={{7*7}}")
    body = r.get_data(as_text=True)
    # The expression must be echoed literally into the input value, not evaluated.
    assert "{{7*7}}" in body            # braces preserved → not rendered as a template
    assert "value='49'" not in body     # would mean 7*7 was evaluated
    assert 'value="49"' not in body


def test_search_secret_not_leaked_via_ssti(client):
    _logged_in(client)
    r = client.get("/search?q={{config['SECRET_KEY']}}")
    assert "test-only-secret" not in r.get_data(as_text=True)


def test_search_reflected_xss_escaped(client):
    _logged_in(client)
    r = client.get("/search?q=<script>alert(1)</script>")
    body = r.get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body  # must be HTML-escaped
    assert "&lt;script&gt;" in body
