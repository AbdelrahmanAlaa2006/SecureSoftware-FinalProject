"""Regression test for F-01: SQL injection in /login."""
from tests.conftest import login


def test_login_sqli_blocked(client):
    # Classic auth-bypass payload: comment out the password/email part.
    resp = login(client, "admin' -- ", "anything")
    # Must NOT authenticate and must NOT 500 (query is parameterised, so the
    # payload is a literal username that simply does not exist).
    assert resp.status_code != 500
    # Not redirected to the dashboard (a redirect would mean login succeeded).
    assert not resp.headers.get("Location", "").endswith("/dashboard")


def test_login_union_injection_blocked(client):
    payload = "zzz' UNION SELECT id,username,email,password_hash,role,1,1 FROM users -- "
    resp = login(client, payload, "x")
    assert resp.status_code != 500  # no SQL error → treated as a literal value
    assert not resp.headers.get("Location", "").endswith("/dashboard")


def test_legit_login_still_works(client):
    resp = login(client, "maya", "MayaPass!2026")
    assert resp.status_code in (301, 302)
    assert resp.headers.get("Location", "").endswith("/dashboard")


def test_login_injection_cannot_choose_the_account(client):
    """The identity must be a literal value. Before the fix, this identity
    rewrote the WHERE clause to select maya, so maya's password logged in."""
    resp = login(client, "nobody' OR username='maya' -- ", "MayaPass!2026")
    assert not resp.headers.get("Location", "").endswith("/dashboard")
