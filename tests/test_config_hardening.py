"""Regression tests for F-11 (secret), F-14 (debug), F-13 (rate limit), F-12 (logging)."""
import os
import app as appmod


def test_secret_key_not_hardcoded_default():
    src = open(os.path.join(os.path.dirname(appmod.__file__), "app.py"),
               encoding="utf-8").read()
    # The old shared dev default must be gone from the source.
    assert "cyberrange-dev-secret-change-me" not in src


def test_debug_not_forced_on():
    src = open(os.path.join(os.path.dirname(appmod.__file__), "app.py"),
               encoding="utf-8").read()
    assert "debug=True" not in src           # not hardcoded on
    assert "FLASK_DEBUG" in src               # driven by env instead


def test_rate_limiter_registered():
    # The before_request hook and rules exist.
    assert "login" in appmod.RATE_RULES and "submit" in appmod.RATE_RULES


def test_upload_size_cap_set():
    assert appmod.app.config.get("MAX_CONTENT_LENGTH") == 5 * 1024 * 1024


def test_security_logger_exists():
    assert appmod.security_log.name == "cyberrange.security"
