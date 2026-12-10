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



# ---- behaviour, not just configuration ----------------------------------

def test_rate_limit_returns_429_after_ten_logins(client):
    appmod._RATE.clear()
    appmod.app.config["RATE_LIMIT"] = True
    try:
        codes = [client.post("/login", data={"identity": "x", "password": "y"}).status_code
                 for _ in range(11)]
    finally:
        appmod.app.config.pop("RATE_LIMIT", None)
        appmod._RATE.clear()
    assert 429 not in codes[:10]
    assert codes[10] == 429


def test_secret_key_comes_from_env_or_is_random():
    import subprocess, sys
    root = os.path.dirname(appmod.__file__)
    code = "import app; print(app.app.config['SECRET_KEY'])"
    env = {k: v for k, v in os.environ.items() if k != "SECRET_KEY"}
    run = lambda e: subprocess.run([sys.executable, "-c", code], cwd=root, env=e,
                                   capture_output=True, text=True).stdout.strip()
    first, second = run(env), run(env)
    assert first and second and first != second          # random per start
    assert run({**env, "SECRET_KEY": "from-env"}) == "from-env"


def test_login_attempts_are_logged(client, caplog):
    import logging
    with caplog.at_level(logging.INFO, logger="cyberrange.security"):
        client.post("/login", data={"identity": "maya", "password": "wrong"})
        client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})
    text = caplog.text
    assert "login failed: identity='maya'" in text
    assert "login ok: identity='maya'" in text
    assert "MayaPass!2026" not in text                    # never log passwords
