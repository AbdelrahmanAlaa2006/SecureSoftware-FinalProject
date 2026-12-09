"""Regression tests for F-08 (stored XSS) in announcements and challenge description."""
from tests.conftest import login

PAYLOAD = "<script>alert('xss')</script>"


def test_announcement_body_escaped_on_dashboard(client):
    login(client, "sara", "SaraPass!2026")  # author may post announcements
    client.post("/manage/announcement", data={"title": "Hi", "body": PAYLOAD})
    r = client.get("/dashboard")
    body = r.get_data(as_text=True)
    assert PAYLOAD not in body            # raw script must not be present
    assert "&lt;script&gt;" in body       # it is HTML-escaped


def test_challenge_description_escaped(client):
    login(client, "sara", "SaraPass!2026")
    client.post("/manage/new", data={
        "title": "XSSChal", "category": "Web", "description": PAYLOAD,
        "points": "100", "flag": "flag{x}", "hint": "h",
    }, content_type="multipart/form-data")
    # find the new challenge id via the challenge API list is not available; it is
    # the highest id. Seed has 4 challenges, so the new one is id 5.
    r = client.get("/challenge/5")
    body = r.get_data(as_text=True)
    assert PAYLOAD not in body
    assert "&lt;script&gt;" in body
