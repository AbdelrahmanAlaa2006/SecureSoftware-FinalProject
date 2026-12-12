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


def test_announcement_template_syntax_not_evaluated(client):
    """F-15: author text must never be rendered as Jinja template source."""
    login(client, "sara", "SaraPass!2026")
    client.post("/manage/announcement", data={"title": "T", "body": "{{7*7}} marker"})
    body = client.get("/dashboard").get_data(as_text=True)
    assert "{{7*7}} marker" in body   # shown as typed
    assert "49 marker" not in body    # would mean Jinja evaluated it


def test_competition_page_escapes_challenge_text(client):
    """F-15 / F-08: the competition page shows challenge text as text."""
    login(client, "sara", "SaraPass!2026")
    client.post("/manage/new", data={
        "title": "{{7*7}} title", "category": "Web", "description": PAYLOAD,
        "points": "100", "flag": "flag{x}", "hint": "h",
    }, content_type="multipart/form-data")
    body = client.get("/competition/1").get_data(as_text=True)
    assert PAYLOAD not in body
    assert "&lt;script&gt;" in body
    assert "{{7*7}} title" in body and "49 title" not in body


def test_competition_page_hides_unpublished_from_players(client):
    """F-09 on the competition page: challenge 3 is seeded unpublished."""
    login(client, "maya", "MayaPass!2026")
    body = client.get("/competition/1").get_data(as_text=True)
    assert "Team Spirit" not in body          # unpublished (id 3)
    assert "Cookie Crumbs" in body            # published (id 1)


def test_pages_still_render(client):
    login(client, "sara", "SaraPass!2026")
    for url in ("/dashboard", "/competition/1", "/leaderboard/1", "/team/1", "/manage"):
        r = client.get(url)
        assert r.status_code == 200, url
