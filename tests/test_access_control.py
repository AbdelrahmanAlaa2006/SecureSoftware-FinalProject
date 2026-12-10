"""Regression tests for F-04 (mass assignment), F-05 (IDOR), F-09 (API leak)."""
from tests.conftest import login


def test_profile_mass_assignment_blocked(client):
    login(client, "maya", "MayaPass!2026")
    before = client.get("/api/me").get_json()
    assert before["role"] == "player"
    client.post("/profile", data={"email": before["email"], "role": "admin"})
    after = client.get("/api/me").get_json()
    assert after["role"] == "player"  # role must NOT change
    # admin-only page must stay forbidden (redirect to login or 403, never 200)
    r = client.get("/manage")
    assert r.status_code in (302, 403)


def test_team_activity_idor_blocked(client):
    login(client, "maya", "MayaPass!2026")  # maya is a member of team 1 only
    r = client.get("/api/team/2/activity")  # team 2 — not maya's team
    assert r.status_code == 403


def test_team_activity_allowed_for_own_team(client):
    login(client, "maya", "MayaPass!2026")
    r = client.get("/api/team/1/activity")
    assert r.status_code == 200


def test_api_challenge_hides_flag_hash(client):
    login(client, "maya", "MayaPass!2026")
    r = client.get("/api/challenge/1")  # published challenge
    assert r.status_code == 200
    assert "flag_hash" not in r.get_json()


def test_api_challenge_hides_unpublished(client):
    login(client, "maya", "MayaPass!2026")  # player
    r = client.get("/api/challenge/3")  # id 3 seeded with is_published=0
    assert r.status_code == 404  # player cannot see unpublished challenge


def test_challenge_page_hides_unpublished(client):
    login(client, "maya", "MayaPass!2026")  # player
    assert client.get("/challenge/3").status_code == 404  # id 3 is unpublished
    assert client.get("/challenge/1").status_code == 200


def test_unpublished_challenge_rejects_flags(client):
    login(client, "maya", "MayaPass!2026")
    r = client.post("/submit/3", data={"flag": "flag{teams_need_boundaries}"})
    assert r.status_code == 404


def test_author_still_sees_unpublished(client):
    login(client, "sara", "SaraPass!2026")  # author
    assert client.get("/challenge/3").status_code == 200
