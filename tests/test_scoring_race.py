"""Regression test for F-10: duplicate scoring via repeated/concurrent solves."""
from tests.conftest import login


def _score(client, team_name="NullPointers"):
    html = client.get("/leaderboard/1").get_data(as_text=True)
    # rows look like: <tr><td>NullPointers</td><td>100</td></tr>
    import re
    m = re.search(rf"<td>{team_name}</td><td>(\d+)</td>", html)
    return int(m.group(1)) if m else None


def test_double_solve_scores_once(client):
    login(client, "maya", "MayaPass!2026")  # maya is on team 1 (NullPointers)
    flag = "flag{cookie_crumbs}"  # correct flag for challenge 1
    client.post("/submit/1", data={"flag": flag})
    first = _score(client)
    assert first == 100
    # Submit the same correct flag again (simulates a replay / lost race).
    client.post("/submit/1", data={"flag": flag})
    client.post("/submit/1", data={"flag": flag})
    after = _score(client)
    assert after == 100  # points must NOT accumulate


def test_unique_constraint_present(client):
    import app as appmod, sqlite3
    conn = sqlite3.connect(appmod.app.config["DATABASE"])
    sql = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='solves'"
    ).fetchone()[0]
    conn.close()
    assert "UNIQUE" in sql.upper() and "team_id" in sql
