"""Regression tests for F-06 (path traversal) and F-07 (unrestricted upload)."""
import io
from tests.conftest import login


def test_path_traversal_blocked(client):
    login(client, "maya", "MayaPass!2026")
    r = client.get("/challenge-file/..%2f..%2fapp.py")
    assert r.status_code == 404
    body = r.get_data(as_text=True)
    assert "render_template_string" not in body  # source must not leak


def test_path_traversal_encoded_blocked(client):
    login(client, "maya", "MayaPass!2026")
    r = client.get("/challenge-file/....//....//app.py")
    assert r.status_code == 404


def test_upload_rejects_bad_extension(client):
    login(client, "sara", "SaraPass!2026")  # author
    data = {
        "title": "x", "category": "Web", "description": "d", "points": "100",
        "flag": "flag{x}", "hint": "h",
        "file": (io.BytesIO(b"print('hi')"), "evil.py"),
    }
    r = client.post("/manage/new", data=data,
                    content_type="multipart/form-data", follow_redirects=False)
    # Rejected (redirect back to the form), not saved.
    assert r.status_code in (302, 301)
    assert "/manage/new" in r.headers.get("Location", "")


def test_upload_sanitises_filename(client, tmp_path):
    import app as appmod
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    old = appmod.app.config["UPLOAD_FOLDER"]
    appmod.app.config["UPLOAD_FOLDER"] = str(uploads)
    try:
        login(client, "sara", "SaraPass!2026")
        data = {
            "title": "y", "category": "Web", "description": "d", "points": "100",
            "flag": "flag{y}", "hint": "h",
            "file": (io.BytesIO(b"hello"), "../escape.txt"),
        }
        r = client.post("/manage/new", data=data,
                        content_type="multipart/form-data", follow_redirects=False)
    finally:
        appmod.app.config["UPLOAD_FOLDER"] = old
    # Allowed extension: the challenge is saved, under a bare file name.
    assert r.status_code in (302, 301)
    assert r.headers.get("Location", "").endswith("/manage")
    # The file landed inside the upload folder, not one level above it.
    assert not (tmp_path / "escape.txt").exists()
    assert (uploads / "escape.txt").exists()
