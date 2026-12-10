"""Shared pytest fixtures: each test gets an isolated, freshly-seeded DB."""
import os
import tempfile
import pytest

import app as appmod


@pytest.fixture()
def client():
    db_fd, db_path = tempfile.mkstemp(suffix=".sqlite")
    os.close(db_fd)
    appmod.app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret",
        DATABASE=db_path,
    )
    c = appmod.app.test_client()
    # First request triggers setup() which creates schema + demo data.
    c.get("/login")
    yield c
    try:
        os.remove(db_path)
    except OSError:
        pass


def login(client, identity, password):
    return client.post(
        "/login",
        data={"identity": identity, "password": password},
        follow_redirects=False,
    )
