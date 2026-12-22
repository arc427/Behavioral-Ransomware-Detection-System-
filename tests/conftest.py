"""Test-only environment defaults; production must supply its own secrets."""

from __future__ import annotations

import os
import pytest

os.environ.setdefault("BRDS_ALLOW_INSECURE_DEV_HMAC", "1")


@pytest.fixture(autouse=True)
def _isolate_test_env():
    """Ensure sensitive environment variables don't leak across test runs."""
    yield
    os.environ.pop("BRDS_API_KEY", None)
    os.environ.pop("BRDS_LIVE_CONTAINMENT", None)
    os.environ.pop("BRDS_ALLOW_DEMO_AUTH", None)


def login_test_operator(client, username: str = "test-operator", password: str = "TestSocOp#2026") -> str:
    """Provision (if needed) and sign in a test SOC operator on a Flask test client; return CSRF token."""
    from backend.models import db
    from backend.models.users import OperatorUser

    with client.application.app_context():
        user = OperatorUser.query.filter_by(username=username).first()
        if user is None:
            user = OperatorUser(username=username, display_name="Test Operator", role="SOC_OPERATOR")
            user.set_password(password)
            db.session.add(user)
            db.session.commit()

    res = client.post("/api/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, f"Test operator login failed: {res.get_data(as_text=True)}"
    return res.get_json()["csrf_token"]
