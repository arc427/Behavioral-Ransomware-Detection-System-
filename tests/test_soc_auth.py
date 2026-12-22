"""Tests for SOC Operator authentication, full route enforcement, lockout, expiry, and audit trail."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from backend.app import create_app
from backend.manage_users import create_operator, unlock_operator
from backend.models import db
from backend.models.incidents import Incident
from backend.models.users import AuthAuditLog, OperatorUser


@pytest.fixture
def auth_app(tmp_path):
    db_path = tmp_path / "auth_test.db"
    alerts = tmp_path / "alerts.json"
    alerts.write_text("[]", encoding="utf-8")
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_path}",
        "DATABASE_PATH": db_path,
        "ALERTS_PATH": alerts,
        "MODEL_PATH": tmp_path / "missing.joblib",
        "LSTM_MODEL_PATH": tmp_path / "missing.pth",
        "REPORT_PATH": tmp_path / "missing.json",
        "SESSION_TIMEOUT_SECONDS": 60,
        "MAX_LOGIN_ATTEMPTS": 5,
        "LOCKOUT_SECONDS": 300,
    })
    with app.app_context():
        inc = Incident(
            timestamp="2026-12-23T00:00:00Z",
            computer="HOST-LAB-01",
            ransomware_family="T1486",
            risk_score=0.95,
            process_id=4242,
            status="ACTIVE",
        )
        db.session.add(inc)
        db.session.commit()
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def test_fail_closed_no_default_users_seeded(auth_app):
    """Without BRDS_ALLOW_DEMO_AUTH=1, zero operator accounts exist by default."""
    with auth_app.app_context():
        assert OperatorUser.query.count() == 0

    client = auth_app.test_client()
    res = client.get("/api/auth/session")
    assert res.status_code == 200
    body = res.get_json()
    assert body["authenticated"] is False
    assert body["demo_mode"] is False


def test_explicit_demo_auth_seeds_operator(tmp_path, monkeypatch):
    """Setting BRDS_ALLOW_DEMO_AUTH=1 explicitly seeds the configured demo operator."""
    monkeypatch.setenv("BRDS_ALLOW_DEMO_AUTH", "1")
    monkeypatch.setenv("BRDS_DEMO_USERNAME", "demo-op")
    monkeypatch.setenv("BRDS_DEMO_PASSWORD", "DemoSecret#99")

    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'demo.db'}",
        "ALERTS_PATH": tmp_path / "alerts.json",
        "MODEL_PATH": tmp_path / "missing.joblib",
        "LSTM_MODEL_PATH": tmp_path / "missing.pth",
    })
    client = app.test_client()
    sess = client.get("/api/auth/session").get_json()
    assert sess["demo_mode"] is True
    assert sess["demo_username"] == "demo-op"

    login_res = client.post("/api/auth/login", json={"username": "demo-op", "password": "DemoSecret#99"})
    assert login_res.status_code == 200
    assert login_res.get_json()["username"] == "demo-op"


def test_dashboard_and_all_read_endpoints_fail_closed_unauthenticated(auth_app):
    """All dashboard HTML and sensitive GET /api/* routes reject unauthenticated access."""
    client = auth_app.test_client()

    # Browser dashboard paths redirect cleanly to /login
    assert client.get("/").status_code == 302
    assert client.get("/").headers["Location"].endswith("/login")
    assert client.get("/index.html").status_code == 302
    assert client.get("/login").status_code == 200

    # API routes fail closed with 401
    for path in (
        "/api/alerts",
        "/api/incidents",
        "/api/telemetry",
        "/api/pipeline_decisions",
        "/api/explanations/INC-1",
        "/api/explanations/INC-1/pdf",
        "/api/auth/audit",
    ):
        res = client.get(path)
        assert res.status_code == 401, f"Expected 401 for unauthenticated {path}, got {res.status_code}"


def test_operator_login_cookie_flags_csrf_and_audit_trail(auth_app):
    """Successful login sets HttpOnly cookie, unlocks endpoints, logs audit trail, and requires CSRF on logout."""
    with auth_app.app_context():
        user = create_operator("analyst1", "StrongPass!2026", "Lead Analyst")
        assert user.password_hash != "StrongPass!2026"
        assert user.verify_password("StrongPass!2026") is True

    client = auth_app.test_client()
    res = client.post("/api/auth/login", json={"username": "analyst1", "password": "StrongPass!2026"})
    assert res.status_code == 200
    data = res.get_json()
    assert data["status"] == "authenticated"
    assert data["username"] == "analyst1"
    csrf = data["csrf_token"]
    assert csrf

    set_cookie = res.headers.get("Set-Cookie", "")
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie

    # Protected GET endpoints now succeed
    assert client.get("/").status_code == 200
    assert client.get("/api/alerts").status_code == 200
    assert client.get("/api/auth/audit").status_code == 200

    # Session-authenticated containment status requires CSRF token
    res_no_csrf = client.post(
        "/api/containment/status",
        json={"window_start": "2026-12-23T00:00:00Z", "computer": "HOST-LAB-01", "status": "CONTAINED"},
    )
    assert res_no_csrf.status_code == 403

    res_csrf = client.post(
        "/api/containment/status",
        headers={"X-CSRF-Token": csrf},
        json={"window_start": "2026-12-23T00:00:00Z", "computer": "HOST-LAB-01", "status": "CONTAINED"},
    )
    assert res_csrf.status_code == 200
    assert res_csrf.get_json()["actor"] == "analyst1"

    # Logout enforces CSRF too, then invalidates session
    assert client.post("/api/auth/logout").status_code == 403
    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert client.get("/api/alerts").status_code == 401

    with auth_app.app_context():
        events = [e.event_type for e in AuthAuditLog.query.order_by(AuthAuditLog.id.asc()).all()]
        assert "USER_CREATED" in events
        assert "LOGIN_SUCCESS" in events
        assert "CONTAINMENT_STATUS_UPDATE" in events
        assert "LOGOUT" in events


def test_brute_force_lockout_and_cli_unlock(auth_app):
    """5 consecutive invalid attempts lock the account (429) and block even valid passwords until unlocked."""
    with auth_app.app_context():
        create_operator("analyst2", "CorrectPass!2026")

    client = auth_app.test_client()
    for i in range(4):
        r = client.post("/api/auth/login", json={"username": "analyst2", "password": "wrong-password"})
        assert r.status_code == 401

    # 5th failure triggers lockout (429)
    r5 = client.post("/api/auth/login", json={"username": "analyst2", "password": "wrong-password"})
    assert r5.status_code == 429
    assert r5.get_json()["code"] == "ACCOUNT_LOCKED"

    # Correct password is also rejected while locked
    r_valid_while_locked = client.post("/api/auth/login", json={"username": "analyst2", "password": "CorrectPass!2026"})
    assert r_valid_while_locked.status_code == 429

    # CLI unlock restores access
    with auth_app.app_context():
        unlock_operator("analyst2")
    auth_app.config["LOGIN_THROTTLE"].reset("127.0.0.1", "analyst2")

    r_ok = client.post("/api/auth/login", json={"username": "analyst2", "password": "CorrectPass!2026"})
    assert r_ok.status_code == 200


def test_nonexistent_username_spraying_rate_limited(auth_app):
    """Repeated attempts against nonexistent usernames are also throttled with 429."""
    client = auth_app.test_client()
    for _ in range(4):
        assert client.post("/api/auth/login", json={"username": "ghost", "password": "bad"}).status_code == 401
    r5 = client.post("/api/auth/login", json={"username": "ghost", "password": "bad"})
    assert r5.status_code == 429


def test_session_inactivity_auto_expiry(auth_app):
    """Expired operator sessions fail closed with SESSION_EXPIRED (401)."""
    with auth_app.app_context():
        create_operator("analyst3", "TimeoutPass!2026")

    client = auth_app.test_client()
    assert client.post("/api/auth/login", json={"username": "analyst3", "password": "TimeoutPass!2026"}).status_code == 200
    assert client.get("/api/alerts").status_code == 200

    # Backdate last_activity past SESSION_TIMEOUT_SECONDS (60s)
    with client.session_transaction() as sess:
        sess["last_activity"] = time.time() - 120

    res = client.get("/api/alerts")
    assert res.status_code == 401
    assert res.get_json()["code"] == "SESSION_EXPIRED"
    assert client.get("/api/auth/session").get_json()["authenticated"] is False


def test_api_key_daemon_path_still_works_without_session(auth_app, monkeypatch):
    """Automated trigger_daemon / watchdog paths continue working via X-BRDS-API-Key."""
    monkeypatch.setenv("BRDS_API_KEY", "daemon-secret-key")
    client = auth_app.test_client()

    res = client.post(
        "/api/containment/status",
        headers={"X-BRDS-API-Key": "daemon-secret-key"},
        json={"window_start": "2026-12-23T00:00:00Z", "computer": "HOST-LAB-01", "status": "DRY_RUN_CONTAINED"},
    )
    assert res.status_code == 200
    assert res.get_json()["actor"] == "daemon:api_key"
