"""Authentication, session management, brute-force throttling, and audit helpers."""

from __future__ import annotations

import hmac
import os
import secrets
import time
from functools import wraps

from flask import current_app, g, jsonify, request, session
from sqlalchemy.exc import OperationalError

from backend.models import db
from backend.models.users import AuthAuditLog, OperatorUser, utc_now_iso


class LoginThrottle:
    """In-memory brute-force tracker for IP + username pairs (covers nonexistent users too)."""

    def __init__(self, max_attempts: int = 5, lockout_seconds: int = 900):
        self.max_attempts = max_attempts
        self.lockout_seconds = lockout_seconds
        self._records: dict[str, dict[str, float | int]] = {}

    def _key(self, ip: str, username: str) -> str:
        return f"{ip or 'unknown'}::{username.strip().lower()}"

    def is_locked(self, ip: str, username: str, now: float | None = None) -> tuple[bool, int]:
        current = time.time() if now is None else now
        key = self._key(ip, username)
        rec = self._records.get(key)
        if not rec:
            return False, 0
        locked_until = float(rec.get("locked_until", 0.0))
        if current < locked_until:
            return True, max(1, int(locked_until - current))
        if locked_until > 0.0 and current >= locked_until:
            self._records.pop(key, None)
        return False, 0

    def record_failure(self, ip: str, username: str, now: float | None = None) -> tuple[bool, int]:
        current = time.time() if now is None else now
        key = self._key(ip, username)
        rec = self._records.get(key) or {"failures": 0, "locked_until": 0.0}
        rec["failures"] = int(rec["failures"]) + 1
        just_locked = False
        if rec["failures"] >= self.max_attempts:
            rec["locked_until"] = current + self.lockout_seconds
            just_locked = True
        self._records[key] = rec
        remaining = max(1, int(float(rec["locked_until"]) - current)) if just_locked else 0
        return just_locked, remaining

    def reset(self, ip: str, username: str) -> None:
        self._records.pop(self._key(ip, username), None)


def record_auth_audit(
    username: str,
    event_type: str,
    details: str = "",
    commit: bool = True,
) -> None:
    """Persist a security event into auth_audit_logs."""
    try:
        ip_addr = request.remote_addr if request else None
        ua = (request.headers.get("User-Agent", "") or "")[:250] if request else None
    except RuntimeError:
        ip_addr = None
        ua = None

    entry = AuthAuditLog(
        timestamp_utc=utc_now_iso(),
        username=(username or "anonymous")[:64],
        event_type=event_type[:64],
        ip_address=ip_addr,
        user_agent=ua,
        details=details,
    )
    try:
        db.session.add(entry)
        if commit:
            db.session.commit()
    except Exception:
        db.session.rollback()
        if current_app:
            current_app.logger.warning("Failed to persist AuthAuditLog event=%s", event_type)


def _get_api_key() -> str | None:
    """Retrieve API key from environment variable or Flask configuration."""
    return os.environ.get("BRDS_API_KEY") or current_app.config.get("BRDS_API_KEY")


def _get_session_timeout() -> int:
    return int(current_app.config.get("SESSION_TIMEOUT_SECONDS", 1800))


def clear_operator_session() -> None:
    for key in (
        "operator_id",
        "operator_username",
        "operator_display_name",
        "operator_role",
        "last_activity",
        "csrf_token",
    ):
        session.pop(key, None)


def establish_operator_session(user: OperatorUser) -> str:
    """Bind an authenticated OperatorUser to a fresh permanent Flask session."""
    clear_operator_session()
    csrf_token = secrets.token_urlsafe(32)
    session.permanent = True
    session["operator_id"] = user.id
    session["operator_username"] = user.username
    session["operator_display_name"] = user.display_name
    session["operator_role"] = user.role
    session["last_activity"] = time.time()
    session["csrf_token"] = csrf_token
    return csrf_token


def get_current_operator() -> OperatorUser | None:
    """Return authenticated OperatorUser if session is valid and unexpired, else None."""
    g.session_expired = False
    username = session.get("operator_username")
    if not username:
        return None

    now = time.time()
    timeout = _get_session_timeout()
    last_activity = session.get("last_activity")
    if last_activity is None or (now - float(last_activity)) > timeout:
        g.session_expired = True
        clear_operator_session()
        return None

    try:
        user = OperatorUser.query.filter_by(username=username).first()
    except OperationalError:
        clear_operator_session()
        return None

    if user is None or not user.is_active or user.is_locked(now=now):
        clear_operator_session()
        return None

    session["last_activity"] = now
    if not session.get("csrf_token"):
        session["csrf_token"] = secrets.token_urlsafe(32)
    return user


def require_api_key(f):
    """Decorator to enforce constant-time API key authentication on ingestion/agent endpoints."""

    @wraps(f)
    def decorated(*args, **kwargs):
        expected_key = _get_api_key()

        # If no key is configured, fail CLOSED. Do not invent a default.
        if not expected_key:
            return jsonify({
                "error": "Unauthorized",
                "message": "Authentication is strictly required, but no API key is configured in the environment."
            }), 401

        provided_key = request.headers.get("X-BRDS-API-Key", "")

        if not provided_key or not hmac.compare_digest(
            provided_key.encode("utf-8"), expected_key.encode("utf-8")
        ):
            return jsonify({
                "error": "Unauthorized",
                "message": "Invalid or missing X-BRDS-API-Key authentication header."
            }), 401

        g.actor_username = "agent:api_key"
        g.auth_method = "api_key"
        return f(*args, **kwargs)

    return decorated


def require_operator_session(f):
    """Decorator enforcing an active authenticated SOC Operator session."""

    @wraps(f)
    def decorated(*args, **kwargs):
        user = get_current_operator()
        if user is None:
            expired = getattr(g, "session_expired", False)
            return jsonify({
                "error": "Unauthorized",
                "code": "SESSION_EXPIRED" if expired else "AUTH_REQUIRED",
                "message": (
                    "Session expired due to inactivity. Please sign in again."
                    if expired
                    else "Operator authentication is required."
                ),
            }), 401

        g.current_operator = user
        g.actor_username = user.username
        g.auth_method = "operator_session"
        return f(*args, **kwargs)

    return decorated


def require_api_key_or_operator_session(f):
    """Allow either daemon X-BRDS-API-Key OR authenticated browser session (+ CSRF token)."""

    @wraps(f)
    def decorated(*args, **kwargs):
        provided_key = request.headers.get("X-BRDS-API-Key")
        expected_key = _get_api_key()

        # 1. Agent / Daemon path: header supplied -> validate strictly as API key
        if provided_key is not None:
            if not expected_key:
                return jsonify({
                    "error": "Unauthorized",
                    "message": "Authentication is strictly required, but no API key is configured in the environment."
                }), 401
            if not provided_key or not hmac.compare_digest(
                provided_key.encode("utf-8"), expected_key.encode("utf-8")
            ):
                return jsonify({
                    "error": "Unauthorized",
                    "message": "Invalid or missing X-BRDS-API-Key authentication header."
                }), 401
            g.actor_username = "daemon:api_key"
            g.auth_method = "api_key"
            return f(*args, **kwargs)

        # 2. Browser Operator path: validate active session + CSRF header
        user = get_current_operator()
        if user is not None:
            expected_csrf = session.get("csrf_token") or ""
            provided_csrf = request.headers.get("X-CSRF-Token", "")
            if not expected_csrf or not provided_csrf or not hmac.compare_digest(
                provided_csrf.encode("utf-8"), expected_csrf.encode("utf-8")
            ):
                return jsonify({
                    "error": "Forbidden",
                    "message": "Invalid or missing X-CSRF-Token header."
                }), 403
            g.current_operator = user
            g.actor_username = user.username
            g.auth_method = "operator_session"
            return f(*args, **kwargs)

        # 3. Unauthenticated request -> fail closed
        if not expected_key:
            return jsonify({
                "error": "Unauthorized",
                "message": "Authentication is strictly required (operator session or X-BRDS-API-Key), and no API key is configured in the environment."
            }), 401

        expired = getattr(g, "session_expired", False)
        return jsonify({
            "error": "Unauthorized",
            "code": "SESSION_EXPIRED" if expired else "AUTH_REQUIRED",
            "message": "Invalid or missing authentication (operator session or X-BRDS-API-Key)."
        }), 401

    return decorated


def seed_demo_operator_if_enabled() -> OperatorUser | None:
    """Seed a demo operator ONLY when BRDS_ALLOW_DEMO_AUTH=1 (never in production)."""
    enabled = (
        os.environ.get("BRDS_ALLOW_DEMO_AUTH") == "1"
        or bool(current_app.config.get("ALLOW_DEMO_AUTH"))
    )
    if not enabled:
        return None

    username = os.environ.get("BRDS_DEMO_USERNAME", "soc-analyst").strip()
    password = os.environ.get("BRDS_DEMO_PASSWORD", "BrdsSocDemo#2026")
    display_name = os.environ.get("BRDS_DEMO_DISPLAY_NAME", "SOC Operator (Demo)")

    existing = OperatorUser.query.filter_by(username=username).first()
    if existing is not None:
        return existing

    user = OperatorUser(
        username=username,
        display_name=display_name,
        role="SOC_OPERATOR",
    )
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    record_auth_audit(
        username=username,
        event_type="DEMO_USER_SEEDED",
        details="Demo account seeded because BRDS_ALLOW_DEMO_AUTH=1",
    )
    return user
