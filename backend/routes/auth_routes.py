"""Authentication, session lifecycle, and security audit endpoints for SOC operators."""

from __future__ import annotations

import hmac
import os
import time

from flask import Blueprint, current_app, g, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from backend.auth import (
    LoginThrottle,
    clear_operator_session,
    establish_operator_session,
    get_current_operator,
    record_auth_audit,
    require_operator_session,
)
from backend.models import db
from backend.models.users import AuthAuditLog, OperatorUser, utc_now_iso

auth_bp = Blueprint("auth", __name__)

# Precomputed dummy hash used when username does not exist so timing matches real lookups
_DUMMY_PASSWORD_HASH = generate_password_hash("dummy-timing-constant-password", method="pbkdf2:sha256")


def _get_throttle() -> LoginThrottle:
    throttle = current_app.config.get("LOGIN_THROTTLE")
    if throttle is None:
        throttle = LoginThrottle(
            max_attempts=int(current_app.config.get("MAX_LOGIN_ATTEMPTS", 5)),
            lockout_seconds=int(current_app.config.get("LOCKOUT_SECONDS", 900)),
        )
        current_app.config["LOGIN_THROTTLE"] = throttle
    return throttle


def _is_demo_mode() -> bool:
    return (
        os.environ.get("BRDS_ALLOW_DEMO_AUTH") == "1"
        or bool(current_app.config.get("ALLOW_DEMO_AUTH"))
    )


@auth_bp.get("/api/auth/session")
def get_session_status():
    """Return current operator authentication status (safe for unauthenticated checks)."""
    user = get_current_operator()
    demo_mode = _is_demo_mode()
    if user is None:
        resp = {
            "authenticated": False,
            "expired": bool(getattr(g, "session_expired", False)),
            "demo_mode": demo_mode,
        }
        if demo_mode:
            resp["demo_username"] = os.environ.get("BRDS_DEMO_USERNAME", "soc-analyst")
        return jsonify(resp)

    return jsonify({
        "authenticated": True,
        "username": user.username,
        "display_name": user.display_name,
        "role": user.role,
        "csrf_token": session.get("csrf_token"),
        "session_timeout_seconds": int(current_app.config.get("SESSION_TIMEOUT_SECONDS", 1800)),
        "demo_mode": demo_mode,
    })


@auth_bp.post("/api/auth/login")
def login():
    """Authenticate an operator with username/password, enforcing brute-force lockout."""
    data = request.get_json(silent=True) or {}
    username = str(data.get("username") or "").strip()
    password = str(data.get("password") or "")

    if not username or not password:
        return jsonify({
            "error": "Bad Request",
            "message": "Username and password are required.",
        }), 400

    client_ip = request.remote_addr or "unknown"
    throttle = _get_throttle()
    max_attempts = int(current_app.config.get("MAX_LOGIN_ATTEMPTS", 5))
    lockout_seconds = int(current_app.config.get("LOCKOUT_SECONDS", 900))
    now = time.time()

    # 1. Check in-memory throttle first (protects against nonexistent-user spraying)
    ip_locked, ip_retry = throttle.is_locked(client_ip, username, now=now)
    if ip_locked:
        record_auth_audit(
            username=username,
            event_type="LOGIN_REJECTED_LOCKED",
            details=f"Blocked by IP/user lockout ({ip_retry}s remaining)",
        )
        return jsonify({
            "error": "Too Many Requests",
            "code": "ACCOUNT_LOCKED",
            "retry_after_seconds": ip_retry,
            "message": f"Account temporarily locked due to repeated failed attempts. Retry in {ip_retry}s.",
        }), 429

    # 2. Lookup operator in SQLite
    user = OperatorUser.query.filter_by(username=username).first()

    if user is None:
        check_password_hash(_DUMMY_PASSWORD_HASH, password)
        just_locked, retry_secs = throttle.record_failure(client_ip, username, now=now)
        record_auth_audit(
            username=username,
            event_type="ACCOUNT_LOCKED" if just_locked else "LOGIN_FAILED",
            details="Unknown operator username",
        )
        if just_locked:
            return jsonify({
                "error": "Too Many Requests",
                "code": "ACCOUNT_LOCKED",
                "retry_after_seconds": retry_secs,
                "message": f"Account temporarily locked due to repeated failed attempts. Retry in {retry_secs}s.",
            }), 429
        return jsonify({
            "error": "Unauthorized",
            "code": "INVALID_CREDENTIALS",
            "message": "Invalid username or password.",
        }), 401

    # 3. Check persisted account lockout
    if user.is_locked(now=now):
        retry_secs = user.remaining_lock_seconds(now=now)
        record_auth_audit(
            username=user.username,
            event_type="LOGIN_REJECTED_LOCKED",
            details=f"Account locked ({retry_secs}s remaining)",
        )
        return jsonify({
            "error": "Too Many Requests",
            "code": "ACCOUNT_LOCKED",
            "retry_after_seconds": retry_secs,
            "message": f"Account temporarily locked due to repeated failed attempts. Retry in {retry_secs}s.",
        }), 429

    # If lock window elapsed naturally, reset old counter before checking password
    if user.locked_until_epoch is not None and now >= user.locked_until_epoch:
        user.failed_attempts = 0
        user.locked_until_epoch = None

    if not user.is_active:
        record_auth_audit(
            username=user.username,
            event_type="LOGIN_DISABLED",
            details="Disabled account attempted sign-in",
        )
        return jsonify({
            "error": "Unauthorized",
            "code": "ACCOUNT_DISABLED",
            "message": "Operator account is disabled.",
        }), 401

    # 4. Verify salted PBKDF2 password hash
    if not user.verify_password(password):
        user.failed_attempts += 1
        just_locked = False
        retry_secs = 0
        if user.failed_attempts >= max_attempts:
            user.locked_until_epoch = now + lockout_seconds
            just_locked = True
            retry_secs = lockout_seconds
        db.session.commit()

        t_locked, t_retry = throttle.record_failure(client_ip, username, now=now)
        locked = just_locked or t_locked
        effective_retry = max(retry_secs, t_retry)

        record_auth_audit(
            username=user.username,
            event_type="ACCOUNT_LOCKED" if locked else "LOGIN_FAILED",
            details=f"Invalid password (failed_attempts={user.failed_attempts})",
        )
        if locked:
            return jsonify({
                "error": "Too Many Requests",
                "code": "ACCOUNT_LOCKED",
                "retry_after_seconds": effective_retry,
                "message": f"Account temporarily locked due to repeated failed attempts. Retry in {effective_retry}s.",
            }), 429

        remaining_attempts = max(0, max_attempts - user.failed_attempts)
        return jsonify({
            "error": "Unauthorized",
            "code": "INVALID_CREDENTIALS",
            "remaining_attempts": remaining_attempts,
            "message": f"Invalid username or password. {remaining_attempts} attempt(s) remaining before lockout.",
        }), 401

    # 5. Successful authentication -> reset counters, issue HttpOnly session + CSRF token
    user.failed_attempts = 0
    user.locked_until_epoch = None
    user.last_login_utc = utc_now_iso()
    db.session.commit()
    throttle.reset(client_ip, username)

    csrf_token = establish_operator_session(user)
    record_auth_audit(
        username=user.username,
        event_type="LOGIN_SUCCESS",
        details=f"Authenticated role={user.role}",
    )

    return jsonify({
        "status": "authenticated",
        "username": user.username,
        "display_name": user.display_name,
        "role": user.role,
        "csrf_token": csrf_token,
        "session_timeout_seconds": int(current_app.config.get("SESSION_TIMEOUT_SECONDS", 1800)),
    })


@auth_bp.post("/api/auth/logout")
def logout():
    """Terminate the active operator session cleanly."""
    user = get_current_operator()
    if user is not None:
        expected_csrf = session.get("csrf_token") or ""
        provided_csrf = request.headers.get("X-CSRF-Token", "")
        if not expected_csrf or not provided_csrf or not hmac.compare_digest(
            provided_csrf.encode("utf-8"), expected_csrf.encode("utf-8")
        ):
            return jsonify({
                "error": "Forbidden",
                "message": "Invalid or missing X-CSRF-Token header.",
            }), 403
        record_auth_audit(username=user.username, event_type="LOGOUT", details="Operator signed out")

    clear_operator_session()
    return jsonify({"status": "logged_out"})


@auth_bp.get("/api/auth/audit")
@require_operator_session
def list_auth_audit():
    """Return paginated operator authentication & containment audit events."""
    try:
        limit = max(1, min(int(request.args.get("limit", 50)), 500))
        offset = max(0, int(request.args.get("offset", 0)))
    except ValueError:
        limit, offset = 50, 0

    query = AuthAuditLog.query
    event_type = request.args.get("event_type")
    if event_type:
        query = query.filter(AuthAuditLog.event_type == event_type.strip())

    total = query.count()
    rows = query.order_by(AuthAuditLog.id.desc()).offset(offset).limit(limit).all()
    return jsonify({
        "items": [r.to_dict() for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    })
