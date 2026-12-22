"""Database models for SOC operator authentication and security audit logging."""

from __future__ import annotations

import time
from datetime import datetime, timezone

from werkzeug.security import check_password_hash, generate_password_hash

from backend.models import db


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class OperatorUser(db.Model):
    """Authenticated SOC Operator account with brute-force lockout state."""

    __tablename__ = "operator_users"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    display_name = db.Column(db.String(120), nullable=False, default="SOC Operator")
    role = db.Column(db.String(32), nullable=False, default="SOC_OPERATOR")
    password_hash = db.Column(db.String(256), nullable=False)
    failed_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until_epoch = db.Column(db.Float, nullable=True)
    created_at_utc = db.Column(db.String(64), nullable=False, default=utc_now_iso)
    last_login_utc = db.Column(db.String(64), nullable=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True)

    def set_password(self, raw_password: str) -> None:
        if not raw_password or len(raw_password) < 8:
            raise ValueError("Password must be at least 8 characters long.")
        self.password_hash = generate_password_hash(raw_password, method="pbkdf2:sha256")

    def verify_password(self, raw_password: str) -> bool:
        if not raw_password or not self.password_hash:
            return False
        return check_password_hash(self.password_hash, raw_password)

    def is_locked(self, now: float | None = None) -> bool:
        if self.locked_until_epoch is None:
            return False
        current = time.time() if now is None else now
        if current < self.locked_until_epoch:
            return True
        return False

    def remaining_lock_seconds(self, now: float | None = None) -> int:
        if not self.is_locked(now=now):
            return 0
        current = time.time() if now is None else now
        return max(1, int(self.locked_until_epoch - current))

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "username": self.username,
            "display_name": self.display_name,
            "role": self.role,
            "is_active": self.is_active,
            "failed_attempts": self.failed_attempts,
            "locked": self.is_locked(),
            "created_at_utc": self.created_at_utc,
            "last_login_utc": self.last_login_utc,
        }


class AuthAuditLog(db.Model):
    """Immutable forensic audit trail for operator logins, lockouts, and containment actions."""

    __tablename__ = "auth_audit_logs"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    timestamp_utc = db.Column(db.String(64), nullable=False, index=True, default=utc_now_iso)
    username = db.Column(db.String(64), nullable=False, index=True)
    event_type = db.Column(db.String(64), nullable=False, index=True)
    ip_address = db.Column(db.String(64), nullable=True)
    user_agent = db.Column(db.String(256), nullable=True)
    details = db.Column(db.Text, nullable=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp_utc": self.timestamp_utc,
            "username": self.username,
            "event_type": self.event_type,
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "details": self.details,
        }
