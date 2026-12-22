"""CLI management tool for provisioning and managing BRDS-PEC SOC operator accounts."""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app import create_app
from backend.auth import record_auth_audit
from backend.models import db
from backend.models.users import OperatorUser


def create_operator(username: str, password: str, display_name: str = "SOC Operator") -> OperatorUser:
    clean_user = username.strip()
    if not clean_user:
        raise ValueError("Username cannot be empty.")
    if OperatorUser.query.filter_by(username=clean_user).first() is not None:
        raise ValueError(f"Operator '{clean_user}' already exists.")

    user = OperatorUser(
        username=clean_user,
        display_name=display_name.strip() or clean_user,
        role="SOC_OPERATOR",
    )
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    record_auth_audit(username=clean_user, event_type="USER_CREATED", details="Provisioned via CLI")
    return user


def unlock_operator(username: str) -> OperatorUser:
    user = OperatorUser.query.filter_by(username=username.strip()).first()
    if user is None:
        raise ValueError(f"Operator '{username}' not found.")
    user.failed_attempts = 0
    user.locked_until_epoch = None
    db.session.commit()
    record_auth_audit(username=user.username, event_type="USER_UNLOCKED", details="Unlocked via CLI")
    return user


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_create = sub.add_parser("create", help="Create a new SOC operator account")
    p_create.add_argument("--username", required=True)
    p_create.add_argument("--display-name", default="SOC Operator")
    p_create.add_argument("--password", default=None, help="Omit to prompt interactively")

    p_unlock = sub.add_parser("unlock", help="Clear brute-force lock on an operator account")
    p_unlock.add_argument("--username", required=True)

    sub.add_parser("list", help="List provisioned SOC operator accounts")

    args = parser.parse_args(argv)
    app = create_app({"LOAD_ML_PIPELINE": False})
    with app.app_context():
        if args.command == "create":
            password = args.password or getpass.getpass("Password (min 8 chars): ")
            user = create_operator(args.username, password, args.display_name)
            print(f"[+] Created operator '{user.username}' (role={user.role})")
        elif args.command == "unlock":
            user = unlock_operator(args.username)
            print(f"[+] Unlocked operator '{user.username}'")
        elif args.command == "list":
            users = OperatorUser.query.order_by(OperatorUser.id.asc()).all()
            if not users:
                print("No operator accounts provisioned. Run 'create --username <name>' or set BRDS_ALLOW_DEMO_AUTH=1.")
            for u in users:
                print(
                    f"- {u.username} | {u.display_name} | role={u.role} | "
                    f"active={u.is_active} | locked={u.is_locked()} | last_login={u.last_login_utc}"
                )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
