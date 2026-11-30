"""CLI tool to bootstrap the initial Varmint administrator account."""
from __future__ import annotations

import argparse
import getpass
import sys

from sqlalchemy import select

from app.core.security import hash_password
from app.db.models import User
from app.db.session import get_session_factory
from app.services.audit import record_audit_event


def bootstrap_admin(username: str, display_name: str, password: str) -> None:
    if len(password) < 12:
        raise ValueError("Administrator password must be at least 12 characters.")
    factory = get_session_factory()
    with factory() as db:
        existing = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
        if existing is not None:
            print(f"User '{username}' already exists (role={existing.role}).")
            return
        admin_user = User(
            username=username.strip(),
            display_name=display_name.strip(),
            password_hash=hash_password(password),
            role="admin",
            is_active=True,
            must_change_password=False,
        )
        db.add(admin_user)
        db.flush()
        record_audit_event(
            db,
            event_type="cli_admin_bootstrapped",
            outcome="success",
            actor_user_id=admin_user.id,
            actor_username=admin_user.username,
            target_type="user",
            target_id=admin_user.id,
            details={"username": admin_user.username},
        )
        db.commit()
        print(f"Created initial administrator '{admin_user.username}' (id={admin_user.id}).")


def main() -> None:
    parser = argparse.ArgumentParser(description="Bootstrap the initial Varmint admin user.")
    parser.add_argument("--username", required=True)
    parser.add_argument("--display-name", default="Security Administrator")
    parser.add_argument("--password", default=None, help="Omit to prompt interactively.")
    args = parser.parse_args()

    password = args.password
    if password is None:
        p1 = getpass.getpass("Admin password (min 12 chars): ")
        p2 = getpass.getpass("Confirm password: ")
        if p1 != p2:
            print("Passwords do not match.", file=sys.stderr)
            sys.exit(1)
        password = p1

    bootstrap_admin(args.username, args.display_name, password)


if __name__ == "__main__":
    main()
