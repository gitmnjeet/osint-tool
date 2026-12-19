"""Secure CLI bootstrap for creating the initial ADMIN account.

Usage:
    python -m app.cli.bootstrap_admin

Reads ADMIN_FULL_NAME, ADMIN_EMAIL, and ADMIN_PASSWORD from environment variables,
or prompts interactively when not provided. Never hardcodes credentials.
"""

import getpass
import os
import sys

from sqlalchemy import select

from app.db.init_db import init_db
from app.db.session import SessionLocal
from app.core.security import hash_password
from app.models.enums import UserRole
from app.models.user import User
from app.services.audit_service import record_audit_event


def _validate_admin_inputs(full_name: str, email: str, password: str) -> tuple[str, str, str]:
    clean_name = full_name.strip()
    clean_email = email.strip().lower()
    if len(clean_name) < 2:
        raise ValueError("Admin full name must be at least 2 characters.")
    if "@" not in clean_email or "." not in clean_email.split("@")[-1]:
        raise ValueError("A valid admin email address is required.")
    if len(password) < 12 or not any(c.isalpha() for c in password) or not any(
        c.isdigit() for c in password
    ):
        raise ValueError(
            "Admin password must be at least 12 characters and include letters and numbers."
        )
    return clean_name, clean_email, password


def bootstrap_admin() -> int:
    init_db()

    full_name = os.getenv("ADMIN_FULL_NAME") or input("Admin full name: ")
    email = os.getenv("ADMIN_EMAIL") or input("Admin email: ")
    password = os.getenv("ADMIN_PASSWORD") or getpass.getpass("Admin password (min 12 chars): ")

    try:
        clean_name, clean_email, clean_password = _validate_admin_inputs(
            full_name, email, password
        )
    except ValueError as exc:
        print(f"Validation error: {exc}", file=sys.stderr)
        return 1

    db = SessionLocal()
    try:
        existing_admin = db.scalar(select(User).where(User.role == UserRole.ADMIN.value))
        if existing_admin:
            print(
                f"Bootstrap aborted: an ADMIN account already exists ({existing_admin.email}).",
                file=sys.stderr,
            )
            return 1

        existing_email = db.scalar(select(User).where(User.email == clean_email))
        if existing_email:
            print(
                "Bootstrap aborted: a user with that email already exists.",
                file=sys.stderr,
            )
            return 1

        admin = User(
            full_name=clean_name,
            email=clean_email,
            password_hash=hash_password(clean_password),
            role=UserRole.ADMIN.value,
            is_active=True,
        )
        db.add(admin)
        db.flush()

        record_audit_event(
            db,
            user_id=admin.id,
            action="BOOTSTRAP_ADMIN_CREATED",
            resource_type="user",
            resource_id=admin.id,
            details={"role": UserRole.ADMIN.value},
        )
        db.commit()
        print(f"Initial ADMIN account created successfully for {admin.email} (id={admin.id}).")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(bootstrap_admin())
