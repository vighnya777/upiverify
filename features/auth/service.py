"""Powerful admin authentication service: username/email login, brute-force lockout, password rotation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional
from sqlalchemy import or_, select
from sqlalchemy.orm import Session
from werkzeug.security import check_password_hash, generate_password_hash

from extensions import utcnow
from features.auth.models import AdminUser
from shared.audit import log_audit

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def ensure_default_admin(session: Session, username: str, password: str) -> AdminUser:
    clean = username.strip()
    existing = session.execute(
        select(AdminUser).where(AdminUser.username == clean)
    ).scalar_one_or_none()
    if existing:
        return existing
    user = AdminUser(
        username=clean,
        email=f"{clean}@upiverify.local",
        full_name="System Admin",
        role="superadmin",
        password_hash=generate_password_hash(password),
        is_active=True,
    )
    session.add(user)
    session.flush()
    return user


def authenticate_admin(
    session: Session,
    identifier: str,
    password: str,
    *,
    client_ip: str = "",
) -> tuple[Optional[AdminUser], Optional[str]]:
    """Authenticate by username or email with brute-force lockout protection."""
    clean = (identifier or "").strip()
    now = utcnow()
    user = session.execute(
        select(AdminUser).where(or_(AdminUser.username == clean, AdminUser.email == clean))
    ).scalar_one_or_none()

    if not user or not user.is_active:
        log_audit(session, "ADMIN_LOGIN_FAILED", actor_type="ADMIN", actor_id=clean or "unknown", metadata={"ip": client_ip})
        return None, "Invalid username/email or password."

    if user.locked_until and _as_utc(user.locked_until) > now:
        mins = max(1, int((_as_utc(user.locked_until) - now).total_seconds() // 60) + 1)
        log_audit(session, "ADMIN_LOGIN_LOCKED", actor_type="ADMIN", actor_id=user.username, metadata={"ip": client_ip})
        return None, f"Account temporarily locked after too many failed attempts. Try again in {mins} min."

    if check_password_hash(user.password_hash, password or ""):
        user.failed_attempts = 0
        user.locked_until = None
        user.last_login_at = now
        user.last_login_ip = client_ip[:64]
        session.flush()
        log_audit(session, "ADMIN_LOGIN_SUCCESS", actor_type="ADMIN", actor_id=user.username, metadata={"ip": client_ip})
        return user, None

    user.failed_attempts = (user.failed_attempts or 0) + 1
    if user.failed_attempts >= MAX_FAILED_ATTEMPTS:
        user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
        log_audit(session, "ADMIN_ACCOUNT_LOCKED", actor_type="ADMIN", actor_id=user.username, metadata={"ip": client_ip})
        session.flush()
        return None, f"Too many failed attempts. Account locked for {LOCKOUT_MINUTES} minutes."

    remaining = MAX_FAILED_ATTEMPTS - user.failed_attempts
    log_audit(session, "ADMIN_LOGIN_FAILED", actor_type="ADMIN", actor_id=user.username, metadata={"ip": client_ip, "remaining": remaining})
    session.flush()
    return None, f"Invalid username or password. {remaining} attempt(s) remaining before lockout."


def change_admin_password(
    session: Session,
    username: str,
    current_password: str,
    new_password: str,
) -> tuple[bool, str]:
    user = session.execute(select(AdminUser).where(AdminUser.username == username)).scalar_one_or_none()
    if not user or not check_password_hash(user.password_hash, current_password or ""):
        return False, "Current password is incorrect."
    if len((new_password or "").strip()) < 8:
        return False, "New password must be at least 8 characters."
    user.password_hash = generate_password_hash(new_password.strip())
    session.flush()
    log_audit(session, "ADMIN_PASSWORD_CHANGED", actor_type="ADMIN", actor_id=username)
    return True, "Admin password updated successfully."
