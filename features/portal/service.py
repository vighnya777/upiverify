"""Self-service developer API key creation, listing, regeneration, revoking, and verification."""

from __future__ import annotations

import hashlib
import secrets
from typing import Optional
from sqlalchemy import select
from sqlalchemy.orm import Session

from extensions import utcnow
from features.auth.models import AdminUser, ApiKey
from shared.audit import log_audit

MAX_ACTIVE_KEYS_PER_USER = 10


def hash_api_key(plaintext_key: str) -> str:
    return hashlib.sha256((plaintext_key or "").strip().encode("utf-8")).hexdigest()


def create_user_api_key(session: Session, *, username: str, name: str) -> tuple[Optional[str], Optional[ApiKey], str]:
    clean_name = (name or "").strip()[:80]
    if len(clean_name) < 2:
        return None, None, "Enter a descriptive key name (at least 2 characters)."

    user = session.execute(select(AdminUser).where(AdminUser.username == username)).scalar_one_or_none()
    if not user or not user.is_active:
        return None, None, "Active user account not found."

    active_count = len(
        session.execute(
            select(ApiKey.id).where(ApiKey.user_id == user.id, ApiKey.is_active.is_(True))
        ).all()
    )
    if active_count >= MAX_ACTIVE_KEYS_PER_USER:
        return None, None, f"Maximum {MAX_ACTIVE_KEYS_PER_USER} active API keys allowed per account. Revoke an unused key first."

    plaintext = f"uv_live_{secrets.token_hex(24)}"
    prefix = plaintext[:16]
    rec = ApiKey(
        user_id=user.id,
        name=clean_name,
        key_prefix=prefix,
        key_hash=hash_api_key(plaintext),
        is_active=True,
    )
    session.add(rec)
    session.flush()
    log_audit(
        session,
        "API_KEY_CREATED",
        actor_type="ADMIN" if str(user.role or "").lower() in ("admin", "superadmin") else "USER",
        actor_id=username,
        metadata={"key_id": rec.id, "name": clean_name, "prefix": prefix},
    )
    return plaintext, rec, "API key created! Copy it now — it will not be shown again."


def regenerate_user_api_key(session: Session, *, username: str, key_id: int) -> tuple[Optional[str], Optional[ApiKey], str]:
    """Revoke an existing API key and atomically generate a fresh replacement with the same name."""
    user = session.execute(select(AdminUser).where(AdminUser.username == username)).scalar_one_or_none()
    if not user or not user.is_active:
        return None, None, "Active account not found."
    old_rec = session.execute(
        select(ApiKey).where(ApiKey.id == key_id, ApiKey.user_id == user.id)
    ).scalar_one_or_none()
    if not old_rec:
        return None, None, "API key not found."

    old_rec.is_active = False
    plaintext = f"uv_live_{secrets.token_hex(24)}"
    prefix = plaintext[:16]
    new_rec = ApiKey(
        user_id=user.id,
        name=old_rec.name,
        key_prefix=prefix,
        key_hash=hash_api_key(plaintext),
        is_active=True,
    )
    session.add(new_rec)
    session.flush()
    log_audit(
        session,
        "API_KEY_REGENERATED",
        actor_type="ADMIN" if str(user.role or "").lower() in ("admin", "superadmin") else "USER",
        actor_id=username,
        metadata={"old_key_id": old_rec.id, "new_key_id": new_rec.id, "name": new_rec.name, "prefix": prefix},
    )
    return plaintext, new_rec, f"API key '{new_rec.name}' regenerated! Copy your new key now."


def list_user_api_keys(session: Session, *, username: str) -> list[dict]:
    user = session.execute(select(AdminUser).where(AdminUser.username == username)).scalar_one_or_none()
    if not user:
        return []
    rows = (
        session.execute(
            select(ApiKey).where(ApiKey.user_id == user.id).order_by(ApiKey.created_at.desc())
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": r.id,
            "name": r.name,
            "key_prefix": r.key_prefix,
            "is_active": r.is_active,
            "last_used_at": r.last_used_at.isoformat()[:19].replace("T", " ") if r.last_used_at else "Never",
            "created_at": r.created_at.isoformat()[:19].replace("T", " ") if r.created_at else "",
        }
        for r in rows
    ]


def revoke_user_api_key(session: Session, *, username: str, key_id: int) -> tuple[bool, str]:
    user = session.execute(select(AdminUser).where(AdminUser.username == username)).scalar_one_or_none()
    if not user:
        return False, "Account not found."
    rec = session.execute(
        select(ApiKey).where(ApiKey.id == key_id, ApiKey.user_id == user.id)
    ).scalar_one_or_none()
    if not rec:
        return False, "API key not found."
    if not rec.is_active:
        return True, "API key is already revoked."
    rec.is_active = False
    session.flush()
    log_audit(
        session,
        "API_KEY_REVOKED",
        actor_type="ADMIN" if str(user.role or "").lower() in ("admin", "superadmin") else "USER",
        actor_id=username,
        metadata={"key_id": rec.id, "name": rec.name},
    )
    return True, f"API key '{rec.name}' has been revoked."


def verify_user_api_key(session: Session, plaintext_key: str) -> bool:
    clean = (plaintext_key or "").strip()
    if not clean:
        return False
    digest = hash_api_key(clean)
    rec = session.execute(
        select(ApiKey).where(ApiKey.key_hash == digest, ApiKey.is_active.is_(True))
    ).scalar_one_or_none()
    if not rec:
        return False
    user = session.get(AdminUser, rec.user_id)
    if not user or not user.is_active:
        return False
    rec.last_used_at = utcnow()
    session.flush()
    return True
