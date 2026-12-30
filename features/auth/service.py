"""Authentication, registration, email OTP/link verification, lockout, and password rotation."""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional
from sqlalchemy import or_, select
from sqlalchemy.orm import Session
from werkzeug.security import check_password_hash, generate_password_hash

from extensions import utcnow
from features.auth.models import AdminUser, EmailVerification
from features.mail.service import is_valid_email, send_mailsetu_email
from shared.audit import log_audit

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
VERIFICATION_EXPIRY_MINUTES = 15
MAX_OTP_ATTEMPTS = 5
USERNAME_REGEX = re.compile(r"^[a-zA-Z0-9._-]{3,40}$")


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


def _issue_verification(session: Session, user: AdminUser, verify_base_url: str) -> tuple[str, str, bool, str]:
    now = utcnow()
    otp = f"{secrets.randbelow(900000) + 100000}"
    token = secrets.token_urlsafe(32)

    link = f"{verify_base_url.rstrip('/')}?token={token}"
    # Security: NEVER include OTP digits in the email subject line; keep OTP strictly inside the body
    subject = "Verify your UPI Auto-Verify account"
    text = (
        f"Hello {user.full_name},\n\n"
        f"Your email verification code is: {otp}\n"
        f"This code expires in {VERIFICATION_EXPIRY_MINUTES} minutes.\n\n"
        f"Or verify directly using this link:\n{link}\n"
    )
    html = (
        f"<div style='font-family:Inter,system-ui,sans-serif;max-width:520px;margin:0 auto;padding:24px;border-radius:16px;background:#f8fafc;border:1px solid #e2e8f0;'>"
        f"<div style='background:linear-gradient(135deg,#059669,#10b981);color:#fff;padding:18px 20px;border-radius:12px;'>"
        f"<div style='font-size:12px;letter-spacing:0.08em;text-transform:uppercase;opacity:0.95;'>UPI Auto-Verify</div>"
        f"<h2 style='margin:6px 0 0;'>Verify Your Email</h2></div>"
        f"<div style='background:#fff;padding:20px;border-radius:12px;margin-top:14px;border:1px solid #e2e8f0;'>"
        f"<p style='margin:0 0 12px;color:#0f172a;'>Hi <strong>{user.full_name}</strong>, use this 6-digit verification code to activate your account:</p>"
        f"<div style='font-size:28px;font-weight:800;letter-spacing:0.25em;text-align:center;padding:14px;background:#ecfdf5;color:#047857;border-radius:10px;margin:12px 0;'>{otp}</div>"
        f"<p style='font-size:13px;color:#475569;margin:12px 0;'>Expires in {VERIFICATION_EXPIRY_MINUTES} minutes. Never share this code with anyone.</p>"
        f"<p style='text-align:center;margin:16px 0 4px;'><a href='{link}' style='display:inline-block;padding:11px 20px;background:#059669;color:#fff;text-decoration:none;border-radius:10px;font-weight:700;'>Verify Email →</a></p>"
        f"</div></div>"
    )
    sent, mail_msg = send_mailsetu_email(
        session,
        to_emails=[user.email],
        subject=subject,
        html=html,
        text=text,
        actor_type="SYSTEM",
        actor_id="registration",
        force_platform_default=True,
    )

    # Safe invalidation: only supersede prior unexpired codes AFTER the new email is confirmed sent/accepted
    if sent:
        prior_active = session.execute(
            select(EmailVerification).where(
                EmailVerification.email == user.email,
                EmailVerification.used_at.is_(None),
            )
        ).scalars().all()
        for prev in prior_active:
            prev.used_at = now
        ver = EmailVerification(
            user_id=user.id,
            email=user.email,
            otp_hash=generate_password_hash(otp),
            token=token,
            expires_at=now + timedelta(minutes=VERIFICATION_EXPIRY_MINUTES),
        )
        session.add(ver)
        session.flush()
    return otp, token, sent, mail_msg


def register_user(
    session: Session,
    *,
    full_name: str,
    username: str,
    email: str,
    password: str,
    confirm_password: str,
    verify_base_url: str,
) -> tuple[Optional[AdminUser], str, bool]:
    clean_name = (full_name or "").strip()
    clean_user = (username or "").strip().lower()
    clean_email = (email or "").strip().lower()

    if len(clean_name) < 2:
        return None, "Please enter your full name.", False
    if not USERNAME_REGEX.match(clean_user):
        return None, "Username must be 3–40 characters (letters, numbers, ., _, -).", False
    if not is_valid_email(clean_email):
        return None, "Please enter a valid email address.", False
    if len(password or "") < 8:
        return None, "Password must be at least 8 characters.", False
    if password != confirm_password:
        return None, "Passwords do not match.", False

    existing = session.execute(
        select(AdminUser).where(or_(AdminUser.username == clean_user, AdminUser.email == clean_email))
    ).scalar_one_or_none()
    if existing:
        if not existing.is_active and existing.email == clean_email:
            _, _, sent, mail_msg = _issue_verification(session, existing, verify_base_url)
            msg = (
                "Account exists but is unverified. A fresh verification code was sent to your email."
                if sent
                else f"Account exists but is unverified. Could not send email ({mail_msg})."
            )
            return existing, msg, sent
        return None, "An account with this username or email already exists.", False

    user = AdminUser(
        username=clean_user,
        email=clean_email,
        full_name=clean_name[:120],
        role="merchant",
        password_hash=generate_password_hash(password),
        is_active=False,
    )
    session.add(user)
    session.flush()
    log_audit(session, "USER_REGISTERED", actor_type="USER", actor_id=user.username, metadata={"email": clean_email})

    _, _, sent, mail_msg = _issue_verification(session, user, verify_base_url)
    msg = (
        f"Verification code sent to {clean_email}. Enter the 6-digit OTP or click the link in your email."
        if sent
        else f"Account created, but verification email failed to send ({mail_msg}). Check MailSetu settings."
    )
    return user, msg, sent


def resend_verification(
    session: Session,
    *,
    email: str,
    verify_base_url: str,
) -> tuple[bool, str]:
    clean_email = (email or "").strip().lower()
    if not is_valid_email(clean_email):
        return False, "Enter a valid email address."
    user = session.execute(select(AdminUser).where(AdminUser.email == clean_email)).scalar_one_or_none()
    if not user:
        return False, "No account found with that email address."
    if user.is_active:
        return True, "This email is already verified. You can sign in now."
    _, _, sent, mail_msg = _issue_verification(session, user, verify_base_url)
    if sent:
        log_audit(session, "VERIFICATION_RESENT", actor_type="USER", actor_id=user.username, metadata={"email": clean_email})
        return True, f"A new verification code was sent to {clean_email}."
    return False, f"Failed to send verification email: {mail_msg}"


def verify_email_by_token(session: Session, token: str) -> tuple[bool, str]:
    clean = (token or "").strip()
    if not clean:
        return False, "Missing verification token."
    now = utcnow()
    ver = session.execute(
        select(EmailVerification).where(EmailVerification.token == clean)
    ).scalar_one_or_none()
    if not ver or ver.used_at is not None:
        return False, "Verification link is invalid or already used."
    if _as_utc(ver.expires_at) < now:
        return False, "Verification link has expired. Request a new code."
    user = session.get(AdminUser, ver.user_id)
    if not user:
        return False, "User account not found."
    ver.used_at = now
    user.is_active = True
    session.flush()
    log_audit(session, "USER_EMAIL_VERIFIED", actor_type="USER", actor_id=user.username, metadata={"method": "link"})
    return True, "Email verified successfully! You can now sign in."


def verify_email_by_otp(session: Session, email: str, otp: str) -> tuple[bool, str]:
    clean_email = (email or "").strip().lower()
    clean_otp = (otp or "").strip()
    if not is_valid_email(clean_email) or not re.match(r"^\d{6}$", clean_otp):
        return False, "Enter a valid email and 6-digit OTP code."
    now = utcnow()
    ver = session.execute(
        select(EmailVerification)
        .where(EmailVerification.email == clean_email, EmailVerification.used_at.is_(None))
        .order_by(EmailVerification.created_at.desc())
    ).scalars().first()
    if not ver:
        return False, "No pending verification code found for this email."
    if _as_utc(ver.expires_at) < now:
        return False, "This OTP has expired. Request a new verification code."
    if ver.attempts >= MAX_OTP_ATTEMPTS:
        return False, "Too many invalid OTP attempts. Request a new verification code."
    if not check_password_hash(ver.otp_hash, clean_otp):
        ver.attempts = (ver.attempts or 0) + 1
        session.flush()
        remaining = max(0, MAX_OTP_ATTEMPTS - ver.attempts)
        return False, f"Invalid OTP code. {remaining} attempt(s) remaining."

    user = session.get(AdminUser, ver.user_id)
    if not user:
        return False, "User account not found."
    ver.used_at = now
    user.is_active = True
    session.flush()
    log_audit(session, "USER_EMAIL_VERIFIED", actor_type="USER", actor_id=user.username, metadata={"method": "otp"})
    return True, "Email verified successfully! You can now sign in."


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
        select(AdminUser).where(or_(AdminUser.username == clean, AdminUser.email == clean.lower()))
    ).scalar_one_or_none()

    if not user:
        log_audit(session, "ADMIN_LOGIN_FAILED", actor_type="ADMIN", actor_id=clean or "unknown", metadata={"ip": client_ip})
        return None, "Invalid username/email or password."

    if not user.is_active:
        return None, "Please verify your email address before signing in."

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


def issue_admin_login_otp(
    session: Session,
    user: AdminUser,
    *,
    recipient_email: str,
) -> tuple[str, bool, str]:
    """Generate a 6-digit VidyaSetu-style privilege OTP and email it to the admin."""
    clean_email = (recipient_email or user.email or "").strip().lower()
    if not is_valid_email(clean_email):
        return "", False, "Admin email address is not configured."

    now = utcnow()
    otp = f"{secrets.randbelow(1_000_000):06d}"
    token = secrets.token_urlsafe(32)
    expires_at = now + timedelta(minutes=10)

    # Security: no OTP digits in subject line; keep OTP strictly inside body
    subject = "Admin Login Verification — UPI Auto-Verify"
    text_body = (
        f"Hello {user.full_name},\n\n"
        f"Your 6-digit Admin Privilege Login OTP is: {otp}\n"
        f"This code expires in 10 minutes. If you did not attempt to login, change your password immediately.\n"
    )
    html_body = (
        f"<div style='font-family:Inter,Arial,sans-serif;max-width:520px;margin:auto;padding:24px;"
        f"border:1px solid #e2e8f0;border-radius:14px;'>"
        f"<h2 style='margin:0 0 8px;color:#059669;'>Admin Privilege Verification</h2>"
        f"<p style='color:#334155;'>Hello <strong>{user.full_name}</strong>,</p>"
        f"<p style='color:#334155;'>Enter this 6-digit code to unlock your admin dashboard:</p>"
        f"<div style='font-size:30px;font-weight:800;letter-spacing:8px;text-align:center;"
        f"background:#ecfdf5;color:#047857;padding:14px;border-radius:10px;margin:16px 0;'>{otp}</div>"
        f"<p style='color:#475569;font-size:12px;'>Expires in 10 minutes · Up to 5 attempts allowed.</p>"
        f"</div>"
    )
    sent, mail_msg = send_mailsetu_email(
        session,
        to_emails=[clean_email],
        subject=subject,
        html=html_body,
        text=text_body,
        actor_type="ADMIN",
        actor_id=user.username,
        force_platform_default=True,
    )
    # Safe invalidation: only supersede existing active OTP if new email is confirmed sent/accepted
    if sent:
        prior_active = session.execute(
            select(EmailVerification).where(
                EmailVerification.user_id == user.id,
                EmailVerification.used_at.is_(None),
            )
        ).scalars().all()
        for prev in prior_active:
            prev.used_at = now
        rec = EmailVerification(
            user_id=user.id,
            email=clean_email,
            otp_hash=generate_password_hash(otp),
            token=token,
            expires_at=expires_at,
            attempts=0,
        )
        session.add(rec)
        session.flush()
    log_audit(
        session,
        "ADMIN_OTP_SENT" if sent else "ADMIN_OTP_SEND_FAILED",
        actor_type="ADMIN",
        actor_id=user.username,
        metadata={"email": clean_email, "sent": sent},
    )
    return otp, sent, mail_msg


def verify_admin_login_otp(
    session: Session,
    *,
    user_id: int,
    otp: str,
) -> tuple[bool, str]:
    clean_otp = (otp or "").strip()
    if not re.match(r"^\d{6}$", clean_otp):
        return False, "Enter a valid 6-digit OTP code."
    now = utcnow()
    ver = session.execute(
        select(EmailVerification)
        .where(EmailVerification.user_id == user_id, EmailVerification.used_at.is_(None))
        .order_by(EmailVerification.created_at.desc())
    ).scalars().first()
    if not ver:
        return False, "No active OTP found. Please resend a new code."
    if _as_utc(ver.expires_at) < now:
        return False, "This OTP has expired. Request a new code."
    if ver.attempts >= MAX_OTP_ATTEMPTS:
        return False, "Too many invalid OTP attempts. Request a new code."
    user = session.get(AdminUser, user_id)
    if not check_password_hash(ver.otp_hash, clean_otp):
        ver.attempts = (ver.attempts or 0) + 1
        session.flush()
        log_audit(
            session,
            "ADMIN_OTP_FAILED",
            actor_type="ADMIN",
            actor_id=user.username if user else str(user_id),
            metadata={"attempts": ver.attempts},
        )
        remaining = max(0, MAX_OTP_ATTEMPTS - ver.attempts)
        return False, f"Invalid OTP code. {remaining} attempt(s) remaining."
    ver.used_at = now
    session.flush()
    log_audit(
        session,
        "ADMIN_OTP_VERIFIED",
        actor_type="ADMIN",
        actor_id=user.username if user else str(user_id),
    )
    return True, "Admin privilege verified."
