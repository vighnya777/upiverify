"""Settings service: read/update encrypted UPI, Gmail IMAP, MailSetu & Webhook/API settings."""

from __future__ import annotations

import imaplib
import re
from typing import Optional
from sqlalchemy.orm import Session

from extensions import get_session, utcnow
from features.settings.models import DEFAULT_MAILSETU_URL, UpiSetting
from shared.audit import log_audit
from shared.security import decrypt_secret, encrypt_secret

UPI_ID_REGEX = re.compile(r"^[a-zA-Z0-9._\-]{2,256}@[a-zA-Z]{2,64}$")


def get_or_create_settings(session: Session) -> UpiSetting:
    setting = session.get(UpiSetting, 1)
    if setting is None:
        setting = UpiSetting(id=1, is_enabled=False, mailsetu_base_url=DEFAULT_MAILSETU_URL)
        session.add(setting)
        session.flush()
    return setting


def is_payments_enabled() -> bool:
    try:
        with get_session() as db:
            st = db.get(UpiSetting, 1)
            return bool(st and st.is_enabled and st.upi_id)
    except Exception:
        return False


def update_settings(
    session: Session,
    *,
    upi_id: str,
    payee_name: str,
    imap_email: str,
    imap_app_password_plain: Optional[str],
    is_enabled: bool,
    admin_username: str,
    mailsetu_enabled: Optional[bool] = None,
    mailsetu_base_url: Optional[str] = None,
    mailsetu_api_key_plain: Optional[str] = None,
    mailsetu_send_mode: Optional[str] = None,
    mailsetu_smtp_id: Optional[str] = None,
    mailsetu_from_email: Optional[str] = None,
    mailsetu_webhook_url: Optional[str] = None,
    admin_notify_email: Optional[str] = None,
    api_key_plain: Optional[str] = None,
    webhook_enabled: Optional[bool] = None,
    webhook_url: Optional[str] = None,
    webhook_secret_plain: Optional[str] = None,
    admin_otp_enabled: Optional[bool] = None,
) -> tuple[Optional[UpiSetting], Optional[str]]:
    clean_upi = (upi_id or "").strip()
    clean_payee = (payee_name or "").strip()
    clean_email = (imap_email or "").strip()

    if is_enabled:
        if not UPI_ID_REGEX.match(clean_upi):
            return None, "Enter a valid UPI ID (e.g. merchant@okaxis) before enabling."
        if not clean_payee:
            return None, "Payee name is required before enabling."
    elif clean_upi and not UPI_ID_REGEX.match(clean_upi):
        return None, "UPI ID format looks invalid."

    setting = get_or_create_settings(session)
    setting.upi_id = clean_upi
    setting.payee_name = clean_payee
    setting.imap_email = clean_email
    setting.is_enabled = bool(is_enabled)
    setting.updated_by = admin_username
    setting.updated_at = utcnow()
    if imap_app_password_plain and imap_app_password_plain.strip():
        setting.imap_app_password_enc = encrypt_secret(imap_app_password_plain.strip())

    if mailsetu_enabled is not None:
        setting.mailsetu_enabled = bool(mailsetu_enabled)
    if mailsetu_base_url is not None:
        setting.mailsetu_base_url = (mailsetu_base_url.strip() or DEFAULT_MAILSETU_URL).rstrip("/")
    if mailsetu_send_mode is not None:
        mode = mailsetu_send_mode.strip().lower()
        setting.mailsetu_send_mode = mode if mode in ("platform", "smtp") else "platform"
    if mailsetu_smtp_id is not None:
        raw_id = str(mailsetu_smtp_id).strip()
        if raw_id:
            if not raw_id.isdigit():
                return None, "MailSetu SMTP ID must be a positive integer."
            setting.mailsetu_smtp_id = int(raw_id)
        else:
            setting.mailsetu_smtp_id = None
    if mailsetu_from_email is not None:
        setting.mailsetu_from_email = mailsetu_from_email.strip()
    if mailsetu_webhook_url is not None:
        wh = mailsetu_webhook_url.strip()
        if wh and not wh.startswith("https://"):
            return None, "MailSetu Webhook URL must start with https://."
        setting.mailsetu_webhook_url = wh
    if admin_notify_email is not None:
        setting.admin_notify_email = admin_notify_email.strip()
    if mailsetu_api_key_plain and mailsetu_api_key_plain.strip():
        setting.mailsetu_api_key_enc = encrypt_secret(mailsetu_api_key_plain.strip())

    # External Integration API Key & Payment Webhook
    if api_key_plain and api_key_plain.strip():
        setting.api_key_enc = encrypt_secret(api_key_plain.strip())
    if webhook_enabled is not None:
        setting.webhook_enabled = bool(webhook_enabled)
    if webhook_url is not None:
        wurl = webhook_url.strip()
        if wurl and not (wurl.startswith("https://") or wurl.startswith("http://")):
            return None, "Payment Webhook URL must start with http:// or https://."
        setting.webhook_url = wurl
    if webhook_secret_plain and webhook_secret_plain.strip():
        setting.webhook_secret_enc = encrypt_secret(webhook_secret_plain.strip())
    if admin_otp_enabled is not None:
        setting.admin_otp_enabled = bool(admin_otp_enabled)

    log_audit(
        session,
        "SETTINGS_UPDATED",
        actor_type="ADMIN",
        actor_id=admin_username,
        metadata={
            "upi_id": setting.upi_id,
            "payee_name": setting.payee_name,
            "imap_email": setting.imap_email,
            "is_enabled": setting.is_enabled,
            "password_updated": bool(imap_app_password_plain and imap_app_password_plain.strip()),
            "mailsetu_enabled": setting.mailsetu_enabled,
            "mailsetu_key_updated": bool(mailsetu_api_key_plain and mailsetu_api_key_plain.strip()),
            "webhook_enabled": setting.webhook_enabled,
            "api_key_updated": bool(api_key_plain and api_key_plain.strip()),
            "webhook_secret_updated": bool(webhook_secret_plain and webhook_secret_plain.strip()),
        },
    )
    return setting, None


def check_imap_connection(session: Session, *, admin_username: str) -> tuple[bool, str]:
    setting = session.get(UpiSetting, 1)
    if not setting or not setting.imap_email or not setting.imap_app_password_enc:
        if setting and setting.mailsetu_enabled and setting.mailsetu_api_key_enc:
            from features.mail.service import check_mailsetu_inbox
            return check_mailsetu_inbox(session, admin_username=admin_username)
        return False, "MailSetu API Key is recommended (no Gmail App Password needed). Or enter direct IMAP credentials below."

    password = decrypt_secret(setting.imap_app_password_enc)
    conn: Optional[imaplib.IMAP4_SSL] = None
    try:
        conn = imaplib.IMAP4_SSL("imap.gmail.com", 993, timeout=15)
        conn.login(setting.imap_email, password)
        readable = []
        for box in ("INBOX", "[Gmail]/Spam"):
            st, _ = conn.select(f'"{box}"', readonly=True)
            if st == "OK":
                readable.append(box)
        log_audit(
            session,
            "IMAP_TEST_OK",
            actor_type="ADMIN",
            actor_id=admin_username,
            metadata={"folders": readable},
        )
        return True, f"Connected to {setting.imap_email}. Readable: {', '.join(readable)}."
    except Exception as exc:
        log_audit(
            session,
            "IMAP_TEST_FAILED",
            actor_type="ADMIN",
            actor_id=admin_username,
            metadata={"error": str(exc)},
        )
        return False, f"IMAP login failed: {exc}"
    finally:
        if conn is not None:
            try:
                conn.logout()
            except Exception:
                pass
