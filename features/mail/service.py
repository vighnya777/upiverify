"""MailSetu REST email service for transactional receipts, late-review notices, and test emails."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from typing import Optional
from sqlalchemy.orm import Session

from features.orders.models import PaymentOrder
from features.settings.models import UpiSetting
from shared.audit import log_audit
from shared.security import decrypt_secret

DEFAULT_MAILSETU_BASE_URL = "https://equivalent-alisa-spideyofficial777-c749c4c7.apps.mistral.run"
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def is_valid_email(value: Optional[str]) -> bool:
    return bool(value and EMAIL_REGEX.match(value.strip()))


def send_mailsetu_email(
    session: Session,
    *,
    to_emails: list[str],
    subject: str,
    html: str,
    text: str,
    order_id: Optional[str] = None,
    actor_type: str = "SYSTEM",
    actor_id: str = "mailsetu",
    timeout: int = 12,
) -> tuple[bool, str]:
    recipients = [e.strip() for e in to_emails if is_valid_email(e)]
    if not recipients:
        return False, "No valid recipient email address provided."

    setting = session.get(UpiSetting, 1)
    if not setting or not setting.mailsetu_enabled or not setting.mailsetu_api_key_enc:
        return False, "MailSetu is disabled or API key is not configured."

    api_key = decrypt_secret(setting.mailsetu_api_key_enc)
    if not api_key:
        return False, "Failed to decrypt MailSetu API key."

    base_url = (setting.mailsetu_base_url or DEFAULT_MAILSETU_BASE_URL).strip().rstrip("/")
    send_mode = (setting.mailsetu_send_mode or "platform").strip().lower()
    if send_mode not in ("platform", "smtp"):
        send_mode = "platform"

    payload: dict = {
        "send_mode": send_mode,
        "to": recipients[:50],
        "subject": (subject or "UPI Auto-Verify Notification")[:998],
        "html": html,
        "text": text,
    }
    if send_mode == "smtp":
        if not setting.mailsetu_smtp_id:
            return False, "MailSetu SMTP mode requires an SMTP ID."
        if not is_valid_email(setting.mailsetu_from_email):
            return False, "MailSetu SMTP mode requires a valid From email address."
        payload["smtp_id"] = int(setting.mailsetu_smtp_id)
        payload["from"] = setting.mailsetu_from_email.strip()
    elif is_valid_email(setting.mailsetu_from_email):
        payload["from"] = setting.mailsetu_from_email.strip()

    if setting.mailsetu_webhook_url and setting.mailsetu_webhook_url.strip().startswith("https://"):
        payload["webhook_url"] = setting.mailsetu_webhook_url.strip()

    endpoint = f"{base_url}/v1/emails/send"
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "UPIAutoVerify-MailSetu/1.0",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            data = json.loads(raw) if raw else {}
            msg_id = data.get("message_id", "")
            status = data.get("status", "accepted")
            log_audit(
                session,
                "MAILSETU_EMAIL_SENT",
                actor_type=actor_type,
                actor_id=actor_id,
                order_id=order_id,
                metadata={
                    "to": recipients,
                    "subject": payload["subject"],
                    "send_mode": send_mode,
                    "status": status,
                    "message_id": msg_id,
                },
            )
            return True, f"Sent via MailSetu ({status}) {msg_id}".strip()
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:300]
        err = f"MailSetu HTTP {exc.code}: {body or exc.reason}"
        log_audit(
            session,
            "MAILSETU_EMAIL_FAILED",
            actor_type=actor_type,
            actor_id=actor_id,
            order_id=order_id,
            metadata={"to": recipients, "error": err},
        )
        return False, err
    except Exception as exc:
        err = f"MailSetu request failed: {exc}"
        log_audit(
            session,
            "MAILSETU_EMAIL_FAILED",
            actor_type=actor_type,
            actor_id=actor_id,
            order_id=order_id,
            metadata={"to": recipients, "error": err},
        )
        return False, err


def send_receipt_email(
    session: Session,
    order: PaymentOrder,
    *,
    actor_type: str = "SYSTEM",
    actor_id: str = "mailsetu",
) -> tuple[bool, str]:
    if not is_valid_email(order.payer_contact):
        return False, "Payer contact is not an email address."

    setting = session.get(UpiSetting, 1)
    payee = (setting.payee_name if setting and setting.payee_name else "UPI Auto-Verify")
    receipt = order.receipt_number or f"RCPT-{order.id}"
    amount = f"{order.unique_amount:.2f}"
    utr = order.utr or "—"
    subject = f"Payment Verified: ₹{amount} — Receipt {receipt}"
    text = (
        f"Hello {order.payer_name},\n\n"
        f"Your UPI payment to {payee} has been verified.\n"
        f"Receipt Number: {receipt}\n"
        f"Order ID: {order.id}\n"
        f"Reference: {order.reference_id}\n"
        f"Amount Paid: INR {amount}\n"
        f"UTR / Bank Ref: {utr}\n\n"
        f"Thank you!"
    )
    html = f"""
    <div style="font-family:Inter,system-ui,sans-serif;max-width:560px;margin:0 auto;background:#f8fbff;padding:24px;border-radius:16px;border:1px solid #dbeafe;">
      <div style="background:linear-gradient(135deg,#0052ff,#06b6d4);color:#fff;padding:18px 22px;border-radius:12px;">
        <div style="font-size:12px;letter-spacing:0.08em;text-transform:uppercase;opacity:0.9;">UPI Auto-Verify Receipt</div>
        <h2 style="margin:6px 0 0;font-size:22px;">₹{amount} Verified</h2>
      </div>
      <div style="background:#fff;padding:20px;border-radius:12px;margin-top:14px;border:1px solid #e2e8f0;">
        <p style="margin:0 0 12px;color:#0f172a;">Hi <strong>{order.payer_name}</strong>, your UPI payment to <strong>{payee}</strong> is confirmed.</p>
        <table style="width:100%;border-collapse:collapse;font-size:14px;color:#334155;">
          <tr><td style="padding:7px 0;color:#64748b;">Receipt</td><td style="padding:7px 0;text-align:right;font-weight:700;">{receipt}</td></tr>
          <tr><td style="padding:7px 0;color:#64748b;">Order ID</td><td style="padding:7px 0;text-align:right;">{order.id}</td></tr>
          <tr><td style="padding:7px 0;color:#64748b;">Reference</td><td style="padding:7px 0;text-align:right;">{order.reference_id}</td></tr>
          <tr><td style="padding:7px 0;color:#64748b;">UTR</td><td style="padding:7px 0;text-align:right;font-family:monospace;font-weight:700;">{utr}</td></tr>
        </table>
      </div>
    </div>
    """
    return send_mailsetu_email(
        session,
        to_emails=[order.payer_contact.strip()],
        subject=subject,
        html=html,
        text=text,
        order_id=order.id,
        actor_type=actor_type,
        actor_id=actor_id,
    )


def send_late_notice_email(
    session: Session,
    order: PaymentOrder,
    *,
    status_label: str = "LATE_PAID",
    reason: str = "",
    actor_type: str = "SYSTEM",
    actor_id: str = "mailsetu",
) -> tuple[bool, str]:
    setting = session.get(UpiSetting, 1)
    recipients: list[str] = []
    if is_valid_email(order.payer_contact):
        recipients.append(order.payer_contact.strip())
    if setting and is_valid_email(setting.admin_notify_email):
        admin_addr = setting.admin_notify_email.strip()
        if admin_addr not in recipients:
            recipients.append(admin_addr)
    if not recipients:
        return False, "No valid email recipient for late payment notification."

    amount = f"{order.unique_amount:.2f}"
    if status_label == "REJECTED":
        subject = f"Payment Rejected: Order {order.id} (₹{amount})"
        summary = f"Your late UPI payment for Order {order.id} was rejected by the administrator."
    else:
        subject = f"Late Payment Under Admin Review: Order {order.id} (₹{amount})"
        summary = f"Your UPI payment for Order {order.id} arrived after the 15-minute window and is queued for manual admin review."

    note = f"\nNote: {reason}" if reason else ""
    text = f"Hello {order.payer_name},\n\n{summary}\nOrder ID: {order.id}\nAmount: INR {amount}\nUTR: {order.utr or '—'}{note}\n"
    html = f"<p>Hello <strong>{order.payer_name}</strong>,</p><p>{summary}</p><p><strong>Order:</strong> {order.id} · <strong>Amount:</strong> ₹{amount} · <strong>UTR:</strong> {order.utr or '—'}</p>{f'<p>Note: {reason}</p>' if reason else ''}"
    return send_mailsetu_email(
        session,
        to_emails=recipients,
        subject=subject,
        html=html,
        text=text,
        order_id=order.id,
        actor_type=actor_type,
        actor_id=actor_id,
    )


def send_test_mailsetu_email(
    session: Session,
    *,
    recipient_email: str,
    admin_username: str,
) -> tuple[bool, str]:
    if not is_valid_email(recipient_email):
        return False, "Enter a valid recipient email address for the MailSetu test."
    return send_mailsetu_email(
        session,
        to_emails=[recipient_email.strip()],
        subject="UPI Auto-Verify — MailSetu Connection Test",
        html="<div style='font-family:Inter,sans-serif;padding:18px;border-radius:12px;background:#eff6ff;border:1px solid #bfdbfe;'><h3 style='margin:0 0 6px;color:#0052ff;'>MailSetu Connected</h3><p style='margin:0;color:#334155;'>Your standalone UPI Auto-Verify instance is ready to send transactional receipts and late-review alerts via MailSetu.</p></div>",
        text="MailSetu Connected: Your standalone UPI Auto-Verify instance is ready to send transactional receipts and late-review alerts.",
        actor_type="ADMIN",
        actor_id=admin_username,
    )
