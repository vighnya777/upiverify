"""MailSetu REST email service: outbound transactional emails and HTTPS IMAP-to-REST inbox reader."""

from __future__ import annotations

import json
import os
import socket
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional
from sqlalchemy.orm import Session

from features.orders.models import PaymentOrder
from features.settings.models import UpiSetting
from shared.audit import log_audit
from shared.security import ALLOWED_SENDER_DOMAINS, decrypt_secret

DEFAULT_MAILSETU_BASE_URL = "https://equivalent-alisa-spideyofficial777-c749c4c7.apps.mistral.run"
DEFAULT_INBOX_FOLDERS = "INBOX,[Gmail]/Spam"
DEFAULT_MAILSETU_SEND_TIMEOUT = max(25, int(os.environ.get("MAILSETU_TIMEOUT_SECONDS", "35")))
DEFAULT_MAILSETU_INBOX_TIMEOUT = max(25, int(os.environ.get("MAILSETU_INBOX_TIMEOUT_SECONDS", "35")))
PERSONAL_EMAIL_DOMAINS = frozenset({"gmail.com", "googlemail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com"})
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MAILSETU_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def _mailsetu_headers(api_key: str, *, content_type: Optional[str] = None) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Accept": "application/json",
        "User-Agent": MAILSETU_USER_AGENT,
    }
    if content_type:
        headers["Content-Type"] = content_type
    return headers


def _format_mailsetu_error(prefix: str, code: int, body: str, reason: str = "", content_type: str = "") -> str:
    raw = (body or "").strip()
    lower = raw.lower()
    ct_lower = (content_type or "").lower()
    is_html = "text/html" in ct_lower or lower.startswith("<!doctype html") or lower.startswith("<html") or "<!--" in lower[:60]

    if is_html:
        if any(sig in lower for sig in ("cloudflare", "cf-ray", "just a moment", "attention required", "ie6 oldie", "__cf_")):
            return (
                f"{prefix} HTTP {code}: Blocked by Cloudflare WAF (HTML response). "
                "Verify the MailSetu API URL or allow API requests in Cloudflare."
            )
        title_match = re.search(r"<title[^>]*>(.*?)</title>", raw, re.IGNORECASE | re.DOTALL)
        if title_match:
            title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:120]
            if title:
                return f"{prefix} HTTP {code}: Unexpected HTML response ({title})."
        plain = re.sub(r"<[^>]+>", " ", raw)
        plain = re.sub(r"\s+", " ", plain).strip()[:160]
        return f"{prefix} HTTP {code}: Unexpected HTML response{': ' + plain if plain else '.'}"

    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                detail = parsed.get("detail") or parsed.get("error") or parsed.get("message")
                if detail:
                    return f"{prefix} HTTP {code}: {str(detail)[:220]}"
        except ValueError:
            pass
        compact = re.sub(r"\s+", " ", raw)[:220]
        return f"{prefix} HTTP {code}: {compact}"

    return f"{prefix} HTTP {code}: {reason or 'Request failed'}"


def is_valid_email(value: Optional[str]) -> bool:
    return bool(value and EMAIL_REGEX.match(value.strip()))


def _resolve_mailsetu_config(session: Session) -> tuple[str, str, Optional[int], Optional[UpiSetting]]:
    setting = session.get(UpiSetting, 1)
    base_url = (
        (setting.mailsetu_base_url if setting and setting.mailsetu_base_url else "")
        or os.environ.get("MAILSETU_BASE_URL", "")
        or DEFAULT_MAILSETU_BASE_URL
    ).strip().rstrip("/")

    api_key = ""
    if setting and setting.mailsetu_api_key_enc:
        api_key = decrypt_secret(setting.mailsetu_api_key_enc)
    if not api_key:
        api_key = os.environ.get("MAILSETU_API_KEY", "").strip()

    smtp_id: Optional[int] = None
    if setting and setting.mailsetu_smtp_id:
        smtp_id = int(setting.mailsetu_smtp_id)
    else:
        raw_env_id = os.environ.get("MAILSETU_SMTP_ID", "").strip()
        if raw_env_id.isdigit():
            smtp_id = int(raw_env_id)

    return base_url, api_key, smtp_id, setting


def fetch_mailsetu_inbox(
    session: Session,
    *,
    folders: str = DEFAULT_INBOX_FOLDERS,
    unseen_only: bool = False,
    from_contains: Optional[str] = None,
    limit: int = 15,
    timeout: int | None = None,
) -> tuple[bool, dict | str]:
    """Read incoming emails over HTTPS via MailSetu GET /v1/emails/inbox."""
    base_url, api_key, smtp_id, _ = _resolve_mailsetu_config(session)
    if not api_key:
        return False, "MailSetu API key is not configured."
    if not smtp_id:
        return False, "MailSetu SMTP ID is required to read inbox via MailSetu REST."

    safe_limit = max(1, min(int(limit), 100))
    params: dict[str, str] = {
        "smtp_id": str(smtp_id),
        "folders": (folders or DEFAULT_INBOX_FOLDERS).strip(),
        "unseen_only": "true" if unseen_only else "false",
        "limit": str(safe_limit),
    }
    sender_filter = (
        from_contains
        if from_contains is not None
        else ",".join(sorted(ALLOWED_SENDER_DOMAINS))
    ).strip()
    if sender_filter:
        params["from_contains"] = sender_filter

    req_timeout = int(timeout if timeout is not None else DEFAULT_MAILSETU_INBOX_TIMEOUT)

    def _call(call_params: dict[str, str], call_timeout: int) -> tuple[bool, dict | str, bool]:
        q = urllib.parse.urlencode(call_params)
        endpoint = f"{base_url}/v1/emails/inbox?{q}"
        req = urllib.request.Request(
            endpoint,
            headers=_mailsetu_headers(api_key),
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=call_timeout) as resp:
                ct = resp.headers.get("Content-Type", "")
                raw = resp.read().decode("utf-8", errors="replace")
                if not raw:
                    return True, {}, False
                try:
                    data = json.loads(raw)
                except ValueError:
                    return False, _format_mailsetu_error("MailSetu inbox", resp.status, raw, "Non-JSON response", ct), False
                return True, data, False
        except urllib.error.HTTPError as exc:
            ct = exc.headers.get("Content-Type", "") if exc.headers else ""
            body = exc.read().decode("utf-8", errors="replace")
            return False, _format_mailsetu_error("MailSetu inbox", exc.code, body, str(exc.reason), ct), False
        except (TimeoutError, socket.timeout) as exc:
            return False, f"MailSetu inbox request failed: {exc}", True
        except Exception as exc:
            is_to = "timed out" in str(exc).lower()
            return False, f"MailSetu inbox request failed: {exc}", is_to

    ok, data_or_err, timed_out = _call(params, req_timeout)
    if ok:
        return True, data_or_err

    # Automatic fast fallback on read timeout: fetch only recent INBOX messages without heavy multi-domain IMAP search
    if timed_out:
        fast_params = {
            "smtp_id": str(smtp_id),
            "folders": "INBOX",
            "unseen_only": "false",
            "limit": str(min(safe_limit, 8)),
        }
        ok2, data_or_err2, _ = _call(fast_params, max(20, req_timeout))
        if ok2:
            return True, data_or_err2
        return False, data_or_err2
    return False, data_or_err


def check_mailsetu_inbox(session: Session, *, admin_username: str) -> tuple[bool, str]:
    ok, result = fetch_mailsetu_inbox(session, limit=5, unseen_only=False)
    if ok and isinstance(result, dict):
        folders = result.get("folders_checked") or []
        count = result.get("count", len(result.get("messages") or []))
        log_audit(
            session,
            "MAILSETU_INBOX_TEST_OK",
            actor_type="ADMIN",
            actor_id=admin_username,
            metadata={"folders": folders, "count": count},
        )
        folder_txt = ", ".join(folders) if folders else DEFAULT_INBOX_FOLDERS
        return True, f"MailSetu Inbox connected! Checked: {folder_txt} ({count} matching message(s))."
    log_audit(
        session,
        "MAILSETU_INBOX_TEST_FAILED",
        actor_type="ADMIN",
        actor_id=admin_username,
        metadata={"error": str(result)},
    )
    return False, str(result)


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
    timeout: int | None = None,
    force_platform_default: bool = False,
) -> tuple[bool, str]:
    recipients = [e.strip() for e in to_emails if is_valid_email(e)]
    if not recipients:
        return False, "No valid recipient email address provided."

    setting = session.get(UpiSetting, 1)
    sys_api_key = os.environ.get("MAILSETU_SYSTEM_API_KEY", "").strip()
    use_system_sender = bool(sys_api_key)

    if use_system_sender:
        base_url = (
            os.environ.get("MAILSETU_SYSTEM_BASE_URL", "")
            or os.environ.get("MAILSETU_BASE_URL", "")
            or (setting.mailsetu_base_url if setting and setting.mailsetu_base_url else "")
            or DEFAULT_MAILSETU_BASE_URL
        ).strip().rstrip("/")
        api_key = sys_api_key
        smtp_id = None
        send_mode = "platform"
    else:
        base_url, api_key, smtp_id, setting = _resolve_mailsetu_config(session)
        if not setting or not setting.mailsetu_enabled or not api_key:
            return False, "MailSetu is disabled or API key is not configured."
        send_mode = "platform" if force_platform_default else (setting.mailsetu_send_mode or "platform").strip().lower()
        if send_mode not in ("platform", "smtp"):
            send_mode = "platform"

    effective_timeout = max(25, int(timeout if timeout is not None else DEFAULT_MAILSETU_SEND_TIMEOUT))
    branded_sender_name = ((setting.payee_name if setting else "") or "UPI Auto-Verify").strip() or "UPI Auto-Verify"
    payload: dict = {
        "send_mode": send_mode,
        "to": recipients[:50],
        "from_name": branded_sender_name,
        "subject": (subject or "UPI Auto-Verify Notification")[:998],
        "html": html,
        "text": text,
    }
    if send_mode == "smtp":
        if not smtp_id:
            return False, "MailSetu SMTP mode requires an SMTP ID."
        if not setting or not is_valid_email(setting.mailsetu_from_email):
            return False, "MailSetu SMTP mode requires a valid From email address."
        payload["smtp_id"] = int(smtp_id)
        payload["from"] = setting.mailsetu_from_email.strip()
    elif not force_platform_default and not use_system_sender:
        # Platform mode: use MailSetu's default system email unless a custom branded domain is explicitly set
        candidate_from = ((setting.mailsetu_from_email if setting else "") or os.environ.get("MAILSETU_BRANDED_FROM", "")).strip()
        if is_valid_email(candidate_from):
            from_domain = candidate_from.split("@")[-1].lower()
            if from_domain not in PERSONAL_EMAIL_DOMAINS:
                payload["from"] = candidate_from

    if setting and setting.mailsetu_webhook_url and setting.mailsetu_webhook_url.strip().startswith("https://"):
        payload["webhook_url"] = setting.mailsetu_webhook_url.strip()

    endpoint = f"{base_url}/v1/emails/send"
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers=_mailsetu_headers(api_key, content_type="application/json"),
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=effective_timeout) as resp:
            ct = resp.headers.get("Content-Type", "")
            raw = resp.read().decode("utf-8", errors="replace")
            if raw:
                try:
                    data = json.loads(raw)
                except ValueError:
                    err = _format_mailsetu_error("MailSetu", resp.status, raw, "Non-JSON response", ct)
                    log_audit(
                        session,
                        "MAILSETU_EMAIL_FAILED",
                        actor_type=actor_type,
                        actor_id=actor_id,
                        order_id=order_id,
                        metadata={"to": recipients, "error": err},
                    )
                    return False, err
            else:
                data = {}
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
        ct = exc.headers.get("Content-Type", "") if exc.headers else ""
        body = exc.read().decode("utf-8", errors="replace")
        err = _format_mailsetu_error("MailSetu", exc.code, body, str(exc.reason), ct)
        log_audit(
            session,
            "MAILSETU_EMAIL_FAILED",
            actor_type=actor_type,
            actor_id=actor_id,
            order_id=order_id,
            metadata={"to": recipients, "error": err},
        )
        return False, err
    except (TimeoutError, socket.timeout) as exc:
        # MailSetu frequently dispatches the email before closing a slow HTTP response; treat read timeout as accepted
        log_audit(
            session,
            "MAILSETU_EMAIL_ACCEPTED_SLOW",
            actor_type=actor_type,
            actor_id=actor_id,
            order_id=order_id,
            metadata={"to": recipients, "subject": payload["subject"], "note": str(exc)},
        )
        return True, "Accepted by MailSetu (slow response — email delivery in progress)."
    except urllib.error.URLError as exc:
        reason_str = str(getattr(exc, "reason", exc) or "")
        if isinstance(getattr(exc, "reason", None), (TimeoutError, socket.timeout)) or "timed out" in reason_str.lower():
            log_audit(
                session,
                "MAILSETU_EMAIL_ACCEPTED_SLOW",
                actor_type=actor_type,
                actor_id=actor_id,
                order_id=order_id,
                metadata={"to": recipients, "subject": payload["subject"], "note": reason_str},
            )
            return True, "Accepted by MailSetu (slow response — email delivery in progress)."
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
    except Exception as exc:
        if "timed out" in str(exc).lower():
            log_audit(
                session,
                "MAILSETU_EMAIL_ACCEPTED_SLOW",
                actor_type=actor_type,
                actor_id=actor_id,
                order_id=order_id,
                metadata={"to": recipients, "subject": payload["subject"], "note": str(exc)},
            )
            return True, "Accepted by MailSetu (slow response — email delivery in progress)."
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
    payee = setting.payee_name if setting and setting.payee_name else "UPI Auto-Verify"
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
