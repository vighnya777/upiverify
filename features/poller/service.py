"""Payment alert poller: MailSetu HTTPS REST reader (primary for Render) with Gmail IMAP fallback."""

from __future__ import annotations

import email
import imaplib
import logging
import os
import re
import threading
import time
from datetime import datetime
from decimal import Decimal
from email.header import decode_header
from email.message import Message
from email.utils import parseaddr, parsedate_to_datetime
from typing import Optional
from sqlalchemy import and_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from extensions import get_session, utcnow
from features.mail.service import fetch_mailsetu_inbox, send_late_notice_email
from features.orders.models import PaymentOrder
from features.orders.service import as_utc, mark_order_paid, to_money
from features.poller.models import EmailCredit
from features.poller.parser import diagnose_credit_email, parse_credit_email
from features.settings.models import UpiSetting
from features.webhook.service import dispatch_payment_webhook
from shared.audit import log_audit
from shared.security import ALLOWED_SENDER_DOMAINS, decrypt_secret, is_allowed_sender_domain

logger = logging.getLogger("upiverify.poller")

IMAP_HOST = "imap.gmail.com"
IMAP_PORT = 993
MAILBOXES = ("INBOX", "[Gmail]/Spam")


def process_credit_email(
    session: Session,
    *,
    message_uid: str,
    mailbox: str,
    sender_email: str,
    sender_domain: str,
    subject: str,
    amount: Decimal,
    utr: str,
    received_at: Optional[datetime] = None,
    raw_snippet: str = "",
    now: Optional[datetime] = None,
) -> dict:
    ts = as_utc(now or utcnow())
    clean_amt = to_money(amount)
    clean_utr = utr.strip().upper()
    clean_uid = str(message_uid).strip()

    # Deduplicate by (mailbox, uid)
    if clean_uid and session.execute(
        select(EmailCredit.id).where(
            and_(EmailCredit.mailbox == mailbox, EmailCredit.message_uid == clean_uid)
        )
    ).first():
        return {"status": "duplicate_uid", "uid": clean_uid, "mailbox": mailbox}

    if session.execute(select(EmailCredit).where(EmailCredit.utr == clean_utr)).scalar_one_or_none():
        log_audit(session, "DUPLICATE_EMAIL_UTR_IGNORED", metadata={"utr": clean_utr, "amount": f"{clean_amt:.2f}"})
        return {"status": "duplicate_utr", "utr": clean_utr}

    dup_order = session.execute(select(PaymentOrder).where(PaymentOrder.utr == clean_utr)).scalar_one_or_none()
    if dup_order:
        log_audit(session, "DUPLICATE_UTR_BLOCKED", order_id=dup_order.id, metadata={"utr": clean_utr})
        return {"status": "duplicate_utr", "utr": clean_utr}

    credit = EmailCredit(
        message_uid=clean_uid,
        mailbox=mailbox,
        sender_email=sender_email,
        sender_domain=sender_domain,
        subject=subject[:500] if subject else "",
        amount=clean_amt,
        utr=clean_utr,
        received_at=as_utc(received_at) if received_at else ts,
        raw_snippet=raw_snippet[:400] if raw_snippet else "",
    )
    session.add(credit)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        return {"status": "duplicate_utr", "utr": clean_utr}

    pending = session.execute(
        select(PaymentOrder)
        .where(
            and_(
                PaymentOrder.unique_amount == clean_amt,
                PaymentOrder.status == "PENDING",
                PaymentOrder.expires_at >= ts,
            )
        )
        .order_by(PaymentOrder.created_at.desc())
    ).scalars().first()

    if pending:
        mark_order_paid(
            session,
            pending,
            clean_utr,
            actor_type="SYSTEM",
            actor_id="poller",
            action="AUTO_MATCHED_PAID",
            now=ts,
        )
        credit.matched_order_id = pending.id
        return {"status": "matched_paid", "order_id": pending.id, "utr": clean_utr}

    expired = session.execute(
        select(PaymentOrder)
        .where(
            and_(
                PaymentOrder.unique_amount == clean_amt,
                PaymentOrder.status.in_(("PENDING", "EXPIRED")),
                PaymentOrder.expires_at < ts,
            )
        )
        .order_by(PaymentOrder.created_at.desc())
    ).scalars().first()

    if expired:
        expired.status = "LATE_PAID"
        expired.utr = clean_utr
        expired.failure_reason = "Payment received after 15-minute expiry; awaiting admin review."
        credit.matched_order_id = expired.id
        session.flush()
        log_audit(
            session,
            "LATE_PAYMENT_FLAGGED",
            actor_type="SYSTEM",
            actor_id="poller",
            order_id=expired.id,
            metadata={"utr": clean_utr, "amount": f"{clean_amt:.2f}"},
        )
        try:
            send_late_notice_email(session, expired, status_label="LATE_PAID", reason=expired.failure_reason)
        except Exception:
            pass
        try:
            dispatch_payment_webhook(session, expired, event="payment.late")
        except Exception:
            pass
        return {"status": "late_paid", "order_id": expired.id, "utr": clean_utr}

    log_audit(
        session,
        "UNMATCHED_CREDIT_STORED",
        metadata={"utr": clean_utr, "amount": f"{clean_amt:.2f}", "sender_domain": sender_domain},
    )
    return {"status": "unmatched", "utr": clean_utr}


def _parse_iso_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except Exception:
        try:
            return parsedate_to_datetime(str(value))
        except Exception:
            return None


def _poll_via_mailsetu(*, preview_only: bool = False) -> dict:
    report: dict = {
        "ok": False,
        "source": "mailsetu",
        "folders_checked": [],
        "fetched": 0,
        "processed": 0,
        "matched": 0,
        "items": [],
        "error": "",
    }
    with get_session() as db:
        # Fast primary read: fetch latest INBOX messages without heavy multi-domain server search
        # (Python filters ALLOWED_SENDER_DOMAINS locally in microseconds, avoiding MailSetu IMAP timeouts)
        ok, result = fetch_mailsetu_inbox(
            db,
            folders="INBOX",
            unseen_only=False,
            from_contains="",
            limit=12,
            timeout=25,
        )
        if not ok or not isinstance(result, dict):
            logger.warning("MailSetu inbox poll failed: %s", result)
            report["error"] = str(result)
            return report

        report["ok"] = True
        folders_checked = list(result.get("folders_checked") or ["INBOX"])
        messages = list(result.get("messages") or [])

        # Optional lightweight Spam check (only if not already checked; non-fatal if slow/unavailable)
        if "[Gmail]/Spam" not in folders_checked:
            try:
                ok_spam, spam_res = fetch_mailsetu_inbox(
                    db,
                    folders="[Gmail]/Spam",
                    unseen_only=False,
                    from_contains="",
                    limit=5,
                    timeout=10,
                )
                if ok_spam and isinstance(spam_res, dict):
                    for f in (spam_res.get("folders_checked") or ["[Gmail]/Spam"]):
                        if f not in folders_checked:
                            folders_checked.append(f)
                    seen_keys = {(str(m.get("mailbox", "INBOX")), str(m.get("uid", ""))) for m in messages}
                    for sm in (spam_res.get("messages") or []):
                        key = (str(sm.get("mailbox", "[Gmail]/Spam")), str(sm.get("uid", "")))
                        if key not in seen_keys:
                            seen_keys.add(key)
                            messages.append(sm)
            except Exception:
                pass

        report["folders_checked"] = folders_checked
        report["fetched"] = len(messages)

        for msg in messages:
            uid = str(msg.get("uid", "")).strip()
            mailbox = str(msg.get("mailbox", "INBOX")).strip() or "INBOX"
            sender_email = str(msg.get("from_email", "")).strip().lower()
            domain = str(msg.get("from_domain", "")).strip().lower()
            if not domain and "@" in sender_email:
                domain = sender_email.split("@")[-1]
            subject = str(msg.get("subject", ""))
            body = str(msg.get("text_body") or "") or str(msg.get("html_body") or "")
            diag = diagnose_credit_email(subject, body)

            item = {
                "uid": uid,
                "mailbox": mailbox,
                "from_email": sender_email,
                "subject": subject[:120],
                "amount": f"{diag['amount']:.2f}" if diag["amount"] is not None else "—",
                "utr": diag["utr"] or "—",
                "status": "skipped",
                "reason": diag["reason"],
            }

            if not is_allowed_sender_domain(domain):
                item["reason"] = f"DOMAIN_BLOCKED ({domain})"
                report["items"].append(item)
                continue

            already_seen = bool(
                uid
                and db.execute(
                    select(EmailCredit.id).where(
                        and_(EmailCredit.mailbox == mailbox, EmailCredit.message_uid == uid)
                    )
                ).first()
            )
            if already_seen:
                item["status"] = "seen"
                item["reason"] = "ALREADY_PROCESSED"
                report["items"].append(item)
                continue

            if not diag["parsed"]:
                report["items"].append(item)
                continue

            if preview_only:
                item["status"] = "ready"
                item["reason"] = "READY_TO_MATCH"
                report["items"].append(item)
                continue

            received_at = _parse_iso_dt(msg.get("date"))
            res = process_credit_email(
                db,
                message_uid=uid,
                mailbox=mailbox,
                sender_email=sender_email,
                sender_domain=domain,
                subject=subject,
                amount=diag["amount"],
                utr=diag["utr"],
                received_at=received_at,
                raw_snippet=body[:400],
            )
            item["status"] = res.get("status", "processed")
            item["reason"] = res.get("order_id") or res.get("status", "")
            report["items"].append(item)
            if res.get("status") not in ("duplicate_uid",):
                report["processed"] += 1
                if res.get("status") in ("matched_paid", "late_paid"):
                    report["matched"] += 1
                logger.info("MailSetu [%s] uid=%s -> %s", mailbox, uid, res)
        return report


def _decode_hdr(value: Optional[str]) -> str:
    if not value:
        return ""
    return "".join(
        b.decode(cs or "utf-8", errors="replace") if isinstance(b, bytes) else b
        for b, cs in decode_header(value)
    )


def _extract_body(msg: Message) -> str:
    chunks: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if "attachment" in str(part.get("Content-Disposition") or "").lower():
                continue
            if ctype in ("text/plain", "text/html"):
                payload = part.get_payload(decode=True)
                if payload:
                    txt = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
                    if ctype == "text/html":
                        txt = re.sub(r"<[^>]+>", " ", txt)
                    chunks.append(txt)
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            txt = payload.decode(msg.get_content_charset() or "utf-8", errors="replace")
            if msg.get_content_type() == "text/html":
                txt = re.sub(r"<[^>]+>", " ", txt)
            chunks.append(txt)
    return " ".join(" ".join(chunks).split())


def _handle_raw(mailbox: str, uid: str, raw: bytes) -> Optional[dict]:
    msg = email.message_from_bytes(raw)
    _, sender_email = parseaddr(msg.get("From", ""))
    sender_email = sender_email.strip().lower()
    domain = sender_email.split("@")[-1] if "@" in sender_email else ""
    if not is_allowed_sender_domain(domain):
        return None

    subject = _decode_hdr(msg.get("Subject"))
    body = _extract_body(msg)
    parsed = parse_credit_email(subject, body)
    if not parsed:
        return None

    amount, utr = parsed
    received_at = _parse_iso_dt(msg.get("Date"))

    with get_session() as db:
        return process_credit_email(
            db,
            message_uid=uid,
            mailbox=mailbox,
            sender_email=sender_email,
            sender_domain=domain,
            subject=subject,
            amount=amount,
            utr=utr,
            received_at=received_at,
            raw_snippet=body[:400],
        )


def poll_once_detailed(*, preview_only: bool = False) -> dict:
    with get_session() as db:
        st = db.get(UpiSetting, 1)
        if not st or not st.is_enabled:
            return {
                "ok": False,
                "source": "none",
                "folders_checked": [],
                "fetched": 0,
                "processed": 0,
                "matched": 0,
                "items": [],
                "error": "UPI payments are currently disabled in Settings.",
            }
        has_mailsetu_reader = bool(
            (st.mailsetu_api_key_enc or os.environ.get("MAILSETU_API_KEY", "").strip())
            and (st.mailsetu_smtp_id or os.environ.get("MAILSETU_SMTP_ID", "").strip().isdigit())
        )
        imap_email = st.imap_email
        imap_password_enc = st.imap_app_password_enc

    # Primary reader: MailSetu HTTPS IMAP-to-REST (works on Render where port 993 is blocked)
    if has_mailsetu_reader:
        return _poll_via_mailsetu(preview_only=preview_only)

    # Fallback reader: direct Gmail IMAP SSL (for local/VPS environments)
    if not imap_email or not imap_password_enc:
        return {
            "ok": False,
            "source": "none",
            "folders_checked": [],
            "fetched": 0,
            "processed": 0,
            "matched": 0,
            "items": [],
            "error": "Neither MailSetu REST reader nor direct Gmail IMAP is configured.",
        }
    imap_password = decrypt_secret(imap_password_enc)

    processed = 0
    conn: Optional[imaplib.IMAP4_SSL] = None
    try:
        conn = imaplib.IMAP4_SSL(IMAP_HOST, IMAP_PORT, timeout=20)
        conn.login(imap_email, imap_password)
        for mailbox in MAILBOXES:
            status, _ = conn.select(f'"{mailbox}"', readonly=True)
            if status != "OK":
                continue
            status, data = conn.uid("search", None, "UNSEEN")
            if status != "OK" or not data or not data[0]:
                status, data = conn.uid("search", None, "ALL")
                if status != "OK" or not data or not data[0]:
                    continue
                uids = data[0].split()[-20:]
            else:
                uids = data[0].split()[-50:]

            for uid_b in uids:
                uid = uid_b.decode("ascii", errors="ignore")
                fst, msg_data = conn.uid("fetch", uid_b, "(BODY.PEEK[])")
                if fst != "OK" or not msg_data:
                    continue
                raw = next((i[1] for i in msg_data if isinstance(i, tuple) and len(i) >= 2), None)
                if raw:
                    res = _handle_raw(mailbox, uid, raw)
                    if res:
                        processed += 1
                        logger.info("IMAP [%s] uid=%s -> %s", mailbox, uid, res)
    except Exception:
        logger.exception("Gmail IMAP poll error")
    finally:
        if conn is not None:
            try:
                conn.logout()
            except Exception:
                pass
    return {
        "ok": True,
        "source": "imap",
        "folders_checked": list(MAILBOXES),
        "fetched": processed,
        "processed": processed,
        "matched": processed,
        "items": [],
        "error": "",
    }


def poll_once() -> int:
    rep = poll_once_detailed()
    record_poller_run(rep)
    return int(rep.get("processed", 0))


_web_poller_started = False
_web_poller_lock_fh = None


def _acquire_poller_leader_lock() -> bool:
    """Ensure only one Gunicorn worker runs the in-process backup poller (avoids duplicate MailSetu calls)."""
    global _web_poller_lock_fh
    try:
        import fcntl
        fh = open("/tmp/upiverify_web_poller.lock", "w")
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        _web_poller_lock_fh = fh
        return True
    except BlockingIOError:
        return False
    except Exception:
        return True


def start_web_poller_if_enabled(interval_seconds: int = 15) -> bool:
    """Optional in-process background poller for Render Free Tier (single leader across workers)."""
    global _web_poller_started
    if _web_poller_started:
        return False
    if os.environ.get("ENABLE_WEB_POLLER", "").strip().lower() not in ("1", "true", "yes", "on"):
        return False
    if not _acquire_poller_leader_lock():
        logger.info("Skipping duplicate web poller in secondary worker (leader active)")
        return False
    _web_poller_started = True
    safe_interval = max(10, int(interval_seconds))
    with _POLLER_STATE_LOCK:
        _POLLER_STATE['running'] = True
        _POLLER_STATE['interval_seconds'] = safe_interval

    def _loop() -> None:
        logger.info("Started in-process web poller (every %ss)", safe_interval)
        while True:
            try:
                poll_once()
            except Exception:
                logger.exception("Web poller tick failed")
            time.sleep(safe_interval)

    t = threading.Thread(target=_loop, name="upiverify-web-poller", daemon=True)
    t.start()
    return True


def run_forever(interval_seconds: int = 15) -> None:
    logger.info("Starting UPI payment alert poller (every %ss, MailSetu REST primary)...", interval_seconds)
    while True:
        poll_once()
        time.sleep(interval_seconds)


_POLLER_STATE_LOCK = threading.Lock()
_POLLER_STATE: dict = {
    "background_enabled": False,
    "running": False,
    "interval_seconds": 15,
    "last_run_at": None,
    "last_source": "none",
    "last_ok": None,
    "last_fetched": 0,
    "last_matched": 0,
    "last_error": "",
    "last_webhook_at": None,
    "webhook_received": 0,
    "webhook_matched": 0,
}


def record_poller_run(report: dict) -> None:
    with _POLLER_STATE_LOCK:
        _POLLER_STATE["last_run_at"] = utcnow().isoformat()[:19].replace("T", " ") + " UTC"
        _POLLER_STATE["last_source"] = str(report.get("source", "none"))
        _POLLER_STATE["last_ok"] = bool(report.get("ok"))
        _POLLER_STATE["last_fetched"] = int(report.get("fetched", 0) or 0)
        _POLLER_STATE["last_matched"] = int(report.get("matched", 0) or 0)
        _POLLER_STATE["last_error"] = str(report.get("error", "") or "")


def get_poller_status() -> dict:
    with _POLLER_STATE_LOCK:
        snap = dict(_POLLER_STATE)
    snap["background_enabled"] = os.environ.get("ENABLE_WEB_POLLER", "").strip().lower() in ("1", "true", "yes", "on")
    snap["running"] = bool(_web_poller_started)
    return snap


def _extract_webhook_messages(payload: object) -> list[dict]:
    """Normalize MailSetu webhook payloads (single email, wrapped data/email/message, or batch list)."""
    if isinstance(payload, list):
        return [m for m in payload if isinstance(m, dict)]
    if not isinstance(payload, dict):
        return []
    for list_key in ("messages", "emails", "items"):
        if isinstance(payload.get(list_key), list):
            return [m for m in payload[list_key] if isinstance(m, dict)]
    for obj_key in ("data", "email", "message"):
        nested = payload.get(obj_key)
        if isinstance(nested, dict):
            if any(k in nested for k in ("messages", "emails", "items")):
                return _extract_webhook_messages(nested)
            return [nested]
        if isinstance(nested, list):
            return [m for m in nested if isinstance(m, dict)]
    return [payload]


def ingest_mailsetu_webhook_payload(payload: object) -> dict:
    """Immediately parse MailSetu push webhook email(s), match order, mark PAID, and trigger receipt/webhook."""
    report: dict = {
        "ok": True,
        "source": "mailsetu_webhook",
        "fetched": 0,
        "processed": 0,
        "matched": 0,
        "items": [],
        "error": "",
    }
    messages = _extract_webhook_messages(payload)
    report["fetched"] = len(messages)
    if not messages:
        report["ok"] = False
        report["error"] = "No email payload found in webhook body."
        return report

    with get_session() as db:
        st = db.get(UpiSetting, 1)
        if not st or not st.is_enabled:
            report["ok"] = False
            report["error"] = "UPI payments are currently disabled in Settings."
            return report

        for idx, msg in enumerate(messages):
            raw_from = str(
                msg.get("from_email")
                or msg.get("from")
                or msg.get("sender")
                or msg.get("sender_email")
                or ""
            ).strip()
            _, parsed_addr = parseaddr(raw_from)
            sender_email = (parsed_addr or raw_from).strip().lower()
            domain = str(msg.get("from_domain") or msg.get("sender_domain") or "").strip().lower()
            if not domain and "@" in sender_email:
                domain = sender_email.split("@")[-1]

            subject = str(msg.get("subject") or "")
            body = (
                str(msg.get("text_body") or "")
                or str(msg.get("text") or "")
                or str(msg.get("body") or "")
                or str(msg.get("html_body") or "")
                or str(msg.get("html") or "")
            )
            mailbox = str(msg.get("mailbox") or msg.get("folder") or "WEBHOOK").strip() or "WEBHOOK"
            uid = str(
                msg.get("uid")
                or msg.get("message_id")
                or msg.get("id")
                or f"wh-{int(time.time() * 1000)}-{idx}"
            ).strip()
            received_at = _parse_iso_dt(msg.get("date") or msg.get("received_at") or msg.get("timestamp"))

            diag = diagnose_credit_email(subject, body)
            item = {
                "uid": uid,
                "mailbox": mailbox,
                "from_email": sender_email,
                "subject": subject[:120],
                "amount": f"{diag['amount']:.2f}" if diag["amount"] is not None else "—",
                "utr": diag["utr"] or "—",
                "status": "skipped",
                "reason": diag["reason"],
            }

            if not is_allowed_sender_domain(domain):
                item["reason"] = f"DOMAIN_BLOCKED ({domain or 'unknown'})"
                report["items"].append(item)
                continue

            if not diag["parsed"]:
                report["items"].append(item)
                continue

            res = process_credit_email(
                db,
                message_uid=uid,
                mailbox=mailbox,
                sender_email=sender_email,
                sender_domain=domain,
                subject=subject,
                amount=diag["amount"],
                utr=diag["utr"],
                received_at=received_at,
                raw_snippet=body[:400],
            )
            item["status"] = res.get("status", "processed")
            item["reason"] = res.get("order_id") or res.get("status", "")
            report["items"].append(item)
            if res.get("status") not in ("duplicate_uid", "duplicate_utr"):
                report["processed"] += 1
            if res.get("status") in ("matched_paid", "late_paid"):
                report["matched"] += 1
                logger.info("MailSetu Webhook [%s] uid=%s -> %s", mailbox, uid, res)

    with _POLLER_STATE_LOCK:
        _POLLER_STATE["last_webhook_at"] = utcnow().isoformat()[:19].replace("T", " ") + " UTC"
        _POLLER_STATE["webhook_received"] = int(_POLLER_STATE.get("webhook_received", 0)) + report["fetched"]
        _POLLER_STATE["webhook_matched"] = int(_POLLER_STATE.get("webhook_matched", 0)) + report["matched"]
    record_poller_run(report)
    return report
