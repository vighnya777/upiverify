"""Payment alert poller: MailSetu HTTPS REST reader (primary for Render) with Gmail IMAP fallback."""

from __future__ import annotations

import email
import imaplib
import logging
import os
import re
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
from features.poller.parser import parse_credit_email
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


def _poll_via_mailsetu() -> int:
    with get_session() as db:
        ok, result = fetch_mailsetu_inbox(
            db,
            folders="INBOX,[Gmail]/Spam",
            unseen_only=False,
            from_contains=",".join(sorted(ALLOWED_SENDER_DOMAINS)),
            limit=25,
        )
        if not ok or not isinstance(result, dict):
            logger.warning("MailSetu inbox poll failed: %s", result)
            return 0

        messages = result.get("messages") or []
        processed = 0
        for msg in messages:
            uid = str(msg.get("uid", "")).strip()
            mailbox = str(msg.get("mailbox", "INBOX")).strip() or "INBOX"
            sender_email = str(msg.get("from_email", "")).strip().lower()
            domain = str(msg.get("from_domain", "")).strip().lower()
            if not domain and "@" in sender_email:
                domain = sender_email.split("@")[-1]
            if not is_allowed_sender_domain(domain):
                continue

            # Skip already seen (mailbox, uid) before parsing
            if uid and db.execute(
                select(EmailCredit.id).where(
                    and_(EmailCredit.mailbox == mailbox, EmailCredit.message_uid == uid)
                )
            ).first():
                continue

            subject = str(msg.get("subject", ""))
            body = str(msg.get("text_body", ""))
            parsed = parse_credit_email(subject, body)
            if not parsed:
                continue

            amount, utr = parsed
            received_at = _parse_iso_dt(msg.get("date"))
            res = process_credit_email(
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
            if res.get("status") not in ("duplicate_uid",):
                processed += 1
                logger.info("MailSetu [%s] uid=%s -> %s", mailbox, uid, res)
        return processed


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


def poll_once() -> int:
    with get_session() as db:
        st = db.get(UpiSetting, 1)
        if not st or not st.is_enabled:
            return 0
        has_mailsetu_reader = bool(
            (st.mailsetu_api_key_enc or os.environ.get("MAILSETU_API_KEY", "").strip())
            and (st.mailsetu_smtp_id or os.environ.get("MAILSETU_SMTP_ID", "").strip().isdigit())
        )
        imap_email = st.imap_email
        imap_password_enc = st.imap_app_password_enc

    # Primary reader: MailSetu HTTPS IMAP-to-REST (works on Render where port 993 is blocked)
    if has_mailsetu_reader:
        return _poll_via_mailsetu()

    # Fallback reader: direct Gmail IMAP SSL (for local/VPS environments)
    if not imap_email or not imap_password_enc:
        return 0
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
    return processed


def run_forever(interval_seconds: int = 10) -> None:
    logger.info("Starting UPI payment alert poller (every %ss, MailSetu REST primary)...", interval_seconds)
    while True:
        poll_once()
        time.sleep(interval_seconds)
