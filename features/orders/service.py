"""Order creation (unique paise, 15m expiry, return_url), settlement, webhook dispatch, and manual UTR."""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
from typing import Optional
from urllib.parse import urlparse
from sqlalchemy import and_, select, text
from sqlalchemy.orm import Session

from extensions import utcnow
from features.mail.service import send_late_notice_email, send_receipt_email
from features.orders.models import PaymentOrder
from features.orders.qr import build_upi_uri
from features.settings.service import get_or_create_settings
from features.webhook.service import dispatch_payment_webhook
from shared.audit import log_audit

ORDER_EXPIRY_MINUTES = 15
UTR_REGEX = re.compile(r"^[A-Za-z0-9]{10,22}$")


def to_money(value: Decimal | float | int | str) -> Decimal:
    return Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _sanitize_return_url(url: str) -> Optional[str]:
    raw = (url or "").strip()
    if not raw:
        return None
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    return raw[:500]


def _allocate_unique_amount(session: Session, base_amount: Decimal, now: datetime) -> Decimal:
    dialect = session.bind.dialect.name if session.bind is not None else ""
    if dialect == "postgresql":
        lock_key = int(base_amount * 100) % (2**31 - 1)
        session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": lock_key})

    active = {
        to_money(r[0])
        for r in session.execute(
            select(PaymentOrder.unique_amount).where(
                and_(
                    PaymentOrder.base_amount == base_amount,
                    PaymentOrder.status == "PENDING",
                    PaymentOrder.expires_at > now,
                )
            )
        ).all()
    }
    for paise in range(0, 100):
        candidate = to_money(base_amount + Decimal(paise) / Decimal("100"))
        if candidate not in active:
            return candidate
    raise RuntimeError("Too many concurrent pending orders for this exact amount.")


def create_order(
    session: Session,
    *,
    reference_id: str,
    payer_name: str,
    base_amount: Decimal,
    payer_contact: str = "",
    return_url: str = "",
    created_by_user: Optional[str] = None,
    now: Optional[datetime] = None,
) -> PaymentOrder:
    setting = get_or_create_settings(session)
    if not setting.is_enabled or not setting.upi_id:
        raise ValueError("UPI payments are currently disabled.")

    ts = as_utc(now or utcnow())
    base = to_money(base_amount)
    if base <= Decimal("0.00"):
        raise ValueError("Amount must be greater than zero.")

    stale = session.execute(
        select(PaymentOrder).where(
            and_(PaymentOrder.status == "PENDING", PaymentOrder.expires_at <= ts)
        )
    ).scalars().all()
    for row in stale:
        row.status = "EXPIRED"

    unique_amount = _allocate_unique_amount(session, base, ts)
    # High-entropy 48-bit random suffix prevents order ID enumeration
    order_id = f"UPI{ts.strftime('%y%m%d%H%M')}{secrets.token_hex(6).upper()}"
    upi_uri = build_upi_uri(setting.upi_id, setting.payee_name, unique_amount, order_id)

    order = PaymentOrder(
        id=order_id,
        reference_id=reference_id.strip(),
        payer_name=payer_name.strip(),
        payer_contact=payer_contact.strip(),
        created_by_user=(created_by_user or "").strip() or None,
        base_amount=base,
        unique_amount=unique_amount,
        status="PENDING",
        upi_uri=upi_uri,
        return_url=_sanitize_return_url(return_url),
        expires_at=ts + timedelta(minutes=ORDER_EXPIRY_MINUTES),
        created_at=ts,
    )
    session.add(order)
    session.flush()

    log_audit(
        session,
        "ORDER_CREATED",
        actor_type="PAYER",
        actor_id=order.created_by_user or order.payer_name,
        order_id=order.id,
        metadata={
            "reference_id": order.reference_id,
            "base_amount": f"{base:.2f}",
            "unique_amount": f"{unique_amount:.2f}",
            "has_return_url": bool(order.return_url),
        },
    )
    return order


def mark_order_paid(
    session: Session,
    order: PaymentOrder,
    utr: str,
    *,
    actor_type: str,
    actor_id: Optional[str],
    action: str,
    now: datetime,
) -> PaymentOrder:
    clean_utr = utr.strip().upper()
    existing = session.execute(
        select(PaymentOrder).where(PaymentOrder.utr == clean_utr)
    ).scalar_one_or_none()
    if existing and existing.id != order.id:
        log_audit(
            session,
            "DUPLICATE_UTR_BLOCKED",
            actor_type=actor_type,
            actor_id=actor_id,
            order_id=order.id,
            metadata={"utr": clean_utr, "existing_order_id": existing.id},
        )
        raise ValueError(f"UTR {clean_utr} has already been used.")

    order.status = "PAID"
    order.utr = clean_utr
    order.paid_at = as_utc(now)
    order.receipt_number = f"RCPT-{order.id}"
    session.flush()

    log_audit(
        session,
        action,
        actor_type=actor_type,
        actor_id=actor_id,
        order_id=order.id,
        metadata={"utr": clean_utr, "receipt_number": order.receipt_number},
    )
    try:
        send_receipt_email(session, order, actor_type=actor_type, actor_id=actor_id or "mailsetu")
    except Exception:
        pass
    try:
        dispatch_payment_webhook(
            session,
            order,
            event="payment.paid",
            actor_type=actor_type,
            actor_id=actor_id or "webhook",
        )
    except Exception:
        pass
    return order


def submit_manual_utr(
    session: Session,
    *,
    order_id: str,
    submitted_utr: str,
    now: Optional[datetime] = None,
) -> tuple[bool, str]:
    from features.poller.models import EmailCredit

    ts = as_utc(now or utcnow())
    clean_utr = (submitted_utr or "").strip().upper()
    if not UTR_REGEX.match(clean_utr):
        return False, "Enter a valid 10–22 character alphanumeric UTR / reference number."

    order = session.get(PaymentOrder, order_id)
    if not order:
        return False, "Payment order not found."
    if order.status == "PAID":
        return True, f"Already verified. Receipt: {order.receipt_number}"

    dup = session.execute(select(PaymentOrder).where(PaymentOrder.utr == clean_utr)).scalar_one_or_none()
    if dup and dup.id != order.id:
        log_audit(
            session,
            "DUPLICATE_UTR_BLOCKED",
            actor_type="PAYER",
            actor_id=order.payer_name,
            order_id=order.id,
            metadata={"utr": clean_utr, "existing_order_id": dup.id},
        )
        return False, "This UTR has already been used for another order."

    credit = session.execute(select(EmailCredit).where(EmailCredit.utr == clean_utr)).scalar_one_or_none()
    if not credit:
        return False, "UTR not yet detected in bank alerts. Wait 20–30 seconds and retry."
    if credit.matched_order_id and credit.matched_order_id != order.id:
        return False, "This UTR is already linked to another order."
    if to_money(credit.amount) != to_money(order.unique_amount):
        return False, f"Amount mismatch: bank received ₹{credit.amount:.2f}, expected ₹{order.unique_amount:.2f}."

    if as_utc(order.expires_at) < ts:
        order.status = "LATE_PAID"
        order.utr = clean_utr
        order.failure_reason = "UTR matched after 15-minute expiry; awaiting admin review."
        credit.matched_order_id = order.id
        log_audit(session, "LATE_PAYMENT_FLAGGED", actor_type="PAYER", actor_id=order.payer_name, order_id=order.id, metadata={"utr": clean_utr})
        try:
            send_late_notice_email(session, order, status_label="LATE_PAID", reason=order.failure_reason)
        except Exception:
            pass
        try:
            dispatch_payment_webhook(session, order, event="payment.late")
        except Exception:
            pass
        return False, "Payment arrived after expiry and has been queued for admin approval."

    mark_order_paid(
        session,
        order,
        clean_utr,
        actor_type="PAYER",
        actor_id=order.payer_name,
        action="MANUAL_UTR_VERIFIED_PAID",
        now=ts,
    )
    credit.matched_order_id = order.id
    return True, f"Payment verified! Receipt: {order.receipt_number}"
