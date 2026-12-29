"""Admin payment review service: filter/search, KPIs, auto-match rate, approve/reject, unmatched, CSV, webhook resend."""

from __future__ import annotations

import csv
import io
from datetime import datetime
from decimal import Decimal
from typing import Optional
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from extensions import utcnow
from features.mail.service import send_late_notice_email, send_receipt_email
from features.orders.models import PaymentOrder
from features.orders.service import as_utc, mark_order_paid
from features.poller.models import EmailCredit
from features.webhook.service import dispatch_payment_webhook
from shared.audit import AuditLog, log_audit


def query_payments(session: Session, *, status_filter: str = "ALL", query_text: str = "") -> dict:
    sf = (status_filter or "ALL").upper()
    stmt = select(PaymentOrder).order_by(PaymentOrder.created_at.desc())
    if sf == "FAILED":
        stmt = stmt.where(PaymentOrder.status.in_(("FAILED", "REJECTED", "EXPIRED")))
    elif sf in ("PENDING", "PAID", "LATE_PAID"):
        stmt = stmt.where(PaymentOrder.status == sf)

    q = (query_text or "").strip()
    if q:
        like = f"%{q}%"
        stmt = stmt.where(
            or_(
                PaymentOrder.id.ilike(like),
                PaymentOrder.reference_id.ilike(like),
                PaymentOrder.payer_name.ilike(like),
                PaymentOrder.utr.ilike(like),
            )
        )

    orders = [o.to_dict() for o in session.execute(stmt.limit(200)).scalars().all()]
    all_rows = session.execute(select(PaymentOrder.status, PaymentOrder.unique_amount)).all()
    counts = {
        "ALL": len(all_rows),
        "PENDING": sum(1 for s, _ in all_rows if s == "PENDING"),
        "PAID": sum(1 for s, _ in all_rows if s == "PAID"),
        "LATE_PAID": sum(1 for s, _ in all_rows if s == "LATE_PAID"),
        "FAILED": sum(1 for s, _ in all_rows if s in ("FAILED", "REJECTED", "EXPIRED")),
    }
    total_paid = sum((Decimal(str(a)) for s, a in all_rows if s == "PAID"), Decimal("0.00"))
    unmatched_count = len(
        session.execute(select(EmailCredit.id).where(EmailCredit.matched_order_id.is_(None))).all()
    )
    resolved = counts["PAID"] + counts["LATE_PAID"] + counts["FAILED"]
    auto_match_rate = f"{(counts['PAID'] / resolved * 100):.1f}" if resolved > 0 else "100.0"

    return {
        "orders": orders,
        "counts": counts,
        "total_paid": f"{total_paid:.2f}",
        "unmatched_count": unmatched_count,
        "auto_match_rate": auto_match_rate,
    }


def list_unmatched_credits(session: Session, limit: int = 100) -> list[dict]:
    rows = (
        session.execute(
            select(EmailCredit)
            .where(EmailCredit.matched_order_id.is_(None))
            .order_by(EmailCredit.processed_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": r.id,
            "sender_email": r.sender_email,
            "mailbox": r.mailbox,
            "amount": f"{Decimal(str(r.amount)):.2f}",
            "utr": r.utr,
            "received_at": r.received_at.isoformat() if r.received_at else "",
        }
        for r in rows
    ]


def link_unmatched_credit(
    session: Session,
    *,
    credit_id: int,
    order_id: str,
    admin_username: str,
    now: Optional[datetime] = None,
) -> PaymentOrder:
    ts = as_utc(now or utcnow())
    credit = session.get(EmailCredit, credit_id)
    if not credit:
        raise ValueError("Unmatched credit not found.")
    if credit.matched_order_id:
        raise ValueError(f"Credit already linked to {credit.matched_order_id}.")

    order = session.get(PaymentOrder, order_id.strip())
    if not order:
        raise ValueError("Target payment order not found.")
    if order.status == "PAID":
        raise ValueError("Target payment order is already PAID.")

    settled = mark_order_paid(
        session,
        order,
        credit.utr,
        actor_type="ADMIN",
        actor_id=admin_username,
        action="ADMIN_LINKED_UNMATCHED_CREDIT",
        now=ts,
    )
    settled.reviewed_by = admin_username
    settled.reviewed_at = ts
    credit.matched_order_id = settled.id
    session.flush()
    return settled


def get_payment_detail(session: Session, order_id: str) -> Optional[tuple[dict, list[dict]]]:
    order = session.get(PaymentOrder, order_id)
    if not order:
        return None
    logs = (
        session.execute(
            select(AuditLog).where(AuditLog.order_id == order_id).order_by(AuditLog.created_at.desc())
        )
        .scalars()
        .all()
    )
    audit_list = [
        {
            "action": l.action,
            "actor": f"{l.actor_type}:{l.actor_id or 'system'}",
            "metadata": l.metadata_json or {},
            "created_at": l.created_at.isoformat() if l.created_at else "",
        }
        for l in logs
    ]
    return order.to_dict(), audit_list


def approve_late_order(
    session: Session,
    *,
    order_id: str,
    admin_username: str,
    now: Optional[datetime] = None,
) -> PaymentOrder:
    ts = as_utc(now or utcnow())
    order = session.get(PaymentOrder, order_id)
    if not order:
        raise ValueError("Order not found.")
    if order.status != "LATE_PAID":
        raise ValueError(f"Only LATE_PAID orders can be approved (current: {order.status}).")
    if not order.utr:
        raise ValueError("Cannot approve an order without a UTR.")
    order.reviewed_by = admin_username
    order.reviewed_at = ts
    return mark_order_paid(
        session,
        order,
        order.utr,
        actor_type="ADMIN",
        actor_id=admin_username,
        action="ADMIN_APPROVED_LATE_PAID",
        now=ts,
    )


def reject_late_order(
    session: Session,
    *,
    order_id: str,
    admin_username: str,
    reason: str = "Rejected by admin.",
    now: Optional[datetime] = None,
) -> PaymentOrder:
    ts = as_utc(now or utcnow())
    order = session.get(PaymentOrder, order_id)
    if not order:
        raise ValueError("Order not found.")
    if order.status != "LATE_PAID":
        raise ValueError(f"Only LATE_PAID orders can be rejected (current: {order.status}).")
    order.status = "REJECTED"
    order.failure_reason = (reason or "Rejected by admin.").strip()
    order.reviewed_by = admin_username
    order.reviewed_at = ts
    session.flush()
    log_audit(
        session,
        "ADMIN_REJECTED_LATE_PAID",
        actor_type="ADMIN",
        actor_id=admin_username,
        order_id=order.id,
        metadata={"reason": order.failure_reason, "utr": order.utr},
    )
    try:
        send_late_notice_email(
            session,
            order,
            status_label="REJECTED",
            reason=order.failure_reason,
            actor_type="ADMIN",
            actor_id=admin_username,
        )
    except Exception:
        pass
    try:
        dispatch_payment_webhook(
            session,
            order,
            event="payment.rejected",
            actor_type="ADMIN",
            actor_id=admin_username,
        )
    except Exception:
        pass
    return order


def resend_order_receipt(
    session: Session,
    *,
    order_id: str,
    admin_username: str,
) -> tuple[bool, str]:
    order = session.get(PaymentOrder, order_id)
    if not order:
        return False, "Order not found."
    if order.status != "PAID":
        return False, "Only PAID orders can send a verified receipt email."
    return send_receipt_email(session, order, actor_type="ADMIN", actor_id=admin_username)


def resend_order_webhook(
    session: Session,
    *,
    order_id: str,
    admin_username: str,
) -> tuple[bool, str]:
    order = session.get(PaymentOrder, order_id)
    if not order:
        return False, "Order not found."
    event_map = {"PAID": "payment.paid", "LATE_PAID": "payment.late", "REJECTED": "payment.rejected"}
    event = event_map.get(order.status)
    if not event:
        return False, f"Webhook resend is only supported for PAID, LATE_PAID, or REJECTED orders (current: {order.status})."
    return dispatch_payment_webhook(
        session,
        order,
        event=event,
        actor_type="ADMIN",
        actor_id=admin_username,
    )


def export_csv(session: Session, *, status_filter: str = "ALL", query_text: str = "") -> str:
    data = query_payments(session, status_filter=status_filter, query_text=query_text)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Order ID", "Reference", "Payer", "Base Amount", "Unique Amount", "Status", "UTR", "Receipt", "Created At"])
    for o in data["orders"]:
        writer.writerow([o["id"], o["reference_id"], o["payer_name"], o["base_amount"], o["unique_amount"], o["status"], o["utr"], o["receipt_number"], o["created_at"]])
    return buf.getvalue()
