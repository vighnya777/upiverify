from datetime import datetime, timedelta, timezone
from decimal import Decimal

from extensions import get_session
from features.orders.models import PaymentOrder
from features.orders.service import create_order
from features.poller.service import process_credit_email
from features.review.service import (
    approve_late_order,
    export_csv,
    link_unmatched_credit,
    list_unmatched_credits,
    query_payments,
    reject_late_order,
)


def test_late_payment_goes_to_review_and_manual_approve_or_reject(test_app):
    now = datetime(2026, 12, 29, 7, 0, tzinfo=timezone.utc)
    with get_session() as db:
        o1 = create_order(db, reference_id="INV-L1", payer_name="Aarav", base_amount=Decimal("500.00"), now=now)
        o2 = create_order(db, reference_id="INV-L2", payer_name="Diya", base_amount=Decimal("500.00"), now=now)

        r1 = process_credit_email(
            db,
            message_uid="10",
            mailbox="[Gmail]/Spam",
            sender_email="alerts@sbi.co.in",
            sender_domain="sbi.co.in",
            subject="INR 500.00 credited",
            amount=o1.unique_amount,
            utr="777788889991",
            now=now + timedelta(minutes=20),
        )
        r2 = process_credit_email(
            db,
            message_uid="11",
            mailbox="INBOX",
            sender_email="alerts@sbi.co.in",
            sender_domain="sbi.co.in",
            subject="INR 500.01 credited",
            amount=o2.unique_amount,
            utr="777788889992",
            now=now + timedelta(minutes=20),
        )
        assert r1["status"] == "late_paid"
        assert r2["status"] == "late_paid"

        late_list = query_payments(db, status_filter="LATE_PAID", query_text="777788889991")
        assert len(late_list["orders"]) == 1

        approved = approve_late_order(db, order_id=o1.id, admin_username="admin", now=now + timedelta(minutes=25))
        assert approved.status == "PAID"
        assert approved.reviewed_by == "admin"

        rejected = reject_late_order(db, order_id=o2.id, admin_username="admin", reason="Duplicate claim", now=now + timedelta(minutes=26))
        assert rejected.status == "REJECTED"
        assert db.get(PaymentOrder, o2.id).status == "REJECTED"

        csv_out = export_csv(db, status_filter="PAID")
        assert "777788889991" in csv_out
        assert "777788889992" not in csv_out


def test_unmatched_credit_manual_linking(test_app):
    now = datetime(2026, 12, 29, 7, 0, tzinfo=timezone.utc)
    with get_session() as db:
        order = create_order(db, reference_id="INV-U1", payer_name="Rohan", base_amount=Decimal("500.00"), now=now)
        res = process_credit_email(
            db,
            message_uid="20",
            mailbox="INBOX",
            sender_email="alerts@fampay.in",
            sender_domain="fampay.in",
            subject="Credited",
            amount=Decimal("500.07"),
            utr="888899990001",
            now=now + timedelta(minutes=1),
        )
        assert res["status"] == "unmatched"
        unmatched = list_unmatched_credits(db)
        assert len(unmatched) == 1

        linked = link_unmatched_credit(
            db,
            credit_id=unmatched[0]["id"],
            order_id=order.id,
            admin_username="admin",
            now=now + timedelta(minutes=3),
        )
        assert linked.status == "PAID"
        assert linked.utr == "888899990001"
        assert list_unmatched_credits(db) == []
