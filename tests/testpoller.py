from datetime import datetime, timedelta, timezone
from decimal import Decimal

from extensions import get_session
from features.orders.models import PaymentOrder
from features.orders.service import create_order, submit_manual_utr
from features.poller.parser import parse_credit_email
from features.poller.service import process_credit_email
from shared.security import is_allowed_sender_domain


def test_exact_match_wrong_amount_and_duplicate_utr(test_app):
    now = datetime(2026, 12, 29, 7, 0, tzinfo=timezone.utc)
    with get_session() as db:
        o1 = create_order(db, reference_id="INV-1", payer_name="Aarav", base_amount=Decimal("500.00"), now=now)
        o2 = create_order(db, reference_id="INV-2", payer_name="Diya", base_amount=Decimal("500.00"), now=now)

        # Wrong amount does not mark PAID
        wrong = process_credit_email(
            db,
            message_uid="1",
            mailbox="INBOX",
            sender_email="alerts@fampay.in",
            sender_domain="fampay.in",
            subject="Payment Received",
            amount=Decimal("500.09"),
            utr="111122223333",
            now=now + timedelta(minutes=1),
        )
        assert wrong["status"] == "unmatched"
        assert db.get(PaymentOrder, o1.id).status == "PENDING"

        # Exact amount marks PAID
        hit = process_credit_email(
            db,
            message_uid="2",
            mailbox="INBOX",
            sender_email="alerts@hdfcbank.net",
            sender_domain="hdfcbank.net",
            subject="Credited",
            amount=o1.unique_amount,
            utr="444455556666",
            now=now + timedelta(minutes=2),
        )
        assert hit["status"] == "matched_paid"
        assert db.get(PaymentOrder, o1.id).status == "PAID"

        # Duplicate UTR blocked via email and via manual submission
        dup = process_credit_email(
            db,
            message_uid="3",
            mailbox="[Gmail]/Spam",
            sender_email="alerts@hdfcbank.net",
            sender_domain="hdfcbank.net",
            subject="Credited",
            amount=o2.unique_amount,
            utr="444455556666",
            now=now + timedelta(minutes=3),
        )
        assert dup["status"] == "duplicate_utr"
        assert db.get(PaymentOrder, o2.id).status == "PENDING"

        ok, msg = submit_manual_utr(db, order_id=o2.id, submitted_utr="444455556666", now=now + timedelta(minutes=4))
        assert ok is False
        assert "already been used" in msg


def test_parser_and_sender_whitelist(test_app):
    assert is_allowed_sender_domain("alerts.hdfcbank.net") is True
    assert is_allowed_sender_domain("fampay.in") is True
    assert is_allowed_sender_domain("evil-hdfcbank.net.attacker.com") is False
    assert parse_credit_email(
        "₹500.01 received",
        "Your FamPay account is credited with Rs. 500.01. UPI Ref: 998877665544.",
    ) == (Decimal("500.01"), "998877665544")
    assert parse_credit_email(
        "Rs. 500.01 debited",
        "Your account has been debited by Rs. 500.01. Ref 998877665545.",
    ) is None
