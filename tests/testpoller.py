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


def test_fampay_phrases_and_diagnostics(test_app, monkeypatch):
    from features.poller.parser import diagnose_credit_email, parse_credit_email

    # FamPay phrasing: paid you / sent you / HTML-only
    assert parse_credit_email("Aarav paid you ₹1.01", "UPI Ref: 501122334455") == (Decimal("1.01"), "501122334455")
    assert parse_credit_email(
        "Money received",
        "<div><p>Riya <strong>sent you</strong> Rs. 25.50</p><p>Txn ID: 509988776655</p></div>",
    ) == (Decimal("25.50"), "509988776655")

    assert diagnose_credit_email("Your OTP", "Use 123456 to login")["reason"] == "NO_CREDIT_KEYWORD"
    assert diagnose_credit_email("Paid to merchant", "You have sent Rs.50.00 UTR 501122334400")["parsed"] is False
    assert diagnose_credit_email("Payment received", "Thanks for using FamPay")["reason"] == "NO_AMOUNT"
    assert diagnose_credit_email("Payment received", "Received ₹10.00 from friend")["reason"] == "NO_UTR"
    assert diagnose_credit_email("Received ₹10.00", "Ref No 501234567899")["parsed"] is True

    # Test POST /api/poll with X-API-Key
    from features.settings.service import update_settings
    with get_session() as db:
        update_settings(
            db,
            upi_id="merchant@okaxis",
            payee_name="Demo",
            imap_email="",
            imap_app_password_plain="",
            is_enabled=True,
            admin_username="admin",
            mailsetu_enabled=True,
            mailsetu_api_key_plain="ms_live_poll_key",
            mailsetu_smtp_id="1",
            api_key_plain="test-cron-key-123",
        )

    client = test_app.test_client()
    assert client.post("/api/poll").status_code == 401

    monkeypatch.setattr(
        "features.poller.service.fetch_mailsetu_inbox",
        lambda db, **kw: (
            True,
            {
                "folders_checked": ["INBOX", "[Gmail]/Spam"],
                "count": 1,
                "messages": [
                    {
                        "uid": "2001",
                        "mailbox": "INBOX",
                        "from_email": "alerts@fampay.in",
                        "from_domain": "fampay.in",
                        "subject": "Someone paid you ₹9.01",
                        "text_body": "FamPay credit without UTR yet",
                    }
                ],
            },
        ),
    )
    resp = client.post("/api/poll", headers={"X-API-Key": "test-cron-key-123"})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["ok"] is True
    assert data["fetched"] == 1
    assert data["items"][0]["reason"] == "NO_UTR"


def test_admin_settings_poll_route(test_app, monkeypatch):
    client = test_app.test_client()
    with client.session_transaction() as sess:
        sess["admin_username"] = "admin"
        sess["admin_role"] = "superadmin"
        sess["_csrf_token"] = "csrf-ok"

    monkeypatch.setattr(
        "features.settings.routes.poll_once_detailed",
        lambda preview_only=False: {
            "ok": True,
            "source": "mailsetu",
            "folders_checked": ["INBOX"],
            "fetched": 1,
            "processed": 0,
            "matched": 0,
            "items": [
                {
                    "uid": "10",
                    "mailbox": "INBOX",
                    "from_email": "no-reply@famapp.in",
                    "subject": "Received Rs. 1.00",
                    "amount": "1.00",
                    "utr": "FMPIB1234567890",
                    "status": "seen",
                    "reason": "ALREADY_PROCESSED",
                }
            ],
            "error": "",
        },
    )
    resp = client.post("/admin/settings/poll", data={"csrf_token": "csrf-ok"})
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "FamPay Email Reader Diagnostics" in html
    assert "FMPIB1234567890" in html
