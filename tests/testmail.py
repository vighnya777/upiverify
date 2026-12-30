"""MailSetu integration tests: encrypted API key, platform/SMTP send, HTTPS inbox reader, poller dedup."""

from __future__ import annotations

import json
import urllib.parse
from datetime import timedelta
from decimal import Decimal

from extensions import get_session, utcnow
from features.mail.service import fetch_mailsetu_inbox, send_test_mailsetu_email, check_mailsetu_inbox
from features.orders.service import create_order
from features.poller.service import poll_once, process_credit_email
from features.settings.service import update_settings
from shared.audit import AuditLog
from sqlalchemy import select


class _FakeHttpResponse:
    def __init__(self, body: dict | str, *, status: int = 200, content_type: str = "application/json"):
        self._raw = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")
        self.status = status
        self.headers = {"Content-Type": content_type}

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def test_mailsetu_encrypted_key_and_receipt_send(test_app, monkeypatch):
    captured: list[dict] = []

    def fake_urlopen(req, timeout=12):
        captured.append(
            {
                "url": req.full_url,
                "auth": req.get_header("Authorization"),
                "payload": json.loads(req.data.decode("utf-8")),
            }
        )
        return _FakeHttpResponse({"status": "accepted_by_smtp", "message_id": "<ms-test-1@mailsetu>"})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    with get_session() as db:
        st, err = update_settings(
            db,
            upi_id="merchant@okaxis",
            payee_name="Demo Merchant",
            imap_email="alerts@gmail.com",
            imap_app_password_plain="abcd efgh ijkl mnop",
            is_enabled=True,
            admin_username="admin",
            mailsetu_enabled=True,
            mailsetu_base_url="https://equivalent-alisa-spideyofficial777-c749c4c7.apps.mistral.run",
            mailsetu_api_key_plain="ms_live_supersecretkey123",
            mailsetu_send_mode="platform",
            admin_notify_email="owner@merchant.in",
        )
        assert err is None
        assert st.mailsetu_api_key_enc != "ms_live_supersecretkey123"

        order = create_order(
            db,
            reference_id="INV-MAIL-1",
            payer_name="Riya Joshi",
            payer_contact="riya@example.com",
            base_amount=Decimal("250.00"),
        )
        res = process_credit_email(
            db,
            message_uid="901",
            mailbox="INBOX",
            sender_email="alerts@hdfcbank.net",
            sender_domain="hdfcbank.net",
            subject="INR 250.00 credited",
            amount=order.unique_amount,
            utr="501234567890",
        )
        assert res["status"] == "matched_paid"

        logs = db.execute(select(AuditLog.action).where(AuditLog.order_id == order.id)).scalars().all()
        assert "MAILSETU_EMAIL_SENT" in logs

    assert len(captured) == 1
    assert captured[0]["url"].endswith("/v1/emails/send")
    assert captured[0]["auth"] == "Bearer ms_live_supersecretkey123"
    assert captured[0]["payload"]["send_mode"] == "platform"
    assert captured[0]["payload"]["to"] == ["riya@example.com"]
    assert "501234567890" in captured[0]["payload"]["text"]


def test_mailsetu_smtp_mode_and_late_notice(test_app, monkeypatch):
    captured: list[dict] = []

    def fake_urlopen(req, timeout=12):
        captured.append(json.loads(req.data.decode("utf-8")))
        return _FakeHttpResponse({"status": "accepted_by_smtp", "message_id": "<ms-test-2@mailsetu>"})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    with get_session() as db:
        update_settings(
            db,
            upi_id="merchant@okaxis",
            payee_name="Demo Merchant",
            imap_email="alerts@gmail.com",
            imap_app_password_plain="abcd efgh ijkl mnop",
            is_enabled=True,
            admin_username="admin",
            mailsetu_enabled=True,
            mailsetu_api_key_plain="ms_live_smtpkey456",
            mailsetu_send_mode="smtp",
            mailsetu_smtp_id="7",
            mailsetu_from_email="billing@merchant.in",
            admin_notify_email="owner@merchant.in",
        )

        ok, msg = send_test_mailsetu_email(db, recipient_email="qa@merchant.in", admin_username="admin")
        assert ok is True
        assert "accepted_by_smtp" in msg

        t0 = utcnow()
        order = create_order(
            db,
            reference_id="INV-LATE-MAIL",
            payer_name="Kabir Patel",
            payer_contact="kabir@example.com",
            base_amount=Decimal("310.00"),
            now=t0,
        )
        res = process_credit_email(
            db,
            message_uid="902",
            mailbox="[Gmail]/Spam",
            sender_email="alerts@fampay.in",
            sender_domain="fampay.in",
            subject="Received Rs. 310.00",
            amount=order.unique_amount,
            utr="509876543210",
            now=t0 + timedelta(minutes=20),
        )
        assert res["status"] == "late_paid"

    assert len(captured) == 2
    assert captured[0]["send_mode"] == "smtp"
    assert captured[0]["smtp_id"] == 7
    assert captured[0]["from"] == "billing@merchant.in"
    assert set(captured[1]["to"]) == {"kabir@example.com", "owner@merchant.in"}


def test_mailsetu_rest_inbox_reader_and_poller(test_app, monkeypatch):
    seen_urls: list[str] = []

    def fake_urlopen(req, timeout=15):
        seen_urls.append(req.full_url)
        assert req.get_header("Authorization") == "Bearer ms_live_reader_777"
        return _FakeHttpResponse(
            {
                "smtp_id": 3,
                "imap_id": 3,
                "folders_checked": ["INBOX", "[Gmail]/Spam"],
                "count": 2,
                "messages": [
                    {
                        "uid": "1042",
                        "mailbox": "INBOX",
                        "from_email": "alerts@hdfcbank.net",
                        "from_domain": "hdfcbank.net",
                        "subject": "INR 500.00 credited to your A/c",
                        "date": utcnow().isoformat(),
                        "text_body": "Dear Customer, Rs.500.00 has been credited. UTR 501234569999",
                    },
                    {
                        "uid": "1043",
                        "mailbox": "INBOX",
                        "from_email": "spammer@evil.example",
                        "from_domain": "evil.example",
                        "subject": "INR 500.00 credited",
                        "date": utcnow().isoformat(),
                        "text_body": "Fake alert Rs.500.00 UTR 999999999999",
                    },
                ],
            }
        )

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    with get_session() as db:
        update_settings(
            db,
            upi_id="merchant@okaxis",
            payee_name="Demo Merchant",
            imap_email="",
            imap_app_password_plain="",
            is_enabled=True,
            admin_username="admin",
            mailsetu_enabled=True,
            mailsetu_base_url="https://mailsetu.example.com",
            mailsetu_api_key_plain="ms_live_reader_777",
            mailsetu_smtp_id="3",
        )
        ok_test, msg_test = check_mailsetu_inbox(db, admin_username="admin")
        assert ok_test is True
        assert "INBOX, [Gmail]/Spam" in msg_test

        ok_fetch, data = fetch_mailsetu_inbox(db, limit=25)
        assert ok_fetch is True
        assert data["count"] == 2

        order = create_order(
            db,
            reference_id="INV-REST-1",
            payer_name="Devika Rao",
            base_amount=Decimal("500.00"),
        )

    # First poll processes the whitelisted HDFC alert and ignores evil.example
    assert poll_once() == 1
    # Second poll skips already processed (mailbox, uid)
    assert poll_once() == 0

    parsed = urllib.parse.urlparse(seen_urls[0])
    qs = urllib.parse.parse_qs(parsed.query)
    assert parsed.path == "/v1/emails/inbox"
    assert qs["smtp_id"] == ["3"]
    assert qs["folders"] == ["INBOX,[Gmail]/Spam"]
    assert qs["unseen_only"] == ["false"]
    assert "hdfcbank.net" in qs["from_contains"][0]
    assert "fampay.in" in qs["from_contains"][0]

    with get_session() as db:
        from features.orders.models import PaymentOrder

        refreshed = db.get(PaymentOrder, order.id)
        assert refreshed.status == "PAID"
        assert refreshed.utr == "501234569999"


def test_mailsetu_cloudflare_headers_and_html_error_formatting(test_app, monkeypatch):
    import io
    import urllib.error

    seen_headers: list[dict] = []

    def fake_403(req, timeout=15):
        seen_headers.append({k.lower(): v for k, v in req.header_items()})
        html = (
            '<!DOCTYPE html><!--[if lt IE 7]> <html class="no-js ie6 oldie" lang="en-US"> '
            '<![endif]--><title>Attention Required! | Cloudflare</title><body>Sorry</body>'
        ).encode("utf-8")
        raise urllib.error.HTTPError(
            req.full_url,
            403,
            "Forbidden",
            {"Content-Type": "text/html; charset=UTF-8"},
            io.BytesIO(html),
        )

    monkeypatch.setattr("urllib.request.urlopen", fake_403)

    with get_session() as db:
        update_settings(
            db,
            upi_id="merchant@okaxis",
            payee_name="Demo Merchant",
            imap_email="",
            imap_app_password_plain="",
            is_enabled=True,
            admin_username="admin",
            mailsetu_enabled=True,
            mailsetu_base_url="https://mailsetu.example.com",
            mailsetu_api_key_plain="ms_live_cf_test_999",
            mailsetu_smtp_id="1",
        )
        ok, err = check_mailsetu_inbox(db, admin_username="admin")
        assert ok is False
        assert "HTTP 403" in err
        assert "Cloudflare" in err
        assert "<!DOCTYPE" not in err

    assert seen_headers[0]["accept"] == "application/json"
    assert seen_headers[0]["user-agent"].startswith("Mozilla/5.0")
    assert "Chrome/131" in seen_headers[0]["user-agent"]

    # Also verify non-JSON 200 OK HTML doesn't raise JSONDecodeError
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda req, timeout=15: _FakeHttpResponse(
            "<html><title>Just a moment...</title></html>",
            status=200,
            content_type="text/html",
        ),
    )
    with get_session() as db:
        ok2, err2 = fetch_mailsetu_inbox(db)
        assert ok2 is False
        assert "Cloudflare" in err2
        assert "<html" not in err2.lower()


def test_otp_system_emails_always_use_mailsetu_default_platform_sender(test_app, monkeypatch):
    from features.mail.service import send_mailsetu_email

    captured: list[dict] = []

    def fake_urlopen(req, timeout=35):
        captured.append(json.loads(req.data.decode("utf-8")))
        return _FakeHttpResponse({"status": "accepted", "message_id": "<ms-sys-1@mailsetu>"})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    with get_session() as db:
        update_settings(
            db,
            upi_id="merchant@okaxis",
            payee_name="UPI Auto-Verify",
            imap_email="",
            imap_app_password_plain="",
            is_enabled=True,
            admin_username="admin",
            mailsetu_enabled=True,
            mailsetu_api_key_plain="ms_live_sys_default_key",
            mailsetu_send_mode="smtp",
            mailsetu_smtp_id="9",
            mailsetu_from_email="custom@merchant.in",
        )
        ok, msg = send_mailsetu_email(
            db,
            to_emails=["student@example.com"],
            subject="Admin Login Verification Code — UPI Auto-Verify",
            html="<p>OTP: 123456</p>",
            text="OTP: 123456",
            force_platform_default=True,
        )
        assert ok is True
        assert "accepted" in msg.lower()

    assert len(captured) == 1
    assert captured[0]["send_mode"] == "platform"
    assert "from" not in captured[0]
    assert "smtp_id" not in captured[0]
    assert captured[0]["from_name"] == "UPI Auto-Verify"


def test_separate_system_sender_and_user_reader_keys(test_app, monkeypatch):
    from features.mail.service import fetch_mailsetu_inbox, send_mailsetu_email

    calls: list[dict] = []

    def fake_urlopen(req, timeout=35):
        calls.append(
            {
                "url": req.full_url,
                "auth": req.get_header("Authorization"),
                "body": json.loads(req.data.decode("utf-8")) if req.data else None,
            }
        )
        if "/v1/emails/inbox" in req.full_url:
            return _FakeHttpResponse({"count": 0, "folders_checked": ["INBOX"], "messages": []})
        return _FakeHttpResponse({"status": "accepted", "message_id": "<ms-sys-sep@mailsetu>"})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    monkeypatch.setenv("MAILSETU_SYSTEM_API_KEY", "ms_live_SYSTEM_SENDER_KEY")
    monkeypatch.setenv("MAILSETU_SYSTEM_BASE_URL", "https://system-mailsetu.example.com")

    with get_session() as db:
        update_settings(
            db,
            upi_id="merchant@okaxis",
            payee_name="UPI Auto-Verify",
            imap_email="",
            imap_app_password_plain="",
            is_enabled=True,
            admin_username="admin",
            mailsetu_enabled=True,
            mailsetu_base_url="https://user-reader-mailsetu.example.com",
            mailsetu_api_key_plain="ms_live_USER_READER_KEY",
            mailsetu_smtp_id="4",
        )
        # 1. System / OTP email uses MAILSETU_SYSTEM_API_KEY + default platform mode
        ok_send, _ = send_mailsetu_email(
            db,
            to_emails=["user@example.com"],
            subject="Verify account",
            html="<p>OTP</p>",
            text="OTP",
        )
        assert ok_send is True

        # 2. Inbox reader uses the user's separate key saved in /admin/settings
        ok_read, _ = fetch_mailsetu_inbox(db, folders="INBOX", limit=5)
        assert ok_read is True

    assert calls[0]["url"].startswith("https://system-mailsetu.example.com/v1/emails/send")
    assert calls[0]["auth"] == "Bearer ms_live_SYSTEM_SENDER_KEY"
    assert calls[0]["body"]["send_mode"] == "platform"
    assert "from" not in calls[0]["body"]

    assert calls[1]["url"].startswith("https://user-reader-mailsetu.example.com/v1/emails/inbox")
    assert calls[1]["auth"] == "Bearer ms_live_USER_READER_KEY"
