"""Tests for X-API-Key POST /api/orders, return_url, and HMAC-SHA256 payment webhooks."""

from __future__ import annotations

import json
from decimal import Decimal

from extensions import get_session
from features.poller.service import process_credit_email
from features.settings.service import update_settings
from features.webhook.service import verify_signature
from shared.audit import AuditLog
from sqlalchemy import select


class _FakeWebhookResponse:
    status = 200

    def read(self) -> bytes:
        return b'{"ok":true}'

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def test_api_order_creation_return_url_and_hmac_webhook(test_app, monkeypatch):
    client = test_app.test_client()
    captured: list[dict] = []

    def fake_urlopen(req, timeout=10):
        captured.append(
            {
                "url": req.full_url,
                "event": req.get_header("X-upiverify-event"),
                "timestamp": req.get_header("X-upiverify-timestamp"),
                "signature": req.get_header("X-upiverify-signature"),
                "raw_body": req.data,
            }
        )
        return _FakeWebhookResponse()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    with get_session() as db:
        st, err = update_settings(
            db,
            upi_id="merchant@okaxis",
            payee_name="VidyaSetu Payments",
            imap_email="alerts@gmail.com",
            imap_app_password_plain="abcd efgh ijkl mnop",
            is_enabled=True,
            admin_username="admin",
            api_key_plain="vs_live_api_key_777",
            webhook_enabled=True,
            webhook_url="https://vidyasetu.example.com/api/upi/webhook",
            webhook_secret_plain="whsec_vidyasetu_secret_888",
        )
        assert err is None
        assert st.api_key_enc != "vs_live_api_key_777"
        assert st.webhook_secret_enc != "whsec_vidyasetu_secret_888"

    # Missing/wrong API key must be rejected with 401
    r_unauth = client.post("/api/orders", json={"reference_id": "FEE-1", "payer_name": "A", "amount": "100"})
    assert r_unauth.status_code == 401

    # Valid API key creates order with return_url
    r_ok = client.post(
        "/api/orders",
        headers={"X-API-Key": "vs_live_api_key_777"},
        json={
            "reference_id": "STU-102-FEE-5",
            "payer_name": "Soham Deshmukh",
            "payer_contact": "soham@example.com",
            "amount": "750.00",
            "return_url": "https://vidyasetu.example.com/fees/done?ref=STU-102-FEE-5",
        },
    )
    assert r_ok.status_code == 201
    body = r_ok.get_json()
    order_id = body["order_id"]
    assert body["unique_amount"] == "750.00"
    assert body["return_url"] == "https://vidyasetu.example.com/fees/done?ref=STU-102-FEE-5"
    assert f"/orders/{order_id}" in body["pay_url"]

    # GET /api/orders/<id> with valid key returns order
    r_get = client.get(f"/api/orders/{order_id}", headers={"X-API-Key": "vs_live_api_key_777"})
    assert r_get.status_code == 200
    assert r_get.get_json()["status"] == "PENDING"

    # Simulate bank credit -> triggers HMAC-SHA256 webhook
    with get_session() as db:
        res = process_credit_email(
            db,
            message_uid="777",
            mailbox="INBOX",
            sender_email="alerts@hdfcbank.net",
            sender_domain="hdfcbank.net",
            subject="INR 750.00 credited",
            amount=Decimal("750.00"),
            utr="601122334455",
        )
        assert res["status"] == "matched_paid"
        logs = db.execute(select(AuditLog.action).where(AuditLog.order_id == order_id)).scalars().all()
        assert "WEBHOOK_SENT" in logs

    assert len(captured) == 1
    wh = captured[0]
    assert wh["url"] == "https://vidyasetu.example.com/api/upi/webhook"
    assert wh["event"] == "payment.paid"
    assert verify_signature("whsec_vidyasetu_secret_888", wh["timestamp"], wh["raw_body"], wh["signature"]) is True
    assert verify_signature("wrong_secret", wh["timestamp"], wh["raw_body"], wh["signature"]) is False
    parsed = json.loads(wh["raw_body"].decode("utf-8"))
    assert parsed["order"]["order_id"] == order_id
    assert parsed["order"]["reference_id"] == "STU-102-FEE-5"
    assert parsed["order"]["utr"] == "601122334455"

    # Receipt page renders Return to Application button with exact return_url
    r_rcpt = client.get(f"/orders/{order_id}/receipt")
    assert r_rcpt.status_code == 200
    assert b"Return to Application" in r_rcpt.data
    assert b"https://vidyasetu.example.com/fees/done?ref=STU-102-FEE-5" in r_rcpt.data
