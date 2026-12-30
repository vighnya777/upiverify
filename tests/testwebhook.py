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

    # Unauthenticated receipt access redirects to login route guard
    r_rcpt_unauth = client.get(f"/orders/{order_id}/receipt")
    assert r_rcpt_unauth.status_code == 302
    assert "/auth/login" in r_rcpt_unauth.headers["Location"]

    # Authenticated payer (matching payer_contact email) sees Return to Application button
    with client.session_transaction() as sess:
        sess["admin_username"] = "soham"
        sess["admin_role"] = "merchant"
        sess["admin_email"] = "soham@example.com"
        sess["admin_privilege_verified"] = True
    r_rcpt = client.get(f"/orders/{order_id}/receipt")
    assert r_rcpt.status_code == 200
    assert b"Return to Application" in r_rcpt.data
    assert b"https://vidyasetu.example.com/fees/done?ref=STU-102-FEE-5" in r_rcpt.data


def test_public_api_docs_list_idempotency_and_cancel(test_app):
    client = test_app.test_client()

    # Public docs, health, and OpenAPI schema
    docs_resp = client.get("/docs")
    assert docs_resp.status_code == 200
    assert "UPI Auto-Verify API Docs" in docs_resp.get_data(as_text=True)

    health = client.get("/api/health").get_json()
    assert health["status"] == "ok"

    oa = client.get("/api/openapi.json").get_json()
    assert oa["openapi"] == "3.0.3"
    assert "/api/orders/{order_id}/cancel" in oa["paths"]

    with get_session() as db:
        update_settings(
            db,
            upi_id="merchant@okaxis",
            payee_name="Demo",
            imap_email="",
            imap_app_password_plain="",
            is_enabled=True,
            admin_username="admin",
            api_key_plain="prod-api-key-999",
        )

    hdrs = {"X-API-Key": "prod-api-key-999", "Idempotency-Key": "IDEM-101"}
    r1 = client.post(
        "/api/orders",
        headers=hdrs,
        json={"reference_id": "REF-IDEM-101", "payer_name": "Kiran", "amount": "45.00"},
    )
    assert r1.status_code == 201
    oid = r1.get_json()["order_id"]

    # Retry with same Idempotency-Key returns same order (200) instead of creating duplicate
    r2 = client.post(
        "/api/orders",
        headers=hdrs,
        json={"reference_id": "REF-IDEM-101", "payer_name": "Kiran", "amount": "45.00"},
    )
    assert r2.status_code == 200
    assert r2.get_json()["order_id"] == oid
    assert r2.get_json()["idempotent_reused"] is True

    # GET /api/orders lists orders with filtering
    lst = client.get("/api/orders?status=PENDING&reference_id=REF-IDEM-101", headers=hdrs).get_json()
    assert lst["count"] == 1
    assert lst["orders"][0]["order_id"] == oid

    # POST /api/orders/<id>/utr returns 400 when UTR not matched
    utr_resp = client.post(f"/api/orders/{oid}/utr", headers=hdrs, json={"utr": "501111222233"})
    assert utr_resp.status_code == 400
    assert utr_resp.get_json()["ok"] is False

    # POST /api/orders/<id>/cancel cancels PENDING order (200), second cancel returns 409
    c1 = client.post(f"/api/orders/{oid}/cancel", headers=hdrs, json={"reason": "Customer canceled"})
    assert c1.status_code == 200
    assert c1.get_json()["status"] == "EXPIRED"

    c2 = client.post(f"/api/orders/{oid}/cancel", headers=hdrs)
    assert c2.status_code == 409


def test_self_service_user_api_key_lifecycle(test_app, monkeypatch):
    from features.auth.service import register_user, verify_email_by_otp
    from features.portal.service import create_user_api_key, revoke_user_api_key
    import re

    sent = []
    monkeypatch.setattr("features.auth.service.send_mailsetu_email", lambda s, **kw: (sent.append(kw) or True, "ok"))

    with get_session() as db:
        update_settings(
            db,
            upi_id="merchant@okaxis",
            payee_name="Demo",
            imap_email="",
            imap_app_password_plain="",
            is_enabled=True,
            admin_username="admin",
        )
        u, _, _ = register_user(
            db,
            full_name="Dev User",
            username="devuser1",
            email="devuser1@example.com",
            password="Password123!",
            confirm_password="Password123!",
            verify_base_url="https://upiverify.test/auth/verify",
        )
        otp = re.search(r"code is: (\d{6})", sent[0]["text"]).group(1)
        ok, _ = verify_email_by_otp(db, "devuser1@example.com", otp)
        assert ok is True
        plaintext, rec, _ = create_user_api_key(db, username="devuser1", name="My Shop")
        assert plaintext and plaintext.startswith("uv_live_")
        key_id = rec.id

    client = test_app.test_client()
    # User's self-service API key works for POST /api/orders
    r = client.post(
        "/api/orders",
        headers={"X-API-Key": plaintext},
        json={"reference_id": "DEV-ORD-1", "payer_name": "Payer", "amount": "12.00"},
    )
    assert r.status_code == 201
    assert r.get_json()["order_id"].startswith("UPI")

    # Revoking key immediately blocks API calls
    with get_session() as db:
        ok_rev, _ = revoke_user_api_key(db, username="devuser1", key_id=key_id)
        assert ok_rev is True

    r2 = client.post(
        "/api/orders",
        headers={"X-API-Key": plaintext},
        json={"reference_id": "DEV-ORD-2", "payer_name": "Payer", "amount": "12.00"},
    )
    assert r2.status_code == 401
