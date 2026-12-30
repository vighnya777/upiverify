"""Comprehensive route guard, IDOR, open-redirect, and HTTP security header tests."""

from __future__ import annotations

from decimal import Decimal
from sqlalchemy import select

from extensions import get_session
from features.orders.service import create_order
from features.settings.service import update_settings
from shared.audit import AuditLog
from shared.security import is_safe_next_url


def _enable_gateway():
    with get_session() as db:
        update_settings(
            db,
            upi_id="merchant@okaxis",
            payee_name="Demo Merchant",
            imap_email="",
            imap_app_password_plain="",
            is_enabled=True,
            admin_username="admin",
        )


def test_receipt_and_status_require_login_and_enforce_ownership(test_app):
    _enable_gateway()
    with get_session() as db:
        order = create_order(
            db,
            reference_id="SEC-101",
            payer_name="Alice",
            payer_contact="alice@example.com",
            base_amount=Decimal("25.00"),
            created_by_user="alice",
        )
        order.status = "PAID"
        order.utr = "FMPIB9998887771"
        order.receipt_number = f"RCPT-{order.id}"
        oid = order.id

    # 1. Anonymous visitor is redirected to /auth/login?next=/orders/<id>/receipt
    anon = test_app.test_client()
    r_rcpt = anon.get(f"/orders/{oid}/receipt")
    assert r_rcpt.status_code == 302
    assert f"/auth/login?next=/orders/{oid}/receipt" in r_rcpt.headers["Location"]

    r_status = anon.get(f"/orders/{oid}/status")
    assert r_status.status_code == 302
    assert f"/auth/login?next=/orders/{oid}/status" in r_status.headers["Location"]

    # Anonymous status.json scrubs UTR and receipt_number
    j = anon.get(f"/orders/{oid}/status.json").get_json()
    assert j["status"] == "PAID"
    assert j["utr"] == ""
    assert j["receipt_number"] == ""
    assert j["requires_login_for_receipt"] is True

    # 2. Logged-in OTHER user (bob) gets 403 Forbidden (IDOR blocked) + audit log
    bob = test_app.test_client()
    with bob.session_transaction() as sess:
        sess["admin_username"] = "bob"
        sess["admin_role"] = "merchant"
        sess["admin_email"] = "bob@example.com"
        sess["admin_privilege_verified"] = True
    r_bob = bob.get(f"/orders/{oid}/receipt")
    assert r_bob.status_code == 403

    with get_session() as db:
        actions = db.execute(select(AuditLog.action).where(AuditLog.order_id == oid)).scalars().all()
        assert "UNAUTHORIZED_RECEIPT_ACCESS" in actions

    # 3. Logged-in OWNER (alice) gets 200 OK with no-store cache headers
    alice = test_app.test_client()
    with alice.session_transaction() as sess:
        sess["admin_username"] = "alice"
        sess["admin_role"] = "merchant"
        sess["admin_email"] = "alice@example.com"
        sess["admin_privilege_verified"] = True
    r_alice = alice.get(f"/orders/{oid}/receipt")
    assert r_alice.status_code == 200
    assert b"FMPIB9998887771" in r_alice.data
    assert "no-store" in r_alice.headers.get("Cache-Control", "")

    # 4. Logged-in ADMIN gets 200 OK on any receipt
    admin = test_app.test_client()
    with admin.session_transaction() as sess:
        sess["admin_username"] = "admin"
        sess["admin_role"] = "admin"
        sess["admin_privilege_verified"] = True
    r_admin = admin.get(f"/orders/{oid}/receipt")
    assert r_admin.status_code == 200


def test_portal_orders_and_transactions_prevent_cross_user_idor(test_app):
    _enable_gateway()
    with get_session() as db:
        o_alice = create_order(
            db,
            reference_id="ALICE-REF-1",
            payer_name="Alice",
            payer_contact="alice@example.com",
            base_amount=Decimal("50.00"),
            created_by_user="alice",
        )
        o_alice.status = "PAID"
        o_alice.utr = "FMPIB1112223334"
        o_bob = create_order(
            db,
            reference_id="BOB-REF-1",
            payer_name="Bob",
            payer_contact="bob@example.com",
            base_amount=Decimal("75.00"),
            created_by_user="bob",
        )
        o_bob.status = "PAID"
        o_bob.utr = "FMPIB5556667778"

    bob = test_app.test_client()
    with bob.session_transaction() as sess:
        sess["admin_username"] = "bob"
        sess["admin_role"] = "merchant"
        sess["admin_email"] = "bob@example.com"
        sess["admin_privilege_verified"] = True

    orders_html = bob.get("/portal/orders").get_data(as_text=True)
    assert "BOB-REF-1" in orders_html
    assert "ALICE-REF-1" not in orders_html

    tx_html = bob.get("/portal/transactions").get_data(as_text=True)
    assert "FMPIB5556667778" in tx_html
    assert "FMPIB1112223334" not in tx_html


def test_open_redirect_guard_and_security_headers(test_app):
    assert is_safe_next_url("/orders/UPI123/receipt") is True
    assert is_safe_next_url("/admin/dashboard") is True
    assert is_safe_next_url("//evil.com/phish") is False
    assert is_safe_next_url("/\\evil.com") is False
    assert is_safe_next_url("https://evil.com") is False
    assert is_safe_next_url("javascript:alert(1)") is False

    client = test_app.test_client()
    resp = client.get("/")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "frame-ancestors 'none'" in resp.headers.get("Content-Security-Policy", "")
