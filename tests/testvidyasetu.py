"""Tests for VidyaSetu-style menu isolation, Admin Email OTP privilege verification,
session timeout, dashboard analytics, pagination, audit logs, API key regeneration,
system status page, and custom 403/404 error pages."""

import re
import time
from decimal import Decimal

from extensions import get_session
from features.orders.service import create_order
from features.settings.models import UpiSetting
from shared.security import rate_limiter


def _login_admin(client):
    rate_limiter.reset()
    client.get("/auth/login")
    with client.session_transaction() as sess:
        tok = sess["_csrf_token"]
    resp = client.post(
        "/auth/login",
        data={"csrf_token": tok, "username": "admin", "password": "strongpass123"},
        follow_redirects=False,
    )
    assert resp.status_code == 302
    return resp


def test_public_menu_has_zero_admin_links_and_role_guards_all_new_routes(test_app):
    client = test_app.test_client()
    home_html = client.get("/").get_data(as_text=True)
    assert "Pay" in home_html
    assert "API Docs" in home_html
    assert "Login" in home_html
    assert "/admin/" not in home_html
    assert "Admin Login" not in home_html
    assert "Audit Logs" not in home_html

    for path in ("/admin/dashboard", "/admin/orders", "/admin/audit-logs", "/admin/status"):
        r = client.get(path)
        assert r.status_code == 302
        assert "/auth/login" in r.headers["Location"]

    # Non-admin user receives 403 with custom error page
    with client.session_transaction() as sess:
        sess["admin_username"] = "merchant1"
        sess["admin_role"] = "merchant"
        sess["last_activity"] = int(time.time())
    for path in ("/admin/dashboard", "/admin/orders", "/admin/audit-logs", "/admin/status"):
        r = client.get(path)
        assert r.status_code == 403
        assert b"Admin Privileges Required" in r.data


def test_admin_email_otp_privilege_verification_and_session_timeout(test_app, monkeypatch):
    sent_emails: list[dict] = []

    def fake_send(session, **kw):
        sent_emails.append(kw)
        return True, "Sent via MailSetu"

    monkeypatch.setattr("features.auth.service.send_mailsetu_email", fake_send)

    with get_session() as db:
        st = db.get(UpiSetting, 1)
        st.admin_otp_enabled = True
        st.admin_notify_email = "admin@upiverify.local"

    rate_limiter.reset()
    client = test_app.test_client()
    client.get("/auth/login")
    with client.session_transaction() as sess:
        tok = sess["_csrf_token"]

    resp = client.post(
        "/auth/login",
        data={"csrf_token": tok, "username": "admin", "password": "strongpass123"},
        follow_redirects=False,
    )
    assert resp.status_code == 302
    assert "/auth/admin-otp" in resp.headers["Location"]
    assert len(sent_emails) == 1

    # Admin routes remain blocked until OTP verified
    assert client.get("/admin/dashboard").status_code == 302

    m = re.search(r"OTP is: (\d{6})", sent_emails[0]["text"])
    assert m is not None
    otp = m.group(1)

    client.get("/auth/admin-otp")
    with client.session_transaction() as sess:
        tok2 = sess["_csrf_token"]

    # Wrong OTP stays on page
    bad = client.post("/auth/admin-otp", data={"csrf_token": tok2, "otp": "000000"})
    assert bad.status_code == 200
    assert b"Invalid OTP" in bad.data

    # Right OTP unlocks admin dashboard
    good = client.post("/auth/admin-otp", data={"csrf_token": tok2, "otp": otp}, follow_redirects=False)
    assert good.status_code == 302
    assert client.get("/admin/dashboard").status_code == 200

    # Idle session timeout expires session and redirects to login
    with client.session_transaction() as sess:
        sess["last_activity"] = int(time.time()) - 99999
    expired = client.get("/admin/dashboard")
    assert expired.status_code == 302
    assert "/auth/login" in expired.headers["Location"]


def test_dashboard_orders_pagination_audit_logs_status_and_error_pages(test_app):
    client = test_app.test_client()
    _login_admin(client)

    with get_session() as db:
        st = db.get(UpiSetting, 1)
        st.is_enabled = True
        st.upi_id = "merchant@okaxis"
        st.payee_name = "Test Merchant"
        for i in range(3):
            create_order(db, reference_id=f"VS-{i}", payer_name=f"Payer {i}", base_amount=Decimal("10.00"))

    dash = client.get("/admin/dashboard")
    assert dash.status_code == 200
    assert b"7-Day Collection Trend" in dash.data
    assert b"Order Status Breakdown" in dash.data
    assert b"Audit Logs" in dash.data

    pay = client.get("/admin/payments?date_from=2020-01-01&date_to=2030-12-31&page=1")
    assert pay.status_code == 200
    assert b"VS-0" in pay.data

    orders_page = client.get("/admin/orders")
    assert orders_page.status_code == 200
    assert b"Orders &amp; Reconciliation" in orders_page.data

    audit_page = client.get("/admin/audit-logs")
    assert audit_page.status_code == 200
    assert b"Security &amp; Admin Audit Logs" in audit_page.data

    pub_status = client.get("/status")
    assert pub_status.status_code == 200
    assert b"System Health" in pub_status.data

    adm_status = client.get("/admin/status")
    assert adm_status.status_code == 200
    assert b"Integration &amp; Security Diagnostics" in adm_status.data

    # Custom 404 HTML vs JSON
    not_found_html = client.get("/does-not-exist-xyz")
    assert not_found_html.status_code == 404
    assert b"Page Not Found" in not_found_html.data

    not_found_api = client.get("/api/does-not-exist-xyz")
    assert not_found_api.status_code == 404
    assert not_found_api.is_json


def test_api_key_regeneration(test_app):
    client = test_app.test_client()
    _login_admin(client)

    with get_session() as db:
        st = db.get(UpiSetting, 1)
        st.is_enabled = True
        st.upi_id = "merchant@okaxis"
        st.payee_name = "Demo"

    client.get("/portal")
    with client.session_transaction() as sess:
        tok = sess["_csrf_token"]

    r = client.post("/portal/keys", data={"csrf_token": tok, "name": "VidyaSetu Prod"}, follow_redirects=True)
    assert r.status_code == 200
    m = re.search(r"uv_live_[0-9a-f]{48}", r.get_data(as_text=True))
    assert m is not None
    old_key = m.group(0)

    # Extract key ID from regenerate form
    m_id = re.search(r"/portal/keys/(\d+)/regenerate", r.get_data(as_text=True))
    assert m_id is not None
    key_id = m_id.group(1)

    with client.session_transaction() as sess:
        tok = sess["_csrf_token"]
    r2 = client.post(f"/portal/keys/{key_id}/regenerate", data={"csrf_token": tok}, follow_redirects=True)
    assert r2.status_code == 200
    m2 = re.search(r"uv_live_[0-9a-f]{48}", r2.get_data(as_text=True))
    assert m2 is not None
    new_key = m2.group(0)
    assert new_key != old_key

    # Old key is now rejected, new key works
    bad = client.post("/api/orders", headers={"X-API-Key": old_key}, json={"reference_id": "R1", "payer_name": "A", "amount": "5.00"})
    assert bad.status_code == 401
    good = client.post("/api/orders", headers={"X-API-Key": new_key}, json={"reference_id": "R2", "payer_name": "B", "amount": "5.00"})
    assert good.status_code == 201


def test_mailsetu_webhook_instant_verification_and_secret(test_app, monkeypatch):
    client = test_app.test_client()
    """POST /api/webhook/mailsetu immediately parses amount+UTR, marks order PAID, and respects optional secret."""
    import hashlib
    import hmac
    import json
    from decimal import Decimal
    from extensions import get_session
    from features.orders.service import create_order
    from features.orders.models import PaymentOrder

    with get_session() as db:
        order = create_order(
            db,
            reference_id="INSTANT-WH-01",
            payer_name="Aarav",
            payer_contact="aarav@example.com",
            base_amount=Decimal("250.00"),
        )
        oid = order.id
        amt = f"{order.unique_amount:.2f}"

    # Verify QR page renders Verifying... animation and 2s live check
    pay_html = client.get(f"/orders/{oid}").get_data(as_text=True)
    assert "Verifying payment" in pay_html
    assert "every 2 seconds" in pay_html

    # Test secret enforcement when MAILSETU_WEBHOOK_SECRET is configured
    monkeypatch.setenv("MAILSETU_WEBHOOK_SECRET", "topsecret-wh")
    payload = {
        "event": "email.received",
        "data": {
            "uid": "wh-uid-9001",
            "mailbox": "INBOX",
            "from_email": "alerts@famapp.in",
            "subject": "UPI Payment Received",
            "text_body": f"You received Rs. {amt} via UPI. UTR 998877665544.",
        },
    }
    raw = json.dumps(payload).encode("utf-8")

    # Missing secret -> 401
    r_unauth = client.post("/api/webhook/mailsetu", data=raw, content_type="application/json")
    assert r_unauth.status_code == 401

    # Valid HMAC-SHA256 signature -> 200 and instant PAID match
    sig = hmac.new(b"topsecret-wh", raw, hashlib.sha256).hexdigest()
    r_ok = client.post(
        "/api/webhook/mailsetu",
        data=raw,
        content_type="application/json",
        headers={"X-MailSetu-Signature": f"sha256={sig}"},
    )
    assert r_ok.status_code == 200
    body = r_ok.get_json()
    assert body["ok"] is True
    assert body["matched"] == 1
    assert body["items"][0]["status"] == "matched_paid"
    assert body["items"][0]["reason"] == oid

    with get_session() as db:
        updated = db.get(PaymentOrder, oid)
        assert updated.status == "PAID"
        assert updated.utr == "998877665544"
        assert updated.receipt_number == f"RCPT-{oid}"


def test_every_template_extends_base_or_admin_shell():
    """Verify every HTML template extends base.html or _admin_shell.html (which extends base.html)."""
    import os
    for root, _, files in os.walk("templates"):
        for f in files:
            if not f.endswith(".html") or f == "base.html":
                continue
            path = os.path.join(root, f)
            head = open(path, "r", encoding="utf-8").read(250)
            assert '{% extends "base.html" %}' in head or '{% extends "_admin_shell.html" %}' in head or 'extends "_admin_shell.html"' in head, f"{path} does not extend base.html or _admin_shell.html"


def test_dashboard_redirect_footer_auth_home_docs_and_404(test_app):
    """Verify /dashboard unauthenticated redirect, footer & legal pages, forgot password, home form, docs TOC, and 404 links."""
    client = test_app.test_client()

    # 1. /dashboard unauthenticated redirects to /auth/login (not 404)
    r_dash = client.get("/dashboard", follow_redirects=False)
    assert r_dash.status_code == 302
    assert "/auth/login" in r_dash.headers["Location"]

    # 2. Home page has footer, separate email & phone fields, ₹ prefix, min/max helper, required stars
    home_html = client.get("/").get_data(as_text=True)
    assert "site-footer" in home_html
    assert 'href="/support"' in home_html
    assert 'href="/privacy"' in home_html
    assert 'href="/terms"' in home_html
    assert 'name="payer_email"' in home_html
    assert 'name="payer_phone"' in home_html
    assert "Min ₹1" in home_html

    # 3. Footer pages render 200
    for path in ("/support", "/privacy", "/terms", "/auth/forgot-password"):
        resp = client.get(path)
        assert resp.status_code == 200, f"{path} returned {resp.status_code}"

    # 4. Login page has Forgot password, no Checkout link, neutral placeholders, consistent Login wording
    login_html = client.get("/auth/login").get_data(as_text=True)
    assert "Forgot password?" in login_html
    assert "Checkout →" not in login_html
    assert 'placeholder="admin"' not in login_html
    assert ">Login<" in login_html

    # 5. Register page has password strength, requirements, confirm password, terms checkbox
    reg_html = client.get("/auth/register").get_data(as_text=True)
    assert "pw-strength" in reg_html
    assert "pw-reqs" in reg_html
    assert 'name="confirm_password"' in reg_html
    assert 'name="agree_terms"' in reg_html

    # 6. API Docs has TOC, anchors, copy buttons, and MailSetu webhook section
    docs_html = client.get("/docs").get_data(as_text=True)
    assert "docs-toc" in docs_html
    assert 'href="#mailsetu-webhook"' in docs_html
    assert "data-copy-code" in docs_html
    assert "/api/webhook/mailsetu" in docs_html

    # 7. 404 page has links to Pay, API Docs, and Login
    r404 = client.get("/this-route-does-not-exist")
    assert r404.status_code == 404
    h404 = r404.get_data(as_text=True)
    assert ">Pay<" in h404
    assert ">API Docs<" in h404
    assert ">Login<" in h404
