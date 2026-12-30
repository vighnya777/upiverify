from extensions import get_session
from features.settings.models import UpiSetting
from shared.security import decrypt_secret, rate_limiter


def test_admin_login_lockout_and_password_change(test_app):
    client = test_app.test_client()

    # Unauthenticated access redirects to login
    r = client.get("/admin/payments")
    assert r.status_code == 302
    assert "/auth/login" in r.headers["Location"]

    client.get("/auth/login")
    with client.session_transaction() as sess:
        tok = sess["_csrf_token"]

    # 5 failed logins trigger lockout
    for _ in range(5):
        bad = client.post("/auth/login", data={"csrf_token": tok, "username": "admin", "password": "wrong"})
        assert bad.status_code == 200
    assert b"Account locked" in bad.data

    # Even right password is blocked while locked
    locked = client.post("/auth/login", data={"csrf_token": tok, "username": "admin", "password": "strongpass123"})
    assert b"temporarily locked" in locked.data


def test_admin_login_remember_and_encrypted_settings(test_app):
    rate_limiter.reset()
    client = test_app.test_client()
    client.get("/auth/login")
    with client.session_transaction() as sess:
        tok = sess["_csrf_token"]

    # Login via email + remember session
    ok = client.post(
        "/auth/login",
        data={"csrf_token": tok, "username": "admin@upiverify.local", "password": "strongpass123", "remember": "on"},
    )
    assert ok.status_code == 302
    assert "/admin/payments" in ok.headers["Location"]

    page = client.get("/admin/settings")
    assert page.status_code == 200
    assert b"abcd efgh" not in page.data

    # Change admin password
    with client.session_transaction() as sess:
        tok = sess["_csrf_token"]
    chg = client.post(
        "/auth/password",
        data={"csrf_token": tok, "current_password": "strongpass123", "new_password": "newstrongpassword99"},
    )
    assert chg.status_code == 302

    with get_session() as db:
        st = db.get(UpiSetting, 1)
        assert "abcd efgh" not in st.imap_app_password_enc
        assert decrypt_secret(st.imap_app_password_enc) == "abcd efgh ijkl mnop"


def test_admin_privilege_required_and_animations(test_app):
    from decimal import Decimal
    from features.orders.service import create_order
    from features.settings.service import update_settings

    client = test_app.test_client()

    # Logged-out users cannot access admin routes and don't see admin links on public page
    home = client.get("/")
    assert home.status_code == 200
    home_html = home.get_data(as_text=True)
    assert "Dashboard" not in home_html
    assert "/admin/settings" not in home_html

    assert client.get("/admin/payments").status_code == 302
    assert client.get("/admin/settings").status_code == 302

    # Logged-in non-admin session gets 403 Forbidden on admin routes
    with client.session_transaction() as sess:
        sess["admin_username"] = "student1"
        sess["admin_role"] = "student"
    assert client.get("/admin/payments").status_code == 403
    assert client.get("/admin/settings").status_code == 403

    # Verify green checkmark animation on PAID and red cross animation on REJECTED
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
        paid_order = create_order(db, reference_id="ANIM-OK", payer_name="Aarav", base_amount=Decimal("5.00"))
        paid_order.status = "PAID"
        paid_order.receipt_number = "RCPT-ANIM-1"
        rej_order = create_order(db, reference_id="ANIM-NO", payer_name="Riya", base_amount=Decimal("6.00"))
        rej_order.status = "REJECTED"
        rej_order.failure_reason = "UTR not found"
        paid_id, rej_id = paid_order.id, rej_order.id

    # Non-owner student1 cannot open another payer's receipt
    assert client.get(f"/orders/{paid_id}/receipt").status_code == 403

    # Admin session can inspect receipts and sees PAID/REJECTED animations
    with client.session_transaction() as sess:
        sess["admin_username"] = "admin"
        sess["admin_role"] = "admin"
        sess["admin_privilege_verified"] = True

    paid_html = client.get(f"/orders/{paid_id}/receipt").get_data(as_text=True)
    assert "checkmark-svg" in paid_html
    assert "Payment Confirmed" in paid_html

    rej_html = client.get(f"/orders/{rej_id}/receipt").get_data(as_text=True)
    assert "cross-svg" in rej_html
    assert "Payment Rejected" in rej_html


def test_registration_and_email_verification_flow(test_app, monkeypatch):
    import re
    from sqlalchemy import select
    from features.auth.service import authenticate_admin, register_user, resend_verification, verify_email_by_otp, verify_email_by_token
    from features.auth.models import AdminUser

    sent_emails: list[dict] = []

    def fake_send(session, **kw):
        sent_emails.append(kw)
        return True, "Sent via MailSetu (accepted) test-id"

    monkeypatch.setattr("features.auth.service.send_mailsetu_email", fake_send)

    with get_session() as db:
        user, msg, sent = register_user(
            db,
            full_name="Meera Kulkarni",
            username="meera99",
            email="meera@example.com",
            password="StrongPassword123",
            confirm_password="StrongPassword123",
            verify_base_url="https://upiverify.test/auth/verify",
        )
        assert user is not None
        assert user.is_active is False
        assert user.role == "merchant"
        assert sent is True
        assert len(sent_emails) == 1

        # Extract 6-digit OTP from sent email
        m_otp = re.search(r"code is: (\d{6})", sent_emails[0]["text"])
        assert m_otp is not None
        otp = m_otp.group(1)

        # Unverified user cannot log in
        u_bad, err_bad = authenticate_admin(db, "meera99", "StrongPassword123")
        assert u_bad is None
        assert "verify your email" in (err_bad or "").lower()

        # Wrong OTP rejected
        ok_wrong, _ = verify_email_by_otp(db, "meera@example.com", "000000")
        assert ok_wrong is False

        # Right OTP activates account
        ok_good, _ = verify_email_by_otp(db, "meera@example.com", otp)
        assert ok_good is True

        refreshed = db.execute(select(AdminUser).where(AdminUser.username == "meera99")).scalar_one()
        assert refreshed.is_active is True

        # Now verified user authenticates, but role="merchant" still cannot access /admin/*
        u_ok, err_ok = authenticate_admin(db, "meera99", "StrongPassword123")
        assert u_ok is not None and err_ok is None
        assert u_ok.role == "merchant"

        # Register second user and verify by clickable token link
        user2, _, sent2 = register_user(
            db,
            full_name="Rohan Desai",
            username="rohan42",
            email="rohan@example.com",
            password="StrongPassword123",
            confirm_password="StrongPassword123",
            verify_base_url="https://upiverify.test/auth/verify",
        )
        assert user2 is not None and sent2 is True
        m_tok = re.search(r"token=([A-Za-z0-9_\-]+)", sent_emails[1]["text"])
        assert m_tok is not None
        ok_tok, _ = verify_email_by_token(db, m_tok.group(1))
        assert ok_tok is True
        # Reusing token fails
        ok_reuse, _ = verify_email_by_token(db, m_tok.group(1))
        assert ok_reuse is False
