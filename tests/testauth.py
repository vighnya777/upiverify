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

    paid_html = client.get(f"/orders/{paid_id}/receipt").get_data(as_text=True)
    assert "checkmark-svg" in paid_html
    assert "Payment Confirmed" in paid_html

    rej_html = client.get(f"/orders/{rej_id}/receipt").get_data(as_text=True)
    assert "cross-svg" in rej_html
    assert "Payment Rejected" in rej_html
