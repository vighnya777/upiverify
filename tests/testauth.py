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
