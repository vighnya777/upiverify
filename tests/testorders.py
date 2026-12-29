from datetime import datetime, timezone
from decimal import Decimal
import pytest

from extensions import get_session
from features.orders.service import create_order
from features.settings.service import update_settings


def test_unique_paise_and_dynamic_upi_uri(test_app):
    now = datetime(2026, 12, 29, 7, 0, tzinfo=timezone.utc)
    with get_session() as db:
        o1 = create_order(db, reference_id="INV-1", payer_name="Aarav", base_amount=Decimal("500.00"), now=now)
        o2 = create_order(db, reference_id="INV-2", payer_name="Diya", base_amount=Decimal("500.00"), now=now)
        o3 = create_order(db, reference_id="INV-3", payer_name="Rohan", base_amount=Decimal("500.00"), now=now)
        assert (o1.unique_amount, o2.unique_amount, o3.unique_amount) == (
            Decimal("500.00"),
            Decimal("500.01"),
            Decimal("500.02"),
        )
        assert "pa=merchant%40okaxis" in o2.upi_uri
        assert "am=500.01" in o2.upi_uri
        assert "cu=INR" in o2.upi_uri
        assert f"tn={o2.id}" in o2.upi_uri

    client = test_app.test_client()
    qr_resp = client.get(f"/orders/{o2.id}/qr.png")
    assert qr_resp.status_code == 200
    assert qr_resp.mimetype == "image/png"


def test_toggle_off_blocks_order_creation(test_app):
    with get_session() as db:
        update_settings(
            db,
            upi_id="merchant@okaxis",
            payee_name="Demo Merchant",
            imap_email="alerts@gmail.com",
            imap_app_password_plain=None,
            is_enabled=False,
            admin_username="admin",
        )

    client = test_app.test_client()
    home = client.get("/")
    assert b"currently turned off" in home.data
    with client.session_transaction() as sess:
        tok = sess["_csrf_token"]
    resp = client.post(
        "/orders/create",
        data={"csrf_token": tok, "reference_id": "INV-9", "payer_name": "Aarav", "amount": "500"},
    )
    assert resp.status_code == 404

    with get_session() as db:
        with pytest.raises(ValueError, match="disabled"):
            create_order(db, reference_id="INV-9", payer_name="Aarav", base_amount=Decimal("500.00"))


def test_pay_page_renders_utc_expires_at(test_app):
    client = test_app.test_client()
    with get_session() as db:
        update_settings(
            db,
            upi_id="merchant@okaxis",
            payee_name="Demo Merchant",
            imap_email="alerts@gmail.com",
            imap_app_password_plain="abcd efgh ijkl mnop",
            is_enabled=True,
            admin_username="admin",
        )
        order = create_order(
            db,
            reference_id="INV-RENDER-1",
            payer_name="Aarav",
            base_amount=Decimal("10.00"),
        )
        oid = order.id

    resp = client.get(f"/orders/{oid}")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert 'data-expires-at="' in body
    assert ('Z"' in body or '+00:00"' in body)
