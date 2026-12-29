"""HMAC-SHA256 payment webhook dispatcher and X-API-Key verification for external apps (e.g. VidyaSetu)."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import urllib.error
import urllib.request
from typing import Optional
from sqlalchemy.orm import Session

from features.orders.models import PaymentOrder
from features.settings.models import UpiSetting
from shared.audit import log_audit
from shared.security import decrypt_secret


def is_safe_http_url(url: Optional[str]) -> bool:
    if not url:
        return False
    clean = url.strip()
    return clean.startswith("https://") or clean.startswith("http://")


def compute_signature(secret: str, timestamp: str, raw_body: bytes) -> str:
    signed_payload = f"{timestamp}.".encode("utf-8") + raw_body
    digest = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(secret: str, timestamp: str, raw_body: bytes, header_sig: str) -> bool:
    expected = compute_signature(secret, timestamp, raw_body)
    return hmac.compare_digest(expected, (header_sig or "").strip())


def verify_api_key(session: Session, provided_key: Optional[str]) -> bool:
    key = (provided_key or "").strip()
    if not key:
        return False
    setting = session.get(UpiSetting, 1)
    if setting and setting.api_key_enc:
        stored = decrypt_secret(setting.api_key_enc)
        if stored and hmac.compare_digest(stored, key):
            return True
    from features.portal.service import verify_user_api_key
    return verify_user_api_key(session, key)


def dispatch_payment_webhook(
    session: Session,
    order: PaymentOrder,
    *,
    event: str,
    actor_type: str = "SYSTEM",
    actor_id: str = "webhook",
    timeout: int = 10,
) -> tuple[bool, str]:
    setting = session.get(UpiSetting, 1)
    if not setting or not setting.webhook_enabled or not is_safe_http_url(setting.webhook_url):
        return False, "Payment webhook is disabled or URL not configured."

    secret = decrypt_secret(setting.webhook_secret_enc) if setting.webhook_secret_enc else ""
    if not secret:
        return False, "Payment webhook secret is not configured."

    ts = str(int(time.time()))
    payload = {
        "event": event,
        "timestamp": ts,
        "order": {
            "order_id": order.id,
            "reference_id": order.reference_id,
            "payer_name": order.payer_name,
            "payer_contact": order.payer_contact or "",
            "base_amount": f"{order.base_amount:.2f}",
            "unique_amount": f"{order.unique_amount:.2f}",
            "status": order.status,
            "utr": order.utr or "",
            "receipt_number": order.receipt_number or "",
            "paid_at": order.paid_at.isoformat() if order.paid_at else "",
            "return_url": order.return_url or "",
        },
    }
    raw_body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signature = compute_signature(secret, ts, raw_body)

    req = urllib.request.Request(
        setting.webhook_url.strip(),
        data=raw_body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "UPIAutoVerify-Webhook/1.0",
            "X-UPIVerify-Event": event,
            "X-UPIVerify-Timestamp": ts,
            "X-UPIVerify-Signature": signature,
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status_code = resp.status
            log_audit(
                session,
                "WEBHOOK_SENT",
                actor_type=actor_type,
                actor_id=actor_id,
                order_id=order.id,
                metadata={"event": event, "url": setting.webhook_url.strip(), "http_status": status_code},
            )
            return True, f"Webhook delivered ({event}, HTTP {status_code})."
    except urllib.error.HTTPError as exc:
        err = f"Webhook HTTP {exc.code}: {exc.reason}"
        log_audit(
            session,
            "WEBHOOK_FAILED",
            actor_type=actor_type,
            actor_id=actor_id,
            order_id=order.id,
            metadata={"event": event, "url": setting.webhook_url.strip(), "error": err},
        )
        return False, err
    except Exception as exc:
        err = f"Webhook delivery failed: {exc}"
        log_audit(
            session,
            "WEBHOOK_FAILED",
            actor_type=actor_type,
            actor_id=actor_id,
            order_id=order.id,
            metadata={"event": event, "url": setting.webhook_url.strip(), "error": err},
        )
        return False, err


def send_test_webhook(session: Session, *, admin_username: str, timeout: int = 10) -> tuple[bool, str]:
    setting = session.get(UpiSetting, 1)
    if not setting or not is_safe_http_url(setting.webhook_url):
        return False, "Save a valid Payment Webhook URL first."
    secret = decrypt_secret(setting.webhook_secret_enc) if setting.webhook_secret_enc else ""
    if not secret:
        return False, "Save a Payment Webhook Secret first."

    ts = str(int(time.time()))
    payload = {
        "event": "webhook.test",
        "timestamp": ts,
        "order": {
            "order_id": "UPI-TEST-0001",
            "reference_id": "VIDYASETU-PING",
            "status": "PAID",
            "unique_amount": "1.00",
            "utr": "TESTUTR000001",
            "receipt_number": "RCPT-UPI-TEST-0001",
        },
    }
    raw_body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signature = compute_signature(secret, ts, raw_body)

    req = urllib.request.Request(
        setting.webhook_url.strip(),
        data=raw_body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "UPIAutoVerify-Webhook/1.0",
            "X-UPIVerify-Event": "webhook.test",
            "X-UPIVerify-Timestamp": ts,
            "X-UPIVerify-Signature": signature,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            log_audit(
                session,
                "WEBHOOK_TEST_OK",
                actor_type="ADMIN",
                actor_id=admin_username,
                metadata={"url": setting.webhook_url.strip(), "http_status": resp.status},
            )
            return True, f"Test webhook delivered to {setting.webhook_url.strip()} (HTTP {resp.status})."
    except Exception as exc:
        log_audit(
            session,
            "WEBHOOK_TEST_FAILED",
            actor_type="ADMIN",
            actor_id=admin_username,
            metadata={"url": setting.webhook_url.strip(), "error": str(exc)},
        )
        return False, f"Test webhook failed: {exc}"
