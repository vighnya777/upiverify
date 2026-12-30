"""Production-ready X-API-Key REST API for UPI Auto-Verify."""

from __future__ import annotations

import hashlib
import hmac
import os
from decimal import Decimal, InvalidOperation
from flask import Blueprint, jsonify, request, url_for
from sqlalchemy import select

from extensions import get_session, utcnow
from features.orders.models import PaymentOrder
from features.orders.service import create_order, submit_manual_utr
from features.poller.service import ingest_mailsetu_webhook_payload, poll_once_detailed, record_poller_run
from features.settings.service import is_payments_enabled
from features.webhook.service import is_safe_http_url, verify_api_key
from shared.audit import log_audit
from shared.security import rate_limit

webhook_bp = Blueprint("webhook", __name__, url_prefix="/api")

VALID_STATUSES = frozenset({"PENDING", "PAID", "LATE_PAID", "EXPIRED", "FAILED", "REJECTED"})


def _require_api_key():
    provided = request.headers.get("X-API-Key", "")
    with get_session() as db:
        return verify_api_key(db, provided)


def _order_payload(order_data: dict) -> dict:
    oid = order_data["id"]
    return {
        "order_id": oid,
        "reference_id": order_data["reference_id"],
        "payer_name": order_data["payer_name"],
        "payer_contact": order_data["payer_contact"],
        "base_amount": order_data["base_amount"],
        "unique_amount": order_data["unique_amount"],
        "status": order_data["status"],
        "utr": order_data["utr"],
        "receipt_number": order_data["receipt_number"],
        "failure_reason": order_data["failure_reason"],
        "expires_at": order_data["expires_at"],
        "paid_at": order_data["paid_at"],
        "created_at": order_data["created_at"],
        "upi_uri": order_data["upi_uri"],
        "return_url": order_data["return_url"],
        "pay_url": url_for("orders.pay", order_id=oid, _external=True),
        "qr_url": url_for("orders.qr", order_id=oid, _external=True),
        "status_url": url_for("orders.status_json", order_id=oid, _external=True),
        "receipt_url": url_for("orders.receipt", order_id=oid, _external=True),
    }


@webhook_bp.route("/health", methods=["GET"])
def api_health():
    return jsonify(
        {
            "status": "ok",
            "payments_enabled": is_payments_enabled(),
            "timestamp": utcnow().isoformat(),
            "docs_url": url_for("docs.api_docs", _external=True),
            "openapi_url": url_for("webhook.api_openapi", _external=True),
        }
    )


@webhook_bp.route("/openapi.json", methods=["GET"])
def api_openapi():
    base = request.url_root.rstrip("/")
    return jsonify(
        {
            "openapi": "3.0.3",
            "info": {
                "title": "UPI Auto-Verify Public API",
                "version": "1.0.0",
                "description": "Zero-fee self-hosted UPI payment order creation, QR checkout, UTR verification, and HMAC-SHA256 webhooks.",
            },
            "servers": [{"url": base}],
            "components": {
                "securitySchemes": {
                    "ApiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-API-Key"}
                }
            },
            "paths": {
                "/api/health": {"get": {"summary": "Health & status check", "responses": {"200": {"description": "OK"}}}},
                "/api/orders": {
                    "get": {
                        "summary": "List payment orders",
                        "security": [{"ApiKeyAuth": []}],
                        "parameters": [
                            {"name": "status", "in": "query", "schema": {"type": "string"}},
                            {"name": "reference_id", "in": "query", "schema": {"type": "string"}},
                            {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 25}},
                        ],
                        "responses": {"200": {"description": "Order list"}, "401": {"description": "Invalid API key"}},
                    },
                    "post": {
                        "summary": "Create a UPI payment order",
                        "security": [{"ApiKeyAuth": []}],
                        "responses": {"201": {"description": "Order created"}, "200": {"description": "Existing idempotent order"}, "400": {"description": "Validation error"}, "401": {"description": "Invalid API key"}},
                    },
                },
                "/api/orders/{order_id}": {
                    "get": {
                        "summary": "Get order status and receipt details",
                        "security": [{"ApiKeyAuth": []}],
                        "parameters": [{"name": "order_id", "in": "path", "required": True, "schema": {"type": "string"}}],
                        "responses": {"200": {"description": "Order details"}, "404": {"description": "Not found"}},
                    }
                },
                "/api/orders/{order_id}/utr": {
                    "post": {
                        "summary": "Submit manual 12-digit UTR / FamPay Ref ID",
                        "security": [{"ApiKeyAuth": []}],
                        "parameters": [{"name": "order_id", "in": "path", "required": True, "schema": {"type": "string"}}],
                        "responses": {"200": {"description": "Verified"}, "400": {"description": "Not matched"}},
                    }
                },
                "/api/orders/{order_id}/cancel": {
                    "post": {
                        "summary": "Cancel a PENDING order",
                        "security": [{"ApiKeyAuth": []}],
                        "parameters": [{"name": "order_id", "in": "path", "required": True, "schema": {"type": "string"}}],
                        "responses": {"200": {"description": "Canceled"}, "409": {"description": "Cannot cancel non-pending order"}},
                    }
                },
                "/api/poll": {
                    "post": {
                        "summary": "Trigger immediate FamPay / bank email check (15s backup poller)",
                        "security": [{"ApiKeyAuth": []}],
                        "responses": {"200": {"description": "Poll report"}, "502": {"description": "Reader error"}},
                    }
                },
                "/api/webhook/mailsetu": {
                    "post": {
                        "summary": "Primary instant payment verification webhook receiver for MailSetu incoming email events",
                        "responses": {"200": {"description": "Email parsed and matched"}, "400": {"description": "Invalid payload"}, "401": {"description": "Invalid webhook secret"}},
                    }
                },
            },
        }
    )


@webhook_bp.route("/orders", methods=["GET"])
@rate_limit(max_requests=60, window_seconds=60, scope="api_list_orders")
def api_list_orders():
    if not _require_api_key():
        return jsonify({"error": "Invalid or missing X-API-Key."}), 401

    status_filter = request.args.get("status", "").strip().upper()
    ref_filter = request.args.get("reference_id", "").strip()
    try:
        limit = max(1, min(int(request.args.get("limit", "25")), 100))
    except ValueError:
        limit = 25

    with get_session() as db:
        stmt = select(PaymentOrder).order_by(PaymentOrder.created_at.desc()).limit(limit)
        if status_filter in VALID_STATUSES:
            stmt = stmt.where(PaymentOrder.status == status_filter)
        if ref_filter:
            stmt = stmt.where(PaymentOrder.reference_id == ref_filter)
        rows = db.execute(stmt).scalars().all()
        items = [_order_payload(r.to_dict()) for r in rows]

    return jsonify({"count": len(items), "orders": items}), 200


@webhook_bp.route("/orders", methods=["POST"])
@rate_limit(max_requests=60, window_seconds=60, scope="api_create_order")
def api_create_order():
    if not _require_api_key():
        return jsonify({"error": "Invalid or missing X-API-Key."}), 401

    data = request.get_json(silent=True) or {}
    reference_id = str(data.get("reference_id", "")).strip()
    payer_name = str(data.get("payer_name", "")).strip()
    payer_contact = str(data.get("payer_contact", "")).strip()
    return_url = str(data.get("return_url", "")).strip()
    idempotency = str(request.headers.get("Idempotency-Key", "")).strip()

    if not reference_id or not payer_name:
        return jsonify({"error": "reference_id and payer_name are required."}), 400
    if return_url and not is_safe_http_url(return_url):
        return jsonify({"error": "return_url must start with http:// or https://."}), 400

    try:
        amount = Decimal(str(data.get("amount", "")))
    except (InvalidOperation, ValueError):
        return jsonify({"error": "Invalid amount."}), 400

    try:
        with get_session() as db:
            # Optional idempotency: return existing active/paid order for same reference_id
            if idempotency or data.get("idempotent"):
                existing = db.execute(
                    select(PaymentOrder)
                    .where(
                        PaymentOrder.reference_id == reference_id,
                        PaymentOrder.status.in_(("PENDING", "PAID", "LATE_PAID")),
                    )
                    .order_by(PaymentOrder.created_at.desc())
                ).scalars().first()
                if existing:
                    payload = _order_payload(existing.to_dict())
                    payload["idempotent_reused"] = True
                    return jsonify(payload), 200

            order = create_order(
                db,
                reference_id=reference_id,
                payer_name=payer_name,
                payer_contact=payer_contact,
                base_amount=amount,
                return_url=return_url,
            )
            order_data = order.to_dict()
    except (ValueError, RuntimeError) as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify(_order_payload(order_data)), 201


@webhook_bp.route("/orders/<order_id>", methods=["GET"])
def api_get_order(order_id: str):
    if not _require_api_key():
        return jsonify({"error": "Invalid or missing X-API-Key."}), 401

    with get_session() as db:
        order = db.get(PaymentOrder, order_id)
        if not order:
            return jsonify({"error": "Order not found."}), 404
        return jsonify(_order_payload(order.to_dict())), 200


@webhook_bp.route("/orders/<order_id>/utr", methods=["POST"])
@rate_limit(max_requests=20, window_seconds=60, scope="api_submit_utr")
def api_submit_utr(order_id: str):
    if not _require_api_key():
        return jsonify({"error": "Invalid or missing X-API-Key."}), 401

    data = request.get_json(silent=True) or {}
    submitted_utr = str(data.get("utr", "")).strip()
    if not submitted_utr:
        return jsonify({"error": "utr is required."}), 400

    with get_session() as db:
        ok, message = submit_manual_utr(db, order_id=order_id, submitted_utr=submitted_utr)
        order = db.get(PaymentOrder, order_id)
        payload = {
            "ok": ok,
            "message": message,
            "order": _order_payload(order.to_dict()) if order else None,
        }
    return jsonify(payload), (200 if ok else 400)


@webhook_bp.route("/orders/<order_id>/cancel", methods=["POST"])
@rate_limit(max_requests=30, window_seconds=60, scope="api_cancel_order")
def api_cancel_order(order_id: str):
    if not _require_api_key():
        return jsonify({"error": "Invalid or missing X-API-Key."}), 401

    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason", "Canceled via API.")).strip()[:200] or "Canceled via API."

    with get_session() as db:
        order = db.get(PaymentOrder, order_id)
        if not order:
            return jsonify({"error": "Order not found."}), 404
        if order.status != "PENDING":
            return jsonify({"error": f"Cannot cancel order in status {order.status}."}), 409
        order.status = "EXPIRED"
        order.failure_reason = reason
        log_audit(
            db,
            "ORDER_CANCELED_API",
            actor_type="API",
            actor_id="x-api-key",
            order_id=order.id,
            metadata={"reason": reason},
        )
        return jsonify(_order_payload(order.to_dict())), 200


@webhook_bp.route("/poll", methods=["POST"])
@rate_limit(max_requests=30, window_seconds=60, scope="api_poll")
def api_poll():
    if not _require_api_key():
        return jsonify({"error": "Invalid or missing X-API-Key."}), 401
    report = poll_once_detailed()
    record_poller_run(report)
    code = 200 if report.get("ok") else 502
    return jsonify(report), code


def _verify_mailsetu_webhook_secret(raw_body: bytes) -> bool:
    """Verify optional MAILSETU_WEBHOOK_SECRET via header, query param, Bearer token, or HMAC-SHA256."""
    expected = os.environ.get("MAILSETU_WEBHOOK_SECRET", "").strip()
    if not expected:
        return True
    candidates = [
        request.headers.get("X-MailSetu-Secret", "").strip(),
        request.headers.get("X-Webhook-Secret", "").strip(),
        request.args.get("secret", "").strip(),
    ]
    auth = request.headers.get("Authorization", "").strip()
    if auth.lower().startswith("bearer "):
        candidates.append(auth[7:].strip())
    for cand in candidates:
        if cand and hmac.compare_digest(cand, expected):
            return True
    sig = (
        request.headers.get("X-MailSetu-Signature", "").strip()
        or request.headers.get("X-Webhook-Signature", "").strip()
    )
    if sig:
        clean_sig = sig[7:] if sig.lower().startswith("sha256=") else sig
        digest = hmac.new(expected.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        if hmac.compare_digest(clean_sig.lower(), digest.lower()):
            return True
    return False


@webhook_bp.route("/webhook/mailsetu", methods=["POST"])
@rate_limit(max_requests=120, window_seconds=60, scope="mailsetu_webhook")
def api_mailsetu_webhook():
    """Instant payment verification receiver for MailSetu incoming email push webhooks."""
    raw_body = request.get_data(cache=True) or b""
    if not _verify_mailsetu_webhook_secret(raw_body):
        return jsonify({"ok": False, "error": "Invalid MailSetu webhook secret."}), 401

    payload = request.get_json(silent=True)
    if payload is None:
        return jsonify({"ok": False, "error": "Expected JSON email payload."}), 400

    report = ingest_mailsetu_webhook_payload(payload)
    if not report.get("ok") and not report.get("fetched"):
        return jsonify(report), 400
    return jsonify(report), 200
