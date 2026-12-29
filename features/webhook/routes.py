"""X-API-Key protected JSON API routes for external microservice integration (VidyaSetu, etc.)."""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
from flask import Blueprint, jsonify, request, url_for

from extensions import get_session
from features.orders.models import PaymentOrder
from features.orders.service import create_order
from features.poller.service import poll_once_detailed
from features.webhook.service import is_safe_http_url, verify_api_key
from shared.security import rate_limit

webhook_bp = Blueprint("webhook", __name__, url_prefix="/api")


def _require_api_key():
    provided = request.headers.get("X-API-Key", "")
    with get_session() as db:
        return verify_api_key(db, provided)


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

    oid = order_data["id"]
    return (
        jsonify(
            {
                "order_id": oid,
                "reference_id": order_data["reference_id"],
                "payer_name": order_data["payer_name"],
                "payer_contact": order_data["payer_contact"],
                "base_amount": order_data["base_amount"],
                "unique_amount": order_data["unique_amount"],
                "status": order_data["status"],
                "expires_at": order_data["expires_at"],
                "upi_uri": order_data["upi_uri"],
                "return_url": order_data["return_url"],
                "pay_url": url_for("orders.pay", order_id=oid, _external=True),
                "qr_url": url_for("orders.qr", order_id=oid, _external=True),
                "status_url": url_for("orders.status_json", order_id=oid, _external=True),
                "receipt_url": url_for("orders.receipt", order_id=oid, _external=True),
            }
        ),
        201,
    )


@webhook_bp.route("/orders/<order_id>", methods=["GET"])
def api_get_order(order_id: str):
    if not _require_api_key():
        return jsonify({"error": "Invalid or missing X-API-Key."}), 401

    with get_session() as db:
        order = db.get(PaymentOrder, order_id)
        if not order:
            return jsonify({"error": "Order not found."}), 404
        return jsonify(order.to_dict()), 200


@webhook_bp.route("/poll", methods=["POST"])
@rate_limit(max_requests=30, window_seconds=60, scope="api_poll")
def api_poll():
    if not _require_api_key():
        return jsonify({"error": "Invalid or missing X-API-Key."}), 401
    report = poll_once_detailed()
    code = 200 if report.get("ok") else 502
    return jsonify(report), code
