"""Public checkout / order creation, QR display, status polling, UTR entry, and receipt routes."""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
from flask import Blueprint, Response, abort, flash, jsonify, redirect, render_template, request, url_for

from extensions import get_session
from features.orders.models import PaymentOrder
from features.orders.qr import generate_qr_png
from features.orders.service import create_order, submit_manual_utr
from features.settings.models import UpiSetting
from features.settings.service import is_payments_enabled
from shared.security import csrf_protected, get_csrf_token, rate_limit

orders_bp = Blueprint("orders", __name__)


@orders_bp.route("/", methods=["GET"])
def home():
    return render_template(
        "orders/create.html",
        enabled=is_payments_enabled(),
        csrf_token=get_csrf_token(),
    )


@orders_bp.route("/orders/create", methods=["POST"])
@csrf_protected
@rate_limit(max_requests=15, window_seconds=60, scope="order_create")
def create():
    if not is_payments_enabled():
        abort(404, description="UPI payments are currently disabled.")

    reference_id = request.form.get("reference_id", "").strip()
    payer_name = request.form.get("payer_name", "").strip()
    payer_email = request.form.get("payer_email", "").strip()
    payer_phone = request.form.get("payer_phone", "").strip()
    payer_contact = request.form.get("payer_contact", "").strip()
    if not payer_contact:
        if payer_email:
            payer_contact = payer_email
        elif payer_phone:
            payer_contact = payer_phone
    raw_amount = request.form.get("amount", "").strip()

    try:
        amount = Decimal(raw_amount)
    except (InvalidOperation, ValueError):
        flash("Please enter a valid numeric amount.", "danger")
        return redirect(url_for("orders.home"))

    if not reference_id or not payer_name or amount < Decimal("1.00") or amount > Decimal("100000.00"):
        flash("Reference ID, payer name, and an amount between ₹1 and ₹1,00,000 are required.", "danger")
        return redirect(url_for("orders.home"))

    with get_session() as db:
        order = create_order(
            db,
            reference_id=reference_id,
            payer_name=payer_name,
            payer_contact=payer_contact,
            base_amount=amount,
        )
        order_id = order.id

    return redirect(url_for("orders.pay", order_id=order_id))


@orders_bp.route("/orders/<order_id>", methods=["GET"])
def pay(order_id: str):
    with get_session() as db:
        order = db.get(PaymentOrder, order_id)
        if not order:
            abort(404)
        if order.status == "PAID":
            return redirect(url_for("orders.receipt", order_id=order_id))
        st = db.get(UpiSetting, 1)
        upi_id = st.upi_id if st else ""
        order_data = order.to_dict()

    return render_template(
        "orders/pay.html",
        order=order_data,
        upi_id=upi_id,
        csrf_token=get_csrf_token(),
    )


@orders_bp.route("/orders/<order_id>/qr.png", methods=["GET"])
def qr(order_id: str):
    with get_session() as db:
        order = db.get(PaymentOrder, order_id)
        if not order:
            abort(404)
        png = generate_qr_png(order.upi_uri)
    return Response(png, mimetype="image/png", headers={"Cache-Control": "no-store"})


@orders_bp.route("/orders/<order_id>/status", methods=["GET"])
def status(order_id: str):
    with get_session() as db:
        order = db.get(PaymentOrder, order_id)
        if not order:
            abort(404)
        order_data = order.to_dict()
    return render_template("orders/status.html", order=order_data)


@orders_bp.route("/orders/<order_id>/status.json", methods=["GET"])
@rate_limit(max_requests=120, window_seconds=60, scope="order_status")
def status_json(order_id: str):
    with get_session() as db:
        order = db.get(PaymentOrder, order_id)
        if not order:
            abort(404)
        return jsonify(
            {
                "id": order.id,
                "status": order.status,
                "utr": order.utr or "",
                "receipt_number": order.receipt_number or "",
            }
        )


@orders_bp.route("/orders/<order_id>/utr", methods=["POST"])
@csrf_protected
@rate_limit(max_requests=10, window_seconds=60, scope="order_utr")
def utr(order_id: str):
    submitted_utr = request.form.get("utr", "")
    with get_session() as db:
        ok, message = submit_manual_utr(
            db,
            order_id=order_id,
            submitted_utr=submitted_utr,
        )
    # If UTR isn't in DB yet, run an immediate MailSetu/IMAP check and retry once for instant matching
    if not ok and "not yet detected" in message.lower():
        try:
            from features.poller.service import poll_once
            poll_once()
        except Exception:
            pass
        with get_session() as db:
            ok, message = submit_manual_utr(
                db,
                order_id=order_id,
                submitted_utr=submitted_utr,
            )
    flash(message, "success" if ok else "warning")
    if ok:
        return redirect(url_for("orders.receipt", order_id=order_id))
    return redirect(url_for("orders.pay", order_id=order_id))


@orders_bp.route("/orders/<order_id>/receipt", methods=["GET"])
def receipt(order_id: str):
    with get_session() as db:
        order = db.get(PaymentOrder, order_id)
        if not order:
            abort(404)
        order_data = order.to_dict()
    return render_template("orders/receipt.html", order=order_data)
