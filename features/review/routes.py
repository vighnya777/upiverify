"""Admin payments review routes including unmatched credit queue, CSV export, MailSetu & Webhook resend."""

from __future__ import annotations

from sqlalchemy import select
from flask import Blueprint, Response, abort, flash, redirect, render_template, request, session, url_for

from extensions import get_session
from features.orders.models import PaymentOrder
from features.poller.service import poll_once_detailed
from features.review.service import (
    approve_late_order,
    export_csv,
    get_payment_detail,
    link_unmatched_credit,
    list_unmatched_credits,
    query_payments,
    reject_late_order,
    resend_order_receipt,
    resend_order_webhook,
)
from shared.security import admin_required, csrf_protected, get_csrf_token

review_bp = Blueprint("review", __name__, url_prefix="/admin/payments")


@review_bp.route("", methods=["GET"])
@admin_required
def payments():
    status_filter = request.args.get("status", "ALL").upper()
    query_text = request.args.get("q", "").strip()
    with get_session() as db:
        result = query_payments(db, status_filter=status_filter, query_text=query_text)
    return render_template(
        "review/payments.html",
        orders=result["orders"],
        counts=result["counts"],
        total_paid=result["total_paid"],
        unmatched_count=result["unmatched_count"],
        auto_match_rate=result["auto_match_rate"],
        status_filter=status_filter,
        query_text=query_text,
        csrf_token=get_csrf_token(),
    )


@review_bp.route("/unmatched", methods=["GET"])
@admin_required
def unmatched():
    with get_session() as db:
        credits = list_unmatched_credits(db)
        open_orders = [
            o.to_dict()
            for o in db.execute(
                select(PaymentOrder)
                .where(PaymentOrder.status.in_(("PENDING", "EXPIRED", "LATE_PAID")))
                .order_by(PaymentOrder.created_at.desc())
                .limit(100)
            )
            .scalars()
            .all()
        ]
    return render_template(
        "review/unmatched.html",
        credits=credits,
        open_orders=open_orders,
        csrf_token=get_csrf_token(),
    )


@review_bp.route("/unmatched/<int:credit_id>/link", methods=["POST"])
@admin_required
@csrf_protected
def link_credit(credit_id: int):
    try:
        with get_session() as db:
            order = link_unmatched_credit(
                db,
                credit_id=credit_id,
                order_id=request.form.get("order_id", ""),
                admin_username=session["admin_username"],
            )
            flash(f"Linked bank credit to {order.id}. Receipt: {order.receipt_number}", "success")
    except ValueError as exc:
        flash(str(exc), "danger")
    return redirect(url_for("review.unmatched"))


@review_bp.route("/export.csv", methods=["GET"])
@admin_required
def download_csv():
    with get_session() as db:
        body = export_csv(
            db,
            status_filter=request.args.get("status", "ALL"),
            query_text=request.args.get("q", ""),
        )
    return Response(
        body,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=upi-payments.csv"},
    )


@review_bp.route("/<order_id>", methods=["GET"])
@admin_required
def detail(order_id: str):
    with get_session() as db:
        res = get_payment_detail(db, order_id)
    if not res:
        abort(404)
    order, logs = res
    return render_template("review/detail.html", order=order, audit_logs=logs, csrf_token=get_csrf_token())


@review_bp.route("/<order_id>/approve", methods=["POST"])
@admin_required
@csrf_protected
def approve(order_id: str):
    try:
        with get_session() as db:
            order = approve_late_order(db, order_id=order_id, admin_username=session["admin_username"])
            flash(f"Approved {order.id}. Receipt: {order.receipt_number}", "success")
    except ValueError as exc:
        flash(str(exc), "danger")
    return redirect(url_for("review.detail", order_id=order_id))


@review_bp.route("/<order_id>/reject", methods=["POST"])
@admin_required
@csrf_protected
def reject(order_id: str):
    try:
        with get_session() as db:
            order = reject_late_order(
                db,
                order_id=order_id,
                admin_username=session["admin_username"],
                reason=request.form.get("reason", "Rejected by admin."),
            )
            flash(f"Rejected {order.id}.", "info")
    except ValueError as exc:
        flash(str(exc), "danger")
    return redirect(url_for("review.detail", order_id=order_id))


@review_bp.route("/<order_id>/resend", methods=["POST"])
@admin_required
@csrf_protected
def resend_receipt(order_id: str):
    with get_session() as db:
        ok, msg = resend_order_receipt(db, order_id=order_id, admin_username=session["admin_username"])
    flash(msg, "success" if ok else "danger")
    return redirect(url_for("review.detail", order_id=order_id))


@review_bp.route("/<order_id>/resendwebhook", methods=["POST"])
@admin_required
@csrf_protected
def resend_webhook(order_id: str):
    with get_session() as db:
        ok, msg = resend_order_webhook(db, order_id=order_id, admin_username=session["admin_username"])
    flash(msg, "success" if ok else "danger")
    return redirect(url_for("review.detail", order_id=order_id))


@review_bp.route("/poll", methods=["POST"])
@admin_required
@csrf_protected
def poll_now():
    report = poll_once_detailed()
    if not report.get("ok"):
        flash(f"Email check failed: {report.get('error') or 'Unknown error'}", "danger")
    else:
        flash(
            f"Checked {report.get('source', 'mailsetu').upper()}: "
            f"{report.get('fetched', 0)} fetched, {report.get('processed', 0)} processed, "
            f"{report.get('matched', 0)} matched.",
            "success" if report.get("matched", 0) > 0 else "info",
        )
    return redirect(url_for("review.payments"))
