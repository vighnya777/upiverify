"""Admin dashboard, payments review, orders, audit logs, status, CSV export & resend routes."""

from __future__ import annotations

from sqlalchemy import select, text
from flask import Blueprint, Response, abort, flash, redirect, render_template, request, session, url_for

from extensions import get_session
from features.orders.models import PaymentOrder
from features.poller.service import get_poller_status, poll_once_detailed, record_poller_run
from features.review.service import (
    approve_late_order,
    export_csv,
    get_dashboard_analytics,
    get_payment_detail,
    link_unmatched_credit,
    list_unmatched_credits,
    query_audit_logs,
    query_payments,
    reject_late_order,
    resend_order_receipt,
    resend_order_webhook,
)
from features.settings.service import get_or_create_settings
from shared.security import admin_required, csrf_protected, get_csrf_token

review_bp = Blueprint("review", __name__, url_prefix="/admin/payments")
admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


@admin_bp.route("/dashboard", methods=["GET"])
@admin_required
def dashboard():
    with get_session() as db:
        analytics = get_dashboard_analytics(db)
    return render_template(
        "review/dashboard.html",
        **analytics,
        poller=get_poller_status(),
        csrf_token=get_csrf_token(),
    )


@admin_bp.route("/orders", methods=["GET"])
@admin_required
def orders():
    status_filter = request.args.get("status", "ALL").upper()
    query_text = request.args.get("q", "").strip()
    page = request.args.get("page", 1, type=int) or 1
    with get_session() as db:
        result = query_payments(db, status_filter=status_filter, query_text=query_text, page=page, per_page=20)
    return render_template(
        "review/orders.html",
        orders=result["orders"],
        counts=result["counts"],
        unmatched_count=result["unmatched_count"],
        pagination=result["pagination"],
        status_filter=status_filter,
        query_text=query_text,
        csrf_token=get_csrf_token(),
    )


@admin_bp.route("/audit-logs", methods=["GET"])
@admin_required
def audit_logs():
    actor_type = request.args.get("actor", "ALL").upper()
    query_text = request.args.get("q", "").strip()
    page = request.args.get("page", 1, type=int) or 1
    with get_session() as db:
        result = query_audit_logs(db, actor_type=actor_type, query_text=query_text, page=page, per_page=25)
    return render_template(
        "review/audit_logs.html",
        logs=result["logs"],
        pagination=result["pagination"],
        actor_type=actor_type,
        query_text=query_text,
        csrf_token=get_csrf_token(),
    )


@admin_bp.route("/status", methods=["GET"])
@admin_required
def system_status():
    db_ok = True
    st_info = {}
    counts = {}
    try:
        with get_session() as db:
            db.execute(text("SELECT 1"))
            st = get_or_create_settings(db)
            st_info = {
                "is_enabled": bool(st.is_enabled and st.upi_id),
                "upi_id": st.upi_id,
                "mailsetu_enabled": bool(st.mailsetu_enabled and st.has_mailsetu_key),
                "imap_configured": bool(st.imap_email and st.has_app_password),
                "webhook_enabled": bool(st.webhook_enabled and st.webhook_url),
                "admin_otp_enabled": bool(getattr(st, "admin_otp_enabled", False)),
            }
            counts = query_payments(db, page=1, per_page=1)["counts"]
    except Exception:
        db_ok = False
    return render_template(
        "status/status.html",
        db_ok=db_ok,
        gateway_enabled=st_info.get("is_enabled", False),
        st_info=st_info,
        counts=counts,
        poller=get_poller_status(),
        is_admin_view=True,
        csrf_token=get_csrf_token(),
    )


@review_bp.route("", methods=["GET"])
@admin_required
def payments():
    status_filter = request.args.get("status", "ALL").upper()
    query_text = request.args.get("q", "").strip()
    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()
    page = request.args.get("page", 1, type=int) or 1
    with get_session() as db:
        result = query_payments(
            db,
            status_filter=status_filter,
            query_text=query_text,
            date_from=date_from,
            date_to=date_to,
            page=page,
            per_page=20,
        )
    return render_template(
        "review/payments.html",
        orders=result["orders"],
        counts=result["counts"],
        total_paid=result["total_paid"],
        today_paid=result["today_paid"],
        unmatched_count=result["unmatched_count"],
        auto_match_rate=result["auto_match_rate"],
        pagination=result["pagination"],
        status_filter=status_filter,
        query_text=query_text,
        date_from=date_from,
        date_to=date_to,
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
            date_from=request.args.get("date_from", ""),
            date_to=request.args.get("date_to", ""),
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
    record_poller_run(report)
    if not report.get("ok"):
        flash(f"Email check failed: {report.get('error') or 'Unknown error'}", "danger")
    else:
        flash(
            f"Checked {report.get('source', 'mailsetu').upper()}: "
            f"{report.get('fetched', 0)} fetched, {report.get('processed', 0)} processed, "
            f"{report.get('matched', 0)} matched.",
            "success" if report.get("matched", 0) > 0 else "info",
        )
    ref = request.form.get("next") or url_for("review.payments")
    if not ref.startswith("/"):
        ref = url_for("review.payments")
    return redirect(ref)
