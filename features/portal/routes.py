"""Self-service Account & Developer Portal routes (/portal, /portal/profile, /portal/orders, /portal/transactions)."""

from __future__ import annotations

from decimal import Decimal
from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from sqlalchemy import desc, or_, select

from extensions import get_session
from features.auth.models import AdminUser
from features.auth.service import change_admin_password
from features.orders.models import PaymentOrder
from features.portal.service import (
    create_user_api_key,
    list_user_api_keys,
    regenerate_user_api_key,
    revoke_user_api_key,
)
from shared.audit import log_audit
from shared.security import csrf_protected, get_csrf_token, is_admin_session, login_required, rate_limit

portal_bp = Blueprint("portal", __name__, url_prefix="/portal")


def _apply_user_order_scope(stmt):
    """Restrict order queries to the signed-in user's own orders unless the session is an admin."""
    if is_admin_session():
        return stmt
    username = (session.get("admin_username") or "").strip()
    user_email = (session.get("admin_email") or "").strip()
    owned_ids = list(session.get("owned_order_ids") or [])
    conditions = [PaymentOrder.created_by_user == username]
    if user_email:
        conditions.append(PaymentOrder.payer_contact.ilike(user_email))
    if owned_ids:
        conditions.append(PaymentOrder.id.in_(owned_ids))
    return stmt.where(or_(*conditions))


@portal_bp.route("", methods=["GET"])
@login_required
def index():
    username = session["admin_username"]
    new_key = session.pop("_newly_created_api_key", None)
    with get_session() as db:
        keys = list_user_api_keys(db, username=username)
    return render_template(
        "portal/portal.html",
        portal_tab="api_keys",
        keys=keys,
        new_key=new_key,
        base_url=request.url_root.rstrip("/"),
        csrf_token=get_csrf_token(),
    )


@portal_bp.route("/profile", methods=["GET", "POST"])
@login_required
@csrf_protected
def profile():
    username = session["admin_username"]
    if request.method == "POST":
        action = request.form.get("action", "profile").strip()
        with get_session() as db:
            user = db.execute(select(AdminUser).where(AdminUser.username == username)).scalar_one_or_none()
            if not user:
                flash("Account not found.", "danger")
                return redirect(url_for("portal.profile"))
            if action == "password":
                ok, msg = change_admin_password(
                    db,
                    username=username,
                    current_password=request.form.get("current_password", ""),
                    new_password=request.form.get("new_password", ""),
                )
                flash(msg, "success" if ok else "danger")
            else:
                new_name = request.form.get("full_name", "").strip()
                if len(new_name) < 2:
                    flash("Full name must be at least 2 characters.", "danger")
                else:
                    user.full_name = new_name[:120]
                    session["admin_name"] = user.full_name
                    log_audit(db, "PROFILE_UPDATED", actor_type="USER", actor_id=username)
                    flash("Profile updated successfully.", "success")
        return redirect(url_for("portal.profile"))

    with get_session() as db:
        user = db.execute(select(AdminUser).where(AdminUser.username == username)).scalar_one_or_none()
        user_info = {
            "username": user.username if user else username,
            "full_name": user.full_name if user else session.get("admin_name", username),
            "email": (user.email if user else session.get("admin_email", "")) or "—",
            "role": user.role if user else session.get("admin_role", "merchant"),
            "is_active": bool(user.is_active) if user else True,
            "last_login_at": user.last_login_at.isoformat()[:19].replace("T", " ") + " UTC" if (user and user.last_login_at) else "Current session",
        }
    return render_template(
        "portal/profile.html",
        portal_tab="profile",
        user_info=user_info,
        csrf_token=get_csrf_token(),
    )


@portal_bp.route("/orders", methods=["GET"])
@login_required
def orders():
    status_filter = request.args.get("status", "ALL").strip().upper()
    q = request.args.get("q", "").strip()
    with get_session() as db:
        stmt = _apply_user_order_scope(select(PaymentOrder)).order_by(desc(PaymentOrder.created_at))
        if status_filter and status_filter != "ALL":
            stmt = stmt.where(PaymentOrder.status == status_filter)
        if q:
            like = f"%{q}%"
            stmt = stmt.where(
                or_(
                    PaymentOrder.id.ilike(like),
                    PaymentOrder.reference_id.ilike(like),
                    PaymentOrder.payer_name.ilike(like),
                    PaymentOrder.utr.ilike(like),
                )
            )
        rows = db.execute(stmt.limit(100)).scalars().all()
        items = [r.to_dict() for r in rows]
    return render_template(
        "portal/orders.html",
        portal_tab="orders",
        orders=items,
        status_filter=status_filter,
        q=q,
        csrf_token=get_csrf_token(),
    )


@portal_bp.route("/transactions", methods=["GET"])
@login_required
def transactions():
    q = request.args.get("q", "").strip()
    with get_session() as db:
        stmt = _apply_user_order_scope(
            select(PaymentOrder).where(PaymentOrder.status == "PAID")
        ).order_by(desc(PaymentOrder.paid_at))
        if q:
            like = f"%{q}%"
            stmt = stmt.where(
                or_(
                    PaymentOrder.id.ilike(like),
                    PaymentOrder.reference_id.ilike(like),
                    PaymentOrder.payer_name.ilike(like),
                    PaymentOrder.utr.ilike(like),
                    PaymentOrder.receipt_number.ilike(like),
                )
            )
        rows = db.execute(stmt.limit(100)).scalars().all()
        items = [r.to_dict() for r in rows]
        total_collected = sum((Decimal(str(r.unique_amount)) for r in rows), Decimal("0.00"))
    return render_template(
        "portal/transactions.html",
        portal_tab="transactions",
        transactions=items,
        total_collected=f"{total_collected:.2f}",
        q=q,
        csrf_token=get_csrf_token(),
    )


@portal_bp.route("/keys", methods=["POST"])
@login_required
@csrf_protected
@rate_limit(max_requests=10, window_seconds=60, scope="portal_create_key")
def create_key():
    username = session["admin_username"]
    name = request.form.get("name", "")
    with get_session() as db:
        plaintext, _, msg = create_user_api_key(db, username=username, name=name)
    if plaintext:
        session["_newly_created_api_key"] = plaintext
        flash(msg, "success")
    else:
        flash(msg, "danger")
    return redirect(url_for("portal.index"))


@portal_bp.route("/keys/<int:key_id>/regenerate", methods=["POST"])
@login_required
@csrf_protected
@rate_limit(max_requests=10, window_seconds=60, scope="portal_regen_key")
def regenerate_key(key_id: int):
    username = session["admin_username"]
    with get_session() as db:
        plaintext, _, msg = regenerate_user_api_key(db, username=username, key_id=key_id)
    if plaintext:
        session["_newly_created_api_key"] = plaintext
        flash(msg, "success")
    else:
        flash(msg, "danger")
    return redirect(url_for("portal.index"))


@portal_bp.route("/keys/<int:key_id>/revoke", methods=["POST"])
@login_required
@csrf_protected
def revoke_key(key_id: int):
    username = session["admin_username"]
    with get_session() as db:
        ok, msg = revoke_user_api_key(db, username=username, key_id=key_id)
    flash(msg, "success" if ok else "danger")
    return redirect(url_for("portal.index"))
