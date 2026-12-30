"""Authentication, Admin Email OTP privilege verification, registration, remember-session, and password change routes."""

from __future__ import annotations

import os
import time
from datetime import timedelta
from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for

from extensions import get_session
from features.auth.models import AdminUser
from features.auth.service import (
    authenticate_admin,
    change_admin_password,
    issue_admin_login_otp,
    register_user,
    resend_verification,
    verify_admin_login_otp,
    verify_email_by_otp,
    verify_email_by_token,
)
from features.settings.service import get_or_create_settings
from shared.audit import log_audit
from shared.security import (
    ALLOWED_ADMIN_ROLES,
    admin_required,
    csrf_protected,
    get_csrf_token,
    is_admin_session,
    is_safe_next_url,
    rate_limit,
)

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")


def _complete_login_session(user: AdminUser, *, remember: bool, next_url: str | None) -> str:
    owned_orders = list(session.get("owned_order_ids") or [])
    session.clear()
    session.permanent = remember
    if remember:
        current_app.permanent_session_lifetime = timedelta(days=7)
    session["admin_username"] = user.username
    session["admin_role"] = user.role
    session["admin_name"] = user.full_name
    session["admin_email"] = user.email or ""
    session["admin_privilege_verified"] = True
    session["last_activity"] = int(time.time())
    if owned_orders:
        session["owned_order_ids"] = owned_orders[-20:]
    is_admin = str(user.role or "").strip().lower() in ALLOWED_ADMIN_ROLES
    default_dest = url_for("review.payments") if is_admin else url_for("portal.index")
    dest = next_url or default_dest
    if not is_safe_next_url(dest) or (not is_admin and dest.startswith("/admin")):
        dest = default_dest
    return dest


@auth_bp.route("/login", methods=["GET", "POST"])
@csrf_protected
@rate_limit(max_requests=15, window_seconds=60, scope="auth_login")
def login():
    if session.get("admin_username") and session.get("admin_privilege_verified", True):
        return redirect(url_for("review.payments") if is_admin_session() else url_for("portal.index"))

    if request.method == "POST":
        identifier = request.form.get("username", "")
        password = request.form.get("password", "")
        remember = request.form.get("remember") == "on"
        ip = request.headers.get("X-Forwarded-For", request.remote_addr or "local").split(",")[0].strip()

        with get_session() as db:
            user, err = authenticate_admin(db, identifier, password, client_ip=ip)
            if user:
                is_admin = str(user.role or "").strip().lower() in ALLOWED_ADMIN_ROLES
                st = get_or_create_settings(db)
                env_otp = os.environ.get("ADMIN_OTP_REQUIRED", "").strip().lower() in ("1", "true", "yes", "on")
                otp_required = is_admin and (bool(st.admin_otp_enabled) or env_otp)
                target_email = (st.admin_notify_email or user.email or "").strip().lower()

                if otp_required and target_email:
                    _, sent, mail_msg = issue_admin_login_otp(db, user, recipient_email=target_email)
                    owned_orders = list(session.get("owned_order_ids") or [])
                    session.clear()
                    if owned_orders:
                        session["owned_order_ids"] = owned_orders[-20:]
                    session["pending_admin_user_id"] = user.id
                    session["pending_admin_email"] = target_email
                    session["pending_admin_remember"] = remember
                    session["pending_admin_next"] = request.args.get("next", "")
                    session["admin_privilege_verified"] = False
                    if sent:
                        flash(f"A 6-digit privilege OTP was sent to {target_email}.", "info")
                    else:
                        flash(f"OTP generated, but email delivery reported: {mail_msg}", "warning")
                    return redirect(url_for("auth.admin_otp"))

                dest = _complete_login_session(user, remember=remember, next_url=request.args.get("next"))
                return redirect(dest)

        flash(err or "Invalid username or password.", "danger")

    return render_template("auth/login.html", csrf_token=get_csrf_token())


@auth_bp.route("/admin-otp", methods=["GET", "POST"])
@csrf_protected
@rate_limit(max_requests=15, window_seconds=60, scope="auth_admin_otp")
def admin_otp():
    pending_uid = session.get("pending_admin_user_id")
    pending_email = session.get("pending_admin_email", "")
    if not pending_uid:
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        otp = request.form.get("otp", "").strip()
        with get_session() as db:
            ok, msg = verify_admin_login_otp(db, user_id=int(pending_uid), otp=otp)
            if ok:
                user = db.get(AdminUser, int(pending_uid))
                if not user:
                    session.clear()
                    flash("Admin account not found.", "danger")
                    return redirect(url_for("auth.login"))
                remember = bool(session.get("pending_admin_remember", False))
                next_url = session.get("pending_admin_next", "")
                dest = _complete_login_session(user, remember=remember, next_url=next_url)
                flash("Admin privilege verified. Welcome back!", "success")
                return redirect(dest)
        flash(msg, "danger")

    return render_template("auth/admin_otp.html", email=pending_email, csrf_token=get_csrf_token())


@auth_bp.route("/admin-otp/resend", methods=["POST"])
@csrf_protected
@rate_limit(max_requests=3, window_seconds=60, scope="auth_admin_otp_resend")
def admin_otp_resend():
    pending_uid = session.get("pending_admin_user_id")
    pending_email = session.get("pending_admin_email", "")
    if not pending_uid:
        return redirect(url_for("auth.login"))
    with get_session() as db:
        user = db.get(AdminUser, int(pending_uid))
        if not user:
            session.clear()
            return redirect(url_for("auth.login"))
        _, sent, mail_msg = issue_admin_login_otp(db, user, recipient_email=pending_email)
    flash(
        f"A fresh 6-digit OTP was sent to {pending_email}." if sent else f"Could not send OTP email: {mail_msg}",
        "success" if sent else "danger",
    )
    return redirect(url_for("auth.admin_otp"))


@auth_bp.route("/register", methods=["GET", "POST"])
@csrf_protected
@rate_limit(max_requests=8, window_seconds=60, scope="auth_register")
def register():
    if request.method == "POST":
        verify_url = url_for("auth.verify", _external=True)
        with get_session() as db:
            user, msg, _ = register_user(
                db,
                full_name=request.form.get("full_name", ""),
                username=request.form.get("username", ""),
                email=request.form.get("email", ""),
                password=request.form.get("password", ""),
                confirm_password=request.form.get("confirm_password", ""),
                verify_base_url=verify_url,
            )
        if user:
            flash(msg, "info")
            return redirect(url_for("auth.verify", email=user.email))
        flash(msg, "danger")

    return render_template("auth/register.html", csrf_token=get_csrf_token())


@auth_bp.route("/verify", methods=["GET", "POST"])
@csrf_protected
@rate_limit(max_requests=15, window_seconds=60, scope="auth_verify")
def verify():
    token = request.args.get("token", "").strip()
    if request.method == "GET" and token:
        with get_session() as db:
            ok, msg = verify_email_by_token(db, token)
        flash(msg, "success" if ok else "danger")
        if ok:
            return redirect(url_for("auth.login"))

    email_prefill = request.args.get("email", "").strip()
    if request.method == "POST":
        email_prefill = request.form.get("email", "").strip()
        otp = request.form.get("otp", "").strip()
        with get_session() as db:
            ok, msg = verify_email_by_otp(db, email_prefill, otp)
        flash(msg, "success" if ok else "danger")
        if ok:
            return redirect(url_for("auth.login"))

    return render_template("auth/verify.html", email=email_prefill, csrf_token=get_csrf_token())


@auth_bp.route("/resend", methods=["POST"])
@csrf_protected
@rate_limit(max_requests=3, window_seconds=60, scope="auth_resend")
def resend():
    email_addr = request.form.get("email", "").strip()
    verify_url = url_for("auth.verify", _external=True)
    with get_session() as db:
        ok, msg = resend_verification(db, email=email_addr, verify_base_url=verify_url)
    flash(msg, "success" if ok else "danger")
    return redirect(url_for("auth.verify", email=email_addr))


@auth_bp.route("/password", methods=["POST"])
@admin_required
@csrf_protected
def update_password():
    with get_session() as db:
        ok, msg = change_admin_password(
            db,
            session["admin_username"],
            request.form.get("current_password", ""),
            request.form.get("new_password", ""),
        )
    flash(msg, "success" if ok else "danger")
    return redirect(url_for("settings.index"))


@auth_bp.route("/logout", methods=["POST"])
@csrf_protected
def logout():
    actor = session.get("admin_username")
    if actor:
        with get_session() as db:
            log_audit(db, "ADMIN_LOGOUT", actor_type="ADMIN", actor_id=actor)
    session.clear()
    flash("Signed out securely.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/forgot-password", methods=["GET", "POST"])
@csrf_protected
@rate_limit(max_requests=10, window_seconds=60, scope="auth_forgot")
def forgot_password():
    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip()
        if not identifier:
            flash("Please enter your username or registered email address.", "danger")
        else:
            flash(
                "If an account matches that username or email, recovery instructions have been logged for your administrator.",
                "info",
            )
            return redirect(url_for("auth.login"))
    return render_template("auth/forgot.html", csrf_token=get_csrf_token())
