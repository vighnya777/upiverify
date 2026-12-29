"""Authentication, registration, email verification, remember-session, and password change routes."""

from __future__ import annotations

from datetime import timedelta
from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for

from extensions import get_session
from features.auth.service import (
    authenticate_admin,
    change_admin_password,
    register_user,
    resend_verification,
    verify_email_by_otp,
    verify_email_by_token,
)
from shared.security import (
    ALLOWED_ADMIN_ROLES,
    admin_required,
    csrf_protected,
    get_csrf_token,
    is_admin_session,
    rate_limit,
)

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")


@auth_bp.route("/login", methods=["GET", "POST"])
@csrf_protected
@rate_limit(max_requests=15, window_seconds=60, scope="auth_login")
def login():
    if is_admin_session():
        return redirect(url_for("review.payments"))

    if request.method == "POST":
        identifier = request.form.get("username", "")
        password = request.form.get("password", "")
        remember = request.form.get("remember") == "on"
        ip = request.headers.get("X-Forwarded-For", request.remote_addr or "local").split(",")[0].strip()

        with get_session() as db:
            user, err = authenticate_admin(db, identifier, password, client_ip=ip)

        if user:
            if str(user.role or "").strip().lower() not in ALLOWED_ADMIN_ROLES:
                flash("Your account is verified, but Admin privileges are required for this dashboard.", "warning")
                return render_template("auth/login.html", csrf_token=get_csrf_token()), 403
            session.clear()
            session.permanent = remember
            if remember:
                current_app.permanent_session_lifetime = timedelta(days=7)
            session["admin_username"] = user.username
            session["admin_role"] = user.role
            session["admin_name"] = user.full_name
            next_url = request.args.get("next") or url_for("review.payments")
            if not next_url.startswith("/"):
                next_url = url_for("review.payments")
            return redirect(next_url)

        flash(err or "Invalid username or password.", "danger")

    return render_template("auth/login.html", csrf_token=get_csrf_token())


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
    session.clear()
    flash("Signed out securely.", "info")
    return redirect(url_for("auth.login"))
