"""Powerful admin login, logout, remember-session, and password change routes."""

from __future__ import annotations

from datetime import timedelta
from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for

from extensions import get_session
from features.auth.service import authenticate_admin, change_admin_password
from shared.security import ALLOWED_ADMIN_ROLES, admin_required, csrf_protected, get_csrf_token, is_admin_session, rate_limit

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
                flash("Admin privileges required to access this dashboard.", "danger")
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
