"""Standalone Flask WSGI entrypoint for UPI Auto-Verify."""

from __future__ import annotations

import os
from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from sqlalchemy import text

from config import Config, normalize_database_url
from extensions import create_tables, get_session, init_db
from features.auth.routes import auth_bp
from features.auth.service import ensure_default_admin
from features.docs.routes import docs_bp
from features.orders.routes import orders_bp
from features.poller.service import get_poller_status, start_web_poller_if_enabled
from features.portal.routes import portal_bp
from features.review.routes import admin_bp, review_bp
from features.settings.routes import settings_bp
from features.settings.service import get_or_create_settings
from features.webhook.routes import webhook_bp
from shared.security import get_csrf_token, is_admin_session


def create_app(database_url: str | None = None) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.from_object(Config)

    db_url = normalize_database_url(
        database_url or os.environ.get("DATABASE_URL", app.config["DATABASE_URL"])
    )
    app.config["DATABASE_URL"] = db_url
    admin_user = os.environ.get("ADMIN_USERNAME", app.config["ADMIN_USERNAME"])
    admin_pass = os.environ.get("ADMIN_PASSWORD", app.config["ADMIN_PASSWORD"])

    init_db(db_url)
    create_tables()

    with get_session() as db:
        ensure_default_admin(db, admin_user, admin_pass)
        get_or_create_settings(db)

    app.register_blueprint(auth_bp)
    app.register_blueprint(settings_bp)
    app.register_blueprint(orders_bp)
    app.register_blueprint(review_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(webhook_bp)
    app.register_blueprint(docs_bp)
    app.register_blueprint(portal_bp)

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; "
            "script-src 'self' 'unsafe-inline'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'",
        )
        if request.is_secure or app.config.get("IS_RENDER"):
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        p = request.path or ""
        if (
            p.startswith("/admin")
            or p.startswith("/portal")
            or p.startswith("/auth")
            or (p.startswith("/orders/") and (p.endswith("/receipt") or p.endswith("/status")))
        ):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            response.headers["Pragma"] = "no-cache"
        return response

    @app.context_processor
    def inject_csrf():
        return {"csrf_token": get_csrf_token()}

    @app.route("/healthz")
    def healthz():
        return jsonify({"status": "ok", "poller": get_poller_status()})

    @app.route("/dashboard")
    def dashboard_shortcut():
        if session.get("admin_username") and session.get("admin_privilege_verified", True):
            return redirect("/admin/dashboard" if is_admin_session() else "/portal")
        return redirect(url_for("auth.login", next="/admin/dashboard"))

    @app.route("/support")
    def support_page():
        return render_template("legal/info.html", page_kind="support", page_title="Support & Help")

    @app.route("/privacy")
    def privacy_page():
        return render_template("legal/info.html", page_kind="privacy", page_title="Privacy Policy")

    @app.route("/terms")
    def terms_page():
        return render_template("legal/info.html", page_kind="terms", page_title="Terms of Service")

    @app.route("/status")
    def public_status():
        db_ok = True
        gateway_enabled = False
        try:
            with get_session() as db:
                db.execute(text("SELECT 1"))
                st = get_or_create_settings(db)
                gateway_enabled = bool(st.is_enabled and st.upi_id)
        except Exception:
            db_ok = False
        return render_template(
            "status/status.html",
            db_ok=db_ok,
            gateway_enabled=gateway_enabled,
            poller=get_poller_status(),
            is_admin_view=False,
        )

    @app.errorhandler(403)
    def handle_403(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": str(getattr(err, "description", "Forbidden")), "status": 403}), 403
        return render_template("errors/403.html", message=getattr(err, "description", "Admin privileges required.")), 403

    @app.errorhandler(404)
    def handle_404(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Endpoint or resource not found.", "status": 404}), 404
        return render_template("errors/404.html"), 404

    @app.errorhandler(500)
    def handle_500(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error.", "status": 500}), 500
        return render_template("errors/500.html"), 500

    start_web_poller_if_enabled(app.config.get("POLL_INTERVAL_SECONDS", 15))
    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
