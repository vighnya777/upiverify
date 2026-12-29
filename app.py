"""Standalone Flask WSGI entrypoint for UPI Auto-Verify."""

from __future__ import annotations

import os
from flask import Flask, jsonify

from config import Config, normalize_database_url
from extensions import create_tables, get_session, init_db
from features.auth.routes import auth_bp
from features.docs.routes import docs_bp
from features.auth.service import ensure_default_admin
from features.orders.routes import orders_bp
from features.poller.service import start_web_poller_if_enabled
from features.review.routes import review_bp
from features.settings.routes import settings_bp
from features.settings.service import get_or_create_settings
from features.webhook.routes import webhook_bp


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
    app.register_blueprint(webhook_bp)
    app.register_blueprint(docs_bp)

    @app.route("/healthz")
    def healthz():
        return jsonify({"status": "ok"})

    start_web_poller_if_enabled(app.config.get('POLL_INTERVAL_SECONDS', 15))
    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
