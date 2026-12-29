"""Admin settings routes (GET/POST UPI + MailSetu + API/Webhook settings, diagnostic self-tests)."""

from __future__ import annotations

from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from extensions import get_session
from features.mail.service import send_test_mailsetu_email, check_mailsetu_inbox
from features.settings.service import check_imap_connection, get_or_create_settings, update_settings
from features.webhook.service import send_test_webhook
from shared.security import admin_required, csrf_protected, get_csrf_token

settings_bp = Blueprint("settings", __name__, url_prefix="/admin/settings")


@settings_bp.route("", methods=["GET", "POST"])
@admin_required
@csrf_protected
def index():
    if request.method == "POST":
        with get_session() as db:
            _, error = update_settings(
                db,
                upi_id=request.form.get("upi_id", ""),
                payee_name=request.form.get("payee_name", ""),
                imap_email=request.form.get("imap_email", ""),
                imap_app_password_plain=request.form.get("imap_app_password", ""),
                is_enabled=request.form.get("is_enabled") == "on",
                admin_username=session["admin_username"],
                mailsetu_enabled=request.form.get("mailsetu_enabled") == "on",
                mailsetu_base_url=request.form.get("mailsetu_base_url", ""),
                mailsetu_api_key_plain=request.form.get("mailsetu_api_key", ""),
                mailsetu_send_mode=request.form.get("mailsetu_send_mode", "platform"),
                mailsetu_smtp_id=request.form.get("mailsetu_smtp_id", ""),
                mailsetu_from_email=request.form.get("mailsetu_from_email", ""),
                mailsetu_webhook_url=request.form.get("mailsetu_webhook_url", ""),
                admin_notify_email=request.form.get("admin_notify_email", ""),
                api_key_plain=request.form.get("api_key", ""),
                webhook_enabled=request.form.get("webhook_enabled") == "on",
                webhook_url=request.form.get("webhook_url", ""),
                webhook_secret_plain=request.form.get("webhook_secret", ""),
            )
        if error:
            flash(error, "danger")
        else:
            flash("UPI, IMAP, MailSetu & Webhook settings saved securely.", "success")
            return redirect(url_for("settings.index"))

    with get_session() as db:
        st = get_or_create_settings(db)
        view = {
            "upi_id": st.upi_id,
            "payee_name": st.payee_name,
            "imap_email": st.imap_email,
            "has_app_password": st.has_app_password,
            "is_enabled": st.is_enabled,
            "mailsetu_enabled": st.mailsetu_enabled,
            "mailsetu_base_url": st.mailsetu_base_url,
            "has_mailsetu_key": st.has_mailsetu_key,
            "mailsetu_send_mode": st.mailsetu_send_mode,
            "mailsetu_smtp_id": st.mailsetu_smtp_id or "",
            "mailsetu_from_email": st.mailsetu_from_email,
            "mailsetu_webhook_url": st.mailsetu_webhook_url,
            "admin_notify_email": st.admin_notify_email,
            "has_api_key": st.has_api_key,
            "webhook_enabled": st.webhook_enabled,
            "webhook_url": st.webhook_url,
            "has_webhook_secret": st.has_webhook_secret,
        }

    return render_template("settings/settings.html", setting=view, csrf_token=get_csrf_token())


@settings_bp.route("/test", methods=["POST"])
@admin_required
@csrf_protected
def test_imap():
    with get_session() as db:
        ok, msg = check_imap_connection(db, admin_username=session["admin_username"])
    flash(msg, "success" if ok else "danger")
    return redirect(url_for("settings.index"))


@settings_bp.route("/testinbox", methods=["POST"])
@admin_required
@csrf_protected
def test_inbox():
    with get_session() as db:
        ok, msg = check_mailsetu_inbox(db, admin_username=session["admin_username"])
    flash(msg, "success" if ok else "danger")
    return redirect(url_for("settings.index"))


@settings_bp.route("/testmail", methods=["POST"])
@admin_required
@csrf_protected
def test_mailsetu():
    recipient = request.form.get("test_recipient", "").strip()
    with get_session() as db:
        ok, msg = send_test_mailsetu_email(
            db,
            recipient_email=recipient,
            admin_username=session["admin_username"],
        )
    flash(msg, "success" if ok else "danger")
    return redirect(url_for("settings.index"))


@settings_bp.route("/testwebhook", methods=["POST"])
@admin_required
@csrf_protected
def test_webhook():
    with get_session() as db:
        ok, msg = send_test_webhook(db, admin_username=session["admin_username"])
    flash(msg, "success" if ok else "danger")
    return redirect(url_for("settings.index"))
