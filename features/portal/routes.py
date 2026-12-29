"""Self-service Developer API Keys Portal routes (/portal)."""

from __future__ import annotations

from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from extensions import get_session
from features.portal.service import (
    create_user_api_key,
    list_user_api_keys,
    regenerate_user_api_key,
    revoke_user_api_key,
)
from shared.security import csrf_protected, get_csrf_token, login_required, rate_limit

portal_bp = Blueprint("portal", __name__, url_prefix="/portal")


@portal_bp.route("", methods=["GET"])
@login_required
def index():
    username = session["admin_username"]
    new_key = session.pop("_newly_created_api_key", None)
    with get_session() as db:
        keys = list_user_api_keys(db, username=username)
    return render_template(
        "portal/portal.html",
        keys=keys,
        new_key=new_key,
        base_url=request.url_root.rstrip("/"),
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
