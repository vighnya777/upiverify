"""Public developer API documentation page route."""

from __future__ import annotations

from flask import Blueprint, render_template, request

docs_bp = Blueprint("docs", __name__)


@docs_bp.route("/docs", methods=["GET"])
def api_docs():
    base_url = request.url_root.rstrip("/")
    return render_template("docs/docs.html", base_url=base_url)
