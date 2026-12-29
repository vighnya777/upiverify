"""Configuration for standalone Flask UPI Auto-Verify."""

from __future__ import annotations

import os
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse


def normalize_database_url(url: str) -> str:
    raw = (url or "").strip()
    if raw.startswith("postgres://"):
        raw = "postgresql://" + raw[len("postgres://") :]
    if raw.startswith("postgresql://"):
        parsed = urlparse(raw)
        params = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k.lower() != "channel_binding"]
        if "neon.tech" in (parsed.hostname or "").lower() and not any(k.lower() == "sslmode" for k, _ in params):
            params.append(("sslmode", "require"))
        return urlunparse(parsed._replace(query=urlencode(params)))
    return raw


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-change-me-in-production")
    DATABASE_URL = normalize_database_url(
        os.environ.get("DATABASE_URL", "sqlite:///upiverify.db")
    )
    UPI_ENCRYPTION_KEY = os.environ.get("UPI_ENCRYPTION_KEY", "")
    ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
    ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin123")
    POLL_INTERVAL_SECONDS = int(os.environ.get("POLL_INTERVAL_SECONDS", "10"))
    IS_RENDER = os.environ.get("RENDER", "").lower() == "true"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = IS_RENDER
