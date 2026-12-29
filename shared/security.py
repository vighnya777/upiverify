"""Shared security: Fernet encryption, CSRF, rate limiting, sender whitelist, session timeout & admin privilege auth."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import time
from collections import defaultdict, deque
from functools import wraps
from threading import Lock
from typing import Callable
from cryptography.fernet import Fernet, InvalidToken
from flask import abort, flash, redirect, request, session, url_for

ALLOWED_SENDER_DOMAINS: frozenset[str] = frozenset(
    {
        "hdfcbank.net",
        "hdfcbank.com",
        "icicibank.com",
        "sbi.co.in",
        "alerts.sbi.co.in",
        "onlinesbi.com",
        "axisbank.com",
        "kotak.com",
        "kotakbank.com",
        "fampay.in",
        "famapp.in",
        "yesbank.in",
        "pnb.co.in",
        "bankofbaroda.co.in",
        "canarabank.com",
        "indusind.com",
        "idfcfirstbank.com",
        "federalbank.co.in",
        "paytm.com",
        "phonepe.com",
    }
)

SESSION_IDLE_TIMEOUT_SECONDS = int(os.environ.get("SESSION_IDLE_TIMEOUT_SECONDS", "1800"))
REMEMBER_SESSION_TIMEOUT_SECONDS = 7 * 24 * 3600


def _get_fernet() -> Fernet:
    raw = os.environ.get("UPI_ENCRYPTION_KEY", "").strip()
    if not raw:
        raw = os.environ.get("SECRET_KEY", "dev-change-me-in-production")
    try:
        return Fernet(raw.encode("utf-8"))
    except (ValueError, TypeError):
        derived = base64.urlsafe_b64encode(hashlib.sha256(raw.encode("utf-8")).digest())
        return Fernet(derived)


def encrypt_secret(plaintext: str) -> str:
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8") if plaintext else ""


def decrypt_secret(ciphertext: str) -> str:
    if not ciphertext:
        return ""
    try:
        return _get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise RuntimeError("Failed to decrypt App Password. Check UPI_ENCRYPTION_KEY.") from exc


def is_allowed_sender_domain(domain: str) -> bool:
    clean = (domain or "").strip().lower().lstrip("@").rstrip(".")
    if not clean:
        return False
    return any(clean == d or clean.endswith("." + d) for d in ALLOWED_SENDER_DOMAINS)


def get_csrf_token() -> str:
    tok = session.get("_csrf_token")
    if not tok:
        tok = secrets.token_urlsafe(32)
        session["_csrf_token"] = tok
    return tok


def verify_csrf_token() -> None:
    expected = session.get("_csrf_token", "")
    supplied = (
        request.form.get("csrf_token")
        or request.headers.get("X-CSRFToken")
        or request.headers.get("X-CSRF-Token")
        or ""
    )
    if not expected or not supplied or not secrets.compare_digest(expected, supplied):
        abort(403, description="Invalid or missing CSRF token.")


def csrf_protected(view_fn: Callable) -> Callable:
    @wraps(view_fn)
    def wrapper(*args, **kwargs):
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            verify_csrf_token()
        return view_fn(*args, **kwargs)

    return wrapper


class _SlidingWindowLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def allow(self, key: str, max_requests: int, window_seconds: int) -> bool:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            dq = self._hits[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= max_requests:
                return False
            dq.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = _SlidingWindowLimiter()


def rate_limit(max_requests: int, window_seconds: int, scope: str = "upi") -> Callable:
    def decorator(view_fn: Callable) -> Callable:
        @wraps(view_fn)
        def wrapper(*args, **kwargs):
            ip = request.headers.get("X-Forwarded-For", request.remote_addr or "local").split(",")[0].strip()
            if not rate_limiter.allow(f"{scope}:{view_fn.__name__}:{ip}", max_requests, window_seconds):
                abort(429, description="Too many requests. Please try again shortly.")
            return view_fn(*args, **kwargs)

        return wrapper

    return decorator


ALLOWED_ADMIN_ROLES: frozenset[str] = frozenset({"admin", "superadmin"})


def _check_session_timeout() -> bool:
    """Return True if session is still valid; clear and return False if idle timeout exceeded."""
    last_ts = session.get("last_activity")
    now_ts = int(time.time())
    if last_ts is not None:
        max_idle = REMEMBER_SESSION_TIMEOUT_SECONDS if session.permanent else SESSION_IDLE_TIMEOUT_SECONDS
        if now_ts - int(last_ts) > max_idle:
            session.clear()
            flash("Your session expired due to inactivity. Please sign in again.", "warning")
            return False
    session["last_activity"] = now_ts
    return True


def is_admin_session() -> bool:
    return bool(
        session.get("admin_username")
        and str(session.get("admin_role", "")).strip().lower() in ALLOWED_ADMIN_ROLES
        and session.get("admin_privilege_verified", True)
    )


def admin_required(view_fn: Callable) -> Callable:
    @wraps(view_fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin_username"):
            return redirect(url_for("auth.login", next=request.path))
        if not _check_session_timeout():
            return redirect(url_for("auth.login", next=request.path))
        if str(session.get("admin_role", "")).strip().lower() not in ALLOWED_ADMIN_ROLES:
            abort(403, description="Admin privileges required.")
        if not session.get("admin_privilege_verified", True):
            return redirect(url_for("auth.admin_otp"))
        return view_fn(*args, **kwargs)

    return wrapper


def login_required(view_fn: Callable) -> Callable:
    @wraps(view_fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin_username"):
            return redirect(url_for("auth.login", next=request.path))
        if not _check_session_timeout():
            return redirect(url_for("auth.login", next=request.path))
        return view_fn(*args, **kwargs)

    return wrapper
