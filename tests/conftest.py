"""Shared pytest fixture for standalone UPI Auto-Verify app."""

from __future__ import annotations

import sys
from pathlib import Path
import pytest
from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app
from extensions import get_session
from features.settings.service import update_settings
from shared.security import rate_limiter


@pytest.fixture()
def test_app(monkeypatch, tmp_path):
    rate_limiter.reset()
    monkeypatch.setenv("UPI_ENCRYPTION_KEY", Fernet.generate_key().decode("utf-8"))
    monkeypatch.setenv("ADMIN_USERNAME", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", "strongpass123")
    db_url = f"sqlite:///{tmp_path / 'standalone.db'}"

    app = create_app(database_url=db_url)
    app.config["TESTING"] = True

    with get_session() as db:
        update_settings(
            db,
            upi_id="merchant@okaxis",
            payee_name="Demo Merchant",
            imap_email="alerts@gmail.com",
            imap_app_password_plain="abcd efgh ijkl mnop",
            is_enabled=True,
            admin_username="admin",
        )
    return app
