"""SQLAlchemy engine, declarative base, safe column auto-migration, and session context manager."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Iterator
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

from config import normalize_database_url

Base = declarative_base()

_engine: Engine | None = None
_SessionLocal: sessionmaker | None = None


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def init_db(database_url: str) -> Engine:
    global _engine, _SessionLocal
    url = normalize_database_url(database_url)
    kwargs: dict = {"pool_pre_ping": True, "future": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    elif url.startswith("postgresql"):
        # Neon pooler / serverless Postgres friendly settings
        kwargs["pool_recycle"] = 280
        kwargs["pool_size"] = 5
        kwargs["max_overflow"] = 10
        kwargs["connect_args"] = {"connect_timeout": 10}
    _engine = create_engine(url, **kwargs)
    _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False, future=True)
    return _engine


def _ensure_missing_columns(engine: Engine) -> None:
    """Safely add newly introduced columns to existing SQLite/PostgreSQL tables."""
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    migrations = [
        ("upi_settings", "admin_otp_enabled", "BOOLEAN NOT NULL DEFAULT FALSE"),
    ]
    with engine.begin() as conn:
        for table_name, col_name, col_def in migrations:
            if table_name not in existing_tables:
                continue
            cols = {c["name"] for c in inspector.get_columns(table_name)}
            if col_name not in cols:
                conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_def}"))


def create_tables() -> None:
    if _engine is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    # Import all feature models so metadata is complete
    import shared.audit  # noqa: F401
    import features.auth.models  # noqa: F401
    import features.settings.models  # noqa: F401
    import features.orders.models  # noqa: F401
    import features.poller.models  # noqa: F401

    Base.metadata.create_all(_engine)
    _ensure_missing_columns(_engine)


@contextmanager
def get_session() -> Iterator[Session]:
    if _SessionLocal is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    session = _SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
