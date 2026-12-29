"""Immutable audit log model and helper."""

from __future__ import annotations

from typing import Optional
from sqlalchemy import BigInteger, Column, DateTime, Index, Integer, JSON, String
from sqlalchemy.orm import Session

from extensions import Base, utcnow


class AuditLog(Base):
    __tablename__ = "upi_audit_logs"
    __table_args__ = (Index("ix_upi_audit_order", "order_id"),)

    id = Column(BigInteger().with_variant(Integer(), "sqlite"), primary_key=True, autoincrement=True)
    order_id = Column(String(40), nullable=True)
    actor_type = Column(String(20), nullable=False)
    actor_id = Column(String(120), nullable=True)
    action = Column(String(80), nullable=False)
    metadata_json = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


def log_audit(
    session: Session,
    action: str,
    *,
    actor_type: str = "SYSTEM",
    actor_id: Optional[str] = None,
    order_id: Optional[str] = None,
    metadata: Optional[dict] = None,
) -> None:
    session.add(
        AuditLog(
            order_id=order_id,
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            metadata_json=metadata or {},
        )
    )
