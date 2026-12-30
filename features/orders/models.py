"""PaymentOrder SQLAlchemy model with unique UTR constraint, ownership tracking, and optional return_url."""

from __future__ import annotations

from decimal import Decimal
from sqlalchemy import CheckConstraint, Column, DateTime, Index, Numeric, String, Text, text
from extensions import Base, utcnow


def _iso_utc(dt) -> str:
    if not dt:
        return ""
    s = dt.isoformat()
    return s if dt.tzinfo else f"{s}Z"


class PaymentOrder(Base):
    __tablename__ = "upi_payment_orders"
    __table_args__ = (
        CheckConstraint("base_amount > 0", name="chk_orders_base_pos"),
        CheckConstraint("unique_amount > 0", name="chk_orders_unique_pos"),
        CheckConstraint(
            "status IN ('PENDING', 'PAID', 'LATE_PAID', 'EXPIRED', 'FAILED', 'REJECTED')",
            name="chk_orders_status",
        ),
        Index("ix_orders_status_amount", "status", "unique_amount"),
        Index("ix_orders_base_expires", "base_amount", "status", "expires_at"),
        Index(
            "uq_orders_utr",
            "utr",
            unique=True,
            postgresql_where=text("utr IS NOT NULL"),
            sqlite_where=text("utr IS NOT NULL"),
        ),
    )

    id = Column(String(40), primary_key=True)
    reference_id = Column(String(64), nullable=False)
    payer_name = Column(String(160), nullable=False)
    payer_contact = Column(String(160), nullable=True)
    created_by_user = Column(String(120), nullable=True, index=True)
    base_amount = Column(Numeric(10, 2), nullable=False)
    unique_amount = Column(Numeric(10, 2), nullable=False)
    status = Column(String(20), nullable=False, default="PENDING")
    utr = Column(String(32), nullable=True)
    upi_uri = Column(Text, nullable=False)
    return_url = Column(String(500), nullable=True)
    receipt_number = Column(String(64), nullable=True)
    failure_reason = Column(Text, nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    paid_at = Column(DateTime(timezone=True), nullable=True)
    reviewed_by = Column(String(120), nullable=True)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "reference_id": self.reference_id,
            "payer_name": self.payer_name,
            "payer_contact": self.payer_contact or "",
            "created_by_user": self.created_by_user or "",
            "base_amount": f"{Decimal(str(self.base_amount)):.2f}",
            "unique_amount": f"{Decimal(str(self.unique_amount)):.2f}",
            "status": self.status,
            "utr": self.utr or "",
            "upi_uri": self.upi_uri,
            "return_url": self.return_url or "",
            "receipt_number": self.receipt_number or "",
            "failure_reason": self.failure_reason or "",
            "expires_at": _iso_utc(self.expires_at),
            "paid_at": _iso_utc(self.paid_at),
            "reviewed_by": self.reviewed_by or "",
            "reviewed_at": _iso_utc(self.reviewed_at),
            "created_at": _iso_utc(self.created_at),
        }
