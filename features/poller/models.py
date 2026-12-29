"""EmailCredit model storing parsed bank/FamPay credit alerts."""

from __future__ import annotations

from sqlalchemy import BigInteger, Column, DateTime, ForeignKey, Integer, Numeric, String, Text, UniqueConstraint
from extensions import Base, utcnow


class EmailCredit(Base):
    __tablename__ = "upi_email_credits"
    __table_args__ = (
        UniqueConstraint("utr", name="uq_email_credits_utr"),
        UniqueConstraint("mailbox", "message_uid", name="uq_email_credits_box_uid"),
    )

    id = Column(BigInteger().with_variant(Integer(), "sqlite"), primary_key=True, autoincrement=True)
    message_uid = Column(String(128), nullable=False)
    mailbox = Column(String(64), nullable=False)
    sender_email = Column(String(255), nullable=False)
    sender_domain = Column(String(255), nullable=False)
    subject = Column(Text, nullable=True)
    amount = Column(Numeric(10, 2), nullable=False)
    utr = Column(String(32), nullable=False)
    matched_order_id = Column(String(40), ForeignKey("upi_payment_orders.id"), nullable=True)
    received_at = Column(DateTime(timezone=True), nullable=True)
    raw_snippet = Column(Text, nullable=True)
    processed_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
