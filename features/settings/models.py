"""Singleton UPI + MailSetu + Integration API/Webhook + Admin OTP settings model with encrypted secrets."""

from __future__ import annotations

from sqlalchemy import Boolean, CheckConstraint, Column, DateTime, Integer, String, Text
from extensions import Base, utcnow

DEFAULT_MAILSETU_URL = "https://equivalent-alisa-spideyofficial777-c749c4c7.apps.mistral.run"


class UpiSetting(Base):
    __tablename__ = "upi_settings"
    __table_args__ = (CheckConstraint("id = 1", name="chk_upi_settings_singleton"),)

    id = Column(Integer, primary_key=True, default=1)
    upi_id = Column(String(120), nullable=False, default="")
    payee_name = Column(String(120), nullable=False, default="")
    imap_email = Column(String(255), nullable=False, default="")
    imap_app_password_enc = Column(Text, nullable=False, default="")
    is_enabled = Column(Boolean, nullable=False, default=False)

    # Admin privilege security (VidyaSetu-style Email OTP verification)
    admin_otp_enabled = Column(Boolean, nullable=False, default=False)

    # MailSetu outbound transactional email settings (API key Fernet-encrypted)
    mailsetu_enabled = Column(Boolean, nullable=False, default=False)
    mailsetu_base_url = Column(String(255), nullable=False, default=DEFAULT_MAILSETU_URL)
    mailsetu_api_key_enc = Column(Text, nullable=False, default="")
    mailsetu_send_mode = Column(String(20), nullable=False, default="platform")
    mailsetu_smtp_id = Column(Integer, nullable=True)
    mailsetu_from_email = Column(String(255), nullable=False, default="")
    mailsetu_webhook_url = Column(String(255), nullable=False, default="")
    admin_notify_email = Column(String(255), nullable=False, default="")

    # External Integration API & HMAC-SHA256 Payment Webhook (e.g. VidyaSetu)
    api_key_enc = Column(Text, nullable=False, default="")
    webhook_enabled = Column(Boolean, nullable=False, default=False)
    webhook_url = Column(String(500), nullable=False, default="")
    webhook_secret_enc = Column(Text, nullable=False, default="")

    updated_by = Column(String(120), nullable=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    @property
    def has_app_password(self) -> bool:
        return bool(self.imap_app_password_enc)

    @property
    def has_mailsetu_key(self) -> bool:
        return bool(self.mailsetu_api_key_enc)

    @property
    def has_api_key(self) -> bool:
        return bool(self.api_key_enc)

    @property
    def has_webhook_secret(self) -> bool:
        return bool(self.webhook_secret_enc)
