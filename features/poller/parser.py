"""Bank and FamPay credit email parser (extracts amount and UTR; ignores debits/OTPs)."""

from __future__ import annotations

import re
from decimal import Decimal
from typing import Optional

CREDIT_KEYWORDS = re.compile(
    r"\b(credited|received|deposited|upi\s+credit|payment\s+received|got\s+paid|money\s+received)\b",
    re.IGNORECASE,
)
DEBIT_SUBJECT = re.compile(r"\b(debited|sent|paid\s+to|withdrawn|otp)\b", re.IGNORECASE)
DEBIT_BODY = re.compile(r"\bhas\s+been\s+debited\b|\bdebited\s+by\b|\bdebited\s+for\b", re.IGNORECASE)

AMOUNT_PATTERNS = [
    re.compile(r"(?:₹|rs\.?|inr)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)", re.IGNORECASE),
    re.compile(r"(?:amount|credited\s+(?:with|by))\s*[:\-]?\s*(?:₹|rs\.?|inr)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)", re.IGNORECASE),
]
UTR_PATTERNS = [
    re.compile(r"\b(?:utr|rrn|upi\s*ref(?:erence)?(?:\s*no\.?|\s*id)?|ref(?:erence)?\s*no\.?|txn\s*id|transaction\s*id)\s*[:\-#]?\s*([A-Za-z0-9]{10,22})\b", re.IGNORECASE),
    re.compile(r"\b([0-9]{12})\b"),
]


def parse_credit_email(subject: str, body: str) -> Optional[tuple[Decimal, str]]:
    combined = f"{subject} {body}"
    if not CREDIT_KEYWORDS.search(combined):
        return None
    if DEBIT_BODY.search(combined):
        return None
    if DEBIT_SUBJECT.search(subject) and not CREDIT_KEYWORDS.search(subject):
        return None

    amount: Optional[Decimal] = None
    for pat in AMOUNT_PATTERNS:
        m = pat.search(combined)
        if m:
            try:
                parsed = Decimal(m.group(1).replace(",", "")).quantize(Decimal("0.01"))
                if parsed > 0:
                    amount = parsed
                    break
            except Exception:
                continue

    utr: Optional[str] = None
    for pat in UTR_PATTERNS:
        m = pat.search(combined)
        if m:
            utr = m.group(1).strip().upper()
            break

    return (amount, utr) if amount is not None and utr else None
