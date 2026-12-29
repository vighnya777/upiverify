"""FamPay & Bank credit email parser with HTML stripping and diagnostic skip reasons."""

from __future__ import annotations

import html
import re
from decimal import Decimal
from typing import Optional

CREDIT_KEYWORDS = re.compile(
    r"\b("
    r"credited|received|deposited|upi\s+credit|payment\s+received|"
    r"got\s+paid|money\s+received|paid\s+you|sent\s+you|received\s+from|"
    r"added\s+to\s+your\s+(?:fam|wallet|account|a/c)"
    r")\b",
    re.IGNORECASE,
)
DEBIT_SUBJECT = re.compile(r"\b(debited|withdrawn|otp|verification\s+code|you\s+sent|paid\s+to)\b", re.IGNORECASE)
DEBIT_BODY = re.compile(
    r"\bhas\s+been\s+debited\b|\bdebited\s+by\b|\bdebited\s+for\b|\byou\s+have\s+sent\b|\byou\s+paid\b",
    re.IGNORECASE,
)

AMOUNT_PATTERNS = [
    re.compile(r"(?:₹|rs\.?|inr)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)", re.IGNORECASE),
    re.compile(
        r"(?:amount|credited\s+(?:with|by)|received|paid\s+you|sent\s+you)\s*[:\-]?\s*(?:₹|rs\.?|inr)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)",
        re.IGNORECASE,
    ),
]
UTR_PATTERNS = [
    re.compile(
        r"\b(?:utr|rrn|upi\s*ref(?:erence)?(?:\s*no\.?|\s*id)?|ref(?:erence)?\s*(?:no\.?|id|number)?|"
        r"txn\s*id|transaction\s*id|order\s*id)\s*[:\-#]?\s*([A-Za-z0-9]{10,22})\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b([0-9]{12})\b"),
]


def _clean_text(raw: str) -> str:
    if not raw:
        return ""
    text = html.unescape(raw)
    if "<" in text and ">" in text:
        text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", text, flags=re.IGNORECASE | re.DOTALL)
        text = re.sub(r"<[^>]+>", " ", text)
    return " ".join(text.split())


def diagnose_credit_email(subject: str, body: str) -> dict:
    """Parse a credit email and return structured diagnostics with exact skip reason."""
    clean_subj = _clean_text(subject)
    clean_body = _clean_text(body)
    combined = f"{clean_subj} {clean_body}".strip()

    if not combined:
        return {"parsed": False, "amount": None, "utr": None, "reason": "EMPTY_BODY"}

    if not CREDIT_KEYWORDS.search(combined):
        return {"parsed": False, "amount": None, "utr": None, "reason": "NO_CREDIT_KEYWORD"}

    if DEBIT_BODY.search(combined):
        return {"parsed": False, "amount": None, "utr": None, "reason": "DEBIT_FILTER"}

    if DEBIT_SUBJECT.search(clean_subj) and not CREDIT_KEYWORDS.search(clean_subj):
        return {"parsed": False, "amount": None, "utr": None, "reason": "DEBIT_OR_OTP"}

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

    if amount is None:
        return {"parsed": False, "amount": None, "utr": None, "reason": "NO_AMOUNT"}

    utr: Optional[str] = None
    for pat in UTR_PATTERNS:
        m = pat.search(combined)
        if m:
            utr = m.group(1).strip().upper()
            break

    if not utr:
        return {"parsed": False, "amount": amount, "utr": None, "reason": "NO_UTR"}

    return {"parsed": True, "amount": amount, "utr": utr, "reason": "OK"}


def parse_credit_email(subject: str, body: str) -> Optional[tuple[Decimal, str]]:
    diag = diagnose_credit_email(subject, body)
    if diag["parsed"]:
        return (diag["amount"], diag["utr"])
    return None
