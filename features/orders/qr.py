"""Dynamic UPI URI builder and PNG QR code generator."""

from __future__ import annotations

import io
from decimal import Decimal, ROUND_HALF_UP
from urllib.parse import urlencode
import qrcode


def build_upi_uri(upi_id: str, payee_name: str, unique_amount: Decimal, order_id: str) -> str:
    amt = Decimal(str(unique_amount)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    return "upi://pay?" + urlencode(
        {
            "pa": upi_id.strip(),
            "pn": payee_name.strip(),
            "am": f"{amt:.2f}",
            "cu": "INR",
            "tn": order_id,
        }
    )


def generate_qr_png(upi_uri: str) -> bytes:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=3,
    )
    qr.add_data(upi_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0f172a", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
