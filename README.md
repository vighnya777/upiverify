# Standalone Flask UPI Auto-Verify

Free, self-hosted UPI auto payment detection system deployed separately on Render (no payment gateway, no app installation, no VidyaSetu dependency), styled with the **Arctic Glass & Cobalt-Cyan Aurora** theme, integrated with **MailSetu** for transactional emails, and ready for microservice integration via **X-API-Key** + **HMAC-SHA256 Payment Webhooks**.

## Email Architecture
- **Reading Bank / FamPay Credit Alerts**: Handled by the 10-second **Gmail IMAP** poller (`worker.py` + `features/poller/`) scanning `INBOX` and `[Gmail]/Spam` with strict bank/FamPay sender domain whitelisting.
- **Sending Transactional Emails**: Handled by **MailSetu** (`features/mail/service.py`) via `POST /v1/emails/send` (supports both `platform` and `smtp` modes with Fernet-encrypted API key). Automatically sends payment receipt emails on `PAID`, late-review/rejection notices, and supports live admin test emails and one-click receipt resends.

## VidyaSetu / External App Integration (API + HMAC-SHA256 Webhook)
1. In `/admin/settings`, save your **External API Key** (`X-API-Key`), **Webhook HMAC-SHA256 Signing Secret**, and **Payment Webhook Receiver URL** (e.g. `https://vidyasetu.in/api/upi/webhook`), then enable webhooks.
2. Create an order from VidyaSetu's backend:
```bash
curl -X POST https://pay.yourdomain.com/api/orders \
  -H "Content-Type: application/json" \
  -H "X-API-Key: YOUR_API_KEY" \
  -d '{
    "reference_id": "STU-102-FEE-5",
    "payer_name": "Aarav Sharma",
    "payer_contact": "aarav@example.com",
    "amount": "500.00",
    "return_url": "https://vidyasetu.in/fees/complete"
  }'
```
3. Redirect the student to the returned `pay_url`. Once paid, the receipt page shows a **Return to Application →** button pointing to `return_url`, and `upiverify` sends an HMAC-SHA256 signed `POST` (`payment.paid`, `payment.late`, or `payment.rejected`) with headers `X-UPIVerify-Event`, `X-UPIVerify-Timestamp`, and `X-UPIVerify-Signature` (`sha256=hmac_sha256(secret, f"{timestamp}.{raw_body}")`).

## Local Run
```bash
pip install -r requirements.txt
export SECRET_KEY="change-me"
export UPI_ENCRYPTION_KEY="$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
export ADMIN_USERNAME="admin"
export ADMIN_PASSWORD="your-strong-password"

python app.py        # Web app on http://localhost:5000
python worker.py     # Gmail IMAP poller (every 10 seconds)
```

## Deploy on Render
1. Push this repository to GitHub.
2. In Render Dashboard, click **New → Blueprint** and select this repo (`render.yaml` provisions the Web Service, Background Worker, and PostgreSQL database automatically).
3. Set `ADMIN_PASSWORD` when prompted, then sign in at `/auth/login` and configure UPI, Gmail IMAP, MailSetu, and API/Webhook settings at `/admin/settings`.

## Run Tests
```bash
pytest -v tests
```

## Separate Git Commits
```bash
git add config.py extensions.py shared/ app.py requirements.txt Procfile render.yaml pytest.ini templates/base.html static/
git commit -m "feat(core): add standalone Flask app and Render config" -m "Bootstrap SQLAlchemy database, Fernet encryption, CSRF, rate limiting, sender whitelist, audit log, Arctic Glass UI stylesheet, and Render web/worker deployment files."

git add features/auth/ templates/auth/
git commit -m "feat(auth): add admin login and session protection" -m "Add hashed admin user bootstrap, username/email login, 5-attempt lockout, 7-day remember session, password visibility toggle, password change, and admin_required guard."

git add features/mail/
git commit -m "feat(mail): add MailSetu transactional email sender" -m "Integrate MailSetu POST /v1/emails/send in platform and SMTP modes with encrypted API key storage for automatic payment receipts, late-review alerts, rejection notices, and admin test emails."

git add features/webhook/
git commit -m "feat(webhook): add X-API-Key order API and HMAC-SHA256 webhooks" -m "Expose X-API-Key protected POST /api/orders and GET /api/orders/<id> endpoints with return_url support, and dispatch HMAC-SHA256 signed webhooks on payment.paid, payment.late, and payment.rejected events."

git add features/settings/ templates/settings/
git commit -m "feat(settings): add encrypted UPI, IMAP, MailSetu, and webhook settings" -m "Store UPI ID, payee name, Gmail IMAP credentials, MailSetu config, External API Key, and HMAC webhook secret encrypted at rest, with IMAP, MailSetu, and Webhook self-test forms."

git add features/orders/ templates/orders/
git commit -m "feat(orders): add unique paise orders, dynamic UPI QR, and return_url" -m "Create pending payment orders with unique paise offset, 15 minute expiry, mobile QR code, upi://pay link, status polling, optional UTR entry, printable receipt with return_url redirect button, and automatic MailSetu/webhook triggers."

git add features/poller/ worker.py
git commit -m "feat(poller): add 10 second Gmail IMAP credit detector" -m "Poll Gmail INBOX and Spam every 10 seconds for whitelisted bank/FamPay credit emails, extract amount and UTR, match exact unique amounts, block duplicate UTRs, and flag late payments."

git add features/review/ templates/review/
git commit -m "feat(review): add admin payments review, resend actions, and CSV export" -m "Add Pending, Paid, Late, and Failed tabs with search, KPIs, Auto-Match Rate progress meter, unmatched credit manual linking, audit log detail view, manual approve/reject, MailSetu & Webhook resend buttons, and CSV export."

git add tests/ README.md
git commit -m "feat(tests): add automated unit, MailSetu, and webhook test suite" -m "Verify admin auth, encrypted settings, MailSetu platform/SMTP sending, X-API-Key API orders, return_url, HMAC-SHA256 webhook verification, unique paise allocation, duplicate UTR blocking, and late payment admin review."

git push
```
