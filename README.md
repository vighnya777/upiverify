# Standalone Flask UPI Auto-Verify

Free, self-hosted UPI auto payment detection system deployed separately on Render (no payment gateway, no app installation, no VidyaSetu dependency), styled with the **Arctic Glass & Cobalt-Cyan Aurora** theme, integrated with **MailSetu** for both **HTTPS REST inbox reading** and transactional email sending, and ready for microservice integration via **X-API-Key** + **HMAC-SHA256 Payment Webhooks**.

## Email Architecture (Render-Ready)
- **Reading Bank / FamPay Credit Alerts (Primary)**: Uses **MailSetu's IMAP-to-REST API** (`GET {MAILSETU_BASE_URL}/v1/emails/inbox`) over HTTPS via `features/mail/service.py` and `features/poller/service.py`, so it works cleanly on Render where outbound IMAP port `993` is blocked. Supports `MAILSETU_BASE_URL`, `MAILSETU_API_KEY`, and `MAILSETU_SMTP_ID` from encrypted DB settings or environment variable fallbacks. Queries with `unseen_only=false` (`BODY.PEEK[]`, read-only) and deduplicates by `(mailbox, uid)` and UTR in the database.
- **Direct Gmail IMAP (Optional Fallback)**: If MailSetu API key or `smtp_id` is not configured, the poller falls back to direct `imaplib.IMAP4_SSL` scanning `INBOX` and `[Gmail]/Spam` with strict bank/FamPay sender domain whitelisting.
- **Sending Transactional Emails**: Handled by **MailSetu** (`POST /v1/emails/send`) in `platform` or `smtp` mode with Fernet-encrypted API key storage. Automatically sends payment receipt emails on `PAID`, late-review/rejection notices, and supports live admin test emails and one-click receipt resends.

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

# Optional MailSetu env fallbacks (can also be configured in /admin/settings)
export MAILSETU_BASE_URL="https://equivalent-alisa-spideyofficial777-c749c4c7.apps.mistral.run"
export MAILSETU_API_KEY="your-mailsetu-api-key"
export MAILSETU_SMTP_ID="1"

python app.py        # Web app on http://localhost:5000
python worker.py     # MailSetu REST / IMAP poller (every 10 seconds)
```

## Deploy on Render
1. Push this repository to GitHub.
2. In Render Dashboard, click **New → Blueprint** and select this repo (`render.yaml` provisions the Web Service, Background Worker, and PostgreSQL database automatically).
3. Recommended Start Command for production: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 2 --threads 4`.
4. Set `ADMIN_PASSWORD` (and optionally `MAILSETU_BASE_URL`, `MAILSETU_API_KEY`, `MAILSETU_SMTP_ID`) in Render Environment Variables.
5. Sign in at `/auth/login`, open `/admin/settings`, click **Test MailSetu Inbox** to verify HTTPS inbox reading, and enable UPI payments.

## Run Tests
```bash
pytest -v tests
```

## Push MailSetu REST Reader Update
```bash
git add features/mail/service.py
git commit -m "feat(mail): add MailSetu REST inbox reader" -m "Add GET /v1/emails/inbox HTTPS reader with env var fallbacks (MAILSETU_BASE_URL, MAILSETU_API_KEY, MAILSETU_SMTP_ID) and check_mailsetu_inbox diagnostic helper."

git add features/poller/service.py
git commit -m "feat(poller): switch poller to MailSetu REST reader" -m "Use MailSetu IMAP-to-REST API as primary email reader for Render compatibility, keeping direct Gmail IMAP as fallback, with (mailbox, uid) and UTR deduplication."

git add features/settings/routes.py templates/settings/settings.html static/css/app.css templates/review/unmatched.html
git commit -m "feat(settings): promote MailSetu reader and fix mobile overflow" -m "Promote MailSetu REST Reader card, add Test MailSetu Inbox route and button, relabel IMAP fallback test, and fix mobile header/nav overflow on 360px/320px viewports."

git add tests/testmail.py README.md
git commit -m "feat(tests): test MailSetu REST inbox reader and update docs" -m "Verify MailSetu GET /v1/emails/inbox params, sender whitelist, (mailbox, uid) deduplication, and order PAID transition; document Render HTTPS reader setup."

git push
```
