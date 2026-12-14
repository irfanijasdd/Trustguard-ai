# TrustGuard AI — Professional Starter

A production-oriented Flask starter for a digital-safety screening application. It includes user registration/login, per-user scan history, report submission, CSRF protection, password hashing, basic rate limits, security headers, database persistence, and a responsive dashboard.

## Important: before opening this to the public

This is a hardened starter, **not a fully production-validated security product**. The detection logic is heuristic and must not be represented as AI-verified or as proof that a person, message, phone number, or website is fraudulent. The URL scanner never visits a submitted URL. The phone scanner checks only basic format. There is no live threat-intelligence provider, email verification, password reset, MFA, admin moderation workflow, or independent security audit yet.

Do not make high-stakes decisions from its scores. Do not upload private messages, credentials, OTPs, or sensitive personal data. Before public launch, complete the deployment checklist below and get a qualified security review.

## Run locally (Windows / VS Code)

```bash
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
```

Set a unique `SECRET_KEY` in `.env` (for example, generate one with `python -c "import secrets; print(secrets.token_urlsafe(48))"`). For local HTTP development set `COOKIE_SECURE=0`. Then run:

```bash
python app.py
```

Open http://127.0.0.1:5000 and register an account. Local development uses SQLite by default.

## Deploy

Use a managed PostgreSQL database and a hosting platform that supports Python web services (for example Render, Railway, Fly.io, or a VPS). Set these environment variables in the hosting dashboard:

- `SECRET_KEY`: a long, randomly generated secret unique to production.
- `DATABASE_URL`: PostgreSQL connection URL supplied by the host.
- `COOKIE_SECURE=1`: required when served over HTTPS.
- `RATELIMIT_STORAGE_URI`: Redis URL for shared rate-limit state when using multiple workers/instances.

The included `Procfile` runs Gunicorn. The included `Dockerfile` can be used by container-based hosts. Configure the platform to terminate HTTPS, use a custom domain, set health monitoring, and back up PostgreSQL. Do not use Flask's development server in production.

## Production launch checklist

- [ ] Set secrets through the host's secret manager; never commit `.env`.
- [ ] Use PostgreSQL, automated backups, and tested restore procedures.
- [ ] Use Redis-backed rate limiting for multi-instance deployments.
- [ ] Add email verification, secure password reset, and MFA.
- [ ] Add privacy policy, terms, retention/deletion controls, and a contact channel.
- [ ] Decide lawful basis, consent, retention, and disclosure before sending submitted URLs or text to third-party threat services.
- [ ] Integrate reputable threat-intelligence providers and show provider/source, timestamp, and coverage limitations. Do not scrape or probe arbitrary URLs from the server.
- [ ] Add phone reputation only through a lawful, reputable provider; format validity is not reputation.
- [ ] Add moderation/admin access with audit logs and abuse reporting workflow.
- [ ] Add automated tests, dependency scanning, logging/monitoring, alerting, and incident response.
- [ ] Perform a professional security and privacy review before public launch.

## Features

- Secure password hashing using Werkzeug's scrypt implementation.
- Login-required dashboard and scan/report endpoints.
- Per-account scan history and report storage.
- CSRF protection on forms and JSON scan endpoint.
- Rate limits on registration, login, and scan requests.
- Basic security response headers and secure cookie configuration.
- Input size limits and server-side validation.
- Username pattern scanner integrated into the dashboard, API, and per-user scan history.
- Clear scan history action that deletes only the signed-in user’s scan records, with confirmation and CSRF protection.

## Detection limitations

- Message scanner: small set of transparent keyword/pattern rules.
- URL scanner: parses URL text and flags a few risky patterns; does not visit the URL or query live reputation databases.
- Phone scanner: basic length/format check only; no caller reputation lookup.
- Username scanner: checks formatting and a few suspicious-looking naming patterns only; it does not verify that an account exists, identify its owner, or query platform reputation.
- Risk score: a simple sum of rule weights, **not** a calibrated probability or machine-learning confidence score.


## Admin role

Set `ADMIN_EMAILS` in the server environment (or local `.env`) to a comma-separated allowlist of trusted account email addresses, for example `ADMIN_EMAILS=you@example.com`. Register using one of those addresses, or restart the app after setting the address for an existing account. The app grants the `admin` role to allowlisted accounts. Admins can open `/admin`, view registered accounts and submitted reports, and update report status. Ordinary users receive a 403 response if they try to access admin routes. Never let users set their own role, and keep `.env` private.

The app includes a small startup schema upgrade that adds the role column to an existing `user` table. For larger production deployments, use formal database migrations (for example Alembic/Flask-Migrate) rather than relying on automatic schema changes.

## Password recovery and stronger password security

- Login includes a **Forgot password?** link. Reset links are signed, expire after 30 minutes, and are single-use.
- Reset email delivery requires SMTP settings (`MAIL_SERVER`, `MAIL_PORT`, `MAIL_USE_TLS`, `MAIL_USERNAME`, `MAIL_PASSWORD`, `MAIL_FROM`) in the environment. Without SMTP configured, the app intentionally does not expose reset tokens in the browser.
- New passwords must be 12–128 characters and include uppercase, lowercase, numeric, and special characters. Passwords are hashed using Werkzeug scrypt with stronger parameters.
- Reset requests use a generic response to reduce account-enumeration risk and are rate-limited.
