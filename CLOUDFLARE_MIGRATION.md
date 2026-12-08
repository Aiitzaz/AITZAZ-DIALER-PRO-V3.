# Cloudflare D1 migration status

This is a separate migration branch. The existing Express + better-sqlite3 backend and the authentication PR are intentionally unchanged.

## Current state

- `wrangler.jsonc` binds the existing Cloudflare D1 database.
- `migrations/0001_initial_schema.sql` creates the six existing SQLite tables in D1.
- `backend/worker.js` is an initial Workers-compatible implementation of health and server-side authentication endpoints, including bcrypt password verification, HttpOnly sessions, CSRF checks, admin user management, and D1 persistence.
- The existing operational endpoints (Telnyx calls, signed webhooks, leads and call history) are NOT yet ported. The Worker deliberately returns HTTP 501 for unported routes rather than pretending they work.

## Required before deployment

1. Complete and test all operational API ports and webhook signature verification.
2. Add login rate limiting backed by D1 (the Express limiter does not carry over).
3. Add automated Worker tests for login, CSRF, roles, disabled accounts, and all operational routes.
4. Review cross-site cookie and CORS settings against the final frontend origin.
5. Apply migrations to the remote D1 database only after the schema and target have been reviewed.
6. Configure secrets in Cloudflare; never commit Telnyx credentials or admin passwords.

Do not deploy this Worker as a replacement backend until the checklist is complete.
