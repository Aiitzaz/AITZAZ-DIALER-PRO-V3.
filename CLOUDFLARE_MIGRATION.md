# Cloudflare D1 migration status

This is a separate migration branch. The existing Express + better-sqlite3 backend and the authentication PR are intentionally unchanged.

## Current state

- `wrangler.jsonc` binds the existing Cloudflare D1 database.
- `migrations/0001_initial_schema.sql` creates the six existing SQLite tables in D1.
- `backend/worker.js` now ports health/status, authentication and admin user management, leads/DNC, outbound calls, transfers, inbound-call history, call history, and signed/idempotent Telnyx webhooks to D1. It also preserves the optional bearer service API key.
- The existing operational endpoints (Telnyx calls, signed webhooks, leads and call history) are NOT yet ported. The Worker deliberately returns HTTP 501 for unported routes rather than pretending they work.

## Required before deployment

1. Validate the Worker bundle with Wrangler dry-run and add automated runtime tests for login, CSRF, roles, DNC, call requests, and webhook signature verification.
2. Verify bcryptjs compatibility in the Cloudflare Workers runtime.
3. Review cross-site cookie and CORS settings against the final frontend origin.
4. Apply migrations to the remote D1 database only after the schema and target have been reviewed and the user explicitly approves.
5. Configure secrets in Cloudflare; never commit Telnyx credentials or admin passwords.
6. Run a controlled staging test before any production cutover.

Do not deploy this Worker as a replacement backend until the checklist is complete.
