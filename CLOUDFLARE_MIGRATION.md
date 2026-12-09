# Cloudflare D1 migration status

This is a migration branch for the existing AITZAZ DIALER PRO project. It does not replace or delete the legacy Express + better-sqlite3 backend. Keep this pull request in Draft until the verification checklist below is complete.

## What is implemented in this branch

- `wrangler.jsonc` defines the Cloudflare Worker entry point, static asset binding, and D1 database binding.
- `migrations/0001_initial_schema.sql` creates the D1 tables for leads, calls, Telnyx webhook events, inbound calls, users, authentication sessions, and login throttling. `migrations/0002_crm_lead_fields.sql` adds the CRM metadata columns needed by the existing Leads UI.
- `backend/worker.js` contains Worker routes for health, login/logout/session recovery, Admin user management, lead creation and DNC marking, outbound call initiation, transfers, inbound-call history, call history, and signed/idempotent Telnyx webhook handling.
- The Worker serves the root `index.html` through the Cloudflare Assets binding when a non-API GET/HEAD route is not handled by the Worker.
- The legacy Express backend in `backend/server.js` remains in the repository and is not converted to the Workers runtime by this branch.

## Important integration limits — not production-ready yet

- The Leads UI now reads and writes leads through authenticated D1 endpoints and attempts a one-time migration of valid E.164 local leads into D1 at login. The local browser cache remains for display/offline fallback. Campaigns, call logs, agent presence, and settings still remain in `localStorage`.
- The current Dialer UI uses the browser/device `tel:` handler. It is not wired to the Worker outbound-call endpoint and must not be represented as a working Telnyx dialer.
- The AI Voice Desk is a guided browser-side workflow, not a connected LLM or telephone voice agent.
- The UI's agent/account management uses the server authentication endpoints, but presence and CRM permissions/data are not fully server-managed.
- A successful Wrangler build or deployment does not prove that login, cookies, D1 operations, Telnyx calling, or webhooks work end-to-end in the deployed environment.
- The Worker requires a working D1 binding. Admin provisioning requires `ADMIN_USERNAME` and `ADMIN_PASSWORD` Worker secrets. Telnyx operations require the appropriate Telnyx and public webhook configuration secrets. Never commit or share these values in source code, GitHub comments, screenshots, or chat.

## Required before production use

1. Run automated Worker runtime tests for login, session recovery, logout, CSRF rejection, role checks, DNC enforcement, outbound-call request validation, and Telnyx webhook signature verification.
2. Verify `bcryptjs` and Ed25519 signature verification in the deployed Cloudflare Workers runtime.
3. Confirm the exact frontend origin, CORS allow-list, HTTPS, and cookie SameSite/Secure settings.
4. Review the D1 target and migration SQL. Apply remote migrations only after explicit user approval; do not run remote migrations automatically.
5. Provision Admin and Telnyx credentials only as Cloudflare Worker secrets. Never put secret values in the browser or repository.
6. Apply migration `0002_crm_lead_fields.sql` to the intended D1 database, then verify lead list/create/update/delete using the deployed Worker. Campaigns, call logs, agent presence, and settings still need D1 endpoints before full CRM migration can be claimed.
7. Wire the Dialer UI to the Worker Telnyx call endpoints and test with a controlled, authorized test number before claiming live calling.
8. Test webhook delivery, replay handling, inbound routing, and failure behavior in a staging setup.
9. Run a backup/restore test and confirm the rollback path.
10. Complete an end-to-end staging test before any production cutover.

## Deployment rule

Do not merge this pull request or replace the existing production backend solely because the Worker deploys or `/health` responds. Keep the existing project and backend intact until the above gaps are resolved and the user explicitly approves the production cutover.
