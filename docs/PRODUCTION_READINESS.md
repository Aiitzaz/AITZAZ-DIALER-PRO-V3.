# Production readiness — AITZAZ DIALER PRO

## Current verified state

- The existing browser UI is local-first and stores workspace records in `localStorage`.
- Login passwords are currently stored as plaintext in browser storage. Do not use real customer or employee credentials with this login.
- UI roles are enforced in the browser only; they are not server-side authorization.
- The UI does not yet call the `/api/v1/*` backend endpoints.
- The backend provides an API-key-protected REST foundation and Telnyx webhook verification, but no real Telnyx credentials or assigned number are included.
- The current dial button opens the device `tel:` handler; it is not a Telnyx browser softphone.

## Required before live use

1. Implement server-side user accounts, password hashing (Argon2id or bcrypt), secure session cookies, CSRF protection, and server-side role checks. Remove plaintext password storage from the browser.
2. Migrate leads, campaigns, users, and call history from `localStorage` to the server database with per-tenant authorization and audit logs.
3. Wire the UI to the backend using authenticated API requests. Never put `APP_API_KEY` or `TELNYX_API_KEY` in browser code.
4. Add request validation, rate limits per user, authorization checks for every lead/call resource, and safe error handling.
5. Review CORS allow-list and HTTPS settings for the actual deployed frontend domain.
6. Configure Render environment variables using the owner's Telnyx account. Do not put real credentials in GitHub, source files, screenshots, or chat.
7. Confirm the Telnyx number, outbound profile, webhook URL/public key, caller ID, transfer destination, and permitted test destination.
8. Add automated tests for authentication, consent/DNC blocking, webhook signature/replay handling, call creation, transfer, and database persistence.
9. Complete legal/compliance review for consent, federal/state DNC, calling hours, caller ID, recording disclosure, and data retention before campaigns.
10. Perform end-to-end tests with explicit consent and a test number before enabling any live traffic.

## Safe operating rules

- Outbound calls must be blocked unless valid documented consent exists and the contact is not DNC.
- Inbound auto-routing remains opt-in (`INBOUND_MODE=ring_agent`) and must not be enabled until tested.
- Do not represent a call as connected, an appointment as booked, or a transfer as successful unless the provider confirms it.
- This checklist is an engineering status document, not a claim of production readiness or legal advice.
