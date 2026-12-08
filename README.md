# AITZAZ DIALER PRO — Real Telephony Build

This repository preserves the existing AITZAZ DIALER PRO browser UI and provides a Node.js backend for Telnyx Call Control. The backend now includes a server-side authentication foundation; the visible legacy UI migration is still pending.

## Current production-readiness status

**Not yet production-live.** The visible `index.html` login, logout, account creation and account enable/disable now use the server-managed authentication endpoints. Existing CRM, campaigns, call logs, agent presence and settings still use browser `localStorage`; they are not yet shared across users or devices. The local data is not a server-side authorization boundary. Do not treat the app as a finished shared multi-user CRM.

The backend supports:
- bcrypt-hashed server-side user passwords
- opaque HttpOnly sessions with 12-hour expiry
- session revocation on logout and user disable
- CSRF protection for cookie-authenticated state changes
- Admin, Supervisor and Agent role checks
- rate-limited login
- a separate optional `APP_API_KEY` for trusted server-to-server integrations
- Telnyx Call Control, consent/DNC checks, and signed webhook verification

See [backend/AUTHENTICATION.md](backend/AUTHENTICATION.md) for provisioning, cookies, endpoints and the remaining frontend integration boundary.

No real Telnyx API key, phone number, webhook public key, or admin password is included. The SIP Connection ID in the example configuration is not itself a credential and does not authorize calls.

## Requirements

- Node.js 20 or newer
- A publicly reachable HTTPS backend URL for production
- Telnyx Call Control account, assigned phone number, and permitted outbound voice profile
- Telnyx API key and webhook signing public key, stored only in backend environment variables
- Initial `ADMIN_USERNAME` and `ADMIN_PASSWORD` environment variables (password minimum 12 characters)
- Exact frontend origin(s) configured in `ALLOWED_ORIGINS`
- Persistent disk for SQLite; migrate to managed PostgreSQL before multi-instance production

## Run locally

```bash
cd backend
cp .env.example .env
# Edit .env locally. Never send secrets in chat or commit .env.
npm install
npm run check
npm start
```

Open `http://localhost:3000/health`. Set the initial admin credentials before the first start with an empty database. The backend hashes the password and inserts the first Admin account once; later environment changes do not reset it.

## Authentication API

All paths are prefixed with `/api/v1`.

- `POST /auth/login` — rate-limited username/password login; sets HttpOnly session cookie and returns CSRF token
- `GET /auth/me` — returns current signed-in user and current CSRF token
- `POST /auth/logout` — revokes current session; requires CSRF header
- `GET /auth/users` — Admin-only list of user profiles (never returns password hashes)
- `POST /auth/users` — Admin-only creation of Supervisor or Agent accounts; passwords require at least 12 characters
- `POST /auth/users/:id/disable` — Admin-only account disable and session revocation

Cookie-authenticated browser requests must use `credentials: "include"`. For unsafe methods, send the returned CSRF token in `X-CSRF-Token`. After a page reload, call `GET /auth/me` to recover the CSRF token.

Existing operational endpoints accept either a valid user session with appropriate role or the optional server-to-server `APP_API_KEY`. Never expose `APP_API_KEY` or `TELNYX_API_KEY` to browser code.

## Existing operational API

- `GET /health` — basic health/configuration check (does not reveal secrets)
- `GET /api/v1/status` — protected Telnyx configuration status
- `POST /api/v1/leads` — create lead with `name`, E.164 `phone`, `consent_status` (`yes`, `no`, `unknown`), optional `consent_source`
- `POST /api/v1/leads/:id/dnc` — suppress a lead
- `POST /api/v1/calls/outbound` — `{ "lead_id": 123 }`; server blocks leads without recorded consent or marked DNC
- `POST /api/v1/calls/transfer` — transfer an active call to a human destination
- `GET /api/v1/calls` — recent call records
- `GET /api/v1/inbound-calls` — recent inbound call records
- `POST /webhooks/telnyx` — validates Telnyx Ed25519 signature, rejects stale timestamps, deduplicates event IDs and stores events

## Telnyx configuration

1. Confirm the configured SIP Connection ID is active in the Telnyx portal.
2. Configure `TELNYX_API_KEY` only in backend environment variables.
3. Assign a Telnyx phone number and set `TELNYX_FROM_NUMBER` in E.164 format.
4. Set `PUBLIC_BASE_URL` to the deployed HTTPS backend URL.
5. Configure the Telnyx Call Control webhook at `https://YOUR-BACKEND-DOMAIN/webhooks/telnyx` and set its public key in `TELNYX_PUBLIC_KEY`.
6. Set `AGENT_TRANSFER_NUMBER` for human transfer.
7. Inbound calls are log-only by default. Only after testing, set `INBOUND_MODE=ring_agent` to enable basic PSTN transfer to the human destination.
8. Test with a permitted destination and valid consent before any live campaign.

## Remaining work before production

- Migrate local browser CRM, campaigns, call logs, settings and agent presence to shared server-side storage; these records are still local.
- Verify frontend/API deployment origins, cookies and CORS settings in the actual hosting environment.
- Add automated authentication tests for login, logout, expiry, CSRF, disabled accounts and role denials.
- Complete browser-to-backend integration tests and Telnyx test-call/webhook verification.
- Implement browser agent WebRTC/SIP softphone and multi-agent ringing/queue if required.
- Define call-recording retention, disclosures and access controls if recording is added.
- Use managed PostgreSQL before multi-instance production.

The included scripted browser assistant is not a live telephone AI voice agent.

## Safety and compliance

Only call contacts with valid documented permission and after checking applicable DNC rules, consent scope, calling hours, caller-ID requirements and recording-disclosure laws. This app is not legal advice. AI may collect an appointment request; an authorized/licensed human must handle insurance plan advice and enrollment.

## Deployment

A sample `render.yaml` is included. Set the initial admin credentials and exact `ALLOWED_ORIGINS` in the hosting dashboard before first login. SQLite requires a persistent disk and one backend instance. Never commit `.env` or real credentials.
