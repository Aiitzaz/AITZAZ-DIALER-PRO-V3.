# AITZAZ DIALER PRO — Real Telephony Build

This package preserves the existing AITZAZ DIALER PRO v1.1 browser UI and adds a secure Node.js backend foundation for Telnyx Call Control.

## Important status — not yet production-live

The supplied HTML is the existing **local-first** UI. Its existing users, CRM and call logs still use browser `localStorage`; they are not yet converted into secure shared server-side accounts/database. The backend provides secure API-key protected endpoints for lead registration, outbound calls, DNC suppression, transfer, call status and signed Telnyx webhooks. The existing UI has not yet been wired to these endpoints. Do not use this as a finished production dialer until the remaining integration and tests below are completed.

No Telnyx API key, phone number, webhook public key, or paid AI key is included. The previously reported Telnyx SIP Connection ID is prefilled in `.env.example`; it does not itself provide a phone number or authorize calls.

## Requirements

- Node.js 20 or newer
- A publicly reachable HTTPS backend URL
- A Telnyx account with Call Control enabled, an assigned phone number, and an outbound voice profile that permits the destination
- Telnyx API key and the webhook signing public key from the Telnyx portal
- A long random `APP_API_KEY`
- A secure deployment environment with persistent disk for SQLite (or migrate to managed PostgreSQL before multi-instance production)

## Run locally

```bash
cd backend
cp .env.example .env
# Edit .env locally. Never send secrets in chat or commit .env.
npm install
npm run check
npm start
```

Open `http://localhost:3000/health`. Health may show missing configuration until the real Telnyx values and public HTTPS URL are configured.

## API

All `/api/v1/*` endpoints require `Authorization: Bearer <APP_API_KEY>`.

- `GET /health` — basic health/configuration check (does not reveal secrets)
- `GET /api/v1/status` — protected Telnyx configuration status
- `POST /api/v1/leads` — create lead with `name`, E.164 `phone`, `consent_status` (`yes`, `no`, `unknown`), optional `consent_source`
- `POST /api/v1/leads/:id/dnc` — permanently suppress a lead
- `POST /api/v1/calls/outbound` — `{ "lead_id": 123 }`; server blocks leads without recorded consent or marked DNC
- `POST /api/v1/calls/transfer` — `{ "call_control_id": "...", "to": "+1..." }`; transfer to human destination
- `GET /api/v1/calls` — recent outbound call records
- `GET /api/v1/inbound-calls` — recent inbound call records
- `POST /webhooks/telnyx` — validates Telnyx Ed25519 signature, rejects stale timestamps, deduplicates event IDs, and stores events

## Telnyx configuration

1. In the Telnyx portal, confirm the existing SIP Connection ID `3109497041445717938` is active.
2. Obtain a Telnyx API key and configure it only in the backend environment.
3. Assign a Telnyx phone number and set `TELNYX_FROM_NUMBER` in E.164 format.
4. Set `PUBLIC_BASE_URL` to the deployed HTTPS backend URL.
5. Configure the Telnyx Call Control application/webhook to send events to `https://YOUR-BACKEND-DOMAIN/webhooks/telnyx` and copy the corresponding webhook public key to `TELNYX_PUBLIC_KEY`.
6. Set a human transfer number in `AGENT_TRANSFER_NUMBER`.
7. Inbound calls are log-only by default. Only after confirming your webhook and transfer destination, set `INBOUND_MODE=ring_agent` to answer and transfer inbound calls to that human number. This is a basic PSTN handoff, not an agent browser softphone.
8. Use a permitted test destination and test only with consent. Verify the call events arrive and transfer works before any live campaign.

## Not implemented yet

- Migrating local browser users/CRM to secure server-side authentication and shared database.
- Wiring the current HTML buttons/login/agent workspace to the backend API.
- Browser agent WebRTC/SIP softphone and multi-agent ringing/queue. The optional inbound `ring_agent` mode is a simple server-side PSTN transfer only.
- Live conversational AI audio. The included local scripted AI assistant is not an LLM or telephone voice agent. A real-time AI voice service or self-hosted speech/LLM stack must be selected and configured; hosted AI may incur usage charges.
- Call recording storage, retention controls, disclosures and access controls.
- Automated end-to-end tests against a real Telnyx number.

## Safety and compliance

Only call contacts with valid documented permission and after checking applicable federal/state DNC rules, consent scope, calling hours, caller-ID requirements and recording disclosure laws. This app is not legal advice. Do not use AI to recommend, sell, determine eligibility for, or enroll customers in ACA/Medicare plans. AI may collect an appointment request; an authorized/licensed human handles plan advice and enrollment.

## Deployment

A sample `render.yaml` is included. SQLite requires a persistent disk and one backend instance. For a production multi-agent call center, use managed PostgreSQL and a proper role-based authentication/session implementation before adding more instances.
