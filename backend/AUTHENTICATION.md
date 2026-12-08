# Authentication and session security

## Current implementation

The backend now supports user authentication independently of the legacy browser-only login:

- User records are stored in SQLite in the `users` table.
- Passwords are hashed with bcryptjs (12 rounds); plaintext passwords are not stored.
- Login creates a cryptographically random 256-bit opaque session token.
- Only the SHA-256 hash of the session token is stored in `auth_sessions`.
- The raw session token is sent only in an HttpOnly cookie.
- Sessions expire after 12 hours. Logout revokes the current session.
- A CSRF token is bound to the session in the database and mirrored in a readable cookie; unsafe requests must send the same value in `X-CSRF-Token`.
- Login attempts are rate-limited.
- API routes enforce Admin, Supervisor, and Agent role checks.
- The legacy `APP_API_KEY` remains available for server-to-server integrations; it is not intended for browser code.

## First administrator provisioning

Set these environment variables in the backend hosting dashboard **before the first start with an empty database**:

- `ADMIN_USERNAME`: initial administrator username.
- `ADMIN_PASSWORD`: initial administrator password (minimum 12 characters).

On first startup only, the backend hashes the password and inserts the Admin user. It does not save the plaintext value. Once the administrator exists, changing these environment variables does not reset the account. Do not put real values in GitHub, source code, screenshots, or chat.

If the SQLite database already contains user records, provisioning is skipped. Use the authenticated Admin user-creation endpoint to add accounts.

## Browser origin and cookies

Set `ALLOWED_ORIGINS` to the exact frontend origin(s), comma-separated, including scheme and port when applicable. Example format: `https://your-frontend.example`. Do not use a wildcard.

For a frontend and API on different sites, set:
- `COOKIE_SAME_SITE=None`
- `COOKIE_SECURE=true`
- HTTPS on both sites
- exact frontend origin in `ALLOWED_ORIGINS`

For same-site deployments, `COOKIE_SAME_SITE=Lax` is preferred. Production cookies must use HTTPS. Never disable secure cookies in production.

## Endpoints

All paths below are prefixed with `/api/v1`.

| Method | Path | Access | Purpose |
|---|---|---|---|
| POST | `/auth/login` | Public, rate-limited | Verify username/password; set session cookie and return CSRF token |
| GET | `/auth/me` | Signed-in user | Return current user and CSRF token |
| POST | `/auth/logout` | Signed-in user + CSRF | Revoke current session and clear cookies |
| GET | `/auth/users` | Admin | List user accounts without password hashes |
| POST | `/auth/users` | Admin + CSRF | Create Supervisor or Agent account |
| POST | `/auth/users/:id/disable` | Admin + CSRF | Disable account and revoke its sessions |

Example login request:

```http
POST /api/v1/auth/login
Content-Type: application/json

{"username":"admin","password":"your-password"}
```

The response includes `csrf_token` and a safe user profile. The browser must retain the cookie automatically (use `credentials: "include"` in fetch) and send the returned token in `X-CSRF-Token` on POST requests. After a page reload, call `GET /api/v1/auth/me` to recover the CSRF token.

Example create-user request:

```http
POST /api/v1/auth/users
Content-Type: application/json
Cookie: aitzaz_session=...
X-CSRF-Token: <csrf-token>

{"username":"agent01","display_name":"Call Agent 01","password":"use-a-unique-12-character-password","role":"Agent"}
```

## Important integration boundary

The existing `index.html` still contains its legacy localStorage-based setup/login and local user management. It has **not yet been switched over** to these backend endpoints. Until that frontend migration is completed and tested, the new server-side authentication is an available backend capability, not an end-to-end replacement of the visible login screen. Do not treat the legacy localStorage login as secure or use the app for real multi-user production access yet.

The browser must never receive `APP_API_KEY` or `TELNYX_API_KEY`. Do not place either key in HTML, JavaScript bundles, localStorage, or browser requests.

## Operational notes

- SQLite must be on the configured persistent disk and the service should run as one instance. Use managed PostgreSQL before scaling to multiple instances.
- Back up the database securely; it contains user hashes and active session hashes.
- Rotate/revoke sessions after suspected compromise by deleting rows from `auth_sessions` or disabling the affected user.
- Set `ALLOWED_ORIGINS` before enabling browser access. Requests carrying an unlisted Origin are rejected.
- The API-key path is intended only for trusted server-to-server calls. Treat `APP_API_KEY` as a secret and rotate it if exposed.
- Test login, logout, expiry, CSRF rejection, disabled accounts, role denial, and existing Telnyx webhook/call flows before deployment.
