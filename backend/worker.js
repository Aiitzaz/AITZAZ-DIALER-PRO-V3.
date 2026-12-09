import bcrypt from "bcryptjs";

const SESSION_COOKIE = "aitzaz_session";
const CSRF_COOKIE = "aitzaz_csrf";
const SESSION_TTL = 12 * 60 * 60;
const encoder = new TextEncoder();

const json = (data, status = 200, headers = {}) => {
  const responseHeaders = new Headers({ "content-type": "application/json; charset=utf-8" });
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === "set-cookie" && Array.isArray(value)) {
      for (const cookie of value) responseHeaders.append("set-cookie", cookie);
    } else {
      responseHeaders.set(key, value);
    }
  }
  return new Response(JSON.stringify(data), { status, headers: responseHeaders });
};

const sha256 = async (value) => {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
};
const randomToken = () => {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
};
const safeEqual = (a, b) => {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
};
const cookies = (request) => Object.fromEntries((request.headers.get("cookie") || "").split(";").map((part) => {
  const i = part.indexOf("=");
  return i < 0 ? ["", ""] : [part.slice(0, i).trim(), decodeURIComponent(part.slice(i + 1).trim())];
}));
const cookieHeaders = (token, csrf, env, clear = false) => {
  const secure = env.COOKIE_SECURE === "false" ? "" : "; Secure";
  const sameSite = ["None", "Strict", "Lax"].includes(env.COOKIE_SAME_SITE) ? env.COOKIE_SAME_SITE : "Lax";
  const age = clear ? 0 : SESSION_TTL;
  return [
    `${SESSION_COOKIE}=${clear ? "" : encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=${sameSite}; Max-Age=${age}${secure}`,
    `${CSRF_COOKIE}=${clear ? "" : encodeURIComponent(csrf)}; Path=/; SameSite=${sameSite}; Max-Age=${age}${secure}`
  ];
};
const allowedOrigin = (request, env) => {
  const origin = request.headers.get("origin");
  if (!origin) return true;
  return (env.ALLOWED_ORIGINS || "").split(",").map((x) => x.trim()).filter(Boolean).includes(origin);
};
const withCors = (response, request, env) => {
  const origin = request.headers.get("origin");
  if (!origin || !allowedOrigin(request, env)) return response;
  const headers = new Headers(response.headers);
  headers.set("access-control-allow-origin", origin);
  headers.set("access-control-allow-credentials", "true");
  headers.set("access-control-allow-methods", "GET,POST,PUT,DELETE,OPTIONS");
  headers.set("access-control-allow-headers", "Content-Type,X-CSRF-Token,Authorization");
  headers.append("vary", "Origin");
  return new Response(response.body, { status: response.status, headers });
};
const getUser = (row) => ({ id: row.id, username: row.username, display_name: row.display_name, role: row.role });

async function authenticate(request, env, requireCsrf = false) {
  const bearer = (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
  if (env.APP_API_KEY && safeEqual(bearer, env.APP_API_KEY)) {
    return { user: { id: null, username: "service-account", display_name: "Service account", role: "Service" }, sessionId: null, service: true };
  }
  const token = cookies(request)[SESSION_COOKIE];
  if (!token) return { error: json({ error: "Authentication required" }, 401) };
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare(`SELECT s.id AS session_id,s.csrf_hash,s.expires_at,u.id,u.username,u.display_name,u.role,u.active
    FROM auth_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?`).bind(await sha256(token)).first();
  if (!row || !row.active || row.expires_at <= now) return { error: json({ error: "Session expired or invalid" }, 401) };
  if (requireCsrf && !authServiceBypass(request, env)) {
    const supplied = request.headers.get("x-csrf-token") || "";
    const csrfCookie = cookies(request)[CSRF_COOKIE] || "";
    if (!safeEqual(supplied, csrfCookie) || !safeEqual(await sha256(supplied), row.csrf_hash)) {
      return { error: json({ error: "Invalid CSRF token" }, 403) };
    }
  }
  await env.DB.prepare("UPDATE auth_sessions SET last_seen_at=? WHERE id=?").bind(now, row.session_id).run();
  return { user: getUser(row), sessionId: row.session_id };
}
const requireAdmin = (auth) => auth.user.role === "Admin";
const authServiceBypass = (request, env) => { const bearer = (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, ""); return Boolean(env.APP_API_KEY && safeEqual(bearer, env.APP_API_KEY)); };

async function ensureInitialAdmin(env) {
  const existing = await env.DB.prepare("SELECT COUNT(*) AS total FROM users").first();
  if (existing?.total > 0) return true;
  const username = (env.ADMIN_USERNAME || "").trim();
  const password = env.ADMIN_PASSWORD || "";
  if (!username || password.length < 12) return false;
  const hash = await bcrypt.hash(password, 12);
  try {
    await env.DB.prepare("INSERT INTO users(username,display_name,password_hash,role) VALUES(?,?,?,'Admin')")
      .bind(username, username, hash).run();
  } catch (error) {
    if (!String(error).includes("UNIQUE")) throw error;
  }
  const check = await env.DB.prepare("SELECT COUNT(*) AS total FROM users").first();
  return check?.total > 0;
}

async function checkLoginLimit(request, env) {
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const windowStart = Math.floor(Date.now() / 900000) * 900000;
  const result = await env.DB.prepare(`INSERT INTO login_attempts(ip,window_start,attempts)
    VALUES(?,?,1)
    ON CONFLICT(ip,window_start) DO UPDATE SET attempts=attempts+1
    RETURNING attempts`).bind(ip, windowStart).first();
  return (result?.attempts || 0) <= 10;
}


const jsonError = (message, status = 400, extra = {}) => json({ error: message, ...extra }, status);
const phonePattern = /^\+[1-9]\d{7,14}$/;
const hasRole = (auth, roles) => roles.includes(auth.user.role);
const telnyxConfigured = (env) => {
  const required = ["TELNYX_API_KEY", "TELNYX_CONNECTION_ID", "TELNYX_FROM_NUMBER", "PUBLIC_BASE_URL", "TELNYX_PUBLIC_KEY"];
  return required.filter((key) => !env[key] || /REPLACE|YOUR-/.test(env[key]));
};
async function telnyxRequest(env, pathname, body) {
  const response = await fetch(`https://api.telnyx.com/v2${pathname}`, {
    method: "POST",
    headers: { Authorization: `Bearer ${env.TELNYX_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data?.errors?.[0]?.detail || `Telnyx API returned ${response.status}`);
    error.status = response.status;
    throw error;
  }
  return data.data || data;
}
async function verifyTelnyx(request, env, rawBody) {
  try {
    const signature = request.headers.get("telnyx-signature-ed25519");
    const timestamp = request.headers.get("telnyx-timestamp");
    if (!signature || !timestamp || !env.TELNYX_PUBLIC_KEY) return false;
    const ts = Number(timestamp);
    if (!Number.isFinite(ts) || Math.abs(Date.now() / 1000 - ts) > 300) return false;
    const keyBytes = Uint8Array.from(atob(env.TELNYX_PUBLIC_KEY), (ch) => ch.charCodeAt(0));
    if (keyBytes.length !== 32) return false;
    const key = await crypto.subtle.importKey("raw", keyBytes, { name: "Ed25519" }, false, ["verify"]);
    const sig = Uint8Array.from(atob(signature), (ch) => ch.charCodeAt(0));
    const prefix = encoder.encode(`${timestamp}|`);
    const message = new Uint8Array(prefix.length + rawBody.length);
    message.set(prefix);
    message.set(rawBody, prefix.length);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sig, message);
  } catch (error) {
    console.warn("Telnyx signature verification failed:", error?.message || error);
    return false;
  }
}
async function handleOperational(request, env, url, path) {
  const method = request.method;
  const roles = ["Admin", "Supervisor", "Agent"];
  if (path === "/api/v1/status" && method === "GET") {
    const auth = await authenticate(request, env);
    if (auth.error) return auth.error;
    if (!hasRole(auth, ["Admin", "Supervisor", "Service"])) return jsonError("Insufficient permissions", 403);
    const missing = telnyxConfigured(env);
    return json({ ok: true, telnyx_configured: missing.length === 0, missing_configuration: missing,
      connection_id: env.TELNYX_CONNECTION_ID || null, from_number: env.TELNYX_FROM_NUMBER || null,
      transfer_number_configured: Boolean(env.AGENT_TRANSFER_NUMBER) });
  }
  if (path === "/api/v1/leads" && method === "GET") {
    const auth = await authenticate(request, env);
    if (auth.error) return auth.error;
    if (!hasRole(auth, [...roles, "Service"])) return jsonError("Insufficient permissions", 403);
    const { results } = await env.DB.prepare("SELECT * FROM leads ORDER BY id DESC LIMIT 1000").all();
    return json({ leads: results.map((lead) => ({
      id: lead.id, name: lead.name, phone: lead.phone, email: lead.email || "",
      zip: lead.zip || "", campaign: lead.campaign || "", owner: lead.owner || "",
      status: lead.status || "New", consent: lead.consent_label || (lead.consent_status === "yes" ? "Yes" : lead.consent_status === "no" ? "No" : "Not verified"),
      dnc: Boolean(lead.dnc), notes: lead.notes || "", created: lead.created_at
    })) });
  }
  if (path === "/api/v1/leads" && method === "POST") {
    const auth = await authenticate(request, env, true);
    if (auth.error) return auth.error;
    if (!hasRole(auth, [...roles, "Service"])) return jsonError("Insufficient permissions", 403);
    const body = await request.json().catch(() => null);
    if (!body || typeof body.name !== "string" || !body.name.trim() || body.name.length > 120 ||
        typeof body.phone !== "string" || !phonePattern.test(body.phone) ||
        !["yes", "no", "unknown"].includes(body.consent_status || "unknown")) {
      return jsonError("Invalid lead details", 400);
    }
    const result = await env.DB.prepare(`INSERT INTO leads(name,phone,email,zip,campaign,owner,status,consent_status,consent_label,consent_source,consent_at,dnc,notes)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(
      body.name.trim(), body.phone, body.email || null, body.zip || null, body.campaign || null,
      body.owner || null, body.status || "New", body.consent_status || "unknown",
      body.consent || "Not verified", body.consent_source || null,
      (body.consent_status || "unknown") === "yes" ? new Date().toISOString() : null,
      body.dnc ? 1 : 0, body.notes || null
    ).run();
    return json({ id: result.meta.last_row_id }, 201);
  }
  const leadRoute = path.match(/^\/api\/v1\/leads\/(\d+)$/);
  if (leadRoute && ["PUT", "DELETE"].includes(method)) {
    const auth = await authenticate(request, env, true);
    if (auth.error) return auth.error;
    if (!hasRole(auth, [...roles, "Service"])) return jsonError("Insufficient permissions", 403);
    const id = Number(leadRoute[1]);
    if (method === "DELETE") {
      const result = await env.DB.prepare("DELETE FROM leads WHERE id=?").bind(id).run();
      return result.meta.changes ? json({ ok: true }) : jsonError("Lead not found", 404);
    }
    const body = await request.json().catch(() => null);
    if (!body || typeof body.name !== "string" || !body.name.trim() || typeof body.phone !== "string" || !phonePattern.test(body.phone)) {
      return jsonError("Invalid lead details", 400);
    }
    const result = await env.DB.prepare(`UPDATE leads SET name=?,phone=?,email=?,zip=?,campaign=?,owner=?,status=?,consent_status=?,consent_label=?,dnc=?,notes=? WHERE id=?`)
      .bind(body.name.trim(), body.phone, body.email || null, body.zip || null, body.campaign || null,
        body.owner || null, body.status || "New", body.consent_status || "unknown",
        body.consent || "Not verified", body.dnc ? 1 : 0, body.notes || null, id).run();
    return result.meta.changes ? json({ ok: true }) : jsonError("Lead not found", 404);
  }
  const dnc = path.match(/^\/api\/v1\/leads\/(\d+)\/dnc$/);
  if (dnc && method === "POST") {
    const auth = await authenticate(request, env, true);
    if (auth.error) return auth.error;
    if (!hasRole(auth, [...roles, "Service"])) return jsonError("Insufficient permissions", 403);
    const result = await env.DB.prepare("UPDATE leads SET dnc=1,consent_status='no' WHERE id=?").bind(Number(dnc[1])).run();
    if (!result.meta.changes) return jsonError("Lead not found", 404);
    return json({ ok: true, dnc: true });
  }
  if (path === "/api/v1/calls/outbound" && method === "POST") {
    const auth = await authenticate(request, env, true);
    if (auth.error) return auth.error;
    if (!hasRole(auth, [...roles, "Service"])) return jsonError("Insufficient permissions", 403);
    const missing = telnyxConfigured(env);
    if (missing.length) return jsonError("Telnyx is not fully configured", 503, { missing_configuration: missing });
    const body = await request.json().catch(() => null);
    if (!body || !Number.isSafeInteger(body.lead_id) || body.lead_id <= 0) return jsonError("lead_id is required", 400);
    const lead = await env.DB.prepare("SELECT * FROM leads WHERE id=?").bind(body.lead_id).first();
    if (!lead) return jsonError("Lead not found", 404);
    if (lead.dnc || lead.consent_status !== "yes") return jsonError("Call blocked: lead must have documented consent and must not be on DNC", 403);
    try {
      const call = await telnyxRequest(env, "/calls", { connection_id: env.TELNYX_CONNECTION_ID, to: lead.phone,
        from: env.TELNYX_FROM_NUMBER, webhook_url: `${env.PUBLIC_BASE_URL.replace(/\/$/, "")}/webhooks/telnyx`,
        webhook_url_method: "POST" });
      await env.DB.prepare(`INSERT INTO calls(lead_id,call_control_id,direction,to_number,from_number,state)
        VALUES(?,?,?,?,?,?)`).bind(lead.id, call.call_control_id, "outbound", lead.phone,
        env.TELNYX_FROM_NUMBER, call.call_leg_id ? "initiated" : "created").run();
      return json({ ok: true, call_control_id: call.call_control_id, call_leg_id: call.call_leg_id,
        call_session_id: call.call_session_id }, 202);
    } catch (error) {
      console.error("Outbound call failed:", error?.message || error);
      return jsonError("Telnyx call request failed", error.status || 502, { detail: error.message });
    }
  }
  if (path === "/api/v1/calls/transfer" && method === "POST") {
    const auth = await authenticate(request, env, true);
    if (auth.error) return auth.error;
    if (!hasRole(auth, [...roles, "Service"])) return jsonError("Insufficient permissions", 403);
    const body = await request.json().catch(() => null);
    if (!body || typeof body.call_control_id !== "string" || body.call_control_id.length < 5 ||
        (body.to !== undefined && (typeof body.to !== "string" || !phonePattern.test(body.to)))) {
      return jsonError("Valid call_control_id required", 400);
    }
    const target = body.to || env.AGENT_TRANSFER_NUMBER;
    if (!target) return jsonError("Set AGENT_TRANSFER_NUMBER or provide transfer destination", 400);
    try {
      const result = await telnyxRequest(env, `/calls/${encodeURIComponent(body.call_control_id)}/actions/transfer`, { to: target });
      return json({ ok: true, result });
    } catch (error) {
      return jsonError("Transfer request failed", error.status || 502, { detail: error.message });
    }
  }
  if (path === "/webhooks/telnyx" && method === "POST") {
    const rawBody = new Uint8Array(await request.arrayBuffer());
    if (!(await verifyTelnyx(request, env, rawBody))) return jsonError("Invalid or expired Telnyx webhook signature", 401);
    let body;
    try { body = JSON.parse(new TextDecoder().decode(rawBody)); } catch { return jsonError("Invalid webhook JSON", 400); }
    const event = body?.data;
    if (!event || typeof event !== "object") return jsonError("Invalid webhook event", 400);
    const payload = event.payload || {};
    const eventId = event.id || null;
    const eventType = event.event_type || "unknown";
    const callId = payload.call_control_id || null;
    try {
      const saved = await env.DB.prepare(`INSERT OR IGNORE INTO webhook_events(event_id,event_type,call_control_id,payload)
        VALUES(?,?,?,?)`).bind(eventId, eventType, callId, JSON.stringify(body)).run();
      if (!saved.meta.changes) return json({ received: true, duplicate: true });
      if (callId) {
        const state = payload.state || eventType;
        await env.DB.prepare("UPDATE calls SET state=?,updated_at=CURRENT_TIMESTAMP WHERE call_control_id=?").bind(state, callId).run();
        if (eventType === "call.initiated" && payload.direction === "incoming") {
          await env.DB.prepare(`INSERT OR IGNORE INTO inbound_calls(call_control_id,from_number,to_number,state)
            VALUES(?,?,?,'ringing')`).bind(callId, payload.from || null, payload.to || null).run();
          if (env.INBOUND_MODE === "ring_agent" && env.AGENT_TRANSFER_NUMBER) {
            try {
              await telnyxRequest(env, `/calls/${encodeURIComponent(callId)}/actions/answer`, {});
              await telnyxRequest(env, `/calls/${encodeURIComponent(callId)}/actions/transfer`, { to: env.AGENT_TRANSFER_NUMBER });
              await env.DB.prepare("UPDATE inbound_calls SET state='transferred_to_agent' WHERE call_control_id=?").bind(callId).run();
            } catch (error) {
              console.error("Inbound routing failed:", error?.message || error);
              await env.DB.prepare("UPDATE inbound_calls SET state='routing_failed' WHERE call_control_id=?").bind(callId).run();
            }
          }
        }
      }
      return json({ received: true });
    } catch (error) {
      console.error("Webhook persistence failed:", error?.message || error);
      return jsonError("Could not persist webhook event", 500);
    }
  }
  if ((path === "/api/v1/inbound-calls" || path === "/api/v1/calls") && method === "GET") {
    const auth = await authenticate(request, env);
    if (auth.error) return auth.error;
    if (!hasRole(auth, [...roles, "Service"])) return jsonError("Insufficient permissions", 403);
    const table = path.endsWith("inbound-calls") ? "inbound_calls" : "calls";
    const { results } = await env.DB.prepare(`SELECT * FROM ${table} ORDER BY id DESC LIMIT 200`).all();
    return json({ calls: results });
  }
  return null;
}

async function handle(request, env) {
  if (!env.DB) return json({ error: "D1 binding DB is not configured" }, 500);
  const url = new URL(request.url);
  const path = url.pathname;
  if (request.method === "OPTIONS") return new Response(null, { status: 204 });
  if (request.method === "GET" && path === "/health") {
    return json({ ok: true, service: "AITZAZ DIALER PRO Cloudflare Worker", database: "D1" });
  }

  if (request.method === "POST" && path === "/api/v1/auth/login") {
    if (!(await ensureInitialAdmin(env))) {
      return json({ error: "Admin is not initialized. Set ADMIN_USERNAME and ADMIN_PASSWORD (minimum 12 characters) in Worker secrets." }, 503);
    }
    if (!(await checkLoginLimit(request, env))) {
      return json({ error: "Too many login attempts. Try again in 15 minutes." }, 429);
    }
    const body = await request.json().catch(() => null);
    if (!body || typeof body.username !== "string" || typeof body.password !== "string" || !body.username.trim() || !body.password) {
      return json({ error: "Username and password are required" }, 400);
    }
    const user = await env.DB.prepare("SELECT id,username,display_name,password_hash,role,active FROM users WHERE username=? COLLATE NOCASE").bind(body.username.trim()).first();
    if (!user || !user.active || !(await bcrypt.compare(body.password, user.password_hash))) {
      return json({ error: "Invalid username or password" }, 401);
    }
    const ip = request.headers.get("cf-connecting-ip") || "unknown";
    const windowStart = Math.floor(Date.now() / 900000) * 900000;
    await env.DB.prepare("DELETE FROM login_attempts WHERE ip=? AND window_start=?").bind(ip, windowStart).run();
    const token = randomToken();
    const csrf = randomToken();
    const now = Math.floor(Date.now() / 1000);
    await env.DB.prepare("INSERT INTO auth_sessions(user_id,token_hash,csrf_hash,expires_at,last_seen_at) VALUES(?,?,?,?,?)")
      .bind(user.id, await sha256(token), await sha256(csrf), now + SESSION_TTL, now).run();
    await env.DB.prepare("UPDATE users SET last_login_at=CURRENT_TIMESTAMP WHERE id=?").bind(user.id).run();
    return json({ ok: true, csrf_token: csrf, user: getUser(user) }, 200, { "set-cookie": cookieHeaders(token, csrf, env) });
  }

  if (request.method === "GET" && path === "/api/v1/auth/me") {
    const auth = await authenticate(request, env);
    if (auth.error) return auth.error;
    const csrf = randomToken();
    await env.DB.prepare("UPDATE auth_sessions SET csrf_hash=? WHERE id=?").bind(await sha256(csrf), auth.sessionId).run();
    return json({ user: auth.user, csrf_token: csrf }, 200, { "set-cookie": `${CSRF_COOKIE}=${encodeURIComponent(csrf)}; Path=/; SameSite=${env.COOKIE_SAME_SITE || "Lax"}; Max-Age=${SESSION_TTL}${env.COOKIE_SECURE === "false" ? "" : "; Secure"}` });
  }

  if (request.method === "POST" && path === "/api/v1/auth/logout") {
    const auth = await authenticate(request, env, true);
    if (auth.error) return auth.error;
    await env.DB.prepare("DELETE FROM auth_sessions WHERE id=?").bind(auth.sessionId).run();
    return json({ ok: true }, 200, { "set-cookie": cookieHeaders("", "", env, true) });
  }

  if (path === "/api/v1/auth/users" && request.method === "GET") {
    const auth = await authenticate(request, env);
    if (auth.error) return auth.error;
    if (!requireAdmin(auth)) return json({ error: "Insufficient permissions" }, 403);
    const { results } = await env.DB.prepare("SELECT id,username,display_name,role,active,created_at,last_login_at FROM users ORDER BY id").all();
    return json({ users: results });
  }

  if (path === "/api/v1/auth/users" && request.method === "POST") {
    const auth = await authenticate(request, env, true);
    if (auth.error) return auth.error;
    if (!requireAdmin(auth)) return json({ error: "Insufficient permissions" }, 403);
    const body = await request.json().catch(() => null);
    if (!body || !/^[a-zA-Z0-9._-]{3,40}$/.test(body.username || "") ||
        typeof body.display_name !== "string" || !body.display_name.trim() ||
        typeof body.password !== "string" || body.password.length < 12 ||
        !["Supervisor", "Agent"].includes(body.role)) return json({ error: "Invalid user details" }, 400);
    try {
      const hash = await bcrypt.hash(body.password, 12);
      const result = await env.DB.prepare("INSERT INTO users(username,display_name,password_hash,role) VALUES(?,?,?,?)")
        .bind(body.username, body.display_name.trim(), hash, body.role).run();
      return json({ user: { id: result.meta.last_row_id, username: body.username, display_name: body.display_name.trim(), role: body.role, active: true } }, 201);
    } catch (error) {
      if (String(error).includes("UNIQUE")) return json({ error: "Username already exists" }, 409);
      throw error;
    }
  }

  const userAction = path.match(/^\/api\/v1\/auth\/users\/(\d+)\/(disable|enable)$/);
  if (userAction && request.method === "POST") {
    const auth = await authenticate(request, env, true);
    if (auth.error) return auth.error;
    if (!requireAdmin(auth)) return json({ error: "Insufficient permissions" }, 403);
    const id = Number(userAction[1]);
    if (userAction[2] === "disable" && id === auth.user.id) return json({ error: "You cannot disable your own account" }, 400);
    const result = userAction[2] === "disable"
      ? await env.DB.prepare("UPDATE users SET active=0 WHERE id=?").bind(id).run()
      : await env.DB.prepare("UPDATE users SET active=1 WHERE id=?").bind(id).run();
    if (!result.meta.changes) return json({ error: "User not found" }, 404);
    if (userAction[2] === "disable") await env.DB.prepare("DELETE FROM auth_sessions WHERE user_id=?").bind(id).run();
    return json({ ok: true, [userAction[2] === "disable" ? "disabled" : "enabled"]: true });
  }

  const operational = await handleOperational(request, env, url, path);
  if (operational) return operational;
  // Unknown routes remain explicit; legacy Express backend is unchanged.
  return json({ error: "Route not found" }, 404);
}

export default {
  async fetch(request, env) {
    if (!allowedOrigin(request, env)) return json({ error: "Origin is not allowed. Configure ALLOWED_ORIGINS." }, 403);
    try {
      const response = withCors(await handle(request, env), request, env);
      const url = new URL(request.url);
      const isFrontendRequest = request.method === "GET" || request.method === "HEAD";
      const isApiRequest = url.pathname.startsWith("/api/") || url.pathname.startsWith("/webhooks/") || url.pathname === "/health";
      if (response.status === 404 && isFrontendRequest && !isApiRequest && env.ASSETS) {
        return await env.ASSETS.fetch(request);
      }
      return response;
    } catch (error) {
      console.error("Worker request failed:", error?.message || error);
      return withCors(json({ error: "Internal server error" }, 500), request, env);
    }
  }
};
