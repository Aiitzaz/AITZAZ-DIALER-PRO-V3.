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
  headers.set("access-control-allow-methods", "GET,POST,OPTIONS");
  headers.set("access-control-allow-headers", "Content-Type,X-CSRF-Token,Authorization");
  headers.append("vary", "Origin");
  return new Response(response.body, { status: response.status, headers });
};
const getUser = (row) => ({ id: row.id, username: row.username, display_name: row.display_name, role: row.role });

async function authenticate(request, env, requireCsrf = false) {
  const token = cookies(request)[SESSION_COOKIE];
  if (!token) return { error: json({ error: "Authentication required" }, 401) };
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare(`SELECT s.id AS session_id,s.csrf_hash,s.expires_at,u.id,u.username,u.display_name,u.role,u.active
    FROM auth_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?`).bind(await sha256(token)).first();
  if (!row || !row.active || row.expires_at <= now) return { error: json({ error: "Session expired or invalid" }, 401) };
  if (requireCsrf) {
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

  // Do not silently accept operational endpoints before their D1/Telnyx port is complete.
  return json({ error: "This endpoint is not yet migrated to Cloudflare D1. The legacy backend remains unchanged." }, 501);
}

export default {
  async fetch(request, env) {
    if (!allowedOrigin(request, env)) return json({ error: "Origin is not allowed. Configure ALLOWED_ORIGINS." }, 403);
    try {
      return withCors(await handle(request, env), request, env);
    } catch (error) {
      console.error("Worker request failed:", error?.message || error);
      return withCors(json({ error: "Internal server error" }, 500), request, env);
    }
  }
};
