import adminHtml from "../../../web/admin-selfhosted/index.html";
import type { Env } from "./index";
import { apnsEnvironments } from "./apns";
import {
  API_VERSION,
  MAX_API_VERSION,
  MIN_API_VERSION,
  RELAY_VERSION,
  adminHtmlSecurityHeaders,
  buildRelayCapabilities,
  checkRateLimit,
  constantTimeEqual,
  getClientIp,
  hashSessionToken,
} from "./security";

const ADMIN_SESSION_TTL_MS = 7 * 24 * 3600 * 1000;
const SERVER_VERSION = RELAY_VERSION;
const DEFAULT_SERVER_UPDATE_URL = "https://updates.envra.app/v1/server-release.json";

function isNewerSemver(candidate: string, current: string): boolean {
  const parse = (s: string) =>
    s.trim().replace(/^v/i, "").split(".").map((p) => {
      const m = p.match(/^\d+/);
      return m ? Number(m[0]) : 0;
    });
  const a = parse(candidate);
  const b = parse(current);
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const av = a[i] ?? 0;
    const bv = b[i] ?? 0;
    if (av !== bv) return av > bv;
  }
  return false;
}

export interface ServerSettings {
  server_name: string;
  registration_enabled: boolean;
  directory_visible: boolean;
  max_blob_size_mb: number;
  user_storage_quota_mb: number;
  blob_retention_days: number;
  message_retention_days: number;
  min_client_version: string;
  announcement: string;
  team_license_key: string;
}

interface LicensePreview {
  tier: string;
  org: string;
  seat_limit: number | null;
  bound_server_host: string;
  expires_at: string | null;
}

function parseLicensePreview(raw: string): LicensePreview | null {
  const trimmed = raw.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 3 || parts[0] !== "ENVRA1" || !parts[1] || !parts[2]) return null;
  try {
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const jsonStr = atob(padded);
    const obj = JSON.parse(jsonStr);
    return {
      tier: String(obj.tier ?? "commercial"),
      org: String(obj.org ?? ""),
      seat_limit: typeof obj.seat_limit === "number" ? obj.seat_limit : null,
      bound_server_host: String(obj.bound_server_host ?? ""),
      expires_at: typeof obj.expires_at === "string" ? obj.expires_at : null,
    };
  } catch {
    return null;
  }
}

export interface AdminHelpers {
  jsonResp: (data: unknown, status?: number) => Response;
  errResp: (message: string, status: number) => Response;
  corsHeaders: () => Record<string, string>;
  newId: (prefix: string) => string;
  hashPassword: (password: string) => Promise<string>;
  verifyPassword: (password: string, stored: string) => Promise<boolean>;
  authenticate: (request: Request, env: Env) => Promise<{ user_id: string; device_id: string } | null>;
  disconnectUser: (env: Env, userId: string) => Promise<void>;
}

export function getServerMode(env: Env): "self_hosted" | "cloud" {
  const m = (env.ENVRA_MODE ?? "self_hosted").trim().toLowerCase();
  return m === "cloud" ? "cloud" : "self_hosted";
}

let adminSchemaReady = false;
export async function ensureAdminSchema(env: Env): Promise<void> {
  if (adminSchemaReady) return;
  await env.DB.batch([
    env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS admins (
        admin_id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'super_admin',
        is_disabled INTEGER NOT NULL DEFAULT 0,
        created_at_ms INTEGER NOT NULL
      )`
    ),
    env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS admin_sessions (
        token TEXT PRIMARY KEY,
        admin_id TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      )`
    ),
    env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS server_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
      )`
    ),
    env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS audit_logs (
        log_id TEXT PRIMARY KEY,
        admin_id TEXT NOT NULL,
        admin_username TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT NOT NULL,
        detail TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL
      )`
    ),
    env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS reports (
        report_id TEXT PRIMARY KEY,
        reporter_user_id TEXT NOT NULL,
        reporter_account TEXT NOT NULL,
        target_kind TEXT NOT NULL,
        target_id TEXT NOT NULL,
        target_title TEXT NOT NULL,
        reason TEXT NOT NULL,
        details TEXT NOT NULL,
        excerpt TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'open',
        resolved_by_admin TEXT,
        resolved_at_ms INTEGER,
        created_at_ms INTEGER NOT NULL
      )`
    ),
    env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS feedback (
        feedback_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        user_account TEXT NOT NULL,
        message TEXT NOT NULL,
        app_version TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL
      )`
    ),
  ]);

  for (const sql of [
    "ALTER TABLE users ADD COLUMN email TEXT",
    "ALTER TABLE users ADD COLUMN is_disabled INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE users ADD COLUMN last_active_at_ms INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE users ADD COLUMN avatar_b64 TEXT",
    "ALTER TABLE users ADD COLUMN avatar_mime TEXT",
    "ALTER TABLE users ADD COLUMN avatar_updated_at_ms INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE users ADD COLUMN title TEXT",
    "ALTER TABLE users RENAME COLUMN handle TO account",
    "ALTER TABLE bot_claims RENAME COLUMN bot_handle TO bot_account",
    "ALTER TABLE reports RENAME COLUMN reporter_handle TO reporter_account",
    "ALTER TABLE feedback RENAME COLUMN user_handle TO user_account",
  ]) {
    try {
      await env.DB.prepare(sql).run();
    } catch {
      // column already exists
    }
  }
  adminSchemaReady = true;
}

async function setSetting(env: Env, key: string, value: string): Promise<void> {
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO server_settings(key, value, updated_at_ms) VALUES (?1, ?2, ?3)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at_ms = excluded.updated_at_ms`
  )
    .bind(key, value, now)
    .run();
}

export async function loadServerSettings(env: Env): Promise<ServerSettings> {
  await ensureAdminSchema(env);
  const s: ServerSettings = {
    server_name: "Envra",
    registration_enabled: true,
    directory_visible: true,
    max_blob_size_mb: 25,
    user_storage_quota_mb: 1024,
    blob_retention_days: 90,
    message_retention_days: 0,
    min_client_version: "0.1.0",
    announcement: "",
    team_license_key: "",
  };
  const { results } = await env.DB.prepare("SELECT key, value FROM server_settings").all<{
    key: string;
    value: string;
  }>();
  for (const row of results) {
    switch (row.key) {
      case "server_name":
        s.server_name = row.value;
        break;
      case "registration_enabled":
        s.registration_enabled = row.value === "true" || row.value === "1";
        break;
      case "directory_visible":
        s.directory_visible = row.value === "true" || row.value === "1";
        break;
      case "max_blob_size_mb": {
        const n = Number(row.value);
        if (Number.isFinite(n)) s.max_blob_size_mb = Math.min(128, Math.max(1, Math.floor(n)));
        break;
      }
      case "user_storage_quota_mb": {
        const n = Number(row.value);
        if (Number.isFinite(n)) s.user_storage_quota_mb = Math.min(1048576, Math.max(10, Math.floor(n)));
        break;
      }
      case "blob_retention_days": {
        const n = Number(row.value);
        if (Number.isFinite(n)) s.blob_retention_days = Math.min(3650, Math.max(1, Math.floor(n)));
        break;
      }
      case "message_retention_days": {
        const n = Number(row.value);
        if (Number.isSafeInteger(n) && n >= 0 && n <= 3650) s.message_retention_days = n;
        break;
      }
      case "min_client_version":
        s.min_client_version = row.value;
        break;
      case "announcement":
        s.announcement = row.value;
        break;
      case "team_license_key":
        s.team_license_key = row.value;
        break;
    }
  }
  if (getServerMode(env) === "self_hosted") s.registration_enabled = false;
  return s;
}

async function hasAnyAdmin(env: Env): Promise<boolean> {
  const row = await env.DB.prepare("SELECT COUNT(*) AS cnt FROM admins").first<{ cnt: number }>();
  return Number(row?.cnt ?? 0) > 0;
}

export async function isRegistrationAllowed(env: Env): Promise<boolean> {
  if (getServerMode(env) === "self_hosted") return false;
  return (await loadServerSettings(env)).registration_enabled;
}

export function validateAccount(account: string): string | null {
  if (!/^[a-z0-9_.]{2,32}$/.test(account)) {
    return "Account must be 2-32 characters and contain only letters, numbers, '_' and '.'.";
  }
  return null;
}

export function validatePasswordStrength(pw: string): string | null {
  if (pw.length < 8 || pw.length > 128) {
    return "Password must be 8-128 characters and include uppercase, lowercase letters, and a number.";
  }
  if (!/^[A-Za-z0-9!@#$%^&*()\-_=+\[\]{}|:,.\/?~]+$/.test(pw)) {
    return "Password contains disallowed characters. Avoid spaces, quotes, backslashes, <, >, or ;.";
  }
  if (!/[A-Z]/.test(pw) || !/[a-z]/.test(pw) || !/[0-9]/.test(pw)) {
    return "Password must be at least 8 characters and include uppercase, lowercase letters, and a number.";
  }
  return null;
}

function generateTempPassword(): string {
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const lower = "abcdefghijkmnopqrstuvwxyz";
  const digit = "23456789";
  const all = upper + lower + digit;
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  const raw = [
    upper[bytes[0] % upper.length],
    lower[bytes[1] % lower.length],
    digit[bytes[2] % digit.length],
  ];
  for (let i = 3; i < 12; i++) {
    raw.push(all[bytes[i] % all.length]);
  }
  for (let i = raw.length - 1; i > 0; i--) {
    const j = bytes[12 + i] % (i + 1);
    const tmp = raw[i];
    raw[i] = raw[j];
    raw[j] = tmp;
  }
  return `${raw.slice(0, 4).join("")}-${raw.slice(4, 8).join("")}-${raw.slice(8, 12).join("")}`;
}

interface AdminAuth {
  admin_id: string;
  username: string;
  display_name: string;
  role: string;
}

async function authenticateAdmin(request: Request, env: Env): Promise<AdminAuth | null> {
  const auth = request.headers.get("Authorization") ?? "";
  const match = auth.match(/^Bearer\s+(.+)$/i);
  if (!match) return null;
  const rawToken = match[1];
  const tokenHash = await hashSessionToken(rawToken);
  const row = await env.DB.prepare(
    `SELECT s.token AS stored_token, a.admin_id, a.username, a.display_name, a.role, a.is_disabled, s.expires_at_ms
     FROM admin_sessions s
     JOIN admins a ON a.admin_id = s.admin_id
     WHERE s.token IN (?1, ?2)
     LIMIT 1`
  )
    .bind(tokenHash, rawToken)
    .first<any>();
  if (!row) return null;
  if (Number(row.is_disabled) !== 0 || Date.now() > Number(row.expires_at_ms)) {
    await env.DB.prepare("DELETE FROM admin_sessions WHERE token = ?1").bind(row.stored_token).run();
    return null;
  }
  return {
    admin_id: row.admin_id,
    username: row.username,
    display_name: row.display_name,
    role: row.role,
  };
}

async function writeAuditLog(
  env: Env,
  h: AdminHelpers,
  admin: AdminAuth,
  action: string,
  target: string,
  detail: string
): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO audit_logs(log_id, admin_id, admin_username, action, target, detail, created_at_ms)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`
  )
    .bind(h.newId("aud"), admin.admin_id, admin.username, action, target, detail, Date.now())
    .run();
}

export async function handleAdminRoutes(
  request: Request,
  env: Env,
  url: URL,
  h: AdminHelpers
): Promise<Response | null> {
  const path = url.pathname;
  const mode = getServerMode(env);

  // Serve Self-Hosted Admin Console (disabled when ENVRA_MODE=cloud)
  if ((path === "/admin" || path === "/admin/") && request.method === "GET") {
    if (mode === "cloud") {
      return new Response("Self-hosted admin console is disabled in cloud mode.", { status: 404 });
    }
    await ensureAdminSchema(env);
    return new Response(adminHtml, {
      status: 200,
      headers: adminHtmlSecurityHeaders(),
    });
  }

  // Public Server Capability Info & Version Handshake
  if (path === "/v1/server/info" && request.method === "GET") {
    await ensureAdminSchema(env);
    const settings = await loadServerSettings(env);
    const hasAdmin = await hasAnyAdmin(env);
    return h.jsonResp({
      mode,
      server_name: settings.server_name,
      registration_enabled: settings.registration_enabled,
      directory_visible: settings.directory_visible,
      has_admin: hasAdmin,
      bootstrap_requires_token: true,
      min_client_version: settings.min_client_version,
      announcement: settings.announcement,
      license_key: settings.team_license_key.trim() || null,
      relay_version: RELAY_VERSION,
      api_version: API_VERSION,
      min_api_version: MIN_API_VERSION,
      max_api_version: MAX_API_VERSION,
      capabilities: buildRelayCapabilities(env),
      apns_environments: await apnsEnvironments(env),
    });
  }

  // Authenticated User: Change Password
  if (path === "/v1/auth/change-password" && request.method === "POST") {
    await ensureAdminSchema(env);
    const auth = await h.authenticate(request, env);
    if (!auth) return h.errResp("unauthorized", 401);
    const req = (await request.json()) as { current_password?: string; new_password?: string };
    const newPw = String(req.new_password ?? "");
    const pwErr = validatePasswordStrength(newPw);
    if (pwErr) return h.errResp(pwErr, 400);
    const row = await env.DB.prepare("SELECT password_hash, must_change_password FROM users WHERE user_id = ?1")
      .bind(auth.user_id)
      .first<{ password_hash: string; must_change_password: number }>();
    if (!row) return h.errResp("user not found", 404);
    const mustChange = Number(row.must_change_password ?? 0) !== 0;
    const curPw = String(req.current_password ?? "");
    if (!mustChange || curPw.length > 0) {
      if (!(await h.verifyPassword(curPw, row.password_hash))) {
        return h.errResp("invalid current password", 401);
      }
    }
    const newHash = await h.hashPassword(newPw);
    const now = Date.now();
    await env.DB.prepare("UPDATE users SET password_hash = ?1, must_change_password = 0 WHERE user_id = ?2")
      .bind(newHash, auth.user_id)
      .run();

    const { results: otherDevices } = await env.DB.prepare(
      "SELECT device_id FROM devices WHERE user_id = ?1 AND device_id != ?2 AND revoked_at_ms IS NULL"
    )
      .bind(auth.user_id, auth.device_id)
      .all<any>();
    const targetDevIds = otherDevices.map((r) => String(r.device_id));
    if (targetDevIds.length > 0) {
      await env.DB.prepare(
        "UPDATE devices SET revoked_at_ms = ?1 WHERE user_id = ?2 AND device_id != ?3 AND revoked_at_ms IS NULL"
      )
        .bind(now, auth.user_id, auth.device_id)
        .run();
      await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?1 AND device_id != ?2")
        .bind(auth.user_id, auth.device_id)
        .run();
      for (const devId of targetDevIds) {
        const ep = `${auth.user_id}:${devId}`;
        await env.DB.prepare(
          "UPDATE mls_key_packages SET consumed_at_ms = ?1 WHERE endpoint_id = ?2 AND consumed_at_ms IS NULL"
        )
          .bind(now, ep)
          .run();
        await env.DB.prepare(
          "DELETE FROM pending_welcomes WHERE recipient_endpoint_id = ?1 AND acked_at_ms IS NULL"
        )
          .bind(ep)
          .run();
        if ((env as any).USER_HUB) {
          const hubId = (env as any).USER_HUB.idFromName(auth.user_id);
          await (env as any).USER_HUB.get(hubId).fetch("https://hub/disconnect", {
            method: "POST",
            body: JSON.stringify({ device_id: devId, reason: "signed_out_from_another_device" }),
          });
        }
      }
    }
    return h.jsonResp({ ok: true, must_change_password: false, revoked_other_devices: targetDevIds.length });
  }

  // Authenticated User: Flat Server Directory (when directory_visible is true)
  if (path === "/v1/directory/users" && request.method === "GET") {
    await ensureAdminSchema(env);
    const auth = await h.authenticate(request, env);
    if (!auth) return h.errResp("unauthorized", 401);
    const settings = await loadServerSettings(env);
    if (!settings.directory_visible) {
      return h.errResp("organization directory is disabled on this server", 403);
    }
    const { results } = await env.DB.prepare(
      `SELECT user_id, account, display_name, title, account_identity_pk_b64, COALESCE(avatar_updated_at_ms, 0) AS avatar_updated_at_ms
       FROM users
       WHERE is_disabled = 0 AND COALESCE(account_identity_pk_b64, '') != '' AND user_id != ?1
       ORDER BY lower(display_name) ASC
       LIMIT 500`
    )
      .bind(auth.user_id)
      .all();
    return h.jsonResp(results);
  }

  // Authenticated User: Submit Abuse Report
  if (path === "/v1/reports" && request.method === "POST") {
    await ensureAdminSchema(env);
    const auth = await h.authenticate(request, env);
    if (!auth) return h.errResp("unauthorized", 401);
    const req = (await request.json()) as any;
    const kind = String(req.target_kind ?? "").trim().toLowerCase();
    const targetId = String(req.target_id ?? "").trim();
    const reason = String(req.reason ?? "").trim();
    if (!["user", "message", "room"].includes(kind)) {
      return h.errResp("target_kind must be user, message, or room", 400);
    }
    if (!targetId || !reason) return h.errResp("target_id and reason are required", 400);
    const uRow = await env.DB.prepare("SELECT account FROM users WHERE user_id = ?1")
      .bind(auth.user_id)
      .first<{ account: string }>();
    const reportId = h.newId("rpt");
    await env.DB.prepare(
      `INSERT INTO reports(report_id, reporter_user_id, reporter_account, target_kind, target_id, target_title, reason, details, excerpt, status, created_at_ms)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'open', ?10)`
    )
      .bind(
        reportId,
        auth.user_id,
        uRow?.account ?? auth.user_id,
        kind,
        targetId,
        String(req.target_title ?? "").trim(),
        reason,
        String(req.details ?? "").trim(),
        String(req.excerpt ?? "").trim(),
        Date.now()
      )
      .run();
    return h.jsonResp({ ok: true, report_id: reportId });
  }

  // Authenticated User: Submit App Feedback
  if (path === "/v1/feedback" && request.method === "POST") {
    await ensureAdminSchema(env);
    const auth = await h.authenticate(request, env);
    if (!auth) return h.errResp("unauthorized", 401);
    const req = (await request.json()) as any;
    const message = String(req.message ?? "").trim();
    if (!message) return h.errResp("message must not be empty", 400);
    const uRow = await env.DB.prepare("SELECT account FROM users WHERE user_id = ?1")
      .bind(auth.user_id)
      .first<{ account: string }>();
    const feedbackId = h.newId("fbk");
    await env.DB.prepare(
      `INSERT INTO feedback(feedback_id, user_id, user_account, message, app_version, created_at_ms)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6)`
    )
      .bind(feedbackId, auth.user_id, uRow?.account ?? auth.user_id, message, String(req.app_version ?? "").trim(), Date.now())
      .run();
    return h.jsonResp({ ok: true, feedback_id: feedbackId });
  }

  // Everything below is /v1/admin/*
  if (!path.startsWith("/v1/admin/")) return null;
  await ensureAdminSchema(env);

  if (path === "/v1/admin/bootstrap" && request.method === "POST") {
    if (await hasAnyAdmin(env)) {
      return h.errResp("server already has an administrator; bootstrap is permanently disabled", 409);
    }
    const envBootstrapToken = (env.ENVRA_BOOTSTRAP_TOKEN ?? "").trim();
    if (!envBootstrapToken) {
      return h.errResp("Set the ENVRA_BOOTSTRAP_TOKEN Worker secret before creating the first administrator.", 503);
    }
    const req = (await request.json()) as any;
    if (typeof req.setup_token !== "string" || !constantTimeEqual(req.setup_token.trim(), envBootstrapToken)) {
      return h.errResp("invalid bootstrap setup token", 401);
    }
    const username = String(req.username ?? "").trim().toLowerCase();
    const password = String(req.password ?? "");
    const userErr = validateAccount(username);
    if (userErr) return h.errResp(userErr, 400);
    const pwErr = validatePasswordStrength(password);
    if (pwErr) return h.errResp(pwErr, 400);
    const displayName = String(req.display_name ?? "").trim() || username;
    const adminId = h.newId("adm");
    const pwHash = await h.hashPassword(password);
    const now = Date.now();
    const token = `admtok_${crypto.randomUUID().replace(/-/g, "")}`;

    const admin: AdminAuth = { admin_id: adminId, username, display_name: displayName, role: "super_admin" };
    // Two valid setup requests may both pass the initial check before hashing.
    // Gate every side effect on the unique admin ID inserted by this batch.
    const batchStmts = [
      env.DB.prepare(
        `INSERT INTO admins(admin_id, username, display_name, password_hash, role, is_disabled, created_at_ms)
         SELECT ?1, ?2, ?3, ?4, 'super_admin', 0, ?5 WHERE NOT EXISTS (SELECT 1 FROM admins)`
      ).bind(adminId, username, displayName, pwHash, now),
      env.DB.prepare(
        `INSERT INTO admin_sessions(token, admin_id, created_at_ms, expires_at_ms)
         SELECT ?1, ?2, ?3, ?4 FROM admins WHERE admin_id = ?2`
      ).bind(await hashSessionToken(token), adminId, now, now + ADMIN_SESSION_TTL_MS),
      env.DB.prepare(
        "DELETE FROM server_settings WHERE key = 'bootstrap_token' AND EXISTS (SELECT 1 FROM admins WHERE admin_id = ?1)"
      ).bind(adminId),
      env.DB.prepare(
        `INSERT INTO audit_logs(log_id, admin_id, admin_username, action, target, detail, created_at_ms)
         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7 FROM admins WHERE admin_id = ?2`
      ).bind(h.newId("aud"), admin.admin_id, admin.username, "admin.bootstrap", username, "Initialized first super_admin and burned setup token", now),
    ];
    if (req.server_name && String(req.server_name).trim()) {
      batchStmts.push(
        env.DB.prepare(
          `INSERT INTO server_settings(key, value, updated_at_ms)
           SELECT 'server_name', ?1, ?2 FROM admins WHERE admin_id = ?3
           ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at_ms = excluded.updated_at_ms`
        ).bind(String(req.server_name).trim(), now, adminId)
      );
    }
    if (mode === "self_hosted") {
      batchStmts.push(
        env.DB.prepare(
          `INSERT OR IGNORE INTO server_settings(key, value, updated_at_ms)
           SELECT 'registration_enabled', 'false', ?1 FROM admins WHERE admin_id = ?2`
        ).bind(now, adminId),
        env.DB.prepare(
          `INSERT OR IGNORE INTO server_settings(key, value, updated_at_ms)
           SELECT 'directory_visible', 'true', ?1 FROM admins WHERE admin_id = ?2`
        ).bind(now, adminId)
      );
    }
    const [created] = await env.DB.batch(batchStmts);
    if (created.meta.changes !== 1) {
      return h.errResp("server already has an administrator; bootstrap is permanently disabled", 409);
    }

    return h.jsonResp({ token, admin });
  }

  if (path === "/v1/admin/login" && request.method === "POST") {
    const ip = getClientIp(request);
    const rlIp = checkRateLimit(`admin_login:ip:${ip}`, 10, 5 * 60_000);
    if (!rlIp.allowed) {
      return new Response(
        JSON.stringify({
          error: `Too many login attempts. Try again in ${rlIp.retryAfterSec}s.`,
          code: "rate_limited",
          retry_after_sec: rlIp.retryAfterSec,
        }),
        {
          status: 429,
          headers: {
            "Content-Type": "application/json",
            "Retry-After": String(rlIp.retryAfterSec),
            ...h.corsHeaders(),
          },
        }
      );
    }
    const req = (await request.json()) as any;
    const username = String(req.username ?? "").trim().toLowerCase();
    const row = await env.DB.prepare(
      "SELECT admin_id, username, display_name, password_hash, role, is_disabled FROM admins WHERE username = ?1"
    )
      .bind(username)
      .first<any>();
    if (!row) return h.errResp("invalid username or password", 401);
    if (Number(row.is_disabled) !== 0) return h.errResp("admin account is disabled", 403);
    if (!(await h.verifyPassword(String(req.password ?? ""), row.password_hash))) {
      return h.errResp("invalid username or password", 401);
    }
    const now = Date.now();
    const token = `admtok_${crypto.randomUUID().replace(/-/g, "")}`;
    const tokenHash = await hashSessionToken(token);
    await env.DB.prepare(
      "INSERT INTO admin_sessions(token, admin_id, created_at_ms, expires_at_ms) VALUES (?1, ?2, ?3, ?4)"
    )
      .bind(tokenHash, row.admin_id, now, now + ADMIN_SESSION_TTL_MS)
      .run();
    return h.jsonResp({
      token,
      admin: {
        admin_id: row.admin_id,
        username: row.username,
        display_name: row.display_name,
        role: row.role,
      },
    });
  }

  if (path === "/v1/admin/logout" && request.method === "POST") {
    const auth = request.headers.get("Authorization") ?? "";
    const match = auth.match(/^Bearer\s+(.+)$/i);
    if (match) {
      const tokenHash = await hashSessionToken(match[1]);
      await env.DB.prepare("DELETE FROM admin_sessions WHERE token IN (?1, ?2)")
        .bind(tokenHash, match[1])
        .run();
    }
    return h.jsonResp({ ok: true });
  }

  const admin = await authenticateAdmin(request, env);
  if (!admin) return h.errResp("invalid or expired admin session", 401);

  if (path === "/v1/admin/me" && request.method === "GET") {
    return h.jsonResp(admin);
  }

  if (path === "/v1/admin/overview" && request.method === "GET") {
    const since24h = Date.now() - 24 * 3600 * 1000;
    const since5m = Date.now() - 5 * 60 * 1000;
    const [uTot, uDis, rooms, envTot, env24, blobs, sess, activeRecent, settings] = await Promise.all([
      env.DB.prepare("SELECT COUNT(*) AS c FROM users").first<{ c: number }>(),
      env.DB.prepare("SELECT COUNT(*) AS c FROM users WHERE is_disabled != 0").first<{ c: number }>(),
      env.DB.prepare("SELECT COUNT(*) AS c FROM rooms").first<{ c: number }>(),
      env.DB.prepare("SELECT COUNT(*) AS c FROM envelopes").first<{ c: number }>(),
      env.DB.prepare("SELECT COUNT(*) AS c FROM envelopes WHERE created_at_ms >= ?1").bind(since24h).first<{ c: number }>(),
      env.DB.prepare("SELECT COUNT(*) AS c, COALESCE(SUM(ciphertext_size), 0) AS b FROM blobs").first<{ c: number; b: number }>(),
      env.DB.prepare("SELECT COUNT(*) AS c FROM sessions").first<{ c: number }>(),
      env.DB.prepare("SELECT COUNT(*) AS c FROM users WHERE last_active_at_ms >= ?1 AND is_disabled = 0").bind(since5m).first<{ c: number }>(),
      loadServerSettings(env),
    ]);
    const totalUsers = Number(uTot?.c ?? 0);
    const disabledUsers = Number(uDis?.c ?? 0);
    const recentOnline = Number(activeRecent?.c ?? 0);
    return h.jsonResp({
      mode,
      server_version: SERVER_VERSION,
      online_users: recentOnline,
      online_connections: recentOnline,
      active_sessions: Number(sess?.c ?? 0),
      total_users: totalUsers,
      active_users: totalUsers - disabledUsers,
      disabled_users: disabledUsers,
      total_rooms: Number(rooms?.c ?? 0),
      total_envelopes: Number(envTot?.c ?? 0),
      envelopes_24h: Number(env24?.c ?? 0),
      total_blobs: Number(blobs?.c ?? 0),
      total_blob_bytes: Number(blobs?.b ?? 0),
      settings,
      license: settings.team_license_key.trim() ? parseLicensePreview(settings.team_license_key) : null,
    });
  }

  if (path === "/v1/admin/users" && request.method === "GET") {
    const q = (url.searchParams.get("q") ?? "").trim().toLowerCase();
    const since5m = Date.now() - 5 * 60 * 1000;
    const querySql = q
      ? `SELECT u.user_id, u.account, u.display_name, COALESCE(u.title, '') AS title, COALESCE(u.email, '') AS email,
                u.is_disabled, u.must_change_password, u.created_at_ms, u.last_active_at_ms,
                (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.user_id AND d.revoked_at_ms IS NULL) AS device_count,
                (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.user_id) AS session_count,
                (SELECT COALESCE(SUM(b.ciphertext_size), 0) FROM blobs b WHERE b.uploader_user_id = u.user_id) AS blob_bytes
         FROM users u
         WHERE lower(u.account) LIKE ?1 OR lower(u.display_name) LIKE ?1 OR lower(COALESCE(u.title, '')) LIKE ?1 OR lower(COALESCE(u.email, '')) LIKE ?1
         ORDER BY u.created_at_ms DESC LIMIT 200`
      : `SELECT u.user_id, u.account, u.display_name, COALESCE(u.title, '') AS title, COALESCE(u.email, '') AS email,
                u.is_disabled, u.must_change_password, u.created_at_ms, u.last_active_at_ms,
                (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.user_id AND d.revoked_at_ms IS NULL) AS device_count,
                (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.user_id) AS session_count,
                (SELECT COALESCE(SUM(b.ciphertext_size), 0) FROM blobs b WHERE b.uploader_user_id = u.user_id) AS blob_bytes
         FROM users u
         ORDER BY u.created_at_ms DESC LIMIT 200`;
    const stmt = q ? env.DB.prepare(querySql).bind(`%${q}%`) : env.DB.prepare(querySql);
    const { results } = await stmt.all<any>();
    return h.jsonResp({
      users: results.map((r) => ({
        user_id: r.user_id,
        account: r.account,
        display_name: r.display_name,
        title: r.title ?? "",
        email: r.email,
        is_disabled: Number(r.is_disabled) !== 0,
        must_change_password: Number(r.must_change_password) !== 0,
        created_at_ms: Number(r.created_at_ms ?? 0),
        last_active_at_ms: Number(r.last_active_at_ms ?? 0),
        device_count: Number(r.device_count ?? 0),
        session_count: Number(r.session_count ?? 0),
        blob_bytes: Number(r.blob_bytes ?? 0),
        is_online: Number(r.is_disabled) === 0 && Number(r.last_active_at_ms ?? 0) >= since5m,
      })),
    });
  }

  if (path === "/v1/admin/users" && request.method === "POST") {
    const req = (await request.json()) as any;
    const account = String(req.account ?? "").trim().toLowerCase();
    const accountErr = validateAccount(account);
    if (accountErr) return h.errResp(accountErr, 400);
    const existing = await env.DB.prepare("SELECT user_id FROM users WHERE lower(account) = ?1").bind(account).first();
    if (existing) return h.errResp(`Account '@${account}' is already in use`, 409);

    const displayName = String(req.display_name ?? "").trim() || account;
    const title = String(req.title ?? "").trim().slice(0, 64) || null;
    const email = String(req.email ?? "").trim() || null;
    const tempPassword = String(req.password ?? "").trim() || generateTempPassword();
    const pwErr = validatePasswordStrength(tempPassword);
    if (pwErr) return h.errResp(pwErr, 400);
    const mustChange = req.must_change_password === undefined ? true : Boolean(req.must_change_password);

    const userId = h.newId("usr");
    const now = Date.now();
    const pwHash = await h.hashPassword(tempPassword);
    await env.DB.prepare(
      `INSERT INTO users(user_id, account, display_name, title, email, password_hash, account_identity_pk_b64, is_disabled, must_change_password, created_at_ms, last_active_at_ms)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, '', 0, ?7, ?8, 0)`
    )
      .bind(userId, account, displayName, title, email, pwHash, mustChange ? 1 : 0, now)
      .run();

    await writeAuditLog(env, h, admin, "user.create", account, `Created user ${displayName} (${userId})`);
    return h.jsonResp({
      user: {
        user_id: userId,
        account,
        display_name: displayName,
        title: title ?? "",
        email: email ?? "",
        is_disabled: false,
        must_change_password: mustChange,
        created_at_ms: now,
      },
      temp_password: tempPassword,
    });
  }

  const userPatchMatch = path.match(/^\/v1\/admin\/users\/([^/]+)$/);
  if (userPatchMatch && request.method === "PATCH") {
    const userId = decodeURIComponent(userPatchMatch[1]);
    const existing = await env.DB.prepare("SELECT account, is_disabled FROM users WHERE user_id = ?1")
      .bind(userId)
      .first<{ account: string; is_disabled: number }>();
    if (!existing) return h.errResp("user not found", 404);
    const req = (await request.json()) as any;
    if (typeof req.display_name === "string" && req.display_name.trim()) {
      await env.DB.prepare("UPDATE users SET display_name = ?1 WHERE user_id = ?2")
        .bind(req.display_name.trim(), userId)
        .run();
    }
    if (typeof req.title === "string") {
      const cleanTitle = req.title.trim().slice(0, 64) || null;
      await env.DB.prepare("UPDATE users SET title = ?1 WHERE user_id = ?2")
        .bind(cleanTitle, userId)
        .run();
    }
    if (typeof req.email === "string") {
      await env.DB.prepare("UPDATE users SET email = ?1 WHERE user_id = ?2").bind(req.email.trim(), userId).run();
    }
    if (typeof req.is_disabled === "boolean") {
      await env.DB.prepare("UPDATE users SET is_disabled = ?1 WHERE user_id = ?2")
        .bind(req.is_disabled ? 1 : 0, userId)
        .run();
      if (req.is_disabled) {
        await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?1").bind(userId).run();
        await h.disconnectUser(env, userId);
        await writeAuditLog(env, h, admin, "user.disable", existing.account, "Disabled account and revoked sessions");
      } else {
        await writeAuditLog(env, h, admin, "user.enable", existing.account, "Re-enabled user account");
      }
    }
    return h.jsonResp({ ok: true, user_id: userId });
  }

  const resetPwMatch = path.match(/^\/v1\/admin\/users\/([^/]+)\/reset-password$/);
  if (resetPwMatch && request.method === "POST") {
    const userId = decodeURIComponent(resetPwMatch[1]);
    const existing = await env.DB.prepare("SELECT account FROM users WHERE user_id = ?1")
      .bind(userId)
      .first<{ account: string }>();
    if (!existing) return h.errResp("user not found", 404);
    const req = (await request.json().catch(() => ({}))) as any;
    const tempPassword = String(req.password ?? "").trim() || generateTempPassword();
    const pwErr = validatePasswordStrength(tempPassword);
    if (pwErr) return h.errResp(pwErr, 400);
    const pwHash = await h.hashPassword(tempPassword);
    await env.DB.batch([
      env.DB.prepare("UPDATE users SET password_hash = ?1, must_change_password = 1 WHERE user_id = ?2").bind(
        pwHash,
        userId
      ),
      env.DB.prepare("DELETE FROM sessions WHERE user_id = ?1").bind(userId),
    ]);
    await h.disconnectUser(env, userId);
    await writeAuditLog(
      env,
      h,
      admin,
      "user.reset_password",
      existing.account,
      "Generated temporary password and revoked active sessions"
    );
    return h.jsonResp({ ok: true, user_id: userId, account: existing.account, temp_password: tempPassword });
  }

  const revokeSessMatch = path.match(/^\/v1\/admin\/users\/([^/]+)\/revoke-sessions$/);
  if (revokeSessMatch && request.method === "POST") {
    const userId = decodeURIComponent(revokeSessMatch[1]);
    const existing = await env.DB.prepare("SELECT account FROM users WHERE user_id = ?1")
      .bind(userId)
      .first<{ account: string }>();
    if (!existing) return h.errResp("user not found", 404);
    const res = await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?1").bind(userId).run();
    await h.disconnectUser(env, userId);
    const count = Number(res.meta?.changes ?? 0);
    await writeAuditLog(
      env,
      h,
      admin,
      "user.revoke_sessions",
      existing.account,
      `Revoked ${count} session(s) and closed WebSockets`
    );
    return h.jsonResp({ ok: true, revoked_sessions: count });
  }

  const listDevMatch = path.match(/^\/v1\/admin\/users\/([^/]+)\/devices$/);
  if (listDevMatch && request.method === "GET") {
    const userId = decodeURIComponent(listDevMatch[1]);
    const { results } = await env.DB.prepare(
      "SELECT device_id, device_name, platform, last_seen_at_ms, revoked_at_ms FROM devices WHERE user_id = ?1 ORDER BY last_seen_at_ms DESC"
    )
      .bind(userId)
      .all();
    return h.jsonResp({ devices: results });
  }

  const revokeDevMatch = path.match(/^\/v1\/admin\/users\/([^/]+)\/devices\/([^/]+)$/);
  if (revokeDevMatch && request.method === "DELETE") {
    const userId = decodeURIComponent(revokeDevMatch[1]);
    const deviceId = decodeURIComponent(revokeDevMatch[2]);
    await env.DB.batch([
      env.DB.prepare("UPDATE devices SET revoked_at_ms = ?1 WHERE user_id = ?2 AND device_id = ?3").bind(
        Date.now(),
        userId,
        deviceId
      ),
      env.DB.prepare("DELETE FROM sessions WHERE user_id = ?1 AND device_id = ?2").bind(userId, deviceId),
    ]);
    await h.disconnectUser(env, userId);
    await writeAuditLog(env, h, admin, "device.revoke", deviceId, `Revoked device for user ${userId}`);
    return h.jsonResp({ ok: true });
  }

  if (path === "/v1/admin/settings" && request.method === "GET") {
    return h.jsonResp(await loadServerSettings(env));
  }

  if (path === "/v1/admin/settings" && request.method === "PATCH") {
    const req = (await request.json()) as any;
    const retention = req.message_retention_days;
    if (retention !== undefined && (!Number.isSafeInteger(retention) || retention < 0 || retention > 3650)) {
      return h.errResp("message_retention_days must be an integer between 0 and 3650 (0 disables expiration).", 400);
    }
    const changes: string[] = [];
    if (typeof req.server_name === "string" && req.server_name.trim()) {
      await setSetting(env, "server_name", req.server_name.trim());
      changes.push(`server_name=${req.server_name.trim()}`);
    }
    if (typeof req.registration_enabled === "boolean") {
      const effective = mode === "self_hosted" ? false : req.registration_enabled;
      await setSetting(env, "registration_enabled", effective ? "true" : "false");
      changes.push(`registration_enabled=${effective}`);
    }
    if (typeof req.directory_visible === "boolean") {
      await setSetting(env, "directory_visible", req.directory_visible ? "true" : "false");
      changes.push(`directory_visible=${req.directory_visible}`);
    }
    if (typeof req.max_blob_size_mb === "number") {
      const clamped = Math.min(128, Math.max(1, Math.floor(req.max_blob_size_mb)));
      await setSetting(env, "max_blob_size_mb", String(clamped));
      changes.push(`max_blob_size_mb=${clamped}`);
    }
    if (typeof req.user_storage_quota_mb === "number") {
      const clamped = Math.min(1048576, Math.max(10, Math.floor(req.user_storage_quota_mb)));
      await setSetting(env, "user_storage_quota_mb", String(clamped));
      changes.push(`user_storage_quota_mb=${clamped}`);
    }
    if (typeof req.blob_retention_days === "number") {
      const clamped = Math.min(3650, Math.max(1, Math.floor(req.blob_retention_days)));
      await setSetting(env, "blob_retention_days", String(clamped));
      changes.push(`blob_retention_days=${clamped}`);
    }
    if (retention !== undefined) {
      await setSetting(env, "message_retention_days", String(retention));
      changes.push(`message_retention_days=${retention}`);
    }
    if (typeof req.min_client_version === "string" && req.min_client_version.trim()) {
      await setSetting(env, "min_client_version", req.min_client_version.trim());
      changes.push(`min_client_version=${req.min_client_version.trim()}`);
    }
    if (typeof req.announcement === "string") {
      await setSetting(env, "announcement", req.announcement.trim());
      changes.push("announcement updated");
    }
    if (changes.length > 0) {
      await writeAuditLog(env, h, admin, "settings.update", "server_settings", changes.join(", "));
    }
    return h.jsonResp(await loadServerSettings(env));
  }

  if (path === "/v1/admin/license" && request.method === "PUT") {
    const req = (await request.json()) as { license_key?: string };
    const trimmed = String(req.license_key ?? "").trim();
    if (!trimmed) {
      await setSetting(env, "team_license_key", "");
      await writeAuditLog(env, h, admin, "license.clear", "team_license_key", "Cleared Team License key");
      const activeRow = await env.DB.prepare("SELECT COUNT(*) AS c FROM users WHERE is_disabled = 0").first<{ c: number }>();
      return h.jsonResp({ ok: true, license: null, active_users: Number(activeRow?.c ?? 0) });
    }
    const preview = parseLicensePreview(trimmed);
    if (!preview) {
      return h.errResp("Invalid license key format. Expected ENVRA1.<payload>.<signature>.", 400);
    }
    await setSetting(env, "team_license_key", trimmed);
    await writeAuditLog(
      env,
      h,
      admin,
      "license.update",
      "team_license_key",
      `Updated Team License (tier=${preview.tier}, org=${preview.org}, seats=${preview.seat_limit ?? "unlimited"})`
    );
    const activeRow = await env.DB.prepare("SELECT COUNT(*) AS c FROM users WHERE is_disabled = 0").first<{ c: number }>();
    return h.jsonResp({ ok: true, license: preview, active_users: Number(activeRow?.c ?? 0) });
  }

  if (path === "/v1/admin/updates/check" && request.method === "GET") {
    const updateUrl = (env.ENVRA_SERVER_UPDATE_URL || DEFAULT_SERVER_UPDATE_URL).trim();
    const hasHook = Boolean(env.ENVRA_DEPLOY_HOOK_URL && env.ENVRA_DEPLOY_HOOK_URL.trim());
    const cmd = "git pull && cd deploy/cloudflare && npx wrangler deploy -c wrangler.selfhosted.toml";
    try {
      const resp = await fetch(updateUrl, { headers: { "User-Agent": `envra-worker/${SERVER_VERSION}` } });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const m = (await resp.json()) as any;
      const latest = String(m.version || SERVER_VERSION);
      return h.jsonResp({
        current_version: SERVER_VERSION,
        latest_version: latest,
        update_available: isNewerSemver(latest, SERVER_VERSION),
        release_notes: String(m.release_notes || ""),
        published_at: String(m.published_at || ""),
        runtime: "cloudflare",
        arch: "cloudflare-workers",
        can_self_update: hasHook,
        has_deploy_hook: hasHook,
        update_command: cmd,
      });
    } catch (e) {
      return h.jsonResp({
        current_version: SERVER_VERSION,
        latest_version: SERVER_VERSION,
        update_available: false,
        release_notes: "",
        runtime: "cloudflare",
        arch: "cloudflare-workers",
        can_self_update: false,
        has_deploy_hook: hasHook,
        check_error: String(e),
        update_command: cmd,
      });
    }
  }

  if (path === "/v1/admin/updates/apply" && request.method === "POST") {
    const hookUrl = (env.ENVRA_DEPLOY_HOOK_URL || "").trim();
    if (!hookUrl) {
      return h.errResp(
        "Configure ENVRA_DEPLOY_HOOK_URL (Cloudflare / GitHub Actions deploy hook) for 1-click updates, or run `npx wrangler deploy -c wrangler.selfhosted.toml`.",
        400
      );
    }
    const resp = await fetch(hookUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ previous_version: SERVER_VERSION, triggered_by: admin.username }),
    });
    if (!resp.ok) return h.errResp(`Deploy hook returned HTTP ${resp.status}`, 400);
    await writeAuditLog(env, h, admin, "server.update.hook", "envra-worker", "Triggered Cloudflare deploy hook");
    return h.jsonResp({ ok: true, mode: "deploy_hook", restarting: true, previous_version: SERVER_VERSION });
  }

  if (path === "/v1/admin/storage" && request.method === "GET") {
    const [totals, top, settings] = await Promise.all([
      env.DB.prepare("SELECT COUNT(*) AS c, COALESCE(SUM(ciphertext_size), 0) AS b FROM blobs").first<{
        c: number;
        b: number;
      }>(),
      env.DB.prepare(
        `SELECT b.uploader_user_id AS user_id,
                COALESCE(u.account, b.uploader_user_id) AS account,
                COALESCE(u.display_name, b.uploader_user_id) AS display_name,
                COUNT(*) AS blob_count,
                COALESCE(SUM(b.ciphertext_size), 0) AS total_bytes
         FROM blobs b
         LEFT JOIN users u ON u.user_id = b.uploader_user_id
         GROUP BY b.uploader_user_id
         ORDER BY total_bytes DESC
         LIMIT 50`
      ).all(),
      loadServerSettings(env),
    ]);
    return h.jsonResp({
      total_blobs: Number(totals?.c ?? 0),
      total_bytes: Number(totals?.b ?? 0),
      max_blob_size_mb: settings.max_blob_size_mb,
      user_storage_quota_mb: settings.user_storage_quota_mb,
      blob_retention_days: settings.blob_retention_days,
      top_users: top.results,
    });
  }

  if (path === "/v1/admin/storage/prune" && request.method === "POST") {
    const req = (await request.json().catch(() => ({}))) as any;
    const settings = await loadServerSettings(env);
    const days = typeof req.older_than_days === "number" ? Math.max(0, Math.floor(req.older_than_days)) : settings.blob_retention_days;
    const cutoff = Date.now() - days * 86_400_000;
    const freed = await env.DB.prepare(
      "SELECT COALESCE(SUM(ciphertext_size), 0) AS b FROM blobs WHERE created_at_ms < ?1"
    )
      .bind(cutoff)
      .first<{ b: number }>();
    if (env.BLOBS_R2) {
      // Avoid loading expired inline ciphertext into the Worker during cleanup.
      let cursor = "";
      while (true) {
        const { results } = await env.DB.prepare(
          "SELECT blob_id FROM blobs WHERE created_at_ms < ?1 AND ciphertext_b64 = '__r2__' AND blob_id > ?2 ORDER BY blob_id LIMIT 500"
        ).bind(cutoff, cursor).all<{ blob_id: string }>();
        if (!results.length) break;
        await env.BLOBS_R2.delete(results.map(r => `blobs/${r.blob_id}`));
        cursor = results[results.length - 1].blob_id;
        if (results.length < 500) break;
      }
    }
    const [, res] = await env.DB.batch([
      env.DB.prepare(
        "DELETE FROM blob_chunks WHERE blob_id IN (SELECT blob_id FROM blobs WHERE created_at_ms < ?1)"
      ).bind(cutoff),
      env.DB.prepare("DELETE FROM blobs WHERE created_at_ms < ?1").bind(cutoff),
    ]);
    const deleted = Number(res.meta?.changes ?? 0);
    const freedBytes = Number(freed?.b ?? 0);
    await writeAuditLog(
      env,
      h,
      admin,
      "storage.prune",
      "blobs",
      `Pruned ${deleted} encrypted blob(s) older than ${days} day(s), freed ${freedBytes} bytes`
    );
    return h.jsonResp({ deleted_blobs: deleted, freed_bytes: freedBytes, older_than_days: days });
  }

  if (path === "/v1/admin/reports" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      `SELECT report_id, reporter_user_id, reporter_account, target_kind, target_id, target_title,
              reason, details, excerpt, status, resolved_by_admin, resolved_at_ms, created_at_ms
       FROM reports
       ORDER BY CASE WHEN status = 'open' THEN 0 ELSE 1 END, created_at_ms DESC
       LIMIT 200`
    ).all();
    return h.jsonResp({ reports: results });
  }

  const reportPatchMatch = path.match(/^\/v1\/admin\/reports\/([^/]+)$/);
  if (reportPatchMatch && request.method === "PATCH") {
    const reportId = decodeURIComponent(reportPatchMatch[1]);
    const req = (await request.json()) as any;
    const status = String(req.status ?? "").trim().toLowerCase();
    if (!["open", "resolved", "dismissed"].includes(status)) {
      return h.errResp("status must be open, resolved, or dismissed", 400);
    }
    const res = await env.DB.prepare(
      "UPDATE reports SET status = ?1, resolved_by_admin = ?2, resolved_at_ms = ?3 WHERE report_id = ?4"
    )
      .bind(status, admin.username, status === "open" ? null : Date.now(), reportId)
      .run();
    if ((res.meta?.changes ?? 0) === 0) return h.errResp("report not found", 404);
    await writeAuditLog(env, h, admin, "report.update", reportId, `Marked report as ${status}`);
    return h.jsonResp({ ok: true, report_id: reportId, status });
  }

  if (path === "/v1/admin/feedback" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      "SELECT feedback_id, user_id, user_account, message, app_version, created_at_ms FROM feedback ORDER BY created_at_ms DESC LIMIT 150"
    ).all();
    return h.jsonResp({ feedback: results });
  }

  if (path === "/v1/admin/audit-logs" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      "SELECT log_id, admin_id, admin_username, action, target, detail, created_at_ms FROM audit_logs ORDER BY created_at_ms DESC LIMIT 150"
    ).all();
    return h.jsonResp({ logs: results });
  }

  return null;
}
