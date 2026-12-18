import { base64ToBytes, BlobError, downloadBlob, uploadBlob } from "./blobs";
import { apnsEnvironments, pushMessage, registerPush, validRegistration } from "./apns";
import { DurableObject } from "cloudflare:workers";
import { ensureAdminSchema, handleAdminRoutes, isRegistrationAllowed, loadServerSettings, validateAccount, validatePasswordStrength } from "./admin";
import {
  API_VERSION,
  RELAY_VERSION,
  SESSION_TTL_MS,
  adminHtmlSecurityHeaders,
  baseSecurityHeaders,
  checkJsonBodySize,
  checkRateLimit,
  cleanupExpiredRelayData,
  constantTimeEqual,
  getClientIp,
  hashSessionToken,
} from "./security";

export interface Env {
  DB: D1Database;
  USER_HUB?: DurableObjectNamespace<UserHubDO>;
  BLOBS_R2?: R2Bucket;
  ENVRA_MODE?: string;
  ENVRA_BOOTSTRAP_TOKEN?: string;
  ENVRA_SERVER_UPDATE_URL?: string;
  ENVRA_DEPLOY_HOOK_URL?: string;
  ENVRA_APNS_TEAM_ID?: string;
  ENVRA_APNS_TOPIC?: string;
  ENVRA_APNS_KEY_ID?: string;
  ENVRA_APNS_PRIVATE_KEY?: string;
  ENVRA_APNS_SANDBOX_KEY_ID?: string;
  ENVRA_APNS_SANDBOX_PRIVATE_KEY?: string;
}

// ============================================================================
// Durable Object: Per-User WebSocket Hub (Hibernation-enabled)
// ============================================================================

export class UserHubDO extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    // Zero-cost Hibernation keepalive: Cloudflare responds "pong" to static "ping"
    // at the edge without waking this Durable Object or billing a request.
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.headers.get("Upgrade") === "websocket") {
      const userId = url.searchParams.get("user_id") ?? "";
      const deviceId = url.searchParams.get("device_id") ?? "";
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.ctx.acceptWebSocket(server);
      server.serializeAttachment({ userId, deviceId });
      server.send(JSON.stringify({ type: "ready", user_id: userId, device_id: deviceId }));
      return new Response(null, { status: 101, webSocket: client });
    }

    if (request.method === "POST" && url.pathname === "/push") {
      const payload = await request.text();
      for (const ws of this.ctx.getWebSockets()) {
        try {
          ws.send(payload);
        } catch {
          // ignore closed socket
        }
      }
      return new Response("ok");
    }

    if (request.method === "POST" && url.pathname === "/disconnect") {
      let targetDeviceId: string | null = null;
      let reason = "signed_out_from_another_device";
      try {
        const body = (await request.json()) as any;
        if (typeof body?.device_id === "string" && body.device_id) {
          targetDeviceId = body.device_id;
        }
        if (typeof body?.reason === "string" && body.reason) {
          reason = body.reason;
        }
      } catch {
        // optional JSON body
      }
      for (const ws of this.ctx.getWebSockets()) {
        try {
          const att = ws.deserializeAttachment() as { userId?: string; deviceId?: string } | null;
          if (targetDeviceId && att?.deviceId !== targetDeviceId) {
            continue;
          }
          ws.send(JSON.stringify({ type: "session_revoked", device_id: att?.deviceId ?? targetDeviceId, reason }));
          ws.close(4001, "session revoked");
        } catch {
          // ignore
        }
      }
      return new Response("ok");
    }

    return new Response("not found", { status: 404 });
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message !== "string") return;
    try {
      const parsed = JSON.parse(message);
      if (parsed?.type === "ping") {
        ws.send(JSON.stringify({ type: "pong", ts: parsed.ts ?? Date.now() }));
      }
    } catch {
      // ignore invalid JSON
    }
  }

  async webSocketClose(ws: WebSocket): Promise<void> {
    try {
      ws.close();
    } catch {
      // ignore
    }
  }
}

// ============================================================================
// Helpers
// ============================================================================

function corsHeaders(): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Blob-Sha256, X-Envra-Client, X-Envra-Api-Version",
  };
}

async function broadcastProfileUpdated(
  env: Env,
  user: { user_id: string; display_name: string; avatar_updated_at_ms?: number }
): Promise<void> {
  const { results } = await env.DB.prepare("SELECT user_id AS uid FROM users WHERE is_disabled = 0")
    .all<{ uid: string }>();
  const targets = Array.from(new Set([user.user_id, ...results.map((r) => r.uid)]));
  await pushToUsers(env, targets, {
    type: "profile_updated",
    user_id: user.user_id,
    display_name: user.display_name,
    avatar_updated_at_ms: Number(user.avatar_updated_at_ms ?? 0),
  });
}

let coreSchemaReady = false;
async function ensureCoreSchema(env: Env): Promise<void> {
  if (coreSchemaReady) return;
  const stmts = [
    `CREATE TABLE IF NOT EXISTS users (
      user_id TEXT PRIMARY KEY,
      account TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      account_identity_pk_b64 TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS devices (
      device_id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      device_name TEXT NOT NULL,
      platform TEXT NOT NULL,
      device_mls_sig_pk_b64 TEXT NOT NULL,
      device_cert_json TEXT NOT NULL,
      last_seen_at_ms INTEGER NOT NULL,
      revoked_at_ms INTEGER
    )`,
    `CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      device_id TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS push_tokens (
      device_id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      session_hash TEXT NOT NULL REFERENCES sessions(token) ON DELETE CASCADE,
      environment TEXT NOT NULL CHECK (environment IN ('sandbox','production')),
      token TEXT NOT NULL,
      language TEXT NOT NULL,
      muted_room_ids TEXT NOT NULL,
      registered_at_ms INTEGER NOT NULL,
      registration_id TEXT NOT NULL,
      UNIQUE (environment, token)
    )`,
    `CREATE INDEX IF NOT EXISTS idx_push_tokens_user ON push_tokens(user_id)`,
    `CREATE INDEX IF NOT EXISTS idx_push_tokens_session ON push_tokens(session_hash)`,
    `CREATE TABLE IF NOT EXISTS user_blocks (
      blocker_user_id TEXT NOT NULL,
      blocked_user_id TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL,
      PRIMARY KEY (blocker_user_id, blocked_user_id)
    )`,
    `CREATE TABLE IF NOT EXISTS contacts (
      user_id TEXT NOT NULL,
      contact_user_id TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL,
      PRIMARY KEY (user_id, contact_user_id)
    )`,
    `CREATE TABLE IF NOT EXISTS workspaces (
      workspace_id TEXT PRIMARY KEY,
      slug TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      invite_code TEXT NOT NULL UNIQUE,
      created_by_user_id TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS workspace_members (
      workspace_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      role TEXT NOT NULL,
      joined_at_ms INTEGER NOT NULL,
      PRIMARY KEY (workspace_id, user_id)
    )`,
    `CREATE TABLE IF NOT EXISTS mls_key_packages (
      kp_id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      endpoint_id TEXT NOT NULL,
      key_package_b64 TEXT NOT NULL,
      consumed_at_ms INTEGER,
      created_at_ms INTEGER NOT NULL
    )`,
    `CREATE INDEX IF NOT EXISTS idx_kp_user_avail ON mls_key_packages(user_id, consumed_at_ms)`,
    `CREATE TABLE IF NOT EXISTS rooms (
      room_id TEXT PRIMARY KEY,
      group_id TEXT NOT NULL UNIQUE,
      room_kind TEXT NOT NULL,
      workspace_id TEXT,
      created_by_user_id TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL
    )`,
    // Existing DMs are discovered through room_members, including legacy
    // duplicates. New DMs reserve their sorted pair in the room creation batch.
    `CREATE TABLE IF NOT EXISTS dm_pairs (
      user_lo TEXT NOT NULL,
      user_hi TEXT NOT NULL,
      room_id TEXT NOT NULL UNIQUE REFERENCES rooms(room_id) ON DELETE CASCADE,
      PRIMARY KEY (user_lo, user_hi)
    )`,
    `CREATE TABLE IF NOT EXISTS room_members (
      room_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      added_at_ms INTEGER NOT NULL,
      PRIMARY KEY (room_id, user_id)
    )`,
    `CREATE TABLE IF NOT EXISTS mls_groups (
      group_id TEXT PRIMARY KEY,
      room_id TEXT NOT NULL UNIQUE,
      current_epoch INTEGER NOT NULL,
      next_seq_id INTEGER NOT NULL,
      group_info_cipher_b64 TEXT
    )`,
    `CREATE TABLE IF NOT EXISTS pending_mls_removals (
      group_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      PRIMARY KEY (group_id, user_id)
    )`,
    // D1 batches cannot branch between statements. Invalidated preconditions
    // abort the batch with this named CHECK. Successful guards never insert.
    `CREATE TABLE IF NOT EXISTS mls_write_guard (
      ok INTEGER NOT NULL CONSTRAINT stale_mls_write CHECK (ok = 1)
    )`,
    `CREATE TABLE IF NOT EXISTS envelopes (
      envelope_id TEXT PRIMARY KEY,
      group_id TEXT NOT NULL,
      epoch INTEGER NOT NULL,
      seq_id INTEGER NOT NULL,
      sender_endpoint_id TEXT NOT NULL,
      msg_type TEXT NOT NULL,
      ciphertext_b64 TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL
    )`,
    `CREATE INDEX IF NOT EXISTS idx_envelopes_group_seq ON envelopes(group_id, seq_id ASC)`,
    `CREATE TABLE IF NOT EXISTS mls_commit_removals (
      envelope_id TEXT PRIMARY KEY REFERENCES envelopes(envelope_id) ON DELETE CASCADE,
      removed_user_ids TEXT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS pending_welcomes (
      welcome_id TEXT PRIMARY KEY,
      group_id TEXT NOT NULL,
      room_id TEXT NOT NULL,
      room_kind TEXT NOT NULL,
      recipient_endpoint_id TEXT NOT NULL,
      recipient_user_id TEXT NOT NULL,
      sender_endpoint_id TEXT NOT NULL,
      welcome_bytes_b64 TEXT NOT NULL,
      epoch INTEGER NOT NULL,
      acked_at_ms INTEGER,
      created_at_ms INTEGER NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS blob_chunks (
      blob_id TEXT NOT NULL,
      chunk_index INTEGER NOT NULL,
      chunk_data TEXT NOT NULL,
      PRIMARY KEY (blob_id, chunk_index)
    )`,
    `CREATE TABLE IF NOT EXISTS blobs (
      blob_id TEXT PRIMARY KEY,
      uploader_user_id TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      ciphertext_size INTEGER NOT NULL,
      ciphertext_b64 TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS contact_requests (
      request_id TEXT PRIMARY KEY,
      from_user_id TEXT NOT NULL,
      to_user_id TEXT NOT NULL,
      message TEXT,
      status TEXT NOT NULL DEFAULT 'pending',
      created_at_ms INTEGER NOT NULL,
      updated_at_ms INTEGER NOT NULL
    )`,
    `CREATE INDEX IF NOT EXISTS idx_contact_requests_to ON contact_requests(to_user_id, status)`,
    `CREATE INDEX IF NOT EXISTS idx_contact_requests_from ON contact_requests(from_user_id, status)`,
    `CREATE INDEX IF NOT EXISTS idx_room_members_user ON room_members(user_id, room_id)`,
    `CREATE INDEX IF NOT EXISTS idx_pending_welcomes_rcpt ON pending_welcomes(recipient_endpoint_id, acked_at_ms)`,
    `CREATE INDEX IF NOT EXISTS idx_devices_user_revoked ON devices(user_id, revoked_at_ms)`,
    `CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)`,
    `CREATE INDEX IF NOT EXISTS idx_blobs_created ON blobs(created_at_ms)`,
    `CREATE INDEX IF NOT EXISTS idx_envelopes_created ON envelopes(created_at_ms)`,
    `CREATE TABLE IF NOT EXISTS bot_claims (
      claim_code TEXT PRIMARY KEY,
      bot_id TEXT NOT NULL,
      room_id TEXT NOT NULL,
      group_id TEXT NOT NULL,
      room_name TEXT NOT NULL,
      bot_name TEXT NOT NULL,
      bot_account TEXT NOT NULL,
      owner_user_id TEXT NOT NULL,
      owner_display_name TEXT,
      status TEXT NOT NULL DEFAULT 'pending',
      poll_secret TEXT,
      bot_device_id TEXT,
      key_package_b64 TEXT,
      mls_sig_pk_b64 TEXT,
      runtime TEXT,
      host_name TEXT,
      welcome_bytes_b64 TEXT,
      bot_relay_token TEXT,
      roster_json TEXT,
      created_at_ms INTEGER NOT NULL,
      expires_at_ms INTEGER NOT NULL,
      updated_at_ms INTEGER NOT NULL
    )`,
    `CREATE INDEX IF NOT EXISTS idx_bot_claims_group_bot ON bot_claims(group_id, bot_id)`,
    `CREATE INDEX IF NOT EXISTS idx_bot_claims_owner_status ON bot_claims(owner_user_id, status)`,
    `CREATE INDEX IF NOT EXISTS idx_bot_claims_expires ON bot_claims(expires_at_ms)`,
    `CREATE TABLE IF NOT EXISTS bot_relay_tokens (
      token TEXT PRIMARY KEY,
      bot_id TEXT NOT NULL,
      bot_device_id TEXT NOT NULL,
      owner_user_id TEXT NOT NULL,
      room_id TEXT NOT NULL,
      group_id TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL,
      revoked_at_ms INTEGER
    )`,
    `CREATE INDEX IF NOT EXISTS idx_bot_relay_tokens_group ON bot_relay_tokens(group_id, revoked_at_ms)`,
    `CREATE INDEX IF NOT EXISTS idx_bot_relay_tokens_bot ON bot_relay_tokens(bot_id, revoked_at_ms)`,
    `CREATE TABLE IF NOT EXISTS cli_auth_sessions (
      code TEXT PRIMARY KEY,
      poll_secret_hash TEXT NOT NULL,
      device_id TEXT NOT NULL,
      device_name TEXT NOT NULL,
      platform TEXT NOT NULL,
      device_mls_sig_pk_b64 TEXT NOT NULL,
      device_cert_json TEXT NOT NULL,
      account_identity_pk_b64 TEXT,
      status TEXT NOT NULL DEFAULT 'pending',
      auth_response_json TEXT,
      created_at_ms INTEGER NOT NULL,
      expires_at_ms INTEGER NOT NULL
    )`,
    `CREATE INDEX IF NOT EXISTS idx_cli_auth_expires ON cli_auth_sessions(expires_at_ms)`,
  ];
  await env.DB.batch(stmts.map((s) => env.DB.prepare(s)));
  try {
    await env.DB.prepare(
      "CREATE UNIQUE INDEX IF NOT EXISTS idx_envelopes_group_seq_unique ON envelopes(group_id, seq_id)"
    ).run();
  } catch {
    // Existing pre-hardening DB may contain duplicate legacy seq_id rows; atomic UPDATE ... RETURNING prevents new ones.
  }
  coreSchemaReady = true;
}

let channelSchemaReady = false;
async function ensureChannelSchema(env: Env): Promise<void> {
  if (channelSchemaReady) return;
  for (const sql of [
    "ALTER TABLE rooms ADD COLUMN room_name TEXT",
    "ALTER TABLE rooms ADD COLUMN invite_code TEXT",
    "ALTER TABLE rooms ADD COLUMN is_system INTEGER NOT NULL DEFAULT 0",
  ]) {
    try {
      await env.DB.prepare(sql).run();
    } catch {
      // column already exists
    }
  }
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS channel_join_requests (
      request_id TEXT PRIMARY KEY,
      room_id TEXT NOT NULL,
      requester_user_id TEXT NOT NULL,
      invited_by_user_id TEXT,
      source TEXT NOT NULL,
      message TEXT,
      status TEXT NOT NULL DEFAULT 'pending',
      created_at_ms INTEGER NOT NULL,
      updated_at_ms INTEGER NOT NULL
    )`
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS idx_cjr_room_status ON channel_join_requests(room_id, status)"
  ).run();
  channelSchemaReady = true;
}

async function ensureSystemChannelAutoJoinCF(env: Env, userId: string): Promise<void> {
  await ensureChannelSchema(env);
  const sysRow = await env.DB.prepare(
    "SELECT room_id FROM rooms WHERE is_system = 1 ORDER BY created_at_ms ASC LIMIT 1"
  ).first<{ room_id: string }>();
  if (!sysRow) return;
  const roomId = sysRow.room_id;

  const already = await env.DB.prepare(
    "SELECT 1 AS ok FROM room_members WHERE room_id = ?1 AND user_id = ?2 LIMIT 1"
  )
    .bind(roomId, userId)
    .first();
  if (already) return;

  const hasKp = await env.DB.prepare(
    "SELECT 1 AS ok FROM mls_key_packages WHERE user_id = ?1 AND consumed_at_ms IS NULL LIMIT 1"
  )
    .bind(userId)
    .first();
  if (!hasKp) return;

  const hasWelcome = await env.DB.prepare(
    "SELECT 1 AS ok FROM pending_welcomes WHERE room_id = ?1 AND recipient_user_id = ?2 AND acked_at_ms IS NULL LIMIT 1"
  )
    .bind(roomId, userId)
    .first();
  if (hasWelcome) return;

  const existingReq = await env.DB.prepare(
    "SELECT request_id FROM channel_join_requests WHERE room_id = ?1 AND requester_user_id = ?2 AND status IN ('auto_approved', 'pending') LIMIT 1"
  )
    .bind(roomId, userId)
    .first<{ request_id: string }>();

  const now = Date.now();
  let requestId = existingReq?.request_id;
  if (!requestId) {
    requestId = newId("cjr");
    await env.DB.prepare(
      `INSERT INTO channel_join_requests(request_id, room_id, requester_user_id, invited_by_user_id, source, message, status, created_at_ms, updated_at_ms)
       VALUES (?1, ?2, ?3, NULL, 'system_auto', NULL, 'auto_approved', ?4, ?4)`
    )
      .bind(requestId, roomId, userId, now)
      .run();
  }

  const { results: members } = await env.DB.prepare(
    "SELECT user_id FROM room_members WHERE room_id = ?1"
  )
    .bind(roomId)
    .all<{ user_id: string }>();
  if (members.length > 0) {
    await pushToUsers(
      env,
      members.map((m) => m.user_id),
      {
        type: "channel_join_request_updated",
        room_id: roomId,
        request_id: requestId,
        auto_approve: true,
      }
    );
  }
}

function generateChannelInviteCode(): string {
  return `ch_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
}

function jsonResp(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...baseSecurityHeaders(), ...corsHeaders(), ...(extraHeaders ?? {}) },
  });
}

function errResp(message: string, status: number, code?: string, retryAfterSec?: number): Response {
  const body: Record<string, unknown> = { error: message };
  if (code) body.code = code;
  if (typeof retryAfterSec === "number") body.retry_after_sec = retryAfterSec;
  const extra: Record<string, string> = {};
  if (typeof retryAfterSec === "number") extra["Retry-After"] = String(retryAfterSec);
  return jsonResp(body, status, extra);
}

function newId(prefix: string): string {
  return `${prefix}_${crypto.randomUUID().replace(/-/g, "")}`;
}

async function hashPassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 100_000, hash: "SHA-256" },
    key,
    256
  );
  const sHex = Array.from(salt, (b) => b.toString(16).padStart(2, "0")).join("");
  const hHex = Array.from(new Uint8Array(bits), (b) => b.toString(16).padStart(2, "0")).join("");
  return `pbkdf2:${sHex}:${hHex}`;
}

async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split(":");
  if (parts.length !== 3 || parts[0] !== "pbkdf2") return false;
  const saltBytes = new Uint8Array(parts[1].match(/.{2}/g)!.map((h) => parseInt(h, 16)));
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: saltBytes, iterations: 100_000, hash: "SHA-256" },
    key,
    256
  );
  const hHex = Array.from(new Uint8Array(bits), (b) => b.toString(16).padStart(2, "0")).join("");
  return constantTimeEqual(hHex, parts[2]);
}

interface AuthSession {
  user_id: string;
  device_id: string;
  session_hash?: string;
  scoped_group_id?: string;
  scoped_room_id?: string;
  quota_user_id: string;
}

async function findDirectRoom(db: D1Database, userId: string, peerId: string) {
  // Prefer legacy DMs with retained application traffic. MLS commits alone
  // don't indicate a conversation, and encrypted traffic is only a hint.
  const row = await db.prepare(
    `SELECT r.room_id, r.group_id, r.room_kind, r.room_name, r.invite_code, r.is_system,
            r.workspace_id, r.created_by_user_id, r.created_at_ms, g.current_epoch
     FROM rooms r
     JOIN mls_groups g ON g.room_id = r.room_id AND g.group_id = r.group_id
     JOIN room_members rm1 ON rm1.room_id = r.room_id AND rm1.user_id = ?1
     JOIN room_members rm2 ON rm2.room_id = r.room_id AND rm2.user_id = ?2
     WHERE r.room_kind = 'dm' AND COALESCE(r.is_system, 0) = 0
       AND NOT EXISTS (SELECT 1 FROM room_members m WHERE m.room_id = r.room_id AND m.user_id NOT IN (?1, ?2))
     ORDER BY EXISTS (SELECT 1 FROM envelopes e WHERE e.group_id = g.group_id AND e.msg_type = 'app') DESC,
              r.created_at_ms, r.room_id
     LIMIT 1`
  ).bind(userId, peerId).first();
  return row && { ...row, is_system: Boolean(row.is_system), member_user_ids: [userId, peerId] };
}

function requireRow(db: D1Database, query: string, ...values: (string | number)[]): D1PreparedStatement {
  return db.prepare(`INSERT INTO mls_write_guard(ok) SELECT 0 WHERE NOT EXISTS (${query})`).bind(...values);
}

// Legacy leave/remove requests cannot author an MLS commit. Revoke access
// immediately, then freeze publication until a surviving device rotates keys.
// For owner-authored commits the human has already been evicted, but enrolled
// standalone bots have separate MLS leaves and may still need a second commit.
function revokeParticipants(
  db: D1Database, roomId: string, groupId: string, users: string[], envelopeId?: string
): D1PreparedStatement[] {
  const ids = JSON.stringify(users);
  const sent = "AND (?3 IS NULL OR EXISTS (SELECT 1 FROM envelopes WHERE envelope_id = ?3))";
  const byOwner = `group_id = ?1 AND owner_user_id IN (SELECT value FROM json_each(?2)) ${sent}`;
  const stmts = [
    db.prepare(
      `INSERT OR IGNORE INTO pending_mls_removals(group_id, user_id)
       SELECT ?1, bot_id FROM (
         SELECT bot_id FROM bot_relay_tokens WHERE ${byOwner} AND revoked_at_ms IS NULL
         UNION SELECT bot_id FROM bot_claims b WHERE ${byOwner}
           AND (status IN ('approved','consumed') OR (status = 'requested' AND EXISTS (
             SELECT 1 FROM pending_welcomes w WHERE w.group_id = b.group_id
               AND w.recipient_endpoint_id = b.bot_id || ':' || b.bot_device_id)))
       ) owned
       WHERE substr(bot_id,1,4) IN ('agt_', 'bot_') AND instr(bot_id, ':') = 0
         AND NOT EXISTS (SELECT 1 FROM bot_relay_tokens t WHERE t.group_id = ?1
           AND t.bot_id = owned.bot_id AND t.revoked_at_ms IS NULL
           AND t.owner_user_id NOT IN (SELECT value FROM json_each(?2)))
         AND NOT EXISTS (SELECT 1 FROM bot_claims c WHERE c.group_id = ?1
           AND c.bot_id = owned.bot_id AND c.owner_user_id NOT IN (SELECT value FROM json_each(?2)))`
    ).bind(groupId, ids, envelopeId ?? null),
    db.prepare(`DELETE FROM bot_relay_tokens WHERE ${byOwner}`).bind(groupId, ids, envelopeId ?? null),
    db.prepare(`DELETE FROM bot_claims WHERE ${byOwner}`).bind(groupId, ids, envelopeId ?? null),
    db.prepare(
      `DELETE FROM pending_welcomes WHERE group_id = ?1 ${sent}
       AND (recipient_user_id IN (SELECT value FROM json_each(?2)) OR
            recipient_user_id IN (SELECT user_id FROM pending_mls_removals WHERE group_id = ?1))`
    ).bind(groupId, ids, envelopeId ?? null),
    db.prepare(
      `DELETE FROM channel_join_requests WHERE room_id = ?1 AND requester_user_id IN (SELECT value FROM json_each(?2))
       AND status IN ('pending','auto_approved') ${sent}`
    ).bind(roomId, ids, envelopeId ?? null),
    db.prepare(
      `DELETE FROM room_members WHERE room_id = ?1 AND user_id IN (SELECT value FROM json_each(?2)) ${sent}`
    ).bind(roomId, ids, envelopeId ?? null),
  ];
  if (!envelopeId) {
    stmts.unshift(db.prepare("INSERT INTO pending_mls_removals(group_id,user_id) VALUES (?1,?2)").bind(groupId, users[0]));
  }
  return stmts;
}

function deleteRoomStatements(db: D1Database, roomId: string, groupId: string, onlyIfEmpty: boolean) {
  const empty = onlyIfEmpty ? " AND NOT EXISTS (SELECT 1 FROM room_members WHERE room_id = ?1)" : "";
  const stmts = ["channel_join_requests", "pending_welcomes", "bot_claims", "bot_relay_tokens"]
    .map(table => db.prepare(`DELETE FROM ${table} WHERE room_id = ?1${empty}`).bind(roomId));
  for (const table of ["envelopes", "pending_mls_removals"]) {
    stmts.push(db.prepare(
      `DELETE FROM ${table} WHERE group_id = ?1 AND (?2 = 0 OR NOT EXISTS (
         SELECT 1 FROM room_members WHERE room_id = ?3))`
    ).bind(groupId, onlyIfEmpty ? 1 : 0, roomId));
  }
  for (const table of ["mls_groups", "room_members", "rooms"]) {
    if (onlyIfEmpty && table === "room_members") continue;
    stmts.push(db.prepare(`DELETE FROM ${table} WHERE room_id = ?1${empty}`).bind(roomId));
  }
  return stmts;
}

async function queueRemoval(db: D1Database, roomId: string, groupId: string, actor: string, target: string) {
  const stmts = [
    requireRow(db, `SELECT 1 FROM rooms r
        JOIN room_members m ON m.room_id = r.room_id AND m.user_id = ?3
        JOIN room_members t ON t.room_id = r.room_id AND t.user_id = ?4
        WHERE r.room_id = ?1 AND r.group_id = ?2 AND r.room_kind != 'dm' AND COALESCE(r.is_system,0) = 0
          AND (?3 = ?4 OR r.created_by_user_id = ?3)`, roomId, groupId, actor, target),
    ...revokeParticipants(db, roomId, groupId, [target]),
  ];
  if (actor === target) {
    stmts.push(
      db.prepare(`UPDATE rooms SET created_by_user_id = (
          SELECT user_id FROM room_members WHERE room_id = ?1 ORDER BY added_at_ms, user_id LIMIT 1)
        WHERE room_id = ?1 AND created_by_user_id = ?2
          AND EXISTS (SELECT 1 FROM room_members WHERE room_id = ?1)`).bind(roomId, actor),
      ...deleteRoomStatements(db, roomId, groupId, true),
    );
  }
  await db.batch(stmts);
}

// Keep the declared removals alongside their commit, so an offline receiver
// can verify the resulting MLS tree exactly as a live receiver would.
async function listEnvelopes(
  db: D1Database, groupId: string, after: "epoch" | "seq_id", value: number
) {
  const { results } = await db.prepare(
    `SELECT e.envelope_id, e.group_id, e.epoch, e.seq_id, e.sender_endpoint_id, e.msg_type,
            e.ciphertext_b64, e.created_at_ms, m.removed_user_ids
       FROM envelopes e LEFT JOIN mls_commit_removals m ON m.envelope_id = e.envelope_id
      WHERE e.group_id = ?1 AND e.${after} > ?2 ORDER BY e.seq_id ASC ${after === "seq_id" ? "LIMIT 500" : ""}`
  ).bind(groupId, value).all<{ removed_user_ids: string | null }>();
  return results.map(({ removed_user_ids, ...envelope }) => removed_user_ids
    ? { ...envelope, removed_user_ids: JSON.parse(removed_user_ids) }
    : envelope);
}

// D1 commits the whole batch or rolls it back. The first INSERT is the epoch
// comparison and obtains the sequence *inside* the transaction. A stale epoch
// inserts nothing, so every dependent write must check this fresh envelope ID.
async function appendEnvelope(
  db: D1Database,
  auth: AuthSession,
  entry: {
    id: string;
    groupId: string;
    roomId: string;
    expectedEpoch: number;
    type: "app" | "commit";
    removed?: string[];
    completingRemoval?: boolean;
    added?: string[];
    recipients?: string[];
    sender: string;
    ciphertext: string;
    now: number;
  },
  commitWrites: D1PreparedStatement[] = []
): Promise<{ epoch: number; seq_id: number } | undefined> {
  const advance = entry.type === "commit" ? 1 : 0;
  const scopedBot = entry.type === "app" && auth.scoped_group_id === entry.groupId && auth.scoped_room_id === entry.roomId;
  const rotating = entry.completingRemoval === true;
  const removed = entry.removed ?? [];
  const barrier = rotating
    ? `(SELECT COUNT(*) FROM pending_mls_removals WHERE group_id = g.group_id) = json_array_length(?12)
       AND NOT EXISTS (SELECT 1 FROM pending_mls_removals WHERE group_id = g.group_id
         AND user_id NOT IN (SELECT value FROM json_each(?12)))`
    : `NOT EXISTS (SELECT 1 FROM pending_mls_removals WHERE group_id = g.group_id)`;
  const normalCommit = entry.type === "commit" && !rotating;
  const commitChecks = normalCommit ? `
         AND (json_array_length(?12) = 0 OR (
           r.created_by_user_id = ?11 AND r.room_kind != 'dm' AND COALESCE(r.is_system,0) = 0
           AND NOT EXISTS (SELECT 1 FROM json_each(?12) WHERE value NOT IN
             (SELECT user_id FROM room_members WHERE room_id = r.room_id))))
         AND (r.created_by_user_id = ?11 OR r.is_system = 1 OR NOT EXISTS (
           SELECT 1 FROM json_each(?13) WHERE value NOT IN (
             SELECT requester_user_id FROM channel_join_requests WHERE room_id = r.room_id AND status = 'auto_approved'
             UNION SELECT user_id FROM room_members WHERE room_id = r.room_id)))
         AND NOT EXISTS (SELECT 1 FROM json_each(?14) e
           WHERE substr(e.value,1,instr(e.value,':')-1) NOT IN (
             SELECT user_id FROM room_members WHERE room_id = r.room_id UNION SELECT value FROM json_each(?13))
           AND NOT EXISTS (SELECT 1 FROM bot_claims b WHERE b.group_id = g.group_id
             AND b.owner_user_id = ?11 AND b.status = 'requested'
             AND substr(b.bot_id,1,4) IN ('bot_','agt_') AND instr(b.bot_id, ':') = 0
             AND b.bot_id || ':' || b.bot_device_id = e.value))` : "";
  const args = entry.type === "commit" ? [JSON.stringify(removed)] : [];
  if (normalCommit) args.push(JSON.stringify(entry.added ?? []), JSON.stringify(entry.recipients ?? []));
  const [insert] = await db.batch<{ epoch: number; seq_id: number }>([
    db.prepare(
      `INSERT INTO envelopes(envelope_id, group_id, epoch, seq_id, sender_endpoint_id, msg_type, ciphertext_b64, created_at_ms)
       SELECT ?1, g.group_id, g.current_epoch + ?2, g.next_seq_id, ?3, ?4, ?5, ?6
       FROM mls_groups g JOIN rooms r ON r.room_id = g.room_id
       WHERE g.group_id = ?7 AND g.room_id = ?8 AND g.current_epoch = ?9
         AND ((?10 = 1 AND EXISTS (SELECT 1 FROM bot_relay_tokens WHERE group_id = g.group_id AND bot_id = ?11 AND revoked_at_ms IS NULL))
           OR (?10 = 0 AND EXISTS (SELECT 1 FROM room_members WHERE room_id = g.room_id AND user_id = ?11)))
         AND ${barrier} ${commitChecks}
       RETURNING epoch, seq_id`
    ).bind(entry.id, advance, entry.sender, entry.type, entry.ciphertext, entry.now,
           entry.groupId, entry.roomId, entry.expectedEpoch, scopedBot ? 1 : 0, auth.user_id, ...args),
    db.prepare(
      `UPDATE mls_groups SET current_epoch = current_epoch + ?1, next_seq_id = next_seq_id + 1
       WHERE group_id = ?2 AND EXISTS (SELECT 1 FROM envelopes WHERE envelope_id = ?3)`
    ).bind(advance, entry.groupId, entry.id),
    ...commitWrites,
  ]);
  return insert.results[0];
}

async function authenticate(request: Request, env: Env, ctx?: ExecutionContext): Promise<AuthSession | null> {
  const auth = request.headers.get("Authorization") ?? "";
  const match = auth.match(/^Bearer\s+(.+)$/i);
  if (!match) return null;
  await ensureAdminSchema(env);
  const rawToken = match[1];
  const tokenHash = await hashSessionToken(rawToken);
  if (rawToken.startsWith("btok_")) {
    const brow = await env.DB.prepare(
      `SELECT b.bot_id, b.bot_device_id, b.owner_user_id, b.room_id, b.group_id, b.revoked_at_ms, u.is_disabled
       FROM bot_relay_tokens b
       JOIN users u ON u.user_id = b.owner_user_id
       WHERE b.token IN (?1, ?2)
       LIMIT 1`
    )
      .bind(tokenHash, rawToken)
      .first<{
        bot_id: string;
        bot_device_id: string;
        owner_user_id: string;
        room_id: string;
        group_id: string;
        revoked_at_ms: number | null;
        is_disabled: number;
      }>();
    if (!brow || Number(brow.is_disabled) !== 0 || (brow.revoked_at_ms !== null && brow.revoked_at_ms !== undefined)) {
      return null;
    }
    return {
      user_id: brow.bot_id,
      device_id: brow.bot_device_id,
      scoped_group_id: brow.group_id,
      scoped_room_id: brow.room_id,
      quota_user_id: brow.owner_user_id,
    };
  }
  const row = await env.DB.prepare(
    `SELECT s.token AS stored_token, s.user_id, s.device_id, s.created_at_ms,
            u.is_disabled, u.last_active_at_ms, d.revoked_at_ms
     FROM sessions s
     JOIN users u ON u.user_id = s.user_id
     LEFT JOIN devices d ON d.device_id = s.device_id AND d.user_id = s.user_id
     WHERE s.token IN (?1, ?2)
     LIMIT 1`
  )
    .bind(tokenHash, rawToken)
    .first<{
      stored_token: string;
      user_id: string;
      device_id: string;
      created_at_ms: number;
      is_disabled: number;
      last_active_at_ms: number;
      revoked_at_ms: number | null;
    }>();
  if (!row || Number(row.is_disabled) !== 0) return null;
  if (row.revoked_at_ms !== null && row.revoked_at_ms !== undefined) return null;
  const now = Date.now();
  if (now - Number(row.created_at_ms ?? 0) > SESSION_TTL_MS) {
    const delPromise = env.DB.prepare("DELETE FROM sessions WHERE token = ?1").bind(row.stored_token).run();
    if (ctx) ctx.waitUntil(delPromise);
    else await delPromise;
    return null;
  }
  const bgTasks: Promise<unknown>[] = [];
  // Transparent zero-downtime migration of legacy plaintext session tokens to SHA-256 hashes
  if (row.stored_token === rawToken) {
    // Device registrations reference only the hash, including on a legacy session's first request.
    await env.DB.prepare("UPDATE sessions SET token = ?1 WHERE token = ?2")
      .bind(tokenHash, rawToken).run();
  }
  if (now - Number(row.last_active_at_ms ?? 0) > 60_000) {
    bgTasks.push(
      env.DB.prepare("UPDATE users SET last_active_at_ms = ?1 WHERE user_id = ?2")
        .bind(now, row.user_id)
        .run()
        .catch(() => {})
    );
  }
  if (bgTasks.length > 0) {
    const combined = Promise.allSettled(bgTasks);
    if (ctx) ctx.waitUntil(combined);
    else await combined;
  }
  return { user_id: row.user_id, device_id: row.device_id, session_hash: tokenHash, quota_user_id: row.user_id };
}

async function activeBotIdsForGroup(env: Env, groupId: string): Promise<string[]> {
  try {
    const { results } = await env.DB.prepare(
      "SELECT DISTINCT bot_id FROM bot_relay_tokens WHERE group_id = ?1 AND revoked_at_ms IS NULL"
    )
      .bind(groupId)
      .all<{ bot_id: string }>();
    return results.map((r) => r.bot_id);
  } catch {
    return [];
  }
}

async function disconnectUser(env: Env, userId: string): Promise<void> {
  if (!env.USER_HUB) return;
  try {
    const id = env.USER_HUB.idFromName(userId);
    const stub = env.USER_HUB.get(id);
    await stub.fetch("https://hub/disconnect", { method: "POST" });
  } catch {
    // ignore
  }
}

async function pushToUsers(env: Env, userIds: string[], frame: unknown): Promise<void> {
  if (!env.USER_HUB) return;
  const payload = JSON.stringify(frame);
  const unique = Array.from(new Set(userIds));
  await Promise.allSettled(
    unique.map(async (uid) => {
      const id = env.USER_HUB!.idFromName(uid);
      const stub = env.USER_HUB!.get(id);
      await stub.fetch("https://hub/push", { method: "POST", body: payload });
    })
  );
}

function renderMissingDbSetupPage(request: Request): Response {
  const zh = /^zh\b/i.test(request.headers.get("Accept-Language") ?? "");
  const html = `<!doctype html>
<html lang="${zh ? "zh-CN" : "en"}">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Envra · Bind D1 Database</title>
<style>
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; background:#f5f5f4; color:#151517; display:grid; place-items:center; min-height:100vh; padding:24px; }
  .card { max-width:520px; width:100%; background:#fff; border:1px solid rgba(0,0,0,.09); border-radius:20px; padding:30px; box-shadow:0 16px 40px rgba(0,0,0,.06); }
  .badge { display:inline-block; font-size:11px; font-weight:600; background:#151517; color:#fff; padding:4px 10px; border-radius:999px; margin-bottom:14px; }
  h1 { margin:0 0 8px; font-size:21px; }
  p { margin:0 0 18px; color:#57575e; font-size:14px; line-height:1.6; }
  ol { margin:0 0 22px; padding-left:20px; font-size:14px; line-height:1.75; }
  code { background:#f0f0ee; padding:2px 6px; border-radius:6px; font-family:ui-monospace,SFMono-Regular,monospace; font-size:12.5px; color:#111; }
  .btn { display:inline-block; background:#151517; color:#fff; border:none; border-radius:999px; padding:10px 20px; font-size:13.5px; font-weight:600; cursor:pointer; text-decoration:none; }
</style>
</head>
<body>
  <div class="card">
    <div class="badge">Envra Self-Hosted</div>
    <h1>${zh ? "绑定 D1 数据库" : "Connect a D1 database"}</h1>
    <p>${zh ? "请在 Cloudflare 控制台完成以下设置，然后重新打开管理后台。" : "Finish setup in the Cloudflare dashboard, then reopen the admin console."}</p>
    <ol>
      <li>${zh ? "为新工作区创建 D1 数据库。已有工作区请使用原数据库。" : "Create a D1 database for a new workspace or select your existing database."}</li>
      <li>${zh ? "在此 Worker 的 Bindings 中添加 D1 绑定，名称填" : "Under the Worker's Bindings, add the D1 database as"} <code>DB</code>.</li>
      <li>${zh ? "如需使用 R2，绑定私有存储桶，名称填" : "For R2 storage, bind a private bucket as"} <code>BLOBS_R2</code>.</li>
      <li>${zh ? "首次创建管理员时，请生成高强度随机令牌并保存为 Worker Secret" : "For first-time admin setup, generate a random token and save it as the Worker secret"} <code>ENVRA_BOOTSTRAP_TOKEN</code>.</li>
      <li>${zh ? "部署更改。首次设置时在管理后台输入令牌。" : "Deploy the changes. Enter the token in the admin console during first-time setup."}</li>
    </ol>
    <a class="btn" href="/admin">${zh ? "重新打开管理后台" : "Reopen admin console"}</a>
  </div>
</body>
</html>`;
  return new Response(html, { headers: adminHtmlSecurityHeaders() });
}

// ============================================================================
// Worker Entrypoint
// ============================================================================

let lastCleanupRunMs = 0;

async function runRelayCleanup(env: Env, scheduled: boolean): Promise<void> {
  if (!env.DB) return;
  const now = Date.now();
  if (!scheduled && now - lastCleanupRunMs < 30 * 60 * 1000) return;
  lastCleanupRunMs = now;
  await ensureCoreSchema(env);
  const settings = await loadServerSettings(env);
  await cleanupExpiredRelayData(env, settings.message_retention_days);
}

export default {
  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(runRelayCleanup(env, true));
  },

  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: { ...baseSecurityHeaders(), ...corsHeaders() } });
    }

    const url = new URL(request.url);
    const path = url.pathname;
    const clientIp = getClientIp(request);

    // Enforce 4 MB body size cap on all standard JSON routes (only /v1/blobs* allows large binary payloads)
    if (
      request.method !== "GET" &&
      request.method !== "HEAD" &&
      !path.startsWith("/v1/blobs") &&
      !checkJsonBodySize(request)
    ) {
      return errResp("Request payload exceeds maximum allowed size (4 MB).", 413, "payload_too_large");
    }

    try {
      if (path === "/" && (request.method === "GET" || request.method === "HEAD")) {
        const mode = (env.ENVRA_MODE ?? "self_hosted").trim().toLowerCase();
        if (mode !== "cloud") {
          return new Response(null, { status: 302, headers: { Location: "/admin", ...baseSecurityHeaders() } });
        }
        return jsonResp({ status: "ok", service: "envra-relay-cloudflare", relay_version: RELAY_VERSION, api_version: API_VERSION });
      }

      if (path === "/health" || path === "/healthz") {
        if (env.DB) {
          ctx.waitUntil(runRelayCleanup(env, false).catch(() => {}));
        }
        return jsonResp({
          status: "ok",
          ok: true,
          service: "envra-relay-cloudflare",
          relay_version: RELAY_VERSION,
          api_version: API_VERSION,
          has_db: Boolean(env.DB),
          has_r2: Boolean(env.BLOBS_R2),
          has_ws: Boolean(env.USER_HUB),
        });
      }

      if (!env.DB) {
        if (path === "/admin" || path === "/admin/" || path === "/") {
          return renderMissingDbSetupPage(request);
        }
        return errResp("D1 database binding 'DB' is not configured yet. Open /admin in a browser for setup instructions.", 503, "service_unavailable");
      }

      await ensureCoreSchema(env);

      const adminRes = await handleAdminRoutes(request, env, url, {
        jsonResp,
        errResp,
        corsHeaders,
        newId,
        hashPassword,
        verifyPassword,
        authenticate: (r, e) => authenticate(r, e, ctx),
        disconnectUser,
      });
      if (adminRes) return adminRes;

      if (path === "/v1/ws") {
        if (!env.USER_HUB) {
          return errResp("WebSocket Durable Object not bound; using HTTP sync polling.", 503, "service_unavailable");
        }
        await ensureAdminSchema(env);
        const rawToken = url.searchParams.get("token") ?? "";
        if (!rawToken) return errResp("invalid session token", 401, "unauthorized");
        const tokenHash = await hashSessionToken(rawToken);
        let wsUserId: string | null = null;
        let wsDeviceId: string | null = null;
        if (rawToken.startsWith("btok_")) {
          const brow = await env.DB.prepare(
            `SELECT b.bot_id, b.bot_device_id, b.revoked_at_ms, u.is_disabled
             FROM bot_relay_tokens b
             JOIN users u ON u.user_id = b.owner_user_id
             WHERE b.token IN (?1, ?2)
             LIMIT 1`
          )
            .bind(tokenHash, rawToken)
            .first<{ bot_id: string; bot_device_id: string; revoked_at_ms: number | null; is_disabled: number }>();
          if (!brow || Number(brow.is_disabled) !== 0 || (brow.revoked_at_ms !== null && brow.revoked_at_ms !== undefined)) {
            return errResp("invalid or revoked bot token", 401, "unauthorized");
          }
          wsUserId = brow.bot_id;
          wsDeviceId = brow.bot_device_id;
        } else {
          const row = await env.DB.prepare(
            `SELECT s.user_id, s.device_id, s.created_at_ms, u.is_disabled, d.revoked_at_ms
             FROM sessions s
             JOIN users u ON u.user_id = s.user_id
             LEFT JOIN devices d ON d.device_id = s.device_id AND d.user_id = s.user_id
             WHERE s.token IN (?1, ?2)
             LIMIT 1`
          )
            .bind(tokenHash, rawToken)
            .first<{ user_id: string; device_id: string; created_at_ms: number; is_disabled: number; revoked_at_ms: number | null }>();
          if (
            !row ||
            Number(row.is_disabled) !== 0 ||
            (row.revoked_at_ms !== null && row.revoked_at_ms !== undefined) ||
            Date.now() - Number(row.created_at_ms ?? 0) > SESSION_TTL_MS
          ) {
            return errResp("invalid session token", 401, "unauthorized");
          }
          wsUserId = row.user_id;
          wsDeviceId = row.device_id;
        }
        const hubId = env.USER_HUB.idFromName(wsUserId);
        const stub = env.USER_HUB.get(hubId);
        const wsUrl = new URL(request.url);
        wsUrl.searchParams.set("user_id", wsUserId);
        wsUrl.searchParams.set("device_id", wsDeviceId);
        return stub.fetch(new Request(wsUrl.toString(), request));
      }

      if (path === "/v1/auth/register" && request.method === "POST") {
        const rlReg = checkRateLimit(`register:ip:${clientIp}`, 5, 15 * 60_000);
        if (!rlReg.allowed) {
          return errResp(`Too many registration attempts. Try again in ${rlReg.retryAfterSec}s.`, 429, "rate_limited", rlReg.retryAfterSec);
        }
        if (!(await isRegistrationAllowed(env))) {
          return errResp("Self-registration is disabled on this server. Contact your administrator.", 403, "forbidden");
        }
        const req = (await request.json()) as any;
        const account = String(req.account ?? "").trim().toLowerCase();
        const deviceId = String(req.device_id ?? "").trim();
        if (!deviceId) return errResp("device_id is required", 400);
        const password = String(req.password ?? "");
        const accountErr = validateAccount(account);
        if (accountErr) return errResp(accountErr, 400);
        const pwErr = validatePasswordStrength(password);
        if (pwErr) return errResp(pwErr, 400);
        const existing = await env.DB.prepare("SELECT user_id FROM users WHERE lower(account) = ?1")
          .bind(account)
          .first();
        if (existing) return errResp(`Account '@${account}' is already registered`, 409);

        const userId = newId("usr");
        const now = Date.now();
        const pwHash = await hashPassword(password);
        const cert = { ...req.device_cert, user_id: userId };
        const token = `tok_${crypto.randomUUID().replace(/-/g, "")}`;

        await env.DB.batch([
          env.DB.prepare(
            "INSERT INTO users(user_id, account, display_name, password_hash, account_identity_pk_b64, created_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
          ).bind(userId, account, String(req.display_name ?? account).trim(), pwHash, req.account_identity_pk_b64, now),
          env.DB.prepare(
            "INSERT INTO devices(device_id, user_id, device_name, platform, device_mls_sig_pk_b64, device_cert_json, last_seen_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
          ).bind(req.device_id, userId, req.device_name, req.platform, req.device_mls_sig_pk_b64, JSON.stringify(cert), now),
          env.DB.prepare("INSERT INTO sessions(token, user_id, device_id, created_at_ms) VALUES (?1, ?2, ?3, ?4)").bind(
            await hashSessionToken(token),
            userId,
            req.device_id,
            now
          ),
        ]);

        return jsonResp({
          user_id: userId,
          account,
          display_name: String(req.display_name ?? account).trim(),
          device_id: req.device_id,
          token,
          account_identity_pk_b64: req.account_identity_pk_b64,
          must_change_password: false,
          avatar_updated_at_ms: 0,
        });
      }

      if (path === "/v1/auth/login" && request.method === "POST") {
        const rlIp = checkRateLimit(`login:ip:${clientIp}`, 15, 5 * 60_000);
        if (!rlIp.allowed) {
          return errResp(`Too many login attempts. Try again in ${rlIp.retryAfterSec}s.`, 429, "rate_limited", rlIp.retryAfterSec);
        }
        await ensureAdminSchema(env);
        const req = (await request.json()) as any;
        const account = String(req.account ?? "").trim().toLowerCase();
        const rlAccount = checkRateLimit(`login:account:${account}`, 10, 5 * 60_000);
        if (!rlAccount.allowed) {
          return errResp(`Too many login attempts for this account. Try again in ${rlAccount.retryAfterSec}s.`, 429, "rate_limited", rlAccount.retryAfterSec);
        }
        const deviceId = String(req.device_id ?? "").trim();
        if (!deviceId) return errResp("device_id is required", 400);
        const row = await env.DB.prepare(
          "SELECT user_id, display_name, password_hash, account_identity_pk_b64, is_disabled, must_change_password, COALESCE(avatar_updated_at_ms, 0) AS avatar_updated_at_ms FROM users WHERE account = ?1"
        )
          .bind(account)
          .first<any>();
        if (!row) return errResp("invalid account or password", 401, "unauthorized");
        if (Number(row.is_disabled) !== 0) {
          return errResp("This account has been disabled by an administrator.", 403, "forbidden");
        }
        if (!(await verifyPassword(String(req.password ?? ""), row.password_hash))) {
          return errResp("invalid account or password", 401, "unauthorized");
        }
        const now = Date.now();
        let pkB64 = String(row.account_identity_pk_b64 ?? "");
        const wasUnactivated = !pkB64;
        const stmts: D1PreparedStatement[] = [];
        if (!pkB64 && typeof req.account_identity_pk_b64 === "string" && req.account_identity_pk_b64.trim()) {
          pkB64 = req.account_identity_pk_b64.trim();
          stmts.push(
            env.DB.prepare("UPDATE users SET account_identity_pk_b64 = ?1 WHERE user_id = ?2").bind(pkB64, row.user_id)
          );
        }
        stmts.push(
          env.DB.prepare("UPDATE users SET last_active_at_ms = ?1 WHERE user_id = ?2").bind(now, row.user_id)
        );
        const cert = { ...req.device_cert, user_id: row.user_id };
        const token = `tok_${crypto.randomUUID().replace(/-/g, "")}`;

        stmts.push(
          env.DB.prepare(
            `INSERT INTO devices(device_id, user_id, device_name, platform, device_mls_sig_pk_b64, device_cert_json, last_seen_at_ms, revoked_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)
             ON CONFLICT(device_id) DO UPDATE SET
               device_name = excluded.device_name,
               device_mls_sig_pk_b64 = excluded.device_mls_sig_pk_b64,
               device_cert_json = excluded.device_cert_json,
               last_seen_at_ms = excluded.last_seen_at_ms,
               revoked_at_ms = NULL`
          ).bind(req.device_id, row.user_id, req.device_name, req.platform, req.device_mls_sig_pk_b64, JSON.stringify(cert), now),
          env.DB.prepare("INSERT INTO sessions(token, user_id, device_id, created_at_ms) VALUES (?1, ?2, ?3, ?4)").bind(
            await hashSessionToken(token),
            row.user_id,
            req.device_id,
            now
          )
        );
        await env.DB.batch(stmts);

        if (wasUnactivated && pkB64) {
          await broadcastProfileUpdated(env, {
            user_id: row.user_id,
            display_name: row.display_name,
            avatar_updated_at_ms: Number(row.avatar_updated_at_ms ?? 0),
          });
        }

        return jsonResp({
          user_id: row.user_id,
          account,
          display_name: row.display_name,
          device_id: req.device_id,
          token,
          account_identity_pk_b64: pkB64,
          must_change_password: Number(row.must_change_password) !== 0,
          avatar_updated_at_ms: Number(row.avatar_updated_at_ms ?? 0),
        });
      }

      // Personal Agent Reverse-Pairing (CLI unauthenticated start & secret-protected poll)
      if (path === "/v1/agent-pairing/sessions" && request.method === "POST") {
        const rlPair = checkRateLimit(`pair:ip:${clientIp}`, 20, 5 * 60_000);
        if (!rlPair.allowed) {
          return errResp(`Too many pairing requests. Try again in ${rlPair.retryAfterSec}s.`, 429, "rate_limited", rlPair.retryAfterSec);
        }
        await ensureAgentPairingSchema(env);
        const req = (await request.json().catch(() => ({}))) as {
          agent_name?: string;
          runtime?: string;
          host_name?: string;
        };
        const now = Date.now();
        const expiresAt = now + 10 * 60 * 1000;
        const rtRaw = (req.runtime ?? "custom").trim().toLowerCase();
        const runtime = rtRaw === "hermes" || rtRaw === "openclaw" ? rtRaw : "custom";
        const defaultName = runtime === "hermes" ? "My Hermes" : runtime === "openclaw" ? "My OpenClaw" : "My Agent";
        const agentName = ((req.agent_name ?? "").trim() || defaultName).slice(0, 48);
        const hostName = (req.host_name ?? "").trim().slice(0, 64) || null;
        const pairingCode = generatePairingCode();
        const pollSecret = `ps_${crypto.randomUUID().replace(/-/g, "")}${crypto.randomUUID().replace(/-/g, "")}`;
        await env.DB.prepare("DELETE FROM agent_pairing_sessions WHERE expires_at_ms < ?1").bind(now).run();
        await env.DB.prepare(
          `INSERT INTO agent_pairing_sessions(pairing_code, poll_secret, agent_name, runtime, host_name, status, created_at_ms, expires_at_ms)
           VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7)`
        )
          .bind(pairingCode, pollSecret, agentName, runtime, hostName, now, expiresAt)
          .run();
        return jsonResp({ pairing_code: pairingCode, poll_secret: pollSecret, expires_at_ms: expiresAt });
      }

      const pairingPollMatch = path.match(/^\/v1\/agent-pairing\/sessions\/([^/]+)$/);
      if (pairingPollMatch && request.method === "GET") {
        await ensureAgentPairingSchema(env);
        const norm = normalizePairingCode(decodeURIComponent(pairingPollMatch[1]));
        const secret = url.searchParams.get("secret") ?? "";
        const row = await env.DB.prepare(
          `SELECT pairing_code, poll_secret, agent_name, runtime, status, owner_user_id,
                  agent_id, room_id, agent_token, daemon_socket_path, expires_at_ms
           FROM agent_pairing_sessions WHERE pairing_code = ?1`
        )
          .bind(norm)
          .first<any>();
        if (!row) return errResp("pairing session not found or expired", 404);
        if (row.poll_secret !== secret) return errResp("invalid pairing poll secret", 403);
        const status = Date.now() > Number(row.expires_at_ms) ? "expired" : row.status;
        return jsonResp({
          status,
          pairing_code: row.pairing_code,
          agent_name: row.agent_name,
          runtime: row.runtime,
          owner_user_id: row.owner_user_id ?? null,
          agent_id: row.agent_id ?? null,
          room_id: row.room_id ?? null,
          agent_token: row.agent_token ?? null,
          daemon_socket_path: row.daemon_socket_path ?? null,
          expires_at_ms: Number(row.expires_at_ms),
        });
      }

      // ---- Unauthenticated Standalone Group Bot Claim endpoints (proof-of-possession = claim_code / poll_secret) ----
      const botClaimInfoMatch = path.match(/^\/v1\/bot-claims\/([^/]+)\/info$/);
      if (botClaimInfoMatch && request.method === "GET") {
        const rl = checkRateLimit(`botclaim:ip:${clientIp}`, 30, 10 * 60_000);
        if (!rl.allowed) return errResp(`Too many requests. Retry in ${rl.retryAfterSec}s.`, 429, "rate_limited", rl.retryAfterSec);
        const claimCode = decodeURIComponent(botClaimInfoMatch[1]).trim();
        const row = await env.DB.prepare(
          "SELECT claim_code, bot_id, room_id, group_id, room_name, bot_name, bot_account, status, expires_at_ms FROM bot_claims WHERE claim_code = ?1"
        )
          .bind(claimCode)
          .first<any>();
        if (!row) return errResp("Claim ID not found", 404);
        if (row.status === "consumed") return errResp("Claim ID has already been used", 409);
        return jsonResp({
          claim_code: row.claim_code,
          bot_id: row.bot_id,
          room_id: row.room_id,
          group_id: row.group_id,
          room_name: row.room_name,
          bot_name: row.bot_name,
          bot_account: row.bot_account,
          status: row.status,
          expires_at_ms: Number(row.expires_at_ms),
        });
      }

      const botClaimReqMatch = path.match(/^\/v1\/bot-claims\/([^/]+)\/request$/);
      if (botClaimReqMatch && request.method === "POST") {
        const rl = checkRateLimit(`botclaim:ip:${clientIp}`, 30, 10 * 60_000);
        if (!rl.allowed) return errResp(`Too many requests. Retry in ${rl.retryAfterSec}s.`, 429, "rate_limited", rl.retryAfterSec);
        const claimCode = decodeURIComponent(botClaimReqMatch[1]).trim();
        const req = (await request.json()) as any;
        const botDeviceId = String(req.bot_device_id ?? "").trim();
        const keyPackageB64 = String(req.key_package_b64 ?? "").trim();
        const mlsSigPkB64 = String(req.mls_sig_pk_b64 ?? "").trim();
        if (!botDeviceId || !keyPackageB64) return errResp("bot_device_id and key_package_b64 are required", 400);
        const row = await env.DB.prepare(
          "SELECT claim_code, bot_id, room_id, group_id, room_name, bot_name, bot_account, owner_user_id, status, expires_at_ms FROM bot_claims WHERE claim_code = ?1"
        )
          .bind(claimCode)
          .first<any>();
        if (!row) return errResp("Claim ID not found", 404);
        const now = Date.now();
        if (row.status !== "pending" && row.status !== "requested") return errResp("Claim ID has already been claimed", 409);
        const pollSecret = newId("bsec");
        const runtime = req.runtime ? String(req.runtime).trim() : null;
        const hostName = req.host_name ? String(req.host_name).trim() : null;
        await env.DB.prepare(
          `UPDATE bot_claims
           SET status = 'requested', poll_secret = ?1, bot_device_id = ?2, key_package_b64 = ?3,
               mls_sig_pk_b64 = ?4, runtime = ?5, host_name = ?6, updated_at_ms = ?7
           WHERE claim_code = ?8 AND status IN ('pending', 'requested')`
        )
          .bind(pollSecret, botDeviceId, keyPackageB64, mlsSigPkB64, runtime, hostName, now, claimCode)
          .run();
        ctx.waitUntil(
          pushToUsers(env, [row.owner_user_id], {
            type: "bot_claim_requested",
            claim_code: claimCode,
            bot_id: row.bot_id,
            room_id: row.room_id,
            group_id: row.group_id,
            bot_device_id: botDeviceId,
            key_package_b64: keyPackageB64,
            runtime,
            host_name: hostName,
          })
        );
        return jsonResp({
          status: "requested",
          claim_code: claimCode,
          poll_secret: pollSecret,
          bot_id: row.bot_id,
          room_id: row.room_id,
          group_id: row.group_id,
          room_name: row.room_name,
          bot_name: row.bot_name,
          bot_account: row.bot_account,
          expires_at_ms: Number(row.expires_at_ms),
        });
      }

      const botClaimPollMatch = path.match(/^\/v1\/bot-claims\/([^/]+)\/poll$/);
      if (botClaimPollMatch && request.method === "GET") {
        const claimCode = decodeURIComponent(botClaimPollMatch[1]).trim();
        const secret = (url.searchParams.get("secret") ?? "").trim();
        if (!secret) return errResp("missing poll secret", 401);
        const row = await env.DB.prepare(
          `SELECT claim_code, bot_id, room_id, group_id, room_name, bot_name, bot_account,
                  owner_user_id, owner_display_name, status, poll_secret, welcome_bytes_b64,
                  bot_relay_token, roster_json, expires_at_ms
           FROM bot_claims WHERE claim_code = ?1`
        )
          .bind(claimCode)
          .first<any>();
        if (!row) return errResp("Claim ID not found", 404);
        if (!row.poll_secret || !constantTimeEqual(String(row.poll_secret), secret)) {
          return errResp("invalid poll secret", 401);
        }
        const now = Date.now();
        const status = String(row.status);
        let botRelayToken: string | null = null;
        let welcomeBytesB64: string | null = null;
        let roster: any[] = [];
        if (status === "approved") {
          botRelayToken = row.bot_relay_token ?? null;
          welcomeBytesB64 = row.welcome_bytes_b64 ?? null;
          try {
            roster = row.roster_json ? JSON.parse(row.roster_json) : [];
          } catch {
            roster = [];
          }
          await env.DB.prepare(
            "UPDATE bot_claims SET status = 'consumed', bot_relay_token = NULL, welcome_bytes_b64 = NULL, updated_at_ms = ?1 WHERE claim_code = ?2"
          )
            .bind(now, claimCode)
            .run();
        }
        return jsonResp({
          status,
          claim_code: row.claim_code,
          bot_id: row.bot_id,
          room_id: row.room_id,
          group_id: row.group_id,
          room_name: row.room_name,
          bot_name: row.bot_name,
          bot_account: row.bot_account,
          owner_user_id: status === "approved" ? row.owner_user_id : null,
          owner_display_name: status === "approved" ? (row.owner_display_name ?? null) : null,
          bot_relay_token: botRelayToken,
          welcome_bytes_b64: welcomeBytesB64,
          roster,
          expires_at_ms: Number(row.expires_at_ms),
        });
      }

      // ---- Unauthenticated CLI Device Auth endpoints (proof-of-possession = poll_secret) ----
      if (path === "/v1/cli-auth/start" && request.method === "POST") {
        const rl = checkRateLimit(`cliauth:ip:${clientIp}`, 25, 10 * 60_000);
        if (!rl.allowed) {
          return errResp(`Too many requests. Retry in ${rl.retryAfterSec}s.`, 429, "rate_limited", rl.retryAfterSec);
        }
        const req = (await request.json()) as any;
        const deviceId = String(req.device_id ?? "").trim();
        const deviceName = String(req.device_name ?? "Envra CLI").trim().slice(0, 80) || "Envra CLI";
        const platform = String(req.platform ?? "cli").trim().slice(0, 32) || "cli";
        const sigPk = String(req.device_mls_sig_pk_b64 ?? "").trim();
        if (!deviceId || !sigPk || !req.device_cert) {
          return errResp("device_id, device_mls_sig_pk_b64, and device_cert are required", 400);
        }
        const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        const randBytes = new Uint8Array(8);
        crypto.getRandomValues(randBytes);
        let rawCode = "";
        for (let i = 0; i < 8; i++) rawCode += alphabet[randBytes[i] % alphabet.length];
        const code = `${rawCode.slice(0, 4)}-${rawCode.slice(4)}`;
        const pollSecret = `cs_${crypto.randomUUID().replace(/-/g, "")}${crypto.randomUUID().replace(/-/g, "")}`;
        const pollSecretHash = await hashSessionToken(pollSecret);
        const now = Date.now();
        const expiresAtMs = now + 5 * 60_000;

        await env.DB.prepare(
          `INSERT INTO cli_auth_sessions(
             code, poll_secret_hash, device_id, device_name, platform,
             device_mls_sig_pk_b64, device_cert_json, account_identity_pk_b64,
             status, created_at_ms, expires_at_ms
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9, ?10)`
        )
          .bind(
            code,
            pollSecretHash,
            deviceId,
            deviceName,
            platform,
            sigPk,
            JSON.stringify(req.device_cert),
            typeof req.account_identity_pk_b64 === "string" ? req.account_identity_pk_b64.trim() : null,
            now,
            expiresAtMs
          )
          .run();

        return jsonResp({ code, poll_secret: pollSecret, expires_at_ms: expiresAtMs });
      }

      const cliAuthPollMatch = path.match(/^\/v1\/cli-auth\/([^/]+)\/poll$/);
      if (cliAuthPollMatch && request.method === "GET") {
        const code = decodeURIComponent(cliAuthPollMatch[1]).trim().toUpperCase();
        const secret = (url.searchParams.get("secret") ?? "").trim();
        if (!secret) return errResp("missing poll secret", 401);
        const row = await env.DB.prepare("SELECT * FROM cli_auth_sessions WHERE code = ?1")
          .bind(code)
          .first<any>();
        if (!row) return errResp("CLI login code not found", 404);
        const secretHash = await hashSessionToken(secret);
        if (secretHash !== String(row.poll_secret_hash)) {
          return errResp("invalid poll secret", 401);
        }
        const now = Date.now();
        if (Number(row.expires_at_ms) < now) {
          return errResp("CLI login code expired", 410);
        }
        const status = String(row.status);
        let authPayload: any = null;
        if (status === "approved" && row.auth_response_json) {
          try {
            authPayload = JSON.parse(String(row.auth_response_json));
          } catch {
            authPayload = null;
          }
          await env.DB.prepare(
            "UPDATE cli_auth_sessions SET status = 'consumed', auth_response_json = NULL WHERE code = ?1"
          )
            .bind(code)
            .run();
        }
        return jsonResp({
          status,
          code: row.code,
          auth: authPayload,
          expires_at_ms: Number(row.expires_at_ms),
        });
      }

      const auth = await authenticate(request, env, ctx);
      if (!auth) return errResp("unauthorized", 401, "unauthorized");

      // Strict least-privilege firewall for Room-Scoped Standalone Bot tokens
      if (auth.scoped_group_id) {
        const gEnc = encodeURIComponent(auth.scoped_group_id);
        const rEnc = encodeURIComponent(auth.scoped_room_id ?? "");
        const botAllowed =
          (path === `/v1/groups/${gEnc}/messages` && request.method === "POST") ||
          (path === `/v1/groups/${auth.scoped_group_id}/messages` && request.method === "POST") ||
          (path === `/v1/groups/${gEnc}/envelopes` && request.method === "GET") ||
          (path === `/v1/groups/${auth.scoped_group_id}/envelopes` && request.method === "GET") ||
          (path === `/v1/rooms/${rEnc}/members` && request.method === "GET") ||
          (path === `/v1/rooms/${auth.scoped_room_id}/members` && request.method === "GET") ||
          path.startsWith("/v1/blobs");
        if (!botAllowed) {
          return errResp("bot token is scoped to a single channel", 403, "forbidden");
        }
      }

      // ---- Authenticated User approval endpoints for CLI Device Auth ----
      const cliAuthPreviewMatch = path.match(/^\/v1\/cli-auth\/([^/]+)\/preview$/);
      if (cliAuthPreviewMatch && request.method === "GET") {
        const code = decodeURIComponent(cliAuthPreviewMatch[1]).trim().toUpperCase();
        const row = await env.DB.prepare("SELECT * FROM cli_auth_sessions WHERE code = ?1")
          .bind(code)
          .first<any>();
        if (!row) return errResp("CLI login code not found", 404);
        if (Number(row.expires_at_ms) < Date.now()) {
          return errResp("CLI login code expired", 410);
        }
        return jsonResp({
          code: row.code,
          device_id: row.device_id,
          device_name: row.device_name,
          platform: row.platform,
          status: row.status,
          expires_at_ms: Number(row.expires_at_ms),
        });
      }

      const cliAuthApproveMatch = path.match(/^\/v1\/cli-auth\/([^/]+)\/approve$/);
      if (cliAuthApproveMatch && request.method === "POST") {
        const code = decodeURIComponent(cliAuthApproveMatch[1]).trim().toUpperCase();
        const row = await env.DB.prepare("SELECT * FROM cli_auth_sessions WHERE code = ?1")
          .bind(code)
          .first<any>();
        if (!row) return errResp("CLI login code not found", 404);
        const now = Date.now();
        if (Number(row.expires_at_ms) < now) {
          return errResp("CLI login code expired", 410);
        }
        if (String(row.status) !== "pending") {
          return errResp("CLI login code has already been used", 409);
        }
        const userRow = await env.DB.prepare(
          "SELECT user_id, account, display_name, account_identity_pk_b64, is_disabled, must_change_password, COALESCE(avatar_updated_at_ms, 0) AS avatar_updated_at_ms FROM users WHERE user_id = ?1"
        )
          .bind(auth.user_id)
          .first<any>();
        if (!userRow || Number(userRow.is_disabled) !== 0) {
          return errResp("account unavailable", 403);
        }
        let cert: any = {};
        try {
          cert = JSON.parse(String(row.device_cert_json));
        } catch {}
        cert.user_id = userRow.user_id;
        const token = `tok_${crypto.randomUUID().replace(/-/g, "")}`;
        const authResponse = {
          user_id: userRow.user_id,
          account: userRow.account,
          display_name: userRow.display_name,
          device_id: row.device_id,
          token,
          account_identity_pk_b64: String(userRow.account_identity_pk_b64 ?? ""),
          must_change_password: Number(userRow.must_change_password) !== 0,
          avatar_updated_at_ms: Number(userRow.avatar_updated_at_ms ?? 0),
        };
        await env.DB.batch([
          env.DB.prepare(
            `INSERT INTO devices(device_id, user_id, device_name, platform, device_mls_sig_pk_b64, device_cert_json, last_seen_at_ms, revoked_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)
             ON CONFLICT(device_id) DO UPDATE SET
               device_name = excluded.device_name,
               device_mls_sig_pk_b64 = excluded.device_mls_sig_pk_b64,
               device_cert_json = excluded.device_cert_json,
               last_seen_at_ms = excluded.last_seen_at_ms,
               revoked_at_ms = NULL`
          ).bind(
            row.device_id,
            userRow.user_id,
            row.device_name,
            row.platform,
            row.device_mls_sig_pk_b64,
            JSON.stringify(cert),
            now
          ),
          env.DB.prepare(
            "INSERT INTO sessions(token, user_id, device_id, created_at_ms) VALUES (?1, ?2, ?3, ?4)"
          ).bind(await hashSessionToken(token), userRow.user_id, row.device_id, now),
          env.DB.prepare(
            "UPDATE cli_auth_sessions SET status = 'approved', auth_response_json = ?1 WHERE code = ?2"
          ).bind(JSON.stringify(authResponse), code),
        ]);
        return jsonResp({
          code: row.code,
          device_id: row.device_id,
          device_name: row.device_name,
          platform: row.platform,
          status: "approved",
          expires_at_ms: Number(row.expires_at_ms),
        });
      }

      // ---- Owner-Authenticated Standalone Group Bot Claim & Token Management ----
      if (path === "/v1/bot-claims" && request.method === "POST") {
        const req = (await request.json()) as any;
        const claimCode = String(req.claim_code ?? "").trim();
        const botId = String(req.bot_id ?? "").trim();
        const roomId = String(req.room_id ?? "").trim();
        const groupId = String(req.group_id ?? "").trim();
        if (claimCode.length < 6 || claimCode.length > 32 || !/^(?:agt|bot)_[A-Za-z0-9_-]+$/.test(botId) || !roomId || !groupId) {
          return errResp("invalid bot claim payload", 400);
        }
        const grp = await env.DB.prepare(
          `SELECT r.room_id, r.room_kind FROM mls_groups g
           JOIN rooms r ON r.room_id = g.room_id
           JOIN room_members rm ON rm.room_id = r.room_id
           WHERE g.group_id = ?1 AND rm.user_id = ?2`
        )
          .bind(groupId, auth.user_id)
          .first<any>();
        if (!grp || grp.room_id !== roomId || grp.room_kind === "dm") {
          return errResp("invalid room or group for bot claim", 403);
        }
        const now = Date.now();
        // Claim IDs never expire by time: they are strictly single-use and invalidated when the Bot is deleted.
        const expiresAtMs = 0;
        const reserved = await env.DB.prepare(
          `INSERT OR IGNORE INTO bot_claims
           (claim_code, bot_id, room_id, group_id, room_name, bot_name, bot_account, owner_user_id, status, created_at_ms, expires_at_ms, updated_at_ms)
           SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9, ?10, ?9
           WHERE EXISTS (SELECT 1 FROM room_members m JOIN rooms r ON m.room_id = r.room_id
                         WHERE m.room_id = ?3 AND r.group_id = ?4 AND m.user_id = ?8)
             AND NOT EXISTS (SELECT 1 FROM bot_claims WHERE group_id = ?4 AND bot_id = ?2 AND owner_user_id != ?8)
             AND NOT EXISTS (SELECT 1 FROM bot_relay_tokens WHERE group_id = ?4 AND bot_id = ?2
                             AND owner_user_id != ?8 AND revoked_at_ms IS NULL)
             AND NOT EXISTS (SELECT 1 FROM pending_mls_removals WHERE group_id = ?4)`
        )
          .bind(
            claimCode,
            botId,
            roomId,
            groupId,
            String(req.room_name ?? "").trim(),
            String(req.bot_name ?? "").trim(),
            String(req.bot_account ?? "").trim(),
            auth.user_id,
            now,
            expiresAtMs
          )
          .run();
        if (!reserved.meta.changes) return errResp("bot claim already reserved or membership changed", 409);
        return jsonResp({ ok: true, claim_code: claimCode, expires_at_ms: expiresAtMs });
      }

      if (path === "/v1/bot-claims/pending" && request.method === "GET") {
        const { results } = await env.DB.prepare(
          `SELECT claim_code, bot_id, room_id, group_id, room_name, bot_name, bot_account,
                  bot_device_id, key_package_b64, mls_sig_pk_b64, runtime, host_name, expires_at_ms
           FROM bot_claims
           WHERE owner_user_id = ?1 AND status = 'requested'
           ORDER BY updated_at_ms ASC`
        )
          .bind(auth.user_id)
          .all<any>();
        return jsonResp(
          results
            .filter((r) => r.bot_device_id && r.key_package_b64)
            .map((r) => ({
              claim_code: r.claim_code,
              bot_id: r.bot_id,
              room_id: r.room_id,
              group_id: r.group_id,
              room_name: r.room_name,
              bot_name: r.bot_name,
              bot_account: r.bot_account,
              bot_device_id: r.bot_device_id,
              key_package_b64: r.key_package_b64,
              mls_sig_pk_b64: r.mls_sig_pk_b64 ?? "",
              runtime: r.runtime ?? null,
              host_name: r.host_name ?? null,
              expires_at_ms: Number(r.expires_at_ms),
            }))
        );
      }

      const botClaimCompleteMatch = path.match(/^\/v1\/bot-claims\/([^/]+)\/complete$/);
      if (botClaimCompleteMatch && request.method === "POST") {
        const claimCode = decodeURIComponent(botClaimCompleteMatch[1]).trim();
        const req = (await request.json()) as any;
        const welcomeBytesB64 = String(req.welcome_bytes_b64 ?? "").trim();
        if (!welcomeBytesB64) return errResp("welcome_bytes_b64 is required", 400);
        const row = await env.DB.prepare(
          "SELECT bot_id, room_id, group_id, owner_user_id, bot_device_id, status FROM bot_claims WHERE claim_code = ?1"
        )
          .bind(claimCode)
          .first<any>();
        if (!row) return errResp("Claim ID not found", 404);
        if (row.owner_user_id !== auth.user_id) return errResp("only the bot owner can complete this claim", 403);
        if (row.status !== "requested") return errResp("claim is not awaiting completion", 409);
        const now = Date.now();
        const rawBotToken = `btok_${crypto.randomUUID().replace(/-/g, "")}`;
        const hashedBotToken = await hashSessionToken(rawBotToken);
        const botDeviceId = row.bot_device_id || newId("bdev");
        const rosterJson = JSON.stringify(Array.isArray(req.roster) ? req.roster : []);
        await env.DB.batch([
          requireRow(env.DB, `SELECT 1 FROM bot_claims c
             JOIN room_members m ON m.room_id = c.room_id AND m.user_id = c.owner_user_id
             JOIN rooms r ON r.room_id = c.room_id AND r.group_id = c.group_id
             WHERE c.claim_code = ?1 AND c.owner_user_id = ?2 AND c.status = 'requested'
               AND c.bot_id = ?3 AND c.bot_device_id = ?4 AND c.group_id = ?5
               AND substr(c.bot_id,1,4) IN ('bot_','agt_') AND instr(c.bot_id, ':') = 0`,
             claimCode, auth.user_id, row.bot_id, botDeviceId, row.group_id),
          env.DB.prepare(
            "INSERT INTO bot_relay_tokens(token, bot_id, bot_device_id, owner_user_id, room_id, group_id, created_at_ms, revoked_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)"
          ).bind(hashedBotToken, row.bot_id, botDeviceId, auth.user_id, row.room_id, row.group_id, now),
          env.DB.prepare(
            `UPDATE bot_claims
             SET status = 'approved', owner_display_name = ?1, welcome_bytes_b64 = ?2,
                 bot_relay_token = ?3, roster_json = ?4, updated_at_ms = ?5
             WHERE claim_code = ?6 AND status = 'requested'`
          ).bind(String(req.owner_display_name ?? "").trim(), welcomeBytesB64, rawBotToken, rosterJson, now, claimCode),
        ]);
        return jsonResp({ ok: true, claim_code: claimCode, bot_id: row.bot_id, status: "approved" });
      }

      const revokeBotTokenMatch = path.match(/^\/v1\/bot-tokens\/([^/]+)$/);
      if (revokeBotTokenMatch && request.method === "DELETE") {
        const botId = decodeURIComponent(revokeBotTokenMatch[1]).trim();
        const now = Date.now();
        await env.DB.batch([
          env.DB.prepare(
            "UPDATE bot_relay_tokens SET revoked_at_ms = ?1 WHERE bot_id = ?2 AND owner_user_id = ?3 AND revoked_at_ms IS NULL"
          ).bind(now, botId, auth.user_id),
          env.DB.prepare("DELETE FROM bot_claims WHERE bot_id = ?1 AND owner_user_id = ?2").bind(botId, auth.user_id),
        ]);
        ctx.waitUntil(
          pushToUsers(env, [botId], { type: "session_revoked", device_id: null, reason: "bot_removed" })
        );
        return jsonResp({ ok: true });
      }

      const pairingPreviewMatch = path.match(/^\/v1\/agent-pairing\/sessions\/([^/]+)\/preview$/);
      if (pairingPreviewMatch && request.method === "GET") {
        await ensureAgentPairingSchema(env);
        const norm = normalizePairingCode(decodeURIComponent(pairingPreviewMatch[1]));
        const row = await env.DB.prepare(
          "SELECT pairing_code, agent_name, runtime, host_name, status, expires_at_ms FROM agent_pairing_sessions WHERE pairing_code = ?1"
        )
          .bind(norm)
          .first<any>();
        if (!row) return errResp("Pairing code not found or expired.", 404);
        if (Date.now() > Number(row.expires_at_ms)) return errResp("Pairing code has expired. Please run the command again.", 400);
        if (row.status !== "pending") return errResp("This pairing code has already been used.", 400);
        return jsonResp({
          pairing_code: row.pairing_code,
          agent_name: row.agent_name,
          runtime: row.runtime,
          host_name: row.host_name ?? null,
          status: row.status,
          expires_at_ms: Number(row.expires_at_ms),
        });
      }

      const pairingApproveMatch = path.match(/^\/v1\/agent-pairing\/sessions\/([^/]+)\/approve$/);
      if (pairingApproveMatch && request.method === "POST") {
        await ensureAgentPairingSchema(env);
        const norm = normalizePairingCode(decodeURIComponent(pairingApproveMatch[1]));
        const req = (await request.json()) as {
          agent_id?: string;
          room_id?: string;
          agent_token?: string;
          daemon_socket_path?: string | null;
        };
        const row = await env.DB.prepare(
          "SELECT pairing_code, agent_name, runtime, host_name, status, expires_at_ms FROM agent_pairing_sessions WHERE pairing_code = ?1"
        )
          .bind(norm)
          .first<any>();
        if (!row) return errResp("Pairing code not found or expired.", 404);
        if (Date.now() > Number(row.expires_at_ms)) return errResp("Pairing code has expired. Please run the command again.", 400);
        if (row.status !== "pending") return errResp("This pairing code has already been used.", 400);
        await env.DB.prepare(
          `UPDATE agent_pairing_sessions
           SET status = 'approved', owner_user_id = ?1, agent_id = ?2, room_id = ?3,
               agent_token = ?4, daemon_socket_path = ?5
           WHERE pairing_code = ?6`
        )
          .bind(auth.user_id, req.agent_id ?? "", req.room_id ?? "", req.agent_token ?? "", req.daemon_socket_path ?? null, norm)
          .run();
        return jsonResp({
          pairing_code: row.pairing_code,
          agent_name: row.agent_name,
          runtime: row.runtime,
          host_name: row.host_name ?? null,
          status: "approved",
          expires_at_ms: Number(row.expires_at_ms),
        });
      }

      if (path === "/v1/users/me" && request.method === "PATCH") {
        const req = (await request.json()) as { display_name?: string };
        const name = (req.display_name ?? "").trim();
        if (!name) return errResp("display_name must not be empty", 400);
        await env.DB.prepare("UPDATE users SET display_name = ?1 WHERE user_id = ?2")
          .bind(name, auth.user_id)
          .run();
        const user = await env.DB.prepare(
          "SELECT user_id, account, display_name, account_identity_pk_b64, COALESCE(avatar_updated_at_ms, 0) AS avatar_updated_at_ms FROM users WHERE user_id = ?1"
        )
          .bind(auth.user_id)
          .first<any>();
        if (user) await broadcastProfileUpdated(env, user);
        return jsonResp(user);
      }

      if (path === "/v1/users/me/avatar" && request.method === "PUT") {
        const req = (await request.json()) as { data_b64?: string; mime_type?: string };
        const b64 = String(req.data_b64 ?? "").trim();
        let bytes: Uint8Array;
        try {
          bytes = base64ToBytes(b64);
        } catch {
          return errResp("invalid base64 avatar data", 400);
        }
        if (bytes.length === 0 || bytes.length > 512 * 1024) {
          return errResp("avatar must be between 1 byte and 512 KB", 400);
        }
        const rawMime = String(req.mime_type ?? "image/jpeg").trim().toLowerCase();
        const mime = rawMime === "image/png" || rawMime === "image/webp" ? rawMime : "image/jpeg";
        const now = Date.now();
        let storedB64 = b64;
        if (env.BLOBS_R2) {
          await env.BLOBS_R2.put(`avatars/${auth.user_id}`, bytes, {
            httpMetadata: { contentType: mime },
          });
          storedB64 = "__r2__";
        }
        await env.DB.prepare(
          "UPDATE users SET avatar_b64 = ?1, avatar_mime = ?2, avatar_updated_at_ms = ?3 WHERE user_id = ?4"
        )
          .bind(storedB64, mime, now, auth.user_id)
          .run();
        const user = await env.DB.prepare(
          "SELECT user_id, account, display_name, account_identity_pk_b64, COALESCE(avatar_updated_at_ms, 0) AS avatar_updated_at_ms FROM users WHERE user_id = ?1"
        )
          .bind(auth.user_id)
          .first<any>();
        if (user) await broadcastProfileUpdated(env, user);
        return jsonResp(user);
      }

      if (path === "/v1/users/me/avatar" && request.method === "DELETE") {
        if (env.BLOBS_R2) {
          await env.BLOBS_R2.delete(`avatars/${auth.user_id}`);
        }
        await env.DB.prepare(
          "UPDATE users SET avatar_b64 = NULL, avatar_mime = NULL, avatar_updated_at_ms = 0 WHERE user_id = ?1"
        )
          .bind(auth.user_id)
          .run();
        const user = await env.DB.prepare(
          "SELECT user_id, account, display_name, account_identity_pk_b64, COALESCE(avatar_updated_at_ms, 0) AS avatar_updated_at_ms FROM users WHERE user_id = ?1"
        )
          .bind(auth.user_id)
          .first<any>();
        if (user) await broadcastProfileUpdated(env, user);
        return jsonResp(user);
      }

      const avatarMatch = path.match(/^\/v1\/users\/([^/]+)\/avatar$/);
      if (avatarMatch && request.method === "GET") {
        const uid = decodeURIComponent(avatarMatch[1]);
        const row = await env.DB.prepare(
          "SELECT avatar_b64, COALESCE(avatar_mime, 'image/jpeg') AS avatar_mime FROM users WHERE user_id = ?1"
        )
          .bind(uid)
          .first<{ avatar_b64: string | null; avatar_mime: string }>();
        if (!row || !row.avatar_b64) return errResp("avatar not set", 404);
        if (row.avatar_b64 === "__r2__" && env.BLOBS_R2) {
          const obj = await env.BLOBS_R2.get(`avatars/${uid}`);
          if (!obj) return errResp("avatar not found in R2", 404);
          return new Response(obj.body, {
            status: 200,
            headers: {
              "Content-Type": row.avatar_mime,
              "Cache-Control": "private, max-age=3600",
              ...corsHeaders(),
            },
          });
        }
        const bytes = base64ToBytes(row.avatar_b64);
        return new Response(bytes, {
          status: 200,
          headers: {
            "Content-Type": row.avatar_mime,
            "Cache-Control": "private, max-age=3600",
            ...corsHeaders(),
          },
        });
      }

      if (path === "/v1/users/search" && request.method === "GET") {
        const q = `%${(url.searchParams.get("q") ?? "").trim().toLowerCase()}%`;
        const { results } = await env.DB.prepare(
          "SELECT user_id, account, display_name, title, account_identity_pk_b64, COALESCE(avatar_updated_at_ms, 0) AS avatar_updated_at_ms FROM users WHERE is_disabled = 0 AND COALESCE(account_identity_pk_b64, '') != '' AND (lower(account) LIKE ?1 OR lower(display_name) LIKE ?1 OR lower(COALESCE(title, '')) LIKE ?1) LIMIT 25"
        )
          .bind(q)
          .all();
        return jsonResp(results);
      }

      if (path === "/v1/auth/logout" && request.method === "POST") {
        const now = Date.now();
        await env.DB.prepare(
          "UPDATE devices SET revoked_at_ms = ?1 WHERE device_id = ?2 AND user_id = ?3 AND revoked_at_ms IS NULL"
        )
          .bind(now, auth.device_id, auth.user_id)
          .run();
        await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?1 AND device_id = ?2")
          .bind(auth.user_id, auth.device_id)
          .run();
        const ep = `${auth.user_id}:${auth.device_id}`;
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
        return jsonResp({ ok: true });
      }

      if (path === "/v1/devices/push" && (request.method === "PUT" || request.method === "DELETE")) {
        if (!auth.session_hash) return errResp("human session required", 403, "forbidden");
        try {
          if (request.method === "DELETE") {
            await env.DB.prepare("DELETE FROM push_tokens WHERE device_id=?1 AND user_id=?2 AND session_hash=?3")
              .bind(auth.device_id, auth.user_id, auth.session_hash).run();
          } else {
            const limit = checkRateLimit(`push:device:${auth.device_id}`, 60, 60_000);
            if (!limit.allowed) return errResp("too many device updates", 429, "rate_limited", limit.retryAfterSec);
            const input: unknown = await request.json().catch(() => null);
            if (!validRegistration(input)) return errResp("invalid push registration", 400, "invalid_request");
            if (!(await apnsEnvironments(env)).includes(input.environment)) {
              return errResp("APNs unavailable for this environment", 503, "apns_unavailable");
            }
            if (!await registerPush(env.DB, auth.session_hash, auth.device_id, auth.user_id, input)) {
              return errResp("invalid device session", 401, "unauthorized");
            }
          }
          return jsonResp({ ok: true });
        } catch {
          return errResp("unable to update push registration", 500);
        }
      }

      if (path === "/v1/devices" && request.method === "GET") {
        const { results } = await env.DB.prepare(
          `SELECT device_id, device_name, platform, last_seen_at_ms
           FROM devices
           WHERE user_id = ?1 AND revoked_at_ms IS NULL
           ORDER BY CASE WHEN device_id = ?2 THEN 0 ELSE 1 END, last_seen_at_ms DESC`
        )
          .bind(auth.user_id, auth.device_id)
          .all<any>();
        return jsonResp(
          results.map((r) => ({
            device_id: r.device_id,
            device_name: r.device_name,
            platform: r.platform,
            last_seen_at_ms: Number(r.last_seen_at_ms || 0),
            is_current: r.device_id === auth.device_id,
          }))
        );
      }

      if (path === "/v1/devices/revoke-others" && request.method === "POST") {
        const now = Date.now();
        const { results } = await env.DB.prepare(
          "SELECT device_id FROM devices WHERE user_id = ?1 AND device_id != ?2 AND revoked_at_ms IS NULL"
        )
          .bind(auth.user_id, auth.device_id)
          .all<any>();
        const targets = results.map((r) => String(r.device_id));
        if (targets.length > 0) {
          await env.DB.prepare(
            "UPDATE devices SET revoked_at_ms = ?1 WHERE user_id = ?2 AND device_id != ?3 AND revoked_at_ms IS NULL"
          )
            .bind(now, auth.user_id, auth.device_id)
            .run();
          await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?1 AND device_id != ?2")
            .bind(auth.user_id, auth.device_id)
            .run();
          for (const devId of targets) {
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
            if (env.USER_HUB) {
              const hubId = env.USER_HUB.idFromName(auth.user_id);
              await env.USER_HUB.get(hubId).fetch("https://hub/disconnect", {
                method: "POST",
                body: JSON.stringify({ device_id: devId, reason: "signed_out_from_another_device" }),
              });
            }
          }
        }
        return jsonResp({ revoked_count: targets.length });
      }

      const myDevMatch = path.match(/^\/v1\/devices\/([^/]+)$/);
      if (myDevMatch && request.method === "DELETE") {
        const targetDevId = decodeURIComponent(myDevMatch[1]);
        if (targetDevId === auth.device_id) {
          return errResp("Cannot sign out the current device from here; use Sign Out instead.", 400);
        }
        const now = Date.now();
        const res = await env.DB.prepare(
          "UPDATE devices SET revoked_at_ms = ?1 WHERE device_id = ?2 AND user_id = ?3 AND revoked_at_ms IS NULL"
        )
          .bind(now, targetDevId, auth.user_id)
          .run();
        if (!res.meta?.changes) {
          return errResp("device not found", 404);
        }
        await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?1 AND device_id = ?2")
          .bind(auth.user_id, targetDevId)
          .run();
        const ep = `${auth.user_id}:${targetDevId}`;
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
        if (env.USER_HUB) {
          const hubId = env.USER_HUB.idFromName(auth.user_id);
          await env.USER_HUB.get(hubId).fetch("https://hub/disconnect", {
            method: "POST",
            body: JSON.stringify({ device_id: targetDevId, reason: "signed_out_from_another_device" }),
          });
        }
        return jsonResp({ ok: true });
      }

      const devMatch = path.match(/^\/v1\/users\/([^/]+)\/devices$/);
      if (devMatch && request.method === "GET") {
        const uid = decodeURIComponent(devMatch[1]);
        const { results } = await env.DB.prepare(
          "SELECT device_id, user_id, platform, device_mls_sig_pk_b64, device_cert_json FROM devices WHERE user_id = ?1 AND revoked_at_ms IS NULL"
        )
          .bind(uid)
          .all<any>();
        return jsonResp(
          results.map((r) => ({
            device_id: r.device_id,
            user_id: r.user_id,
            platform: r.platform,
            device_mls_sig_pk_b64: r.device_mls_sig_pk_b64,
            device_cert: JSON.parse(r.device_cert_json),
          }))
        );
      }

      if (path === "/v1/contacts" && request.method === "GET") {
        // Self-hosted workspace v1: Contacts automatically contains all activated members in this workspace.
        const { results } = await env.DB.prepare(
          `SELECT user_id, account, display_name, title, account_identity_pk_b64, COALESCE(avatar_updated_at_ms, 0) AS avatar_updated_at_ms
           FROM users
           WHERE is_disabled = 0 AND COALESCE(account_identity_pk_b64, '') != '' AND user_id != ?1
           ORDER BY lower(display_name) ASC`
        )
          .bind(auth.user_id)
          .all();
        return jsonResp(results);
      }

      if (path === "/v1/contacts/requests" && request.method === "GET") {
        const { results } = await env.DB.prepare(
          `SELECT r.request_id, r.message, r.status, r.created_at_ms, r.updated_at_ms,
                  fu.user_id AS f_uid, fu.account AS f_account, fu.display_name AS f_name, fu.account_identity_pk_b64 AS f_pk, COALESCE(fu.avatar_updated_at_ms, 0) AS f_av,
                  tu.user_id AS t_uid, tu.account AS t_account, tu.display_name AS t_name, tu.account_identity_pk_b64 AS t_pk, COALESCE(tu.avatar_updated_at_ms, 0) AS t_av
           FROM contact_requests r
           JOIN users fu ON fu.user_id = r.from_user_id
           JOIN users tu ON tu.user_id = r.to_user_id
           WHERE r.from_user_id = ?1 OR r.to_user_id = ?1
           ORDER BY r.updated_at_ms DESC`
        )
          .bind(auth.user_id)
          .all<any>();
        return jsonResp(
          results.map((r) => ({
            request_id: r.request_id,
            from_user: {
              user_id: r.f_uid,
              account: r.f_account,
              display_name: r.f_name,
              account_identity_pk_b64: r.f_pk,
              avatar_updated_at_ms: Number(r.f_av ?? 0),
            },
            to_user: {
              user_id: r.t_uid,
              account: r.t_account,
              display_name: r.t_name,
              account_identity_pk_b64: r.t_pk,
              avatar_updated_at_ms: Number(r.t_av ?? 0),
            },
            message: r.message ?? null,
            status: r.status,
            created_at_ms: r.created_at_ms,
            updated_at_ms: r.updated_at_ms,
          }))
        );
      }

      if (path === "/v1/contacts/requests" && request.method === "POST") {
        const req = (await request.json()) as any;
        const targetAccount = String(req.target_account ?? "").trim().toLowerCase();
        const target = await env.DB.prepare(
          "SELECT user_id, account, display_name, account_identity_pk_b64 FROM users WHERE account = ?1"
        )
          .bind(targetAccount)
          .first<any>();
        if (!target) return errResp("target user not found", 404);
        if (target.user_id === auth.user_id) return errResp("cannot add self as contact", 400);

        const blockedByTarget = await env.DB.prepare(
          "SELECT 1 AS ok FROM user_blocks WHERE blocker_user_id = ?1 AND blocked_user_id = ?2 LIMIT 1"
        )
          .bind(target.user_id, auth.user_id)
          .first();
        if (blockedByTarget) {
          return errResp("Unable to add this user. You have been blocked.", 403);
        }
        const blockedByMe = await env.DB.prepare(
          "SELECT 1 AS ok FROM user_blocks WHERE blocker_user_id = ?1 AND blocked_user_id = ?2 LIMIT 1"
        )
          .bind(auth.user_id, target.user_id)
          .first();
        if (blockedByMe) {
          return errResp("You have blocked this user. Unblock them first to send a friend request.", 403);
        }

        const already = await env.DB.prepare(
          "SELECT 1 AS ok FROM contacts WHERE user_id = ?1 AND contact_user_id = ?2"
        )
          .bind(auth.user_id, target.user_id)
          .first();
        if (already) return errResp("already contacts", 409);

        const me = await env.DB.prepare(
          "SELECT user_id, account, display_name, account_identity_pk_b64 FROM users WHERE user_id = ?1"
        )
          .bind(auth.user_id)
          .first<any>();
        const now = Date.now();

        const rev = await env.DB.prepare(
          "SELECT request_id, message, created_at_ms FROM contact_requests WHERE from_user_id = ?1 AND to_user_id = ?2 AND status = 'pending' LIMIT 1"
        )
          .bind(target.user_id, auth.user_id)
          .first<any>();
        if (rev) {
          await env.DB.batch([
            env.DB.prepare("UPDATE contact_requests SET status = 'accepted', updated_at_ms = ?1 WHERE request_id = ?2").bind(
              now,
              rev.request_id
            ),
            env.DB.prepare("INSERT OR IGNORE INTO contacts(user_id, contact_user_id, created_at_ms) VALUES (?1, ?2, ?3)").bind(
              auth.user_id,
              target.user_id,
              now
            ),
            env.DB.prepare("INSERT OR IGNORE INTO contacts(user_id, contact_user_id, created_at_ms) VALUES (?1, ?2, ?3)").bind(
              target.user_id,
              auth.user_id,
              now
            ),
          ]);
          await pushToUsers(env, [auth.user_id, target.user_id], {
            type: "contact_request_updated",
            request_id: rev.request_id,
          });
          return jsonResp({
            request_id: rev.request_id,
            from_user: target,
            to_user: me,
            message: rev.message ?? null,
            status: "accepted",
            created_at_ms: rev.created_at_ms,
            updated_at_ms: now,
          });
        }

        const existing = await env.DB.prepare(
          "SELECT request_id, message, created_at_ms FROM contact_requests WHERE from_user_id = ?1 AND to_user_id = ?2 AND status = 'pending' LIMIT 1"
        )
          .bind(auth.user_id, target.user_id)
          .first<any>();
        if (existing) {
          return jsonResp({
            request_id: existing.request_id,
            from_user: me,
            to_user: target,
            message: existing.message ?? null,
            status: "pending",
            created_at_ms: existing.created_at_ms,
            updated_at_ms: existing.created_at_ms,
          });
        }

        const reqId = newId("creq");
        const msg = req.message ? String(req.message).trim() || null : null;
        await env.DB.prepare(
          "INSERT INTO contact_requests(request_id, from_user_id, to_user_id, message, status, created_at_ms, updated_at_ms) VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?6)"
        )
          .bind(reqId, auth.user_id, target.user_id, msg, now, now)
          .run();
        await pushToUsers(env, [target.user_id], { type: "contact_request_updated", request_id: reqId });
        return jsonResp({
          request_id: reqId,
          from_user: me,
          to_user: target,
          message: msg,
          status: "pending",
          created_at_ms: now,
          updated_at_ms: now,
        });
      }

      const deleteContactMatch = path.match(/^\/v1\/contacts\/([^/]+)$/);
      if (deleteContactMatch && request.method === "DELETE") {
        const contactUserId = decodeURIComponent(deleteContactMatch[1]);
        await env.DB.prepare(
          `DELETE FROM contacts
           WHERE (user_id = ?1 AND contact_user_id = ?2)
              OR (user_id = ?2 AND contact_user_id = ?1)`
        )
          .bind(auth.user_id, contactUserId)
          .run();
        await pushToUsers(env, [auth.user_id, contactUserId], {
          type: "contact_request_updated",
          request_id: `del_${contactUserId}`,
        });
        return jsonResp({ ok: true, user_id: contactUserId });
      }

      if (path === "/v1/blocks" && request.method === "GET") {
        const { results } = await env.DB.prepare(
          `SELECT u.user_id, u.account, u.display_name, u.account_identity_pk_b64
           FROM user_blocks b
           JOIN users u ON u.user_id = b.blocked_user_id
           WHERE b.blocker_user_id = ?1
           ORDER BY b.created_at_ms DESC`
        )
          .bind(auth.user_id)
          .all<any>();
        return jsonResp(results);
      }

      if (path === "/v1/blocks" && request.method === "POST") {
        const body = (await request.json()) as any;
        const targetId = String(body.user_id ?? "").trim();
        if (!targetId || targetId === auth.user_id) return errResp("invalid user_id to block", 400);
        const now = Date.now();
        await env.DB.batch([
          env.DB.prepare(
            "INSERT OR REPLACE INTO user_blocks(blocker_user_id, blocked_user_id, created_at_ms) VALUES (?1, ?2, ?3)"
          ).bind(auth.user_id, targetId, now),
          env.DB.prepare(
            "UPDATE contact_requests SET status = 'rejected', updated_at_ms = ?1 WHERE from_user_id = ?2 AND to_user_id = ?3 AND status = 'pending'"
          ).bind(now, targetId, auth.user_id),
        ]);
        await pushToUsers(env, [auth.user_id, targetId], {
          type: "contact_request_updated",
          request_id: `blk_${targetId}`,
        });
        return jsonResp({ ok: true, blocked_user_id: targetId });
      }

      const unblockMatch = path.match(/^\/v1\/blocks\/([^/]+)$/);
      if (unblockMatch && request.method === "DELETE") {
        const targetId = decodeURIComponent(unblockMatch[1]);
        await env.DB.prepare("DELETE FROM user_blocks WHERE blocker_user_id = ?1 AND blocked_user_id = ?2")
          .bind(auth.user_id, targetId)
          .run();
        return jsonResp({ ok: true, unblocked_user_id: targetId });
      }

      const creqMatch = path.match(/^\/v1\/contacts\/requests\/([^/]+)\/respond$/);
      if (creqMatch && request.method === "POST") {
        const reqId = decodeURIComponent(creqMatch[1]);
        const body = (await request.json()) as any;
        const accept = Boolean(body.accept);
        const row = await env.DB.prepare(
          "SELECT from_user_id, to_user_id, message, status, created_at_ms FROM contact_requests WHERE request_id = ?1"
        )
          .bind(reqId)
          .first<any>();
        if (!row) return errResp("contact request not found", 404);
        if (row.to_user_id !== auth.user_id) return errResp("only recipient can respond", 403);
        if (row.status !== "pending") return errResp("contact request already resolved", 409);

        if (accept) {
          const blockedEither = await env.DB.prepare(
            `SELECT 1 AS ok FROM user_blocks
             WHERE (blocker_user_id = ?1 AND blocked_user_id = ?2)
                OR (blocker_user_id = ?2 AND blocked_user_id = ?1)
             LIMIT 1`
          )
            .bind(row.from_user_id, row.to_user_id)
            .first();
          if (blockedEither) return errResp("Cannot accept friend request while user is blocked.", 403);
        }

        const now = Date.now();
        const nextStatus = accept ? "accepted" : "rejected";
        const batch: D1PreparedStatement[] = [
          env.DB.prepare("UPDATE contact_requests SET status = ?1, updated_at_ms = ?2 WHERE request_id = ?3").bind(
            nextStatus,
            now,
            reqId
          ),
        ];
        if (accept) {
          batch.push(
            env.DB.prepare("INSERT OR IGNORE INTO contacts(user_id, contact_user_id, created_at_ms) VALUES (?1, ?2, ?3)").bind(
              row.from_user_id,
              row.to_user_id,
              now
            ),
            env.DB.prepare("INSERT OR IGNORE INTO contacts(user_id, contact_user_id, created_at_ms) VALUES (?1, ?2, ?3)").bind(
              row.to_user_id,
              row.from_user_id,
              now
            )
          );
        }
        await env.DB.batch(batch);
        await pushToUsers(env, [row.from_user_id, row.to_user_id], {
          type: "contact_request_updated",
          request_id: reqId,
        });
        const fromUser = await env.DB.prepare(
          "SELECT user_id, account, display_name, account_identity_pk_b64 FROM users WHERE user_id = ?1"
        )
          .bind(row.from_user_id)
          .first<any>();
        const toUser = await env.DB.prepare(
          "SELECT user_id, account, display_name, account_identity_pk_b64 FROM users WHERE user_id = ?1"
        )
          .bind(row.to_user_id)
          .first<any>();
        return jsonResp({
          request_id: reqId,
          from_user: fromUser,
          to_user: toUser,
          message: row.message ?? null,
          status: nextStatus,
          created_at_ms: row.created_at_ms,
          updated_at_ms: now,
        });
      }

      if (path === "/v1/workspaces" && request.method === "POST") {
        const req = (await request.json()) as any;
        const name = String(req.name ?? "").trim();
        const slug = String(req.slug ?? "").trim().toLowerCase();
        if (!name || !slug) return errResp("workspace name and slug required", 400);
        const wsId = newId("ws");
        const inviteCode = `WS-${crypto.randomUUID().replace(/-/g, "").slice(0, 8).toUpperCase()}`;
        const now = Date.now();
        await env.DB.batch([
          env.DB.prepare(
            "INSERT INTO workspaces(workspace_id, slug, name, invite_code, created_by_user_id, created_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
          ).bind(wsId, slug, name, inviteCode, auth.user_id, now),
          env.DB.prepare(
            "INSERT INTO workspace_members(workspace_id, user_id, role, joined_at_ms) VALUES (?1, ?2, 'owner', ?3)"
          ).bind(wsId, auth.user_id, now),
        ]);
        return jsonResp({
          workspace_id: wsId,
          slug,
          name,
          invite_code: inviteCode,
          created_by_user_id: auth.user_id,
          created_at_ms: now,
        });
      }

      if (path === "/v1/workspaces/join" && request.method === "POST") {
        const req = (await request.json()) as any;
        const code = String(req.invite_code ?? "").trim();
        const ws = await env.DB.prepare(
          "SELECT workspace_id, slug, name, invite_code, created_by_user_id, created_at_ms FROM workspaces WHERE invite_code = ?1 OR lower(slug) = lower(?1)"
        )
          .bind(code)
          .first<any>();
        if (!ws) return errResp("workspace invite not found", 404);
        await env.DB.prepare(
          "INSERT OR IGNORE INTO workspace_members(workspace_id, user_id, role, joined_at_ms) VALUES (?1, ?2, 'member', ?3)"
        )
          .bind(ws.workspace_id, auth.user_id, Date.now())
          .run();
        return jsonResp(ws);
      }

      if (path === "/v1/workspaces" && request.method === "GET") {
        const { results } = await env.DB.prepare(
          `SELECT w.workspace_id, w.slug, w.name, w.invite_code, w.created_by_user_id, w.created_at_ms
           FROM workspaces w JOIN workspace_members m ON m.workspace_id = w.workspace_id
           WHERE m.user_id = ?1 ORDER BY w.created_at_ms DESC`
        )
          .bind(auth.user_id)
          .all();
        return jsonResp(results);
      }

      const wsMemMatch = path.match(/^\/v1\/workspaces\/([^/]+)\/members$/);
      if (wsMemMatch && request.method === "GET") {
        const wsId = decodeURIComponent(wsMemMatch[1]);
        const mem = await env.DB.prepare(
          "SELECT user_id FROM workspace_members WHERE workspace_id = ?1 AND user_id = ?2"
        )
          .bind(wsId, auth.user_id)
          .first();
        if (!mem) return errResp("not a member of this workspace", 403);
        const { results } = await env.DB.prepare(
          `SELECT u.user_id, u.account, u.display_name, u.account_identity_pk_b64
           FROM workspace_members m JOIN users u ON u.user_id = m.user_id
           WHERE m.workspace_id = ?1 ORDER BY u.display_name ASC`
        )
          .bind(wsId)
          .all();
        return jsonResp({ workspace_id: wsId, members: results });
      }

      if (path === "/v1/key-packages" && request.method === "POST") {
        const req = (await request.json()) as any;
        const now = Date.now();
        if (req.device_cert) {
          if (req.device_cert.user_id !== auth.user_id || req.device_cert.device_id !== auth.device_id) {
            return errResp("device_cert user_id/device_id mismatch", 400, "bad_request");
          }
          await env.DB.prepare(
            "UPDATE devices SET device_mls_sig_pk_b64 = ?1, device_cert_json = ?2 WHERE device_id = ?3 AND user_id = ?4"
          )
            .bind(
              req.device_cert.device_mls_sig_pk_b64,
              JSON.stringify(req.device_cert),
              auth.device_id,
              auth.user_id
            )
            .run();
        }
        const stmts = (req.key_packages_b64 as string[]).map((kp) =>
          env.DB.prepare(
            "INSERT INTO mls_key_packages(kp_id, user_id, endpoint_id, key_package_b64, created_at_ms) VALUES (?1, ?2, ?3, ?4, ?5)"
          ).bind(newId("kp"), auth.user_id, req.endpoint_id, kp, now)
        );
        if (stmts.length > 0) await env.DB.batch(stmts);
        const total = await env.DB.prepare(
          "SELECT count(*) AS cnt FROM mls_key_packages WHERE endpoint_id = ?1 AND consumed_at_ms IS NULL"
        )
          .bind(req.endpoint_id)
          .first<{ cnt: number }>();
        await ensureSystemChannelAutoJoinCF(env, auth.user_id);
        const { results: coMembers } = await env.DB.prepare(
          `SELECT DISTINCT rm2.user_id
           FROM room_members rm1
           JOIN room_members rm2 ON rm1.room_id = rm2.room_id
           WHERE rm1.user_id = ?1`
        )
          .bind(auth.user_id)
          .all<{ user_id: string }>();
        const notifyUids = Array.from(new Set([auth.user_id, ...coMembers.map((r) => r.user_id)]));
        await pushToUsers(env, notifyUids, {
          type: "device_sync_requested",
          user_id: auth.user_id,
          device_id: auth.device_id,
        });
        return jsonResp({ stored_count: stmts.length, total_available: total?.cnt ?? 0 });
      }

      if (path === "/v1/key-packages/count" && request.method === "GET") {
        const endpointId = `${auth.user_id}:${auth.device_id}`;
        const row = await env.DB.prepare(
          "SELECT count(*) AS cnt FROM mls_key_packages WHERE endpoint_id = ?1 AND consumed_at_ms IS NULL"
        )
          .bind(endpointId)
          .first<{ cnt: number }>();
        return jsonResp({ available: Number(row?.cnt ?? 0) });
      }

      if (path === "/v1/rooms/system" && request.method === "GET") {
        await ensureChannelSchema(env);
        const sysRow = await env.DB.prepare(
          "SELECT room_id FROM rooms WHERE is_system = 1 ORDER BY created_at_ms ASC LIMIT 1"
        ).first<{ room_id: string }>();
        if (!sysRow) {
          return jsonResp({ exists: false, room_id: null, is_member: false, default_name: "General" });
        }
        const mem = await env.DB.prepare(
          "SELECT 1 AS ok FROM room_members WHERE room_id = ?1 AND user_id = ?2 LIMIT 1"
        )
          .bind(sysRow.room_id, auth.user_id)
          .first();
        const isMember = Boolean(mem);
        if (!isMember) {
          await ensureSystemChannelAutoJoinCF(env, auth.user_id);
        }
        return jsonResp({
          exists: true,
          room_id: sysRow.room_id,
          is_member: isMember,
          default_name: "General",
        });
      }

      const rekeyMatch = path.match(/^\/v1\/rooms\/([^/]+)\/(system-rekey|rekey)$/);
      if (rekeyMatch && request.method === "POST") {
        await ensureChannelSchema(env);
        const roomId = decodeURIComponent(rekeyMatch[1]);
        const recoverSystem = rekeyMatch[2] === "system-rekey";
        const roomRow = await env.DB.prepare(
          `SELECT r.group_id, r.room_kind, r.room_name, r.invite_code, r.workspace_id, r.created_by_user_id,
                  r.created_at_ms, COALESCE(r.is_system, 0) AS is_system, g.current_epoch,
                  (SELECT json_group_array(user_id) FROM room_members WHERE room_id = r.room_id) AS members
             FROM rooms r LEFT JOIN mls_groups g ON g.room_id = r.room_id AND g.group_id = r.group_id
            WHERE r.room_id = ?1`
        ).bind(roomId).first<{
          group_id: string;
          room_kind: string;
          room_name: string | null;
          invite_code: string | null;
          workspace_id: string | null;
          created_by_user_id: string;
          created_at_ms: number;
          is_system: number;
          current_epoch: number | null;
          members: string;
        }>();
        if (!roomRow) return errResp("room not found", 404);
        const isSys = Number(roomRow.is_system) !== 0;
        if (recoverSystem && !isSys) return errResp("system-rekey requires the default system channel", 403);
        const curMembers: string[] = JSON.parse(roomRow.members);
        const roster = new Set(curMembers);
        if (!roster.has(auth.user_id) && (recoverSystem || !isSys)) {
          return errResp("not a member of this room", 403);
        }
        if (recoverSystem && curMembers.length > 1) {
          return errResp("system channel already has multiple active members and does not need rekey", 409);
        }

        const req = (await request.json()) as {
          expected_group_id: string;
          expected_epoch: number;
          group_id: string;
          member_user_ids: string[];
          initial_welcome_targets: { recipient_endpoint_id: string; welcome_bytes_b64: string }[];
        };
        if (!req?.expected_group_id || req.expected_group_id !== roomRow.group_id ||
            !Number.isSafeInteger(req.expected_epoch) || req.expected_epoch !== roomRow.current_epoch ||
            typeof req.group_id !== "string" || !req.group_id.trim() || req.group_id === roomRow.group_id) {
          return errResp("stale or missing MLS group or epoch", 409, "conflict");
        }

        const requested = req.member_user_ids;
        const targets = req.initial_welcome_targets;
        if (!Array.isArray(requested) || requested.some(id => typeof id !== "string" || !id.trim()) ||
            (!isSys && (new Set(requested).size !== requested.length || requested.length !== roster.size ||
                       requested.some(id => !roster.has(id))))) {
          return errResp("rekey roster does not match current members", 409, "conflict");
        }
        if (isSys) {
          roster.add(auth.user_id);
          for (const uid of requested) roster.add(uid);
        }
        const finalMembers = [...roster].sort();
        if (!Array.isArray(targets) || targets.some(target => {
          if (typeof target?.recipient_endpoint_id !== "string" || typeof target.welcome_bytes_b64 !== "string") return true;
          const [user, device, extra] = target.recipient_endpoint_id.split(":");
          return !user || !device || extra !== undefined || !roster.has(user);
        })) {
          return errResp("invalid rekey Welcome recipient", 409, "conflict");
        }
        const now = Date.now();
        const initialEpoch = targets.length > 0 ? 1 : 0;
        const senderEndpoint = `${auth.user_id}:${auth.device_id}`;
        const roomKind = roomRow.room_kind || "channel";

        // Both routes replace the old group and its envelopes. Check the
        // client's version and the authorized roster again in that same batch.
        const stmts: D1PreparedStatement[] = [
          requireRow(env.DB, `SELECT 1 FROM rooms r JOIN mls_groups g ON g.room_id = r.room_id AND g.group_id = r.group_id
            WHERE r.room_id = ?1 AND g.group_id = ?2 AND g.current_epoch = ?3 AND COALESCE(r.is_system, 0) = ?4
              AND NOT EXISTS (SELECT 1 FROM pending_mls_removals WHERE group_id = ?2)
              AND NOT EXISTS (SELECT 1 FROM mls_groups WHERE group_id = ?5)
              AND (SELECT COUNT(*) FROM room_members WHERE room_id = ?1) = json_array_length(?6)
              AND NOT EXISTS (SELECT 1 FROM room_members WHERE room_id = ?1 AND user_id NOT IN (SELECT value FROM json_each(?6)))`,
            roomId, req.expected_group_id, req.expected_epoch, roomRow.is_system, req.group_id, JSON.stringify(curMembers)),
          env.DB.prepare("DELETE FROM pending_welcomes WHERE room_id = ?1 AND acked_at_ms IS NULL").bind(roomId),
          env.DB.prepare("DELETE FROM envelopes WHERE group_id = ?1").bind(roomRow.group_id),
          env.DB.prepare("DELETE FROM mls_groups WHERE room_id = ?1").bind(roomId),
          env.DB.prepare("UPDATE rooms SET group_id = ?1 WHERE room_id = ?2").bind(req.group_id, roomId),
          env.DB.prepare(
            "INSERT INTO mls_groups(group_id, room_id, current_epoch, next_seq_id, group_info_cipher_b64) VALUES (?1, ?2, ?3, 1, NULL)"
          ).bind(req.group_id, roomId, initialEpoch),
        ];
        if (isSys) {
          for (const uid of finalMembers) {
            stmts.push(env.DB.prepare(
              "INSERT OR IGNORE INTO room_members(room_id, user_id, added_at_ms) VALUES (?1, ?2, ?3)"
            ).bind(roomId, uid, now));
            if (recoverSystem) {
              stmts.push(env.DB.prepare(
                "UPDATE channel_join_requests SET status = 'approved', updated_at_ms = ?1 WHERE room_id = ?2 AND requester_user_id = ?3 AND status IN ('auto_approved', 'pending')"
              ).bind(now, roomId, uid));
            }
          }
        }
        const welcomePushes: Array<[string, any]> = [];
        for (const target of targets) {
          const recipientUid = target.recipient_endpoint_id.split(":")[0];
          const welcomeId = newId("wlc");
          stmts.push(
            env.DB.prepare(
              `INSERT INTO pending_welcomes(
                 welcome_id, group_id, room_id, room_kind, recipient_endpoint_id,
                 recipient_user_id, sender_endpoint_id, welcome_bytes_b64, epoch, created_at_ms
               ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`
            ).bind(
              welcomeId,
              req.group_id,
              roomId,
              roomKind,
              target.recipient_endpoint_id,
              recipientUid,
              senderEndpoint,
              target.welcome_bytes_b64,
              initialEpoch,
              now
            )
          );
          welcomePushes.push([
            recipientUid,
            {
              welcome_id: welcomeId,
              group_id: req.group_id,
              room_id: roomId,
              room_kind: roomKind,
              sender_endpoint_id: senderEndpoint,
              welcome_bytes_b64: target.welcome_bytes_b64,
              epoch: initialEpoch,
              created_at_ms: now,
            },
          ]);
        }
        await env.DB.batch(stmts);
        for (const [uid, welcome] of welcomePushes) {
          await pushToUsers(env, [uid], { type: "welcome", welcome });
        }
        return jsonResp({
          room_id: roomId,
          group_id: req.group_id,
          room_kind: roomKind,
          room_name: roomRow.room_name ?? (isSys ? "General" : null),
          invite_code: roomRow.invite_code ?? null,
          is_system: isSys,
          workspace_id: roomRow.workspace_id ?? null,
          created_by_user_id: roomRow.created_by_user_id,
          created_at_ms: Number(roomRow.created_at_ms ?? now),
          current_epoch: initialEpoch,
          member_user_ids: finalMembers,
        });
      }

      if (path === "/v1/key-packages/claim" && request.method === "POST") {
        const req = (await request.json()) as any;
        const excludeSet = new Set<string>(Array.isArray(req.exclude_endpoints) ? req.exclude_endpoints : []);
        const forGroupId: string | null = typeof req.for_group_id === "string" && req.for_group_id ? req.for_group_id : null;
        const now = Date.now();
        const claimed: any[] = [];
        for (const uid of req.user_ids as string[]) {
          const user = await env.DB.prepare("SELECT account_identity_pk_b64 FROM users WHERE user_id = ?1")
            .bind(uid)
            .first<{ account_identity_pk_b64: string }>();
          if (!user) continue;
          const { results: devs } = await env.DB.prepare(
            "SELECT device_id, device_cert_json FROM devices WHERE user_id = ?1 AND revoked_at_ms IS NULL"
          )
            .bind(uid)
            .all<any>();
          for (const d of devs) {
            const endpointId = `${uid}:${d.device_id}`;
            if (excludeSet.has(endpointId)) continue;
            if (forGroupId) {
              const pending = await env.DB.prepare(
                "SELECT 1 as x FROM pending_welcomes WHERE group_id = ?1 AND recipient_endpoint_id = ?2 AND acked_at_ms IS NULL LIMIT 1"
              )
                .bind(forGroupId, endpointId)
                .first<any>();
              if (pending) continue;
            }
            const kp = await env.DB.prepare(
              `UPDATE mls_key_packages SET consumed_at_ms = ?1
               WHERE kp_id = (
                 SELECT kp_id FROM mls_key_packages WHERE endpoint_id = ?2 AND consumed_at_ms IS NULL
                 ORDER BY created_at_ms, kp_id LIMIT 1
               ) AND consumed_at_ms IS NULL
               RETURNING kp_id, key_package_b64`
            )
              .bind(now, endpointId)
              .first<{ kp_id: string; key_package_b64: string }>();
            if (kp) {
              claimed.push({
                user_id: uid,
                endpoint_id: endpointId,
                kp_id: kp.kp_id,
                key_package_b64: kp.key_package_b64,
                device_cert: JSON.parse(d.device_cert_json),
                account_identity_pk_b64: user.account_identity_pk_b64,
              });
            }
          }
        }
        return jsonResp({ packages: claimed });
      }

      if (path === "/v1/rooms" && request.method === "POST") {
        const req = (await request.json()) as any;
        const now = Date.now();
        await ensureChannelSchema(env);
        const isSystem = Boolean(req.is_system);
        const effectiveKind = isSystem ? "channel" : req.room_kind;
        if (isSystem) {
          const existingSys = await env.DB.prepare("SELECT room_id FROM rooms WHERE is_system = 1 LIMIT 1").first();
          if (existingSys) return errResp("system all-members channel already exists", 409);
        }
        const members = Array.from(new Set([...(req.member_user_ids ?? []), auth.user_id]));
        const dmPeer = effectiveKind === "dm" ? members.find((uid) => uid !== auth.user_id) : undefined;
        if (effectiveKind === "dm" && (members.length !== 2 || typeof dmPeer !== "string" || !dmPeer.trim())) {
          return errResp("direct message (DM) requires exactly 2 human participants (no AI agents)", 400);
        }
        if (typeof dmPeer === "string") {
          const blockedEither = await env.DB.prepare(
            `SELECT 1 AS ok FROM user_blocks
             WHERE (blocker_user_id = ?1 AND blocked_user_id = ?2)
                OR (blocker_user_id = ?2 AND blocked_user_id = ?1)
             LIMIT 1`
          )
            .bind(auth.user_id, dmPeer)
            .first();
          if (blockedEither) {
            return errResp("Cannot start a direct message because one of you has blocked the other.", 403);
          }
          const existingDm = await findDirectRoom(env.DB, auth.user_id, dmPeer);
          if (existingDm) return jsonResp(existingDm);
        } else {
          for (const uid of members) {
            if (uid === auth.user_id) continue;
            const blockedByMember = await env.DB.prepare(
              "SELECT 1 AS ok FROM user_blocks WHERE blocker_user_id = ?1 AND blocked_user_id = ?2 LIMIT 1"
            )
              .bind(uid, auth.user_id)
              .first();
            if (blockedByMember) {
              return errResp("Cannot add a user who has blocked you to a group.", 403);
            }
          }
        }
        const initialEpoch = (req.initial_welcome_targets?.length ?? 0) === 0 ? 0 : 1;
        await ensureChannelSchema(env);
        const inviteCode = effectiveKind === "dm" ? null : generateChannelInviteCode();
        const cleanRoomName =
          typeof req.room_name === "string" && req.room_name.trim().length > 0
            ? req.room_name.trim()
            : null;
        const isSystemInt = isSystem ? 1 : 0;
        const stmts: D1PreparedStatement[] = [
          env.DB.prepare(
            "INSERT INTO rooms(room_id, group_id, room_kind, room_name, invite_code, is_system, workspace_id, created_by_user_id, created_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"
          ).bind(
            req.room_id,
            req.group_id,
            effectiveKind,
            cleanRoomName,
            inviteCode,
            isSystemInt,
            req.workspace_id ?? null,
            auth.user_id,
            now
          ),
          env.DB.prepare(
            "INSERT INTO mls_groups(group_id, room_id, current_epoch, next_seq_id, group_info_cipher_b64) VALUES (?1, ?2, ?3, 1, ?4)"
          ).bind(req.group_id, req.room_id, initialEpoch, req.group_info_cipher_b64 ?? null),
        ];
        if (typeof dmPeer === "string") {
          const [lo, hi] = [auth.user_id, dmPeer].sort();
          stmts.push(env.DB.prepare(
            "INSERT INTO dm_pairs(user_lo, user_hi, room_id) VALUES (?1, ?2, ?3)"
          ).bind(lo, hi, req.room_id));
        }
        for (const uid of members) {
          stmts.push(
            env.DB.prepare("INSERT OR IGNORE INTO room_members(room_id, user_id, added_at_ms) VALUES (?1, ?2, ?3)").bind(
              req.room_id,
              uid,
              now
            )
          );
        }
        const senderEndpoint = `${auth.user_id}:${auth.device_id}`;
        const pushes: Array<{ uid: string; welcome: any }> = [];
        for (const target of req.initial_welcome_targets ?? []) {
          const recipientUid = String(target.recipient_endpoint_id).split(":")[0] ?? "";
          const welcomeId = newId("wlc");
          stmts.push(
            env.DB.prepare(
              `INSERT INTO pending_welcomes(
                welcome_id, group_id, room_id, room_kind, recipient_endpoint_id,
                recipient_user_id, sender_endpoint_id, welcome_bytes_b64, epoch, created_at_ms
               ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`
            ).bind(
              welcomeId,
              req.group_id,
              req.room_id,
              req.room_kind,
              target.recipient_endpoint_id,
              recipientUid,
              senderEndpoint,
              target.welcome_bytes_b64,
              initialEpoch,
              now
            )
          );
          pushes.push({
            uid: recipientUid,
            welcome: {
              welcome_id: welcomeId,
              group_id: req.group_id,
              room_id: req.room_id,
              room_kind: req.room_kind,
              sender_endpoint_id: senderEndpoint,
              welcome_bytes_b64: target.welcome_bytes_b64,
              epoch: initialEpoch,
              created_at_ms: now,
            },
          });
        }
        try {
          await env.DB.batch(stmts);
        } catch (error) {
          // A concurrent creator can win after our read. The uniqueness
          // constraint rolls back this entire batch, including any Welcomes.
          if (typeof dmPeer === "string") {
            const existingDm = await findDirectRoom(env.DB, auth.user_id, dmPeer);
            if (existingDm) return jsonResp(existingDm);
          }
          throw error;
        }
        for (const p of pushes) {
          await pushToUsers(env, [p.uid], { type: "welcome", welcome: p.welcome });
        }
        return jsonResp({
          room_id: req.room_id,
          group_id: req.group_id,
          room_kind: effectiveKind,
          room_name: cleanRoomName,
          invite_code: inviteCode,
          is_system: isSystem,
          workspace_id: req.workspace_id ?? null,
          created_by_user_id: auth.user_id,
          current_epoch: initialEpoch,
          member_user_ids: members,
          created_at_ms: now,
        });
      }

      if (path === "/v1/rooms" && request.method === "GET") {
        await ensureChannelSchema(env);
        // Use the indexed high water mark of persisted envelopes. Legacy
        // counters can include reservations that were never written.
        const { results } = await env.DB.prepare(
          `SELECT r.room_id, r.group_id, r.room_kind, r.room_name, r.invite_code, COALESCE(r.is_system, 0) AS is_system, r.workspace_id, r.created_by_user_id, r.created_at_ms, g.current_epoch,
                  (SELECT json_group_array(user_id) FROM pending_mls_removals WHERE group_id = g.group_id) AS pending_removals,
                  COALESCE((SELECT MAX(e.seq_id) FROM envelopes e WHERE e.group_id = g.group_id), 0) AS latest_seq_id,
                  COALESCE((SELECT MAX(k.created_at_ms) FROM room_members p
                          JOIN mls_key_packages k ON k.user_id = p.user_id
                          WHERE p.room_id = r.room_id AND k.consumed_at_ms IS NULL), 0) AS latest_key_package_ms,
                  EXISTS (SELECT 1 FROM channel_join_requests j JOIN users u ON u.user_id = j.requester_user_id
                          WHERE j.room_id = r.room_id AND j.status IN ('pending', 'auto_approved')) AS has_join_requests
           FROM rooms r
           JOIN room_members rm ON rm.room_id = r.room_id
           JOIN mls_groups g ON g.room_id = r.room_id
           WHERE rm.user_id = ?1 ORDER BY r.created_at_ms DESC`
        )
          .bind(auth.user_id)
          .all<any>();

        // Eliminate N+1 queries: fetch all members across all returned rooms in a single batched query
        const membersByRoom = new Map<string, string[]>();
        const roomIds = results.map((r) => String(r.room_id));
        if (roomIds.length > 0) {
          // Chunk into batches of 80 to stay well under SQLite bind parameter limits
          for (let i = 0; i < roomIds.length; i += 80) {
            const slice = roomIds.slice(i, i + 80);
            const placeholders = slice.map((_, idx) => `?${idx + 1}`).join(",");
            const { results: memRows } = await env.DB.prepare(
              `SELECT room_id, user_id FROM room_members WHERE room_id IN (${placeholders}) ORDER BY added_at_ms ASC`
            )
              .bind(...slice)
              .all<{ room_id: string; user_id: string }>();
            for (const m of memRows) {
              const arr = membersByRoom.get(m.room_id) ?? [];
              arr.push(m.user_id);
              membersByRoom.set(m.room_id, arr);
            }
          }
        }

        const invitePatchStmts: D1PreparedStatement[] = [];
        const out = [];
        for (const r of results) {
          let inviteCode: string | null = r.invite_code ?? null;
          if (r.room_kind !== "dm" && !inviteCode) {
            inviteCode = generateChannelInviteCode();
            invitePatchStmts.push(
              env.DB.prepare("UPDATE rooms SET invite_code = ?1 WHERE room_id = ?2 AND invite_code IS NULL").bind(
                inviteCode,
                r.room_id
              )
            );
          }
          out.push({
            room_id: r.room_id,
            group_id: r.group_id,
            room_kind: r.room_kind,
            room_name: r.room_name ?? null,
            invite_code: inviteCode,
            is_system: Boolean(r.is_system),
            workspace_id: r.workspace_id,
            created_by_user_id: r.created_by_user_id,
            current_epoch: r.current_epoch,
            pending_removal_user_ids: JSON.parse(r.pending_removals),
            latest_seq_id: r.latest_seq_id,
            latest_key_package_ms: r.latest_key_package_ms,
            has_join_requests: Boolean(r.has_join_requests),
            member_user_ids: membersByRoom.get(r.room_id) ?? [],
            created_at_ms: r.created_at_ms,
          });
        }
        if (invitePatchStmts.length > 0) {
          ctx.waitUntil(env.DB.batch(invitePatchStmts).catch(() => {}));
        }
        return jsonResp(out);
      }

      const roomRotateMatch = path.match(/^\/v1\/rooms\/([^/]+)\/invite\/rotate$/);
      if (roomRotateMatch && request.method === "POST") {
        await ensureChannelSchema(env);
        const roomId = decodeURIComponent(roomRotateMatch[1]);
        const row = await env.DB.prepare(
          "SELECT r.room_id, r.group_id, r.room_kind, r.room_name, r.workspace_id, r.created_by_user_id, r.created_at_ms, g.current_epoch FROM rooms r JOIN mls_groups g ON g.room_id = r.room_id WHERE r.room_id = ?1"
        ).bind(roomId).first<any>();
        if (!row) return errResp("channel not found", 404);
        if (row.room_kind === "dm") return errResp("cannot rotate invite for a DM", 400);
        if (row.created_by_user_id !== auth.user_id) return errResp("only the channel owner can rotate the invite QR code", 403);
        const newCode = generateChannelInviteCode();
        await env.DB.prepare("UPDATE rooms SET invite_code = ?1 WHERE room_id = ?2")
          .bind(newCode, roomId)
          .run();
        const { results: mems } = await env.DB.prepare(
          "SELECT user_id FROM room_members WHERE room_id = ?1 ORDER BY added_at_ms ASC"
        ).bind(roomId).all<{ user_id: string }>();
        return jsonResp({
          room_id: row.room_id,
          group_id: row.group_id,
          room_kind: row.room_kind,
          room_name: row.room_name ?? null,
          invite_code: newCode,
          workspace_id: row.workspace_id,
          created_by_user_id: row.created_by_user_id,
          current_epoch: row.current_epoch,
          member_user_ids: mems.map((m) => m.user_id),
          created_at_ms: row.created_at_ms,
        });
      }

      const chPreviewMatch = path.match(/^\/v1\/channels\/invite\/([^/]+)$/);
      if (chPreviewMatch && request.method === "GET") {
        await ensureChannelSchema(env);
        const code = decodeURIComponent(chPreviewMatch[1]).trim();
        const row = await env.DB.prepare(
          `SELECT r.room_id, r.room_name, r.invite_code, r.created_by_user_id,
                  u.account AS owner_account, u.display_name AS owner_display_name
           FROM rooms r
           JOIN users u ON u.user_id = r.created_by_user_id
           WHERE r.invite_code = ?1 AND r.room_kind != 'dm'`
        ).bind(code).first<any>();
        if (!row) return errResp("Channel invite is invalid or has expired.", 404);

        const blocked = await env.DB.prepare(
          "SELECT 1 AS ok FROM user_blocks WHERE blocker_user_id = ?1 AND blocked_user_id = ?2 LIMIT 1"
        ).bind(row.created_by_user_id, auth.user_id).first();
        if (blocked) {
          return errResp("Unable to join this channel because the channel owner has blocked you.", 403);
        }
        const cnt = await env.DB.prepare("SELECT count(*) AS cnt FROM room_members WHERE room_id = ?1")
          .bind(row.room_id)
          .first<{ cnt: number }>();
        const already = await env.DB.prepare(
          "SELECT 1 AS ok FROM room_members WHERE room_id = ?1 AND user_id = ?2 LIMIT 1"
        ).bind(row.room_id, auth.user_id).first();
        const lastReq = await env.DB.prepare(
          "SELECT status FROM channel_join_requests WHERE room_id = ?1 AND requester_user_id = ?2 ORDER BY updated_at_ms DESC LIMIT 1"
        ).bind(row.room_id, auth.user_id).first<{ status: string }>();

        return jsonResp({
          room_id: row.room_id,
          channel_name: (row.room_name && String(row.room_name).trim()) || "Channel",
          invite_code: row.invite_code ?? code,
          owner_user_id: row.created_by_user_id,
          owner_account: row.owner_account,
          owner_display_name: row.owner_display_name,
          member_count: cnt?.cnt ?? 0,
          already_member: Boolean(already),
          pending_request_status: lastReq?.status ?? null,
        });
      }

      const chJoinMatch = path.match(/^\/v1\/channels\/invite\/([^/]+)\/join$/);
      if (chJoinMatch && request.method === "POST") {
        await ensureChannelSchema(env);
        const code = decodeURIComponent(chJoinMatch[1]).trim();
        const req = (await request.json()) as {
          source?: string;
          invited_by_user_id?: string | null;
          message?: string | null;
        };
        const row = await env.DB.prepare(
          "SELECT room_id, room_name, created_by_user_id FROM rooms WHERE invite_code = ?1 AND room_kind != 'dm'"
        ).bind(code).first<any>();
        if (!row) return errResp("Channel invite is invalid or has expired.", 404);

        const blocked = await env.DB.prepare(
          "SELECT 1 AS ok FROM user_blocks WHERE blocker_user_id = ?1 AND blocked_user_id = ?2 LIMIT 1"
        ).bind(row.created_by_user_id, auth.user_id).first();
        if (blocked) {
          return errResp("Unable to join this channel because the channel owner has blocked you.", 403);
        }

        const requester = await env.DB.prepare(
          "SELECT user_id, account, display_name, account_identity_pk_b64 FROM users WHERE user_id = ?1"
        ).bind(auth.user_id).first<any>();
        if (!requester) return errResp("user not found", 404);
        const channelName = (row.room_name && String(row.room_name).trim()) || "Channel";
        const now = Date.now();
        const source = req.source === "qr_code" ? "qr_code" : "invite_card";

        const already = await env.DB.prepare(
          "SELECT 1 AS ok FROM room_members WHERE room_id = ?1 AND user_id = ?2 LIMIT 1"
        ).bind(row.room_id, auth.user_id).first();
        if (already) {
          return jsonResp({
            request_id: newId("cjr"),
            room_id: row.room_id,
            channel_name: channelName,
            requester,
            invited_by_user_id: req.invited_by_user_id ?? null,
            source,
            message: req.message ?? null,
            status: "already_member",
            created_at_ms: now,
            updated_at_ms: now,
          });
        }

        const desiredStatus = "auto_approved";
        const existing = await env.DB.prepare(
          `SELECT request_id, invited_by_user_id, source, message, status, created_at_ms
           FROM channel_join_requests
           WHERE room_id = ?1 AND requester_user_id = ?2 AND status IN ('pending', 'auto_approved')
           ORDER BY updated_at_ms DESC LIMIT 1`
        ).bind(row.room_id, auth.user_id).first<any>();

        let dto: any;
        if (existing) {
          let finalStatus = existing.status;
          if (finalStatus === "pending") {
            await env.DB.prepare("UPDATE channel_join_requests SET status = 'auto_approved', updated_at_ms = ?1 WHERE request_id = ?2")
              .bind(now, existing.request_id)
              .run();
            finalStatus = "auto_approved";
          }
          dto = {
            request_id: existing.request_id,
            room_id: row.room_id,
            channel_name: channelName,
            requester,
            invited_by_user_id: existing.invited_by_user_id ?? null,
            source: existing.source,
            message: existing.message ?? null,
            status: finalStatus,
            created_at_ms: existing.created_at_ms,
            updated_at_ms: now,
          };
        } else {
          const requestId = newId("cjr");
          const cleanMsg =
            typeof req.message === "string" && req.message.trim().length > 0 ? req.message.trim() : null;
          await env.DB.prepare(
            `INSERT INTO channel_join_requests(
              request_id, room_id, requester_user_id, invited_by_user_id, source, message, status, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)`
          )
            .bind(
              requestId,
              row.room_id,
              auth.user_id,
              req.invited_by_user_id ?? null,
              source,
              cleanMsg,
              desiredStatus,
              now,
              now
            )
            .run();
          dto = {
            request_id: requestId,
            room_id: row.room_id,
            channel_name: channelName,
            requester,
            invited_by_user_id: req.invited_by_user_id ?? null,
            source,
            message: cleanMsg,
            status: desiredStatus,
            created_at_ms: now,
            updated_at_ms: now,
          };
        }

        const autoApprove = dto.status === "auto_approved";
        let targets: string[] = [row.created_by_user_id];
        if (autoApprove) {
          const { results: mems } = await env.DB.prepare(
            "SELECT user_id FROM room_members WHERE room_id = ?1"
          ).bind(row.room_id).all<{ user_id: string }>();
          targets = mems.map((m) => m.user_id);
        }
        await pushToUsers(env, targets, {
          type: "channel_join_request_updated",
          room_id: row.room_id,
          request_id: dto.request_id,
          auto_approve: autoApprove,
        });
        return jsonResp(dto);
      }

      const listJoinReqMatch = path.match(/^\/v1\/rooms\/([^/]+)\/join-requests$/);
      if (listJoinReqMatch && request.method === "GET") {
        await ensureChannelSchema(env);
        const roomId = decodeURIComponent(listJoinReqMatch[1]);
        const room = await env.DB.prepare("SELECT room_name FROM rooms WHERE room_id = ?1")
          .bind(roomId)
          .first<any>();
        if (!room) return errResp("channel not found", 404);
        const membership = await env.DB.prepare(
          "SELECT 1 AS ok FROM room_members WHERE room_id = ?1 AND user_id = ?2 LIMIT 1"
        ).bind(roomId, auth.user_id).first();
        if (!membership) return errResp("not a member of this channel", 403);
        const channelName = (room.room_name && String(room.room_name).trim()) || "Channel";

        const { results } = await env.DB.prepare(
          `SELECT r.request_id, r.room_id, r.requester_user_id, r.invited_by_user_id, r.source, r.message, r.status, r.created_at_ms, r.updated_at_ms,
                  u.account, u.display_name, u.account_identity_pk_b64
           FROM channel_join_requests r
           JOIN users u ON u.user_id = r.requester_user_id
           WHERE r.room_id = ?1 AND r.status IN ('pending', 'auto_approved')
           ORDER BY r.created_at_ms ASC`
        ).bind(roomId).all<any>();
        return jsonResp(
          results.map((r) => ({
            request_id: r.request_id,
            room_id: r.room_id,
            channel_name: channelName,
            requester: {
              user_id: r.requester_user_id,
              account: r.account,
              display_name: r.display_name,
              account_identity_pk_b64: r.account_identity_pk_b64,
            },
            invited_by_user_id: r.invited_by_user_id ?? null,
            source: r.source,
            message: r.message ?? null,
            status: r.status,
            created_at_ms: r.created_at_ms,
            updated_at_ms: r.updated_at_ms,
          }))
        );
      }

      const respondJoinReqMatch = path.match(/^\/v1\/rooms\/([^/]+)\/join-requests\/([^/]+)\/respond$/);
      if (respondJoinReqMatch && request.method === "POST") {
        await ensureChannelSchema(env);
        const roomId = decodeURIComponent(respondJoinReqMatch[1]);
        const requestId = decodeURIComponent(respondJoinReqMatch[2]);
        const req = (await request.json()) as { approve?: boolean };
        const room = await env.DB.prepare(
          "SELECT room_name, created_by_user_id FROM rooms WHERE room_id = ?1"
        ).bind(roomId).first<any>();
        if (!room) return errResp("channel not found", 404);
        const row = await env.DB.prepare(
          "SELECT request_id, requester_user_id, invited_by_user_id, source, message, status, created_at_ms FROM channel_join_requests WHERE request_id = ?1 AND room_id = ?2"
        ).bind(requestId, roomId).first<any>();
        if (!row) return errResp("join request not found", 404);

        if (row.status === "pending") {
          if (room.created_by_user_id !== auth.user_id) {
            return errResp("only the channel owner can review join requests", 403);
          }
        } else {
          const membership = await env.DB.prepare(
            "SELECT 1 AS ok FROM room_members WHERE room_id = ?1 AND user_id = ?2 LIMIT 1"
          ).bind(roomId, auth.user_id).first();
          if (!membership) return errResp("not a member of this channel", 403);
        }

        const now = Date.now();
        const newStatus = req.approve ? "approved" : "rejected";
        await env.DB.prepare("UPDATE channel_join_requests SET status = ?1, updated_at_ms = ?2 WHERE request_id = ?3")
          .bind(newStatus, now, requestId)
          .run();
        const requester = await env.DB.prepare(
          "SELECT user_id, account, display_name, account_identity_pk_b64 FROM users WHERE user_id = ?1"
        ).bind(row.requester_user_id).first<any>();
        const channelName = (room.room_name && String(room.room_name).trim()) || "Channel";

        await pushToUsers(env, [room.created_by_user_id, row.requester_user_id], {
          type: "channel_join_request_updated",
          room_id: roomId,
          request_id: requestId,
          auto_approve: false,
        });
        return jsonResp({
          request_id: requestId,
          room_id: roomId,
          channel_name: channelName,
          requester,
          invited_by_user_id: row.invited_by_user_id ?? null,
          source: row.source,
          message: row.message ?? null,
          status: newStatus,
          created_at_ms: row.created_at_ms,
          updated_at_ms: now,
        });
      }

      const roomMembersMatch = path.match(/^\/v1\/rooms\/([^/]+)\/members$/);
      if (roomMembersMatch && request.method === "GET") {
        const roomId = decodeURIComponent(roomMembersMatch[1]);
        if (auth.scoped_room_id) {
          if (auth.scoped_room_id !== roomId) return errResp("forbidden", 403);
        } else {
          const membership = await env.DB.prepare(
            "SELECT user_id FROM room_members WHERE room_id = ?1 AND user_id = ?2"
          )
            .bind(roomId, auth.user_id)
            .first();
          if (!membership) {
            const roomExists = await env.DB.prepare("SELECT room_id FROM rooms WHERE room_id = ?1")
              .bind(roomId)
              .first();
            if (!roomExists) return errResp("room not found", 404);
            return errResp("not a member of this room", 403);
          }
        }
        const { results } = await env.DB.prepare(
          `SELECT u.user_id, u.account, u.display_name, u.title, u.account_identity_pk_b64, COALESCE(u.avatar_updated_at_ms, 0) AS avatar_updated_at_ms
           FROM room_members rm
           JOIN users u ON u.user_id = rm.user_id
           WHERE rm.room_id = ?1
           ORDER BY rm.added_at_ms ASC`
        )
          .bind(roomId)
          .all<any>();
        return jsonResp(results);
      }

      const roomLeaveMatch = path.match(/^\/v1\/rooms\/([^/]+)\/leave$/);
      if (roomLeaveMatch && request.method === "POST") {
        const roomId = decodeURIComponent(roomLeaveMatch[1]);
        const row = await env.DB.prepare(
          `SELECT r.room_kind, r.created_by_user_id, r.group_id, COALESCE(r.is_system, 0) AS is_system
           FROM rooms r JOIN room_members rm ON rm.room_id = r.room_id
           WHERE r.room_id = ?1 AND rm.user_id = ?2`
        ).bind(roomId, auth.user_id).first<any>();
        if (!row) return errResp("room not found or not a member", 404);
        if (row.room_kind === "dm") return errResp("cannot leave a 1:1 direct message", 400);
        if (Number(row.is_system) !== 0) return errResp("Cannot leave the default all-members system channel.", 403);

        await ensureChannelSchema(env);
        await queueRemoval(env.DB, roomId, row.group_id, auth.user_id, auth.user_id);
        return jsonResp({ ok: true, room_id: roomId });
      }

      const roomRemoveMatch = path.match(/^\/v1\/rooms\/([^/]+)\/members\/remove$/);
      if (roomRemoveMatch && request.method === "POST") {
        const roomId = decodeURIComponent(roomRemoveMatch[1]);
        const req = (await request.json()) as { user_id: string };
        const row = await env.DB.prepare(
          "SELECT r.room_id, r.group_id, r.room_kind, COALESCE(r.is_system, 0) AS is_system, r.workspace_id, r.created_by_user_id, r.created_at_ms, g.current_epoch FROM rooms r JOIN mls_groups g ON g.room_id = r.room_id WHERE r.room_id = ?1"
        ).bind(roomId).first<any>();
        if (!row) return errResp("room not found", 404);
        if (row.room_kind === "dm") return errResp("cannot remove members from a DM", 400);
        if (Number(row.is_system) !== 0) return errResp("Cannot remove members from the default all-members system channel.", 403);
        if (row.created_by_user_id !== auth.user_id) return errResp("only the group owner can remove members", 403);
        if (req.user_id === auth.user_id) return errResp("owner cannot remove self", 400);

        if (typeof req.user_id !== "string" || !req.user_id) return errResp("missing user_id", 400);
        await ensureChannelSchema(env);
        await queueRemoval(env.DB, roomId, row.group_id, auth.user_id, req.user_id);
        const { results: mems } = await env.DB.prepare(
          "SELECT user_id FROM room_members WHERE room_id = ?1 ORDER BY added_at_ms ASC"
        ).bind(roomId).all<{ user_id: string }>();
        const { results: awaiting } = await env.DB.prepare(
          "SELECT user_id FROM pending_mls_removals WHERE group_id = ?1 ORDER BY user_id"
        ).bind(row.group_id).all<{ user_id: string }>();
        return jsonResp({
          room_id: row.room_id,
          group_id: row.group_id,
          room_kind: row.room_kind,
          workspace_id: row.workspace_id,
          created_by_user_id: row.created_by_user_id,
          current_epoch: row.current_epoch,
          pending_removal_user_ids: awaiting.map(m => m.user_id),
          member_user_ids: mems.map((m) => m.user_id),
          created_at_ms: row.created_at_ms,
        });
      }

      const roomTransferMatch = path.match(/^\/v1\/rooms\/([^/]+)\/transfer-owner$/);
      if (roomTransferMatch && request.method === "POST") {
        const roomId = decodeURIComponent(roomTransferMatch[1]);
        const req = (await request.json()) as { new_owner_user_id: string };
        const row = await env.DB.prepare(
          "SELECT r.room_id, r.group_id, r.room_kind, r.workspace_id, r.created_by_user_id, r.created_at_ms, g.current_epoch FROM rooms r JOIN mls_groups g ON g.room_id = r.room_id WHERE r.room_id = ?1"
        ).bind(roomId).first<any>();
        if (!row) return errResp("room not found", 404);
        if (row.room_kind === "dm") return errResp("cannot transfer ownership of a DM", 400);
        if (row.created_by_user_id !== auth.user_id) return errResp("only the group owner can transfer ownership", 403);

        const targetMem = await env.DB.prepare(
          "SELECT user_id FROM room_members WHERE room_id = ?1 AND user_id = ?2"
        ).bind(roomId, req.new_owner_user_id).first();
        if (!targetMem) return errResp("new owner must be a member of the group", 400);

        const updated = await env.DB.prepare(
          `UPDATE rooms SET created_by_user_id = ?1 WHERE room_id = ?2 AND created_by_user_id = ?3
           AND EXISTS (SELECT 1 FROM room_members WHERE room_id = ?2 AND user_id = ?1)`
        ).bind(req.new_owner_user_id, roomId, auth.user_id).run();
        if (!updated.meta.changes) return errResp("ownership changed", 409);
        const { results: mems } = await env.DB.prepare(
          "SELECT user_id FROM room_members WHERE room_id = ?1 ORDER BY added_at_ms ASC"
        ).bind(roomId).all<{ user_id: string }>();
        return jsonResp({
          room_id: row.room_id,
          group_id: row.group_id,
          room_kind: row.room_kind,
          workspace_id: row.workspace_id,
          created_by_user_id: req.new_owner_user_id,
          current_epoch: row.current_epoch,
          member_user_ids: mems.map((m) => m.user_id),
          created_at_ms: row.created_at_ms,
        });
      }

      const roomDeleteMatch = path.match(/^\/v1\/rooms\/([^/]+)$/);
      if (roomDeleteMatch && request.method === "DELETE") {
        const roomId = decodeURIComponent(roomDeleteMatch[1]);
        const row = await env.DB.prepare(
          "SELECT room_kind, created_by_user_id, group_id, COALESCE(is_system, 0) AS is_system FROM rooms WHERE room_id = ?1"
        ).bind(roomId).first<any>();
        if (!row) return errResp("room not found", 404);
        if (row.room_kind === "dm") return errResp("cannot dissolve a DM", 400);
        if (Number(row.is_system) !== 0) return errResp("The default all-members system channel cannot be dissolved.", 403);
        if (row.created_by_user_id !== auth.user_id) return errResp("only the group owner can dissolve the group", 403);

        await ensureChannelSchema(env);
        await env.DB.batch([
          requireRow(env.DB, "SELECT 1 FROM rooms WHERE room_id = ?1 AND group_id = ?2 AND created_by_user_id = ?3", roomId, row.group_id, auth.user_id),
          ...deleteRoomStatements(env.DB, roomId, row.group_id, false),
        ]);
        return jsonResp({ ok: true, dissolved_room_id: roomId });
      }

      const commitMatch = path.match(/^\/v1\/groups\/([^/]+)\/commits$/);
      if (commitMatch && request.method === "POST") {
        const groupId = decodeURIComponent(commitMatch[1]);
        const req = (await request.json()) as any;
        await ensureChannelSchema(env);
        const grp = await env.DB.prepare(
          `SELECT g.current_epoch, r.room_id, r.room_kind, r.created_by_user_id, r.is_system,
                  (SELECT json_group_array(user_id) FROM pending_mls_removals WHERE group_id = g.group_id) AS pending_removals,
                  (SELECT json_group_array(user_id) FROM room_members WHERE room_id = r.room_id) AS members
           FROM mls_groups g
           JOIN rooms r ON r.room_id = g.room_id
           JOIN room_members rm ON rm.room_id = r.room_id
           WHERE g.group_id = ?1 AND rm.user_id = ?2`
        )
          .bind(groupId, auth.user_id)
          .first<any>();
        if (!grp) return errResp("forbidden or not found", 403);

        const removed = req.removed_user_ids ?? [];
        const added = req.added_user_ids ?? [];
        for (const ids of [removed, added]) {
          if (!Array.isArray(ids) || ids.some(id => typeof id !== "string" || !id.trim())) {
            return errResp("invalid membership change", 400);
          }
        }
        if (grp.room_kind === "dm" && (removed.length || added.length)) {
          return errResp("cannot change the participants of a DM", 400);
        }
        const pending: string[] = JSON.parse(grp.pending_removals);
        const current: string[] = JSON.parse(grp.members);
        const welcomes = req.welcomes ?? [];
        if (!Array.isArray(welcomes) || new Set(removed).size !== removed.length) {
          return errResp("invalid membership change", 400);
        }
        if (grp.current_epoch !== req.expected_epoch) {
          const missing = await listEnvelopes(env.DB, groupId, "epoch", req.expected_epoch);
          return jsonResp(
            {
              error: "epoch_mismatch",
              current_epoch: grp.current_epoch,
              missing_envelopes: missing,
            },
            409
          );
        }

        if (pending.length) {
          if (welcomes.length || added.length || pending.length !== removed.length || pending.some(id => !removed.includes(id))) {
            return errResp("MLS removal pending", 409, "conflict");
          }
        } else if (removed.length > 0) {
          if (grp.is_system || grp.created_by_user_id !== auth.user_id) {
            return errResp("only the owner of a non-system group can remove members", 403, "forbidden");
          }
          if (removed.includes(auth.user_id)) return errResp("owner cannot remove self", 400);
          if (removed.some((id: string) => !current.includes(id) || added.includes(id))) {
            return errResp("invalid removal", 403);
          }
        }
        if (removed.length) {
          if (req.sender_endpoint_id !== `${auth.user_id}:${auth.device_id}`) {
            return errResp("invalid removal sender", 403);
          }
          try {
            if (typeof req.commit_bytes_b64 !== "string" || !atob(req.commit_bytes_b64).length) {
              return errResp("empty removal commit", 400);
            }
          } catch {
            return errResp("invalid removal commit", 400);
          }
        }
        const recipients = welcomes.map(t => String(t?.recipient_endpoint_id ?? ""));
        if (recipients.some(id => !id.includes(":") || removed.includes(id.split(":")[0]))) {
          return errResp("invalid Welcome recipient", 403);
        }
        const newEpoch = req.expected_epoch + 1;
        const now = Date.now();
        const envId = newId("env");
        const stmts: D1PreparedStatement[] = [];
        if (removed.length) {
          stmts.push(env.DB.prepare(
            `INSERT INTO mls_commit_removals(envelope_id, removed_user_ids)
             SELECT envelope_id, ?2 FROM envelopes WHERE envelope_id = ?1`
          ).bind(envId, JSON.stringify(removed)));
        }
        for (const uid of added) {
          stmts.push(
            env.DB.prepare(
              `INSERT OR IGNORE INTO room_members(room_id, user_id, added_at_ms)
               SELECT ?1, ?2, ?3 FROM envelopes WHERE envelope_id = ?4`
            ).bind(grp.room_id, uid, now, envId)
          );
        }
        if (pending.length) {
          stmts.push(env.DB.prepare(
            `DELETE FROM pending_mls_removals WHERE group_id = ?1
             AND EXISTS (SELECT 1 FROM envelopes WHERE envelope_id = ?2)`
          ).bind(groupId, envId));
        } else if (removed.length) {
          stmts.push(...revokeParticipants(env.DB, grp.room_id, groupId, removed, envId));
        }
        const pushes: Array<{ uid: string; welcome: any }> = [];
        for (const t of req.welcomes ?? []) {
          const rUid = String(t.recipient_endpoint_id).split(":")[0] ?? "";
          const wId = newId("wlc");
          stmts.push(
            env.DB.prepare(
              `INSERT INTO pending_welcomes(welcome_id, group_id, room_id, room_kind, recipient_endpoint_id, recipient_user_id, sender_endpoint_id, welcome_bytes_b64, epoch, created_at_ms)
               SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, epoch, ?9 FROM envelopes WHERE envelope_id = ?10`
            ).bind(wId, groupId, grp.room_id, grp.room_kind, t.recipient_endpoint_id, rUid, req.sender_endpoint_id, t.welcome_bytes_b64, now, envId)
          );
          pushes.push({
            uid: rUid,
            welcome: {
              welcome_id: wId,
              group_id: groupId,
              room_id: grp.room_id,
              room_kind: grp.room_kind,
              sender_endpoint_id: req.sender_endpoint_id,
              welcome_bytes_b64: t.welcome_bytes_b64,
              epoch: newEpoch,
              created_at_ms: now,
            },
          });
        }
        const saved = await appendEnvelope(env.DB, auth, {
          id: envId, groupId, roomId: grp.room_id, expectedEpoch: req.expected_epoch,
          type: "commit", completingRemoval: pending.length > 0, removed, added, recipients, sender: req.sender_endpoint_id, ciphertext: req.commit_bytes_b64, now,
        }, stmts);
        if (!saved) return errResp("concurrent epoch update", 409, "epoch_conflict");

        const envelope = {
          envelope_id: envId,
          group_id: groupId,
          epoch: saved.epoch,
          seq_id: saved.seq_id,
          sender_endpoint_id: req.sender_endpoint_id,
          msg_type: "commit",
          ...(removed.length ? { removed_user_ids: removed } : {}),
          ciphertext_b64: req.commit_bytes_b64,
          created_at_ms: now,
        };
        const { results: mems } = await env.DB.prepare(
          "SELECT user_id FROM room_members WHERE room_id = ?1"
        )
          .bind(grp.room_id)
          .all<{ user_id: string }>();
        const botIds = await activeBotIdsForGroup(env, groupId);
        const pushIds = Array.from(new Set([...mems.map((m) => m.user_id), ...botIds]));
        // Non-blocking fan-out via ctx.waitUntil so commits return immediately
        ctx.waitUntil(
          (async () => {
            await pushToUsers(env, pushIds, { type: "envelope", envelope });
            await Promise.allSettled(pushes.map((p) => pushToUsers(env, [p.uid], { type: "welcome", welcome: p.welcome })));
          })()
        );
        return jsonResp({ envelope, new_epoch: newEpoch });
      }

      const msgMatch = path.match(/^\/v1\/groups\/([^/]+)\/messages$/);
      if (msgMatch && request.method === "POST") {
        const rlMsg = checkRateLimit(`msg:user:${auth.user_id}`, 180, 60_000);
        if (!rlMsg.allowed) {
          return errResp(`Rate limit exceeded. Slow down and retry in ${rlMsg.retryAfterSec}s.`, 429, "rate_limited", rlMsg.retryAfterSec);
        }
        const groupId = decodeURIComponent(msgMatch[1]);
        const req = (await request.json()) as any;
        let grp: any = null;
        if (auth.scoped_group_id) {
          if (auth.scoped_group_id !== groupId) return errResp("forbidden", 403, "forbidden");
          grp = await env.DB.prepare(
            `SELECT g.current_epoch, r.room_id, r.room_kind
             FROM mls_groups g
             JOIN rooms r ON r.room_id = g.room_id
             WHERE g.group_id = ?1`
          )
            .bind(groupId)
            .first<any>();
        } else {
          grp = await env.DB.prepare(
            `SELECT g.current_epoch, r.room_id, r.room_kind
             FROM mls_groups g
             JOIN rooms r ON r.room_id = g.room_id
             JOIN room_members rm ON rm.room_id = r.room_id
             WHERE g.group_id = ?1 AND rm.user_id = ?2`
          )
            .bind(groupId, auth.user_id)
            .first<any>();
        }
        if (!grp) return errResp("forbidden or not found", 403, "forbidden");
        if (grp.room_kind === "dm" && !req.is_silent) {
          const peer = await env.DB.prepare(
            "SELECT user_id FROM room_members WHERE room_id = ?1 AND user_id != ?2 LIMIT 1"
          )
            .bind(grp.room_id, auth.user_id)
            .first<{ user_id: string }>();
          if (peer) {
            const blockedEither = await env.DB.prepare(
              `SELECT 1 AS ok FROM user_blocks
               WHERE (blocker_user_id = ?1 AND blocked_user_id = ?2)
                  OR (blocker_user_id = ?2 AND blocked_user_id = ?1)
               LIMIT 1`
            )
              .bind(auth.user_id, peer.user_id)
              .first();
            if (blockedEither) {
              return errResp("Message blocked: you cannot send messages to this user.", 403, "blocked");
            }
          }
        }
        const now = Date.now();
        const envId = newId("env");
        const saved = await appendEnvelope(env.DB, auth, {
          id: envId, groupId, roomId: grp.room_id, expectedEpoch: req.epoch,
          type: "app", sender: req.sender_endpoint_id, ciphertext: req.ciphertext_b64, now,
        });
        if (!saved) return errResp("message epoch is no longer current", 409, "epoch_conflict");
        const envelope = {
          envelope_id: envId,
          group_id: groupId,
          epoch: saved.epoch,
          seq_id: saved.seq_id,
          sender_endpoint_id: req.sender_endpoint_id,
          msg_type: "app",
          ciphertext_b64: req.ciphertext_b64,
          created_at_ms: now,
        };
        const { results: mems } = await env.DB.prepare(
          "SELECT user_id FROM room_members WHERE room_id = ?1"
        )
          .bind(grp.room_id)
          .all<{ user_id: string }>();
        const botIds = await activeBotIdsForGroup(env, groupId);
        const pushIds = Array.from(new Set([...mems.map((m) => m.user_id), ...botIds]));
        // Non-blocking async WebSocket fan-out cuts send latency dramatically
        ctx.waitUntil(pushToUsers(env, pushIds, { type: "envelope", envelope }));
        if (!req.is_silent && req.push) {
          ctx.waitUntil(pushMessage(env, auth.user_id, grp.room_id, grp.room_kind, envId, now,
            req.push.mention_user_ids, req.push.agent_reply === true ? auth.device_id : null)
            .catch(() => console.warn("APNs dispatch failed")));
        }
        return jsonResp({ envelope, new_epoch: saved.epoch });
      }

      const envMatch = path.match(/^\/v1\/groups\/([^/]+)\/envelopes$/);
      if (envMatch && request.method === "GET") {
        const groupId = decodeURIComponent(envMatch[1]);
        if (auth.scoped_group_id) {
          if (auth.scoped_group_id !== groupId) return errResp("forbidden", 403);
        } else {
          const mem = await env.DB.prepare(
            `SELECT r.room_id FROM mls_groups g
             JOIN rooms r ON r.room_id = g.room_id
             JOIN room_members rm ON rm.room_id = r.room_id
             WHERE g.group_id = ?1 AND rm.user_id = ?2`
          )
            .bind(groupId, auth.user_id)
            .first();
          if (!mem) return errResp("forbidden", 403);
        }
        const afterSeq = Number(url.searchParams.get("after_seq") ?? "0");
        return jsonResp(await listEnvelopes(env.DB, groupId, "seq_id", afterSeq));
      }

      if (path === "/v1/welcomes" && request.method === "GET") {
        const endpointId = `${auth.user_id}:${auth.device_id}`;
        const { results } = await env.DB.prepare(
          "SELECT welcome_id, group_id, room_id, room_kind, sender_endpoint_id, welcome_bytes_b64, epoch, created_at_ms FROM pending_welcomes WHERE recipient_endpoint_id = ?1 AND acked_at_ms IS NULL ORDER BY created_at_ms ASC"
        )
          .bind(endpointId)
          .all();
        return jsonResp(results);
      }

      const ackMatch = path.match(/^\/v1\/welcomes\/([^/]+)\/ack$/);
      if (ackMatch && request.method === "POST") {
        const wId = decodeURIComponent(ackMatch[1]);
        const endpointId = `${auth.user_id}:${auth.device_id}`;
        await env.DB.prepare(
          "UPDATE pending_welcomes SET acked_at_ms = ?1 WHERE welcome_id = ?2 AND recipient_endpoint_id = ?3"
        )
          .bind(Date.now(), wId, endpointId)
          .run();
        return jsonResp({ acked: true });
      }

      if ((path === "/v1/blobs/raw" || path === "/v1/blobs") && request.method === "POST") {
        const limit = checkRateLimit(`blob:user:${auth.quota_user_id}`, 60, 60_000);
        if (!limit.allowed) {
          return errResp(`Upload rate limit exceeded. Try again in ${limit.retryAfterSec}s.`, 429, "rate_limited", limit.retryAfterSec);
        }
        const upload = uploadBlob(request, env, await loadServerSettings(env), auth.quota_user_id, newId("blb"), path.endsWith("/raw"));
        // Keep cleanup alive if the client disconnects mid-write.
        ctx.waitUntil(upload.then(() => {}, () => {}));
        return jsonResp(await upload);
      }

      const blobMatch = path.match(/^\/v1\/blobs\/([^/]+)(\/raw)?$/);
      if (blobMatch && request.method === "GET") {
        return await downloadBlob(env, decodeURIComponent(blobMatch[1]), Boolean(blobMatch[2]), {
          ...baseSecurityHeaders(), ...corsHeaders(),
        });
      }

      return errResp("not found", 404);
    } catch (e: any) {
      if (e instanceof BlobError) return errResp(e.message, e.status, e.code);
      if (String(e?.message).includes("stale_mls_write") || String(e?.cause).includes("stale_mls_write")) {
        return errResp("room state changed or MLS removal pending", 409, "conflict");
      }
      return errResp(e?.message ?? "internal error", 500);
    }
  },
};

let agentPairingSchemaReady = false;
async function ensureAgentPairingSchema(env: Env): Promise<void> {
  if (agentPairingSchemaReady) return;
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS agent_pairing_sessions (
      pairing_code TEXT PRIMARY KEY,
      poll_secret TEXT NOT NULL,
      agent_name TEXT NOT NULL,
      runtime TEXT NOT NULL,
      host_name TEXT,
      status TEXT NOT NULL DEFAULT 'pending',
      owner_user_id TEXT,
      agent_id TEXT,
      room_id TEXT,
      agent_token TEXT,
      daemon_socket_path TEXT,
      created_at_ms INTEGER NOT NULL,
      expires_at_ms INTEGER NOT NULL
    )`
  ).run();
  agentPairingSchemaReady = true;
}

function normalizePairingCode(raw: string): string {
  const alnum = raw.trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
  return alnum.length === 8 ? `${alnum.slice(0, 4)}-${alnum.slice(4)}` : raw.trim().toUpperCase();
}

function generatePairingCode(): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  let out = "";
  for (let i = 0; i < 8; i++) {
    if (i === 4) out += "-";
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}
