// ============================================================================
// Envra Cloudflare Relay — Security, Rate Limiting, Versioning & Hygiene Module
// ============================================================================

export const RELAY_VERSION = "1.1.0";
export const API_VERSION = 1;
export const MIN_API_VERSION = 1;
export const MAX_API_VERSION = 1;

export const SESSION_TTL_MS = 90 * 24 * 60 * 60 * 1000; // 90 days sliding window
export const MAX_JSON_BODY_BYTES = 4 * 1024 * 1024; // 4 MB cap for standard JSON routes

export function buildRelayCapabilities(env: { BLOBS_R2?: unknown; USER_HUB?: unknown }): string[] {
  const caps = [
    "raw_blobs",
    "agent_pairing",
    "bot_claims",
    "dm_idempotent",
    "room_disband_404",
    "atomic_seq",
    "token_hash_v1",
    "rate_limit_v1",
  ];
  if (env.BLOBS_R2) caps.push("r2_storage");
  if (env.USER_HUB) caps.push("ws_push");
  return caps;
}

export function baseSecurityHeaders(): Record<string, string> {
  return {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
  };
}

export function adminHtmlSecurityHeaders(): Record<string, string> {
  return {
    "Content-Type": "text/html; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy":
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'",
  };
}

/**
 * Constant-time string comparison to eliminate timing side-channels on password & token hashes.
 */
export function constantTimeEqual(a: string, b: string): boolean {
  const aBytes = new TextEncoder().encode(a);
  const bBytes = new TextEncoder().encode(b);
  const len = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length ^ bBytes.length;
  for (let i = 0; i < len; i++) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Hashes a bearer session token with SHA-256 (`sha256:<hex>`) so raw tokens are never stored at rest in D1.
 */
export async function hashSessionToken(rawToken: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rawToken));
  const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  return `sha256:${hex}`;
}

export function getClientIp(request: Request): string {
  const cfIp = request.headers.get("CF-Connecting-IP");
  if (cfIp && cfIp.trim()) return cfIp.trim();
  const xff = request.headers.get("X-Forwarded-For");
  if (xff && xff.trim()) return xff.split(",")[0].trim();
  return "unknown";
}

// ============================================================================
// Bounded In-Isolate Sliding-Window Rate Limiter
// ============================================================================

interface RateBucket {
  count: number;
  resetAtMs: number;
}

const rateBuckets = new Map<string, RateBucket>();
let lastRatePruneMs = 0;

export function checkRateLimit(
  key: string,
  limit: number,
  windowMs: number
): { allowed: boolean; retryAfterSec: number } {
  const now = Date.now();
  // Periodic bounded cleanup so isolate memory stays flat under high cardinality
  if (rateBuckets.size > 4096 || now - lastRatePruneMs > 60_000) {
    lastRatePruneMs = now;
    for (const [k, b] of rateBuckets) {
      if (b.resetAtMs <= now) rateBuckets.delete(k);
    }
    if (rateBuckets.size > 8192) {
      rateBuckets.clear();
    }
  }

  const existing = rateBuckets.get(key);
  if (!existing || existing.resetAtMs <= now) {
    rateBuckets.set(key, { count: 1, resetAtMs: now + windowMs });
    return { allowed: true, retryAfterSec: 0 };
  }

  if (existing.count >= limit) {
    const retryAfterSec = Math.max(1, Math.ceil((existing.resetAtMs - now) / 1000));
    return { allowed: false, retryAfterSec };
  }

  existing.count += 1;
  return { allowed: true, retryAfterSec: 0 };
}

export function checkJsonBodySize(request: Request, maxBytes = MAX_JSON_BODY_BYTES): boolean {
  const cl = request.headers.get("Content-Length");
  if (!cl) return true;
  const n = Number(cl);
  return !Number.isFinite(n) || n <= maxBytes;
}

// ============================================================================
// Periodic Retention & Hygiene Cleanup (Cron Trigger + Opportunistic Guard)
// ============================================================================

export async function cleanupExpiredRelayData(
  env: { DB: D1Database },
  retentionDays: number
): Promise<void> {
  const now = Date.now();

  const sevenDaysAgo = now - 7 * 24 * 60 * 60 * 1000;
  const sessionCutoff = now - SESSION_TTL_MS;

  const stmts: D1PreparedStatement[] = [
    env.DB.prepare("DELETE FROM mls_key_packages WHERE consumed_at_ms IS NOT NULL AND consumed_at_ms < ?1").bind(
      sevenDaysAgo
    ),
    env.DB.prepare("DELETE FROM pending_welcomes WHERE acked_at_ms IS NOT NULL AND acked_at_ms < ?1").bind(
      sevenDaysAgo
    ),
    env.DB.prepare("DELETE FROM sessions WHERE created_at_ms < ?1").bind(sessionCutoff),
  ];

  if (retentionDays > 0) {
    const envCutoff = now - retentionDays * 24 * 60 * 60 * 1000;
    // Keep MLS commits so offline devices can still advance to the current epoch.
    stmts.push(env.DB.prepare("DELETE FROM envelopes WHERE msg_type = 'app' AND created_at_ms < ?1").bind(envCutoff));
  }

  await env.DB.batch(stmts);

  // Optional tables (may not exist on fresh DB before first use)
  try {
    await env.DB.prepare("DELETE FROM agent_pairing_sessions WHERE expires_at_ms < ?1").bind(now).run();
  } catch {
    // ignore if table not yet created
  }
  try {
    await env.DB.prepare("DELETE FROM admin_sessions WHERE expires_at_ms < ?1").bind(now).run();
  } catch {
    // ignore if table not yet created
  }
}
