import type { Env } from "./index";
import { SESSION_TTL_MS } from "./security";
import translations from "../../../crates/envra-server/locales/apns.json";

const environments = ["sandbox", "production"] as const;
type Environment = typeof environments[number];
// A device chooses a language. Alert text always comes from this allowlist.
const alertBodies = new Map(Object.entries(translations));

interface Registration {
  token: string;
  environment: Environment;
  language: string;
  muted_room_ids: string[];
}

function validId(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9_-]{1,180}$/.test(value);
}

function validIds(value: unknown): value is string[] {
  return Array.isArray(value) && value.length <= 4096 && value.every(validId);
}

function validToken(value: unknown): value is string {
  return typeof value === "string" && /^(?:[\da-fA-F]{2}){16,256}$/.test(value);
}

export function validRegistration(value: unknown): value is Registration {
  if (!value || typeof value !== "object") return false;
  const r = value as Partial<Registration>;
  return validToken(r.token) && (r.environment === "production" || r.environment === "sandbox")
    && typeof r.language === "string" && alertBodies.has(r.language) && validIds(r.muted_room_ids);
}

export async function registerPush(
  db: D1Database, sessionHash: string, deviceId: string, userId: string, r: Registration
): Promise<boolean> {
  if (!validId(deviceId)) return false;
  const now = Date.now();
  // Recheck the binding inside the write. A token can move to a new account or
  // rotate on one device. Never leave a second registration for the same token.
  const result = await db.prepare(
    `INSERT OR REPLACE INTO push_tokens
       (device_id, user_id, session_hash, environment, token, language, muted_room_ids, registered_at_ms, registration_id)
     SELECT s.device_id, s.user_id, s.token, ?1, ?2, ?3, ?4, ?5, ?6
     FROM sessions s JOIN devices d ON d.device_id=s.device_id AND d.user_id=s.user_id
     JOIN users u ON u.user_id=s.user_id
     WHERE s.token=?7 AND s.device_id=?8 AND s.user_id=?9 AND s.created_at_ms>=?10
       AND u.is_disabled=0 AND d.revoked_at_ms IS NULL`
  ).bind(r.environment, r.token.toLowerCase(), r.language, JSON.stringify([...new Set(r.muted_room_ids)]),
         now, crypto.randomUUID(), sessionHash, deviceId, userId, now - SESSION_TTL_MS).run();
  return result.meta.changes > 0;
}

interface SigningKey {
  keyId: string;
  team: string;
  key: CryptoKey;
  topic: string;
}

// Development and release keys can have different scopes. Never send a token
// to the opposite host as a fallback, even when the current host rejects it.
async function signingKey(env: Env, environment: Environment): Promise<SigningKey | null> {
  const sandbox = environment === "sandbox";
  const keyId = (sandbox ? env.ENVRA_APNS_SANDBOX_KEY_ID : env.ENVRA_APNS_KEY_ID)?.trim();
  const pem = sandbox ? env.ENVRA_APNS_SANDBOX_PRIVATE_KEY : env.ENVRA_APNS_PRIVATE_KEY;
  const team = env.ENVRA_APNS_TEAM_ID?.trim();
  const topic = env.ENVRA_APNS_TOPIC?.trim() || "app.envra.client";
  if (!pem || !team || !keyId || !/^[a-zA-Z0-9]{10}$/.test(team) || !/^[a-zA-Z0-9]{10}$/.test(keyId)
    || !/^[a-zA-Z0-9.-]{1,255}$/.test(topic)) return null;
  try {
    const encoded = pem.replace(/\\n/g, "\n").replace(/-----(BEGIN|END) PRIVATE KEY-----|\s/g, "");
    const bytes = Uint8Array.from(atob(encoded), ch => ch.charCodeAt(0));
    const key = await crypto.subtle.importKey("pkcs8", bytes, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    return { keyId, team, key, topic };
  } catch {
    return null;
  }
}

export async function apnsEnvironments(env: Env): Promise<Environment[]> {
  const keys = await Promise.all(environments.map(name => signingKey(env, name)));
  return environments.filter((_, i) => keys[i] !== null);
}

const providerTokens = new Map<Environment, { keyId: string; team: string; jwt: string; issued: number }>();

function base64url(value: string): string {
  return btoa(value).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function providerToken(environment: Environment, signer: SigningKey): Promise<string> {
  const { keyId, team, key } = signer;
  const now = Math.floor(Date.now() / 1000);
  const cached = providerTokens.get(environment);
  if (cached && cached.keyId === keyId && cached.team === team && cached.issued <= now
      && now - cached.issued < 50 * 60) return cached.jwt;
  const header = base64url(JSON.stringify({ alg: "ES256", kid: keyId }));
  const claims = base64url(JSON.stringify({ iss: team, iat: now }));
  const input = header + "." + claims;
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, new TextEncoder().encode(input));
  const jwt = input + "." + base64url(String.fromCharCode(...new Uint8Array(signature)));
  providerTokens.set(environment, { keyId, team, issued: now, jwt });
  return jwt;
}

interface Destination {
  device_id: string;
  user_id: string;
  registration_id: string;
  registered_at_ms: number;
  token: string;
  environment: Environment;
  language: string;
  muted: number;
}

async function deliver(
  db: D1Database, device: Destination, topic: string, jwt: string, roomId: string, envelopeId: string
): Promise<void> {
  const host = device.environment === "sandbox" ? "api.sandbox.push.apple.com" : "api.push.apple.com";
  const response = await fetch(`https://${host}/3/device/${device.token}`, {
    method: "POST",
    redirect: "manual",
    signal: AbortSignal.timeout(8000),
    headers: {
      authorization: "bearer " + jwt,
      "content-type": "application/json",
      "apns-topic": topic,
      "apns-push-type": "alert",
      "apns-priority": "10",
      "apns-expiration": String(Math.floor(Date.now() / 1000) + 3600),
    },
    body: JSON.stringify({
      aps: {
        alert: { title: "Envra", body: alertBodies.get(device.language) ?? translations.en },
        sound: "default", category: "ENVRA_MESSAGE", "thread-id": roomId,
      },
      envra_room_id: roomId, envra_envelope_id: envelopeId, envra_device_id: device.device_id,
    }),
  });

  if (response.ok) {
    await response.body?.cancel();
    return;
  }
  if (response.status === 400 || response.status === 410) {
    const error = await response.json<{ timestamp?: number; reason?: string }>().catch(() => null);
    if ((response.status === 410 && (error?.timestamp == null || error.timestamp >= device.registered_at_ms))
      || (response.status === 400 && error?.reason === "BadDeviceToken")) {
      // Do not drop a re-registration made while the Apple request was in flight.
      await db.prepare("DELETE FROM push_tokens WHERE device_id=?1 AND registration_id=?2")
        .bind(device.device_id, device.registration_id).run();
      return;
    }
  } else await response.body?.cancel();
  // Never log the request URL, the JWT, or any part of the response body.
  console.warn("APNs rejected a notification", response.status);
}

export async function pushMessage(
  env: Env, sender: string, roomId: string, roomKind: string, envelopeId: string, created: number,
  mentionIds: unknown, ownerDevice: string | null
): Promise<void> {
  if (!validId(roomId) || !validIds(mentionIds) ||
    (!env.ENVRA_APNS_PRIVATE_KEY && !env.ENVRA_APNS_SANDBOX_PRIVATE_KEY)) return;

  // Mention IDs are transient mute exceptions. Never use them to add recipients
  // or pass them to D1, Apple, WebSocket subscribers, or the stored envelope.
  const mentioned = new Set(roomKind === "channel" || roomKind === "group" ? mentionIds : []);
  const { results } = await env.DB.prepare(
    `SELECT p.device_id, p.user_id, p.registration_id, p.registered_at_ms, p.token, p.environment, p.language,
            EXISTS(SELECT 1 FROM json_each(p.muted_room_ids) WHERE value=?1) AS muted
     FROM room_members m JOIN push_tokens p ON p.user_id=m.user_id
     JOIN users u ON u.user_id=p.user_id
     JOIN devices d ON d.user_id=p.user_id AND d.device_id=p.device_id
     JOIN sessions s ON s.token=p.session_hash AND s.user_id=p.user_id AND s.device_id=p.device_id
     WHERE m.room_id=?1 AND (m.user_id!=?2 OR (?5 IS NOT NULL AND d.device_id!=?5))
       AND m.added_at_ms<=?3 AND s.created_at_ms>=?4
       AND u.is_disabled=0 AND d.revoked_at_ms IS NULL
       AND NOT EXISTS (SELECT 1 FROM user_blocks WHERE blocker_user_id=m.user_id AND blocked_user_id=?2)`
  ).bind(roomId, sender, created, Date.now() - SESSION_TTL_MS, ownerDevice).all<Destination>();

  await Promise.all(environments.map(async environment => {
    const targets = results.filter(d => d.environment === environment && validToken(d.token) && validId(d.device_id)
      && (!d.muted || mentioned.has(d.user_id)));
    if (!targets.length) return;
    const signer = await signingKey(env, environment);
    if (!signer) return;
    const jwt = await providerToken(environment, signer);
    // Bound open subrequests, including when many recipients share a channel.
    const devices = targets.values();
    await Promise.all(Array.from({ length: Math.min(3, targets.length) }, async () => {
      for (const device of devices) {
        try {
          await deliver(env.DB, device, signer.topic, jwt, roomId, envelopeId);
        } catch {
          console.warn("APNs delivery failed");
        }
      }
    }));
  }));
}
