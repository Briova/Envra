//! Optional APNs delivery. Only opaque routing IDs cross the push boundary.
//! Authorization, membership and device state are checked again at dispatch.
use super::{
    authenticate_principal, extract_bearer, hash_session_token, ApiError, AppState, AuthSession,
    RateLimiter, SESSION_TTL_MS,
};
use axum::{
    extract::{rejection::JsonRejection, Extension, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use chrono::Utc;
use envra_proto::{new_prefixed_id, RoomKind};
use futures_util::{stream, StreamExt};
use ring::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING},
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};
use tokio::sync::mpsc;

#[derive(Deserialize)]
pub(super) struct Registration {
    token: String,
    environment: String,
    muted_room_ids: Vec<String>,
    language: String,
}

fn valid_id(id: &str) -> bool {
    (1..=180).contains(&id.len())
        && id
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_'))
}

fn valid_ids(ids: &[String]) -> bool {
    ids.len() <= 4096 && ids.iter().all(|id| valid_id(id))
}

fn valid_token(token: &str) -> bool {
    (32..=512).contains(&token.len())
        && token.len().is_multiple_of(2)
        && token.bytes().all(|ch| ch.is_ascii_hexdigit())
}

// Both Relays use this catalog as their allowlist and source of lock-screen text.
static ALERT_BODIES: LazyLock<HashMap<String, String>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../locales/apns.json")).expect("valid APNs translations")
});

async fn human_session(state: &AppState, headers: &HeaderMap) -> Result<AuthSession, ApiError> {
    let auth = authenticate_principal(state, headers).await?;
    if auth.scoped_group_id.is_some() {
        return Err(ApiError::forbidden("human session required"));
    }
    Ok(auth)
}

pub(super) async fn register(
    State(state): State<AppState>,
    Extension(service): Extension<Arc<Service>>,
    Extension(limiter): Extension<Arc<RateLimiter>>,
    headers: HeaderMap,
    body: Result<Json<Registration>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let auth = human_session(&state, &headers).await?;
    limiter
        .check("apns", &auth.device_id, 60, 60_000)
        .map_err(|retry| ApiError::rate_limited("Too many device updates", retry))?;
    // Never echo the raw token or deserialization details in errors.
    let invalid = || ApiError {
        code: Some("invalid_request"),
        ..ApiError::bad_request("invalid push registration")
    };
    let Json(mut req) = body.map_err(|_| invalid())?;
    if !valid_token(&req.token)
        || !matches!(req.environment.as_str(), "sandbox" | "production")
        || !ALERT_BODIES.contains_key(&req.language)
        || !valid_ids(&req.muted_room_ids)
    {
        return Err(invalid());
    }
    if !valid_id(&auth.device_id) {
        return Err(ApiError::unauthorized("invalid device session"));
    }
    req.muted_room_ids.sort_unstable();
    req.muted_room_ids.dedup();
    let now = Utc::now().timestamp_millis();
    if !service.environments.contains(&req.environment) {
        return Err(ApiError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: Some("apns_unavailable"),
            ..ApiError::internal("Push notifications are unavailable for this environment")
        });
    }

    // A reinstall or account change may reuse the same Apple token. The single
    // statement transfers that token and replaces the current device atomically.
    let result = sqlx::query(
        "INSERT OR REPLACE INTO push_tokens
         (device_id, session_hash, environment, token, language, muted_room_ids, registration_id, registered_at_ms)
         SELECT d.device_id, s.token, ?1, ?2, ?3, ?4, ?5, ?6
         FROM sessions s
         JOIN devices d ON d.device_id = s.device_id AND d.user_id = s.user_id
         JOIN users u ON u.user_id = s.user_id
         WHERE s.token = ?7 AND s.device_id = ?8 AND s.user_id = ?9
           AND d.revoked_at_ms IS NULL AND u.is_disabled = 0 AND s.created_at_ms >= ?10",
    )
    .bind(req.environment)
    .bind(req.token.to_ascii_lowercase())
    .bind(req.language)
    .bind(json!(req.muted_room_ids).to_string())
    .bind(new_prefixed_id("push"))
    .bind(now)
    .bind(hash_session_token(extract_bearer(&headers)?))
    .bind(auth.device_id)
    .bind(auth.user_id)
    .bind(now - SESSION_TTL_MS)
    .execute(&state.db)
    .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::unauthorized("no active device session"));
    }
    Ok(Json(json!({ "ok": true })))
}

pub(super) async fn unregister(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let auth = human_session(&state, &headers).await?;
    sqlx::query("DELETE FROM push_tokens WHERE device_id = ?1 AND session_hash = ?2")
        .bind(auth.device_id)
        .bind(hash_session_token(extract_bearer(&headers)?))
        .execute(&state.db)
        .await?;
    Ok(Json(json!({ "ok": true })))
}

struct Job {
    room: String,
    sender: String,
    owner_device: Option<String>,
    envelope: String,
    sent_ms: i64,
    mention_exceptions: HashSet<String>,
}

#[derive(sqlx::FromRow)]
struct Recipient {
    device_id: String,
    user_id: String,
    environment: String,
    token: String,
    language: String,
    registration_id: String,
    registered_at_ms: i64,
    muted: bool,
}

impl Job {
    async fn recipients(&self, db: &SqlitePool) -> Result<Vec<Recipient>, sqlx::Error> {
        let mut recipients = sqlx::query_as::<_, Recipient>(
            "SELECT p.device_id, u.user_id, p.environment, p.token, p.language,
                    p.registration_id, p.registered_at_ms,
                    EXISTS(SELECT 1 FROM json_each(p.muted_room_ids) WHERE value = ?1) AS muted
             FROM room_members m
             JOIN users u ON u.user_id = m.user_id
             JOIN devices d ON d.user_id = m.user_id
             JOIN push_tokens p ON p.device_id = d.device_id
             JOIN sessions s ON s.token = p.session_hash AND s.user_id = d.user_id AND s.device_id = d.device_id
             WHERE m.room_id = ?1 AND (m.user_id != ?2 OR (?5 IS NOT NULL AND d.device_id != ?5))
               AND m.added_at_ms <= ?3
               AND d.revoked_at_ms IS NULL AND u.is_disabled = 0 AND s.created_at_ms >= ?4
               AND NOT EXISTS (SELECT 1 FROM user_blocks
                               WHERE blocker_user_id = m.user_id AND blocked_user_id = ?2)",
        )
        .bind(&self.room)
        .bind(&self.sender)
        .bind(self.sent_ms)
        .bind(Utc::now().timestamp_millis() - SESSION_TTL_MS)
        .bind(self.owner_device.as_deref())
        .fetch_all(db)
        .await?;
        recipients.retain(|p| {
            valid_token(&p.token)
                && valid_id(&p.device_id)
                && (!p.muted || self.mention_exceptions.contains(&p.user_id))
        });
        Ok(recipients)
    }

    fn payload(&self, recipient: &Recipient) -> Value {
        let body = ALERT_BODIES
            .get(&recipient.language)
            .unwrap_or(&ALERT_BODIES["en"]);
        json!({
            "aps": {
                "alert": { "title": "Envra", "body": body },
                "sound": "default", "category": "ENVRA_MESSAGE", "thread-id": self.room
            },
            "envra_room_id": self.room,
            "envra_envelope_id": self.envelope,
            "envra_device_id": recipient.device_id
        })
    }

    async fn dispatch(self, db: &SqlitePool, providers: &[Provider]) {
        let Ok(recipients) = self.recipients(db).await else {
            tracing::warn!("Could not query devices for APNs");
            return;
        };
        stream::iter(recipients)
            .for_each_concurrent(8, |p| async {
                if let Some(provider) = providers
                    .iter()
                    .find(|cfg| cfg.environment == p.environment)
                {
                    provider.send(db, &self, p).await;
                }
            })
            .await;
    }
}

pub(super) struct Service {
    pub(super) environments: Vec<String>,
    queue: Option<mpsc::Sender<Job>>,
}

impl Service {
    pub(super) fn from_env(db: &SqlitePool) -> Self {
        let mut providers = Vec::new();
        let var = |name: &str| std::env::var(name).unwrap_or_default().trim().to_string();
        let team = var("ENVRA_APNS_TEAM_ID");
        let mut topic = var("ENVRA_APNS_TOPIC");
        if topic.is_empty() {
            topic = "app.envra.client".to_string();
        }
        for (env, prefix, endpoint) in [
            (
                "sandbox",
                "ENVRA_APNS_SANDBOX",
                "https://api.sandbox.push.apple.com",
            ),
            ("production", "ENVRA_APNS", "https://api.push.apple.com"),
        ] {
            let kid = var(&format!("{prefix}_KEY_ID"));
            let key = var(&format!("{prefix}_PRIVATE_KEY"));
            if key.is_empty() && kid.is_empty() {
                continue;
            }
            if let Some(provider) = Provider::new(env, endpoint, &team, &topic, &kid, &key) {
                providers.push(provider);
            } else {
                tracing::warn!(
                    environment = env,
                    "Invalid APNs configuration, push disabled"
                );
            }
        }
        Self::new(db, providers)
    }

    fn new(db: &SqlitePool, providers: Vec<Provider>) -> Self {
        let environments = providers.iter().map(|p| p.environment.to_owned()).collect();
        if providers.is_empty() {
            return Self {
                environments,
                queue: None,
            };
        }
        // Keep work bounded and off the submission path. An outage at Apple
        // must never block encrypted message delivery or WebSocket updates.
        let db = db.clone();
        let (tx, rx) = mpsc::channel::<Job>(128);
        tokio::spawn(async move {
            stream::unfold(rx, |mut rx| async { rx.recv().await.map(|job| (job, rx)) })
                .for_each_concurrent(4, |job| job.dispatch(&db, &providers))
                .await;
        });
        Self {
            environments,
            queue: Some(tx),
        }
    }

    pub(super) fn enqueue(
        &self,
        room: String,
        kind: RoomKind,
        auth: &AuthSession,
        envelope: &str,
        sent_ms: i64,
        hint: envra_proto::MessagePush,
    ) {
        let Some(queue) = &self.queue else { return };
        let mentions = hint.mention_user_ids;
        if !valid_id(&room) || !valid_ids(&mentions) {
            return;
        }
        let mention_exceptions = if matches!(kind, RoomKind::Channel | RoomKind::Group) {
            mentions.into_iter().collect()
        } else {
            HashSet::new()
        };
        if queue
            .try_send(Job {
                room,
                sender: auth.user_id.clone(),
                owner_device: hint.agent_reply.then(|| auth.device_id.clone()),
                envelope: envelope.to_owned(),
                sent_ms,
                mention_exceptions,
            })
            .is_err()
        {
            tracing::warn!("APNs queue unavailable, skipping notification");
        }
    }
}

struct Provider {
    environment: &'static str,
    endpoint: String,
    topic: String,
    team_id: String,
    key_id: String,
    key: EcdsaKeyPair,
    jwt: Mutex<Option<(i64, String)>>,
    client: reqwest::Client,
}

impl Provider {
    fn new(
        environment: &'static str,
        endpoint: &str,
        team_id: &str,
        topic: &str,
        key_id: &str,
        pem: &str,
    ) -> Option<Self> {
        if ![team_id, key_id]
            .iter()
            .all(|s| s.len() == 10 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
            || topic.is_empty()
            || topic.len() > 255
            || !topic
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return None;
        }
        let encoded: String = pem
            .replace("\\n", "\n")
            .lines()
            .map(str::trim)
            .filter(|s| !s.starts_with("-----"))
            .collect();
        let der = STANDARD.decode(encoded).ok()?;
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &SystemRandom::new())
                .ok()?;
        let client = reqwest::Client::builder()
            .http2_prior_knowledge()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .build()
            .ok()?;
        Some(Self {
            environment,
            endpoint: endpoint.to_owned(),
            topic: topic.to_owned(),
            team_id: team_id.to_owned(),
            key_id: key_id.to_owned(),
            key,
            client,
            jwt: Mutex::new(None),
        })
    }

    // APNs accepts a token for one hour and can throttle rotations more
    // frequent than every 20 minutes on a shared HTTP/2 connection.
    fn jwt(&self, now: i64) -> Option<String> {
        let mut cache = self.jwt.lock().ok()?;
        if let Some((issued_at, token)) = &*cache {
            if (0..3_000).contains(&(now - issued_at)) {
                return Some(token.clone());
            }
        }
        let header =
            URL_SAFE_NO_PAD.encode(json!({"alg": "ES256", "kid": self.key_id}).to_string());
        let claims = URL_SAFE_NO_PAD.encode(json!({"iss": self.team_id, "iat": now}).to_string());
        let message = format!("{header}.{claims}");
        let signature = self
            .key
            .sign(&SystemRandom::new(), message.as_bytes())
            .ok()?;
        let token = format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature));
        *cache = Some((now, token.clone()));
        Some(token)
    }

    async fn send(&self, db: &SqlitePool, job: &Job, p: Recipient) {
        let now = Utc::now().timestamp();
        let Some(jwt) = self.jwt(now) else {
            tracing::warn!("APNs signing failed");
            return;
        };
        let response = self
            .client
            .post(format!("{}/3/device/{}", self.endpoint, p.token))
            .bearer_auth(jwt)
            .header("apns-push-type", "alert")
            .header("apns-priority", "10")
            .header("apns-topic", &self.topic)
            .header("apns-expiration", (now + 3600).to_string())
            .json(&job.payload(&p))
            .send()
            .await;
        // reqwest errors carry the request URL, which contains a device token.
        let Ok(response) = response else {
            tracing::warn!(environment = self.environment, "APNs delivery failed");
            return;
        };
        let status = response.status();
        if status.is_success() {
            return;
        }
        let error = response.json::<Value>().await.unwrap_or(Value::Null);
        if (status == StatusCode::GONE
            && error["timestamp"]
                .as_i64()
                .is_none_or(|ts| ts >= p.registered_at_ms))
            || (status == StatusCode::BAD_REQUEST && error["reason"] == "BadDeviceToken")
        {
            // Never remove a registration refreshed while Apple's reply was in flight.
            if sqlx::query("DELETE FROM push_tokens WHERE device_id = ?1 AND registration_id = ?2")
                .bind(p.device_id)
                .bind(p.registration_id)
                .execute(db)
                .await
                .is_err()
            {
                tracing::warn!("Failed to invalidate an expired APNs registration");
            }
        } else {
            tracing::warn!(
                environment = self.environment,
                status = status.as_u16(),
                "APNs rejected notification"
            );
        }
    }
}

#[cfg(test)]
mod tests;
