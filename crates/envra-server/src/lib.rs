//! Zero-knowledge relay server for Envra (Axum + Tokio + SQLx + WebSocket).
//! Supports SQLite WAL mode for zero-dependency self-hosting and exposes
//! identical `/v1/*` HTTP + `/v1/ws` protocols to the Cloudflare Worker backend.

pub mod admin;
mod apns;
mod blobs;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use envra_proto::{
    new_prefixed_id, AgentPairingPreviewDto, ApproveAgentPairingRequest, AuthResponse,
    BotClaimInfoResponse, ChannelInvitePreviewDto, ChannelJoinRequestDto, ClaimKeyPackagesRequest,
    ClaimKeyPackagesResponse, ClaimedEndpointKeyPackage, CompleteBotClaimRequest,
    ContactRequestDto, ContactRequestStatus, CreateAgentPairingSessionRequest,
    CreateAgentPairingSessionResponse, CreateBotClaimRequest, CreateRoomRequest,
    CreateWorkspaceRequest, DeviceCert, DevicePublicInfo, EnvelopeDto, EpochConflictResponse,
    JoinChannelRequest, JoinWorkspaceRequest, KeyPackageCountResponse, LoginRequest, MyDeviceDto,
    PendingBotClaimDto, PendingWelcomeDto, PollAgentPairingResponse, PollBotClaimResponse,
    RegisterRequest, RemoveRoomMemberRequest, RequestBotClaimRequest, RequestBotClaimResponse,
    RespondChannelJoinRequest, RespondContactRequest, RevokeOtherDevicesResponse, RoomKind,
    RoomSummaryDto, SendContactRequest, SubmitCommitRequest, SubmitEnvelopeResponse,
    SubmitMessageRequest, SystemChannelStatusDto, SystemRekeyRequest, TransferRoomOwnerRequest,
    UpdateProfileRequest, UploadAvatarRequest,
    UploadKeyPackagesRequest, UploadKeyPackagesResponse, UserPublicInfo, WorkspaceDto,
    WorkspaceMembersResponse, WsClientFrame, WsServerFrame,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{Extension, Path, Query, State, WebSocketUpgrade};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};
use tokio::sync::{mpsc, RwLock};
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

pub const RELAY_VERSION: &str = "1.1.0";
pub const API_VERSION: u32 = 1;
pub const MIN_API_VERSION: u32 = 1;
pub const MAX_API_VERSION: u32 = 1;
pub const SESSION_TTL_MS: i64 = 90 * 24 * 3600 * 1000;
const MAX_JSON_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_BLOB_BODY_BYTES: usize = 128 * 1024 * 1024;

pub(crate) fn relay_capabilities() -> Vec<String> {
    vec![
        "mls_e2ee".to_string(),
        "raw_blobs".to_string(),
        "agent_pairing".to_string(),
        "bot_claims".to_string(),
        "dm_idempotency".to_string(),
        "dm_idempotent".to_string(),
        "ws_push".to_string(),
        "rate_limit_v1".to_string(),
        "token_hash_v1".to_string(),
        "unclaimed_bot_filter".to_string(),
        "atomic_seq".to_string(),
        "rate_limits".to_string(),
        "hashed_sessions".to_string(),
    ]
}

pub(crate) fn hash_session_token(raw_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_token.as_bytes());
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

pub(crate) fn client_ip_from_headers(headers: &HeaderMap) -> String {
    if let Some(ip) = headers
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return ip.to_string();
    }
    if let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
    {
        if let Some(first) = xff.split(',').next().map(str::trim).filter(|s| !s.is_empty()) {
            return first.to_string();
        }
    }
    if let Some(ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return ip.to_string();
    }
    "local".to_string()
}

/// Bounded in-memory sliding-window rate limiter keyed by `(bucket, identifier)`.
pub struct RateLimiter {
    buckets: Mutex<HashMap<String, (u32, i64)>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `Ok(())` if within quota, or `Err(retry_after_sec)` when throttled.
    pub fn check(&self, bucket: &str, key: &str, limit: u32, window_ms: i64) -> Result<(), u64> {
        let now = Utc::now().timestamp_millis();
        let composite = format!("{}:{}", bucket, key);
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 10_000 {
            map.retain(|_, (_, exp)| *exp > now);
        }
        let entry = map.entry(composite).or_insert((0, now + window_ms));
        if now >= entry.1 {
            entry.0 = 1;
            entry.1 = now + window_ms;
            return Ok(());
        }
        if entry.0 >= limit {
            let retry_ms = (entry.1 - now).max(1_000);
            let retry_sec = ((retry_ms + 999) / 1_000) as u64;
            return Err(retry_sec);
        }
        entry.0 += 1;
        Ok(())
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

/// A lagging reader must reconnect and catch up through the durable envelope log.
#[derive(Clone)]
pub struct WsPeer {
    queue: mpsc::Sender<WsServerFrame>,
    disconnect: tokio::sync::watch::Sender<bool>,
}

impl WsPeer {
    pub fn is_closed(&self) -> bool {
        self.queue.is_closed() || *self.disconnect.borrow()
    }

    fn send(&self, frame: WsServerFrame) {
        if self.queue.try_send(frame).is_err() {
            let _ = self.disconnect.send(true);
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub ws_hub: Arc<RwLock<HashMap<String, Vec<WsPeer>>>>,
}

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
    code: Option<&'static str>,
    retry_after_sec: Option<u64>,
    body: Option<serde_json::Value>,
}

impl ApiError {
    fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: msg.into(),
            code: Some("bad_request"),
            retry_after_sec: None,
            body: None,
        }
    }
    fn unauthorized(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: msg.into(),
            code: Some("unauthorized"),
            retry_after_sec: None,
            body: None,
        }
    }
    fn forbidden(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: msg.into(),
            code: Some("forbidden"),
            retry_after_sec: None,
            body: None,
        }
    }
    fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: msg.into(),
            code: Some("not_found"),
            retry_after_sec: None,
            body: None,
        }
    }
    fn gone(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::GONE,
            message: msg.into(),
            code: Some("expired"),
            retry_after_sec: None,
            body: None,
        }
    }
    fn conflict(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: msg.into(),
            code: Some("conflict"),
            retry_after_sec: None,
            body: None,
        }
    }
    pub(crate) fn rate_limited(msg: impl Into<String>, retry_after_sec: u64) -> Self {
        let message = msg.into();
        let body = serde_json::json!({
            "error": message,
            "code": "rate_limited",
            "retry_after_sec": retry_after_sec,
        });
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message,
            code: Some("rate_limited"),
            retry_after_sec: Some(retry_after_sec),
            body: Some(body),
        }
    }
    fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: msg.into(),
            code: Some("internal_error"),
            retry_after_sec: None,
            body: None,
        }
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        Self::internal(format!("database error: {e}"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut resp = if let Some(body) = self.body {
            (self.status, Json(body)).into_response()
        } else {
            let mut obj = serde_json::json!({ "error": self.message });
            if let Some(code) = self.code {
                obj["code"] = serde_json::json!(code);
            }
            (self.status, Json(obj)).into_response()
        };
        if let Some(sec) = self.retry_after_sec {
            if let Ok(val) = HeaderValue::from_str(&sec.to_string()) {
                resp.headers_mut().insert(axum::http::header::RETRY_AFTER, val);
            }
        }
        resp
    }
}

async fn security_headers_middleware(req: axum::http::Request<axum::body::Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers
        .entry(axum::http::header::HeaderName::from_static("x-content-type-options"))
        .or_insert(HeaderValue::from_static("nosniff"));
    headers
        .entry(axum::http::header::HeaderName::from_static("x-frame-options"))
        .or_insert(HeaderValue::from_static("DENY"));
    headers
        .entry(axum::http::header::HeaderName::from_static("referrer-policy"))
        .or_insert(HeaderValue::from_static("no-referrer"));
    headers
        .entry(axum::http::header::HeaderName::from_static("permissions-policy"))
        .or_insert(HeaderValue::from_static("camera=(), microphone=(), geolocation=()"));
    resp
}

/// Periodic cleanup of expired sessions, consumed KeyPackages, acked Welcomes, and expired pairing codes.
pub async fn cleanup_expired_relay_data(pool: &SqlitePool) {
    let now = Utc::now().timestamp_millis();
    let seven_days_ago = now - 7 * 24 * 3600 * 1000;
    let session_cutoff = now - SESSION_TTL_MS;

    let _ = sqlx::query(
        "DELETE FROM mls_key_packages WHERE consumed_at_ms IS NOT NULL AND consumed_at_ms < ?1",
    )
    .bind(seven_days_ago)
    .execute(pool)
    .await;

    let _ = sqlx::query(
        "DELETE FROM pending_welcomes WHERE acked_at_ms IS NOT NULL AND acked_at_ms < ?1",
    )
    .bind(seven_days_ago)
    .execute(pool)
    .await;

    let _ = sqlx::query("DELETE FROM sessions WHERE created_at_ms < ?1")
        .bind(session_cutoff)
        .execute(pool)
        .await;

    let _ = sqlx::query("DELETE FROM admin_sessions WHERE expires_at_ms < ?1")
        .bind(now)
        .execute(pool)
        .await;

    let _ = sqlx::query("DELETE FROM agent_pairing_sessions WHERE expires_at_ms < ?1")
        .bind(now - 60_000)
        .execute(pool)
        .await;

    let _ = sqlx::query("DELETE FROM bot_claims WHERE status = 'consumed' AND updated_at_ms < ?1")
        .bind(now - 24 * 60 * 60 * 1000)
        .execute(pool)
        .await;
}

pub async fn init_sqlite_pool(db_path: &str) -> Result<SqlitePool, sqlx::Error> {
    let opts = if db_path == ":memory:" {
        SqliteConnectOptions::new()
            .filename(":memory:")
            .busy_timeout(std::time::Duration::from_secs(10))
    } else {
        SqliteConnectOptions::new()
            .filename(db_path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(std::time::Duration::from_secs(10))
    };
    // Single-connection pool prevents SQLite SQLITE_BUSY_SNAPSHOT (code 517)
    // when concurrent DEFERRED transactions upgrade to write locks.
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await?;

    sqlx::raw_sql(
        r#"
        CREATE TABLE IF NOT EXISTS users (
            user_id TEXT PRIMARY KEY,
            account TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            account_identity_pk_b64 TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS devices (
            device_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            device_name TEXT NOT NULL,
            platform TEXT NOT NULL,
            device_mls_sig_pk_b64 TEXT NOT NULL,
            device_cert_json TEXT NOT NULL,
            last_seen_at_ms INTEGER NOT NULL,
            revoked_at_ms INTEGER
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS push_tokens (
            device_id TEXT PRIMARY KEY REFERENCES devices(device_id) ON DELETE CASCADE,
            session_hash TEXT NOT NULL REFERENCES sessions(token) ON DELETE CASCADE,
            environment TEXT NOT NULL,
            token TEXT NOT NULL,
            language TEXT NOT NULL,
            muted_room_ids TEXT NOT NULL,
            registration_id TEXT NOT NULL,
            registered_at_ms INTEGER NOT NULL,
            UNIQUE(environment, token)
        );
        CREATE INDEX IF NOT EXISTS idx_push_tokens_session ON push_tokens(session_hash);
        CREATE TABLE IF NOT EXISTS contacts (
            user_id TEXT NOT NULL,
            contact_user_id TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL,
            PRIMARY KEY (user_id, contact_user_id)
        );
        CREATE TABLE IF NOT EXISTS contact_requests (
            request_id TEXT PRIMARY KEY,
            from_user_id TEXT NOT NULL,
            to_user_id TEXT NOT NULL,
            message TEXT,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at_ms INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS user_blocks (
            blocker_user_id TEXT NOT NULL,
            blocked_user_id TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL,
            PRIMARY KEY (blocker_user_id, blocked_user_id)
        );
        CREATE TABLE IF NOT EXISTS workspaces (
            workspace_id TEXT PRIMARY KEY,
            slug TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            invite_code TEXT NOT NULL UNIQUE,
            created_by_user_id TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS workspace_members (
            workspace_id TEXT NOT NULL,
            user_id TEXT NOT NULL,
            role TEXT NOT NULL,
            joined_at_ms INTEGER NOT NULL,
            PRIMARY KEY (workspace_id, user_id)
        );
        CREATE TABLE IF NOT EXISTS mls_key_packages (
            kp_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            endpoint_id TEXT NOT NULL,
            key_package_b64 TEXT NOT NULL,
            consumed_at_ms INTEGER,
            created_at_ms INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_kp_user_avail
            ON mls_key_packages(user_id, consumed_at_ms);
        CREATE TABLE IF NOT EXISTS rooms (
            room_id TEXT PRIMARY KEY,
            group_id TEXT NOT NULL UNIQUE,
            room_kind TEXT NOT NULL,
            room_name TEXT,
            invite_code TEXT,
            workspace_id TEXT,
            created_by_user_id TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS channel_join_requests (
            request_id TEXT PRIMARY KEY,
            room_id TEXT NOT NULL,
            requester_user_id TEXT NOT NULL,
            invited_by_user_id TEXT,
            source TEXT NOT NULL,
            message TEXT,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at_ms INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_cjr_room_status
            ON channel_join_requests(room_id, status);
        CREATE TABLE IF NOT EXISTS room_members (
            room_id TEXT NOT NULL,
            user_id TEXT NOT NULL,
            added_at_ms INTEGER NOT NULL,
            PRIMARY KEY (room_id, user_id)
        );
        CREATE TABLE IF NOT EXISTS mls_groups (
            group_id TEXT PRIMARY KEY,
            room_id TEXT NOT NULL UNIQUE,
            current_epoch INTEGER NOT NULL,
            next_seq_id INTEGER NOT NULL,
            group_info_cipher_b64 TEXT
        );
        CREATE TABLE IF NOT EXISTS pending_mls_removals (
            group_id TEXT NOT NULL REFERENCES mls_groups(group_id) ON DELETE CASCADE,
            user_id TEXT NOT NULL,
            PRIMARY KEY (group_id, user_id)
        );
        CREATE TABLE IF NOT EXISTS envelopes (
            envelope_id TEXT PRIMARY KEY,
            group_id TEXT NOT NULL,
            epoch INTEGER NOT NULL,
            seq_id INTEGER NOT NULL,
            sender_endpoint_id TEXT NOT NULL,
            msg_type TEXT NOT NULL,
            removed_user_ids TEXT NOT NULL DEFAULT '[]',
            ciphertext_b64 TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_envelopes_group_seq
            ON envelopes(group_id, seq_id ASC);
        CREATE TABLE IF NOT EXISTS pending_welcomes (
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
        );
        CREATE TABLE IF NOT EXISTS blobs (
            blob_id TEXT PRIMARY KEY,
            uploader_user_id TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            ciphertext_size INTEGER NOT NULL,
            ciphertext_b64 TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS agent_pairing_sessions (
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
            expires_at_ms INTEGER NOT NULL,
            approved_at_ms INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_agent_pairing_expires
            ON agent_pairing_sessions(expires_at_ms);
        CREATE TABLE IF NOT EXISTS bot_claims (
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
        );
        CREATE INDEX IF NOT EXISTS idx_bot_claims_owner_status
            ON bot_claims(owner_user_id, status);
        CREATE INDEX IF NOT EXISTS idx_bot_claims_expires
            ON bot_claims(expires_at_ms);
        CREATE TABLE IF NOT EXISTS bot_relay_tokens (
            token TEXT PRIMARY KEY,
            bot_id TEXT NOT NULL,
            bot_device_id TEXT NOT NULL,
            owner_user_id TEXT NOT NULL,
            room_id TEXT NOT NULL,
            group_id TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL,
            revoked_at_ms INTEGER
        );
        CREATE TABLE IF NOT EXISTS cli_auth_sessions (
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
        );
        CREATE INDEX IF NOT EXISTS idx_cli_auth_expires
            ON cli_auth_sessions(expires_at_ms);
        CREATE INDEX IF NOT EXISTS idx_bot_relay_tokens_group
            ON bot_relay_tokens(group_id, revoked_at_ms);
        CREATE INDEX IF NOT EXISTS idx_bot_relay_tokens_bot
            ON bot_relay_tokens(bot_id, revoked_at_ms);
        CREATE INDEX IF NOT EXISTS idx_room_members_user
            ON room_members(user_id);
        CREATE INDEX IF NOT EXISTS idx_pending_welcomes_rcpt
            ON pending_welcomes(recipient_endpoint_id, acked_at_ms);
        CREATE INDEX IF NOT EXISTS idx_devices_user_revoked
            ON devices(user_id, revoked_at_ms);
        CREATE INDEX IF NOT EXISTS idx_sessions_user
            ON sessions(user_id, device_id);
        CREATE INDEX IF NOT EXISTS idx_blobs_created
            ON blobs(created_at_ms);
        CREATE INDEX IF NOT EXISTS idx_envelopes_created
            ON envelopes(created_at_ms);
        "#,
    )
    .execute(&pool)
    .await?;

    // Best-effort unique sequence constraint (never fails if legacy DB has historical duplicates)
    let _ = sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_envelopes_group_seq_unique ON envelopes(group_id, seq_id)",
    )
    .execute(&pool)
    .await;

    // Never silently discard the removal roster on an upgraded database.
    let mut migration = pool.begin_with("BEGIN IMMEDIATE").await?;
    let has_roster: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('envelopes') WHERE name = 'removed_user_ids')",
    ).fetch_one(&mut *migration).await?;
    if !has_roster {
        sqlx::query("ALTER TABLE envelopes ADD COLUMN removed_user_ids TEXT NOT NULL DEFAULT '[]'")
            .execute(&mut *migration).await?;
    }
    migration.commit().await?;

    // Idempotent column migrations for existing databases
    let _ = sqlx::query("ALTER TABLE rooms ADD COLUMN room_name TEXT")
        .execute(&pool)
        .await;
    let _ = sqlx::query("ALTER TABLE rooms ADD COLUMN invite_code TEXT")
        .execute(&pool)
        .await;
    let _ = sqlx::query("ALTER TABLE rooms ADD COLUMN is_system INTEGER NOT NULL DEFAULT 0")
        .execute(&pool)
        .await;
    // Migrate legacy handle columns to account in existing relay databases.
    let _ = sqlx::query("ALTER TABLE users RENAME COLUMN handle TO account")
        .execute(&pool)
        .await;
    let _ = sqlx::query("ALTER TABLE bot_claims RENAME COLUMN bot_handle TO bot_account")
        .execute(&pool)
        .await;

    admin::init_admin_schema(&pool).await?;

    Ok(pool)
}

pub fn build_router(state: AppState) -> Router {
    let apns = apns::Service::from_env(&state.db);
    build_router_with_apns(state, apns)
}

fn build_router_with_apns(state: AppState, apns: apns::Service) -> Router {
    let limiter = Arc::new(RateLimiter::new());
    let blob_routes = Router::new()
        .route("/v1/blobs", post(blobs::upload))
        .route("/v1/blobs/raw", post(blobs::upload))
        .route("/v1/blobs/{blob_id}", get(blobs::download))
        .route("/v1/blobs/{blob_id}/raw", get(blobs::download))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BLOB_BODY_BYTES));

    let api_routes = Router::new()
        .route("/", get(root_accountr))
        .route("/health", get(health))
        .route("/healthz", get(health))
        .route("/v1/auth/register", post(register))
        .route("/v1/auth/login", post(login))
        .route("/v1/auth/logout", post(logout_current_device))
        .route("/v1/users/search", get(search_users))
        .route("/v1/users/me", axum::routing::patch(update_profile))
        .route(
            "/v1/users/me/avatar",
            axum::routing::put(upload_avatar).delete(delete_avatar),
        )
        .route("/v1/users/{id}/avatar", get(get_user_avatar))
        .route("/v1/users/{id}/devices", get(list_user_devices))
        .route("/v1/devices", get(list_my_devices))
        .route("/v1/devices/push", axum::routing::put(apns::register).delete(apns::unregister))
        .route("/v1/devices/revoke-others", post(revoke_other_devices))
        .route("/v1/devices/{device_id}", axum::routing::delete(revoke_my_device))
        .route("/v1/contacts", get(list_contacts))
        .route("/v1/contacts/{contact_user_id}", axum::routing::delete(delete_contact))
        .route("/v1/contacts/requests", get(list_contact_requests).post(send_contact_request))
        .route("/v1/contacts/requests/{request_id}/respond", post(respond_contact_request))
        .route("/v1/blocks", get(list_blocks).post(block_user_accountr))
        .route("/v1/blocks/{blocked_user_id}", axum::routing::delete(unblock_user_accountr))
        .route("/v1/workspaces", get(list_workspaces).post(create_workspace))
        .route("/v1/workspaces/join", post(join_workspace))
        .route("/v1/workspaces/{id}/members", get(list_workspace_members))
        .route("/v1/key-packages", post(upload_key_packages))
        .route("/v1/key-packages/count", get(get_key_package_count))
        .route("/v1/key-packages/claim", post(claim_key_packages))
        .route("/v1/rooms", get(list_rooms).post(create_room))
        .route("/v1/rooms/system", get(get_system_channel_status))
        .route("/v1/rooms/{room_id}/system-rekey", post(rekey_system_channel))
        .route("/v1/rooms/{room_id}/rekey", post(rekey_room))
        .route("/v1/rooms/{room_id}", axum::routing::delete(dissolve_room))
        .route("/v1/rooms/{room_id}/invite/rotate", post(rotate_room_invite))
        .route("/v1/rooms/{room_id}/join-requests", get(list_channel_join_requests))
        .route(
            "/v1/rooms/{room_id}/join-requests/{request_id}/respond",
            post(respond_channel_join_request),
        )
        .route("/v1/rooms/{room_id}/members", get(list_room_members))
        .route("/v1/rooms/{room_id}/leave", post(leave_room))
        .route("/v1/rooms/{room_id}/members/remove", post(remove_room_member))
        .route("/v1/rooms/{room_id}/transfer-owner", post(transfer_room_owner))
        .route("/v1/channels/invite/{invite_code}", get(preview_channel_invite))
        .route("/v1/channels/invite/{invite_code}/join", post(join_channel_by_invite))
        .route("/v1/groups/{group_id}/commits", post(submit_commit))
        .route("/v1/groups/{group_id}/messages", post(submit_message))
        .route("/v1/groups/{group_id}/envelopes", get(get_envelopes))
        .route("/v1/welcomes", get(get_welcomes))
        .route("/v1/welcomes/{welcome_id}/ack", post(ack_welcome))
        .route("/v1/agent-pairing/sessions", post(create_agent_pairing_session))
        .route("/v1/agent-pairing/sessions/{code}", get(poll_agent_pairing_session))
        .route("/v1/agent-pairing/sessions/{code}/preview", get(preview_agent_pairing_session))
        .route("/v1/agent-pairing/sessions/{code}/approve", post(approve_agent_pairing_session))
        .route("/v1/bot-claims", post(create_bot_claim))
        .route("/v1/bot-claims/pending", get(list_pending_bot_claims))
        .route("/v1/bot-claims/{code}/info", get(get_bot_claim_info))
        .route("/v1/bot-claims/{code}/request", post(request_bot_claim))
        .route("/v1/bot-claims/{code}/poll", get(poll_bot_claim))
        .route("/v1/bot-claims/{code}/complete", post(complete_bot_claim))
        .route("/v1/bot-tokens/{bot_id}", axum::routing::delete(revoke_bot_token))
        .route("/v1/cli-auth/start", post(start_cli_auth))
        .route("/v1/cli-auth/{code}/poll", get(poll_cli_auth))
        .route("/v1/cli-auth/{code}/preview", get(preview_cli_auth))
        .route("/v1/cli-auth/{code}/approve", post(approve_cli_auth))
        .route("/v1/ws", get(ws_accountr))
        .merge(admin::admin_routes())
        .layer(axum::extract::DefaultBodyLimit::max(MAX_JSON_BODY_BYTES));

    api_routes
        .merge(blob_routes)
        .layer(Extension(limiter))
        .layer(Extension(Arc::new(apns)))
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn root_accountr() -> axum::response::Response {
    if admin::server_mode() == "self_hosted" {
        axum::response::Redirect::temporary("/admin").into_response()
    } else {
        Json(serde_json::json!({ "service": "envra-relay", "status": "ok" })).into_response()
    }
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "service": "envra-server",
        "relay_version": RELAY_VERSION,
        "api_version": API_VERSION
    }))
}

async fn update_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpdateProfileRequest>,
) -> Result<Json<UserPublicInfo>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let name = req.display_name.trim();
    if name.is_empty() {
        return Err(ApiError::bad_request("display_name must not be empty"));
    }
    sqlx::query("UPDATE users SET display_name = ?1 WHERE user_id = ?2")
        .bind(name)
        .bind(&auth.user_id)
        .execute(&state.db)
        .await?;
    let user = fetch_user_public(&state.db, &auth.user_id).await?;
    broadcast_profile_updated(&state, &user).await;
    Ok(Json(user))
}

async fn broadcast_profile_updated(state: &AppState, user: &UserPublicInfo) {
    let mut targets = vec![user.user_id.clone()];
    if let Ok(rows) = sqlx::query("SELECT user_id FROM users WHERE is_disabled = 0")
        .fetch_all(&state.db)
        .await
    {
        for r in rows {
            let uid: String = r.get(0);
            if !targets.contains(&uid) {
                targets.push(uid);
            }
        }
    }
    push_to_users(
        state,
        &targets,
        WsServerFrame::ProfileUpdated {
            user_id: user.user_id.clone(),
            display_name: user.display_name.clone(),
            avatar_updated_at_ms: user.avatar_updated_at_ms,
        },
    )
    .await;
}

async fn upload_avatar(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UploadAvatarRequest>,
) -> Result<Json<UserPublicInfo>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let bytes = B64
        .decode(req.data_b64.trim())
        .map_err(|_| ApiError::bad_request("invalid base64 avatar data"))?;
    if bytes.is_empty() || bytes.len() > 512 * 1024 {
        return Err(ApiError::bad_request("avatar must be between 1 byte and 512 KB"));
    }
    let mime = match req.mime_type.trim().to_ascii_lowercase().as_str() {
        "image/png" => "image/png",
        "image/webp" => "image/webp",
        _ => "image/jpeg",
    };
    let now = Utc::now().timestamp_millis();
    sqlx::query(
        "UPDATE users SET avatar_b64 = ?1, avatar_mime = ?2, avatar_updated_at_ms = ?3 WHERE user_id = ?4",
    )
    .bind(req.data_b64.trim())
    .bind(mime)
    .bind(now)
    .bind(&auth.user_id)
    .execute(&state.db)
    .await?;

    let user = fetch_user_public(&state.db, &auth.user_id).await?;
    broadcast_profile_updated(&state, &user).await;
    Ok(Json(user))
}

async fn delete_avatar(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<UserPublicInfo>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    sqlx::query(
        "UPDATE users SET avatar_b64 = NULL, avatar_mime = NULL, avatar_updated_at_ms = 0 WHERE user_id = ?1",
    )
    .bind(&auth.user_id)
    .execute(&state.db)
    .await?;

    let user = fetch_user_public(&state.db, &auth.user_id).await?;
    broadcast_profile_updated(&state, &user).await;
    Ok(Json(user))
}

async fn get_user_avatar(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Response, ApiError> {
    let _auth = authenticate(&state, &headers).await?;
    let row = sqlx::query(
        "SELECT avatar_b64, COALESCE(avatar_mime, 'image/jpeg') AS avatar_mime FROM users WHERE user_id = ?1",
    )
    .bind(&user_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("user not found"))?;
    let b64: Option<String> = row.get("avatar_b64");
    let Some(b64) = b64.filter(|s| !s.is_empty()) else {
        return Err(ApiError::not_found("avatar not set"));
    };
    let bytes = B64
        .decode(b64.trim())
        .map_err(|_| ApiError::internal("corrupt avatar data"))?;
    let mime: String = row.get("avatar_mime");
    Ok((
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, mime),
            (
                axum::http::header::CACHE_CONTROL,
                "private, max-age=3600".to_string(),
            ),
        ],
        bytes,
    )
        .into_response())
}

struct AuthSession {
    user_id: String,
    device_id: String,
    scoped_group_id: Option<String>,
    scoped_room_id: Option<String>,
    quota_user_id: String,
}

fn extract_bearer(headers: &HeaderMap) -> Result<&str, ApiError> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("missing authorization header"))?;
    auth.strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .ok_or_else(|| ApiError::unauthorized("invalid bearer token"))
}

async fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<AuthSession, ApiError> {
    let token = extract_bearer(headers)?;
    authenticate_token(state, token).await
}

async fn authenticate_principal(state: &AppState, headers: &HeaderMap) -> Result<AuthSession, ApiError> {
    let token = extract_bearer(headers)?;
    authenticate_principal_token(state, token).await
}

async fn authenticate_principal_token(state: &AppState, token: &str) -> Result<AuthSession, ApiError> {
    if token.starts_with("btok_") {
        let hashed = hash_session_token(token);
        let row = sqlx::query(
            "SELECT b.bot_id, b.bot_device_id, b.owner_user_id, b.room_id, b.group_id, b.revoked_at_ms,
                    u.is_disabled
             FROM bot_relay_tokens b
             JOIN users u ON u.user_id = b.owner_user_id
             WHERE b.token IN (?1, ?2)
             LIMIT 1",
        )
        .bind(&hashed)
        .bind(token)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::unauthorized("invalid or revoked bot token"))?;

        let revoked: Option<i64> = row.get("revoked_at_ms");
        if revoked.is_some() {
            return Err(ApiError::unauthorized("bot token has been revoked"));
        }
        let owner_disabled: i64 = row.get("is_disabled");
        if owner_disabled != 0 {
            return Err(ApiError::forbidden("bot owner account is disabled"));
        }
        return Ok(AuthSession {
            user_id: row.get("bot_id"),
            device_id: row.get("bot_device_id"),
            scoped_group_id: Some(row.get("group_id")),
            scoped_room_id: Some(row.get("room_id")),
            quota_user_id: row.get("owner_user_id"),
        });
    }
    authenticate_token(state, token).await
}

async fn authenticate_token(state: &AppState, token: &str) -> Result<AuthSession, ApiError> {
    let hashed = hash_session_token(token);
    let row = sqlx::query(
        "SELECT s.token AS stored_token, s.user_id, s.device_id, s.created_at_ms AS session_created_at_ms,
                u.is_disabled, u.last_active_at_ms,
                d.revoked_at_ms, COALESCE(d.last_seen_at_ms, 0) AS dev_last_seen_at_ms
         FROM sessions s
         JOIN users u ON u.user_id = s.user_id
         LEFT JOIN devices d ON d.device_id = s.device_id AND d.user_id = s.user_id
         WHERE s.token IN (?1, ?2)
         LIMIT 1",
    )
    .bind(&hashed)
    .bind(token)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::unauthorized("invalid or expired session token"))?;

    let stored_token: String = row.get("stored_token");
    let session_created_at_ms: i64 = row.get("session_created_at_ms");
    let now = Utc::now().timestamp_millis();
    if session_created_at_ms > 0 && now - session_created_at_ms > SESSION_TTL_MS {
        let _ = sqlx::query("DELETE FROM sessions WHERE token = ?1")
            .bind(&stored_token)
            .execute(&state.db)
            .await;
        return Err(ApiError::unauthorized("session expired; please sign in again"));
    }

    let is_disabled: i64 = row.get("is_disabled");
    if is_disabled != 0 {
        return Err(ApiError::forbidden("account has been disabled by an administrator"));
    }

    let revoked_at_ms: Option<i64> = row.get("revoked_at_ms");
    if revoked_at_ms.is_some() {
        return Err(ApiError::unauthorized("session revoked"));
    }

    // Transparently upgrade legacy plaintext session token to SHA-256 hash on use
    if stored_token == token && stored_token != hashed {
        let _ = sqlx::query("UPDATE sessions SET token = ?1 WHERE token = ?2")
            .bind(&hashed)
            .bind(&stored_token)
            .execute(&state.db)
            .await;
    }

    let user_id: String = row.get("user_id");
    let device_id: String = row.get("device_id");
    let last_active: i64 = row.get("last_active_at_ms");
    let dev_last_seen: i64 = row.get("dev_last_seen_at_ms");
    if now - last_active > 60_000 {
        let _ = sqlx::query("UPDATE users SET last_active_at_ms = ?1 WHERE user_id = ?2")
            .bind(now)
            .bind(&user_id)
            .execute(&state.db)
            .await;
    }
    if now - dev_last_seen > 60_000 {
        let _ = sqlx::query("UPDATE devices SET last_seen_at_ms = ?1 WHERE device_id = ?2 AND user_id = ?3")
            .bind(now)
            .bind(&device_id)
            .bind(&user_id)
            .execute(&state.db)
            .await;
    }

    let quota_user_id = user_id.clone();
    Ok(AuthSession {
        user_id,
        device_id,
        scoped_group_id: None,
        scoped_room_id: None,
        quota_user_id,
    })
}

async fn push_to_users(state: &AppState, user_ids: &[String], frame: WsServerFrame) {
    let hub = state.ws_hub.read().await;
    for uid in user_ids {
        if let Some(senders) = hub.get(uid) {
            for tx in senders {
                tx.send(frame.clone());
            }
        }
    }
}

// ============================================================================
// Auth Handlers
// ============================================================================

async fn register(
    State(state): State<AppState>,
    Extension(limiter): Extension<Arc<RateLimiter>>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    let ip = client_ip_from_headers(&headers);
    if let Err(retry) = limiter.check("register", &ip, 20, 10 * 60 * 1000) {
        return Err(ApiError::rate_limited(
            "Too many registration attempts. Please try again later.",
            retry,
        ));
    }
    if !admin::is_registration_allowed(&state.db).await? {
        return Err(ApiError::forbidden(
            "Self-registration is disabled on this server. Please contact your administrator for an account.",
        ));
    }

    let account = req.account.trim().to_lowercase();
    admin::validate_account(&account)?;
    admin::validate_password_strength(&req.password)?;

    let exists: Option<String> =
        sqlx::query_scalar("SELECT user_id FROM users WHERE lower(account) = ?1")
            .bind(&account)
            .fetch_optional(&state.db)
            .await?;
    if exists.is_some() {
        return Err(ApiError::conflict(format!(
            "Account '@{}' is already registered",
            account
        )));
    }

    let user_id = new_prefixed_id("usr");
    let now = Utc::now().timestamp_millis();
    let salt = SaltString::generate(&mut OsRng);
    let password_hash = Argon2::default()
        .hash_password(req.password.as_bytes(), &salt)
        .map_err(|e| ApiError::internal(format!("hash error: {e}")))?
        .to_string();

    let mut cert = req.device_cert;
    cert.user_id = user_id.clone();
    let cert_json = serde_json::to_string(&cert).map_err(|e| ApiError::bad_request(e.to_string()))?;

    let token = format!("tok_{}", uuid::Uuid::new_v4().simple());
    let stored_token = hash_session_token(&token);

    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO users(user_id, account, display_name, password_hash, account_identity_pk_b64, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(&user_id)
    .bind(&account)
    .bind(req.display_name.trim())
    .bind(&password_hash)
    .bind(&req.account_identity_pk_b64)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO devices(device_id, user_id, device_name, platform, device_mls_sig_pk_b64, device_cert_json, last_seen_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )
    .bind(&req.device_id)
    .bind(&user_id)
    .bind(&req.device_name)
    .bind(&req.platform)
    .bind(&req.device_mls_sig_pk_b64)
    .bind(&cert_json)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO sessions(token, user_id, device_id, created_at_ms) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(&stored_token)
    .bind(&user_id)
    .bind(&req.device_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    if let Ok(u) = fetch_user_public(&state.db, &user_id).await {
        broadcast_profile_updated(&state, &u).await;
    }

    Ok(Json(AuthResponse {
        user_id,
        account,
        display_name: req.display_name,
        device_id: req.device_id,
        token,
        account_identity_pk_b64: req.account_identity_pk_b64,
        must_change_password: false,
        avatar_updated_at_ms: 0,
    }))
}

async fn login(
    State(state): State<AppState>,
    Extension(limiter): Extension<Arc<RateLimiter>>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    let account = req.account.trim().to_lowercase();
    let ip = client_ip_from_headers(&headers);
    if let Err(retry) = limiter.check("login", &format!("{}:{}", ip, account), 20, 5 * 60 * 1000) {
        return Err(ApiError::rate_limited(
            "Too many sign-in attempts. Please wait before trying again.",
            retry,
        ));
    }
    let row = sqlx::query(
        "SELECT user_id, display_name, password_hash, account_identity_pk_b64, is_disabled, must_change_password, COALESCE(avatar_updated_at_ms, 0) AS avatar_updated_at_ms
         FROM users WHERE account = ?1",
    )
    .bind(&account)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::unauthorized("invalid account or password"))?;

    let user_id: String = row.get("user_id");
    let display_name: String = row.get("display_name");
    let hash_str: String = row.get("password_hash");
    let mut pk_b64: String = row.get("account_identity_pk_b64");
    let is_disabled: i64 = row.get("is_disabled");
    let must_change_password: bool = row.get::<i64, _>("must_change_password") != 0;
    let avatar_updated_at_ms: i64 = row.get("avatar_updated_at_ms");

    if is_disabled != 0 {
        return Err(ApiError::forbidden(
            "This account has been disabled by an administrator.",
        ));
    }

    let parsed = PasswordHash::new(&hash_str)
        .map_err(|_| ApiError::internal("corrupt password hash"))?;
    Argon2::default()
        .verify_password(req.password.as_bytes(), &parsed)
        .map_err(|_| ApiError::unauthorized("invalid account or password"))?;

    let now = Utc::now().timestamp_millis();
    let mut cert = req.device_cert;
    cert.user_id = user_id.clone();
    let cert_json = serde_json::to_string(&cert).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let token = format!("tok_{}", uuid::Uuid::new_v4().simple());
    let stored_token = hash_session_token(&token);

    let mut tx = state.db.begin().await?;
    // First-login zero-knowledge identity binding for admin-provisioned accounts
    let was_unactivated = pk_b64.is_empty();
    if pk_b64.is_empty() {
        if let Some(ref client_pk) = req.account_identity_pk_b64 {
            let trimmed = client_pk.trim();
            if !trimmed.is_empty() {
                pk_b64 = trimmed.to_string();
                sqlx::query("UPDATE users SET account_identity_pk_b64 = ?1 WHERE user_id = ?2")
                    .bind(&pk_b64)
                    .bind(&user_id)
                    .execute(&mut *tx)
                    .await?;
            }
        }
    }
    sqlx::query("UPDATE users SET last_active_at_ms = ?1 WHERE user_id = ?2")
        .bind(now)
        .bind(&user_id)
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        "INSERT INTO devices(device_id, user_id, device_name, platform, device_mls_sig_pk_b64, device_cert_json, last_seen_at_ms, revoked_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)
         ON CONFLICT(device_id) DO UPDATE SET
           device_name = excluded.device_name,
           device_mls_sig_pk_b64 = excluded.device_mls_sig_pk_b64,
           device_cert_json = excluded.device_cert_json,
           last_seen_at_ms = excluded.last_seen_at_ms,
           revoked_at_ms = NULL",
    )
    .bind(&req.device_id)
    .bind(&user_id)
    .bind(&req.device_name)
    .bind(&req.platform)
    .bind(&req.device_mls_sig_pk_b64)
    .bind(&cert_json)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO sessions(token, user_id, device_id, created_at_ms) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(&stored_token)
    .bind(&user_id)
    .bind(&req.device_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    // Notify online colleagues the moment a newly provisioned account activates on first login
    if was_unactivated && !pk_b64.is_empty() {
        if let Ok(u) = fetch_user_public(&state.db, &user_id).await {
            broadcast_profile_updated(&state, &u).await;
        }
    }

    Ok(Json(AuthResponse {
        user_id,
        account,
        display_name,
        device_id: req.device_id,
        token,
        account_identity_pk_b64: pk_b64,
        must_change_password,
        avatar_updated_at_ms,
    }))
}

// ============================================================================
// Users & Contacts
// ============================================================================

#[derive(Deserialize)]
struct SearchQuery {
    q: String,
}

async fn search_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SearchQuery>,
) -> Result<Json<Vec<UserPublicInfo>>, ApiError> {
    let _auth = authenticate(&state, &headers).await?;
    let pattern = format!("%{}%", query.q.trim().to_lowercase());
    let rows = sqlx::query(
        "SELECT user_id, account, display_name, title, account_identity_pk_b64, COALESCE(avatar_updated_at_ms, 0) AS avatar_updated_at_ms
         FROM users
         WHERE is_disabled = 0
           AND COALESCE(account_identity_pk_b64, '') != ''
           AND (lower(account) LIKE ?1 OR lower(display_name) LIKE ?1 OR lower(COALESCE(title, '')) LIKE ?1)
         LIMIT 25",
    )
    .bind(&pattern)
    .fetch_all(&state.db)
    .await?;

    let users = rows
        .into_iter()
        .map(|r| UserPublicInfo {
            user_id: r.get("user_id"),
            account: r.get("account"),
            display_name: r.get("display_name"),
            title: clean_opt_title(r.get("title")),
            account_identity_pk_b64: r.get("account_identity_pk_b64"),
            avatar_updated_at_ms: r.get("avatar_updated_at_ms"),
        })
        .collect();
    Ok(Json(users))
}

async fn list_user_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<Vec<DevicePublicInfo>>, ApiError> {
    let _auth = authenticate(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT device_id, user_id, platform, device_mls_sig_pk_b64, device_cert_json
         FROM devices WHERE user_id = ?1 AND revoked_at_ms IS NULL",
    )
    .bind(&user_id)
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::new();
    for r in rows {
        let cert_json: String = r.get("device_cert_json");
        let device_cert: DeviceCert =
            serde_json::from_str(&cert_json).map_err(|e| ApiError::internal(e.to_string()))?;
        out.push(DevicePublicInfo {
            device_id: r.get("device_id"),
            user_id: r.get("user_id"),
            platform: r.get("platform"),
            device_mls_sig_pk_b64: r.get("device_mls_sig_pk_b64"),
            device_cert,
        });
    }
    Ok(Json(out))
}

async fn list_my_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<MyDeviceDto>>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT device_id, device_name, platform, last_seen_at_ms
         FROM devices
         WHERE user_id = ?1 AND revoked_at_ms IS NULL
         ORDER BY CASE WHEN device_id = ?2 THEN 0 ELSE 1 END, last_seen_at_ms DESC",
    )
    .bind(&auth.user_id)
    .bind(&auth.device_id)
    .fetch_all(&state.db)
    .await?;

    let out = rows
        .into_iter()
        .map(|r| {
            let dev_id: String = r.get("device_id");
            MyDeviceDto {
                is_current: dev_id == auth.device_id,
                device_id: dev_id,
                device_name: r.get("device_name"),
                platform: r.get("platform"),
                last_seen_at_ms: r.get("last_seen_at_ms"),
            }
        })
        .collect();
    Ok(Json(out))
}

async fn revoke_my_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(target_device_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    if target_device_id == auth.device_id {
        return Err(ApiError::bad_request(
            "Cannot sign out the current device from here; use Sign Out instead.",
        ));
    }
    let now = Utc::now().timestamp_millis();
    let mut tx = state.db.begin().await?;
    let updated = sqlx::query(
        "UPDATE devices SET revoked_at_ms = ?1
         WHERE device_id = ?2 AND user_id = ?3 AND revoked_at_ms IS NULL",
    )
    .bind(now)
    .bind(&target_device_id)
    .bind(&auth.user_id)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::not_found("device not found"));
    }

    sqlx::query("DELETE FROM sessions WHERE user_id = ?1 AND device_id = ?2")
        .bind(&auth.user_id)
        .bind(&target_device_id)
        .execute(&mut *tx)
        .await?;

    let endpoint_id = format!("{}:{}", auth.user_id, target_device_id);
    sqlx::query(
        "UPDATE mls_key_packages SET consumed_at_ms = ?1
         WHERE endpoint_id = ?2 AND consumed_at_ms IS NULL",
    )
    .bind(now)
    .bind(&endpoint_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM pending_welcomes WHERE recipient_endpoint_id = ?1 AND acked_at_ms IS NULL",
    )
    .bind(&endpoint_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    push_to_users(
        &state,
        &[auth.user_id.clone()],
        WsServerFrame::SessionRevoked {
            device_id: Some(target_device_id),
            reason: "signed_out_from_another_device".to_string(),
        },
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn revoke_other_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<RevokeOtherDevicesResponse>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let now = Utc::now().timestamp_millis();
    let mut tx = state.db.begin().await?;
    let rows = sqlx::query(
        "SELECT device_id FROM devices
         WHERE user_id = ?1 AND device_id != ?2 AND revoked_at_ms IS NULL",
    )
    .bind(&auth.user_id)
    .bind(&auth.device_id)
    .fetch_all(&mut *tx)
    .await?;

    let target_ids: Vec<String> = rows.into_iter().map(|r| r.get("device_id")).collect();
    if !target_ids.is_empty() {
        sqlx::query(
            "UPDATE devices SET revoked_at_ms = ?1
             WHERE user_id = ?2 AND device_id != ?3 AND revoked_at_ms IS NULL",
        )
        .bind(now)
        .bind(&auth.user_id)
        .bind(&auth.device_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM sessions WHERE user_id = ?1 AND device_id != ?2")
            .bind(&auth.user_id)
            .bind(&auth.device_id)
            .execute(&mut *tx)
            .await?;

        for dev_id in &target_ids {
            let endpoint_id = format!("{}:{}", auth.user_id, dev_id);
            sqlx::query(
                "UPDATE mls_key_packages SET consumed_at_ms = ?1
                 WHERE endpoint_id = ?2 AND consumed_at_ms IS NULL",
            )
            .bind(now)
            .bind(&endpoint_id)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "DELETE FROM pending_welcomes WHERE recipient_endpoint_id = ?1 AND acked_at_ms IS NULL",
            )
            .bind(&endpoint_id)
            .execute(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;

    for dev_id in &target_ids {
        push_to_users(
            &state,
            &[auth.user_id.clone()],
            WsServerFrame::SessionRevoked {
                device_id: Some(dev_id.clone()),
                reason: "signed_out_from_another_device".to_string(),
            },
        )
        .await;
    }

    Ok(Json(RevokeOtherDevicesResponse {
        revoked_count: target_ids.len() as u32,
    }))
}

async fn logout_current_device(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let now = Utc::now().timestamp_millis();
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE devices SET revoked_at_ms = ?1 WHERE device_id = ?2 AND user_id = ?3 AND revoked_at_ms IS NULL",
    )
    .bind(now)
    .bind(&auth.device_id)
    .bind(&auth.user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = ?1 AND device_id = ?2")
        .bind(&auth.user_id)
        .bind(&auth.device_id)
        .execute(&mut *tx)
        .await?;
    let endpoint_id = format!("{}:{}", auth.user_id, auth.device_id);
    sqlx::query(
        "UPDATE mls_key_packages SET consumed_at_ms = ?1 WHERE endpoint_id = ?2 AND consumed_at_ms IS NULL",
    )
    .bind(now)
    .bind(&endpoint_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM pending_welcomes WHERE recipient_endpoint_id = ?1 AND acked_at_ms IS NULL")
        .bind(&endpoint_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn list_contacts(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<UserPublicInfo>>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    // Self-hosted workspace v1: Contacts automatically contains all activated members in this workspace.
    // Accounts that have been created by Admin but never signed in yet remain hidden until first-login activation.
    let rows = sqlx::query(
        "SELECT user_id, account, display_name, title, account_identity_pk_b64, COALESCE(avatar_updated_at_ms, 0) AS avatar_updated_at_ms
         FROM users
         WHERE is_disabled = 0 AND COALESCE(account_identity_pk_b64, '') != '' AND user_id != ?1
         ORDER BY lower(display_name) ASC",
    )
    .bind(&auth.user_id)
    .fetch_all(&state.db)
    .await?;

    Ok(Json(
        rows.into_iter()
            .map(|r| UserPublicInfo {
                user_id: r.get("user_id"),
                account: r.get("account"),
                display_name: r.get("display_name"),
                title: clean_opt_title(r.get("title")),
                account_identity_pk_b64: r.get("account_identity_pk_b64"),
                avatar_updated_at_ms: r.get("avatar_updated_at_ms"),
            })
            .collect(),
    ))
}

fn clean_opt_title(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

async fn fetch_user_public(db: &SqlitePool, user_id: &str) -> Result<UserPublicInfo, ApiError> {
    let row = sqlx::query(
        "SELECT user_id, account, display_name, title, account_identity_pk_b64, COALESCE(avatar_updated_at_ms, 0) AS avatar_updated_at_ms FROM users WHERE user_id = ?1",
    )
    .bind(user_id)
    .fetch_optional(db)
    .await?
    .ok_or_else(|| ApiError::not_found("user not found"))?;
    Ok(UserPublicInfo {
        user_id: row.get("user_id"),
        account: row.get("account"),
        display_name: row.get("display_name"),
        title: clean_opt_title(row.get("title")),
        account_identity_pk_b64: row.get("account_identity_pk_b64"),
        avatar_updated_at_ms: row.get("avatar_updated_at_ms"),
    })
}

fn parse_req_status(s: &str) -> ContactRequestStatus {
    match s {
        "accepted" => ContactRequestStatus::Accepted,
        "rejected" => ContactRequestStatus::Rejected,
        _ => ContactRequestStatus::Pending,
    }
}

async fn list_contact_requests(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ContactRequestDto>>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT request_id, from_user_id, to_user_id, message, status, created_at_ms, updated_at_ms
         FROM contact_requests
         WHERE (from_user_id = ?1 OR to_user_id = ?1)
         ORDER BY updated_at_ms DESC",
    )
    .bind(&auth.user_id)
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let from_id: String = r.get("from_user_id");
        let to_id: String = r.get("to_user_id");
        let status_str: String = r.get("status");
        let from_user = fetch_user_public(&state.db, &from_id).await?;
        let to_user = fetch_user_public(&state.db, &to_id).await?;
        out.push(ContactRequestDto {
            request_id: r.get("request_id"),
            from_user,
            to_user,
            message: r.get("message"),
            status: parse_req_status(&status_str),
            created_at_ms: r.get("created_at_ms"),
            updated_at_ms: r.get("updated_at_ms"),
        });
    }
    Ok(Json(out))
}

async fn send_contact_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SendContactRequest>,
) -> Result<Json<ContactRequestDto>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let target_account = req.target_account.trim().to_lowercase();
    let target_row = sqlx::query(
        "SELECT user_id, account, display_name, title, account_identity_pk_b64, COALESCE(avatar_updated_at_ms, 0) AS avatar_updated_at_ms
         FROM users WHERE account = ?1",
    )
    .bind(&target_account)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("target user not found"))?;

    let target_id: String = target_row.get("user_id");
    if target_id == auth.user_id {
        return Err(ApiError::bad_request("cannot add self as contact"));
    }

    let blocked_by_target: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM user_blocks WHERE blocker_user_id = ?1 AND blocked_user_id = ?2",
    )
    .bind(&target_id)
    .bind(&auth.user_id)
    .fetch_optional(&state.db)
    .await?;
    if blocked_by_target.is_some() {
        return Err(ApiError::forbidden("Unable to add this user. You have been blocked."));
    }

    let blocked_by_me: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM user_blocks WHERE blocker_user_id = ?1 AND blocked_user_id = ?2",
    )
    .bind(&auth.user_id)
    .bind(&target_id)
    .fetch_optional(&state.db)
    .await?;
    if blocked_by_me.is_some() {
        return Err(ApiError::forbidden(
            "You have blocked this user. Unblock them first to send a friend request.",
        ));
    }

    let already_friends: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM contacts WHERE user_id = ?1 AND contact_user_id = ?2",
    )
    .bind(&auth.user_id)
    .bind(&target_id)
    .fetch_optional(&state.db)
    .await?;
    if already_friends.is_some() {
        return Err(ApiError::conflict("already contacts"));
    }

    let now = Utc::now().timestamp_millis();
    let me = fetch_user_public(&state.db, &auth.user_id).await?;
    let target_user = UserPublicInfo {
        user_id: target_id.clone(),
        account: target_row.get("account"),
        display_name: target_row.get("display_name"),
        title: clean_opt_title(target_row.get("title")),
        account_identity_pk_b64: target_row.get("account_identity_pk_b64"),
        avatar_updated_at_ms: target_row.get("avatar_updated_at_ms"),
    };

    // If the target already sent a pending request to us, auto-accept and add mutual contacts!
    let reverse: Option<(String, Option<String>, i64)> = sqlx::query_as(
        "SELECT request_id, message, created_at_ms FROM contact_requests
         WHERE from_user_id = ?1 AND to_user_id = ?2 AND status = 'pending'
         LIMIT 1",
    )
    .bind(&target_id)
    .bind(&auth.user_id)
    .fetch_optional(&state.db)
    .await?;

    if let Some((rev_id, rev_msg, rev_created)) = reverse {
        let mut tx = state.db.begin().await?;
        sqlx::query(
            "UPDATE contact_requests SET status = 'accepted', updated_at_ms = ?1 WHERE request_id = ?2",
        )
        .bind(now)
        .bind(&rev_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT OR IGNORE INTO contacts(user_id, contact_user_id, created_at_ms) VALUES (?1, ?2, ?3)",
        )
        .bind(&auth.user_id)
        .bind(&target_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT OR IGNORE INTO contacts(user_id, contact_user_id, created_at_ms) VALUES (?1, ?2, ?3)",
        )
        .bind(&target_id)
        .bind(&auth.user_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        push_to_users(
            &state,
            &[auth.user_id.clone(), target_id.clone()],
            WsServerFrame::ContactRequestUpdated {
                request_id: rev_id.clone(),
            },
        )
        .await;

        return Ok(Json(ContactRequestDto {
            request_id: rev_id,
            from_user: target_user,
            to_user: me,
            message: rev_msg,
            status: ContactRequestStatus::Accepted,
            created_at_ms: rev_created,
            updated_at_ms: now,
        }));
    }

    // Check if an identical pending request already exists
    let existing: Option<(String, Option<String>, i64)> = sqlx::query_as(
        "SELECT request_id, message, created_at_ms FROM contact_requests
         WHERE from_user_id = ?1 AND to_user_id = ?2 AND status = 'pending'
         LIMIT 1",
    )
    .bind(&auth.user_id)
    .bind(&target_id)
    .fetch_optional(&state.db)
    .await?;
    if let Some((req_id, existing_msg, created_at)) = existing {
        return Ok(Json(ContactRequestDto {
            request_id: req_id,
            from_user: me,
            to_user: target_user,
            message: existing_msg,
            status: ContactRequestStatus::Pending,
            created_at_ms: created_at,
            updated_at_ms: created_at,
        }));
    }

    let request_id = new_prefixed_id("creq");
    let clean_msg = req
        .message
        .map(|m| m.trim().to_string())
        .filter(|m| !m.is_empty());

    sqlx::query(
        "INSERT INTO contact_requests(request_id, from_user_id, to_user_id, message, status, created_at_ms, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?6)",
    )
    .bind(&request_id)
    .bind(&auth.user_id)
    .bind(&target_id)
    .bind(&clean_msg)
    .bind(now)
    .bind(now)
    .execute(&state.db)
    .await?;

    push_to_users(
        &state,
        &[target_id.clone()],
        WsServerFrame::ContactRequestUpdated {
            request_id: request_id.clone(),
        },
    )
    .await;

    Ok(Json(ContactRequestDto {
        request_id,
        from_user: me,
        to_user: target_user,
        message: clean_msg,
        status: ContactRequestStatus::Pending,
        created_at_ms: now,
        updated_at_ms: now,
    }))
}

async fn respond_contact_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(request_id): Path<String>,
    Json(req): Json<RespondContactRequest>,
) -> Result<Json<ContactRequestDto>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let row = sqlx::query(
        "SELECT from_user_id, to_user_id, message, status, created_at_ms
         FROM contact_requests WHERE request_id = ?1",
    )
    .bind(&request_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("contact request not found"))?;

    let from_id: String = row.get("from_user_id");
    let to_id: String = row.get("to_user_id");
    let current_status: String = row.get("status");
    let message: Option<String> = row.get("message");
    let created_at_ms: i64 = row.get("created_at_ms");

    if to_id != auth.user_id {
        return Err(ApiError::forbidden("only the recipient can respond to this request"));
    }
    if current_status != "pending" {
        return Err(ApiError::conflict("contact request already resolved"));
    }

    if req.accept {
        let blocked_either: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM user_blocks
             WHERE (blocker_user_id = ?1 AND blocked_user_id = ?2)
                OR (blocker_user_id = ?2 AND blocked_user_id = ?1)
             LIMIT 1",
        )
        .bind(&from_id)
        .bind(&to_id)
        .fetch_optional(&state.db)
        .await?;
        if blocked_either.is_some() {
            return Err(ApiError::forbidden(
                "Cannot accept friend request while user is blocked.",
            ));
        }
    }

    let now = Utc::now().timestamp_millis();
    let new_status_str = if req.accept { "accepted" } else { "rejected" };

    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE contact_requests SET status = ?1, updated_at_ms = ?2 WHERE request_id = ?3",
    )
    .bind(new_status_str)
    .bind(now)
    .bind(&request_id)
    .execute(&mut *tx)
    .await?;

    if req.accept {
        sqlx::query(
            "INSERT OR IGNORE INTO contacts(user_id, contact_user_id, created_at_ms) VALUES (?1, ?2, ?3)",
        )
        .bind(&from_id)
        .bind(&to_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT OR IGNORE INTO contacts(user_id, contact_user_id, created_at_ms) VALUES (?1, ?2, ?3)",
        )
        .bind(&to_id)
        .bind(&from_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    push_to_users(
        &state,
        &[from_id.clone(), to_id.clone()],
        WsServerFrame::ContactRequestUpdated {
            request_id: request_id.clone(),
        },
    )
    .await;

    let from_user = fetch_user_public(&state.db, &from_id).await?;
    let to_user = fetch_user_public(&state.db, &to_id).await?;
    Ok(Json(ContactRequestDto {
        request_id,
        from_user,
        to_user,
        message,
        status: parse_req_status(new_status_str),
        created_at_ms,
        updated_at_ms: now,
    }))
}

async fn delete_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(contact_user_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    sqlx::query(
        "DELETE FROM contacts
         WHERE (user_id = ?1 AND contact_user_id = ?2)
            OR (user_id = ?2 AND contact_user_id = ?1)",
    )
    .bind(&auth.user_id)
    .bind(&contact_user_id)
    .execute(&state.db)
    .await?;

    push_to_users(
        &state,
        &[auth.user_id.clone(), contact_user_id.clone()],
        WsServerFrame::ContactRequestUpdated {
            request_id: format!("del_{}", contact_user_id),
        },
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true, "user_id": contact_user_id })))
}

#[derive(Deserialize)]
struct BlockUserPayload {
    user_id: String,
}

async fn list_blocks(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<UserPublicInfo>>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT u.user_id, u.account, u.display_name, u.title, u.account_identity_pk_b64, COALESCE(u.avatar_updated_at_ms, 0) AS avatar_updated_at_ms
         FROM user_blocks b
         JOIN users u ON u.user_id = b.blocked_user_id
         WHERE b.blocker_user_id = ?1
         ORDER BY b.created_at_ms DESC",
    )
    .bind(&auth.user_id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| UserPublicInfo {
                user_id: r.get("user_id"),
                account: r.get("account"),
                display_name: r.get("display_name"),
                title: clean_opt_title(r.get("title")),
                account_identity_pk_b64: r.get("account_identity_pk_b64"),
                avatar_updated_at_ms: r.get("avatar_updated_at_ms"),
            })
            .collect(),
    ))
}

async fn block_user_accountr(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BlockUserPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let target_id = req.user_id.trim().to_string();
    if target_id.is_empty() || target_id == auth.user_id {
        return Err(ApiError::bad_request("invalid user_id to block"));
    }
    let now = Utc::now().timestamp_millis();
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT OR REPLACE INTO user_blocks(blocker_user_id, blocked_user_id, created_at_ms)
         VALUES (?1, ?2, ?3)",
    )
    .bind(&auth.user_id)
    .bind(&target_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    // Auto-reject any pending incoming friend request from the blocked user.
    sqlx::query(
        "UPDATE contact_requests
         SET status = 'rejected', updated_at_ms = ?1
         WHERE from_user_id = ?2 AND to_user_id = ?3 AND status = 'pending'",
    )
    .bind(now)
    .bind(&target_id)
    .bind(&auth.user_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    push_to_users(
        &state,
        &[auth.user_id.clone(), target_id.clone()],
        WsServerFrame::ContactRequestUpdated {
            request_id: format!("blk_{}", target_id),
        },
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true, "blocked_user_id": target_id })))
}

async fn unblock_user_accountr(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(blocked_user_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    sqlx::query(
        "DELETE FROM user_blocks WHERE blocker_user_id = ?1 AND blocked_user_id = ?2",
    )
    .bind(&auth.user_id)
    .bind(&blocked_user_id)
    .execute(&state.db)
    .await?;
    Ok(Json(serde_json::json!({ "ok": true, "unblocked_user_id": blocked_user_id })))
}

// ============================================================================
// Workspaces
// ============================================================================

async fn create_workspace(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateWorkspaceRequest>,
) -> Result<Json<WorkspaceDto>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let name = req.name.trim();
    let slug = req.slug.trim().to_lowercase();
    if name.is_empty() || slug.is_empty() {
        return Err(ApiError::bad_request("workspace name and slug required"));
    }

    let workspace_id = new_prefixed_id("ws");
    let invite_code = format!(
        "WS-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8].to_uppercase()
    );
    let now = Utc::now().timestamp_millis();

    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO workspaces(workspace_id, slug, name, invite_code, created_by_user_id, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(&workspace_id)
    .bind(&slug)
    .bind(name)
    .bind(&invite_code)
    .bind(&auth.user_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::conflict("workspace slug already exists"))?;

    sqlx::query(
        "INSERT INTO workspace_members(workspace_id, user_id, role, joined_at_ms) VALUES (?1, ?2, 'owner', ?3)",
    )
    .bind(&workspace_id)
    .bind(&auth.user_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(Json(WorkspaceDto {
        workspace_id,
        slug,
        name: name.to_string(),
        invite_code,
        created_by_user_id: auth.user_id,
        created_at_ms: now,
    }))
}

async fn join_workspace(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<JoinWorkspaceRequest>,
) -> Result<Json<WorkspaceDto>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let code = req.invite_code.trim();
    let row = sqlx::query(
        "SELECT workspace_id, slug, name, invite_code, created_by_user_id, created_at_ms
         FROM workspaces WHERE invite_code = ?1 OR lower(slug) = lower(?1)",
    )
    .bind(code)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("workspace invite not found"))?;

    let ws = WorkspaceDto {
        workspace_id: row.get("workspace_id"),
        slug: row.get("slug"),
        name: row.get("name"),
        invite_code: row.get("invite_code"),
        created_by_user_id: row.get("created_by_user_id"),
        created_at_ms: row.get("created_at_ms"),
    };
    let now = Utc::now().timestamp_millis();
    sqlx::query(
        "INSERT OR IGNORE INTO workspace_members(workspace_id, user_id, role, joined_at_ms)
         VALUES (?1, ?2, 'member', ?3)",
    )
    .bind(&ws.workspace_id)
    .bind(&auth.user_id)
    .bind(now)
    .execute(&state.db)
    .await?;

    Ok(Json(ws))
}

async fn list_workspaces(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<WorkspaceDto>>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT w.workspace_id, w.slug, w.name, w.invite_code, w.created_by_user_id, w.created_at_ms
         FROM workspaces w
         JOIN workspace_members m ON m.workspace_id = w.workspace_id
         WHERE m.user_id = ?1
         ORDER BY w.created_at_ms DESC",
    )
    .bind(&auth.user_id)
    .fetch_all(&state.db)
    .await?;

    Ok(Json(
        rows.into_iter()
            .map(|r| WorkspaceDto {
                workspace_id: r.get("workspace_id"),
                slug: r.get("slug"),
                name: r.get("name"),
                invite_code: r.get("invite_code"),
                created_by_user_id: r.get("created_by_user_id"),
                created_at_ms: r.get("created_at_ms"),
            })
            .collect(),
    ))
}

async fn list_workspace_members(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(workspace_id): Path<String>,
) -> Result<Json<WorkspaceMembersResponse>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let is_member: Option<String> = sqlx::query_scalar(
        "SELECT user_id FROM workspace_members WHERE workspace_id = ?1 AND user_id = ?2",
    )
    .bind(&workspace_id)
    .bind(&auth.user_id)
    .fetch_optional(&state.db)
    .await?;
    if is_member.is_none() {
        return Err(ApiError::forbidden("not a member of this workspace"));
    }

    let rows = sqlx::query(
        "SELECT u.user_id, u.account, u.display_name, u.title, u.account_identity_pk_b64, COALESCE(u.avatar_updated_at_ms, 0) AS avatar_updated_at_ms
         FROM workspace_members m
         JOIN users u ON u.user_id = m.user_id
         WHERE m.workspace_id = ?1
         ORDER BY u.display_name ASC",
    )
    .bind(&workspace_id)
    .fetch_all(&state.db)
    .await?;

    let members = rows
        .into_iter()
        .map(|r| UserPublicInfo {
            user_id: r.get("user_id"),
            account: r.get("account"),
            display_name: r.get("display_name"),
            title: clean_opt_title(r.get("title")),
            account_identity_pk_b64: r.get("account_identity_pk_b64"),
            avatar_updated_at_ms: r.get("avatar_updated_at_ms"),
        })
        .collect();

    Ok(Json(WorkspaceMembersResponse {
        workspace_id,
        members,
    }))
}

// ============================================================================
// MLS KeyPackages, Rooms & Delivery Service (DS)
// ============================================================================

async fn upload_key_packages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UploadKeyPackagesRequest>,
) -> Result<Json<UploadKeyPackagesResponse>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let now = Utc::now().timestamp_millis();
    let mut tx = state.db.begin().await?;
    if let Some(ref cert) = req.device_cert {
        if cert.user_id != auth.user_id || cert.device_id != auth.device_id {
            return Err(ApiError::bad_request("device_cert user_id/device_id mismatch"));
        }
        let cert_json = serde_json::to_string(cert).map_err(|e| ApiError::bad_request(e.to_string()))?;
        sqlx::query(
            "UPDATE devices SET device_mls_sig_pk_b64 = ?1, device_cert_json = ?2 WHERE device_id = ?3 AND user_id = ?4",
        )
        .bind(&cert.device_mls_sig_pk_b64)
        .bind(&cert_json)
        .bind(&auth.device_id)
        .bind(&auth.user_id)
        .execute(&mut *tx)
        .await?;
    }
    for kp_b64 in &req.key_packages_b64 {
        let kp_id = new_prefixed_id("kp");
        sqlx::query(
            "INSERT INTO mls_key_packages(kp_id, user_id, endpoint_id, key_package_b64, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(&kp_id)
        .bind(&auth.user_id)
        .bind(&req.endpoint_id)
        .bind(kp_b64)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mls_key_packages WHERE endpoint_id = ?1 AND consumed_at_ms IS NULL",
    )
    .bind(&req.endpoint_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    // If a system all-members channel already exists and this user isn't in it yet,
    // enqueue an auto-approved join request so any online member admits them via MLS Welcome.
    ensure_system_channel_auto_join(&state, &auth.user_id).await;

    // Immediately notify this user's other online devices and co-members in shared rooms
    // so they push MLS Welcomes within milliseconds instead of waiting for periodic polling.
    let mut notify_users: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT rm2.user_id \
         FROM room_members rm1 \
         JOIN room_members rm2 ON rm1.room_id = rm2.room_id \
         WHERE rm1.user_id = ?1",
    )
    .bind(&auth.user_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    if !notify_users.contains(&auth.user_id) {
        notify_users.push(auth.user_id.clone());
    }
    push_to_users(
        &state,
        &notify_users,
        WsServerFrame::DeviceSyncRequested {
            user_id: auth.user_id.clone(),
            device_id: auth.device_id.clone(),
        },
    )
    .await;

    Ok(Json(UploadKeyPackagesResponse {
        stored_count: req.key_packages_b64.len(),
        total_available: total.max(0) as usize,
    }))
}

async fn ensure_system_channel_auto_join(state: &AppState, user_id: &str) {
    let sys_room_id: Option<String> = sqlx::query_scalar(
        "SELECT room_id FROM rooms WHERE is_system = 1 ORDER BY created_at_ms ASC LIMIT 1",
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let Some(room_id) = sys_room_id else {
        return;
    };

    let already_member: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM room_members WHERE room_id = ?1 AND user_id = ?2 LIMIT 1",
    )
    .bind(&room_id)
    .bind(user_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    if already_member.is_some() {
        return;
    }

    let has_kps: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM mls_key_packages WHERE user_id = ?1 AND consumed_at_ms IS NULL LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    if has_kps.is_none() {
        return;
    }

    let has_welcome: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM pending_welcomes WHERE room_id = ?1 AND recipient_user_id = ?2 AND acked_at_ms IS NULL LIMIT 1",
    )
    .bind(&room_id)
    .bind(user_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    if has_welcome.is_some() {
        return;
    }

    let existing_req: Option<String> = sqlx::query_scalar(
        "SELECT request_id FROM channel_join_requests
         WHERE room_id = ?1 AND requester_user_id = ?2 AND status IN ('auto_approved', 'pending')
         LIMIT 1",
    )
    .bind(&room_id)
    .bind(user_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    let now = Utc::now().timestamp_millis();
    let request_id = if let Some(rid) = existing_req {
        rid
    } else {
        let rid = new_prefixed_id("cjr");
        let _ = sqlx::query(
            "INSERT INTO channel_join_requests(request_id, room_id, requester_user_id, invited_by_user_id, source, message, status, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, NULL, 'system_auto', NULL, 'auto_approved', ?4, ?4)",
        )
        .bind(&rid)
        .bind(&room_id)
        .bind(user_id)
        .bind(now)
        .execute(&state.db)
        .await;
        rid
    };

    if let Ok(members) = sqlx::query_scalar::<_, String>(
        "SELECT user_id FROM room_members WHERE room_id = ?1",
    )
    .bind(&room_id)
    .fetch_all(&state.db)
    .await
    {
        if !members.is_empty() {
            push_to_users(
                state,
                &members,
                WsServerFrame::ChannelJoinRequestUpdated {
                    room_id,
                    request_id,
                    auto_approve: true,
                },
            )
            .await;
        }
    }
}

async fn get_key_package_count(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<KeyPackageCountResponse>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let endpoint_id = format!("{}:{}", auth.user_id, auth.device_id);
    let available: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mls_key_packages WHERE endpoint_id = ?1 AND consumed_at_ms IS NULL",
    )
    .bind(&endpoint_id)
    .fetch_one(&state.db)
    .await?;
    Ok(Json(KeyPackageCountResponse {
        available: available.max(0) as usize,
    }))
}

async fn rekey_system_channel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
    Json(req): Json<SystemRekeyRequest>,
) -> Result<Json<RoomSummaryDto>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    apply_rekey(&state, auth, room_id, req, RekeyMode::SystemBootstrap).await
}

/// Recover a room on a device that no longer has the local MLS group.
async fn rekey_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
    Json(req): Json<SystemRekeyRequest>,
) -> Result<Json<RoomSummaryDto>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    apply_rekey(&state, auth, room_id, req, RekeyMode::Recovery).await
}

#[derive(PartialEq)]
enum RekeyMode {
    SystemBootstrap,
    Recovery,
}

async fn apply_rekey(
    state: &AppState,
    auth: AuthSession,
    room_id: String,
    req: SystemRekeyRequest,
    mode: RekeyMode,
) -> Result<Json<RoomSummaryDto>, ApiError> {
    // The client builds its new MLS group before sending this request. Check
    // its snapshot under the same write lock that replaces the old group.
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let mut room = fetch_room_summary_in(&mut tx, &room_id).await?;
    if mode == RekeyMode::SystemBootstrap && !room.is_system {
        return Err(ApiError::forbidden(
            "system-rekey is only allowed on the default system channel",
        ));
    }
    if (!room.is_system || mode == RekeyMode::SystemBootstrap)
        && !room.member_user_ids.contains(&auth.user_id)
    {
        return Err(ApiError::forbidden("not a member of this room"));
    }
    if mode == RekeyMode::SystemBootstrap && room.member_user_ids.len() > 1 {
        return Err(ApiError::conflict(
            "system channel already has multiple active members and does not need rekey",
        ));
    }
    if req.expected_group_id.is_empty()
        || req.expected_group_id != room.group_id
        || req.expected_epoch != Some(room.current_epoch)
        || req.group_id.trim().is_empty()
        || req.group_id == room.group_id
    {
        return Err(ApiError::conflict("stale or missing MLS group or epoch"));
    }
    if !room.pending_removal_user_ids.is_empty() {
        return Err(ApiError::conflict("MLS removal pending"));
    }

    let group_in_use: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mls_groups WHERE group_id = ?1)")
            .bind(&req.group_id)
            .fetch_one(&mut *tx)
            .await?;
    if group_in_use {
        return Err(ApiError::conflict("MLS group already exists"));
    }
    if req.member_user_ids.iter().any(|uid| uid.trim().is_empty()) {
        return Err(ApiError::conflict("invalid rekey roster"));
    }
    let mut final_members = room.member_user_ids;
    if room.is_system {
        // System channels allow initial enrollment and automatic joining.
        final_members.push(auth.user_id.clone());
        final_members.extend(req.member_user_ids);
        final_members.sort_unstable();
        final_members.dedup();
    } else {
        let mut requested = req.member_user_ids;
        requested.sort_unstable();
        final_members.sort_unstable();
        if requested != final_members {
            return Err(ApiError::conflict(
                "rekey roster does not match current members",
            ));
        }
    }
    // Dropping an invalid Welcome cannot remove its recipient from the MLS
    // group already created by the client. Reject the entire replacement.
    for target in &req.initial_welcome_targets {
        let valid = target
            .recipient_endpoint_id
            .split_once(':')
            .is_some_and(|(uid, device)| {
                !uid.is_empty()
                    && !device.is_empty()
                    && !device.contains(':')
                    && final_members
                        .binary_search_by(|member| member.as_str().cmp(uid))
                        .is_ok()
            });
        if !valid {
            return Err(ApiError::conflict("invalid rekey Welcome recipient"));
        }
    }

    let now = Utc::now().timestamp_millis();
    let initial_epoch: i64 = if req.initial_welcome_targets.is_empty() {
        0
    } else {
        1
    };
    let old_group_id = room.group_id;
    let room_kind = room.room_kind;
    let room_kind_str =
        serde_json::to_string(&room_kind).map_err(|e| ApiError::internal(e.to_string()))?;
    let room_kind_str = room_kind_str.trim_matches('"');
    sqlx::query("DELETE FROM pending_welcomes WHERE room_id = ?1 AND acked_at_ms IS NULL")
        .bind(&room_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM envelopes WHERE group_id = ?1")
        .bind(&old_group_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM mls_groups WHERE room_id = ?1")
        .bind(&room_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE rooms SET group_id = ?1 WHERE room_id = ?2")
        .bind(&req.group_id)
        .bind(&room_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO mls_groups(group_id, room_id, current_epoch, next_seq_id, group_info_cipher_b64)
         VALUES (?1, ?2, ?3, 1, NULL)",
    )
    .bind(&req.group_id)
    .bind(&room_id)
    .bind(initial_epoch)
    .execute(&mut *tx)
    .await?;

    for uid in &final_members {
        sqlx::query(
            "INSERT OR IGNORE INTO room_members(room_id, user_id, added_at_ms) VALUES (?1, ?2, ?3)",
        )
        .bind(&room_id)
        .bind(uid)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        if mode == RekeyMode::SystemBootstrap {
            sqlx::query(
                "UPDATE channel_join_requests SET status = 'approved', updated_at_ms = ?1
                 WHERE room_id = ?2 AND requester_user_id = ?3 AND status IN ('auto_approved', 'pending')",
            )
            .bind(now)
            .bind(&room_id)
            .bind(uid)
            .execute(&mut *tx)
            .await?;
        }
    }

    let sender_endpoint = format!("{}:{}", auth.user_id, auth.device_id);
    let mut welcome_pushes = Vec::new();
    for target in &req.initial_welcome_targets {
        let recipient_user_id = target
            .recipient_endpoint_id
            .split(':')
            .next()
            .unwrap_or("")
            .to_string();
        let welcome_id = new_prefixed_id("wlc");
        sqlx::query(
            "INSERT INTO pending_welcomes(
                welcome_id, group_id, room_id, room_kind, recipient_endpoint_id,
                recipient_user_id, sender_endpoint_id, welcome_bytes_b64, epoch, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(&welcome_id)
        .bind(&req.group_id)
        .bind(&room_id)
        .bind(room_kind_str)
        .bind(&target.recipient_endpoint_id)
        .bind(&recipient_user_id)
        .bind(&sender_endpoint)
        .bind(&target.welcome_bytes_b64)
        .bind(initial_epoch)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        welcome_pushes.push((
            recipient_user_id,
            PendingWelcomeDto {
                welcome_id,
                group_id: req.group_id.clone(),
                room_id: room_id.clone(),
                room_kind,
                sender_endpoint_id: sender_endpoint.clone(),
                welcome_bytes_b64: target.welcome_bytes_b64.clone(),
                epoch: initial_epoch as u64,
                created_at_ms: now,
            },
        ));
    }
    tx.commit().await?;

    for (uid, welcome) in welcome_pushes {
        push_to_users(state, &[uid], WsServerFrame::Welcome { welcome }).await;
    }

    room.group_id = req.group_id;
    room.current_epoch = initial_epoch as u64;
    room.member_user_ids = final_members;
    Ok(Json(room))
}

async fn get_system_channel_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SystemChannelStatusDto>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let sys_room_id: Option<String> = sqlx::query_scalar(
        "SELECT room_id FROM rooms WHERE is_system = 1 ORDER BY created_at_ms ASC LIMIT 1",
    )
    .fetch_optional(&state.db)
    .await?;

    let (exists, is_member) = if let Some(ref rid) = sys_room_id {
        let mem: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM room_members WHERE room_id = ?1 AND user_id = ?2 LIMIT 1",
        )
        .bind(rid)
        .bind(&auth.user_id)
        .fetch_optional(&state.db)
        .await?;
        let is_mem = mem.is_some();
        if !is_mem {
            ensure_system_channel_auto_join(&state, &auth.user_id).await;
        }
        (true, is_mem)
    } else {
        (false, false)
    };

    Ok(Json(SystemChannelStatusDto {
        exists,
        room_id: sys_room_id,
        is_member,
        default_name: "General".to_string(),
    }))
}

async fn claim_key_packages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ClaimKeyPackagesRequest>,
) -> Result<Json<ClaimKeyPackagesResponse>, ApiError> {
    let _auth = authenticate(&state, &headers).await?;
    let now = Utc::now().timestamp_millis();
    let mut tx = state.db.begin().await?;
    let mut claimed = Vec::new();

    for uid in &req.user_ids {
        let user_pk: Option<String> =
            sqlx::query_scalar("SELECT account_identity_pk_b64 FROM users WHERE user_id = ?1")
                .bind(uid)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(account_identity_pk_b64) = user_pk else {
            continue;
        };

        let devices = sqlx::query(
            "SELECT device_id, device_cert_json FROM devices WHERE user_id = ?1 AND revoked_at_ms IS NULL",
        )
        .bind(uid)
        .fetch_all(&mut *tx)
        .await?;

        for dev in devices {
            let dev_id: String = dev.get("device_id");
            let cert_json: String = dev.get("device_cert_json");
            let device_cert: DeviceCert =
                serde_json::from_str(&cert_json).map_err(|e| ApiError::internal(e.to_string()))?;
            let endpoint_id = format!("{}:{}", uid, dev_id);

            if !req.exclude_endpoints.is_empty() && req.exclude_endpoints.contains(&endpoint_id) {
                continue;
            }

            if let Some(ref gid) = req.for_group_id {
                let pending_exists: Option<i64> = sqlx::query_scalar(
                    "SELECT 1 FROM pending_welcomes
                     WHERE group_id = ?1 AND recipient_endpoint_id = ?2 AND acked_at_ms IS NULL
                     LIMIT 1",
                )
                .bind(gid)
                .bind(&endpoint_id)
                .fetch_optional(&mut *tx)
                .await?;
                if pending_exists.is_some() {
                    continue;
                }
            }

            let kp_row = sqlx::query(
                "SELECT kp_id, key_package_b64 FROM mls_key_packages
                 WHERE endpoint_id = ?1 AND consumed_at_ms IS NULL
                 ORDER BY created_at_ms ASC LIMIT 1",
            )
            .bind(&endpoint_id)
            .fetch_optional(&mut *tx)
            .await?;

            if let Some(kp) = kp_row {
                let kp_id: String = kp.get("kp_id");
                let key_package_b64: String = kp.get("key_package_b64");
                sqlx::query("UPDATE mls_key_packages SET consumed_at_ms = ?1 WHERE kp_id = ?2")
                    .bind(now)
                    .bind(&kp_id)
                    .execute(&mut *tx)
                    .await?;
                claimed.push(ClaimedEndpointKeyPackage {
                    user_id: uid.clone(),
                    endpoint_id,
                    kp_id,
                    key_package_b64,
                    device_cert: Some(device_cert),
                    account_identity_pk_b64: account_identity_pk_b64.clone(),
                });
            }
        }
    }
    tx.commit().await?;
    Ok(Json(ClaimKeyPackagesResponse { packages: claimed }))
}

async fn create_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateRoomRequest>,
) -> Result<Json<RoomSummaryDto>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let now = Utc::now().timestamp_millis();
    let is_system = req.is_system;
    let effective_kind = if is_system {
        RoomKind::Channel
    } else {
        req.room_kind
    };
    let kind_str = serde_json::to_string(&effective_kind)
        .map_err(|e| ApiError::bad_request(e.to_string()))?
        .trim_matches('"')
        .to_string();

    if is_system {
        let existing_sys: Option<String> = sqlx::query_scalar(
            "SELECT room_id FROM rooms WHERE is_system = 1 LIMIT 1",
        )
        .fetch_optional(&state.db)
        .await?;
        if existing_sys.is_some() {
            return Err(ApiError::conflict("system all-members channel already exists"));
        }
    }

    let mut member_ids: Vec<String> = Vec::new();
    for uid in req.member_user_ids.iter().chain(std::iter::once(&auth.user_id)) {
        if !member_ids.contains(uid) {
            member_ids.push(uid.clone());
        }
    }
    if req.room_kind == RoomKind::Dm && member_ids.len() != 2 {
        return Err(ApiError::bad_request(
            "direct message (DM) requires exactly 2 human participants (no AI agents)",
        ));
    }

    // Serialize the DM lookup and creation. A simultaneous request from the
    // other participant must see the first committed room.
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    if req.room_kind == RoomKind::Dm {
        if let Some(peer_id) = member_ids.iter().find(|uid| *uid != &auth.user_id) {
            let blocked_either: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM user_blocks
                 WHERE (blocker_user_id = ?1 AND blocked_user_id = ?2)
                    OR (blocker_user_id = ?2 AND blocked_user_id = ?1)
                 LIMIT 1",
            )
            .bind(&auth.user_id)
            .bind(peer_id)
            .fetch_optional(&mut *tx)
            .await?;
            if blocked_either.is_some() {
                return Err(ApiError::forbidden(
                    "Cannot start a direct message because one of you has blocked the other.",
                ));
            }
            // Prefer legacy DMs with retained application traffic. MLS commits alone
            // don't indicate a conversation, and encrypted traffic is only a hint.
            let existing_dm = sqlx::query(
                "SELECT r.room_id, r.group_id, r.room_name, r.invite_code, COALESCE(r.is_system, 0) AS is_system,
                        r.workspace_id, r.created_by_user_id, r.created_at_ms,
                        g.current_epoch
                 FROM rooms r
                 JOIN room_members rm1 ON rm1.room_id = r.room_id AND rm1.user_id = ?1
                 JOIN room_members rm2 ON rm2.room_id = r.room_id AND rm2.user_id = ?2
                 JOIN mls_groups g ON g.room_id = r.room_id AND g.group_id = r.group_id
                 WHERE r.room_kind = 'dm' AND COALESCE(r.is_system, 0) = 0
                   AND NOT EXISTS (SELECT 1 FROM room_members m WHERE m.room_id = r.room_id AND m.user_id NOT IN (?1, ?2))
                 ORDER BY EXISTS (SELECT 1 FROM envelopes e WHERE e.group_id = g.group_id AND e.msg_type = 'app') DESC,
                          r.created_at_ms, r.room_id
                 LIMIT 1",
            )
            .bind(&auth.user_id)
            .bind(peer_id)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(row) = existing_dm {
                return Ok(Json(RoomSummaryDto {
                    pending_removal_user_ids: Vec::new(),
                    latest_seq_id: None,
                    has_join_requests: None,
                    latest_key_package_ms: None,
                    room_id: row.get(0),
                    group_id: row.get(1),
                    room_kind: RoomKind::Dm,
                    room_name: row.get(2),
                    invite_code: row.get(3),
                    is_system: row.get::<i64, _>(4) != 0,
                    workspace_id: row.get(5),
                    created_by_user_id: row.get(6),
                    created_at_ms: row.get(7),
                    current_epoch: row.get::<i64, _>(8).max(0) as u64,
                    member_user_ids: vec![auth.user_id.clone(), peer_id.clone()],
                }));
            }
        }
    } else {
        for uid in &member_ids {
            if uid == &auth.user_id {
                continue;
            }
            let blocked_by_member: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM user_blocks WHERE blocker_user_id = ?1 AND blocked_user_id = ?2",
            )
            .bind(uid)
            .bind(&auth.user_id)
            .fetch_optional(&mut *tx)
            .await?;
            if blocked_by_member.is_some() {
                return Err(ApiError::forbidden(
                    "Cannot add a user who has blocked you to a group.",
                ));
            }
        }
    }

    let initial_epoch: i64 = if req.initial_welcome_targets.is_empty() {
        0
    } else {
        1
    };

    let invite_code = if req.room_kind == RoomKind::Dm {
        None
    } else {
        Some(generate_channel_invite_code())
    };
    let clean_room_name = req
        .room_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let is_system_int: i64 = if is_system { 1 } else { 0 };


    sqlx::query(
        "INSERT INTO rooms(room_id, group_id, room_kind, room_name, invite_code, is_system, workspace_id, created_by_user_id, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )
    .bind(&req.room_id)
    .bind(&req.group_id)
    .bind(&kind_str)
    .bind(&clean_room_name)
    .bind(&invite_code)
    .bind(is_system_int)
    .bind(&req.workspace_id)
    .bind(&auth.user_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    for uid in &member_ids {
        sqlx::query(
            "INSERT OR IGNORE INTO room_members(room_id, user_id, added_at_ms) VALUES (?1, ?2, ?3)",
        )
        .bind(&req.room_id)
        .bind(uid)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        "INSERT INTO mls_groups(group_id, room_id, current_epoch, next_seq_id, group_info_cipher_b64)
         VALUES (?1, ?2, ?3, 1, ?4)",
    )
    .bind(&req.group_id)
    .bind(&req.room_id)
    .bind(initial_epoch)
    .bind(&req.group_info_cipher_b64)
    .execute(&mut *tx)
    .await?;

    let sender_endpoint = format!("{}:{}", auth.user_id, auth.device_id);
    let mut welcome_pushes = Vec::new();
    for target in &req.initial_welcome_targets {
        let recipient_user_id = target
            .recipient_endpoint_id
            .split(':')
            .next()
            .unwrap_or("")
            .to_string();
        let welcome_id = new_prefixed_id("wlc");
        sqlx::query(
            "INSERT INTO pending_welcomes(
                welcome_id, group_id, room_id, room_kind, recipient_endpoint_id,
                recipient_user_id, sender_endpoint_id, welcome_bytes_b64, epoch, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(&welcome_id)
        .bind(&req.group_id)
        .bind(&req.room_id)
        .bind(&kind_str)
        .bind(&target.recipient_endpoint_id)
        .bind(&recipient_user_id)
        .bind(&sender_endpoint)
        .bind(&target.welcome_bytes_b64)
        .bind(initial_epoch)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        welcome_pushes.push((
            recipient_user_id,
            PendingWelcomeDto {
                welcome_id,
                group_id: req.group_id.clone(),
                room_id: req.room_id.clone(),
                room_kind: req.room_kind,
                sender_endpoint_id: sender_endpoint.clone(),
                welcome_bytes_b64: target.welcome_bytes_b64.clone(),
                epoch: initial_epoch as u64,
                created_at_ms: now,
            },
        ));
    }
    tx.commit().await?;

    for (uid, welcome) in welcome_pushes {
        push_to_users(&state, &[uid], WsServerFrame::Welcome { welcome }).await;
    }

    Ok(Json(RoomSummaryDto {
        pending_removal_user_ids: Vec::new(),
        latest_seq_id: None,
        has_join_requests: None,
        latest_key_package_ms: None,
        room_id: req.room_id,
        group_id: req.group_id,
        room_kind: effective_kind,
        room_name: clean_room_name,
        invite_code,
        is_system,
        workspace_id: req.workspace_id,
        created_by_user_id: auth.user_id,
        current_epoch: initial_epoch as u64,
        member_user_ids: member_ids,
        created_at_ms: now,
    }))
}

fn generate_channel_invite_code() -> String {
    let raw = new_prefixed_id("ch");
    let suffix = raw.strip_prefix("ch_").unwrap_or(&raw);
    let short = &suffix[suffix.len().saturating_sub(12)..];
    format!("ch_{}", short)
}

async fn list_rooms(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<RoomSummaryDto>>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT r.room_id, r.group_id, r.room_kind, r.room_name, r.invite_code, COALESCE(r.is_system, 0) AS is_system, r.workspace_id, r.created_by_user_id, r.created_at_ms, g.current_epoch,
                g.next_seq_id - 1 AS latest_seq_id,
                (SELECT json_group_array(user_id) FROM
                    (SELECT user_id FROM pending_mls_removals WHERE group_id = g.group_id ORDER BY user_id)
                ) AS pending_removals,
                COALESCE((SELECT MAX(k.created_at_ms) FROM room_members p
                          JOIN mls_key_packages k ON k.user_id = p.user_id
                          WHERE p.room_id = r.room_id AND k.consumed_at_ms IS NULL), 0) AS latest_key_package_ms,
                EXISTS (SELECT 1 FROM channel_join_requests j
                        WHERE j.room_id = r.room_id AND j.status IN ('pending', 'auto_approved')) AS has_join_requests
         FROM rooms r
         JOIN room_members rm ON rm.room_id = r.room_id
         JOIN mls_groups g ON g.room_id = r.room_id
         WHERE rm.user_id = ?1
         ORDER BY r.created_at_ms DESC",
    )
    .bind(&auth.user_id)
    .fetch_all(&state.db)
    .await?;

    let room_ids: Vec<String> = rows.iter().map(|r| r.get::<String, _>("room_id")).collect();
    let mut members_by_room: HashMap<String, Vec<String>> = HashMap::new();
    if !room_ids.is_empty() {
        for chunk in room_ids.chunks(200) {
            let placeholders = vec!["?"; chunk.len()].join(", ");
            let sql = format!(
                "SELECT room_id, user_id FROM room_members WHERE room_id IN ({}) ORDER BY added_at_ms ASC",
                placeholders
            );
            let mut q = sqlx::query(&sql);
            for rid in chunk {
                q = q.bind(rid);
            }
            let member_rows = q.fetch_all(&state.db).await?;
            for mr in member_rows {
                let rid: String = mr.get("room_id");
                let uid: String = mr.get("user_id");
                members_by_room.entry(rid).or_default().push(uid);
            }
        }
    }

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let room_id: String = r.get("room_id");
        let kind_str: String = r.get("room_kind");
        let room_kind = match kind_str.as_str() {
            "personal_workspace" => RoomKind::PersonalWorkspace,
            "dm" => RoomKind::Dm,
            "channel" => RoomKind::Channel,
            _ => RoomKind::Group,
        };
        let mut invite_code: Option<String> = r.get("invite_code");
        if room_kind != RoomKind::Dm && invite_code.is_none() {
            let generated = generate_channel_invite_code();
            let _ = sqlx::query("UPDATE rooms SET invite_code = ?1 WHERE room_id = ?2 AND invite_code IS NULL")
                .bind(&generated)
                .bind(&room_id)
                .execute(&state.db)
                .await;
            invite_code = Some(generated);
        }
        let member_user_ids = members_by_room.remove(&room_id).unwrap_or_default();
        out.push(RoomSummaryDto {
            pending_removal_user_ids: serde_json::from_str(r.get("pending_removals"))
                .map_err(|_| ApiError::internal("invalid stored removal list"))?,
            latest_seq_id: Some(r.get::<i64, _>("latest_seq_id").max(0) as u64),
            has_join_requests: Some(r.get::<i64, _>("has_join_requests") != 0),
            latest_key_package_ms: Some(r.get("latest_key_package_ms")),
            room_id,
            group_id: r.get("group_id"),
            room_kind,
            room_name: r.get("room_name"),
            invite_code,
            is_system: r.get::<i64, _>("is_system") != 0,
            workspace_id: r.get("workspace_id"),
            created_by_user_id: r.get("created_by_user_id"),
            current_epoch: r.get::<i64, _>("current_epoch").max(0) as u64,
            member_user_ids,
            created_at_ms: r.get("created_at_ms"),
        });
    }
    Ok(Json(out))
}

async fn fetch_room_summary(db: &SqlitePool, room_id: &str) -> Result<RoomSummaryDto, ApiError> {
    fetch_room_summary_in(&mut *db.acquire().await?, room_id).await
}

async fn fetch_room_summary_in(
    db: &mut sqlx::SqliteConnection,
    room_id: &str,
) -> Result<RoomSummaryDto, ApiError> {
    let r = sqlx::query(
        "SELECT r.room_id, r.group_id, r.room_kind, r.room_name, r.invite_code, COALESCE(r.is_system, 0) AS is_system, r.workspace_id, r.created_by_user_id, r.created_at_ms, g.current_epoch
         FROM rooms r
         LEFT JOIN mls_groups g ON g.room_id = r.room_id AND g.group_id = r.group_id
         WHERE r.room_id = ?1",
    )
    .bind(room_id)
    .fetch_optional(&mut *db)
    .await?
    .ok_or_else(|| ApiError::not_found("room not found"))?;

    let kind_str: String = r.get("room_kind");
    let room_kind = match kind_str.as_str() {
        "personal_workspace" => RoomKind::PersonalWorkspace,
        "dm" => RoomKind::Dm,
        "channel" => RoomKind::Channel,
        _ => RoomKind::Group,
    };
    let member_user_ids: Vec<String> = sqlx::query_scalar(
        "SELECT user_id FROM room_members WHERE room_id = ?1 ORDER BY added_at_ms ASC",
    )
    .bind(room_id)
    .fetch_all(&mut *db)
    .await?;

    Ok(RoomSummaryDto {
        pending_removal_user_ids: sqlx::query_scalar(
            "SELECT user_id FROM pending_mls_removals WHERE group_id = ?1 ORDER BY user_id",
        )
        .bind(r.get::<String, _>("group_id"))
        .fetch_all(&mut *db)
        .await?,
        latest_seq_id: None,
        has_join_requests: None,
        latest_key_package_ms: None,
        room_id: r.get("room_id"),
        group_id: r.get("group_id"),
        room_kind,
        room_name: r.get("room_name"),
        invite_code: r.get("invite_code"),
        is_system: r.get::<i64, _>("is_system") != 0,
        workspace_id: r.get("workspace_id"),
        created_by_user_id: r.get("created_by_user_id"),
        current_epoch: r
            .get::<Option<i64>, _>("current_epoch")
            .ok_or_else(|| ApiError::conflict("missing MLS group"))?
            .max(0) as u64,
        member_user_ids,
        created_at_ms: r.get("created_at_ms"),
    })
}

async fn rotate_room_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
) -> Result<Json<RoomSummaryDto>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let row = sqlx::query("SELECT room_kind, created_by_user_id FROM rooms WHERE room_id = ?1")
        .bind(&room_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("channel not found"))?;
    let kind_str: String = row.get("room_kind");
    let owner_id: String = row.get("created_by_user_id");
    if kind_str == "dm" {
        return Err(ApiError::bad_request("cannot rotate invite for a DM"));
    }
    if owner_id != auth.user_id {
        return Err(ApiError::forbidden("only the channel owner can rotate the invite QR code"));
    }
    let new_code = generate_channel_invite_code();
    sqlx::query("UPDATE rooms SET invite_code = ?1 WHERE room_id = ?2")
        .bind(&new_code)
        .bind(&room_id)
        .execute(&state.db)
        .await?;
    Ok(Json(fetch_room_summary(&state.db, &room_id).await?))
}

async fn preview_channel_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(invite_code): Path<String>,
) -> Result<Json<ChannelInvitePreviewDto>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let code = invite_code.trim();
    let row = sqlx::query(
        "SELECT r.room_id, r.room_kind, r.room_name, r.invite_code, r.created_by_user_id,
                u.account AS owner_account, u.display_name AS owner_display_name
         FROM rooms r
         JOIN users u ON u.user_id = r.created_by_user_id
         WHERE r.invite_code = ?1 AND r.room_kind != 'dm'",
    )
    .bind(code)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("Channel invite is invalid or has expired."))?;

    let room_id: String = row.get("room_id");
    let owner_user_id: String = row.get("created_by_user_id");
    let blocked: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM user_blocks WHERE blocker_user_id = ?1 AND blocked_user_id = ?2 LIMIT 1",
    )
    .bind(&owner_user_id)
    .bind(&auth.user_id)
    .fetch_optional(&state.db)
    .await?;
    if blocked.is_some() {
        return Err(ApiError::forbidden(
            "Unable to join this channel because the channel owner has blocked you.",
        ));
    }

    let member_count: i64 = sqlx::query_scalar("SELECT count(*) FROM room_members WHERE room_id = ?1")
        .bind(&room_id)
        .fetch_one(&state.db)
        .await?;
    let already_member: bool = sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM room_members WHERE room_id = ?1 AND user_id = ?2 LIMIT 1",
    )
    .bind(&room_id)
    .bind(&auth.user_id)
    .fetch_optional(&state.db)
    .await?
    .is_some();

    let pending_request_status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM channel_join_requests
         WHERE room_id = ?1 AND requester_user_id = ?2
         ORDER BY updated_at_ms DESC LIMIT 1",
    )
    .bind(&room_id)
    .bind(&auth.user_id)
    .fetch_optional(&state.db)
    .await?;

    let channel_name: String = row
        .get::<Option<String>, _>("room_name")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Channel".to_string());

    Ok(Json(ChannelInvitePreviewDto {
        room_id,
        channel_name,
        invite_code: row.get::<Option<String>, _>("invite_code").unwrap_or_else(|| code.to_string()),
        owner_user_id,
        owner_account: row.get("owner_account"),
        owner_display_name: row.get("owner_display_name"),
        member_count: member_count.max(0) as u32,
        already_member,
        pending_request_status,
    }))
}

async fn join_channel_by_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(invite_code): Path<String>,
    Json(req): Json<JoinChannelRequest>,
) -> Result<Json<ChannelJoinRequestDto>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let code = invite_code.trim();
    let row = sqlx::query(
        "SELECT room_id, room_name, created_by_user_id
         FROM rooms WHERE invite_code = ?1 AND room_kind != 'dm'",
    )
    .bind(code)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("Channel invite is invalid or has expired."))?;

    let room_id: String = row.get("room_id");
    let owner_user_id: String = row.get("created_by_user_id");
    let channel_name: String = row
        .get::<Option<String>, _>("room_name")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Channel".to_string());

    let blocked: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM user_blocks WHERE blocker_user_id = ?1 AND blocked_user_id = ?2 LIMIT 1",
    )
    .bind(&owner_user_id)
    .bind(&auth.user_id)
    .fetch_optional(&state.db)
    .await?;
    if blocked.is_some() {
        return Err(ApiError::forbidden(
            "Unable to join this channel because the channel owner has blocked you.",
        ));
    }

    let requester = fetch_user_public(&state.db, &auth.user_id).await?;
    let now = Utc::now().timestamp_millis();

    let already_member: bool = sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM room_members WHERE room_id = ?1 AND user_id = ?2 LIMIT 1",
    )
    .bind(&room_id)
    .bind(&auth.user_id)
    .fetch_optional(&state.db)
    .await?
    .is_some();
    if already_member {
        return Ok(Json(ChannelJoinRequestDto {
            request_id: new_prefixed_id("cjr"),
            room_id,
            channel_name,
            requester,
            invited_by_user_id: req.invited_by_user_id,
            source: req.source,
            message: req.message,
            status: "already_member".to_string(),
            created_at_ms: now,
            updated_at_ms: now,
        }));
    }

    let desired_status = "auto_approved";

    // Reuse an existing pending / auto_approved request if present
    let existing = sqlx::query(
        "SELECT request_id, invited_by_user_id, source, message, status, created_at_ms, updated_at_ms
         FROM channel_join_requests
         WHERE room_id = ?1 AND requester_user_id = ?2 AND status IN ('pending', 'auto_approved')
         ORDER BY updated_at_ms DESC LIMIT 1",
    )
    .bind(&room_id)
    .bind(&auth.user_id)
    .fetch_optional(&state.db)
    .await?;

    let dto = if let Some(ex) = existing {
        let req_id: String = ex.get("request_id");
        let cur_status: String = ex.get("status");
        let final_status = if cur_status == "pending" {
            let _ = sqlx::query(
                "UPDATE channel_join_requests SET status = 'auto_approved', updated_at_ms = ?1 WHERE request_id = ?2",
            )
            .bind(now)
            .bind(&req_id)
            .execute(&state.db)
            .await;
            "auto_approved".to_string()
        } else {
            cur_status
        };
        ChannelJoinRequestDto {
            request_id: req_id,
            room_id: room_id.clone(),
            channel_name,
            requester,
            invited_by_user_id: ex.get("invited_by_user_id"),
            source: ex.get("source"),
            message: ex.get("message"),
            status: final_status,
            created_at_ms: ex.get("created_at_ms"),
            updated_at_ms: now,
        }
    } else {
        let request_id = new_prefixed_id("cjr");
        let clean_msg = req
            .message
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let source = if req.source == "qr_code" {
            "qr_code".to_string()
        } else {
            "invite_card".to_string()
        };
        sqlx::query(
            "INSERT INTO channel_join_requests(
                request_id, room_id, requester_user_id, invited_by_user_id, source, message, status, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(&request_id)
        .bind(&room_id)
        .bind(&auth.user_id)
        .bind(&req.invited_by_user_id)
        .bind(&source)
        .bind(&clean_msg)
        .bind(desired_status)
        .bind(now)
        .bind(now)
        .execute(&state.db)
        .await?;

        ChannelJoinRequestDto {
            request_id,
            room_id: room_id.clone(),
            channel_name,
            requester,
            invited_by_user_id: req.invited_by_user_id,
            source,
            message: clean_msg,
            status: desired_status.to_string(),
            created_at_ms: now,
            updated_at_ms: now,
        }
    };

    let auto_approve = dto.status == "auto_approved";
    let targets: Vec<String> = if auto_approve {
        sqlx::query_scalar("SELECT user_id FROM room_members WHERE room_id = ?1")
            .bind(&room_id)
            .fetch_all(&state.db)
            .await?
    } else {
        vec![owner_user_id]
    };
    push_to_users(
        &state,
        &targets,
        WsServerFrame::ChannelJoinRequestUpdated {
            room_id: room_id.clone(),
            request_id: dto.request_id.clone(),
            auto_approve,
        },
    )
    .await;

    Ok(Json(dto))
}

async fn list_channel_join_requests(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
) -> Result<Json<Vec<ChannelJoinRequestDto>>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let row = sqlx::query("SELECT room_name, created_by_user_id FROM rooms WHERE room_id = ?1")
        .bind(&room_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("channel not found"))?;
    let channel_name: String = row
        .get::<Option<String>, _>("room_name")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Channel".to_string());
    let is_member: bool = sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM room_members WHERE room_id = ?1 AND user_id = ?2 LIMIT 1",
    )
    .bind(&room_id)
    .bind(&auth.user_id)
    .fetch_optional(&state.db)
    .await?
    .is_some();
    if !is_member {
        return Err(ApiError::forbidden("not a member of this channel"));
    }

    let rows = sqlx::query(
        "SELECT r.request_id, r.room_id, r.requester_user_id, r.invited_by_user_id, r.source, r.message, r.status, r.created_at_ms, r.updated_at_ms,
                u.account, u.display_name, u.title, u.account_identity_pk_b64, COALESCE(u.avatar_updated_at_ms, 0) AS avatar_updated_at_ms
         FROM channel_join_requests r
         JOIN users u ON u.user_id = r.requester_user_id
         WHERE r.room_id = ?1 AND r.status IN ('pending', 'auto_approved')
         ORDER BY r.created_at_ms ASC",
    )
    .bind(&room_id)
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::new();
    for r in rows {
        out.push(ChannelJoinRequestDto {
            request_id: r.get("request_id"),
            room_id: r.get("room_id"),
            channel_name: channel_name.clone(),
            requester: UserPublicInfo {
                user_id: r.get("requester_user_id"),
                account: r.get("account"),
                display_name: r.get("display_name"),
                title: clean_opt_title(r.get("title")),
                account_identity_pk_b64: r.get("account_identity_pk_b64"),
                avatar_updated_at_ms: r.get("avatar_updated_at_ms"),
            },
            invited_by_user_id: r.get("invited_by_user_id"),
            source: r.get("source"),
            message: r.get("message"),
            status: r.get("status"),
            created_at_ms: r.get("created_at_ms"),
            updated_at_ms: r.get("updated_at_ms"),
        });
    }
    Ok(Json(out))
}

async fn respond_channel_join_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((room_id, request_id)): Path<(String, String)>,
    Json(req): Json<RespondChannelJoinRequest>,
) -> Result<Json<ChannelJoinRequestDto>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let room_row = sqlx::query("SELECT room_name, created_by_user_id FROM rooms WHERE room_id = ?1")
        .bind(&room_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("channel not found"))?;
    let owner_id: String = room_row.get("created_by_user_id");
    let channel_name: String = room_row
        .get::<Option<String>, _>("room_name")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Channel".to_string());

    let req_row = sqlx::query(
        "SELECT request_id, requester_user_id, invited_by_user_id, source, message, status, created_at_ms
         FROM channel_join_requests WHERE request_id = ?1 AND room_id = ?2",
    )
    .bind(&request_id)
    .bind(&room_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("join request not found"))?;

    let cur_status: String = req_row.get("status");
    let requester_user_id: String = req_row.get("requester_user_id");

    // For `pending` requests, only the channel owner can approve or reject.
    // For `auto_approved` requests, any current member can complete the MLS approval.
    if cur_status == "pending" {
        if owner_id != auth.user_id {
            return Err(ApiError::forbidden("only the channel owner can review join requests"));
        }
    } else {
        let is_member: bool = sqlx::query_scalar::<_, i64>(
            "SELECT 1 FROM room_members WHERE room_id = ?1 AND user_id = ?2 LIMIT 1",
        )
        .bind(&room_id)
        .bind(&auth.user_id)
        .fetch_optional(&state.db)
        .await?
        .is_some();
        if !is_member {
            return Err(ApiError::forbidden("not a member of this channel"));
        }
    }

    let now = Utc::now().timestamp_millis();
    let new_status = if req.approve { "approved" } else { "rejected" };
    sqlx::query("UPDATE channel_join_requests SET status = ?1, updated_at_ms = ?2 WHERE request_id = ?3")
        .bind(new_status)
        .bind(now)
        .bind(&request_id)
        .execute(&state.db)
        .await?;

    let requester = fetch_user_public(&state.db, &requester_user_id).await?;
    push_to_users(
        &state,
        &[owner_id, requester_user_id],
        WsServerFrame::ChannelJoinRequestUpdated {
            room_id: room_id.clone(),
            request_id: request_id.clone(),
            auto_approve: false,
        },
    )
    .await;

    Ok(Json(ChannelJoinRequestDto {
        request_id,
        room_id,
        channel_name,
        requester,
        invited_by_user_id: req_row.get("invited_by_user_id"),
        source: req_row.get("source"),
        message: req_row.get("message"),
        status: new_status.to_string(),
        created_at_ms: req_row.get("created_at_ms"),
        updated_at_ms: now,
    }))
}

// A client cannot commit its own MLS removal. Revoke its access and pause
// the old epoch in the same transaction until a survivor can commit.
async fn queue_departure(
    conn: &mut sqlx::SqliteConnection,
    room_id: &str,
    group_id: &str,
    user_id: &str,
) -> Result<(), ApiError> {
    revoke_member_access(conn, room_id, group_id, user_id).await?;
    sqlx::query("INSERT INTO pending_mls_removals(group_id, user_id) VALUES (?1, ?2)")
        .bind(group_id)
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

async fn revoke_member_access(
    conn: &mut sqlx::SqliteConnection,
    room_id: &str,
    group_id: &str,
    user_id: &str,
) -> Result<(), ApiError> {
    let removed = sqlx::query("DELETE FROM room_members WHERE room_id = ?1 AND user_id = ?2")
        .bind(room_id)
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    if removed.rows_affected() != 1 {
        return Err(ApiError::not_found("not a room member"));
    }
    sqlx::query(
        "DELETE FROM channel_join_requests WHERE room_id = ?1 AND requester_user_id = ?2
         AND status IN ('pending', 'auto_approved')",
    )
    .bind(room_id)
    .bind(user_id)
    .execute(&mut *conn)
    .await?;

    // A pending claim alone proves neither ownership nor membership. Only
    // enqueue unambiguous bot principals and never human IDs from claims.
    sqlx::query(
        "INSERT OR IGNORE INTO pending_mls_removals(group_id, user_id)
         SELECT ?1, bot_id FROM (
           SELECT bot_id FROM bot_relay_tokens WHERE group_id = ?1 AND owner_user_id = ?2 AND revoked_at_ms IS NULL
           UNION
           SELECT c.bot_id FROM bot_claims c WHERE c.group_id = ?1 AND c.owner_user_id = ?2
             AND (c.status IN ('approved','consumed') OR (c.status = 'requested' AND EXISTS (
               SELECT 1 FROM pending_welcomes w WHERE w.group_id = ?1
                 AND w.recipient_endpoint_id = c.bot_id || ':' || c.bot_device_id)))
         ) bots
         WHERE (bot_id GLOB 'agt_?*' OR bot_id GLOB 'bot_?*') AND instr(bot_id, ':') = 0
           AND NOT EXISTS (SELECT 1 FROM bot_relay_tokens t WHERE t.group_id = ?1 AND t.bot_id = bots.bot_id
                           AND t.owner_user_id != ?2 AND t.revoked_at_ms IS NULL)
           AND NOT EXISTS (SELECT 1 FROM bot_claims c WHERE c.group_id = ?1 AND c.bot_id = bots.bot_id
                           AND c.owner_user_id != ?2)",
    ).bind(group_id).bind(user_id).execute(&mut *conn).await?;
    sqlx::query(
        "DELETE FROM pending_welcomes WHERE group_id = ?1 AND (recipient_user_id = ?2 OR
         recipient_user_id IN (SELECT user_id FROM pending_mls_removals WHERE group_id = ?1))",
    )
    .bind(group_id)
    .bind(user_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM bot_claims WHERE group_id = ?1 AND owner_user_id = ?2")
        .bind(group_id)
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM bot_relay_tokens WHERE group_id = ?1 AND owner_user_id = ?2")
        .bind(group_id)
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

async fn ensure_no_pending_removals(
    conn: &mut sqlx::SqliteConnection,
    group_id: &str,
) -> Result<(), ApiError> {
    let pending: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pending_mls_removals WHERE group_id = ?1)")
            .bind(group_id)
            .fetch_one(&mut *conn)
            .await?;
    if pending {
        return Err(ApiError::conflict("MLS removal pending"));
    }
    Ok(())
}

async fn leave_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let row = sqlx::query(
        "SELECT r.room_kind, r.created_by_user_id, r.group_id, COALESCE(r.is_system, 0) AS is_system
         FROM rooms r
         JOIN room_members rm ON rm.room_id = r.room_id
         WHERE r.room_id = ?1 AND rm.user_id = ?2",
    )
    .bind(&room_id)
    .bind(&auth.user_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("room not found or not a member"))?;

    let kind_str: String = row.get("room_kind");
    let is_system: bool = row.get::<i64, _>("is_system") != 0;
    if kind_str == "dm" {
        return Err(ApiError::bad_request("cannot leave a 1:1 direct message"));
    }
    if is_system {
        return Err(ApiError::forbidden(
            "Cannot leave the default all-members system channel.",
        ));
    }
    let owner_id: String = row.get("created_by_user_id");
    let group_id: String = row.get("group_id");

    queue_departure(&mut tx, &room_id, &group_id, &auth.user_id).await?;

    let remaining: Vec<String> =
        sqlx::query_scalar("SELECT user_id FROM room_members WHERE room_id = ?1 ORDER BY added_at_ms ASC, user_id")
            .bind(&room_id)
            .fetch_all(&mut *tx)
            .await?;

    if remaining.is_empty() {
        sqlx::query("DELETE FROM channel_join_requests WHERE room_id = ?1")
            .bind(&room_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM pending_welcomes WHERE room_id = ?1")
            .bind(&room_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM envelopes WHERE group_id = ?1")
            .bind(&group_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM mls_groups WHERE room_id = ?1")
            .bind(&room_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM rooms WHERE room_id = ?1")
            .bind(&room_id)
            .execute(&mut *tx)
            .await?;
    } else if owner_id == auth.user_id {
        let next_owner = &remaining[0];
        sqlx::query("UPDATE rooms SET created_by_user_id = ?1 WHERE room_id = ?2")
            .bind(next_owner)
            .bind(&room_id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;

    Ok(Json(serde_json::json!({ "ok": true, "room_id": room_id })))
}

async fn remove_room_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
    Json(req): Json<RemoveRoomMemberRequest>,
) -> Result<Json<RoomSummaryDto>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let row = sqlx::query(
        "SELECT group_id, room_kind, created_by_user_id, COALESCE(is_system, 0) AS is_system FROM rooms WHERE room_id = ?1",
    )
    .bind(&room_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("room not found"))?;

    let kind_str: String = row.get("room_kind");
    let owner_id: String = row.get("created_by_user_id");
    let is_system: bool = row.get::<i64, _>("is_system") != 0;
    if kind_str == "dm" {
        return Err(ApiError::bad_request("cannot remove members from a DM"));
    }
    if is_system {
        return Err(ApiError::forbidden(
            "Cannot remove members from the default all-members system channel.",
        ));
    }
    if owner_id != auth.user_id {
        return Err(ApiError::forbidden("only the group owner can remove members"));
    }
    if req.user_id == auth.user_id {
        return Err(ApiError::bad_request("owner cannot remove self; leave or dissolve group instead"));
    }

    queue_departure(&mut tx, &room_id, row.get("group_id"), &req.user_id).await?;
    tx.commit().await?;

    Ok(Json(fetch_room_summary(&state.db, &room_id).await?))
}

async fn transfer_room_owner(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
    Json(req): Json<TransferRoomOwnerRequest>,
) -> Result<Json<RoomSummaryDto>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let row = sqlx::query(
        "SELECT room_kind, created_by_user_id FROM rooms WHERE room_id = ?1",
    )
    .bind(&room_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("room not found"))?;

    let kind_str: String = row.get("room_kind");
    let owner_id: String = row.get("created_by_user_id");
    if kind_str == "dm" {
        return Err(ApiError::bad_request("cannot transfer ownership of a DM"));
    }
    if owner_id != auth.user_id {
        return Err(ApiError::forbidden("only the group owner can transfer ownership"));
    }

    let is_member: Option<String> = sqlx::query_scalar(
        "SELECT user_id FROM room_members WHERE room_id = ?1 AND user_id = ?2",
    )
    .bind(&room_id)
    .bind(&req.new_owner_user_id)
    .fetch_optional(&mut *tx)
    .await?;
    if is_member.is_none() {
        return Err(ApiError::bad_request("new owner must be a member of the group"));
    }

    sqlx::query("UPDATE rooms SET created_by_user_id = ?1 WHERE room_id = ?2")
        .bind(&req.new_owner_user_id)
        .bind(&room_id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;
    Ok(Json(fetch_room_summary(&state.db, &room_id).await?))
}

async fn list_room_members(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
) -> Result<Json<Vec<UserPublicInfo>>, ApiError> {
    let auth = authenticate_principal(&state, &headers).await?;
    if let Some(ref scoped_room) = auth.scoped_room_id {
        if scoped_room != &room_id {
            return Err(ApiError::forbidden("bot token is not scoped to this room"));
        }
    } else {
        let is_member: Option<String> = sqlx::query_scalar(
            "SELECT user_id FROM room_members WHERE room_id = ?1 AND user_id = ?2",
        )
        .bind(&room_id)
        .bind(&auth.user_id)
        .fetch_optional(&state.db)
        .await?;
        if is_member.is_none() {
            let room_exists: Option<String> = sqlx::query_scalar(
                "SELECT room_id FROM rooms WHERE room_id = ?1",
            )
            .bind(&room_id)
            .fetch_optional(&state.db)
            .await?;
            if room_exists.is_none() {
                return Err(ApiError::not_found("room not found"));
            }
            return Err(ApiError::forbidden("not a member of this room"));
        }
    }

    let rows = sqlx::query(
        "SELECT u.user_id, u.account, u.display_name, u.title, u.account_identity_pk_b64, COALESCE(u.avatar_updated_at_ms, 0) AS avatar_updated_at_ms
         FROM room_members rm
         JOIN users u ON u.user_id = rm.user_id
         WHERE rm.room_id = ?1
         ORDER BY rm.added_at_ms ASC",
    )
    .bind(&room_id)
    .fetch_all(&state.db)
    .await?;

    Ok(Json(
        rows.into_iter()
            .map(|r| UserPublicInfo {
                user_id: r.get("user_id"),
                account: r.get("account"),
                display_name: r.get("display_name"),
                title: clean_opt_title(r.get("title")),
                account_identity_pk_b64: r.get("account_identity_pk_b64"),
                avatar_updated_at_ms: r.get("avatar_updated_at_ms"),
            })
            .collect(),
    ))
}

async fn dissolve_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let row = sqlx::query(
        "SELECT room_kind, created_by_user_id, group_id, COALESCE(is_system, 0) AS is_system FROM rooms WHERE room_id = ?1",
    )
    .bind(&room_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("room not found"))?;

    let kind_str: String = row.get("room_kind");
    let owner_id: String = row.get("created_by_user_id");
    let group_id: String = row.get("group_id");
    let is_system: bool = row.get::<i64, _>("is_system") != 0;
    if kind_str == "dm" {
        return Err(ApiError::bad_request("cannot dissolve a DM"));
    }
    if is_system {
        return Err(ApiError::forbidden(
            "The default all-members system channel cannot be dissolved.",
        ));
    }
    if owner_id != auth.user_id {
        return Err(ApiError::forbidden("only the group owner can dissolve the group"));
    }

    sqlx::query("DELETE FROM bot_claims WHERE group_id = ?1")
        .bind(&group_id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM bot_relay_tokens WHERE group_id = ?1")
        .bind(&group_id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM channel_join_requests WHERE room_id = ?1")
        .bind(&room_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM pending_welcomes WHERE room_id = ?1")
        .bind(&room_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM envelopes WHERE group_id = ?1")
        .bind(&group_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM mls_groups WHERE room_id = ?1")
        .bind(&room_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM room_members WHERE room_id = ?1")
        .bind(&room_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM rooms WHERE room_id = ?1")
        .bind(&room_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    Ok(Json(serde_json::json!({ "ok": true, "dissolved_room_id": room_id })))
}

async fn active_bot_ids_for_group(db: &SqlitePool, group_id: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT DISTINCT bot_id FROM bot_relay_tokens WHERE group_id = ?1 AND revoked_at_ms IS NULL",
    )
    .bind(group_id)
    .fetch_all(db)
    .await
    .unwrap_or_default()
}

async fn verify_group_access(
    conn: &mut sqlx::SqliteConnection,
    group_id: &str,
    auth: &AuthSession,
) -> Result<(String, RoomKind, Vec<String>), ApiError> {
    if let Some(ref scoped_gid) = auth.scoped_group_id {
        if scoped_gid != group_id {
            return Err(ApiError::forbidden("bot token is not scoped to this group"));
        }
        let row = sqlx::query(
            "SELECT r.room_id, r.room_kind
             FROM mls_groups g
             JOIN rooms r ON r.room_id = g.room_id
             JOIN bot_relay_tokens b ON b.group_id = g.group_id
             JOIN room_members m ON m.room_id = r.room_id AND m.user_id = b.owner_user_id
             WHERE g.group_id = ?1 AND b.owner_user_id = ?2 AND b.bot_id = ?3 AND b.revoked_at_ms IS NULL",
        )
        .bind(group_id)
        .bind(&auth.quota_user_id)
        .bind(&auth.user_id)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or_else(|| ApiError::not_found("group not found"))?;
        let room_id: String = row.get("room_id");
        let kind_str: String = row.get("room_kind");
        let room_kind = match kind_str.as_str() {
            "personal_workspace" => RoomKind::PersonalWorkspace,
            "dm" => RoomKind::Dm,
            "channel" => RoomKind::Channel,
            _ => RoomKind::Group,
        };
        let members: Vec<String> = sqlx::query_scalar("SELECT user_id FROM room_members WHERE room_id = ?1")
            .bind(&room_id)
            .fetch_all(&mut *conn)
            .await?;

        return Ok((room_id, room_kind, members));
    }
    verify_group_member(conn, group_id, &auth.user_id).await
}

async fn verify_group_member(
    conn: &mut sqlx::SqliteConnection,
    group_id: &str,
    user_id: &str,
) -> Result<(String, RoomKind, Vec<String>), ApiError> {
    let row = sqlx::query(
        "SELECT r.room_id, r.room_kind
         FROM mls_groups g
         JOIN rooms r ON r.room_id = g.room_id
         JOIN room_members rm ON rm.room_id = r.room_id
         WHERE g.group_id = ?1 AND rm.user_id = ?2",
    )
    .bind(group_id)
    .bind(user_id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| ApiError::forbidden("not a member of this group"))?;

    let room_id: String = row.get("room_id");
    let kind_str: String = row.get("room_kind");
    let room_kind = match kind_str.as_str() {
        "personal_workspace" => RoomKind::PersonalWorkspace,
        "dm" => RoomKind::Dm,
        "channel" => RoomKind::Channel,
        _ => RoomKind::Group,
    };
    let members: Vec<String> = sqlx::query_scalar("SELECT user_id FROM room_members WHERE room_id = ?1")
        .bind(&room_id)
        .fetch_all(&mut *conn)
        .await?;
    Ok((room_id, room_kind, members))
}

fn envelope_from_row(row: sqlx::sqlite::SqliteRow) -> Result<EnvelopeDto, ApiError> {
    Ok(EnvelopeDto {
        envelope_id: row.get("envelope_id"),
        group_id: row.get("group_id"),
        epoch: row.get::<i64, _>("epoch").max(0) as u64,
        seq_id: row.get::<i64, _>("seq_id").max(0) as u64,
        sender_endpoint_id: row.get("sender_endpoint_id"),
        msg_type: row.get("msg_type"),
        removed_user_ids: serde_json::from_str(row.get("removed_user_ids"))
            .map_err(|_| ApiError::internal("invalid removal roster"))?,
        ciphertext_b64: row.get("ciphertext_b64"),
        created_at_ms: row.get("created_at_ms"),
    })
}

async fn submit_commit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(group_id): Path<String>,
    Json(req): Json<SubmitCommitRequest>,
) -> Result<Json<SubmitEnvelopeResponse>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let (room_id, room_kind, mut members) = verify_group_member(&mut tx, &group_id, &auth.user_id).await?;
    let now = Utc::now().timestamp_millis();
    let grp_row = sqlx::query("SELECT current_epoch, next_seq_id FROM mls_groups WHERE group_id = ?1")
        .bind(&group_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("group not found"))?;

    let current_epoch: u64 = grp_row.get::<i64, _>("current_epoch").max(0) as u64;
    let seq_id: u64 = grp_row.get::<i64, _>("next_seq_id").max(1) as u64;

    if current_epoch != req.expected_epoch {
        let missing_rows = sqlx::query(
            "SELECT envelope_id, group_id, epoch, seq_id, sender_endpoint_id, msg_type, removed_user_ids, ciphertext_b64, created_at_ms
             FROM envelopes WHERE group_id = ?1 AND epoch > ?2 ORDER BY seq_id ASC",
        )
        .bind(&group_id)
        .bind(req.expected_epoch as i64)
        .fetch_all(&mut *tx)
        .await?;

        let missing_envelopes = missing_rows
            .into_iter()
            .map(envelope_from_row)
            .collect::<Result<Vec<_>, _>>()?;

        let body = serde_json::to_value(EpochConflictResponse {
            error: "epoch_mismatch".to_string(),
            current_epoch,
            missing_envelopes,
        })
        .unwrap_or_default();
        return Err(ApiError {
            status: StatusCode::CONFLICT,
            message: "epoch mismatch".into(),
            code: Some("epoch_mismatch"),
            retry_after_sec: None,
            body: Some(body),
        });
    }

    if !req.removed_user_ids.is_empty() {
        if req.sender_endpoint_id != format!("{}:{}", auth.user_id, auth.device_id) {
            return Err(ApiError::forbidden(
                "removal sender does not match the authenticated device",
            ));
        }
        if req.commit_bytes_b64.is_empty() || B64.decode(&req.commit_bytes_b64).is_err() {
            return Err(ApiError::bad_request("invalid MLS removal commit"));
        }
    }
    let pending: Vec<String> =
        sqlx::query_scalar("SELECT user_id FROM pending_mls_removals WHERE group_id = ?1 ORDER BY user_id")
            .bind(&group_id)
            .fetch_all(&mut *tx)
            .await?;
    if !pending.is_empty() {
        let mut removed = req.removed_user_ids.clone();
        removed.sort();
        if removed != pending || !req.added_user_ids.is_empty() || !req.welcomes.is_empty() {
            return Err(ApiError::conflict("MLS removal pending"));
        }
        sqlx::query("DELETE FROM pending_mls_removals WHERE group_id = ?1")
            .bind(&group_id)
            .execute(&mut *tx)
            .await?;
    } else if !req.removed_user_ids.is_empty() || !req.added_user_ids.is_empty() {
        let policy = sqlx::query(
            "SELECT created_by_user_id, COALESCE(is_system, 0) AS is_system FROM rooms WHERE room_id = ?1",
        )
        .bind(&room_id)
        .fetch_one(&mut *tx)
        .await?;
        let is_owner = policy.get::<String, _>("created_by_user_id") == auth.user_id;
        let system = policy.get::<i64, _>("is_system") != 0;
        if room_kind == RoomKind::Dm
            || (!req.removed_user_ids.is_empty()
                && (!is_owner
                    || system
                    || req.removed_user_ids.iter().any(|uid| {
                        uid == &auth.user_id || !members.contains(uid) || req.added_user_ids.contains(uid)
                    })))
        {
            return Err(ApiError::forbidden(
                "only the room owner can remove other members",
            ));
        }
        for uid in &req.added_user_ids {
            if uid.trim().is_empty() || uid.contains(':') {
                return Err(ApiError::bad_request("invalid member ID"));
            }
            if is_owner || system {
                continue;
            }
            let approved: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM channel_join_requests WHERE room_id = ?1
                 AND requester_user_id = ?2 AND status = 'auto_approved')",
            )
            .bind(&room_id)
            .bind(uid)
            .fetch_one(&mut *tx)
            .await?;
            if !approved {
                return Err(ApiError::forbidden(
                    "member addition requires owner or approved join",
                ));
            }
        }
    }
    let new_epoch = current_epoch + 1;
    let updated = sqlx::query(
        "UPDATE mls_groups SET current_epoch = ?1, next_seq_id = next_seq_id + 1
         WHERE group_id = ?2 AND current_epoch = ?3",
    )
    .bind(new_epoch as i64)
    .bind(&group_id)
    .bind(req.expected_epoch as i64)
    .execute(&mut *tx)
    .await?;

    if updated.rows_affected() != 1 {
        return Err(ApiError::conflict("concurrent epoch update"));
    }

    let envelope_id = new_prefixed_id("env");
    sqlx::query(
        "INSERT INTO envelopes(envelope_id, group_id, epoch, seq_id, sender_endpoint_id, msg_type, ciphertext_b64, created_at_ms, removed_user_ids)
         VALUES (?1, ?2, ?3, ?4, ?5, 'commit', ?6, ?7, ?8)",
    )
    .bind(&envelope_id)
    .bind(&group_id)
    .bind(new_epoch as i64)
    .bind(seq_id as i64)
    .bind(&req.sender_endpoint_id)
    .bind(&req.commit_bytes_b64)
    .bind(now)
    .bind(serde_json::to_string(&req.removed_user_ids)
        .map_err(|_| ApiError::internal("cannot encode removal roster"))?)
    .execute(&mut *tx)
    .await?;

    for uid in &req.added_user_ids {
        sqlx::query("INSERT OR IGNORE INTO room_members(room_id, user_id, added_at_ms) VALUES (?1, ?2, ?3)")
            .bind(&room_id)
            .bind(uid)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        if !members.contains(uid) {
            members.push(uid.clone());
        }
    }
    if pending.is_empty() {
        for uid in &req.removed_user_ids {
            members.retain(|member| member != uid);
            revoke_member_access(&mut tx, &room_id, &group_id, uid).await?;
        }
    }

    let kind_str = serde_json::to_string(&room_kind)
        .unwrap_or_default()
        .trim_matches('"')
        .to_string();
    let mut welcome_pushes = Vec::new();
    for target in &req.welcomes {
        let (recipient, device) = target
            .recipient_endpoint_id
            .split_once(':')
            .ok_or_else(|| ApiError::bad_request("invalid Welcome recipient"))?;
        let recipient_user_id = recipient.to_owned();
        if recipient.is_empty() || device.is_empty() || req.removed_user_ids.contains(&recipient_user_id) {
            return Err(ApiError::forbidden("invalid Welcome recipient"));
        }
        if !members.contains(&recipient_user_id) {
            let bot_claim: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM bot_claims WHERE group_id = ?1 AND owner_user_id = ?2
                 AND status = 'requested' AND bot_id || ':' || bot_device_id = ?3
                 AND (bot_id GLOB 'agt_?*' OR bot_id GLOB 'bot_?*') AND instr(bot_id, ':') = 0)",
            )
            .bind(&group_id)
            .bind(&auth.user_id)
            .bind(&target.recipient_endpoint_id)
            .fetch_one(&mut *tx)
            .await?;
            if !bot_claim {
                return Err(ApiError::forbidden("welcome target is not a member"));
            }
        }
        let welcome_id = new_prefixed_id("wlc");
        sqlx::query(
            "INSERT INTO pending_welcomes(
                welcome_id, group_id, room_id, room_kind, recipient_endpoint_id,
                recipient_user_id, sender_endpoint_id, welcome_bytes_b64, epoch, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(&welcome_id)
        .bind(&group_id)
        .bind(&room_id)
        .bind(&kind_str)
        .bind(&target.recipient_endpoint_id)
        .bind(&recipient_user_id)
        .bind(&req.sender_endpoint_id)
        .bind(&target.welcome_bytes_b64)
        .bind(new_epoch as i64)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        welcome_pushes.push((
            recipient_user_id,
            PendingWelcomeDto {
                welcome_id,
                group_id: group_id.clone(),
                room_id: room_id.clone(),
                room_kind,
                sender_endpoint_id: req.sender_endpoint_id.clone(),
                welcome_bytes_b64: target.welcome_bytes_b64.clone(),
                epoch: new_epoch,
                created_at_ms: now,
            },
        ));
    }

    tx.commit().await?;

    let envelope = EnvelopeDto {
        envelope_id,
        group_id: group_id.clone(),
        epoch: new_epoch,
        seq_id,
        sender_endpoint_id: req.sender_endpoint_id,
        msg_type: "commit".to_string(),
        removed_user_ids: req.removed_user_ids,
        ciphertext_b64: req.commit_bytes_b64,
        created_at_ms: now,
    };

    let mut push_targets = members.clone();
    for bid in active_bot_ids_for_group(&state.db, &group_id).await {
        if !push_targets.contains(&bid) {
            push_targets.push(bid);
        }
    }
    push_to_users(
        &state,
        &push_targets,
        WsServerFrame::Envelope {
            envelope: envelope.clone(),
        },
    )
    .await;
    for (uid, welcome) in welcome_pushes {
        push_to_users(&state, &[uid], WsServerFrame::Welcome { welcome }).await;
    }

    Ok(Json(SubmitEnvelopeResponse { envelope, new_epoch }))
}

async fn submit_message(
    State(state): State<AppState>,
    Extension(limiter): Extension<Arc<RateLimiter>>,
    Extension(push): Extension<Arc<apns::Service>>,
    headers: HeaderMap,
    Path(group_id): Path<String>,
    Json(req): Json<SubmitMessageRequest>,
) -> Result<Json<SubmitEnvelopeResponse>, ApiError> {
    let auth = authenticate_principal(&state, &headers).await?;
    if let Err(retry) = limiter.check("messages", &auth.user_id, 120, 60 * 1000) {
        return Err(ApiError::rate_limited(
            "You are sending messages too quickly. Please slow down.",
            retry,
        ));
    }
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let (room_id, room_kind, members) = verify_group_access(&mut tx, &group_id, &auth).await?;
    if room_kind == RoomKind::Dm && !req.is_silent {
        if let Some(peer_id) = members.iter().find(|uid| *uid != &auth.user_id) {
            let blocked_either: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM user_blocks
                 WHERE (blocker_user_id = ?1 AND blocked_user_id = ?2)
                    OR (blocker_user_id = ?2 AND blocked_user_id = ?1)
                 LIMIT 1",
            )
            .bind(&auth.user_id)
            .bind(peer_id)
            .fetch_optional(&mut *tx)
            .await?;
            if blocked_either.is_some() {
                return Err(ApiError::forbidden(
                    "Message blocked: you cannot send messages to this user.",
                ));
            }
        }
    }
    let now = Utc::now().timestamp_millis();

    ensure_no_pending_removals(&mut tx, &group_id).await?;
    let grp_row = sqlx::query(
        "SELECT current_epoch, next_seq_id FROM mls_groups WHERE group_id = ?1",
    )
    .bind(&group_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("group not found"))?;
    let current_epoch: u64 = grp_row.get::<i64, _>("current_epoch").max(0) as u64;
    let seq_id: u64 = grp_row.get::<i64, _>("next_seq_id").max(1) as u64;

    if req.epoch != current_epoch {
        return Err(ApiError::conflict(format!(
            "message epoch {} != current group epoch {}",
            req.epoch, current_epoch
        )));
    }

    sqlx::query("UPDATE mls_groups SET next_seq_id = next_seq_id + 1 WHERE group_id = ?1")
        .bind(&group_id)
        .execute(&mut *tx)
        .await?;

    let envelope_id = new_prefixed_id("env");
    sqlx::query(
        "INSERT INTO envelopes(envelope_id, group_id, epoch, seq_id, sender_endpoint_id, msg_type, ciphertext_b64, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, 'app', ?6, ?7)",
    )
    .bind(&envelope_id)
    .bind(&group_id)
    .bind(req.epoch as i64)
    .bind(seq_id as i64)
    .bind(&req.sender_endpoint_id)
    .bind(&req.ciphertext_b64)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    if !req.is_silent {
        if let Some(hint) = req.push {
            push.enqueue(room_id, room_kind, &auth, &envelope_id, now, hint);
        }
    }

    let envelope = EnvelopeDto {
        envelope_id,
        group_id: group_id.clone(),
        epoch: req.epoch,
        seq_id,
        sender_endpoint_id: req.sender_endpoint_id,
        msg_type: "app".to_string(),
        removed_user_ids: Vec::new(),
        ciphertext_b64: req.ciphertext_b64,
        created_at_ms: now,
    };

    let mut push_targets = members.clone();
    for bid in active_bot_ids_for_group(&state.db, &group_id).await {
        if !push_targets.contains(&bid) {
            push_targets.push(bid);
        }
    }
    push_to_users(
        &state,
        &push_targets,
        WsServerFrame::Envelope {
            envelope: envelope.clone(),
        },
    )
    .await;

    Ok(Json(SubmitEnvelopeResponse {
        envelope,
        new_epoch: current_epoch,
    }))
}

#[derive(Deserialize)]
struct AfterSeqQuery {
    after_seq: Option<u64>,
}

async fn get_envelopes(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(group_id): Path<String>,
    Query(query): Query<AfterSeqQuery>,
) -> Result<Json<Vec<EnvelopeDto>>, ApiError> {
    let auth = authenticate_principal(&state, &headers).await?;
    let mut tx = state.db.begin().await?;
    let _ = verify_group_access(&mut tx, &group_id, &auth).await?;
    let after_seq = query.after_seq.unwrap_or(0) as i64;

    let rows = sqlx::query(
        "SELECT envelope_id, group_id, epoch, seq_id, sender_endpoint_id, msg_type, removed_user_ids, ciphertext_b64, created_at_ms
         FROM envelopes WHERE group_id = ?1 AND seq_id > ?2 ORDER BY seq_id ASC LIMIT 500",
    )
    .bind(&group_id)
    .bind(after_seq)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(Json(rows.into_iter().map(envelope_from_row).collect::<Result<Vec<_>, _>>()?))
}

async fn get_welcomes(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<PendingWelcomeDto>>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let endpoint_id = format!("{}:{}", auth.user_id, auth.device_id);

    let rows = sqlx::query(
        "SELECT welcome_id, group_id, room_id, room_kind, sender_endpoint_id, welcome_bytes_b64, epoch, created_at_ms
         FROM pending_welcomes
         WHERE recipient_endpoint_id = ?1 AND acked_at_ms IS NULL
         ORDER BY created_at_ms ASC",
    )
    .bind(&endpoint_id)
    .fetch_all(&state.db)
    .await?;

    Ok(Json(
        rows.into_iter()
            .map(|r| {
                let kind_str: String = r.get("room_kind");
                let room_kind = match kind_str.as_str() {
                    "personal_workspace" => RoomKind::PersonalWorkspace,
                    "dm" => RoomKind::Dm,
                    "channel" => RoomKind::Channel,
                    _ => RoomKind::Group,
                };
                PendingWelcomeDto {
                    welcome_id: r.get("welcome_id"),
                    group_id: r.get("group_id"),
                    room_id: r.get("room_id"),
                    room_kind,
                    sender_endpoint_id: r.get("sender_endpoint_id"),
                    welcome_bytes_b64: r.get("welcome_bytes_b64"),
                    epoch: r.get::<i64, _>("epoch").max(0) as u64,
                    created_at_ms: r.get("created_at_ms"),
                }
            })
            .collect(),
    ))
}

async fn ack_welcome(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(welcome_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let now = Utc::now().timestamp_millis();
    let endpoint_id = format!("{}:{}", auth.user_id, auth.device_id);
    sqlx::query(
        "UPDATE pending_welcomes SET acked_at_ms = ?1
         WHERE welcome_id = ?2 AND recipient_endpoint_id = ?3",
    )
    .bind(now)
    .bind(&welcome_id)
    .bind(&endpoint_id)
    .execute(&state.db)
    .await?;
    Ok(Json(serde_json::json!({ "acked": true })))
}

// ============================================================================
// Opaque Encrypted Blobs
// ============================================================================

static BLOB_DATA_DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// The server executable uses the same persistent root for SQLite and raw blobs.
pub fn set_blob_data_dir(path: &str) {
    let _ = BLOB_DATA_DIR.set(path.into());
}

pub(crate) fn blob_disk_dir() -> Option<std::path::PathBuf> {
    let base = std::env::var("ENVRA_DATA_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| BLOB_DATA_DIR.get().cloned())
        .unwrap_or_else(|| std::env::temp_dir().join("envra-server-blobs"));
    let dir = base.join("blobs");
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

pub(crate) fn remove_disk_blob(blob_id: &str) {
    if let Some(dir) = blob_disk_dir() {
        let _ = std::fs::remove_file(dir.join(format!("{}.enc", blob_id)));
    }
}

// ============================================================================
// WebSocket Real-Time Gateway
// ============================================================================

#[derive(Deserialize)]
struct WsQuery {
    token: String,
}

async fn ws_accountr(
    State(state): State<AppState>,
    Query(query): Query<WsQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let session = authenticate_principal_token(&state, &query.token).await?;
    Ok(ws.on_upgrade(move |socket| handle_ws(socket, state, session)))
}

async fn handle_ws(socket: WebSocket, state: AppState, session: AuthSession) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (queue, mut rx) = mpsc::channel::<WsServerFrame>(64);
    let (disconnect, mut cancelled) = tokio::sync::watch::channel(false);
    let tx = WsPeer { queue, disconnect };

    {
        let mut hub = state.ws_hub.write().await;
        hub.entry(session.user_id.clone())
            .or_default()
            .push(tx.clone());
    }

    tx.send(WsServerFrame::Ready {
        user_id: session.user_id.clone(),
        device_id: session.device_id.clone(),
    });

    let my_device_id = session.device_id.clone();
    let send_task = async move {
        while let Some(frame) = rx.recv().await {
            let mut close_after_send = false;
            if let WsServerFrame::SessionRevoked { ref device_id, .. } = frame {
                if let Some(target_dev) = device_id {
                    if target_dev != &my_device_id {
                        continue;
                    }
                }
                close_after_send = true;
            }
            if let Ok(json) = serde_json::to_string(&frame) {
                if ws_tx.send(Message::Text(json.into())).await.is_err() {
                    break;
                }
            }
            if close_after_send {
                let _ = ws_tx.send(Message::Close(None)).await;
                break;
            }
        }
    };

    let receive_task = async {
        while let Some(Ok(msg)) = ws_rx.next().await {
            if let Message::Text(text) = msg {
                if text == "ping" {
                    tx.send(WsServerFrame::Pong {
                        ts: Utc::now().timestamp_millis(),
                    });
                } else if let Ok(WsClientFrame::Ping { ts }) = serde_json::from_str::<WsClientFrame>(&text) {
                    tx.send(WsServerFrame::Pong { ts });
                }
            }
        }
    };
    tokio::select! {
        _ = send_task => {},
        _ = receive_task => {},
        _ = cancelled.changed() => {},
    }
    let mut hub = state.ws_hub.write().await;
    if let Some(peers) = hub.get_mut(&session.user_id) {
        peers.retain(|peer| !peer.queue.same_channel(&tx.queue));
        if peers.is_empty() {
            hub.remove(&session.user_id);
        }
    }
}

// MARK: - Personal Agent Reverse-Pairing Sessions

fn normalize_pairing_code(raw: &str) -> Option<String> {
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if clean.len() != 8 {
        return None;
    }
    Some(format!("{}-{}", &clean[0..4], &clean[4..8]))
}

fn generate_pairing_code() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut bytes = [0u8; 8];
    use argon2::password_hash::rand_core::RngCore;
    OsRng.fill_bytes(&mut bytes);
    let chars: String = bytes
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect();
    format!("{}-{}", &chars[0..4], &chars[4..8])
}

#[derive(Deserialize)]
struct PollPairingQuery {
    secret: Option<String>,
}

async fn create_agent_pairing_session(
    State(state): State<AppState>,
    Extension(limiter): Extension<Arc<RateLimiter>>,
    headers: HeaderMap,
    Json(req): Json<CreateAgentPairingSessionRequest>,
) -> Result<Json<CreateAgentPairingSessionResponse>, ApiError> {
    let ip = client_ip_from_headers(&headers);
    if let Err(retry) = limiter.check("agent_pairing", &ip, 20, 10 * 60 * 1000) {
        return Err(ApiError::rate_limited(
            "Too many agent pairing requests. Please try again shortly.",
            retry,
        ));
    }
    let now = Utc::now().timestamp_millis();
    let _ = sqlx::query("DELETE FROM agent_pairing_sessions WHERE expires_at_ms < ?1")
        .bind(now - 60_000)
        .execute(&state.db)
        .await;

    let runtime = match req.runtime.trim().to_ascii_lowercase().as_str() {
        "hermes" => "hermes".to_string(),
        "openclaw" => "openclaw".to_string(),
        _ => "custom".to_string(),
    };
    let mut agent_name = req.agent_name.trim().to_string();
    if agent_name.is_empty() {
        agent_name = match runtime.as_str() {
            "hermes" => "Hermes Agent".to_string(),
            "openclaw" => "OpenClaw".to_string(),
            _ => "Personal Agent".to_string(),
        };
    }
    if agent_name.chars().count() > 64 {
        agent_name = agent_name.chars().take(64).collect();
    }
    let host_name = req
        .host_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(64).collect::<String>());

    let poll_secret = new_prefixed_id("psec");
    let expires_at_ms = now + 10 * 60 * 1000;

    let mut pairing_code = generate_pairing_code();
    for _ in 0..8 {
        let res = sqlx::query(
            "INSERT INTO agent_pairing_sessions \
             (pairing_code, poll_secret, agent_name, runtime, host_name, status, created_at_ms, expires_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7)",
        )
        .bind(&pairing_code)
        .bind(&poll_secret)
        .bind(&agent_name)
        .bind(&runtime)
        .bind(&host_name)
        .bind(now)
        .bind(expires_at_ms)
        .execute(&state.db)
        .await;
        match res {
            Ok(_) => {
                return Ok(Json(CreateAgentPairingSessionResponse {
                    pairing_code,
                    poll_secret,
                    expires_at_ms,
                }));
            }
            Err(_) => {
                pairing_code = generate_pairing_code();
            }
        }
    }
    Err(ApiError::internal("failed to allocate pairing code"))
}

async fn poll_agent_pairing_session(
    State(state): State<AppState>,
    Path(raw_code): Path<String>,
    Query(q): Query<PollPairingQuery>,
) -> Result<Json<PollAgentPairingResponse>, ApiError> {
    let code = normalize_pairing_code(&raw_code)
        .ok_or_else(|| ApiError::bad_request("invalid pairing code"))?;
    let secret = q
        .secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::unauthorized("missing pairing poll secret"))?;

    let row = sqlx::query(
        "SELECT pairing_code, poll_secret, agent_name, runtime, status, \
                owner_user_id, agent_id, room_id, agent_token, daemon_socket_path, expires_at_ms \
         FROM agent_pairing_sessions WHERE pairing_code = ?1",
    )
    .bind(&code)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("pairing session not found"))?;

    let stored_secret: String = row.get("poll_secret");
    if stored_secret != secret {
        return Err(ApiError::unauthorized("invalid pairing poll secret"));
    }

    let now = Utc::now().timestamp_millis();
    let expires_at_ms: i64 = row.get("expires_at_ms");
    let mut status: String = row.get("status");
    if status == "pending" && now > expires_at_ms {
        status = "expired".to_string();
    }

    let resp = PollAgentPairingResponse {
        status: status.clone(),
        pairing_code: row.get("pairing_code"),
        agent_name: row.get("agent_name"),
        runtime: row.get("runtime"),
        owner_user_id: row.get("owner_user_id"),
        agent_id: row.get("agent_id"),
        room_id: row.get("room_id"),
        agent_token: row.get("agent_token"),
        daemon_socket_path: row.get("daemon_socket_path"),
        expires_at_ms,
    };

    if status == "approved" {
        let _ = sqlx::query("DELETE FROM agent_pairing_sessions WHERE pairing_code = ?1")
            .bind(&code)
            .execute(&state.db)
            .await;
    }

    Ok(Json(resp))
}

async fn preview_agent_pairing_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(raw_code): Path<String>,
) -> Result<Json<AgentPairingPreviewDto>, ApiError> {
    let _auth = authenticate(&state, &headers).await?;
    let code = normalize_pairing_code(&raw_code)
        .ok_or_else(|| ApiError::bad_request("Invalid pairing code format (expected XXXX-XXXX)"))?;

    let row = sqlx::query(
        "SELECT pairing_code, agent_name, runtime, host_name, status, expires_at_ms \
         FROM agent_pairing_sessions WHERE pairing_code = ?1",
    )
    .bind(&code)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("Pairing code not found or already used"))?;

    let now = Utc::now().timestamp_millis();
    let expires_at_ms: i64 = row.get("expires_at_ms");
    let status: String = row.get("status");
    if status == "approved" {
        return Err(ApiError::conflict("This pairing code has already been used"));
    }
    if now > expires_at_ms {
        return Err(ApiError::bad_request(
            "This pairing code has expired — run the command again on your agent device",
        ));
    }

    Ok(Json(AgentPairingPreviewDto {
        pairing_code: row.get("pairing_code"),
        agent_name: row.get("agent_name"),
        runtime: row.get("runtime"),
        host_name: row.get("host_name"),
        status,
        expires_at_ms,
    }))
}

async fn approve_agent_pairing_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(raw_code): Path<String>,
    Json(req): Json<ApproveAgentPairingRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let code = normalize_pairing_code(&raw_code)
        .ok_or_else(|| ApiError::bad_request("Invalid pairing code format (expected XXXX-XXXX)"))?;

    if req.agent_id.trim().is_empty()
        || req.room_id.trim().is_empty()
        || req.agent_token.trim().is_empty()
    {
        return Err(ApiError::bad_request(
            "agent_id, room_id, and agent_token are required",
        ));
    }

    let row = sqlx::query(
        "SELECT status, expires_at_ms FROM agent_pairing_sessions WHERE pairing_code = ?1",
    )
    .bind(&code)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("Pairing code not found or expired"))?;

    let now = Utc::now().timestamp_millis();
    let status: String = row.get("status");
    let expires_at_ms: i64 = row.get("expires_at_ms");
    if status != "pending" {
        return Err(ApiError::conflict("This pairing code has already been used"));
    }
    if now > expires_at_ms {
        return Err(ApiError::bad_request("This pairing code has expired"));
    }

    let updated = sqlx::query(
        "UPDATE agent_pairing_sessions \
         SET status = 'approved', owner_user_id = ?1, agent_id = ?2, room_id = ?3, \
             agent_token = ?4, daemon_socket_path = ?5, approved_at_ms = ?6 \
         WHERE pairing_code = ?7 AND status = 'pending'",
    )
    .bind(&auth.user_id)
    .bind(req.agent_id.trim())
    .bind(req.room_id.trim())
    .bind(req.agent_token.trim())
    .bind(req.daemon_socket_path.as_deref().map(str::trim))
    .bind(now)
    .bind(&code)
    .execute(&state.db)
    .await?;

    if updated.rows_affected() == 0 {
        return Err(ApiError::conflict("This pairing code has already been used"));
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "pairing_code": code,
        "status": "approved"
    })))
}

// ============================================================================
// Standalone Zero-Knowledge Group Bot Claim Sessions
// ============================================================================

async fn create_bot_claim(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateBotClaimRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let claim_code = req.claim_code.trim().to_string();
    if claim_code.len() < 6 || claim_code.len() > 32 {
        return Err(ApiError::bad_request("invalid claim_code length"));
    }
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let (verified_room_id, room_kind, _) =
        verify_group_member(&mut tx, req.group_id.trim(), &auth.user_id).await?;
    if verified_room_id != req.room_id.trim() || room_kind == RoomKind::Dm {
        return Err(ApiError::bad_request("invalid room or group for bot claim"));
    }
    let now = Utc::now().timestamp_millis();
    ensure_no_pending_removals(&mut tx, req.group_id.trim()).await?;
    let bot_id = req.bot_id.trim();
    if !(bot_id.starts_with("agt_") || bot_id.starts_with("bot_"))
        || bot_id.contains(':')
        || bot_id.len() <= 4
    {
        return Err(ApiError::bad_request("invalid bot ID"));
    }
    let conflict: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM bot_claims WHERE claim_code = ?1
                       OR (group_id = ?2 AND bot_id = ?3 AND owner_user_id != ?4))
             OR EXISTS(SELECT 1 FROM bot_relay_tokens WHERE group_id = ?2 AND bot_id = ?3
                       AND owner_user_id != ?4 AND revoked_at_ms IS NULL)",
    )
    .bind(&claim_code)
    .bind(req.group_id.trim())
    .bind(bot_id)
    .bind(&auth.user_id)
    .fetch_one(&mut *tx)
    .await?;
    if conflict {
        return Err(ApiError::conflict("bot already claimed"));
    }
    // Claim IDs never expire by time: strictly single-use and revoked immediately if the Bot is deleted.
    let expires_at_ms: i64 = 0;

    sqlx::query(
        "INSERT INTO bot_claims
         (claim_code, bot_id, room_id, group_id, room_name, bot_name, bot_account, owner_user_id, status, created_at_ms, expires_at_ms, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9, ?10, ?9)",
    )
    .bind(&claim_code)
    .bind(req.bot_id.trim())
    .bind(req.room_id.trim())
    .bind(req.group_id.trim())
    .bind(req.room_name.trim())
    .bind(req.bot_name.trim())
    .bind(req.bot_account.trim())
    .bind(&auth.user_id)
    .bind(now)
    .bind(expires_at_ms)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(Json(serde_json::json!({
        "ok": true,
        "claim_code": claim_code,
        "expires_at_ms": expires_at_ms
    })))
}

async fn get_bot_claim_info(
    State(state): State<AppState>,
    Extension(limiter): Extension<Arc<RateLimiter>>,
    headers: HeaderMap,
    Path(code): Path<String>,
) -> Result<Json<BotClaimInfoResponse>, ApiError> {
    let ip = client_ip_from_headers(&headers);
    if let Err(retry) = limiter.check("bot_claim", &ip, 30, 10 * 60 * 1000) {
        return Err(ApiError::rate_limited("Too many bot claim requests.", retry));
    }
    let claim_code = code.trim().to_string();
    let row = sqlx::query(
        "SELECT claim_code, bot_id, room_id, group_id, room_name, bot_name, bot_account, status, expires_at_ms
         FROM bot_claims WHERE claim_code = ?1",
    )
    .bind(&claim_code)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("Claim ID not found"))?;

    let expires_at_ms: i64 = row.get("expires_at_ms");
    let status: String = row.get("status");
    if status == "consumed" {
        return Err(ApiError::conflict("Claim ID has already been used"));
    }
    Ok(Json(BotClaimInfoResponse {
        claim_code: row.get("claim_code"),
        bot_id: row.get("bot_id"),
        room_id: row.get("room_id"),
        group_id: row.get("group_id"),
        room_name: row.get("room_name"),
        bot_name: row.get("bot_name"),
        bot_account: row.get("bot_account"),
        status,
        expires_at_ms,
    }))
}

async fn request_bot_claim(
    State(state): State<AppState>,
    Extension(limiter): Extension<Arc<RateLimiter>>,
    headers: HeaderMap,
    Path(code): Path<String>,
    Json(req): Json<RequestBotClaimRequest>,
) -> Result<Json<RequestBotClaimResponse>, ApiError> {
    let ip = client_ip_from_headers(&headers);
    if let Err(retry) = limiter.check("bot_claim", &ip, 30, 10 * 60 * 1000) {
        return Err(ApiError::rate_limited("Too many bot claim requests.", retry));
    }
    if req.bot_device_id.trim().is_empty() || req.key_package_b64.trim().is_empty() {
        return Err(ApiError::bad_request("bot_device_id and key_package_b64 are required"));
    }
    let claim_code = code.trim().to_string();
    let row = sqlx::query(
        "SELECT claim_code, bot_id, room_id, group_id, room_name, bot_name, bot_account, owner_user_id, status, expires_at_ms
         FROM bot_claims WHERE claim_code = ?1",
    )
    .bind(&claim_code)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("Claim ID not found"))?;

    let now = Utc::now().timestamp_millis();
    let expires_at_ms: i64 = row.get("expires_at_ms");
    let status: String = row.get("status");
    if status != "pending" && status != "requested" {
        return Err(ApiError::conflict("Claim ID has already been claimed"));
    }

    let bot_id: String = row.get("bot_id");
    let room_id: String = row.get("room_id");
    let group_id: String = row.get("group_id");
    let room_name: String = row.get("room_name");
    let bot_name: String = row.get("bot_name");
    let bot_account: String = row.get("bot_account");
    let owner_user_id: String = row.get("owner_user_id");
    let poll_secret = new_prefixed_id("bsec");

    sqlx::query(
        "UPDATE bot_claims
         SET status = 'requested', poll_secret = ?1, bot_device_id = ?2, key_package_b64 = ?3,
             mls_sig_pk_b64 = ?4, runtime = ?5, host_name = ?6, updated_at_ms = ?7
         WHERE claim_code = ?8 AND status IN ('pending', 'requested')",
    )
    .bind(&poll_secret)
    .bind(req.bot_device_id.trim())
    .bind(req.key_package_b64.trim())
    .bind(req.mls_sig_pk_b64.trim())
    .bind(req.runtime.as_deref().map(str::trim))
    .bind(req.host_name.as_deref().map(str::trim))
    .bind(now)
    .bind(&claim_code)
    .execute(&state.db)
    .await?;

    // Immediately notify the Owner's online device (iPhone / Mac / Windows) to execute E2EE MLS add_members
    push_to_users(
        &state,
        &[owner_user_id],
        WsServerFrame::BotClaimRequested {
            claim_code: claim_code.clone(),
            bot_id: bot_id.clone(),
            room_id: room_id.clone(),
            group_id: group_id.clone(),
            bot_device_id: req.bot_device_id.trim().to_string(),
            key_package_b64: req.key_package_b64.trim().to_string(),
            runtime: req.runtime,
            host_name: req.host_name,
        },
    )
    .await;

    Ok(Json(RequestBotClaimResponse {
        status: "requested".to_string(),
        claim_code,
        poll_secret,
        bot_id,
        room_id,
        group_id,
        room_name,
        bot_name,
        bot_account,
        expires_at_ms,
    }))
}

async fn list_pending_bot_claims(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<PendingBotClaimDto>>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT claim_code, bot_id, room_id, group_id, room_name, bot_name, bot_account,
                bot_device_id, key_package_b64, mls_sig_pk_b64, runtime, host_name, expires_at_ms
         FROM bot_claims
         WHERE owner_user_id = ?1 AND status = 'requested'
         ORDER BY updated_at_ms ASC",
    )
    .bind(&auth.user_id)
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let Some(bot_device_id): Option<String> = r.get("bot_device_id") else { continue };
        let Some(key_package_b64): Option<String> = r.get("key_package_b64") else { continue };
        out.push(PendingBotClaimDto {
            claim_code: r.get("claim_code"),
            bot_id: r.get("bot_id"),
            room_id: r.get("room_id"),
            group_id: r.get("group_id"),
            room_name: r.get("room_name"),
            bot_name: r.get("bot_name"),
            bot_account: r.get("bot_account"),
            bot_device_id,
            key_package_b64,
            mls_sig_pk_b64: r.get::<Option<String>, _>("mls_sig_pk_b64").unwrap_or_default(),
            runtime: r.get("runtime"),
            host_name: r.get("host_name"),
            expires_at_ms: r.get("expires_at_ms"),
        });
    }
    Ok(Json(out))
}

async fn complete_bot_claim(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(code): Path<String>,
    Json(req): Json<CompleteBotClaimRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let claim_code = code.trim().to_string();
    if req.welcome_bytes_b64.trim().is_empty() {
        return Err(ApiError::bad_request("welcome_bytes_b64 is required"));
    }
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let row = sqlx::query(
        "SELECT bot_id, room_id, group_id, owner_user_id, bot_device_id, status, expires_at_ms
         FROM bot_claims WHERE claim_code = ?1",
    )
    .bind(&claim_code)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("Claim ID not found"))?;

    let owner_user_id: String = row.get("owner_user_id");
    if owner_user_id != auth.user_id {
        return Err(ApiError::forbidden("only the bot owner can complete this claim"));
    }
    let status: String = row.get("status");
    if status != "requested" {
        return Err(ApiError::conflict("claim is not awaiting completion"));
    }
    let bot_id: String = row.get("bot_id");
    let room_id: String = row.get("room_id");
    let group_id: String = row.get("group_id");
    verify_group_member(&mut tx, &group_id, &auth.user_id).await?;
    ensure_no_pending_removals(&mut tx, &group_id).await?;
    let bot_device_id: String = row
        .get::<Option<String>, _>("bot_device_id")
        .unwrap_or_else(|| new_prefixed_id("bdev"));

    let now = Utc::now().timestamp_millis();
    let raw_bot_token = format!("btok_{}", uuid::Uuid::new_v4().simple());
    let hashed_bot_token = hash_session_token(&raw_bot_token);
    let roster_json = serde_json::to_string(&req.roster).unwrap_or_else(|_| "[]".to_string());

    sqlx::query(
        "INSERT INTO bot_relay_tokens(token, bot_id, bot_device_id, owner_user_id, room_id, group_id, created_at_ms, revoked_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
    )
    .bind(&hashed_bot_token)
    .bind(&bot_id)
    .bind(&bot_device_id)
    .bind(&auth.user_id)
    .bind(&room_id)
    .bind(&group_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "UPDATE bot_claims
         SET status = 'approved', owner_display_name = ?1, welcome_bytes_b64 = ?2,
             bot_relay_token = ?3, roster_json = ?4, updated_at_ms = ?5
         WHERE claim_code = ?6 AND status = 'requested'",
    )
    .bind(req.owner_display_name.trim())
    .bind(req.welcome_bytes_b64.trim())
    .bind(&raw_bot_token)
    .bind(&roster_json)
    .bind(now)
    .bind(&claim_code)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(Json(serde_json::json!({
        "ok": true,
        "claim_code": claim_code,
        "bot_id": bot_id,
        "status": "approved"
    })))
}

async fn poll_bot_claim(
    State(state): State<AppState>,
    Path(code): Path<String>,
    Query(query): Query<PollPairingQuery>,
) -> Result<Json<PollBotClaimResponse>, ApiError> {
    let claim_code = code.trim().to_string();
    let secret = query.secret.unwrap_or_default();
    if secret.trim().is_empty() {
        return Err(ApiError::unauthorized("missing poll secret"));
    }
    let row = sqlx::query(
        "SELECT claim_code, bot_id, room_id, group_id, room_name, bot_name, bot_account,
                owner_user_id, owner_display_name, status, poll_secret, welcome_bytes_b64,
                bot_relay_token, roster_json, expires_at_ms
         FROM bot_claims WHERE claim_code = ?1",
    )
    .bind(&claim_code)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("Claim ID not found"))?;

    let expected_secret: String = row.get::<Option<String>, _>("poll_secret").unwrap_or_default();
    if expected_secret.is_empty() || expected_secret != secret.trim() {
        return Err(ApiError::unauthorized("invalid poll secret"));
    }
    let now = Utc::now().timestamp_millis();
    let expires_at_ms: i64 = row.get("expires_at_ms");
    let status: String = row.get("status");

    let mut bot_relay_token: Option<String> = None;
    let mut welcome_bytes_b64: Option<String> = None;
    let mut roster: Vec<serde_json::Value> = Vec::new();
    let owner_user_id: Option<String> = if status == "approved" {
        Some(row.get("owner_user_id"))
    } else {
        None
    };
    let owner_display_name: Option<String> = if status == "approved" {
        row.get("owner_display_name")
    } else {
        None
    };

    if status == "approved" {
        bot_relay_token = row.get("bot_relay_token");
        welcome_bytes_b64 = row.get("welcome_bytes_b64");
        if let Some(rj) = row.get::<Option<String>, _>("roster_json") {
            roster = serde_json::from_str(&rj).unwrap_or_default();
        }
        // Strictly one-time delivery: wipe temporary secrets immediately upon pickup
        let _ = sqlx::query(
            "UPDATE bot_claims
             SET status = 'consumed', bot_relay_token = NULL, welcome_bytes_b64 = NULL, updated_at_ms = ?1
             WHERE claim_code = ?2",
        )
        .bind(now)
        .bind(&claim_code)
        .execute(&state.db)
        .await;
    }

    Ok(Json(PollBotClaimResponse {
        status,
        claim_code: row.get("claim_code"),
        bot_id: row.get("bot_id"),
        room_id: row.get("room_id"),
        group_id: row.get("group_id"),
        room_name: row.get("room_name"),
        bot_name: row.get("bot_name"),
        bot_account: row.get("bot_account"),
        owner_user_id,
        owner_display_name,
        bot_relay_token,
        welcome_bytes_b64,
        roster,
        expires_at_ms,
    }))
}

async fn revoke_bot_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(bot_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let now = Utc::now().timestamp_millis();
    sqlx::query(
        "UPDATE bot_relay_tokens SET revoked_at_ms = ?1
         WHERE bot_id = ?2 AND owner_user_id = ?3 AND revoked_at_ms IS NULL",
    )
    .bind(now)
    .bind(bot_id.trim())
    .bind(&auth.user_id)
    .execute(&state.db)
    .await?;

    let _ = sqlx::query(
        "DELETE FROM bot_claims WHERE bot_id = ?1 AND owner_user_id = ?2",
    )
    .bind(bot_id.trim())
    .bind(&auth.user_id)
    .execute(&state.db)
    .await;

    push_to_users(
        &state,
        &[bot_id.trim().to_string()],
        WsServerFrame::SessionRevoked {
            device_id: None,
            reason: "bot_removed".to_string(),
        },
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

// ============================================================================
// CLI Device Authorization (Local Desktop One-Click & Mobile QR Login)
// ============================================================================

async fn start_cli_auth(
    State(state): State<AppState>,
    Extension(limiter): Extension<Arc<RateLimiter>>,
    headers: HeaderMap,
    Json(req): Json<envra_proto::StartCliAuthRequest>,
) -> Result<Json<envra_proto::StartCliAuthResponse>, ApiError> {
    let ip = client_ip_from_headers(&headers);
    if let Err(retry) = limiter.check("cliauth", &ip, 25, 10 * 60 * 1000) {
        return Err(ApiError::rate_limited(
            "Too many CLI login requests. Please retry shortly.",
            retry,
        ));
    }
    let device_id = req.device_id.trim().to_string();
    let sig_pk = req.device_mls_sig_pk_b64.trim().to_string();
    if device_id.is_empty() || sig_pk.is_empty() {
        return Err(ApiError::bad_request(
            "device_id and device_mls_sig_pk_b64 are required",
        ));
    }
    let device_name: String = req.device_name.trim().chars().take(80).collect();
    let device_name = if device_name.is_empty() {
        "Envra CLI".to_string()
    } else {
        device_name
    };
    let platform: String = req.platform.trim().chars().take(32).collect();
    let platform = if platform.is_empty() {
        "cli".to_string()
    } else {
        platform
    };

    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let raw_uuid = uuid::Uuid::new_v4();
    let bytes = raw_uuid.as_bytes();
    let mut raw_code = String::with_capacity(8);
    for b in bytes.iter().take(8) {
        raw_code.push(ALPHABET[(*b as usize) % ALPHABET.len()] as char);
    }
    let code = format!("{}-{}", &raw_code[..4], &raw_code[4..]);
    let poll_secret = format!(
        "cs_{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let poll_secret_hash = hash_session_token(&poll_secret);
    let cert_json =
        serde_json::to_string(&req.device_cert).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let now = Utc::now().timestamp_millis();
    let expires_at_ms = now + 5 * 60 * 1000;

    sqlx::query(
        "INSERT INTO cli_auth_sessions(
            code, poll_secret_hash, device_id, device_name, platform,
            device_mls_sig_pk_b64, device_cert_json, account_identity_pk_b64,
            status, created_at_ms, expires_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9, ?10)",
    )
    .bind(&code)
    .bind(&poll_secret_hash)
    .bind(&device_id)
    .bind(&device_name)
    .bind(&platform)
    .bind(&sig_pk)
    .bind(&cert_json)
    .bind(req.account_identity_pk_b64.as_deref())
    .bind(now)
    .bind(expires_at_ms)
    .execute(&state.db)
    .await?;

    Ok(Json(envra_proto::StartCliAuthResponse {
        code,
        poll_secret,
        expires_at_ms,
    }))
}

#[derive(Deserialize)]
struct CliAuthPollQuery {
    secret: String,
}

async fn poll_cli_auth(
    State(state): State<AppState>,
    Path(code): Path<String>,
    Query(q): Query<CliAuthPollQuery>,
) -> Result<Json<envra_proto::PollCliAuthResponse>, ApiError> {
    let code = code.trim().to_uppercase();
    let secret = q.secret.trim();
    if secret.is_empty() {
        return Err(ApiError::unauthorized("missing poll secret"));
    }
    let row = sqlx::query("SELECT * FROM cli_auth_sessions WHERE code = ?1")
        .bind(&code)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("CLI login code not found"))?;
    let expected_hash: String = row.get("poll_secret_hash");
    if hash_session_token(secret) != expected_hash {
        return Err(ApiError::unauthorized("invalid poll secret"));
    }
    let expires_at_ms: i64 = row.get("expires_at_ms");
    if expires_at_ms < Utc::now().timestamp_millis() {
        return Err(ApiError::gone("CLI login code expired"));
    }
    let status: String = row.get("status");
    let mut auth_payload: Option<AuthResponse> = None;
    if status == "approved" {
        if let Some(raw_json) = row.get::<Option<String>, _>("auth_response_json") {
            auth_payload = serde_json::from_str(&raw_json).ok();
        }
        let _ = sqlx::query(
            "UPDATE cli_auth_sessions SET status = 'consumed', auth_response_json = NULL WHERE code = ?1",
        )
        .bind(&code)
        .execute(&state.db)
        .await;
    }
    Ok(Json(envra_proto::PollCliAuthResponse {
        status,
        code: row.get("code"),
        auth: auth_payload,
        expires_at_ms,
    }))
}

async fn preview_cli_auth(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(code): Path<String>,
) -> Result<Json<envra_proto::PreviewCliAuthResponse>, ApiError> {
    let _auth = authenticate(&state, &headers).await?;
    let code = code.trim().to_uppercase();
    let row = sqlx::query("SELECT * FROM cli_auth_sessions WHERE code = ?1")
        .bind(&code)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("CLI login code not found"))?;
    let expires_at_ms: i64 = row.get("expires_at_ms");
    if expires_at_ms < Utc::now().timestamp_millis() {
        return Err(ApiError::gone("CLI login code expired"));
    }
    Ok(Json(envra_proto::PreviewCliAuthResponse {
        code: row.get("code"),
        device_id: row.get("device_id"),
        device_name: row.get("device_name"),
        platform: row.get("platform"),
        status: row.get("status"),
        expires_at_ms,
    }))
}

async fn approve_cli_auth(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(code): Path<String>,
) -> Result<Json<envra_proto::PreviewCliAuthResponse>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let code = code.trim().to_uppercase();
    let row = sqlx::query("SELECT * FROM cli_auth_sessions WHERE code = ?1")
        .bind(&code)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("CLI login code not found"))?;
    let now = Utc::now().timestamp_millis();
    let expires_at_ms: i64 = row.get("expires_at_ms");
    if expires_at_ms < now {
        return Err(ApiError::gone("CLI login code expired"));
    }
    let status: String = row.get("status");
    if status != "pending" {
        return Err(ApiError::conflict("CLI login code has already been used"));
    }

    let user_row = sqlx::query(
        "SELECT user_id, account, display_name, account_identity_pk_b64, is_disabled, must_change_password, COALESCE(avatar_updated_at_ms, 0) AS avatar_updated_at_ms
         FROM users WHERE user_id = ?1",
    )
    .bind(&auth.user_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::forbidden("account unavailable"))?;
    if user_row.get::<i64, _>("is_disabled") != 0 {
        return Err(ApiError::forbidden("account disabled"));
    }

    let device_id: String = row.get("device_id");
    let device_name: String = row.get("device_name");
    let platform: String = row.get("platform");
    let sig_pk: String = row.get("device_mls_sig_pk_b64");
    let cert_json_raw: String = row.get("device_cert_json");
    let mut cert: envra_proto::DeviceCert = serde_json::from_str(&cert_json_raw)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    cert.user_id = auth.user_id.clone();
    let cert_json = serde_json::to_string(&cert).map_err(|e| ApiError::bad_request(e.to_string()))?;

    let token = format!("tok_{}", uuid::Uuid::new_v4().simple());
    let stored_token = hash_session_token(&token);
    let auth_resp = AuthResponse {
        user_id: user_row.get("user_id"),
        account: user_row.get("account"),
        display_name: user_row.get("display_name"),
        device_id: device_id.clone(),
        token,
        account_identity_pk_b64: user_row.get("account_identity_pk_b64"),
        must_change_password: user_row.get::<i64, _>("must_change_password") != 0,
        avatar_updated_at_ms: user_row.get("avatar_updated_at_ms"),
    };
    let auth_resp_json =
        serde_json::to_string(&auth_resp).map_err(|e| ApiError::internal(e.to_string()))?;

    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO devices(device_id, user_id, device_name, platform, device_mls_sig_pk_b64, device_cert_json, last_seen_at_ms, revoked_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)
         ON CONFLICT(device_id) DO UPDATE SET
           device_name = excluded.device_name,
           device_mls_sig_pk_b64 = excluded.device_mls_sig_pk_b64,
           device_cert_json = excluded.device_cert_json,
           last_seen_at_ms = excluded.last_seen_at_ms,
           revoked_at_ms = NULL",
    )
    .bind(&device_id)
    .bind(&auth.user_id)
    .bind(&device_name)
    .bind(&platform)
    .bind(&sig_pk)
    .bind(&cert_json)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO sessions(token, user_id, device_id, created_at_ms) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(&stored_token)
    .bind(&auth.user_id)
    .bind(&device_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "UPDATE cli_auth_sessions SET status = 'approved', auth_response_json = ?1 WHERE code = ?2",
    )
    .bind(&auth_resp_json)
    .bind(&code)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(Json(envra_proto::PreviewCliAuthResponse {
        code: row.get("code"),
        device_id,
        device_name,
        platform,
        status: "approved".to_string(),
        expires_at_ms,
    }))
}
