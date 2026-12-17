//! Self-hosted Admin Console API, First-Boot Bootstrap, Server Capability Info,
//! Org Directory, Password Change, Session Revocation, Storage Governance, and Audit Logging.
//!
//! Message envelopes remain encrypted. User-submitted reports may include a disclosed excerpt.

use argon2::password_hash::{
    rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use chrono::Utc;
use envra_proto::{
    new_prefixed_id, ChangePasswordRequest, ServerInfoDto, SubmitFeedbackRequest,
    SubmitReportRequest, UserPublicInfo,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Row, SqlitePool};
use std::sync::Arc;

use crate::{
    authenticate, client_ip_from_headers, hash_session_token, relay_capabilities, ApiError,
    AppState, RateLimiter, API_VERSION, MAX_API_VERSION, MIN_API_VERSION, RELAY_VERSION,
};

const SELF_HOSTED_ADMIN_HTML: &str = include_str!("../../../web/admin-selfhosted/index.html");
const ADMIN_SESSION_TTL_MS: i64 = 7 * 24 * 3600 * 1000;
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_SERVER_UPDATE_URL: &str = "https://updates.envra.app/v1/server-release.json";
/// Master Ed25519 public key used to verify signed envra-server binary updates.
/// Replace with the public key output from `scripts/keygen-release.sh` before release.
const SERVER_UPDATE_PUBKEY_B64: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const MAX_BLOB_MIB: u64 = (crate::MAX_BLOB_BODY_BYTES / (1024 * 1024)) as u64;
const MAX_UPDATE_BYTES: usize = 200 * 1024 * 1024;

#[cfg(test)]
#[path = "admin_tests.rs"]
mod tests;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerSettings {
    pub server_name: String,
    pub registration_enabled: bool,
    pub directory_visible: bool,
    pub max_blob_size_mb: u64,
    pub user_storage_quota_mb: u64,
    pub blob_retention_days: u64,
    pub min_client_version: String,
    pub announcement: String,
    #[serde(default)]
    pub team_license_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LicensePreview {
    tier: String,
    org: String,
    seat_limit: Option<u32>,
    bound_server_host: String,
    expires_at: Option<String>,
}

fn parse_license_preview(raw: &str) -> Result<LicensePreview, ApiError> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
    use base64::Engine as _;
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 3 || parts[0] != "ENVRA1" || parts[1].is_empty() || parts[2].is_empty() {
        return Err(ApiError::bad_request(
            "Invalid license key format. Expected ENVRA1.<payload>.<signature>.",
        ));
    }
    let payload_bytes = B64URL
        .decode(parts[1])
        .map_err(|_| ApiError::bad_request("Invalid base64 payload in license key."))?;
    let val: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| ApiError::bad_request("Invalid JSON payload in license key."))?;
    let tier = val
        .get("tier")
        .and_then(|v| v.as_str())
        .unwrap_or("commercial")
        .to_string();
    let org = val
        .get("org")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let seat_limit = val
        .get("seat_limit")
        .and_then(|v| v.as_u64())
        .map(|n| n as u32);
    let bound_server_host = val
        .get("bound_server_host")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let expires_at = val
        .get("expires_at")
        .and_then(|v| v.as_str())
        .map(String::from);
    Ok(LicensePreview {
        tier,
        org,
        seat_limit,
        bound_server_host,
        expires_at,
    })
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            server_name: "Envra".to_string(),
            registration_enabled: true,
            directory_visible: true,
            max_blob_size_mb: 25,
            user_storage_quota_mb: 1024,
            blob_retention_days: 90,
            min_client_version: "0.1.0".to_string(),
            announcement: String::new(),
            team_license_key: String::new(),
        }
    }
}

pub fn server_mode() -> String {
    std::env::var("ENVRA_MODE")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s == "cloud" || s == "self_hosted")
        .unwrap_or_else(|| "self_hosted".to_string())
}

pub async fn init_admin_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(
        r#"
        CREATE TABLE IF NOT EXISTS admins (
            admin_id TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'super_admin',
            is_disabled INTEGER NOT NULL DEFAULT 0,
            created_at_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS admin_sessions (
            token TEXT PRIMARY KEY,
            admin_id TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL,
            expires_at_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS server_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_logs (
            log_id TEXT PRIMARY KEY,
            admin_id TEXT NOT NULL,
            admin_username TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            detail TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at_ms DESC);
        CREATE TABLE IF NOT EXISTS reports (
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
        );
        CREATE INDEX IF NOT EXISTS idx_reports_created ON reports(created_at_ms DESC);
        CREATE TABLE IF NOT EXISTS feedback (
            feedback_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            user_account TEXT NOT NULL,
            message TEXT NOT NULL,
            app_version TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL
        );
        "#,
    )
    .execute(pool)
    .await?;

    // Idempotent user columns for self-hosted admin lifecycle & synced avatars
    for sql in [
        "ALTER TABLE users ADD COLUMN email TEXT",
        "ALTER TABLE users ADD COLUMN is_disabled INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE users ADD COLUMN last_active_at_ms INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE users ADD COLUMN avatar_b64 TEXT",
        "ALTER TABLE users ADD COLUMN avatar_mime TEXT",
        "ALTER TABLE users ADD COLUMN avatar_updated_at_ms INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE users ADD COLUMN title TEXT",
        "ALTER TABLE reports RENAME COLUMN reporter_handle TO reporter_account",
        "ALTER TABLE feedback RENAME COLUMN user_handle TO user_account",
    ] {
        let _ = sqlx::query(sql).execute(pool).await;
    }

    Ok(())
}

/// Ensures a first-boot admin or one-time bootstrap token is ready.
/// Returns `Some(bootstrap_token)` if no admin exists yet and interactive setup is required.
pub async fn ensure_first_boot_setup(pool: &SqlitePool) -> Result<Option<String>, sqlx::Error> {
    let admin_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admins")
        .fetch_one(pool)
        .await?;
    if admin_count > 0 {
        return Ok(None);
    }
    // The server calls this before binding its listener. Never expose an open
    // registration window while the operator is setting up the first admin.
    if server_mode() == "self_hosted" {
        set_setting(pool, "registration_enabled", "false").await?;
    }

    // Optional headless pre-seed via env vars (great for `docker run -e ENVRA_ADMIN_...`)
    if let (Ok(u), Ok(p)) = (
        std::env::var("ENVRA_ADMIN_USERNAME"),
        std::env::var("ENVRA_ADMIN_PASSWORD"),
    ) {
        let username = u.trim().to_ascii_lowercase();
        validate_account(&username).map_err(|e| sqlx::Error::Protocol(e.message))?;
        validate_password_strength(&p).map_err(|e| sqlx::Error::Protocol(e.message))?;
        let display_name = std::env::var("ENVRA_ADMIN_DISPLAY_NAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Administrator".to_string());
        let hash = hash_password(&p).map_err(|e| sqlx::Error::Protocol(e.message))?;
        let mut tx = pool.begin().await?;
        sqlx::query(
            "INSERT INTO admins(admin_id, username, display_name, password_hash, role, is_disabled, created_at_ms)
             SELECT ?1, ?2, ?3, ?4, 'super_admin', 0, ?5 WHERE NOT EXISTS (SELECT 1 FROM admins)",
        )
        .bind(new_prefixed_id("adm"))
        .bind(&username)
        .bind(&display_name)
        .bind(&hash)
        .bind(Utc::now().timestamp_millis())
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM server_settings WHERE key = 'bootstrap_token'")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(None);
    }

    // Otherwise generate or reuse a persisted one-time bootstrap token
    if let Ok(env_tok) = std::env::var("ENVRA_BOOTSTRAP_TOKEN") {
        let trimmed = env_tok.trim().to_string();
        if !trimmed.is_empty() {
            set_setting(pool, "bootstrap_token", &trimmed).await?;
            return Ok(Some(trimmed));
        }
    }

    if let Some(existing) = get_setting_raw(pool, "bootstrap_token").await? {
        if !existing.is_empty() {
            return Ok(Some(existing));
        }
    }

    let token = format!("setup_{}", uuid::Uuid::new_v4().simple());
    set_setting(pool, "bootstrap_token", &token).await?;
    Ok(Some(token))
}

pub fn admin_routes() -> Router<AppState> {
    Router::new()
        .route("/admin", get(serve_admin_ui))
        .route("/admin/", get(serve_admin_ui))
        .route("/v1/server/info", get(get_server_info))
        .route("/v1/auth/change-password", post(change_password))
        .route("/v1/directory/users", get(list_directory_users))
        .route("/v1/reports", post(submit_report))
        .route("/v1/feedback", post(submit_feedback))
        .route("/v1/admin/bootstrap", post(admin_bootstrap))
        .route("/v1/admin/login", post(admin_login))
        .route("/v1/admin/logout", post(admin_logout))
        .route("/v1/admin/me", get(admin_me))
        .route("/v1/admin/overview", get(admin_overview))
        .route("/v1/admin/users", get(admin_list_users).post(admin_create_user))
        .route("/v1/admin/users/{user_id}", patch(admin_update_user))
        .route(
            "/v1/admin/users/{user_id}/reset-password",
            post(admin_reset_user_password),
        )
        .route(
            "/v1/admin/users/{user_id}/revoke-sessions",
            post(admin_revoke_user_sessions),
        )
        .route(
            "/v1/admin/users/{user_id}/devices",
            get(admin_list_user_devices),
        )
        .route(
            "/v1/admin/users/{user_id}/devices/{device_id}",
            delete(admin_revoke_user_device),
        )
        .route(
            "/v1/admin/settings",
            get(admin_get_settings).patch(admin_update_settings),
        )
        .route("/v1/admin/license", axum::routing::put(admin_set_license))
        .route("/v1/admin/updates/check", get(admin_check_updates))
        .route("/v1/admin/updates/apply", post(admin_apply_update))
        .route("/v1/admin/storage", get(admin_storage_summary))
        .route("/v1/admin/storage/prune", post(admin_storage_prune))
        .route("/v1/admin/reports", get(admin_list_reports))
        .route("/v1/admin/reports/{report_id}", patch(admin_update_report))
        .route("/v1/admin/feedback", get(admin_list_feedback))
        .route("/v1/admin/audit-logs", get(admin_list_audit_logs))
}

fn hash_password(password: &str) -> Result<String, ApiError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| ApiError::internal(format!("hash error: {e}")))
}

fn verify_password(password: &str, hash_str: &str) -> Result<(), ApiError> {
    let parsed = PasswordHash::new(hash_str)
        .map_err(|_| ApiError::internal("corrupt password hash"))?;
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .map_err(|_| ApiError::unauthorized("invalid credentials"))
}

pub(crate) fn validate_account(account: &str) -> Result<(), ApiError> {
    let len = account.len();
    if !(2..=32).contains(&len)
        || !account
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        return Err(ApiError::bad_request(
            "Account must be 2-32 characters and contain only letters, numbers, '_' and '.'.",
        ));
    }
    Ok(())
}

fn is_safe_password_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!@#$%^&*()-_=+[]{}|:,./?~".contains(c)
}

pub(crate) fn validate_password_strength(password: &str) -> Result<(), ApiError> {
    let len = password.chars().count();
    if !(8..=128).contains(&len) {
        return Err(ApiError::bad_request(
            "Password must be 8-128 characters and include uppercase, lowercase letters, and a number.",
        ));
    }
    if !password.chars().all(is_safe_password_char) {
        return Err(ApiError::bad_request(
            "Password contains disallowed characters. Avoid spaces, quotes, backslashes, <, >, or ;.",
        ));
    }
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    if !(has_upper && has_lower && has_digit) {
        return Err(ApiError::bad_request(
            "Password must be at least 8 characters and include uppercase, lowercase letters, and a number.",
        ));
    }
    Ok(())
}

fn generate_temp_password() -> String {
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const DIGIT: &[u8] = b"23456789";
    const ALL: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut rng = rand::thread_rng();
    let mut raw = Vec::with_capacity(12);
    // Guarantee at least 1 uppercase, 1 lowercase, and 1 digit
    raw.push(UPPER[rng.gen_range(0..UPPER.len())] as char);
    raw.push(LOWER[rng.gen_range(0..LOWER.len())] as char);
    raw.push(DIGIT[rng.gen_range(0..DIGIT.len())] as char);
    for _ in 3..12 {
        raw.push(ALL[rng.gen_range(0..ALL.len())] as char);
    }
    // Fisher-Yates shuffle
    for i in (1..raw.len()).rev() {
        let j = rng.gen_range(0..=i);
        raw.swap(i, j);
    }
    let mut s = String::with_capacity(14);
    for (i, ch) in raw.into_iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            s.push('-');
        }
        s.push(ch);
    }
    s
}

async fn get_setting_raw(pool: &SqlitePool, key: &str) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT value FROM server_settings WHERE key = ?1")
        .bind(key)
        .fetch_optional(pool)
        .await
}

async fn set_setting(pool: &SqlitePool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    let now = Utc::now().timestamp_millis();
    sqlx::query(
        "INSERT INTO server_settings(key, value, updated_at_ms) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at_ms = excluded.updated_at_ms",
    )
    .bind(key)
    .bind(value)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

async fn set_setting_if_missing(pool: &SqlitePool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    let now = Utc::now().timestamp_millis();
    sqlx::query(
        "INSERT OR IGNORE INTO server_settings(key, value, updated_at_ms) VALUES (?1, ?2, ?3)",
    )
    .bind(key)
    .bind(value)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn load_server_settings(pool: &SqlitePool) -> Result<ServerSettings, sqlx::Error> {
    let mut s = ServerSettings::default();
    let rows = sqlx::query("SELECT key, value FROM server_settings")
        .fetch_all(pool)
        .await?;
    for row in rows {
        let k: String = row.get("key");
        let v: String = row.get("value");
        match k.as_str() {
            "server_name" => s.server_name = v,
            "registration_enabled" => s.registration_enabled = v == "true" || v == "1",
            "directory_visible" => s.directory_visible = v == "true" || v == "1",
            "max_blob_size_mb" => {
                if let Ok(n) = v.parse::<u64>() {
                    s.max_blob_size_mb = n.clamp(1, MAX_BLOB_MIB);
                }
            }
            "user_storage_quota_mb" => {
                if let Ok(n) = v.parse::<u64>() {
                    s.user_storage_quota_mb = n.clamp(10, 1024 * 1024);
                }
            }
            "blob_retention_days" => {
                if let Ok(n) = v.parse::<u64>() {
                    s.blob_retention_days = n.clamp(1, 3650);
                }
            }
            "min_client_version" => s.min_client_version = v,
            "announcement" => s.announcement = v,
            "team_license_key" => s.team_license_key = v,
            _ => {}
        }
    }
    Ok(s)
}

async fn has_any_admin(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admins")
        .fetch_one(pool)
        .await?;
    Ok(count > 0)
}

pub async fn is_registration_allowed(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let mode = server_mode();
    let has_admin = has_any_admin(pool).await?;
    if mode == "self_hosted" && has_admin {
        return Ok(false);
    }
    let settings = load_server_settings(pool).await?;
    Ok(settings.registration_enabled)
}

struct AdminAuth {
    admin_id: String,
    username: String,
    display_name: String,
    role: String,
}

async fn authenticate_admin(state: &AppState, headers: &HeaderMap) -> Result<AdminAuth, ApiError> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("missing admin authorization header"))?;
    let token = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .ok_or_else(|| ApiError::unauthorized("invalid admin bearer token"))?;
    let now = Utc::now().timestamp_millis();
    let hashed = hash_session_token(token);
    let row = sqlx::query(
        "SELECT s.token AS stored_token, a.admin_id, a.username, a.display_name, a.role, a.is_disabled, s.expires_at_ms
         FROM admin_sessions s
         JOIN admins a ON a.admin_id = s.admin_id
         WHERE s.token IN (?1, ?2)
         LIMIT 1",
    )
    .bind(&hashed)
    .bind(token)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::unauthorized("invalid or expired admin session"))?;

    let stored_token: String = row.get("stored_token");
    let disabled: i64 = row.get("is_disabled");
    let exp: i64 = row.get("expires_at_ms");
    if disabled != 0 || now > exp {
        let _ = sqlx::query("DELETE FROM admin_sessions WHERE token = ?1")
            .bind(&stored_token)
            .execute(&state.db)
            .await;
        return Err(ApiError::unauthorized("admin session expired or disabled"));
    }

    if stored_token == token && stored_token != hashed {
        let _ = sqlx::query("UPDATE admin_sessions SET token = ?1 WHERE token = ?2")
            .bind(&hashed)
            .bind(&stored_token)
            .execute(&state.db)
            .await;
    }

    Ok(AdminAuth {
        admin_id: row.get("admin_id"),
        username: row.get("username"),
        display_name: row.get("display_name"),
        role: row.get("role"),
    })
}

async fn write_audit_log(
    pool: &SqlitePool,
    admin: &AdminAuth,
    action: &str,
    target: &str,
    detail: &str,
) {
    let now = Utc::now().timestamp_millis();
    let log_id = new_prefixed_id("aud");
    let _ = sqlx::query(
        "INSERT INTO audit_logs(log_id, admin_id, admin_username, action, target, detail, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )
    .bind(&log_id)
    .bind(&admin.admin_id)
    .bind(&admin.username)
    .bind(action)
    .bind(target)
    .bind(detail)
    .bind(now)
    .execute(pool)
    .await;
}

pub async fn disconnect_user_websockets(state: &AppState, user_id: &str) {
    let mut hub = state.ws_hub.write().await;
    if let Some(senders) = hub.remove(user_id) {
        let frame = envra_proto::WsServerFrame::SessionRevoked {
            device_id: None,
            reason: "revoked_by_admin".to_string(),
        };
        for tx in senders {
            tx.send(frame.clone());
        }
    }
}

// ============================================================================
// Public / User Endpoints
// ============================================================================

async fn serve_admin_ui() -> Response {
    if server_mode() == "cloud" {
        return (
            StatusCode::NOT_FOUND,
            "Self-hosted admin console is disabled in cloud mode.",
        )
            .into_response();
    }
    let mut resp = Html(SELF_HOSTED_ADMIN_HTML).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'",
        ),
    );
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    resp
}

async fn get_server_info(
    State(state): State<AppState>,
    Extension(push): Extension<Arc<crate::apns::Service>>,
) -> Result<Json<ServerInfoDto>, ApiError> {
    let settings = load_server_settings(&state.db).await?;
    let has_admin = has_any_admin(&state.db).await?;
    let mode = server_mode();
    // First-boot setup disables registration before the listener starts.
    let registration_enabled = if mode == "self_hosted" && has_admin {
        false
    } else {
        settings.registration_enabled
    };
    let license_key = {
        let trimmed = settings.team_license_key.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    };
    Ok(Json(ServerInfoDto {
        mode,
        server_name: settings.server_name,
        registration_enabled,
        directory_visible: settings.directory_visible,
        has_admin,
        min_client_version: settings.min_client_version,
        announcement: settings.announcement,
        license_key,
        relay_version: RELAY_VERSION.to_string(),
        api_version: API_VERSION,
        min_api_version: MIN_API_VERSION,
        max_api_version: MAX_API_VERSION,
        capabilities: relay_capabilities(),
        apns_environments: push.environments.clone(),
    }))
}

async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    validate_password_strength(&req.new_password)?;
    let row = sqlx::query("SELECT password_hash, must_change_password FROM users WHERE user_id = ?1")
        .bind(&auth.user_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("user not found"))?;
    let existing_hash: String = row.get("password_hash");
    let must_change: bool = row.get::<i64, _>("must_change_password") != 0;
    if !must_change || !req.current_password.is_empty() {
        verify_password(&req.current_password, &existing_hash)?;
    }

    let new_hash = hash_password(&req.new_password)?;
    let now = Utc::now().timestamp_millis();
    let mut tx = state.db.begin().await?;
    sqlx::query("UPDATE users SET password_hash = ?1, must_change_password = 0 WHERE user_id = ?2")
        .bind(&new_hash)
        .bind(&auth.user_id)
        .execute(&mut *tx)
        .await?;

    let other_rows = sqlx::query(
        "SELECT device_id FROM devices
         WHERE user_id = ?1 AND device_id != ?2 AND revoked_at_ms IS NULL",
    )
    .bind(&auth.user_id)
    .bind(&auth.device_id)
    .fetch_all(&mut *tx)
    .await?;
    let target_ids: Vec<String> = other_rows.into_iter().map(|r| r.get("device_id")).collect();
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
        crate::push_to_users(
            &state,
            &[auth.user_id.clone()],
            envra_proto::WsServerFrame::SessionRevoked {
                device_id: Some(dev_id.clone()),
                reason: "signed_out_from_another_device".to_string(),
            },
        )
        .await;
    }

    Ok(Json(json!({
        "ok": true,
        "must_change_password": false,
        "revoked_other_devices": target_ids.len(),
    })))
}

async fn list_directory_users(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<UserPublicInfo>>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let settings = load_server_settings(&state.db).await?;
    if !settings.directory_visible {
        return Err(ApiError::forbidden(
            "organization directory is disabled on this server",
        ));
    }
    let rows = sqlx::query(
        "SELECT user_id, account, display_name, title, account_identity_pk_b64, COALESCE(avatar_updated_at_ms, 0) AS avatar_updated_at_ms
         FROM users
         WHERE is_disabled = 0 AND COALESCE(account_identity_pk_b64, '') != '' AND user_id != ?1
         ORDER BY lower(display_name) ASC
         LIMIT 500",
    )
    .bind(&auth.user_id)
    .fetch_all(&state.db)
    .await?;

    let users = rows
        .into_iter()
        .map(|r| UserPublicInfo {
            user_id: r.get("user_id"),
            account: r.get("account"),
            display_name: r.get("display_name"),
            title: r
                .get::<Option<String>, _>("title")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            account_identity_pk_b64: r.get("account_identity_pk_b64"),
            avatar_updated_at_ms: r.get("avatar_updated_at_ms"),
        })
        .collect();
    Ok(Json(users))
}

async fn submit_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SubmitReportRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let kind = req.target_kind.trim().to_ascii_lowercase();
    if !matches!(kind.as_str(), "user" | "message" | "room") {
        return Err(ApiError::bad_request("target_kind must be user, message, or room"));
    }
    if req.target_id.trim().is_empty() || req.reason.trim().is_empty() {
        return Err(ApiError::bad_request("target_id and reason are required"));
    }
    let reporter_account: String =
        sqlx::query_scalar("SELECT account FROM users WHERE user_id = ?1")
            .bind(&auth.user_id)
            .fetch_optional(&state.db)
            .await?
            .unwrap_or_else(|| auth.user_id.clone());

    let report_id = new_prefixed_id("rpt");
    let now = Utc::now().timestamp_millis();
    sqlx::query(
        "INSERT INTO reports(report_id, reporter_user_id, reporter_account, target_kind, target_id, target_title, reason, details, excerpt, status, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'open', ?10)",
    )
    .bind(&report_id)
    .bind(&auth.user_id)
    .bind(&reporter_account)
    .bind(&kind)
    .bind(req.target_id.trim())
    .bind(req.target_title.trim())
    .bind(req.reason.trim())
    .bind(req.details.trim())
    .bind(req.excerpt.trim())
    .bind(now)
    .execute(&state.db)
    .await?;

    Ok(Json(json!({ "ok": true, "report_id": report_id })))
}

async fn submit_feedback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SubmitFeedbackRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authenticate(&state, &headers).await?;
    let msg = req.message.trim();
    if msg.is_empty() {
        return Err(ApiError::bad_request("message must not be empty"));
    }
    let account: String = sqlx::query_scalar("SELECT account FROM users WHERE user_id = ?1")
        .bind(&auth.user_id)
        .fetch_optional(&state.db)
        .await?
        .unwrap_or_else(|| auth.user_id.clone());

    let feedback_id = new_prefixed_id("fbk");
    let now = Utc::now().timestamp_millis();
    sqlx::query(
        "INSERT INTO feedback(feedback_id, user_id, user_account, message, app_version, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(&feedback_id)
    .bind(&auth.user_id)
    .bind(&account)
    .bind(msg)
    .bind(req.app_version.trim())
    .bind(now)
    .execute(&state.db)
    .await?;

    Ok(Json(json!({ "ok": true, "feedback_id": feedback_id })))
}

// ============================================================================
// Admin Auth & Bootstrap
// ============================================================================

#[derive(Deserialize)]
struct BootstrapRequest {
    setup_token: String,
    username: String,
    display_name: String,
    password: String,
    #[serde(default)]
    server_name: Option<String>,
}

async fn admin_bootstrap(
    State(state): State<AppState>,
    Json(req): Json<BootstrapRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if has_any_admin(&state.db).await? {
        return Err(ApiError::conflict(
            "server already has an administrator; bootstrap is permanently disabled",
        ));
    }
    let expected = get_setting_raw(&state.db, "bootstrap_token")
        .await?
        .unwrap_or_default();
    if expected.is_empty() || req.setup_token.trim() != expected {
        return Err(ApiError::unauthorized("invalid bootstrap setup token"));
    }
    let username = req.username.trim().to_ascii_lowercase();
    validate_account(&username)?;
    validate_password_strength(&req.password)?;
    let display_name = if req.display_name.trim().is_empty() {
        username.clone()
    } else {
        req.display_name.trim().to_string()
    };

    let admin_id = new_prefixed_id("adm");
    let hash = hash_password(&req.password)?;
    let now = Utc::now().timestamp_millis();
    let token = format!("admtok_{}", uuid::Uuid::new_v4().simple());
    let stored_token = hash_session_token(&token);

    let mut tx = state.db.begin().await?;
    // Recheck and consume the token in the same transaction as the first admin.
    // A concurrent request may already have won while we hashed the password.
    let consumed = sqlx::query(
        "DELETE FROM server_settings WHERE key = 'bootstrap_token' AND value = ?1
         AND NOT EXISTS (SELECT 1 FROM admins)",
    )
    .bind(&expected)
    .execute(&mut *tx)
    .await?;
    if consumed.rows_affected() != 1 {
        return Err(ApiError::conflict("bootstrap setup token is no longer active"));
    }
    sqlx::query(
        "INSERT INTO admins(admin_id, username, display_name, password_hash, role, is_disabled, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, 'super_admin', 0, ?5)",
    )
    .bind(&admin_id)
    .bind(&username)
    .bind(&display_name)
    .bind(&hash)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO admin_sessions(token, admin_id, created_at_ms, expires_at_ms)
         VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(&stored_token)
    .bind(&admin_id)
    .bind(now)
    .bind(now + ADMIN_SESSION_TTL_MS)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    // Self-hosted defaults once bootstrapped: closed self-registration + visible team directory
    if let Some(sn) = req.server_name.filter(|s| !s.trim().is_empty()) {
        let _ = set_setting(&state.db, "server_name", sn.trim()).await;
    }
    if server_mode() == "self_hosted" {
        let _ = set_setting_if_missing(&state.db, "registration_enabled", "false").await;
        let _ = set_setting_if_missing(&state.db, "directory_visible", "true").await;
    }

    let admin = AdminAuth {
        admin_id: admin_id.clone(),
        username: username.clone(),
        display_name: display_name.clone(),
        role: "super_admin".to_string(),
    };
    write_audit_log(
        &state.db,
        &admin,
        "admin.bootstrap",
        &username,
        "Initialized first super_admin and burned setup token",
    )
    .await;

    Ok(Json(json!({
        "token": token,
        "admin": {
            "admin_id": admin_id,
            "username": username,
            "display_name": display_name,
            "role": "super_admin"
        }
    })))
}

#[derive(Deserialize)]
struct AdminLoginRequest {
    username: String,
    password: String,
}

async fn admin_login(
    State(state): State<AppState>,
    Extension(limiter): Extension<Arc<RateLimiter>>,
    headers: HeaderMap,
    Json(req): Json<AdminLoginRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ip = client_ip_from_headers(&headers);
    if let Err(retry) = limiter.check("admin_login", &ip, 10, 5 * 60 * 1000) {
        return Err(ApiError::rate_limited(
            "Too many admin sign-in attempts. Please wait before trying again.",
            retry,
        ));
    }
    let username = req.username.trim().to_ascii_lowercase();
    let row = sqlx::query(
        "SELECT admin_id, username, display_name, password_hash, role, is_disabled
         FROM admins WHERE username = ?1",
    )
    .bind(&username)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::unauthorized("invalid username or password"))?;

    let disabled: i64 = row.get("is_disabled");
    if disabled != 0 {
        return Err(ApiError::forbidden("admin account is disabled"));
    }
    let hash: String = row.get("password_hash");
    verify_password(&req.password, &hash)?;

    let admin_id: String = row.get("admin_id");
    let display_name: String = row.get("display_name");
    let role: String = row.get("role");
    let now = Utc::now().timestamp_millis();
    let token = format!("admtok_{}", uuid::Uuid::new_v4().simple());
    let stored_token = hash_session_token(&token);

    sqlx::query(
        "INSERT INTO admin_sessions(token, admin_id, created_at_ms, expires_at_ms)
         VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(&stored_token)
    .bind(&admin_id)
    .bind(now)
    .bind(now + ADMIN_SESSION_TTL_MS)
    .execute(&state.db)
    .await?;

    Ok(Json(json!({
        "token": token,
        "admin": {
            "admin_id": admin_id,
            "username": username,
            "display_name": display_name,
            "role": role
        }
    })))
}

async fn admin_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            let hashed = hash_session_token(tok);
            let _ = sqlx::query("DELETE FROM admin_sessions WHERE token IN (?1, ?2)")
                .bind(&hashed)
                .bind(tok)
                .execute(&state.db)
                .await;
        }
    }
    Ok(Json(json!({ "ok": true })))
}

async fn admin_me(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin = authenticate_admin(&state, &headers).await?;
    Ok(Json(json!({
        "admin_id": admin.admin_id,
        "username": admin.username,
        "display_name": admin.display_name,
        "role": admin.role
    })))
}

// ============================================================================
// Overview, Users, Devices, Storage, Settings, Audit Logs
// ============================================================================

async fn admin_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _admin = authenticate_admin(&state, &headers).await?;
    let total_users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&state.db)
        .await?;
    let disabled_users: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE is_disabled != 0")
            .fetch_one(&state.db)
            .await?;
    let total_rooms: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rooms")
        .fetch_one(&state.db)
        .await?;
    let total_envelopes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM envelopes")
        .fetch_one(&state.db)
        .await?;
    let since_24h = Utc::now().timestamp_millis() - 24 * 3600 * 1000;
    let envelopes_24h: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM envelopes WHERE created_at_ms >= ?1")
            .bind(since_24h)
            .fetch_one(&state.db)
            .await?;
    let total_blobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM blobs")
        .fetch_one(&state.db)
        .await?;
    let total_blob_bytes: i64 =
        sqlx::query_scalar("SELECT COALESCE(SUM(ciphertext_size), 0) FROM blobs")
            .fetch_one(&state.db)
            .await?;
    let active_sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
        .fetch_one(&state.db)
        .await?;

    let (online_users, online_connections) = {
        let hub = state.ws_hub.read().await;
        let users = hub.len();
        let conns: usize = hub.values().map(|v| v.len()).sum();
        (users, conns)
    };
    let settings = load_server_settings(&state.db).await?;
    let license_preview = if settings.team_license_key.trim().is_empty() {
        None
    } else {
        parse_license_preview(&settings.team_license_key).ok()
    };

    Ok(Json(json!({
        "mode": server_mode(),
        "server_version": SERVER_VERSION,
        "online_users": online_users,
        "online_connections": online_connections,
        "active_sessions": active_sessions,
        "total_users": total_users,
        "active_users": total_users - disabled_users,
        "disabled_users": disabled_users,
        "total_rooms": total_rooms,
        "total_envelopes": total_envelopes,
        "envelopes_24h": envelopes_24h,
        "total_blobs": total_blobs,
        "total_blob_bytes": total_blob_bytes,
        "settings": settings,
        "license": license_preview,
    })))
}

#[derive(Deserialize)]
struct AdminUserListQuery {
    #[serde(default)]
    q: Option<String>,
}

async fn admin_list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AdminUserListQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _admin = authenticate_admin(&state, &headers).await?;
    let pattern = query
        .q
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", s));

    let rows = if let Some(ref pat) = pattern {
        sqlx::query(
            "SELECT u.user_id, u.account, u.display_name, COALESCE(u.title, '') AS title, COALESCE(u.email, '') AS email,
                    u.is_disabled, u.must_change_password, u.created_at_ms, u.last_active_at_ms,
                    (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.user_id AND d.revoked_at_ms IS NULL) AS device_count,
                    (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.user_id) AS session_count,
                    (SELECT COALESCE(SUM(b.ciphertext_size), 0) FROM blobs b WHERE b.uploader_user_id = u.user_id) AS blob_bytes
             FROM users u
             WHERE lower(u.account) LIKE ?1 OR lower(u.display_name) LIKE ?1 OR lower(COALESCE(u.title, '')) LIKE ?1 OR lower(COALESCE(u.email, '')) LIKE ?1
             ORDER BY u.created_at_ms DESC
             LIMIT 200",
        )
        .bind(pat)
        .fetch_all(&state.db)
        .await?
    } else {
        sqlx::query(
            "SELECT u.user_id, u.account, u.display_name, COALESCE(u.title, '') AS title, COALESCE(u.email, '') AS email,
                    u.is_disabled, u.must_change_password, u.created_at_ms, u.last_active_at_ms,
                    (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.user_id AND d.revoked_at_ms IS NULL) AS device_count,
                    (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.user_id) AS session_count,
                    (SELECT COALESCE(SUM(b.ciphertext_size), 0) FROM blobs b WHERE b.uploader_user_id = u.user_id) AS blob_bytes
             FROM users u
             ORDER BY u.created_at_ms DESC
             LIMIT 200",
        )
        .fetch_all(&state.db)
        .await?
    };

    let online_set: std::collections::HashSet<String> = {
        let hub = state.ws_hub.read().await;
        hub.keys().cloned().collect()
    };

    let users: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            let uid: String = r.get("user_id");
            let is_online = online_set.contains(&uid);
            json!({
                "user_id": uid,
                "account": r.get::<String, _>("account"),
                "display_name": r.get::<String, _>("display_name"),
                "title": r.get::<String, _>("title"),
                "email": r.get::<String, _>("email"),
                "is_disabled": r.get::<i64, _>("is_disabled") != 0,
                "must_change_password": r.get::<i64, _>("must_change_password") != 0,
                "created_at_ms": r.get::<i64, _>("created_at_ms"),
                "last_active_at_ms": r.get::<i64, _>("last_active_at_ms"),
                "device_count": r.get::<i64, _>("device_count"),
                "session_count": r.get::<i64, _>("session_count"),
                "blob_bytes": r.get::<i64, _>("blob_bytes"),
                "is_online": is_online,
            })
        })
        .collect();

    Ok(Json(json!({ "users": users })))
}

#[derive(Deserialize)]
struct AdminCreateUserRequest {
    account: String,
    display_name: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default = "default_true")]
    must_change_password: bool,
}

fn default_true() -> bool {
    true
}

async fn admin_create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminCreateUserRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin = authenticate_admin(&state, &headers).await?;
    let account = req.account.trim().to_ascii_lowercase();
    validate_account(&account)?;
    let display_name = if req.display_name.trim().is_empty() {
        account.clone()
    } else {
        req.display_name.trim().to_string()
    };

    let exists: Option<String> =
        sqlx::query_scalar("SELECT user_id FROM users WHERE lower(account) = ?1")
            .bind(&account)
            .fetch_optional(&state.db)
            .await?;
    if exists.is_some() {
        return Err(ApiError::conflict(format!(
            "Account '@{}' is already in use",
            account
        )));
    }

    let temp_password = req
        .password
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(generate_temp_password);
    validate_password_strength(&temp_password)?;

    let user_id = new_prefixed_id("usr");
    let now = Utc::now().timestamp_millis();
    let hash = hash_password(&temp_password)?;
    let email = req
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let title = req
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(64).collect::<String>());

    sqlx::query(
        "INSERT INTO users(user_id, account, display_name, title, email, password_hash, account_identity_pk_b64, is_disabled, must_change_password, created_at_ms, last_active_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, '', 0, ?7, ?8, 0)",
    )
    .bind(&user_id)
    .bind(&account)
    .bind(&display_name)
    .bind(&title)
    .bind(&email)
    .bind(&hash)
    .bind(if req.must_change_password { 1i64 } else { 0i64 })
    .bind(now)
    .execute(&state.db)
    .await?;

    write_audit_log(
        &state.db,
        &admin,
        "user.create",
        &account,
        &format!("Created user {} ({})", display_name, user_id),
    )
    .await;

    // Newly created accounts stay hidden from workspace contacts & #General until first-login activation.
    Ok(Json(json!({
        "user": {
            "user_id": user_id,
            "account": account,
            "display_name": display_name,
            "title": title.unwrap_or_default(),
            "email": email.unwrap_or_default(),
            "is_disabled": false,
            "must_change_password": req.must_change_password,
            "created_at_ms": now,
        },
        "temp_password": temp_password,
    })))
}

#[derive(Deserialize)]
struct AdminUpdateUserRequest {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    is_disabled: Option<bool>,
}

async fn admin_update_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(req): Json<AdminUpdateUserRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin = authenticate_admin(&state, &headers).await?;
    let existing = sqlx::query("SELECT account, display_name, is_disabled FROM users WHERE user_id = ?1")
        .bind(&user_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("user not found"))?;
    let account: String = existing.get("account");
    let mut profile_changed = false;

    if let Some(ref name) = req.display_name {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            sqlx::query("UPDATE users SET display_name = ?1 WHERE user_id = ?2")
                .bind(trimmed)
                .bind(&user_id)
                .execute(&state.db)
                .await?;
            profile_changed = true;
        }
    }
    if let Some(ref title) = req.title {
        let clean: Option<String> = {
            let t = title.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.chars().take(64).collect())
            }
        };
        sqlx::query("UPDATE users SET title = ?1 WHERE user_id = ?2")
            .bind(&clean)
            .bind(&user_id)
            .execute(&state.db)
            .await?;
        profile_changed = true;
    }
    if let Some(ref email) = req.email {
        sqlx::query("UPDATE users SET email = ?1 WHERE user_id = ?2")
            .bind(email.trim())
            .bind(&user_id)
            .execute(&state.db)
            .await?;
    }
    if let Some(disabled) = req.is_disabled {
        sqlx::query("UPDATE users SET is_disabled = ?1 WHERE user_id = ?2")
            .bind(if disabled { 1i64 } else { 0i64 })
            .bind(&user_id)
            .execute(&state.db)
            .await?;
        if disabled {
            sqlx::query("DELETE FROM sessions WHERE user_id = ?1")
                .bind(&user_id)
                .execute(&state.db)
                .await?;
            disconnect_user_websockets(&state, &user_id).await;
            write_audit_log(
                &state.db,
                &admin,
                "user.disable",
                &account,
                "Disabled account and revoked all active sessions",
            )
            .await;
        } else {
            write_audit_log(
                &state.db,
                &admin,
                "user.enable",
                &account,
                "Re-enabled user account",
            )
            .await;
        }
        profile_changed = true;
    }

    if profile_changed {
        if req.display_name.is_some() || req.title.is_some() {
            write_audit_log(
                &state.db,
                &admin,
                "user.update",
                &account,
                "Updated member profile / title",
            )
            .await;
        }
        if let Ok(u) = crate::fetch_user_public(&state.db, &user_id).await {
            crate::broadcast_profile_updated(&state, &u).await;
        }
    }

    Ok(Json(json!({ "ok": true, "user_id": user_id })))
}

#[derive(Deserialize, Default)]
struct AdminResetPasswordRequest {
    #[serde(default)]
    password: Option<String>,
}

async fn admin_reset_user_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    body: Option<Json<AdminResetPasswordRequest>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin = authenticate_admin(&state, &headers).await?;
    let account: String = sqlx::query_scalar("SELECT account FROM users WHERE user_id = ?1")
        .bind(&user_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("user not found"))?;

    let req = body.map(|b| b.0).unwrap_or_default();
    let temp_password = req
        .password
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(generate_temp_password);
    validate_password_strength(&temp_password)?;

    let hash = hash_password(&temp_password)?;
    sqlx::query(
        "UPDATE users SET password_hash = ?1, must_change_password = 1 WHERE user_id = ?2",
    )
    .bind(&hash)
    .bind(&user_id)
    .execute(&state.db)
    .await?;

    // Force re-login on all existing devices
    sqlx::query("DELETE FROM sessions WHERE user_id = ?1")
        .bind(&user_id)
        .execute(&state.db)
        .await?;
    disconnect_user_websockets(&state, &user_id).await;

    write_audit_log(
        &state.db,
        &admin,
        "user.reset_password",
        &account,
        "Generated temporary password and revoked active sessions",
    )
    .await;

    Ok(Json(json!({
        "ok": true,
        "user_id": user_id,
        "account": account,
        "temp_password": temp_password,
    })))
}

async fn admin_revoke_user_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin = authenticate_admin(&state, &headers).await?;
    let account: String = sqlx::query_scalar("SELECT account FROM users WHERE user_id = ?1")
        .bind(&user_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("user not found"))?;

    let res = sqlx::query("DELETE FROM sessions WHERE user_id = ?1")
        .bind(&user_id)
        .execute(&state.db)
        .await?;
    disconnect_user_websockets(&state, &user_id).await;

    write_audit_log(
        &state.db,
        &admin,
        "user.revoke_sessions",
        &account,
        &format!("Revoked {} session(s) and closed WebSockets", res.rows_affected()),
    )
    .await;

    Ok(Json(json!({
        "ok": true,
        "revoked_sessions": res.rows_affected(),
    })))
}

async fn admin_list_user_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _admin = authenticate_admin(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT device_id, device_name, platform, last_seen_at_ms, revoked_at_ms
         FROM devices WHERE user_id = ?1
         ORDER BY last_seen_at_ms DESC",
    )
    .bind(&user_id)
    .fetch_all(&state.db)
    .await?;

    let devices: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "device_id": r.get::<String, _>("device_id"),
                "device_name": r.get::<String, _>("device_name"),
                "platform": r.get::<String, _>("platform"),
                "last_seen_at_ms": r.get::<i64, _>("last_seen_at_ms"),
                "revoked_at_ms": r.get::<Option<i64>, _>("revoked_at_ms"),
            })
        })
        .collect();
    Ok(Json(json!({ "devices": devices })))
}

async fn admin_revoke_user_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((user_id, device_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin = authenticate_admin(&state, &headers).await?;
    let now = Utc::now().timestamp_millis();
    sqlx::query("UPDATE devices SET revoked_at_ms = ?1 WHERE user_id = ?2 AND device_id = ?3")
        .bind(now)
        .bind(&user_id)
        .bind(&device_id)
        .execute(&state.db)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = ?1 AND device_id = ?2")
        .bind(&user_id)
        .bind(&device_id)
        .execute(&state.db)
        .await?;
    disconnect_user_websockets(&state, &user_id).await;

    write_audit_log(
        &state.db,
        &admin,
        "device.revoke",
        &device_id,
        &format!("Revoked device for user {}", user_id),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

async fn admin_get_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ServerSettings>, ApiError> {
    let _admin = authenticate_admin(&state, &headers).await?;
    let settings = load_server_settings(&state.db).await?;
    Ok(Json(settings))
}

#[derive(Deserialize)]
struct AdminUpdateSettingsRequest {
    #[serde(default)]
    server_name: Option<String>,
    #[serde(default)]
    registration_enabled: Option<bool>,
    #[serde(default)]
    directory_visible: Option<bool>,
    #[serde(default)]
    max_blob_size_mb: Option<u64>,
    #[serde(default)]
    user_storage_quota_mb: Option<u64>,
    #[serde(default)]
    blob_retention_days: Option<u64>,
    #[serde(default)]
    min_client_version: Option<String>,
    #[serde(default)]
    announcement: Option<String>,
}

async fn admin_update_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminUpdateSettingsRequest>,
) -> Result<Json<ServerSettings>, ApiError> {
    let admin = authenticate_admin(&state, &headers).await?;
    let mut changes = Vec::new();
    if let Some(ref v) = req.server_name {
        let clean = v.trim();
        if !clean.is_empty() {
            set_setting(&state.db, "server_name", clean).await?;
            changes.push(format!("server_name={}", clean));
        }
    }
    if let Some(v) = req.registration_enabled {
        // In self_hosted mode, self-registration is permanently disabled (admin-provisioned accounts only).
        let effective = if server_mode() == "self_hosted" { false } else { v };
        set_setting(
            &state.db,
            "registration_enabled",
            if effective { "true" } else { "false" },
        )
        .await?;
        changes.push(format!("registration_enabled={}", effective));
    }
    if let Some(v) = req.directory_visible {
        set_setting(&state.db, "directory_visible", if v { "true" } else { "false" }).await?;
        changes.push(format!("directory_visible={}", v));
    }
    if let Some(v) = req.max_blob_size_mb {
        let clamped = v.clamp(1, MAX_BLOB_MIB);
        set_setting(&state.db, "max_blob_size_mb", &clamped.to_string()).await?;
        changes.push(format!("max_blob_size_mb={}", clamped));
    }
    if let Some(v) = req.user_storage_quota_mb {
        let clamped = v.clamp(10, 1024 * 1024);
        set_setting(&state.db, "user_storage_quota_mb", &clamped.to_string()).await?;
        changes.push(format!("user_storage_quota_mb={}", clamped));
    }
    if let Some(v) = req.blob_retention_days {
        let clamped = v.clamp(1, 3650);
        set_setting(&state.db, "blob_retention_days", &clamped.to_string()).await?;
        changes.push(format!("blob_retention_days={}", clamped));
    }
    if let Some(ref v) = req.min_client_version {
        let clean = v.trim();
        if !clean.is_empty() {
            set_setting(&state.db, "min_client_version", clean).await?;
            changes.push(format!("min_client_version={}", clean));
        }
    }
    if let Some(ref v) = req.announcement {
        set_setting(&state.db, "announcement", v.trim()).await?;
        changes.push("announcement updated".to_string());
    }

    if !changes.is_empty() {
        write_audit_log(
            &state.db,
            &admin,
            "settings.update",
            "server_settings",
            &changes.join(", "),
        )
        .await;
    }

    let updated = load_server_settings(&state.db).await?;
    Ok(Json(updated))
}

#[derive(Deserialize)]
struct AdminSetLicenseRequest {
    license_key: String,
}

async fn admin_set_license(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminSetLicenseRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin = authenticate_admin(&state, &headers).await?;
    let trimmed = req.license_key.trim();
    if trimmed.is_empty() {
        set_setting(&state.db, "team_license_key", "").await?;
        write_audit_log(
            &state.db,
            &admin,
            "license.clear",
            "team_license_key",
            "Cleared Team License key (reverted to Free plan)",
        )
        .await;
        let active_users: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE is_disabled = 0")
                .fetch_one(&state.db)
                .await?;
        return Ok(Json(json!({
            "ok": true,
            "license": null,
            "active_users": active_users,
        })));
    }

    let preview = parse_license_preview(trimmed)?;
    set_setting(&state.db, "team_license_key", trimmed).await?;
    write_audit_log(
        &state.db,
        &admin,
        "license.update",
        "team_license_key",
        &format!(
            "Updated Team License (tier={}, org={}, seats={:?})",
            preview.tier, preview.org, preview.seat_limit
        ),
    )
    .await;
    let active_users: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE is_disabled = 0")
            .fetch_one(&state.db)
            .await?;
    Ok(Json(json!({
        "ok": true,
        "license": preview,
        "active_users": active_users,
    })))
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct ServerReleaseAsset {
    url: String,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    ed25519_sig: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct ServerReleaseManifest {
    version: String,
    #[serde(default)]
    release_notes: String,
    #[serde(default)]
    published_at: String,
    #[serde(default)]
    docker_image: String,
    #[serde(default)]
    assets: std::collections::HashMap<String, ServerReleaseAsset>,
}

fn current_arch_tag() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "aarch64" => "aarch64",
        "x86_64" => "x86_64",
        other => other,
    };
    format!("{}-{}", os, arch)
}

fn detect_server_runtime() -> &'static str {
    if let Ok(rt) = std::env::var("ENVRA_RUNTIME") {
        if rt.trim().eq_ignore_ascii_case("docker") {
            return "docker";
        }
    }
    if std::path::Path::new("/.dockerenv").exists() {
        return "docker";
    }
    "binary"
}

fn is_newer_semver(candidate: &str, current: &str) -> bool {
    let parse = |s: &str| -> Vec<u64> {
        s.trim()
            .trim_start_matches('v')
            .split('.')
            .map(|p| {
                p.chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse::<u64>()
                    .unwrap_or(0)
            })
            .collect()
    };
    let a = parse(candidate);
    let b = parse(current);
    let n = a.len().max(b.len());
    for i in 0..n {
        let av = *a.get(i).unwrap_or(&0);
        let bv = *b.get(i).unwrap_or(&0);
        if av != bv {
            return av > bv;
        }
    }
    false
}

fn server_update_manifest_url() -> String {
    std::env::var("ENVRA_SERVER_UPDATE_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_SERVER_UPDATE_URL.to_string())
}

fn exe_dir_is_writable() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Some(dir) = exe.parent() else {
        return false;
    };
    let probe = dir.join(format!(".envra-write-probe-{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn active_server_update_verifying_key() -> Option<ed25519_dalek::VerifyingKey> {
    let raw = std::env::var("ENVRA_SERVER_UPDATE_PUBKEY_B64")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| SERVER_UPDATE_PUBKEY_B64.to_string());
    parse_update_public_key(&raw)
}

fn parse_update_public_key(raw: &str) -> Option<ed25519_dalek::VerifyingKey> {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    let bytes = STANDARD.decode(raw).or_else(|_| URL_SAFE_NO_PAD.decode(raw)).ok()?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes.try_into().ok()?).ok()?;
    (!key.is_weak()).then_some(key)
}

struct BinaryUpdateProof {
    key: ed25519_dalek::VerifyingKey,
    digest: [u8; 32],
    signature: ed25519_dalek::Signature,
}

impl BinaryUpdateProof {
    fn parse(
        asset: &ServerReleaseAsset,
        key: Option<ed25519_dalek::VerifyingKey>,
    ) -> Result<Self, ApiError> {
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        use base64::Engine as _;
        let key = key.ok_or_else(|| {
            ApiError::bad_request("Binary updates require a trusted ENVRA_SERVER_UPDATE_PUBKEY_B64.")
        })?;
        let mut digest = [0; 32];
        hex::decode_to_slice(asset.sha256.trim(), &mut digest)
            .map_err(|_| ApiError::bad_request("Missing or invalid SHA-256 digest."))?;
        let raw = asset.ed25519_sig.trim();
        let signature = STANDARD
            .decode(raw)
            .or_else(|_| URL_SAFE_NO_PAD.decode(raw))
            .ok()
            .and_then(|bytes| ed25519_dalek::Signature::from_slice(&bytes).ok())
            .ok_or_else(|| ApiError::bad_request("Missing or invalid Ed25519 signature."))?;
        Ok(Self { key, digest, signature })
    }

    fn verify(&self, bytes: &[u8]) -> Result<String, ApiError> {
        use sha2::Digest as _;
        let actual: [u8; 32] = sha2::Sha256::digest(bytes).into();
        if actual != self.digest {
            return Err(ApiError::bad_request("SHA-256 mismatch for update binary."));
        }
        self.key
            .verify_strict(bytes, &self.signature)
            .map_err(|_| ApiError::bad_request("Ed25519 signature verification failed."))?;
        Ok(hex::encode(actual))
    }
}

async fn fetch_server_release_manifest() -> Result<ServerReleaseManifest, ApiError> {
    let url = server_update_manifest_url();
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(8))
        .user_agent(format!("envra-server/{}", SERVER_VERSION))
        .build()
        .map_err(|e| ApiError::internal(format!("http client error: {}", e)))?;
    let resp = http
        .get(&url)
        .send()
        .await
        .map_err(|e| ApiError::bad_request(format!("Failed to reach update server ({}): {}", url, e)))?;
    if !resp.status().is_success() {
        return Err(ApiError::bad_request(format!(
            "Update server returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    resp.json::<ServerReleaseManifest>()
        .await
        .map_err(|e| ApiError::bad_request(format!("Invalid server release manifest JSON: {}", e)))
}

async fn admin_check_updates(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _admin = authenticate_admin(&state, &headers).await?;
    let runtime = detect_server_runtime();
    let arch = current_arch_tag();
    let deploy_hook = std::env::var("ENVRA_DEPLOY_HOOK_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let writable = runtime == "binary" && exe_dir_is_writable();
    let update_command = if runtime == "docker" {
        "docker compose -f deploy/docker-compose.yml up -d --build"
    } else {
        "cargo build --locked --release -p envra-server && sudo bash scripts/install.sh --binary ./target/release/envra-server"
    };

    match fetch_server_release_manifest().await {
        Ok(manifest) => {
            let update_available = is_newer_semver(&manifest.version, SERVER_VERSION);
            let asset = manifest.assets.get(&arch);
            let can_self_update = deploy_hook.is_some()
                || (writable && asset.is_some_and(|a| {
                    BinaryUpdateProof::parse(a, active_server_update_verifying_key()).is_ok()
                }));
            let docker_img = if manifest.docker_image.is_empty() {
                format!("ghcr.io/briova/envra-server:v{}", manifest.version)
            } else {
                manifest.docker_image.clone()
            };
            Ok(Json(json!({
                "current_version": SERVER_VERSION,
                "latest_version": manifest.version,
                "update_available": update_available,
                "release_notes": manifest.release_notes,
                "published_at": manifest.published_at,
                "runtime": runtime,
                "arch": arch,
                "can_self_update": can_self_update,
                "has_deploy_hook": deploy_hook.is_some(),
                "download_url": asset.map(|a| a.url.clone()),
                "checksum_sha256": asset.map(|a| a.sha256.clone()),
                "docker_image": docker_img,
                "update_command": update_command,
            })))
        }
        Err(err) => Ok(Json(json!({
            "current_version": SERVER_VERSION,
            "latest_version": SERVER_VERSION,
            "update_available": false,
            "release_notes": "",
            "runtime": runtime,
            "arch": arch,
            "can_self_update": false,
            "has_deploy_hook": deploy_hook.is_some(),
            "check_error": err.message,
            "update_command": update_command,
        }))),
    }
}

async fn admin_apply_update(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin = authenticate_admin(&state, &headers).await?;
    let manifest = fetch_server_release_manifest().await?;

    // Mode 1: Webhook / Deploy Hook (Docker Watchtower, Coolify, Render, Railway, etc.)
    if let Ok(hook_url) = std::env::var("ENVRA_DEPLOY_HOOK_URL") {
        let trimmed = hook_url.trim();
        if !trimmed.is_empty() {
            let http = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .build()
                .map_err(|e| ApiError::internal(format!("http client error: {}", e)))?;
            let resp = http
                .post(trimmed)
                .json(&json!({
                    "previous_version": SERVER_VERSION,
                    "target_version": manifest.version,
                    "triggered_by": admin.username,
                }))
                .send()
                .await
                .map_err(|e| ApiError::bad_request(format!("Deploy hook failed: {}", e)))?;
            if !resp.status().is_success() {
                return Err(ApiError::bad_request(format!(
                    "Deploy hook returned HTTP {}",
                    resp.status().as_u16()
                )));
            }
            write_audit_log(
                &state.db,
                &admin,
                "server.update.hook",
                "envra-server",
                &format!("Triggered deploy hook for v{} -> v{}", SERVER_VERSION, manifest.version),
            )
            .await;
            return Ok(Json(json!({
                "ok": true,
                "mode": "deploy_hook",
                "restarting": true,
                "previous_version": SERVER_VERSION,
                "target_version": manifest.version,
            })));
        }
    }

    // Mode 2: Atomic self-replace binary update (Linux VPS systemd / standalone binary)
    let runtime = detect_server_runtime();
    if runtime != "binary" {
        return Err(ApiError::bad_request(
            "In-place binary self-update is not available inside Docker. Run `docker compose pull && docker compose up -d` or configure ENVRA_DEPLOY_HOOK_URL.",
        ));
    }
    let arch = current_arch_tag();
    let asset = manifest.assets.get(&arch).ok_or_else(|| {
        ApiError::bad_request(format!(
            "No prebuilt envra-server binary found for architecture '{}' in release v{}.",
            arch, manifest.version
        ))
    })?;
    if !is_newer_semver(&manifest.version, SERVER_VERSION) {
        return Err(ApiError::bad_request("No newer binary release is available."));
    }
    let proof = BinaryUpdateProof::parse(asset, active_server_update_verifying_key())?;
    let exe_path = std::env::current_exe()
        .map_err(|e| ApiError::internal(format!("cannot locate current executable: {}", e)))?;
    let exe_dir = exe_path
        .parent()
        .ok_or_else(|| ApiError::internal("executable has no parent directory"))?;

    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(90))
        .user_agent(format!("envra-server/{}", SERVER_VERSION))
        .build()
        .map_err(|e| ApiError::internal(format!("http client error: {}", e)))?;
    let mut dl_resp = http
        .get(&asset.url)
        .send()
        .await
        .map_err(|e| ApiError::bad_request(format!("Failed to download update binary: {}", e)))?;
    if !dl_resp.status().is_success() {
        return Err(ApiError::bad_request(format!(
            "Update binary download failed with HTTP {}",
            dl_resp.status().as_u16()
        )));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = dl_resp
        .chunk()
        .await
        .map_err(|e| ApiError::bad_request(format!("Failed reading update binary: {}", e)))?
    {
        if chunk.len() > MAX_UPDATE_BYTES - bytes.len() {
            return Err(ApiError::bad_request("Update exceeds the 200 MiB limit."));
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() {
        return Err(ApiError::bad_request("Downloaded update binary is empty."));
    }
    let actual_sha = proof.verify(&bytes)?;

    // Atomic stage & replace on Unix
    let tmp_path = exe_dir.join(format!(".envra-server.new.{}", uuid::Uuid::new_v4()));
    std::fs::write(&tmp_path, &bytes)
        .map_err(|e| ApiError::internal(format!("Failed writing staged binary (is directory writable?): {}", e)))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| ApiError::internal(format!("Failed setting executable bit: {}", e)))?;
    }
    std::fs::rename(&tmp_path, &exe_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        ApiError::internal(format!("Failed atomically replacing executable: {}", e))
    })?;

    write_audit_log(
        &state.db,
        &admin,
        "server.update",
        "envra-server",
        &format!(
            "Updated envra-server binary v{} -> v{} (sha256={})",
            SERVER_VERSION,
            manifest.version,
            &actual_sha[..12]
        ),
    )
    .await;

    // Schedule graceful restart after HTTP response flushes
    let skip_exit = std::env::var("ENVRA_TEST_SKIP_SELF_RESTART").ok().as_deref() == Some("1");
    if !skip_exit {
        let exe_for_restart = exe_path.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(450)).await;
            if std::env::var("INVOCATION_ID").is_ok() {
                // Under systemd with Restart=always, exiting cleanly immediately boots the new binary.
                std::process::exit(0);
            } else {
                // Standalone process: hand off to tiny shell helper that waits for this PID to exit then launches new binary.
                let pid = std::process::id();
                let args: Vec<String> = std::env::args().skip(1).collect();
                let mut cmd = std::process::Command::new("/bin/sh");
                cmd.arg("-c")
                    .arg("PID=$1; EXE=$2; shift 2; while kill -0 \"$PID\" 2>/dev/null; do sleep 0.15; done; exec \"$EXE\" \"$@\"")
                    .arg("envra-restart")
                    .arg(pid.to_string())
                    .arg(&exe_for_restart)
                    .args(&args);
                let _ = cmd.spawn();
                std::process::exit(0);
            }
        });
    }

    Ok(Json(json!({
        "ok": true,
        "mode": "binary",
        "restarting": !skip_exit,
        "previous_version": SERVER_VERSION,
        "target_version": manifest.version,
        "sha256": actual_sha,
    })))
}

async fn admin_storage_summary(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _admin = authenticate_admin(&state, &headers).await?;
    let total_blobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM blobs")
        .fetch_one(&state.db)
        .await?;
    let total_bytes: i64 =
        sqlx::query_scalar("SELECT COALESCE(SUM(ciphertext_size), 0) FROM blobs")
            .fetch_one(&state.db)
            .await?;
    let rows = sqlx::query(
        "SELECT b.uploader_user_id AS user_id,
                COALESCE(u.account, b.uploader_user_id) AS account,
                COALESCE(u.display_name, b.uploader_user_id) AS display_name,
                COUNT(*) AS blob_count,
                COALESCE(SUM(b.ciphertext_size), 0) AS total_bytes
         FROM blobs b
         LEFT JOIN users u ON u.user_id = b.uploader_user_id
         GROUP BY b.uploader_user_id
         ORDER BY total_bytes DESC
         LIMIT 50",
    )
    .fetch_all(&state.db)
    .await?;

    let top_users: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "user_id": r.get::<String, _>("user_id"),
                "account": r.get::<String, _>("account"),
                "display_name": r.get::<String, _>("display_name"),
                "blob_count": r.get::<i64, _>("blob_count"),
                "total_bytes": r.get::<i64, _>("total_bytes"),
            })
        })
        .collect();
    let settings = load_server_settings(&state.db).await?;

    Ok(Json(json!({
        "total_blobs": total_blobs,
        "total_bytes": total_bytes,
        "max_blob_size_mb": settings.max_blob_size_mb,
        "user_storage_quota_mb": settings.user_storage_quota_mb,
        "blob_retention_days": settings.blob_retention_days,
        "top_users": top_users,
    })))
}

#[derive(Deserialize, Default)]
struct PruneStorageRequest {
    #[serde(default)]
    older_than_days: Option<u64>,
}

async fn admin_storage_prune(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<PruneStorageRequest>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin = authenticate_admin(&state, &headers).await?;
    let settings = load_server_settings(&state.db).await?;
    let days = body
        .and_then(|b| b.0.older_than_days)
        .unwrap_or(settings.blob_retention_days);
    let cutoff_ms = Utc::now().timestamp_millis() - (days as i64) * 86_400_000;

    let expired_ids: Vec<String> = sqlx::query_scalar(
        "SELECT blob_id FROM blobs WHERE created_at_ms < ?1 AND ciphertext_b64 = '__disk__'",
    )
    .bind(cutoff_ms)
    .fetch_all(&state.db)
    .await?;
    let freed_bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(ciphertext_size), 0) FROM blobs WHERE created_at_ms < ?1",
    )
    .bind(cutoff_ms)
    .fetch_one(&state.db)
    .await?;
    let res = sqlx::query("DELETE FROM blobs WHERE created_at_ms < ?1")
        .bind(cutoff_ms)
        .execute(&state.db)
        .await?;
    for bid in expired_ids {
        crate::remove_disk_blob(&bid);
    }

    write_audit_log(
        &state.db,
        &admin,
        "storage.prune",
        "blobs",
        &format!(
            "Pruned {} encrypted blob(s) older than {} day(s), freed {} bytes",
            res.rows_affected(),
            days,
            freed_bytes
        ),
    )
    .await;

    Ok(Json(json!({
        "deleted_blobs": res.rows_affected(),
        "freed_bytes": freed_bytes,
        "older_than_days": days,
    })))
}

async fn admin_list_audit_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _admin = authenticate_admin(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT log_id, admin_id, admin_username, action, target, detail, created_at_ms
         FROM audit_logs
         ORDER BY created_at_ms DESC
         LIMIT 150",
    )
    .fetch_all(&state.db)
    .await?;

    let logs: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "log_id": r.get::<String, _>("log_id"),
                "admin_id": r.get::<String, _>("admin_id"),
                "admin_username": r.get::<String, _>("admin_username"),
                "action": r.get::<String, _>("action"),
                "target": r.get::<String, _>("target"),
                "detail": r.get::<String, _>("detail"),
                "created_at_ms": r.get::<i64, _>("created_at_ms"),
            })
        })
        .collect();
    Ok(Json(json!({ "logs": logs })))
}

async fn admin_list_reports(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _admin = authenticate_admin(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT report_id, reporter_user_id, reporter_account, target_kind, target_id, target_title,
                reason, details, excerpt, status, resolved_by_admin, resolved_at_ms, created_at_ms
         FROM reports
         ORDER BY CASE WHEN status = 'open' THEN 0 ELSE 1 END, created_at_ms DESC
         LIMIT 200",
    )
    .fetch_all(&state.db)
    .await?;

    let reports: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "report_id": r.get::<String, _>("report_id"),
                "reporter_user_id": r.get::<String, _>("reporter_user_id"),
                "reporter_account": r.get::<String, _>("reporter_account"),
                "target_kind": r.get::<String, _>("target_kind"),
                "target_id": r.get::<String, _>("target_id"),
                "target_title": r.get::<String, _>("target_title"),
                "reason": r.get::<String, _>("reason"),
                "details": r.get::<String, _>("details"),
                "excerpt": r.get::<String, _>("excerpt"),
                "status": r.get::<String, _>("status"),
                "resolved_by_admin": r.get::<Option<String>, _>("resolved_by_admin"),
                "resolved_at_ms": r.get::<Option<i64>, _>("resolved_at_ms"),
                "created_at_ms": r.get::<i64, _>("created_at_ms"),
            })
        })
        .collect();
    Ok(Json(json!({ "reports": reports })))
}

#[derive(Deserialize)]
struct AdminUpdateReportRequest {
    status: String,
}

async fn admin_update_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(report_id): Path<String>,
    Json(req): Json<AdminUpdateReportRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin = authenticate_admin(&state, &headers).await?;
    let status = req.status.trim().to_ascii_lowercase();
    if !matches!(status.as_str(), "open" | "resolved" | "dismissed") {
        return Err(ApiError::bad_request("status must be open, resolved, or dismissed"));
    }
    let now = Utc::now().timestamp_millis();
    let res = sqlx::query(
        "UPDATE reports SET status = ?1, resolved_by_admin = ?2, resolved_at_ms = ?3 WHERE report_id = ?4",
    )
    .bind(&status)
    .bind(&admin.username)
    .bind(if status == "open" { None } else { Some(now) })
    .bind(&report_id)
    .execute(&state.db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("report not found"));
    }
    write_audit_log(
        &state.db,
        &admin,
        "report.update",
        &report_id,
        &format!("Marked report as {}", status),
    )
    .await;
    Ok(Json(json!({ "ok": true, "report_id": report_id, "status": status })))
}

async fn admin_list_feedback(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _admin = authenticate_admin(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT feedback_id, user_id, user_account, message, app_version, created_at_ms
         FROM feedback
         ORDER BY created_at_ms DESC
         LIMIT 150",
    )
    .fetch_all(&state.db)
    .await?;
    let items: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "feedback_id": r.get::<String, _>("feedback_id"),
                "user_id": r.get::<String, _>("user_id"),
                "user_account": r.get::<String, _>("user_account"),
                "message": r.get::<String, _>("message"),
                "app_version": r.get::<String, _>("app_version"),
                "created_at_ms": r.get::<i64, _>("created_at_ms"),
            })
        })
        .collect();
    Ok(Json(json!({ "feedback": items })))
}
