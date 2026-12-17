//! Both the raw and legacy JSON routes use bounded buffers. No database
//! connection is held while waiting for the next network or filesystem read.
use super::{
    admin, authenticate_principal, blob_disk_dir, ApiError, AppState, RateLimiter,
    MAX_BLOB_BODY_BYTES,
};
use axum::{
    body::{Body, Bytes},
    extract::{Extension, OriginalUri, Path, State},
    http::{header, HeaderMap, StatusCode},
    response::Response,
    Json,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use envra_proto::{new_prefixed_id, UploadBlobRequest, UploadBlobResponse};
use futures_util::{stream, StreamExt};
use sqlx::{Row, SqlitePool};
use std::{io, path::PathBuf, sync::Arc};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncWriteExt},
};

const BLOCK: usize = 48 * 1024; // a multiple of 3, for independent Base64 encoding
const META_LIMIT: usize = 64 * 1024;
const DISK: &str = "__disk__";

fn too_large() -> ApiError {
    ApiError {
        status: StatusCode::PAYLOAD_TOO_LARGE,
        code: Some("payload_too_large"),
        ..ApiError::bad_request("encrypted attachment exceeds server limit")
    }
}

fn invalid() -> ApiError {
    ApiError::bad_request("invalid blob payload")
}

fn quota() -> ApiError {
    ApiError::forbidden("user storage quota exceeded")
}

// Only the ciphertext string can be large. Leave an empty string in its
// place and validate the remaining object with the normal serde DTO.
#[derive(Default)]
struct LegacyUpload {
    metadata: Vec<u8>,
    started: bool,
    ended: bool,
    carry: Vec<u8>,
    escaped: bool,
}

impl LegacyUpload {
    fn decode(&mut self, mut bytes: &[u8]) -> Result<Vec<u8>, ApiError> {
        while !self.started && !bytes.is_empty() {
            let byte = bytes[0];
            bytes = &bytes[1..];
            if byte == b'"' {
                self.started = self
                    .metadata
                    .trim_ascii_end()
                    .strip_suffix(b":")
                    .is_some_and(|key| key.trim_ascii_end().ends_with(br#""ciphertext_b64""#));
            }
            self.metadata.push(byte);
            if self.metadata.len() > META_LIMIT {
                return Err(too_large());
            }
        }
        if !self.ended && self.started {
            let end = bytes.iter().position(|b| *b == b'"').unwrap_or(bytes.len());
            let encoded = &bytes[..end];
            if self.escaped || encoded.contains(&b'\\') {
                // Some JSON encoders escape '/' as '\/'.
                for &byte in encoded {
                    if self.escaped {
                        if byte != b'/' {
                            return Err(invalid());
                        }
                        self.escaped = false;
                    } else if byte == b'\\' {
                        self.escaped = true;
                        continue;
                    }
                    self.carry.push(byte);
                }
            } else {
                self.carry.extend_from_slice(encoded);
            }
            self.ended = end < bytes.len();
            bytes = &bytes[end..];
        }
        if self.metadata.len() + bytes.len() > META_LIMIT {
            return Err(too_large());
        }
        self.metadata.extend_from_slice(bytes);
        // Keep the final quartet until the closing quote. This rejects interior padding.
        let take = if self.ended {
            self.carry.len()
        } else {
            self.carry.len().saturating_sub(1) / 4 * 4
        };
        if !self.ended && self.carry[..take].contains(&b'=') {
            return Err(invalid());
        }
        let decoded = B64.decode(&self.carry[..take]).map_err(|_| invalid())?;
        self.carry.drain(..take);
        Ok(decoded)
    }

    fn finish(self) -> Result<String, ApiError> {
        if !self.ended || self.escaped {
            return Err(invalid());
        }
        let req: UploadBlobRequest =
            serde_json::from_slice(&self.metadata).map_err(|_| invalid())?;
        if !req.ciphertext_b64.is_empty() {
            return Err(invalid());
        }
        Ok(req.sha256)
    }
}

// The unique, unlisted file is staging storage until the metadata insert.
// Drop also runs if the HTTP handler is cancelled while reading the body.
struct PendingBlob {
    file: File,
    path: PathBuf,
    published: bool,
}

impl PendingBlob {
    async fn create(id: String) -> Result<Self, ApiError> {
        tokio::task::spawn_blocking(move || {
            let dir =
                blob_disk_dir().ok_or_else(|| ApiError::internal("blob storage unavailable"))?;
            let path = dir.join(format!("{id}.enc"));
            let file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)
                .map_err(|_| ApiError::internal("cannot create blob file"))?;
            Ok(Self {
                file: File::from_std(file),
                path,
                published: false,
            })
        })
        .await
        .map_err(|_| ApiError::internal("blob storage unavailable"))?
    }
}

impl Drop for PendingBlob {
    fn drop(&mut self) {
        if !self.published {
            if let Err(error) = std::fs::remove_file(&self.path) {
                tracing::warn!(%error, "failed to remove incomplete blob");
            }
        }
    }
}

pub(super) async fn upload(
    State(state): State<AppState>,
    Extension(limiter): Extension<Arc<RateLimiter>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<UploadBlobResponse>, ApiError> {
    let auth = authenticate_principal(&state, &headers).await?;
    if let Err(retry) = limiter.check("blobs", &auth.quota_user_id, 60, 60 * 1000) {
        return Err(ApiError::rate_limited(
            "Too many attachment uploads. Please wait a moment.",
            retry,
        ));
    }
    let settings = admin::load_server_settings(&state.db).await?;
    let raw = uri.path().ends_with("/raw");
    let max = (settings.max_blob_size_mb as usize * 1024 * 1024).min(MAX_BLOB_BODY_BYTES);
    let wire_max = if raw {
        max
    } else {
        max.div_ceil(3) * 4 + META_LIMIT
    };
    let announced = headers
        .get(header::CONTENT_LENGTH)
        .map(|v| {
            v.to_str()
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or_else(invalid)
        })
        .transpose()?;
    if announced.is_some_and(|n| n > wire_max) {
        return Err(too_large());
    }
    let used: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(ciphertext_size), 0) FROM blobs WHERE uploader_user_id = ?1",
    )
    .bind(&auth.quota_user_id)
    .fetch_one(&state.db)
    .await?;
    let quota_bytes = (settings.user_storage_quota_mb * 1024 * 1024) as i64;
    let remaining = quota_bytes.saturating_sub(used).max(0) as usize;
    if remaining == 0 || (raw && announced.is_some_and(|n| n > remaining)) {
        return Err(quota());
    }

    let blob_id = new_prefixed_id("blb");
    let mut pending = PendingBlob::create(blob_id.clone()).await?;
    let mut stream = body.into_data_stream();
    let mut legacy = LegacyUpload::default();
    let (mut wire, mut size) = (0usize, 0usize);
    while let Some(data) = stream.next().await {
        let data = data.map_err(|_| invalid())?;
        wire = wire.saturating_add(data.len());
        if wire > wire_max {
            return Err(too_large());
        }
        for block in data.chunks(BLOCK) {
            let decoded;
            let bytes = if raw {
                block
            } else {
                decoded = legacy.decode(block)?;
                &decoded
            };
            size += bytes.len();
            if size > max {
                return Err(too_large());
            }
            if size > remaining {
                return Err(quota());
            }
            pending
                .file
                .write_all(bytes)
                .await
                .map_err(|_| ApiError::internal("blob write failed"))?;
        }
    }
    if size == 0 || announced.is_some_and(|n| n != wire) {
        return Err(invalid());
    }
    let sha256 = if raw {
        headers
            .get("x-blob-sha256")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim()
            .to_owned()
    } else {
        legacy.finish()?
    };
    if sha256.len() > 1024 || !sha256.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        return Err(invalid());
    }
    pending
        .file
        .flush()
        .await
        .map_err(|_| ApiError::internal("blob write failed"))?;

    // Do not let disconnecting between the SQLite commit and disarming Drop
    // delete the file behind a committed row. Recheck quota in the insert.
    tokio::spawn(async move {
        let mut staged = pending;
        let result = sqlx::query(
            "INSERT INTO blobs(blob_id,uploader_user_id,sha256,ciphertext_size,ciphertext_b64,created_at_ms)
             SELECT ?1,?2,?3,?4,?5,?6 WHERE
             (SELECT COALESCE(SUM(ciphertext_size),0) FROM blobs WHERE uploader_user_id=?2) + ?4 <= ?7"
        ).bind(&blob_id).bind(auth.quota_user_id).bind(&sha256).bind(size as i64)
            .bind(DISK).bind(chrono::Utc::now().timestamp_millis()).bind(quota_bytes)
            .execute(&state.db).await?;
        if result.rows_affected() != 1 { return Err(quota()); }
        staged.published = true;
        Ok(Json(UploadBlobResponse { blob_id, ciphertext_size: size, sha256 }))
    }).await.map_err(|_| ApiError::internal("blob publication failed"))?
}

enum Source {
    Disk(File, usize),
    // Existing relays may have stored a large Base64 value in SQLite.
    Inline(SqlitePool, String, usize, usize),
}

impl Source {
    async fn next(&mut self, raw: bool) -> io::Result<Option<Bytes>> {
        match self {
            Self::Disk(file, remaining) => {
                if *remaining == 0 {
                    return Ok(None);
                }
                let mut buf = vec![0; BLOCK.min(*remaining)];
                file.read_exact(&mut buf).await?;
                *remaining -= buf.len();
                Ok(Some(if raw {
                    buf.into()
                } else {
                    B64.encode(buf).into()
                }))
            }
            Self::Inline(pool, id, offset, length) => {
                if *offset == *length {
                    return Ok(None);
                }
                let n = (BLOCK / 3 * 4).min(*length - *offset);
                let encoded: String = sqlx::query_scalar(
                    "SELECT substr(ciphertext_b64, ?2, ?3) FROM blobs WHERE blob_id = ?1",
                )
                .bind(&*id)
                .bind((*offset + 1) as i64)
                .bind(n as i64)
                .fetch_one(&*pool)
                .await
                .map_err(io::Error::other)?;
                if encoded.len() != n {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                *offset += n;
                let decoded = B64.decode(&encoded).map_err(io::Error::other)?;
                Ok(Some(if raw { decoded.into() } else { encoded.into() }))
            }
        }
    }
}

pub(super) async fn download(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(blob_id): Path<String>,
) -> Result<Response, ApiError> {
    authenticate_principal(&state, &headers).await?;
    let raw = uri.path().ends_with("/raw");
    let row = sqlx::query(
        "SELECT ciphertext_b64=?2 AS on_disk, length(ciphertext_b64) AS encoded_len, sha256, ciphertext_size
         FROM blobs WHERE blob_id=?1"
    ).bind(&blob_id).bind(DISK).fetch_optional(&state.db).await?
        .ok_or_else(|| ApiError::not_found("blob not found"))?;
    let size: i64 = row.get("ciphertext_size");
    let sha256: String = row.get("sha256");
    let disk: bool = row.get("on_disk");
    let source = if disk {
        let dir = blob_disk_dir().ok_or_else(|| ApiError::internal("blob storage unavailable"))?;
        let file = File::open(dir.join(format!("{blob_id}.enc")))
            .await
            .map_err(|_| ApiError::not_found("blob file missing from storage"))?;
        if file
            .metadata()
            .await
            .map_err(|_| ApiError::internal("cannot stat blob"))?
            .len()
            != size as u64
        {
            return Err(ApiError::internal("incomplete blob file"));
        }
        Source::Disk(file, size as usize)
    } else {
        Source::Inline(
            state.db,
            blob_id.clone(),
            0,
            row.get::<i64, _>("encoded_len") as usize,
        )
    };
    let chunks = stream::try_unfold(source, move |mut src| async move {
        Ok::<_, io::Error>(src.next(raw).await?.map(|block| (block, src)))
    });
    let mut builder = Response::builder();
    let body = if raw {
        builder = builder
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header("x-blob-sha256", sha256);
        if disk {
            builder = builder.header(header::CONTENT_LENGTH, size);
        }
        Body::from_stream(chunks)
    } else {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        let metadata =
            serde_json::json!({"blob_id":blob_id,"sha256":sha256,"ciphertext_size":size});
        let mut prefix = metadata.to_string();
        prefix.pop();
        prefix.push_str(r#","ciphertext_b64":""#);
        let start = stream::once(async move { Ok::<Bytes, io::Error>(prefix.into()) });
        let end = stream::once(async { Ok::<_, io::Error>(Bytes::from_static(br#""}"#)) });
        Body::from_stream(start.chain(chunks).chain(end))
    };
    builder
        .body(body)
        .map_err(|_| ApiError::internal("invalid blob headers"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_payload_handles_split_fields_padding_and_escaped_slashes() {
        for n in [1, 2, 3, 4, 100] {
            let bytes = vec![255; n];
            let encoded = B64.encode(&bytes).replace('/', r#"\/"#);
            for payload in [
                format!(r#"{{"sha256":"opaque","ciphertext_b64" : "{encoded}"}}"#),
                format!(r#"{{"ciphertext_b64":"{encoded}", "sha256":"opaque"}}"#),
            ] {
                for chunk in [1, 3, 7, 32] {
                    let mut parser = LegacyUpload::default();
                    let mut actual = Vec::new();
                    for part in payload.as_bytes().chunks(chunk) {
                        actual.extend(parser.decode(part).unwrap());
                    }
                    assert_eq!(actual, bytes);
                    assert_eq!(parser.finish().unwrap(), "opaque");
                }
            }
        }
        let mut parser = LegacyUpload::default();
        assert!(parser
            .decode(br#"{"ciphertext_b64":"YQ==YQ==","sha256":"s"}"#)
            .is_err());
    }

    #[tokio::test]
    async fn unlisted_staging_file_is_removed_on_drop() {
        let staged = PendingBlob::create(new_prefixed_id("blb")).await.unwrap();
        let path = staged.path.clone();
        assert!(path.exists());
        drop(staged);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn stream_limits_cleanup_and_legacy_downloads() {
        let db = crate::init_sqlite_pool(":memory:").await.unwrap();
        sqlx::raw_sql(
            "INSERT INTO users(user_id,account,display_name,password_hash,account_identity_pk_b64,created_at_ms)
             VALUES ('u','u','test','unused','unused',0);
             INSERT INTO sessions(token,user_id,device_id,created_at_ms) VALUES ('tok_test','u','d',0);
             INSERT OR REPLACE INTO server_settings VALUES ('max_blob_size_mb','1',0);",
        ).execute(&db).await.unwrap();
        let state = AppState {
            db: db.clone(),
            ws_hub: Default::default(),
        };
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, "Bearer tok_test".parse().unwrap());
        let post = |route: &str, body| {
            upload(
                State(state.clone()),
                Extension(Arc::new(RateLimiter::new())),
                OriginalUri(route.parse().unwrap()),
                headers.clone(),
                body,
            )
        };
        let get = |id: &str, raw| {
            download(
                State(state.clone()),
                OriginalUri(
                    if raw {
                        "/v1/blobs/id/raw"
                    } else {
                        "/v1/blobs/id"
                    }
                    .parse()
                    .unwrap(),
                ),
                headers.clone(),
                Path(id.to_string()),
            )
        };
        let large = stream::iter((0..17).map(|_| Ok::<_, io::Error>(Bytes::from(vec![7; 65536]))));
        assert_eq!(
            post("/v1/blobs/raw", Body::from_stream(large))
                .await
                .unwrap_err()
                .status,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let broken = stream::iter([
            Ok(Bytes::from_static(b"part")),
            Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
        ]);
        assert_eq!(
            post("/v1/blobs/raw", Body::from_stream(broken))
                .await
                .unwrap_err()
                .status,
            StatusCode::BAD_REQUEST
        );
        sqlx::query(
            "CREATE TRIGGER fail BEFORE INSERT ON blobs BEGIN SELECT RAISE(ABORT,'fail'); END",
        )
        .execute(&db)
        .await
        .unwrap();
        assert_eq!(
            post("/v1/blobs/raw", Body::from("data"))
                .await
                .unwrap_err()
                .status,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        sqlx::query("DROP TRIGGER fail").execute(&db).await.unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM blobs")
                .fetch_one(&db)
                .await
                .unwrap(),
            0
        );

        let data = vec![188; 1024 * 1024];
        let encoded = B64.encode(&data);
        let json = serde_json::json!({"sha256":"opaque","ciphertext_b64":encoded}).to_string();
        let published = post("/v1/blobs", Body::from(json)).await.unwrap().0;
        assert_eq!(published.ciphertext_size, data.len());
        sqlx::query("INSERT INTO blobs VALUES ('legacy','u','opaque',?1,?2,0)")
            .bind(encoded.len() as i64)
            .bind(&encoded)
            .execute(&db)
            .await
            .unwrap();
        for id in [&published.blob_id[..], "legacy"] {
            let response = get(id, true).await.unwrap();
            assert_eq!(response.headers()["x-blob-sha256"], "opaque");
            let mut blocks = response.into_body().into_data_stream();
            let mut actual = Vec::new();
            while let Some(block) = blocks.next().await {
                let block = block.unwrap();
                assert!(block.len() <= BLOCK);
                actual.extend_from_slice(&block);
            }
            assert_eq!(actual, data);
            let json = get(id, false).await.unwrap();
            let bytes = axum::body::to_bytes(json.into_body(), 2 * 1024 * 1024)
                .await
                .unwrap();
            let dto: envra_proto::BlobDto = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(dto.ciphertext_b64, encoded);
        }
        crate::remove_disk_blob(&published.blob_id);
    }
}
