//! The Worker replays the same request, response and error vectors with local D1.
use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use envra_server::{build_router, init_sqlite_pool, AppState};
use reqwest::{Client, RequestBuilder};
use serde_json::{json, Value};
use tokio::sync::RwLock;

async fn success(request: RequestBuilder) -> Value {
    let response = request.send().await.unwrap();
    assert_eq!(response.status(), 200, "{}", response.url());
    response.json().await.unwrap()
}

async fn check_error(request: RequestBuilder, expected: &Value) -> String {
    let response = request.send().await.unwrap();
    assert_eq!(response.status().as_u16(), expected["status"].as_u64().unwrap() as u16,
        "{}", response.url());
    let mut body: Value = response.json().await.unwrap();
    let error = body.as_object_mut().unwrap().remove("error").unwrap();
    assert_eq!(body, json!({ "code": expected["code"] }));
    assert!(!error.as_str().unwrap().is_empty());
    error.as_str().unwrap().to_owned()
}

fn blob_request(http: &Client, base: &str, token: &str, v: &Value) -> RequestBuilder {
    let url = format!("{base}{}", v["path"].as_str().unwrap());
    let req = if let Some(body) = v.get("json") {
        http.post(url).json(body)
    } else if let Some(raw) = v["raw_b64"].as_str() {
        http.post(url).header("content-type", "application/octet-stream")
            .body(B64.decode(raw).unwrap())
    } else if let Some(size) = v["byte_count"].as_u64() {
        http.post(url).header("content-type", "application/octet-stream")
            .body(vec![0u8; size as usize])
    } else {
        http.get(url)
    };
    let req = req.bearer_auth(token);
    match v["header_sha256"].as_str() {
        Some(hash) => req.header("x-blob-sha256", hash),
        None => req,
    }
}

#[tokio::test]
async fn legacy_dm_reuse_prefers_app_envelopes_then_creation_time_and_id() {
    let db = init_sqlite_pool(":memory:").await.unwrap();
    sqlx::raw_sql(
        "INSERT INTO users(user_id,account,display_name,password_hash,account_identity_pk_b64,created_at_ms)
            VALUES ('alice','alice','Alice','test','pk',0), ('bob','bob','Bob','test','pk',0);
         INSERT INTO sessions VALUES ('tok_alice','alice','mac',0), ('tok_bob','bob','phone',0);
         INSERT INTO rooms(room_id,group_id,room_kind,created_by_user_id,created_at_ms,is_system)
            VALUES ('system','s','dm','alice',1,1), ('extra','x','dm','alice',2,0),
                   ('z','old','dm','alice',3,0), ('a','new','dm','bob',4,0);
         INSERT INTO mls_groups(group_id,room_id,current_epoch,next_seq_id)
            VALUES ('s','system',1,2), ('x','extra',1,2), ('old','z',2,2), ('new','a',7,2);
         INSERT INTO room_members SELECT room_id,'alice',0 FROM rooms;
         INSERT INTO room_members SELECT room_id,'bob',0 FROM rooms;
         INSERT INTO room_members VALUES ('extra','carol',0);
         INSERT INTO envelopes(envelope_id,group_id,epoch,seq_id,sender_endpoint_id,msg_type,ciphertext_b64,created_at_ms)
            SELECT group_id,group_id,current_epoch,1,'alice:mac',
                   CASE WHEN group_id='old' THEN 'commit' ELSE 'app' END,'dGVzdA==',5
            FROM mls_groups;",
    )
    .execute(&db)
    .await
    .unwrap();
    let state = AppState {
        db: db.clone(),
        ws_hub: Arc::new(RwLock::new(Default::default())),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/rooms", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });
    let http = Client::builder().no_proxy().build().unwrap();
    let reuse = |user: &str, peer: &str| {
        success(http.post(&url).bearer_auth(format!("tok_{user}")).json(&json!({
            "room_kind":"dm", "room_id":"unused", "group_id":"unused",
            "member_user_ids":[peer], "initial_welcome_targets":[]
        })))
    };
    for (user, peer) in [("alice", "bob"), ("bob", "alice")] {
        let room = reuse(user, peer).await;
        assert_eq!(room["room_id"], "a");
        assert_eq!(room["group_id"], "new");
        assert_eq!(room["current_epoch"], 7);
    }
    sqlx::query("UPDATE envelopes SET msg_type = 'app' WHERE group_id = 'old'")
        .execute(&db).await.unwrap();
    assert_eq!(reuse("alice", "bob").await["room_id"], "z");
    sqlx::query("UPDATE rooms SET created_at_ms = 3 WHERE room_id = 'a'")
        .execute(&db).await.unwrap();
    assert_eq!(reuse("alice", "bob").await["room_id"], "a");
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM rooms")
        .fetch_one(&db).await.unwrap(), 4);
    server.abort();
}

#[tokio::test]
async fn login_device_endorsement_and_binary_legacy_blobs() {
    let vectors: Value = serde_json::from_str(include_str!("relay_contract.json")).unwrap();
    let db = init_sqlite_pool(":memory:").await.unwrap();
    sqlx::query("INSERT OR REPLACE INTO server_settings VALUES ('max_blob_size_mb', '1', 0)")
        .execute(&db).await.unwrap();
    let state = AppState {
        db: db.clone(),
        ws_hub: Arc::new(RwLock::new(Default::default())),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });
    let http = Client::builder().no_proxy().build().unwrap();
    for v in vectors["authorization_failures"].as_array().unwrap() {
        let mut req = http.get(format!("{base}{}", v["path"].as_str().unwrap()));
        if let Some(token) = v["token"].as_str() {
            req = req.bearer_auth(token);
        }
        check_error(req, v).await;
    }
    let account = &vectors["account"];
    let registration = success(http.post(format!("{base}/v1/auth/register")).json(account)).await;
    let login = |overrides: &Value| {
        let mut credentials = account.clone();
        credentials.as_object_mut().unwrap().extend(overrides.as_object().unwrap().clone());
        http.post(format!("{base}/v1/auth/login")).json(&credentials)
    };
    let mut errors = Vec::new();
    for v in vectors["login_failures"].as_array().unwrap() {
        errors.push(check_error(login(&v["override"]), v).await);
    }
    assert_eq!(errors[0], errors[1], "unknown account and wrong password must look alike");
    let mut auth = success(login(&json!({ "account_identity_pk_b64": "b3RoZXI=" }))).await;
    let uid = auth.as_object_mut().unwrap().remove("user_id").unwrap();
    let token = auth.as_object_mut().unwrap().remove("token").unwrap();
    assert_eq!(auth, vectors["auth_response"]);
    assert_eq!(uid, registration["user_id"]);
    assert_ne!(token, registration["token"]);
    let token = token.as_str().unwrap();
    let uid = uid.as_str().unwrap();
    assert!(!token.is_empty());

    let mut cert = vectors["certificate"].clone();
    cert["user_id"] = json!(uid);
    let upload = |subject: &Value| {
        http.post(format!("{base}/v1/key-packages")).bearer_auth(token).json(&json!({
            "endpoint_id": format!("{}:{}", uid, cert["device_id"].as_str().unwrap()),
            "key_packages_b64": [],
            "device_cert": subject,
        }))
    };
    for field in ["device_id", "user_id"] {
        let mut invalid = cert.clone();
        invalid[field] = json!("other");
        check_error(upload(&invalid), &vectors["invalid_subject"]).await;
    }
    assert_eq!(success(upload(&cert)).await, vectors["certificate_only_upload"]);
    let devices = http.get(format!("{base}/v1/users/{uid}/devices")).bearer_auth(token);
    assert_eq!(success(devices).await, json!([{
        "user_id": uid, "device_id": cert["device_id"], "platform": account["platform"],
        "device_mls_sig_pk_b64": cert["device_mls_sig_pk_b64"], "device_cert": cert,
    }]));

    for v in vectors["uploads"].as_array().unwrap() {
        let mut metadata = success(blob_request(&http, &base, token, v)).await;
        let id = metadata.as_object_mut().unwrap().remove("blob_id").unwrap();
        assert_eq!(metadata, v["response"]);
        let path = format!("{base}/v1/blobs/{}", id.as_str().unwrap());
        let raw = http.get(format!("{path}/raw")).bearer_auth(token).send().await.unwrap();
        assert_eq!(raw.status(), 200);
        assert_eq!(raw.headers()["content-type"], "application/octet-stream");
        assert_eq!(raw.headers()["x-blob-sha256"], metadata["sha256"].as_str().unwrap());
        assert_eq!(B64.encode(raw.bytes().await.unwrap()), v["download_b64"]);
        metadata["blob_id"] = id;
        metadata["ciphertext_b64"] = v["download_b64"].clone();
        assert_eq!(success(http.get(path).bearer_auth(token)).await, metadata);
    }
    for v in vectors["blob_failures"].as_array().unwrap() {
        check_error(blob_request(&http, &base, token, v), v).await;
    }
    sqlx::query("UPDATE users SET is_disabled = 1 WHERE user_id = ?1")
        .bind(uid).execute(&db).await.unwrap();
    check_error(login(&json!({})), &vectors["disabled_login"]).await;
    server.abort();
}
