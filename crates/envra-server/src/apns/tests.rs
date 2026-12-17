use super::*;
use crate::{build_router_with_apns, init_sqlite_pool};
use axum::{extract::Path, http::Version, routing::post, Router};
use reqwest::Client;
use ring::signature::{KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
use tokio::time::timeout;

fn provider(endpoint: &str) -> Provider {
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
        .unwrap();
    let key = format!(
        "-----BEGIN PRIVATE KEY-----\\n{}\\n-----END PRIVATE KEY-----",
        STANDARD.encode(doc)
    );
    Provider::new(
        "sandbox",
        endpoint,
        "TEAM123456",
        "app.envra.client",
        "KEY1234567",
        &key,
    )
    .unwrap()
}

#[test]
fn provider_caches_and_rotates_verifiable_es256_tokens() {
    let provider = provider("http://127.0.0.1");
    let jwt = provider.jwt(100).unwrap();
    assert_eq!(provider.jwt(3099).unwrap(), jwt);
    assert_ne!(provider.jwt(3100).unwrap(), jwt);
    let (message, signature) = jwt.rsplit_once('.').unwrap();
    let (header, claims) = message.split_once('.').unwrap();
    let decode = |part: &str| {
        serde_json::from_slice::<Value>(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
    };
    assert_eq!(decode(header), json!({"alg":"ES256", "kid":"KEY1234567"}));
    assert_eq!(decode(claims), json!({"iss":"TEAM123456", "iat":100}));
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, provider.key.public_key())
        .verify(
            message.as_bytes(),
            &URL_SAFE_NO_PAD.decode(signature).unwrap(),
        )
        .unwrap();
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

struct Fixture {
    db: SqlitePool,
    relay: String,
    http: Client,
}

impl Fixture {
    async fn new(provider: Provider) -> Self {
        let db = init_sqlite_pool(":memory:").await.unwrap();
        for id in ["a", "b", "other"] {
            sqlx::query("INSERT INTO users(user_id, account, display_name, password_hash, account_identity_pk_b64, created_at_ms)
                         VALUES(?1, ?1, ?1, '', '', 1)")
                .bind(id).execute(&db).await.unwrap();
            sqlx::query("INSERT INTO devices VALUES(?1, ?2, 'iPhone', 'ios', '', '', 1, NULL)")
                .bind(format!("dev_{id}"))
                .bind(id)
                .execute(&db)
                .await
                .unwrap();
            sqlx::query("INSERT INTO sessions VALUES(?1, ?2, ?3, ?4)")
                .bind(hash_session_token(id))
                .bind(id)
                .bind(format!("dev_{id}"))
                .bind(Utc::now().timestamp_millis())
                .execute(&db)
                .await
                .unwrap();
        }
        sqlx::raw_sql(
            "INSERT INTO rooms(room_id, group_id, room_kind, created_by_user_id, created_at_ms)
             VALUES ('room', 'group', 'channel', 'a', 1);
             INSERT INTO room_members VALUES('room','a',1), ('room','b',1);
             INSERT INTO mls_groups VALUES('group','room',1,1,NULL);
             INSERT INTO bot_relay_tokens VALUES('btok_bot','bot','botdev','a','room','group',1,NULL);"
        ).execute(&db).await.unwrap();
        let service = Service::new(&db, vec![provider]);
        let state = AppState {
            db: db.clone(),
            ws_hub: Default::default(),
        };
        let relay = serve(build_router_with_apns(state, service)).await;
        let http = Client::builder().no_proxy().build().unwrap();
        Self { db, relay, http }
    }

    fn put(&self, who: &str, token: &str, muted: bool) -> reqwest::RequestBuilder {
        self.http
            .put(format!("{}/v1/devices/push", self.relay))
            .bearer_auth(who)
            .json(
                &json!({"token":token, "environment":"sandbox", "language":"zh",
                "muted_room_ids":if muted { vec!["room"] } else { vec![] }}),
            )
    }

    async fn register(&self, who: &str, token: &str, muted: bool) {
        self.put(who, token, muted)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }

    fn message(&self, who: &str, push: Value, silent: bool) -> reqwest::RequestBuilder {
        self.http.post(format!("{}/v1/groups/group/messages", self.relay)).bearer_auth(who)
            .json(&json!({"epoch":1, "sender_endpoint_id":format!("{who}:sender"), "ciphertext_b64":"sealed",
                "is_silent":silent, "push":push}))
    }

    async fn tokens(&self) -> Vec<String> {
        sqlx::query_scalar("SELECT device_id FROM push_tokens ORDER BY device_id")
            .fetch_all(&self.db)
            .await
            .unwrap()
    }
}

fn job() -> Job {
    Job {
        room: "room".into(),
        sender: "a".into(),
        owner_device: None,
        envelope: "env_1".into(),
        sent_ms: Utc::now().timestamp_millis(),
        mention_exceptions: HashSet::new(),
    }
}

#[tokio::test]
async fn alerts_follow_the_registered_device_language() {
    let f = Fixture::new(provider("http://127.0.0.1")).await;
    let register = |language: &str| {
        f.http
            .put(format!("{}/v1/devices/push", f.relay))
            .bearer_auth("b")
            .json(&json!({
                "token": "ab".repeat(32), "environment": "sandbox",
                "language": language, "muted_room_ids": []
            }))
    };
    assert_eq!(register("fr").send().await.unwrap().status(), 400);
    for language in ["en", "zh", "zh-Hant", "ja", "ko", "es"] {
        assert_eq!(register(language).send().await.unwrap().status(), 200);
        let recipient = job().recipients(&f.db).await.unwrap().pop().unwrap();
        assert_eq!(recipient.language, language);
        assert_eq!(
            job().payload(&recipient)["aps"]["alert"],
            json!({"title":"Envra","body":ALERT_BODIES[language]})
        );
    }
}

#[tokio::test]
async fn desktop_agent_can_reach_its_owners_phone_but_not_its_source() {
    let f = Fixture::new(provider("http://127.0.0.1")).await;
    f.register("a", &"ab".repeat(32), false).await;
    let mut delivery = job();
    assert!(delivery.recipients(&f.db).await.unwrap().is_empty());
    delivery.owner_device = Some("desktop".into());
    assert_eq!(
        delivery.recipients(&f.db).await.unwrap()[0].device_id,
        "dev_a"
    );
    delivery.owner_device = Some("dev_a".into());
    assert!(delivery.recipients(&f.db).await.unwrap().is_empty());
}

#[tokio::test]
async fn registration_is_bound_to_live_sessions_and_moves_between_accounts() {
    let f = Fixture::new(provider("http://127.0.0.1")).await;
    let info = f
        .http
        .get(format!("{}/v1/server/info", f.relay))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(info["apns_environments"], json!(["sandbox"]));
    let token = "ab".repeat(32);
    let unavailable = f
        .http
        .put(format!("{}/v1/devices/push", f.relay))
        .bearer_auth("a")
        .json(
            &json!({"token":token,"environment":"production","language":"en","muted_room_ids":[]}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(unavailable.status(), 503);
    assert_eq!(
        unavailable.json::<Value>().await.unwrap()["code"],
        "apns_unavailable"
    );
    for bad in [
        "x".repeat(64),
        "a".repeat(65),
        "aa".repeat(257),
        "aa".repeat(15),
    ] {
        assert_eq!(f.put("a", &bad, false).send().await.unwrap().status(), 400);
    }
    assert_eq!(
        f.put("btok_bot", &token, false)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let malformed = f
        .http
        .put(format!("{}/v1/devices/push", f.relay))
        .bearer_auth("a")
        .json(&json!({"token":token}))
        .send()
        .await
        .unwrap();
    assert_eq!(malformed.status(), 400);
    assert_eq!(
        malformed.json::<Value>().await.unwrap()["code"],
        "invalid_request"
    );
    f.register("a", &token, false).await;
    f.register("b", &token.to_uppercase(), false).await;
    assert_eq!(f.tokens().await, ["dev_b"]);
    assert_eq!(job().recipients(&f.db).await.unwrap().len(), 1);
    let unregister = |who: &str| {
        f.http
            .delete(format!("{}/v1/devices/push", f.relay))
            .bearer_auth(who)
    };
    assert_eq!(unregister("a").send().await.unwrap().status(), 200);
    assert_eq!(f.tokens().await, ["dev_b"]);
    for _ in 0..2 {
        assert_eq!(unregister("b").send().await.unwrap().status(), 200);
        assert!(f.tokens().await.is_empty());
    }
    f.register("b", &token, false).await;
    for (deny, allow) in [
        (
            "INSERT INTO user_blocks VALUES('b','a',1)",
            "DELETE FROM user_blocks",
        ),
        (
            "UPDATE users SET is_disabled=1",
            "UPDATE users SET is_disabled=0",
        ),
        (
            "UPDATE devices SET revoked_at_ms=1",
            "UPDATE devices SET revoked_at_ms=NULL",
        ),
        (
            "UPDATE sessions SET created_at_ms=1",
            "UPDATE sessions SET created_at_ms=unixepoch()*1000",
        ),
        (
            "DELETE FROM room_members WHERE user_id='b'",
            "INSERT INTO room_members VALUES('room','b',1)",
        ),
    ] {
        sqlx::query(deny).execute(&f.db).await.unwrap();
        assert!(job().recipients(&f.db).await.unwrap().is_empty());
        sqlx::query(allow).execute(&f.db).await.unwrap();
        assert_eq!(job().recipients(&f.db).await.unwrap().len(), 1);
    }
    assert_eq!(
        f.http
            .post(format!("{}/v1/auth/logout", f.relay))
            .bearer_auth("b")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert!(f.tokens().await.is_empty());
}

#[tokio::test]
async fn only_persisted_alerts_reach_eligible_devices_over_http2() {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let endpoint = serve(Router::new().route(
        "/3/device/{token}",
        post(
            move |Path(token): Path<String>,
                  version: Version,
                  headers: HeaderMap,
                  Json(body): Json<Value>| async move {
                tx.send((token, version, headers, body)).unwrap();
                StatusCode::OK
            },
        ),
    ))
    .await;
    let f = Fixture::new(provider(&endpoint)).await;
    for id in ["a", "b", "other"] {
        let ch = if id == "other" { "c" } else { id };
        f.register(id, &ch.repeat(64), id == "b").await;
    }
    let mention = json!({"mention_user_ids":["a","b","other"]});
    let normal = json!({"mention_user_ids":[]});
    // Muted, legacy, hidden receipt, malformed and forbidden messages must not trigger alerts.
    for (push, silent) in [
        (normal.clone(), false),
        (Value::Null, false),
        (mention.clone(), true),
        (json!({"mention_user_ids":["b","\n"]}), false),
    ] {
        assert_eq!(
            f.message("a", push, silent).send().await.unwrap().status(),
            200
        );
    }
    assert_eq!(
        f.message("other", mention.clone(), false)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let resp = f
        .message("a", mention, false)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let (token, version, headers, body) = timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(version, Version::HTTP_2);
    assert_eq!(token, "b".repeat(64));
    assert!(headers["authorization"]
        .to_str()
        .unwrap()
        .starts_with("Bearer "));
    assert_eq!(headers["apns-topic"], "app.envra.client");
    assert_eq!(headers["apns-push-type"], "alert");
    assert_eq!(headers["apns-priority"], "10");
    assert_eq!(
        body,
        json!({
            "aps":{"alert":{"title":"Envra","body":ALERT_BODIES["zh"]},"thread-id":"room",
                   "category":"ENVRA_MESSAGE","sound":"default"},
            "envra_device_id":"dev_b","envra_room_id":"room",
            "envra_envelope_id":resp["envelope"]["envelope_id"]
        })
    );
    // A scoped Bot can notify its human owner. The muted peer still receives nothing.
    assert_eq!(
        f.message("btok_bot", normal, false)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let (token, _, _, _) = timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(token, "a".repeat(64));
    assert!(timeout(Duration::from_millis(100), rx.recv())
        .await
        .is_err());
}

#[tokio::test]
async fn invalidation_keeps_fresh_registrations_and_transient_failures() {
    let endpoint = serve(Router::new().route(
        "/3/device/{token}",
        post(|Path(token): Path<String>| async move {
            match &token[..1] {
                "a" => (
                    StatusCode::GONE,
                    Json(json!({"reason":"Unregistered","timestamp":1})),
                ),
                "b" => (StatusCode::GONE, Json(json!({"reason":"Unregistered"}))),
                "c" => (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"reason":"BadDeviceToken"})),
                ),
                _ => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({"reason":"ServiceUnavailable"})),
                ),
            }
        }),
    ))
    .await;
    let f = Fixture::new(provider(&endpoint)).await;
    let sender = provider(&endpoint);
    for (ch, keep) in [("a", true), ("b", false), ("c", false), ("d", true)] {
        f.register("b", &ch.repeat(64), false).await;
        let stale = job().recipients(&f.db).await.unwrap().pop().unwrap();
        f.register("b", &ch.repeat(64), false).await;
        sender.send(&f.db, &job(), stale).await;
        assert_eq!(f.tokens().await, ["dev_b"]);
        let fresh = job().recipients(&f.db).await.unwrap().pop().unwrap();
        sender.send(&f.db, &job(), fresh).await;
        assert_eq!(f.tokens().await.len(), usize::from(keep));
    }
}
