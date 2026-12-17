use std::collections::HashMap;
use std::sync::Arc;

use envra_crypto::{
    decrypt_blob, decrypt_chat_bundle, encrypt_blob, encrypt_chat_bundle, AccountIdentity,
    MlsEngine, ProcessedMlsPayload,
};
use envra_proto::{
    new_prefixed_id, ActorKind, AuthResponse, ChatBundleItem, ChatBundleRef, ChatBundleV1,
    ClaimKeyPackagesRequest, ClaimKeyPackagesResponse, CreateRoomRequest, CreateWorkspaceRequest,
    DualLayerEnvelope, EnvelopeSender, EpochConflictResponse, HumanContent, JoinWorkspaceRequest,
    MachineContent, Mention, MessageKind, ReceiptPayload, ReceiptType, RegisterRequest, RoomKind,
    SubmitCommitRequest, SubmitEnvelopeResponse, SubmitMessageRequest, UploadBlobRequest,
    UploadBlobResponse, UploadKeyPackagesRequest, UserPublicInfo, WelcomeTarget, WorkspaceDto,
    WorkspaceMembersResponse,
};
use envra_server::{build_router, init_sqlite_pool, AppState};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use reqwest::Client;
use sqlx::Row;
use tokio::sync::RwLock;

struct TestUser {
    aik: AccountIdentity,
    mls: MlsEngine,
    auth: AuthResponse,
}

async fn register_user(client: &Client, base: &str, account: &str, name: &str) -> TestUser {
    let aik = AccountIdentity::generate();
    let device_id = new_prefixed_id("dev");
    let temp_mls = MlsEngine::new(&format!("temp:{}", device_id)).unwrap();
    let sig_pk = temp_mls.signature_public_key_b64();
    let cert = aik.sign_device_cert("pending", &device_id, &sig_pk, 1000, 9_999_999_999_999);

    let req = RegisterRequest {
        account: account.to_string(),
        display_name: name.to_string(),
        password: "SuperSecret123".to_string(),
        device_name: "Test Mac".to_string(),
        platform: "macos".to_string(),
        account_identity_pk_b64: aik.public_key_b64(),
        device_id: device_id.clone(),
        device_mls_sig_pk_b64: sig_pk,
        device_cert: cert,
    };

    let auth: AuthResponse = client
        .post(format!("{}/v1/auth/register", base))
        .json(&req)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let endpoint_id = format!("{}:{}", auth.user_id, auth.device_id);
    let mls = MlsEngine::new(&endpoint_id).unwrap();
    let kps = mls
        .generate_key_packages(8)
        .unwrap()
        .into_iter()
        .map(|b| B64.encode(b))
        .collect();
    client
        .post(format!("{}/v1/key-packages", base))
        .bearer_auth(&auth.token)
        .json(&UploadKeyPackagesRequest {
            endpoint_id,
            key_packages_b64: kps,
            device_cert: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    TestUser { aik, mls, auth }
}

#[tokio::test]
async fn end_to_end_workspace_contacts_mls_commit_conflict_and_zero_plaintext() {
    let db = init_sqlite_pool(":memory:").await.unwrap();
    let state = AppState {
        db: db.clone(),
        ws_hub: Arc::new(RwLock::new(HashMap::new())),
    };
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{}", addr);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = Client::new();
    let mut alice = register_user(&http, &base, "alice", "Alice").await;
    let mut bob = register_user(&http, &base, "bob", "Bob").await;
    let mut carol = register_user(&http, &base, "carol", "Carol").await;
    let dave = register_user(&http, &base, "dave", "Dave").await;

    // 1. Workspace create + join + members list
    let ws: WorkspaceDto = http
        .post(format!("{}/v1/workspaces", base))
        .bearer_auth(&alice.auth.token)
        .json(&CreateWorkspaceRequest {
            name: "Core Eng".to_string(),
            slug: "core-eng".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let joined: WorkspaceDto = http
        .post(format!("{}/v1/workspaces/join", base))
        .bearer_auth(&bob.auth.token)
        .json(&JoinWorkspaceRequest {
            invite_code: ws.invite_code.clone(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(joined.workspace_id, ws.workspace_id);

    let ws_members: WorkspaceMembersResponse = http
        .get(format!("{}/v1/workspaces/{}/members", base, ws.workspace_id))
        .bearer_auth(&bob.auth.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ws_members.members.len(), 2);

    // 2. Self-hosted workspace contacts automatically return all other active members (Bob, Carol, Dave for Alice)
    let alice_contacts: Vec<UserPublicInfo> = http
        .get(format!("{}/v1/contacts", base))
        .bearer_auth(&alice.auth.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alice_contacts.len(), 3);
    assert!(alice_contacts.iter().any(|u| u.user_id == bob.auth.user_id));
    assert!(alice_contacts.iter().any(|u| u.user_id == carol.auth.user_id));
    assert!(alice_contacts.iter().any(|u| u.user_id == dave.auth.user_id));

    let bob_contacts: Vec<UserPublicInfo> = http
        .get(format!("{}/v1/contacts", base))
        .bearer_auth(&bob.auth.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bob_contacts.len(), 3);
    assert!(bob_contacts.iter().any(|u| u.user_id == alice.auth.user_id));

    // 3. Alice claims Bob & Carol KeyPackages and creates an E2EE group room in the Workspace
    let claimed: ClaimKeyPackagesResponse = http
        .post(format!("{}/v1/key-packages/claim", base))
        .bearer_auth(&alice.auth.token)
        .json(&ClaimKeyPackagesRequest {
            user_ids: vec![bob.auth.user_id.clone(), carol.auth.user_id.clone()],
            exclude_endpoints: vec![],
            for_group_id: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(claimed.packages.len(), 2);

    let kp_bytes: Vec<Vec<u8>> = claimed
        .packages
        .iter()
        .map(|p| B64.decode(&p.key_package_b64).unwrap())
        .collect();
    let group_id = new_prefixed_id("grp");
    let room_id = new_prefixed_id("room");
    let (epoch, init_add) = alice.mls.create_group(&group_id, &kp_bytes).unwrap();
    assert_eq!(epoch, 1);
    let (_commit_bytes, welcome_bytes) = init_add.unwrap();
    let welcome_b64 = B64.encode(&welcome_bytes);

    let targets = claimed
        .packages
        .iter()
        .map(|p| WelcomeTarget {
            recipient_endpoint_id: p.endpoint_id.clone(),
            welcome_bytes_b64: welcome_b64.clone(),
        })
        .collect();

    http.post(format!("{}/v1/rooms", base))
        .bearer_auth(&alice.auth.token)
        .json(&CreateRoomRequest {
            room_id: room_id.clone(),
            group_id: group_id.clone(),
            room_kind: RoomKind::Channel,
            room_name: Some("integration-channel".into()),
            is_system: false,
            workspace_id: Some(ws.workspace_id.clone()),
            member_user_ids: vec![
                alice.auth.user_id.clone(),
                bob.auth.user_id.clone(),
                carol.auth.user_id.clone(),
            ],
            initial_welcome_targets: targets,
            group_info_cipher_b64: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Bob & Carol fetch their Welcomes and join the MLS group
    let bob_welcomes: Vec<envra_proto::PendingWelcomeDto> = http
        .get(format!("{}/v1/welcomes", base))
        .bearer_auth(&bob.auth.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bob_welcomes.len(), 1);
    bob.mls
        .process_welcome(&B64.decode(&bob_welcomes[0].welcome_bytes_b64).unwrap())
        .unwrap();

    let carol_welcomes: Vec<envra_proto::PendingWelcomeDto> = http
        .get(format!("{}/v1/welcomes", base))
        .bearer_auth(&carol.auth.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    carol
        .mls
        .process_welcome(&B64.decode(&carol_welcomes[0].welcome_bytes_b64).unwrap())
        .unwrap();

    // 4. Send encrypted text message + chat_bundle + attachment blob + silent receipt
    let secret_phrase = "TOP_SECRET_ALPHA_ARCHITECTURE_9981";
    let env_msg = DualLayerEnvelope {
        schema_version: 1,
        message_id: new_prefixed_id("msg"),
        room_id: room_id.clone(),
        thread_id: None,
        reply_to: None,
        sender: EnvelopeSender {
            actor_id: alice.auth.user_id.clone(),
            actor_kind: ActorKind::Human,
            owner_user_id: alice.auth.user_id.clone(),
            device_or_runtime: "macos".to_string(),
        },
        timestamp_ms: 1700000001000,
        kind: MessageKind::Text,
        mentions: vec![Mention {
            actor_id: bob.auth.user_id.clone(),
            actor_kind: ActorKind::Human,
            display_name: Some("Bob".to_string()),
        }],
        human: HumanContent {
            title: None,
            summary: secret_phrase.to_string(),
            body_md: Some(format!("@Bob {}", secret_phrase)),
            attachments: vec![],
        },
        machine: MachineContent::default(),
    };
    let ct = alice
        .mls
        .encrypt_application_message(&group_id, &serde_json::to_vec(&env_msg).unwrap())
        .unwrap();
    let msg_resp: SubmitEnvelopeResponse = http
        .post(format!("{}/v1/groups/{}/messages", base, group_id))
        .bearer_auth(&alice.auth.token)
        .json(&SubmitMessageRequest {
            epoch: 1,
            sender_endpoint_id: alice.mls.endpoint_id().to_string(),
            ciphertext_b64: B64.encode(&ct),
            is_silent: false,
            push: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // Encrypted ChatBundle upload & decrypt check
    let bundle = ChatBundleV1 {
        version: 1,
        bundle_id: new_prefixed_id("bnd"),
        source_hint: Some("#arch-design".to_string()),
        forwarded_by_actor_id: alice.auth.user_id.clone(),
        forwarded_at_ms: 1700000002000,
        items: vec![ChatBundleItem {
            original_message_id: env_msg.message_id.clone(),
            original_sender_actor_id: alice.auth.user_id.clone(),
            original_sender_name: "Alice".to_string(),
            original_sender_kind: ActorKind::Human,
            timestamp_ms: 1700000001000,
            kind: MessageKind::Text,
            human: env_msg.human.clone(),
        }],
    };
    let enc_bundle = encrypt_chat_bundle(&bundle).unwrap();
    let blob_resp: UploadBlobResponse = http
        .post(format!("{}/v1/blobs", base))
        .bearer_auth(&alice.auth.token)
        .json(&UploadBlobRequest {
            sha256: enc_bundle.sha256_ciphertext.clone(),
            ciphertext_b64: B64.encode(&enc_bundle.ciphertext),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let bundle_env = DualLayerEnvelope {
        schema_version: 1,
        message_id: new_prefixed_id("msg"),
        room_id: room_id.clone(),
        thread_id: None,
        reply_to: None,
        sender: env_msg.sender.clone(),
        timestamp_ms: 1700000003000,
        kind: MessageKind::ChatBundle,
        mentions: vec![],
        human: HumanContent {
            title: Some("Merged History".into()),
            summary: "1 forwarded message".into(),
            body_md: None,
            attachments: vec![],
        },
        machine: MachineContent {
            bundle_ref: Some(ChatBundleRef {
                bundle_id: bundle.bundle_id.clone(),
                bundle_blob_id: blob_resp.blob_id.clone(),
                bundle_key_b64: enc_bundle.key_b64.clone(),
                nonce_b64: enc_bundle.nonce_b64.clone(),
                sha256_ciphertext: enc_bundle.sha256_ciphertext.clone(),
                source_hint: Some("#arch-design".into()),
                message_count: 1,
                preview_lines: vec![format!("Alice: {}", secret_phrase)],
            }),
            ..Default::default()
        },
    };
    let ct_bundle = alice
        .mls
        .encrypt_application_message(&group_id, &serde_json::to_vec(&bundle_env).unwrap())
        .unwrap();
    http.post(format!("{}/v1/groups/{}/messages", base, group_id))
        .bearer_auth(&alice.auth.token)
        .json(&SubmitMessageRequest {
            epoch: 1,
            sender_endpoint_id: alice.mls.endpoint_id().to_string(),
            ciphertext_b64: B64.encode(&ct_bundle),
            is_silent: false,
            push: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Bob fetches envelopes and decrypts both
    let envs: Vec<envra_proto::EnvelopeDto> = http
        .get(format!("{}/v1/groups/{}/envelopes?after_seq=0", base, group_id))
        .bearer_auth(&bob.auth.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(envs.len(), 2);

    let dec1 = match bob
        .mls
        .process_incoming(&group_id, &B64.decode(&envs[0].ciphertext_b64).unwrap())
        .unwrap()
    {
        ProcessedMlsPayload::Application { plaintext, .. } => {
            serde_json::from_slice::<DualLayerEnvelope>(&plaintext).unwrap()
        }
        _ => panic!("expected app msg"),
    };
    assert_eq!(dec1.human.summary, secret_phrase);

    let dec2 = match bob
        .mls
        .process_incoming(&group_id, &B64.decode(&envs[1].ciphertext_b64).unwrap())
        .unwrap()
    {
        ProcessedMlsPayload::Application { plaintext, .. } => {
            serde_json::from_slice::<DualLayerEnvelope>(&plaintext).unwrap()
        }
        _ => panic!("expected app msg"),
    };
    let bref = dec2.machine.bundle_ref.unwrap();
    let dl_blob: envra_proto::BlobDto = http
        .get(format!("{}/v1/blobs/{}", base, bref.bundle_blob_id))
        .bearer_auth(&bob.auth.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let decrypted_bundle = decrypt_chat_bundle(
        &B64.decode(&dl_blob.ciphertext_b64).unwrap(),
        &bref.bundle_key_b64,
        &bref.nonce_b64,
        &bref.sha256_ciphertext,
    )
    .unwrap();
    assert_eq!(decrypted_bundle.items[0].human.summary, secret_phrase);

    // Bob sends silent read receipt
    let receipt_env = DualLayerEnvelope {
        schema_version: 1,
        message_id: new_prefixed_id("msg"),
        room_id: room_id.clone(),
        thread_id: None,
        reply_to: None,
        sender: EnvelopeSender {
            actor_id: bob.auth.user_id.clone(),
            actor_kind: ActorKind::Human,
            owner_user_id: bob.auth.user_id.clone(),
            device_or_runtime: "macos".to_string(),
        },
        timestamp_ms: 1700000004000,
        kind: MessageKind::Receipt,
        mentions: vec![],
        human: HumanContent {
            title: None,
            summary: String::new(),
            body_md: None,
            attachments: vec![],
        },
        machine: MachineContent {
            receipt: Some(ReceiptPayload {
                receipt_type: ReceiptType::Read,
                target_message_ids: vec![msg_resp.envelope.envelope_id.clone()],
                actor_id: bob.auth.user_id.clone(),
                timestamp_ms: 1700000004000,
                detail: None,
            }),
            ..Default::default()
        },
    };
    let ct_receipt = bob
        .mls
        .encrypt_application_message(&group_id, &serde_json::to_vec(&receipt_env).unwrap())
        .unwrap();
    http.post(format!("{}/v1/groups/{}/messages", base, group_id))
        .bearer_auth(&bob.auth.token)
        .json(&SubmitMessageRequest {
            epoch: 1,
            sender_endpoint_id: bob.mls.endpoint_id().to_string(),
            ciphertext_b64: B64.encode(&ct_receipt),
            is_silent: true,
            push: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // 5. Concurrent Commit conflict test:
    // Alice adds Dave at expected_epoch = 1 -> succeeds (epoch becomes 2).
    // Bob (stale at epoch 1) tries to remove Carol with expected_epoch = 1 -> gets 409 conflict with missing_envelopes,
    // merges Alice's commit, recomputes removal commit at epoch 2, and succeeds!
    let dave_claim: ClaimKeyPackagesResponse = http
        .post(format!("{}/v1/key-packages/claim", base))
        .bearer_auth(&alice.auth.token)
        .json(&ClaimKeyPackagesRequest {
            user_ids: vec![dave.auth.user_id.clone()],
            exclude_endpoints: vec![],
            for_group_id: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dave_kp = B64.decode(&dave_claim.packages[0].key_package_b64).unwrap();
    let (add_commit, add_welcome, epoch2) = alice.mls.add_members(&group_id, &[dave_kp]).unwrap();
    assert_eq!(epoch2, 2);

    http.post(format!("{}/v1/groups/{}/commits", base, group_id))
        .bearer_auth(&alice.auth.token)
        .json(&SubmitCommitRequest {
            expected_epoch: 1,
            sender_endpoint_id: alice.mls.endpoint_id().to_string(),
            commit_bytes_b64: B64.encode(&add_commit),
            welcomes: vec![WelcomeTarget {
                recipient_endpoint_id: dave_claim.packages[0].endpoint_id.clone(),
                welcome_bytes_b64: B64.encode(&add_welcome),
            }],
            added_user_ids: vec![dave.auth.user_id.clone()],
            removed_user_ids: vec![],
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Bob attempts stale commit at expected_epoch=1 -> expects 409 EpochConflictResponse
    let stale_res = http
        .post(format!("{}/v1/groups/{}/commits", base, group_id))
        .bearer_auth(&bob.auth.token)
        .json(&SubmitCommitRequest {
            expected_epoch: 1,
            sender_endpoint_id: bob.mls.endpoint_id().to_string(),
            commit_bytes_b64: "ZHVtbXk=".to_string(),
            welcomes: vec![],
            added_user_ids: vec![],
            removed_user_ids: vec![carol.auth.user_id.clone()],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(stale_res.status(), reqwest::StatusCode::CONFLICT);
    let conflict: EpochConflictResponse = stale_res.json().await.unwrap();
    assert_eq!(conflict.current_epoch, 2);
    assert_eq!(conflict.missing_envelopes.len(), 1);

    // Bob catches up to epoch 2. Only the room owner may commit a removal.
    bob.mls
        .process_incoming(
            &group_id,
            &B64.decode(&conflict.missing_envelopes[0].ciphertext_b64)
                .unwrap(),
        )
        .unwrap();
    assert_eq!(bob.mls.group_epoch(&group_id).unwrap(), 2);

    let rejected = http.post(format!("{}/v1/groups/{}/commits", base, group_id))
        .bearer_auth(&bob.auth.token)
        .json(&SubmitCommitRequest {
            expected_epoch: 2,
            sender_endpoint_id: bob.mls.endpoint_id().to_string(),
            commit_bytes_b64: "ZHVtbXk=".to_string(),
            welcomes: vec![],
            added_user_ids: vec![],
            removed_user_ids: vec![carol.auth.user_id.clone()],
        })
        .send().await.unwrap();
    assert_eq!(rejected.status(), reqwest::StatusCode::FORBIDDEN);

    let (rm_commit, epoch3) = alice
        .mls
        .remove_members_by_prefix(&group_id, &[format!("{}:", carol.auth.user_id)])
        .unwrap();
    assert_eq!(epoch3, 3);
    http.post(format!("{}/v1/groups/{}/commits", base, group_id))
        .bearer_auth(&alice.auth.token)
        .json(&SubmitCommitRequest {
            expected_epoch: 2,
            sender_endpoint_id: alice.mls.endpoint_id().to_string(),
            commit_bytes_b64: B64.encode(&rm_commit),
            welcomes: vec![],
            added_user_ids: vec![],
            removed_user_ids: vec![carol.auth.user_id.clone()],
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Carol tries to read new messages after removal -> must fail
    bob.mls.process_incoming(&group_id, &rm_commit).unwrap();
    let post_rm_ct = alice
        .mls
        .encrypt_application_message(&group_id, b"AFTER_CAROL_REMOVED")
        .unwrap();
    assert!(carol.mls.process_incoming(&group_id, &post_rm_ct).is_err());

    // 6. Verify zero plaintext in ALL server SQLite tables
    let env_texts: Vec<String> = sqlx::query("SELECT ciphertext_b64 FROM envelopes")
        .fetch_all(&db)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get::<String, _>(0))
        .collect();
    for raw in &env_texts {
        assert!(!raw.contains(secret_phrase));
        assert!(!String::from_utf8_lossy(&B64.decode(raw).unwrap()).contains(secret_phrase));
    }

    let blobs = sqlx::query("SELECT blob_id, ciphertext_b64 FROM blobs")
        .fetch_all(&db)
        .await
        .unwrap();
    assert_eq!(blobs.len(), 1);
    for row in blobs {
        let id: String = row.get(0);
        let raw: String = row.get(1);
        assert!(!raw.contains(secret_phrase));
        assert_eq!(id, blob_resp.blob_id);
        assert_eq!(raw, "__disk__");
        let root = std::env::var("ENVRA_DATA_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("envra-server-blobs"));
        let stored = std::fs::read(root.join("blobs").join(format!("{id}.enc"))).unwrap();
        assert_eq!(stored, enc_bundle.ciphertext);
        assert_eq!(stored, B64.decode(&dl_blob.ciphertext_b64).unwrap());
        assert!(!String::from_utf8_lossy(&stored).contains(secret_phrase));

        // A pre-streaming installation may still have an inline JSON blob.
        sqlx::query("UPDATE blobs SET ciphertext_b64 = ?, ciphertext_size = ? WHERE blob_id = ?")
            .bind(&dl_blob.ciphertext_b64)
            .bind(dl_blob.ciphertext_b64.len() as i64)
            .bind(&id)
            .execute(&db)
            .await
            .unwrap();
        let legacy = http
            .get(format!("{base}/v1/blobs/{id}/raw"))
            .bearer_auth(&bob.auth.token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(legacy.as_ref(), stored);
    }

    // Silence unused helper warning
    let _ = decrypt_blob;
    let _ = encrypt_blob;
    let _ = &alice.aik;
    let _ = &dave.auth;
}

#[tokio::test]
async fn self_hosted_admin_lifecycle_e2e() {
    let db = init_sqlite_pool(":memory:").await.unwrap();
    let setup_token = envra_server::admin::ensure_first_boot_setup(&db)
        .await
        .unwrap()
        .expect("fresh server must emit a one-time setup token");

    let state = AppState {
        db: db.clone(),
        ws_hub: Arc::new(RwLock::new(HashMap::new())),
    };
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{}", addr);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let http = Client::new();

    // 1. Pre-bootstrap /v1/server/info & /admin HTML
    let info_pre: envra_proto::ServerInfoDto = http
        .get(format!("{}/v1/server/info", base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info_pre.mode, "self_hosted");
    assert!(!info_pre.has_admin);
    assert!(!info_pre.registration_enabled);

    let admin_html = http
        .get(format!("{}/admin", base))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(admin_html.contains("Envra Admin"));

    // 2. First-boot bootstrap with wrong token fails (401), valid token succeeds and burns token
    let bad_boot = http
        .post(format!("{}/v1/admin/bootstrap", base))
        .json(&serde_json::json!({
            "setup_token": "wrong_token",
            "username": "admin",
            "display_name": "Boss",
            "password": "AdminPassword123"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_boot.status(), reqwest::StatusCode::UNAUTHORIZED);

    let boot_res: serde_json::Value = http
        .post(format!("{}/v1/admin/bootstrap", base))
        .json(&serde_json::json!({
            "setup_token": setup_token,
            "server_name": "Acme Envra",
            "username": "admin",
            "display_name": "Boss",
            "password": "AdminPassword123"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_token = boot_res["token"].as_str().unwrap().to_string();

    // Re-bootstrapping must return 409 Conflict
    let second_boot = http
        .post(format!("{}/v1/admin/bootstrap", base))
        .json(&serde_json::json!({
            "setup_token": setup_token,
            "username": "hacker",
            "display_name": "Hacker",
            "password": "HackerPassword123"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(second_boot.status(), reqwest::StatusCode::CONFLICT);

    // 3. Post-bootstrap defaults: self-registration disabled, team directory enabled
    let info_post: envra_proto::ServerInfoDto = http
        .get(format!("{}/v1/server/info", base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(info_post.has_admin);
    assert_eq!(info_post.server_name, "Acme Envra");
    assert!(!info_post.registration_enabled);
    assert!(info_post.directory_visible);

    // Public self-registration must now return 403 Forbidden
    let aik_self = AccountIdentity::generate();
    let dev_self = new_prefixed_id("dev");
    let mls_self = MlsEngine::new(&format!("temp:{}", dev_self)).unwrap();
    let reg_blocked = http
        .post(format!("{}/v1/auth/register", base))
        .json(&RegisterRequest {
            account: "outsider".into(),
            display_name: "Outsider".into(),
            password: "Password123".into(),
            device_name: "Mac".into(),
            platform: "macos".into(),
            account_identity_pk_b64: aik_self.public_key_b64(),
            device_id: dev_self.clone(),
            device_mls_sig_pk_b64: mls_self.signature_public_key_b64(),
            device_cert: aik_self.sign_device_cert(
                "pending",
                &dev_self,
                &mls_self.signature_public_key_b64(),
                1000,
                9_999_999_999_999,
            ),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(reg_blocked.status(), reqwest::StatusCode::FORBIDDEN);

    // 4. Admin creates two zero-email users: Alice & Bob
    let alice_created: serde_json::Value = http
        .post(format!("{}/v1/admin/users", base))
        .bearer_auth(&admin_token)
        .json(&serde_json::json!({
            "account": "alice",
            "display_name": "Alice Chen"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice_id = alice_created["user"]["user_id"].as_str().unwrap().to_string();
    let alice_temp_pw = alice_created["temp_password"].as_str().unwrap().to_string();
    assert!(alice_temp_pw.len() >= 12);
    assert!(alice_temp_pw.chars().any(|c| c.is_ascii_uppercase()));
    assert!(alice_temp_pw.chars().any(|c| c.is_ascii_lowercase()));
    assert!(alice_temp_pw.chars().any(|c| c.is_ascii_digit()));

    // 4a. Duplicate account check (both exact and mixed-case) -> 409 Conflict
    for dup_account in ["alice", "Alice", "  ALICE  "] {
        let dup_resp = http
            .post(format!("{}/v1/admin/users", base))
            .bearer_auth(&admin_token)
            .json(&serde_json::json!({
                "account": dup_account,
                "display_name": "Duplicate Alice"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            dup_resp.status(),
            reqwest::StatusCode::CONFLICT,
            "duplicate account '{}' must return 409 Conflict",
            dup_account
        );
    }

    // 4b. Invalid handles (only letters, numbers, _ and . allowed, 2-32 chars) -> 400 Bad Request
    for bad_account in ["a", "bad-account", "bad@account", "bad account", "bad<script>"] {
        let bad_resp = http
            .post(format!("{}/v1/admin/users", base))
            .bearer_auth(&admin_token)
            .json(&serde_json::json!({
                "account": bad_account,
                "display_name": "Bad Account"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            bad_resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "invalid account '{}' must be rejected with 400",
            bad_account
        );
    }

    // 4c. Weak or unsafe custom passwords (too short, missing upper/lower/digit, spaces, or unsafe symbols) -> 400 Bad Request
    for weak_pw in [
        "Ab12345",
        "abcdefgh1",
        "ABCDEFGH1",
        "Abcdefgh",
        "Valid123<script>",
        "Valid123;drop",
        "Valid123'quote",
        "Valid123\\slash",
        "Valid 123",
    ] {
        let weak_resp = http
            .post(format!("{}/v1/admin/users", base))
            .bearer_auth(&admin_token)
            .json(&serde_json::json!({
                "account": "weak_user_test",
                "display_name": "Weak User",
                "password": weak_pw
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            weak_resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "weak/unsafe password '{}' must be rejected with 400",
            weak_pw
        );
    }

    let bob_created: serde_json::Value = http
        .post(format!("{}/v1/admin/users", base))
        .bearer_auth(&admin_token)
        .json(&serde_json::json!({
            "account": "bob",
            "display_name": "Bob Li",
            "title": "Product Manager"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_id = bob_created["user"]["user_id"].as_str().unwrap().to_string();
    let bob_temp_pw = bob_created["temp_password"].as_str().unwrap().to_string();
    assert_eq!(bob_created["user"]["title"], "Product Manager");
    assert_eq!(alice_created["user"]["title"], "");

    // 5. Alice first-login binds her local E2EE AccountIdentity key (Zero-Knowledge!)
    let alice_aik = AccountIdentity::generate();
    let alice_dev = new_prefixed_id("dev");
    let alice_mls = MlsEngine::new(&format!("temp:{}", alice_dev)).unwrap();
    let alice_login: AuthResponse = http
        .post(format!("{}/v1/auth/login", base))
        .json(&envra_proto::LoginRequest {
            account: "alice".into(),
            password: alice_temp_pw.clone(),
            device_id: alice_dev.clone(),
            device_name: "Alice Mac".into(),
            platform: "macos".into(),
            device_mls_sig_pk_b64: alice_mls.signature_public_key_b64(),
            device_cert: alice_aik.sign_device_cert(
                "pending",
                &alice_dev,
                &alice_mls.signature_public_key_b64(),
                1000,
                9_999_999_999_999,
            ),
            account_identity_pk_b64: Some(alice_aik.public_key_b64()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(alice_login.must_change_password);
    assert_eq!(alice_login.account_identity_pk_b64, alice_aik.public_key_b64());

    // 6. Weak new password on /v1/auth/change-password must be rejected (400),
    //    then Alice changes her temporary password WITHOUT re-entering temp password (first-login forced change),
    //    then verify a second change with empty current_password is rejected (401)!
    let weak_change = http
        .post(format!("{}/v1/auth/change-password", base))
        .bearer_auth(&alice_login.token)
        .json(&envra_proto::ChangePasswordRequest {
            current_password: String::new(),
            new_password: "onlylowercase1".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(weak_change.status(), reqwest::StatusCode::BAD_REQUEST);

    http.post(format!("{}/v1/auth/change-password", base))
        .bearer_auth(&alice_login.token)
        .json(&envra_proto::ChangePasswordRequest {
            current_password: String::new(),
            new_password: "AliceNewSecret99!".into(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let second_empty_pw = http
        .post(format!("{}/v1/auth/change-password", base))
        .bearer_auth(&alice_login.token)
        .json(&envra_proto::ChangePasswordRequest {
            current_password: String::new(),
            new_password: "AnotherSecret88!".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(second_empty_pw.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 6a. Before Bob logs in for the first time, Bob MUST NOT appear in Alice's directory or contacts!
    let dir_before_bob: Vec<UserPublicInfo> = http
        .get(format!("{}/v1/directory/users", base))
        .bearer_auth(&alice_login.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        dir_before_bob.is_empty(),
        "Unactivated member Bob must stay hidden from directory before first login"
    );
    let contacts_before_bob: Vec<UserPublicInfo> = http
        .get(format!("{}/v1/contacts", base))
        .bearer_auth(&alice_login.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        contacts_before_bob.is_empty(),
        "Unactivated member Bob must stay hidden from contacts before first login"
    );

    // Bob logs in for the first time -> activates his E2EE key -> NOW appears in directory & contacts!
    let bob_aik = AccountIdentity::generate();
    let bob_dev = new_prefixed_id("dev");
    let bob_mls = MlsEngine::new(&format!("temp:{}", bob_dev)).unwrap();
    let _bob_login: AuthResponse = http
        .post(format!("{}/v1/auth/login", base))
        .json(&envra_proto::LoginRequest {
            account: "bob".into(),
            password: bob_temp_pw.clone(),
            device_id: bob_dev.clone(),
            device_name: "Bob Mac".into(),
            platform: "macos".into(),
            device_mls_sig_pk_b64: bob_mls.signature_public_key_b64(),
            device_cert: bob_aik.sign_device_cert(
                "pending",
                &bob_dev,
                &bob_mls.signature_public_key_b64(),
                1000,
                9_999_999_999_999,
            ),
            account_identity_pk_b64: Some(bob_aik.public_key_b64()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let dir_users: Vec<UserPublicInfo> = http
        .get(format!("{}/v1/directory/users", base))
        .bearer_auth(&alice_login.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dir_users.len(), 1);
    assert_eq!(dir_users[0].account, "bob");
    assert_eq!(dir_users[0].title.as_deref(), Some("Product Manager"));

    // Admin updates Bob's optional title -> immediately reflected in /v1/contacts
    http.patch(format!("{}/v1/admin/users/{}", base, bob_id))
        .bearer_auth(&admin_token)
        .json(&serde_json::json!({ "title": "Staff PM" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let alice_contacts_updated: Vec<UserPublicInfo> = http
        .get(format!("{}/v1/contacts", base))
        .bearer_auth(&alice_login.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alice_contacts_updated[0].title.as_deref(), Some("Staff PM"));

    // 6b. Default System All-Members Channel cannot be dissolved or left (403 Forbidden)
    let sys_room_id = new_prefixed_id("room");
    let sys_group_id = new_prefixed_id("grp");
    let sys_created: envra_proto::RoomSummaryDto = http
        .post(format!("{}/v1/rooms", base))
        .bearer_auth(&alice_login.token)
        .json(&CreateRoomRequest {
            room_id: sys_room_id.clone(),
            group_id: sys_group_id,
            room_kind: RoomKind::Channel,
            room_name: Some("General".into()),
            is_system: true,
            workspace_id: None,
            member_user_ids: vec![alice_id.clone()],
            initial_welcome_targets: vec![],
            group_info_cipher_b64: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(sys_created.is_system);

    let dissolve_sys = http
        .delete(format!("{}/v1/rooms/{}", base, sys_room_id))
        .bearer_auth(&alice_login.token)
        .send()
        .await
        .unwrap();
    assert_eq!(dissolve_sys.status(), reqwest::StatusCode::FORBIDDEN);

    let leave_sys = http
        .post(format!("{}/v1/rooms/{}/leave", base, sys_room_id))
        .bearer_auth(&alice_login.token)
        .send()
        .await
        .unwrap();
    assert_eq!(leave_sys.status(), reqwest::StatusCode::FORBIDDEN);

    // 7. Admin revokes Alice's sessions -> Alice's bearer token is immediately rejected (401)
    let revoke_res: serde_json::Value = http
        .post(format!("{}/v1/admin/users/{}/revoke-sessions", base, alice_id))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(revoke_res["revoked_sessions"].as_u64().unwrap(), 1);

    let after_revoke = http
        .get(format!("{}/v1/directory/users", base))
        .bearer_auth(&alice_login.token)
        .send()
        .await
        .unwrap();
    assert_eq!(after_revoke.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 8. Admin disables Alice -> Alice cannot log in (403)
    http.patch(format!("{}/v1/admin/users/{}", base, alice_id))
        .bearer_auth(&admin_token)
        .json(&serde_json::json!({ "is_disabled": true }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let disabled_login = http
        .post(format!("{}/v1/auth/login", base))
        .json(&envra_proto::LoginRequest {
            account: "alice".into(),
            password: "AliceNewSecret99!".into(),
            device_id: alice_dev.clone(),
            device_name: "Alice Mac".into(),
            platform: "macos".into(),
            device_mls_sig_pk_b64: alice_mls.signature_public_key_b64(),
            device_cert: alice_aik.sign_device_cert(
                "pending",
                &alice_dev,
                &alice_mls.signature_public_key_b64(),
                1000,
                9_999_999_999_999,
            ),
            account_identity_pk_b64: Some(alice_aik.public_key_b64()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(disabled_login.status(), reqwest::StatusCode::FORBIDDEN);

    // 9. Storage prune & Audit logs
    let prune_res: serde_json::Value = http
        .post(format!("{}/v1/admin/storage/prune", base))
        .bearer_auth(&admin_token)
        .json(&serde_json::json!({ "older_than_days": 30 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prune_res["older_than_days"].as_u64().unwrap(), 30);

    let logs_res: serde_json::Value = http
        .get(format!("{}/v1/admin/audit-logs", base))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let logs = logs_res["logs"].as_array().unwrap();
    assert!(logs.len() >= 5, "expected bootstrap + creates + revoke + disable + prune audit logs");
}

#[tokio::test]
async fn reports_raw_blobs_and_peer_avatar_sync_e2e() {
    let db = init_sqlite_pool(":memory:").await.unwrap();
    let state = AppState {
        db: db.clone(),
        ws_hub: Arc::new(RwLock::new(HashMap::new())),
    };
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let http = Client::new();

    // Register Alice & Bob before bootstrapping admin
    let alice = register_user(&http, &base, "alice_av", "Alice Avatar").await;
    let bob = register_user(&http, &base, "bob_av", "Bob Viewer").await;

    let setup_token = envra_server::admin::ensure_first_boot_setup(&db)
        .await
        .unwrap()
        .unwrap();

    // 1. Alice uploads custom avatar -> Bob sees avatar_updated_at_ms > 0 and downloads exact bytes
    let fake_jpeg = vec![0xFFu8, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0xFF, 0xD9];
    let uploaded_profile: UserPublicInfo = http
        .put(format!("{}/v1/users/me/avatar", base))
        .bearer_auth(&alice.auth.token)
        .json(&envra_proto::UploadAvatarRequest {
            data_b64: B64.encode(&fake_jpeg),
            mime_type: "image/jpeg".into(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(uploaded_profile.avatar_updated_at_ms > 0);

    let search_res: Vec<UserPublicInfo> = http
        .get(format!("{}/v1/users/search?q=alice_av", base))
        .bearer_auth(&bob.auth.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(search_res.len(), 1);
    assert_eq!(search_res[0].avatar_updated_at_ms, uploaded_profile.avatar_updated_at_ms);

    let bob_avatar_bytes = http
        .get(format!("{}/v1/users/{}/avatar", base, alice.auth.user_id))
        .bearer_auth(&bob.auth.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(bob_avatar_bytes.as_ref(), fake_jpeg.as_slice());

    // Alice deletes avatar -> Bob gets 404
    http.delete(format!("{}/v1/users/me/avatar", base))
        .bearer_auth(&alice.auth.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let gone = http
        .get(format!("{}/v1/users/{}/avatar", base, alice.auth.user_id))
        .bearer_auth(&bob.auth.token)
        .send()
        .await
        .unwrap();
    assert_eq!(gone.status(), reqwest::StatusCode::NOT_FOUND);

    // 2. Large raw binary blob transfer (/v1/blobs/raw + /v1/blobs/{id}/raw + disk storage)
    let large_ct = vec![0xABu8; 3 * 1024 * 1024]; // 3 MB encrypted ciphertext
    let raw_up: UploadBlobResponse = http
        .post(format!("{}/v1/blobs/raw", base))
        .bearer_auth(&alice.auth.token)
        .header("Content-Type", "application/octet-stream")
        .header("X-Blob-Sha256", "deadbeef")
        .body(large_ct.clone())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(raw_up.ciphertext_size, large_ct.len());

    let raw_dl = http
        .get(format!("{}/v1/blobs/{}/raw", base, raw_up.blob_id))
        .bearer_auth(&bob.auth.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(raw_dl.len(), large_ct.len());
    assert_eq!(raw_dl.as_ref(), large_ct.as_slice());

    // 3. Server-side Report & Feedback + Admin Console Review
    let rpt_res: serde_json::Value = http
        .post(format!("{}/v1/reports", base))
        .bearer_auth(&alice.auth.token)
        .json(&envra_proto::SubmitReportRequest {
            target_kind: "user".into(),
            target_id: bob.auth.user_id.clone(),
            target_title: "Bob Viewer".into(),
            reason: "spam".into(),
            details: "Repeated unsolicited ads".into(),
            excerpt: "Buy cheap widgets".into(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let report_id = rpt_res["report_id"].as_str().unwrap().to_string();

    http.post(format!("{}/v1/feedback", base))
        .bearer_auth(&alice.auth.token)
        .json(&envra_proto::SubmitFeedbackRequest {
            message: "Love the minimalist design!".into(),
            app_version: "0.1.0".into(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Bootstrap Admin -> list reports & feedback -> resolve report
    let boot: serde_json::Value = http
        .post(format!("{}/v1/admin/bootstrap", base))
        .json(&serde_json::json!({
            "setup_token": setup_token,
            "username": "admin",
            "display_name": "Admin",
            "password": "StrongAdminPassword1"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_tok = boot["token"].as_str().unwrap();

    let reports: serde_json::Value = http
        .get(format!("{}/v1/admin/reports", base))
        .bearer_auth(admin_tok)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reports["reports"].as_array().unwrap().len(), 1);
    assert_eq!(reports["reports"][0]["report_id"].as_str().unwrap(), report_id);
    assert_eq!(reports["reports"][0]["status"].as_str().unwrap(), "open");

    http.patch(format!("{}/v1/admin/reports/{}", base, report_id))
        .bearer_auth(admin_tok)
        .json(&serde_json::json!({ "status": "resolved" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let fb: serde_json::Value = http
        .get(format!("{}/v1/admin/feedback", base))
        .bearer_auth(admin_tok)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fb["feedback"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn relay_hardening_concurrency_ratelimit_and_compat_e2e() {
    let db = init_sqlite_pool(":memory:").await.unwrap();
    let state = AppState {
        db: db.clone(),
        ws_hub: Arc::new(RwLock::new(HashMap::new())),
    };
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let http = Client::new();

    // 1. Version & capability handshake + security headers
    let info_resp = http
        .get(format!("{}/v1/server/info", base))
        .send()
        .await
        .unwrap();
    assert_eq!(info_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        info_resp
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        info_resp
            .headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    let info: envra_proto::ServerInfoDto = info_resp.json().await.unwrap();
    assert_eq!(info.relay_version, "1.1.0");
    assert_eq!(info.api_version, 1);
    assert_eq!(info.min_api_version, 1);
    assert_eq!(info.max_api_version, 1);
    assert!(info.capabilities.contains(&"atomic_seq".to_string()));
    assert!(info.capabilities.contains(&"rate_limits".to_string()));
    assert!(info.capabilities.contains(&"hashed_sessions".to_string()));

    // 2. Legacy ServerInfoDto backward-compatibility (older relay omitting v1.1 fields)
    let legacy_json = serde_json::json!({
        "mode": "self_hosted",
        "server_name": "Old Relay",
        "registration_enabled": false,
        "directory_visible": true,
        "has_admin": true,
        "min_client_version": "0.1.0",
        "announcement": ""
    });
    let legacy_info: envra_proto::ServerInfoDto = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(legacy_info.relay_version, "");
    assert_eq!(legacy_info.api_version, 1);
    assert!(legacy_info.capabilities.is_empty());

    // 3. Session tokens are stored hashed, AND legacy plaintext tokens transparently upgrade
    let alice = register_user(&http, &base, "alice_sec", "Alice Sec").await;
    let stored_tok: String = sqlx::query_scalar("SELECT token FROM sessions WHERE user_id = ?1")
        .bind(&alice.auth.user_id)
        .fetch_one(&db)
        .await
        .unwrap();
    assert!(
        stored_tok.starts_with("sha256:"),
        "expected hashed session token, got {}",
        stored_tok
    );
    assert_ne!(stored_tok, alice.auth.token);

    // Insert a legacy plaintext session token directly and verify it authenticates & upgrades
    let legacy_tok = "tok_legacy_plaintext_compat_test_0001";
    sqlx::query("INSERT INTO sessions(token, user_id, device_id, created_at_ms) VALUES (?1, ?2, ?3, ?4)")
        .bind(legacy_tok)
        .bind(&alice.auth.user_id)
        .bind(&alice.auth.device_id)
        .bind(chrono::Utc::now().timestamp_millis())
        .execute(&db)
        .await
        .unwrap();
    let legacy_rooms = http
        .get(format!("{}/v1/rooms", base))
        .bearer_auth(legacy_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_rooms.status(), reqwest::StatusCode::OK);
    let legacy_still_plain: Option<String> =
        sqlx::query_scalar("SELECT token FROM sessions WHERE token = ?1")
            .bind(legacy_tok)
            .fetch_optional(&db)
            .await
            .unwrap();
    assert!(
        legacy_still_plain.is_none(),
        "legacy plaintext token should be transparently upgraded to sha256"
    );

    // 4. 20 concurrent submit_message writes -> 20 strictly unique, monotonic seq_ids
    let room_id = envra_proto::new_prefixed_id("rm");
    let group_id = envra_proto::new_prefixed_id("grp");
    let room: envra_proto::RoomSummaryDto = http
        .post(format!("{}/v1/rooms", base))
        .bearer_auth(&alice.auth.token)
        .json(&envra_proto::CreateRoomRequest {
            room_id,
            group_id,
            room_kind: RoomKind::Channel,
            room_name: Some("Concurrency Room".into()),
            is_system: false,
            workspace_id: None,
            member_user_ids: vec![],
            initial_welcome_targets: vec![],
            group_info_cipher_b64: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut handles = Vec::new();
    for i in 0..20 {
        let http_c = http.clone();
        let url = format!("{}/v1/groups/{}/messages", base, room.group_id);
        let tok = alice.auth.token.clone();
        let ep = format!("{}:{}", alice.auth.user_id, alice.auth.device_id);
        handles.push(tokio::spawn(async move {
            let resp = http_c
                .post(url)
                .bearer_auth(&tok)
                .json(&envra_proto::SubmitMessageRequest {
                    epoch: 0,
                    sender_endpoint_id: ep,
                    ciphertext_b64: B64.encode(format!("msg-{}", i).as_bytes()),
                    is_silent: false,
                    push: None,
                })
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            let body: envra_proto::SubmitEnvelopeResponse = resp.json().await.unwrap();
            body.envelope.seq_id
        }));
    }
    let mut seq_ids = Vec::new();
    for h in handles {
        seq_ids.push(h.await.unwrap());
    }
    seq_ids.sort_unstable();
    seq_ids.dedup();
    assert_eq!(seq_ids.len(), 20, "all 20 concurrent messages must receive distinct seq_ids");
    assert_eq!(seq_ids, (1..=20).collect::<Vec<u64>>());

    // 5. Rate limiting on POST /v1/auth/login -> 429 + Retry-After + code="rate_limited"
    let mut saw_429 = false;
    for _ in 0..25 {
        let resp = http
            .post(format!("{}/v1/auth/login", base))
            .json(&serde_json::json!({
                "account": "alice_sec",
                "password": "WrongPassword999",
                "device_id": "dev_brute",
                "device_name": "Brute",
                "platform": "macos",
                "device_mls_sig_pk_b64": "AAAA",
                "device_cert": {
                    "user_id": "",
                    "device_id": "dev_brute",
                    "device_mls_sig_pk_b64": "AAAA",
                    "created_at_ms": 0,
                    "expires_at_ms": 0,
                    "signature_b64": "AAAA"
                }
            }))
            .send()
            .await
            .unwrap();
        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            assert!(resp.headers().get("retry-after").is_some());
            let body: serde_json::Value = resp.json().await.unwrap();
            assert_eq!(body["code"].as_str(), Some("rate_limited"));
            assert!(body["retry_after_sec"].as_u64().unwrap_or(0) >= 1);
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "expected 429 rate limit on repeated login attempts");
}

#[tokio::test]
async fn departures_block_delivery_until_one_survivor_commits_the_exact_pending_set() {
    use reqwest::StatusCode;
    let db = init_sqlite_pool(":memory:").await.unwrap();
    let app = build_router(AppState {
        db: db.clone(),
        ws_hub: Default::default(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/v1", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let http = Client::new();
    let register = |name| register_user(&http, base.strip_suffix("/v1").unwrap(), name, name);
    let owner = register("owner").await;
    let alice = register("alice").await;
    let bob = register("bob").await;
    let carol = register("carol").await;
    let post = |who: &TestUser, url: &str| http.post(format!("{base}/{url}")).bearer_auth(&who.auth.token);
    let room = CreateRoomRequest {
        room_id: "r".into(),
        group_id: "g".into(),
        room_kind: RoomKind::Channel,
        room_name: Some("room".into()),
        is_system: false,
        workspace_id: None,
        member_user_ids: vec![
            alice.auth.user_id.clone(),
            bob.auth.user_id.clone(),
            carol.auth.user_id.clone(),
        ],
        initial_welcome_targets: vec![WelcomeTarget {
            recipient_endpoint_id: carol.mls.endpoint_id().into(),
            welcome_bytes_b64: "YQ==".into(),
        }],
        group_info_cipher_b64: None,
    };
    post(&owner, "rooms")
        .json(&room)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let legacy = |who: &TestUser| {
        post(who, "rooms/r/members/remove").json(&envra_proto::RemoveRoomMemberRequest {
            user_id: carol.auth.user_id.clone(),
        })
    };
    assert_eq!(legacy(&bob).send().await.unwrap().status(), StatusCode::FORBIDDEN);
    // The bot deployed by Carol must leave too. Legacy rows with an invalid
    // bot identity cannot be used to enqueue another human or an unrelated bot.
    for bot_id in ["agt_owned", &alice.auth.user_id] {
        sqlx::query(
            "INSERT INTO bot_relay_tokens(token, bot_id, bot_device_id, owner_user_id, room_id, group_id, created_at_ms)
             VALUES (?1, ?1, 'dev', ?2, 'r', 'g', 0)",
        ).bind(bot_id).bind(&carol.auth.user_id).execute(&db).await.unwrap();
    }
    legacy(&owner).send().await.unwrap().error_for_status().unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM bot_relay_tokens")
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    let msg = |who: &TestUser, epoch| {
        post(who, "groups/g/messages").json(&SubmitMessageRequest {
            epoch,
            sender_endpoint_id: who.mls.endpoint_id().into(),
            ciphertext_b64: "YQ==".into(),
            is_silent: false,
            push: None,
        })
    };
    assert_eq!(
        msg(&owner, 1).send().await.unwrap().status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        msg(&carol, 1).send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM pending_welcomes")
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    let rekey = envra_proto::SystemRekeyRequest {
        expected_group_id: "g".into(),
        expected_epoch: Some(1),
        group_id: "reroll".into(),
        member_user_ids: vec![
            owner.auth.user_id.clone(),
            alice.auth.user_id.clone(),
            bob.auth.user_id.clone(),
        ],
        initial_welcome_targets: vec![],
    };
    assert_eq!(
        post(&owner, "rooms/r/rekey")
            .json(&rekey)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    post(&owner, "rooms/r/leave")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let rooms: Vec<envra_proto::RoomSummaryDto> = http
        .get(format!("{base}/rooms"))
        .bearer_auth(&alice.auth.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let summary = rooms.iter().find(|r| r.room_id == "r").unwrap();
    assert_eq!(summary.member_user_ids.len(), 2);
    assert!(summary.member_user_ids.contains(&summary.created_by_user_id));
    let peer = if summary.created_by_user_id == alice.auth.user_id {
        &bob
    } else {
        &alice
    };
    let mut pending = vec![
        carol.auth.user_id.clone(),
        owner.auth.user_id.clone(),
        "agt_owned".to_owned(),
    ];
    pending.sort();
    assert_eq!(summary.pending_removal_user_ids, pending);
    let submit = |who: &TestUser, rm: Vec<String>, add: Vec<String>| {
        post(who, "groups/g/commits").json(&SubmitCommitRequest {
            expected_epoch: 1,
            sender_endpoint_id: who.mls.endpoint_id().into(),
            commit_bytes_b64: "Yg==".into(),
            removed_user_ids: rm,
            added_user_ids: add,
            welcomes: vec![],
        })
    };
    assert_eq!(
        submit(&owner, pending.clone(), vec![])
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    for rm in [vec![], vec![pending[0].clone()], vec![pending[0].clone(); 2]] {
        assert_eq!(
            submit(peer, rm, vec![]).send().await.unwrap().status(),
            StatusCode::CONFLICT
        );
    }
    assert_eq!(
        submit(peer, pending.clone(), vec![owner.auth.user_id.clone()])
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    for (sender, bytes, expected) in [
        (owner.mls.endpoint_id(), "Yg==", StatusCode::FORBIDDEN),
        (peer.mls.endpoint_id(), "?", StatusCode::BAD_REQUEST),
        (peer.mls.endpoint_id(), "", StatusCode::BAD_REQUEST),
    ] {
        let bad = SubmitCommitRequest {
            expected_epoch: 1,
            sender_endpoint_id: sender.into(),
            commit_bytes_b64: bytes.into(),
            removed_user_ids: pending.clone(),
            added_user_ids: vec![],
            welcomes: vec![],
        };
        assert_eq!(
            post(peer, "groups/g/commits")
                .json(&bad)
                .send()
                .await
                .unwrap()
                .status(),
            expected
        );
    }
    // Abort the envelope insert after clearing the queue to check rollback.
    sqlx::query(
        "CREATE TRIGGER fail_commit BEFORE INSERT ON envelopes BEGIN SELECT RAISE(ABORT, 'disk error'); END",
    )
    .execute(&db)
    .await
    .unwrap();
    assert_eq!(
        submit(peer, pending.clone(), vec![])
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    sqlx::query("DROP TRIGGER fail_commit")
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(msg(peer, 1).send().await.unwrap().status(), StatusCode::CONFLICT);

    let (first, second) = tokio::join!(
        submit(&alice, pending.clone(), vec![]).send(),
        submit(&bob, pending.clone(), vec![]).send()
    );
    let mut responses = [first.unwrap(), second.unwrap()];
    responses.sort_by_key(|response| response.status());
    let [success, stale] = responses;
    assert_eq!(success.status(), StatusCode::OK);
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    let saved: SubmitEnvelopeResponse = success.json().await.unwrap();
    assert_eq!(saved.envelope.removed_user_ids, pending);
    let conflict: EpochConflictResponse = stale.json().await.unwrap();
    assert_eq!(conflict.missing_envelopes[0].removed_user_ids, pending);
    let fetched: Vec<envra_proto::EnvelopeDto> = http
        .get(format!("{base}/groups/g/envelopes"))
        .bearer_auth(&peer.auth.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fetched[0].removed_user_ids, pending);
    // Even after the removal is finalized, stale MLS recipients must not
    // re-enter the group through a replacement built from the old roster.
    for stale_roster in [true, false] {
        let mut replacement = rekey.clone();
        replacement.expected_epoch = Some(2);
        if !stale_roster {
            replacement.member_user_ids = summary.member_user_ids.clone();
            replacement.initial_welcome_targets = room.initial_welcome_targets.clone();
        }
        assert_eq!(
            post(peer, "rooms/r/rekey")
                .json(&replacement)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::CONFLICT
        );
    }
    // A survivor cannot restore an expelled user with a stray Welcome or
    // silently add them back without an authorized join.
    for added in [vec![], vec![carol.auth.user_id.clone()]] {
        let unauthorized = SubmitCommitRequest {
            expected_epoch: 2,
            sender_endpoint_id: peer.mls.endpoint_id().into(),
            commit_bytes_b64: "Yw==".into(),
            removed_user_ids: vec![],
            added_user_ids: added,
            welcomes: room.initial_welcome_targets.clone(),
        };
        assert_eq!(
            post(peer, "groups/g/commits")
                .json(&unauthorized)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(msg(peer, 1).send().await.unwrap().status(), StatusCode::CONFLICT);
    let result: SubmitEnvelopeResponse = msg(peer, 2).send().await.unwrap().json().await.unwrap();
    assert_eq!(result.envelope.seq_id, 2);
    post(&alice, "rooms/r/leave")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    post(&bob, "rooms/r/leave")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM pending_mls_removals")
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn room_and_system_rekey_require_the_same_snapshot_and_preserve_the_winner() {
    use envra_proto::{RoomSummaryDto, SystemRekeyRequest};
    use reqwest::StatusCode;

    let db = init_sqlite_pool(":memory:").await.unwrap();
    let app = build_router(AppState {
        db: db.clone(),
        ws_hub: Default::default(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let http = Client::new();
    let owner = register_user(&http, &base, "owner", "Owner").await;
    let peer = register_user(&http, &base, "peer", "Peer").await;
    let post = |url: &str| {
        http.post(format!("{base}/v1/{url}"))
            .bearer_auth(&owner.auth.token)
    };

    for (route, system) in [("rekey", false), ("system-rekey", true)] {
        let url = format!("rooms/{route}/{route}");
        let room = CreateRoomRequest {
            room_id: route.into(),
            group_id: format!("original-{route}"),
            room_kind: RoomKind::Channel,
            room_name: Some(route.into()),
            is_system: system,
            workspace_id: None,
            member_user_ids: vec![],
            initial_welcome_targets: vec![],
            group_info_cipher_b64: None,
        };
        post("rooms")
            .json(&room)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let request = SystemRekeyRequest {
            expected_group_id: room.group_id.clone(),
            expected_epoch: Some(0),
            group_id: format!("first-{route}"),
            member_user_ids: vec![owner.auth.user_id.clone()],
            initial_welcome_targets: vec![WelcomeTarget {
                recipient_endpoint_id: owner.mls.endpoint_id().into(),
                welcome_bytes_b64: "YQ==".into(),
            }],
        };
        // A missing epoch must not be treated as zero on a new room.
        for key in ["expected_epoch", "expected_group_id", "group_id"] {
            let mut legacy = serde_json::to_value(&request).unwrap();
            legacy.as_object_mut().unwrap().remove(key);
            assert_eq!(
                post(&url).json(&legacy).send().await.unwrap().status(),
                StatusCode::CONFLICT
            );
        }
        let mut stale = request.clone();
        stale.expected_epoch = Some(1);
        assert_eq!(
            post(&url).json(&stale).send().await.unwrap().status(),
            StatusCode::CONFLICT
        );
        let mut other = request.clone();
        other.group_id = format!("second-{route}");
        let (first, second) = tokio::join!(
            post(&url).json(&request).send(),
            post(&url).json(&other).send()
        );
        let mut responses = [first.unwrap(), second.unwrap()];
        responses.sort_by_key(|r| r.status());
        let [success, conflict] = responses;
        assert_eq!(success.status(), StatusCode::OK);
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
        let winner: RoomSummaryDto = success.json().await.unwrap();
        assert_eq!(winner.current_epoch, 1);
        post(&format!("groups/{}/messages", winner.group_id))
            .json(&SubmitMessageRequest {
                epoch: 1,
                sender_endpoint_id: owner.mls.endpoint_id().into(),
                ciphertext_b64: "Yg==".into(),
                is_silent: false,
                push: None,
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        // A late request may have the right epoch but the wrong group.
        stale.group_id = format!("late-{route}");
        assert_eq!(
            post(&url).json(&stale).send().await.unwrap().status(),
            StatusCode::CONFLICT
        );
        let counts: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM envelopes WHERE group_id = ?1),
                    (SELECT COUNT(*) FROM pending_welcomes WHERE group_id = ?1)",
        )
        .bind(&winner.group_id)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(counts, (1, 1));

        // Only the system channel may enroll additional members at bootstrap.
        stale.expected_group_id = winner.group_id;
        stale.member_user_ids.push(peer.auth.user_id.clone());
        stale.initial_welcome_targets[0].recipient_endpoint_id = peer.mls.endpoint_id().into();
        let enrollment = post(&url).json(&stale).send().await.unwrap();
        if system {
            let updated: RoomSummaryDto =
                enrollment.error_for_status().unwrap().json().await.unwrap();
            assert!(updated.member_user_ids.contains(&peer.auth.user_id));
        } else {
            assert_eq!(enrollment.status(), StatusCode::CONFLICT);
        }
    }
}

#[tokio::test]
async fn relay_upgrade_preserves_existing_envelopes_and_survives_repeated_startup() {
    let path = std::env::temp_dir().join(new_prefixed_id("envra-legacy"));
    let db_path = path.to_str().unwrap();
    let old_db = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new()
            .filename(db_path)
            .create_if_missing(true),
    )
    .await
    .unwrap();
    sqlx::query(
        "CREATE TABLE envelopes(
            envelope_id TEXT PRIMARY KEY, group_id TEXT NOT NULL, epoch INTEGER NOT NULL, seq_id INTEGER NOT NULL,
            sender_endpoint_id TEXT NOT NULL, msg_type TEXT NOT NULL, ciphertext_b64 TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL
         );
         INSERT INTO envelopes VALUES ('env', 'g', 1, 1, 'u:d', 'commit', 'YQ==', 1000)",
    ).execute(&old_db).await.unwrap();
    old_db.close().await;

    let db = init_sqlite_pool(db_path).await.unwrap();
    let old: String = sqlx::query_scalar("SELECT removed_user_ids FROM envelopes WHERE envelope_id = 'env'")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(old, "[]");
    sqlx::query(
        "INSERT INTO mls_groups(group_id, room_id, current_epoch, next_seq_id) VALUES ('g', 'r', 1, 2);
         INSERT INTO pending_mls_removals(group_id, user_id) VALUES ('g', 'user')",
    )
    .execute(&db)
    .await
    .unwrap();
    db.close().await;

    let db = init_sqlite_pool(db_path).await.unwrap();
    let pending: String = sqlx::query_scalar("SELECT user_id FROM pending_mls_removals WHERE group_id = 'g'")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(pending, "user");
    let bytes: String = sqlx::query_scalar("SELECT ciphertext_b64 FROM envelopes WHERE envelope_id = 'env'")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(bytes, "YQ==");
    db.close().await;
    std::fs::remove_file(&path).unwrap();
}
