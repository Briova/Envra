use super::*;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

fn signed_asset(bytes: &[u8]) -> (ServerReleaseAsset, ed25519_dalek::VerifyingKey) {
    let signing_key = SigningKey::generate(&mut OsRng);
    let key = signing_key.verifying_key();
    let asset = ServerReleaseAsset {
        url: "https://example.invalid/release".into(),
        sha256: hex::encode(Sha256::digest(bytes)),
        ed25519_sig: STANDARD.encode(signing_key.sign(bytes).to_bytes()),
    };
    (asset, key)
}

#[test]
fn update_rejects_invalid_keys_and_incomplete_metadata() {
    let (mut asset, key) = signed_asset(b"test release");
    for raw in ["", "invalid", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="] {
        assert!(parse_update_public_key(raw).is_none());
    }
    assert!(BinaryUpdateProof::parse(&asset, None).is_err());
    let digest = asset.sha256.clone();
    for raw in ["", "zz", "00"] {
        asset.sha256 = raw.into();
        assert!(BinaryUpdateProof::parse(&asset, Some(key)).is_err());
    }
    asset.sha256 = digest;
    for raw in ["", "invalid", "AA=="] {
        asset.ed25519_sig = raw.into();
        assert!(BinaryUpdateProof::parse(&asset, Some(key)).is_err());
    }
}

#[test]
fn update_needs_both_correct_digest_and_trusted_signature() {
    let (mut asset, key) = signed_asset(b"test release");
    let parsed = parse_update_public_key(&STANDARD.encode(key.to_bytes()));
    let proof = BinaryUpdateProof::parse(&asset, parsed).unwrap();
    assert_eq!(proof.verify(b"test release").unwrap(), asset.sha256);
    assert!(proof.verify(b"other release").is_err());

    asset.sha256 = hex::encode(Sha256::digest(b"other release"));
    let proof = BinaryUpdateProof::parse(&asset, parsed).unwrap();
    assert!(proof.verify(b"other release").is_err());
}

#[tokio::test]
async fn self_hosted_first_boot_closes_registration_before_creating_admin() {
    let db = crate::init_sqlite_pool(":memory:").await.unwrap();
    set_setting(&db, "registration_enabled", "true").await.unwrap();
    ensure_first_boot_setup(&db).await.unwrap();
    assert!(!is_registration_allowed(&db).await.unwrap());
    assert!(!load_server_settings(&db).await.unwrap().registration_enabled);
}

#[tokio::test]
async fn legacy_attachment_limit_cannot_exceed_the_http_limit() {
    let db = crate::init_sqlite_pool(":memory:").await.unwrap();
    set_setting(&db, "max_blob_size_mb", "500").await.unwrap();
    let settings = load_server_settings(&db).await.unwrap();
    assert_eq!(settings.max_blob_size_mb, 128);
}
