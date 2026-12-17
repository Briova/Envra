//! Cryptographic core for Envra:
//! - Account Identity Key (Ed25519) & DeviceCert / AgentCert signing & verification
//! - RFC 9420 MLS Engine via `openmls` + `openmls_rust_crypto` with snapshot persistence
//! - Symmetric 60-digit Safety Number fingerprints
//! - ChaCha20-Poly1305 encrypted attachments & `ChatBundleV1` merged-forward bundles

use std::collections::HashMap;

use envra_proto::{AgentCert, ChatBundleV1, ClaimedEndpointKeyPackage, DeviceCert, LiveDeliveryChannel};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use openmls::group::{
    GroupId, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, StagedWelcome,
};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};

pub const DEFAULT_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid signature or certificate")]
    InvalidSignature,
    #[error("certificate expired")]
    CertificateExpired,
    #[error("invalid base64: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("mls error: {0}")]
    Mls(String),
    #[error("aead encryption/decryption error")]
    Aead,
    #[error("sha256 integrity mismatch")]
    HashMismatch,
    #[error("group not found")]
    GroupNotFound,
}

pub type Result<T> = std::result::Result<T, CryptoError>;

// ============================================================================
// Account Identity Key & Certificates (`DeviceCert`, `AgentCert`, Safety Number)
// ============================================================================

/// Long-term Ed25519 root identity key for a human user account.
#[derive(Clone)]
pub struct AccountIdentity {
    signing_key: SigningKey,
}

impl AccountIdentity {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    pub fn from_seed_bytes(seed: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(seed),
        }
    }

    pub fn to_seed_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn public_key_b64(&self) -> String {
        B64.encode(self.signing_key.verifying_key().to_bytes())
    }

    pub fn sign_device_cert(
        &self,
        user_id: &str,
        device_id: &str,
        device_mls_sig_pk_b64: &str,
        created_at_ms: i64,
        expires_at_ms: i64,
    ) -> DeviceCert {
        let canonical = device_cert_canonical(
            user_id,
            device_id,
            device_mls_sig_pk_b64,
            created_at_ms,
            expires_at_ms,
        );
        let sig = self.signing_key.sign(canonical.as_bytes());
        DeviceCert {
            user_id: user_id.to_string(),
            device_id: device_id.to_string(),
            device_mls_sig_pk_b64: device_mls_sig_pk_b64.to_string(),
            created_at_ms,
            expires_at_ms,
            signature_b64: B64.encode(sig.to_bytes()),
            signer_pk_b64: None,
        }
    }

    pub fn sign_agent_cert(
        &self,
        user_id: &str,
        agent_session_id: &str,
        account: &str,
        agent_mls_sig_pk_b64: &str,
        delivery_channel: LiveDeliveryChannel,
        policy_digest: &str,
        created_at_ms: i64,
    ) -> AgentCert {
        let canonical = agent_cert_canonical(
            user_id,
            agent_session_id,
            account,
            agent_mls_sig_pk_b64,
            delivery_channel,
            policy_digest,
            created_at_ms,
        );
        let sig = self.signing_key.sign(canonical.as_bytes());
        AgentCert {
            user_id: user_id.to_string(),
            agent_session_id: agent_session_id.to_string(),
            account: account.to_string(),
            agent_mls_sig_pk_b64: agent_mls_sig_pk_b64.to_string(),
            delivery_channel,
            policy_digest: policy_digest.to_string(),
            created_at_ms,
            signature_b64: B64.encode(sig.to_bytes()),
        }
    }
}

pub fn verify_device_cert(
    cert: &DeviceCert,
    account_identity_pk_b64: &str,
    now_ms: i64,
) -> Result<()> {
    if cert.created_at_ms <= 0
        || cert.created_at_ms > now_ms.saturating_add(300_000)
        || cert.expires_at_ms <= cert.created_at_ms
        || cert.expires_at_ms <= now_ms
    {
        return Err(CryptoError::CertificateExpired);
    }
    let pk_bytes = B64.decode(account_identity_pk_b64)?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| CryptoError::InvalidSignature)?;
    let sig_bytes = B64.decode(&cert.signature_b64)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    let canonical = device_cert_canonical(
        &cert.user_id,
        &cert.device_id,
        &cert.device_mls_sig_pk_b64,
        cert.created_at_ms,
        cert.expires_at_ms,
    );
    vk.verify_strict(canonical.as_bytes(), &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

/// A secondary device's own signature is never an account endorsement.
pub fn verify_claimed_device_cert(
    cert: &DeviceCert,
    account_identity_pk_b64: &str,
    now_ms: i64,
) -> Result<()> {
    verify_device_cert(cert, account_identity_pk_b64, now_ms)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceIssuer {
    Account,
    SelfSigned,
}

/// Do not create a first-use pin for malformed or small-order public keys.
pub fn validate_identity_key(key: &str) -> Result<()> {
    let bytes = B64.decode(key)?.try_into().map_err(|_| CryptoError::InvalidSignature)?;
    let pk = VerifyingKey::from_bytes(&bytes).map_err(|_| CryptoError::InvalidSignature)?;
    if pk.is_weak() {
        return Err(CryptoError::InvalidSignature);
    }
    Ok(())
}

/// Classify a certificate only after checking its signature and subject. The
/// caller must separately pin the account and approve self-signed fingerprints.
pub fn device_issuer(
    cert: &DeviceCert,
    account_pk: &str,
    endpoint: &str,
    now: i64,
) -> Result<DeviceIssuer> {
    if [&cert.user_id, &cert.device_id].iter().any(|id| {
        id.is_empty() || id.chars().any(|c| c == ':' || c == '|' || c.is_whitespace())
    }) || endpoint != format!("{}:{}", cert.user_id, cert.device_id) {
        return Err(CryptoError::InvalidSignature);
    }
    validate_identity_key(account_pk)?;
    validate_identity_key(&cert.device_mls_sig_pk_b64)?;
    if verify_claimed_device_cert(cert, account_pk, now).is_ok() {
        return Ok(DeviceIssuer::Account);
    }
    let signer = cert.signer_pk_b64.as_deref().ok_or(CryptoError::InvalidSignature)?;
    verify_device_cert(cert, signer, now)?;
    Ok(DeviceIssuer::SelfSigned)
}

fn verify_leaf(leaf: &LeafNode, endpoint: &str, signature_pk: &str) -> Result<()> {
    let credential = BasicCredential::try_from(leaf.credential().clone())
        .map_err(|_| CryptoError::InvalidSignature)?;
    if credential.identity() != endpoint.as_bytes()
        || leaf.signature_key().as_slice() != B64.decode(signature_pk)?.as_slice()
    {
        return Err(CryptoError::InvalidSignature);
    }
    Ok(())
}

/// Authenticate the MLS leaf itself, not only the adjacent Relay metadata.
pub fn claimed_package_issuer(pkg: &ClaimedEndpointKeyPackage, now: i64) -> Result<DeviceIssuer> {
    let cert = pkg.device_cert.as_ref().ok_or(CryptoError::InvalidSignature)?;
    if cert.user_id != pkg.user_id {
        return Err(CryptoError::InvalidSignature);
    }
    let issuer = device_issuer(cert, &pkg.account_identity_pk_b64, &pkg.endpoint_id, now)?;
    let provider = OpenMlsRustCrypto::default();
    let kp = KeyPackageIn::tls_deserialize_exact(&B64.decode(&pkg.key_package_b64)?)
        .map_err(|_| CryptoError::InvalidSignature)?
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .map_err(|_| CryptoError::InvalidSignature)?;
    if kp.ciphersuite() != DEFAULT_CIPHERSUITE {
        return Err(CryptoError::InvalidSignature);
    }
    verify_leaf(kp.leaf_node(), &pkg.endpoint_id, &cert.device_mls_sig_pk_b64)?;
    Ok(issuer)
}

pub fn verify_agent_cert(cert: &AgentCert, account_identity_pk_b64: &str) -> Result<()> {
    let pk_bytes = B64.decode(account_identity_pk_b64)?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| CryptoError::InvalidSignature)?;
    let sig_bytes = B64.decode(&cert.signature_b64)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    let canonical = agent_cert_canonical(
        &cert.user_id,
        &cert.agent_session_id,
        &cert.account,
        &cert.agent_mls_sig_pk_b64,
        cert.delivery_channel,
        &cert.policy_digest,
        cert.created_at_ms,
    );
    vk.verify(canonical.as_bytes(), &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

fn device_cert_canonical(
    user_id: &str,
    device_id: &str,
    device_mls_sig_pk_b64: &str,
    created_at_ms: i64,
    expires_at_ms: i64,
) -> String {
    format!(
        "envra:device_cert:v1:{}:{}:{}:{}:{}",
        user_id, device_id, device_mls_sig_pk_b64, created_at_ms, expires_at_ms
    )
}

fn agent_cert_canonical(
    user_id: &str,
    agent_session_id: &str,
    account: &str,
    agent_mls_sig_pk_b64: &str,
    delivery_channel: LiveDeliveryChannel,
    policy_digest: &str,
    created_at_ms: i64,
) -> String {
    let ch = serde_json::to_string(&delivery_channel).unwrap_or_default();
    format!(
        "envra:agent_cert:v1:{}:{}:{}:{}:{}:{}:{}",
        user_id, agent_session_id, account, agent_mls_sig_pk_b64, ch, policy_digest, created_at_ms
    )
}

/// Computes a symmetric 60-digit Safety Number fingerprint (formatted in 12 groups of 5 digits)
/// from two users' `AccountIdentity` public keys.
pub fn compute_safety_number(pk_a_b64: &str, pk_b_b64: &str) -> Result<String> {
    let a = B64.decode(pk_a_b64)?;
    let b = B64.decode(pk_b_b64)?;
    let (first, second) = if a <= b { (a, b) } else { (b, a) };

    let mut digest = [0u8; 32];
    let mut hasher = Sha256::new();
    hasher.update(b"envra:safety_number:v1");
    hasher.update(&first);
    hasher.update(&second);
    digest.copy_from_slice(&hasher.finalize());

    for _ in 0..512 {
        let mut h = Sha256::new();
        h.update(&digest);
        h.update(&first);
        h.update(&second);
        digest.copy_from_slice(&h.finalize());
    }

    // Extract 12 groups of 5 decimal digits from 24 bytes (2 bytes -> 0..99999 mod 100000).
    let mut digits = String::with_capacity(60);
    for i in 0..12 {
        let idx = (i * 2) % 30;
        let val = u32::from_be_bytes([0, digest[idx], digest[idx + 1], digest[(idx + 2) % 32]]);
        digits.push_str(&format!("{:05}", val % 100_000));
    }

    let formatted = digits
        .as_bytes()
        .chunks(5)
        .map(|c| std::str::from_utf8(c).unwrap_or("00000"))
        .collect::<Vec<_>>()
        .join(" ");
    Ok(formatted)
}

// ============================================================================
// ChaCha20-Poly1305 Blob & ChatBundleV1 Encryption
// ============================================================================

#[derive(Debug, Clone)]
pub struct EncryptedBlob {
    pub ciphertext: Vec<u8>,
    pub key_b64: String,
    pub nonce_b64: String,
    pub sha256_ciphertext: String,
}

pub const BLOB_TAG_BYTES: usize = std::mem::size_of::<chacha20poly1305::Tag>();

pub fn encrypt_blob(plaintext: &[u8]) -> Result<EncryptedBlob> {
    let mut owned = Vec::with_capacity(plaintext.len() + BLOB_TAG_BYTES);
    owned.extend_from_slice(plaintext);
    encrypt_blob_owned(owned)
}

/// Consume the caller's buffer, retaining the original ciphertext || tag format.
pub fn encrypt_blob_owned(mut ciphertext: Vec<u8>) -> Result<EncryptedBlob> {
    // A normal Vec::extend can double a large file's allocation for just one tag.
    ciphertext.try_reserve_exact(BLOB_TAG_BYTES).map_err(|_| CryptoError::Aead)?;
    let mut key_bytes = [0u8; 32];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut key_bytes);
    OsRng.fill_bytes(&mut nonce_bytes);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
    cipher
        .encrypt_in_place(Nonce::from_slice(&nonce_bytes), b"", &mut ciphertext)
        .map_err(|_| CryptoError::Aead)?;
    let sha256_ciphertext = hex::encode(Sha256::digest(&ciphertext));

    Ok(EncryptedBlob {
        ciphertext,
        key_b64: B64.encode(key_bytes),
        nonce_b64: B64.encode(nonce_bytes),
        sha256_ciphertext,
    })
}

pub fn decrypt_blob(
    ciphertext: &[u8],
    key_b64: &str,
    nonce_b64: &str,
    expected_sha256: Option<&str>,
) -> Result<Vec<u8>> {
    decrypt_blob_owned(ciphertext.to_vec(), key_b64, nonce_b64, expected_sha256)
}

pub fn decrypt_blob_owned(
    mut ciphertext: Vec<u8>,
    key_b64: &str,
    nonce_b64: &str,
    expected_sha256: Option<&str>,
) -> Result<Vec<u8>> {
    if let Some(expected) = expected_sha256 {
        let actual = hex::encode(Sha256::digest(&ciphertext));
        if actual != expected {
            return Err(CryptoError::HashMismatch);
        }
    }
    let key_bytes = B64.decode(key_b64)?;
    let nonce_bytes = B64.decode(nonce_b64)?;
    if key_bytes.len() != 32 || nonce_bytes.len() != 12 {
        return Err(CryptoError::Aead);
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
    cipher
        .decrypt_in_place(Nonce::from_slice(&nonce_bytes), b"", &mut ciphertext)
        .map_err(|_| CryptoError::Aead)?;
    Ok(ciphertext)
}

pub fn encrypt_chat_bundle(bundle: &ChatBundleV1) -> Result<EncryptedBlob> {
    let json = serde_json::to_vec(bundle)?;
    encrypt_blob_owned(json)
}

pub fn decrypt_chat_bundle(
    ciphertext: &[u8],
    key_b64: &str,
    nonce_b64: &str,
    expected_sha256: &str,
) -> Result<ChatBundleV1> {
    let pt = decrypt_blob(ciphertext, key_b64, nonce_b64, Some(expected_sha256))?;
    Ok(serde_json::from_slice(&pt)?)
}

// ============================================================================
// RFC 9420 MLS Engine (openmls)
// ============================================================================

#[derive(Debug, Clone)]
pub enum ProcessedMlsPayload {
    Application {
        sender_identity: String,
        plaintext: Vec<u8>,
    },
    CommitMerged {
        new_epoch: u64,
    },
    ProposalStaged,
}

#[derive(Serialize, Deserialize)]
struct SignerSnapshot {
    endpoint_id: String,
    signer_bytes: Vec<u8>,
}

/// Manages one endpoint's MLS signature keys, KeyPackages, and active MLS Groups.
pub struct MlsEngine {
    endpoint_id: String,
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential_with_key: CredentialWithKey,
    groups: HashMap<String, MlsGroup>,
}

impl MlsEngine {
    pub fn new(endpoint_id: &str) -> Result<Self> {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(DEFAULT_CIPHERSUITE.signature_algorithm())
            .map_err(|e| CryptoError::Mls(format!("keygen: {e:?}")))?;
        signer
            .store(provider.storage())
            .map_err(|e| CryptoError::Mls(format!("store signer: {e:?}")))?;

        let credential = BasicCredential::new(endpoint_id.as_bytes().to_vec());
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.to_public_vec().into(),
        };

        Ok(Self {
            endpoint_id: endpoint_id.to_string(),
            provider,
            signer,
            credential_with_key,
            groups: HashMap::new(),
        })
    }

    pub fn from_snapshot(
        signer_meta_bytes: &[u8],
        storage_entries: Vec<(Vec<u8>, Vec<u8>)>,
        group_ids: &[String],
    ) -> Result<Self> {
        let snap: SignerSnapshot = serde_json::from_slice(signer_meta_bytes)?;
        let provider = OpenMlsRustCrypto::default();
        {
            let mut values = provider
                .storage()
                .values
                .write()
                .map_err(|_| CryptoError::Mls("storage write lock".into()))?;
            for (k, v) in storage_entries {
                values.insert(k, v);
            }
        }
        let signer: SignatureKeyPair = serde_json::from_slice(&snap.signer_bytes)?;
        let credential = BasicCredential::new(snap.endpoint_id.as_bytes().to_vec());
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.to_public_vec().into(),
        };

        let mut groups = HashMap::new();
        for gid_str in group_ids {
            let gid = GroupId::from_slice(gid_str.as_bytes());
            if let Ok(Some(group)) = MlsGroup::load(provider.storage(), &gid) {
                groups.insert(gid_str.clone(), group);
            }
        }

        Ok(Self {
            endpoint_id: snap.endpoint_id,
            provider,
            signer,
            credential_with_key,
            groups,
        })
    }

    pub fn export_snapshot(&self) -> Result<(Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>)> {
        self.with_snapshot(|meta, values| {
            let entries = values.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            (meta.to_vec(), entries)
        })
    }

    /// Keep the provider read lock only during a synchronous checkpoint. No copy
    /// of all key packages or other rooms' secret material on the send path.
    pub fn with_snapshot<T>(
        &self,
        checkpoint: impl FnOnce(&[u8], &HashMap<Vec<u8>, Vec<u8>>) -> T,
    ) -> Result<T> {
        let snap = SignerSnapshot {
            endpoint_id: self.endpoint_id.clone(),
            signer_bytes: serde_json::to_vec(&self.signer)?,
        };
        let meta = serde_json::to_vec(&snap)?;
        let values = self
            .provider
            .storage()
            .values
            .read()
            .map_err(|_| CryptoError::Mls("storage read lock".into()))?;
        Ok(checkpoint(&meta, &values))
    }

    pub fn endpoint_id(&self) -> &str {
        &self.endpoint_id
    }

    pub fn signature_public_key_b64(&self) -> String {
        B64.encode(self.signer.public())
    }

    pub fn generate_key_packages(&self, count: usize) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let bundle = KeyPackage::builder()
                .build(
                    DEFAULT_CIPHERSUITE,
                    &self.provider,
                    &self.signer,
                    self.credential_with_key.clone(),
                )
                .map_err(|e| CryptoError::Mls(format!("build key package: {e:?}")))?;
            let bytes = bundle
                .key_package()
                .tls_serialize_detached()
                .map_err(|e| CryptoError::Mls(format!("serialize kp: {e:?}")))?;
            out.push(bytes);
        }
        Ok(out)
    }

    /// Creates a new MLS group with `group_id_str`, optionally adding peer KeyPackages immediately.
    /// Returns `(epoch, Option<(commit_bytes, welcome_bytes)>)`.
    pub fn create_group(
        &mut self,
        group_id_str: &str,
        peer_key_packages_bytes: &[Vec<u8>],
    ) -> Result<(u64, Option<(Vec<u8>, Vec<u8>)>)> {
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(DEFAULT_CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build();
        let gid = GroupId::from_slice(group_id_str.as_bytes());
        let mut group = MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &config,
            gid,
            self.credential_with_key.clone(),
        )
        .map_err(|e| CryptoError::Mls(format!("create group: {e:?}")))?;

        let add_bundle = if peer_key_packages_bytes.is_empty() {
            None
        } else {
            let kps = self.parse_and_validate_key_packages(peer_key_packages_bytes)?;
            let (commit_out, welcome_out, _group_info) = group
                .add_members(&self.provider, &self.signer, &kps)
                .map_err(|e| CryptoError::Mls(format!("add initial members: {e:?}")))?;
            group
                .merge_pending_commit(&self.provider)
                .map_err(|e| CryptoError::Mls(format!("merge initial commit: {e:?}")))?;
            let commit_bytes = commit_out
                .tls_serialize_detached()
                .map_err(|e| CryptoError::Mls(format!("serialize commit: {e:?}")))?;
            let welcome_bytes = welcome_out
                .tls_serialize_detached()
                .map_err(|e| CryptoError::Mls(format!("serialize welcome: {e:?}")))?;
            Some((commit_bytes, welcome_bytes))
        };

        let epoch = group.epoch().as_u64();
        self.groups.insert(group_id_str.to_string(), group);
        Ok((epoch, add_bundle))
    }

    /// Adds new endpoints to an existing group. Returns `(commit_bytes, welcome_bytes, new_epoch)`.
    pub fn add_members(
        &mut self,
        group_id_str: &str,
        peer_key_packages_bytes: &[Vec<u8>],
    ) -> Result<(Vec<u8>, Vec<u8>, u64)> {
        let kps = self.parse_and_validate_key_packages(peer_key_packages_bytes)?;
        let group = self
            .groups
            .get_mut(group_id_str)
            .ok_or(CryptoError::GroupNotFound)?;
        let (commit_out, welcome_out, _group_info) = group
            .add_members(&self.provider, &self.signer, &kps)
            .map_err(|e| CryptoError::Mls(format!("add_members: {e:?}")))?;
        group
            .merge_pending_commit(&self.provider)
            .map_err(|e| CryptoError::Mls(format!("merge add_members: {e:?}")))?;
        let commit_bytes = commit_out
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize commit: {e:?}")))?;
        let welcome_bytes = welcome_out
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize welcome: {e:?}")))?;
        Ok((commit_bytes, welcome_bytes, group.epoch().as_u64()))
    }

    /// Commit a fresh update path even if a departing account had no MLS leaf.
    pub fn rotate_epoch(&mut self, group_id: &str) -> Result<Vec<u8>> {
        let group = self.groups.get_mut(group_id).ok_or(CryptoError::GroupNotFound)?;
        let (out, _, _) = group.self_update(&self.provider, &self.signer, LeafNodeParameters::default())
            .map_err(|e| CryptoError::Mls(format!("self update: {e:?}")))?;
        group.merge_pending_commit(&self.provider)
            .map_err(|e| CryptoError::Mls(format!("merge update: {e:?}")))?;
        out.tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize update: {e:?}")))
    }

    /// Removes members whose BasicCredential identity starts with any prefix in `identity_prefixes`.
    pub fn remove_members_by_prefix(
        &mut self,
        group_id_str: &str,
        identity_prefixes: &[String],
    ) -> Result<(Vec<u8>, u64)> {
        let group = self
            .groups
            .get_mut(group_id_str)
            .ok_or(CryptoError::GroupNotFound)?;
        let mut to_remove = Vec::new();
        for member in group.members() {
            if let Ok(basic) = BasicCredential::try_from(member.credential.clone()) {
                let id_str = String::from_utf8_lossy(basic.identity());
                if identity_prefixes
                    .iter()
                    .any(|p| id_str.as_ref() == p || id_str.starts_with(p))
                {
                    to_remove.push(member.index);
                }
            }
        }
        if to_remove.is_empty() {
            return Err(CryptoError::Mls("no matching member to remove".into()));
        }
        let (commit_out, _welcome_opt, _gi_opt) = group
            .remove_members(&self.provider, &self.signer, &to_remove)
            .map_err(|e| CryptoError::Mls(format!("remove_members: {e:?}")))?;
        group
            .merge_pending_commit(&self.provider)
            .map_err(|e| CryptoError::Mls(format!("merge remove: {e:?}")))?;
        let commit_bytes = commit_out
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize remove commit: {e:?}")))?;
        Ok((commit_bytes, group.epoch().as_u64()))
    }

    /// Joins an MLS group from a serialized `MlsMessageOut` containing a Welcome.
    pub fn process_welcome(&mut self, welcome_msg_bytes: &[u8]) -> Result<String> {
        self.process_welcome_with_sender(welcome_msg_bytes, None)
    }

    pub fn process_welcome_with_sender(
        &mut self,
        welcome_msg_bytes: &[u8],
        expected_sender: Option<(&str, &str)>,
    ) -> Result<String> {
        let mls_msg = MlsMessageIn::tls_deserialize_exact(welcome_msg_bytes)
            .map_err(|e| CryptoError::Mls(format!("deserialize welcome msg: {e:?}")))?;
        let welcome = match mls_msg.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(CryptoError::Mls("expected Welcome body".into())),
        };
        let join_config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let staged = StagedWelcome::new_from_welcome(&self.provider, &join_config, welcome, None)
            .map_err(|e| CryptoError::Mls(format!("stage welcome: {e:?}")))?;
        if let Some((endpoint, key)) = expected_sender {
            let signer = staged.welcome_sender().map_err(|_| CryptoError::InvalidSignature)?;
            verify_leaf(signer, endpoint, key)?;
        }
        let group = staged
            .into_group(&self.provider)
            .map_err(|e| CryptoError::Mls(format!("into_group: {e:?}")))?;
        let gid_str = String::from_utf8(group.group_id().as_slice().to_vec())
            .map_err(|_| CryptoError::Mls("non-utf8 group id".into()))?;
        self.groups.insert(gid_str.clone(), group);
        Ok(gid_str)
    }

    pub fn encrypt_application_message(
        &mut self,
        group_id_str: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let group = self
            .groups
            .get_mut(group_id_str)
            .ok_or(CryptoError::GroupNotFound)?;
        let out = group
            .create_message(&self.provider, &self.signer, plaintext)
            .map_err(|e| CryptoError::Mls(format!("create_message: {e:?}")))?;
        out.tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize app msg: {e:?}")))
    }

    pub fn process_incoming(
        &mut self,
        group_id_str: &str,
        msg_bytes: &[u8],
    ) -> Result<ProcessedMlsPayload> {
        let mls_msg = MlsMessageIn::tls_deserialize_exact(msg_bytes)
            .map_err(|e| CryptoError::Mls(format!("deserialize mls msg: {e:?}")))?;
        let protocol_msg: ProtocolMessage = mls_msg
            .try_into_protocol_message()
            .map_err(|e| CryptoError::Mls(format!("into protocol msg: {e:?}")))?;

        let group = self
            .groups
            .get_mut(group_id_str)
            .ok_or(CryptoError::GroupNotFound)?;
        let processed = group
            .process_message(&self.provider, protocol_msg)
            .map_err(|e| CryptoError::Mls(format!("process_message: {e:?}")))?;

        let sender_identity = match processed.credential().clone() {
            c => BasicCredential::try_from(c)
                .map(|b| String::from_utf8_lossy(b.identity()).to_string())
                .unwrap_or_default(),
        };

        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                Ok(ProcessedMlsPayload::Application {
                    sender_identity,
                    plaintext: app.into_bytes(),
                })
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                group
                    .merge_staged_commit(&self.provider, *staged)
                    .map_err(|e| CryptoError::Mls(format!("merge staged commit: {e:?}")))?;
                Ok(ProcessedMlsPayload::CommitMerged {
                    new_epoch: group.epoch().as_u64(),
                })
            }
            ProcessedMessageContent::ProposalMessage(proposal) => {
                group
                    .store_pending_proposal(self.provider.storage(), *proposal)
                    .map_err(|e| CryptoError::Mls(format!("store proposal: {e:?}")))?;
                Ok(ProcessedMlsPayload::ProposalStaged)
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                Ok(ProcessedMlsPayload::ProposalStaged)
            }
        }
    }

    pub fn group_epoch(&self, group_id_str: &str) -> Result<u64> {
        self.groups
            .get(group_id_str)
            .map(|g| g.epoch().as_u64())
            .ok_or(CryptoError::GroupNotFound)
    }

    /// Discard a speculative group when the Relay reuses an existing DM.
    pub fn discard_group(&mut self, group_id: &str) -> Result<()> {
        if let Some(mut group) = self.groups.remove(group_id) {
            group.delete(self.provider.storage())
                .map_err(|e| CryptoError::Mls(format!("discard group: {e:?}")))?;
        }
        Ok(())
    }

    pub fn has_group(&self, group_id_str: &str) -> bool {
        self.groups.contains_key(group_id_str)
    }

    pub fn has_device_key(&self, group: &str, endpoint: &str, key: &str) -> bool {
        self.groups.get(group).is_some_and(|g| g.members().any(|member| {
            BasicCredential::try_from(member.credential).is_ok_and(|c| {
                c.identity() == endpoint.as_bytes() && B64.encode(member.signature_key.as_slice()) == key
            })
        }))
    }

    /// Verify the claimed bot's MLS identity and signing key before adding its
    /// KeyPackage to the group. A valid package alone proves neither binding.
    pub fn validate_bot_key_package(&self, raw: &[u8], endpoint: &str, sig_pk: &[u8]) -> Result<()> {
        let kp = KeyPackageIn::tls_deserialize_exact(raw)
            .map_err(|_| CryptoError::InvalidSignature)?
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|_| CryptoError::InvalidSignature)?;
        if kp.ciphersuite() != DEFAULT_CIPHERSUITE {
            return Err(CryptoError::InvalidSignature);
        }
        let public_key = B64.encode(sig_pk);
        validate_identity_key(&public_key)?;
        verify_leaf(kp.leaf_node(), endpoint, &public_key)
    }

    /// Returns the list of endpoint IDs (`user_id:device_id`) currently in this MLS group.
    pub fn group_member_endpoints(&self, group_id_str: &str) -> Result<Vec<String>> {
        let group = self
            .groups
            .get(group_id_str)
            .ok_or(CryptoError::GroupNotFound)?;
        let mut out = Vec::new();
        for member in group.members() {
            if let Ok(basic) = BasicCredential::try_from(member.credential) {
                if let Ok(s) = String::from_utf8(basic.identity().to_vec()) {
                    out.push(s);
                }
            }
        }
        Ok(out)
    }

    fn parse_and_validate_key_packages(&self, raw_list: &[Vec<u8>]) -> Result<Vec<KeyPackage>> {
        let mut out = Vec::with_capacity(raw_list.len());
        for raw in raw_list {
            let kp_in = KeyPackageIn::tls_deserialize_exact(raw)
                .map_err(|e| CryptoError::Mls(format!("deserialize kp: {e:?}")))?;
            let kp = kp_in
                .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(|e| CryptoError::Mls(format!("validate kp: {e:?}")))?;
            out.push(kp);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use envra_proto::{ActorKind, ChatBundleItem, HumanContent, MessageKind};

    #[test]
    fn bot_package_matches_only_its_claimed_endpoint_and_signing_key() {
        let owner = MlsEngine::new("usr_a:dev_1").unwrap();
        let bot = MlsEngine::new("bot_a:dev_b").unwrap();
        let mut raw = bot.generate_key_packages(1).unwrap().pop().unwrap();
        let public_key = B64.decode(bot.signature_public_key_b64()).unwrap();
        let wrong_key = B64.decode(owner.signature_public_key_b64()).unwrap();
        assert!(owner.validate_bot_key_package(&raw, "bot_a:dev_b", &public_key).is_ok());
        assert!(owner.validate_bot_key_package(&raw, "bot_a:dev_c", &public_key).is_err());
        assert!(owner.validate_bot_key_package(&raw, "bot_a:dev_b", &wrong_key).is_err());
        raw.push(0);
        assert!(owner.validate_bot_key_package(&raw, "bot_a:dev_b", &public_key).is_err());
    }

    #[test]
    fn claimed_package_requires_a_signed_matching_current_leaf() {
        let issuer = AccountIdentity::generate();
        let other = AccountIdentity::generate();
        let engine = MlsEngine::new("usr_a:dev_1").unwrap();
        let cert = issuer.sign_device_cert("usr_a", "dev_1", &engine.signature_public_key_b64(), 10, 25);
        let mut pkg = ClaimedEndpointKeyPackage {
            user_id: "usr_a".into(),
            endpoint_id: "usr_a:dev_1".into(),
            kp_id: "kp_1".into(),
            key_package_b64: B64.encode(&engine.generate_key_packages(1).unwrap()[0]),
            device_cert: Some(cert.clone()),
            account_identity_pk_b64: issuer.public_key_b64(),
        };
        assert_eq!(claimed_package_issuer(&pkg, 20).unwrap(), DeviceIssuer::Account);
        assert!(claimed_package_issuer(&pkg, 25).is_err());
        pkg.device_cert = None;
        assert!(claimed_package_issuer(&pkg, 20).is_err());
        pkg.device_cert = Some(issuer.sign_device_cert("usr_a", "dev_1", &engine.signature_public_key_b64(), 400_000, 500_000));
        assert!(claimed_package_issuer(&pkg, 20).is_err());
        pkg.device_cert = Some(cert.clone());
        pkg.user_id = "usr_b".into();
        assert!(claimed_package_issuer(&pkg, 20).is_err());
        pkg.user_id = "usr_a".into();
        pkg.endpoint_id = "usr_a:dev_2".into();
        assert!(claimed_package_issuer(&pkg, 20).is_err());
        pkg.device_cert = Some(issuer.sign_device_cert("usr_a", "dev_2", &engine.signature_public_key_b64(), 10, 25));
        assert!(claimed_package_issuer(&pkg, 20).is_err());
        pkg.endpoint_id = "usr_a:dev_1".into();
        let mut secondary = other.sign_device_cert("usr_a", "dev_1", &engine.signature_public_key_b64(), 10, 25);
        secondary.signer_pk_b64 = Some(other.public_key_b64());
        assert!(verify_claimed_device_cert(&secondary, &issuer.public_key_b64(), 20).is_err());
        pkg.device_cert = Some(secondary);
        assert_eq!(claimed_package_issuer(&pkg, 20).unwrap(), DeviceIssuer::SelfSigned);
        let replacement = MlsEngine::new("usr_a:dev_1").unwrap();
        pkg.key_package_b64 = B64.encode(&replacement.generate_key_packages(1).unwrap()[0]);
        assert!(claimed_package_issuer(&pkg, 20).is_err());
    }

    #[test]
    fn certs_and_safety_number_are_symmetric_and_verifiable() {
        let alice_aik = AccountIdentity::generate();
        let bob_aik = AccountIdentity::generate();

        let cert = alice_aik.sign_device_cert("usr_alice", "dev_mac", "pk_123", 1000, 9000);
        verify_device_cert(&cert, &alice_aik.public_key_b64(), 5000).unwrap();
        assert!(verify_device_cert(&cert, &bob_aik.public_key_b64(), 5000).is_err());
        assert!(verify_device_cert(&cert, &alice_aik.public_key_b64(), 9001).is_err());

        let agent_cert = alice_aik.sign_agent_cert(
            "usr_alice",
            "ses_1",
            "pay-api",
            "apk_1",
            LiveDeliveryChannel::NativeQueue,
            "digest",
            1000,
        );
        verify_agent_cert(&agent_cert, &alice_aik.public_key_b64()).unwrap();

        let sn1 = compute_safety_number(&alice_aik.public_key_b64(), &bob_aik.public_key_b64()).unwrap();
        let sn2 = compute_safety_number(&bob_aik.public_key_b64(), &alice_aik.public_key_b64()).unwrap();
        assert_eq!(sn1, sn2);
        assert_eq!(sn1.split(' ').count(), 12);
    }

    #[test]
    fn owned_blob_roundtrip_reuses_buffer_and_preserves_wire_format() {
        use chacha20poly1305::aead::Aead;
        let plaintext = b"owned attachment";
        let mut input = Vec::with_capacity(plaintext.len() + BLOB_TAG_BYTES);
        input.extend_from_slice(plaintext);
        let allocation = input.as_ptr();
        let encrypted = encrypt_blob_owned(input).unwrap();
        assert_eq!(encrypted.ciphertext.as_ptr(), allocation);
        assert_eq!(encrypted.ciphertext.len(), plaintext.len() + 16);
        let key = B64.decode(&encrypted.key_b64).unwrap();
        let nonce = B64.decode(&encrypted.nonce_b64).unwrap();
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let legacy = cipher.encrypt(Nonce::from_slice(&nonce), &plaintext[..]).unwrap();
        assert_eq!(encrypted.ciphertext, legacy);
        let mut corrupt = legacy;
        corrupt[0] ^= 1;
        assert!(matches!(
            decrypt_blob_owned(corrupt, &encrypted.key_b64, &encrypted.nonce_b64, None),
            Err(CryptoError::Aead)
        ));
        let decoded = decrypt_blob_owned(
            encrypted.ciphertext, &encrypted.key_b64, &encrypted.nonce_b64,
            Some(&encrypted.sha256_ciphertext),
        ).unwrap();
        assert_eq!(decoded.as_ptr(), allocation);
        assert_eq!(decoded, plaintext);
    }

    #[test]
    fn blob_and_chat_bundle_encryption_roundtrip() {
        let bundle = ChatBundleV1 {
            version: 1,
            bundle_id: "bnd_1".into(),
            source_hint: Some("#arch-design".into()),
            forwarded_by_actor_id: "usr_lead".into(),
            forwarded_at_ms: 12345,
            items: vec![ChatBundleItem {
                original_message_id: "msg_0".into(),
                original_sender_actor_id: "usr_lead".into(),
                original_sender_name: "Lead".into(),
                original_sender_kind: ActorKind::Human,
                timestamp_ms: 12000,
                kind: MessageKind::Text,
                human: HumanContent {
                    title: None,
                    summary: "Use WebSocket push".into(),
                    body_md: Some("Use **WebSocket** push".into()),
                    attachments: vec![],
                },
            }],
        };
        let enc = encrypt_chat_bundle(&bundle).unwrap();
        let dec = decrypt_chat_bundle(
            &enc.ciphertext,
            &enc.key_b64,
            &enc.nonce_b64,
            &enc.sha256_ciphertext,
        )
        .unwrap();
        assert_eq!(dec, bundle);
    }

    #[test]
    fn mls_group_add_encrypt_and_remove_rotates_keys() {
        let mut alice = MlsEngine::new("usr_alice:dev_1").unwrap();
        let mut bob = MlsEngine::new("usr_bob:dev_1").unwrap();
        let mut carol = MlsEngine::new("usr_carol:dev_1").unwrap();

        let bob_kp = bob.generate_key_packages(1).unwrap().pop().unwrap();
        let carol_kp = carol.generate_key_packages(1).unwrap().pop().unwrap();

        let (epoch, init) = alice.create_group("grp_test_1", &[bob_kp, carol_kp]).unwrap();
        assert_eq!(epoch, 1);
        let (_, welcome) = init.unwrap();

        let gid_bob = bob.process_welcome(&welcome).unwrap();
        let gid_carol = carol.process_welcome(&welcome).unwrap();
        assert_eq!(gid_bob, "grp_test_1");
        assert_eq!(gid_carol, "grp_test_1");

        // Snapshot + restore Alice's MLS engine
        let (meta, entries) = alice.export_snapshot().unwrap();
        let mut alice_reloaded =
            MlsEngine::from_snapshot(&meta, entries, &["grp_test_1".to_string()]).unwrap();

        let ct = alice_reloaded
            .encrypt_application_message("grp_test_1", b"secret roadmap")
            .unwrap();
        match bob.process_incoming("grp_test_1", &ct).unwrap() {
            ProcessedMlsPayload::Application { plaintext, .. } => {
                assert_eq!(plaintext, b"secret roadmap");
            }
            _ => panic!("expected application message"),
        }

        // Remove Carol -> Carol must NOT decrypt subsequent messages
        let (remove_commit, new_epoch) = alice_reloaded
            .remove_members_by_prefix("grp_test_1", &["usr_carol:".to_string()])
            .unwrap();
        assert_eq!(new_epoch, 2);

        match bob.process_incoming("grp_test_1", &remove_commit).unwrap() {
            ProcessedMlsPayload::CommitMerged { new_epoch } => assert_eq!(new_epoch, 2),
            _ => panic!("expected commit merged"),
        }

        let ct_after = alice_reloaded
            .encrypt_application_message("grp_test_1", b"post-removal secret")
            .unwrap();
        assert!(carol.process_incoming("grp_test_1", &ct_after).is_err());

        match bob.process_incoming("grp_test_1", &ct_after).unwrap() {
            ProcessedMlsPayload::Application { plaintext, .. } => {
                assert_eq!(plaintext, b"post-removal secret");
            }
            _ => panic!("expected application message"),
        }
    }
}
