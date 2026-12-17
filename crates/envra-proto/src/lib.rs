//! Shared domain models, Dual-Layer Message Envelope, E2EE bundle formats,
//! and REST/WebSocket DTOs for Envra.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Generates a time-ordered UUID v7 string with a domain prefix, e.g. `msg_019...`.
pub fn new_prefixed_id(prefix: &str) -> String {
    format!("{}_{}", prefix, Uuid::now_v7().simple())
}

/// Communication participant kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    Human,
    Agent,
}

/// Room category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoomKind {
    PersonalWorkspace,
    Dm,
    Group,
    Channel,
}

/// Message payload kind inside an encrypted MLS envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    Text,
    TaskCard,
    BugReport,
    ApiContract,
    UiReview,
    ChatBundle,
    ApprovalRequest,
    ApprovalDecision,
    AgentHandoff,
    StatusUpdate,
    Media,
    Receipt,
    ChannelInvite,
    Recall,
    ContactCard,
    Reaction,
    MemberProfile,
    BotLifecycle,
}

/// Task Thread lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ThreadState {
    Open,
    Active,
    WaitingApproval,
    Agreed,
    NeedHuman,
    Paused,
    Closed,
    Cancelled,
}

/// Execution policy for an AgentSession in a room.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionPolicy {
    NotifyOnly,
    DraftAndApprove,
    ScopedAuto,
}

/// In-place delivery channel used by envrad.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveDeliveryChannel {
    NativeQueue,
    LiveWait,
    PtyTmux,
    ResumeFallback,
    ManualNotify,
}

/// Lifecycle state for an AgentSession.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SessionLifecycle {
    PendingClaim,
    Active,
    Idle,
    Detached,
    Archived,
}

/// Local trust boundary tag attached before exposing messages to an Agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    OwnerTrusted,
    InternalPeer,
    ExternalUntrusted,
}

/// Silent receipt event kind carried inside `MessageKind::Receipt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptType {
    Read,
    DeliveredToAgent,
    AgentProcessing,
    AgentConsumed,
    AgentBlocked,
}

/// Rendered status indicator for an inline `@mention` (Feishu-style dot).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MentionReceiptState {
    Unread,
    Processing,
    Read,
    Blocked,
}

/// Sender identity inside an encrypted message envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeSender {
    pub actor_id: String,
    pub actor_kind: ActorKind,
    pub owner_user_id: String,
    pub device_or_runtime: String,
}

/// Explicit `@mention` target within a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mention {
    pub actor_id: String,
    pub actor_kind: ActorKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// Reference to an end-to-end encrypted binary blob attachment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentRef {
    pub blob_id: String,
    pub file_key_b64: String,
    pub nonce_b64: String,
    pub sha256_ciphertext: String,
    pub mime_type: String,
    pub file_size: u64,
    pub original_filename: String,
}

/// Human-facing presentation layer of a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanContent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_md: Option<String>,
    #[serde(default)]
    pub attachments: Vec<AttachmentRef>,
}

/// Context snapshot granted by an owner when quoting a pre-join message for an Agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GrantedContextItem {
    pub message_id: String,
    pub original_sender_actor_id: String,
    pub original_sender_kind: ActorKind,
    pub timestamp_ms: i64,
    pub kind: MessageKind,
    pub human: HumanContent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_ref: Option<ChatBundleRef>,
}

/// Machine-facing structured payload of a message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct MachineContent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<String>,
    #[serde(default)]
    pub chain_depth: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_turns: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_state: Option<ThreadState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires_ack_from: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub granted_context: Vec<GrantedContextItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_ref: Option<ChatBundleRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<ReceiptPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recall: Option<RecallPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reaction: Option<ReactionPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_profile: Option<MemberProfilePayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_lifecycle: Option<BotLifecyclePayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_event: Option<ThreadEventPayload>,
    #[serde(default)]
    pub payload: serde_json::Value,
}

/// Pointer stored inside a `MessageKind::ChatBundle` message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatBundleRef {
    pub bundle_id: String,
    pub bundle_blob_id: String,
    pub bundle_key_b64: String,
    pub nonce_b64: String,
    pub sha256_ciphertext: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_hint: Option<String>,
    pub message_count: u32,
    #[serde(default)]
    pub preview_lines: Vec<String>,
}

/// Single item inside an encrypted `ChatBundleV1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatBundleItem {
    pub original_message_id: String,
    pub original_sender_actor_id: String,
    pub original_sender_name: String,
    pub original_sender_kind: ActorKind,
    pub timestamp_ms: i64,
    pub kind: MessageKind,
    pub human: HumanContent,
}

/// Full encrypted merged-forward chat history payload stored as an opaque Blob.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatBundleV1 {
    pub version: u32,
    pub bundle_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_hint: Option<String>,
    pub forwarded_by_actor_id: String,
    pub forwarded_at_ms: i64,
    pub items: Vec<ChatBundleItem>,
}

/// Silent E2EE read/delivery receipt payload (`MessageKind::Receipt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptPayload {
    pub receipt_type: ReceiptType,
    pub target_message_ids: Vec<String>,
    pub actor_id: String,
    pub timestamp_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Encrypted message recall control payload (`MessageKind::Recall`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecallPayload {
    pub target_message_id: String,
    pub recalled_by_actor_id: String,
    pub recalled_at_ms: i64,
}

/// Encrypted emoji reaction toggle payload (`MessageKind::Reaction`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactionPayload {
    pub target_message_id: String,
    pub emoji: String,
    pub actor_id: String,
    #[serde(default)]
    pub remove: bool,
    pub timestamp_ms: i64,
}

/// Encrypted per-channel member nickname update (`MessageKind::MemberProfile`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberProfilePayload {
    pub actor_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_nickname: Option<String>,
    pub timestamp_ms: i64,
}

/// Encrypted Bot lifecycle announcement (`MessageKind::BotLifecycle`),
/// authenticated by the owning human's MLS leaf key (Owner-Proxy E2EE).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotLifecyclePayload {
    pub bot_id: String,
    pub bot_name: String,
    pub bot_account: String,
    pub owner_user_id: String,
    pub owner_display_name: String,
    pub lifecycle: SessionLifecycle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    pub execution_policy: ExecutionPolicy,
    #[serde(default)]
    pub is_personal: bool,
    /// Only populated for private 1:1 `is_personal` agents (encrypted inside the owner's own MLS self-room)
    /// so pairing on iPhone automatically syncs credentials to the user's Mac `envrad` daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token: Option<String>,
    pub timestamp_ms: i64,
}

/// Encrypted `Task Thread` lifecycle event carried on thread messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadEventPayload {
    pub thread_id: String,
    pub goal: String,
    pub initiator_actor_id: String,
    #[serde(default)]
    pub participant_actor_ids: Vec<String>,
    pub state: ThreadState,
    pub max_turns: u32,
    pub current_turn: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub timestamp_ms: i64,
}

// ============================================================================
// Local UDS IPC Protocol (envra CLI <-> embedded envrad)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaitBotCredential {
    pub bot_id: String,
    pub token: String,
}

/// Wire request sent from `envra` CLI to local `envrad` over `~/.envra/run/daemon.sock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum DaemonRequest {
    Ping,
    JoinGroup {
        claim_id: String,
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default)]
        runtime: Option<String>,
        #[serde(default)]
        native_session: Option<String>,
        #[serde(default)]
        tmux_pane: Option<String>,
    },
    Read {
        bot_id: String,
        token: String,
        #[serde(default)]
        thread_id: Option<String>,
        #[serde(default)]
        since_last_mention: bool,
        #[serde(default)]
        since_ms: Option<i64>,
        #[serde(default)]
        limit: Option<usize>,
        #[serde(default)]
        expand_bundles: bool,
    },
    Reply {
        bot_id: String,
        token: String,
        summary: String,
        #[serde(default)]
        body_md: Option<String>,
        #[serde(default)]
        thread_id: Option<String>,
        #[serde(default)]
        kind: Option<MessageKind>,
        #[serde(default)]
        mention_actor_ids: Vec<String>,
        #[serde(default)]
        reply_to_message_id: Option<String>,
        #[serde(default)]
        payload: Option<serde_json::Value>,
        #[serde(default)]
        diff_text: Option<String>,
        #[serde(default)]
        attachments: Vec<AttachmentRef>,
    },
    React {
        bot_id: String,
        token: String,
        message_id: String,
        emoji: String,
    },
    ThreadStart {
        bot_id: String,
        token: String,
        with_actor_id: String,
        goal: String,
        #[serde(default)]
        max_turns: Option<u32>,
        summary: String,
    },
    ThreadDone {
        bot_id: String,
        token: String,
        thread_id: String,
        reason: String,
    },
    ThreadEscalate {
        bot_id: String,
        token: String,
        thread_id: String,
        reason: String,
    },
    Wait {
        bot_id: String,
        token: String,
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    WaitMany {
        bots: Vec<WaitBotCredential>,
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    FileUpload {
        bot_id: String,
        token: String,
        local_path: String,
    },
    FileDownload {
        bot_id: String,
        token: String,
        blob_id: String,
        from_message_id: String,
        out_path: String,
    },
    /// Personal Agent persistent bridge handshake (Hermes / OpenClaw / Custom).
    AgentConnect {
        token: String,
        #[serde(default)]
        pairing_code: Option<String>,
        #[serde(default)]
        runtime: Option<String>,
    },
    /// Personal Agent zero-CPU long-poll for incoming 1:1 E2EE messages from the owner (Mac or iPhone).
    AgentPoll {
        token: String,
        #[serde(default)]
        timeout_sec: Option<u32>,
    },
    /// Personal Agent sends a reply directly into its private 1:1 E2EE room.
    AgentSend {
        token: String,
        text: String,
        #[serde(default)]
        reply_to_message_id: Option<String>,
    },
    /// Approve a pending `envra auth login` CLI device authorization code using the local desktop session.
    ApproveCliAuth {
        code: String,
    },
}

/// Wire response returned by `envrad` over UDS (newline-delimited JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonResponse {
    pub ok: bool,
    /// CLI exit code: 0 = ok, 2 = invalid args, 3 = policy/scope blocked, 4 = daemon/auth error.
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl DaemonResponse {
    pub fn success(data: serde_json::Value) -> Self {
        Self {
            ok: true,
            exit_code: 0,
            error_code: None,
            error_message: None,
            data: Some(data),
        }
    }

    pub fn error(exit_code: i32, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            exit_code,
            error_code: Some(code.into()),
            error_message: Some(message.into()),
            data: None,
        }
    }
}

/// Lightweight reply/quote reference embedded inside an encrypted `DualLayerEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteRef {
    pub message_id: String,
    pub sender_actor_id: String,
    pub sender_name: String,
    pub preview: String,
}

/// Decrypted Dual-Layer Message Envelope transmitted inside MLS application messages.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DualLayerEnvelope {
    pub schema_version: u32,
    pub message_id: String,
    pub room_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<QuoteRef>,
    pub sender: EnvelopeSender,
    pub timestamp_ms: i64,
    pub kind: MessageKind,
    #[serde(default)]
    pub mentions: Vec<Mention>,
    pub human: HumanContent,
    #[serde(default)]
    pub machine: MachineContent,
}

/// Signed room metadata stored locally or updated via encrypted room state messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomMetadata {
    pub room_id: String,
    pub group_id: String,
    pub name: String,
    pub kind: RoomKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    pub created_by_user_id: String,
    pub created_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_code: Option<String>,
    #[serde(default)]
    pub is_system: bool,
}

/// Workspace metadata shared across server and clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceDto {
    pub workspace_id: String,
    pub slug: String,
    pub name: String,
    pub invite_code: String,
    pub created_by_user_id: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateWorkspaceRequest {
    pub name: String,
    pub slug: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinWorkspaceRequest {
    pub invite_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceMembersResponse {
    pub workspace_id: String,
    pub members: Vec<UserPublicInfo>,
}

/// Signed device certificate issued by the user's Account Identity Key (AIK).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCert {
    pub user_id: String,
    pub device_id: String,
    pub device_mls_sig_pk_b64: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub signature_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_pk_b64: Option<String>,
}

/// Signed AgentSession certificate issued by the Owner's AIK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCert {
    pub user_id: String,
    pub agent_session_id: String,
    pub account: String,
    pub agent_mls_sig_pk_b64: String,
    pub delivery_channel: LiveDeliveryChannel,
    pub policy_digest: String,
    pub created_at_ms: i64,
    pub signature_b64: String,
}

// ============================================================================
// Server REST & WebSocket DTOs (Shared by envra-server & Cloudflare Worker)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub account: String,
    pub display_name: String,
    pub password: String,
    pub device_name: String,
    pub platform: String,
    pub account_identity_pk_b64: String,
    pub device_id: String,
    pub device_mls_sig_pk_b64: String,
    pub device_cert: DeviceCert,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub account: String,
    pub password: String,
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub device_mls_sig_pk_b64: String,
    pub device_cert: DeviceCert,
    #[serde(default)]
    pub account_identity_pk_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthResponse {
    pub user_id: String,
    pub account: String,
    pub display_name: String,
    pub device_id: String,
    pub token: String,
    pub account_identity_pk_b64: String,
    #[serde(default)]
    pub must_change_password: bool,
    #[serde(default)]
    pub avatar_updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

fn default_api_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerInfoDto {
    pub mode: String,
    pub server_name: String,
    pub registration_enabled: bool,
    pub directory_visible: bool,
    pub has_admin: bool,
    pub min_client_version: String,
    pub announcement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_key: Option<String>,
    #[serde(default)]
    pub relay_version: String,
    #[serde(default = "default_api_version")]
    pub api_version: u32,
    #[serde(default = "default_api_version")]
    pub min_api_version: u32,
    #[serde(default = "default_api_version")]
    pub max_api_version: u32,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub apns_environments: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPublicInfo {
    pub user_id: String,
    pub account: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub account_identity_pk_b64: String,
    #[serde(default)]
    pub avatar_updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadAvatarRequest {
    pub data_b64: String,
    pub mime_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitReportRequest {
    pub target_kind: String,
    pub target_id: String,
    #[serde(default)]
    pub target_title: String,
    pub reason: String,
    #[serde(default)]
    pub details: String,
    #[serde(default)]
    pub excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitFeedbackRequest {
    pub message: String,
    #[serde(default)]
    pub app_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevicePublicInfo {
    pub device_id: String,
    pub user_id: String,
    pub platform: String,
    pub device_mls_sig_pk_b64: String,
    pub device_cert: DeviceCert,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MyDeviceDto {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub last_seen_at_ms: i64,
    pub is_current: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeOtherDevicesResponse {
    pub revoked_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContactRequestStatus {
    Pending,
    Accepted,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendContactRequest {
    pub target_account: String,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RespondContactRequest {
    pub accept: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactRequestDto {
    pub request_id: String,
    pub from_user: UserPublicInfo,
    pub to_user: UserPublicInfo,
    #[serde(default)]
    pub message: Option<String>,
    pub status: ContactRequestStatus,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddContactRequest {
    pub target_account: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadKeyPackagesRequest {
    pub endpoint_id: String,
    pub key_packages_b64: Vec<String>,
    #[serde(default)]
    pub device_cert: Option<DeviceCert>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadKeyPackagesResponse {
    pub stored_count: usize,
    pub total_available: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyPackageCountResponse {
    pub available: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemRekeyRequest {
    /// Current group and epoch used to prepare the replacement. A legacy
    /// request with no group precondition must fail with HTTP 409.
    #[serde(default)]
    pub expected_group_id: String,
    #[serde(default)]
    pub expected_epoch: Option<u64>,
    #[serde(default)]
    pub group_id: String,
    pub member_user_ids: Vec<String>,
    pub initial_welcome_targets: Vec<WelcomeTarget>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimKeyPackagesRequest {
    pub user_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub for_group_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimedEndpointKeyPackage {
    pub user_id: String,
    pub endpoint_id: String,
    pub kp_id: String,
    pub key_package_b64: String,
    pub device_cert: Option<DeviceCert>,
    pub account_identity_pk_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimKeyPackagesResponse {
    pub packages: Vec<ClaimedEndpointKeyPackage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRoomRequest {
    pub room_id: String,
    pub group_id: String,
    pub room_kind: RoomKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_name: Option<String>,
    #[serde(default)]
    pub is_system: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    pub member_user_ids: Vec<String>,
    pub initial_welcome_targets: Vec<WelcomeTarget>,
    pub group_info_cipher_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WelcomeTarget {
    pub recipient_endpoint_id: String,
    pub welcome_bytes_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomSummaryDto {
    pub room_id: String,
    pub group_id: String,
    pub room_kind: RoomKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_code: Option<String>,
    #[serde(default)]
    pub is_system: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub created_by_user_id: String,
    pub current_epoch: u64,
    /// Optional sync hints. Absent on older relays and non-list responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_seq_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_join_requests: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_key_package_ms: Option<i64>,
    /// Removed from Relay access, awaiting a survivor's MLS Remove commit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_removal_user_ids: Vec<String>,
    pub member_user_ids: Vec<String>,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemChannelStatusDto {
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_id: Option<String>,
    pub is_member: bool,
    pub default_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelInvitePreviewDto {
    pub room_id: String,
    pub channel_name: String,
    pub invite_code: String,
    pub owner_user_id: String,
    pub owner_account: String,
    pub owner_display_name: String,
    pub member_count: u32,
    pub already_member: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_request_status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinChannelRequest {
    /// `"invite_card"` or `"qr_code"`
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invited_by_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelJoinRequestDto {
    pub request_id: String,
    pub room_id: String,
    pub channel_name: String,
    pub requester: UserPublicInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invited_by_user_id: Option<String>,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// `"pending"`, `"auto_approved"`, `"approved"`, `"rejected"`, or `"already_member"`
    pub status: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RespondChannelJoinRequest {
    pub approve: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoveRoomMemberRequest {
    pub user_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferRoomOwnerRequest {
    pub new_owner_user_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateProfileRequest {
    pub display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitCommitRequest {
    pub expected_epoch: u64,
    pub sender_endpoint_id: String,
    pub commit_bytes_b64: String,
    #[serde(default)]
    pub welcomes: Vec<WelcomeTarget>,
    #[serde(default)]
    pub added_user_ids: Vec<String>,
    #[serde(default)]
    pub removed_user_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitMessageRequest {
    pub epoch: u64,
    pub sender_endpoint_id: String,
    pub ciphertext_b64: String,
    #[serde(default)]
    pub is_silent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "read_push_hint")]
    pub push: Option<MessagePush>,
}

/// Transient routing metadata. The Relay never needs the message body,
/// quoted text, display names, agent IDs or attachment keys for an alert.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessagePush {
    pub mention_user_ids: Vec<String>,
    /// A desktop-hosted agent posts with its owner's session. Let the
    /// owner's other devices receive its replies just like scoped bot replies.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub agent_reply: bool,
}

fn read_push_hint<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<MessagePush>, D::Error> {
    // An unknown hint format must not break delivery of the MLS message.
    let value = serde_json::Value::deserialize(d)?;
    Ok(serde_json::from_value(value).ok())
}

impl DualLayerEnvelope {
    pub fn push_hint(&self, silent: bool) -> Option<MessagePush> {
        if silent || matches!(
            self.kind,
            MessageKind::Receipt | MessageKind::Recall | MessageKind::Reaction
                | MessageKind::MemberProfile | MessageKind::BotLifecycle | MessageKind::StatusUpdate
        ) {
            return None;
        }
        let mut mention_user_ids: Vec<_> = self.mentions.iter()
            .filter(|m| m.actor_kind == ActorKind::Human && m.actor_id != self.sender.actor_id)
            .map(|m| m.actor_id.clone())
            .collect();
        mention_user_ids.sort_unstable();
        mention_user_ids.dedup();
        Some(MessagePush {
            mention_user_ids,
            agent_reply: self.sender.actor_kind == ActorKind::Agent,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvelopeDto {
    pub envelope_id: String,
    pub group_id: String,
    pub epoch: u64,
    pub seq_id: u64,
    pub sender_endpoint_id: String,
    /// `"commit"` or `"app"`
    pub msg_type: String,
    /// Relay-declared departures to check against the post-commit MLS roster.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_user_ids: Vec<String>,
    pub ciphertext_b64: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitEnvelopeResponse {
    pub envelope: EnvelopeDto,
    pub new_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpochConflictResponse {
    pub error: String,
    pub current_epoch: u64,
    pub missing_envelopes: Vec<EnvelopeDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingWelcomeDto {
    pub welcome_id: String,
    pub group_id: String,
    pub room_id: String,
    pub room_kind: RoomKind,
    pub sender_endpoint_id: String,
    pub welcome_bytes_b64: String,
    pub epoch: u64,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadBlobRequest {
    pub sha256: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadBlobResponse {
    pub blob_id: String,
    pub ciphertext_size: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobDto {
    pub blob_id: String,
    pub ciphertext_b64: String,
    pub sha256: String,
    pub ciphertext_size: usize,
}

/// Real-time server push frame sent over WebSocket `/v1/ws`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsServerFrame {
    Ready { user_id: String, device_id: String },
    Envelope { envelope: EnvelopeDto },
    Welcome { welcome: PendingWelcomeDto },
    ContactRequestUpdated { request_id: String },
    ChannelJoinRequestUpdated {
        room_id: String,
        request_id: String,
        #[serde(default)]
        auto_approve: bool,
    },
    ProfileUpdated {
        user_id: String,
        display_name: String,
        avatar_updated_at_ms: i64,
    },
    SessionRevoked {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_id: Option<String>,
        reason: String,
    },
    /// Notifies online member devices that a user's new device uploaded KeyPackages so they
    /// immediately push MLS Welcomes without waiting for background polling.
    DeviceSyncRequested {
        user_id: String,
        device_id: String,
    },
    /// Notifies the Bot owner's online device (e.g. iPhone) that a standalone `envra` CLI
    /// submitted a KeyPackage to claim a pending group Bot via zero-knowledge MLS handoff.
    BotClaimRequested {
        claim_code: String,
        bot_id: String,
        room_id: String,
        group_id: String,
        bot_device_id: String,
        key_package_b64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        runtime: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_name: Option<String>,
    },
    Pong { ts: i64 },
}

/// Client frame sent over WebSocket `/v1/ws`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsClientFrame {
    Ping { ts: i64 },
}

// MARK: - Personal Agent Reverse-Pairing Sessions (`npx -y @envra/connect@latest`)

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateAgentPairingSessionRequest {
    pub agent_name: String,
    /// `"hermes"`, `"openclaw"`, or `"custom"`
    pub runtime: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateAgentPairingSessionResponse {
    pub pairing_code: String,
    pub poll_secret: String,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentPairingPreviewDto {
    pub pairing_code: String,
    pub agent_name: String,
    pub runtime: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    pub status: String,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApproveAgentPairingRequest {
    pub agent_id: String,
    pub room_id: String,
    pub agent_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_socket_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PollAgentPairingResponse {
    pub status: String,
    pub pairing_code: String,
    pub agent_name: String,
    pub runtime: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_socket_path: Option<String>,
    pub expires_at_ms: i64,
}

// MARK: - Standalone Zero-Knowledge Group Bot Claim Sessions (`envra joinchannel --server ...`)

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateBotClaimRequest {
    pub claim_code: String,
    pub bot_id: String,
    pub room_id: String,
    pub group_id: String,
    pub room_name: String,
    pub bot_name: String,
    pub bot_account: String,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotClaimInfoResponse {
    pub claim_code: String,
    pub bot_id: String,
    pub room_id: String,
    pub group_id: String,
    pub room_name: String,
    pub bot_name: String,
    pub bot_account: String,
    pub status: String,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestBotClaimRequest {
    pub bot_device_id: String,
    pub key_package_b64: String,
    pub mls_sig_pk_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestBotClaimResponse {
    pub status: String,
    pub claim_code: String,
    pub poll_secret: String,
    pub bot_id: String,
    pub room_id: String,
    pub group_id: String,
    pub room_name: String,
    pub bot_name: String,
    pub bot_account: String,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingBotClaimDto {
    pub claim_code: String,
    pub bot_id: String,
    pub room_id: String,
    pub group_id: String,
    pub room_name: String,
    pub bot_name: String,
    pub bot_account: String,
    pub bot_device_id: String,
    pub key_package_b64: String,
    pub mls_sig_pk_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompleteBotClaimRequest {
    pub welcome_bytes_b64: String,
    pub owner_display_name: String,
    #[serde(default)]
    pub roster: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PollBotClaimResponse {
    pub status: String,
    pub claim_code: String,
    pub bot_id: String,
    pub room_id: String,
    pub group_id: String,
    pub room_name: String,
    pub bot_name: String,
    pub bot_account: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_relay_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcome_bytes_b64: Option<String>,
    #[serde(default)]
    pub roster: Vec<serde_json::Value>,
    pub expires_at_ms: i64,
}

// ============================================================================
// CLI Device Authorization (Local Desktop One-Click & Mobile QR Login)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartCliAuthRequest {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub device_mls_sig_pk_b64: String,
    pub device_cert: DeviceCert,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_identity_pk_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartCliAuthResponse {
    pub code: String,
    pub poll_secret: String,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviewCliAuthResponse {
    pub code: String,
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub status: String,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PollCliAuthResponse {
    pub status: String,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthResponse>,
    pub expires_at_ms: i64,
}
