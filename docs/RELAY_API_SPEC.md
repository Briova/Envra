# Envra Relay API v1 & Compatibility Specification

> **Status**: Stable Draft (`v1.1.0` / Protocol `api_version = 1`)  
> **Applies to**: Both reference Relay implementations — Cloudflare Workers (`deploy/cloudflare`) and Self-Hosted Rust Relay (`crates/envra-server`).  
> **Architecture**: Zero-Knowledge End-to-End Encrypted Relay (OpenMLS RFC 9420 + Client-Side Encrypted Blobs).

---

## 1. Compatibility & Evolution Policy (Read Before Changing Any Endpoint)

Because Envra clients (iOS App Store, macOS, Windows, CLI) and self-hosted Relays update on **independent schedules**, all Relay and client changes MUST obey these five invariants:

1. **Additive-Only `/v1/*` Contract**
   - Never rename, delete, or change the JSON type of an existing field under `/v1/*`.
   - New request fields MUST be optional with safe server defaults.
   - New response fields MUST be optional and clients MUST deserialize with ignore-unknown-fields + defaults (`#[serde(default)]` in Rust, optional chaining in JS/Swift).
2. **Bidirectional Version & Capability Handshake (`GET /v1/server/info`)**
   - Every client queries `GET /v1/server/info` when connecting and periodically on refresh.
   - The Relay advertises `relay_version`, `api_version`, `min_api_version`, `max_api_version`, `min_client_version`, and `capabilities: string[]`.
   - **Old App + New Relay**:
     - If `app_version < server.min_client_version` or `client_api_version < server.min_api_version`, the client MUST NOT crash; it displays a non-blocking update banner directing the user to update Envra.
   - **New App + Old Relay**:
     - Older Relays may omit `relay_version`, `api_version`, or `capabilities`. Clients treat missing `api_version` as `1` and missing `capabilities` as `[]`.
     - If the Relay lacks a capability required by a newer feature, the client degrades gracefully (hides/disables the feature or shows *"Update your Envra Relay server to use this feature"*) and shows a dismissible banner when the Relay is noticeably outdated.
3. **Graceful HTTP Fallback**
   - Clients MUST handle `404 Not Found` / `405 Method Not Allowed` on optional newer endpoints gracefully (e.g., `/v1/blobs/raw` falling back to `/v1/blobs`) and MUST handle `429 Too Many Requests` (`Retry-After`) without crashing or retrying in tight loops.
4. **Zero-Downtime Data Migrations**
   - Schema changes (new columns, indexes, token hashing) MUST be idempotent and backward-compatible with live sessions. Never invalidate all active user sessions during a minor Relay upgrade.
5. **Deprecation Window**
   - Breaking changes require a new `/v2/*` namespace while keeping `/v1/*` operational for at least 6 months with `Deprecation: true` and `Sunset` HTTP response headers.

---

## 2. Standard Request & Response Conventions

### Request Headers
| Header | Required | Description |
|---|---|---|
| `Authorization` | Authenticated routes | `Bearer <session_token>` |
| `Content-Type` | JSON routes | `application/json` |
| `X-Envra-Client` | Recommended | Client identifier & version, e.g. `macos/1.0.0`, `ios/1.0.0`, `windows/1.0.0`, `cli/1.0.0` |
| `X-Envra-Api-Version` | Recommended | Highest API major version supported by client (`1`) |

### Standard Error Envelope
All non-2xx responses return JSON:
```json
{
  "error": "Human-readable error explanation",
  "code": "rate_limited",
  "retry_after_sec": 30
}
```
> **Compatibility note**: Existing clients read `error` (string). `code` and `retry_after_sec` are additive optional fields.

### Standard Machine-Readable Error Codes
| HTTP Status | `code` | Meaning & Client Handling |
|---|---|---|
| `400` | `bad_request` / `invalid_argument` | Malformed request or validation failure |
| `401` | `unauthorized` / `session_revoked` / `session_expired` | Token invalid, expired, or device revoked -> prompt re-login |
| `403` | `forbidden` / `account_disabled` / `blocked` / `not_room_member` | Permission denied (e.g., removed from group -> preserve local history as read-only) |
| `404` | `not_found` / `room_not_found` | Resource missing (e.g., disbanded group -> preserve local history as read-only) |
| `409` | `conflict` / `epoch_conflict` | Concurrent MLS epoch update -> sync envelopes and retry |
| `413` | `payload_too_large` | Body exceeds route limit (4 MB JSON / configured blob limit) |
| `426` | `client_update_required` | Client below `min_client_version` or `min_api_version` -> show update prompt |
| `429` | `rate_limited` | Rate limit exceeded -> honor `Retry-After` header / `retry_after_sec` |
| `503` | `service_unavailable` | Relay initializing or database temporarily unreachable |

### Security Response Headers
All Relay responses include:
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Cache-Control: no-store` (on API and auth endpoints)
- Strict `Content-Security-Policy` on `/admin` web UI; `/admin/*` does NOT emit `Access-Control-Allow-Origin: *`.

---

## 3. Discovery & Health Endpoints

### `GET /health`
Unauthenticated liveness/readiness probe.
```json
{
  "ok": true,
  "service": "envra-relay",
  "relay_version": "1.1.0",
  "api_version": 1,
  "has_db": true,
  "has_r2": true,
  "has_ws": true
}
```

### `GET /v1/server/info`
Unauthenticated workspace discovery & protocol handshake endpoint (`relay_version` identifies the wire protocol compatibility release such as `1.1.0`, independently of the Rust Cargo package version `0.1.0`).
```json
{
  "mode": "self_hosted",
  "server_name": "Acme Workspace",
  "registration_enabled": false,
  "directory_visible": true,
  "has_admin": true,
  "min_client_version": "0.1.0",
  "announcement": "",
  "relay_version": "1.1.0",
  "api_version": 1,
  "min_api_version": 1,
  "max_api_version": 1,
  "capabilities": [
    "raw_blobs",
    "r2_storage",
    "ws_push",
    "agent_pairing",
    "dm_idempotent",
    "room_disband_404",
    "atomic_seq",
    "token_hash_v1",
    "rate_limit_v1"
  ]
}
```

#### Capability Registry
| Capability | Meaning |
|---|---|
| `raw_blobs` | Supports binary `/v1/blobs/raw` and `/v1/blobs/{id}/raw` streaming |
| `r2_storage` | Uses Cloudflare R2 (or external disk blob store) instead of inline DB base64 |
| `ws_push` | Supports real-time WebSocket push at `/v1/ws` |
| `agent_pairing` | Supports Personal Agent QR/code pairing endpoints (`/v1/agent-pairing/*`) |
| `bot_claims` | Supports zero-knowledge Standalone Group Bot claiming (`/v1/bot-claims/*`) and room-scoped `btok_...` tokens |
| `dm_idempotent` | `POST /v1/rooms` deduplicates 1:1 DMs for the same user pair |
| `room_disband_404` | `GET /v1/rooms/{id}/members` returns `404` for disbanded groups vs `403` for removed members |
| `atomic_seq` | Envelopes use atomic monotonic `seq_id` allocation with `(group_id, seq_id)` uniqueness |
| `token_hash_v1` | Stores SHA-256 hashed session tokens expiring 90 days from session creation |
| `rate_limit_v1` | Enforces tiered rate limits with `429` + `Retry-After` |

---

## 4. Core API Endpoints (`/v1/*`)

### Authentication & Account
| Method | Path | Auth | Rate Limit | Notes |
|---|---|---|---|---|
| `POST` | `/v1/auth/register` | Public | Worker 5 / 15m, Rust 20 / 10m per IP | Disabled when `registration_enabled = false` |
| `POST` | `/v1/auth/login` | Public | Worker 15 per IP and 10 per account, Rust 20 per IP/account pair per 5m | Returns `token`, `user_id`, `device_id`, `must_change_password` |
| `POST` | `/v1/auth/change-password` | Bearer | 10 / 15m per user | Clears `must_change_password` flag |
| `GET` | `/v1/devices` | Bearer | Standard | Lists active devices for current user |
| `DELETE` | `/v1/devices/{device_id}` | Bearer | Standard | Revokes target device & disconnects WS |
| `POST` | `/v1/devices/revoke-others` | Bearer | Standard | Signs out all other devices |

### Users, Directory, Contacts & Blocks
| Method | Path | Auth | Notes |
|---|---|---|---|
| `GET` | `/v1/directory/users` | Bearer | Workspace member directory (when `directory_visible = true`) |
| `GET` | `/v1/users/search?q=` | Bearer | Search by account/display name |
| `PATCH` | `/v1/users/me` | Bearer | Update `display_name` |
| `PUT` / `DELETE` | `/v1/users/me/avatar` | Bearer | Upload/delete avatar (max 512 KB) |
| `GET` | `/v1/users/{user_id}/avatar` | Bearer | Returns avatar image bytes (`Cache-Control: private, max-age=3600`) |
| `GET` / `DELETE` | `/v1/contacts`, `/v1/contacts/{user_id}` | Bearer | Contact list management |
| `GET` / `POST` | `/v1/contacts/requests`, `/v1/contacts/requests/{id}/respond` | Bearer | Contact request workflow |
| `GET` / `POST` / `DELETE` | `/v1/blocks`, `/v1/blocks/{user_id}` | Bearer | Block/unblock users |

### Workspaces & Rooms (Channels / Groups / DMs)
| Method | Path | Auth | Notes |
|---|---|---|---|
| `GET` / `POST` | `/v1/workspaces` | Bearer | List/create workspaces |
| `POST` | `/v1/workspaces/join` | Bearer | Join workspace by invite code |
| `GET` | `/v1/workspaces/{id}/members` | Bearer | List workspace members |
| `GET` | `/v1/rooms` | Bearer | Lists all rooms for caller with `member_user_ids` (batched, no N+1) |
| `POST` | `/v1/rooms` | Bearer | Creates DM (idempotent per user pair), Group, or Channel |
| `GET` | `/v1/rooms/system` | Bearer | System `#General` channel status |
| `POST` | `/v1/rooms/{id}/rekey` & `/system-rekey` | Bearer | Requires the current `expected_group_id` and `expected_epoch`. Stale or missing preconditions return 409 |
| `GET` | `/v1/rooms/{id}/members` | Bearer | `200` members, `403` removed member, `404` disbanded group |
| `POST` | `/v1/rooms/{id}/leave` | Bearer | Revokes access and queues MLS removal. The leaving device deletes local history and keys |
| `POST` | `/v1/rooms/{id}/members/remove` | Bearer | Legacy removal revokes access and queues MLS rotation |
| `POST` | `/v1/rooms/{id}/transfer-owner` | Bearer | Transfer group ownership |
| `DELETE` | `/v1/rooms/{id}` | Bearer | Owner disbands group (all members keep read-only local history) |

The list response may contain `latest_seq_id`, `has_join_requests` and `latest_key_package_ms`. These are sync hints. Fall back to checking the corresponding resource when a hint is absent. Cache a negative device lookup only briefly and invalidate it when membership or the KeyPackage timestamp changes. Always use the returned `room_id` and `group_id` on creation. Either may differ from the proposed IDs for an existing DM.

### MLS E2EE Messaging & Delivery
| Method | Path | Auth | Rate Limit | Notes |
|---|---|---|---|---|
| `POST` | `/v1/key-packages` | Bearer | 30 / min | Upload MLS KeyPackages for caller device |
| `GET` | `/v1/key-packages/count` | Bearer | Standard | Unconsumed KeyPackage count |
| `POST` | `/v1/key-packages/claim` | Bearer | Standard | Atomically claim 1 KeyPackage per target device |
| `POST` | `/v1/groups/{group_id}/commits` | Bearer | 120 / min | Atomic CAS on `expected_epoch`, allocates `seq_id`, stores commit + welcomes, async WS fan-out |
| `POST` | `/v1/groups/{group_id}/messages` | Bearer | Worker 180 / min, Rust 120 / min | Atomic `seq_id` reservation verifying `epoch == current_epoch`, stores ciphertext envelope, async WS fan-out |
| `GET` | `/v1/groups/{group_id}/envelopes?after_seq=N` | Bearer | Standard | Incremental pull up to 500 envelopes ordered by `seq_id ASC` |
| `GET` | `/v1/welcomes` | Bearer | Standard | Unacked pending MLS Welcomes for caller device |
| `POST` | `/v1/welcomes/{welcome_id}/ack` | Bearer | Standard | Marks Welcome consumed |

#### Synchronization and membership

Track the contiguous sequence per group. If a WebSocket event or send acknowledgement arrives ahead of that position, pull from the previous cursor. Continue after every full page. A Welcome may already include one or more earlier commits. Skip those commits and ciphertext from before the join epoch. A sorted pull may have gaps after retention cleanup.

Persist the receive state, local effects and cursor in one transaction before notifying the UI. Acknowledge a Welcome only after persisting its group and room. Match an outgoing message or proposed commit with its exact ciphertext on acknowledgment or replay.

The owner can submit an MLS Remove for all of a member's devices with `removed_user_ids`. A voluntary departure or legacy removal revokes access immediately and queues any outstanding removals, including associated bot identities. An empty room can be dissolved.

1. If `GET /v1/rooms` returns nonempty `pending_removal_user_ids`, the Relay rejects sends, additions and group replacement with HTTP 409. A remaining member with current keys must synchronize and handle the entire set.
2. Remove all matching MLS endpoints. If none are present, advance the epoch with an MLS update. Submit the exact pending set in `removed_user_ids`, with no additions or Welcomes. On conflict, pull again and refresh the room summary.
3. The Relay commits the epoch, envelope and pending-set changes together. Clients receiving a commit validate that the announced endpoints are absent before persisting the new state. Treat absent removal fields as empty for older envelopes.

Room replacement requires the current group ID and epoch from the same summary. For ordinary rooms the submitted membership must match the current roster, and Welcome recipients must belong to it. Upgrade the client alongside the Relay. Older clients cannot complete pending removals or replace a group without version preconditions. Existing copies of messages cannot be revoked.

### Encrypted Blobs (Attachments)
| Method | Path | Auth | Rate Limit | Notes |
|---|---|---|---|---|
| `POST` | `/v1/blobs/raw` | Bearer | 60 / min | Raw binary ciphertext upload with `X-Blob-Sha256` header |
| `GET` | `/v1/blobs/{blob_id}/raw` | Bearer | Standard | Raw binary ciphertext download |
| `POST` / `GET` | `/v1/blobs`, `/v1/blobs/{blob_id}` | Bearer | Uploads share the raw limit | Legacy Base64 JSON fallback |

Prefer the raw endpoints. Send ciphertext as `application/octet-stream`. A successful upload returns `blob_id`, `ciphertext_size` and the supplied `sha256`. Raw downloads stream the ciphertext and return the supplied digest in `X-Blob-Sha256`. Clients must verify downloaded data using authenticated metadata from the encrypted message.

The JSON upload body contains `sha256` and `ciphertext_b64` in either order. Use standard padded Base64 without line breaks. JSON downloads include these fields plus `blob_id` and `ciphertext_size`. Both implementations stream both formats. New uploads count decoded ciphertext bytes for size and quota. Some older JSON records report the Base64 length. Clients should derive the downloaded byte count from the actual data.

The default ciphertext limit is 25 MiB. Administrators can configure `max_blob_size_mb` from 1 to 128 MiB. The JSON wire limit is the padded Base64 size of that maximum plus 64 KiB for metadata. Both routes count bytes during transfer, including requests without `Content-Length`. Hosting providers may impose a smaller request limit. The Relay rejects empty or malformed payloads with HTTP 400, oversized payloads with HTTP 413, and exhausted storage quotas with HTTP 403.

The Rust Relay requires a writable blob directory. The Worker uses R2 when bound and stores chunks in D1 otherwise. Each Relay checks quota again when publishing the completed upload. A failed transfer cleans up staged data. If a download stream terminates early, discard any partial data and retry the download.

### Personal Agent Pairing & Realtime WebSocket
| Method | Path | Auth | Notes |
|---|---|---|---|
| `POST` | `/v1/agent-pairing/sessions` | Public (rate-limited) | Agent CLI initiates pairing, receives 8-char code |
| `GET` | `/v1/agent-pairing/sessions/{code}` | Public (`poll_secret` required, rate-limited) | Agent CLI polls approval status using `poll_secret` |
| `GET` / `POST` | `/v1/agent-pairing/sessions/{code}/preview` & `/approve` | Bearer | Authenticated user approves Personal Agent pairing |
| `POST` / `GET` | `/v1/bot-claims` & `/v1/bot-claims/pending` | Bearer | Owner registers pending group Bot Claim ID / polls awaiting MLS handoffs |
| `GET` / `POST` | `/v1/bot-claims/{code}/info` & `/request` | Public (rate-limited) | Standalone `envra` CLI submits OpenMLS `KeyPackage` and wakes Owner via WS (`bot_claim_requested`) |
| `POST` / `GET` | `/v1/bot-claims/{code}/complete` & `/poll` | Bearer / Poll Secret | Owner posts MLS `Welcome` -> Relay mints room-scoped `btok_...` token (one-time pickup) |
| `DELETE` | `/v1/bot-tokens/{bot_id}` | Bearer | Owner revokes standalone Bot token & disconnects its WebSocket |
| `GET` (Upgrade) | `/v1/ws` | Bearer / query token (`tok_` or `btok_`) | Real-time push stream (`ready`, `envelope`, `welcome`, `profile_updated`, `bot_claim_requested`, `session_revoked`) |

---

## 5. Operational & Security Invariants

1. Ordinary chat messages carry MLS ciphertext. File keys travel inside encrypted messages. The Relay can read room metadata, profile data, user-submitted reports (including optional excerpts) and feedback. See [security and privacy](../SECURITY.md).
2. **Token Hygiene**: Session tokens are hashed with `SHA-256` before storage (`sha256:<hex>`), verified against device revocation (`devices.revoked_at_ms IS NULL`), and expire 90 days after session creation (`created_at_ms`).
3. Standard JSON requests have a 4 MiB limit. The two attachment upload routes follow the ciphertext and encoding limits above.
4. Both implementations periodically clean up consumed KeyPackages, acknowledged Welcomes and expired sessions. The Worker also supports opt-in cleanup of application envelopes when `message_retention_days` is positive. The default is 0. Commit envelopes are preserved.
