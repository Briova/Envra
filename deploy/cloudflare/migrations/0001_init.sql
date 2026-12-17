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

CREATE TABLE IF NOT EXISTS contacts (
    user_id TEXT NOT NULL,
    contact_user_id TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (user_id, contact_user_id)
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
    workspace_id TEXT,
    created_by_user_id TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);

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

CREATE TABLE IF NOT EXISTS envelopes (
    envelope_id TEXT PRIMARY KEY,
    group_id TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    seq_id INTEGER NOT NULL,
    sender_endpoint_id TEXT NOT NULL,
    msg_type TEXT NOT NULL,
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
