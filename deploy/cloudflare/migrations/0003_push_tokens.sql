-- The same schema is created at runtime for single-file Worker installations.
CREATE TABLE IF NOT EXISTS push_tokens (
    device_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    session_hash TEXT NOT NULL REFERENCES sessions(token) ON DELETE CASCADE,
    environment TEXT NOT NULL CHECK (environment IN ('sandbox','production')),
    token TEXT NOT NULL,
    language TEXT NOT NULL,
    muted_room_ids TEXT NOT NULL,
    registered_at_ms INTEGER NOT NULL,
    registration_id TEXT NOT NULL,
    UNIQUE (environment, token)
);

CREATE INDEX IF NOT EXISTS idx_push_tokens_user ON push_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_push_tokens_session ON push_tokens(session_hash);
