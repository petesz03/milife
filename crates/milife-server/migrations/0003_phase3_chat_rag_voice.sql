-- Phase 3 schema: encrypted unified chat messages and BLAKE3-bound pending confirmation cards.

CREATE TABLE IF NOT EXISTS chat_messages (
    message_id TEXT PRIMARY KEY NOT NULL,
    session_id TEXT NOT NULL,
    role TEXT NOT NULL,
    ciphertext_envelope TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_chat_messages_session ON chat_messages (session_id, created_at ASC);

CREATE TABLE IF NOT EXISTS pending_confirmations (
    token_id TEXT PRIMARY KEY NOT NULL,
    session_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    module_id TEXT NOT NULL,
    risk_tier TEXT NOT NULL,
    args_blake3 TEXT NOT NULL,
    encrypted_args TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    resolved_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_pending_confirmations_session ON pending_confirmations (session_id, status);
