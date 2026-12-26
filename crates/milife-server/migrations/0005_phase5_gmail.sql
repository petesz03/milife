-- Phase 5 schema: Gmail OAuth2 PKCE state, PQ-encrypted token vault, and incremental historyId sync cursor.

CREATE TABLE IF NOT EXISTS gmail_accounts (
    account_id TEXT PRIMARY KEY NOT NULL,
    email_address TEXT NOT NULL UNIQUE,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    encrypted_tokens TEXT,
    last_history_id TEXT,
    last_synced_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gmail_oauth_states (
    state_token TEXT PRIMARY KEY NOT NULL,
    account_email TEXT NOT NULL,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    encrypted_pkce_verifier TEXT NOT NULL,
    created_at TEXT NOT NULL
);
