-- Phase 1 schema: per-device Tailscale auth, PQ-encrypted LLM providers
-- (Ollama, OpenAI-compatible, OpenRouter), and versioned record state for delta-sync push.

CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    platform TEXT NOT NULL,
    token_blake3 TEXT NOT NULL UNIQUE,
    tailscale_user TEXT,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_devices_token ON devices (token_blake3);

CREATE TABLE IF NOT EXISTS llm_providers (
    provider_id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    base_url TEXT NOT NULL,
    default_model TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    allow_external_egress INTEGER NOT NULL DEFAULT 0,
    encrypted_api_key TEXT,
    api_key_masked TEXT,
    timeout_secs INTEGER NOT NULL DEFAULT 60,
    max_response_bytes INTEGER NOT NULL DEFAULT 2097152,
    openrouter_referer TEXT,
    openrouter_title TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS records_state (
    record_id TEXT PRIMARY KEY NOT NULL,
    module_id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    current_version INTEGER NOT NULL,
    ciphertext_envelope TEXT,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_records_state_module ON records_state (module_id);
