-- Initial MiLife schema: feature flags, monotonic delta-sync log,
-- immutable version history, append-only audit log, and daily vulnerability scans.

CREATE TABLE IF NOT EXISTS feature_flags (
    module_id TEXT PRIMARY KEY NOT NULL,
    enabled INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_log (
    change_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    version INTEGER NOT NULL,
    ciphertext_envelope TEXT,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_sync_log_record ON sync_log (record_id);
CREATE INDEX IF NOT EXISTS idx_sync_log_module_seq ON sync_log (module_id, change_seq);

CREATE TABLE IF NOT EXISTS record_versions (
    version_id TEXT PRIMARY KEY NOT NULL,
    record_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    version_number INTEGER NOT NULL,
    encrypted_snapshot BLOB NOT NULL,
    actor_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_record_versions_lookup ON record_versions (record_id, version_number DESC);

CREATE TABLE IF NOT EXISTS audit_log (
    event_id TEXT PRIMARY KEY NOT NULL,
    timestamp TEXT NOT NULL,
    actor_json TEXT NOT NULL,
    module_id TEXT,
    action TEXT NOT NULL,
    target_id TEXT,
    outcome TEXT NOT NULL,
    detail TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON audit_log (timestamp DESC);

CREATE TABLE IF NOT EXISTS llm_sessions (
    session_id TEXT PRIMARY KEY NOT NULL,
    title TEXT NOT NULL,
    permission_level TEXT NOT NULL,
    require_confirmation_for_all_tools INTEGER NOT NULL DEFAULT 0,
    tainted INTEGER NOT NULL DEFAULT 0,
    bulk_threshold INTEGER NOT NULL DEFAULT 3,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);

CREATE TABLE IF NOT EXISTS vuln_scans (
    scan_id TEXT PRIMARY KEY NOT NULL,
    scanned_at TEXT NOT NULL,
    components_checked INTEGER NOT NULL,
    findings_json TEXT NOT NULL
);
