-- Phase 6: Optional Encrypted Backups & Restore Drills

CREATE TABLE IF NOT EXISTS backup_configs (
    id TEXT PRIMARY KEY,
    target_kind TEXT NOT NULL,
    repository_target TEXT NOT NULL,
    rclone_remote TEXT,
    schedule_cron TEXT NOT NULL,
    retention_keep_daily INTEGER NOT NULL,
    retention_keep_weekly INTEGER NOT NULL,
    sealed_credentials_json TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_runs (
    run_id TEXT PRIMARY KEY,
    run_kind TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    snapshot_path TEXT NOT NULL,
    status TEXT NOT NULL,
    sqlite_bytes INTEGER NOT NULL,
    blob_count INTEGER NOT NULL,
    blob_bytes INTEGER NOT NULL,
    manifest_blake3 TEXT NOT NULL,
    records_verified INTEGER NOT NULL,
    detail TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_backup_runs_started_at
    ON backup_runs (started_at DESC);
