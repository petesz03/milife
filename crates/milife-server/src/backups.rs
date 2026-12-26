//! Phase 6: Optional encrypted backups (`local_encrypted_snapshot`, `restic`, `rclone`)
//! and automated bare-metal restore drills.
//!
//! Security guarantees:
//! - Module `ModuleId::Backups` defaults OFF; all endpoints return `403` when disabled while
//!   preserving existing configuration and run history.
//! - Repository paths and `rclone` remote names are strictly validated against CLI flag injection
//!   (leading `-`), path traversal (`..`), control characters, and shell metacharacters.
//! - External tools (`restic`) are always invoked directly via `Command::arg(...)` — never `sh -c`.
//! - `SQLite` is snapshotted atomically online via `VACUUM INTO`, then sealed with the server's
//!   Hybrid PQ (`ML-KEM-1024 + X25519 + XChaCha20-Poly1305`) envelope before writing to backup media.
//! - Restore drills decrypt the backup into an isolated temp directory, run `PRAGMA integrity_check`,
//!   and decrypt sample records to prove end-to-end recoverability.

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    routing::{get, post, put},
};
use chrono::Utc;
use milife_core::ModuleId;
use milife_crypto::{HybridEnvelope, blake3_hex};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool, sqlite::SqlitePoolOptions};
use std::path::{Component, Path, PathBuf};
use uuid::Uuid;

use crate::{AppState, records::require_module_enabled};

const BACKUP_SQLITE_AAD: &[u8] = b"milife:backup:sqlite:v1";
const BACKUP_CRED_AAD: &[u8] = b"milife:backup:credentials:v1";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/backups/status", get(get_backup_status_handler))
        .route("/api/v1/backups/config", put(put_backup_config_handler))
        .route("/api/v1/backups/run", post(run_backup_handler))
        .route("/api/v1/backups/verify", post(verify_backup_handler))
        .route(
            "/api/v1/backups/restore-drill",
            post(run_restore_drill_handler),
        )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupTargetKind {
    LocalEncryptedSnapshot,
    ResticLocal,
    ResticRclone,
}

impl BackupTargetKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalEncryptedSnapshot => "local_encrypted_snapshot",
            Self::ResticLocal => "restic_local",
            Self::ResticRclone => "restic_rclone",
        }
    }

    fn parse(raw: &str) -> Self {
        match raw {
            "restic_local" => Self::ResticLocal,
            "restic_rclone" => Self::ResticRclone,
            _ => Self::LocalEncryptedSnapshot,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupConfigView {
    pub target_kind: BackupTargetKind,
    pub repository_target: String,
    pub rclone_remote: Option<String>,
    pub schedule_cron: String,
    pub retention_keep_daily: i64,
    pub retention_keep_weekly: i64,
    pub has_repository_password: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRunView {
    pub run_id: String,
    pub run_kind: String,
    pub target_kind: BackupTargetKind,
    pub snapshot_path: String,
    pub status: String,
    pub sqlite_bytes: i64,
    pub blob_count: i64,
    pub blob_bytes: i64,
    pub manifest_blake3: String,
    pub records_verified: i64,
    pub detail: String,
    pub started_at: String,
    pub finished_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BackupStatusResponse {
    pub configured: bool,
    pub config: Option<BackupConfigView>,
    pub recent_runs: Vec<BackupRunView>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateBackupConfigRequest {
    pub target_kind: BackupTargetKind,
    pub repository_target: String,
    #[serde(default)]
    pub rclone_remote: Option<String>,
    #[serde(default = "default_cron")]
    pub schedule_cron: String,
    #[serde(default = "default_keep_daily")]
    pub retention_keep_daily: i64,
    #[serde(default = "default_keep_weekly")]
    pub retention_keep_weekly: i64,
    #[serde(default)]
    pub repository_password: Option<String>,
}

fn default_cron() -> String {
    "0 3 * * *".to_string()
}

const fn default_keep_daily() -> i64 {
    7
}

const fn default_keep_weekly() -> i64 {
    4
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupBlobEntry {
    filename: String,
    size_bytes: u64,
    blake3: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SnapshotManifest {
    version: u32,
    created_at: String,
    sqlite_envelope_file: String,
    sqlite_envelope_blake3: String,
    sqlite_ciphertext_bytes: u64,
    blobs: Vec<BackupBlobEntry>,
    manifest_blake3: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredBackupCredentials {
    repository_password: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BackupActionResponse {
    pub run: BackupRunView,
    pub integrity_check: Option<String>,
}

/// Validates backup repository targets and optional `rclone` remotes against
/// shell metacharacters, CLI flag injection, control bytes, and path traversal.
pub fn validate_backup_target(
    kind: BackupTargetKind,
    target: &str,
    rclone_remote: Option<&str>,
) -> Result<(), String> {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err("repository_target must be 1..=512 characters".into());
    }
    if trimmed.starts_with('-') {
        return Err("repository_target must not start with '-' (CLI flag injection guard)".into());
    }
    if has_forbidden_chars(trimmed) {
        return Err("repository_target contains forbidden shell or control characters".into());
    }

    match kind {
        BackupTargetKind::LocalEncryptedSnapshot | BackupTargetKind::ResticLocal => {
            let path = Path::new(trimmed);
            for comp in path.components() {
                if matches!(comp, Component::ParentDir) {
                    return Err("repository_target must not contain '..' path traversal".into());
                }
            }
        }
        BackupTargetKind::ResticRclone => {
            let remote = rclone_remote
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "rclone_remote is required for restic_rclone backups".to_string())?;
            if remote.starts_with('-') || has_forbidden_chars(remote) || remote.contains("..") {
                return Err("rclone_remote contains disallowed characters or traversal".into());
            }
            if !remote.contains(':') {
                return Err(
                    "rclone_remote must be formatted as `<remote>:<bucket-or-path>`".into(),
                );
            }
        }
    }

    Ok(())
}

fn has_forbidden_chars(value: &str) -> bool {
    value.bytes().any(|b| b < 0x20 || b == 0x7f)
        || value
            .chars()
            .any(|c| matches!(c, ';' | '|' | '&' | '$' | '`' | '<' | '>' | '\'' | '"'))
}

async fn get_backup_status_handler(
    State(state): State<AppState>,
) -> Result<Json<BackupStatusResponse>, (StatusCode, String)> {
    require_module_enabled(&state, ModuleId::Backups).await?;
    let config = load_config_view(&state.db).await?;
    let recent_runs = load_recent_runs(&state.db, 20).await?;
    Ok(Json(BackupStatusResponse {
        configured: config.is_some(),
        config,
        recent_runs,
    }))
}

async fn put_backup_config_handler(
    State(state): State<AppState>,
    Json(req): Json<UpdateBackupConfigRequest>,
) -> Result<Json<BackupConfigView>, (StatusCode, String)> {
    require_module_enabled(&state, ModuleId::Backups).await?;
    validate_backup_target(
        req.target_kind,
        &req.repository_target,
        req.rclone_remote.as_deref(),
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    if req.retention_keep_daily < 1 || req.retention_keep_weekly < 1 {
        return Err((
            StatusCode::BAD_REQUEST,
            "retention counts must be at least 1".into(),
        ));
    }

    let sealed_credentials = if let Some(password) = req
        .repository_password
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        let creds = StoredBackupCredentials {
            repository_password: password.to_string(),
        };
        let bytes = serde_json::to_vec(&creds)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let env = state
            .vault_keypair
            .seal(&bytes, BACKUP_CRED_AAD)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        Some(
            serde_json::to_string(&env)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        )
    } else {
        // Keep existing sealed credentials if user omitted password on update.
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT sealed_credentials_json FROM backup_configs WHERE id = 'default'",
        )
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .flatten()
    };

    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO backup_configs
            (id, target_kind, repository_target, rclone_remote, schedule_cron,
             retention_keep_daily, retention_keep_weekly, sealed_credentials_json, updated_at)
         VALUES ('default', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(id) DO UPDATE SET
            target_kind = excluded.target_kind,
            repository_target = excluded.repository_target,
            rclone_remote = excluded.rclone_remote,
            schedule_cron = excluded.schedule_cron,
            retention_keep_daily = excluded.retention_keep_daily,
            retention_keep_weekly = excluded.retention_keep_weekly,
            sealed_credentials_json = excluded.sealed_credentials_json,
            updated_at = excluded.updated_at",
    )
    .bind(req.target_kind.as_str())
    .bind(req.repository_target.trim())
    .bind(req.rclone_remote.as_deref().map(str::trim))
    .bind(req.schedule_cron.trim())
    .bind(req.retention_keep_daily)
    .bind(req.retention_keep_weekly)
    .bind(&sealed_credentials)
    .bind(&now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let view = load_config_view(&state.db)
        .await?
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "config missing".into()))?;
    Ok(Json(view))
}

async fn run_backup_handler(
    State(state): State<AppState>,
) -> Result<Json<BackupActionResponse>, (StatusCode, String)> {
    require_module_enabled(&state, ModuleId::Backups).await?;
    let _permit = state
        .compute_semaphore
        .acquire()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let (config, sealed_creds) = load_config_full(&state.db).await?.ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "configure a backup target via PUT /api/v1/backups/config first".into(),
        )
    })?;

    let started_at = Utc::now().to_rfc3339();
    let run_id = Uuid::now_v7().to_string();
    let base_dir = PathBuf::from(&config.repository_target);
    let snapshot_dir = base_dir.join(format!("snapshot-{run_id}"));
    let blobs_out_dir = snapshot_dir.join("blobs");
    tokio::fs::create_dir_all(&blobs_out_dir)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // 1. Atomic online SQLite backup via VACUUM INTO a private temp file, then PQ-seal it.
    let (sqlite_env_bytes_len, sqlite_env_blake3) =
        vacuum_and_seal_sqlite(&state, &run_id, &snapshot_dir).await?;

    // 2. Copy already PQ-encrypted content-addressed blobs into the snapshot bundle.
    let (blob_entries, total_blob_bytes) =
        copy_encrypted_blobs(&state.blob_root.join("blobs"), &blobs_out_dir).await?;

    // 3. Write deterministic manifest with BLAKE3 integrity digest.
    let manifest_digest = compute_manifest_digest(&sqlite_env_blake3, &blob_entries);
    let manifest = SnapshotManifest {
        version: 1,
        created_at: Utc::now().to_rfc3339(),
        sqlite_envelope_file: "sqlite.pqenc".into(),
        sqlite_envelope_blake3: sqlite_env_blake3,
        sqlite_ciphertext_bytes: sqlite_env_bytes_len as u64,
        blobs: blob_entries,
        manifest_blake3: manifest_digest.clone(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    tokio::fs::write(snapshot_dir.join("manifest.json"), &manifest_bytes)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // 4. Optional restic/rclone forwarding via safe literal `Command::arg` (never `sh -c`).
    let mut detail = format!(
        "PQ-encrypted SQLite snapshot ({sqlite_env_bytes_len} bytes) + {} encrypted blobs written",
        manifest.blobs.len()
    );
    if matches!(
        config.target_kind,
        BackupTargetKind::ResticLocal | BackupTargetKind::ResticRclone
    ) {
        let restic_note =
            invoke_restic_if_available(&state, &config, sealed_creds.as_deref(), &snapshot_dir)
                .await?;
        detail.push_str("; ");
        detail.push_str(&restic_note);
    }

    let run = BackupRunView {
        run_id,
        run_kind: "backup".into(),
        target_kind: config.target_kind,
        snapshot_path: snapshot_dir.to_string_lossy().to_string(),
        status: "succeeded".into(),
        sqlite_bytes: i64::try_from(sqlite_env_bytes_len).unwrap_or(0),
        blob_count: i64::try_from(manifest.blobs.len()).unwrap_or(0),
        blob_bytes: i64::try_from(total_blob_bytes).unwrap_or(0),
        manifest_blake3: manifest_digest,
        records_verified: 0,
        detail,
        started_at,
        finished_at: Utc::now().to_rfc3339(),
    };
    insert_backup_run(&state.db, &run).await?;

    Ok(Json(BackupActionResponse {
        run,
        integrity_check: None,
    }))
}

async fn vacuum_and_seal_sqlite(
    state: &AppState,
    run_id: &str,
    snapshot_dir: &Path,
) -> Result<(usize, String), (StatusCode, String)> {
    let tmp_sqlite = std::env::temp_dir().join(format!("milife-vacuum-{run_id}.db"));
    let _ = tokio::fs::remove_file(&tmp_sqlite).await;
    let tmp_sqlite_str = tmp_sqlite.to_string_lossy().to_string();
    sqlx::query("VACUUM INTO ?1")
        .bind(&tmp_sqlite_str)
        .execute(&state.db)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("VACUUM INTO failed: {e}"),
            )
        })?;

    let sqlite_plain = tokio::fs::read(&tmp_sqlite)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let _ = tokio::fs::remove_file(&tmp_sqlite).await;

    let sqlite_envelope = state
        .vault_keypair
        .seal(&sqlite_plain, BACKUP_SQLITE_AAD)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let sqlite_env_bytes = serde_json::to_vec(&sqlite_envelope)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let sqlite_env_path = snapshot_dir.join("sqlite.pqenc");
    tokio::fs::write(&sqlite_env_path, &sqlite_env_bytes)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let blake3 = blake3_hex(&sqlite_env_bytes);
    Ok((sqlite_env_bytes.len(), blake3))
}

async fn verify_backup_handler(
    State(state): State<AppState>,
) -> Result<Json<BackupActionResponse>, (StatusCode, String)> {
    require_module_enabled(&state, ModuleId::Backups).await?;
    let latest = load_latest_snapshot_run(&state.db).await?.ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            "no completed backup snapshot found to verify".into(),
        )
    })?;

    let started_at = Utc::now().to_rfc3339();
    let snapshot_dir = PathBuf::from(&latest.snapshot_path);
    let manifest = verify_snapshot_manifest(&snapshot_dir).await?;

    let run = BackupRunView {
        run_id: Uuid::now_v7().to_string(),
        run_kind: "verify".into(),
        target_kind: latest.target_kind,
        snapshot_path: latest.snapshot_path,
        status: "succeeded".into(),
        sqlite_bytes: i64::try_from(manifest.sqlite_ciphertext_bytes).unwrap_or(0),
        blob_count: i64::try_from(manifest.blobs.len()).unwrap_or(0),
        blob_bytes: i64::try_from(manifest.blobs.iter().map(|b| b.size_bytes).sum::<u64>())
            .unwrap_or(0),
        manifest_blake3: manifest.manifest_blake3,
        records_verified: 0,
        detail: "Verified BLAKE3 checksums for PQ SQLite envelope and all encrypted blobs".into(),
        started_at,
        finished_at: Utc::now().to_rfc3339(),
    };
    insert_backup_run(&state.db, &run).await?;

    Ok(Json(BackupActionResponse {
        run,
        integrity_check: Some("manifest_blake3_ok".into()),
    }))
}

async fn run_restore_drill_handler(
    State(state): State<AppState>,
) -> Result<Json<BackupActionResponse>, (StatusCode, String)> {
    require_module_enabled(&state, ModuleId::Backups).await?;
    let _permit = state
        .compute_semaphore
        .acquire()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let latest = load_latest_snapshot_run(&state.db).await?.ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            "no completed backup snapshot found for restore drill".into(),
        )
    })?;

    let started_at = Utc::now().to_rfc3339();
    let snapshot_dir = PathBuf::from(&latest.snapshot_path);
    let manifest = verify_snapshot_manifest(&snapshot_dir).await?;

    // 1. Decrypt PQ-sealed SQLite envelope into an isolated temp restore directory.
    let env_bytes = tokio::fs::read(snapshot_dir.join(&manifest.sqlite_envelope_file))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let env: HybridEnvelope = serde_json::from_slice(&env_bytes).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("corrupt envelope: {e}"),
        )
    })?;
    let sqlite_plain = state
        .vault_keypair
        .open(&env, BACKUP_SQLITE_AAD)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("PQ decrypt failed during restore drill: {e}"),
            )
        })?;

    let drill_id = Uuid::now_v7();
    let drill_dir = std::env::temp_dir().join(format!("milife-restore-drill-{drill_id}"));
    tokio::fs::create_dir_all(&drill_dir)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let restored_db_path = drill_dir.join("restored.db");
    tokio::fs::write(&restored_db_path, &sqlite_plain)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // 2. Open restored SQLite DB, run PRAGMA integrity_check, and PQ-decrypt sample records.
    let drill_result = verify_restored_sqlite(&restored_db_path, &state).await;
    let _ = tokio::fs::remove_dir_all(&drill_dir).await;
    let (integrity_status, records_verified) = drill_result?;

    let run = BackupRunView {
        run_id: drill_id.to_string(),
        run_kind: "restore_drill".into(),
        target_kind: latest.target_kind,
        snapshot_path: latest.snapshot_path,
        status: "succeeded".into(),
        sqlite_bytes: i64::try_from(manifest.sqlite_ciphertext_bytes).unwrap_or(0),
        blob_count: i64::try_from(manifest.blobs.len()).unwrap_or(0),
        blob_bytes: i64::try_from(manifest.blobs.iter().map(|b| b.size_bytes).sum::<u64>())
            .unwrap_or(0),
        manifest_blake3: manifest.manifest_blake3,
        records_verified,
        detail: format!(
            "Restore drill passed: PRAGMA integrity_check={integrity_status}, decrypted {records_verified} sample records, verified {} blobs",
            manifest.blobs.len()
        ),
        started_at,
        finished_at: Utc::now().to_rfc3339(),
    };
    insert_backup_run(&state.db, &run).await?;

    Ok(Json(BackupActionResponse {
        run,
        integrity_check: Some(integrity_status),
    }))
}

async fn verify_restored_sqlite(
    restored_db_path: &Path,
    state: &AppState,
) -> Result<(String, i64), (StatusCode, String)> {
    let url = format!("sqlite://{}?mode=ro", restored_db_path.to_string_lossy());
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("open restored db: {e}"),
            )
        })?;

    let integrity: String = sqlx::query_scalar("PRAGMA integrity_check;")
        .fetch_one(&pool)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if integrity != "ok" {
        pool.close().await;
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("restored SQLite failed PRAGMA integrity_check: {integrity}"),
        ));
    }

    let rows = sqlx::query(
        "SELECT record_id, module_id, current_version, ciphertext_envelope
         FROM records_state
         WHERE deleted_at IS NULL AND ciphertext_envelope IS NOT NULL
         LIMIT 25",
    )
    .fetch_all(&pool)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut decrypted_count: i64 = 0;
    for row in rows {
        let record_id: String = row
            .try_get("record_id")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let module_id: String = row
            .try_get("module_id")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let version: i64 = row
            .try_get("current_version")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let env_json: String = row
            .try_get("ciphertext_envelope")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let env: HybridEnvelope = serde_json::from_str(&env_json)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let aad = format!("{module_id}:{record_id}:v{version}");
        let plain = state
            .vault_keypair
            .open(&env, aad.as_bytes())
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to decrypt restored record {record_id}: {e}"),
                )
            })?;
        let _: serde_json::Value = serde_json::from_slice(&plain).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("restored record {record_id} JSON invalid: {e}"),
            )
        })?;
        decrypted_count += 1;
    }

    pool.close().await;
    Ok((integrity, decrypted_count))
}

async fn verify_snapshot_manifest(
    snapshot_dir: &Path,
) -> Result<SnapshotManifest, (StatusCode, String)> {
    let manifest_bytes = tokio::fs::read(snapshot_dir.join("manifest.json"))
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("missing snapshot manifest: {e}"),
            )
        })?;
    let manifest: SnapshotManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let sqlite_bytes = tokio::fs::read(snapshot_dir.join(&manifest.sqlite_envelope_file))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let actual_sqlite_hash = blake3_hex(&sqlite_bytes);
    if actual_sqlite_hash != manifest.sqlite_envelope_blake3 {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "SQLite encrypted snapshot BLAKE3 checksum mismatch".into(),
        ));
    }

    for blob in &manifest.blobs {
        let data = tokio::fs::read(snapshot_dir.join("blobs").join(&blob.filename))
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("missing backed-up blob {}: {e}", blob.filename),
                )
            })?;
        if blake3_hex(&data) != blob.blake3 {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("backed-up blob {} failed BLAKE3 checksum", blob.filename),
            ));
        }
    }

    let recomputed = compute_manifest_digest(&manifest.sqlite_envelope_blake3, &manifest.blobs);
    if recomputed != manifest.manifest_blake3 {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "snapshot manifest digest mismatch".into(),
        ));
    }

    Ok(manifest)
}

async fn copy_encrypted_blobs(
    src_dir: &Path,
    dst_dir: &Path,
) -> Result<(Vec<BackupBlobEntry>, u64), (StatusCode, String)> {
    let mut entries = Vec::new();
    let mut total_bytes: u64 = 0;

    if !tokio::fs::try_exists(src_dir).await.unwrap_or(false) {
        return Ok((entries, 0));
    }

    let mut pending_dirs = vec![src_dir.to_path_buf()];
    while let Some(dir) = pending_dirs.pop() {
        let mut rd = tokio::fs::read_dir(&dir)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        while let Some(entry) = rd
            .next_entry()
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        {
            let path = entry.path();
            if path.is_dir() {
                pending_dirs.push(path);
                continue;
            }
            if !path.is_file() {
                continue;
            }
            let Ok(rel) = path.strip_prefix(src_dir) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            let dst_path = dst_dir.join(rel);
            if let Some(parent) = dst_path.parent() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            }
            let bytes = tokio::fs::read(&path)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let hash = blake3_hex(&bytes);
            let len = bytes.len() as u64;
            tokio::fs::write(&dst_path, &bytes)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            total_bytes += len;
            entries.push(BackupBlobEntry {
                filename: rel_str,
                size_bytes: len,
                blake3: hash,
            });
        }
    }
    entries.sort_by(|a, b| a.filename.cmp(&b.filename));
    Ok((entries, total_bytes))
}

fn compute_manifest_digest(sqlite_blake3: &str, blobs: &[BackupBlobEntry]) -> String {
    let mut material = format!("sqlite:{sqlite_blake3}\n");
    for b in blobs {
        material.push_str(&b.filename);
        material.push(':');
        material.push_str(&b.blake3);
        material.push('\n');
    }
    blake3_hex(material.as_bytes())
}

async fn invoke_restic_if_available(
    state: &AppState,
    config: &BackupConfigView,
    sealed_creds: Option<&str>,
    snapshot_dir: &Path,
) -> Result<String, (StatusCode, String)> {
    let repo_arg = match config.target_kind {
        BackupTargetKind::ResticRclone => {
            let remote = config.rclone_remote.as_deref().unwrap_or_default();
            format!("rclone:{remote}")
        }
        _ => config.repository_target.clone(),
    };

    let mut cmd = tokio::process::Command::new("restic");
    cmd.arg("-r")
        .arg(&repo_arg)
        .arg("backup")
        .arg(snapshot_dir.as_os_str());

    if let Some(env_json) = sealed_creds {
        let env: HybridEnvelope = serde_json::from_str(env_json)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let plain = state
            .vault_keypair
            .open(&env, BACKUP_CRED_AAD)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let creds: StoredBackupCredentials = serde_json::from_slice(&plain)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        cmd.env("RESTIC_PASSWORD", creds.repository_password);
    }

    match cmd.output().await {
        Ok(out) if out.status.success() => Ok(format!("restic push to `{repo_arg}` succeeded")),
        Ok(out) => Ok(format!(
            "restic returned status {} (local PQ snapshot still preserved): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(_) => Ok(
            "restic binary not installed on host; local PQ snapshot preserved for later sync"
                .into(),
        ),
    }
}

async fn load_config_view(
    db: &SqlitePool,
) -> Result<Option<BackupConfigView>, (StatusCode, String)> {
    Ok(load_config_full(db).await?.map(|(view, _)| view))
}

async fn load_config_full(
    db: &SqlitePool,
) -> Result<Option<(BackupConfigView, Option<String>)>, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT target_kind, repository_target, rclone_remote, schedule_cron,
                retention_keep_daily, retention_keep_weekly, sealed_credentials_json, updated_at
         FROM backup_configs
         WHERE id = 'default'",
    )
    .fetch_optional(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let Some(row) = row else {
        return Ok(None);
    };
    let target_kind_str: String = row
        .try_get("target_kind")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let sealed_creds: Option<String> = row
        .try_get("sealed_credentials_json")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let view = BackupConfigView {
        target_kind: BackupTargetKind::parse(&target_kind_str),
        repository_target: row
            .try_get("repository_target")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        rclone_remote: row
            .try_get("rclone_remote")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        schedule_cron: row
            .try_get("schedule_cron")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        retention_keep_daily: row
            .try_get("retention_keep_daily")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        retention_keep_weekly: row
            .try_get("retention_keep_weekly")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        has_repository_password: sealed_creds.is_some(),
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
    };
    Ok(Some((view, sealed_creds)))
}

async fn load_recent_runs(
    db: &SqlitePool,
    limit: i64,
) -> Result<Vec<BackupRunView>, (StatusCode, String)> {
    let rows = sqlx::query(
        "SELECT run_id, run_kind, target_kind, snapshot_path, status, sqlite_bytes,
                blob_count, blob_bytes, manifest_blake3, records_verified, detail,
                started_at, finished_at
         FROM backup_runs
         ORDER BY started_at DESC
         LIMIT ?1",
    )
    .bind(limit)
    .fetch_all(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    rows.iter().map(row_to_backup_run).collect()
}

async fn load_latest_snapshot_run(
    db: &SqlitePool,
) -> Result<Option<BackupRunView>, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT run_id, run_kind, target_kind, snapshot_path, status, sqlite_bytes,
                blob_count, blob_bytes, manifest_blake3, records_verified, detail,
                started_at, finished_at
         FROM backup_runs
         WHERE run_kind = 'backup' AND status = 'succeeded'
         ORDER BY started_at DESC
         LIMIT 1",
    )
    .fetch_optional(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    row.as_ref().map(row_to_backup_run).transpose()
}

fn row_to_backup_run(row: &sqlx::sqlite::SqliteRow) -> Result<BackupRunView, (StatusCode, String)> {
    let target_kind_str: String = row
        .try_get("target_kind")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(BackupRunView {
        run_id: row
            .try_get("run_id")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        run_kind: row
            .try_get("run_kind")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        target_kind: BackupTargetKind::parse(&target_kind_str),
        snapshot_path: row
            .try_get("snapshot_path")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        status: row
            .try_get("status")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        sqlite_bytes: row
            .try_get("sqlite_bytes")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        blob_count: row
            .try_get("blob_count")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        blob_bytes: row
            .try_get("blob_bytes")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        manifest_blake3: row
            .try_get("manifest_blake3")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        records_verified: row
            .try_get("records_verified")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        detail: row
            .try_get("detail")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        started_at: row
            .try_get("started_at")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        finished_at: row
            .try_get("finished_at")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
    })
}

async fn insert_backup_run(
    db: &SqlitePool,
    run: &BackupRunView,
) -> Result<(), (StatusCode, String)> {
    sqlx::query(
        "INSERT INTO backup_runs
            (run_id, run_kind, target_kind, snapshot_path, status, sqlite_bytes,
             blob_count, blob_bytes, manifest_blake3, records_verified, detail,
             started_at, finished_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )
    .bind(&run.run_id)
    .bind(&run.run_kind)
    .bind(run.target_kind.as_str())
    .bind(&run.snapshot_path)
    .bind(&run.status)
    .bind(run.sqlite_bytes)
    .bind(run.blob_count)
    .bind(run.blob_bytes)
    .bind(&run.manifest_blake3)
    .bind(run.records_verified)
    .bind(&run.detail)
    .bind(&run.started_at)
    .bind(&run.finished_at)
    .execute(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_command_flag_injection_and_path_traversal() {
        assert!(
            validate_backup_target(
                BackupTargetKind::LocalEncryptedSnapshot,
                "/var/backups/milife",
                None
            )
            .is_ok()
        );
        assert!(
            validate_backup_target(
                BackupTargetKind::ResticRclone,
                "/var/backups/stage",
                Some("crypt-b2:milife-vault")
            )
            .is_ok()
        );

        assert!(
            validate_backup_target(BackupTargetKind::ResticLocal, "-oProxyCommand=sh", None)
                .is_err()
        );
        assert!(
            validate_backup_target(
                BackupTargetKind::LocalEncryptedSnapshot,
                "/tmp/ok; rm -rf /",
                None
            )
            .is_err()
        );
        assert!(
            validate_backup_target(
                BackupTargetKind::LocalEncryptedSnapshot,
                "/var/backups/../../etc",
                None
            )
            .is_err()
        );
        assert!(
            validate_backup_target(
                BackupTargetKind::ResticRclone,
                "/var/backups/stage",
                Some("--config=/tmp/evil")
            )
            .is_err()
        );
    }
}
