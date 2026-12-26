//! Shared Hybrid PQ encrypted record storage, immutable version history,
//! 1-click rollback, and soft-delete trash restoration across all modules.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use milife_core::{Actor, ModuleId};
use milife_crypto::HybridEnvelope;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sqlx::Row;
use uuid::Uuid;

use crate::{AppState, auth::AuthenticatedDevice, parse_module_id};

/// Decrypted domain record paired with its sync/version metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRecord<T> {
    pub id: Uuid,
    pub module: ModuleId,
    pub entity_type: String,
    pub version: u64,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
    pub data: T,
}

/// Summary of a historical version stored in `record_versions`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionEntry {
    pub version_id: Uuid,
    pub record_id: Uuid,
    pub module: ModuleId,
    pub version_number: u64,
    pub actor: Actor,
    pub created_at: DateTime<Utc>,
    pub payload_preview: serde_json::Value,
}

/// Summary of a soft-deleted record visible in Trash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrashItem {
    pub id: Uuid,
    pub module: ModuleId,
    pub entity_type: String,
    pub version: u64,
    pub deleted_at: DateTime<Utc>,
    pub latest_preview: Option<serde_json::Value>,
}

/// Returns `403 Forbidden` if `module` is currently turned OFF in Settings.
pub async fn require_module_enabled(
    state: &AppState,
    module: ModuleId,
) -> Result<(), (StatusCode, String)> {
    let flags = state.features.read().await;
    if !flags.is_enabled(module) {
        return Err((
            StatusCode::FORBIDDEN,
            format!(
                "module `{}` is disabled in settings; stored artifacts are preserved",
                module.as_str()
            ),
        ));
    }
    Ok(())
}

/// Converts optional caller extension into a domain [`Actor`].
#[must_use]
pub fn actor_from_caller(caller: Option<axum::Extension<AuthenticatedDevice>>) -> Actor {
    Actor::User {
        device_id: caller.map_or_else(|| "unknown".into(), |c| c.0.device_id),
    }
}

/// Creates a brand-new encrypted record (v1) and records its delta-sync entry.
pub async fn create_record<T: Serialize>(
    state: &AppState,
    module: ModuleId,
    entity_type: &str,
    data: &T,
) -> Result<StoredRecord<serde_json::Value>, (StatusCode, String)> {
    require_module_enabled(state, module).await?;

    let record_id = Uuid::now_v7();
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let value = serde_json::to_value(data).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let sealed_json = seal_value(state, module, record_id, 1, &value)?;

    sqlx::query(
        "INSERT INTO records_state (record_id, module_id, entity_type, current_version, ciphertext_envelope, updated_at, deleted_at)
         VALUES (?1, ?2, ?3, 1, ?4, ?5, NULL)",
    )
    .bind(record_id.to_string())
    .bind(module.as_str())
    .bind(entity_type)
    .bind(&sealed_json)
    .bind(&now_str)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    sqlx::query(
        "INSERT INTO sync_log (record_id, module_id, entity_type, version, ciphertext_envelope, updated_at, deleted_at)
         VALUES (?1, ?2, ?3, 1, ?4, ?5, NULL)",
    )
    .bind(record_id.to_string())
    .bind(module.as_str())
    .bind(entity_type)
    .bind(&sealed_json)
    .bind(&now_str)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(StoredRecord {
        id: record_id,
        module,
        entity_type: entity_type.to_string(),
        version: 1,
        updated_at: now,
        deleted_at: None,
        data: value,
    })
}

/// Lists all active (non-deleted) records for a `(module, entity_type)` pair, decrypted.
pub async fn list_active_records<T: DeserializeOwned>(
    state: &AppState,
    module: ModuleId,
    entity_type: &str,
) -> Result<Vec<StoredRecord<T>>, (StatusCode, String)> {
    require_module_enabled(state, module).await?;

    let rows = sqlx::query(
        "SELECT record_id, current_version, ciphertext_envelope, updated_at
         FROM records_state
         WHERE module_id = ?1 AND entity_type = ?2 AND deleted_at IS NULL
         ORDER BY updated_at DESC",
    )
    .bind(module.as_str())
    .bind(entity_type)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let id_str: String = row
            .try_get("record_id")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let record_id = Uuid::parse_str(&id_str)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let version_raw: i64 = row
            .try_get("current_version")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let version = u64::try_from(version_raw.max(0)).unwrap_or(0);
        let cipher_json: Option<String> = row
            .try_get("ciphertext_envelope")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let updated_str: String = row
            .try_get("updated_at")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        let Some(cipher_json) = cipher_json else {
            continue;
        };
        let data: T = open_typed(state, module, record_id, version, &cipher_json)?;
        let updated_at = chrono::DateTime::parse_from_rfc3339(&updated_str)
            .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));

        out.push(StoredRecord {
            id: record_id,
            module,
            entity_type: entity_type.to_string(),
            version,
            updated_at,
            deleted_at: None,
            data,
        });
    }

    Ok(out)
}

/// Reads and decrypts a single active record by ID.
pub async fn get_active_record<T: DeserializeOwned>(
    state: &AppState,
    module: ModuleId,
    entity_type: &str,
    record_id: Uuid,
) -> Result<StoredRecord<T>, (StatusCode, String)> {
    require_module_enabled(state, module).await?;

    let row = sqlx::query(
        "SELECT current_version, ciphertext_envelope, updated_at
         FROM records_state
         WHERE record_id = ?1 AND module_id = ?2 AND entity_type = ?3 AND deleted_at IS NULL",
    )
    .bind(record_id.to_string())
    .bind(module.as_str())
    .bind(entity_type)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("record {record_id} not found"),
        )
    })?;

    let version_raw: i64 = row
        .try_get("current_version")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let version = u64::try_from(version_raw.max(0)).unwrap_or(0);
    let cipher_json: String = row
        .try_get::<Option<String>, _>("ciphertext_envelope")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "record has no payload".into()))?;
    let updated_str: String = row
        .try_get("updated_at")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let data: T = open_typed(state, module, record_id, version, &cipher_json)?;
    let updated_at = chrono::DateTime::parse_from_rfc3339(&updated_str)
        .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));

    Ok(StoredRecord {
        id: record_id,
        module,
        entity_type: entity_type.to_string(),
        version,
        updated_at,
        deleted_at: None,
        data,
    })
}

/// Snapshots the prior encrypted state into `record_versions`, seals the updated payload
/// under the incremented version, and appends a delta-sync entry.
pub async fn update_record<T: Serialize>(
    state: &AppState,
    module: ModuleId,
    entity_type: &str,
    record_id: Uuid,
    expected_version: Option<u64>,
    data: &T,
    actor: &Actor,
) -> Result<StoredRecord<serde_json::Value>, (StatusCode, String)> {
    require_module_enabled(state, module).await?;

    let row = sqlx::query(
        "SELECT current_version, ciphertext_envelope
         FROM records_state
         WHERE record_id = ?1 AND module_id = ?2 AND entity_type = ?3 AND deleted_at IS NULL",
    )
    .bind(record_id.to_string())
    .bind(module.as_str())
    .bind(entity_type)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("record {record_id} not found"),
        )
    })?;

    let current_version = u64::try_from(
        row.try_get::<i64, _>("current_version")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .max(0),
    )
    .unwrap_or(0);

    if let Some(expected) = expected_version
        && expected != current_version
    {
        return Err((
            StatusCode::CONFLICT,
            format!("version conflict: expected {expected}, current is {current_version}"),
        ));
    }

    let prev_cipher: Option<String> = row
        .try_get("ciphertext_envelope")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let actor_json = serde_json::to_string(actor)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if let Some(prev) = prev_cipher {
        insert_version_snapshot(
            state,
            record_id,
            module,
            current_version,
            prev.as_bytes(),
            &actor_json,
            &now_str,
        )
        .await?;
    }

    let next_version = current_version + 1;
    let value = serde_json::to_value(data).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let sealed_json = seal_value(state, module, record_id, next_version, &value)?;

    sqlx::query(
        "UPDATE records_state
         SET current_version = ?1, ciphertext_envelope = ?2, updated_at = ?3
         WHERE record_id = ?4",
    )
    .bind(i64::try_from(next_version).unwrap_or(1))
    .bind(&sealed_json)
    .bind(&now_str)
    .bind(record_id.to_string())
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    sqlx::query(
        "INSERT INTO sync_log (record_id, module_id, entity_type, version, ciphertext_envelope, updated_at, deleted_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
    )
    .bind(record_id.to_string())
    .bind(module.as_str())
    .bind(entity_type)
    .bind(i64::try_from(next_version).unwrap_or(1))
    .bind(&sealed_json)
    .bind(&now_str)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(StoredRecord {
        id: record_id,
        module,
        entity_type: entity_type.to_string(),
        version: next_version,
        updated_at: now,
        deleted_at: None,
        data: value,
    })
}

/// Soft-deletes a record: snapshots current ciphertext into `record_versions`, sets `deleted_at`,
/// and emits a tombstone into `sync_log`.
pub async fn soft_delete_record(
    state: &AppState,
    module: ModuleId,
    entity_type: &str,
    record_id: Uuid,
    actor: &Actor,
) -> Result<(), (StatusCode, String)> {
    require_module_enabled(state, module).await?;

    let row = sqlx::query(
        "SELECT current_version, ciphertext_envelope
         FROM records_state
         WHERE record_id = ?1 AND module_id = ?2 AND entity_type = ?3 AND deleted_at IS NULL",
    )
    .bind(record_id.to_string())
    .bind(module.as_str())
    .bind(entity_type)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("record {record_id} not found"),
        )
    })?;

    let current_version = u64::try_from(
        row.try_get::<i64, _>("current_version")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .max(0),
    )
    .unwrap_or(0);
    let prev_cipher: Option<String> = row
        .try_get("ciphertext_envelope")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let now_str = Utc::now().to_rfc3339();
    let actor_json = serde_json::to_string(actor)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if let Some(prev) = prev_cipher {
        insert_version_snapshot(
            state,
            record_id,
            module,
            current_version,
            prev.as_bytes(),
            &actor_json,
            &now_str,
        )
        .await?;
    }

    let next_version = current_version + 1;
    sqlx::query(
        "UPDATE records_state
         SET current_version = ?1, ciphertext_envelope = NULL, updated_at = ?2, deleted_at = ?2
         WHERE record_id = ?3",
    )
    .bind(i64::try_from(next_version).unwrap_or(1))
    .bind(&now_str)
    .bind(record_id.to_string())
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    sqlx::query(
        "INSERT INTO sync_log (record_id, module_id, entity_type, version, ciphertext_envelope, updated_at, deleted_at)
         VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?5)",
    )
    .bind(record_id.to_string())
    .bind(module.as_str())
    .bind(entity_type)
    .bind(i64::try_from(next_version).unwrap_or(1))
    .bind(&now_str)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(())
}

/// `GET /api/v1/records/{id}/versions` — lists immutable version snapshots for a record.
pub async fn list_versions_handler(
    State(state): State<AppState>,
    Path(record_id): Path<Uuid>,
) -> Result<Json<Vec<VersionEntry>>, (StatusCode, String)> {
    let rows = sqlx::query(
        "SELECT version_id, module_id, version_number, encrypted_snapshot, actor_json, created_at
         FROM record_versions
         WHERE record_id = ?1
         ORDER BY version_number DESC",
    )
    .bind(record_id.to_string())
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut entries = Vec::with_capacity(rows.len());
    for row in rows {
        let module_str: String = row
            .try_get("module_id")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let Some(module) = parse_module_id(&module_str) else {
            continue;
        };
        require_module_enabled(&state, module).await?;

        let version_id_str: String = row
            .try_get("version_id")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let version_number = u64::try_from(
            row.try_get::<i64, _>("version_number")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
                .max(0),
        )
        .unwrap_or(0);
        let encrypted_snapshot: Vec<u8> = row
            .try_get("encrypted_snapshot")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let actor_str: String = row
            .try_get("actor_json")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let created_str: String = row
            .try_get("created_at")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        let snapshot_str = String::from_utf8(encrypted_snapshot)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let payload_preview: serde_json::Value =
            open_typed(&state, module, record_id, version_number, &snapshot_str)?;
        let actor: Actor = serde_json::from_str(&actor_str).unwrap_or(Actor::System {
            job_name: "unknown".into(),
        });
        let created_at = chrono::DateTime::parse_from_rfc3339(&created_str)
            .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));

        entries.push(VersionEntry {
            version_id: Uuid::parse_str(&version_id_str).unwrap_or_else(|_| Uuid::nil()),
            record_id,
            module,
            version_number,
            actor,
            created_at,
            payload_preview,
        });
    }

    Ok(Json(entries))
}

#[derive(Debug, Deserialize)]
pub struct RollbackRequest {
    pub target_version: u64,
}

/// `POST /api/v1/records/{id}/rollback` — rolls back a record to any historical snapshot version.
pub async fn rollback_record_handler(
    State(state): State<AppState>,
    Path(record_id): Path<Uuid>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
    Json(payload): Json<RollbackRequest>,
) -> Result<Json<StoredRecord<serde_json::Value>>, (StatusCode, String)> {
    restore_to_version(
        &state,
        record_id,
        Some(payload.target_version),
        &actor_from_caller(caller),
    )
    .await
    .map(Json)
}

/// `POST /api/v1/records/{id}/restore` — restores a soft-deleted record from its latest pre-delete snapshot.
pub async fn restore_record_handler(
    State(state): State<AppState>,
    Path(record_id): Path<Uuid>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
) -> Result<Json<StoredRecord<serde_json::Value>>, (StatusCode, String)> {
    restore_to_version(&state, record_id, None, &actor_from_caller(caller))
        .await
        .map(Json)
}

/// `GET /api/v1/trash` — lists all soft-deleted records across currently enabled modules.
pub async fn list_trash_handler(
    State(state): State<AppState>,
) -> Result<Json<Vec<TrashItem>>, (StatusCode, String)> {
    let rows = sqlx::query(
        "SELECT record_id, module_id, entity_type, current_version, deleted_at
         FROM records_state
         WHERE deleted_at IS NOT NULL
         ORDER BY deleted_at DESC",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let flags = state.features.read().await;
    let mut items = Vec::new();

    for row in rows {
        let module_str: String = row
            .try_get("module_id")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let Some(module) = parse_module_id(&module_str) else {
            continue;
        };
        if !flags.is_enabled(module) {
            continue;
        }

        let id_str: String = row
            .try_get("record_id")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let record_id = Uuid::parse_str(&id_str).unwrap_or_else(|_| Uuid::nil());
        let entity_type: String = row
            .try_get("entity_type")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let version = u64::try_from(
            row.try_get::<i64, _>("current_version")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
                .max(0),
        )
        .unwrap_or(0);
        let deleted_str: String = row
            .try_get("deleted_at")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let deleted_at = chrono::DateTime::parse_from_rfc3339(&deleted_str)
            .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));

        let latest_preview = fetch_latest_snapshot_preview(&state, module, record_id).await?;

        items.push(TrashItem {
            id: record_id,
            module,
            entity_type,
            version,
            deleted_at,
            latest_preview,
        });
    }

    Ok(Json(items))
}

async fn restore_to_version(
    state: &AppState,
    record_id: Uuid,
    target_version: Option<u64>,
    actor: &Actor,
) -> Result<StoredRecord<serde_json::Value>, (StatusCode, String)> {
    let state_row = sqlx::query(
        "SELECT module_id, entity_type, current_version, ciphertext_envelope
         FROM records_state
         WHERE record_id = ?1",
    )
    .bind(record_id.to_string())
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("record {record_id} not found"),
        )
    })?;

    let module_str: String = state_row
        .try_get("module_id")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let module = parse_module_id(&module_str)
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "unknown module".into()))?;
    require_module_enabled(state, module).await?;

    let entity_type: String = state_row
        .try_get("entity_type")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let current_version = u64::try_from(
        state_row
            .try_get::<i64, _>("current_version")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .max(0),
    )
    .unwrap_or(0);
    let current_cipher: Option<String> = state_row
        .try_get("ciphertext_envelope")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let restored_value = load_target_snapshot(state, module, record_id, target_version).await?;

    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let actor_json = serde_json::to_string(actor)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // Preserve current state in version history before overwriting with rollback.
    if let Some(prev) = current_cipher {
        insert_version_snapshot(
            state,
            record_id,
            module,
            current_version,
            prev.as_bytes(),
            &actor_json,
            &now_str,
        )
        .await?;
    }

    let next_version = current_version + 1;
    let new_cipher = seal_value(state, module, record_id, next_version, &restored_value)?;

    sqlx::query(
        "UPDATE records_state
         SET current_version = ?1, ciphertext_envelope = ?2, updated_at = ?3, deleted_at = NULL
         WHERE record_id = ?4",
    )
    .bind(i64::try_from(next_version).unwrap_or(1))
    .bind(&new_cipher)
    .bind(&now_str)
    .bind(record_id.to_string())
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    sqlx::query(
        "INSERT INTO sync_log (record_id, module_id, entity_type, version, ciphertext_envelope, updated_at, deleted_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
    )
    .bind(record_id.to_string())
    .bind(module.as_str())
    .bind(&entity_type)
    .bind(i64::try_from(next_version).unwrap_or(1))
    .bind(&new_cipher)
    .bind(&now_str)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(StoredRecord {
        id: record_id,
        module,
        entity_type,
        version: next_version,
        updated_at: now,
        deleted_at: None,
        data: restored_value,
    })
}

async fn load_target_snapshot(
    state: &AppState,
    module: ModuleId,
    record_id: Uuid,
    target_version: Option<u64>,
) -> Result<serde_json::Value, (StatusCode, String)> {
    let snap_row = match target_version {
        Some(ver) => sqlx::query(
            "SELECT version_number, encrypted_snapshot
             FROM record_versions
             WHERE record_id = ?1 AND version_number = ?2
             LIMIT 1",
        )
        .bind(record_id.to_string())
        .bind(i64::try_from(ver).unwrap_or(0))
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        None => sqlx::query(
            "SELECT version_number, encrypted_snapshot
             FROM record_versions
             WHERE record_id = ?1
             ORDER BY version_number DESC
             LIMIT 1",
        )
        .bind(record_id.to_string())
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
    }
    .ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            "target version snapshot not found".into(),
        )
    })?;

    let snap_ver = u64::try_from(
        snap_row
            .try_get::<i64, _>("version_number")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .max(0),
    )
    .unwrap_or(0);
    let snap_bytes: Vec<u8> = snap_row
        .try_get("encrypted_snapshot")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let snap_str = String::from_utf8(snap_bytes)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    open_typed(state, module, record_id, snap_ver, &snap_str)
}

async fn fetch_latest_snapshot_preview(
    state: &AppState,
    module: ModuleId,
    record_id: Uuid,
) -> Result<Option<serde_json::Value>, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT version_number, encrypted_snapshot
         FROM record_versions
         WHERE record_id = ?1
         ORDER BY version_number DESC
         LIMIT 1",
    )
    .bind(record_id.to_string())
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let Some(row) = row else {
        return Ok(None);
    };
    let ver = u64::try_from(
        row.try_get::<i64, _>("version_number")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .max(0),
    )
    .unwrap_or(0);
    let bytes: Vec<u8> = row
        .try_get("encrypted_snapshot")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let Ok(s) = String::from_utf8(bytes) else {
        return Ok(None);
    };
    Ok(open_typed(state, module, record_id, ver, &s).ok())
}

async fn insert_version_snapshot(
    state: &AppState,
    record_id: Uuid,
    module: ModuleId,
    version_number: u64,
    encrypted_snapshot: &[u8],
    actor_json: &str,
    now_str: &str,
) -> Result<(), (StatusCode, String)> {
    sqlx::query(
        "INSERT INTO record_versions (version_id, record_id, module_id, version_number, encrypted_snapshot, actor_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )
    .bind(Uuid::now_v7().to_string())
    .bind(record_id.to_string())
    .bind(module.as_str())
    .bind(i64::try_from(version_number).unwrap_or(0))
    .bind(encrypted_snapshot)
    .bind(actor_json)
    .bind(now_str)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(())
}

fn seal_value(
    state: &AppState,
    module: ModuleId,
    record_id: Uuid,
    version: u64,
    value: &serde_json::Value,
) -> Result<String, (StatusCode, String)> {
    let bytes = serde_json::to_vec(value).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let aad = record_aad(module, record_id, version);
    let envelope = state
        .vault_keypair
        .seal(&bytes, aad.as_bytes())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    serde_json::to_string(&envelope).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

fn open_typed<T: DeserializeOwned>(
    state: &AppState,
    module: ModuleId,
    record_id: Uuid,
    version: u64,
    envelope_json: &str,
) -> Result<T, (StatusCode, String)> {
    let envelope: HybridEnvelope = serde_json::from_str(envelope_json)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let aad = record_aad(module, record_id, version);
    let plaintext = state
        .vault_keypair
        .open(&envelope, aad.as_bytes())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    serde_json::from_slice(&plaintext)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

fn record_aad(module: ModuleId, record_id: Uuid, version: u64) -> String {
    format!("{}:{record_id}:v{version}", module.as_str())
}
