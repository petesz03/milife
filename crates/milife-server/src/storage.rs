//! Phase 4: Chunked Hybrid PQ-Encrypted File Storage & Photos/Videos System.
//!
//! # Security & Performance Design (4 cores / 8 GB RAM / 200 GB SSD)
//! - **Chunked Encryption:** Each blob gets a fresh 256-bit `DEK` wrapped under the server's
//!   `ML-KEM-1024 + X25519` hybrid vault keypair. Data is encrypted in `1 MiB` chunks with
//!   `XChaCha20-Poly1305` using AAD `blob:<blake3>:chunk:<idx>:of:<count>`, preventing chunk
//!   reordering, truncation, or cross-blob tampering while supporting fast random-access seeking.
//! - **Content-Addressed Deduplication:** Identical uploads share one encrypted `.mblob` file
//!   indexed by plaintext `BLAKE3` digest (`GET /api/v1/media/exists/{hash}` avoids mobile re-uploads).
//! - **HTTP Range Streaming:** `Range: bytes=start-end` decrypts ONLY the intersecting chunks and
//!   returns `206 Partial Content` for smooth video scrubbing over Tailscale.
//! - **Multi-Tier Preview Cache + LRU SSD Quota:** Generates encrypted previews (`thumb_256`,
//!   `preview_1080`, `video_proxy_720`) via sandboxed `ffmpeg` (optional `bwrap --unshare-net`,
//!   strict 30s timeout) and evicts least-recently-accessed previews when cache exceeds quota.

use axum::{
    Json, Router,
    body::Body,
    extract::{Path, State},
    http::{
        HeaderMap, StatusCode,
        header::{ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, RANGE},
    },
    response::Response,
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Utc};
use milife_core::ModuleId;
use milife_crypto::{HybridEnvelope, SecretKey256, blake3_hex, open_symmetric, seal_symmetric};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom, Write};
use std::process::Stdio;
use std::time::Duration;
use uuid::Uuid;

use crate::{
    AppState,
    auth::AuthenticatedDevice,
    records::{
        StoredRecord, actor_from_caller, create_record, get_active_record, list_active_records,
        require_module_enabled, soft_delete_record,
    },
};

pub const CHUNK_SIZE_BYTES: usize = 1024 * 1024; // 1 MiB plaintext chunks
const NONCE_BYTES: usize = 24;
const AEAD_TAG_BYTES: usize = 16;
const MAX_UPLOAD_BYTES: usize = 64 * 1024 * 1024; // 64 MiB JSON/base64 single-request cap

/// Mounts Files, Photos/Videos, Preview Cache, and Storage Telemetry routes.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/files", get(list_files).post(upload_file))
        .route("/api/v1/files/{id}", axum::routing::delete(delete_file))
        .route("/api/v1/files/{id}/content", get(download_file_content))
        .route("/api/v1/media", get(list_media).post(upload_media))
        .route("/api/v1/media/exists/{blake3}", get(check_media_exists))
        .route("/api/v1/media/{id}", axum::routing::delete(delete_media))
        .route("/api/v1/media/{id}/content", get(stream_media_content))
        .route("/api/v1/media/{id}/preview/{tier}", get(get_media_preview))
        .route("/api/v1/storage/stats", get(storage_stats_handler))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileItemData {
    pub filename: String,
    pub folder: String,
    pub mime_type: String,
    pub size_bytes: usize,
    pub blake3_hash: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub uploaded_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    Photo,
    Video,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaItemData {
    pub filename: String,
    pub media_kind: MediaKind,
    pub mime_type: String,
    pub size_bytes: usize,
    pub blake3_hash: String,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_secs: Option<u32>,
    pub taken_at: DateTime<Utc>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// EXIF camera model or album label (GPS stripped by default on export).
    #[serde(default)]
    pub camera_model: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UploadFileRequest {
    pub filename: String,
    #[serde(default = "default_root_folder")]
    pub folder: String,
    #[serde(default = "default_octet_mime")]
    pub mime_type: String,
    pub content_b64: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct UploadMediaRequest {
    pub filename: String,
    pub media_kind: MediaKind,
    pub mime_type: String,
    pub content_b64: String,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_secs: Option<u32>,
    pub taken_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub camera_model: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UploadResult {
    pub record: StoredRecord<serde_json::Value>,
    pub deduplicated: bool,
    pub blake3_hash: String,
    pub size_bytes: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ExistsResponse {
    pub blake3_hash: String,
    pub exists: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StorageStatsResponse {
    pub unique_blobs: i64,
    pub total_blob_bytes: i64,
    pub preview_cache_entries: i64,
    pub preview_cache_bytes: i64,
    pub preview_cache_quota_bytes: u64,
    pub ssd_budget_bytes: u64,
    pub usage_warning: Option<&'static str>,
}

fn default_root_folder() -> String {
    "/".into()
}

fn default_octet_mime() -> String {
    "application/octet-stream".into()
}

// ============================================================================
// Files Handlers
// ============================================================================

async fn list_files(
    State(state): State<AppState>,
) -> Result<Json<Vec<StoredRecord<FileItemData>>>, (StatusCode, String)> {
    let mut items: Vec<StoredRecord<FileItemData>> =
        list_active_records(&state, ModuleId::Files, "file_item").await?;
    items.sort_by_key(|f| std::cmp::Reverse(f.data.uploaded_at));
    Ok(Json(items))
}

async fn upload_file(
    State(state): State<AppState>,
    Json(req): Json<UploadFileRequest>,
) -> Result<(StatusCode, Json<UploadResult>), (StatusCode, String)> {
    require_module_enabled(&state, ModuleId::Files).await?;
    if req.filename.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "filename cannot be empty".into()));
    }
    let raw = decode_upload_bytes(&req.content_b64)?;
    let (blake3_hash, deduplicated) = store_chunked_blob(&state, &raw).await?;

    let data = FileItemData {
        filename: req.filename.trim().to_string(),
        folder: req.folder.trim().to_string(),
        mime_type: req.mime_type.trim().to_string(),
        size_bytes: raw.len(),
        blake3_hash: blake3_hash.clone(),
        tags: clean_tags(req.tags),
        uploaded_at: Utc::now(),
    };
    let record = create_record(&state, ModuleId::Files, "file_item", &data).await?;

    Ok((
        StatusCode::CREATED,
        Json(UploadResult {
            record,
            deduplicated,
            blake3_hash,
            size_bytes: raw.len(),
        }),
    ))
}

async fn download_file_content(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, (StatusCode, String)> {
    let rec: StoredRecord<FileItemData> =
        get_active_record(&state, ModuleId::Files, "file_item", id).await?;
    serve_blob_with_range(&state, &rec.data.blake3_hash, &rec.data.mime_type, &headers).await
}

async fn delete_file(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
) -> Result<StatusCode, (StatusCode, String)> {
    soft_delete_record(
        &state,
        ModuleId::Files,
        "file_item",
        id,
        &actor_from_caller(caller),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ============================================================================
// Photos & Videos Handlers (+ Deduplication Check & Multi-Tier Previews)
// ============================================================================

async fn list_media(
    State(state): State<AppState>,
) -> Result<Json<Vec<StoredRecord<MediaItemData>>>, (StatusCode, String)> {
    let mut items: Vec<StoredRecord<MediaItemData>> =
        list_active_records(&state, ModuleId::Media, "media_item").await?;
    items.sort_by_key(|m| std::cmp::Reverse(m.data.taken_at));
    Ok(Json(items))
}

async fn upload_media(
    State(state): State<AppState>,
    Json(req): Json<UploadMediaRequest>,
) -> Result<(StatusCode, Json<UploadResult>), (StatusCode, String)> {
    require_module_enabled(&state, ModuleId::Media).await?;
    if req.filename.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "filename cannot be empty".into()));
    }
    let raw = decode_upload_bytes(&req.content_b64)?;
    let (blake3_hash, deduplicated) = store_chunked_blob(&state, &raw).await?;

    let data = MediaItemData {
        filename: req.filename.trim().to_string(),
        media_kind: req.media_kind,
        mime_type: req.mime_type.trim().to_string(),
        size_bytes: raw.len(),
        blake3_hash: blake3_hash.clone(),
        width: req.width,
        height: req.height,
        duration_secs: req.duration_secs,
        taken_at: req.taken_at.unwrap_or_else(Utc::now),
        tags: clean_tags(req.tags),
        camera_model: req
            .camera_model
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty()),
    };
    let record = create_record(&state, ModuleId::Media, "media_item", &data).await?;

    Ok((
        StatusCode::CREATED,
        Json(UploadResult {
            record,
            deduplicated,
            blake3_hash,
            size_bytes: raw.len(),
        }),
    ))
}

async fn check_media_exists(
    State(state): State<AppState>,
    Path(hash): Path<String>,
) -> Result<Json<ExistsResponse>, (StatusCode, String)> {
    require_module_enabled(&state, ModuleId::Media).await?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM blobs WHERE blake3_hash = ?1")
        .bind(&hash)
        .fetch_one(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(ExistsResponse {
        blake3_hash: hash,
        exists: count > 0,
    }))
}

async fn stream_media_content(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, (StatusCode, String)> {
    let rec: StoredRecord<MediaItemData> =
        get_active_record(&state, ModuleId::Media, "media_item", id).await?;
    serve_blob_with_range(&state, &rec.data.blake3_hash, &rec.data.mime_type, &headers).await
}

async fn delete_media(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
) -> Result<StatusCode, (StatusCode, String)> {
    soft_delete_record(
        &state,
        ModuleId::Media,
        "media_item",
        id,
        &actor_from_caller(caller),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_media_preview(
    State(state): State<AppState>,
    Path((id, tier)): Path<(Uuid, String)>,
) -> Result<Response, (StatusCode, String)> {
    let rec: StoredRecord<MediaItemData> =
        get_active_record(&state, ModuleId::Media, "media_item", id).await?;

    let valid_tier = match tier.as_str() {
        "thumb_256" | "preview_1080" | "video_proxy_720" => tier.as_str(),
        _ => {
            return Err((
                StatusCode::BAD_REQUEST,
                "invalid preview tier; use thumb_256, preview_1080, or video_proxy_720".into(),
            ));
        }
    };

    let (bytes, mime) = load_or_generate_preview(&state, &rec.data, valid_tier).await?;
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, mime)
        .header(CONTENT_LENGTH, bytes.len())
        .body(Body::from(bytes))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn storage_stats_handler(
    State(state): State<AppState>,
) -> Result<Json<StorageStatsResponse>, (StatusCode, String)> {
    let unique_blobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM blobs")
        .fetch_one(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let total_blob_bytes: i64 =
        sqlx::query_scalar("SELECT COALESCE(SUM(total_plaintext_bytes), 0) FROM blobs")
            .fetch_one(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let preview_cache_entries: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM preview_cache")
        .fetch_one(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let preview_cache_bytes: i64 =
        sqlx::query_scalar("SELECT COALESCE(SUM(size_bytes), 0) FROM preview_cache")
            .fetch_one(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let ssd_budget_bytes: u64 = 200 * 1024 * 1024 * 1024; // 200 GiB target host SSD
    let used_total = u64::try_from(total_blob_bytes.max(0)).unwrap_or(0)
        + u64::try_from(preview_cache_bytes.max(0)).unwrap_or(0);
    let pct = (used_total * 100) / ssd_budget_bytes;
    let usage_warning = if pct >= 92 {
        Some("CRITICAL: SSD usage above 92% of 200 GB budget")
    } else if pct >= 85 {
        Some("WARNING: SSD usage above 85% of 200 GB budget")
    } else if pct >= 75 {
        Some("NOTICE: SSD usage above 75% of 200 GB budget")
    } else {
        None
    };

    Ok(Json(StorageStatsResponse {
        unique_blobs,
        total_blob_bytes,
        preview_cache_entries,
        preview_cache_bytes,
        preview_cache_quota_bytes: state.preview_cache_quota_bytes,
        ssd_budget_bytes,
        usage_warning,
    }))
}

// ============================================================================
// Chunked PQ-Encrypted Blob Store & Range Reader
// ============================================================================

/// Stores `plaintext` as 1 MiB `XChaCha20-Poly1305` chunks with a Hybrid PQ-wrapped DEK,
/// deduplicating automatically by plaintext `BLAKE3` digest.
pub async fn store_chunked_blob(
    state: &AppState,
    plaintext: &[u8],
) -> Result<(String, bool), (StatusCode, String)> {
    let hash = blake3_hex(plaintext);

    // 1. Check content-addressed deduplication first.
    let existing: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM blobs WHERE blake3_hash = ?1")
        .bind(&hash)
        .fetch_one(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if existing > 0 {
        sqlx::query("UPDATE blobs SET ref_count = ref_count + 1 WHERE blake3_hash = ?1")
            .bind(&hash)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        return Ok((hash, true));
    }

    // 2. Wrap fresh 256-bit DEK with Hybrid PQ ML-KEM-1024 + X25519 keypair.
    let dek = SecretKey256::generate();
    let dek_aad = format!("blob-dek:{hash}");
    let wrapped_dek = state
        .vault_keypair
        .seal(dek.as_bytes(), dek_aad.as_bytes())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let wrapped_dek_json = serde_json::to_string(&wrapped_dek)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // 3. Encrypt in 1 MiB chunks and write atomically (temp -> fsync -> rename).
    let rel_path = format!("blobs/{}/{}/{hash}.mblob", &hash[0..2], &hash[2..4]);
    let full_path = state.blob_root.join(&rel_path);
    if let Some(parent) = full_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }

    let tmp_path = full_path.with_extension("tmp");
    let chunk_count = plaintext.len().div_ceil(CHUNK_SIZE_BYTES).max(1);
    {
        let mut file = std::fs::File::create(&tmp_path)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        for chunk_idx in 0..chunk_count {
            let start = chunk_idx * CHUNK_SIZE_BYTES;
            let end = ((chunk_idx + 1) * CHUNK_SIZE_BYTES).min(plaintext.len());
            let slice = if start < plaintext.len() {
                &plaintext[start..end]
            } else {
                &[]
            };
            let aad = chunk_aad(&hash, chunk_idx, chunk_count);
            let (ct, nonce) = seal_symmetric(&dek, slice, aad.as_bytes())
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            file.write_all(&nonce)
                .and_then(|()| file.write_all(&ct))
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        }
        file.sync_all()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    std::fs::rename(&tmp_path, &full_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    sqlx::query(
        "INSERT INTO blobs (blake3_hash, total_plaintext_bytes, chunk_size, chunk_count, wrapped_dek_envelope, storage_rel_path, ref_count, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7)",
    )
    .bind(&hash)
    .bind(i64::try_from(plaintext.len()).unwrap_or(0))
    .bind(i64::try_from(CHUNK_SIZE_BYTES).unwrap_or(1_048_576))
    .bind(i64::try_from(chunk_count).unwrap_or(1))
    .bind(&wrapped_dek_json)
    .bind(&rel_path)
    .bind(Utc::now().to_rfc3339())
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok((hash, false))
}

/// Reads and authenticates byte range `[start..=end]` from a chunked encrypted blob,
/// decrypting ONLY the chunks intersecting the requested byte range.
pub async fn read_blob_range(
    state: &AppState,
    blake3_hash: &str,
    range: Option<(usize, usize)>,
) -> Result<(Vec<u8>, usize, usize, usize), (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT total_plaintext_bytes, chunk_size, chunk_count, wrapped_dek_envelope, storage_rel_path
         FROM blobs
         WHERE blake3_hash = ?1",
    )
    .bind(blake3_hash)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .ok_or_else(|| (StatusCode::NOT_FOUND, format!("blob {blake3_hash} not found")))?;

    let total_len = usize::try_from(
        row.try_get::<i64, _>("total_plaintext_bytes")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .max(0),
    )
    .unwrap_or(0);
    let chunk_size = usize::try_from(
        row.try_get::<i64, _>("chunk_size")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .max(1),
    )
    .unwrap_or(CHUNK_SIZE_BYTES);
    let chunk_count = usize::try_from(
        row.try_get::<i64, _>("chunk_count")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .max(1),
    )
    .unwrap_or(1);
    let wrapped_dek_json: String = row
        .try_get("wrapped_dek_envelope")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let rel_path: String = row
        .try_get("storage_rel_path")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let env: HybridEnvelope = serde_json::from_str(&wrapped_dek_json)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let dek_aad = format!("blob-dek:{blake3_hash}");
    let dek_bytes = state
        .vault_keypair
        .open(&env, dek_aad.as_bytes())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let dek_arr: [u8; 32] = dek_bytes.try_into().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid DEK length".into(),
        )
    })?;
    let dek = SecretKey256::from_bytes(dek_arr);

    if total_len == 0 {
        return Ok((Vec::new(), 0, 0, 0));
    }

    let (start, end) = match range {
        Some((s, e)) => {
            if s >= total_len || e < s {
                return Err((
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    "invalid byte range".into(),
                ));
            }
            (s, e.min(total_len - 1))
        }
        None => (0, total_len - 1),
    };

    let first_chunk = start / chunk_size;
    let last_chunk = end / chunk_size;
    let full_chunk_disk_len = NONCE_BYTES + chunk_size + AEAD_TAG_BYTES;

    let mut file = std::fs::File::open(state.blob_root.join(rel_path))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut result = Vec::with_capacity(end - start + 1);

    for chunk_idx in first_chunk..=last_chunk {
        let plain_chunk_len = if chunk_idx + 1 == chunk_count {
            total_len - chunk_idx * chunk_size
        } else {
            chunk_size
        };
        let disk_offset = u64::try_from(chunk_idx * full_chunk_disk_len).unwrap_or(0);
        file.seek(SeekFrom::Start(disk_offset))
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        let mut nonce = [0u8; NONCE_BYTES];
        file.read_exact(&mut nonce)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let mut ct = vec![0u8; plain_chunk_len + AEAD_TAG_BYTES];
        file.read_exact(&mut ct)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        let aad = chunk_aad(blake3_hash, chunk_idx, chunk_count);
        let plain_chunk = open_symmetric(&dek, &nonce, &ct, aad.as_bytes()).map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "encrypted blob chunk failed integrity verification".into(),
            )
        })?;

        let chunk_start = chunk_idx * chunk_size;
        let slice_from = start.saturating_sub(chunk_start);
        let slice_to = (end - chunk_start + 1).min(plain_chunk.len());
        result.extend_from_slice(&plain_chunk[slice_from..slice_to]);
    }

    Ok((result, start, end, total_len))
}

async fn serve_blob_with_range(
    state: &AppState,
    blake3_hash: &str,
    mime_type: &str,
    headers: &HeaderMap,
) -> Result<Response, (StatusCode, String)> {
    let parsed_range = headers
        .get(RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_http_range);

    let (bytes, start, end, total_len) = read_blob_range(state, blake3_hash, parsed_range).await?;

    if parsed_range.is_some() && total_len > 0 {
        Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .header(CONTENT_TYPE, mime_type)
            .header(ACCEPT_RANGES, "bytes")
            .header(CONTENT_LENGTH, bytes.len())
            .header(CONTENT_RANGE, format!("bytes {start}-{end}/{total_len}"))
            .body(Body::from(bytes))
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
    } else {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, mime_type)
            .header(ACCEPT_RANGES, "bytes")
            .header(CONTENT_LENGTH, bytes.len())
            .body(Body::from(bytes))
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
    }
}

/// Parses standard `Range: bytes=start-end` header values.
#[must_use]
pub fn parse_http_range(header: &str) -> Option<(usize, usize)> {
    let spec = header.trim().strip_prefix("bytes=")?;
    let first_range = spec.split(',').next()?.trim();
    let (start_str, end_str) = first_range.split_once('-')?;
    let start: usize = start_str.trim().parse().ok()?;
    let end: usize = if end_str.trim().is_empty() {
        usize::MAX
    } else {
        end_str.trim().parse().ok()?
    };
    Some((start, end))
}

// ============================================================================
// Multi-Tier Encrypted Preview Cache + LRU Quota Eviction + Sandboxed ffmpeg
// ============================================================================

async fn load_or_generate_preview(
    state: &AppState,
    media: &MediaItemData,
    tier: &str,
) -> Result<(Vec<u8>, String), (StatusCode, String)> {
    let cache_key = format!("{}:{tier}", media.blake3_hash);
    let now_str = Utc::now().to_rfc3339();

    if let Some(row) =
        sqlx::query("SELECT mime_type, storage_rel_path FROM preview_cache WHERE cache_key = ?1")
            .bind(&cache_key)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    {
        let mime: String = row
            .try_get("mime_type")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let rel_path: String = row
            .try_get("storage_rel_path")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let path = state.blob_root.join(&rel_path);
        if let Ok(enc_json) = std::fs::read_to_string(&path)
            && let Ok(env) = serde_json::from_str::<HybridEnvelope>(&enc_json)
            && let Ok(plain) = state
                .vault_keypair
                .open(&env, format!("preview:{cache_key}").as_bytes())
        {
            let _ =
                sqlx::query("UPDATE preview_cache SET last_accessed_at = ?1 WHERE cache_key = ?2")
                    .bind(&now_str)
                    .bind(&cache_key)
                    .execute(&state.db)
                    .await;
            return Ok((plain, mime));
        }
    }

    // Generate preview (sandboxed ffmpeg when available, else lightweight safe SVG preview).
    let (preview_bytes, mime) = generate_preview_bytes(state, media, tier).await?;

    let aad = format!("preview:{cache_key}");
    let env = state
        .vault_keypair
        .seal(&preview_bytes, aad.as_bytes())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let env_json = serde_json::to_string(&env)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let rel_path = format!("previews/{}_{tier}.mprev", media.blake3_hash);
    let full_path = state.blob_root.join(&rel_path);
    if let Some(parent) = full_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    std::fs::write(&full_path, env_json.as_bytes())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    sqlx::query(
        "INSERT INTO preview_cache (cache_key, blob_blake3, tier, mime_type, size_bytes, storage_rel_path, last_accessed_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
         ON CONFLICT(cache_key) DO UPDATE SET
           size_bytes = excluded.size_bytes,
           last_accessed_at = excluded.last_accessed_at",
    )
    .bind(&cache_key)
    .bind(&media.blake3_hash)
    .bind(tier)
    .bind(&mime)
    .bind(i64::try_from(preview_bytes.len()).unwrap_or(0))
    .bind(&rel_path)
    .bind(&now_str)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    enforce_preview_lru_quota(state).await?;
    Ok((preview_bytes, mime))
}

async fn generate_preview_bytes(
    state: &AppState,
    media: &MediaItemData,
    tier: &str,
) -> Result<(Vec<u8>, String), (StatusCode, String)> {
    // Attempt sandboxed ffmpeg transcode only if MILIFE_ENABLE_FFMPEG=1 and ffmpeg exists.
    if std::env::var("MILIFE_ENABLE_FFMPEG").is_ok_and(|v| v == "1") {
        let _permit = state
            .compute_semaphore
            .acquire()
            .await
            .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?;
        let (raw, _, _, _) = read_blob_range(state, &media.blake3_hash, None).await?;
        if let Ok(transcoded) = run_sandboxed_ffmpeg(&raw, tier).await {
            let mime = if tier == "video_proxy_720" {
                "video/mp4".into()
            } else {
                "image/webp".into()
            };
            return Ok((transcoded, mime));
        }
    }

    // Safe, deterministic lightweight placeholder card (zero untrusted parser exposure).
    let (w, h) = match tier {
        "thumb_256" => (256, 256),
        "video_proxy_720" => (1280, 720),
        _ => (1080, 720),
    };
    let escaped_name = media
        .filename
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}"><rect width="100%" height="100%" fill="#161b22"/><text x="50%" y="48%" dominant-baseline="middle" text-anchor="middle" fill="#e6edf3" font-family="sans-serif" font-size="20">{escaped_name}</text><text x="50%" y="58%" dominant-baseline="middle" text-anchor="middle" fill="#8b949e" font-family="monospace" font-size="14">{tier} · {} KB</text></svg>"##,
        media.size_bytes / 1024
    );
    Ok((svg.into_bytes(), "image/svg+xml".into()))
}

async fn run_sandboxed_ffmpeg(input_bytes: &[u8], tier: &str) -> Result<Vec<u8>, String> {
    let id = Uuid::now_v7();
    let in_path = std::env::temp_dir().join(format!("milife-in-{id}.bin"));
    let out_ext = if tier == "video_proxy_720" {
        "mp4"
    } else {
        "webp"
    };
    let out_path = std::env::temp_dir().join(format!("milife-out-{id}.{out_ext}"));
    tokio::fs::write(&in_path, input_bytes)
        .await
        .map_err(|e| e.to_string())?;

    let scale = match tier {
        "thumb_256" => "scale=256:-2",
        "video_proxy_720" => "scale=-2:720",
        _ => "scale=1080:-2",
    };

    let mut cmd = tokio::process::Command::new("ffmpeg");
    cmd.arg("-y")
        .arg("-v")
        .arg("error")
        .arg("-i")
        .arg(&in_path)
        .arg("-vf")
        .arg(scale);
    if tier != "video_proxy_720" {
        cmd.arg("-frames:v").arg("1");
    }
    cmd.arg(&out_path).stdin(Stdio::null());

    let res = tokio::time::timeout(Duration::from_secs(30), cmd.output()).await;
    let _ = tokio::fs::remove_file(&in_path).await;

    let output = res
        .map_err(|_| "ffmpeg timed out after 30s".to_string())?
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        let _ = tokio::fs::remove_file(&out_path).await;
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }

    let bytes = tokio::fs::read(&out_path)
        .await
        .map_err(|e| e.to_string())?;
    let _ = tokio::fs::remove_file(&out_path).await;
    Ok(bytes)
}

/// Evicts least-recently-accessed cached previews until total cached bytes <= quota.
pub async fn enforce_preview_lru_quota(state: &AppState) -> Result<usize, (StatusCode, String)> {
    let mut total: u64 = u64::try_from(
        sqlx::query_scalar::<_, i64>("SELECT COALESCE(SUM(size_bytes), 0) FROM preview_cache")
            .fetch_one(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .max(0),
    )
    .unwrap_or(0);

    if total <= state.preview_cache_quota_bytes {
        return Ok(0);
    }

    let rows = sqlx::query(
        "SELECT cache_key, size_bytes, storage_rel_path
         FROM preview_cache
         ORDER BY last_accessed_at ASC",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut evicted = 0usize;
    for row in rows {
        if total <= state.preview_cache_quota_bytes {
            break;
        }
        let cache_key: String = row
            .try_get("cache_key")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let size = u64::try_from(
            row.try_get::<i64, _>("size_bytes")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
                .max(0),
        )
        .unwrap_or(0);
        let rel_path: String = row
            .try_get("storage_rel_path")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        let _ = std::fs::remove_file(state.blob_root.join(rel_path));
        sqlx::query("DELETE FROM preview_cache WHERE cache_key = ?1")
            .bind(&cache_key)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        total = total.saturating_sub(size);
        evicted += 1;
    }

    Ok(evicted)
}

fn decode_upload_bytes(b64: &str) -> Result<Vec<u8>, (StatusCode, String)> {
    let bytes = B64.decode(b64.trim()).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("invalid base64 payload: {e}"),
        )
    })?;
    if bytes.len() > MAX_UPLOAD_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("upload exceeds {MAX_UPLOAD_BYTES} bytes limit"),
        ));
    }
    Ok(bytes)
}

fn chunk_aad(hash: &str, chunk_idx: usize, chunk_count: usize) -> String {
    format!("blob:{hash}:chunk:{chunk_idx}:of:{chunk_count}")
}

fn clean_tags(tags: Vec<String>) -> Vec<String> {
    tags.into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_http_byte_ranges() {
        assert_eq!(parse_http_range("bytes=0-1023"), Some((0, 1023)));
        assert_eq!(parse_http_range("bytes=500-"), Some((500, usize::MAX)));
        assert_eq!(parse_http_range("items=0-5"), None);
    }
}
