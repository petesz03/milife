//! Encrypted Voice Memos module (`ModuleId::VoiceMemos`) with bounded CPU Whisper transcription
//! and 1-click triage to Notes, Diary, or Tasks.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Utc};
use milife_core::ModuleId;
use milife_crypto::blake3_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::process::Stdio;
use std::time::Duration;
use uuid::Uuid;

use crate::{
    AppState,
    auth::AuthenticatedDevice,
    modules::{
        DiaryData, DiaryEventKind, NoteData, TaskData, TaskPriority, TaskStatus, extract_backlinks,
    },
    records::{
        StoredRecord, actor_from_caller, create_record, get_active_record, list_active_records,
        require_module_enabled, soft_delete_record, update_record,
    },
};

const MAX_AUDIO_BYTES: usize = 15 * 1024 * 1024; // 15 MiB cap per memo for 200 GB SSD / 8 GB RAM host

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptionStatus {
    Pending,
    Completed,
    Manual,
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceMemoData {
    pub title: String,
    pub mime_type: String,
    pub duration_secs: u32,
    pub audio_blake3: Option<String>,
    pub audio_size_bytes: usize,
    /// Optional base64-encoded audio sealed inside the PQ-encrypted record envelope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audio_b64: Option<String>,
    pub transcript: String,
    pub transcription_status: TranscriptionStatus,
    #[serde(default)]
    pub tags: Vec<String>,
    pub recorded_at: DateTime<Utc>,
}

/// Public view returned by list endpoint (omits bulky raw audio bytes until specifically requested).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceMemoSummary {
    pub id: Uuid,
    pub version: u64,
    pub title: String,
    pub mime_type: String,
    pub duration_secs: u32,
    pub audio_size_bytes: usize,
    pub has_audio: bool,
    pub transcript: String,
    pub transcription_status: TranscriptionStatus,
    pub tags: Vec<String>,
    pub recorded_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct CreateVoiceMemoRequest {
    pub title: String,
    #[serde(default = "default_audio_mime")]
    pub mime_type: String,
    #[serde(default)]
    pub duration_secs: u32,
    /// Optional base64 audio bytes (encrypted server-side with Hybrid PQ envelope).
    pub audio_b64: Option<String>,
    #[serde(default)]
    pub transcript: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_audio_mime() -> String {
    "audio/webm".into()
}

#[derive(Debug, Deserialize)]
pub struct TriageMemoRequest {
    /// Target destination: `"note"`, `"diary"`, or `"task"`.
    pub target: String,
}

/// Mounts Voice Memos routes (`/api/v1/voice-memos`).
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/voice-memos", get(list_memos).post(create_memo))
        .route(
            "/api/v1/voice-memos/{id}",
            get(get_memo).delete(delete_memo),
        )
        .route("/api/v1/voice-memos/{id}/transcribe", post(transcribe_memo))
        .route("/api/v1/voice-memos/{id}/triage", post(triage_memo))
}

async fn list_memos(
    State(state): State<AppState>,
) -> Result<Json<Vec<VoiceMemoSummary>>, (StatusCode, String)> {
    let mut memos: Vec<StoredRecord<VoiceMemoData>> =
        list_active_records(&state, ModuleId::VoiceMemos, "voice_memo").await?;
    memos.sort_by_key(|m| std::cmp::Reverse(m.data.recorded_at));
    Ok(Json(
        memos
            .into_iter()
            .map(|m| VoiceMemoSummary {
                id: m.id,
                version: m.version,
                title: m.data.title,
                mime_type: m.data.mime_type,
                duration_secs: m.data.duration_secs,
                audio_size_bytes: m.data.audio_size_bytes,
                has_audio: m.data.audio_b64.is_some(),
                transcript: m.data.transcript,
                transcription_status: m.data.transcription_status,
                tags: m.data.tags,
                recorded_at: m.data.recorded_at,
            })
            .collect(),
    ))
}

async fn get_memo(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<StoredRecord<VoiceMemoData>>, (StatusCode, String)> {
    get_active_record(&state, ModuleId::VoiceMemos, "voice_memo", id)
        .await
        .map(Json)
}

async fn create_memo(
    State(state): State<AppState>,
    Json(req): Json<CreateVoiceMemoRequest>,
) -> Result<(StatusCode, Json<StoredRecord<serde_json::Value>>), (StatusCode, String)> {
    require_module_enabled(&state, ModuleId::VoiceMemos).await?;
    if req.title.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "voice memo title cannot be empty".into(),
        ));
    }

    let (audio_b64, audio_blake3, audio_size_bytes) = match req
        .audio_b64
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(encoded) => {
            let decoded = B64.decode(encoded).map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("invalid base64 audio: {e}"),
                )
            })?;
            if decoded.len() > MAX_AUDIO_BYTES {
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("audio exceeds max {MAX_AUDIO_BYTES} bytes"),
                ));
            }
            let hash = blake3_hex(&decoded);
            (Some(encoded.to_string()), Some(hash), decoded.len())
        }
        None => (None, None, 0),
    };

    let transcript = req.transcript.trim().to_string();
    let status = if !transcript.is_empty() {
        TranscriptionStatus::Manual
    } else if audio_b64.is_some() {
        TranscriptionStatus::Pending
    } else {
        TranscriptionStatus::Unavailable
    };

    let tags: Vec<String> = req
        .tags
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let data = VoiceMemoData {
        title: req.title.trim().to_string(),
        mime_type: req.mime_type.trim().to_string(),
        duration_secs: req.duration_secs,
        audio_blake3,
        audio_size_bytes,
        audio_b64,
        transcript,
        transcription_status: status,
        tags,
        recorded_at: Utc::now(),
    };

    let created = create_record(&state, ModuleId::VoiceMemos, "voice_memo", &data).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn delete_memo(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
) -> Result<StatusCode, (StatusCode, String)> {
    soft_delete_record(
        &state,
        ModuleId::VoiceMemos,
        "voice_memo",
        id,
        &actor_from_caller(caller),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Runs bounded local CPU transcription via `whisper-cli` (when configured via `MILIFE_WHISPER_BIN`
/// and `MILIFE_WHISPER_MODEL`), serialized through the 1-slot `compute_semaphore`.
async fn transcribe_memo(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
) -> Result<Json<StoredRecord<serde_json::Value>>, (StatusCode, String)> {
    let mut memo: StoredRecord<VoiceMemoData> =
        get_active_record(&state, ModuleId::VoiceMemos, "voice_memo", id).await?;

    let Some(audio_b64) = &memo.data.audio_b64 else {
        return Err((
            StatusCode::BAD_REQUEST,
            "memo contains no audio payload".into(),
        ));
    };

    let _permit = state
        .compute_semaphore
        .acquire()
        .await
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?;

    let whisper_bin = std::env::var("MILIFE_WHISPER_BIN").ok();
    let whisper_model = std::env::var("MILIFE_WHISPER_MODEL").ok();

    if let (Some(bin), Some(model)) = (whisper_bin, whisper_model) {
        let bytes = B64
            .decode(audio_b64)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let transcript = run_whisper_subprocess(&bin, &model, &bytes)
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
        memo.data.transcript = transcript;
        memo.data.transcription_status = TranscriptionStatus::Completed;
    } else {
        memo.data.transcription_status = TranscriptionStatus::Unavailable;
        if memo.data.transcript.is_empty() {
            memo.data.transcript =
                "[Local whisper.cpp binary not configured; set MILIFE_WHISPER_BIN and MILIFE_WHISPER_MODEL]"
                    .into();
        }
    }

    update_record(
        &state,
        ModuleId::VoiceMemos,
        "voice_memo",
        id,
        Some(memo.version),
        &memo.data,
        &actor_from_caller(caller),
    )
    .await
    .map(Json)
}

/// Triages a voice memo's transcript into a new encrypted Note, Diary entry, or Task.
async fn triage_memo(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(req): Json<TriageMemoRequest>,
) -> Result<(StatusCode, Json<StoredRecord<serde_json::Value>>), (StatusCode, String)> {
    let memo: StoredRecord<VoiceMemoData> =
        get_active_record(&state, ModuleId::VoiceMemos, "voice_memo", id).await?;
    let body = if memo.data.transcript.is_empty() {
        format!("Voice memo recorded at {}", memo.data.recorded_at)
    } else {
        memo.data.transcript.clone()
    };

    let created = match req.target.trim().to_ascii_lowercase().as_str() {
        "note" => {
            let note = NoteData {
                title: memo.data.title,
                backlinks: extract_backlinks(&body),
                body_markdown: body,
                folder: Some("Voice Triage".into()),
                tags: memo.data.tags,
                pinned: false,
            };
            create_record(&state, ModuleId::Notes, "note", &note).await?
        }
        "diary" => {
            let diary = DiaryData {
                title: memo.data.title,
                body_markdown: body,
                event_time: memo.data.recorded_at,
                event_kind: DiaryEventKind::Journal,
                mood: None,
                tags: memo.data.tags,
                metadata: std::collections::BTreeMap::new(),
            };
            create_record(&state, ModuleId::Diary, "diary_entry", &diary).await?
        }
        "task" => {
            let task = TaskData {
                title: memo.data.title,
                notes: body,
                status: TaskStatus::Todo,
                priority: TaskPriority::Medium,
                due_at: None,
                recurrence: None,
                tags: memo.data.tags,
                calendar_event_id: None,
            };
            create_record(&state, ModuleId::TasksHabits, "task", &task).await?
        }
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("unsupported triage target `{other}`; use note, diary, or task"),
            ));
        }
    };

    Ok((StatusCode::CREATED, Json(created)))
}

async fn run_whisper_subprocess(
    bin: &str,
    model_path: &str,
    audio_bytes: &[u8],
) -> Result<String, String> {
    let tmp_path = std::env::temp_dir().join(format!("milife-voice-{}.audio", Uuid::now_v7()));
    tokio::fs::write(&tmp_path, audio_bytes)
        .await
        .map_err(|e| format!("failed to stage audio temp file: {e}"))?;

    let output_res = tokio::time::timeout(
        Duration::from_secs(120),
        tokio::process::Command::new(bin)
            .arg("-m")
            .arg(model_path)
            .arg("-f")
            .arg(&tmp_path)
            .arg("--no-timestamps")
            .stdin(Stdio::null())
            .output(),
    )
    .await;

    let _ = tokio::fs::remove_file(&tmp_path).await;

    let output = output_res
        .map_err(|_| "whisper transcription timed out after 120s".to_string())?
        .map_err(|e| format!("failed to launch whisper binary: {e}"))?;

    if !output.status.success() {
        return Err(format!(
            "whisper exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}
