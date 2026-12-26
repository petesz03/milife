//! Phase 2 Personal Productivity Modules:
//! - Notes (Markdown, folders, tags, `[[backlinks]]`)
//! - Diary & Life Events (append-preferred timeline, historical >24h flag)
//! - Calendar (events, recurrence `RRULE`, RFC 5545 `.ics` export)
//! - Tasks & Habits (including Habit Builder & Habit Remover with streak & trigger tracking)

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{StatusCode, header::CONTENT_TYPE},
    response::IntoResponse,
    routing::{get, post},
};
use chrono::{DateTime, Duration, Utc};
use milife_core::ModuleId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

use crate::{
    AppState,
    auth::AuthenticatedDevice,
    records::{
        StoredRecord, actor_from_caller, create_record, get_active_record, list_active_records,
        soft_delete_record, update_record,
    },
};

/// Mounts all Phase 2 productivity module routes onto the main API router.
pub fn router() -> Router<AppState> {
    Router::new()
        // Notes
        .route("/api/v1/notes", get(list_notes).post(create_note))
        .route(
            "/api/v1/notes/{id}",
            get(get_note).patch(update_note).delete(delete_note),
        )
        // Diary & Events
        .route("/api/v1/diary", get(list_diary).post(create_diary))
        .route(
            "/api/v1/diary/{id}",
            get(get_diary).patch(update_diary).delete(delete_diary),
        )
        // Calendar
        .route(
            "/api/v1/calendar/events",
            get(list_calendar_events).post(create_calendar_event),
        )
        .route(
            "/api/v1/calendar/events/{id}",
            get(get_calendar_event)
                .patch(update_calendar_event)
                .delete(delete_calendar_event),
        )
        .route("/api/v1/calendar/export.ics", get(export_calendar_ics))
        // Tasks
        .route("/api/v1/tasks", get(list_tasks).post(create_task))
        .route(
            "/api/v1/tasks/{id}",
            get(get_task).patch(update_task).delete(delete_task),
        )
        // Habits (Tracker & Remover)
        .route("/api/v1/habits", get(list_habits).post(create_habit))
        .route("/api/v1/habits/{id}", get(get_habit).delete(delete_habit))
        .route("/api/v1/habits/{id}/logs", post(log_habit_entry))
}

// ============================================================================
// 1. Notes Module
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteData {
    pub title: String,
    pub body_markdown: String,
    #[serde(default)]
    pub folder: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub backlinks: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpsertNoteRequest {
    pub title: String,
    #[serde(default)]
    pub body_markdown: String,
    #[serde(default)]
    pub folder: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub pinned: bool,
    pub expected_version: Option<u64>,
}

/// Extracts unique `[[Wiki Link]]` targets from Markdown text.
#[must_use]
pub fn extract_backlinks(markdown: &str) -> Vec<String> {
    let mut links = BTreeSet::new();
    let mut rest = markdown;
    while let Some(start) = rest.find("[[") {
        let after_start = &rest[start + 2..];
        let Some(end) = after_start.find("]]") else {
            break;
        };
        let target = after_start[..end].trim();
        if !target.is_empty() && !target.contains('\n') {
            links.insert(target.to_string());
        }
        rest = &after_start[end + 2..];
    }
    links.into_iter().collect()
}

async fn list_notes(
    State(state): State<AppState>,
) -> Result<Json<Vec<StoredRecord<NoteData>>>, (StatusCode, String)> {
    let mut notes: Vec<StoredRecord<NoteData>> =
        list_active_records(&state, ModuleId::Notes, "note").await?;
    notes.sort_by(|a, b| {
        b.data
            .pinned
            .cmp(&a.data.pinned)
            .then_with(|| b.updated_at.cmp(&a.updated_at))
    });
    Ok(Json(notes))
}

async fn create_note(
    State(state): State<AppState>,
    Json(req): Json<UpsertNoteRequest>,
) -> Result<(StatusCode, Json<StoredRecord<serde_json::Value>>), (StatusCode, String)> {
    if req.title.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "note title cannot be empty".into()));
    }
    let backlinks = extract_backlinks(&req.body_markdown);
    let data = NoteData {
        title: req.title.trim().to_string(),
        body_markdown: req.body_markdown,
        folder: req
            .folder
            .map(|f| f.trim().to_string())
            .filter(|f| !f.is_empty()),
        tags: clean_tags(req.tags),
        pinned: req.pinned,
        backlinks,
    };
    let created = create_record(&state, ModuleId::Notes, "note", &data).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn get_note(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<StoredRecord<NoteData>>, (StatusCode, String)> {
    get_active_record(&state, ModuleId::Notes, "note", id)
        .await
        .map(Json)
}

async fn update_note(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
    Json(req): Json<UpsertNoteRequest>,
) -> Result<Json<StoredRecord<serde_json::Value>>, (StatusCode, String)> {
    if req.title.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "note title cannot be empty".into()));
    }
    let backlinks = extract_backlinks(&req.body_markdown);
    let data = NoteData {
        title: req.title.trim().to_string(),
        body_markdown: req.body_markdown,
        folder: req
            .folder
            .map(|f| f.trim().to_string())
            .filter(|f| !f.is_empty()),
        tags: clean_tags(req.tags),
        pinned: req.pinned,
        backlinks,
    };
    update_record(
        &state,
        ModuleId::Notes,
        "note",
        id,
        req.expected_version,
        &data,
        &actor_from_caller(caller),
    )
    .await
    .map(Json)
}

async fn delete_note(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
) -> Result<StatusCode, (StatusCode, String)> {
    soft_delete_record(
        &state,
        ModuleId::Notes,
        "note",
        id,
        &actor_from_caller(caller),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ============================================================================
// 2. Diary & Life Events Module
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiaryEventKind {
    Journal,
    LifeEvent,
    Milestone,
    Log,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiaryData {
    pub title: String,
    pub body_markdown: String,
    pub event_time: DateTime<Utc>,
    pub event_kind: DiaryEventKind,
    #[serde(default)]
    pub mood: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiaryResponse {
    #[serde(flatten)]
    pub record: StoredRecord<DiaryData>,
    /// True once older than 24 hours; edits/deletes are treated as high-risk for LLMs.
    pub is_historical: bool,
}

#[derive(Debug, Deserialize)]
pub struct UpsertDiaryRequest {
    pub title: String,
    #[serde(default)]
    pub body_markdown: String,
    pub event_time: Option<DateTime<Utc>>,
    #[serde(default = "default_diary_kind")]
    pub event_kind: DiaryEventKind,
    #[serde(default)]
    pub mood: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    pub expected_version: Option<u64>,
}

const fn default_diary_kind() -> DiaryEventKind {
    DiaryEventKind::Journal
}

fn wrap_diary(record: StoredRecord<DiaryData>) -> DiaryResponse {
    let is_historical = Utc::now() - record.data.event_time > Duration::hours(24);
    DiaryResponse {
        record,
        is_historical,
    }
}

async fn list_diary(
    State(state): State<AppState>,
) -> Result<Json<Vec<DiaryResponse>>, (StatusCode, String)> {
    let mut entries: Vec<StoredRecord<DiaryData>> =
        list_active_records(&state, ModuleId::Diary, "diary_entry").await?;
    entries.sort_by_key(|a| std::cmp::Reverse(a.data.event_time));
    Ok(Json(entries.into_iter().map(wrap_diary).collect()))
}

async fn create_diary(
    State(state): State<AppState>,
    Json(req): Json<UpsertDiaryRequest>,
) -> Result<(StatusCode, Json<StoredRecord<serde_json::Value>>), (StatusCode, String)> {
    if req.title.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "diary title cannot be empty".into(),
        ));
    }
    let data = DiaryData {
        title: req.title.trim().to_string(),
        body_markdown: req.body_markdown,
        event_time: req.event_time.unwrap_or_else(Utc::now),
        event_kind: req.event_kind,
        mood: req
            .mood
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty()),
        tags: clean_tags(req.tags),
        metadata: req.metadata,
    };
    let created = create_record(&state, ModuleId::Diary, "diary_entry", &data).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn get_diary(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<DiaryResponse>, (StatusCode, String)> {
    let rec = get_active_record(&state, ModuleId::Diary, "diary_entry", id).await?;
    Ok(Json(wrap_diary(rec)))
}

async fn update_diary(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
    Json(req): Json<UpsertDiaryRequest>,
) -> Result<Json<StoredRecord<serde_json::Value>>, (StatusCode, String)> {
    if req.title.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "diary title cannot be empty".into(),
        ));
    }
    let existing: StoredRecord<DiaryData> =
        get_active_record(&state, ModuleId::Diary, "diary_entry", id).await?;
    let data = DiaryData {
        title: req.title.trim().to_string(),
        body_markdown: req.body_markdown,
        event_time: req.event_time.unwrap_or(existing.data.event_time),
        event_kind: req.event_kind,
        mood: req
            .mood
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty()),
        tags: clean_tags(req.tags),
        metadata: req.metadata,
    };
    update_record(
        &state,
        ModuleId::Diary,
        "diary_entry",
        id,
        req.expected_version,
        &data,
        &actor_from_caller(caller),
    )
    .await
    .map(Json)
}

async fn delete_diary(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
) -> Result<StatusCode, (StatusCode, String)> {
    soft_delete_record(
        &state,
        ModuleId::Diary,
        "diary_entry",
        id,
        &actor_from_caller(caller),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ============================================================================
// 3. Calendar Module (+ RFC 5545 .ics export)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalendarEventData {
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub start_at: DateTime<Utc>,
    pub end_at: DateTime<Utc>,
    #[serde(default)]
    pub all_day: bool,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub rrule: Option<String>,
    #[serde(default)]
    pub attendees: Vec<String>,
    #[serde(default)]
    pub reminder_minutes: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct UpsertCalendarEventRequest {
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub start_at: DateTime<Utc>,
    pub end_at: DateTime<Utc>,
    #[serde(default)]
    pub all_day: bool,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub rrule: Option<String>,
    #[serde(default)]
    pub attendees: Vec<String>,
    #[serde(default)]
    pub reminder_minutes: Option<u32>,
    pub expected_version: Option<u64>,
}

async fn list_calendar_events(
    State(state): State<AppState>,
) -> Result<Json<Vec<StoredRecord<CalendarEventData>>>, (StatusCode, String)> {
    let mut events: Vec<StoredRecord<CalendarEventData>> =
        list_active_records(&state, ModuleId::Calendar, "calendar_event").await?;
    events.sort_by_key(|a| a.data.start_at);
    Ok(Json(events))
}

async fn create_calendar_event(
    State(state): State<AppState>,
    Json(req): Json<UpsertCalendarEventRequest>,
) -> Result<(StatusCode, Json<StoredRecord<serde_json::Value>>), (StatusCode, String)> {
    let data = validate_calendar_event(req)?;
    let created = create_record(&state, ModuleId::Calendar, "calendar_event", &data).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn get_calendar_event(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<StoredRecord<CalendarEventData>>, (StatusCode, String)> {
    get_active_record(&state, ModuleId::Calendar, "calendar_event", id)
        .await
        .map(Json)
}

async fn update_calendar_event(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
    Json(req): Json<UpsertCalendarEventRequest>,
) -> Result<Json<StoredRecord<serde_json::Value>>, (StatusCode, String)> {
    let expected = req.expected_version;
    let data = validate_calendar_event(req)?;
    update_record(
        &state,
        ModuleId::Calendar,
        "calendar_event",
        id,
        expected,
        &data,
        &actor_from_caller(caller),
    )
    .await
    .map(Json)
}

async fn delete_calendar_event(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
) -> Result<StatusCode, (StatusCode, String)> {
    soft_delete_record(
        &state,
        ModuleId::Calendar,
        "calendar_event",
        id,
        &actor_from_caller(caller),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn export_calendar_ics(
    State(state): State<AppState>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let events: Vec<StoredRecord<CalendarEventData>> =
        list_active_records(&state, ModuleId::Calendar, "calendar_event").await?;
    let ics = render_icalendar(&events);
    Ok(([(CONTENT_TYPE, "text/calendar; charset=utf-8")], ics))
}

fn validate_calendar_event(
    req: UpsertCalendarEventRequest,
) -> Result<CalendarEventData, (StatusCode, String)> {
    if req.title.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "event title cannot be empty".into(),
        ));
    }
    if req.end_at < req.start_at {
        return Err((
            StatusCode::BAD_REQUEST,
            "event end_at must be greater than or equal to start_at".into(),
        ));
    }
    Ok(CalendarEventData {
        title: req.title.trim().to_string(),
        description: req.description,
        start_at: req.start_at,
        end_at: req.end_at,
        all_day: req.all_day,
        location: req
            .location
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty()),
        rrule: req
            .rrule
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty()),
        attendees: clean_tags(req.attendees),
        reminder_minutes: req.reminder_minutes,
    })
}

/// Renders encrypted calendar events into an RFC 5545 `.ics` feed.
#[must_use]
pub fn render_icalendar(events: &[StoredRecord<CalendarEventData>]) -> String {
    use std::fmt::Write;
    let mut out = String::from(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//MiLife//Personal Hub//EN\r\nCALSCALE:GREGORIAN\r\n",
    );
    for ev in events {
        let _ = write!(
            out,
            "BEGIN:VEVENT\r\nUID:{}@milife.local\r\nDTSTAMP:{}\r\nDTSTART:{}\r\nDTEND:{}\r\nSUMMARY:{}\r\n",
            ev.id,
            ev.updated_at.format("%Y%m%dT%H%M%SZ"),
            ev.data.start_at.format("%Y%m%dT%H%M%SZ"),
            ev.data.end_at.format("%Y%m%dT%H%M%SZ"),
            escape_ics(&ev.data.title),
        );
        if !ev.data.description.is_empty() {
            let _ = write!(out, "DESCRIPTION:{}\r\n", escape_ics(&ev.data.description));
        }
        if let Some(loc) = &ev.data.location {
            let _ = write!(out, "LOCATION:{}\r\n", escape_ics(loc));
        }
        if let Some(rrule) = &ev.data.rrule {
            let clean_rrule = rrule.replace(['\r', '\n'], "");
            let _ = write!(out, "RRULE:{clean_rrule}\r\n");
        }
        out.push_str("END:VEVENT\r\n");
    }
    out.push_str("END:VCALENDAR\r\n");
    out
}

fn escape_ics(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace(';', "\\;")
        .replace(',', "\\,")
        .replace("\r\n", "\\n")
        .replace('\n', "\\n")
        .replace('\r', "")
}

// ============================================================================
// 4. Tasks & Habits (Tracker + Habit Remover)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Todo,
    InProgress,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskPriority {
    Low,
    Medium,
    High,
    Urgent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskData {
    pub title: String,
    #[serde(default)]
    pub notes: String,
    pub status: TaskStatus,
    pub priority: TaskPriority,
    #[serde(default)]
    pub due_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub recurrence: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub calendar_event_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct UpsertTaskRequest {
    pub title: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default = "default_task_status")]
    pub status: TaskStatus,
    #[serde(default = "default_task_priority")]
    pub priority: TaskPriority,
    #[serde(default)]
    pub due_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub recurrence: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub calendar_event_id: Option<Uuid>,
    pub expected_version: Option<u64>,
}

const fn default_task_status() -> TaskStatus {
    TaskStatus::Todo
}

const fn default_task_priority() -> TaskPriority {
    TaskPriority::Medium
}

async fn list_tasks(
    State(state): State<AppState>,
) -> Result<Json<Vec<StoredRecord<TaskData>>>, (StatusCode, String)> {
    let tasks = list_active_records(&state, ModuleId::TasksHabits, "task").await?;
    Ok(Json(tasks))
}

async fn create_task(
    State(state): State<AppState>,
    Json(req): Json<UpsertTaskRequest>,
) -> Result<(StatusCode, Json<StoredRecord<serde_json::Value>>), (StatusCode, String)> {
    if req.title.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "task title cannot be empty".into()));
    }
    let data = TaskData {
        title: req.title.trim().to_string(),
        notes: req.notes,
        status: req.status,
        priority: req.priority,
        due_at: req.due_at,
        recurrence: req
            .recurrence
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty()),
        tags: clean_tags(req.tags),
        calendar_event_id: req.calendar_event_id,
    };
    let created = create_record(&state, ModuleId::TasksHabits, "task", &data).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn get_task(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<StoredRecord<TaskData>>, (StatusCode, String)> {
    get_active_record(&state, ModuleId::TasksHabits, "task", id)
        .await
        .map(Json)
}

async fn update_task(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
    Json(req): Json<UpsertTaskRequest>,
) -> Result<Json<StoredRecord<serde_json::Value>>, (StatusCode, String)> {
    if req.title.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "task title cannot be empty".into()));
    }
    let data = TaskData {
        title: req.title.trim().to_string(),
        notes: req.notes,
        status: req.status,
        priority: req.priority,
        due_at: req.due_at,
        recurrence: req
            .recurrence
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty()),
        tags: clean_tags(req.tags),
        calendar_event_id: req.calendar_event_id,
    };
    update_record(
        &state,
        ModuleId::TasksHabits,
        "task",
        id,
        req.expected_version,
        &data,
        &actor_from_caller(caller),
    )
    .await
    .map(Json)
}

async fn delete_task(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
) -> Result<StatusCode, (StatusCode, String)> {
    soft_delete_record(
        &state,
        ModuleId::TasksHabits,
        "task",
        id,
        &actor_from_caller(caller),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Distinguishes habits being built vs. unwanted habits being removed/quit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HabitMode {
    Build,
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HabitLogKind {
    Completed,
    CravingResisted,
    Slip,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HabitLogEntry {
    pub logged_at: DateTime<Utc>,
    pub kind: HabitLogKind,
    #[serde(default)]
    pub trigger: Option<String>,
    #[serde(default)]
    pub reflection: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HabitData {
    pub name: String,
    pub mode: HabitMode,
    pub target_per_week: u8,
    pub started_at: DateTime<Utc>,
    #[serde(default)]
    pub motivation: String,
    #[serde(default)]
    pub logs: Vec<HabitLogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HabitProgress {
    pub current_streak_days: u64,
    pub total_completions: usize,
    pub cravings_resisted: usize,
    pub slips_logged: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HabitResponse {
    #[serde(flatten)]
    pub record: StoredRecord<HabitData>,
    pub progress: HabitProgress,
}

#[derive(Debug, Deserialize)]
pub struct CreateHabitRequest {
    pub name: String,
    pub mode: HabitMode,
    #[serde(default = "default_target_per_week")]
    pub target_per_week: u8,
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub motivation: String,
}

const fn default_target_per_week() -> u8 {
    7
}

#[derive(Debug, Deserialize)]
pub struct LogHabitRequest {
    pub kind: HabitLogKind,
    pub logged_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub trigger: Option<String>,
    #[serde(default)]
    pub reflection: Option<String>,
}

/// Computes build streak or habit-removal clean streak metrics at reference timestamp `now`.
#[must_use]
pub fn compute_habit_progress(habit: &HabitData, now: DateTime<Utc>) -> HabitProgress {
    let total_completions = habit
        .logs
        .iter()
        .filter(|l| l.kind == HabitLogKind::Completed)
        .count();
    let cravings_resisted = habit
        .logs
        .iter()
        .filter(|l| l.kind == HabitLogKind::CravingResisted)
        .count();
    let slips_logged = habit
        .logs
        .iter()
        .filter(|l| l.kind == HabitLogKind::Slip)
        .count();

    let current_streak_days = match habit.mode {
        HabitMode::Remove => {
            let last_reset = habit
                .logs
                .iter()
                .filter(|l| l.kind == HabitLogKind::Slip)
                .map(|l| l.logged_at)
                .max()
                .unwrap_or(habit.started_at);
            u64::try_from((now - last_reset).num_days().max(0)).unwrap_or(0)
        }
        HabitMode::Build => {
            let completed_days: BTreeSet<chrono::NaiveDate> = habit
                .logs
                .iter()
                .filter(|l| l.kind == HabitLogKind::Completed)
                .map(|l| l.logged_at.date_naive())
                .collect();
            let mut cursor = now.date_naive();
            if !completed_days.contains(&cursor)
                && let Some(prev) = cursor.pred_opt()
            {
                cursor = prev;
            }
            let mut streak = 0u64;
            while completed_days.contains(&cursor) {
                streak += 1;
                let Some(prev) = cursor.pred_opt() else {
                    break;
                };
                cursor = prev;
            }
            streak
        }
    };

    HabitProgress {
        current_streak_days,
        total_completions,
        cravings_resisted,
        slips_logged,
    }
}

async fn list_habits(
    State(state): State<AppState>,
) -> Result<Json<Vec<HabitResponse>>, (StatusCode, String)> {
    let now = Utc::now();
    let habits: Vec<StoredRecord<HabitData>> =
        list_active_records(&state, ModuleId::TasksHabits, "habit").await?;
    Ok(Json(
        habits
            .into_iter()
            .map(|record| {
                let progress = compute_habit_progress(&record.data, now);
                HabitResponse { record, progress }
            })
            .collect(),
    ))
}

async fn create_habit(
    State(state): State<AppState>,
    Json(req): Json<CreateHabitRequest>,
) -> Result<(StatusCode, Json<HabitResponse>), (StatusCode, String)> {
    if req.name.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "habit name cannot be empty".into()));
    }
    let data = HabitData {
        name: req.name.trim().to_string(),
        mode: req.mode,
        target_per_week: req.target_per_week.clamp(1, 7),
        started_at: req.started_at.unwrap_or_else(Utc::now),
        motivation: req.motivation,
        logs: Vec::new(),
    };
    let created_val = create_record(&state, ModuleId::TasksHabits, "habit", &data).await?;
    let progress = compute_habit_progress(&data, Utc::now());
    Ok((
        StatusCode::CREATED,
        Json(HabitResponse {
            record: StoredRecord {
                id: created_val.id,
                module: created_val.module,
                entity_type: created_val.entity_type,
                version: created_val.version,
                updated_at: created_val.updated_at,
                deleted_at: None,
                data,
            },
            progress,
        }),
    ))
}

async fn get_habit(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<HabitResponse>, (StatusCode, String)> {
    let record: StoredRecord<HabitData> =
        get_active_record(&state, ModuleId::TasksHabits, "habit", id).await?;
    let progress = compute_habit_progress(&record.data, Utc::now());
    Ok(Json(HabitResponse { record, progress }))
}

async fn log_habit_entry(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
    Json(req): Json<LogHabitRequest>,
) -> Result<Json<HabitResponse>, (StatusCode, String)> {
    let mut existing: StoredRecord<HabitData> =
        get_active_record(&state, ModuleId::TasksHabits, "habit", id).await?;
    existing.data.logs.push(HabitLogEntry {
        logged_at: req.logged_at.unwrap_or_else(Utc::now),
        kind: req.kind,
        trigger: req
            .trigger
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty()),
        reflection: req
            .reflection
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty()),
    });

    let updated = update_record(
        &state,
        ModuleId::TasksHabits,
        "habit",
        id,
        Some(existing.version),
        &existing.data,
        &actor_from_caller(caller),
    )
    .await?;

    let progress = compute_habit_progress(&existing.data, Utc::now());
    Ok(Json(HabitResponse {
        record: StoredRecord {
            id: updated.id,
            module: updated.module,
            entity_type: updated.entity_type,
            version: updated.version,
            updated_at: updated.updated_at,
            deleted_at: None,
            data: existing.data,
        },
        progress,
    }))
}

async fn delete_habit(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
) -> Result<StatusCode, (StatusCode, String)> {
    soft_delete_record(
        &state,
        ModuleId::TasksHabits,
        "habit",
        id,
        &actor_from_caller(caller),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn clean_tags(tags: Vec<String>) -> Vec<String> {
    let set: BTreeSet<String> = tags
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    set.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_unique_wiki_backlinks() {
        let md = "See [[Project Alpha]] and [[Daily Log]] plus [[Project Alpha]] again.";
        assert_eq!(
            extract_backlinks(md),
            vec!["Daily Log".to_string(), "Project Alpha".to_string()]
        );
    }

    #[test]
    fn computes_habit_remover_clean_streak_and_resists() {
        let now = Utc::now();
        let habit = HabitData {
            name: "Late-night doomscrolling".into(),
            mode: HabitMode::Remove,
            target_per_week: 7,
            started_at: now - Duration::days(20),
            motivation: "Better sleep".into(),
            logs: vec![
                HabitLogEntry {
                    logged_at: now - Duration::days(10),
                    kind: HabitLogKind::Slip,
                    trigger: Some("stress".into()),
                    reflection: Some("Put phone in hallway".into()),
                },
                HabitLogEntry {
                    logged_at: now - Duration::days(3),
                    kind: HabitLogKind::CravingResisted,
                    trigger: Some("boredom".into()),
                    reflection: Some("Read book instead".into()),
                },
            ],
        };

        let progress = compute_habit_progress(&habit, now);
        assert_eq!(progress.current_streak_days, 10);
        assert_eq!(progress.cravings_resisted, 1);
        assert_eq!(progress.slips_logged, 1);
    }

    #[test]
    fn escapes_icalendar_fields_cleanly() {
        let now = Utc::now();
        let rec = StoredRecord {
            id: Uuid::nil(),
            module: ModuleId::Calendar,
            entity_type: "calendar_event".into(),
            version: 1,
            updated_at: now,
            deleted_at: None,
            data: CalendarEventData {
                title: "Standup; Sync, Team".into(),
                description: "Line 1\nLine 2".into(),
                start_at: now,
                end_at: now + Duration::hours(1),
                all_day: false,
                location: Some("Room A, Floor 2".into()),
                rrule: Some("FREQ=WEEKLY;BYDAY=MO".into()),
                attendees: vec![],
                reminder_minutes: Some(15),
            },
        };
        let ics = render_icalendar(&[rec]);
        assert!(ics.contains("SUMMARY:Standup\\; Sync\\, Team\r\n"));
        assert!(ics.contains("DESCRIPTION:Line 1\\nLine 2\r\n"));
        assert!(ics.contains("RRULE:FREQ=WEEKLY;BYDAY=MO\r\n"));
    }
}
