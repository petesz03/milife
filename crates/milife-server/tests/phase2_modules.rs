//! Phase 2 end-to-end integration tests for Notes, Diary, Calendar, Tasks/Habits,
//! Web Clipper SSRF/XSS, immutable version history + 1-click rollback, and soft-delete Trash.

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use milife_server::{AppState, build_router};
use serde_json::{Value, json};
use tower::ServiceExt;

async fn send_json(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    let payload = match body {
        Some(v) => {
            builder = builder.header("content-type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(payload).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, val)
}

#[tokio::test]
async fn notes_versioning_rollback_trash_restore_and_feature_flag_isolation() {
    let state = AppState::initialize("sqlite::memory:").await.unwrap();
    let app = build_router(state);

    // 1. Create note v1 with [[backlinks]]
    let (status, created) = send_json(
        &app,
        "POST",
        "/api/v1/notes",
        Some(json!({
            "title": "Architecture Idea",
            "body_markdown": "Connects to [[Security Model]] and [[Sync Protocol]].",
            "folder": "Work",
            "tags": ["rust", "design"],
            "pinned": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let note_id = created["id"].as_str().unwrap().to_string();
    assert_eq!(created["version"], 1);
    assert_eq!(
        created["data"]["backlinks"],
        json!(["Security Model", "Sync Protocol"])
    );

    // 2. Update note -> v2 (creates immutable v1 snapshot)
    let (status, updated) = send_json(
        &app,
        "PATCH",
        &format!("/api/v1/notes/{note_id}"),
        Some(json!({
            "title": "Architecture Idea (Revised)",
            "body_markdown": "Updated body",
            "expected_version": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["version"], 2);

    // 3. Version history shows v1 snapshot
    let (status, versions) = send_json(
        &app,
        "GET",
        &format!("/api/v1/records/{note_id}/versions"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(versions.as_array().unwrap().len(), 1);
    assert_eq!(versions[0]["version_number"], 1);
    assert_eq!(versions[0]["payload_preview"]["title"], "Architecture Idea");

    // 4. Rollback to v1 -> produces v3 with v1 contents
    let (status, rolled) = send_json(
        &app,
        "POST",
        &format!("/api/v1/records/{note_id}/rollback"),
        Some(json!({ "target_version": 1 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rolled["version"], 3);
    assert_eq!(rolled["data"]["title"], "Architecture Idea");

    // 5. Soft-delete note -> disappears from active list, appears in Trash
    let (status, _) = send_json(&app, "DELETE", &format!("/api/v1/notes/{note_id}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, active_notes) = send_json(&app, "GET", "/api/v1/notes", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(active_notes.as_array().unwrap().len(), 0);

    let (status, trash) = send_json(&app, "GET", "/api/v1/trash", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(trash.as_array().unwrap().len(), 1);
    assert_eq!(trash[0]["id"], note_id);

    // 6. 1-click Restore from Trash -> active again as v5
    let (status, restored) = send_json(
        &app,
        "POST",
        &format!("/api/v1/records/{note_id}/restore"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(restored["data"]["title"], "Architecture Idea");

    let (status, active_notes) = send_json(&app, "GET", "/api/v1/notes", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(active_notes.as_array().unwrap().len(), 1);

    // 7. Disable Notes module -> 403 on API, re-enable -> artifacts still preserved!
    let (status, _) = send_json(
        &app,
        "PATCH",
        "/api/v1/settings/features",
        Some(json!({ "updates": { "notes": false } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = send_json(&app, "GET", "/api/v1/notes", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = send_json(
        &app,
        "PATCH",
        "/api/v1/settings/features",
        Some(json!({ "updates": { "notes": true } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, preserved) = send_json(&app, "GET", "/api/v1/notes", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preserved.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn diary_calendar_ics_tasks_and_habit_remover_workflows() {
    let state = AppState::initialize("sqlite::memory:").await.unwrap();
    let app = build_router(state);

    // 1. Diary historical entry (>24h ago) flagged is_historical = true
    let (status, _) = send_json(
        &app,
        "POST",
        "/api/v1/diary",
        Some(json!({
            "title": "Old Milestone",
            "body_markdown": "Launched server",
            "event_time": "2025-01-01T12:00:00Z",
            "event_kind": "milestone",
            "mood": "proud"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, diary_list) = send_json(&app, "GET", "/api/v1/diary", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(diary_list[0]["is_historical"], true);

    // 2. Calendar event creation + .ics export
    let (status, _) = send_json(
        &app,
        "POST",
        "/api/v1/calendar/events",
        Some(json!({
            "title": "Backup Drill",
            "description": "Verify restic restore",
            "start_at": "2027-01-10T18:00:00Z",
            "end_at": "2027-01-10T19:00:00Z",
            "rrule": "FREQ=MONTHLY;COUNT=12"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, ics_val) = send_json(&app, "GET", "/api/v1/calendar/export.ics", None).await;
    assert_eq!(status, StatusCode::OK);
    let ics = ics_val.as_str().unwrap();
    assert!(ics.contains("BEGIN:VCALENDAR"));
    assert!(ics.contains("SUMMARY:Backup Drill"));
    assert!(ics.contains("RRULE:FREQ=MONTHLY;COUNT=12"));

    // 3. Task creation + completion update
    let (status, task) = send_json(
        &app,
        "POST",
        "/api/v1/tasks",
        Some(json!({
            "title": "Setup Tailscale ACLs",
            "priority": "high",
            "tags": ["security"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let task_id = task["id"].as_str().unwrap();

    let (status, done_task) = send_json(
        &app,
        "PATCH",
        &format!("/api/v1/tasks/{task_id}"),
        Some(json!({
            "title": "Setup Tailscale ACLs",
            "status": "done",
            "priority": "high"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(done_task["data"]["status"], "done");

    // 4. Habit Remover creation + craving resistance log
    let (status, habit) = send_json(
        &app,
        "POST",
        "/api/v1/habits",
        Some(json!({
            "name": "Late-night snacking",
            "mode": "remove",
            "motivation": "Better energy"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let habit_id = habit["id"].as_str().unwrap();

    let (status, logged) = send_json(
        &app,
        "POST",
        &format!("/api/v1/habits/{habit_id}/logs"),
        Some(json!({
            "kind": "craving_resisted",
            "trigger": "working late",
            "reflection": "Drank herbal tea instead"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(logged["progress"]["cravings_resisted"], 1);
    assert_eq!(logged["progress"]["slips_logged"], 0);
}

#[tokio::test]
async fn web_clipper_blocks_ssrf_and_sanitizes_xss_marking_untrusted() {
    let state = AppState::initialize("sqlite::memory:").await.unwrap();
    let app = build_router(state);

    // 1. SSRF to Tailscale CGNAT & localhost rejected
    let (status, _) = send_json(
        &app,
        "POST",
        "/api/v1/clips",
        Some(json!({ "url": "http://100.64.0.10:8443/api/v1/health" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = send_json(
        &app,
        "POST",
        "/api/v1/clips",
        Some(json!({ "url": "http://127.0.0.1:8443/api/v1/settings/features" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 2. Direct HTML clip sanitizes XSS & sets untrusted_external = true
    let (status, clip) = send_json(
        &app,
        "POST",
        "/api/v1/clips",
        Some(json!({
            "url": "https://example.com/post",
            "raw_html": "<html><head><title>Rust Security</title><script>evil()</script></head><body><h1>Safe Article</h1><p onclick='bad()'>Read <a href='https://rust-lang.org'>Rust</a> or <a href='javascript:pwn()'>bad</a>.</p></body></html>",
            "tags": ["reading"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(clip["data"]["title"], "Rust Security");
    assert_eq!(clip["data"]["untrusted_external"], true);
    let md = clip["data"]["sanitized_markdown"].as_str().unwrap();
    assert!(md.contains("# Safe Article"));
    assert!(md.contains("[Rust](https://rust-lang.org/)"));
    assert!(!md.contains("evil()"));
    assert!(!md.contains("javascript:"));
}
