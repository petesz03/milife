use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use milife_server::{AuthConfig, ServerInitOptions, build_router};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

async fn json_req(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let builder = Request::builder().method(method).uri(uri);
    let req = if let Some(b) = body {
        builder
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .expect("build request")
    } else {
        builder.body(Body::empty()).expect("build request")
    };
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let val = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).to_string()));
    (status, val)
}

#[tokio::test]
async fn backups_default_off_and_reject_flag_shell_and_traversal_injection() {
    let state = milife_server::AppState::initialize("sqlite::memory:")
        .await
        .expect("init");
    let app = build_router(state);

    // Defaults OFF -> 403.
    let (status, _) = json_req(&app, "GET", "/api/v1/backups/status", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Enable Backups module.
    let (status, _) = json_req(
        &app,
        "PATCH",
        "/api/v1/settings/features",
        Some(json!({ "updates": { "backups": true } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Reject CLI flag injection, shell metacharacters, and path traversal.
    for bad_target in [
        "-oProxyCommand=id",
        "/tmp/backups; rm -rf /",
        "/tmp/backups/../../etc/passwd",
    ] {
        let (status, _) = json_req(
            &app,
            "PUT",
            "/api/v1/backups/config",
            Some(json!({
                "target_kind": "local_encrypted_snapshot",
                "repository_target": bad_target
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "must reject {bad_target}");
    }

    // Security status tracks host binaries (restic, rclone, ffmpeg, tailscale, ollama).
    let (status, sec_status) = json_req(&app, "GET", "/api/v1/security/status", None).await;
    assert_eq!(status, StatusCode::OK);
    let host_bins = sec_status["host_binaries"]
        .as_array()
        .expect("host_binaries array");
    assert!(host_bins.iter().any(|b| b["name"] == "restic"));
    assert!(host_bins.iter().any(|b| b["name"] == "rclone"));
}

async fn seed_sample_data(app: &axum::Router, secret_note: &str) {
    assert_eq!(
        json_req(
            app,
            "PATCH",
            "/api/v1/settings/features",
            Some(json!({ "updates": { "backups": true } })),
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        json_req(
            app,
            "POST",
            "/api/v1/notes",
            Some(json!({ "title": "DR Note", "body_markdown": secret_note })),
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        json_req(
            app,
            "POST",
            "/api/v1/files",
            Some(json!({
                "filename": "recovery-test.txt",
                "folder": "/docs",
                "mime_type": "text/plain",
                "content_b64": STANDARD.encode(b"BINARY-SECRET-PAYLOAD-99999")
            })),
        )
        .await
        .0,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn backups_seal_sqlite_and_blobs_verify_blake3_and_pass_restore_drill() {
    let run_id = Uuid::now_v7();
    let db_dir = std::env::temp_dir().join(format!("milife-phase6-db-{run_id}"));
    std::fs::create_dir_all(&db_dir).expect("create db dir");
    let db_path = db_dir.join("milife.db");
    let blob_root = std::env::temp_dir().join(format!("milife-phase6-blobs-{run_id}"));
    let backup_root = std::env::temp_dir().join(format!("milife-phase6-backups-{run_id}"));

    let state = milife_server::AppState::initialize_with_options(ServerInitOptions {
        database_url: format!("sqlite://{}?mode=rwc", db_path.to_string_lossy()),
        auth_config: AuthConfig {
            allow_insecure_dev_auth: true,
            allowed_tailscale_user: None,
            ..AuthConfig::default()
        },
        vault_keyfile_path: None,
        vault_passphrase: None,
        blob_root: Some(blob_root.clone()),
        preview_cache_quota_bytes: Some(1024 * 1024),
    })
    .await
    .expect("init app state");
    let app = build_router(state.clone());

    let secret_note = "SUPER-SECRET-BACKUP-SENTINEL-42";
    seed_sample_data(&app, secret_note).await;

    let repo_password = "ultra-secret-restic-passphrase-xyz";
    let (status, cfg) = json_req(
        &app,
        "PUT",
        "/api/v1/backups/config",
        Some(json!({
            "target_kind": "local_encrypted_snapshot",
            "repository_target": backup_root.to_string_lossy(),
            "repository_password": repo_password
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cfg["has_repository_password"], json!(true));
    assert!(!cfg.to_string().contains(repo_password));

    let raw_creds: String = sqlx::query_scalar(
        "SELECT sealed_credentials_json FROM backup_configs WHERE id = 'default'",
    )
    .fetch_one(&state.db)
    .await
    .expect("query sealed creds");
    assert!(!raw_creds.contains(repo_password));

    let (status, run_resp) = json_req(&app, "POST", "/api/v1/backups/run", None).await;
    assert_eq!(status, StatusCode::OK, "backup failed: {run_resp}");
    assert!(run_resp["run"]["blob_count"].as_i64().unwrap_or(0) >= 1);

    let snapshot_dir =
        std::path::PathBuf::from(run_resp["run"]["snapshot_path"].as_str().expect("path"));
    let sqlite_pqenc =
        std::fs::read_to_string(snapshot_dir.join("sqlite.pqenc")).expect("read sqlite.pqenc");
    assert!(!sqlite_pqenc.contains(secret_note));
    assert!(!sqlite_pqenc.contains(repo_password));

    let (status, verify_resp) = json_req(&app, "POST", "/api/v1/backups/verify", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(verify_resp["integrity_check"], json!("manifest_blake3_ok"));

    let (status, drill_resp) = json_req(&app, "POST", "/api/v1/backups/restore-drill", None).await;
    assert_eq!(status, StatusCode::OK, "restore drill failed: {drill_resp}");
    assert_eq!(drill_resp["integrity_check"], json!("ok"));
    assert!(drill_resp["run"]["records_verified"].as_i64().unwrap_or(0) >= 2);

    // Disabling preserves run history while returning 403.
    let _ = json_req(
        &app,
        "PATCH",
        "/api/v1/settings/features",
        Some(json!({ "updates": { "backups": false } })),
    )
    .await;
    assert_eq!(
        json_req(&app, "GET", "/api/v1/backups/status", None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let _ = json_req(
        &app,
        "PATCH",
        "/api/v1/settings/features",
        Some(json!({ "updates": { "backups": true } })),
    )
    .await;
    let (_, after) = json_req(&app, "GET", "/api/v1/backups/status", None).await;
    assert_eq!(after["recent_runs"].as_array().map(Vec::len), Some(3));

    let _ = std::fs::remove_dir_all(&db_dir);
    let _ = std::fs::remove_dir_all(&blob_root);
    let _ = std::fs::remove_dir_all(&backup_root);
}
