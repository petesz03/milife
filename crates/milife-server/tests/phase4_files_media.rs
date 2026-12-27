//! Phase 4 end-to-end integration tests:
//! - Multi-chunk (>1.5 MiB) PQ-encrypted upload, full download, and HTTP `Range` (`206 Partial Content`)
//! - Content-addressed deduplication & mobile `GET /api/v1/media/exists/{hash}` probe
//! - Encrypted chunk integrity / tamper detection
//! - Multi-tier preview cache & LRU quota eviction
//! - Feature-flag isolation preserving blobs

use axum::{
    body::Body,
    http::{Request, StatusCode, header::RANGE},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use http_body_util::BodyExt;
use milife_server::{AppState, AuthConfig, ServerInitOptions, build_router};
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
async fn chunked_upload_range_streaming_dedup_and_tamper_detection() {
    let temp_root = std::env::temp_dir().join(format!("milife-p4-{}", uuid::Uuid::now_v7()));
    let state = AppState::initialize_with_options(ServerInitOptions {
        database_url: "sqlite::memory:".into(),
        auth_config: AuthConfig {
            allow_insecure_dev_auth: true,
            allowed_tailscale_user: None,
            ..AuthConfig::default()
        },
        vault_keyfile_path: None,
        vault_passphrase: None,
        blob_root: Some(temp_root.clone()),
        preview_cache_quota_bytes: Some(1024 * 1024),
    })
    .await
    .unwrap();
    let app = build_router(state);

    // 1.5 MiB payload spans 2 chunks (1 MiB + 0.5 MiB)
    let payload: Vec<u8> = (0..1_500_000usize)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let b64 = B64.encode(&payload);

    let (s, up1) = send_json(
        &app,
        "POST",
        "/api/v1/files",
        Some(json!({
            "filename": "archive.bin",
            "folder": "/backups",
            "mime_type": "application/octet-stream",
            "content_b64": b64,
            "tags": ["large"]
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(up1["deduplicated"], false);
    let file_id = up1["record"]["id"].as_str().unwrap().to_string();
    let hash = up1["blake3_hash"].as_str().unwrap().to_string();

    // 2. Identical upload deduplicates cleanly
    let (s, up2) = send_json(
        &app,
        "POST",
        "/api/v1/media",
        Some(json!({
            "filename": "clip.mp4",
            "media_kind": "video",
            "mime_type": "video/mp4",
            "content_b64": b64
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(up2["deduplicated"], true);
    assert_eq!(up2["blake3_hash"], hash);

    // 3. Mobile exists probe returns true
    let (s, exists) = send_json(&app, "GET", &format!("/api/v1/media/exists/{hash}"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(exists["exists"], true);

    // 4. HTTP Range request spanning the 1 MiB chunk boundary returns 206 Partial Content with exact bytes
    let range_start = 1_048_500usize;
    let range_end = 1_048_700usize;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/files/{file_id}/content"))
                .header(RANGE, format!("bytes={range_start}-{range_end}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    let partial = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(partial.as_ref(), &payload[range_start..=range_end]);

    // 5. Tampering with 1 byte on disk fails AEAD chunk verification
    let blob_path = temp_root
        .join("blobs")
        .join(&hash[0..2])
        .join(&hash[2..4])
        .join(format!("{hash}.mblob"));
    let mut disk_bytes = std::fs::read(&blob_path).unwrap();
    disk_bytes[40] ^= 0xff;
    std::fs::write(&blob_path, disk_bytes).unwrap();

    let tampered = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/files/{file_id}/content"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tampered.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
async fn preview_cache_enforces_lru_quota_and_respects_feature_flags() {
    let temp_root = std::env::temp_dir().join(format!("milife-p4-lru-{}", uuid::Uuid::now_v7()));
    // Tight 500-byte quota so generating 2 previews forces LRU eviction of the oldest one!
    let state = AppState::initialize_with_options(ServerInitOptions {
        database_url: "sqlite::memory:".into(),
        auth_config: AuthConfig {
            allow_insecure_dev_auth: true,
            allowed_tailscale_user: None,
            ..AuthConfig::default()
        },
        vault_keyfile_path: None,
        vault_passphrase: None,
        blob_root: Some(temp_root.clone()),
        preview_cache_quota_bytes: Some(500),
    })
    .await
    .unwrap();
    let app = build_router(state);

    let mut ids = Vec::new();
    for i in 0..2 {
        let (s, up) = send_json(
            &app,
            "POST",
            "/api/v1/media",
            Some(json!({
                "filename": format!("photo_{i}.jpg"),
                "media_kind": "photo",
                "mime_type": "image/jpeg",
                "content_b64": B64.encode(format!("photo-payload-{i}").as_bytes())
            })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        ids.push(up["record"]["id"].as_str().unwrap().to_string());
    }

    for id in &ids {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/media/{id}/preview/thumb_256"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let (s, telemetry) = send_json(&app, "GET", "/api/v1/storage/stats", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(telemetry["preview_cache_bytes"].as_u64().unwrap() <= 500);

    // Disable Media -> 403 Forbidden while blobs stay intact
    let _ = send_json(
        &app,
        "PATCH",
        "/api/v1/settings/features",
        Some(json!({ "updates": { "media": false } })),
    )
    .await;
    let (s, _) = send_json(&app, "GET", "/api/v1/media", None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let _ = std::fs::remove_dir_all(&temp_root);
}
