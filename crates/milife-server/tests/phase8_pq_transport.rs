use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use http_body_util::BodyExt;
use milife_client_core::PqTransportSession;
use milife_crypto::transport::{
    EncryptedPqtFrame, PqtStreamChunk, ServerHandshakeAck, ServerHello,
};
use milife_server::{AuthConfig, ServerInitOptions, build_router};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

async fn raw_req(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let builder = Request::builder().method(method).uri(uri);
    let req = if let Some(b) = body {
        builder
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .expect("build req")
    } else {
        builder.body(Body::empty()).expect("build req")
    };
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    (status, bytes.to_vec())
}

async fn establish_pqt_session(
    app: &axum::Router,
    expected_fp: Option<&str>,
) -> PqTransportSession {
    let (status, hello_bytes) = raw_req(app, "GET", "/api/v1/pqt/hello", None).await;
    assert_eq!(status, StatusCode::OK);
    let hello: ServerHello = serde_json::from_slice(&hello_bytes).expect("parse hello");

    let (init, mut session) = PqTransportSession::initiate(&hello, expected_fp).expect("initiate");
    let (status, ack_bytes) = raw_req(
        app,
        "POST",
        "/api/v1/pqt/handshake",
        Some(serde_json::to_value(&init).expect("to_value")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ack: ServerHandshakeAck = serde_json::from_slice(&ack_bytes).expect("parse ack");
    session.complete(&ack).expect("complete ack");
    session
}

async fn pqt_call_json(
    app: &axum::Router,
    session: &mut PqTransportSession,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (u16, Value, EncryptedPqtFrame) {
    let (headers, raw_body) = match body {
        Some(v) => (
            vec![("content-type".into(), "application/json".into())],
            v.to_string().into_bytes(),
        ),
        None => (vec![], Vec::new()),
    };
    let frame = session
        .seal_http_request(method, uri, headers, &raw_body)
        .expect("seal");
    let (status, resp_bytes) = raw_req(
        app,
        "POST",
        "/api/v1/pqt/call",
        Some(serde_json::to_value(&frame).expect("val")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let resp_frame: EncryptedPqtFrame = serde_json::from_slice(&resp_bytes).expect("frame");
    let (inner_resp, plain) = session.open_http_response(&resp_frame).expect("open");
    let parsed = serde_json::from_slice(&plain).unwrap_or(Value::Null);
    (inner_resp.status, parsed, frame)
}

#[tokio::test]
async fn pq_transport_enforces_426_tunnels_encrypted_api_and_blocks_replays() {
    let state = milife_server::AppState::initialize_with_options(ServerInitOptions {
        database_url: "sqlite::memory:".into(),
        auth_config: AuthConfig {
            allow_insecure_dev_auth: true,
            require_pq_transport: true,
            allow_direct_mcp: false,
            ..AuthConfig::default()
        },
        vault_keyfile_path: None,
        vault_passphrase: None,
        blob_root: None,
        preview_cache_quota_bytes: None,
    })
    .await
    .expect("init");
    let expected_fp = state.pqt.identity_fingerprint_blake3();
    let app = build_router(state);

    // Direct calls rejected with 426; health stays reachable.
    assert_eq!(
        raw_req(&app, "GET", "/api/v1/notes", None).await.0,
        StatusCode::UPGRADE_REQUIRED
    );
    assert_eq!(
        raw_req(
            &app,
            "POST",
            "/api/v1/mcp",
            Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        )
        .await
        .0,
        StatusCode::UPGRADE_REQUIRED
    );
    assert_eq!(
        raw_req(&app, "GET", "/api/v1/health", None).await.0,
        StatusCode::OK
    );

    let mut session = establish_pqt_session(&app, Some(&expected_fp)).await;

    // Create note over PQ tunnel and verify zero plaintext on the wire.
    let secret = "QUANTUM-SECRET-QUERY-PAYLOAD-777";
    let (code, created, sent_frame) = pqt_call_json(
        &app,
        &mut session,
        "POST",
        "/api/v1/notes",
        Some(json!({ "title": "PQ Secret Note", "body_markdown": secret })),
    )
    .await;
    assert_eq!(code, 201);
    assert!(created.to_string().contains(secret));
    let wire_json = serde_json::to_string(&sent_frame).expect("wire");
    assert!(!wire_json.contains(secret));
    assert!(!wire_json.contains("/api/v1/notes"));

    // Replay of identical encrypted frame must be rejected (401 ReplayDetected).
    let (replay_status, _) = raw_req(
        &app,
        "POST",
        "/api/v1/pqt/call",
        Some(serde_json::to_value(&sent_frame).expect("val")),
    )
    .await;
    assert_eq!(replay_status, StatusCode::UNAUTHORIZED);

    // Search query parameter stays encrypted inside the PQ inner envelope.
    let (code, search_val, _) = pqt_call_json(
        &app,
        &mut session,
        "GET",
        "/api/v1/search?q=QUANTUM-SECRET-QUERY-PAYLOAD-777",
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(search_val["hits"].as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn pq_transport_streams_large_files_in_authenticated_chunks() {
    let run_id = Uuid::now_v7();
    let blob_root = std::env::temp_dir().join(format!("milife-phase8-blobs-{run_id}"));
    let state = milife_server::AppState::initialize_with_options(ServerInitOptions {
        database_url: "sqlite::memory:".into(),
        auth_config: AuthConfig {
            allow_insecure_dev_auth: true,
            require_pq_transport: true,
            ..AuthConfig::default()
        },
        vault_keyfile_path: None,
        vault_passphrase: None,
        blob_root: Some(blob_root.clone()),
        preview_cache_quota_bytes: Some(4 * 1024 * 1024),
    })
    .await
    .expect("init");
    let expected_fp = state.pqt.identity_fingerprint_blake3();
    let app = build_router(state);

    let mut session = establish_pqt_session(&app, Some(&expected_fp)).await;

    let large_payload: Vec<u8> = (0..150_000usize)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let (code, uploaded, _) = pqt_call_json(
        &app,
        &mut session,
        "POST",
        "/api/v1/files",
        Some(json!({
            "filename": "large-stream.bin",
            "folder": "/bin",
            "mime_type": "application/octet-stream",
            "content_b64": B64.encode(&large_payload)
        })),
    )
    .await;
    assert_eq!(code, 201);
    let file_id = uploaded["record"]["id"].as_str().expect("file id");

    let stream_req = session
        .seal_http_request(
            "GET",
            &format!("/api/v1/files/{file_id}/content"),
            vec![],
            b"",
        )
        .expect("seal stream req");
    let (status, ndjson_bytes) = raw_req(
        &app,
        "POST",
        "/api/v1/pqt/stream",
        Some(serde_json::to_value(&stream_req).expect("val")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let ndjson = String::from_utf8(ndjson_bytes).expect("utf8");
    let mut lines = ndjson.lines();
    let meta_frame: EncryptedPqtFrame =
        serde_json::from_str(lines.next().expect("meta line")).expect("meta frame");
    let meta_plain = session.open_raw_server_frame(&meta_frame).expect("meta");
    let meta_val: Value = serde_json::from_slice(&meta_plain).expect("meta json");
    assert_eq!(meta_val["status"], json!(200));
    assert_eq!(meta_val["total_chunks"], json!(3));

    let mut reassembled = Vec::new();
    let mut saw_final = false;
    for (expected_idx, line) in lines.enumerate() {
        let chunk: PqtStreamChunk = serde_json::from_str(line).expect("chunk");
        assert_eq!(chunk.chunk_index, expected_idx as u64);
        saw_final = chunk.is_final;
        let part = session.open_stream_chunk(&chunk).expect("decrypt chunk");
        reassembled.extend_from_slice(&part);
    }
    assert!(saw_final);
    assert_eq!(reassembled, large_payload);

    let _ = std::fs::remove_dir_all(&blob_root);
}

#[tokio::test]
async fn identity_keyfile_persists_fingerprint_across_restarts_and_direct_mcp_flag_works() {
    let run_id = Uuid::now_v7();
    let dir = std::env::temp_dir().join(format!("milife-phase8-id-{run_id}"));
    let vault_path = dir.join("vault.key.json");

    let state1 = milife_server::AppState::initialize_with_options(ServerInitOptions {
        database_url: "sqlite::memory:".into(),
        auth_config: AuthConfig {
            allow_insecure_dev_auth: true,
            require_pq_transport: true,
            allow_direct_mcp: true,
            ..AuthConfig::default()
        },
        vault_keyfile_path: Some(vault_path.clone()),
        vault_passphrase: Some("strong-test-passphrase".into()),
        blob_root: None,
        preview_cache_quota_bytes: None,
    })
    .await
    .expect("state1");
    let fp1 = state1.pqt.identity_fingerprint_blake3();

    let app = build_router(state1);
    assert_eq!(
        raw_req(&app, "GET", "/api/v1/notes", None).await.0,
        StatusCode::UPGRADE_REQUIRED
    );
    assert_eq!(
        raw_req(
            &app,
            "POST",
            "/api/v1/mcp",
            Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        )
        .await
        .0,
        StatusCode::OK
    );

    let state2 = milife_server::AppState::initialize_with_options(ServerInitOptions {
        database_url: "sqlite::memory:".into(),
        auth_config: AuthConfig::default(),
        vault_keyfile_path: Some(vault_path),
        vault_passphrase: Some("strong-test-passphrase".into()),
        blob_root: None,
        preview_cache_quota_bytes: None,
    })
    .await
    .expect("state2");
    assert_eq!(fp1, state2.pqt.identity_fingerprint_blake3());

    let _ = std::fs::remove_dir_all(&dir);
}
