use milife_mcp_bridge::{BridgeConfig, PqMcpBridgeClient};
use milife_server::{AppState, AuthConfig, ServerInitOptions, build_router};
use serde_json::{Value, json};

#[tokio::test]
async fn mcp_bridge_tunnels_json_rpc_over_hybrid_pq_and_rejects_wrong_fingerprint() {
    let state = AppState::initialize_with_options(ServerInitOptions {
        database_url: "sqlite::memory:".into(),
        auth_config: AuthConfig {
            allow_insecure_dev_auth: true,
            allowed_tailscale_user: None,
            require_pq_transport: true,
            allow_direct_mcp: false,
        },
        vault_keyfile_path: None,
        vault_passphrase: None,
        blob_root: None,
        preview_cache_quota_bytes: None,
    })
    .await
    .expect("init server");
    let server_fp = state.pqt.identity_fingerprint_blake3();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let app = build_router(state);
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let hub_url = format!("http://{addr}");

    // 1. Direct unencapsulated MCP call is blocked (426 Upgrade Required).
    let raw_resp = reqwest::Client::new()
        .post(format!("{hub_url}/api/v1/mcp"))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .send()
        .await
        .expect("send raw");
    assert_eq!(raw_resp.status(), reqwest::StatusCode::UPGRADE_REQUIRED);

    // 2. Bridge with wrong pinned fingerprint fails immediately (active MITM defense).
    let mut bad_bridge = PqMcpBridgeClient::new(BridgeConfig {
        hub_url: hub_url.clone(),
        device_token: None,
        pinned_server_fingerprint: Some("00000000deadbeef".into()),
    })
    .expect("new bad bridge");
    assert!(bad_bridge.ensure_session().await.is_err());

    // 3. Bridge with correct pinned ML-DSA-65 + Ed25519 fingerprint succeeds over PQT v1.
    let mut bridge = PqMcpBridgeClient::new(BridgeConfig {
        hub_url,
        device_token: None,
        pinned_server_fingerprint: Some(server_fp),
    })
    .expect("new bridge");

    let req_bytes = json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/list",
        "params": {}
    })
    .to_string();
    let resp_bytes = bridge
        .forward_mcp_json(req_bytes.as_bytes())
        .await
        .expect("forward MCP over PQ tunnel");
    let resp_json: Value = serde_json::from_slice(&resp_bytes).expect("parse MCP response");
    assert_eq!(resp_json["id"], json!(42));
    assert!(
        resp_json["result"]["tools"]
            .as_array()
            .is_some_and(|t| !t.is_empty()),
        "expected visible MCP tools over PQ tunnel: {resp_json}"
    );

    server_task.abort();
}
