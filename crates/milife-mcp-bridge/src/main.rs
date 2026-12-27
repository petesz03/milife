use anyhow::Context;
use milife_mcp_bridge::{BridgeConfig, PqMcpBridgeClient};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Log strictly to stderr so stdout remains clean JSON-RPC 2.0 for MCP clients.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "milife_mcp_bridge=info".into()),
        )
        .init();

    let hub_url = std::env::var("MILIFE_HUB_URL")
        .context("set MILIFE_HUB_URL (e.g. https://milife-hub.tailnet.ts.net)")?;
    let device_token = std::env::var("MILIFE_DEVICE_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let pinned_server_fingerprint = std::env::var("MILIFE_SERVER_FINGERPRINT")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let mut client = PqMcpBridgeClient::new(BridgeConfig {
        hub_url: hub_url.clone(),
        device_token,
        pinned_server_fingerprint,
    })?;

    // Perform initial Hybrid PQ handshake up front to fail fast on fingerprint mismatch.
    let session = client.ensure_session().await?;
    tracing::info!(
        hub_url = %hub_url,
        server_fingerprint = %session.server_fingerprint(),
        session_id = %session.session_id(),
        "MiLife PQT v1 MCP bridge ready on stdio (ML-KEM-1024 + X25519 + ML-DSA-65 + Ed25519)"
    );

    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut stdout = tokio::io::stdout();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match client.forward_mcp_json(trimmed.as_bytes()).await {
            Ok(resp_bytes) => {
                stdout.write_all(&resp_bytes).await?;
                if !resp_bytes.ends_with(b"\n") {
                    stdout.write_all(b"\n").await?;
                }
                stdout.flush().await?;
            }
            Err(err) => {
                tracing::error!(%err, "MCP bridge request failed");
                let err_json = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": serde_json::Value::Null,
                    "error": {
                        "code": -32000,
                        "message": format!("milife-mcp-bridge error: {err}")
                    }
                });
                let out = format!("{err_json}\n");
                stdout.write_all(out.as_bytes()).await?;
                stdout.flush().await?;
            }
        }
    }

    Ok(())
}
