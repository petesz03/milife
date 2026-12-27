//! Local `stdio` ↔ `MiLife PQT v1` Hybrid Post-Quantum MCP Bridge.
//!
//! Allows external MCP clients (Claude Desktop, Cursor, IDE agents) to talk over local `stdio`
//! while `milife-mcp-bridge` tunnels every JSON-RPC 2.0 MCP call to `milife-server` over
//! Tailscale wrapped in **ML-KEM-1024 + X25519 + ML-DSA-65 + Ed25519 + XChaCha20-Poly1305**.

use anyhow::{Context, bail};
use milife_client_core::{PqTransportSession, validate_tailscale_hub_url};
use milife_crypto::transport::{EncryptedPqtFrame, ServerHandshakeAck, ServerHello};
use std::time::Duration;

/// Configuration for [`PqMcpBridgeClient`].
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    pub hub_url: String,
    pub device_token: Option<String>,
    pub pinned_server_fingerprint: Option<String>,
}

/// Reusable Hybrid PQ HTTP client that maintains a forward-secret `MiLife PQT v1` session
/// and automatically rekeys on expiry or server restart.
pub struct PqMcpBridgeClient {
    http: reqwest::Client,
    config: BridgeConfig,
    session: Option<PqTransportSession>,
}

impl PqMcpBridgeClient {
    pub fn new(config: BridgeConfig) -> anyhow::Result<Self> {
        let normalized_url = validate_tailscale_hub_url(&config.hub_url)
            .map_err(|e| anyhow::anyhow!("invalid MILIFE_HUB_URL: {e}"))?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .context("build reqwest client")?;
        Ok(Self {
            http,
            config: BridgeConfig {
                hub_url: normalized_url,
                ..config
            },
            session: None,
        })
    }

    /// Establishes (or renews) a forward-secret Hybrid PQ session with `milife-server`.
    pub async fn ensure_session(&mut self) -> anyhow::Result<&mut PqTransportSession> {
        let needs_handshake = self
            .session
            .as_ref()
            .is_none_or(PqTransportSession::is_expired);

        if needs_handshake {
            let hello: ServerHello = self
                .http
                .get(format!("{}/api/v1/pqt/hello", self.config.hub_url))
                .send()
                .await
                .context("GET /api/v1/pqt/hello")?
                .error_for_status()
                .context("server rejected /api/v1/pqt/hello")?
                .json()
                .await
                .context("decode ServerHello")?;

            let (init, mut session) = PqTransportSession::initiate(
                &hello,
                self.config.pinned_server_fingerprint.as_deref(),
            )
            .context(
                "verify ML-DSA-65 + Ed25519 ServerHello and encapsulate ML-KEM-1024 + X25519",
            )?;

            let ack: ServerHandshakeAck = self
                .http
                .post(format!("{}/api/v1/pqt/handshake", self.config.hub_url))
                .json(&init)
                .send()
                .await
                .context("POST /api/v1/pqt/handshake")?
                .error_for_status()
                .context("server rejected /api/v1/pqt/handshake")?
                .json()
                .await
                .context("decode ServerHandshakeAck")?;

            session
                .complete(&ack)
                .context("verify server handshake acknowledgment MAC")?;

            // Pin fingerprint in memory for all subsequent automatic rekeys in this bridge lifetime.
            if self.config.pinned_server_fingerprint.is_none() {
                self.config.pinned_server_fingerprint =
                    Some(session.server_fingerprint().to_string());
            }
            self.session = Some(session);
        }

        self.session
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("PQ session unavailable"))
    }

    /// Sends a single JSON-RPC 2.0 MCP payload inside a Hybrid PQ frame to `/api/v1/mcp`
    /// and returns the decrypted JSON-RPC response bytes.
    pub async fn forward_mcp_json(&mut self, json_rpc_payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        match self.forward_once(json_rpc_payload).await {
            Ok(resp) => Ok(resp),
            Err(first_err) => {
                // If the server restarted or evicted the session, rekey once and retry cleanly.
                self.session = None;
                self.forward_once(json_rpc_payload)
                    .await
                    .with_context(|| format!("retry after rekey failed (initial: {first_err})"))
            }
        }
    }

    async fn forward_once(&mut self, json_rpc_payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        let mut headers = vec![("content-type".to_string(), "application/json".to_string())];
        if let Some(token) = &self.config.device_token {
            headers.push(("authorization".to_string(), format!("Bearer {token}")));
        }

        let hub_url = self.config.hub_url.clone();
        let http = self.http.clone();
        let session = self.ensure_session().await?;
        let sealed_req = session
            .seal_http_request("POST", "/api/v1/mcp", headers, json_rpc_payload)
            .context("seal MCP request frame")?;

        let resp = http
            .post(format!("{hub_url}/api/v1/pqt/call"))
            .json(&sealed_req)
            .send()
            .await
            .context("POST /api/v1/pqt/call")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("PQT gateway error HTTP {status}: {text}");
        }

        let sealed_resp: EncryptedPqtFrame = resp
            .json()
            .await
            .context("decode EncryptedPqtFrame response")?;
        let (inner_resp, body) = session
            .open_http_response(&sealed_resp)
            .context("decrypt and verify MCP response frame")?;

        if inner_resp.status >= 400 {
            bail!(
                "MCP inner HTTP {}: {}",
                inner_resp.status,
                String::from_utf8_lossy(&body)
            );
        }
        Ok(body)
    }

    #[must_use]
    pub fn pinned_fingerprint(&self) -> Option<&str> {
        self.config.pinned_server_fingerprint.as_deref()
    }
}
