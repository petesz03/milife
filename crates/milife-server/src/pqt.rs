//! Server-side `MiLife PQT v1` Application-Layer Hybrid Post-Quantum Transport Gateway.
//!
//! Endpoints:
//! - `GET /api/v1/pqt/hello` — advertises rotating ephemeral `ML-KEM-1024 + X25519` public key
//!   signed by the server's long-term `ML-DSA-65 + Ed25519` hybrid identity key.
//! - `POST /api/v1/pqt/handshake` — completes hybrid KEM decapsulation, creates a bounded
//!   forward-secret in-memory session (`k_c2s`, `k_s2c`, 1h TTL), and returns `ServerHandshakeAck`.
//! - `POST /api/v1/pqt/call` — decrypts an `InnerHttpRequest` (hiding URI, query params, bearer
//!   tokens & body), dispatches it into the existing Axum router, and seals `InnerHttpResponse`.
//! - `POST /api/v1/pqt/stream` — streams large binary/Range responses as newline-delimited
//!   `64 KiB` `XChaCha20-Poly1305` chunks (`application/x-ndjson`) with constant memory usage.

use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use http_body_util::BodyExt;
use milife_crypto::transport::{
    ClientHandshakeInit, EncryptedPqtFrame, HybridIdentityKeypair, InnerHttpRequest,
    InnerHttpResponse, PQT_STREAM_CHUNK_BYTES, PqSessionCipher, ServerEphemeralKey,
    ServerHandshakeAck, ServerHello, TrafficDirection, server_complete_handshake,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tower::ServiceExt;
use uuid::Uuid;

use crate::{AppState, build_inner_api_router};

/// Ephemeral KEM keypair rotation interval (15 minutes).
const EPHEMERAL_ROTATION_SECS: i64 = 15 * 60;
/// Grace window for accepting handshakes encrypted to the immediately preceding ephemeral key.
const EPHEMERAL_GRACE_SECS: i64 = 5 * 60;
/// Active PQ transport session TTL (1 hour).
const SESSION_TTL_SECS: i64 = 60 * 60;
/// Maximum concurrent in-memory PQ sessions (bounded for 4-core / 8 GB RAM host).
const MAX_ACTIVE_SESSIONS: usize = 256;
/// Max inner request/response body size for `/api/v1/pqt/call` (16 MiB; use `/pqt/stream` for larger media).
const MAX_PQT_CALL_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Marker extension inserted on requests unwrapped from an authenticated PQ transport session.
#[derive(Debug, Clone)]
pub struct PqtVerified {
    pub session_id: String,
}

struct EphemeralKeyRing {
    current: ServerEphemeralKey,
    previous: Option<ServerEphemeralKey>,
}

/// Shared in-memory PQ transport state attached to [`AppState`].
pub struct PqtState {
    pub identity_keypair: Arc<HybridIdentityKeypair>,
    ephemeral: RwLock<EphemeralKeyRing>,
    sessions: RwLock<BTreeMap<String, PqSessionCipher>>,
}

impl PqtState {
    pub fn new(identity_keypair: Arc<HybridIdentityKeypair>) -> anyhow::Result<Self> {
        let now = Utc::now().timestamp();
        let current = ServerEphemeralKey::generate(
            format!("eph-{}", Uuid::now_v7()),
            now + EPHEMERAL_ROTATION_SECS,
        )?;
        Ok(Self {
            identity_keypair,
            ephemeral: RwLock::new(EphemeralKeyRing {
                current,
                previous: None,
            }),
            sessions: RwLock::new(BTreeMap::new()),
        })
    }

    #[must_use]
    pub fn identity_fingerprint_blake3(&self) -> String {
        self.identity_keypair.public_key().fingerprint_blake3()
    }

    pub async fn active_session_count(&self) -> usize {
        let now = Utc::now().timestamp();
        let sessions = self.sessions.read().await;
        sessions
            .values()
            .filter(|s| s.expires_at_unix >= now)
            .count()
    }

    async fn get_or_rotate_hello(&self) -> Result<ServerHello, (StatusCode, String)> {
        let now = Utc::now().timestamp();
        let mut ring = self.ephemeral.write().await;
        if ring.current.expires_at_unix <= now + 60 {
            let next = ServerEphemeralKey::generate(
                format!("eph-{}", Uuid::now_v7()),
                now + EPHEMERAL_ROTATION_SECS,
            )
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let old = std::mem::replace(&mut ring.current, next);
            ring.previous = Some(old);
        }
        ring.current
            .signed_hello(&self.identity_keypair)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
    }

    async fn complete_handshake(
        &self,
        init: &ClientHandshakeInit,
    ) -> Result<ServerHandshakeAck, (StatusCode, String)> {
        let now = Utc::now().timestamp();
        let session_id = format!("pqt-{}", Uuid::now_v7());
        let session_expires = now + SESSION_TTL_SECS;

        let (ack, cipher) = {
            let ring = self.ephemeral.read().await;
            let key = if ring.current.key_id == init.key_id {
                &ring.current
            } else if let Some(prev) = &ring.previous
                && prev.key_id == init.key_id
                && prev.expires_at_unix + EPHEMERAL_GRACE_SECS >= now
            {
                prev
            } else {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "unknown or expired ephemeral handshake key_id; re-fetch /api/v1/pqt/hello"
                        .into(),
                ));
            };

            server_complete_handshake(
                key,
                &self.identity_keypair,
                init,
                session_id.clone(),
                session_expires,
            )
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
        };

        let mut sessions = self.sessions.write().await;
        sessions.retain(|_, s| s.expires_at_unix >= now);
        if sessions.len() >= MAX_ACTIVE_SESSIONS
            && let Some(oldest_key) = sessions.keys().next().cloned()
        {
            sessions.remove(&oldest_key);
        }
        sessions.insert(session_id, cipher);
        Ok(ack)
    }

    async fn open_client_frame(
        &self,
        frame: &EncryptedPqtFrame,
    ) -> Result<InnerHttpRequest, (StatusCode, String)> {
        let now = Utc::now().timestamp();
        let plain = {
            let mut sessions = self.sessions.write().await;
            let Some(session) = sessions.get_mut(&frame.session_id) else {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    "unknown or expired PQ transport session; re-handshake via /api/v1/pqt/hello"
                        .into(),
                ));
            };
            if session.expires_at_unix < now {
                sessions.remove(&frame.session_id);
                return Err((
                    StatusCode::UNAUTHORIZED,
                    "PQ transport session expired; re-handshake required".into(),
                ));
            }
            session
                .open_frame(TrafficDirection::ClientToServer, frame)
                .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?
        };

        serde_json::from_slice(&plain).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("invalid inner request: {e}"),
            )
        })
    }

    async fn seal_server_response(
        &self,
        session_id: &str,
        inner: &InnerHttpResponse,
    ) -> Result<EncryptedPqtFrame, (StatusCode, String)> {
        let bytes = serde_json::to_vec(inner)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        self.seal_server_bytes(session_id, &bytes).await
    }

    async fn seal_server_bytes(
        &self,
        session_id: &str,
        bytes: &[u8],
    ) -> Result<EncryptedPqtFrame, (StatusCode, String)> {
        let mut sessions = self.sessions.write().await;
        let Some(session) = sessions.get_mut(session_id) else {
            return Err((StatusCode::UNAUTHORIZED, "PQ session missing".into()));
        };
        session
            .seal_frame(TrafficDirection::ServerToClient, bytes)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
    }

    async fn snapshot_cipher(
        &self,
        session_id: &str,
    ) -> Result<PqSessionCipher, (StatusCode, String)> {
        let sessions = self.sessions.read().await;
        sessions
            .get(session_id)
            .cloned()
            .ok_or_else(|| (StatusCode::UNAUTHORIZED, "PQ session missing".into()))
    }
}

/// Mounts `/api/v1/pqt/*` handshake and encrypted tunnel endpoints.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/pqt/hello", get(pqt_hello_handler))
        .route("/api/v1/pqt/handshake", post(pqt_handshake_handler))
        .route("/api/v1/pqt/call", post(pqt_call_handler))
        .route("/api/v1/pqt/stream", post(pqt_stream_handler))
}

async fn pqt_hello_handler(
    State(state): State<AppState>,
) -> Result<Json<ServerHello>, (StatusCode, String)> {
    let hello = state.pqt.get_or_rotate_hello().await?;
    Ok(Json(hello))
}

async fn pqt_handshake_handler(
    State(state): State<AppState>,
    Json(init): Json<ClientHandshakeInit>,
) -> Result<Json<ServerHandshakeAck>, (StatusCode, String)> {
    let ack = state.pqt.complete_handshake(&init).await?;
    Ok(Json(ack))
}

async fn pqt_call_handler(
    State(state): State<AppState>,
    outer_headers: HeaderMap,
    Json(frame): Json<EncryptedPqtFrame>,
) -> Result<Json<EncryptedPqtFrame>, (StatusCode, String)> {
    let inner_req = state.pqt.open_client_frame(&frame).await?;
    let axum_req = build_dispatched_request(&inner_req, &outer_headers, &frame.session_id)?;

    let inner_router = build_inner_api_router(state.clone());
    let Ok(resp) = inner_router.oneshot(axum_req).await;

    let status = resp.status().as_u16();
    let resp_headers = collect_response_headers(resp.headers());
    let body_bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .to_bytes();

    if body_bytes.len() > MAX_PQT_CALL_BODY_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "response exceeds 16 MiB /api/v1/pqt/call cap; use /api/v1/pqt/stream for large media"
                .into(),
        ));
    }

    let inner_resp = InnerHttpResponse {
        status,
        headers: resp_headers,
        body_b64: B64.encode(&body_bytes),
    };
    let sealed = state
        .pqt
        .seal_server_response(&frame.session_id, &inner_resp)
        .await?;
    Ok(Json(sealed))
}

#[derive(Debug, Serialize, Deserialize)]
struct PqtStreamMeta {
    status: u16,
    headers: Vec<(String, String)>,
    stream_id: String,
    total_chunks: u64,
}

async fn pqt_stream_handler(
    State(state): State<AppState>,
    outer_headers: HeaderMap,
    Json(frame): Json<EncryptedPqtFrame>,
) -> Result<Response, (StatusCode, String)> {
    let inner_req = state.pqt.open_client_frame(&frame).await?;
    let axum_req = build_dispatched_request(&inner_req, &outer_headers, &frame.session_id)?;

    let inner_router = build_inner_api_router(state.clone());
    let Ok(resp) = inner_router.oneshot(axum_req).await;

    let status = resp.status().as_u16();
    let resp_headers = collect_response_headers(resp.headers());
    let body_bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .to_bytes();

    let stream_id = Uuid::now_v7().to_string();
    let total_chunks = if body_bytes.is_empty() {
        1
    } else {
        u64::try_from(body_bytes.len().div_ceil(PQT_STREAM_CHUNK_BYTES)).unwrap_or(1)
    };

    let meta = PqtStreamMeta {
        status,
        headers: resp_headers,
        stream_id: stream_id.clone(),
        total_chunks,
    };
    let meta_json = serde_json::to_vec(&meta)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut ndjson = String::new();
    let meta_frame = state
        .pqt
        .seal_server_bytes(&frame.session_id, &meta_json)
        .await?;
    let cipher = state.pqt.snapshot_cipher(&frame.session_id).await?;
    ndjson.push_str(
        &serde_json::to_string(&meta_frame)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
    );
    ndjson.push('\n');

    if body_bytes.is_empty() {
        let chunk = cipher
            .seal_stream_chunk(TrafficDirection::ServerToClient, &stream_id, 0, true, &[])
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        ndjson.push_str(
            &serde_json::to_string(&chunk)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        );
        ndjson.push('\n');
    } else {
        let chunks_iter = body_bytes.chunks(PQT_STREAM_CHUNK_BYTES);
        let chunk_len = chunks_iter.len();
        for (idx, slice) in chunks_iter.enumerate() {
            let is_final = idx + 1 == chunk_len;
            let chunk = cipher
                .seal_stream_chunk(
                    TrafficDirection::ServerToClient,
                    &stream_id,
                    idx as u64,
                    is_final,
                    slice,
                )
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            ndjson.push_str(
                &serde_json::to_string(&chunk)
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
            );
            ndjson.push('\n');
        }
    }

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-ndjson")
        .body(Body::from(ndjson))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        .map(IntoResponse::into_response)
}

fn build_dispatched_request(
    inner: &InnerHttpRequest,
    outer_headers: &HeaderMap,
    session_id: &str,
) -> Result<Request<Body>, (StatusCode, String)> {
    // Prevent recursive tunneling into /api/v1/pqt/*
    if inner.uri.starts_with("/api/v1/pqt/") {
        return Err((
            StatusCode::BAD_REQUEST,
            "cannot tunnel /api/v1/pqt/* recursively".into(),
        ));
    }

    let method = Method::from_bytes(inner.method.as_bytes())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid method: {e}")))?;
    let uri = inner
        .uri
        .parse::<Uri>()
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid uri: {e}")))?;
    let body_bytes = if inner.body_b64.is_empty() {
        Vec::new()
    } else {
        B64.decode(&inner.body_b64)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid body_b64: {e}")))?
    };

    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in &inner.headers {
        // Never allow inner request to spoof Tailscale proxy identity headers.
        if k.eq_ignore_ascii_case("tailscale-user-login") {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(name, val);
        }
    }

    // Propagate verified Tailscale-User-Login from the outer Tailscale Serve proxy if present.
    if let Some(ts_user) = outer_headers.get("tailscale-user-login") {
        builder = builder.header("tailscale-user-login", ts_user.clone());
    }

    let mut req = builder
        .body(Body::from(body_bytes))
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    req.extensions_mut().insert(PqtVerified {
        session_id: session_id.to_string(),
    });
    Ok(req)
}

fn collect_response_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|val| (k.as_str().to_string(), val.to_string()))
        })
        .collect()
}
