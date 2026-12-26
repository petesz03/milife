//! Phase 5: Gmail `OAuth2` (PKCE S256) Integration (`ModuleId::EmailGmail`, default OFF).
//!
//! # Security Guarantees
//! - **Opt-In Default OFF:** Module starts disabled in Settings; disabling preserves cached emails
//!   encrypted on disk while immediately hiding all messages from LLMs, MCP, and unified RAG.
//! - **PQ-Encrypted OAuth Tokens:** Access and refresh tokens + PKCE verifiers are sealed with
//!   `ML-KEM-1024 + X25519 + XChaCha20-Poly1305` before touching SQLite and are never logged or
//!   returned in API responses.
//! - **Indirect Prompt Injection Defense:** Every synced email is tagged `untrusted_external = true`;
//!   reading any email in an LLM session automatically taints the session.
//! - **Mandatory Human Confirmation on Send:** `gmail.send_message` is `RiskTier::ExternalEgress`
//!   and always pauses for explicit human confirmation with recipients, subject, and body preview.

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use chrono::{DateTime, Utc};
use milife_core::ModuleId;
use milife_crypto::{HybridEnvelope, generate_device_token};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::collections::BTreeSet;
use uuid::Uuid;

use crate::{
    AppState,
    records::{StoredRecord, create_record, list_active_records, require_module_enabled},
};

const GOOGLE_AUTH_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const GMAIL_SCOPES: &str = "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.compose https://www.googleapis.com/auth/gmail.send";

/// Mounts Gmail `OAuth2` & encrypted inbox endpoints (`/api/v1/email/...`).
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/email/status", get(email_status_handler))
        .route("/api/v1/email/oauth/start", post(oauth_start_handler))
        .route("/api/v1/email/oauth/connect", post(oauth_connect_handler))
        .route("/api/v1/email/sync", post(email_sync_handler))
        .route("/api/v1/email/messages", get(list_email_messages))
        .route("/api/v1/email/drafts", post(create_email_draft))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailMessageData {
    pub gmail_message_id: String,
    pub thread_id: String,
    pub history_id: String,
    pub from: String,
    pub to: Vec<String>,
    pub subject: String,
    pub body_markdown: String,
    pub received_at: DateTime<Utc>,
    #[serde(default)]
    pub labels: Vec<String>,
    pub is_draft: bool,
    /// Always `true` for incoming emails so LLM reads automatically taint the session.
    pub untrusted_external: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct SealedOAuthTokens {
    access_token: String,
    refresh_token: Option<String>,
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EmailStatusResponse {
    pub connected: bool,
    pub email_address: Option<String>,
    pub has_encrypted_tokens: bool,
    pub last_history_id: Option<String>,
    pub last_synced_at: Option<String>,
    pub cached_messages: usize,
}

#[derive(Debug, Deserialize)]
pub struct OAuthStartRequest {
    pub email_address: String,
    pub client_id: String,
    pub redirect_uri: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OAuthStartResponse {
    pub authorization_url: String,
    pub state: String,
    pub code_challenge: String,
    pub code_challenge_method: &'static str,
}

#[derive(Debug, Deserialize)]
pub struct OAuthConnectRequest {
    pub email_address: String,
    pub client_id: String,
    pub redirect_uri: String,
    /// Optional OAuth authorization code + state for live Google token exchange.
    pub auth_code: Option<String>,
    pub state: Option<String>,
    /// Optional direct tokens for offline testing or pre-provisioned credentials.
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SyncEmailItem {
    pub gmail_message_id: String,
    pub thread_id: String,
    pub history_id: String,
    pub from: String,
    #[serde(default)]
    pub to: Vec<String>,
    pub subject: String,
    pub body_text: String,
    pub received_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub labels: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct EmailSyncRequest {
    pub new_history_id: Option<String>,
    #[serde(default)]
    pub messages: Vec<SyncEmailItem>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EmailSyncResponse {
    pub synced_count: usize,
    pub skipped_duplicates: usize,
    pub last_history_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateDraftRequest {
    pub to: Vec<String>,
    pub subject: String,
    pub body_markdown: String,
}

/// Computes RFC 7636 PKCE `S256` code challenge (`BASE64URL-ENCODE(SHA256(verifier))`).
#[must_use]
pub fn compute_pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    B64URL.encode(digest)
}

async fn email_status_handler(
    State(state): State<AppState>,
) -> Result<Json<EmailStatusResponse>, (StatusCode, String)> {
    require_module_enabled(&state, ModuleId::EmailGmail).await?;

    let row = sqlx::query(
        "SELECT email_address, encrypted_tokens, last_history_id, last_synced_at
         FROM gmail_accounts
         ORDER BY updated_at DESC
         LIMIT 1",
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let cached: Vec<StoredRecord<EmailMessageData>> =
        list_active_records(&state, ModuleId::EmailGmail, "email_message").await?;

    match row {
        Some(r) => {
            let email_address: String = r
                .try_get("email_address")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let enc_tokens: Option<String> = r
                .try_get("encrypted_tokens")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let last_history_id: Option<String> = r
                .try_get("last_history_id")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let last_synced_at: Option<String> = r
                .try_get("last_synced_at")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

            Ok(Json(EmailStatusResponse {
                connected: enc_tokens.is_some(),
                email_address: Some(email_address),
                has_encrypted_tokens: enc_tokens.is_some(),
                last_history_id,
                last_synced_at,
                cached_messages: cached.len(),
            }))
        }
        None => Ok(Json(EmailStatusResponse {
            connected: false,
            email_address: None,
            has_encrypted_tokens: false,
            last_history_id: None,
            last_synced_at: None,
            cached_messages: cached.len(),
        })),
    }
}

async fn oauth_start_handler(
    State(state): State<AppState>,
    Json(req): Json<OAuthStartRequest>,
) -> Result<Json<OAuthStartResponse>, (StatusCode, String)> {
    require_module_enabled(&state, ModuleId::EmailGmail).await?;
    let email = req.email_address.trim();
    if email.is_empty() || !email.contains('@') {
        return Err((
            StatusCode::BAD_REQUEST,
            "valid email_address required".into(),
        ));
    }

    let state_token = generate_device_token();
    let verifier = format!("{}{}", generate_device_token(), generate_device_token());
    let challenge = compute_pkce_s256_challenge(&verifier);

    let aad = format!("gmail-pkce:{state_token}");
    let sealed_verifier = state
        .vault_keypair
        .seal(verifier.as_bytes(), aad.as_bytes())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let verifier_json = serde_json::to_string(&sealed_verifier)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    sqlx::query(
        "INSERT INTO gmail_oauth_states (state_token, account_email, client_id, redirect_uri, encrypted_pkce_verifier, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(&state_token)
    .bind(email)
    .bind(req.client_id.trim())
    .bind(req.redirect_uri.trim())
    .bind(&verifier_json)
    .bind(Utc::now().to_rfc3339())
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut auth_url = url::Url::parse(GOOGLE_AUTH_ENDPOINT)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    auth_url
        .query_pairs_mut()
        .append_pair("client_id", req.client_id.trim())
        .append_pair("redirect_uri", req.redirect_uri.trim())
        .append_pair("response_type", "code")
        .append_pair("scope", GMAIL_SCOPES)
        .append_pair("access_type", "offline")
        .append_pair("prompt", "consent")
        .append_pair("state", &state_token)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("login_hint", email);

    Ok(Json(OAuthStartResponse {
        authorization_url: auth_url.to_string(),
        state: state_token,
        code_challenge: challenge,
        code_challenge_method: "S256",
    }))
}

async fn oauth_connect_handler(
    State(state): State<AppState>,
    Json(req): Json<OAuthConnectRequest>,
) -> Result<Json<EmailStatusResponse>, (StatusCode, String)> {
    require_module_enabled(&state, ModuleId::EmailGmail).await?;
    let email = req.email_address.trim();
    if email.is_empty() || !email.contains('@') {
        return Err((
            StatusCode::BAD_REQUEST,
            "valid email_address required".into(),
        ));
    }

    let tokens = if let Some(access_token) = req
        .access_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        SealedOAuthTokens {
            access_token: access_token.to_string(),
            refresh_token: req.refresh_token.filter(|s| !s.trim().is_empty()),
            expires_at: None,
        }
    } else if let (Some(code), Some(st)) = (req.auth_code.as_deref(), req.state.as_deref()) {
        exchange_google_pkce_code(
            &state,
            code,
            st,
            req.client_id.trim(),
            req.redirect_uri.trim(),
        )
        .await?
    } else {
        return Err((
            StatusCode::BAD_REQUEST,
            "provide either (auth_code + state) or access_token".into(),
        ));
    };

    let plain = serde_json::to_vec(&tokens)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let aad = format!("gmail-tokens:{email}");
    let sealed = state
        .vault_keypair
        .seal(&plain, aad.as_bytes())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let sealed_json = serde_json::to_string(&sealed)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO gmail_accounts (account_id, email_address, client_id, redirect_uri, encrypted_tokens, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
         ON CONFLICT(email_address) DO UPDATE SET
           client_id = excluded.client_id,
           redirect_uri = excluded.redirect_uri,
           encrypted_tokens = excluded.encrypted_tokens,
           updated_at = excluded.updated_at",
    )
    .bind(Uuid::now_v7().to_string())
    .bind(email)
    .bind(req.client_id.trim())
    .bind(req.redirect_uri.trim())
    .bind(&sealed_json)
    .bind(&now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    email_status_handler(State(state)).await
}

async fn exchange_google_pkce_code(
    state: &AppState,
    code: &str,
    state_token: &str,
    client_id: &str,
    redirect_uri: &str,
) -> Result<SealedOAuthTokens, (StatusCode, String)> {
    let enc_verifier: String = sqlx::query_scalar(
        "SELECT encrypted_pkce_verifier FROM gmail_oauth_states WHERE state_token = ?1",
    )
    .bind(state_token)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "unknown or expired OAuth state".into(),
        )
    })?;

    let env: HybridEnvelope = serde_json::from_str(&enc_verifier)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let aad = format!("gmail-pkce:{state_token}");
    let verifier_bytes = state
        .vault_keypair
        .open(&env, aad.as_bytes())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let verifier = String::from_utf8(verifier_bytes)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let _ = sqlx::query("DELETE FROM gmail_oauth_states WHERE state_token = ?1")
        .bind(state_token)
        .execute(&state.db)
        .await;

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .https_only(true)
        .build()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let resp = client
        .post(GOOGLE_TOKEN_ENDPOINT)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier.as_str()),
        ])
        .send()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;

    if !resp.status().is_success() {
        return Err((
            StatusCode::BAD_GATEWAY,
            format!(
                "Google OAuth token exchange returned HTTP {}",
                resp.status()
            ),
        ));
    }

    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    let access_token = body
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| (StatusCode::BAD_GATEWAY, "missing access_token".into()))?
        .to_string();
    let refresh_token = body
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);

    Ok(SealedOAuthTokens {
        access_token,
        refresh_token,
        expires_at: None,
    })
}

async fn email_sync_handler(
    State(state): State<AppState>,
    Json(req): Json<EmailSyncRequest>,
) -> Result<Json<EmailSyncResponse>, (StatusCode, String)> {
    require_module_enabled(&state, ModuleId::EmailGmail).await?;

    let existing: Vec<StoredRecord<EmailMessageData>> =
        list_active_records(&state, ModuleId::EmailGmail, "email_message").await?;
    let existing_ids: BTreeSet<String> = existing
        .into_iter()
        .map(|m| m.data.gmail_message_id)
        .collect();

    let mut synced_count = 0usize;
    let mut skipped_duplicates = 0usize;
    let mut latest_history = req.new_history_id;

    for msg in req.messages {
        if existing_ids.contains(&msg.gmail_message_id) {
            skipped_duplicates += 1;
            continue;
        }
        latest_history = Some(msg.history_id.clone());
        let data = EmailMessageData {
            gmail_message_id: msg.gmail_message_id,
            thread_id: msg.thread_id,
            history_id: msg.history_id,
            from: msg.from,
            to: msg.to,
            subject: msg.subject,
            body_markdown: msg.body_text,
            received_at: msg.received_at.unwrap_or_else(Utc::now),
            labels: msg.labels,
            is_draft: false,
            untrusted_external: true,
        };
        let _ = create_record(&state, ModuleId::EmailGmail, "email_message", &data).await?;
        synced_count += 1;
    }

    if let Some(ref hist) = latest_history {
        let now = Utc::now().to_rfc3339();
        let _ = sqlx::query(
            "UPDATE gmail_accounts SET last_history_id = ?1, last_synced_at = ?2, updated_at = ?2",
        )
        .bind(hist)
        .bind(&now)
        .execute(&state.db)
        .await;
    }

    Ok(Json(EmailSyncResponse {
        synced_count,
        skipped_duplicates,
        last_history_id: latest_history,
    }))
}

async fn list_email_messages(
    State(state): State<AppState>,
) -> Result<Json<Vec<StoredRecord<EmailMessageData>>>, (StatusCode, String)> {
    let mut msgs: Vec<StoredRecord<EmailMessageData>> =
        list_active_records(&state, ModuleId::EmailGmail, "email_message").await?;
    msgs.sort_by_key(|m| std::cmp::Reverse(m.data.received_at));
    Ok(Json(msgs))
}

async fn create_email_draft(
    State(state): State<AppState>,
    Json(req): Json<CreateDraftRequest>,
) -> Result<(StatusCode, Json<StoredRecord<serde_json::Value>>), (StatusCode, String)> {
    require_module_enabled(&state, ModuleId::EmailGmail).await?;
    if req.to.is_empty() || req.subject.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "draft requires at least one recipient and a subject".into(),
        ));
    }

    let data = EmailMessageData {
        gmail_message_id: format!("draft-{}", Uuid::now_v7()),
        thread_id: format!("thread-{}", Uuid::now_v7()),
        history_id: "local-draft".into(),
        from: "me".into(),
        to: req.to,
        subject: req.subject.trim().to_string(),
        body_markdown: req.body_markdown,
        received_at: Utc::now(),
        labels: vec!["DRAFT".into()],
        is_draft: true,
        untrusted_external: false,
    };

    let created = create_record(&state, ModuleId::EmailGmail, "email_message", &data).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_matches_rfc7636_test_vector() {
        // Official RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(compute_pkce_s256_challenge(verifier), expected);
    }
}
