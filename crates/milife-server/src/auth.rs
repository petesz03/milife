//! Tailscale identity and per-device bearer token authentication middleware.

use axum::{
    extract::{Request, State},
    http::{StatusCode, header::AUTHORIZATION},
    middleware::Next,
    response::Response,
};
use chrono::Utc;
use milife_crypto::blake3_hex;
use sqlx::Row;

use crate::{AppState, pqt::PqtVerified};

/// Authenticated caller metadata injected into request extensions.
#[derive(Debug, Clone)]
pub struct AuthenticatedDevice {
    pub device_id: String,
    pub device_name: String,
    pub tailscale_user: Option<String>,
}

/// Enforces Tailscale login allowlist (when configured), Hybrid PQ transport (when required),
/// and per-device bearer tokens.
///
/// Bootstrap rule: when strict auth is enabled and zero active devices exist in SQLite,
/// `POST /api/v1/devices` is permitted once so the owner can enroll their first device.
pub async fn auth_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, (StatusCode, String)> {
    let path = req.uri().path();
    if path == "/api/v1/health" || path.starts_with("/api/v1/pqt/") {
        return Ok(next.run(req).await);
    }

    // 0. Enforce Hybrid PQ application-layer transport when required in production.
    if state.auth_config.require_pq_transport && req.extensions().get::<PqtVerified>().is_none() {
        let direct_mcp_allowed = path == "/api/v1/mcp" && state.auth_config.allow_direct_mcp;
        if !direct_mcp_allowed {
            return Err((
                StatusCode::UPGRADE_REQUIRED,
                "Hybrid PQ transport required: establish a session via /api/v1/pqt/hello and tunnel calls through /api/v1/pqt/call (or use milife-mcp-bridge for external MCP clients)".into(),
            ));
        }
    }

    // 1. Optional Tailscale identity header check (when behind `tailscale serve`).
    let header_ts_user = req
        .headers()
        .get("tailscale-user-login")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    if let Some(expected_user) = &state.auth_config.allowed_tailscale_user {
        match &header_ts_user {
            Some(actual) if actual.eq_ignore_ascii_case(expected_user) => {}
            _ => {
                return Err((
                    StatusCode::FORBIDDEN,
                    "missing or unauthorized Tailscale-User-Login identity".into(),
                ));
            }
        }
    }

    // 2. Check Authorization: Bearer <token> header if provided.
    let bearer_token = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if let Some(token) = bearer_token {
        let token_hash = blake3_hex(token.as_bytes());
        let row = sqlx::query(
            "SELECT device_id, name, tailscale_user
             FROM devices
             WHERE token_blake3 = ?1 AND revoked_at IS NULL",
        )
        .bind(&token_hash)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        let Some(row) = row else {
            return Err((
                StatusCode::UNAUTHORIZED,
                "invalid or revoked device token".into(),
            ));
        };

        let device_id: String = row
            .try_get("device_id")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let device_name: String = row
            .try_get("name")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let tailscale_user: Option<String> = row
            .try_get("tailscale_user")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        let _ = sqlx::query("UPDATE devices SET last_seen_at = ?1 WHERE device_id = ?2")
            .bind(Utc::now().to_rfc3339())
            .bind(&device_id)
            .execute(&state.db)
            .await;

        req.extensions_mut().insert(AuthenticatedDevice {
            device_id,
            device_name,
            tailscale_user: tailscale_user.or(header_ts_user),
        });
        return Ok(next.run(req).await);
    }

    // 3. No bearer token provided: check dev override or first-device bootstrap.
    if state.auth_config.allow_insecure_dev_auth {
        req.extensions_mut().insert(AuthenticatedDevice {
            device_id: "dev-local".into(),
            device_name: "Local Development".into(),
            tailscale_user: header_ts_user,
        });
        return Ok(next.run(req).await);
    }

    if path == "/api/v1/devices" && req.method() == axum::http::Method::POST {
        let active_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE revoked_at IS NULL")
                .fetch_one(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        if active_count == 0 {
            return Ok(next.run(req).await);
        }
    }

    Err((
        StatusCode::UNAUTHORIZED,
        "missing Authorization: Bearer <device-token> header".into(),
    ))
}
