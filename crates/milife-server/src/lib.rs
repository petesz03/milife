//! `MiLife` HTTP API server (Axum + `SQLite` WAL + Hybrid PQ crypto + LLM policy gateway).

use axum::{
    Json, Router,
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
};
use chrono::Utc;
use milife_core::{FeatureFlags, ModuleId, SyncBatch, SyncChange, SyncMeta};
use milife_crypto::{CipherSuite, HybridKeypair};
use milife_llm::{
    PermissionLevel, PolicyDecision, PolicyEngine, SessionPolicy, ToolDefinition, ToolRegistry,
};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool, sqlite::SqlitePoolOptions};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

const INIT_SQL: &str = include_str!("../migrations/0001_init.sql");

/// Shared server application state.
#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub features: Arc<RwLock<FeatureFlags>>,
    pub default_llm_policy: Arc<RwLock<SessionPolicy>>,
    pub tool_registry: Arc<ToolRegistry>,
    pub vault_keypair: Arc<HybridKeypair>,
}

impl AppState {
    /// Connects to SQLite (enabling WAL mode and foreign keys), runs initial migrations,
    /// and loads persisted feature flags.
    pub async fn initialize(database_url: &str) -> anyhow::Result<Self> {
        let db = SqlitePoolOptions::new()
            .max_connections(8)
            .connect(database_url)
            .await?;

        sqlx::query("PRAGMA journal_mode = WAL;")
            .execute(&db)
            .await?;
        sqlx::query("PRAGMA foreign_keys = ON;")
            .execute(&db)
            .await?;
        sqlx::query("PRAGMA synchronous = NORMAL;")
            .execute(&db)
            .await?;

        for stmt in INIT_SQL.split(';') {
            let trimmed = stmt.trim();
            if !trimmed.is_empty() {
                sqlx::query(trimmed).execute(&db).await?;
            }
        }

        let mut features = FeatureFlags::default();
        let rows = sqlx::query("SELECT module_id, enabled FROM feature_flags")
            .fetch_all(&db)
            .await?;

        for row in rows {
            let module_str: String = row.try_get("module_id")?;
            let enabled: i64 = row.try_get("enabled")?;
            if let Some(module) = parse_module_id(&module_str) {
                features.set_enabled(module, enabled != 0);
            }
        }

        let vault_keypair = HybridKeypair::generate()?;

        Ok(Self {
            db,
            features: Arc::new(RwLock::new(features)),
            default_llm_policy: Arc::new(RwLock::new(SessionPolicy::safe_default(Uuid::now_v7()))),
            tool_registry: Arc::new(ToolRegistry::with_core_tools()),
            vault_keypair: Arc::new(vault_keypair),
        })
    }
}

/// Builds the full Axum API router.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/health", get(health_handler))
        .route(
            "/api/v1/settings/features",
            get(get_features_handler).patch(patch_features_handler),
        )
        .route(
            "/api/v1/llm/policy",
            get(get_llm_policy_handler).patch(patch_llm_policy_handler),
        )
        .route("/api/v1/llm/tools", get(list_visible_tools_handler))
        .route(
            "/api/v1/llm/evaluate",
            axum::routing::post(evaluate_tool_handler),
        )
        .route("/api/v1/sync/changes", get(sync_changes_handler))
        .route("/api/v1/security/status", get(security_status_handler))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

#[derive(Debug, Serialize, Deserialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    encryption_suite: CipherSuite,
    enabled_modules: usize,
    total_modules: usize,
}

async fn health_handler(State(state): State<AppState>) -> Json<HealthResponse> {
    let flags = state.features.read().await;
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        encryption_suite: CipherSuite::HybridMlKem1024X25519XChaCha20Poly1305,
        enabled_modules: flags.llm_accessible_modules().len(),
        total_modules: ModuleId::all().len(),
    })
}

#[derive(Debug, Serialize, Deserialize)]
struct FeatureFlagItem {
    module: ModuleId,
    display_name: &'static str,
    enabled: bool,
    llm_accessible: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct FeaturesResponse {
    modules: Vec<FeatureFlagItem>,
    artifact_retention_policy: &'static str,
}

async fn get_features_handler(State(state): State<AppState>) -> Json<FeaturesResponse> {
    let flags = state.features.read().await;
    let modules = ModuleId::all()
        .iter()
        .map(|&module| {
            let enabled = flags.is_enabled(module);
            FeatureFlagItem {
                module,
                display_name: module.display_name(),
                enabled,
                llm_accessible: enabled,
            }
        })
        .collect();

    Json(FeaturesResponse {
        modules,
        artifact_retention_policy: "Disabling a module preserves all encrypted artifacts on disk while immediately removing all LLM, MCP, and RAG access.",
    })
}

#[derive(Debug, Deserialize)]
struct PatchFeaturesRequest {
    updates: BTreeMap<ModuleId, bool>,
}

async fn patch_features_handler(
    State(state): State<AppState>,
    Json(payload): Json<PatchFeaturesRequest>,
) -> Result<Json<FeaturesResponse>, (StatusCode, String)> {
    let now = Utc::now().to_rfc3339();
    {
        let mut flags = state.features.write().await;
        for (module, enabled) in payload.updates {
            flags.set_enabled(module, enabled);
            sqlx::query(
                "INSERT INTO feature_flags (module_id, enabled, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(module_id) DO UPDATE SET enabled = excluded.enabled, updated_at = excluded.updated_at",
            )
            .bind(module.as_str())
            .bind(i64::from(enabled))
            .bind(&now)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        }
    }

    Ok(get_features_handler(State(state)).await)
}

async fn get_llm_policy_handler(State(state): State<AppState>) -> Json<SessionPolicy> {
    let policy = state.default_llm_policy.read().await.clone();
    Json(policy)
}

#[derive(Debug, Deserialize)]
struct PatchLlmPolicyRequest {
    permission_level: Option<PermissionLevel>,
    require_confirmation_for_all_tools: Option<bool>,
    tainted: Option<bool>,
    bulk_threshold: Option<usize>,
}

async fn patch_llm_policy_handler(
    State(state): State<AppState>,
    Json(payload): Json<PatchLlmPolicyRequest>,
) -> Json<SessionPolicy> {
    let mut policy = state.default_llm_policy.write().await;
    if let Some(level) = payload.permission_level {
        policy.permission_level = level;
    }
    if let Some(confirm_all) = payload.require_confirmation_for_all_tools {
        policy.require_confirmation_for_all_tools = confirm_all;
    }
    if let Some(tainted) = payload.tainted {
        policy.tainted = tainted;
    }
    if let Some(threshold) = payload.bulk_threshold {
        policy.bulk_threshold = threshold.max(1);
    }
    Json(policy.clone())
}

async fn list_visible_tools_handler(State(state): State<AppState>) -> Json<Vec<ToolDefinition>> {
    let flags = state.features.read().await;
    Json(state.tool_registry.visible_tools(&flags))
}

#[derive(Debug, Deserialize)]
struct EvaluateToolRequest {
    tool_name: String,
    #[serde(default = "default_one")]
    affected_items: usize,
}

const fn default_one() -> usize {
    1
}

async fn evaluate_tool_handler(
    State(state): State<AppState>,
    Json(payload): Json<EvaluateToolRequest>,
) -> impl IntoResponse {
    let Some(tool) = state.tool_registry.find(&payload.tool_name) else {
        return (
            StatusCode::NOT_FOUND,
            Json(PolicyDecision::Deny {
                reason: format!("unknown tool: {}", payload.tool_name),
            }),
        );
    };

    let flags = state.features.read().await;
    let policy = state.default_llm_policy.read().await;
    let decision = PolicyEngine::evaluate(tool, payload.affected_items, &flags, &policy);
    (StatusCode::OK, Json(decision))
}

#[derive(Debug, Deserialize)]
struct SyncQuery {
    #[serde(default)]
    since: i64,
    #[serde(default = "default_sync_limit")]
    limit: i64,
}

const fn default_sync_limit() -> i64 {
    100
}

async fn sync_changes_handler(
    State(state): State<AppState>,
    Query(query): Query<SyncQuery>,
) -> Result<Json<SyncBatch>, (StatusCode, String)> {
    let limit = query.limit.clamp(1, 500);
    let rows = sqlx::query(
        "SELECT change_seq, record_id, module_id, entity_type, version, ciphertext_envelope, updated_at, deleted_at
         FROM sync_log
         WHERE change_seq > ?1
         ORDER BY change_seq ASC
         LIMIT ?2",
    )
    .bind(query.since)
    .bind(limit + 1)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let has_more = rows.len() > usize::try_from(limit).unwrap_or(100);
    let mut changes = Vec::new();
    let mut next_cursor = query.since;

    for row in rows.into_iter().take(usize::try_from(limit).unwrap_or(100)) {
        let change_seq: i64 = row
            .try_get("change_seq")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let record_id_str: String = row
            .try_get("record_id")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let module_str: String = row
            .try_get("module_id")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let entity_type: String = row
            .try_get("entity_type")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let version: i64 = row
            .try_get("version")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let ciphertext_envelope: Option<String> = row
            .try_get("ciphertext_envelope")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let updated_at_str: String = row
            .try_get("updated_at")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let deleted_at_str: Option<String> = row
            .try_get("deleted_at")
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        let Some(module) = parse_module_id(&module_str) else {
            continue;
        };

        next_cursor = change_seq;
        changes.push(SyncChange {
            meta: SyncMeta {
                id: Uuid::parse_str(&record_id_str).unwrap_or_else(|_| Uuid::nil()),
                module,
                entity_type,
                change_seq,
                version: u64::try_from(version.max(0)).unwrap_or(0),
                updated_at: chrono::DateTime::parse_from_rfc3339(&updated_at_str)
                    .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc)),
                deleted_at: deleted_at_str.and_then(|s| {
                    chrono::DateTime::parse_from_rfc3339(&s)
                        .ok()
                        .map(|dt| dt.with_timezone(&Utc))
                }),
            },
            ciphertext_envelope,
        });
    }

    Ok(Json(SyncBatch {
        next_cursor,
        has_more,
        changes,
    }))
}

#[derive(Debug, Serialize)]
struct SecurityStatusResponse {
    server_side_encryption: CipherSuite,
    pq_key_encapsulation: &'static str,
    transport_recommendation: &'static str,
    soft_delete_and_versioning: bool,
    daily_vuln_monitor_enabled: bool,
    public_key_fingerprint_blake3: String,
    latest_vuln_scan: Option<milife_vuln::ScanReport>,
}

async fn security_status_handler(State(state): State<AppState>) -> Json<SecurityStatusResponse> {
    let flags = state.features.read().await;
    let pk = state.vault_keypair.public_key();
    let fingerprint = milife_crypto::blake3_hex(
        format!("{}:{}", pk.mlkem1024_ek_b64, pk.x25519_pk_b64).as_bytes(),
    );

    Json(SecurityStatusResponse {
        server_side_encryption: CipherSuite::HybridMlKem1024X25519XChaCha20Poly1305,
        pq_key_encapsulation: "ML-KEM-1024 (FIPS 203) + X25519 Hybrid",
        transport_recommendation: "Tailscale WireGuard mesh + per-device authenticated sessions",
        soft_delete_and_versioning: true,
        daily_vuln_monitor_enabled: flags.is_enabled(ModuleId::VulnMonitor),
        public_key_fingerprint_blake3: fingerprint,
        latest_vuln_scan: None,
    })
}

fn parse_module_id(s: &str) -> Option<ModuleId> {
    ModuleId::all().iter().copied().find(|m| m.as_str() == s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use serde_json::json;
    use tower::ServiceExt;

    #[tokio::test]
    async fn disabling_module_immediately_hides_and_denies_llm_tools() {
        let state = AppState::initialize("sqlite::memory:")
            .await
            .expect("init state");
        let app = build_router(state);

        // 1. Notes starts enabled -> notes.search is visible to LLM
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/llm/tools")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let tools: Vec<ToolDefinition> = serde_json::from_slice(&body).unwrap();
        assert!(tools.iter().any(|t| t.name == "notes.search"));

        // 2. Disable Notes in Settings
        let patch_req = Request::builder()
            .method("PATCH")
            .uri("/api/v1/settings/features")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "updates": { "notes": false } }).to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(patch_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 3. Notes tools are immediately removed from visible LLM tools
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/llm/tools")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let tools_after: Vec<ToolDefinition> = serde_json::from_slice(&body).unwrap();
        assert!(tools_after.iter().all(|t| t.module != ModuleId::Notes));

        // 4. Direct policy evaluation explicitly denies notes.search
        let eval_req = Request::builder()
            .method("POST")
            .uri("/api/v1/llm/evaluate")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "tool_name": "notes.search", "affected_items": 1 }).to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(eval_req).await.unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let decision: PolicyDecision = serde_json::from_slice(&body).unwrap();
        assert!(matches!(decision, PolicyDecision::Deny { .. }));
    }

    #[tokio::test]
    async fn confirm_all_toggle_persists_and_enforces_confirmation() {
        let state = AppState::initialize("sqlite::memory:")
            .await
            .expect("init state");
        let app = build_router(state);

        let patch_req = Request::builder()
            .method("PATCH")
            .uri("/api/v1/llm/policy")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "require_confirmation_for_all_tools": true }).to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(patch_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let eval_req = Request::builder()
            .method("POST")
            .uri("/api/v1/llm/evaluate")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "tool_name": "calendar.list_events" }).to_string(),
            ))
            .unwrap();
        let resp = app.oneshot(eval_req).await.unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let decision: PolicyDecision = serde_json::from_slice(&body).unwrap();
        assert!(matches!(
            decision,
            PolicyDecision::RequireConfirmation { .. }
        ));
    }
}
