//! `MiLife` HTTP API server (Axum + `SQLite` WAL + Hybrid PQ crypto + LLM policy gateway).

pub mod auth;
pub mod backups;
pub mod chat;
pub mod clipper;
pub mod gmail;
pub mod mcp;
pub mod modules;
pub mod pqt;
pub mod records;
pub mod search;
pub mod storage;
pub mod voice;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    middleware,
    response::IntoResponse,
    routing::{delete, get, post},
};
use chrono::Utc;
use milife_core::{Actor, FeatureFlags, ModuleId, SyncBatch, SyncChange, SyncMeta};
use milife_crypto::{
    CipherSuite, HybridKeypair, blake3_hex, generate_device_token, transport::HybridIdentityKeypair,
};
use milife_llm::{
    PermissionLevel, PolicyDecision, PolicyEngine, SessionPolicy, ToolDefinition, ToolRegistry,
    providers::{
        DEFAULT_MAX_RESPONSE_BYTES, EndpointLocality, MAX_ALLOWED_RESPONSE_BYTES, ProviderConfig,
        ProviderKind, mask_api_key, validate_provider_endpoint,
    },
};
use milife_vuln::{
    EndpointSecurityFinding, HostBinaryInfo, OsvClient, ProviderAuditTarget, ScanReport,
    audit_llm_providers, host_binaries_to_components, inventory_host_binaries, parse_cargo_lock,
    parse_package_lock,
};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool, sqlite::SqlitePoolOptions};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{RwLock, Semaphore};
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use crate::auth::{AuthenticatedDevice, auth_middleware};

const INIT_SQL: &str = include_str!("../migrations/0001_init.sql");
const PHASE1_SQL: &str = include_str!("../migrations/0002_phase1_auth_providers.sql");
const PHASE3_SQL: &str = include_str!("../migrations/0003_phase3_chat_rag_voice.sql");
const PHASE4_SQL: &str = include_str!("../migrations/0004_phase4_files_media.sql");
const PHASE5_SQL: &str = include_str!("../migrations/0005_phase5_gmail.sql");
const PHASE6_SQL: &str = include_str!("../migrations/0006_phase6_backups.sql");

/// Authentication policy for `milife-server`.
#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    /// When `false` (production default), bearer device tokens are strictly required.
    pub allow_insecure_dev_auth: bool,
    /// Optional Tailscale login email checked against the `Tailscale-User-Login` header.
    pub allowed_tailscale_user: Option<String>,
    /// When `true`, rejects non-PQT API calls with `426 Upgrade Required` (except `/api/v1/health` and `/api/v1/pqt/*`).
    pub require_pq_transport: bool,
    /// Optional escape hatch allowing direct HTTPS `/api/v1/mcp` calls without `milife-mcp-bridge`.
    pub allow_direct_mcp: bool,
}

/// How the server's Hybrid PQ vault keypair is backed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultPersistenceMode {
    SealedKeyfile,
    EphemeralMemory,
}

/// Initialization options for [`AppState`].
#[derive(Debug, Clone)]
pub struct ServerInitOptions {
    pub database_url: String,
    pub auth_config: AuthConfig,
    pub vault_keyfile_path: Option<PathBuf>,
    pub vault_passphrase: Option<String>,
    pub blob_root: Option<PathBuf>,
    pub preview_cache_quota_bytes: Option<u64>,
}

/// Shared server application state.
#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub features: Arc<RwLock<FeatureFlags>>,
    pub default_llm_policy: Arc<RwLock<SessionPolicy>>,
    pub tool_registry: Arc<ToolRegistry>,
    pub vault_keypair: Arc<HybridKeypair>,
    pub vault_mode: VaultPersistenceMode,
    pub auth_config: Arc<AuthConfig>,
    /// Single-slot heavy-compute queue protecting the 4-core / 8 GB RAM host from OOM.
    pub compute_semaphore: Arc<Semaphore>,
    pub blob_root: PathBuf,
    pub preview_cache_quota_bytes: u64,
    /// Application-layer Hybrid PQ Transport (`ML-KEM-1024 + X25519` + `ML-DSA-65 + Ed25519`) state.
    pub pqt: Arc<pqt::PqtState>,
}

impl AppState {
    /// Convenience initializer for local tests (ephemeral keypair, dev auth enabled).
    pub async fn initialize(database_url: &str) -> anyhow::Result<Self> {
        Self::initialize_with_options(ServerInitOptions {
            database_url: database_url.to_string(),
            auth_config: AuthConfig {
                allow_insecure_dev_auth: true,
                ..AuthConfig::default()
            },
            vault_keyfile_path: None,
            vault_passphrase: None,
            blob_root: None,
            preview_cache_quota_bytes: None,
        })
        .await
    }

    /// Initializes `SQLite` (WAL mode + migrations), loads/unseals the Hybrid PQ vault & identity
    /// keypairs, and hydrates persisted feature flags.
    pub async fn initialize_with_options(options: ServerInitOptions) -> anyhow::Result<Self> {
        let db = SqlitePoolOptions::new()
            .max_connections(8)
            .connect(&options.database_url)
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

        for migration in [
            INIT_SQL, PHASE1_SQL, PHASE3_SQL, PHASE4_SQL, PHASE5_SQL, PHASE6_SQL,
        ] {
            for stmt in migration.split(';') {
                let trimmed = stmt.trim();
                if !trimmed.is_empty() {
                    sqlx::query(trimmed).execute(&db).await?;
                }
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

        let (vault_keypair, identity_keypair, vault_mode) =
            match (&options.vault_keyfile_path, &options.vault_passphrase) {
                (Some(path), Some(passphrase)) if !passphrase.is_empty() => {
                    let vault = HybridKeypair::load_or_create_file(path, passphrase.as_bytes())?;
                    let identity_path = path.with_file_name("identity.key.json");
                    let identity = HybridIdentityKeypair::load_or_create_file(
                        &identity_path,
                        passphrase.as_bytes(),
                    )?;
                    (vault, identity, VaultPersistenceMode::SealedKeyfile)
                }
                _ => (
                    HybridKeypair::generate()?,
                    HybridIdentityKeypair::generate()?,
                    VaultPersistenceMode::EphemeralMemory,
                ),
            };

        let pqt = Arc::new(pqt::PqtState::new(Arc::new(identity_keypair))?);

        let blob_root = options
            .blob_root
            .unwrap_or_else(|| PathBuf::from("data/storage"));
        let preview_cache_quota_bytes = options
            .preview_cache_quota_bytes
            .unwrap_or(15 * 1024 * 1024 * 1024); // 15 GiB default LRU cache cap for 200 GB SSD

        Ok(Self {
            db,
            features: Arc::new(RwLock::new(features)),
            default_llm_policy: Arc::new(RwLock::new(SessionPolicy::safe_default(Uuid::now_v7()))),
            tool_registry: Arc::new(ToolRegistry::with_core_tools()),
            vault_keypair: Arc::new(vault_keypair),
            vault_mode,
            auth_config: Arc::new(options.auth_config),
            compute_semaphore: Arc::new(Semaphore::new(1)),
            blob_root,
            preview_cache_quota_bytes,
            pqt,
        })
    }
}

/// Builds the inner API router (used both directly and for inner dispatch inside `/api/v1/pqt/*`).
pub(crate) fn build_inner_api_router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/health", get(health_handler))
        .route(
            "/api/v1/devices",
            get(list_devices_handler).post(register_device_handler),
        )
        .route("/api/v1/devices/{id}", delete(revoke_device_handler))
        .route(
            "/api/v1/settings/features",
            get(get_features_handler).patch(patch_features_handler),
        )
        .route(
            "/api/v1/llm/policy",
            get(get_llm_policy_handler).patch(patch_llm_policy_handler),
        )
        .route("/api/v1/llm/tools", get(list_visible_tools_handler))
        .route("/api/v1/llm/evaluate", post(evaluate_tool_handler))
        .route(
            "/api/v1/llm/providers",
            get(list_providers_handler).post(create_provider_handler),
        )
        .route(
            "/api/v1/llm/providers/{id}",
            delete(delete_provider_handler),
        )
        .route("/api/v1/llm/providers/audit", get(audit_providers_handler))
        .route("/api/v1/sync/changes", get(sync_changes_handler))
        .route("/api/v1/sync/push", post(sync_push_handler))
        .route("/api/v1/security/status", get(security_status_handler))
        .route("/api/v1/security/scan", post(run_security_scan_handler))
        .route(
            "/api/v1/records/{id}/versions",
            get(records::list_versions_handler),
        )
        .route(
            "/api/v1/records/{id}/rollback",
            post(records::rollback_record_handler),
        )
        .route(
            "/api/v1/records/{id}/restore",
            post(records::restore_record_handler),
        )
        .route("/api/v1/trash", get(records::list_trash_handler))
        .merge(modules::router())
        .merge(clipper::router())
        .merge(gmail::router())
        .merge(backups::router())
        .merge(search::router())
        .merge(chat::router())
        .merge(mcp::router())
        .merge(storage::router())
        .merge(voice::router())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .with_state(state)
}

/// Builds the full Axum API router including the Hybrid PQ Transport (`/api/v1/pqt/*`) gateway.
pub fn build_router(state: AppState) -> Router {
    let pqt_routes = pqt::router().with_state(state.clone());
    build_inner_api_router(state)
        .merge(pqt_routes)
        .layer(TraceLayer::new_for_http())
}

#[derive(Debug, Serialize, Deserialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    encryption_suite: CipherSuite,
    vault_mode: VaultPersistenceMode,
    strict_device_auth: bool,
    enabled_modules: usize,
    total_modules: usize,
}

async fn health_handler(State(state): State<AppState>) -> Json<HealthResponse> {
    let flags = state.features.read().await;
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        encryption_suite: CipherSuite::HybridMlKem1024X25519XChaCha20Poly1305,
        vault_mode: state.vault_mode,
        strict_device_auth: !state.auth_config.allow_insecure_dev_auth,
        enabled_modules: flags.llm_accessible_modules().len(),
        total_modules: ModuleId::all().len(),
    })
}

#[derive(Debug, Serialize, Deserialize)]
struct DeviceSummary {
    device_id: String,
    name: String,
    platform: String,
    tailscale_user: Option<String>,
    created_at: String,
    last_seen_at: String,
    revoked_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RegisterDeviceRequest {
    name: String,
    platform: String,
    tailscale_user: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RegisterDeviceResponse {
    device: DeviceSummary,
    /// Returned ONCE at registration; stored on the server strictly as a BLAKE3 hash.
    bearer_token: String,
}

async fn list_devices_handler(
    State(state): State<AppState>,
) -> Result<Json<Vec<DeviceSummary>>, (StatusCode, String)> {
    let rows = sqlx::query(
        "SELECT device_id, name, platform, tailscale_user, created_at, last_seen_at, revoked_at
         FROM devices
         ORDER BY created_at DESC",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut devices = Vec::with_capacity(rows.len());
    for row in rows {
        devices.push(DeviceSummary {
            device_id: row
                .try_get("device_id")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
            name: row
                .try_get("name")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
            platform: row
                .try_get("platform")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
            tailscale_user: row
                .try_get("tailscale_user")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
            created_at: row
                .try_get("created_at")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
            last_seen_at: row
                .try_get("last_seen_at")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
            revoked_at: row
                .try_get("revoked_at")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        });
    }

    Ok(Json(devices))
}

async fn register_device_handler(
    State(state): State<AppState>,
    Json(payload): Json<RegisterDeviceRequest>,
) -> Result<(StatusCode, Json<RegisterDeviceResponse>), (StatusCode, String)> {
    let name = payload.name.trim();
    if name.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "device name cannot be empty".into(),
        ));
    }

    let device_id = Uuid::now_v7().to_string();
    let bearer_token = generate_device_token();
    let token_hash = blake3_hex(bearer_token.as_bytes());
    let now = Utc::now().to_rfc3339();

    sqlx::query(
        "INSERT INTO devices (device_id, name, platform, token_blake3, tailscale_user, created_at, last_seen_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )
    .bind(&device_id)
    .bind(name)
    .bind(payload.platform.trim())
    .bind(&token_hash)
    .bind(&payload.tailscale_user)
    .bind(&now)
    .bind(&now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok((
        StatusCode::CREATED,
        Json(RegisterDeviceResponse {
            device: DeviceSummary {
                device_id,
                name: name.to_string(),
                platform: payload.platform.trim().to_string(),
                tailscale_user: payload.tailscale_user,
                created_at: now.clone(),
                last_seen_at: now,
                revoked_at: None,
            },
            bearer_token,
        }),
    ))
}

async fn revoke_device_handler(
    State(state): State<AppState>,
    Path(device_id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let result = sqlx::query(
        "UPDATE devices SET revoked_at = ?1 WHERE device_id = ?2 AND revoked_at IS NULL",
    )
    .bind(Utc::now().to_rfc3339())
    .bind(&device_id)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err((
            StatusCode::NOT_FOUND,
            "device not found or already revoked".into(),
        ));
    }
    Ok(StatusCode::NO_CONTENT)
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
struct CreateProviderRequest {
    name: String,
    kind: ProviderKind,
    base_url: Option<String>,
    default_model: String,
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    allow_external_egress: bool,
    api_key: Option<String>,
    #[serde(default = "default_timeout_secs")]
    timeout_secs: u64,
    #[serde(default = "default_max_response_bytes")]
    max_response_bytes: usize,
    openrouter_referer: Option<String>,
    openrouter_title: Option<String>,
}

const fn default_timeout_secs() -> u64 {
    60
}

const fn default_max_response_bytes() -> usize {
    DEFAULT_MAX_RESPONSE_BYTES
}

async fn list_providers_handler(
    State(state): State<AppState>,
) -> Result<Json<Vec<ProviderConfig>>, (StatusCode, String)> {
    let providers = load_provider_configs(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(providers))
}

async fn create_provider_handler(
    State(state): State<AppState>,
    Json(payload): Json<CreateProviderRequest>,
) -> Result<(StatusCode, Json<ProviderConfig>), (StatusCode, String)> {
    let name = payload.name.trim();
    if name.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "provider name cannot be empty".into(),
        ));
    }
    let model = payload.default_model.trim();
    if model.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "default_model cannot be empty".into(),
        ));
    }

    let base_url = payload
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| payload.kind.default_base_url())
        .to_string();

    let locality =
        validate_provider_endpoint(payload.kind, &base_url, payload.allow_external_egress)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    let provider_id = Uuid::now_v7();
    let timeout_secs = payload.timeout_secs.clamp(5, 180);
    let max_response_bytes = payload
        .max_response_bytes
        .clamp(1024, MAX_ALLOWED_RESPONSE_BYTES);

    let (encrypted_api_key, api_key_masked) = match payload
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw_key) => {
            let aad = format!("llm_provider:{provider_id}:api_key");
            let envelope = state
                .vault_keypair
                .seal(raw_key.as_bytes(), aad.as_bytes())
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let serialized = serde_json::to_string(&envelope)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            (Some(serialized), Some(mask_api_key(raw_key)))
        }
        None => (None, None),
    };

    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO llm_providers (
            provider_id, name, kind, base_url, default_model, enabled, allow_external_egress,
            encrypted_api_key, api_key_masked, timeout_secs, max_response_bytes,
            openrouter_referer, openrouter_title, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
    )
    .bind(provider_id.to_string())
    .bind(name)
    .bind(payload.kind.as_str())
    .bind(&base_url)
    .bind(model)
    .bind(i64::from(payload.enabled))
    .bind(i64::from(payload.allow_external_egress))
    .bind(&encrypted_api_key)
    .bind(&api_key_masked)
    .bind(i64::try_from(timeout_secs).unwrap_or(60))
    .bind(i64::try_from(max_response_bytes).unwrap_or(2_097_152))
    .bind(&payload.openrouter_referer)
    .bind(&payload.openrouter_title)
    .bind(&now)
    .bind(&now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;

    Ok((
        StatusCode::CREATED,
        Json(ProviderConfig {
            id: provider_id,
            name: name.to_string(),
            kind: payload.kind,
            base_url,
            default_model: model.to_string(),
            enabled: payload.enabled,
            allow_external_egress: payload.allow_external_egress,
            has_api_key: encrypted_api_key.is_some(),
            api_key_masked,
            timeout_secs,
            max_response_bytes,
            openrouter_referer: payload.openrouter_referer,
            openrouter_title: payload.openrouter_title,
            locality,
        }),
    ))
}

async fn delete_provider_handler(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let res = sqlx::query("DELETE FROM llm_providers WHERE provider_id = ?1")
        .bind(&provider_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if res.rows_affected() == 0 {
        return Err((StatusCode::NOT_FOUND, "provider not found".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn audit_providers_handler(
    State(state): State<AppState>,
) -> Result<Json<Vec<EndpointSecurityFinding>>, (StatusCode, String)> {
    let findings = run_provider_security_audit(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(findings))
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

#[derive(Debug, Deserialize)]
struct SyncPushRequest {
    record_id: Uuid,
    module: ModuleId,
    entity_type: String,
    /// Expected current server version (0 when creating a brand-new record).
    expected_version: u64,
    /// Plaintext JSON/bytes sealed server-side under Hybrid PQ encryption (omitted on soft-delete).
    payload_json: Option<serde_json::Value>,
    #[serde(default)]
    delete: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct SyncPushResponse {
    record_id: Uuid,
    version: u64,
    change_seq: i64,
    deleted: bool,
}

async fn sync_push_handler(
    State(state): State<AppState>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
    Json(payload): Json<SyncPushRequest>,
) -> Result<Json<SyncPushResponse>, (StatusCode, String)> {
    // 1. Enforce module feature flags (disabled modules block writes while preserving data).
    {
        let flags = state.features.read().await;
        if !flags.is_enabled(payload.module) {
            return Err((
                StatusCode::FORBIDDEN,
                format!(
                    "module `{}` is disabled in settings",
                    payload.module.as_str()
                ),
            ));
        }
    }

    let existing = sqlx::query(
        "SELECT current_version, ciphertext_envelope
         FROM records_state
         WHERE record_id = ?1",
    )
    .bind(payload.record_id.to_string())
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let (current_version, previous_envelope): (u64, Option<String>) = match existing {
        Some(row) => {
            let v: i64 = row
                .try_get("current_version")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let prev: Option<String> = row
                .try_get("ciphertext_envelope")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            (u64::try_from(v.max(0)).unwrap_or(0), prev)
        }
        None => (0, None),
    };

    // 2. Optimistic concurrency check.
    if current_version != payload.expected_version {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "version conflict: expected {}, current server version is {current_version}",
                payload.expected_version
            ),
        ));
    }

    let next_version = current_version + 1;
    let now = Utc::now().to_rfc3339();
    let actor = Actor::User {
        device_id: caller.map_or_else(|| "unknown".into(), |c| c.0.device_id),
    };
    let actor_json = serde_json::to_string(&actor)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    // 3. Snapshot prior encrypted state into immutable record_versions before mutating.
    if let Some(prev) = previous_envelope {
        snapshot_prior_version(
            &state.db,
            &payload,
            current_version,
            &prev,
            &actor_json,
            &now,
        )
        .await?;
    }

    // 4. Encrypt new payload with Hybrid PQ envelope (or emit tombstone on soft-delete).
    let (sealed_envelope, deleted_at) =
        seal_sync_payload(&state.vault_keypair, &payload, next_version, &now)?;

    let change_seq = commit_sync_record(
        &state.db,
        &payload,
        next_version,
        sealed_envelope.as_deref(),
        &now,
        deleted_at.as_deref(),
    )
    .await?;

    Ok(Json(SyncPushResponse {
        record_id: payload.record_id,
        version: next_version,
        change_seq,
        deleted: payload.delete,
    }))
}

async fn commit_sync_record(
    db: &SqlitePool,
    payload: &SyncPushRequest,
    next_version: u64,
    sealed_envelope: Option<&str>,
    now: &str,
    deleted_at: Option<&str>,
) -> Result<i64, (StatusCode, String)> {
    sqlx::query(
        "INSERT INTO records_state (record_id, module_id, entity_type, current_version, ciphertext_envelope, updated_at, deleted_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(record_id) DO UPDATE SET
           current_version = excluded.current_version,
           ciphertext_envelope = excluded.ciphertext_envelope,
           updated_at = excluded.updated_at,
           deleted_at = excluded.deleted_at",
    )
    .bind(payload.record_id.to_string())
    .bind(payload.module.as_str())
    .bind(payload.entity_type.trim())
    .bind(i64::try_from(next_version).unwrap_or(1))
    .bind(sealed_envelope)
    .bind(now)
    .bind(deleted_at)
    .execute(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let insert_res = sqlx::query(
        "INSERT INTO sync_log (record_id, module_id, entity_type, version, ciphertext_envelope, updated_at, deleted_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )
    .bind(payload.record_id.to_string())
    .bind(payload.module.as_str())
    .bind(payload.entity_type.trim())
    .bind(i64::try_from(next_version).unwrap_or(1))
    .bind(sealed_envelope)
    .bind(now)
    .bind(deleted_at)
    .execute(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(insert_res.last_insert_rowid())
}

async fn snapshot_prior_version(
    db: &SqlitePool,
    payload: &SyncPushRequest,
    version: u64,
    prev_envelope: &str,
    actor_json: &str,
    now: &str,
) -> Result<(), (StatusCode, String)> {
    sqlx::query(
        "INSERT INTO record_versions (version_id, record_id, module_id, version_number, encrypted_snapshot, actor_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )
    .bind(Uuid::now_v7().to_string())
    .bind(payload.record_id.to_string())
    .bind(payload.module.as_str())
    .bind(i64::try_from(version).unwrap_or(0))
    .bind(prev_envelope.as_bytes())
    .bind(actor_json)
    .bind(now)
    .execute(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(())
}

fn seal_sync_payload(
    vault_keypair: &HybridKeypair,
    payload: &SyncPushRequest,
    next_version: u64,
    now: &str,
) -> Result<(Option<String>, Option<String>), (StatusCode, String)> {
    if payload.delete {
        return Ok((None, Some(now.to_string())));
    }
    let plain = serde_json::to_vec(
        payload
            .payload_json
            .as_ref()
            .unwrap_or(&serde_json::Value::Null),
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let aad = format!(
        "{}:{}:v{next_version}",
        payload.module.as_str(),
        payload.record_id
    );
    let env = vault_keypair
        .seal(&plain, aad.as_bytes())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let env_json = serde_json::to_string(&env)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((Some(env_json), None))
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Serialize, Deserialize)]
struct SecurityStatusResponse {
    server_side_encryption: CipherSuite,
    pq_key_encapsulation: &'static str,
    vault_mode: VaultPersistenceMode,
    strict_device_auth: bool,
    active_devices: i64,
    transport_recommendation: &'static str,
    soft_delete_and_versioning: bool,
    daily_vuln_monitor_enabled: bool,
    public_key_fingerprint_blake3: String,
    pq_transport_required: bool,
    pq_transport_suite: &'static str,
    active_pq_sessions: usize,
    server_identity_fingerprint_blake3: String,
    latest_vuln_scan: Option<ScanReport>,
    provider_security_findings: Vec<EndpointSecurityFinding>,
    host_binaries: Vec<HostBinaryInfo>,
}

async fn security_status_handler(
    State(state): State<AppState>,
) -> Result<Json<SecurityStatusResponse>, (StatusCode, String)> {
    let flags = state.features.read().await;
    let pk = state.vault_keypair.public_key();
    let fingerprint =
        blake3_hex(format!("{}:{}", pk.mlkem1024_ek_b64, pk.x25519_pk_b64).as_bytes());

    let active_devices: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE revoked_at IS NULL")
            .fetch_one(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let latest_scan_row = sqlx::query(
        "SELECT scanned_at, components_checked, findings_json
         FROM vuln_scans
         ORDER BY scanned_at DESC
         LIMIT 1",
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let latest_vuln_scan = match latest_scan_row {
        Some(row) => {
            let scanned_at_str: String = row
                .try_get("scanned_at")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let components_checked: i64 = row
                .try_get("components_checked")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let findings_json: String = row
                .try_get("findings_json")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let findings = serde_json::from_str(&findings_json).unwrap_or_default();
            Some(ScanReport {
                scanned_at: chrono::DateTime::parse_from_rfc3339(&scanned_at_str)
                    .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc)),
                components_checked: usize::try_from(components_checked.max(0)).unwrap_or(0),
                findings,
            })
        }
        None => None,
    };

    let provider_security_findings = run_provider_security_audit(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let host_binaries = inventory_host_binaries();
    let active_pq_sessions = state.pqt.active_session_count().await;

    Ok(Json(SecurityStatusResponse {
        server_side_encryption: CipherSuite::HybridMlKem1024X25519XChaCha20Poly1305,
        pq_key_encapsulation: "ML-KEM-1024 (FIPS 203) + X25519 Hybrid",
        vault_mode: state.vault_mode,
        strict_device_auth: !state.auth_config.allow_insecure_dev_auth,
        active_devices,
        transport_recommendation: "Tailscale WireGuard mesh + MiLife PQT v1 (ML-KEM-1024 + X25519 + ML-DSA-65 + Ed25519)",
        soft_delete_and_versioning: true,
        daily_vuln_monitor_enabled: flags.is_enabled(ModuleId::VulnMonitor),
        public_key_fingerprint_blake3: fingerprint,
        pq_transport_required: state.auth_config.require_pq_transport,
        pq_transport_suite: "ML-KEM-1024 + X25519 + ML-DSA-65 + Ed25519 + XChaCha20-Poly1305",
        active_pq_sessions,
        server_identity_fingerprint_blake3: state.pqt.identity_fingerprint_blake3(),
        latest_vuln_scan,
        provider_security_findings,
        host_binaries,
    }))
}

#[derive(Debug, Default, Deserialize)]
struct RunScanRequest {
    /// When true, skips outbound OSV.dev HTTP requests (useful in air-gapped environments or tests).
    #[serde(default)]
    offline_only: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct RunScanResponse {
    scan_report: ScanReport,
    provider_security_findings: Vec<EndpointSecurityFinding>,
}

async fn run_security_scan_handler(
    State(state): State<AppState>,
    payload: Option<Json<RunScanRequest>>,
) -> Result<Json<RunScanResponse>, (StatusCode, String)> {
    let offline_only = payload.is_some_and(|p| p.0.offline_only);
    let report = execute_and_persist_vuln_scan(&state.db, offline_only)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let provider_security_findings = run_provider_security_audit(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(RunScanResponse {
        scan_report: report,
        provider_security_findings,
    }))
}

/// Runs lockfile & host-binary vulnerability scanning (`Cargo.lock`, `web/package-lock.json`,
/// `restic`, `rclone`, `ffmpeg`, `tailscale`, `ollama`) and persists results to `SQLite`.
pub async fn execute_and_persist_vuln_scan(
    db: &SqlitePool,
    offline_only: bool,
) -> anyhow::Result<ScanReport> {
    let mut components = Vec::new();

    if let Ok(cargo_lock) = std::fs::read_to_string("Cargo.lock") {
        components.extend(parse_cargo_lock(&cargo_lock));
    }
    if let Ok(pkg_lock) = std::fs::read_to_string("web/package-lock.json")
        && let Ok(parsed) = parse_package_lock(&pkg_lock)
    {
        components.extend(parsed);
    }
    components.extend(host_binaries_to_components(&inventory_host_binaries()));

    let report = if offline_only || components.is_empty() {
        ScanReport {
            scanned_at: Utc::now(),
            components_checked: components.len(),
            findings: Vec::new(),
        }
    } else {
        let client = OsvClient::default();
        client.scan_components(&components).await?
    };

    let findings_json = serde_json::to_string(&report.findings)?;
    sqlx::query(
        "INSERT INTO vuln_scans (scan_id, scanned_at, components_checked, findings_json)
         VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(Uuid::now_v7().to_string())
    .bind(report.scanned_at.to_rfc3339())
    .bind(i64::try_from(report.components_checked).unwrap_or(0))
    .bind(findings_json)
    .execute(db)
    .await?;

    Ok(report)
}

pub(crate) async fn load_provider_configs(db: &SqlitePool) -> anyhow::Result<Vec<ProviderConfig>> {
    let rows = sqlx::query(
        "SELECT provider_id, name, kind, base_url, default_model, enabled, allow_external_egress,
                encrypted_api_key, api_key_masked, timeout_secs, max_response_bytes,
                openrouter_referer, openrouter_title
         FROM llm_providers
         ORDER BY created_at ASC",
    )
    .fetch_all(db)
    .await?;

    let mut providers = Vec::with_capacity(rows.len());
    for row in rows {
        let id_str: String = row.try_get("provider_id")?;
        let kind_str: String = row.try_get("kind")?;
        let Some(kind) = parse_provider_kind(&kind_str) else {
            continue;
        };
        let base_url: String = row.try_get("base_url")?;
        let allow_external_egress = row.try_get::<i64, _>("allow_external_egress")? != 0;
        let locality = validate_provider_endpoint(kind, &base_url, allow_external_egress)
            .unwrap_or(EndpointLocality::ExternalPublic);
        let encrypted_api_key: Option<String> = row.try_get("encrypted_api_key")?;
        let timeout_secs =
            u64::try_from(row.try_get::<i64, _>("timeout_secs")?.max(5)).unwrap_or(60);
        let max_response_bytes =
            usize::try_from(row.try_get::<i64, _>("max_response_bytes")?.max(1024))
                .unwrap_or(DEFAULT_MAX_RESPONSE_BYTES);

        providers.push(ProviderConfig {
            id: Uuid::parse_str(&id_str).unwrap_or_else(|_| Uuid::nil()),
            name: row.try_get("name")?,
            kind,
            base_url,
            default_model: row.try_get("default_model")?,
            enabled: row.try_get::<i64, _>("enabled")? != 0,
            allow_external_egress,
            has_api_key: encrypted_api_key.is_some(),
            api_key_masked: row.try_get("api_key_masked")?,
            timeout_secs,
            max_response_bytes,
            openrouter_referer: row.try_get("openrouter_referer")?,
            openrouter_title: row.try_get("openrouter_title")?,
            locality,
        });
    }

    Ok(providers)
}

async fn run_provider_security_audit(
    db: &SqlitePool,
) -> anyhow::Result<Vec<EndpointSecurityFinding>> {
    let providers = load_provider_configs(db).await?;
    let targets: Vec<ProviderAuditTarget> = providers
        .into_iter()
        .map(|p| ProviderAuditTarget {
            name: p.name,
            kind: p.kind.as_str().to_string(),
            base_url: p.base_url,
            enabled: p.enabled,
            has_api_key: p.has_api_key,
            allow_external_egress: p.allow_external_egress,
            timeout_secs: p.timeout_secs,
            max_response_bytes: p.max_response_bytes,
        })
        .collect();
    Ok(audit_llm_providers(&targets))
}

pub(crate) fn parse_module_id(s: &str) -> Option<ModuleId> {
    ModuleId::all().iter().copied().find(|m| m.as_str() == s)
}

fn parse_provider_kind(s: &str) -> Option<ProviderKind> {
    match s {
        "local_ollama" => Some(ProviderKind::LocalOllama),
        "openai_compatible" => Some(ProviderKind::OpenAiCompatible),
        "openrouter" => Some(ProviderKind::OpenRouter),
        _ => None,
    }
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

    #[tokio::test]
    async fn strict_device_auth_enforces_bootstrap_bearer_tailscale_and_revocation() {
        let state = AppState::initialize_with_options(ServerInitOptions {
            database_url: "sqlite::memory:".into(),
            auth_config: AuthConfig {
                allow_insecure_dev_auth: false,
                allowed_tailscale_user: Some("owner@tailnet.example".into()),
                ..AuthConfig::default()
            },
            vault_keyfile_path: None,
            vault_passphrase: None,
            blob_root: None,
            preview_cache_quota_bytes: None,
        })
        .await
        .expect("init strict auth state");
        let app = build_router(state);

        // 1. Missing Tailscale header -> 403 Forbidden
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/settings/features")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // 2. Correct Tailscale header but no device token -> 401 Unauthorized
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/settings/features")
                    .header("tailscale-user-login", "owner@tailnet.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 3. First-device bootstrap enrollment succeeds and returns bearer token
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/devices")
                    .header("content-type", "application/json")
                    .header("tailscale-user-login", "owner@tailnet.example")
                    .body(Body::from(
                        json!({ "name": "Pixel 9", "platform": "android" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let enrolled: RegisterDeviceResponse = serde_json::from_slice(&body).unwrap();

        // 4. Bearer token grants access
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/settings/features")
                    .header("tailscale-user-login", "owner@tailnet.example")
                    .header("authorization", format!("Bearer {}", enrolled.bearer_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 5. Revoking the device immediately invalidates its token
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/v1/devices/{}", enrolled.device.device_id))
                    .header("tailscale-user-login", "owner@tailnet.example")
                    .header("authorization", format!("Bearer {}", enrolled.bearer_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/settings/features")
                    .header("tailscale-user-login", "owner@tailnet.example")
                    .header("authorization", format!("Bearer {}", enrolled.bearer_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn openrouter_provider_seals_api_key_blocks_ssrf_and_audits_security() {
        let state = AppState::initialize("sqlite::memory:")
            .await
            .expect("init state");
        let db = state.db.clone();
        let app = build_router(state);

        // 1. SSRF / insecure HTTP endpoint is rejected at creation time
        let bad_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/llm/providers")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "name": "ssrf-attempt",
                            "kind": "openai_compatible",
                            "base_url": "http://169.254.169.254/latest/meta-data",
                            "default_model": "gpt-4o-mini",
                            "allow_external_egress": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

        // 2. Valid OpenRouter provider seals API key in PQ vault and masks it in response
        let raw_secret = "sk-or-v1-supersecretkey9876";
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/llm/providers")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "name": "openrouter-main",
                            "kind": "openrouter",
                            "default_model": "anthropic/claude-3.5-sonnet",
                            "enabled": true,
                            "allow_external_egress": true,
                            "api_key": raw_secret,
                            "openrouter_title": "MiLife Personal Hub"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body_str = String::from_utf8_lossy(&body_bytes);
        assert!(!body_str.contains(raw_secret));
        let created: ProviderConfig = serde_json::from_slice(&body_bytes).unwrap();
        assert!(created.has_api_key);
        assert_eq!(created.api_key_masked.as_deref(), Some("••••9876"));

        // 3. Raw secret must NEVER appear plaintext in SQLite
        let stored_cipher: String = sqlx::query_scalar(
            "SELECT encrypted_api_key FROM llm_providers WHERE name = 'openrouter-main'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert!(!stored_cipher.contains(raw_secret));
        assert!(stored_cipher.contains("hybrid_ml_kem1024_x25519_x_cha_cha20_poly1305"));

        // 4. Security status includes provider audit findings and offline scan works
        let scan_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/security/scan")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "offline_only": true }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(scan_resp.status(), StatusCode::OK);
        let scan_bytes = scan_resp.into_body().collect().await.unwrap().to_bytes();
        let scan_out: RunScanResponse = serde_json::from_slice(&scan_bytes).unwrap();
        assert!(
            scan_out
                .provider_security_findings
                .iter()
                .any(|f| f.check_id == "LLM-EGRESS-001")
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn sync_push_enforces_optimistic_concurrency_versioning_tombstones_and_feature_flags() {
        let state = AppState::initialize("sqlite::memory:")
            .await
            .expect("init state");
        let db = state.db.clone();
        let app = build_router(state);
        let record_id = Uuid::now_v7();

        // 1. Create v1
        let push_v1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sync/push")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "record_id": record_id,
                            "module": "notes",
                            "entity_type": "note",
                            "expected_version": 0,
                            "payload_json": { "title": "First", "body": "Hello PQ" }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(push_v1.status(), StatusCode::OK);
        let v1_resp: SyncPushResponse =
            serde_json::from_slice(&push_v1.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(v1_resp.version, 1);

        // 2. Stale expected_version=0 -> 409 Conflict
        let conflict = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sync/push")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "record_id": record_id,
                            "module": "notes",
                            "entity_type": "note",
                            "expected_version": 0,
                            "payload_json": { "title": "Stale" }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(conflict.status(), StatusCode::CONFLICT);

        // 3. Soft-delete v2 snapshots v1 into record_versions and emits tombstone
        let delete_v2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sync/push")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "record_id": record_id,
                            "module": "notes",
                            "entity_type": "note",
                            "expected_version": 1,
                            "delete": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(delete_v2.status(), StatusCode::OK);

        let version_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM record_versions WHERE record_id = ?1")
                .bind(record_id.to_string())
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(version_count, 1);

        // 4. Delta sync pull returns both changes with monotonic cursor
        let pull = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/sync/changes?since=0")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let batch: SyncBatch =
            serde_json::from_slice(&pull.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(batch.changes.len(), 2);
        assert!(batch.changes[1].meta.is_deleted());

        // 5. Disabled module blocks sync push (403) without deleting stored versions
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/v1/settings/features")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "updates": { "notes": false } }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        let blocked = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sync/push")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "record_id": Uuid::now_v7(),
                            "module": "notes",
                            "entity_type": "note",
                            "expected_version": 0,
                            "payload_json": { "title": "Blocked" }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    }
}
