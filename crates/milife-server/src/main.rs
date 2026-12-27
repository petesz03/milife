use milife_server::{
    AppState, AuthConfig, ServerInitOptions, build_router, execute_and_persist_vuln_scan,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "milife_server=info,tower_http=info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let database_url = std::env::var("MILIFE_DATABASE_URL")
        .unwrap_or_else(|_| "sqlite://data/milife.db?mode=rwc".into());
    if database_url.starts_with("sqlite://data/") {
        std::fs::create_dir_all("data")?;
    }

    let bind_addr: SocketAddr = std::env::var("MILIFE_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8443".into())
        .parse()?;

    let allow_insecure_dev_auth = std::env::var("MILIFE_ALLOW_INSECURE_DEV_AUTH")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let require_pq_transport = std::env::var("MILIFE_REQUIRE_PQ_TRANSPORT")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let allow_direct_mcp = std::env::var("MILIFE_ALLOW_DIRECT_MCP")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let allowed_tailscale_user = std::env::var("MILIFE_ALLOWED_TAILSCALE_USER")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let vault_keyfile_path = Some(PathBuf::from(
        std::env::var("MILIFE_VAULT_KEYFILE").unwrap_or_else(|_| "data/vault.key.json".into()),
    ));
    let vault_passphrase = std::env::var("MILIFE_VAULT_PASSPHRASE")
        .ok()
        .filter(|s| !s.is_empty());

    let blob_root = Some(PathBuf::from(
        std::env::var("MILIFE_BLOB_ROOT").unwrap_or_else(|_| "data/storage".into()),
    ));

    let state = AppState::initialize_with_options(ServerInitOptions {
        database_url,
        auth_config: AuthConfig {
            allow_insecure_dev_auth,
            allowed_tailscale_user,
            require_pq_transport,
            allow_direct_mcp,
        },
        vault_keyfile_path,
        vault_passphrase,
        blob_root,
        preview_cache_quota_bytes: None,
    })
    .await?;

    // Background daily vulnerability scanner (24h interval).
    let scan_db = state.db.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_hours(24));
        loop {
            interval.tick().await;
            match execute_and_persist_vuln_scan(&scan_db, false).await {
                Ok(report) => tracing::info!(
                    components_checked = report.components_checked,
                    findings = report.findings.len(),
                    "Completed scheduled daily vulnerability scan"
                ),
                Err(err) => tracing::warn!(%err, "Scheduled daily vulnerability scan failed"),
            }
        }
    });

    let app = build_router(state);

    tracing::info!(
        %bind_addr,
        strict_device_auth = !allow_insecure_dev_auth,
        "Starting MiLife hub server (bind to Tailscale interface in production)"
    );
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
