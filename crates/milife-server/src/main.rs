use milife_server::{AppState, build_router};
use std::net::SocketAddr;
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

    let state = AppState::initialize(&database_url).await?;
    let app = build_router(state);

    tracing::info!(%bind_addr, "Starting MiLife hub server (bind to Tailscale interface in production)");
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
