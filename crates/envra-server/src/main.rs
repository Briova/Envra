use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use envra_server::{build_router, init_sqlite_pool, AppState};
use tokio::sync::RwLock;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse()?))
        .init();

    let data_dir = std::env::var("ENVRA_DATA_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "./data".to_string());
    std::fs::create_dir_all(&data_dir)?;
    envra_server::set_blob_data_dir(&data_dir);
    let db_path = format!("{}/envra_server.db", data_dir.trim_end_matches('/'));
    let bind_raw = std::env::var("ENVRA_BIND")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            ["ENVRA_PORT", "PORT"]
                .into_iter()
                .filter_map(|name| std::env::var(name).ok())
                .find(|value| !value.trim().is_empty())
                .map(|p| format!("0.0.0.0:{}", p.trim()))
        })
        .unwrap_or_else(|| "0.0.0.0:8080".to_string());
    let bind_addr: SocketAddr = bind_raw.parse()?;

    let db = init_sqlite_pool(&db_path).await?;
    let setup_token = envra_server::admin::ensure_first_boot_setup(&db).await?;
    // Background retention cleanup (consumed KeyPackages, acked Welcomes, expired sessions/pairings)
    let cleanup_db = db.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            interval.tick().await;
            envra_server::cleanup_expired_relay_data(&cleanup_db).await;
        }
    });
    let state = AppState {
        db,
        ws_hub: Arc::new(RwLock::new(HashMap::new())),
    };
    let app = build_router(state);

    tracing::info!(
        "envra-server listening on http://{} (mode={})",
        bind_addr,
        envra_server::admin::server_mode()
    );
    if envra_server::admin::server_mode() == "self_hosted" {
        let public_url = std::env::var("ENVRA_PUBLIC_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("http://localhost:{}", bind_addr.port()));
        let base = public_url.trim_end_matches('/');
        if let Some(token) = setup_token {
            tracing::info!("================================================================");
            tracing::info!("FIRST-BOOT ADMIN SETUP REQUIRED");
            tracing::info!("Open in browser: {}/admin", base);
            tracing::info!("One-time setup token: {}", token);
            tracing::info!("================================================================");
        } else {
            tracing::info!("Admin Console: {}/admin", base);
        }
    }
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
