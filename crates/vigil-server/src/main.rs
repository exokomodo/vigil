//! `vigil-server` — Single-binary self-hosted Vigil control plane entrypoint.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use tokio::net::TcpListener;
use vigil_server::db::Database;
use vigil_server::deadman::spawn_deadman_scheduler;
use vigil_server::{AppState, build_app, generate_master_key};

#[derive(Debug, Parser)]
#[command(
    name = "vigil-server",
    version,
    about = "Self-hosted Vigil control plane, dead-man's-switch scheduler, and web portal"
)]
struct Args {
    /// Address and port to bind HTTP server.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: SocketAddr,

    /// Path to the `SQLite` WAL database file.
    #[arg(long, default_value = "vigil.db")]
    db: PathBuf,

    /// Interval in seconds between dead-man's-switch sweeps.
    #[arg(long, default_value_t = 60)]
    sweep_interval_sec: u64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "vigil_server=info".into()),
        )
        .init();

    let args = Args::parse();
    let master_key = generate_master_key();
    let db = Database::open(&args.db, master_key)?;
    let state = Arc::new(AppState::new(db));

    let _scheduler = spawn_deadman_scheduler(
        Arc::clone(&state),
        Duration::from_secs(args.sweep_interval_sec.max(5)),
    );

    let listener = TcpListener::bind(args.listen).await?;
    tracing::info!(
        listen = %listener.local_addr()?,
        db = %args.db.display(),
        "vigil-server listening"
    );

    axum::serve(listener, build_app(state)).await?;
    Ok(())
}
