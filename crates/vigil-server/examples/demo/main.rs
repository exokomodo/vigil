//! Demo server, seed data and simulated device. See `docs/demo.md`.
//!
//! An example rather than a `vigilctl` command or a server flag, so that none of it, public
//! signing keys included, is compiled into a released binary.

mod client;
mod seed;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use vigil_server::bootstrap::BootstrapToken;
use vigil_server::db::Database;
use vigil_server::deadman::spawn_deadman_scheduler;
use vigil_server::operators::create_operator;
use vigil_server::{AppState, generate_master_key, spawn_http_server};

use crate::client::{Api, OPERATOR_NAME, Result, unix_now};

#[derive(Debug, Parser)]
#[command(name = "demo", about = "Try the Vigil server with realistic data")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run a server with an in-memory database and seed it.
    Up {
        /// Loopback port to listen on (0 picks a free one).
        #[arg(long, default_value_t = 8080)]
        port: u16,
    },
    /// Seed a freshly started server.
    Seed(SeedArgs),
    /// Send signed heartbeats until stopped.
    Device(DeviceArgs),
}

#[derive(Debug, Args)]
struct Target {
    /// Base URL of a server on this machine.
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    url: String,
}

#[derive(Debug, Args)]
struct SeedArgs {
    #[command(flatten)]
    target: Target,
    /// File holding the token that the server was started with.
    #[arg(long, value_name = "PATH")]
    bootstrap_token_file: PathBuf,
    /// File holding the password of the operator account named "operator".
    #[arg(long, value_name = "PATH")]
    operator_password_file: PathBuf,
}

#[derive(Debug, Args)]
struct DeviceArgs {
    #[command(flatten)]
    target: Target,
    /// Seconds between heartbeats.
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..))]
    interval_sec: u64,
    /// Seconds of silence before the device counts as missing (set when it first enrolls).
    #[arg(long, default_value_t = 20)]
    grace_sec: u64,
    /// Report a switched-off firewall with every heartbeat.
    #[arg(long)]
    tamper: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Up { port } => up(port).await,
        Command::Seed(args) => {
            let token = read_line(&args.bootstrap_token_file)?;
            let operator_password = read_line(&args.operator_password_file)?;
            let api = Api::new(&args.target.url)?;
            println!("{}", seed::seed(&api, &token, &operator_password).await?);
            Ok(())
        }
        Command::Device(args) => run_device(&args).await,
    }
}

fn read_line(path: &Path) -> Result<String> {
    let text = std::fs::read_to_string(path)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    Ok(text.trim().to_owned())
}

async fn up(port: u16) -> Result<()> {
    let db = Database::open_in_memory(generate_master_key())?;
    let directory = tempfile::tempdir()?;
    let password_file = directory.path().join("operator-password");
    create_operator(&db, OPERATOR_NAME, &password_file, unix_now())?;
    let operator_password = read_line(&password_file)?;
    drop(directory);
    let (token, token_text) = BootstrapToken::generate();
    let state = Arc::new(AppState::new(db).with_bootstrap_token(token));
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let (bound, server) = spawn_http_server(Arc::clone(&state), addr)
        .await
        .map_err(|err| format!("cannot listen on {addr}: {err}"))?;
    let _scheduler = spawn_deadman_scheduler(state, Duration::from_secs(5));

    println!("Bootstrap token, used up by the seed: {token_text}");
    println!("Seeding http://{bound}, which takes a few seconds...");
    let api = Api::new(&format!("http://{bound}"))?;
    let seeded = seed::seed(&api, &token_text, &operator_password).await?;
    println!("\n{seeded}\nPress Ctrl-C to stop the server; its data goes with it.");
    server.await?;
    Ok(())
}

async fn run_device(args: &DeviceArgs) -> Result<()> {
    let api = Api::new(&args.target.url)?;
    let mut device = seed::simulated_device(&api, args.interval_sec, args.grace_sec).await?;
    println!(
        "{} sends a heartbeat every {}s. Press Ctrl-C to make it go dark.",
        device.id(),
        args.interval_sec,
    );
    loop {
        let seq = seed::beat(&mut device, args.tamper).await?;
        println!("heartbeat #{seq} accepted");
        tokio::time::sleep(Duration::from_secs(args.interval_sec)).await;
    }
}
