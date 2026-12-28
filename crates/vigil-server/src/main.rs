//! `vigil-server` — Single-binary self-hosted Vigil control plane entrypoint.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use vigil_core::CrossCheckRules;
use vigil_server::backups::BackupDir;
use vigil_server::bootstrap::{BOOTSTRAP_TOKEN_ENV, BOOTSTRAP_TOKEN_HEADER, BootstrapToken};
use vigil_server::clock::{ServerClock, SystemServerClock};
use vigil_server::deadman::spawn_deadman_scheduler;
use vigil_server::destination::{Destination, DestinationPolicy};
use vigil_server::dns_gateway::DEFAULT_QUERIES_PER_MINUTE;
use vigil_server::email_alerts::{MAIL_ACCOUNT_ENV, MailAccount};
use vigil_server::end_dates::{DEFAULT_HEARTBEAT_RETENTION_DAYS, MIN_HEARTBEAT_RETENTION_DAYS};
use vigil_server::keys::{
    KeyError, KeySource, SERVER_KEYS_ENV, open_database, open_used_database, replace_lost_keys,
};
use vigil_server::list_fetch::{FETCH_LISTS_BY_DEFAULT, ListFetcher, spawn_list_fetcher};
use vigil_server::metrics::{METRICS_TOKEN_ENV, MetricsToken};
use vigil_server::notify::AlertDispatcher;
use vigil_server::operators::{create_operator, remove_operator};
use vigil_server::public_address::PublicAddress;
use vigil_server::usage::DEFAULT_USAGE_RETENTION_DAYS;
use vigil_server::{AppState, build_app};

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
    #[arg(long, default_value = "vigil.db", global = true)]
    db: PathBuf,

    /// Interval in seconds between dead-man's-switch sweeps.
    #[arg(long, default_value_t = 60)]
    sweep_interval_sec: u64,

    /// File holding the token that registers the first moderator. The `VIGIL_BOOTSTRAP_TOKEN`
    /// environment variable can hold it instead. With neither, the server creates and prints one.
    /// Ignored once a moderator exists.
    #[arg(long, value_name = "PATH")]
    bootstrap_token_file: Option<PathBuf>,

    /// File holding the token that `GET /api/v1/metrics` requires, sent as `Authorization: Bearer
    /// TOKEN`. The `VIGIL_METRICS_TOKEN` environment variable can hold it instead. With neither, the
    /// metrics route is off. The readiness checks at `/api/v1/health/ready` need no token.
    #[arg(long, value_name = "PATH")]
    metrics_token_file: Option<PathBuf>,

    /// File holding the server's encryption and signing keys, created for a new database. The
    /// `VIGIL_SERVER_KEYS` environment variable can hold its contents instead. With neither, the
    /// file is the database path followed by `.keys`.
    #[arg(long, value_name = "PATH", global = true)]
    key_file: Option<PathBuf>,

    /// Let alert channels use this destination although it is local, private or not encrypted.
    /// Repeat it for each one. Takes `https://HOST[:PORT]`, `http://HOST[:PORT]`,
    /// `smtps://HOST:PORT` (STARTTLS or TLS) or `smtp://HOST:PORT`, and covers only that scheme,
    /// host and port.
    #[arg(long, value_name = "ORIGIN")]
    allow_alert_destination: Vec<Destination>,

    /// JSON file with the mail account that alerts by email are sent from: `host`, `port`, `from`, and if needed
    /// `username`, `password` and `starttls`. The `VIGIL_MAIL_ACCOUNT` environment variable can hold it
    /// instead. With neither, moderators can only use mail accounts of their own.
    #[arg(long, value_name = "PATH")]
    mail_account_file: Option<PathBuf>,

    /// Address at which moderators open this server, such as `https://vigil.example.org`. The alert for an
    /// access request then links to its page. Must be https, or http for a loopback address. Without it,
    /// alerts have no link.
    #[arg(long, value_name = "URL")]
    public_address: Option<PublicAddress>,

    /// DNS queries that `/dns-query` answers per minute for one source address. Behind a reverse proxy
    /// that is the address of the proxy, so all clients share this number. 0 answers none.
    #[arg(long, value_name = "COUNT", default_value_t = DEFAULT_QUERIES_PER_MINUTE)]
    dns_queries_per_minute: u32,

    /// Days that reported time in apps is kept, from 1 to 3650. Older usage is deleted.
    #[arg(
        long,
        value_name = "DAYS",
        default_value_t = DEFAULT_USAGE_RETENTION_DAYS,
        value_parser = clap::value_parser!(u32).range(1..=3650)
    )]
    usage_retention_days: u32,

    /// Days that heartbeats are kept, from 30 to 3650. Older ones are deleted, except the latest of each device. Silent
    /// periods stay.
    #[arg(
        long,
        value_name = "DAYS",
        default_value_t = DEFAULT_HEARTBEAT_RETENTION_DAYS,
        value_parser = clap::value_parser!(u32).range(i64::from(MIN_HEARTBEAT_RETENTION_DAYS)..=3650)
    )]
    heartbeat_retention_days: u32,

    /// File of rules that compare the signals of a device, in the shape of
    /// `data/cross-check-rules.toml`. Without it, the rules built into the server apply.
    #[arg(long, value_name = "PATH")]
    cross_check_rules: Option<PathBuf>,

    /// Directory in which `vigil-backup` keeps copies of the database, such as `/var/backups/vigil-server`.
    /// The console then tells moderators how old the newest one is. The server reads the names, sizes and
    /// times of the files, never their content. Without it, the console says that no backup is known.
    #[arg(long, value_name = "PATH")]
    backup_dir: Option<PathBuf>,

    /// Fetch the recommended lists of sites once a week, from their publishers and over HTTPS, and make one list of
    /// them for everybody. The publishers see the address of this server, and nothing about a user. Devices use the
    /// list only if their signed rules name it. With `false` the server contacts none of them.
    #[arg(
        long,
        value_name = "true|false",
        action = clap::ArgAction::Set,
        default_value_t = FETCH_LISTS_BY_DEFAULT
    )]
    fetch_lists: bool,

    /// Without a command, run the server.
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Give a primary moderator to a user whom no moderator may act for, then exit.
    ///
    /// Refused if the user has a moderator with an acting role. The server may keep running.
    AssignPrimary {
        /// ID of the user (`usr_...`).
        #[arg(long)]
        user: String,

        /// ID of a registered moderator (`mod_...`).
        #[arg(long)]
        moderator: String,
    },

    /// Create an account for somebody who runs this server, write its password to a new file, then exit.
    ///
    /// The account signs in at `/operator` and sees only how the server is doing: nobody's records. The server may
    /// keep running.
    CreateOperator {
        /// Name to sign in with: letters, digits, dots, hyphens and underscores.
        #[arg(long)]
        name: String,

        /// New file for the password, which only its owner can read. Delete it after signing in.
        #[arg(long)]
        password_file: PathBuf,
    },

    /// Remove the account of somebody who runs this server and end their sessions, then exit.
    ///
    /// Also for a lost password: remove the account, then create it again. The server may keep running.
    RemoveOperator {
        /// Name that the account signs in with.
        #[arg(long)]
        name: String,
    },

    /// Move the database to other keys because its own are lost, then exit. Stop the server first.
    ///
    /// Uses the key file if there is one, and creates it otherwise. Moderators then have to save
    /// their alert channels again, and every device has to be enrolled again.
    ReplaceLostKeys,
}

fn run_command(
    command: &Command,
    db_path: &Path,
    key_source: &KeySource,
    now: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        Command::AssignPrimary { user, moderator } => {
            assign_primary(db_path, key_source, user, moderator, now)?;
            println!("{moderator} is now the primary moderator of {user}");
        }
        Command::CreateOperator {
            name,
            password_file,
        } => {
            let db = open_used_database(db_path, key_source)?;
            let id = create_operator(&db, name, password_file, now)?;
            eprintln!(
                "Created {id}. Sign in at /operator as {name}. The password is in {}. Delete that file after signing in.",
                password_file.display()
            );
        }
        Command::RemoveOperator { name } => {
            let db = open_used_database(db_path, key_source)?;
            let id = remove_operator(&db, name, now)?;
            println!("Removed {id} and ended its sessions");
        }
        Command::ReplaceLostKeys => match replace_lost_keys(db_path, key_source, now)? {
            Some(done) => println!(
                "The database now belongs to the {key_source}.\n\
                 Alert channels that get no alerts until they are saved again: {}\n\
                 Devices to enroll again, unless they were enrolled with these keys: {}",
                done.unusable_alert_channels, done.stranded_devices
            ),
            None => println!("The {key_source} already matches the database. Nothing was changed."),
        },
    }
    Ok(())
}

fn assign_primary(
    db_path: &Path,
    key_source: &KeySource,
    user: &str,
    moderator: &str,
    now: u64,
) -> Result<(), KeyError> {
    let db = open_used_database(db_path, key_source)?;
    db.assign_missing_primary(moderator, user, now)?;
    db.append_audit_log(
        "operator",
        "vigil-server",
        "MODERATOR_ASSIGNED",
        Some(user),
        &serde_json::json!({ "moderator_id": moderator, "role": "primary" }),
        now,
    )?;
    Ok(())
}

/// Tell the operator the generated token that registers the first moderator.
fn print_bootstrap_token(token: &str) {
    // Not a log event: `RUST_LOG` could hide it, and nothing could register without it.
    eprintln!(
        "\nNo moderator exists yet. Registering the first one needs this bootstrap token:\n\n  \
         {token}\n\n\
         Open the web console and choose \"Create your account with a setup token\", or send the token in\n\
         the {BOOTSTRAP_TOKEN_HEADER} header of POST /api/v1/mod/register.\n\
         It stops working once a moderator is registered, and a restart before then replaces it.\n"
    );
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
    let key_source =
        KeySource::from_operator(std::env::var_os(SERVER_KEYS_ENV), args.key_file, &args.db)
            .map_err(|err| err.to_string())?;
    let now = SystemServerClock.now_unix_ts();
    if let Some(command) = &args.command {
        run_command(command, &args.db, &key_source, now).map_err(|err| err.to_string())?;
        return Ok(());
    }
    let rules = load_cross_check_rules(args.cross_check_rules.as_deref())?;
    let (db, server_keypair) =
        open_database(&args.db, &key_source, now).map_err(|err| err.to_string())?;
    let mut state = AppState::new(db)
        .with_cross_check_rules(rules)
        .with_server_keypair(server_keypair)
        .with_dns_queries_per_minute(args.dns_queries_per_minute)
        .with_usage_retention_days(args.usage_retention_days)
        .with_heartbeat_retention_days(args.heartbeat_retention_days);
    if let Some(token) = MetricsToken::from_operator(
        std::env::var_os(METRICS_TOKEN_ENV),
        args.metrics_token_file.as_deref(),
    )
    .map_err(|err| err.to_string())?
    {
        state = state.with_metrics_token(token);
    }
    if let Some(address) = args.public_address {
        state = state.with_public_address(address);
    }
    if let Some(dir) = args.backup_dir {
        state = state.with_backup_dir(BackupDir::new(dir));
    }
    if args.fetch_lists {
        state = state.with_list_fetcher(ListFetcher::bundled()?);
    }
    let mail_account = MailAccount::from_operator(
        std::env::var_os(MAIL_ACCOUNT_ENV),
        args.mail_account_file.as_deref(),
    )
    .map_err(|err| err.to_string())?;
    state.dispatcher = AlertDispatcher::new()
        .with_destinations(DestinationPolicy::new(args.allow_alert_destination))
        .with_mail_account(mail_account);
    let mut generated_token = None;
    if state.db.count_moderators()? == 0 {
        let supplied = BootstrapToken::from_operator(
            std::env::var_os(BOOTSTRAP_TOKEN_ENV),
            args.bootstrap_token_file.as_deref(),
        )
        .map_err(|err| err.to_string())?;
        let token = supplied.unwrap_or_else(|| {
            let (token, text) = BootstrapToken::generate();
            generated_token = Some(text);
            token
        });
        state = state.with_bootstrap_token(token);
    }
    let state = Arc::new(state);
    // Now, so that a wrong directory is in the log at the start and not only once a moderator looks.
    let first_look = Arc::clone(&state);
    tokio::spawn(async move { first_look.last_backup().await });

    let scheduler = spawn_deadman_scheduler(
        Arc::clone(&state),
        Duration::from_secs(args.sweep_interval_sec.max(5)),
    );

    let list_fetcher = state
        .list_fetcher
        .clone()
        .map(|fetcher| spawn_list_fetcher(Arc::clone(&state), fetcher));

    let listener = TcpListener::bind(args.listen).await?;
    tracing::info!(
        listen = %listener.local_addr()?,
        db = %args.db.display(),
        "vigil-server listening"
    );

    if let Some(token) = generated_token {
        print_bootstrap_token(&token);
    }

    let dispatcher = state.dispatcher.clone();
    let app = build_app(state).into_make_service_with_connect_info::<SocketAddr>();
    tokio::select! {
        served = axum::serve(listener, app) => served?,
        () = stop_requested() => tracing::info!("stopping: finishing the alerts under way"),
    }
    scheduler.abort();
    if let Some(list_fetcher) = list_fetcher {
        list_fetcher.abort();
    }
    dispatcher.stop().await;
    Ok(())
}

/// Wait for Ctrl-C or, on Unix, `SIGTERM`.
async fn stop_requested() {
    let interrupt = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                () = interrupt => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    interrupt.await;
}

/// The rules in `path`, or the bundled ones without it.
fn load_cross_check_rules(path: Option<&Path>) -> Result<CrossCheckRules, String> {
    let Some(path) = path else {
        return Ok(CrossCheckRules::bundled());
    };
    let text = std::fs::read_to_string(path).map_err(|err| {
        format!(
            "could not read the cross-check rules in {}: {err}. Fix the path given to \
             --cross-check-rules, or leave the option out to use the built-in rules.",
            path.display()
        )
    })?;
    CrossCheckRules::from_toml(&text).map_err(|err| {
        format!(
            "the cross-check rules in {} were refused: {err}. Compare the file with \
             data/cross-check-rules.toml.",
            path.display()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_are_fetched_unless_the_operator_says_no() {
        let fetches = |options: &[&str]| {
            let line = ["vigil-server"].iter().chain(options);
            Args::try_parse_from(line).map(|args| args.fetch_lists)
        };
        assert!(fetches(&[]).expect("no options"));
        assert!(fetches(&["--fetch-lists", "true"]).expect("on"));
        assert!(!fetches(&["--fetch-lists", "false"]).expect("off"));
        assert!(!fetches(&["--fetch-lists=false"]).expect("off"));
        // Nobody should think that they turned it off when they did not.
        for unclear in ["--fetch-lists", "--fetch-lists=no", "--no-fetch-lists"] {
            assert!(fetches(&[unclear]).is_err(), "{unclear}");
        }
    }
}
