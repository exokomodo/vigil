//! `vigil-server` — Single-binary self-hosted Vigil control plane entrypoint.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use tokio::net::TcpListener;
use vigil_core::{CrossCheckRules, RemovalStarter};
use vigil_server::ally_deletion;
use vigil_server::apns::{APPLE_PUSH_ENDPOINT, ApplePush, CertificateState, PushCertificateError};
use vigil_server::backups::BackupDir;
use vigil_server::bootstrap::{BOOTSTRAP_TOKEN_ENV, BOOTSTRAP_TOKEN_HEADER, BootstrapToken};
use vigil_server::clock::{ServerClock, SystemServerClock};
use vigil_server::db::{AllyObstacle, Database, DbError, Obstacle, RecordDeletion};
use vigil_server::deadman::spawn_deadman_scheduler;
use vigil_server::destination::{Destination, DestinationPolicy};
use vigil_server::dns_gateway::DEFAULT_QUERIES_PER_MINUTE;
use vigil_server::email_alerts::{MAIL_ACCOUNT_ENV, MailAccount};
use vigil_server::end_dates::{
    DEFAULT_ENTRY_RETENTION_DAYS, DEFAULT_HEARTBEAT_RETENTION_DAYS, MIN_ENTRY_RETENTION_DAYS,
    MIN_HEARTBEAT_RETENTION_DAYS,
};
use vigil_server::holds::{
    EndStatements, Hold, HoldKind, HoldSetter, confirm_as_operator, end_as_operator,
    list_as_operator, set_as_operator,
};
use vigil_server::keys::{
    KeyError, KeySource, SERVER_KEYS_ENV, open_database, open_used_database, replace_lost_keys,
};
use vigil_server::list_fetch::{FETCH_LISTS_BY_DEFAULT, ListFetcher, spawn_list_fetcher};
use vigil_server::metrics::{METRICS_TOKEN_ENV, MetricsToken};
use vigil_server::moderator_password::create_recovery_code;
use vigil_server::notify::AlertDispatcher;
use vigil_server::operators::{create_operator, remove_operator};
use vigil_server::public_address::PublicAddress;
use vigil_server::record_deletion::{AskError, DeletionLists, ask, cancel};
use vigil_server::record_deletion_routes::LAWYER_NOTE;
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

    /// File holding the token that creates the operator of a new server. The `VIGIL_BOOTSTRAP_TOKEN`
    /// environment variable can hold it instead. With neither, the server creates and prints one.
    /// Ignored once there is an operator or a moderator.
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

    /// Days that events, check-ins, answered requests and suggestions, and most log entries are kept, from 180 to 3650.
    /// Older ones are deleted. For this and the two options before, a shorter time applies 14 days after the start with it,
    /// and everybody is told.
    #[arg(
        long,
        value_name = "DAYS",
        default_value_t = DEFAULT_ENTRY_RETENTION_DAYS,
        value_parser = clap::value_parser!(u32).range(i64::from(MIN_ENTRY_RETENTION_DAYS)..=3650)
    )]
    entry_retention_days: u32,

    /// File of rules that compare the signals of a device, in the shape of
    /// `data/cross-check-rules.toml`. Without it, the rules built into the server apply.
    #[arg(long, value_name = "PATH")]
    cross_check_rules: Option<PathBuf>,

    /// Directory in which `vigil-backup` keeps copies of the database, such as `/var/backups/vigil-server`.
    /// The console then tells moderators how old the newest one is. The server reads the names, sizes and
    /// times of the files, never the content of a copy. Without it, the console says that no backup is known.
    /// The server also saves the list of deleted records there, so it has to be able to write to it.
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

    #[command(flatten)]
    apns: ApnsOptions,

    /// Without a command, run the server.
    #[command(subcommand)]
    command: Option<Command>,
}

/// The push certificate that wakes managed Apple devices.
#[derive(Debug, clap::Args)]
struct ApnsOptions {
    /// PEM file with the Apple MDM push certificate, which wakes managed Apple devices when a command waits for them.
    /// Needs `--apns-key`. The server reads it at the start and never stores it. Without it, managed Apple devices get
    /// commands only when they check in for another reason.
    #[arg(long = "apns-cert", value_name = "PATH")]
    cert: Option<PathBuf>,

    /// PEM file with the private key of the certificate in `--apns-cert`.
    #[arg(long = "apns-key", value_name = "PATH")]
    key: Option<PathBuf>,

    /// Address of Apple's push service. Must be https, or http for a loopback address.
    #[arg(long = "apns-endpoint", value_name = "URL", default_value = APPLE_PUSH_ENDPOINT)]
    endpoint: String,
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

    /// Stop every deletion of one person's record, because of a court case, an investigation or an order, then exit.
    ///
    /// It has no end date. The server may keep running. A copy in the backups is not covered: take one backup out of the
    /// rotation by hand.
    SetHold {
        /// ID of the person (`usr_...`).
        #[arg(long)]
        user: String,

        /// `case` is shown to the person and all their allies. `order` is told to nobody: use it if an order forbids
        /// telling.
        #[arg(long, value_enum)]
        kind: OperatorHoldKind,
    },

    /// List holds, also those that the person or their allies are not told about, then exit.
    ///
    /// Do not show the list to anybody. A hold that the person set is hidden from their allies for a reason.
    ListHolds {
        /// Only those of this person (`usr_...`).
        #[arg(long)]
        user: Option<String>,
    },

    /// Answer that a hold you set is still needed, then exit. Without an answer it stays as well.
    KeepHold {
        /// ID of the hold (`hld_...`).
        #[arg(long)]
        id: String,
    },

    /// End a hold, then exit. Nothing is deleted for 30 days after that.
    EndHold {
        /// ID of the hold (`hld_...`).
        #[arg(long)]
        id: String,

        /// Say that you read the order and that it no longer applies. A hold of the kind `order` needs this.
        #[arg(long)]
        order_has_ended: bool,

        /// Say that the person asked you to end their own hold because they lost its code.
        #[arg(long)]
        person_lost_code: bool,
    },

    /// Ask for the deletion of everything about one person who cannot do it on their page, then exit.
    ///
    /// The same rules as on the page: every device is released, no hold is on, all allies are told at once, and nothing is
    /// deleted for 14 days. The server has to be running to tell them and to delete. A lawyer has to look at this before
    /// anybody outside the household that develops Vigil uses it.
    DeleteRecord {
        /// ID of the person (`usr_...`).
        #[arg(long)]
        user: String,

        /// Say that there is no court case and no investigation about this person, and that you expect none.
        #[arg(long)]
        no_court_case: bool,
    },

    /// Cancel a deletion that waits, also one that the person asked for, then exit.
    CancelDeletion {
        /// ID of the person (`usr_...`).
        #[arg(long)]
        user: String,
    },

    /// Ask for the deletion of the account of an ally who does not answer, then exit.
    ///
    /// The same rules as in the console: the ally may act for nobody, no device trusts their key, and they keep no passcode.
    /// They, the other allies and the people whom they help are told, and nothing is deleted for 14 days. The server has to
    /// be running to tell them and to delete.
    DeleteAlly {
        /// Email address with which the ally signs in.
        #[arg(long)]
        email: String,

        /// Say that there is no court case and no investigation about anybody whom this ally helped, and that you expect none.
        #[arg(long)]
        no_court_case: bool,
    },

    /// Cancel the deletion of the account of an ally, also one that the ally asked for, then exit.
    CancelAllyDeletion {
        /// Email address with which the ally signs in.
        #[arg(long)]
        email: String,
    },

    /// Create a code with which a moderator who lost both their password and their signing key sets a new
    /// password, then exit.
    ///
    /// The server has to be running: the code starts to work 24 hours after it has alerted the moderator and
    /// everybody who shares a user with them. The code is printed once and ends after 3 days.
    CreateRecoveryCode {
        /// Email address that the moderator signs in with.
        #[arg(long)]
        email: String,
    },

    /// Move the database to other keys because its own are lost, then exit. Stop the server first.
    ///
    /// Uses the key file if there is one, and creates it otherwise. Moderators then have to save
    /// their alert channels again, and every device has to be enrolled again.
    ReplaceLostKeys,
}

/// The kinds of hold that whoever runs the server can set.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum OperatorHoldKind {
    Case,
    Order,
}

fn run_command(
    command: &Command,
    db_path: &Path,
    key_source: &KeySource,
    now: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let open = || open_used_database(db_path, key_source);
    match command {
        Command::AssignPrimary { user, moderator } => {
            assign_primary(db_path, key_source, user, moderator, now)?;
            println!("{moderator} is now the primary moderator of {user}");
        }
        Command::CreateOperator {
            name,
            password_file,
        } => {
            let db = open()?;
            let id = create_operator(&db, name, password_file, now)?;
            eprintln!(
                "Created {id}. Sign in at /operator as {name}. The password is in {}. Delete that file after signing in.",
                password_file.display()
            );
        }
        Command::RemoveOperator { name } => {
            let db = open()?;
            let id = remove_operator(&db, name, now)?;
            println!("Removed {id} and ended its sessions");
        }
        Command::SetHold { user, kind } => {
            let db = open()?;
            set_hold(&db, user, *kind, now)?;
        }
        Command::ListHolds { user } => {
            let db = open()?;
            let holds = list_as_operator(&db, user.as_deref(), now)?;
            println!("{} holds, with those that ended", holds.len());
            for hold in &holds {
                println!("{}", hold_line(&db, hold, now)?);
            }
        }
        Command::KeepHold { id } => {
            let db = open()?;
            confirm_as_operator(&db, id, now)?;
            println!("{id} stays. The next question comes in 90 days.");
        }
        Command::EndHold {
            id,
            order_has_ended,
            person_lost_code,
        } => {
            let db = open()?;
            let statements = EndStatements {
                order_has_ended: *order_has_ended,
                person_lost_code: *person_lost_code,
            };
            end_as_operator(&db, id, statements, now)?;
            println!("Ended {id}. Nothing is deleted for 30 days, or while another hold is on.");
        }
        Command::DeleteRecord {
            user,
            no_court_case,
        } => {
            if !no_court_case {
                return Err(ASK_ABOUT_A_CASE.into());
            }
            delete_record(&open()?, user, now)?;
        }
        Command::CancelDeletion { user } => {
            let db = open()?;
            cancel(&db, user, RemovalStarter::Operator, now)?;
            println!(
                "Cancelled. Nothing was deleted. The running server tells everybody that the deletion was called off, and \
                 not by whom."
            );
        }
        Command::DeleteAlly {
            email,
            no_court_case,
        } => delete_ally(&open()?, email, *no_court_case, now)?,
        Command::CancelAllyDeletion { email } => cancel_ally_deletion(&open()?, email, now)?,
        Command::CreateRecoveryCode { email } => {
            let db = open()?;
            let code = create_recovery_code(&db, email, now)?;
            println!("{code}");
            eprintln!(
                "Give this code to the moderator in person. They enter it in the console under \
                 \"Forgot your password?\".\n\
                 It starts to work 24 hours after the running server has sent alerts about it, and ends \
                 3 days from now. Until it is used, the moderator can cancel it by changing their \
                 password. The user and the other moderators can see that you created it."
            );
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

/// Set a hold on the record of `user`, and print what it means.
fn set_hold(db: &Database, user: &str, kind: OperatorHoldKind, now: u64) -> Result<(), DbError> {
    let (kind, told) = match kind {
        OperatorHoldKind::Case => (
            HoldKind::Case,
            "The person sees it on their page, and all their allies get an alert.",
        ),
        OperatorHoldKind::Order => (
            HoldKind::Order,
            "Nobody is told about it. Read the order before you tell anybody.",
        ),
    };
    let hold = set_as_operator(db, user, kind, now)?;
    println!(
        "Set {}. Nothing of this person's record is deleted from now on.\n{told}\n\
         Backups run out all the same: copy one to another place now, by hand.\n\
         Set this hold again if you ever restore a backup from before today.",
        hold.id
    );
    Ok(())
}

const ASK_ABOUT_A_CASE: &str = "nothing was asked for. If there is a court case or an investigation about this person, or \
     you are not sure, delete nothing, set a hold with set-hold and ask a lawyer. If you are sure that there is none and \
     expect none, run the same command with --no-court-case";

/// Ask for the deletion of the record of `user`, and print what happens next.
fn delete_record(db: &Database, user: &str, now: u64) -> Result<(), Box<dyn std::error::Error>> {
    let deletion = ask_as_operator(db, user, now)?;
    println!(
        "Asked. This person's record is deleted on {} at the earliest, by the running server. Time in which it is off does \
         not count.\n\
         All their allies who have alerts switched on get a message now, and the person too if the server has a mail account and \
         their address. The others see it when they sign in.\n\
         To cancel: cancel-deletion --user {user}\n\
         Copies of the database keep the record until they are deleted. vigil-backup does that after 30 days.\n\
         {LAWYER_NOTE}",
        db.utc_date(deletion.due_at)?
    );
    Ok(())
}

/// Ask for a deletion as whoever runs the server, or say everything that stands in the way.
fn ask_as_operator(db: &Database, user: &str, now: u64) -> Result<RecordDeletion, String> {
    ask(db, user, RemovalStarter::Operator, now).map_err(|err| match err {
        AskError::Refused(obstacles) => {
            let lines: Vec<String> = obstacles
                .into_iter()
                .map(|obstacle| match obstacle {
                    // Only the operator may know of every hold.
                    Obstacle::Hold => format!(
                        "{}. See list-holds, and do not show that list to anybody",
                        obstacle.text()
                    ),
                    _ => obstacle.text().to_owned(),
                })
                .collect();
            format!("nothing was asked for:\n- {}", lines.join("\n- "))
        }
        AskError::Db(err) => err.to_string(),
    })
}

const ASK_ABOUT_A_CASE_OF_AN_ALLY: &str = "nothing was asked for. If there is a court case or an investigation about \
     anybody whom this ally helped, or you are not sure, delete nothing and ask a lawyer. If you are sure that there is none \
     and expect none, run the same command with --no-court-case";

fn ally_with(db: &Database, email: &str) -> Result<String, DbError> {
    db.get_moderator_by_email(email)?
        .map(|ally| ally.id)
        .ok_or_else(|| DbError::NotFound("no moderator has this email address".to_owned()))
}

/// Ask for the deletion of the account of an ally, and print what happens next.
fn delete_ally(
    db: &Database,
    email: &str,
    no_court_case: bool,
    now: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    if !no_court_case {
        return Err(ASK_ABOUT_A_CASE_OF_AN_ALLY.into());
    }
    let id = ally_with(db, email)?;
    let deletion = ally_deletion::ask(db, &id, RemovalStarter::Operator, now).map_err(|err| {
        let ally_deletion::AskError::Refused(obstacles) = err else {
            return err.to_string();
        };
        let lines: Vec<String> = obstacles
            .into_iter()
            .map(|found| {
                let mut line = found.what.text().to_owned();
                if !found.user_ids.is_empty() {
                    line = format!("{line} ({})", found.user_ids.join(", "));
                }
                // Only the operator may know of every hold.
                if found.what == AllyObstacle::Hold {
                    line.push_str(". See list-holds, and do not show that list to anybody");
                }
                line
            })
            .collect();
        format!("nothing was asked for:\n- {}", lines.join("\n- "))
    })?;
    println!(
        "Asked. The account is deleted on {} at the earliest, by the running server. Time in which it is off does not count.\n\
         The ally and the other allies who have alerts switched on get a message now. With a mail account, the server also writes \
         to the ally and to the people whom they help.\n\
         To cancel: cancel-ally-deletion --email with the same address\n\
         {LAWYER_NOTE}",
        db.utc_date(deletion.due_at)?
    );
    Ok(())
}

/// Cancel the deletion of the account of an ally, and print who hears of it.
fn cancel_ally_deletion(db: &Database, email: &str, now: u64) -> Result<(), DbError> {
    let id = ally_with(db, email)?;
    ally_deletion::cancel(db, &id, RemovalStarter::Operator, now)?;
    println!(
        "Cancelled. The account stays. The running server tells the ally, the other allies and the people."
    );
    Ok(())
}

/// One hold as a line of text.
fn hold_line(db: &Database, hold: &Hold, now: u64) -> Result<String, DbError> {
    let set_by = match hold.set_by {
        HoldSetter::Person => "the person (their allies are not told)",
        HoldSetter::Ally => hold.moderator_id.as_deref().unwrap_or("an ally"),
        HoldSetter::Operator if hold.kind == HoldKind::Order => "the operator (nobody is told)",
        HoldSetter::Operator => "the operator",
    };
    let end = match hold.end() {
        None => "no end date".to_owned(),
        Some(end) if hold.is_on(now) => format!("ends {}", db.utc_date(end)?),
        Some(end) => format!("ended {}", db.utc_date(end)?),
    };
    let question = if hold.needs_an_answer(now) {
        ", STILL NEEDED?"
    } else {
        ""
    };
    Ok(format!(
        "{}  {}  {}  set {} by {set_by}, {end}{question}",
        hold.id,
        hold.user_id,
        hold.kind.as_str(),
        db.utc_date(hold.set_at)?
    ))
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

/// Tell whoever runs the server the generated token that creates their account.
fn print_bootstrap_token(token: &str) {
    // Not a log event: `RUST_LOG` could hide it, and nobody could set up the server without it.
    eprintln!(
        "\nNobody has set up this server yet. That needs this bootstrap token:\n\n  \
         {token}\n\n\
         Open /operator on this server and choose \"Set up a new server\", or send the token in the\n\
         {BOOTSTRAP_TOKEN_HEADER} header of POST /api/v1/operator/register. It creates your account,\n\
         with which you invite the first moderator.\n\
         It works once, and a restart before then replaces it.\n"
    );
}

/// The setup token of the operator, or a new one with its text to print.
fn bootstrap_token(file: Option<&Path>) -> Result<(BootstrapToken, Option<String>), String> {
    let supplied = BootstrapToken::from_operator(std::env::var_os(BOOTSTRAP_TOKEN_ENV), file)
        .map_err(|err| err.to_string())?;
    Ok(supplied.map_or_else(
        || {
            let (token, text) = BootstrapToken::generate();
            (token, Some(text))
        },
        |token| (token, None),
    ))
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
    // Before anything else, so that nobody can see a record that was deleted.
    let deletion_lists = DeletionLists::new(&args.db, args.backup_dir.as_deref());
    deletion_lists
        .repeat(&db, &server_keypair, now)
        .map_err(|err| err.to_string())?;
    let mut state = AppState::new(db)
        .with_deletion_lists(deletion_lists)
        .with_cross_check_rules(rules)
        .with_server_keypair(server_keypair)
        .with_dns_queries_per_minute(args.dns_queries_per_minute)
        .with_usage_retention_days(args.usage_retention_days)
        .with_heartbeat_retention_days(args.heartbeat_retention_days)
        .with_entry_retention_days(args.entry_retention_days);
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
    state = with_apple_push(state, &args.apns, now)?;
    let mail_account = MailAccount::from_operator(
        std::env::var_os(MAIL_ACCOUNT_ENV),
        args.mail_account_file.as_deref(),
    )
    .map_err(|err| err.to_string())?;
    state.dispatcher = AlertDispatcher::new()
        .with_destinations(DestinationPolicy::new(args.allow_alert_destination))
        .with_mail_account(mail_account);
    let mut generated_token = None;
    if state.db.is_unclaimed()? {
        let token;
        (token, generated_token) = bootstrap_token(args.bootstrap_token_file.as_deref())?;
        if state.db.is_setup_token_used(token.digest())? {
            tracing::warn!(
                "the bootstrap token was used before and does not work again; create an operator with `vigil-server create-operator`"
            );
        }
        state = state.with_bootstrap_token(token);
    }
    let state = Arc::new(state);
    // Now, so that a wrong directory is in the log at the start and not only once a moderator looks.
    let first_look = Arc::clone(&state);
    tokio::spawn(async move { first_look.last_backup().await });

    // The profiles of devices on the DNS gateway, before the first query can arrive. The sweep syncs them again.
    vigil_server::gateway_profiles::resync(&state);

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

/// `state` with the push certificate that the operator named, if they named one.
fn with_apple_push(state: AppState, options: &ApnsOptions, now: u64) -> Result<AppState, String> {
    let cert = options.cert.as_deref();
    let key = options.key.as_deref();
    let push = load_apple_push(cert, key, &options.endpoint, now).map_err(|e| e.to_string())?;
    Ok(match push {
        Some(push) => state.with_apple_push(push),
        None => state,
    })
}

/// The push certificate that the operator named, or none, said in the log either way.
fn load_apple_push(
    cert: Option<&Path>,
    key: Option<&Path>,
    endpoint: &str,
    now: u64,
) -> Result<Option<ApplePush>, PushCertificateError> {
    let (cert, key) = match (cert, key) {
        (Some(cert), Some(key)) => (cert, key),
        (None, None) => {
            tracing::warn!(
                "no Apple push certificate (--apns-cert and --apns-key): managed Apple devices will not be woken by \
                 push, and get waiting commands only when they check in for another reason"
            );
            return Ok(None);
        }
        _ => return Err(PushCertificateError::Incomplete),
    };
    let push = ApplePush::from_files(cert, key, endpoint)?;
    let certificate = push.certificate();
    let days_left = certificate.not_after.saturating_sub(now) / 86_400;
    match CertificateState::at(certificate.not_after, now) {
        CertificateState::Expired => tracing::error!(
            topic = certificate.topic,
            expires_at = certificate.not_after,
            "the Apple push certificate has expired: Apple refuses its pushes, so managed Apple devices are not \
             woken until it is renewed"
        ),
        CertificateState::ExpiresSoon => tracing::warn!(
            topic = certificate.topic,
            expires_at = certificate.not_after,
            days_left,
            "the Apple push certificate expires soon; renew it with Apple before then"
        ),
        CertificateState::Valid | CertificateState::NotConfigured => tracing::info!(
            topic = certificate.topic,
            expires_at = certificate.not_after,
            days_left,
            "managed Apple devices are woken by push"
        ),
    }
    Ok(Some(push))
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

    #[test]
    fn a_push_certificate_needs_its_key_and_none_is_no_error() {
        let path = Path::new("/nonexistent/apns.pem");
        assert!(matches!(
            load_apple_push(Some(path), None, APPLE_PUSH_ENDPOINT, 0),
            Err(PushCertificateError::Incomplete)
        ));
        assert!(matches!(
            load_apple_push(None, Some(path), APPLE_PUSH_ENDPOINT, 0),
            Err(PushCertificateError::Incomplete)
        ));
        assert!(matches!(
            load_apple_push(None, None, APPLE_PUSH_ENDPOINT, 0),
            Ok(None)
        ));
        let endpoint = |options: &[&str]| {
            let line = ["vigil-server"].iter().chain(options);
            Args::try_parse_from(line).map(|args| args.apns.endpoint)
        };
        assert_eq!(endpoint(&[]).expect("default"), APPLE_PUSH_ENDPOINT);
    }
}
