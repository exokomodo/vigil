//! `vigilctl` — Operator and Moderator CLI for Vigil.

mod block_choices;
mod compare_lists;
mod fetch_lists;
mod key_command;
mod known_sites;
mod organization;
mod policy_changes;
mod prove_key;
mod release;
mod signing_key;
mod verify_log;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use vigil_core::{
    BlocklistBuilder, BlocklistRef, CategoryListState, CategoryReport, Challenge, GrantScope,
    KeyTextError, MobileConfigOptions, ModeratorKeypair, ModeratorPublicKey, OfflineAction,
    OfflineSecret, PolicyBundle, PolicyTarget, PolicyVersionGuard, RecoveryChallenge,
    ReleaseKeyHolders, SignedEnvelope, StarterProfileKind, UnlockGrant,
    allowed_engines_without_safesearch, blocked_help_site, build_starter_policy,
    check_grant_limits, check_policy_limits, check_policy_version_step, compute_response_code,
    denied_exact_names, denied_help_sites, keep_help_sites_open, moderator_key_json,
    moderator_key_text, names_of_closed_browsers, parse_moderator_key, render_mobileconfig,
    sign_grant, sign_policy, validate_apk_checksum, validate_device_id, validate_https_url,
    validate_sha256_hex, validate_web_url, verify_policy_with_unlisted_sites,
};
use zeroize::Zeroizing;

use crate::signing_key::{KeySource, create_stored_key, load_key_file, write_key_file};

#[cfg(test)]
use {tempfile as _, vigil_server as _};

static ID_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Parser)]
#[command(
    name = "vigilctl",
    version,
    about = "Vigil Moderator & Operator CLI (key generation, policy signing/verification, offline break-glass codes)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Print vigilctl version information.
    Version,

    /// Generate a ready-to-sign starter policy bundle (`standard`, `strict`, or `focus`).
    InitPolicy {
        /// Starter preset (`standard`, `strict`, or `focus`).
        #[arg(long, default_value = "standard")]
        profile: String,

        /// Protected user identifier (`usr_...`).
        #[arg(long)]
        user_id: String,

        /// Optional single target device identifier (`dev_...`).
        #[arg(long)]
        device_id: Option<String>,

        /// Optional custom policy identifier.
        #[arg(long)]
        policy_id: Option<String>,

        /// Block this as well, such as `gambling`. `vigilctl block-choices` lists what there is. Can be
        /// given more than once.
        #[arg(long, value_name = "CHOICE")]
        block: Vec<String>,

        /// Block the app with this name as well, such as `com.example.bets`. For an Android app it is the part
        /// after `id=` in the address of its page in Google Play. The rules also close denied apps on computers, so
        /// far only on Linux; `close_denied = false` under `[apps]` turns that off. Can be given more than once.
        #[arg(long, value_name = "NAME")]
        block_app: Vec<String>,

        /// Validity duration in days (minimum `1`).
        #[arg(long, default_value_t = 90)]
        ttl_days: u64,

        /// Optional Unix timestamp override for `issued_at` / `not_before`.
        #[arg(long)]
        issued_at: Option<u64>,

        /// Output format (`toml` or `json`).
        #[arg(long, default_value = "toml")]
        format: String,

        /// Write rendered policy to this path instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Show what a policy can block, in plain words, and whether there is a recommended list for it.
    BlockChoices,

    /// Block more in a policy that you have already, such as `gambling-apps`, and write its next version to sign.
    Block(block_choices::Block),

    /// Canonicalize (RFC 8785 JCS) and sign an unlock/exception grant for a device.
    SignGrant {
        /// Target device identifier (`dev_...`).
        #[arg(long)]
        device_id: String,

        /// Grant scope (`pause_all`, `captive_portal_bypass`, `travel_window`, `domain:<host>`, or `app:<id>`).
        #[arg(long)]
        scope: String,

        /// Validity TTL in seconds from issuance (minimum `60`). The server limits it for each scope.
        #[arg(long, default_value_t = 3_600)]
        ttl_secs: u64,

        /// Human-readable audit reason recorded on the signed grant.
        #[arg(long)]
        reason: String,

        #[command(flatten)]
        key: KeySource,

        /// Issuing moderator identifier embedded in the grant payload.
        #[arg(long, default_value = "mod_cli")]
        issued_by: String,

        /// Optional explicit grant identifier.
        #[arg(long)]
        grant_id: Option<String>,

        /// Let a `domain:` or `app:` grant be used once, for at most an hour from the first lookup that
        /// needs it. It changes nothing for the other scopes, which last until the grant expires.
        #[arg(long)]
        single_use: bool,

        /// Optional Unix timestamp override for `not_before`.
        #[arg(long)]
        now: Option<u64>,

        /// Sign a grant that outlasts, or starts later than, what the server relays. The server will
        /// refuse it, so it has to reach the device some other way.
        #[arg(long)]
        server_will_not_relay: bool,

        /// Write signed grant envelope JSON to this path instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Sign the release of a device as the first key holder. The others add theirs with `cosign`.
    SignRelease(release::SignRelease),

    /// Sign a new set of key holders for a device, as the first of them.
    SignKeyHolders(release::SignKeyHolders),

    /// Show a release or a change of the key holders that somebody else signed, and sign it as well.
    Cosign(release::Cosign),

    /// Sign the challenge that the console shows to a moderator who forgot their password.
    ///
    /// Prints the signature, which goes back into the console. It proves that you have the key, and
    /// approves nothing else.
    SignRecovery {
        /// The challenge, starting with `vigil_recovery_v1_`.
        #[arg(long)]
        challenge: String,

        #[command(flatten)]
        key: KeySource,
    },

    /// Generate a new Ed25519 Moderator signing keypair.
    Keygen {
        /// Write the key to this path instead of stdout. Only you can read the file. On Windows it gets
        /// the permissions of its folder.
        #[arg(long)]
        out: Option<PathBuf>,

        /// Also write the base64url public key to this path.
        #[arg(long)]
        pub_out: Option<PathBuf>,

        /// `text` is one line that a password manager can store.
        #[arg(long, value_enum, default_value_t = KeyFormat::Json)]
        format: KeyFormat,

        /// Command that saves the new key, which it gets as one line on its standard input. The key is
        /// not written to disk. The command must refuse to replace an entry.
        #[arg(
            long,
            value_name = "COMMAND",
            requires = "key_cmd",
            conflicts_with_all = ["out", "format"]
        )]
        store: Option<String>,

        /// Command that prints the key saved by `--store`, to check that it can be read back.
        #[arg(long, value_name = "COMMAND", requires = "store")]
        key_cmd: Option<String>,
    },

    /// Print an existing Moderator signing key as one line that a password manager can store.
    KeyText {
        /// File with the Moderator signing key: one line of text, or JSON from `vigilctl keygen`.
        #[arg(long)]
        key: PathBuf,
    },

    /// Prove that you still have your signing key, for the check-up that the console asks for.
    ///
    /// Prints a signature, which goes back into the console. It approves nothing.
    ProveKey(prove_key::ProveKey),

    /// Canonicalize (RFC 8785 JCS) and sign a policy file (TOML or JSON) with a Moderator key.
    ///
    /// `interrupts` may set the prompts on a blocked page: `steps`, `window_minutes`, `delay_seconds`, `words` (`kind`
    /// or `direct`) and `adult_pages`. Only the browser extension follows it, for searches on the explicit, gambling and
    /// alcohol lists, and for pages that label themselves as adult where `adult_pages` is `true`.
    ///
    /// `exit_wait_days` may set how many days a person waits before they can leave Vigil alone, from 14 to 365.
    /// `solo_exit_enabled = false` disables leaving alone (two-key release only), and `solo_exit_without_server = true`
    /// opts into leaving without server receipts after 30 days offline. Nobody can leave alone yet, so these settings
    /// have no effect so far.
    SignPolicy {
        /// Path to the input policy file (`.toml` or `.json`).
        #[arg(long)]
        policy: PathBuf,

        #[command(flatten)]
        key: KeySource,

        /// The compiled list that the policy names. Denied categories without sites in it are named in a
        /// warning.
        #[arg(long)]
        category_list: Option<PathBuf>,

        /// The compiled list of known sites that the policy names, in `unlisted_sites` or for hiding pictures. A warning says if it is another one, or holds no known sites.
        #[arg(long)]
        known_sites: Option<PathBuf>,

        /// The policy that this one replaces, signed or not. What the new one loosens and tightens is printed
        /// before it is signed.
        #[arg(long)]
        replaces: Option<PathBuf>,

        /// Write the signed envelope JSON to this path instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Say in plain words what a new policy loosens and tightens. Signs and sends nothing, and does not check
    /// signatures.
    ComparePolicies {
        /// The policy in force, signed or not.
        #[arg(long)]
        old: PathBuf,

        /// The policy that is to replace it, signed or not.
        #[arg(long)]
        new: PathBuf,
    },

    /// Verify a signed policy envelope against a pinned Moderator public key.
    VerifyPolicy {
        /// Path to the signed policy envelope JSON file.
        #[arg(long)]
        envelope: PathBuf,

        /// Moderator public key (base64url string, or path to a keypair/public-key file).
        #[arg(long, allow_hyphen_values = true)]
        pubkey: String,

        /// Enforce anti-rollback minimum `policy_version` (reject versions below this value).
        #[arg(long)]
        min_version: Option<u64>,

        /// Optional trusted Unix timestamp (seconds) to check `[not_before, expires_at]`.
        #[arg(long)]
        now: Option<u64>,
    },

    /// Compute an offline break-glass response code from a device challenge and action code.
    OfflineCode {
        /// Device 256-bit offline secret (`K_offline`) encoded as 64-char hex or base64/base64url.
        #[arg(long, conflicts_with = "secret_file", allow_hyphen_values = true)]
        secret: Option<String>,

        /// Path to a file containing the hex or base64/base64url offline secret.
        #[arg(long, conflicts_with = "secret")]
        secret_file: Option<PathBuf>,

        /// Target device identifier (e.g., `dev_01JXYZ...`).
        #[arg(long)]
        device_id: String,

        /// Crockford Base32 challenge string displayed by the device.
        #[arg(long, allow_hyphen_values = true)]
        challenge: String,

        /// Action code (`1`/`captive_15m`, `2`/`pause_1h`, `3`/`pause_24h`, `4`/`allow_temp_network`).
        #[arg(long)]
        action: String,
    },

    /// Generate a locked Apple `.mobileconfig` XML MDM profile for macOS/iOS devices.
    Mobileconfig {
        /// Enrolled device identifier (e.g., `dev_01JXYZ...`).
        #[arg(long)]
        device_id: String,

        /// Human-readable device name shown in Apple Profiles / System Settings.
        #[arg(long)]
        device_name: String,

        /// Apple Developer Team Identifier (10-char OU, e.g., `ABCDE12345`).
        #[arg(long)]
        team_id: String,

        /// Self-hosted `vigil-server` URL embedded in extension configuration.
        #[arg(long, default_value = "https://vigil.local")]
        server_url: String,

        /// Organization display name embedded in the profile.
        #[arg(long, default_value = "ExoKomodo Vigil")]
        organization: String,

        /// Write the `.mobileconfig` XML to this path instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Compile domain blocklists into a compact, deterministic binary `lists.blk` artifact.
    CompileLists {
        /// Input domain list files (`<path>` or `<category>=<path>`). May be repeated.
        #[arg(long = "input", required = true)]
        inputs: Vec<String>,

        /// Default category applied to lines without an explicit category prefix.
        #[arg(long, default_value = "adult")]
        category: String,

        /// Output path for the compiled `lists.blk` binary artifact.
        #[arg(long)]
        out: PathBuf,
    },

    /// Download the recommended lists of sites, check them and compile them into one `lists.blk`.
    FetchLists(fetch_lists::FetchLists),

    /// Compare a list that somebody else made, such as the server's, with one that you made. They are never exactly the
    /// same for long, because the sources change. This says how much they differ in each category.
    CompareLists(compare_lists::CompareLists),

    /// Compile the list of known sites, for rules that block every site that nobody listed, or hide pictures there. Its
    /// digest goes into `unlisted_sites.list_sha256`, or into `safesearch.known_sites_sha256` for pictures only.
    CompileKnownSites(known_sites::CompileKnownSites),

    /// Verify a compiled `lists.blk` artifact's magic, SHA-256 payload digest, and optional lookup.
    VerifyLists {
        /// Path to the compiled `lists.blk` file.
        #[arg(long)]
        file: PathBuf,

        /// Optional expected SHA-256 hex digest (`PolicyBundle.categories.list_bundle_sha256`).
        #[arg(long)]
        expected_sha256: Option<String>,

        /// Optional domain to query against the verified `lists.blk` table.
        #[arg(long)]
        lookup: Option<String>,
    },

    /// Check the server's audit and event log against a signed checkpoint kept from an earlier digest.
    VerifyLog {
        /// Path to the server's `SQLite` database. It is only read, and the server may keep running.
        #[arg(long)]
        db: PathBuf,

        /// Path to the checkpoint JSON file, kept where the server's operator cannot change it.
        #[arg(long)]
        checkpoint: PathBuf,

        /// Server public key (base64url string, or path to a file holding it), noted when the
        /// checkpoint was saved.
        #[arg(long, allow_hyphen_values = true)]
        server_key: String,
    },

    /// Add an organization to a server, or show or rename the one of your account.
    #[command(subcommand)]
    Organization(organization::Organization),

    /// Generate Android Device Owner factory-reset QR provisioning JSON.
    AndroidQr {
        /// HTTPS URL where the Vigil Android APK can be downloaded during setup.
        #[arg(long)]
        apk_url: String,

        /// Base64url SHA-256 signature checksum of the APK signing certificate.
        #[arg(long, allow_hyphen_values = true)]
        apk_checksum: String,

        /// Self-hosted `vigil-server` base URL embedded in provisioning admin extras.
        #[arg(long)]
        server_url: String,

        /// Single-use Moderator-issued enrollment token (`enr_...`).
        #[arg(long, allow_hyphen_values = true)]
        enrollment_token: String,

        /// Pinned Moderator Ed25519 public key (base64url).
        #[arg(long, allow_hyphen_values = true)]
        moderator_pk: String,

        /// What the phone calls the Moderator on its start screen. 1 to 100 characters on one line.
        #[arg(long)]
        moderator_name: Option<String>,

        /// Public keys (base64url, separated by commas) of the others who can release this phone together with
        /// the Moderator. Without any, the phone cannot be released until a second key holder is added.
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        release_holders: String,

        /// How many key holders have to sign a release. At least 2.
        #[arg(long, default_value_t = vigil_core::MIN_RELEASE_THRESHOLD)]
        release_threshold: u32,

        /// Android `DeviceAdminReceiver` component name.
        #[arg(long, default_value = "com.exokomodo.vigil/.VigilDeviceAdminReceiver")]
        component: String,

        /// Optional Wi-Fi SSID for zero-touch setup before downloading the APK.
        #[arg(long)]
        wifi_ssid: Option<String>,

        /// Optional Wi-Fi password (used when `--wifi-ssid` is set).
        #[arg(long)]
        wifi_password: Option<String>,

        /// Optional Wi-Fi security type (`WPA`, `WEP`, `NONE`).
        #[arg(long, default_value = "WPA")]
        wifi_security: String,

        /// Write provisioning JSON to this path instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum KeyFormat {
    Json,
    Text,
}

#[derive(Deserialize)]
struct PublicHalf {
    public_key_b64: String,
}

#[derive(Debug, Serialize)]
struct VerifySummary {
    valid: bool,
    policy_id: String,
    policy_version: u64,
    user_id: String,
    device_id: Option<String>,
    moderator_key_id: String,
    payload_sha256: String,
}

#[derive(Debug, Serialize)]
struct CompileListsSummary {
    out: String,
    entry_count: usize,
    categories: Vec<String>,
    size_bytes: usize,
    payload_sha256: String,
    /// Names that were left out because they are places to get help.
    help_sites_kept_open: Vec<String>,
}

#[derive(Debug, Serialize)]
struct VerifyListsSummary {
    valid: bool,
    entry_count: usize,
    categories: Vec<String>,
    size_bytes: usize,
    payload_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    lookup_domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lookup_categories: Option<Vec<String>>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Version => {
            println!("vigilctl {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Commands::InitPolicy {
            profile,
            user_id,
            device_id,
            policy_id,
            block,
            block_app,
            ttl_days,
            issued_at,
            format,
            out,
        } => cmd_init_policy(&InitPolicyArgs {
            profile: &profile,
            user_id: &user_id,
            device_id: device_id.as_deref(),
            policy_id: policy_id.as_deref(),
            block: &block,
            block_app: &block_app,
            ttl_days,
            issued_at,
            format: &format,
            out: out.as_deref(),
        }),
        Commands::BlockChoices => block_choices::print(),
        Commands::Block(args) => block_choices::run(&args, unix_now_secs()),
        Commands::SignGrant {
            device_id,
            scope,
            ttl_secs,
            reason,
            key,
            issued_by,
            grant_id,
            single_use,
            now,
            server_will_not_relay,
            out,
        } => cmd_sign_grant(&SignGrantArgs {
            device_id: &device_id,
            scope: &scope,
            ttl_secs,
            reason: &reason,
            key: &key,
            issued_by: &issued_by,
            grant_id: grant_id.as_deref(),
            single_use,
            now,
            server_will_not_relay,
            out: out.as_deref(),
        }),
        Commands::Keygen {
            out,
            pub_out,
            format,
            store,
            key_cmd,
        } => match store.zip(key_cmd) {
            Some((store, key_cmd)) => cmd_keygen_store(&store, &key_cmd, pub_out.as_deref()),
            None => cmd_keygen(out.as_deref(), pub_out.as_deref(), format),
        },
        Commands::KeyText { key } => cmd_key_text(&key),
        Commands::ProveKey(args) => prove_key::prove_key(&args),
        Commands::SignRelease(args) => release::sign_release(&args),
        Commands::SignKeyHolders(args) => release::sign_key_holders(&args),
        Commands::Cosign(args) => release::cosign(&args),
        Commands::SignRecovery { challenge, key } => cmd_sign_recovery(&challenge, &key),
        Commands::SignPolicy {
            policy,
            key,
            category_list,
            known_sites,
            replaces,
            out,
        } => cmd_sign_policy(
            &policy,
            &key,
            category_list.as_deref(),
            known_sites.as_deref(),
            replaces.as_deref(),
            out.as_deref(),
        ),
        Commands::ComparePolicies { old, new } => {
            let old = policy_changes::read(&old)?;
            print!(
                "{}",
                policy_changes::describe(&old, &policy_changes::read(&new)?)?
            );
            Ok(())
        }
        Commands::VerifyPolicy {
            envelope,
            pubkey,
            min_version,
            now,
        } => cmd_verify_policy(&envelope, &pubkey, min_version, now),
        Commands::OfflineCode {
            secret,
            secret_file,
            device_id,
            challenge,
            action,
        } => cmd_offline_code(
            secret.as_deref(),
            secret_file.as_deref(),
            &device_id,
            &challenge,
            &action,
        ),
        Commands::Mobileconfig {
            device_id,
            device_name,
            team_id,
            server_url,
            organization,
            out,
        } => cmd_mobileconfig(
            &device_id,
            &device_name,
            &team_id,
            &server_url,
            &organization,
            out.as_deref(),
        ),
        Commands::CompileLists {
            inputs,
            category,
            out,
        } => cmd_compile_lists(&inputs, &category, &out),
        Commands::Organization(command) => organization::run(&command),
        Commands::FetchLists(args) => fetch_lists::run(&args, unix_now_secs()),
        Commands::CompareLists(args) => compare_lists::run(&args),
        Commands::CompileKnownSites(args) => known_sites::run(&args, unix_now_secs()),
        Commands::VerifyLists {
            file,
            expected_sha256,
            lookup,
        } => cmd_verify_lists(&file, expected_sha256.as_deref(), lookup.as_deref()),
        Commands::VerifyLog {
            db,
            checkpoint,
            server_key,
        } => verify_log::run(&db, &checkpoint, &server_key),
        Commands::AndroidQr {
            apk_url,
            apk_checksum,
            server_url,
            enrollment_token,
            moderator_pk,
            moderator_name,
            release_holders,
            release_threshold,
            component,
            wifi_ssid,
            wifi_password,
            wifi_security,
            out,
        } => cmd_android_qr(&AndroidQrArgs {
            apk_url: &apk_url,
            apk_checksum: &apk_checksum,
            server_url: &server_url,
            enrollment_token: &enrollment_token,
            moderator_pk: &moderator_pk,
            moderator_name: moderator_name.as_deref(),
            release_holders: &release_holders,
            release_threshold,
            component: &component,
            wifi_ssid: wifi_ssid.as_deref(),
            wifi_password: wifi_password.as_deref(),
            wifi_security: &wifi_security,
            out: out.as_deref(),
        }),
    }
}

struct InitPolicyArgs<'a> {
    profile: &'a str,
    user_id: &'a str,
    device_id: Option<&'a str>,
    policy_id: Option<&'a str>,
    block: &'a [String],
    block_app: &'a [String],
    ttl_days: u64,
    issued_at: Option<u64>,
    format: &'a str,
    out: Option<&'a Path>,
}

fn cmd_init_policy(args: &InitPolicyArgs<'_>) -> Result<(), String> {
    let kind: StarterProfileKind = args.profile.parse()?;
    if let Some(device_id) = args.device_id {
        check_device_id(device_id)?;
    }
    let issued_at = args.issued_at.unwrap_or_else(unix_now_secs);
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let generated_id = format!("pol_{}_{issued_at}_{seq}", kind.as_str());
    let policy_id = args.policy_id.unwrap_or(&generated_id);
    let mut bundle = build_starter_policy(
        kind,
        policy_id,
        args.user_id,
        args.device_id.map(ToOwned::to_owned),
        issued_at,
        args.ttl_days,
    );
    block_choices::add(&mut bundle, args.block)?;
    block_choices::add_apps(&mut bundle, args.block_app)?;
    if args.block_app.is_empty() && kind == StarterProfileKind::Strict {
        eprintln!(
            "these rules close the browsers that Vigil has no settings for: {}. To keep one open, take its names out of \
             apps.deny before you sign",
            names_of_closed_browsers()
        );
        for warning in block_choices::close_warnings(&bundle) {
            eprintln!("warning: {warning}");
        }
    }
    block_choices::ask_first(&bundle)?;

    let rendered = match args.format.trim().to_ascii_lowercase().as_str() {
        "toml" => toml::to_string_pretty(&bundle)
            .map_err(|e| format!("failed to serialize starter TOML policy: {e}"))?,
        "json" => serde_json::to_string_pretty(&bundle)
            .map_err(|e| format!("failed to serialize starter JSON policy: {e}"))?,
        other => {
            return Err(format!(
                "unknown output format '{other}' (expected toml or json)"
            ));
        }
    };

    if let Some(out_path) = args.out {
        fs::write(out_path, format!("{rendered}\n")).map_err(|e| {
            format!(
                "failed to write starter policy to {}: {e}",
                out_path.display()
            )
        })?;
    } else {
        println!("{rendered}");
    }
    Ok(())
}

struct SignGrantArgs<'a> {
    device_id: &'a str,
    scope: &'a str,
    ttl_secs: u64,
    reason: &'a str,
    key: &'a KeySource,
    issued_by: &'a str,
    grant_id: Option<&'a str>,
    single_use: bool,
    now: Option<u64>,
    server_will_not_relay: bool,
    out: Option<&'a Path>,
}

fn parse_cli_grant_scope(raw: &str) -> Result<GrantScope, String> {
    let trimmed = raw.trim();
    if let Some(host) = trimmed.strip_prefix("domain:") {
        let host = host.trim();
        if host.is_empty() {
            return Err("domain: scope requires a non-empty hostname".to_owned());
        }
        return Ok(GrantScope::AllowDomain(host.to_owned()));
    }
    if let Some(app_id) = trimmed.strip_prefix("app:") {
        let app_id = app_id.trim();
        if app_id.is_empty() {
            return Err("app: scope requires a non-empty app identifier".to_owned());
        }
        return Ok(GrantScope::AllowApp(app_id.to_owned()));
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "pause_all" | "pause_filtering" => Ok(GrantScope::PauseFiltering),
        "captive_portal_bypass" | "captive" => Ok(GrantScope::CaptivePortalBypass),
        "travel_window" | "travel" => Ok(GrantScope::TravelWindow),
        "unenroll" => Err(
            "one signature releases no device. Use sign-release, and have the other key holders run cosign"
                .to_owned(),
        ),
        other => Err(format!(
            "unknown grant scope '{other}' (expected pause_all, captive_portal_bypass, travel_window, domain:<host>, or app:<id>)"
        )),
    }
}

fn cmd_sign_recovery(challenge: &str, key: &KeySource) -> Result<(), String> {
    let challenge = RecoveryChallenge::parse(challenge).map_err(|e| e.to_string())?;
    if unix_now_secs() >= challenge.expires_at {
        eprintln!(
            "warning: by this computer's clock the challenge has expired; get a new one if the console refuses it"
        );
    }
    // Escaped, because the text may come from somebody else and is shown in a terminal.
    eprintln!(
        "This lets whoever has the signature set a new password for {}.\n\
         Go on only if you asked for it yourself, and paste it only into your own Vigil console.",
        challenge.email.escape_debug()
    );
    let signature = challenge
        .sign(&key.load()?)
        .map_err(|e| format!("signing failed: {e}"))?;
    println!("{signature}");
    Ok(())
}

fn cmd_sign_grant(args: &SignGrantArgs<'_>) -> Result<(), String> {
    if args.reason.trim().is_empty() {
        return Err("grant reason must not be empty".to_owned());
    }
    check_device_id(args.device_id)?;
    let scope = parse_cli_grant_scope(args.scope)?;
    let now = args.now.unwrap_or_else(unix_now_secs);
    let ttl = args.ttl_secs.max(60);
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let generated_id = format!("grt_{now}_{seq}");
    let grant = UnlockGrant {
        grant_id: args.grant_id.unwrap_or(&generated_id).to_owned(),
        device_id: args.device_id.to_owned(),
        issued_by_moderator_id: args.issued_by.to_owned(),
        scope,
        reason: args.reason.trim().to_owned(),
        not_before: now,
        expires_at: now.saturating_add(ttl),
        single_use: args.single_use,
    };

    if let Err(limit) = check_grant_limits(&grant, unix_now_secs()) {
        if !args.server_will_not_relay {
            return Err(format!(
                "the server will not relay this grant: {limit}. To sign it anyway and deliver it some other way, pass --server-will-not-relay"
            ));
        }
        eprintln!("warning: the server will not relay this grant: {limit}");
    }

    let keypair = args.key.load()?;

    let envelope =
        sign_grant(&grant, &keypair).map_err(|e| format!("grant signing failed: {e}"))?;
    let rendered = serde_json::to_string_pretty(&envelope)
        .map_err(|e| format!("failed to serialize signed grant: {e}"))?;

    if let Some(out_path) = args.out {
        fs::write(out_path, format!("{rendered}\n")).map_err(|e| {
            format!(
                "failed to write signed grant to {}: {e}",
                out_path.display()
            )
        })?;
    } else {
        println!("{rendered}");
    }
    Ok(())
}

fn check_device_id(device_id: &str) -> Result<(), String> {
    validate_device_id(device_id).map_err(|e| format!("invalid device ID '{device_id}': {e}"))
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn cmd_keygen(out: Option<&Path>, pub_out: Option<&Path>, format: KeyFormat) -> Result<(), String> {
    let keypair = ModeratorKeypair::generate();
    let rendered = match format {
        KeyFormat::Json => {
            moderator_key_json(&keypair).map_err(|e| format!("failed to format keypair: {e}"))?
        }
        KeyFormat::Text => moderator_key_text(&keypair),
    };

    if let Some(pub_path) = pub_out {
        write_public_key(pub_path, &keypair)?;
    }

    if let Some(out_path) = out {
        write_key_file(out_path, &Zeroizing::new(format!("{}\n", *rendered)))?;
        println!(
            "wrote moderator keypair ({}) to {}",
            keypair.key_id(),
            out_path.display()
        );
    } else {
        println!("{}", *rendered);
    }
    Ok(())
}

fn write_public_key(path: &Path, keypair: &ModeratorKeypair) -> Result<(), String> {
    fs::write(path, format!("{}\n", keypair.public_key().to_base64url()))
        .map_err(|e| format!("failed to write public key to {}: {e}", path.display()))
}

fn cmd_keygen_store(store: &str, key_cmd: &str, pub_out: Option<&Path>) -> Result<(), String> {
    let keypair = create_stored_key(store, key_cmd)?;
    println!(
        "stored moderator keypair ({}) and read it back\npublic key: {}",
        keypair.key_id(),
        keypair.public_key().to_base64url()
    );
    pub_out.map_or(Ok(()), |path| write_public_key(path, &keypair))
}

fn cmd_key_text(key_path: &Path) -> Result<(), String> {
    let keypair = load_key_file(key_path)?;
    println!("{}", *moderator_key_text(&keypair));
    Ok(())
}

/// What the moderator should know about the denied categories before the policy is in force.
fn category_warnings(
    policy: &PolicyBundle,
    list_path: Option<&Path>,
) -> Result<Vec<String>, String> {
    let bytes = list_path
        .map(|path| fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display())))
        .transpose()?;
    let list = bytes
        .as_deref()
        .map(BlocklistRef::parse)
        .transpose()
        .map_err(|e| format!("invalid category list: {e}"))?;
    if let (Some(expected), Some(list)) = (policy.categories.required_list(), &list)
        && list.verify_expected_sha256(expected).is_err()
    {
        return Ok(vec![format!(
            "the policy names another category list than the one given, whose payload_sha256 is {}. A \
             device without the list that the policy names blocks every site that no other rule allows, \
             except places to get help",
            list.payload_sha256_hex()
        )]);
    }
    let report = CategoryReport::new(policy, list.as_ref());
    if report.list == CategoryListState::Unusable {
        return Ok(vec![
            "nobody checked that the list has sites for every denied category. Pass it with --category-list"
                .to_owned(),
        ]);
    }
    let mut warnings = Vec::new();
    if !report.not_blocked.is_empty() {
        let names = Vec::from_iter(report.not_blocked).join(", ");
        warnings.push(if report.list == CategoryListState::NotNamed {
            format!(
                "nothing will block these denied categories, because the policy names no category list: \
                 {names}. Get one with fetch-lists and set categories.list_bundle_sha256"
            )
        } else {
            format!(
                "nothing will block these denied categories, because the category list has no sites for \
                 them: {names}"
            )
        });
    }
    let incomplete = report.incomplete.unwrap_or_default();
    if !incomplete.is_empty() {
        let names = Vec::from_iter(incomplete).join(", ");
        warnings.push(format!(
            "the category list lacks well-known sites for these denied categories: {names}. A device uses \
             the list all the same, and reports this"
        ));
    }
    Ok(warnings)
}

fn cmd_sign_policy(
    policy_path: &Path,
    key: &KeySource,
    category_list: Option<&Path>,
    known_sites: Option<&Path>,
    replaces: Option<&Path>,
    out: Option<&Path>,
) -> Result<(), String> {
    let policy_raw = fs::read_to_string(policy_path)
        .map_err(|e| format!("failed to read policy {}: {e}", policy_path.display()))?;
    let read = policy_changes::parse(policy_path, &policy_raw)?;
    let policy = &read.policy;
    if let Some(names) = read.unknown_names() {
        eprintln!(
            "warning: this vigilctl does not know these settings, and the signed policy will not have them: {names}"
        );
    }
    if let Some(device_id) = policy.device_id.as_deref() {
        check_device_id(device_id)?;
    }
    if let Some(digest) = policy.categories.list_bundle_sha256.as_deref() {
        validate_sha256_hex(digest)
            .map_err(|e| format!("invalid categories.list_bundle_sha256: {e}"))?;
    }
    check_policy_limits(policy).map_err(|e| {
        format!("the server will not accept this policy: {e}. Fix the limit and sign again")
    })?;
    let old = replaces.map(policy_changes::read).transpose()?;
    let last = old.as_ref().map(|old| old.policy.policy_version);
    check_policy_version_step(policy.policy_version, last).map_err(|e| {
        let hint = if last.is_none() {
            ". If the last policy has such a high version, name it with --replaces"
        } else {
            ""
        };
        format!("the server will not accept this policy: {e}{hint}")
    })?;
    for warning in category_warnings(policy, category_list)? {
        eprintln!("warning: {warning}");
    }
    for warning in known_sites::warnings(policy, known_sites)? {
        eprintln!("warning: {warning}");
    }
    for warning in block_choices::close_warnings(policy) {
        eprintln!("warning: {warning}");
    }
    block_choices::ask_first(policy)?;
    if policy.interrupts.is_some() {
        eprintln!(
            "warning: only the browser extension follows interrupts, where it is connected to Vigil on Linux, and only \
             for searches on the explicit, gambling and alcohol lists, and for pages that label themselves as adult where \
             adult_pages is true. Everywhere else it changes nothing. What is blocked stays blocked"
        );
    }
    if policy.exit_wait_days.is_some() {
        eprintln!(
            "warning: exit_wait_days has no effect yet, because nobody can leave Vigil alone so far"
        );
    } else if policy.solo_exit_enabled.is_some() || policy.solo_exit_without_server.is_some() {
        eprintln!(
            "warning: solo-exit policy settings have no effect yet, because nobody can leave Vigil alone so far"
        );
    }
    let engines = allowed_engines_without_safesearch(policy);
    if !engines.is_empty() {
        eprintln!(
            "warning: domains.allow opens search engines on which nothing turns SafeSearch on: {}. Google, \
             DuckDuckGo and www.bing.com are the ones for which the policy can",
            engines.join(", ")
        );
    }
    let help_sites = denied_help_sites(policy);
    if !help_sites.is_empty() {
        eprintln!(
            "warning: domains.deny blocks places to get help: {}",
            help_sites.join(", ")
        );
    }
    let exact_names = denied_exact_names(policy);
    if !exact_names.is_empty() {
        eprintln!(
            "warning: domains.deny blocks only the exact name of: {}. Names below them, such as www.{}, stay \
             open. Put *. in front of a site to block it with everything under it",
            exact_names.join(", "),
            exact_names[0]
        );
    }

    if let Some(old) = old {
        eprint!("{}", policy_changes::describe(&old, &read)?);
    }

    let keypair = key.load()?;

    let envelope = sign_policy(policy, &keypair).map_err(|e| format!("signing failed: {e}"))?;
    let rendered = serde_json::to_string_pretty(&envelope)
        .map_err(|e| format!("failed to serialize signed envelope: {e}"))?;

    if let Some(out_path) = out {
        fs::write(out_path, format!("{rendered}\n")).map_err(|e| {
            format!(
                "failed to write signed envelope {}: {e}",
                out_path.display()
            )
        })?;
    } else {
        println!("{rendered}");
    }
    Ok(())
}

fn cmd_verify_policy(
    envelope_path: &Path,
    pubkey_arg: &str,
    min_version: Option<u64>,
    now: Option<u64>,
) -> Result<(), String> {
    let env_raw = fs::read_to_string(envelope_path)
        .map_err(|e| format!("failed to read envelope {}: {e}", envelope_path.display()))?;
    let envelope: SignedEnvelope =
        serde_json::from_str(&env_raw).map_err(|e| format!("invalid signed envelope JSON: {e}"))?;

    let public_key = load_public_key(pubkey_arg)?;
    let mut guard = PolicyVersionGuard::new(min_version.unwrap_or(0), None);
    // Whom the policy is for is part of the output, for the reader to judge.
    let named = verify_policy_with_unlisted_sites(&envelope, &public_key)
        .map_err(|e| format!("policy verification failed: {e}"))?
        .policy;
    let target = PolicyTarget {
        user_id: Some(&named.user_id),
        device_id: named.device_id.as_deref(),
    };
    let verified = guard
        .verify_and_apply_with_unlisted_sites(&envelope, &public_key, target, now)
        .map_err(|e| format!("policy verification failed: {e}"))?;

    let summary = VerifySummary {
        valid: true,
        policy_id: verified.policy.policy_id,
        policy_version: verified.policy.policy_version,
        user_id: verified.policy.user_id,
        device_id: verified.policy.device_id,
        moderator_key_id: verified.moderator_key_id,
        payload_sha256: verified.payload_sha256_hex,
    };
    let rendered = serde_json::to_string_pretty(&summary)
        .map_err(|e| format!("failed to format verification output: {e}"))?;
    println!("{rendered}");
    Ok(())
}

fn cmd_offline_code(
    secret_arg: Option<&str>,
    secret_file: Option<&Path>,
    device_id: &str,
    challenge_arg: &str,
    action_arg: &str,
) -> Result<(), String> {
    let raw_secret = match (secret_arg, secret_file) {
        (Some(s), None) => s.to_owned(),
        (None, Some(path)) => fs::read_to_string(path)
            .map_err(|e| format!("failed to read secret file {}: {e}", path.display()))?,
        _ => return Err("provide either --secret or --secret-file".to_owned()),
    };

    check_device_id(device_id)?;
    let secret = OfflineSecret::parse_encoded(&raw_secret)
        .map_err(|e| format!("invalid offline secret: {e}"))?;
    let challenge =
        Challenge::parse(challenge_arg).map_err(|e| format!("invalid offline challenge: {e}"))?;
    let action: OfflineAction = action_arg
        .parse()
        .map_err(|e| format!("invalid offline action: {e}"))?;

    let code = compute_response_code(&secret, device_id, &challenge, action);
    println!("{code}");
    Ok(())
}

fn cmd_mobileconfig(
    device_id: &str,
    device_name: &str,
    team_id: &str,
    server_url: &str,
    organization: &str,
    out: Option<&Path>,
) -> Result<(), String> {
    check_device_id(device_id)?;
    validate_web_url(server_url).map_err(|e| format!("invalid --server-url: {e}"))?;
    let mut opts =
        MobileConfigOptions::hardened_defaults(device_id, device_name, team_id, server_url);
    organization.clone_into(&mut opts.organization);
    let xml = render_mobileconfig(&opts);

    if let Some(out_path) = out {
        fs::write(out_path, &xml).map_err(|e| {
            format!(
                "failed to write mobileconfig to {}: {e}",
                out_path.display()
            )
        })?;
    } else {
        print!("{xml}");
    }
    Ok(())
}

fn cmd_compile_lists(
    inputs: &[String],
    default_category: &str,
    out_path: &Path,
) -> Result<(), String> {
    let mut builder = BlocklistBuilder::new();
    for spec in inputs {
        let (cat, path_str) = if let Some((lhs, rhs)) = spec.split_once('=')
            && !lhs.is_empty()
            && !rhs.is_empty()
            && !Path::new(spec).exists()
        {
            (lhs, rhs)
        } else {
            (default_category, spec.as_str())
        };
        let path = Path::new(path_str);
        let content = fs::read_to_string(path)
            .map_err(|e| format!("failed to read domain list {}: {e}", path.display()))?;
        builder
            .add_text_list(&content, cat)
            .map_err(|e| format!("failed to parse domain list {}: {e}", path.display()))?;
    }

    let help_sites_kept_open = keep_help_sites_open(&mut builder);
    let bytes = builder
        .build()
        .map_err(|e| format!("failed to build lists.blk: {e}"))?;
    let parsed = BlocklistRef::parse(&bytes)
        .map_err(|e| format!("self-verification of compiled lists.blk failed: {e}"))?;
    if let Some(site) = blocked_help_site(&parsed) {
        return Err(format!(
            "a rule for a whole ending would block {site}, a place to get help. Nothing was written. \
             Take the rule out of the list"
        ));
    }

    fs::write(out_path, &bytes)
        .map_err(|e| format!("failed to write {}: {e}", out_path.display()))?;

    let summary = CompileListsSummary {
        out: out_path.display().to_string(),
        entry_count: parsed.entry_count(),
        categories: parsed
            .categories()
            .iter()
            .map(|c| (*c).to_owned())
            .collect(),
        size_bytes: parsed.byte_len(),
        payload_sha256: parsed.payload_sha256_hex(),
        help_sites_kept_open,
    };
    let rendered = serde_json::to_string_pretty(&summary)
        .map_err(|e| format!("failed to serialize compile summary: {e}"))?;
    println!("{rendered}");
    Ok(())
}

fn cmd_verify_lists(
    file_path: &Path,
    expected_sha256: Option<&str>,
    lookup: Option<&str>,
) -> Result<(), String> {
    let bytes =
        fs::read(file_path).map_err(|e| format!("failed to read {}: {e}", file_path.display()))?;
    let parsed =
        BlocklistRef::parse(&bytes).map_err(|e| format!("blocklist verification failed: {e}"))?;

    if let Some(expected) = expected_sha256 {
        parsed
            .verify_expected_sha256(expected)
            .map_err(|e| format!("blocklist digest verification failed: {e}"))?;
    }

    let (lookup_domain, lookup_categories) = if let Some(domain) = lookup {
        let mask = parsed.lookup_mask(domain);
        let cats = parsed
            .categories_for_mask(mask)
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        (Some(domain.to_owned()), Some(cats))
    } else {
        (None, None)
    };

    let summary = VerifyListsSummary {
        valid: true,
        entry_count: parsed.entry_count(),
        categories: parsed
            .categories()
            .iter()
            .map(|c| (*c).to_owned())
            .collect(),
        size_bytes: parsed.byte_len(),
        payload_sha256: parsed.payload_sha256_hex(),
        lookup_domain,
        lookup_categories,
    };
    let rendered = serde_json::to_string_pretty(&summary)
        .map_err(|e| format!("failed to serialize verify summary: {e}"))?;
    println!("{rendered}");
    Ok(())
}

struct AndroidQrArgs<'a> {
    apk_url: &'a str,
    apk_checksum: &'a str,
    server_url: &'a str,
    enrollment_token: &'a str,
    moderator_pk: &'a str,
    moderator_name: Option<&'a str>,
    release_holders: &'a str,
    release_threshold: u32,
    component: &'a str,
    wifi_ssid: Option<&'a str>,
    wifi_password: Option<&'a str>,
    wifi_security: &'a str,
    out: Option<&'a Path>,
}

fn cmd_android_qr(args: &AndroidQrArgs<'_>) -> Result<(), String> {
    // Everything here is read by a phone that has just been factory-reset, so refuse mistakes now.
    let moderator_pk = ModeratorPublicKey::from_base64url(args.moderator_pk).map_err(|e| {
        format!("invalid --moderator-pk (use the public key from `vigilctl keygen`): {e}")
    })?;
    let holders = ReleaseKeyHolders::with_moderator(
        &moderator_pk,
        args.release_holders,
        args.release_threshold,
    )
    .map_err(|e| format!("invalid --release-holders or --release-threshold: {e}"))?;
    let moderator_name = args.moderator_name.map(str::trim);
    if moderator_name.is_some_and(|name| {
        name.is_empty() || name.chars().count() > 100 || name.contains(char::is_control)
    }) {
        return Err(
            "invalid --moderator-name: it must have 1 to 100 characters, all on one line"
                .to_owned(),
        );
    }
    validate_https_url(args.apk_url).map_err(|e| format!("invalid --apk-url: {e}"))?;
    validate_apk_checksum(args.apk_checksum).map_err(|e| format!("invalid --apk-checksum: {e}"))?;
    validate_web_url(args.server_url).map_err(|e| format!("invalid --server-url: {e}"))?;

    let mut payload = serde_json::Map::new();
    payload.insert(
        "android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME".to_owned(),
        serde_json::Value::String(args.component.to_owned()),
    );
    payload.insert(
        "android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION".to_owned(),
        serde_json::Value::String(args.apk_url.to_owned()),
    );
    payload.insert(
        "android.app.extra.PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM".to_owned(),
        serde_json::Value::String(args.apk_checksum.to_owned()),
    );
    payload.insert(
        "android.app.extra.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED".to_owned(),
        serde_json::Value::Bool(true),
    );
    payload.insert(
        "android.app.extra.PROVISIONING_SKIP_ENCRYPTION".to_owned(),
        serde_json::Value::Bool(false),
    );

    if let Some(ssid) = args.wifi_ssid {
        payload.insert(
            "android.app.extra.PROVISIONING_WIFI_SSID".to_owned(),
            serde_json::Value::String(ssid.to_owned()),
        );
        payload.insert(
            "android.app.extra.PROVISIONING_WIFI_SECURITY_TYPE".to_owned(),
            serde_json::Value::String(args.wifi_security.to_owned()),
        );
        if let Some(pass) = args.wifi_password {
            payload.insert(
                "android.app.extra.PROVISIONING_WIFI_PASSWORD".to_owned(),
                serde_json::Value::String(pass.to_owned()),
            );
        }
    }

    // The moderator comes first, and the phone adds that key itself.
    let others: Vec<String> = holders.keys()[1..]
        .iter()
        .map(ModeratorPublicKey::to_base64url)
        .collect();
    let mut extras = serde_json::json!({
        "vigil_server_url": args.server_url,
        "vigil_enrollment_token": args.enrollment_token,
        "vigil_moderator_pk_b64": moderator_pk.to_base64url(),
        "vigil_release_holders": others.join(","),
        "vigil_release_threshold": holders.threshold().to_string(),
        "vigil_expected_tier": "TIER_2_HARDENED",
    });
    if let Some(name) = moderator_name {
        extras["vigil_moderator_name"] = name.into();
    }
    payload.insert(
        "android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE".to_owned(),
        extras,
    );
    if let Some(warning) = release::enrollment_warning(&holders) {
        eprintln!("{warning}");
    }

    let rendered = serde_json::to_string_pretty(&serde_json::Value::Object(payload))
        .map_err(|e| format!("failed to serialize Android QR provisioning JSON: {e}"))?;

    if let Some(out_path) = args.out {
        fs::write(out_path, format!("{rendered}\n")).map_err(|e| {
            format!(
                "failed to write Android QR JSON to {}: {e}",
                out_path.display()
            )
        })?;
    } else {
        println!("{rendered}");
    }
    Ok(())
}

fn parse_policy_file<T: DeserializeOwned>(path: &Path, content: &str) -> Result<T, String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);

    match ext.as_deref() {
        Some("toml") => toml::from_str(content)
            .map_err(|e| format!("failed to parse TOML policy {}: {e}", path.display())),
        Some("json") => serde_json::from_str(content)
            .map_err(|e| format!("failed to parse JSON policy {}: {e}", path.display())),
        _ => serde_json::from_str(content)
            .or_else(|_| toml::from_str(content))
            .map_err(|e| {
                format!(
                    "failed to parse policy {} as JSON or TOML: {e}",
                    path.display()
                )
            }),
    }
}

fn load_public_key(arg: &str) -> Result<ModeratorPublicKey, String> {
    let candidate = Path::new(arg);
    if candidate.is_file() {
        let content = fs::read_to_string(candidate)
            .map(Zeroizing::new)
            .map_err(|e| {
                format!(
                    "failed to read public key file {}: {e}",
                    candidate.display()
                )
            })?;
        if let Ok(key_file) = serde_json::from_str::<PublicHalf>(&content) {
            return ModeratorPublicKey::from_base64url(&key_file.public_key_b64)
                .map_err(|e| format!("invalid public key in {}: {e}", candidate.display()));
        }
        match parse_moderator_key(&content) {
            Ok(keypair) => return Ok(keypair.public_key().clone()),
            Err(KeyTextError::NotAVigilKey) => {}
            Err(e) => {
                return Err(format!(
                    "cannot use the key in {}: {e}",
                    candidate.display()
                ));
            }
        }
        return ModeratorPublicKey::from_base64url(content.trim())
            .map_err(|e| format!("invalid public key in {}: {e}", candidate.display()));
    }

    ModeratorPublicKey::from_base64url(arg)
        .map_err(|e| format!("invalid base64url public key: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Base64url values start with `-` about one time in 64; each must parse as a value, not an option.
    #[test]
    fn options_accept_values_that_start_with_a_dash() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(std::iter::once("vigilctl").chain(args.iter().copied()))
                .unwrap_or_else(|e| panic!("vigilctl rejects {args:?}: {e}"))
        };

        let Commands::VerifyPolicy { pubkey, .. } =
            parse(&["verify-policy", "--envelope", "p.json", "--pubkey", "-key"]).command
        else {
            panic!("not verify-policy");
        };
        assert_eq!(pubkey, "-key");

        let Commands::OfflineCode {
            secret, challenge, ..
        } = parse(&[
            "offline-code",
            "--secret",
            "-secret",
            "--device-id",
            "dev_1",
            "--challenge",
            "-CHAL",
            "--action",
            "pause_1h",
        ])
        .command
        else {
            panic!("not offline-code");
        };
        assert_eq!(secret.as_deref(), Some("-secret"));
        assert_eq!(challenge, "-CHAL");

        let Commands::AndroidQr {
            apk_checksum,
            enrollment_token,
            moderator_pk,
            ..
        } = parse(&[
            "android-qr",
            "--apk-url",
            "https://vigil.example/vigil.apk",
            "--apk-checksum",
            "-sum",
            "--server-url",
            "https://vigil.example",
            "--enrollment-token",
            "-token",
            "--moderator-pk",
            "-key",
        ])
        .command
        else {
            panic!("not android-qr");
        };
        assert_eq!(apk_checksum, "-sum");
        assert_eq!(enrollment_token, "-token");
        assert_eq!(moderator_pk, "-key");
    }
}
