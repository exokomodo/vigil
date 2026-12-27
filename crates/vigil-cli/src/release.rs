//! `sign-release`, `sign-key-holders` and `cosign`: messages that several key holders have to sign.

use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;
use vigil_core::{
    CosignedEnvelope, CosignedKind, KeyHolderChange, MAX_COSIGNED_LIFETIME_SECS,
    MIN_RELEASE_THRESHOLD, ModeratorKeypair, ModeratorPublicKey, ReleaseGrant, ReleaseKeyHolders,
    one_lost_key_locks_device,
};

use crate::signing_key::KeySource;
use crate::{ID_SEQ, check_device_id, load_public_key, unix_now_secs};

/// How far the start of the validity lies in the past, so that a server whose clock is a little behind
/// accepts the message at once.
const CLOCK_ALLOWANCE_SECS: u64 = 300;

#[derive(Debug, Args)]
pub struct Message {
    /// Target device identifier (`dev_...`).
    #[arg(long)]
    device_id: String,

    /// Why. The other key holders read this before they sign.
    #[arg(long)]
    reason: String,

    /// How long the message is valid in seconds, at most 14 days. Everybody has to sign in this time.
    #[arg(long, default_value_t = 3 * 86_400)]
    ttl_secs: u64,

    #[command(flatten)]
    key: KeySource,

    /// Write the message with your signature to this path instead of stdout.
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct SignRelease {
    #[command(flatten)]
    message: Message,

    /// Current version of the device's key holders, from `GET /api/v1/mod/devices/{id}/key-holders`.
    #[arg(long)]
    holders_version: u64,

    /// How many key holders have to sign. At least as many as the device pinned.
    #[arg(long, default_value_t = MIN_RELEASE_THRESHOLD)]
    threshold: u32,
}

#[derive(Debug, Args)]
pub struct SignKeyHolders {
    #[command(flatten)]
    message: Message,

    /// Version of the new set: one more than the current version.
    #[arg(long)]
    version: u64,

    /// How many of the new key holders have to sign a release.
    #[arg(long, default_value_t = MIN_RELEASE_THRESHOLD)]
    threshold: u32,

    /// Public key of a key holder (base64url, or path to a keypair or public key file). Name every holder of
    /// the new set, also those who are one already.
    #[arg(long = "holder", required = true, allow_hyphen_values = true)]
    holders: Vec<String>,
}

#[derive(Debug, Args)]
pub struct Cosign {
    /// The message that another key holder signed.
    #[arg(long)]
    envelope: PathBuf,

    #[command(flatten)]
    key: KeySource,

    /// Write the message with your signature added to this path instead of stdout.
    #[arg(long)]
    out: Option<PathBuf>,
}

/// What a change of the key holders leaves as it is.
const RULES_KEY_STAYS: &str = "This changes only who can release the device. The key that signs its rules stays the same, also if it is not one of the new key holders. To stop trusting that key, release the device and enroll it again.";

struct Prepared {
    keypair: ModeratorKeypair,
    reason: String,
    not_before: u64,
    expires_at: u64,
}

fn prepare(message: &Message) -> Result<Prepared, String> {
    check_device_id(&message.device_id)?;
    let reason = message.reason.trim();
    if reason.is_empty() {
        return Err("the reason must not be empty".to_owned());
    }
    let longest = MAX_COSIGNED_LIFETIME_SECS - CLOCK_ALLOWANCE_SECS;
    if !(60..=longest).contains(&message.ttl_secs) {
        return Err(format!("--ttl-secs must be from 60 to {longest}"));
    }
    let now = unix_now_secs();
    Ok(Prepared {
        keypair: message.key.load()?,
        reason: reason.to_owned(),
        not_before: now.saturating_sub(CLOCK_ALLOWANCE_SECS),
        expires_at: now.saturating_add(message.ttl_secs),
    })
}

pub fn sign_release(args: &SignRelease) -> Result<(), String> {
    if args.threshold < MIN_RELEASE_THRESHOLD {
        return Err(format!(
            "--threshold must be at least {MIN_RELEASE_THRESHOLD}"
        ));
    }
    let prepared = prepare(&args.message)?;
    let seq = ID_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let release = ReleaseGrant {
        release_id: format!(
            "rel_{}_{}_{seq}",
            unix_now_secs(),
            prepared.keypair.key_id()
        ),
        device_id: args.message.device_id.clone(),
        holders_version: args.holders_version,
        threshold: args.threshold,
        reason: prepared.reason,
        not_before: prepared.not_before,
        expires_at: prepared.expires_at,
    };
    let envelope = release
        .sign(&prepared.keypair)
        .map_err(|e| format!("signing failed: {e}"))?;
    write_envelope(&envelope, args.message.out.as_deref())
}

pub fn sign_key_holders(args: &SignKeyHolders) -> Result<(), String> {
    let prepared = prepare(&args.message)?;
    let keys = args
        .holders
        .iter()
        .map(|holder| load_public_key(holder))
        .collect::<Result<Vec<_>, _>>()?;
    if keys.len() < 2 {
        return Err("name at least two key holders".to_owned());
    }
    ReleaseKeyHolders::at_enrollment(keys.clone(), args.threshold).map_err(|e| e.to_string())?;
    let change = KeyHolderChange {
        device_id: args.message.device_id.clone(),
        version: args.version,
        threshold: args.threshold,
        holders: keys.iter().map(ModeratorPublicKey::to_base64url).collect(),
        reason: prepared.reason,
        not_before: prepared.not_before,
        expires_at: prepared.expires_at,
    };
    let envelope = change
        .sign(&prepared.keypair)
        .map_err(|e| format!("signing failed: {e}"))?;
    eprintln!("note: {RULES_KEY_STAYS}");
    if let Some(warning) = lost_key_warning(keys.len(), args.threshold) {
        eprintln!("{warning}");
    }
    write_envelope(&envelope, args.message.out.as_deref())
}

/// What to say about a set of key holders that has no key to spare.
fn lost_key_warning(holders: usize, threshold: u32) -> Option<String> {
    one_lost_key_locks_device(holders, threshold).then(|| {
        format!(
            "warning: a release needs {threshold} of these {holders} key holders. If one of them loses their key, nobody can ever release the device. Name one more key holder, and let everybody keep a second copy of their key."
        )
    })
}

/// What to say before a device enrolls with `holders`.
pub fn enrollment_warning(holders: &ReleaseKeyHolders) -> Option<String> {
    if holders.has_only_one_holder() {
        return Some(
            "warning: the moderator is the only key holder, so nobody can release this device. Name others with --release-holders. They can be added later, and then no release counts for 14 days."
                .to_owned(),
        );
    }
    lost_key_warning(holders.keys().len(), holders.threshold())
}

pub fn cosign(args: &Cosign) -> Result<(), String> {
    let raw = fs::read_to_string(&args.envelope)
        .map_err(|e| format!("failed to read {}: {e}", args.envelope.display()))?;
    let mut envelope: CosignedEnvelope = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse {}: {e}", args.envelope.display()))?;
    let (kind, summary) = describe(&envelope, unix_now_secs())?;
    let keypair = args.key.load()?;
    eprintln!("{summary}");
    envelope
        .add_signature(kind, &keypair)
        .map_err(|e| format!("signing failed: {e}"))?;
    write_envelope(&envelope, args.out.as_deref())
}

/// What a person puts their signature under.
fn describe(envelope: &CosignedEnvelope, now: u64) -> Result<(CosignedKind, String), String> {
    if let Ok(release) = ReleaseGrant::read_unverified(envelope) {
        return Ok((
            CosignedKind::Release,
            format!(
                "You are signing the RELEASE of device {}. Vigil stops protecting it.\n  reason: {:?}\n  signatures needed: {}\n  {}",
                release.device_id,
                release.reason,
                release.threshold,
                time_left(release.expires_at, now)
            ),
        ));
    }
    let change = KeyHolderChange::read_unverified(envelope)
        .map_err(|e| format!("neither a release nor a change of the key holders: {e}"))?;
    let holders = change
        .holders
        .iter()
        .map(|key| {
            ModeratorPublicKey::from_base64url(key)
                .map(|key| format!("\n    {} ({})", key.to_base64url(), key.key_id()))
                .map_err(|e| format!("invalid key in the new set: {e}"))
        })
        .collect::<Result<String, _>>()?;
    let warning = lost_key_warning(change.holders.len(), change.threshold)
        .map_or_else(String::new, |warning| format!("\n{warning}"));
    Ok((
        CosignedKind::KeyHolders,
        format!(
            "You are signing version {} of the KEY HOLDERS who can release device {}.\n  reason: {:?}\n  signatures needed for a release from then on: {}\n  {}\n  key holders:{holders}\n{RULES_KEY_STAYS}{warning}",
            change.version,
            change.device_id,
            change.reason,
            change.threshold,
            time_left(change.expires_at, now)
        ),
    ))
}

/// How long a message is still valid, because nobody can read a Unix timestamp.
fn time_left(expires_at: u64, now: u64) -> String {
    let hours = expires_at.saturating_sub(now) / 3_600;
    let unit =
        |count: u64, name: &str| format!("{count} {name}{}", if count == 1 { "" } else { "s" });
    if expires_at <= now {
        "no longer valid: its time has ended, and no device accepts it".to_owned()
    } else if hours == 0 {
        "valid for less than an hour".to_owned()
    } else if hours < 48 {
        format!("valid for {}", unit(hours, "more hour"))
    } else {
        format!("valid for {}", unit(hours / 24, "more day"))
    }
}

fn write_envelope(envelope: &CosignedEnvelope, out: Option<&Path>) -> Result<(), String> {
    let rendered = serde_json::to_string_pretty(envelope)
        .map_err(|e| format!("failed to serialize the message: {e}"))?;
    if let Some(path) = out {
        return fs::write(path, format!("{rendered}\n"))
            .map_err(|e| format!("failed to write {}: {e}", path.display()));
    }
    println!("{rendered}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_time_left_is_in_words() {
        let now = 1_000_000;
        for (secs, text) in [
            (60, "valid for less than an hour"),
            (3_600, "valid for 1 more hour"),
            (47 * 3_600, "valid for 47 more hours"),
            (71 * 3_600 + 5, "valid for 2 more days"),
        ] {
            assert_eq!(time_left(now + secs, now), text);
        }
        for ended in [now, now - 1] {
            assert!(time_left(ended, now).starts_with("no longer valid"));
        }
    }
}
