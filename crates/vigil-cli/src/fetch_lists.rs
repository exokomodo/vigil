//! `vigilctl fetch-lists`: download lists of sites, check them and compile them into one.
//!
//! This runs where the moderator signs, and not on the server, because the signature on the digest says
//! that the moderator chose the list.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use reqwest::{Client, Url};
use serde::Serialize;
use uuid::Uuid;
use vigil_core::{
    BlocklistRef, ListSource, ListSourceSummary, ListSources, PolicyBundle, validate_web_url,
};

use crate::parse_policy_file;

/// Largest download accepted for one list.
const MAX_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const DAY_SECS: u64 = 86_400;
/// Rules that end sooner than this get a warning, because they may end before they are next renewed.
const NEAR_END_DAYS: u64 = 30;

#[derive(Debug, clap::Args)]
pub struct FetchLists {
    /// Category to get sites for. May be repeated. The default is every category that the policy denies,
    /// or without a policy every category that has a source.
    #[arg(long = "category")]
    categories: Vec<String>,

    /// File with other sources, laid out like `data/list-sources.toml`.
    #[arg(long)]
    sources: Option<PathBuf>,

    /// Where to write the compiled list. A note of what is in it goes to `<out>.sources.json`.
    #[arg(long)]
    out: PathBuf,

    /// Policy to prepare for the new list (`.toml` or `.json`). It is not changed itself.
    #[arg(long, requires = "policy_out")]
    policy: Option<PathBuf>,

    /// Where to write the prepared policy as JSON: the next version, with a new `policy_id` and the digest
    /// of the new list.
    #[arg(long, requires = "policy")]
    policy_out: Option<PathBuf>,

    /// Let the prepared policy end this many days from now (minimum `1`). Without this it ends when the
    /// old one does.
    #[arg(long, requires = "policy", value_parser = clap::value_parser!(u32).range(1..))]
    ttl_days: Option<u32>,
}

/// What the list is made of. It is printed, and kept beside the list.
#[derive(Debug, Serialize)]
struct FetchSummary {
    out: String,
    fetched_at: u64,
    payload_sha256: String,
    entry_count: usize,
    size_bytes: usize,
    sources: Vec<ListSourceSummary>,
    /// Wanted categories for which there is no source, so nothing blocks them.
    categories_without_sites: Vec<String>,
}

pub fn run(args: &FetchLists, now: u64) -> Result<(), String> {
    let sources = match &args.sources {
        None => ListSources::bundled(),
        Some(path) => ListSources::from_toml(&read(path)?),
    }
    .map_err(|e| e.to_string())?;
    let policy = args
        .policy
        .as_deref()
        .map(|path| next_policy(parse_policy_file(path, &read(path)?)?, args.ttl_days, now))
        .transpose()?;

    let wanted = wanted_categories(&args.categories, policy.as_ref(), &sources);
    let chosen = sources.for_categories(&wanted);
    if chosen.is_empty() {
        return Err(format!(
            "there is no source for {}. Name one with --sources, or compile a list of your own with compile-lists",
            join(&wanted)
        ));
    }
    let downloads = download_all(&chosen)?;
    let (bytes, summaries) = sources.compile(&downloads).map_err(|e| {
        format!("{e}. Nothing was written. Keep the list that you have, and try again later")
    })?;
    let list = BlocklistRef::parse(&bytes).map_err(|e| format!("the new list is damaged: {e}"))?;
    let digest = list.payload_sha256_hex();

    let summary = FetchSummary {
        out: args.out.display().to_string(),
        fetched_at: now,
        payload_sha256: digest.clone(),
        entry_count: list.entry_count(),
        size_bytes: list.byte_len(),
        sources: summaries,
        categories_without_sites: wanted
            .into_iter()
            .filter(|category| list.category_bitmask(category) == 0)
            .collect(),
    };
    write(&args.out, &bytes)?;
    let rendered = to_json(&summary)?;
    write(&note_path(&args.out), rendered.as_bytes())?;
    print!("{rendered}");
    if !summary.categories_without_sites.is_empty() {
        eprintln!(
            "warning: there is no source for these categories, so nothing will block them: {}",
            summary.categories_without_sites.join(", ")
        );
    }

    if let (Some(mut policy), Some(path)) = (policy, &args.policy_out) {
        policy.categories.list_bundle_sha256 = Some(digest);
        write(path, to_json(&policy)?.as_bytes())?;
        eprintln!(
            "wrote version {} of the policy to {}, with the new policy_id {}. Read it, then sign it with: \
             vigilctl sign-policy --category-list {}",
            policy.policy_version,
            path.display(),
            policy.policy_id,
            args.out.display()
        );
        eprintln!(
            "{}",
            describe_end(policy.expires_at, now, args.ttl_days.is_some())
        );
    }
    Ok(())
}

/// The policy that replaces `policy`, still without the digest of the new list.
pub fn next_policy(
    mut policy: PolicyBundle,
    ttl_days: Option<u32>,
    now: u64,
) -> Result<PolicyBundle, String> {
    policy.policy_version = policy
        .policy_version
        .checked_add(1)
        .ok_or("the policy has the highest possible version")?;
    // The server refuses an ID that it has seen, for whichever user that was.
    policy.policy_id = format!("pol_{}", Uuid::new_v4().simple());
    if let Some(days) = ttl_days {
        policy.expires_at = now.saturating_add(u64::from(days) * DAY_SECS);
        if policy.expires_at <= policy.not_before {
            return Err(
                "with these --ttl-days the policy would end before its not_before".to_owned(),
            );
        }
    }
    Ok(policy)
}

/// Say when the prepared policy ends, because nobody notices that by reading a Unix timestamp.
pub fn describe_end(expires_at: u64, now: u64, is_new: bool) -> String {
    let days = expires_at.saturating_sub(now).div_ceil(DAY_SECS);
    let unit = if days == 1 { "day" } else { "days" };
    if is_new {
        return format!("the policy now ends in {days} {unit}");
    }
    let hint = "To set a new end, run this again with --ttl-days 90";
    if expires_at <= now {
        format!(
            "warning: the policy has already ended, and its end was not changed. A new device cannot join \
             with it. {hint}"
        )
    } else if days < NEAR_END_DAYS {
        format!("warning: the policy ends in {days} {unit}, and its end was not changed. {hint}")
    } else {
        format!("the policy ends in {days} {unit}. Its end was not changed. {hint}")
    }
}

fn wanted_categories(
    named: &[String],
    policy: Option<&PolicyBundle>,
    sources: &ListSources,
) -> BTreeSet<String> {
    let clean = |category: &String| category.trim().to_ascii_lowercase();
    if !named.is_empty() {
        return named.iter().map(clean).collect();
    }
    policy.map_or_else(
        || {
            sources
                .sources
                .iter()
                .flat_map(|s| &s.categories)
                .map(clean)
                .collect()
        },
        |policy| policy.categories.deny.iter().map(clean).collect(),
    )
}

pub fn download_all<'a>(
    chosen: &[&'a ListSource],
) -> Result<Vec<(&'a ListSource, String)>, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start downloading: {e}"))?;
    runtime.block_on(async {
        let mut downloads = Vec::new();
        for source in chosen {
            eprintln!("downloading {} from {}", source.id, source.homepage);
            let text = download(&source.url, MAX_DOWNLOAD_BYTES)
                .await
                .map_err(|e| format!("cannot download the list {}: {e}", source.id))?;
            downloads.push((*source, text));
        }
        Ok(downloads)
    })
}

/// Download a text of at most `max_bytes`.
pub async fn download(url: &str, max_bytes: usize) -> Result<String, String> {
    validate_web_url(url).map_err(|e| e.to_string())?;
    let url = Url::parse(url).map_err(|e| e.to_string())?;
    let is_local = matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
    let explain = |e: reqwest::Error| {
        // The outer error says only that the request failed.
        std::error::Error::source(&e).map_or_else(|| e.to_string(), |cause| format!("{e}: {cause}"))
    };
    let client = Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(DOWNLOAD_TIMEOUT)
        .https_only(!is_local)
        .build()
        .map_err(explain)?;
    let mut response = client
        .get(url)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(explain)?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(explain)? {
        if body.len() + chunk.len() > max_bytes {
            return Err(format!("it is larger than {max_bytes} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_| "it is not text".to_owned())
}

pub fn note_path(out: &Path) -> PathBuf {
    let mut name = out.as_os_str().to_owned();
    name.push(".sources.json");
    PathBuf::from(name)
}

fn join(names: &BTreeSet<String>) -> String {
    Vec::from_iter(names.iter().map(String::as_str)).join(", ")
}

pub fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))
}

pub fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

pub fn to_json(value: &impl Serialize) -> Result<String, String> {
    serde_json::to_string_pretty(value)
        .map(|json| format!("{json}\n"))
        .map_err(|e| format!("failed to serialize: {e}"))
}

#[cfg(test)]
mod tests {
    use vigil_core::{StarterProfileKind, build_starter_policy};

    use super::*;

    const NOW: u64 = 1_797_600_000;

    fn policy() -> PolicyBundle {
        build_starter_policy(
            StarterProfileKind::Standard,
            "pol_old",
            "usr_sam",
            None,
            NOW,
            90,
        )
    }

    #[test]
    fn the_next_policy_differs_only_in_its_id_and_version() {
        let next = next_policy(policy(), None, NOW).expect("next");
        let other = next_policy(policy(), None, NOW).expect("next");
        assert_ne!(next.policy_id, "pol_old");
        assert_ne!(next.policy_id, other.policy_id);
        let expected = PolicyBundle {
            policy_id: next.policy_id.clone(),
            policy_version: policy().policy_version + 1,
            ..policy()
        };
        assert_eq!(next, expected);
    }

    #[test]
    fn a_new_end_is_counted_from_now_and_needs_to_be_after_the_start() {
        let next = next_policy(policy(), Some(60), NOW + 80 * DAY_SECS).expect("next");
        assert_eq!(next.expires_at, NOW + 140 * DAY_SECS);
        let future = PolicyBundle {
            not_before: NOW + 2 * DAY_SECS,
            ..policy()
        };
        assert!(next_policy(future.clone(), Some(2), NOW).is_err());
        assert!(next_policy(future, Some(3), NOW).is_ok());
    }

    #[test]
    fn an_end_that_stays_is_said_and_one_that_is_near_or_past_is_a_warning() {
        let end = |secs: u64| describe_end(NOW + secs, NOW, false);
        let calm = end(90 * DAY_SECS - 5);
        assert!(calm.starts_with("the policy ends in 90 days. Its end was not changed."));
        assert!(end(30 * DAY_SECS).starts_with("the policy ends in 30 days"));
        assert!(end(29 * DAY_SECS).starts_with("warning: the policy ends in 29 days, and its end"));
        assert!(end(1).starts_with("warning: the policy ends in 1 day, "));
        for past in [0, 1] {
            let text = describe_end(NOW - past, NOW, false);
            assert!(text.starts_with("warning: the policy has already ended"));
            assert!(text.contains("--ttl-days 90"));
        }
        assert_eq!(
            describe_end(NOW + DAY_SECS, NOW, true),
            "the policy now ends in 1 day"
        );
    }
}
