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
use vigil_core::{
    BlocklistRef, ListSource, ListSourceSummary, ListSources, PolicyBundle, validate_web_url,
};

use crate::parse_policy_file;

/// Largest download accepted for one list.
const MAX_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);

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

    /// Where to write the prepared policy as JSON: the next version, with the digest of the new list.
    #[arg(long, requires = "policy")]
    policy_out: Option<PathBuf>,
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
        .map(|path| parse_policy_file(path, &read(path)?))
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
        policy.policy_version = policy
            .policy_version
            .checked_add(1)
            .ok_or("the policy has the highest possible version")?;
        write(path, to_json(&policy)?.as_bytes())?;
        eprintln!(
            "wrote version {} of the policy to {}. Read it, then sign it with: vigilctl sign-policy \
             --category-list {}",
            policy.policy_version,
            path.display(),
            args.out.display()
        );
    }
    Ok(())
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

fn download_all<'a>(chosen: &[&'a ListSource]) -> Result<Vec<(&'a ListSource, String)>, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start downloading: {e}"))?;
    runtime.block_on(async {
        let mut downloads = Vec::new();
        for source in chosen {
            eprintln!("downloading {} from {}", source.id, source.homepage);
            let text = download(source)
                .await
                .map_err(|e| format!("cannot download the list {}: {e}", source.id))?;
            downloads.push((*source, text));
        }
        Ok(downloads)
    })
}

async fn download(source: &ListSource) -> Result<String, String> {
    validate_web_url(&source.url).map_err(|e| e.to_string())?;
    let url = Url::parse(&source.url).map_err(|e| e.to_string())?;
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
        if body.len() + chunk.len() > MAX_DOWNLOAD_BYTES {
            return Err(format!("it is larger than {MAX_DOWNLOAD_BYTES} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_| "it is not text".to_owned())
}

fn note_path(out: &Path) -> PathBuf {
    let mut name = out.as_os_str().to_owned();
    name.push(".sources.json");
    PathBuf::from(name)
}

fn join(names: &BTreeSet<String>) -> String {
    Vec::from_iter(names.iter().map(String::as_str)).join(", ")
}

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn to_json(value: &impl Serialize) -> Result<String, String> {
    serde_json::to_string_pretty(value)
        .map(|json| format!("{json}\n"))
        .map_err(|e| format!("failed to serialize: {e}"))
}
