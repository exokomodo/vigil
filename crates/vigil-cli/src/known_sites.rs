//! `vigilctl compile-known-sites`: make the list of known sites from public sources.
//!
//! Like `fetch-lists`, this runs where the moderator signs. Everything is downloaded but the file of popular sites:
//! that one is compressed, and [`popular_text`] is the only place that knows where it comes from.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use vigil_core::{
    BlocklistRef, CATEGORY_KNOWN_SITE, KnownSiteRole, KnownSiteSource, KnownSiteSources,
    KnownSiteText, KnownSitesSummary, ListSources, NEVER_KNOWN_CATEGORIES, PolicyBundle,
    UnlistedSites, UnlistedSitesMode,
};

use crate::fetch_lists::{download, download_all, note_path, read, to_json, write};

const BYTES_PER_MB: u64 = 1024 * 1024;
/// How many times larger than its download the unpacked file may be.
const MAX_UNPACKED_RATIO: u64 = 4;
/// A file that is older than this many months gets a warning. A new one comes out each month.
const OLD_AFTER_MONTHS: u32 = 3;

#[derive(Debug, clap::Args)]
pub struct CompileKnownSites {
    /// The unpacked file of popular sites, with the name that it was downloaded with, such as `202611.csv`. Run the
    /// command without this to see where to get it.
    #[arg(long)]
    popular: Option<PathBuf>,

    /// File with other sources, laid out like `data/known-site-sources.toml`.
    #[arg(long)]
    sources: Option<PathBuf>,

    /// File with other lists for categories, laid out like `data/list-sources.toml`. Their adult, gambling, proxy and
    /// VPN sites are left out.
    #[arg(long)]
    category_sources: Option<PathBuf>,

    /// Where to write the compiled list. A note of what is in it goes to `<out>.sources.json`.
    #[arg(long)]
    out: PathBuf,
}

/// What the list is made of. It is printed, and kept beside the list.
#[derive(Debug, Serialize)]
struct KnownSitesNote {
    out: String,
    made_at: u64,
    payload_sha256: String,
    size_bytes: usize,
    #[serde(flatten)]
    contents: KnownSitesSummary,
}

pub fn run(args: &CompileKnownSites, now: u64) -> Result<(), String> {
    let sources = match &args.sources {
        None => KnownSiteSources::bundled(),
        Some(path) => KnownSiteSources::from_toml(&read(path)?),
    }
    .map_err(|e| e.to_string())?;
    let lists = match &args.category_sources {
        None => ListSources::bundled(),
        Some(path) => ListSources::from_toml(&read(path)?),
    }
    .map_err(|e| e.to_string())?;
    let this_month = Month::of(now);

    // First what can be wrong without a download.
    let mut texts = Vec::new();
    for source in &sources.sources {
        if source.role == KnownSiteRole::Popular {
            let (month, text) = popular_text(source, args.popular.as_deref(), this_month)?;
            texts.push((source, month, text));
        }
    }
    for source in &sources.sources {
        if source.role != KnownSiteRole::Popular {
            texts.push((source, this_month, download_source(source)?));
        }
    }
    let never = BTreeSet::from(NEVER_KNOWN_CATEGORIES.map(str::to_owned));
    let category_lists = download_all(&lists.for_categories(&never))?;

    let texts: Vec<_> = texts
        .into_iter()
        .map(|(source, month, text)| (source, month.to_string(), text))
        .collect();
    let texts: Vec<_> = texts
        .iter()
        .map(|(source, month, text)| KnownSiteText {
            source,
            month,
            text,
        })
        .collect();
    let (bytes, contents) = sources
        .compile(&texts, &lists, &category_lists)
        .map_err(|e| {
            format!("{e}. Nothing was written. Keep the list that you have, and try again later")
        })?;
    let list = BlocklistRef::parse(&bytes).map_err(|e| format!("the new list is damaged: {e}"))?;

    let note = KnownSitesNote {
        out: args.out.display().to_string(),
        made_at: now,
        payload_sha256: list.payload_sha256_hex(),
        size_bytes: list.byte_len(),
        contents,
    };
    let rendered = to_json(&note)?;
    write(&args.out, &bytes)?;
    write(&note_path(&args.out), rendered.as_bytes())?;
    print!("{rendered}");
    eprint!("{}", explain(&note.contents));
    Ok(())
}

/// What the ally should know before using the list, and the credit that the sources ask for.
fn explain(contents: &KnownSitesSummary) -> String {
    use std::fmt::Write as _;

    let mut text = format!(
        "This list has {} known sites. They are popular sites, and nobody looked at each of them.\n\
         - Some adult and gambling sites can be on it, because the lists that take them out do not know every one. Keep \
         those categories blocked too.\n\
         - Many good sites are not on it, above all small and local ones and those in other languages than English. \
         Expect more requests, and most of them in the first weeks.\n\
         Made from:\n",
        contents.known_sites
    );
    for source in &contents.sources {
        let _ = write!(text, "- {}, as of {}", source.credit, source.month);
        if let Some(note) = &source.note {
            let _ = write!(text, ". {note}");
        }
        text.push('\n');
    }
    for list in &contents.category_lists {
        let _ = writeln!(
            text,
            "- Left out: the sites of {} ({}, {})",
            list.id, list.homepage, list.licence
        );
    }
    text
}

/// What the ally should know before signing rules that block every site that nobody listed, or hide pictures there.
/// `list_path` is the compiled list of known sites, if they have it at hand.
pub fn warnings(policy: &PolicyBundle, list_path: Option<&Path>) -> Result<Vec<String>, String> {
    let bytes = list_path
        .map(|path| fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display())))
        .transpose()?;
    let list = bytes
        .as_deref()
        .map(BlocklistRef::parse)
        .transpose()
        .map_err(|e| format!("invalid list of known sites: {e}"))?;
    let mut warnings = Vec::new();
    if let Some(section) = &policy.unlisted_sites {
        warnings.extend(unlisted_warnings(policy, section));
    }
    if policy.safesearch.hide_unknown_site_images {
        warnings.extend(picture_warnings(policy));
    }
    warnings.extend(match (policy.known_sites_list(), &list) {
        (None, Some(_)) => Some(
            "the policy names no list of known sites, in unlisted_sites or for hiding pictures, so no device uses the \
             one given"
                .to_owned(),
        ),
        (Some(_), None) => Some(
            "nobody checked that the policy names your list of known sites. Pass the list with --known-sites"
                .to_owned(),
        ),
        (Some(digest), Some(list)) if list.verify_expected_sha256(digest).is_err() => {
            Some(format!(
                "the policy names another list of known sites than the one given, whose payload_sha256 is {}. A device \
                 without the list that the policy names keeps its old policy",
                list.payload_sha256_hex()
            ))
        }
        (Some(_), Some(list)) if !list.categories().contains(&CATEGORY_KNOWN_SITE) => {
            let opens_known = policy
                .unlisted_sites
                .as_ref()
                .is_some_and(|section| section.mode == UnlistedSitesMode::KnownSites);
            let consequence = if opens_known {
                "only approved ones will open"
            } else {
                "only approved ones will have pictures"
            };
            (opens_known || policy.safesearch.hide_unknown_site_images).then(|| {
                format!(
                    "the list has no known sites, so {consequence}. Make one with compile-known-sites"
                )
            })
        }
        (None, None) | (Some(_), Some(_)) => None,
    });
    Ok(warnings)
}

/// What hiding pictures on unknown sites means for the person.
fn picture_warnings(policy: &PolicyBundle) -> Vec<String> {
    let sites = if policy.known_sites_list().is_some() {
        "that is neither on the list of known sites nor approved. Many good sites are not on it, above all small and \
         local ones, so pictures will be missing in many places"
    } else {
        "that is not approved, because it names no list of known sites. That is nearly the whole web. Make a list with \
         compile-known-sites and set safesearch.known_sites_sha256"
    };
    vec![
        format!(
            "this policy hides pictures on every site {sites}. Text and links stay. Tell the person whose devices these \
             are before you sign it"
        ),
        "only Vigil's browser extension hides these pictures, in a browser that is connected to the Linux daemon. Update \
         both first, because older ones ignore the rule"
            .to_owned(),
    ]
}

/// What blocking every site that nobody listed means.
fn unlisted_warnings(policy: &PolicyBundle, section: &UnlistedSites) -> Vec<String> {
    let mut warnings = vec![
        "this policy blocks every site that is neither known nor approved. Only the Linux daemon can do that, with \
         Vigil's browser extension for pages. The server refuses the policy if another device would get it"
            .to_owned(),
        format!(
            "whoever runs the server can read the {} approved sites in domains.allow. Tell the person whose devices \
             these are",
            policy.domains.allow.len()
        ),
    ];
    let learning_secs = section
        .starts_at
        .map_or(0, |start| start.saturating_sub(policy.not_before));
    warnings.push(if learning_secs == 0 {
        "blocking starts as soon as the policy is in force. Set unlisted_sites.starts_at for a learning week first"
            .to_owned()
    } else {
        format!(
            "blocking of unlisted sites starts {} hours after the policy does. Until then they open, and the device \
             notes which would be blocked",
            learning_secs.div_ceil(3_600)
        )
    });
    warnings
}

/// The text of the file of popular sites, and its month.
fn popular_text(
    source: &KnownSiteSource,
    path: Option<&Path>,
    this_month: Month,
) -> Result<(Month, String), String> {
    let how = || {
        format!(
            "Download {} with the newest month that is there in place of {{month}}, such as {}. Unpack it with gunzip, \
             and name the unpacked file with --popular, without giving it another name. {}",
            source.url,
            this_month.before().compact(),
            source.note.as_deref().unwrap_or_default()
        )
    };
    let path = path.ok_or_else(|| format!("the file of popular sites is missing. {}", how()))?;
    let shown = path.display();
    let month = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(".csv"))
        .and_then(Month::parse)
        .ok_or_else(|| {
            format!(
                "the name of {shown} does not say what month it is from. {}",
                how()
            )
        })?;
    if month > this_month {
        return Err(format!(
            "{shown} is named after a month that has not come yet"
        ));
    }
    let max_bytes = u64::from(source.max_download_mb) * BYTES_PER_MB * MAX_UNPACKED_RATIO;
    let size = fs::metadata(path)
        .map_err(|e| format!("failed to read {shown}: {e}"))?
        .len();
    if size > max_bytes {
        return Err(format!("{shown} is larger than {max_bytes} bytes"));
    }
    let bytes = fs::read(path).map_err(|e| format!("failed to read {shown}: {e}"))?;
    if bytes.starts_with(&[0x1f, 0x8b]) {
        return Err(format!(
            "{shown} is still compressed. Unpack it with gunzip"
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| format!("{shown} is not text"))?;
    if month.age_in(this_month) > OLD_AFTER_MONTHS {
        eprintln!("warning: {shown} is from {month}. There should be a newer one");
    }
    Ok((month, text))
}

fn download_source(source: &KnownSiteSource) -> Result<String, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start downloading: {e}"))?;
    eprintln!("downloading {} from {}", source.id, source.homepage);
    let max_bytes = usize::try_from(u64::from(source.max_download_mb) * BYTES_PER_MB)
        .map_err(|_| format!("the limit for {} is too high", source.id))?;
    runtime
        .block_on(download(&source.url, max_bytes))
        .map_err(|e| format!("cannot download the source {}: {e}", source.id))
}

/// A month, counted from January of the year 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Month(u32);

impl Month {
    /// The month of a Unix timestamp, in UTC.
    fn of(now: u64) -> Self {
        let is_leap = |year: u32| {
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
        };
        let mut days = now / 86_400;
        let mut month = Self(1970 * 12);
        loop {
            let length = match month.0 % 12 {
                1 => 28 + u64::from(is_leap(month.0 / 12)),
                3 | 5 | 8 | 10 => 30,
                _ => 31,
            };
            if days < length || month.0 == 9999 * 12 {
                return month;
            }
            days -= length;
            month.0 += 1;
        }
    }

    /// Read a month such as `202611`.
    fn parse(text: &str) -> Option<Self> {
        if text.len() != 6 || !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let (year, month) = text.split_at(4);
        let (year, month): (u32, u32) = (year.parse().ok()?, month.parse().ok()?);
        (1..=12)
            .contains(&month)
            .then(|| Self(year * 12 + month - 1))
    }

    fn before(self) -> Self {
        Self(self.0.saturating_sub(1))
    }

    fn age_in(self, later: Self) -> u32 {
        later.0.saturating_sub(self.0)
    }

    /// As in a file name, such as `202611`.
    fn compact(self) -> String {
        format!("{:04}{:02}", self.0 / 12, self.0 % 12 + 1)
    }
}

impl std::fmt::Display for Month {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}-{:02}", self.0 / 12, self.0 % 12 + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_month_is_read_from_a_time_and_from_a_file_name() {
        for (secs, month) in [
            (0, "1970-01"),
            (2_678_399, "1970-01"),
            (2_678_400, "1970-02"),
            (951_782_400, "2000-02"),
            (951_868_800, "2000-03"),
            (1_798_329_600, "2026-12"),
            (1_798_761_600, "2027-01"),
        ] {
            assert_eq!(Month::of(secs).to_string(), month);
        }
        assert_eq!(Month::parse("202611"), Some(Month(2026 * 12 + 10)));
        assert_eq!(
            Month::parse("202701").expect("month").before().compact(),
            "202612"
        );
        for bad in [
            "", "current", "202600", "202613", "20261", "2026111", "+20261",
        ] {
            assert_eq!(Month::parse(bad), None, "{bad}");
        }
        let age = |from: &str| Month::parse(from).expect("month").age_in(Month(2027 * 12));
        assert_eq!([age("202611"), age("202701")], [2, 0]);
    }
}
