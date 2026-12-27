//! The list of known sites for a policy with [`UnlistedSites`](crate::UnlistedSites): where it comes from, how its
//! sources are read, and what must not be on it.
//!
//! No source here is a list of good sites. They say what is popular, so whatever a list for a denied category names is
//! taken out, and whatever nobody could take out stays in.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

use crate::blocklist::{BlocklistBuilder, BlocklistError, BlocklistRef};
use crate::content::public_host;
use crate::list_sources::{
    ListSource, ListSourceError, ListSourceSummary, ListSources, MAX_UNREADABLE_PER_THOUSAND,
};
use crate::policy::domain_matches_pattern;
use crate::site_request::{is_below_shared_domain, is_shared_domain};
use crate::unlisted_sites::{
    CATEGORY_KNOWN_SITE, CATEGORY_PAGE_PART, CATEGORY_PAGE_STEP, CATEGORY_SYSTEM,
};

const BUNDLED_SOURCES_TOML: &str = include_str!("../../../data/known-site-sources.toml");
const BUNDLED_NAMES_TOML: &str = include_str!("../../../data/known-site-names.toml");

/// No site in a list for one of these is a known site, whatever the policy denies.
pub const NEVER_KNOWN_CATEGORIES: [&str; 5] = [
    "adult",
    "anonymizer",
    "explicit-video",
    "gambling",
    "proxy-bypass",
];

/// The names that were chosen by hand.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KnownSiteNames {
    #[serde(rename = "schema_version")]
    _schema_version: u32,
    #[serde(rename = "license")]
    _license: String,
    page_parts: Vec<String>,
    page_steps: Vec<String>,
    system: Vec<String>,
    show_other_sites: Vec<String>,
}

static NAMES: LazyLock<KnownSiteNames> = LazyLock::new(|| {
    toml::from_str(BUNDLED_NAMES_TOML).expect("bundled data/known-site-names.toml must be valid")
});

/// Each host chosen by hand that is not a site, with its category.
fn helpers() -> impl Iterator<Item = (&'static str, &'static String)> {
    [
        (CATEGORY_PAGE_PART, &NAMES.page_parts),
        (CATEGORY_PAGE_STEP, &NAMES.page_steps),
        (CATEGORY_SYSTEM, &NAMES.system),
    ]
    .into_iter()
    .flat_map(|(category, hosts)| hosts.iter().map(move |host| (category, host)))
}

/// What a source is for, which also says how its file is laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnownSiteRole {
    /// Popular sites, as `origin,rank`.
    Popular,
    /// Sites that others link to, with the name in the third column.
    Linked,
    /// Names of public bodies under `.gov`, with the name in the first column.
    PublicBodies,
    /// Names under which anybody can register one, as the Public Suffix List has them.
    Suffixes,
}

/// Every role. A list needs one source for each.
const ROLES: [KnownSiteRole; 4] = [
    KnownSiteRole::Popular,
    KnownSiteRole::Linked,
    KnownSiteRole::PublicBodies,
    KnownSiteRole::Suffixes,
];

/// A source of the list of known sites.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownSiteSource {
    /// Short name.
    pub id: String,
    /// What it is for.
    pub role: KnownSiteRole,
    /// Where its publisher describes it.
    pub homepage: String,
    /// Where to download it. `{month}` stands for a month such as `202611`.
    pub url: String,
    /// Licence of the source.
    pub licence: String,
    /// The credit that its licence asks for.
    pub credit: String,
    /// What else somebody who uses it should know.
    #[serde(default)]
    pub note: Option<String>,
    /// Largest file accepted, in units of 1,048,576 bytes.
    pub max_download_mb: u32,
    /// Fewest entries of a complete file.
    pub min_entries: usize,
    /// Names that a complete file has.
    pub must_have: Vec<String>,
}

/// The sources of the list of known sites.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownSiteSources {
    /// Version of this file's layout.
    pub schema_version: u32,
    /// Licence of this file, and not of the sources.
    pub license: String,
    /// How many of the most popular sites count.
    pub most_popular: u32,
    /// Fewest known sites in a complete list.
    pub min_sites: usize,
    /// One source for each [`KnownSiteRole`].
    pub sources: Vec<KnownSiteSource>,
}

/// A source with its text.
#[derive(Debug, Clone, Copy)]
pub struct KnownSiteText<'a> {
    /// Where the text is from.
    pub source: &'a KnownSiteSource,
    /// The month that it describes, such as `2026-11`.
    pub month: &'a str,
    /// The text.
    pub text: &'a str,
}

/// What was taken from one source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KnownSiteSourceSummary {
    /// [`KnownSiteSource::id`].
    pub id: String,
    /// [`KnownSiteText::month`].
    pub month: String,
    /// [`KnownSiteSource::homepage`].
    pub homepage: String,
    /// [`KnownSiteSource::licence`].
    pub licence: String,
    /// [`KnownSiteSource::credit`].
    pub credit: String,
    /// [`KnownSiteSource::note`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Entries of the file.
    pub entries: usize,
    /// Lines that could not be read and were left out.
    pub unreadable_lines: usize,
}

/// What is in a compiled list, and what was left out of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KnownSitesSummary {
    /// Rules for known sites. One for a whole site counts once.
    pub known_sites: usize,
    /// Hosts chosen by hand that deliver parts of pages, do sign-in or payment, or serve programs.
    pub helper_hosts: usize,
    /// Popular names left out because no other source links to them.
    pub left_out_not_linked: usize,
    /// Names left out because a list for one of [`NEVER_KNOWN_CATEGORIES`] has them.
    pub left_out_by_category: usize,
    /// Names left out because anybody can have a site there.
    pub left_out_shared: usize,
    /// Names left out because they show other sites.
    pub left_out_show_other_sites: usize,
    /// Helper hosts left out because a list for one of [`NEVER_KNOWN_CATEGORIES`] has them.
    pub helper_hosts_left_out: Vec<String>,
    /// Where the known sites come from.
    pub sources: Vec<KnownSiteSourceSummary>,
    /// The lists whose sites were left out.
    pub category_lists: Vec<ListSourceSummary>,
}

/// Why a list of known sites cannot be compiled.
#[derive(Debug, thiserror::Error)]
pub enum KnownSitesError {
    /// The file with the sources cannot be read.
    #[error("the file with the sources of known sites is not valid: {0}")]
    InvalidSources(#[from] toml::de::Error),
    /// A role has no source or more than one.
    #[error("the list of known sites needs exactly one source with the role {0:?}")]
    Role(KnownSiteRole),
    /// The file has another layout.
    #[error("the source {id} does not start like such a file")]
    Layout {
        /// Name of the source.
        id: String,
    },
    /// Too many lines cannot be read.
    #[error("{unreadable} lines of the source {id} cannot be read")]
    Unreadable {
        /// Name of the source.
        id: String,
        /// Number of such lines.
        unreadable: usize,
    },
    /// The file is not complete.
    #[error("the source {id} has {entries} entries and should have at least {min_entries}")]
    TooShort {
        /// Name of the source.
        id: String,
        /// Entries found.
        entries: usize,
        /// [`KnownSiteSource::min_entries`].
        min_entries: usize,
    },
    /// The file lacks a name that it should have.
    #[error("the source {id} does not have {name}")]
    NameMissing {
        /// Name of the source.
        id: String,
        /// The first such name.
        name: String,
    },
    /// No list says which sites a category has, so they would stay in.
    #[error("there is no list for the category {0}, whose sites must be left out")]
    CategoryMissing(&'static str),
    /// Too little is left to be right.
    #[error("only {sites} known sites are left, and there should be at least {min_sites}")]
    TooFewSites {
        /// Sites left.
        sites: usize,
        /// [`KnownSiteSources::min_sites`].
        min_sites: usize,
    },
    /// A list for a category fails its checks.
    #[error(transparent)]
    CategoryList(#[from] ListSourceError),
    /// The compiled list cannot be built.
    #[error(transparent)]
    Blocklist(#[from] BlocklistError),
}

impl KnownSiteSources {
    /// The sources that Vigil recommends.
    ///
    /// # Errors
    ///
    /// Returns [`KnownSitesError`] if the bundled file is invalid, which a test rules out.
    pub fn bundled() -> Result<Self, KnownSitesError> {
        Self::from_toml(BUNDLED_SOURCES_TOML)
    }

    /// Read sources from a file with the layout of `data/known-site-sources.toml`.
    ///
    /// # Errors
    ///
    /// Returns [`KnownSitesError::InvalidSources`] for another layout, and [`KnownSitesError::Role`] unless there is
    /// one source for each role.
    pub fn from_toml(text: &str) -> Result<Self, KnownSitesError> {
        let sources: Self = toml::from_str(text)?;
        for role in ROLES {
            if sources.sources.iter().filter(|s| s.role == role).count() != 1 {
                return Err(KnownSitesError::Role(role));
            }
        }
        Ok(sources)
    }

    /// Compile the list of known sites. `category_lists` are the downloads for [`NEVER_KNOWN_CATEGORIES`].
    ///
    /// # Errors
    ///
    /// Returns [`KnownSitesError`] if a source or a list is missing or fails a check. Nothing is compiled then, because
    /// a shorter list would look like a complete one.
    pub fn compile(
        &self,
        texts: &[KnownSiteText<'_>],
        lists: &ListSources,
        category_lists: &[(&ListSource, String)],
    ) -> Result<(Vec<u8>, KnownSitesSummary), KnownSitesError> {
        let mut files = BTreeMap::new();
        let mut sources = Vec::new();
        for text in texts {
            let (entries, summary) = read(text)?;
            sources.push(summary);
            if files.insert(text.source.role, entries).is_some() {
                return Err(KnownSitesError::Role(text.source.role));
            }
        }
        let mut take = |role| files.remove(&role).ok_or(KnownSitesError::Role(role));
        let popular = take(KnownSiteRole::Popular)?;
        let linked = take(KnownSiteRole::Linked)?;
        let public_bodies = take(KnownSiteRole::PublicBodies)?;
        let suffixes = Suffixes::new(&take(KnownSiteRole::Suffixes)?);
        let linked: HashSet<&str> = linked.iter().map(|entry| entry.name.as_str()).collect();

        for category in NEVER_KNOWN_CATEGORIES {
            let has_it = |(source, _): &(&ListSource, String)| {
                source.categories.iter().any(|c| c == category)
            };
            if !category_lists.iter().any(has_it) {
                return Err(KnownSitesError::CategoryMissing(category));
            }
        }
        let mut denied_rules = Vec::new();
        let mut list_summaries = Vec::new();
        for (source, text) in category_lists {
            let (rules, summary) = lists.read(source, text)?;
            denied_rules.extend(rules.patterns());
            list_summaries.push(summary);
        }
        let mut denied = BlocklistBuilder::new();
        for rule in &denied_rules {
            denied.add_rule(rule, "denied")?;
        }
        let denied = denied.build()?;
        let denied = BlocklistRef::parse(&denied)?;

        let mut list = BlocklistBuilder::new();
        let mut helper_hosts = 0;
        let mut helper_hosts_left_out = Vec::new();
        for (category, host) in helpers() {
            if denied.lookup_mask(host) == 0 {
                list.add_rule(host, category)?;
                helper_hosts += 1;
            } else {
                helper_hosts_left_out.push(host.clone());
            }
        }

        let mut choice = Choice {
            above_kept_out: names_above(&denied_rules, &suffixes),
            denied,
            suffixes,
            linked,
            known: BTreeSet::new(),
            left_out: BTreeMap::new(),
        };
        for entry in popular
            .iter()
            .filter(|entry| entry.rank <= self.most_popular)
        {
            choice.add(&entry.name, true);
        }
        for entry in &public_bodies {
            choice.add(&entry.name, false);
        }
        let known_sites = choice.known.len();
        if known_sites < self.min_sites {
            return Err(KnownSitesError::TooFewSites {
                sites: known_sites,
                min_sites: self.min_sites,
            });
        }
        for rule in &choice.known {
            list.add_rule(rule, CATEGORY_KNOWN_SITE)?;
        }
        let left_out = |why| choice.left_out.get(&why).copied().unwrap_or(0);
        let summary = KnownSitesSummary {
            known_sites,
            helper_hosts,
            left_out_not_linked: left_out(LeftOut::NotLinked),
            left_out_by_category: left_out(LeftOut::Category),
            left_out_shared: left_out(LeftOut::Shared),
            left_out_show_other_sites: left_out(LeftOut::ShowsOtherSites),
            helper_hosts_left_out,
            sources,
            category_lists: list_summaries,
        };
        Ok((list.build()?, summary))
    }
}

/// Why a name is not a known site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LeftOut {
    Category,
    Shared,
    ShowsOtherSites,
    Helper,
    NotLinked,
}

/// Decides name by name what goes into the list.
struct Choice<'a> {
    denied: BlocklistRef<'a>,
    suffixes: Suffixes,
    linked: HashSet<&'a str>,
    /// Names with something at or below them that must stay out, so that no rule may cover everything below them.
    above_kept_out: HashSet<String>,
    known: BTreeSet<String>,
    left_out: BTreeMap<LeftOut, usize>,
}

impl Choice<'_> {
    fn add(&mut self, host: &str, needs_link: bool) {
        // The registered name that the host belongs to. A name such as `github.io` belongs to none.
        let site = self.suffixes.site_of(host);
        let is_linked = || {
            let site = site.unwrap_or(host);
            names_from(host)
                .take_while(|name| name.len() >= site.len())
                .any(|name| self.linked.contains(name))
        };
        let why = self
            .why_out(host)
            .or_else(|| (needs_link && !is_linked()).then_some(LeftOut::NotLinked));
        if let Some(why) = why {
            *self.left_out.entry(why).or_default() += 1;
            return;
        }
        if let Some(site) = site.filter(|site| self.may_count_whole(site)) {
            self.known.insert(format!("*.{site}"));
            return;
        }
        self.known.insert(host.to_owned());
        // People type the address without `www.`, and it leads to the one with it.
        if let Some(bare) = host.strip_prefix("www.")
            && site == Some(bare)
            && self.why_out(bare).is_none()
        {
            self.known.insert(bare.to_owned());
        }
    }

    fn why_out(&self, host: &str) -> Option<LeftOut> {
        if self.denied.lookup_mask(host) != 0 {
            Some(LeftOut::Category)
        } else if NAMES
            .show_other_sites
            .iter()
            .any(|entry| is_at_or_below(host, entry))
        {
            Some(LeftOut::ShowsOtherSites)
        } else if helpers().any(|(_, helper)| domain_matches_pattern(host, helper)) {
            Some(LeftOut::Helper)
        } else if is_below_shared_domain(host) || self.suffixes.is_below_hosting(host) {
            Some(LeftOut::Shared)
        } else {
            None
        }
    }

    /// Whether everything below `site` may count with it.
    fn may_count_whole(&self, site: &str) -> bool {
        // The suffixes in other scripts are not read, so such a name could be one of them.
        !site.starts_with("xn--")
            && !is_shared_domain(site)
            && !self.above_kept_out.contains(site)
            && !NAMES
                .show_other_sites
                .iter()
                .any(|entry| is_above_open_ended(site, entry))
    }
}

/// `host`, and each name above it but the last label.
fn names_from(host: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(host), |name| {
        name.split_once('.').map(|(_, above)| above)
    })
    .take_while(|name| name.contains('.'))
}

/// Every name at or above one that must stay out.
fn names_above(denied_rules: &[String], suffixes: &Suffixes) -> HashSet<String> {
    let denied = denied_rules
        .iter()
        .map(|rule| rule.strip_prefix("*.").unwrap_or(rule));
    let show_others = NAMES.show_other_sites.iter().map(String::as_str);
    denied
        .chain(show_others)
        .chain(suffixes.hosting.iter().map(String::as_str))
        .flat_map(names_from)
        .map(str::to_owned)
        .collect()
}

/// Whether `host` is `entry` or below it. An entry such as `translate.example.*` has any ending.
fn is_at_or_below(host: &str, entry: &str) -> bool {
    match entry.strip_suffix(".*") {
        None => names_from(host).any(|name| name == entry),
        Some(start) => names_from(host).any(|name| {
            name.strip_prefix(start)
                .is_some_and(|rest| rest.starts_with('.'))
        }),
    }
}

/// Whether an entry such as `translate.example.*` can name something at or below `site`, such as `example.org`.
fn is_above_open_ended(site: &str, entry: &str) -> bool {
    entry.strip_suffix(".*").is_some_and(|start| {
        names_from(start)
            .chain(start.rsplit('.').next())
            .any(|end| {
                site.strip_prefix(end)
                    .is_some_and(|rest| rest.starts_with('.'))
            })
    })
}

/// Names under which anybody can register one, or have a site.
struct Suffixes {
    /// Rules of registries, such as `co.uk`, `*.ck` and `!www.ck`.
    registries: HashSet<String>,
    /// Names of companies that let anybody have a site there, such as `github.io`.
    hosting: HashSet<String>,
}

impl Suffixes {
    fn new(entries: &[Entry]) -> Self {
        let of = |rank| {
            let entries = entries.iter().filter(move |entry| entry.rank == rank);
            entries.map(|entry| entry.name.clone()).collect()
        };
        Self {
            registries: of(REGISTRY),
            hosting: of(HOSTING),
        }
    }

    /// The name that somebody registered, such as `example.co.uk` for `www.example.co.uk`, or `None` if `host` is
    /// itself a suffix.
    fn site_of<'h>(&self, host: &'h str) -> Option<&'h str> {
        if self.hosting.contains(host) {
            return None;
        }
        let mut below = None;
        for name in names_from(host) {
            if self.registries.contains(&format!("!{name}")) {
                return Some(name);
            }
            if is_listed(&self.registries, name) {
                return below;
            }
            below = Some(name);
        }
        // Without a rule, the last label is the suffix.
        below
    }

    /// Whether `host` is below a name of [`Self::hosting`].
    fn is_below_hosting(&self, host: &str) -> bool {
        names_from(host)
            .skip(1)
            .any(|name| is_listed(&self.hosting, name))
    }
}

fn is_listed(rules: &HashSet<String>, name: &str) -> bool {
    rules.contains(name)
        || name
            .split_once('.')
            .is_some_and(|(_, above)| rules.contains(&format!("*.{above}")))
}

/// [`Entry::rank`] of a suffix that belongs to a registry.
const REGISTRY: u32 = 0;
/// [`Entry::rank`] of a suffix that belongs to a company.
const HOSTING: u32 = 1;

/// One name of a source.
struct Entry {
    name: String,
    /// How popular the site is, or for a suffix its kind. `0` for a source that has neither.
    rank: u32,
}

/// Read and check the text of one source.
fn read(text: &KnownSiteText<'_>) -> Result<(Vec<Entry>, KnownSiteSourceSummary), KnownSitesError> {
    let source = text.source;
    let id = || source.id.clone();
    let start = match source.role {
        KnownSiteRole::Popular => "origin,rank",
        KnownSiteRole::Linked => "GlobalRank,TldRank,Domain,",
        KnownSiteRole::PublicBodies => "Domain name,",
        KnownSiteRole::Suffixes => "//",
    };
    if !text.text.starts_with(start) {
        return Err(KnownSitesError::Layout { id: id() });
    }
    let mut entries = Vec::new();
    let mut unreadable = 0;
    if source.role == KnownSiteRole::Suffixes {
        let mut kind = None;
        for line in text.text.lines().map(str::trim) {
            if line.starts_with("//") {
                if line.contains("===BEGIN ICANN DOMAINS===") {
                    kind = Some(REGISTRY);
                } else if line.contains("===BEGIN PRIVATE DOMAINS===") {
                    kind = Some(HOSTING);
                }
            } else if !line.is_empty() && line.is_ascii() {
                // A name before the first heading would have no kind, and then the file has another layout.
                let rank = kind.ok_or_else(|| KnownSitesError::Layout { id: id() })?;
                let name = line.split_whitespace().next().unwrap_or_default();
                let name = name.to_ascii_lowercase();
                entries.push(Entry { name, rank });
            }
        }
        if !entries.iter().any(|entry| entry.rank == HOSTING) {
            return Err(KnownSitesError::Layout { id: id() });
        }
    } else {
        for line in text
            .text
            .lines()
            .skip(1)
            .filter(|line| !line.trim().is_empty())
        {
            match entry(source.role, line) {
                Some(entry) => entries.push(entry),
                None => unreadable += 1,
            }
        }
    }
    if unreadable * 1000 > (entries.len() + unreadable) * MAX_UNREADABLE_PER_THOUSAND {
        return Err(KnownSitesError::Unreadable {
            id: id(),
            unreadable,
        });
    }
    if entries.len() < source.min_entries {
        return Err(KnownSitesError::TooShort {
            id: id(),
            entries: entries.len(),
            min_entries: source.min_entries,
        });
    }
    let is_missing = |name: &&String| !entries.iter().any(|entry| entry.name == **name);
    if let Some(name) = source.must_have.iter().find(is_missing) {
        return Err(KnownSitesError::NameMissing {
            id: id(),
            name: name.clone(),
        });
    }
    let summary = KnownSiteSourceSummary {
        id: id(),
        month: text.month.to_owned(),
        homepage: source.homepage.clone(),
        licence: source.licence.clone(),
        credit: source.credit.clone(),
        note: source.note.clone(),
        entries: entries.len(),
        unreadable_lines: unreadable,
    };
    Ok((entries, summary))
}

/// The name in one line of a table, or `None` if there is none that a public website can have.
fn entry(role: KnownSiteRole, line: &str) -> Option<Entry> {
    let mut columns = line.split(',').map(str::trim);
    let (name, rank) = match role {
        KnownSiteRole::Popular => {
            let origin = columns.next()?;
            let host = origin
                .strip_prefix("https://")
                .or_else(|| origin.strip_prefix("http://"))?;
            let host = host.split_once(':').map_or(host, |(host, _port)| host);
            (host, columns.next()?.parse().ok()?)
        }
        KnownSiteRole::Linked => (columns.nth(2)?, 0),
        KnownSiteRole::PublicBodies => {
            let name = columns.next()?;
            let (_, top) = name.rsplit_once('.')?;
            (name, top.eq_ignore_ascii_case("gov").then_some(0)?)
        }
        KnownSiteRole::Suffixes => return None,
    };
    public_host(name).map(|name| Entry { name, rank })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unlisted_sites::{
        PageHost, UnlistedSites, UnlistedSitesMode, helper_page, why_open,
    };
    use crate::{Blocklist, DecisionReason, exact_site, is_starter_site};

    const POPULAR: &str = "origin,rank\n\
        https://www.shop.test,1000\nhttps://news.co.uk,1000\nhttps://m.paper.co.uk:8443,1000\n\
        https://nobody-links.test,1000\nhttps://rare.test,5000\n\
        https://bets.test,1000\nhttps://www.mixed.test,1000\nhttps://mail.mixed.test,1000\n\
        https://sam.github.io,1000\nhttps://github.io,1000\nhttps://sam.hosting.test,1000\n\
        https://www.google.com,1000\nhttps://www.google.com.br,1000\nhttps://translate.google.com.br,1000\n\
        https://archive.org,1000\nhttps://web.archive.org,1000\nhttps://accounts.google.com,1000\n\
        https://www.xn--55qx5d.cn,1000\nhttps://www.city.wide.test,1000\n";
    const LINKED: &str = "GlobalRank,TldRank,Domain,TLD\n1,1,shop.test,test\n2,1,news.co.uk,uk\n\
        3,1,paper.co.uk,uk\n4,1,bets.test,test\n5,1,mixed.test,test\n6,1,github.io,io\n7,1,hosting.test,test\n\
        8,1,google.com,com\n9,1,google.com.br,br\n10,1,archive.org,org\n11,1,rare.test,test\n\
        12,1,xn--55qx5d.cn,cn\n13,1,wide.test,test\n";
    const PUBLIC_BODIES: &str = "Domain name,Domain type\ntown.gov,City\n";
    const SUFFIXES: &str = "// Test\n// ===BEGIN ICANN DOMAINS===\ncom\nuk\nco.uk\ncom.br\n*.wide.test\n公司.cn\n\
        // ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\ngithub.io\nhosting.test\n";
    const DENIED: &str = "bets.test\ncasino.mixed.test\n";

    fn sources() -> KnownSiteSources {
        let source = |role| KnownSiteSource {
            id: format!("{role:?}"),
            role,
            homepage: "https://source.test".to_owned(),
            url: "https://source.test/list".to_owned(),
            licence: "CC0-1.0".to_owned(),
            credit: "Somebody".to_owned(),
            note: None,
            max_download_mb: 1,
            min_entries: 1,
            must_have: Vec::new(),
        };
        KnownSiteSources {
            schema_version: 1,
            license: "CC0-1.0".to_owned(),
            most_popular: 1000,
            min_sites: 1,
            sources: ROLES.map(source).to_vec(),
        }
    }

    fn lists() -> ListSources {
        let toml = "schema_version = 1\nlicense = \"CC0-1.0\"\n[[sources]]\nid = \"bad\"\n\
             categories = [\"adult\", \"anonymizer\", \"explicit-video\", \"gambling\", \"proxy-bypass\"]\n\
             url = \"https://l.test\"\nhomepage = \"https://l.test\"\nlicence = \"MIT\"\ncovers_subdomains = true\n\
             min_entries = 1\nmust_have = [\"bets.test\"]\n";
        ListSources::from_toml(toml).expect("lists")
    }

    /// Compile the test files, with `replaced` in place of the one with that role.
    fn compile_with(
        sources: &KnownSiteSources,
        replaced: Option<(KnownSiteRole, &str)>,
        denied: &str,
    ) -> Result<(Vec<u8>, KnownSitesSummary), KnownSitesError> {
        let texts = [POPULAR, LINKED, PUBLIC_BODIES, SUFFIXES];
        let texts: Vec<_> = std::iter::zip(&sources.sources, texts)
            .map(|(source, text)| KnownSiteText {
                source,
                month: "2026-11",
                text: replaced
                    .filter(|(role, _)| *role == source.role)
                    .map_or(text, |(_, text)| text),
            })
            .collect();
        let lists = lists();
        sources.compile(&texts, &lists, &[(&lists.sources[0], denied.to_owned())])
    }

    fn compile() -> (Blocklist, KnownSitesSummary) {
        let (bytes, summary) = compile_with(&sources(), None, DENIED).expect("compile");
        (Blocklist::parse(bytes).expect("parse"), summary)
    }

    fn section() -> UnlistedSites {
        UnlistedSites {
            mode: UnlistedSitesMode::KnownSites,
            list_sha256: String::new(),
            starts_at: None,
            part_hosts: Vec::new(),
            step_hosts: Vec::new(),
        }
    }

    fn is_known(list: &Blocklist, name: &str) -> bool {
        why_open(&section(), name, Some(list)) == Some(DecisionReason::KnownSite)
    }

    #[test]
    fn a_popular_site_that_others_link_to_counts_with_everything_below_it() {
        let (list, summary) = compile();
        for open in [
            "shop.test",
            "www.shop.test",
            "login.shop.test",
            "news.co.uk",
            "paper.co.uk",
            "town.gov",
            "www.town.gov",
        ] {
            assert!(is_known(&list, open), "{open}");
        }
        for closed in [
            "nobody-links.test",
            "rare.test",
            "co.uk",
            "other.co.uk",
            "gov",
        ] {
            assert!(!is_known(&list, closed), "{closed}");
        }
        assert_eq!(summary.left_out_not_linked, 2);
        assert!(summary.sources.iter().all(|s| s.month == "2026-11"));
    }

    #[test]
    fn a_site_in_a_list_for_a_denied_category_is_left_out_and_its_neighbours_count_by_name() {
        let (list, summary) = compile();
        for closed in [
            "bets.test",
            "www.bets.test",
            "casino.mixed.test",
            "other.mixed.test",
        ] {
            assert!(!is_known(&list, closed), "{closed}");
        }
        for open in ["www.mixed.test", "mixed.test", "mail.mixed.test"] {
            assert!(is_known(&list, open), "{open}");
        }
        assert_eq!(summary.left_out_by_category, 1);
    }

    #[test]
    fn nothing_below_a_name_where_anybody_can_have_a_site_is_known() {
        let (list, summary) = compile();
        for closed in [
            "sam.github.io",
            "other.github.io",
            "sam.hosting.test",
            "other.xn--55qx5d.cn",
            "city.wide.test",
            "other.city.wide.test",
        ] {
            assert!(!is_known(&list, closed), "{closed}");
        }
        for open in ["github.io", "www.xn--55qx5d.cn"] {
            assert!(is_known(&list, open), "{open}");
        }
        assert_eq!(summary.left_out_shared, 2);
    }

    #[test]
    fn a_site_that_shows_other_sites_is_left_out_and_so_is_everything_near_it() {
        let (list, summary) = compile();
        for closed in [
            "translate.google.com",
            "translate.google.com.br",
            "translate.google.de",
            "web.archive.org",
            "wayback.archive.org",
            "unlisted.google.com",
        ] {
            assert!(!is_known(&list, closed), "{closed}");
        }
        for open in [
            "www.google.com",
            "google.com",
            "www.google.com.br",
            "archive.org",
        ] {
            assert!(is_known(&list, open), "{open}");
        }
        assert_eq!(summary.left_out_show_other_sites, 2);
    }

    #[test]
    fn an_open_ended_entry_covers_any_ending_and_no_lookalike() {
        let entry = "translate.maps.*";
        for host in ["translate.maps.com", "a.translate.maps.co.uk"] {
            assert!(is_at_or_below(host, entry), "{host}");
        }
        for host in ["translate.mapsy.com", "maps.com", "nottranslate.maps.com"] {
            assert!(!is_at_or_below(host, entry), "{host}");
        }
        assert!(is_above_open_ended("maps.co.uk", entry));
        assert!(!is_above_open_ended("mapsy.com", entry));
        assert!(!is_above_open_ended("maps.com", "translate.maps.com"));
    }

    #[test]
    fn a_host_chosen_by_hand_is_never_a_known_site() {
        let (list, summary) = compile();
        let page = |name| helper_page(Some(&section()), name, Some(&list));
        assert_eq!(page("accounts.google.com"), PageHost::Step);
        assert_eq!(page("fonts.gstatic.com"), PageHost::Part);
        for (category, host) in helpers() {
            let view = list.view();
            assert_eq!(
                view.lookup_mask(host),
                view.category_bitmask(category),
                "{host}"
            );
        }
        assert_eq!(summary.helper_hosts, helpers().count());

        // A list for a denied category wins over the hand.
        let denied = format!("{DENIED}js.stripe.com\n");
        let (bytes, summary) = compile_with(&sources(), None, &denied).expect("compile");
        let list = Blocklist::parse(bytes).expect("parse");
        assert_eq!(list.view().lookup_mask("js.stripe.com"), 0);
        assert_eq!(summary.helper_hosts_left_out, ["js.stripe.com"]);
    }

    #[test]
    fn a_file_that_is_not_complete_stops_everything() {
        use KnownSiteRole::{Linked, Popular, PublicBodies, Suffixes};

        let fails = |role, text: &str| {
            compile_with(&sources(), Some((role, text)), DENIED).expect_err("must fail")
        };
        for (role, text) in [
            (Popular, ""),
            (Popular, "<html>"),
            (Linked, POPULAR),
            (PublicBodies, LINKED),
            (Suffixes, "co.uk\n"),
            (Suffixes, "// no headings\nco.uk\n"),
            (Suffixes, "// ===BEGIN ICANN DOMAINS===\nco.uk\n"),
        ] {
            assert!(
                matches!(fails(role, text), KnownSitesError::Layout { .. }),
                "{text}"
            );
        }
        assert!(matches!(
            fails(Popular, "origin,rank\n"),
            KnownSitesError::TooShort { entries: 0, .. }
        ));
        for line in [
            "https://192.0.2.1,1000",
            "https://printer.lan,1000",
            "https://a.test",
            "a.test,1000",
            "https://a.test,many",
        ] {
            let text = format!("{POPULAR}{line}\n");
            assert!(
                matches!(fails(Popular, &text), KnownSitesError::Unreadable { .. }),
                "{line}"
            );
        }
        let not_gov = "Domain name,Domain type\ntown.example,City\n";
        assert!(matches!(
            fails(PublicBodies, not_gov),
            KnownSitesError::Unreadable { .. }
        ));

        let mut strict = sources();
        strict.sources[1].must_have = vec!["missing.test".to_owned()];
        let error = compile_with(&strict, None, DENIED).expect_err("name");
        assert!(matches!(error, KnownSitesError::NameMissing { .. }));
        let many = KnownSiteSources {
            min_sites: 1000,
            ..sources()
        };
        let error = compile_with(&many, None, DENIED).expect_err("sites");
        assert!(matches!(error, KnownSitesError::TooFewSites { .. }));
    }

    #[test]
    fn a_source_or_a_category_that_is_missing_stops_everything() {
        let sources = sources();
        let lists = lists();
        let downloads = [(&lists.sources[0], DENIED.to_owned())];
        let text = |source, text| KnownSiteText {
            source,
            month: "2026-11",
            text,
        };
        let popular = text(&sources.sources[0], POPULAR);
        for texts in [vec![popular], vec![popular, popular]] {
            let error = sources
                .compile(&texts, &lists, &downloads)
                .expect_err("role");
            assert!(matches!(error, KnownSitesError::Role(_)));
        }
        let texts = [POPULAR, LINKED, PUBLIC_BODIES, SUFFIXES];
        let texts: Vec<_> = std::iter::zip(&sources.sources, texts)
            .map(|(source, body)| text(source, body))
            .collect();
        for missing in NEVER_KNOWN_CATEGORIES {
            let mut source = lists.sources[0].clone();
            source.categories.retain(|category| category != missing);
            let found = sources.compile(&texts, &lists, &[(&source, DENIED.to_owned())]);
            assert!(
                matches!(found, Err(KnownSitesError::CategoryMissing(c)) if c == missing),
                "{missing}"
            );
        }
        let short = sources.compile(&texts, &lists, &[(&lists.sources[0], "x.test".to_owned())]);
        assert!(matches!(short, Err(KnownSitesError::CategoryList(_))));
    }

    #[test]
    fn the_bundled_sources_have_a_licence_a_credit_and_a_check() {
        let bundled = KnownSiteSources::bundled().expect("valid");
        for source in &bundled.sources {
            crate::validate_https_url(&source.url.replace("{month}", "202611")).expect("https");
            assert!(!source.licence.is_empty() && !source.credit.is_empty());
            assert!(source.min_entries > 1000 && !source.must_have.is_empty());
        }
        let popular = &bundled.sources[0];
        let note = popular.note.as_deref().expect("note");
        assert!(note.contains("second-hand") && note.contains("no licence of its own"));
        let without = BUNDLED_SOURCES_TOML.replace("role = \"linked\"", "role = \"popular\"");
        assert!(matches!(
            KnownSiteSources::from_toml(&without),
            Err(KnownSitesError::Role(_))
        ));
        let lists = ListSources::bundled().expect("valid");
        for category in NEVER_KNOWN_CATEGORIES {
            let wanted = BTreeSet::from([category.to_owned()]);
            assert!(!lists.for_categories(&wanted).is_empty(), "{category}");
        }
    }

    #[test]
    fn the_names_chosen_by_hand_are_public_named_once_and_no_place_for_the_sites_of_others() {
        let mut seen = BTreeSet::new();
        for (_, host) in helpers() {
            assert_eq!(exact_site(host).as_ref(), Ok(host));
            assert!(
                !is_shared_domain(host) && !is_below_shared_domain(host),
                "{host}"
            );
            assert!(!is_starter_site(host), "{host}");
            assert!(
                !NAMES
                    .show_other_sites
                    .iter()
                    .any(|e| is_at_or_below(host, e)),
                "{host}"
            );
            assert!(seen.insert(host), "{host}");
        }
        for entry in &NAMES.show_other_sites {
            let name = entry.replace(".*", ".com");
            assert_eq!(exact_site(&name).as_ref(), Ok(&name));
            assert!(seen.insert(entry), "{entry}");
        }
    }

    #[test]
    fn every_page_part_says_what_it_is_for() {
        let parts = BUNDLED_NAMES_TOML
            .split_once("page_parts = [\n")
            .and_then(|(_, rest)| rest.split_once("\n]"))
            .expect("parts")
            .0;
        assert!(parts.trim_start().starts_with('#'));
        for comment in parts
            .lines()
            .filter(|line| line.trim_start().starts_with('#'))
        {
            assert!(comment.contains(": "), "{comment}");
        }
    }
}
