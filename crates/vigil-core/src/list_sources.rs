//! Where lists of sites for categories come from, and the checks that a downloaded list has to pass.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

use crate::blocklist::{BlocklistBuilder, BlocklistError, BlocklistRef};
use crate::policy::{
    PolicyBundle, domain_matches_pattern, normalize_domain, normalize_rule_pattern,
};

const BUNDLED_LIST_SOURCES_TOML: &str = include_str!("../../../data/list-sources.toml");

/// Longest version text taken from a list.
const MAX_VERSION_CHARS: usize = 64;

/// Lines per thousand that may be unreadable before a list is refused.
pub(crate) const MAX_UNREADABLE_PER_THOUSAND: usize = 10;

/// The sources and the places to get help that Vigil knows.
static BUNDLED: LazyLock<ListSources> =
    LazyLock::new(|| ListSources::bundled().expect("bundled data/list-sources.toml must be valid"));

/// Whether `list` lacks one of the well-known sites of `category`, which every recommended list for it has. False for
/// a category that no recommended list has, because nothing is known about its sites.
pub(crate) fn lacks_well_known_site(list: &BlocklistRef<'_>, category: &str) -> bool {
    let mask = list.category_bitmask(category);
    let sources = BUNDLED.sources.iter();
    sources
        .filter(|source| source.categories.iter().any(|name| name == category))
        .flat_map(|source| &source.must_have)
        .any(|site| list.lookup_mask(site) & mask == 0)
}

/// Whether `domain` is a place to get help that Vigil knows, or a name below one.
///
/// A name below one that looks like a DNS server does not count, because it could be a way around the
/// filter.
#[must_use]
pub fn is_help_site(domain: &str) -> bool {
    is_one_of(&normalize_domain(domain), &BUNDLED.help_sites)
}

fn is_one_of(name: &str, help_sites: &[String]) -> bool {
    help_sites
        .iter()
        .filter_map(|site| name.strip_suffix(site.as_str()))
        .any(|below| below.is_empty() || (below.ends_with('.') && !names_a_dns_server(below)))
}

fn names_a_dns_server(labels: &str) -> bool {
    labels
        .split('.')
        .any(|label| label.contains("dns") || label.contains("doh") || label == "dot")
}

/// Take places to get help out of a list that is being built, and return the names that were in it.
#[must_use]
pub fn keep_help_sites_open(list: &mut BlocklistBuilder) -> Vec<String> {
    list.remove_names(is_help_site)
}

/// The first place to get help that `list` blocks. After [`keep_help_sites_open`], only a rule for a
/// whole ending such as `*.org` does that.
#[must_use]
pub fn blocked_help_site(list: &BlocklistRef<'_>) -> Option<&'static str> {
    BUNDLED
        .help_sites
        .iter()
        .map(String::as_str)
        .find(|site| list.lookup_mask(site) != 0)
}

/// The entries of `domains.deny` that block a place to get help. They apply, because a denial by name
/// comes before everything but a grant.
#[must_use]
pub fn denied_help_sites(policy: &PolicyBundle) -> Vec<String> {
    let blocks_one = |entry: &&String| {
        let pattern = normalize_rule_pattern(entry);
        is_help_site(pattern.strip_prefix("*.").unwrap_or(&pattern))
            || BUNDLED
                .help_sites
                .iter()
                .any(|site| domain_matches_pattern(site, &pattern))
    };
    let denied = &policy.domains.deny;
    denied.iter().filter(blocks_one).cloned().collect()
}

/// A list that somebody maintains, and the categories that its sites belong to.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListSource {
    /// Short name of the list.
    pub id: String,
    /// Every site of the list is in each of these categories.
    pub categories: Vec<String>,
    /// Where to download the list, as text with one site per line.
    pub url: String,
    /// Where its maintainers describe it.
    pub homepage: String,
    /// Licence of the list.
    pub licence: String,
    /// Whether an entry stands for everything under it too.
    #[serde(default)]
    pub covers_subdomains: bool,
    /// Fewest entries of a complete list.
    pub min_entries: usize,
    /// Sites that a working list has.
    pub must_have: Vec<String>,
    /// The [`ListSources::ordinary_sites`] that this list is meant to block. Any other one still gets it
    /// refused.
    #[serde(default)]
    pub blocks_ordinary_sites: Vec<String>,
}

/// The lists to choose from, and the sites that none of them may block.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListSources {
    /// Version of this file's layout.
    pub schema_version: u32,
    /// Licence of this file, and not of the lists.
    pub license: String,
    /// Places to get help, which are taken out of every list with the names below them. Those that Vigil
    /// knows are taken out too. See [`is_help_site`] for the exception.
    #[serde(default)]
    pub help_sites: Vec<String>,
    /// A list that blocks one of these is refused, unless [`ListSource::blocks_ordinary_sites`] names it.
    #[serde(default)]
    pub ordinary_sites: Vec<String>,
    /// The lists.
    pub sources: Vec<ListSource>,
}

/// What was taken from one list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListSourceSummary {
    /// [`ListSource::id`].
    pub id: String,
    /// [`ListSource::categories`].
    pub categories: Vec<String>,
    /// [`ListSource::homepage`].
    pub homepage: String,
    /// [`ListSource::licence`].
    pub licence: String,
    /// When the maintainers last changed the list, in their words, or `None` if it does not say.
    pub last_modified: Option<String>,
    /// [`Self::last_modified`] as a Unix time, or `None` if it is missing or written in an unknown way.
    pub modified_at: Option<u64>,
    /// Entries taken over.
    pub entries: usize,
    /// Lines that name no site and were left out.
    pub unreadable_lines: usize,
    /// Entries that were left out because they would block a place to get help.
    pub help_sites_kept_open: Vec<String>,
}

/// Why lists cannot be compiled.
#[derive(Debug, thiserror::Error)]
pub enum ListSourceError {
    /// The file with the sources cannot be read.
    #[error("the file with the list sources is not valid: {0}")]
    InvalidSources(#[from] toml::de::Error),
    /// The list is much shorter than it should be.
    #[error("the list {id} has {entries} entries and should have at least {min_entries}")]
    TooShort {
        /// Name of the list.
        id: String,
        /// Entries found.
        entries: usize,
        /// [`ListSource::min_entries`].
        min_entries: usize,
    },
    /// Too many lines name no site, so it is not such a list.
    #[error("{unreadable} lines of the list {id} name no site")]
    Unreadable {
        /// Name of the list.
        id: String,
        /// Number of such lines.
        unreadable: usize,
    },
    /// The list does not block a site that it is meant to block.
    #[error("the list {id} does not have {site}")]
    SiteMissing {
        /// Name of the list.
        id: String,
        /// The first such site.
        site: String,
    },
    /// The list blocks a site that has to stay open.
    #[error("the list {id} would block {site}")]
    BlocksTooMuch {
        /// Name of the list.
        id: String,
        /// The first such site.
        site: String,
    },
    /// The compiled list cannot be built.
    #[error(transparent)]
    Blocklist(#[from] BlocklistError),
}

impl ListSources {
    /// The sources that Vigil recommends.
    ///
    /// # Errors
    ///
    /// Returns [`ListSourceError::InvalidSources`] if the bundled file is invalid, which a test rules out.
    pub fn bundled() -> Result<Self, ListSourceError> {
        Self::from_toml(BUNDLED_LIST_SOURCES_TOML)
    }

    /// Read sources from a file with the layout of `data/list-sources.toml`.
    ///
    /// # Errors
    ///
    /// Returns [`ListSourceError::InvalidSources`] if `text` has another layout.
    pub fn from_toml(text: &str) -> Result<Self, ListSourceError> {
        Ok(toml::from_str(text)?)
    }

    /// The lists with sites for any of `categories`.
    #[must_use]
    pub fn for_categories(&self, categories: &BTreeSet<String>) -> Vec<&ListSource> {
        self.sources
            .iter()
            .filter(|source| source.categories.iter().any(|c| categories.contains(c)))
            .collect()
    }

    /// Check each downloaded list and compile all of them into one.
    ///
    /// # Errors
    ///
    /// Returns [`ListSourceError`] if a list fails a check. Nothing is compiled then.
    pub fn compile(
        &self,
        downloads: &[(&ListSource, String)],
    ) -> Result<(Vec<u8>, Vec<ListSourceSummary>), ListSourceError> {
        let mut compiler = self.compiler();
        let mut summaries = Vec::new();
        for (source, text) in downloads {
            summaries.push(compiler.add(source, text)?);
        }
        Ok((compiler.finish()?, summaries))
    }

    /// Start a list that is compiled from one download after the other, so that they need not all be in memory.
    #[must_use]
    pub fn compiler(&self) -> ListCompiler<'_> {
        ListCompiler {
            sources: self,
            list: BlocklistBuilder::new(),
        }
    }

    /// The rules of one downloaded list under its categories, if it passes the checks.
    pub(crate) fn read(
        &self,
        source: &ListSource,
        text: &str,
    ) -> Result<(BlocklistBuilder, ListSourceSummary), ListSourceError> {
        let id = || source.id.clone();
        let mut rules = BlocklistBuilder::new();
        let mut categories = 0;
        for category in &source.categories {
            categories |= rules.category_bit(category)?;
        }
        let mut entries = 0;
        let mut unreadable = 0;
        let mut help_sites_kept_open = Vec::new();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            let Some(rule) = rule(line, source.covers_subdomains) else {
                unreadable += 1;
                continue;
            };
            let name = rule.strip_prefix("*.").unwrap_or(&rule);
            if is_help_site(name) || is_one_of(name, &self.help_sites) {
                help_sites_kept_open.push(name.to_owned());
            } else if rules.add_rule_in(&rule, categories).is_ok() {
                entries += 1;
            } else {
                unreadable += 1;
            }
        }
        if unreadable * 1000 > (entries + unreadable) * MAX_UNREADABLE_PER_THOUSAND {
            return Err(ListSourceError::Unreadable {
                id: id(),
                unreadable,
            });
        }
        if entries < source.min_entries {
            return Err(ListSourceError::TooShort {
                id: id(),
                entries,
                min_entries: source.min_entries,
            });
        }

        let compiled = rules.build()?;
        let list = BlocklistRef::parse(&compiled)?;
        let blocks = |site: &&String| list.lookup_mask(site) != 0;
        if let Some(site) = source.must_have.iter().find(|site| !blocks(site)) {
            return Err(ListSourceError::SiteMissing {
                id: id(),
                site: site.clone(),
            });
        }
        // Places to get help come first and whole: no exception reaches them.
        let ordinary_sites = self.ordinary_sites.iter();
        let mut stay_open = BUNDLED
            .help_sites
            .iter()
            .chain(&self.help_sites)
            .chain(ordinary_sites.filter(|site| !source.blocks_ordinary_sites.contains(site)));
        if let Some(site) = stay_open.find(blocks) {
            return Err(ListSourceError::BlocksTooMuch {
                id: id(),
                site: site.clone(),
            });
        }

        let last_modified = last_modified(text);
        let summary = ListSourceSummary {
            id: id(),
            categories: source.categories.clone(),
            homepage: source.homepage.clone(),
            licence: source.licence.clone(),
            modified_at: last_modified.as_deref().and_then(unix_time),
            last_modified,
            entries,
            unreadable_lines: unreadable,
            help_sites_kept_open,
        };
        Ok((rules, summary))
    }
}

/// Makes one list from several downloads. See [`ListSources::compiler`].
#[derive(Debug)]
pub struct ListCompiler<'a> {
    sources: &'a ListSources,
    list: BlocklistBuilder,
}

impl ListCompiler<'_> {
    /// Check a downloaded list and add it.
    ///
    /// # Errors
    ///
    /// Returns [`ListSourceError`] if the list fails a check. Nothing of it is added then, and the others stay.
    pub fn add(
        &mut self,
        source: &ListSource,
        text: &str,
    ) -> Result<ListSourceSummary, ListSourceError> {
        let (rules, summary) = self.sources.read(source, text)?;
        self.list.append(&rules)?;
        Ok(summary)
    }

    /// Compile what was added.
    ///
    /// # Errors
    ///
    /// Returns [`ListSourceError::Blocklist`] if the list is too large for its format.
    pub fn finish(self) -> Result<Vec<u8>, ListSourceError> {
        Ok(self.list.build()?)
    }
}

/// The rule that a line of a list stands for: `example.com`, `*.example.com` or `0.0.0.0 example.com`.
/// `None` if it names no site. A name without a dot would block a whole ending such as `.com`.
fn rule(line: &str, covers_subdomains: bool) -> Option<String> {
    let mut words = line.split_whitespace();
    let mut name = words.next()?;
    if matches!(name, "0.0.0.0" | "127.0.0.1") {
        name = words.next()?;
    }
    if words.next().is_some() {
        return None;
    }
    let name = name.to_ascii_lowercase();
    let (is_wildcard, name) = name
        .strip_prefix("*.")
        .map_or((covers_subdomains, name.as_str()), |name| (true, name));
    let is_address = name.parse::<std::net::IpAddr>().is_ok();
    if is_address || !name.contains('.') {
        return None;
    }
    Some(if is_wildcard {
        format!("*.{name}")
    } else {
        name.to_owned()
    })
}

/// The value of a `# Last modified:` comment. It is shown to people, so odd characters are left out.
fn last_modified(text: &str) -> Option<String> {
    let value = text
        .lines()
        .take_while(|line| line.starts_with('#') || line.trim().is_empty())
        .find_map(|line| {
            line.trim_start_matches('#')
                .trim()
                .strip_prefix("Last modified:")
        })?;
    let shown: String = value
        .trim()
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(MAX_VERSION_CHARS)
        .collect();
    (!shown.is_empty()).then_some(shown)
}

/// The Unix time of `2026-12-27T18:08:11+0000` or `27 Dec 2026 15:20 UTC`, as the recommended lists write it.
fn unix_time(text: &str) -> Option<u64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let number = |text: &str| -> Option<u64> {
        let is_number = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        is_number.then(|| text.parse().ok())?
    };
    let (year, month, day, time) = if let Some(text) = text.strip_suffix(" UTC") {
        let mut parts = text.splitn(4, ' ');
        let day = number(parts.next()?)?;
        let name = parts.next()?;
        let month = MONTHS.iter().position(|month| *month == name)? as u64 + 1;
        (number(parts.next()?)?, month, day, parts.next()?)
    } else {
        let (date, time) = text.split_once('T')?;
        let mut parts = date.splitn(3, '-').map(number);
        let (year, month, day) = (parts.next()??, parts.next()??, parts.next()??);
        let time = ["+0000", "+00:00", "Z"]
            .iter()
            .find_map(|zone| time.strip_suffix(zone))?;
        (year, month, day, time)
    };
    let mut parts = time.splitn(3, ':').map(number);
    let (hour, minute) = (parts.next()??, parts.next()??);
    let second = parts.next().unwrap_or(Some(0))?;

    let is_leap = |year: u64| {
        year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
    };
    let days_in = |month: u64| match month {
        2 => 28 + u64::from(is_leap(year)),
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    let is_real = (1970..=9999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=days_in(month)).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60;
    is_real.then(|| {
        let days = (1970..year)
            .map(|year| 365 + u64::from(is_leap(year)))
            .sum::<u64>()
            + (1..month).map(days_in).sum::<u64>()
            + day
            - 1;
        ((days * 24 + hour) * 60 + minute) * 60 + second
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ClockHealth;
    use crate::policy::PolicyEvaluator;
    use crate::profiles::{StarterProfileKind, build_starter_policy, starter_profile_catalog};

    fn sources(covers_subdomains: bool) -> ListSources {
        ListSources {
            schema_version: 1,
            license: "CC0-1.0".to_owned(),
            help_sites: vec!["help.test".to_owned()],
            ordinary_sites: vec!["news.test".to_owned()],
            sources: vec![ListSource {
                id: "bets".to_owned(),
                categories: vec!["gambling".to_owned(), "casino".to_owned()],
                url: "https://lists.test/bets".to_owned(),
                homepage: "https://lists.test".to_owned(),
                licence: "MIT".to_owned(),
                covers_subdomains,
                min_entries: 2,
                must_have: vec!["bet.test".to_owned()],
                blocks_ordinary_sites: Vec::new(),
            }],
        }
    }

    fn compile(text: &str) -> Result<(Vec<u8>, Vec<ListSourceSummary>), ListSourceError> {
        let sources = sources(true);
        sources.compile(&[(&sources.sources[0], text.to_owned())])
    }

    #[test]
    fn the_bundled_sources_are_valid_and_cover_the_standard_profile() {
        let bundled = ListSources::bundled().expect("valid");
        let ids: BTreeSet<_> = bundled.sources.iter().map(|s| &s.id).collect();
        assert_eq!(ids.len(), bundled.sources.len());
        for source in &bundled.sources {
            crate::validate_https_url(&source.url).expect("https");
            assert!(source.min_entries > 0 && !source.must_have.is_empty());
            assert_ne!(source.licence, "");
            for site in &source.blocks_ordinary_sites {
                assert!(
                    [
                        ("hagezi-social", "reddit.com"),
                        ("vigil-high-risk-trading", "coinbase.com"),
                    ]
                    .contains(&(source.id.as_str(), site.as_str()))
                );
                assert!(bundled.ordinary_sites.contains(site) && source.must_have.contains(site));
            }
        }
        for category in [
            "adult",
            "explicit-video",
            "proxy-bypass",
            "gambling",
            "search-engines",
            "ai-companions",
            "ai-assistants",
            "ai-coding-tools",
            "social-networks",
            "high-risk-trading",
            "alcohol",
        ] {
            let wanted = BTreeSet::from([category.to_owned()]);
            assert_eq!(bundled.for_categories(&wanted).len(), 1, "{category}");
        }
        let unknown = BTreeSet::from(["no-such-category".to_owned()]);
        assert_eq!(bundled.for_categories(&unknown), Vec::<&ListSource>::new());
    }

    #[test]
    fn the_list_of_search_engines_passes_its_own_checks_and_leaves_other_services_open() {
        let bundled = ListSources::bundled().expect("valid");
        let wanted = BTreeSet::from(["search-engines".to_owned()]);
        let source = bundled.for_categories(&wanted)[0];
        assert!(source.url.ends_with("/main/data/search-engines.txt"));
        let text = include_str!("../../../data/search-engines.txt").to_owned();
        let (bytes, summaries) = bundled.compile(&[(source, text)]).expect("compile");
        assert_eq!(summaries[0].unreadable_lines, 0);
        assert_eq!(summaries[0].help_sites_kept_open, Vec::<String>::new());

        let list = BlocklistRef::parse(&bytes).expect("parse");
        for open in [
            "www.google.com",
            "www.google.co.uk",
            "duckduckgo.com",
            "html.duckduckgo.com",
            "mail.yahoo.com",
            "mail.yandex.com",
            "maps.baidu.com",
            "mail.naver.com",
            "brave.com",
            "strict.bing.com",
        ] {
            assert_eq!(list.lookup_mask(open), 0, "{open}");
        }
    }

    const AI_LISTS: [(&str, &str); 3] = [
        (
            "ai-companions",
            include_str!("../../../data/ai-companions.txt"),
        ),
        (
            "ai-assistants",
            include_str!("../../../data/ai-assistants.txt"),
        ),
        (
            "ai-coding-tools",
            include_str!("../../../data/ai-coding-tools.txt"),
        ),
    ];

    /// Vigil's own lists of AI tools, compiled as `vigilctl fetch-lists` does it.
    fn ai_lists() -> Vec<u8> {
        let bundled = ListSources::bundled().expect("valid");
        let texts = AI_LISTS.map(|(category, text)| {
            let wanted = BTreeSet::from([category.to_owned()]);
            let chosen = bundled.for_categories(&wanted);
            assert_eq!(chosen.len(), 1, "{category}");
            assert!(
                chosen[0]
                    .url
                    .ends_with(&format!("/main/data/{category}.txt"))
            );
            (chosen[0], text.to_owned())
        });
        let (bytes, summaries) = bundled.compile(&texts).expect("compile");
        assert!(summaries.iter().all(|s| s.unreadable_lines == 0));
        bytes
    }

    #[test]
    fn the_lists_of_ai_tools_pass_their_own_checks_and_have_no_tool_in_common() {
        let bytes = ai_lists();
        let list = BlocklistRef::parse(&bytes).expect("parse");
        for (_, text) in AI_LISTS {
            for name in text.lines().filter(|line| !line.starts_with('#')) {
                let mask = list.lookup_mask(name.trim_start_matches("*."));
                assert!(name.is_empty() || mask.is_power_of_two(), "{name}");
            }
        }
    }

    #[test]
    fn the_lists_of_ai_tools_leave_other_services_of_the_same_companies_open() {
        let bytes = ai_lists();
        let list = BlocklistRef::parse(&bytes).expect("parse");
        for open in [
            "www.google.com",
            "duckduckgo.com",
            "www.meta.com",
            "x.com",
            // OpenAI and Anthropic: documentation, status and the accounts of programmers
            "openai.com",
            "developers.openai.com",
            "platform.openai.com",
            "status.openai.com",
            "www.anthropic.com",
            "claude.com",
            "code.claude.com",
            "platform.claude.com",
            // Microsoft and GitHub
            "www.microsoft.com",
            "cloud.microsoft",
            "m365.cloud.microsoft",
            "outlook.cloud.microsoft",
            "teams.cloud.microsoft",
            "github.com",
            "api.github.com",
            "raw.githubusercontent.com",
            // The website of Cursor
            "cursor.com",
            // Names that only end in the same letters
            "myapi.openai.com",
            "notx.ai",
            "notcursor.sh",
            // Places with models to run on the computer
            "huggingface.co",
            "registry.ollama.ai",
        ] {
            assert_eq!(list.lookup_mask(open), 0, "{open}");
        }
    }

    /// What `list` does with `host` under a policy that denies `denied` and allows `allowed` by name.
    fn is_open(list: &[u8], host: &str, denied: &[&str], allowed: &[&str]) -> bool {
        let mut policy =
            build_starter_policy(StarterProfileKind::Standard, "pol", "usr", None, 0, 1);
        policy.categories.deny = denied.iter().map(|&name| name.to_owned()).collect();
        policy.domains.allow = allowed.iter().map(|&name| name.to_owned()).collect();
        let list = BlocklistRef::parse(list).expect("parse");
        PolicyEvaluator::new(policy)
            .evaluate_domain_with_blocklist(
                host,
                &[],
                Some(&list),
                ClockHealth::Verified { trusted_now: 1 },
            )
            .is_allowed()
    }

    #[test]
    fn each_ai_host_is_blocked_by_its_own_choice_and_by_no_other() {
        let bytes = ai_lists();
        for (host, choice) in [
            ("x.ai", "ai-companions"),
            ("accounts.x.ai", "ai-companions"),
            ("api.x.ai", "ai-companions"),
            ("auth.x.ai", "ai-companions"),
            ("cli-chat-proxy.grok.com", "ai-companions"),
            ("chatgpt.com", "ai-assistants"),
            ("claude.ai", "ai-assistants"),
            ("copilot.cloud.microsoft", "ai-assistants"),
            ("api.openai.com", "ai-coding-tools"),
            ("mtls.api.openai.com", "ai-coding-tools"),
            ("api.anthropic.com", "ai-coding-tools"),
            ("api.githubcopilot.com", "ai-coding-tools"),
            ("api.individual.githubcopilot.com", "ai-coding-tools"),
            ("api.business.githubcopilot.com", "ai-coding-tools"),
            ("api2.cursor.sh", "ai-coding-tools"),
            ("agent.us.api5.cursor.sh", "ai-coding-tools"),
        ] {
            assert!(!is_open(&bytes, host, &[choice], &[]), "{host}");
            let others: Vec<&str> = AI_LISTS
                .iter()
                .map(|(category, _)| *category)
                .filter(|category| *category != choice)
                .collect();
            assert!(is_open(&bytes, host, &others, &[]), "{host}");
        }
    }

    #[test]
    fn the_names_that_coding_tools_need_are_open_in_every_starter_profile() {
        let bytes = ai_lists();
        for profile in starter_profile_catalog() {
            let denied: Vec<&str> = profile
                .denied_categories
                .iter()
                .map(String::as_str)
                .collect();
            for host in [
                // Claude Code
                "api.anthropic.com",
                "claude.ai",
                "claude.com",
                "platform.claude.com",
                // Codex
                "api.openai.com",
                "chatgpt.com",
                // Copilot
                "api.github.com",
                "api.githubcopilot.com",
                "github.com",
                // Cursor
                "api2.cursor.sh",
                "authenticator.cursor.sh",
                "cursor.com",
            ] {
                assert!(is_open(&bytes, host, &denied, &[]), "{host}");
            }
        }
    }

    #[test]
    fn an_allowed_name_keeps_one_tool_while_its_website_and_the_other_tools_stay_blocked() {
        let bytes = ai_lists();
        let all = AI_LISTS.map(|(category, _)| category);
        let tools: [(&[&str], &[&str], &[&str]); 4] = [
            (
                &["cli-chat-proxy.grok.com", "auth.x.ai"],
                &["cli-chat-proxy.grok.com", "auth.x.ai"],
                &["grok.com", "www.grok.com", "x.ai", "api.anthropic.com"],
            ),
            (
                &["api.anthropic.com"],
                &["api.anthropic.com", "platform.claude.com"],
                &["claude.ai", "api.openai.com"],
            ),
            (
                &["*.githubcopilot.com"],
                &["api.individual.githubcopilot.com", "api.github.com"],
                &["copilot.microsoft.com", "copilot.cloud.microsoft"],
            ),
            (
                &["*.cursor.sh"],
                &["api2.cursor.sh", "agent.us.api5.cursor.sh"],
                &["api.anthropic.com", "api.githubcopilot.com"],
            ),
        ];
        for (allowed, open, blocked) in tools {
            for host in open {
                assert!(is_open(&bytes, host, &all, allowed), "{host}");
            }
            for host in blocked {
                assert!(!is_open(&bytes, host, &all, allowed), "{host}");
            }
        }
    }

    #[test]
    fn a_list_of_coding_tools_without_one_of_its_hosts_is_refused() {
        let bundled = ListSources::bundled().expect("valid");
        let coding_tools = source(&bundled, "vigil-ai-coding-tools");
        let names = AI_LISTS[2].1.lines().filter(|line| !line.starts_with('#'));
        for name in names.filter(|name| !name.is_empty()) {
            // Other entries keep the length, so that only the missing name counts.
            let text =
                format!("{}\nother.test", AI_LISTS[2].1).replace(&format!("\n{name}\n"), "\n");
            assert!(bundled.compile(&[(coding_tools, text)]).is_err(), "{name}");
        }
    }

    #[test]
    fn every_host_of_the_coding_tools_names_the_page_that_was_read_and_when() {
        let mut comment = String::new();
        let mut hosts = 0;
        let (_, entries) = AI_LISTS[2].1.split_once("again.\n\n").expect("entries");
        for line in entries.lines() {
            if let Some(more) = line.strip_prefix('#') {
                comment.push_str(more);
                continue;
            }
            assert!(comment.contains("Hosts: https://"), "{line}");
            assert!(comment.contains("(read 20"), "{line}");
            comment.clear();
            hosts += 1;
        }
        assert_eq!(hosts, 4);
    }

    #[test]
    fn every_ai_assistant_names_the_rules_that_were_read_and_when() {
        let text = include_str!("../../../data/ai-assistants.txt");
        let tools = text.split_once("again.\n\n").expect("tools").1;
        let mut tool = String::new();
        let mut in_comment = false;
        for line in tools.lines() {
            if let Some(comment) = line.strip_prefix('#') {
                if !in_comment {
                    tool.clear();
                }
                tool.push_str(comment);
            } else {
                assert!(tool.contains("Rules: https://"), "{line}");
                assert!(tool.contains("(read 20"), "{line}");
            }
            in_comment = line.starts_with('#');
        }
    }

    /// The names in `must_have`, and enough others for a list of full length.
    fn stand_in_for(source: &ListSource) -> String {
        let others = (0..source.min_entries).map(|n| format!("site{n}.test"));
        let names: Vec<String> = source.must_have.iter().cloned().chain(others).collect();
        names.join("\n")
    }

    fn source<'a>(sources: &'a ListSources, id: &str) -> &'a ListSource {
        let mut all = sources.sources.iter();
        all.find(|source| source.id == id).expect("source")
    }

    #[test]
    fn both_lists_of_dating_sites_are_used_and_vigils_own_passes_its_checks() {
        let bundled = ListSources::bundled().expect("valid");
        let chosen = bundled.for_categories(&BTreeSet::from(["dating".to_owned()]));
        let ids: Vec<&str> = chosen.iter().map(|source| source.id.as_str()).collect();
        assert_eq!(ids, ["shadowwhisperer-dating", "vigil-dating"]);

        let own = include_str!("../../../data/dating.txt").to_owned();
        let (bytes, summaries) = bundled
            .compile(&[(chosen[0], stand_in_for(chosen[0])), (chosen[1], own)])
            .expect("compile");
        assert_eq!(summaries[1].unreadable_lines, 0);
        assert_eq!(summaries[1].help_sites_kept_open, Vec::<String>::new());
        let list = BlocklistRef::parse(&bytes).expect("parse");
        assert_eq!(list.categories(), ["dating"]);
        for blocked in ["www.tinder.com", "api.gotinder.com", "www.grindr.com"] {
            assert_ne!(list.lookup_mask(blocked), 0, "{blocked}");
        }
        for open in ["www.meetup.com", "www.theknot.com", "www.facebook.com"] {
            assert_eq!(list.lookup_mask(open), 0, "{open}");
        }
    }

    #[test]
    fn a_list_of_dating_sites_that_blocks_meetup_or_the_knot_is_refused() {
        let bundled = ListSources::bundled().expect("valid");
        for site in ["meetup.com", "theknot.com"] {
            for id in ["shadowwhisperer-dating", "vigil-dating"] {
                let source = source(&bundled, id);
                let text = format!("{}\n{site}", stand_in_for(source));
                let refusal = bundled.compile(&[(source, text)]).expect_err("refuse");
                assert!(refusal.to_string().contains(&format!("block {site}")));
            }
        }
    }

    const TRADING: &str = include_str!("../../../data/high-risk-trading.txt");

    #[test]
    fn the_list_of_trading_sites_passes_its_own_checks_and_leaves_ordinary_money_sites_open() {
        let bundled = ListSources::bundled().expect("valid");
        let trading = source(&bundled, "vigil-high-risk-trading");
        assert!(trading.url.ends_with("/main/data/high-risk-trading.txt"));
        let (bytes, summaries) = bundled
            .compile(&[(trading, TRADING.to_owned())])
            .expect("compile");
        assert_eq!(summaries[0].unreadable_lines, 0);
        assert_eq!(summaries[0].help_sites_kept_open, Vec::<String>::new());

        let list = BlocklistRef::parse(&bytes).expect("parse");
        assert_eq!(list.categories(), ["high-risk-trading"]);
        for blocked in ["www.coinbase.com", "app.hyperliquid.xyz", "trader.ftmo.com"] {
            assert_ne!(list.lookup_mask(blocked), 0, "{blocked}");
        }
        for open in [
            // Banks, pensions, funds and payments
            "www.chase.com",
            "www.fidelity.com",
            "www.hsbc.co.uk",
            "www.nestpensions.org.uk",
            "www.paypal.com",
            "www.schwab.com",
            "www.vanguard.com",
            "www.vanguardinvestor.co.uk",
            "www.revolut.com",
            // Brokers with ordinary shares too, and listed futures and options
            "robinhood.com",
            "www.cmcmarkets.com",
            "www.etoro.com",
            "www.ig.com",
            "www.interactivebrokers.com",
            "www.trading212.com",
            "www.webull.com",
            "www.xtb.com",
            "ninjatrader.com",
            "tastytrade.com",
            // Tax, accounting, exchange rates, charts and news
            "koinly.io",
            "turbotax.intuit.com",
            "www.irs.gov",
            "www.gov.uk",
            "www.oanda.com",
            "www.tradingview.com",
            "www.bloomberg.com",
            "www.coindesk.com",
            "www.ft.com",
            // Crypto projects and wallets
            "bitcoin.org",
            "ethereum.org",
            "metamask.io",
            "phantom.com",
            "www.ledger.com",
            // Another service with a similar name
            "gemini.google.com",
            // Help with debt and gambling
            "www.gamblersanonymous.org",
            "www.gamcare.org.uk",
            "www.stepchange.org",
        ] {
            assert_eq!(list.lookup_mask(open), 0, "{open}");
        }
    }

    const ALCOHOL: &str = include_str!("../../../data/alcohol.txt");

    #[test]
    fn the_list_of_alcohol_sites_leaves_help_health_and_groceries_open() {
        let bundled = ListSources::bundled().expect("valid");
        let alcohol = source(&bundled, "vigil-alcohol");
        assert!(alcohol.url.ends_with("/main/data/alcohol.txt"));
        let (bytes, summaries) = bundled
            .compile(&[(alcohol, ALCOHOL.to_owned())])
            .expect("compile");
        assert_eq!(summaries[0].unreadable_lines, 0);
        assert_eq!(summaries[0].help_sites_kept_open, Vec::<String>::new());

        let list = BlocklistRef::parse(&bytes).expect("parse");
        assert_eq!(list.categories(), ["alcohol"]);
        for blocked in ["www.totalwine.com", "shop.brewdog.com", "www.saucey.com"] {
            assert_ne!(list.lookup_mask(blocked), 0, "{blocked}");
        }
        for open in [
            // Groups, helplines and treatment
            "www.aa.org",
            "meetings.smartrecovery.org",
            "al-anon.org",
            "adultchildren.org",
            "alcoholchange.org.uk",
            "findtreatment.gov",
            "hellosundaymorning.org.au",
            "lifering.org",
            "womenforsobriety.org",
            "www.alcoholics-anonymous.org.uk",
            "www.alcoholrehabguide.org",
            "www.anonyme-alkoholiker.de",
            "www.drinkaware.co.uk",
            "www.samhsa.gov",
            "www.talktofrank.com",
            // Health, and what to know about withdrawal
            "medlineplus.gov",
            "rethinkingdrinking.niaaa.nih.gov",
            "www.cdc.gov",
            "www.mayoclinic.org",
            "www.niaaa.nih.gov",
            "www.nhs.uk",
            "www.webmd.com",
            // Groceries, general delivery and restaurants
            "www.aldi.us",
            "www.costco.com",
            "www.doordash.com",
            "www.gopuff.com",
            "www.instacart.com",
            "www.kroger.com",
            "www.milkrun.com",
            "www.opentable.com",
            "www.tesco.com",
            "www.ubereats.com",
            "www.walmart.com",
            "www.yelp.com",
            // Drinks without alcohol, cooking and news
            "athleticbrewing.com",
            "www.allrecipes.com",
            "www.coca-cola.com",
            "www.nytimes.com",
        ] {
            assert_eq!(list.lookup_mask(open), 0, "{open}");
        }
    }

    #[test]
    fn every_site_of_a_list_with_notes_says_what_it_offers_and_which_page_was_read_when() {
        for text in [TRADING, ALCOHOL] {
            check_notes(text);
        }
    }

    fn check_notes(text: &str) {
        let mut names = BTreeSet::new();
        for line in text.lines().filter(|line| line.starts_with("*.")) {
            let (name, note) = line.split_once(" # ").expect(line);
            assert!(names.insert(name), "{name} is there twice");
            let (offer, page) = note.split_once(": https://").expect(line);
            assert!(!offer.is_empty(), "{line}");
            assert!(page.contains(" (read 20") && page.ends_with(')'), "{line}");
        }
        let entries = text
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'));
        assert_eq!(names.len(), entries.count());
    }

    #[test]
    fn only_the_list_of_trading_sites_may_block_coinbase_and_it_may_block_no_ordinary_broker() {
        let bundled = ListSources::bundled().expect("valid");
        let with = |source: &ListSource, site: &str| {
            let text = format!("{}\n*.{site}", stand_in_for(source));
            bundled.compile(&[(source, text)])
        };
        for source in &bundled.sources {
            if source.id == "vigil-high-risk-trading" {
                with(source, "coinbase.com").expect("compile");
                for site in [
                    "chase.com",
                    "fidelity.com",
                    "robinhood.com",
                    "schwab.com",
                    "vanguard.com",
                ] {
                    let refusal = with(source, site).expect_err("refuse").to_string();
                    assert!(refusal.contains(&format!("block {site}")), "{refusal}");
                }
            } else {
                let refusal = with(source, "coinbase.com")
                    .expect_err("refuse")
                    .to_string();
                assert!(refusal.contains("block coinbase.com"), "{refusal}");
            }
        }
    }

    #[test]
    fn only_the_list_of_social_networks_may_block_reddit() {
        let bundled = ListSources::bundled().expect("valid");
        for source in &bundled.sources {
            let text = format!("{}\n*.reddit.com", stand_in_for(source));
            let compiled = bundled.compile(&[(source, text)]);
            if source.id == "hagezi-social" {
                let (bytes, _) = compiled.expect("compile");
                let list = BlocklistRef::parse(&bytes).expect("parse");
                assert_ne!(list.lookup_mask("www.reddit.com"), 0);
            } else {
                let refusal = compiled.expect_err("refuse").to_string();
                assert!(refusal.contains("block reddit.com"), "{refusal}");
            }
        }
    }

    #[test]
    fn the_list_of_social_networks_may_block_no_other_ordinary_site_and_no_help_site() {
        let bundled = ListSources::bundled().expect("valid");
        let social = source(&bundled, "hagezi-social");
        let with = |site: &str| {
            let text = format!("{}\n{site}", stand_in_for(social));
            bundled.compile(&[(social, text)])
        };
        for site in bundled.ordinary_sites.iter().filter(|s| *s != "reddit.com") {
            let refusal = with(site).expect_err("refuse").to_string();
            assert!(refusal.contains(&format!("block {site}")), "{refusal}");
        }
        let (_, summaries) = with("samaritans.org").expect("compile");
        assert_eq!(summaries[0].help_sites_kept_open, ["samaritans.org"]);
    }

    #[test]
    fn an_exception_does_not_reach_a_place_to_get_help() {
        // The first is known from the file of the sources, and the second to every Vigil.
        for (help, parent) in [("sub.help.test", "help.test"), ("gamcare.org.uk", "org.uk")] {
            let mut sources = sources(true);
            sources.help_sites = vec!["sub.help.test".to_owned()];
            sources.ordinary_sites = vec![help.to_owned()];
            sources.sources[0].blocks_ordinary_sites = vec![help.to_owned()];
            let text = format!("bet.test\nother.test\n{parent}");
            let refusal = sources.compile(&[(&sources.sources[0], text)]);
            let refusal = refusal.expect_err("refuse").to_string();
            assert!(refusal.contains("would block "), "{refusal}");
        }
    }

    #[test]
    fn a_good_list_is_compiled_for_each_of_its_categories() {
        let text = "# Title: Bets\n# Last modified: 25 Dec 2026\u{1b}[31m\n\nbet.test\nCasino.test # x\n\
                    0.0.0.0 poker.test\n*.slots.test\n";
        let (bytes, summaries) = compile(text).expect("compile");
        let list = BlocklistRef::parse(&bytes).expect("parse");
        assert_eq!(list.categories(), ["casino", "gambling"]);
        for site in [
            "bet.test",
            "www.bet.test",
            "casino.test",
            "poker.test",
            "a.slots.test",
        ] {
            assert_eq!(
                list.categories_for_mask(list.lookup_mask(site)).len(),
                2,
                "{site}"
            );
        }
        assert_eq!(list.lookup_mask("news.test"), 0);
        assert_eq!(summaries[0].entries, 4);
        assert_eq!(
            summaries[0].last_modified.as_deref(),
            Some("25 Dec 2026[31m")
        );
    }

    #[test]
    fn a_refused_list_leaves_nothing_behind_and_the_others_stay() {
        let sources = sources(true);
        let source = &sources.sources[0];
        let mut compiler = sources.compiler();
        compiler.add(source, "bet.test\nother.test").expect("add");
        for refused in ["bet.test", "bet.test\nx.test\nnews.test", "x.test\ny.test"] {
            compiler.add(source, refused).expect_err("refuse");
        }
        let bytes = compiler.finish().expect("finish");
        let list = BlocklistRef::parse(&bytes).expect("parse");
        assert_eq!(list.entry_count(), 2);
        assert_eq!(list.lookup_mask("x.test"), 0);
    }

    #[test]
    fn the_age_of_a_list_is_read_or_unknown_and_never_guessed() {
        for (text, expected) in [
            ("2026-12-27T18:08:11+0000", 1_798_394_891),
            ("27 Dec 2026 15:20 UTC", 1_798_384_800),
            ("2024-02-29T00:00:00Z", 1_709_164_800),
            ("1 Jan 1970 00:00 UTC", 0),
        ] {
            assert_eq!(unix_time(text), Some(expected), "{text}");
        }
        for text in [
            "",
            "today",
            "27 Dec 2026",
            "27 Dec 2026 15:20",
            "27 Dec 2026 15:20 CET",
            "27 Dez 2026 15:20 UTC",
            "2026-12-27",
            "2026-12-27T18:08:11",
            "2026-12-27T18:08:11+0100",
            "2026-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-12-00T00:00:00Z",
            "2026-12-27T24:00:00Z",
            "2026-12-27T18:60:00Z",
            "+2026-12-27T18:08:11Z",
            "99999999999999999999-12-27T18:08:11Z",
        ] {
            assert_eq!(unix_time(text), None, "{text}");
        }
        let (_, summaries) =
            compile("# Last modified: 27 Dec 2026 15:20 UTC\nbet.test\na.test").expect("compile");
        assert_eq!(summaries[0].modified_at, Some(1_798_384_800));
        assert_eq!(
            compile("bet.test\na.test").expect("compile").1[0].modified_at,
            None
        );
    }

    #[test]
    fn entries_cover_one_name_unless_the_source_says_otherwise() {
        let sources = sources(false);
        let text = "bet.test\nother.test".to_owned();
        let (bytes, _) = sources
            .compile(&[(&sources.sources[0], text)])
            .expect("compile");
        let list = BlocklistRef::parse(&bytes).expect("parse");
        assert_ne!(list.lookup_mask("bet.test"), 0);
        assert_eq!(list.lookup_mask("www.bet.test"), 0);
    }

    #[test]
    fn places_to_get_help_stay_open_and_are_named() {
        let (bytes, summaries) = compile(
            "bet.test\nother.test\nhelp.test\nwww.help.test\ndns.help.test\nnothelp.test\nchat.samaritans.org\nnofap.com\nclinic.nhs.uk",
        )
        .expect("compile");
        let list = BlocklistRef::parse(&bytes).expect("parse");
        assert_eq!(list.lookup_mask("help.test"), 0);
        assert_eq!(list.lookup_mask("www.help.test"), 0);
        assert_ne!(list.lookup_mask("dns.help.test"), 0);
        assert_ne!(list.lookup_mask("nothelp.test"), 0);
        assert_ne!(list.lookup_mask("nofap.com"), 0);
        assert_ne!(list.lookup_mask("clinic.nhs.uk"), 0);
        assert_eq!(
            summaries[0].help_sites_kept_open,
            ["help.test", "www.help.test", "chat.samaritans.org"]
        );
        assert_eq!(list.lookup_mask("chat.samaritans.org"), 0);
        assert!(
            compile("bet.test\nb.test\norg.uk")
                .expect_err("refuse")
                .to_string()
                .contains("would block childline.org.uk")
        );
    }

    #[test]
    fn only_a_help_site_and_the_names_below_it_count_as_one() {
        for help in [
            "988lifeline.org",
            "WWW.988Lifeline.org.",
            "a.b.samhsa.gov",
            "thehotline.org",
            "rainn.org",
            "beateatingdisorders.org.uk",
        ] {
            assert!(is_help_site(help), "{help}");
        }
        for other in [
            "",
            "org",
            "not988lifeline.org",
            "my-988lifeline.org",
            "988lifeline.org.example.test",
            "988lifeline.com",
            "988lifeline-org.test",
            "dns.gamcare.org.uk",
            "a.doh1.gamcare.org.uk",
            "dot.gamcare.org.uk",
            // Broad editorial, general-health, sex-ed, and forum sites are not hardcoded fail-open.
            "nofap.com",
            "scarleteen.com",
            "sexetc.org",
            "plannedparenthood.org",
            "nhs.uk",
            "a.b.nhs.uk",
            "harmreduction.org",
            "covenanteyes.com",
            "nami.org",
            "gamban.com",
            "stepchange.org",
        ] {
            assert!(!is_help_site(other), "{other}");
        }
    }

    #[test]
    fn a_list_of_ones_own_leaves_places_to_get_help_open() {
        let mut builder = BlocklistBuilder::new();
        for (rule, category) in [
            ("drugs.test", "drugs"),
            ("samhsa.gov", "drugs"),
            ("*.TalkToFrank.com", "drugs"),
            ("notsamhsa.gov", "drugs"),
            ("dns.gamcare.org.uk", "drugs"),
            ("harmreduction.org", "drugs"),
            ("rainn.org", "health"),
        ] {
            builder.add_rule(rule, category).expect("rule");
        }
        assert_eq!(
            keep_help_sites_open(&mut builder),
            ["rainn.org", "samhsa.gov", "talktofrank.com"]
        );
        let bytes = builder.build().expect("build");
        let list = BlocklistRef::parse(&bytes).expect("parse");
        // Nothing is left of `health`, so the list must not claim to have sites for it.
        assert_eq!(list.categories(), ["drugs"]);
        assert_eq!(list.lookup_mask("www.talktofrank.com"), 0);
        for blocked in [
            "drugs.test",
            "notsamhsa.gov",
            "dns.gamcare.org.uk",
            "harmreduction.org",
        ] {
            assert_ne!(list.lookup_mask(blocked), 0, "{blocked}");
        }
        assert_eq!(blocked_help_site(&list), None);

        builder.add_rule("*.org.uk", "drugs").expect("rule");
        assert_eq!(keep_help_sites_open(&mut builder), Vec::<String>::new());
        let bytes = builder.build().expect("build");
        let list = BlocklistRef::parse(&bytes).expect("parse");
        assert!(blocked_help_site(&list).is_some_and(|site| site.ends_with(".org.uk")));
    }

    #[test]
    fn a_broken_list_is_refused() {
        let refusal = |text: &str| compile(text).expect_err("refuse").to_string();
        assert!(refusal("bet.test").contains("at least 2"));
        assert!(refusal("").contains("at least 2"));
        assert!(refusal("a.test\nb.test").contains("does not have bet.test"));
        assert!(refusal("bet.test\nb.test\nnews.test").contains("would block news.test"));
        assert!(refusal("<html>\n<p>Not found\nbet.test\nb.test").contains("name no site"));
        for whole_ending in ["test", "*.test"] {
            assert!(refusal(&format!("bet.test\nb.test\n{whole_ending}")).contains("name no site"));
        }
    }
}
