//! Whether content analysis may look at a web page at all. It is asked before anything of the page is read.
//!
//! `browser-ext/src/page-exclusions.ts` has the same rule, and both are tested with `testdata/page_exclusions_kat.json`.
//! No client calls it yet (#55).

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::Deserialize;

use crate::content::{PRIVATE_TOP_LEVELS, is_host_name, is_shared_country_suffix};
use crate::list_sources::is_help_site;

const BUNDLED_EXCLUSIONS_TOML: &str = include_str!("../../../data/page-exclusions.toml");

/// Why content analysis leaves a page out.
///
/// The reason says something about the person who opened the page. So it stays on the device: do not log it, and do not
/// add it to a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotAnalysed {
    /// Something that the decision needs is not known.
    Unknown,
    /// A page of the browser itself, a file, or anything else that is not from a website.
    BrowserPage,
    /// A device on the home or company network, or an address without a public name.
    HomeNetwork,
    /// Banking, payment, insurance and taxes.
    Finance,
    /// Health.
    Health,
    /// A password manager, or a place to sign in for many other sites.
    PasswordManager,
    /// Messages, calls and web mail.
    Messaging,
    /// A place to get help.
    Help,
    /// The ally left the site out.
    ExcludedByAlly,
    /// A dedicated sign-in, authentication or checkout page showing a field for a password, a payment or a one-time code.
    PrivateField,
}

/// A form field, described without what is typed in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageField<'a> {
    /// Its `type`, such as `password`.
    pub kind: &'a str,
    /// Its `autocomplete`.
    pub autocomplete: &'a str,
    /// Its `name`, or its `id` if it has none.
    pub name: &'a str,
    /// Whether a person can see it. `None` if that is not known.
    pub shown: Option<bool>,
}

/// A frame in a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageFrame<'a> {
    /// Its address.
    pub url: &'a str,
    /// Whether a person can see it. `None` if that is not known.
    pub shown: Option<bool>,
}

/// What the rule needs to know about a page. `None` stands for what is not known, and never for "none".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Page<'a> {
    /// The address that the browser shows, also after a page changed it without loading again.
    pub url: &'a str,
    /// Every form field, with those in frames and shadow roots that can be read.
    pub fields: Option<&'a [PageField<'a>]>,
    /// Every frame.
    pub frames: Option<&'a [PageFrame<'a>]>,
}

/// Check that content analysis may look at `page`. It has to be asked again whenever the page changes its address or
/// its fields.
///
/// `excluded_sites` are those in the signed policy, or `None` if they are not known. A policy cannot open anything that
/// is left out here.
///
/// # Errors
///
/// Returns [`NotAnalysed`] if the page is left out, and also if that cannot be decided.
pub fn check_may_analyse(
    page: &Page<'_>,
    excluded_sites: Option<&[String]>,
) -> Result<(), NotAnalysed> {
    let address = Address::read(page.url)?;
    if let Some(kind) = address.private_kind() {
        return Err(kind);
    }
    let sites = excluded_sites.ok_or(NotAnalysed::Unknown)?;
    // Nobody can say which site a malformed entry was meant to protect.
    if !sites.iter().all(|site| is_host_name(site)) {
        return Err(NotAnalysed::Unknown);
    }
    if names_above(&address.host).any(|name| sites.iter().any(|site| site == name)) {
        return Err(NotAnalysed::ExcludedByAlly);
    }
    let (Some(fields), Some(frames)) = (page.fields, page.frames) else {
        return Err(NotAnalysed::Unknown);
    };
    if address.is_private_page() {
        let is_private =
            |field: &PageField<'_>| field.shown != Some(false) && is_private_field(field);
        let takes_payment = |frame: &PageFrame<'_>| {
            frame.shown != Some(false)
                && Address::read(frame.url)
                    .is_ok_and(|address| address.private_kind() == Some(NotAnalysed::Finance))
        };
        if fields.iter().any(is_private) || frames.iter().any(takes_payment) {
            return Err(NotAnalysed::PrivateField);
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct Exclusions {
    network_names: Vec<String>,
    host_labels: BTreeMap<String, NotAnalysed>,
    fields: FieldWords,
    private_pages: PrivatePages,
    lists: Vec<SiteList>,
}

#[derive(Deserialize)]
struct PrivatePages {
    host_labels: Vec<String>,
    path_segments: Vec<String>,
}

#[derive(Deserialize)]
struct FieldWords {
    autocomplete: Vec<String>,
    parts: Vec<String>,
    words: Vec<String>,
}

#[derive(Deserialize)]
struct SiteList {
    kind: NotAnalysed,
    sites: Vec<String>,
}

struct Rules {
    data: Exclusions,
    /// By name, what is left out there: everything, or what begins with the parts of a path.
    sites: BTreeMap<String, Vec<(Vec<String>, NotAnalysed)>>,
}

static RULES: LazyLock<Rules> = LazyLock::new(|| {
    let data: Exclusions =
        toml::from_str(BUNDLED_EXCLUSIONS_TOML).expect("the bundled page exclusions are valid");
    let mut sites = BTreeMap::<_, Vec<_>>::new();
    for list in &data.lists {
        for entry in &list.sites {
            let (name, path) = entry.split_once('/').unwrap_or((entry, ""));
            let rule = (path_parts(path), list.kind);
            sites.entry(name.to_owned()).or_default().push(rule);
        }
    }
    Rules { data, sites }
});

struct Address {
    /// In lowercase, and without a dot at the end.
    host: String,
    /// In lowercase, without empty parts.
    path: Vec<String>,
}

impl Address {
    /// Reads an address as the browser writes it. One that is written in another way is not known.
    fn read(url: &str) -> Result<Self, NotAnalysed> {
        let (scheme, rest) = url.split_once(':').ok_or(NotAnalysed::Unknown)?;
        let is_scheme = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
        if !is_scheme {
            return Err(NotAnalysed::Unknown);
        }
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return Err(NotAnalysed::BrowserPage);
        }
        let rest = rest.strip_prefix("//").ok_or(NotAnalysed::Unknown)?;
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, rest) = rest.split_at(end);
        if authority.starts_with('[') {
            return Err(NotAnalysed::HomeNetwork);
        }
        let host = authority.split_once(':').map_or(authority, |(host, port)| {
            if port.bytes().all(|b| b.is_ascii_digit()) {
                host
            } else {
                ""
            }
        });
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        let is_text = |b: u8| b.is_ascii_alphanumeric() || b"-_.".contains(&b);
        if host.is_empty() || !host.bytes().all(is_text) {
            return Err(NotAnalysed::Unknown);
        }
        let top = host.rsplit_once('.').map_or("", |(_, top)| top);
        // The last part of a name is never a number, so this is an IP address.
        if top.is_empty()
            || top.bytes().all(|b| b.is_ascii_digit())
            || PRIVATE_TOP_LEVELS.contains(&top)
            || names_above(&host).any(|name| RULES.data.network_names.iter().any(|n| n == name))
        {
            return Err(NotAnalysed::HomeNetwork);
        }
        if !is_host_name(&host) || is_shared_country_suffix(&host) {
            return Err(NotAnalysed::Unknown);
        }
        let path = rest.split(['?', '#']).next().unwrap_or_default();
        Ok(Self {
            path: path_parts(path),
            host,
        })
    }

    /// Why Vigil itself leaves out everything at this address, if it does.
    fn private_kind(&self) -> Option<NotAnalysed> {
        let listed = names_above(&self.host)
            .filter_map(|name| RULES.sites.get(name))
            .flatten()
            .find(|(path, _)| self.path.starts_with(path));
        if let Some((_, kind)) = listed {
            return Some(*kind);
        }
        if is_help_site(&self.host) {
            return Some(NotAnalysed::Help);
        }
        // `mail.example.com` is the mail of a company, and `mail.ru` a site of that name.
        let (label, rest) = self.host.split_once('.')?;
        rest.contains('.')
            .then(|| RULES.data.host_labels.get(label).copied())
            .flatten()
    }

    /// Whether this address is a dedicated sign-in, authentication or checkout page.
    ///
    /// On ordinary content pages, embedded login forms and payment widgets are skipped at the
    /// field/frame level instead of excluding the entire page.
    fn is_private_page(&self) -> bool {
        let pages = &RULES.data.private_pages;
        let has_host_label = self.host.split_once('.').is_some_and(|(label, rest)| {
            rest.contains('.') && pages.host_labels.iter().any(|known| known == label)
        });
        has_host_label
            || self.path.iter().any(|part| {
                let stem = match part.rsplit_once('.') {
                    Some((stem, "asp" | "aspx" | "htm" | "html" | "jsp" | "php")) => stem,
                    _ => part.as_str(),
                };
                pages.path_segments.iter().any(|known| known == stem)
            })
    }
}

/// `host` and every name above it: `a.example.com`, `example.com`, `com`.
fn names_above(host: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(host), |name| {
        name.split_once('.').map(|(_, rest)| rest)
    })
}

fn path_parts(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|part| !part.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn is_private_field(field: &PageField<'_>) -> bool {
    let rules = &RULES.data.fields;
    let fills = field.autocomplete.to_ascii_lowercase();
    let mut fills = fills.split_ascii_whitespace();
    let words = words_of(field.name);
    let joined = words.concat();
    field.kind.trim().eq_ignore_ascii_case("password")
        || fills.any(|fill| fill.starts_with("cc-") || rules.autocomplete.iter().any(|a| a == fill))
        || rules
            .parts
            .iter()
            .any(|part| joined.contains(part.as_str()))
        || words.iter().any(|word| rules.words.contains(word))
}

/// The words of a name such as `card-number`, `card_number` or `cardNumber`, in lowercase.
fn words_of(name: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut after_small = false;
    for c in name.chars() {
        if !c.is_ascii_alphanumeric() || (after_small && c.is_ascii_uppercase()) {
            words.push(String::new());
        }
        if c.is_ascii_alphanumeric() {
            words
                .last_mut()
                .expect("there is a word")
                .push(c.to_ascii_lowercase());
        }
        after_small = c.is_ascii_lowercase() || c.is_ascii_digit();
    }
    words.retain(|word| !word.is_empty());
    words
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::list_sources::is_help_site;
    use crate::site_request::is_shared_domain;
    use serde_json::Value;
    use std::collections::BTreeSet;

    // `browser-ext/tests/page-exclusions.test.mjs` judges the same examples.
    #[test]
    fn the_shared_examples_are_judged_as_written() {
        let examples: Value =
            serde_json::from_str(include_str!("../testdata/page_exclusions_kat.json"))
                .expect("json");
        let examples = examples.as_array().expect("examples");
        assert!(examples.len() > 80);
        for example in examples {
            let list = |name: &str| match example.get(name) {
                None => Some(Vec::new()),
                Some(Value::Null) => None,
                Some(list) => Some(list.as_array().expect("list").clone()),
            };
            let text =
                |value: &Value, name: &str| value[name].as_str().unwrap_or_default().to_owned();
            let excluded = list("excluded_sites").map(|sites| {
                Vec::from_iter(sites.iter().map(|s| s.as_str().expect("site").to_owned()))
            });
            let fields = list("fields").map(|fields| {
                Vec::from_iter(fields.iter().map(|field| {
                    let texts = ["kind", "autocomplete", "name"].map(|name| text(field, name));
                    (texts, field["shown"].as_bool())
                }))
            });
            let fields =
                fields.as_ref().map(|fields| {
                    Vec::from_iter(fields.iter().map(|([kind, autocomplete, name], shown)| {
                        PageField {
                            kind,
                            autocomplete,
                            name,
                            shown: *shown,
                        }
                    }))
                });
            let frames = list("frames").map(|frames| {
                Vec::from_iter(
                    frames
                        .iter()
                        .map(|frame| (text(frame, "url"), frame["shown"].as_bool())),
                )
            });
            let frames = frames.as_ref().map(|frames| {
                Vec::from_iter(
                    frames
                        .iter()
                        .map(|(url, shown)| PageFrame { url, shown: *shown }),
                )
            });
            let url = text(example, "url");
            let page = Page {
                url: &url,
                fields: fields.as_deref(),
                frames: frames.as_deref(),
            };
            let found = check_may_analyse(&page, excluded.as_deref());
            let expected = match example["found"].as_str().expect("found") {
                "may_analyse" => Ok(()),
                _ => Err(NotAnalysed::deserialize(&example["found"]).expect("reason")),
            };
            assert_eq!(found, expected, "{example}");
        }
    }

    #[test]
    fn the_bundled_sites_are_names_that_only_one_party_has() {
        assert!(RULES.data.private_pages.host_labels.is_sorted());
        assert!(RULES.data.private_pages.path_segments.is_sorted());
        let mut seen = BTreeSet::new();
        for list in &RULES.data.lists {
            assert!(list.sites.is_sorted(), "{:?}", list.kind);
            for entry in &list.sites {
                assert!(seen.insert(entry), "{entry} is there twice");
                let (name, path) = entry.split_once('/').unwrap_or((entry, "part"));
                assert_eq!(path_parts(path).join("/"), path, "{entry}");
                assert!(is_host_name(name) || !name.contains('.'), "{entry}");
                assert!(!name.contains('.') || !is_shared_domain(name), "{entry}");
                assert!(
                    !is_help_site(name),
                    "{entry} is in list-sources.toml already"
                );
                let above = names_above(name).skip(1);
                let covered = above
                    .filter_map(|name| RULES.sites.get(name))
                    .flatten()
                    .any(|(path, _)| path.is_empty());
                assert!(!covered, "a name above {entry} is there");
            }
        }
        assert!(seen.len() > 1_000);
    }
}
