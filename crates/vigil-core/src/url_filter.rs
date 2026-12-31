//! Layer 3 URL-path and search-query keyword evaluator (`unsafe_code = "forbid"`).
//!
//! Evaluates URLs against `PolicyBundle.keywords` (`url_path_deny`, `search_query_deny_lists`),
//! normalizing percent-encoding (including repeated encoding), case, path slashes, and
//! searches in the parameters, the path and the fragment of any site's address, while honoring
//! active Moderator-signed [`UnlockGrant`]s (`allow_domain`, `pause_filtering`,
//! `captive_portal_bypass`) and fail-closed clock-tamper rules.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::clock::ClockHealth;
use crate::content::ContentCategory;
use crate::offline_opening::RunningOpening;
use crate::policy::{GrantScope, PolicyBundle, UnlockGrant, normalize_domain};

/// Bundled `CC0-1.0` search-query keyword deny lists from `data/explicit-terms.toml`.
const BUNDLED_EXPLICIT_TERMS_TOML: &str = include_str!("../../../data/explicit-terms.toml");

/// Query-parameter names inspected for search-query keyword filtering, on every site.
pub const SEARCH_QUERY_PARAMS: &[&str] = &[
    "q",
    "query",
    "search_query",
    "p",
    "text",
    "s",
    "k",
    "wd",
    "kw",
    "term",
    "terms",
    "word",
    "words",
    "phrase",
    "gsc.q",
    "buscar",
    "busca",
    "busqueda",
    "suche",
    "suchbegriff",
    "recherche",
    "ricerca",
    "cerca",
    "zoek",
    "szukaj",
];

/// A query parameter whose name contains one of these holds a search too, such as `site_search` or `filter[query]`.
const SEARCH_NAME_PARTS: &[&str] = &["search", "query", "keyword"];

/// After a path segment with one of these names, the rest of the path is a search, as in `/search/some+words`.
const SEARCH_PATH_SEGMENTS: &[&str] = &[
    "search",
    "buscar",
    "busca",
    "suche",
    "recherche",
    "ricerca",
    "cerca",
    "zoeken",
    "szukaj",
];

/// Maximum iterative percent-decoding passes to neutralize multi-encoding bypasses (`%252F`).
const MAX_PERCENT_DECODE_PASSES: usize = 3;

/// Errors produced when loading keyword lists or parsing URLs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UrlFilterError {
    /// Failed to parse a TOML keyword list file.
    #[error("failed to parse keyword list TOML: {0}")]
    KeywordListParse(String),
}

/// Named keyword deny-list definition loaded from TOML or registered dynamically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeywordList {
    /// Human-readable description of the list.
    #[serde(default)]
    pub description: String,
    /// What a search for one of the terms is about.
    #[serde(default)]
    pub category: Option<ContentCategory>,
    /// Denied search keywords or multi-word phrases.
    pub terms: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct KeywordListsTomlFile {
    lists: BTreeMap<String, KeywordList>,
}

/// Registry of named search-query keyword deny lists (e.g., `cc0-explicit-terms-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeywordListRegistry {
    lists: BTreeMap<String, Vec<String>>,
}

impl KeywordListRegistry {
    /// Load the bundled `CC0-1.0` keyword lists from `data/explicit-terms.toml`.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn bundled() -> Self {
        Self::from_toml_str(BUNDLED_EXPLICIT_TERMS_TOML)
            .expect("bundled data/explicit-terms.toml must be valid")
    }

    /// Parse named keyword lists from TOML text.
    ///
    /// # Errors
    ///
    /// Returns [`UrlFilterError::KeywordListParse`] if TOML decoding fails.
    pub fn from_toml_str(toml_str: &str) -> Result<Self, UrlFilterError> {
        let parsed: KeywordListsTomlFile = toml::from_str(toml_str)
            .map_err(|e| UrlFilterError::KeywordListParse(e.to_string()))?;
        let mut reg = Self::default();
        for (name, list) in parsed.lists {
            reg.insert_list(name, list.terms);
        }
        Ok(reg)
    }

    /// Insert or replace a named keyword deny list.
    pub fn insert_list<I, S>(&mut self, name: impl Into<String>, terms: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let key = name.into().trim().to_ascii_lowercase();
        let normalized: Vec<String> = terms
            .into_iter()
            .map(|t| normalize_search_text(t.as_ref()))
            .filter(|t| !t.is_empty())
            .collect();
        self.lists.insert(key, normalized);
    }

    /// Look up normalized terms for a named list.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&[String]> {
        self.lists
            .get(&name.trim().to_ascii_lowercase())
            .map(Vec::as_slice)
    }
}

/// Parsed URL components normalized for Layer 3 path and query evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedUrl {
    /// Normalized lowercase scheme (e.g., `"https"`), if present.
    pub scheme: Option<String>,
    /// Normalized lowercase host/domain (without port or trailing dot).
    pub host: String,
    /// Decoded, normalized lowercase path (always starts with `'/'`).
    pub normalized_path: String,
    /// Raw query string (without leading `'?'`).
    pub raw_query: String,
    /// Extracted `(lowercase_key, normalized_value)` query parameters.
    pub query_params: Vec<(String, String)>,
}

/// Parse and normalize an HTTP/HTTPS URL (or host/path string) safely without panicking.
#[must_use]
pub fn parse_url(raw_url: &str) -> ParsedUrl {
    let trimmed = raw_url.trim();

    let (scheme, after_scheme) = if let Some((s, rest)) = trimmed.split_once("://") {
        (Some(s.trim().to_ascii_lowercase()), rest)
    } else {
        (None, trimmed)
    };

    // Strip fragment `#...`
    let before_fragment = after_scheme.split('#').next().unwrap_or(after_scheme);

    // Split query `?...`
    let (authority_and_path, raw_query) = before_fragment
        .split_once('?')
        .map_or((before_fragment, ""), |(a, q)| (a, q));

    // Split authority vs path
    let (authority, raw_path) = match authority_and_path.find('/') {
        Some(idx) => (&authority_and_path[..idx], &authority_and_path[idx..]),
        None => (authority_and_path, "/"),
    };

    // Strip userinfo (`user:pass@host`) and port (`host:443` or `[::1]:443`).
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host_raw = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    let host = normalize_domain(host_raw);

    let normalized_path = normalize_url_path(raw_path);
    let query_params = parse_query_params(raw_query);

    ParsedUrl {
        scheme,
        host,
        normalized_path,
        raw_query: raw_query.to_owned(),
        query_params,
    }
}

/// Reason explaining why [`UrlFilterEvaluator::evaluate_url`] allowed or blocked a URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum UrlDecisionReason {
    /// Permitted by an active Moderator-signed [`UnlockGrant`] (`allow_domain`, `pause_filtering`, `captive_portal_bypass`).
    ActiveGrant {
        /// Identifier of the matching grant.
        grant_id: String,
    },
    /// Blocked because the URL path matched a `keywords.url_path_deny` rule.
    UrlPathDeny {
        /// Matching path pattern.
        pattern: String,
    },
    /// Blocked because a search query parameter matched a denied keyword list term.
    SearchQueryKeywordDeny {
        /// Query parameter key (e.g., `q`, `search_query`), or `path` for a search in the path.
        param: String,
        /// Denied keyword or phrase that matched.
        matched_term: String,
        /// Name of the keyword deny list containing `matched_term`.
        list_name: String,
    },
    /// No URL-path or search-query deny rule matched.
    DefaultAllow,
}

/// Final allow/deny outcome produced by [`UrlFilterEvaluator`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum UrlFilterDecision {
    /// URL is permitted by Layer 3 keyword/path rules.
    Allow {
        /// Reason for allowing.
        detail: UrlDecisionReason,
    },
    /// URL is blocked by Layer 3 keyword/path rules.
    Deny {
        /// Reason for blocking.
        detail: UrlDecisionReason,
    },
}

impl UrlFilterDecision {
    /// Returns `true` if allowed.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    /// Returns `true` if denied.
    #[must_use]
    pub const fn is_denied(&self) -> bool {
        matches!(self, Self::Deny { .. })
    }
}

/// Layer 3 URL-path and search-query keyword evaluator bound to a [`PolicyBundle`].
#[derive(Debug, Clone)]
pub struct UrlFilterEvaluator {
    policy: PolicyBundle,
    grants: Vec<UnlockGrant>,
    opening: Option<RunningOpening>,
    normalized_path_denies: Vec<(String, String)>,
    active_keyword_lists: Vec<(String, Vec<String>)>,
}

impl UrlFilterEvaluator {
    /// Construct an evaluator using the bundled `CC0-1.0` keyword list registry.
    #[must_use]
    pub fn new(policy: PolicyBundle) -> Self {
        Self::with_registry(policy, &KeywordListRegistry::bundled())
    }

    /// Construct an evaluator using a custom [`KeywordListRegistry`].
    #[must_use]
    pub fn with_registry(policy: PolicyBundle, registry: &KeywordListRegistry) -> Self {
        let normalized_path_denies = policy
            .keywords
            .url_path_deny
            .iter()
            .filter_map(|raw| {
                let norm = normalize_path_pattern(raw);
                if norm.is_empty() {
                    None
                } else {
                    Some((raw.clone(), norm))
                }
            })
            .collect();

        let mut seen = BTreeSet::new();
        let mut active_keyword_lists = Vec::new();
        for list_name in &policy.keywords.search_query_deny_lists {
            let key = list_name.trim().to_ascii_lowercase();
            if key.is_empty() || !seen.insert(key.clone()) {
                continue;
            }
            if let Some(terms) = registry.get(&key) {
                active_keyword_lists.push((key, terms.to_vec()));
            }
        }

        Self {
            policy,
            grants: Vec::new(),
            opening: None,
            normalized_path_denies,
            active_keyword_lists,
        }
    }

    /// Attach active Moderator-signed [`UnlockGrant`]s.
    #[must_use]
    pub fn with_grants(mut self, grants: Vec<UnlockGrant>) -> Self {
        self.grants = grants;
        self
    }

    /// Let what an offline code opened apply, as in [`crate::PolicyEvaluator::with_opening`].
    #[must_use]
    pub fn with_opening(mut self, opening: Option<RunningOpening>) -> Self {
        self.opening = opening;
        self
    }

    /// Evaluate a URL string against active grants, `keywords.url_path_deny`,
    /// and `keywords.search_query_deny_lists`.
    #[must_use]
    pub fn evaluate_url(&self, raw_url: &str, clock: ClockHealth) -> UrlFilterDecision {
        if let Some(opening) = &self.opening {
            return UrlFilterDecision::Allow {
                detail: UrlDecisionReason::ActiveGrant {
                    grant_id: opening.grant_id.clone(),
                },
            };
        }
        let parsed = parse_url(raw_url);
        let trusted_now = clock.trusted_now();
        let grants_permitted =
            !(clock.is_tampered() && self.policy.enforcement.fail_closed_on_clock_tamper);

        if grants_permitted
            && let Some(grant_id) = self.find_matching_grant(&parsed.host, trusted_now)
        {
            return UrlFilterDecision::Allow {
                detail: UrlDecisionReason::ActiveGrant { grant_id },
            };
        }

        // 1. Evaluate `keywords.url_path_deny` against normalized path (and decoded path+query if pattern includes '?').
        let decoded_path_and_query = if parsed.raw_query.is_empty() {
            parsed.normalized_path.clone()
        } else {
            format!(
                "{}?{}",
                parsed.normalized_path,
                percent_decode_repeated(&parsed.raw_query, false).to_lowercase()
            )
        };

        for (raw_pattern, norm_pattern) in &self.normalized_path_denies {
            let haystack = if norm_pattern.contains('?') {
                &decoded_path_and_query
            } else {
                &parsed.normalized_path
            };
            if path_matches_pattern(haystack, norm_pattern) {
                return UrlFilterDecision::Deny {
                    detail: UrlDecisionReason::UrlPathDeny {
                        pattern: raw_pattern.clone(),
                    },
                };
            }
        }

        // 2. Evaluate the searches in the address against all enabled `keywords.search_query_deny_lists`.
        if !self.active_keyword_lists.is_empty() {
            let mut searches = searches_in(&parsed.normalized_path, &parsed.query_params);
            searches.extend(searches_in_fragment(raw_url));
            for (param_key, param_val) in &searches {
                let normalized_query = normalize_search_text(param_val);
                if normalized_query.is_empty() {
                    continue;
                }
                for (list_name, terms) in &self.active_keyword_lists {
                    for term in terms {
                        if contains_whole_term(&normalized_query, term) {
                            return UrlFilterDecision::Deny {
                                detail: UrlDecisionReason::SearchQueryKeywordDeny {
                                    param: param_key.clone(),
                                    matched_term: term.clone(),
                                    list_name: list_name.clone(),
                                },
                            };
                        }
                    }
                }
            }
        }

        UrlFilterDecision::Allow {
            detail: UrlDecisionReason::DefaultAllow,
        }
    }

    fn find_matching_grant(&self, normalized_host: &str, trusted_now: u64) -> Option<String> {
        let device_id = self.policy.device_id.as_deref();
        for grant in &self.grants {
            if !grant.is_active_at(device_id, trusted_now) {
                continue;
            }
            match &grant.scope {
                GrantScope::PauseFiltering | GrantScope::CaptivePortalBypass => {
                    return Some(grant.grant_id.clone());
                }
                GrantScope::AllowDomain(pattern) => {
                    let norm_pattern = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
                    if host_matches_pattern(normalized_host, &norm_pattern) {
                        return Some(grant.grant_id.clone());
                    }
                }
                GrantScope::AllowApp(_) | GrantScope::TravelWindow | GrantScope::Unenroll => {}
            }
        }
        None
    }
}

/// Repeatedly percent-decode a URL component (up to 3 passes to prevent `%252F` double-encoding bypasses).
#[must_use]
pub fn percent_decode_repeated(input: &str, plus_as_space: bool) -> String {
    let mut current = input.to_owned();
    for _ in 0..MAX_PERCENT_DECODE_PASSES {
        let next = percent_decode_once(&current, plus_as_space);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

fn percent_decode_once(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn normalize_url_path(raw_path: &str) -> String {
    let decoded = percent_decode_repeated(raw_path, false).to_lowercase();
    let mut collapsed = String::with_capacity(decoded.len().max(1));
    let mut prev_slash = false;
    for ch in decoded.chars() {
        let ch = if ch == '\\' { '/' } else { ch };
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    if !collapsed.starts_with('/') {
        collapsed.insert(0, '/');
    }
    collapsed
}

pub(crate) fn normalize_path_pattern(raw_pattern: &str) -> String {
    let trimmed = raw_pattern.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let decoded = percent_decode_repeated(trimmed, false).to_lowercase();
    let mut collapsed = String::with_capacity(decoded.len());
    let mut prev_slash = false;
    for ch in decoded.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    collapsed
}

fn path_matches_pattern(normalized_path: &str, normalized_pattern: &str) -> bool {
    if normalized_pattern.is_empty() {
        return false;
    }
    if normalized_pattern.ends_with('/') {
        let without_trailing = normalized_pattern.trim_end_matches('/');
        if normalized_path == without_trailing {
            return true;
        }
        return normalized_path.contains(normalized_pattern);
    }

    // Match exact segment/prefix boundary when pattern starts with `/` (e.g., `/r/nsfw` matches
    // `/r/nsfw`, `/r/nsfw/hot`, `/r/nsfw?sort=top`, but NOT `/r/nsfw_art_discussion` unless prefix).
    // If pattern matches as a segment boundary or exact match, return true.
    let mut search_start = 0;
    while let Some(rel_idx) = normalized_path[search_start..].find(normalized_pattern) {
        let idx = search_start + rel_idx;
        let end = idx + normalized_pattern.len();
        let after_ok = end == normalized_path.len()
            || matches!(
                normalized_path.as_bytes()[end],
                b'/' | b' ' | b'?' | b'&' | b'#' | b'.' | b'-'
            );
        if after_ok {
            return true;
        }
        // To the next character, which may be more than one byte away.
        search_start = idx + normalized_pattern.chars().next().map_or(1, char::len_utf8);
    }
    false
}

fn parse_query_params(raw_query: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if raw_query.is_empty() {
        return out;
    }
    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode_repeated(k, true).trim().to_ascii_lowercase();
        let val = percent_decode_repeated(v, true);
        if !key.is_empty() {
            out.push((key, val));
        }
    }
    out
}

fn is_search_param(name: &str) -> bool {
    SEARCH_QUERY_PARAMS.contains(&name) || SEARCH_NAME_PARTS.iter().any(|part| name.contains(part))
}

/// The searches in one path and its parameters, each with the name of where it was.
fn searches_in(normalized_path: &str, query_params: &[(String, String)]) -> Vec<(String, String)> {
    let mut searches: Vec<_> = query_params
        .iter()
        .filter(|(name, _)| is_search_param(name))
        .cloned()
        .collect();
    let mut segments = normalized_path.split('/');
    if segments.any(|segment| SEARCH_PATH_SEGMENTS.contains(&segment)) {
        let rest: Vec<_> = segments.collect();
        searches.push(("path".to_owned(), rest.join(" ")));
    }
    searches
}

/// The searches in the part of the address after `#`, where some pages keep their own path and parameters.
fn searches_in_fragment(raw_url: &str) -> Vec<(String, String)> {
    let Some((_, fragment)) = raw_url.split_once('#') else {
        return Vec::new();
    };
    // What follows `:~:` is text to highlight on the page, which nobody searched for.
    let fragment = fragment.split(":~:").next().unwrap_or(fragment);
    let (path, query) = match fragment.split_once('?') {
        Some(parts) => parts,
        None if fragment.contains('=') => ("", fragment),
        None => (fragment, ""),
    };
    searches_in(&normalize_url_path(path), &parse_query_params(query))
}

/// Normalize search query text to lowercase space-separated alphanumeric tokens.
#[must_use]
pub fn normalize_search_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = true;
    for ch in input.chars() {
        if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Returns `true` if `normalized_query` contains `normalized_term` on word boundaries.
///
/// Chinese and Japanese have no spaces between words, so a word may end beside any of their characters. Only within a
/// run of Katakana it may not: such a run is mostly one word, and `ピエロ` (clown) has nothing to do with `エロ`.
#[must_use]
pub fn contains_whole_term(normalized_query: &str, normalized_term: &str) -> bool {
    let Some(first) = normalized_term.chars().next() else {
        return false;
    };
    let last = normalized_term.chars().next_back().unwrap_or(first);
    let mut rest = normalized_query;
    let mut before = ' ';
    while let Some(at) = rest.find(normalized_term) {
        before = rest[..at].chars().next_back().unwrap_or(before);
        let after = rest[at + normalized_term.len()..].chars().next();
        if may_part_words(before, first) && may_part_words(last, after.unwrap_or(' ')) {
            return true;
        }
        before = first;
        rest = &rest[at + first.len_utf8()..];
    }
    false
}

/// Whether one word can end with `left` and the next begin with `right`.
fn may_part_words(left: char, right: char) -> bool {
    let is_katakana = |c| matches!(c, '\u{30a0}'..='\u{30ff}' | '\u{31f0}'..='\u{31ff}' | '\u{ff66}'..='\u{ff9f}');
    // Hiragana and Chinese characters, with the marks that repeat one.
    let is_unspaced = |c| {
        is_katakana(c)
            || matches!(c, '\u{3005}'..='\u{3007}' | '\u{3040}'..='\u{309f}' | '\u{3400}'..='\u{4dbf}'
                | '\u{4e00}'..='\u{9fff}' | '\u{f900}'..='\u{faff}' | '\u{20000}'..='\u{3ffff}')
    };
    left == ' '
        || right == ' '
        || (is_unspaced(left) || is_unspaced(right)) && !(is_katakana(left) && is_katakana(right))
}

fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        host == suffix
            || (host.len() > suffix.len()
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
    } else {
        host == pattern
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ClockTamperReason;
    use crate::policy::{
        AntiBypassConfig, AppsConfig, CategoriesConfig, DomainsConfig, EnforcementConfig,
        KeywordsConfig, LocalAiConfig, SafeSearchConfig,
    };

    fn sample_policy() -> PolicyBundle {
        PolicyBundle {
            schema_version: 1,
            policy_id: "pol_url_test".to_owned(),
            policy_version: 1,
            user_id: "usr_1".to_owned(),
            device_id: Some("dev_1".to_owned()),
            issued_at: 100,
            not_before: 100,
            expires_at: 9_999_999,
            enforcement: EnforcementConfig::default(),
            anti_bypass: AntiBypassConfig::default(),
            safesearch: SafeSearchConfig::default(),
            categories: CategoriesConfig::default(),
            domains: DomainsConfig::default(),
            apps: AppsConfig::default(),
            keywords: KeywordsConfig {
                url_path_deny: vec!["/r/nsfw".to_owned(), "/adult/".to_owned()],
                search_query_deny_lists: vec!["cc0-explicit-terms-v1".to_owned()],
            },
            local_ai: LocalAiConfig::default(),
            unlisted_sites: None,
            interrupts: None,
            exit_wait_days: None,
            solo_exit_enabled: None,
            solo_exit_without_server: None,
        }
    }

    #[test]
    fn blocks_url_path_including_case_and_double_percent_encoding() {
        let eval = UrlFilterEvaluator::new(sample_policy());
        let clock = ClockHealth::Verified { trusted_now: 1_000 };

        assert!(
            eval.evaluate_url("https://www.reddit.com/r/nsfw/hot", clock)
                .is_denied()
        );
        assert!(
            eval.evaluate_url("https://www.reddit.com/R/%4E%53%46%57/top", clock)
                .is_denied()
        );
        // Double-encoded bypass attempt (`%252F` -> `%2F` -> `/`, `%256E` -> `n`).
        assert!(
            eval.evaluate_url("https://www.reddit.com/r%252F%256Esfw", clock)
                .is_denied()
        );
        assert!(
            eval.evaluate_url("https://example.org//ADULT/gallery", clock)
                .is_denied()
        );
        assert!(
            eval.evaluate_url("https://www.reddit.com/r/rust/hot", clock)
                .is_allowed()
        );
    }

    #[test]
    fn blocks_search_query_keywords_across_all_standard_params_without_false_positives() {
        let eval = UrlFilterEvaluator::new(sample_policy());
        let clock = ClockHealth::Verified { trusted_now: 1_000 };

        // Standard search parameters: q, query, search_query, p, text
        for url in [
            "https://www.google.com/search?q=free+adult+video+stream",
            "https://duckduckgo.com/?query=best%20NSFW%20clips",
            "https://www.youtube.com/results?search_query=hentai+episodes",
            "https://search.yahoo.com/search?p=pornhub%20mirror",
            "https://yandex.com/search/?text=explicit%2520videos",
        ] {
            let res = eval.evaluate_url(url, clock);
            assert!(
                matches!(
                    res,
                    UrlFilterDecision::Deny {
                        detail: UrlDecisionReason::SearchQueryKeywordDeny { .. }
                    }
                ),
                "expected keyword block for {url}, got {res:?}"
            );
        }

        // Benign searches must pass.
        assert!(
            eval.evaluate_url(
                "https://www.google.com/search?q=rust+async+programming",
                clock
            )
            .is_allowed()
        );
        // Word-boundary check: "adult" alone is not in the phrase "adult video"
        assert!(
            eval.evaluate_url(
                "https://www.google.com/search?q=adult+literacy+program",
                clock
            )
            .is_allowed()
        );
    }

    #[derive(Deserialize)]
    struct SearchCases {
        list: String,
        blocked: Vec<String>,
        open: Vec<String>,
    }

    /// `browser-ext/tests/filter.test.mjs` reads the same cases.
    #[test]
    fn terms_block_what_they_are_for_and_leave_health_education_and_help_open() {
        for cases in [
            include_str!("../testdata/explicit_searches.json"),
            include_str!("../testdata/bypass_searches.json"),
            include_str!("../testdata/gambling_searches.json"),
            include_str!("../testdata/alcohol_searches.json"),
        ] {
            let cases: SearchCases = serde_json::from_str(cases).expect("cases");
            let mut policy = sample_policy();
            policy.keywords.search_query_deny_lists = vec![cases.list];
            let eval = UrlFilterEvaluator::new(policy);
            let clock = ClockHealth::Verified { trusted_now: 1_000 };
            let allowed = |search: &str| {
                let search = search.replace(' ', "+");
                eval.evaluate_url(&format!("https://www.google.com/search?q={search}"), clock)
                    .is_allowed()
            };

            assert!(!cases.blocked.is_empty() && !cases.open.is_empty());
            for search in &cases.blocked {
                assert!(!allowed(search), "left open: {search}");
            }
            for search in &cases.open {
                assert!(allowed(search), "blocked: {search}");
            }
        }
    }

    #[derive(Deserialize)]
    struct AddressCases {
        blocked: Vec<String>,
        open: Vec<String>,
    }

    /// `browser-ext/tests/filter.test.mjs` has the same cases.
    #[test]
    fn a_word_ends_at_a_space_or_beside_a_character_of_a_language_without_spaces() {
        for (query, term, found) in [
            ("free porn", "porn", true),
            ("pornography", "porn", false),
            ("nude", "", false),
            ("무료porn", "porn", false),
            ("日本porn", "porn", true),
            ("pornエロ", "porn", true),
            ("ひらporn", "porn", true),
            ("𠮷porn", "porn", true),
            ("ピエロ", "エロ", false),
            ("ピエロのエロ", "エロ", true),
            ("ｴﾛｲ", "ｴﾛ", false),
            ("人々々", "々々", true),
            ("aba ab", "ab", true),
            ("abab", "ab", false),
        ] {
            assert_eq!(contains_whole_term(query, term), found, "{term} in {query}");
        }
    }

    /// `browser-ext/tests/filter.test.mjs` reads the same cases.
    #[test]
    fn searches_are_found_in_the_address_of_any_site() {
        let cases: AddressCases =
            serde_json::from_str(include_str!("../testdata/search_addresses.json")).expect("cases");
        let eval = UrlFilterEvaluator::new(sample_policy());
        let clock = ClockHealth::Verified { trusted_now: 1_000 };

        assert!(!cases.blocked.is_empty() && !cases.open.is_empty());
        for url in &cases.blocked {
            assert!(
                matches!(
                    eval.evaluate_url(url, clock),
                    UrlFilterDecision::Deny {
                        detail: UrlDecisionReason::SearchQueryKeywordDeny { .. }
                    }
                ),
                "left open: {url}"
            );
        }
        for url in &cases.open {
            assert!(eval.evaluate_url(url, clock).is_allowed(), "blocked: {url}");
        }
    }

    #[derive(Deserialize)]
    struct PathCases {
        cases: Vec<PathCase>,
    }

    #[derive(Deserialize)]
    struct PathCase {
        rule: String,
        url: String,
        blocked: bool,
    }

    /// `browser-ext/tests/filter.test.mjs` reads the same cases.
    #[test]
    fn a_path_rule_blocks_the_same_addresses_as_in_the_browser_extension() {
        let PathCases { cases } =
            serde_json::from_str(include_str!("../testdata/url_paths.json")).expect("cases");
        let clock = ClockHealth::Verified { trusted_now: 1_000 };
        assert!(cases.len() > 20);
        for PathCase { rule, url, blocked } in cases {
            let mut policy = sample_policy();
            policy.keywords.url_path_deny = vec![rule.clone()];
            let decision = UrlFilterEvaluator::new(policy).evaluate_url(&url, clock);
            assert_eq!(decision.is_denied(), blocked, "{rule} and {url}");
        }
    }

    #[test]
    fn a_path_rule_in_another_script_does_not_panic() {
        let mut policy = sample_policy();
        policy.keywords.url_path_deny = vec!["порно".to_owned()];
        let eval = UrlFilterEvaluator::new(policy);
        let clock = ClockHealth::Verified { trusted_now: 1_000 };
        assert!(
            eval.evaluate_url("https://example.org/порнография", clock)
                .is_allowed()
        );
        assert!(
            eval.evaluate_url("https://example.org/порнография/порно", clock)
                .is_denied()
        );
    }

    #[test]
    fn honors_active_grants_and_fails_closed_on_clock_tamper() {
        let allow_reddit = UnlockGrant {
            grant_id: "grt_allow_reddit".to_owned(),
            device_id: "dev_1".to_owned(),
            issued_by_moderator_id: "mod_1".to_owned(),
            scope: GrantScope::AllowDomain("*.reddit.com".to_owned()),
            reason: "Temporary research".to_owned(),
            not_before: 1_000,
            expires_at: 2_000,
            single_use: false,
        };
        let eval = UrlFilterEvaluator::new(sample_policy()).with_grants(vec![allow_reddit]);

        let verified = ClockHealth::Verified { trusted_now: 1_500 };
        let res = eval.evaluate_url("https://www.reddit.com/r/nsfw", verified);
        assert_eq!(
            res,
            UrlFilterDecision::Allow {
                detail: UrlDecisionReason::ActiveGrant {
                    grant_id: "grt_allow_reddit".to_owned()
                }
            }
        );

        // Expired grant ceases to apply.
        let expired = ClockHealth::Verified { trusted_now: 2_500 };
        assert!(
            eval.evaluate_url("https://www.reddit.com/r/nsfw", expired)
                .is_denied()
        );

        // Clock tamper causes fail-closed even within grant window.
        let tampered = ClockHealth::Tampered {
            reason: ClockTamperReason::WallDriftExceeded { drift_secs: 86_400 },
            trusted_now: 1_500,
            detected_wall_ts: 1_500 + 86_400,
        };
        assert!(
            eval.evaluate_url("https://www.reddit.com/r/nsfw", tampered)
                .is_denied()
        );

        // PauseFiltering grant allows search query when clock is verified.
        let pause = UnlockGrant {
            grant_id: "grt_pause".to_owned(),
            device_id: "dev_1".to_owned(),
            issued_by_moderator_id: "mod_1".to_owned(),
            scope: GrantScope::PauseFiltering,
            reason: "Maintenance".to_owned(),
            not_before: 1_000,
            expires_at: 2_000,
            single_use: false,
        };
        let eval_paused = UrlFilterEvaluator::new(sample_policy()).with_grants(vec![pause]);
        assert!(
            eval_paused
                .evaluate_url("https://www.google.com/search?q=nsfw", verified)
                .is_allowed()
        );
        assert!(
            eval_paused
                .evaluate_url("https://www.google.com/search?q=nsfw", tampered)
                .is_denied()
        );
    }
}
