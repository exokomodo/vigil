//! What a new policy loosens and tightens compared with the one it replaces, in plain words.
//!
//! The comparison names every field, so a new one does not compile until somebody has decided what a change to it
//! means. Where the effect cannot be told from the two policies, it says so and never calls the change harmless.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

use crate::app_limits::is_app_target;
use crate::block_choices::BlockChoices;
use crate::excluded_sites::is_at_or_below;
use crate::interrupts::{BlockWords, InterruptPrompt, InterruptStep, Interrupts, WordsName};
use crate::policy::{
    AntiBypassConfig, AppLimit, AppSchedule, AppsConfig, CategoriesConfig, DomainsConfig,
    EnforcementConfig, KeywordsConfig, LimitMode, LimitSchedule, LocalAiConfig, PolicyBundle,
    SafeSearchConfig, SafeSearchLevel, WEEK, Weekday, blocked_minutes, normalize_rule_pattern,
};
use crate::solo_exit::{DAY_SECS, SoloExitPolicy};
use crate::unlisted_sites::{UnlistedSites, UnlistedSitesMode};
use crate::url_filter::{KeywordListRegistry, normalize_path_pattern};

/// Whether a change protects less or more. The order is the one to show them in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeEffect {
    /// Something that was blocked, limited or reported is so no longer, or less.
    Loosens,
    /// The two policies alone do not tell.
    Unclear,
    /// Something more is blocked, limited or reported.
    Tightens,
}

impl ChangeEffect {
    const fn opposite(self) -> Self {
        match self {
            Self::Loosens => Self::Tightens,
            Self::Unclear => Self::Unclear,
            Self::Tightens => Self::Loosens,
        }
    }
}

/// One difference between two policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyChange {
    /// Whether it protects less or more.
    pub effect: ChangeEffect,
    /// The difference in plain words. Names from the policy are quoted and escaped.
    pub text: String,
}

/// The two policies are for different people, so comparing them says nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the two policies are for different users")]
pub struct OtherUser;

/// What `new` changes compared with `old`: first what it loosens, then what cannot be told, then what it tightens.
/// Empty if it changes nothing about the protection. The ID, the version and the dates of a policy are left out,
/// because they differ every time.
///
/// # Errors
///
/// Returns [`OtherUser`] if the policies are for different users.
pub fn policy_changes(
    old: &PolicyBundle,
    new: &PolicyBundle,
) -> Result<Vec<PolicyChange>, OtherUser> {
    let PolicyBundle {
        schema_version,
        policy_id: _,
        policy_version: _,
        user_id,
        device_id,
        issued_at: _,
        not_before: _,
        expires_at: _,
        enforcement,
        anti_bypass,
        safesearch,
        categories,
        domains,
        apps,
        keywords,
        local_ai,
        unlisted_sites: _,
        interrupts,
        exit_wait_days: _,
        solo_exit_enabled: _,
        solo_exit_without_server: _,
    } = old;
    if *user_id != new.user_id {
        return Err(OtherUser);
    }
    let mut changes = Changes(Vec::new());
    if *schema_version != new.schema_version {
        changes.unclear("Uses another version of the policy format".to_owned());
    }
    if *device_id != new.device_id {
        let name = |id: &Option<String>| id.as_deref().map_or("all devices".to_owned(), quoted);
        changes.unclear(format!(
            "Is for {} instead of {}",
            name(&new.device_id),
            name(device_id)
        ));
    }
    changes.enforcement(enforcement, &new.enforcement);
    changes.anti_bypass(anti_bypass, &new.anti_bypass);
    changes.safesearch(safesearch, &new.safesearch);
    changes.categories(categories, &new.categories);
    changes.domains(domains, &new.domains);
    changes.apps(apps, &new.apps);
    changes.keywords(keywords, &new.keywords);
    changes.local_ai(local_ai, &new.local_ai);
    changes.unlisted_sites(old, new);
    changes.hidden_pictures(old, new);
    changes.interrupts(interrupts.as_ref(), new.interrupts.as_ref());
    // Compared as a device counts them, so that omitted defaults equal their effective values.
    let (old_solo, new_solo) = (
        SoloExitPolicy::from_policy(old),
        SoloExitPolicy::from_policy(new),
    );
    match (old_solo.enabled, new_solo.enabled) {
        (true, true) => {
            changes.level(
                EXIT_WAIT,
                &old_solo.wait_secs(),
                &new_solo.wait_secs(),
                ChangeEffect::Tightens,
                |secs| format!("{} days", secs / DAY_SECS),
            );
        }
        (true, false) => {
            changes.add(
                ChangeEffect::Tightens,
                format!(
                    "{EXIT_ENABLED}: off (two-key release only), was on ({} days)",
                    old_solo.wait_secs() / DAY_SECS
                ),
            );
        }
        (false, true) => {
            changes.add(
                ChangeEffect::Loosens,
                format!(
                    "{EXIT_ENABLED}: on ({} days), was off (two-key release only)",
                    new_solo.wait_secs() / DAY_SECS
                ),
            );
        }
        (false, false) => {}
    }
    changes.level(
        EXIT_WITHOUT_SERVER,
        &old_solo.allows_without_server(),
        &new_solo.allows_without_server(),
        ChangeEffect::Loosens,
        |on| if *on { "allowed" } else { "off" }.to_owned(),
    );
    changes.0.sort_by_key(|change| change.effect);
    Ok(changes.0)
}

/// Settings in `written` that this version of Vigil does not know, so that [`policy_changes`] cannot compare them. It
/// has the path of each, such as `domains.denny`. One that is off or empty is left out.
#[must_use]
pub fn unknown_settings(written: &Value, read: &PolicyBundle) -> Vec<String> {
    let mut found = Vec::new();
    // A policy always serializes. If it did not, everything in the file would count as unknown.
    let read = serde_json::to_value(read).unwrap_or_default();
    find_unknown(written, &read, "", &mut found);
    found
}

fn find_unknown(written: &Value, read: &Value, path: &str, found: &mut Vec<String>) {
    match (written, read) {
        (Value::Object(written), Value::Object(read)) => {
            for (name, value) in written {
                let path = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}.{name}")
                };
                match read.get(name) {
                    Some(read) => find_unknown(value, read, &path, found),
                    None if is_unset(value) => {}
                    None => found.push(path),
                }
            }
        }
        (Value::Array(written), Value::Array(read)) => {
            for (written, read) in written.iter().zip(read) {
                find_unknown(written, read, path, found);
            }
        }
        _ => {}
    }
}

fn is_unset(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => true,
        Value::Array(entries) => entries.is_empty(),
        Value::Object(entries) => entries.values().all(is_unset),
        _ => false,
    }
}

/// Said with every change to `apps.close_denied`. Change the brackets when another client starts to follow it.
const CLOSING: &str = "denied apps on computers (only the Linux client does that)";

/// Said with every change to `interrupts`, so that nobody expects an effect elsewhere. Change the brackets when another
/// client or page starts to follow the section.
const PROMPTS: &str = "the prompts on a blocked page (only the browser extension follows them, for searches on the \
                       explicit, gambling and alcohol lists, and for pages that label themselves as adult where the rules \
                       say so)";

/// Said with every change to `exit_wait_days`. Take the brackets out when a device lets a person leave alone.
const EXIT_WAIT: &str =
    "Wait before the person can leave Vigil alone (nobody can yet, so this has no effect so far)";

/// Said when `solo_exit_enabled` turns leaving alone on or off.
const EXIT_ENABLED: &str = "Leaving Vigil alone (nobody can yet, so this has no effect so far)";

/// Said when `solo_exit_without_server` changes.
const EXIT_WITHOUT_SERVER: &str = "Leaving Vigil alone without the server after 30 days offline (nobody can yet, so this has no effect so far)";

struct Changes(Vec<PolicyChange>);

impl Changes {
    fn add(&mut self, effect: ChangeEffect, text: String) {
        self.0.push(PolicyChange { effect, text });
    }

    fn unclear(&mut self, text: String) {
        self.add(ChangeEffect::Unclear, text);
    }

    /// Compare a setting of which more means `more`.
    fn level<T: PartialOrd>(
        &mut self,
        what: &str,
        old: &T,
        new: &T,
        more: ChangeEffect,
        show: impl Fn(&T) -> String,
    ) {
        if old == new {
            return;
        }
        let effect = match new.partial_cmp(old) {
            Some(std::cmp::Ordering::Greater) => more,
            Some(std::cmp::Ordering::Less) => more.opposite(),
            _ => ChangeEffect::Unclear,
        };
        self.add(effect, format!("{what}: {}, was {}", show(new), show(old)));
    }

    /// Compare a protection that is on or off.
    fn switch(&mut self, what: &str, old: bool, new: bool) {
        self.level(what, &old, &new, ChangeEffect::Tightens, |on| {
            if *on { "on" } else { "off" }.to_owned()
        });
    }

    /// Compare two lists as sets. An entry that is only in the new one means `added`.
    fn entries(
        &mut self,
        old: &BTreeSet<String>,
        new: &BTreeSet<String>,
        added: ChangeEffect,
        texts: [&str; 2],
    ) {
        for entry in new.difference(old) {
            self.add(added, format!("{} {}", texts[0], quoted(entry)));
        }
        for entry in old.difference(new) {
            self.add(added.opposite(), format!("{} {}", texts[1], quoted(entry)));
        }
    }

    fn enforcement(&mut self, old: &EnforcementConfig, new: &EnforcementConfig) {
        let EnforcementConfig {
            min_protection_tier,
            heartbeat_interval_sec,
            heartbeat_grace_sec,
            fail_closed_on_clock_tamper,
            block_quic_for_monitored,
            strip_ech_records,
        } = old;
        self.level(
            "Protection expected from the device",
            min_protection_tier,
            &new.min_protection_tier,
            ChangeEffect::Tightens,
            |tier| (*tier as u8).to_string(),
        );
        self.level(
            "Time between two reports of the device",
            heartbeat_interval_sec,
            &new.heartbeat_interval_sec,
            ChangeEffect::Loosens,
            |secs| span(*secs),
        );
        self.level(
            "Silence before an alert",
            heartbeat_grace_sec,
            &new.heartbeat_grace_sec,
            ChangeEffect::Loosens,
            |secs| span(*secs),
        );
        self.switch(
            "While the clock looks tampered with, ignoring exceptions and applying every app rule",
            *fail_closed_on_clock_tamper,
            new.fail_closed_on_clock_tamper,
        );
        self.switch(
            "Blocking QUIC, which hides the site that a browser opens",
            *block_quic_for_monitored,
            new.block_quic_for_monitored,
        );
        self.switch(
            "Turning off encrypted site names (ECH)",
            *strip_ech_records,
            new.strip_ech_records,
        );
    }

    fn anti_bypass(&mut self, old: &AntiBypassConfig, new: &AntiBypassConfig) {
        let AntiBypassConfig {
            block_third_party_dns,
            block_doh_endpoints,
            block_icloud_private_relay,
            block_unauthorized_vpn,
            allowed_vpn_endpoints,
        } = old;
        self.switch(
            "Blocking other DNS servers",
            *block_third_party_dns,
            new.block_third_party_dns,
        );
        self.switch(
            "Blocking encrypted DNS services",
            *block_doh_endpoints,
            new.block_doh_endpoints,
        );
        self.switch(
            "Blocking iCloud Private Relay",
            *block_icloud_private_relay,
            new.block_icloud_private_relay,
        );
        self.switch(
            "Blocking VPNs that are not allowed by name",
            *block_unauthorized_vpn,
            new.block_unauthorized_vpn,
        );
        let (old_vpns, new_vpns) = (
            trimmed(allowed_vpn_endpoints),
            trimmed(&new.allowed_vpn_endpoints),
        );
        for vpn in new_vpns.difference(&old_vpns) {
            self.add(
                ChangeEffect::Loosens,
                format!("Allows the VPN {}", quoted(vpn)),
            );
        }
        // An address without a port allows all of its ports.
        let still_allowed = |vpn: &str| {
            vpn.rsplit_once(':')
                .is_some_and(|(address, _)| new_vpns.contains(address))
        };
        for vpn in old_vpns.difference(&new_vpns) {
            if !still_allowed(vpn) {
                let effect = if new.block_unauthorized_vpn {
                    ChangeEffect::Tightens
                } else {
                    ChangeEffect::Unclear
                };
                self.add(effect, format!("No longer allows the VPN {}", quoted(vpn)));
            }
        }
    }

    fn safesearch(&mut self, old: &SafeSearchConfig, new: &SafeSearchConfig) {
        let SafeSearchConfig {
            google,
            youtube,
            bing,
            duckduckgo,
            block_image_search,
            block_video_search,
            hide_unknown_site_images: _,
            known_sites_sha256: _,
        } = old;
        for (what, old, new) in [
            ("SafeSearch on Google", *google, new.google),
            ("Restricted mode on YouTube", *youtube, new.youtube),
            ("SafeSearch on Bing", *bing, new.bing),
            ("SafeSearch on DuckDuckGo", *duckduckgo, new.duckduckgo),
        ] {
            // Only YouTube has a moderate mode of its own.
            let more = if what.ends_with("YouTube")
                || old == SafeSearchLevel::Off
                || new == SafeSearchLevel::Off
            {
                ChangeEffect::Tightens
            } else {
                ChangeEffect::Unclear
            };
            self.level(what, &old, &new, more, |level| {
                format!("{level:?}").to_lowercase()
            });
        }
        self.switch(
            "Blocking image search",
            *block_image_search,
            new.block_image_search,
        );
        self.switch(
            "Blocking video search",
            *block_video_search,
            new.block_video_search,
        );
    }

    fn categories(&mut self, old: &CategoriesConfig, new: &CategoriesConfig) {
        let CategoriesConfig {
            deny,
            list_bundle_sha256: _,
        } = old;
        let names = |deny: &[String]| lowercase(deny);
        let (old_deny, new_deny) = (names(deny), names(&new.deny));
        for category in new_deny.difference(&old_deny) {
            let choice = category_choice(category);
            let name = category_name(category, choice.as_deref());
            if new.required_list().is_none() {
                self.unclear(format!(
                    "Denies the category {name}, but names no category list, so nothing blocks it"
                ));
            } else if choice.is_some() {
                self.add(
                    ChangeEffect::Tightens,
                    format!("Blocks the category {name}, if the category list has sites for it"),
                );
            } else {
                self.unclear(format!(
                    "Denies the category {name}, a name that Vigil does not know. Only a category list with sites \
                     under that name blocks it"
                ));
            }
        }
        for category in old_deny.difference(&new_deny) {
            self.add(
                ChangeEffect::Loosens,
                format!(
                    "No longer blocks the category {}",
                    category_name(category, category_choice(category).as_deref())
                ),
            );
        }
        if old_deny.is_empty() || new_deny.is_empty() {
            return;
        }
        match (old.required_list(), new.required_list()) {
            (Some(old), Some(new)) if !old.trim().eq_ignore_ascii_case(new.trim()) => self.unclear(
                "Uses another category list. The sites on the two lists were not compared"
                    .to_owned(),
            ),
            (Some(_), None) => self.add(
                ChangeEffect::Loosens,
                "Names no category list anymore, so nothing blocks the denied categories"
                    .to_owned(),
            ),
            (None, Some(_)) => self.add(
                ChangeEffect::Tightens,
                "Names a category list, without which nothing blocked the denied categories"
                    .to_owned(),
            ),
            _ => {}
        }
    }

    fn domains(&mut self, old: &DomainsConfig, new: &DomainsConfig) {
        let DomainsConfig { allow, deny } = old;
        let sites = |sites: &[String]| -> BTreeSet<String> {
            sites
                .iter()
                .map(|site| normalize_rule_pattern(site))
                .collect()
        };
        let (old_deny, new_deny) = (sites(deny), sites(&new.deny));
        let (old_allow, new_allow) = (sites(allow), sites(&new.allow));
        let blocks = "Blocks the site";
        let allows = "Allows, whatever its category, the site";
        // An entry that a pattern covers in the same policy adds nothing there, and a denied site is not allowed.
        for (effect, text, entries, elsewhere) in [
            (
                ChangeEffect::Tightens,
                blocks,
                &new_deny,
                [&old_deny, &old_deny],
            ),
            (
                ChangeEffect::Loosens,
                "No longer blocks the site",
                &old_deny,
                [&new_deny, &new_deny],
            ),
            (
                ChangeEffect::Loosens,
                allows,
                &new_allow,
                [&old_allow, &new_deny],
            ),
            (
                ChangeEffect::Tightens,
                "No longer allows, whatever its category, the site",
                &old_allow,
                [&new_allow, &old_deny],
            ),
        ] {
            for site in entries {
                if !elsewhere.iter().any(|patterns| covers(patterns, site)) {
                    self.add(
                        effect,
                        format!("{text} {}{}", quoted(site), exact_note(site)),
                    );
                }
            }
        }
    }

    fn apps(&mut self, old: &AppsConfig, new: &AppsConfig) {
        let AppsConfig {
            deny,
            close_denied,
            schedules,
            limits,
        } = old;
        self.entries(
            &trimmed(deny),
            &trimmed(&new.deny),
            ChangeEffect::Tightens,
            ["Denies the app", "No longer denies the app"],
        );
        if *close_denied != new.close_denied {
            let (effect, verb, apps) = if new.close_denied {
                (ChangeEffect::Tightens, "Closes", &new.deny)
            } else {
                (ChangeEffect::Loosens, "No longer closes", deny)
            };
            let apps = if apps.is_empty() {
                "none".to_owned()
            } else {
                list(&trimmed(apps))
            };
            self.add(
                effect,
                format!("{verb} {CLOSING}, also those that run already. Denied there: {apps}"),
            );
        }
        self.app_names(old, new);
        let (pairs, removed, added) = pair_up(schedules, &new.schedules, |s| &s.id);
        for (old, new) in pairs {
            self.curfew(old, new);
        }
        for (effect, verb, rules) in [
            (ChangeEffect::Loosens, "Removes", removed),
            (ChangeEffect::Tightens, "Adds", added),
        ] {
            for rule in rules {
                let window = LimitSchedule::from(rule);
                let text = format!(
                    "{verb} the curfew {} for {}: {}",
                    quoted(&rule.id),
                    list(&targets(&rule.apps)),
                    hours_text(std::slice::from_ref(&window))
                );
                let works = blocked_minutes(&[window]).contains(&true)
                    && targets(&rule.apps).iter().any(|app| is_app_target(app));
                if works {
                    self.add(effect, text);
                } else {
                    self.unclear(format!(
                        "{text}. It has no valid app or time, so it blocks nothing"
                    ));
                }
            }
        }
        let (pairs, removed, added) = pair_up(limits, &new.limits, |limit| &limit.id);
        for (old, new) in pairs {
            self.limit(old, new);
        }
        for (effect, verb, rules) in [
            (ChangeEffect::Loosens, "Removes", removed),
            (ChangeEffect::Tightens, "Adds", added),
        ] {
            for rule in rules {
                self.add(
                    effect,
                    format!(
                        "{verb} the limit {} for {}: {}",
                        quoted(&rule.id),
                        list(&targets(&rule.apps)),
                        limit_text(rule)
                    ),
                );
            }
        }
    }

    /// A device calls an app by the first name that a rule has for it, so naming one can take it out of another rule.
    fn app_names(&mut self, old: &AppsConfig, new: &AppsConfig) {
        let (old_names, new_names) = (named_apps(old), named_apps(new));
        if old_names.is_empty() && old.limits.is_empty() && old.schedules.is_empty() {
            return;
        }
        let first_names = |names: &[String]| -> BTreeMap<String, String> {
            let mut first = BTreeMap::new();
            for name in names {
                first
                    .entry(name.to_ascii_lowercase())
                    .or_insert_with(|| name.clone());
            }
            first
        };
        let (old_first, new_first) = (first_names(&old_names), first_names(&new_names));
        for (name, new) in &new_first {
            match old_first.get(name) {
                None => self.unclear(format!(
                    "Names the app {}. If an older rule meant the same app by its category or another name, that rule \
                     may no longer cover it",
                    quoted(new)
                )),
                Some(old) if old != new => self.unclear(format!(
                    "Devices call an app {} instead of {}. Rules that spell it another way do not cover it",
                    quoted(new),
                    quoted(old)
                )),
                Some(_) => {}
            }
        }
    }

    fn targets(&mut self, rule: &str, old: &[String], new: &[String]) {
        self.entries(
            &targets(old),
            &targets(new),
            ChangeEffect::Tightens,
            [
                &format!("{rule} now covers"),
                &format!("{rule} no longer covers"),
            ],
        );
    }

    /// Compare blocked hours, as the device applies them.
    fn hours(&mut self, rule: &str, old: &[LimitSchedule], new: &[LimitSchedule]) {
        let (old_minutes, new_minutes) = (blocked_minutes(old), blocked_minutes(new));
        let pairs = || old_minutes.iter().zip(&new_minutes);
        let opens = pairs().any(|(old, new)| *old && !new);
        let blocks = pairs().any(|(old, new)| !old && *new);
        let (effect, what) = match (opens, blocks) {
            (false, false) => return,
            (true, false) => (ChangeEffect::Loosens, "has fewer hours"),
            (false, true) => (ChangeEffect::Tightens, "has more hours"),
            (true, true) => (
                ChangeEffect::Loosens,
                "leaves out some hours and adds others",
            ),
        };
        self.add(
            effect,
            format!(
                "{rule} {what}: {}, was {}",
                hours_text(new),
                hours_text(old)
            ),
        );
    }

    fn curfew(&mut self, old: &AppSchedule, new: &AppSchedule) {
        let AppSchedule {
            id,
            apps,
            days: _,
            block_start_local: _,
            block_end_local: _,
            timezone,
        } = old;
        let rule = format!("The curfew {}", quoted(id));
        self.targets(&rule, apps, &new.apps);
        self.hours(&rule, &[old.into()], &[new.into()]);
        if timezone.trim() != new.timezone.trim() {
            self.unclear(format!(
                "{rule} names the time zone {}, was {}",
                quoted(&new.timezone),
                quoted(timezone)
            ));
        }
    }

    fn limit(&mut self, old: &AppLimit, new: &AppLimit) {
        let AppLimit {
            id,
            apps,
            daily_budget_minutes,
            blocked_schedules,
            max_opens_per_day,
            cool_down_minutes,
            include_websites,
            mode,
        } = old;
        let rule = format!("The limit {}", quoted(id));
        self.targets(&rule, apps, &new.apps);
        // No budget is more than any budget, and no cool-down is less than any.
        let most = |value: Option<u32>| value.unwrap_or(u32::MAX);
        self.level(
            &format!("{rule}, minutes a day"),
            &most(*daily_budget_minutes),
            &most(new.daily_budget_minutes),
            ChangeEffect::Loosens,
            |minutes| amount(*minutes),
        );
        self.level(
            &format!("{rule}, times a day that it can be opened"),
            &most(*max_opens_per_day),
            &most(new.max_opens_per_day),
            ChangeEffect::Loosens,
            |opens| amount(*opens),
        );
        self.level(
            &format!("{rule}, minutes of break between uses"),
            &cool_down_minutes.unwrap_or(0),
            &new.cool_down_minutes.unwrap_or(0),
            ChangeEffect::Tightens,
            ToString::to_string,
        );
        self.hours(&rule, blocked_schedules, &new.blocked_schedules);
        self.switch(
            &format!("{rule}, counting time on websites"),
            *include_websites,
            new.include_websites,
        );
        self.switch(
            &format!("{rule}, blocking when it is reached, not only warning"),
            *mode == LimitMode::Strict,
            new.mode == LimitMode::Strict,
        );
    }

    /// Only the browser extension follows this section, and only where the Linux daemon hands it the policy. Its managed
    /// settings block as well, whatever the policy says. Change the texts when another client starts to follow it.
    fn keywords(&mut self, old: &KeywordsConfig, new: &KeywordsConfig) {
        let KeywordsConfig {
            url_path_deny,
            search_query_deny_lists,
        } = old;
        let paths = |patterns: &[String]| -> BTreeSet<String> {
            let patterns = patterns.iter().map(|raw| normalize_path_pattern(raw));
            patterns.filter(|pattern| !pattern.is_empty()).collect()
        };
        self.entries(
            &paths(url_path_deny),
            &paths(&new.url_path_deny),
            ChangeEffect::Tightens,
            [
                "In browsers on Linux with Vigil's extension connected, blocks pages with this in the address after the \
                 site name:",
                "No longer blocks, unless the browser's own settings do, pages with this in the address after the site \
                 name:",
            ],
        );
        let registry = KeywordListRegistry::bundled();
        let known = |names: &[String]| -> (BTreeSet<String>, BTreeSet<String>) {
            let names = lowercase(names).into_iter();
            names.partition(|name| registry.get(name).is_some())
        };
        let (old_lists, old_unknown) = known(search_query_deny_lists);
        let (new_lists, new_unknown) = known(&new.search_query_deny_lists);
        for name in new_unknown.difference(&old_unknown) {
            self.unclear(format!(
                "Denies searches for the terms in {}, a list that Vigil does not have, so nothing blocks them",
                quoted(name)
            ));
        }
        self.entries(
            &old_lists,
            &new_lists,
            ChangeEffect::Tightens,
            [
                "In browsers on Linux with Vigil's extension connected, blocks searches for the terms in",
                "No longer blocks, unless the browser's own settings do, searches for the terms in",
            ],
        );
    }

    fn local_ai(&mut self, old: &LocalAiConfig, new: &LocalAiConfig) {
        let LocalAiConfig {
            enabled,
            mode,
            confidence_threshold,
            consecutive_frames,
            sample_interval_ms,
            monitored_app_categories,
            extra_excluded_apps,
            excluded_sites,
        } = old;
        self.switch("Content analysis on the device", *enabled, new.enabled);
        // Also while analysis is off, because the list stays when it is switched on.
        self.entries(
            &widest(excluded_sites),
            &widest(&new.excluded_sites),
            ChangeEffect::Loosens,
            [
                "Content analysis never looks at the site, with every name below it,",
                "Content analysis may look again, unless Vigil always leaves it out, at the site",
            ],
        );
        if !(*enabled && new.enabled) {
            return;
        }
        if *mode != new.mode {
            self.unclear(format!(
                "Content analysis reports in the mode {}, was {}",
                quoted(&new.mode),
                quoted(mode)
            ));
        }
        self.level(
            "Certainty that content analysis needs before it reports",
            confidence_threshold,
            &new.confidence_threshold,
            ChangeEffect::Loosens,
            ToString::to_string,
        );
        self.level(
            "Samples in a row that content analysis needs before it reports",
            consecutive_frames,
            &new.consecutive_frames,
            ChangeEffect::Loosens,
            ToString::to_string,
        );
        self.level(
            "Milliseconds between two samples of content analysis",
            sample_interval_ms,
            &new.sample_interval_ms,
            ChangeEffect::Loosens,
            ToString::to_string,
        );
        self.entries(
            &lowercase(monitored_app_categories),
            &lowercase(&new.monitored_app_categories),
            ChangeEffect::Tightens,
            [
                "Content analysis covers the app category",
                "Content analysis no longer covers the app category",
            ],
        );
        self.entries(
            &trimmed(extra_excluded_apps),
            &trimmed(&new.extra_excluded_apps),
            ChangeEffect::Loosens,
            [
                "Content analysis leaves out the app (or, with a dot at the end, every app that starts with)",
                "Content analysis no longer leaves out the app (or, with a dot at the end, every app that starts with)",
            ],
        );
    }

    fn unlisted_sites(&mut self, old: &PolicyBundle, new: &PolicyBundle) {
        let (was, is) = match (&old.unlisted_sites, &new.unlisted_sites) {
            (None, None) => return,
            (None, Some(is)) => {
                return self.add(
                    ChangeEffect::Tightens,
                    format!(
                        "Blocks every site that is {}. Starts: {}",
                        unlisted(is.mode),
                        start_text(open_until(is, new.not_before), new.not_before)
                    ),
                );
            }
            (Some(was), None) => {
                return self.add(
                    ChangeEffect::Loosens,
                    format!("No longer blocks sites that are {}", unlisted(was.mode)),
                );
            }
            (Some(was), Some(is)) => (was, is),
        };
        let UnlistedSites {
            mode,
            list_sha256,
            starts_at: _,
            part_hosts: _,
            step_hosts: _,
        } = was;
        self.level(
            "Blocks every site that is",
            mode,
            &is.mode,
            ChangeEffect::Tightens,
            |mode| unlisted(*mode).to_owned(),
        );
        if *list_sha256 != is.list_sha256 {
            self.unclear(
                "Uses another list of known sites and helper hosts. The entries of the two lists were not compared"
                    .to_owned(),
            );
        }
        // Until the new policy begins, the old one is in force either way.
        let start = |section| open_until(section, new.not_before);
        self.level(
            "Start of blocking sites that are not listed",
            &start(was),
            &start(is),
            ChangeEffect::Loosens,
            |start| start_text(*start, new.not_before),
        );
        self.helper_hosts([old, new], [was, is]);
    }

    /// Compare where pictures are hidden. The list that the policy names for it can be the one of `unlisted_sites`.
    fn hidden_pictures(&mut self, old: &PolicyBundle, new: &PolicyBundle) {
        let hides = |policy: &PolicyBundle| policy.safesearch.hide_unknown_site_images;
        let sites = |policy: &PolicyBundle| {
            if policy.known_sites_list().is_some() {
                "neither known nor approved"
            } else {
                "not approved, because the rules name no list of known sites"
            }
        };
        match (hides(old), hides(new)) {
            (false, false) => return,
            (false, true) => {
                return self.add(
                    ChangeEffect::Tightens,
                    format!("Hides pictures on every site that is {}", sites(new)),
                );
            }
            (true, false) => {
                return self.add(
                    ChangeEffect::Loosens,
                    "No longer hides pictures on sites that are neither known nor approved"
                        .to_owned(),
                );
            }
            (true, true) => {}
        }
        match (old.known_sites_list(), new.known_sites_list()) {
            (Some(_), None) => self.add(
                ChangeEffect::Tightens,
                "Names no list of known sites anymore, so pictures are hidden on every site that is not approved"
                    .to_owned(),
            ),
            (None, Some(_)) => self.add(
                ChangeEffect::Loosens,
                "Names a list of known sites, so pictures are no longer hidden on the sites on it".to_owned(),
            ),
            // The comparison of `unlisted_sites` says so already if both have that section.
            (Some(was), Some(is))
                if was != is && (old.unlisted_sites.is_none() || new.unlisted_sites.is_none()) =>
            {
                self.unclear(
                    "Uses another list of known sites for hiding pictures. The entries of the two lists were not compared"
                        .to_owned(),
                );
            }
            _ => {}
        }
    }

    /// Compare the prompts on a blocked page. Without the section the defaults apply, so they are compared too.
    fn interrupts(&mut self, old: Option<&Interrupts>, new: Option<&Interrupts>) {
        let (old, new) = (
            old.cloned().unwrap_or_default(),
            new.cloned().unwrap_or_default(),
        );
        let Interrupts {
            steps,
            window_minutes,
            delay_seconds,
            words,
            adult_pages: _,
        } = &old;
        let (was, is) = (old.prompts(), new.prompts());
        let texts = format!("{}, was {}", steps_text(&new), steps_text(&old));
        if *steps != new.steps && (old.has_unknown_steps() || new.has_unknown_steps()) {
            // How firm such a prompt is on a device that knows it, nobody can tell here.
            self.unclear(format!(
                "Changes {PROMPTS}: {texts}. A device uses block for one that it does not know"
            ));
        } else if was != is {
            let gentler = was.iter().zip(&is).any(|(was, is)| is < was);
            let firmer = was.iter().zip(&is).any(|(was, is)| is > was);
            let (effect, what) = match (gentler, firmer) {
                (true, true) => (
                    ChangeEffect::Loosens,
                    "gentler at some times and firmer at others",
                ),
                (true, false) => (ChangeEffect::Loosens, "gentler"),
                _ => (ChangeEffect::Tightens, "firmer"),
            };
            self.add(effect, format!("Makes {PROMPTS} {what}: {texts}"));
        }
        self.level(
            &format!("Quiet time before the first prompt comes again, of {PROMPTS}"),
            window_minutes,
            &new.window_minutes,
            ChangeEffect::Tightens,
            |minutes| span(u64::from(*minutes) * 60),
        );
        self.level(
            &format!("Wait at a delay, of {PROMPTS}"),
            delay_seconds,
            &new.delay_seconds,
            ChangeEffect::Tightens,
            |secs| span(u64::from(*secs)),
        );
        let is_unknown = |words: &Option<WordsName>| matches!(words, Some(WordsName::Unknown(_)));
        if *words != new.words && (is_unknown(words) || is_unknown(&new.words)) {
            self.unclear(format!(
                "Changes the words of {PROMPTS}: {}, was {}. A device uses kind words for ones that it does not know",
                words_text(new.words.as_ref()),
                words_text(words.as_ref())
            ));
        } else {
            self.level(
                &format!("Words of {PROMPTS}"),
                &old.block_words(),
                &new.block_words(),
                ChangeEffect::Tightens,
                |words| words_text(Some(&WordsName::Known(*words))),
            );
        }
        self.switch(
            &format!(
                "Pages that label themselves as adult count towards firmer prompts and offer to ask the ally to get in \
                 touch, of {PROMPTS}"
            ),
            old.counts_adult_pages(),
            new.counts_adult_pages(),
        );
    }

    /// Compare the hosts that `sections` let other sites use.
    fn helper_hosts(&mut self, policies: [&PolicyBundle; 2], sections: [&UnlistedSites; 2]) {
        let names = |names: &[String]| -> BTreeSet<String> {
            names
                .iter()
                .map(|name| normalize_rule_pattern(name))
                .collect()
        };
        let [old_allow, new_allow] = policies.map(|policy| names(&policy.domains.allow));
        let [old_deny, new_deny] = policies.map(|policy| names(&policy.domains.deny));
        let [old_parts, new_parts] = sections.map(|section| names(&section.part_hosts));
        let [old_steps, new_steps] = sections.map(|section| names(&section.step_hosts));
        // A host that is denied opens nowhere, and one that is allowed opens everywhere.
        let stays_allowed = |host: &str| covers(&old_allow, host) && covers(&new_allow, host);
        let gains = |host: &str| !covers(&new_deny, host) && !stays_allowed(host);
        let loses = |host: &str| !covers(&old_deny, host) && !covers(&new_allow, host);
        for host in new_steps.difference(&old_steps).filter(|host| gains(host)) {
            self.add(
                ChangeEffect::Loosens,
                format!(
                    "Opens as a step of other sites, such as sign-in, the host {}",
                    quoted(host)
                ),
            );
        }
        for host in new_parts.difference(&old_parts).filter(|host| gains(host)) {
            if !old_steps.contains(host) {
                self.add(
                    ChangeEffect::Loosens,
                    format!("Lets other sites load parts from the host {}", quoted(host)),
                );
            }
        }
        for host in old_steps.difference(&new_steps).filter(|host| loses(host)) {
            let rest = if new_parts.contains(host) {
                ". Other sites can still load parts from it"
            } else {
                ""
            };
            self.add(
                ChangeEffect::Tightens,
                format!(
                    "No longer opens as a step of other sites the host {}{rest}",
                    quoted(host)
                ),
            );
        }
        for host in old_parts.difference(&new_parts).filter(|host| loses(host)) {
            if !new_steps.contains(host) {
                self.add(
                    ChangeEffect::Tightens,
                    format!(
                        "No longer lets other sites load parts from the host {}",
                        quoted(host)
                    ),
                );
            }
        }
    }
}

const fn unlisted(mode: UnlistedSitesMode) -> &'static str {
    match mode {
        UnlistedSitesMode::KnownSites => "neither known nor approved",
        UnlistedSitesMode::ApprovedOnly => "not approved",
    }
}

/// Until when `section` leaves unlisted sites open, for somebody who looks from `from` on.
fn open_until(section: &UnlistedSites, from: u64) -> u64 {
    section.starts_at.unwrap_or(0).max(from)
}

fn start_text(start: u64, from: u64) -> String {
    if start == from {
        "at once".to_owned()
    } else {
        utc_date_text(start)
    }
}

/// `unix_secs` as a date and time in UTC, such as `2026-12-17 18:40 UTC`.
#[must_use]
pub fn utc_date_text(unix_secs: u64) -> String {
    // Counts from 1 March of the year 0, so that a leap day is the last of its year.
    let days = unix_secs / 86_400 + 719_468;
    let (era, day_of_era) = (days / 146_097, days % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let months = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * months + 2) / 5 + 1;
    let (month, next_year) = if months < 10 {
        (months + 3, 0)
    } else {
        (months - 9, 1)
    };
    let year = era * 400 + year_of_era + next_year;
    let (hour, minute) = (unix_secs / 3_600 % 24, unix_secs / 60 % 60);
    format!("{year}-{month:02}-{day:02} {hour:02}:{minute:02} UTC")
}

/// The prompts in the order in which they come, in words.
fn steps_text(section: &Interrupts) -> String {
    let names = section.steps.iter().map(|step| match step {
        InterruptStep::Known(InterruptPrompt::Pause) => "pause".to_owned(),
        InterruptStep::Known(InterruptPrompt::Delay) => "delay".to_owned(),
        InterruptStep::Known(InterruptPrompt::AllyPrompt) => "reach your ally".to_owned(),
        InterruptStep::Known(InterruptPrompt::Block) => "block".to_owned(),
        InterruptStep::Unknown(name) => {
            format!(
                "{}, which this version of Vigil does not know",
                quoted(name)
            )
        }
    });
    Vec::from_iter(names).join(", then ")
}

/// The words of the block page, as the console names them in `web/src/prompt-rules.ts`.
fn words_text(words: Option<&WordsName>) -> String {
    match words {
        None | Some(WordsName::Known(BlockWords::Kind)) => "kind".to_owned(),
        Some(WordsName::Known(BlockWords::Direct)) => "direct".to_owned(),
        Some(WordsName::Unknown(name)) => {
            format!(
                "{}, which this version of Vigil does not know",
                quoted(name)
            )
        }
    }
}

fn quoted(text: &str) -> String {
    format!("\"{}\"", text.trim().escape_debug())
}

fn list(entries: &BTreeSet<String>) -> String {
    Vec::from_iter(entries.iter().map(|entry| quoted(entry))).join(", ")
}

fn trimmed(entries: &[String]) -> BTreeSet<String> {
    entries
        .iter()
        .map(|entry| entry.trim().to_owned())
        .collect()
}

/// Sites without those that another entry covers, because they change nothing.
fn widest(sites: &[String]) -> BTreeSet<String> {
    let sites = lowercase(sites);
    let is_covered = |site: &String| {
        sites
            .iter()
            .any(|other| other != site && is_at_or_below(site, other))
    };
    sites
        .iter()
        .filter(|site| !is_covered(site))
        .cloned()
        .collect()
}

fn lowercase(entries: &[String]) -> BTreeSet<String> {
    let lowercase = |entry: &String| entry.trim().to_ascii_lowercase();
    entries.iter().map(lowercase).collect()
}

/// Apps and `category:<name>` entries, written the way that the evaluator reads them.
fn targets(entries: &[String]) -> BTreeSet<String> {
    let target = |entry: &String| {
        let entry = entry.trim();
        entry.strip_prefix("category:").map_or_else(
            || entry.to_owned(),
            |category| format!("category:{}", category.trim().to_ascii_lowercase()),
        )
    };
    entries.iter().map(target).collect()
}

/// The names of apps, not categories, in the order in which a device looks for them.
fn named_apps(apps: &AppsConfig) -> Vec<String> {
    let limited = apps.limits.iter().flat_map(|limit| &limit.apps);
    let scheduled = apps.schedules.iter().flat_map(|schedule| &schedule.apps);
    limited
        .chain(scheduled)
        .chain(&apps.deny)
        .map(|app| app.trim().to_owned())
        .filter(|app| !app.starts_with("category:"))
        .collect()
}

/// Whether one of `patterns` applies to everything that `site` does.
fn covers(patterns: &BTreeSet<String>, site: &str) -> bool {
    let name = site.strip_prefix("*.").unwrap_or(site);
    let after_dots = name.match_indices('.').map(|(dot, _)| &name[dot + 1..]);
    let mut parents = std::iter::once(name).chain(after_dots);
    patterns.contains(site) || parents.any(|parent| patterns.contains(&format!("*.{parent}")))
}

/// Said of an entry without `*.`, because a person who writes a site there expects `www.` to be meant too.
fn exact_note(site: &str) -> &'static str {
    if site.starts_with("*.") {
        ""
    } else {
        " (only this exact name)"
    }
}

/// The entries of `domains.deny` that leave the names below them open, such as `example.com`, which does not block
/// `www.example.com`. An entry that a pattern in the same policy covers is left out.
#[must_use]
pub fn denied_exact_names(policy: &PolicyBundle) -> Vec<String> {
    let denied = &policy.domains.deny;
    let sites: BTreeSet<String> = denied
        .iter()
        .map(|site| normalize_rule_pattern(site))
        .collect();
    let is_exact = |site: &&String| {
        !site.starts_with("*.")
            && !site.starts_with("www.")
            && !covers(&sites, &format!("*.{site}"))
    };
    sites.iter().filter(is_exact).cloned().collect()
}

/// The words that an ally knows a category by, if Vigil has any.
fn category_choice(category: &str) -> Option<String> {
    let choices = BlockChoices::bundled().map_or_else(|_| Vec::new(), |file| file.choices);
    let choice = choices
        .into_iter()
        .find(|choice| choice.categories.iter().any(|name| name == category));
    choice.map(|choice| choice.name)
}

fn category_name(category: &str, choice: Option<&str>) -> String {
    choice.map_or_else(
        || quoted(category),
        |choice| format!("{} ({choice})", quoted(category)),
    )
}

fn span(secs: u64) -> String {
    let (count, unit) = match secs {
        0 => (0, "second"),
        _ if secs.is_multiple_of(3_600) => (secs / 3_600, "hour"),
        _ if secs.is_multiple_of(60) => (secs / 60, "minute"),
        _ => (secs, "second"),
    };
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {unit}{plural}")
}

fn amount(most: u32) -> String {
    if most == u32::MAX {
        "no limit".to_owned()
    } else {
        most.to_string()
    }
}

fn window_text(days: &[Weekday], start: &str, end: &str) -> String {
    let days: Vec<String> = WEEK
        .iter()
        .filter(|day| days.contains(day))
        .map(|day| format!("{day:?}"))
        .collect();
    let days = if days.is_empty() {
        "no day".to_owned()
    } else {
        days.join(" ")
    };
    if start.trim() == end.trim() {
        format!("{days} all day")
    } else {
        format!("{days} {} to {}", start.escape_debug(), end.escape_debug())
    }
}

fn hours_text(schedules: &[LimitSchedule]) -> String {
    if schedules.is_empty() {
        return "no hours".to_owned();
    }
    let texts: Vec<String> = schedules
        .iter()
        .map(|s| window_text(&s.days, &s.block_start_local, &s.block_end_local))
        .collect();
    texts.join(" and ")
}

fn limit_text(limit: &AppLimit) -> String {
    let mut rules = Vec::new();
    if let Some(minutes) = limit.daily_budget_minutes {
        let websites = if limit.include_websites {
            ", websites included"
        } else {
            ""
        };
        rules.push(format!("{minutes} minutes a day{websites}"));
    }
    if let Some(opens) = limit.max_opens_per_day {
        rules.push(format!("opened {opens} times a day"));
    }
    if let Some(minutes) = limit.cool_down_minutes {
        rules.push(format!("{minutes} minutes of break between uses"));
    }
    if !limit.blocked_schedules.is_empty() {
        rules.push(format!(
            "blocked on {}",
            hours_text(&limit.blocked_schedules)
        ));
    }
    if limit.mode == LimitMode::Soft {
        rules.push("only warns".to_owned());
    }
    rules.join(", ")
}

type Paired<'a, T> = (Vec<(&'a T, &'a T)>, Vec<&'a T>, Vec<&'a T>);

/// Rules to compare with each other, those that are gone and those that are new. Equal rules are left out first, so
/// that an ID used twice cannot hide one.
fn pair_up<'a, T: PartialEq>(
    old: &'a [T],
    new: &'a [T],
    id: impl Fn(&'a T) -> &'a String,
) -> Paired<'a, T> {
    let mut added: Vec<&T> = new.iter().collect();
    let mut changed = Vec::new();
    for rule in old {
        match added.iter().position(|other| *other == rule) {
            Some(position) => {
                added.remove(position);
            }
            None => changed.push(rule),
        }
    }
    let (mut pairs, mut removed) = (Vec::new(), Vec::new());
    for rule in changed {
        match added.iter().position(|other| id(other) == id(rule)) {
            Some(position) => pairs.push((rule, added.remove(position))),
            None => removed.push(rule),
        }
    }
    (pairs, removed, added)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{ProtectionTier, SafeSearchLevel};
    use crate::profiles::{StarterProfileKind, build_starter_policy};

    use ChangeEffect::{Loosens, Tightens, Unclear};

    fn window(days: &[Weekday], start: &str, end: &str) -> LimitSchedule {
        LimitSchedule {
            days: days.to_vec(),
            block_start_local: start.to_owned(),
            block_end_local: end.to_owned(),
        }
    }

    fn policy() -> PolicyBundle {
        let mut policy =
            build_starter_policy(StarterProfileKind::Standard, "pol", "usr", None, 0, 30);
        policy.categories.deny = vec!["adult".to_owned()];
        policy.categories.list_bundle_sha256 = Some("a".repeat(64));
        policy.apps.schedules = vec![AppSchedule {
            id: "night".to_owned(),
            apps: vec!["category:social".to_owned()],
            days: vec![Weekday::Mon],
            block_start_local: "22:00".to_owned(),
            block_end_local: "06:00".to_owned(),
            timezone: "UTC".to_owned(),
        }];
        policy.apps.limits = vec![AppLimit {
            id: "video".to_owned(),
            apps: vec!["category:video".to_owned()],
            daily_budget_minutes: Some(60),
            blocked_schedules: vec![window(&[Weekday::Sun], "10:00", "12:00")],
            max_opens_per_day: None,
            cool_down_minutes: None,
            include_websites: false,
            mode: LimitMode::Strict,
        }];
        policy.local_ai.enabled = true;
        policy
    }

    fn changes(old: &PolicyBundle, new: &PolicyBundle) -> Vec<(ChangeEffect, String)> {
        let changes = policy_changes(old, new).expect("same user");
        changes.into_iter().map(|c| (c.effect, c.text)).collect()
    }

    type Case = (fn(&mut PolicyBundle), ChangeEffect, &'static str);

    /// Each case makes one change to `policy()`. Undoing it has the opposite effect.
    fn check(cases: &[Case]) {
        for (change, effect, text) in cases {
            let (old, mut new) = (policy(), policy());
            change(&mut new);
            let found = changes(&old, &new);
            assert_eq!(found, [(*effect, (*text).to_owned())]);
            let back = changes(&new, &old);
            assert_eq!(back.len(), 1, "{text}: {back:?}");
            assert_eq!(back[0].0, effect.opposite(), "{text}: {back:?}");
        }
    }

    #[test]
    fn exact_names_are_those_that_leave_the_names_below_them_open() {
        let mut policy = policy();
        policy.domains.deny = [
            "Bad.example.",
            "*.whole.example",
            "whole.example",
            "www.one.example",
        ]
        .map(str::to_owned)
        .to_vec();
        assert_eq!(denied_exact_names(&policy), ["bad.example"]);
    }

    #[test]
    fn what_differs_in_every_policy_is_no_change() {
        let mut new = policy();
        new.policy_id = "pol_2".to_owned();
        new.policy_version = 9;
        new.issued_at = 5;
        new.not_before = 5;
        new.expires_at = 500;
        new.domains.deny.extend(new.domains.deny.clone());
        assert_eq!(changes(&policy(), &new), []);
    }

    #[test]
    fn policies_of_two_users_are_not_compared() {
        let mut new = policy();
        new.user_id = "usr_other".to_owned();
        assert_eq!(policy_changes(&policy(), &new), Err(OtherUser));
    }

    #[test]
    fn each_reporting_and_bypass_setting_has_an_effect() {
        check(&[
            (
                |p| p.schema_version = 2,
                Unclear,
                "Uses another version of the policy format",
            ),
            (
                |p| p.device_id = Some("dev_1".to_owned()),
                Unclear,
                "Is for \"dev_1\" instead of all devices",
            ),
            (
                |p| p.enforcement.min_protection_tier = ProtectionTier::Tier1Standard,
                Loosens,
                "Protection expected from the device: 1, was 2",
            ),
            (
                |p| p.enforcement.heartbeat_interval_sec = 90,
                Tightens,
                "Time between two reports of the device: 90 seconds, was 15 minutes",
            ),
            (
                |p| p.enforcement.heartbeat_grace_sec = 3_600 * 24,
                Loosens,
                "Silence before an alert: 24 hours, was 4 hours",
            ),
            (
                |p| p.enforcement.fail_closed_on_clock_tamper = false,
                Loosens,
                "While the clock looks tampered with, ignoring exceptions and applying every app rule: off, was on",
            ),
            (
                |p| p.enforcement.block_quic_for_monitored = false,
                Loosens,
                "Blocking QUIC, which hides the site that a browser opens: off, was on",
            ),
            (
                |p| p.enforcement.strip_ech_records = false,
                Loosens,
                "Turning off encrypted site names (ECH): off, was on",
            ),
            (
                |p| p.anti_bypass.block_third_party_dns = false,
                Loosens,
                "Blocking other DNS servers: off, was on",
            ),
            (
                |p| p.anti_bypass.block_doh_endpoints = false,
                Loosens,
                "Blocking encrypted DNS services: off, was on",
            ),
            (
                |p| p.anti_bypass.block_icloud_private_relay = false,
                Loosens,
                "Blocking iCloud Private Relay: off, was on",
            ),
            (
                |p| p.anti_bypass.block_unauthorized_vpn = false,
                Loosens,
                "Blocking VPNs that are not allowed by name: off, was on",
            ),
            (
                |p| p.anti_bypass.allowed_vpn_endpoints = vec!["vpn.example:1".to_owned()],
                Loosens,
                "Allows the VPN \"vpn.example:1\"",
            ),
        ]);
    }

    #[test]
    fn each_content_setting_has_an_effect() {
        check(&[
            (
                |p| p.safesearch.google = SafeSearchLevel::Off,
                Loosens,
                "SafeSearch on Google: off, was strict",
            ),
            (
                |p| p.safesearch.youtube = SafeSearchLevel::Strict,
                Tightens,
                "Restricted mode on YouTube: strict, was moderate",
            ),
            (
                |p| p.safesearch.bing = SafeSearchLevel::Moderate,
                Unclear,
                "SafeSearch on Bing: moderate, was strict",
            ),
            (
                |p| p.safesearch.duckduckgo = SafeSearchLevel::Off,
                Loosens,
                "SafeSearch on DuckDuckGo: off, was strict",
            ),
            (
                |p| p.safesearch.block_image_search = true,
                Tightens,
                "Blocking image search: on, was off",
            ),
            (
                |p| p.safesearch.block_video_search = true,
                Tightens,
                "Blocking video search: on, was off",
            ),
            (
                |p| p.categories.deny.push("gambling".to_owned()),
                Tightens,
                "Blocks the category \"gambling\" (Gambling and sports betting), if the category list has sites for it",
            ),
            (
                |p| p.categories.deny.clear(),
                Loosens,
                "No longer blocks the category \"adult\" (Adult content)",
            ),
            (
                |p| p.categories.list_bundle_sha256 = None,
                Loosens,
                "Names no category list anymore, so nothing blocks the denied categories",
            ),
            (
                |p| p.categories.list_bundle_sha256 = Some("b".repeat(64)),
                Unclear,
                "Uses another category list. The sites on the two lists were not compared",
            ),
            (
                |p| p.domains.deny.push("Bad.example.".to_owned()),
                Tightens,
                "Blocks the site \"bad.example\" (only this exact name)",
            ),
            (
                |p| p.domains.allow.push("ok.example".to_owned()),
                Loosens,
                "Allows, whatever its category, the site \"ok.example\" (only this exact name)",
            ),
            (
                |p| p.keywords.url_path_deny.push("/x".to_owned()),
                Tightens,
                "In browsers on Linux with Vigil's extension connected, blocks pages with this in the address after the \
                 site name: \"/x\"",
            ),
            (
                |p| p.keywords.search_query_deny_lists.clear(),
                Loosens,
                "No longer blocks, unless the browser's own settings do, searches for the terms in \
                 \"cc0-explicit-terms-v1\"",
            ),
            (
                |p| {
                    p.keywords
                        .search_query_deny_lists
                        .push("cc0-gambling-terms-v1".to_owned());
                },
                Tightens,
                "In browsers on Linux with Vigil's extension connected, blocks searches for the terms in \
                 \"cc0-gambling-terms-v1\"",
            ),
        ]);
    }

    #[test]
    fn each_app_rule_has_an_effect() {
        check(&[
            (
                |p| p.apps.schedules.clear(),
                Loosens,
                "Removes the curfew \"night\" for \"category:social\": Mon 22:00 to 06:00",
            ),
            (
                |p| p.apps.schedules[0].apps.push("category:Games".to_owned()),
                Tightens,
                "The curfew \"night\" now covers \"category:games\"",
            ),
            (
                |p| p.apps.schedules[0].block_end_local = "05:00".to_owned(),
                Loosens,
                "The curfew \"night\" has fewer hours: Mon 22:00 to 05:00, was Mon 22:00 to 06:00",
            ),
            (
                |p| p.apps.schedules[0].timezone = "Europe/Oslo".to_owned(),
                Unclear,
                "The curfew \"night\" names the time zone \"Europe/Oslo\", was \"UTC\"",
            ),
            (
                |p| p.apps.limits.clear(),
                Loosens,
                "Removes the limit \"video\" for \"category:video\": 60 minutes a day, blocked on Sun 10:00 to 12:00",
            ),
            (
                |p| p.apps.limits[0].daily_budget_minutes = Some(90),
                Loosens,
                "The limit \"video\", minutes a day: 90, was 60",
            ),
            (
                |p| p.apps.limits[0].daily_budget_minutes = None,
                Loosens,
                "The limit \"video\", minutes a day: no limit, was 60",
            ),
            (
                |p| p.apps.limits[0].max_opens_per_day = Some(5),
                Tightens,
                "The limit \"video\", times a day that it can be opened: 5, was no limit",
            ),
            (
                |p| p.apps.limits[0].cool_down_minutes = Some(5),
                Tightens,
                "The limit \"video\", minutes of break between uses: 5, was 0",
            ),
            (
                |p| p.apps.limits[0].blocked_schedules.clear(),
                Loosens,
                "The limit \"video\" has fewer hours: no hours, was Sun 10:00 to 12:00",
            ),
            (
                |p| p.apps.limits[0].include_websites = true,
                Tightens,
                "The limit \"video\", counting time on websites: on, was off",
            ),
            (
                |p| p.apps.limits[0].mode = LimitMode::Soft,
                Loosens,
                "The limit \"video\", blocking when it is reached, not only warning: off, was on",
            ),
        ]);
    }

    #[test]
    fn each_content_analysis_setting_has_an_effect() {
        check(&[
            (
                |p| p.local_ai.enabled = false,
                Loosens,
                "Content analysis on the device: off, was on",
            ),
            (
                |p| p.local_ai.mode = "other".to_owned(),
                Unclear,
                "Content analysis reports in the mode \"other\", was \"metadata_only\"",
            ),
            (
                |p| p.local_ai.confidence_threshold = 0.95,
                Loosens,
                "Certainty that content analysis needs before it reports: 0.95, was 0.88",
            ),
            (
                |p| p.local_ai.consecutive_frames = 1,
                Tightens,
                "Samples in a row that content analysis needs before it reports: 1, was 2",
            ),
            (
                |p| p.local_ai.sample_interval_ms = 9_000,
                Loosens,
                "Milliseconds between two samples of content analysis: 9000, was 5000",
            ),
            (
                |p| p.local_ai.monitored_app_categories.truncate(1),
                Loosens,
                "Content analysis no longer covers the app category \"social\"",
            ),
            (
                |p| p.local_ai.extra_excluded_apps = vec!["org.x".to_owned()],
                Loosens,
                "Content analysis leaves out the app (or, with a dot at the end, every app that starts with) \"org.x\"",
            ),
            (
                |p| p.local_ai.excluded_sites = vec!["example.com".to_owned()],
                Loosens,
                "Content analysis never looks at the site, with every name below it, \"example.com\"",
            ),
        ]);
    }

    #[test]
    fn a_site_that_is_looked_at_again_is_named_and_one_that_stays_covered_is_not() {
        let with = |sites: &[&str]| {
            let mut policy = policy();
            policy.local_ai.excluded_sites = sites.iter().map(|&site| site.to_owned()).collect();
            policy
        };
        let again = "Content analysis may look again, unless Vigil always leaves it out, at the site \"example.com\"";
        assert_eq!(
            changes(&with(&["example.com"]), &with(&[])),
            [(Tightens, again.to_owned())]
        );
        let narrower =
            "Content analysis never looks at the site, with every name below it, \"a.example.com\"";
        assert_eq!(
            changes(&with(&["example.com"]), &with(&["a.example.com"])),
            [(Loosens, narrower.to_owned()), (Tightens, again.to_owned())]
        );
        let off = |sites: &[&str]| {
            let mut policy = with(sites);
            policy.local_ai.enabled = false;
            policy
        };
        let site =
            "Content analysis never looks at the site, with every name below it, \"example.com\"";
        assert_eq!(
            changes(&off(&[]), &off(&["example.com"])),
            [(Loosens, site.to_owned())]
        );
        for same in [&["example.com", "a.example.com"][..], &["example.com"]] {
            assert_eq!(changes(&with(&["example.com"]), &with(same)), []);
        }
    }

    #[test]
    fn each_setting_of_the_prompts_has_an_effect_and_none_means_the_defaults() {
        fn section(policy: &mut PolicyBundle) -> &mut Interrupts {
            policy.interrupts.get_or_insert_default()
        }
        check(&[
            (
                |p| section(p).steps.truncate(1),
                Loosens,
                "Makes the prompts on a blocked page (only the browser extension follows them, for searches on the \
                 explicit, gambling and alcohol lists, and for pages that label themselves as adult where the rules say so) gentler: pause, was pause, then delay, then reach your ally, then block",
            ),
            (
                |p| {
                    section(p).steps.remove(0);
                },
                Tightens,
                "Makes the prompts on a blocked page (only the browser extension follows them, for searches on the \
                 explicit, gambling and alcohol lists, and for pages that label themselves as adult where the rules say so) firmer: delay, then reach your ally, then block, was pause, then delay, \
                 then reach your ally, then block",
            ),
            (
                |p| section(p).window_minutes = 5,
                Loosens,
                "Quiet time before the first prompt comes again, of the prompts on a blocked page (only the \
                 browser extension follows them, for searches on the explicit, gambling and alcohol lists, and for pages that label themselves as adult where the rules say so): 5 minutes, was 30 minutes",
            ),
            (
                |p| section(p).delay_seconds = 90,
                Tightens,
                "Wait at a delay, of the prompts on a blocked page (only the browser extension follows \
                 them, for searches on the explicit, gambling and alcohol lists, and for pages that label themselves as adult where the rules say so): 90 seconds, was 1 minute",
            ),
        ]);
        let mut same = policy();
        section(&mut same);
        assert_eq!(changes(&policy(), &same), []);
        // The last prompt stays, so naming it again changes nothing.
        let with = |steps: &[&str]| {
            let mut policy = policy();
            section(&mut policy).steps = steps.iter().map(|&name| name.to_owned().into()).collect();
            policy
        };
        assert_eq!(changes(&with(&["pause"]), &with(&["pause", "pause"])), []);
        let mixed = changes(&with(&["delay"]), &with(&["pause", "block"]));
        assert_eq!(mixed.len(), 1);
        assert_eq!(mixed[0].0, Loosens);
        assert!(
            mixed[0]
                .1
                .contains("gentler at some times and firmer at others"),
            "{mixed:?}"
        );
    }

    #[test]
    fn direct_words_and_prompts_for_adult_pages_are_firmer_and_unset_means_kind_and_no() {
        fn section(policy: &mut PolicyBundle) -> &mut Interrupts {
            policy.interrupts.get_or_insert_default()
        }
        check(&[
            (
                |p| section(p).words = Some(WordsName::Known(BlockWords::Direct)),
                Tightens,
                "Words of the prompts on a blocked page (only the browser extension follows them, for searches on the \
                 explicit, gambling and alcohol lists, and for pages that label themselves as adult where the rules say \
                 so): direct, was kind",
            ),
            (
                |p| section(p).adult_pages = Some(true),
                Tightens,
                "Pages that label themselves as adult count towards firmer prompts and offer to ask the ally to get in \
                 touch, of the prompts on a blocked page (only the browser extension follows them, for searches on the \
                 explicit, gambling and alcohol lists, and for pages that label themselves as adult where the rules say \
                 so): on, was off",
            ),
        ]);
        let with = |words: Option<&str>, adult_pages| {
            let mut policy = policy();
            let section = section(&mut policy);
            section.words = words.map(|name| name.to_owned().into());
            section.adult_pages = adult_pages;
            policy
        };
        // Saying the default changes nothing.
        assert_eq!(changes(&policy(), &with(Some("kind"), Some(false))), []);
        assert_eq!(changes(&with(None, None), &with(Some("kind"), None)), []);
        // How kind words from a later version are, nobody can tell here.
        let found = changes(&with(Some("kind"), None), &with(Some("gentle"), None));
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].0, Unclear);
        assert!(
            found[0]
                .1
                .contains(r#""gentle", which this version of Vigil does not know, was kind"#),
            "{found:?}"
        );
        assert_eq!(
            changes(&with(Some("gentle"), None), &with(Some("gentle"), None)),
            []
        );
    }

    #[test]
    fn a_longer_wait_before_leaving_alone_tightens_and_none_means_14_days() {
        check(&[(
            |p| p.exit_wait_days = Some(30),
            Tightens,
            "Wait before the person can leave Vigil alone (nobody can yet, so this has no effect so far): 30 days, \
             was 14 days",
        )]);
        let with = |days| {
            let mut policy = policy();
            policy.exit_wait_days = days;
            policy
        };
        assert_eq!(changes(&with(Some(30)), &with(Some(20)))[0].0, Loosens);
        assert_eq!(changes(&with(Some(30)), &with(Some(90)))[0].0, Tightens);
        // A device counts these the same.
        for (one, other) in [
            (None, Some(14)),
            (Some(0), Some(13)),
            (Some(365), Some(366)),
        ] {
            assert_eq!(changes(&with(one), &with(other)), []);
        }
    }

    #[test]
    fn disabling_solo_exit_tightens_and_allowing_without_server_loosens() {
        check(&[
            (
                |p| p.solo_exit_enabled = Some(false),
                Tightens,
                "Leaving Vigil alone (nobody can yet, so this has no effect so far): off (two-key release only), was \
                 on (14 days)",
            ),
            (
                |p| p.solo_exit_without_server = Some(true),
                Loosens,
                "Leaving Vigil alone without the server after 30 days offline (nobody can yet, so this has no effect \
                 so far): allowed, was off",
            ),
        ]);
        let mut disabled = policy();
        disabled.solo_exit_enabled = Some(false);
        let mut enabled = policy();
        enabled.exit_wait_days = Some(60);
        let found = changes(&disabled, &enabled);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, Loosens);
        assert!(found[0].1.contains("on (60 days), was off"));

        // Explicit defaults compare equal to omitted fields.
        let mut explicit = policy();
        explicit.solo_exit_enabled = Some(true);
        explicit.solo_exit_without_server = Some(false);
        assert_eq!(changes(&policy(), &explicit), []);

        // Changing exit_wait_days while solo exit stays disabled changes nothing in effect.
        let mut disabled_longer = disabled.clone();
        disabled_longer.exit_wait_days = Some(90);
        assert_eq!(changes(&disabled, &disabled_longer), []);
    }

    #[test]
    fn nobody_is_told_that_a_prompt_from_a_later_version_is_firm() {
        let with = |name: &str| {
            let mut policy = policy();
            policy.interrupts.get_or_insert_default().steps[3] = name.to_owned().into();
            policy
        };
        let found = changes(&with("block"), &with("bre\nathe"));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, Unclear);
        let name = r#"then "bre\nathe", which this version of Vigil does not know, was pause"#;
        assert!(found[0].1.contains(name), "{found:?}");
        assert_eq!(changes(&with("breathe"), &with("breathe")), []);
    }

    #[test]
    fn a_threshold_that_is_no_number_is_unclear() {
        let mut new = policy();
        new.local_ai.confidence_threshold = f64::NAN;
        assert_eq!(changes(&policy(), &new)[0].0, Unclear);
    }

    #[test]
    fn a_category_without_a_list_is_not_called_blocked() {
        let mut old = policy();
        old.categories.list_bundle_sha256 = None;
        let mut new = old.clone();
        new.categories.deny.push("other".to_owned());
        let text =
            "Denies the category \"other\", but names no category list, so nothing blocks it";
        assert_eq!(changes(&old, &new), [(Unclear, text.to_owned())]);
    }

    #[test]
    fn hours_are_compared_as_the_device_applies_them() {
        let mut new = policy();
        let split = vec![
            window(&[Weekday::Sun], "11:00", "12:00"),
            window(&[Weekday::Sun], "10:00", "11:00"),
        ];
        new.apps.limits[0].blocked_schedules = split;
        assert_eq!(changes(&policy(), &new), []);

        new = policy();
        new.apps.limits[0].blocked_schedules[0].block_start_local = "10:0x".to_owned();
        assert_eq!(changes(&policy(), &new)[0].0, Loosens);

        new = policy();
        new.apps.schedules[0].days = vec![Weekday::Tue];
        let found = changes(&policy(), &new);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, Loosens);
        assert!(found[0].1.contains("leaves out some hours and adds others"));
    }

    #[test]
    fn a_site_that_a_pattern_or_a_deny_covers_already_is_no_change() {
        let sites = |allow: &[&str], deny: &[&str]| {
            let owned = |sites: &[&str]| sites.iter().map(|&site| site.to_owned()).collect();
            let mut policy = policy();
            policy.domains.allow = owned(allow);
            policy.domains.deny = owned(deny);
            policy
        };
        let (site, all) = (&["a.example"][..], &["*.a.example"][..]);
        let widened = "Allows, whatever its category, the site \"*.a.example\"";
        let found = changes(&sites(site, &[]), &sites(all, &[]));
        assert_eq!(found, [(Loosens, widened.to_owned())]);
        let found = changes(&sites(&[], site), &sites(&[], all));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, Tightens);
        let found = changes(&sites(&[], all), &sites(&[], site));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, Loosens);
        assert_eq!(changes(&sites(&[], all), &sites(site, all)), []);
        assert_eq!(changes(&sites(site, all), &sites(&[], all)), []);
        // Without the deny, the allow has an effect.
        assert_eq!(changes(&sites(&[], all), &sites(site, &[])).len(), 2);
    }

    #[test]
    fn a_vpn_that_is_still_open_is_not_called_blocked() {
        let mut old = policy();
        old.anti_bypass.allowed_vpn_endpoints = vec!["192.0.2.1:51820".to_owned()];
        let mut new = policy();
        new.anti_bypass.allowed_vpn_endpoints = vec!["192.0.2.1".to_owned()];
        let found = changes(&old, &new);
        assert_eq!(
            found,
            [(Loosens, "Allows the VPN \"192.0.2.1\"".to_owned())]
        );

        new = policy();
        new.anti_bypass.block_unauthorized_vpn = false;
        let effects: Vec<ChangeEffect> = changes(&old, &new).iter().map(|c| c.0).collect();
        assert_eq!(effects, [Loosens, Unclear]);
    }

    #[test]
    fn a_name_that_can_take_an_app_out_of_another_rule_is_unclear() {
        let unclear = |old: &PolicyBundle, new: &PolicyBundle| {
            let mut found = changes(old, new);
            found.retain(|(effect, _)| *effect == Unclear);
            found.into_iter().map(|(_, text)| text).collect::<Vec<_>>()
        };
        let mut old = policy();
        old.apps.deny = vec!["steam".to_owned()];
        let mut new = old.clone();
        new.apps.limits[0].apps.push("Steam".to_owned());
        let found = unclear(&old, &new);
        assert_eq!(found.len(), 1);
        assert!(found[0].starts_with("Devices call an app \"Steam\" instead of \"steam\""));

        old = policy();
        old.apps.deny = vec!["Steam".to_owned(), "steam".to_owned()];
        new = policy();
        new.apps.deny = vec!["steam".to_owned(), "Steam".to_owned()];
        assert_eq!(unclear(&old, &new).len(), 1, "only the order differs");

        new = policy();
        new.apps.deny = vec!["python3".to_owned()];
        assert!(unclear(&policy(), &new)[0].starts_with("Names the app \"python3\""));
        old = policy();
        old.apps = AppsConfig::default();
        new = old.clone();
        new.apps.deny = vec!["python3".to_owned()];
        assert_eq!(
            changes(&old, &new),
            [(Tightens, "Denies the app \"python3\"".to_owned())]
        );
    }

    #[test]
    fn closing_denied_apps_has_an_effect_and_names_them() {
        let mut old = policy();
        old.apps.deny = vec!["steam".to_owned(), " supertux".to_owned()];
        let mut new = old.clone();
        new.apps.close_denied = true;
        let ending = "denied apps on computers (only the Linux client does that), also those that run already. \
                      Denied there: \"steam\", \"supertux\"";
        assert_eq!(
            changes(&old, &new),
            [(Tightens, format!("Closes {ending}"))]
        );
        assert_eq!(
            changes(&new, &old),
            [(Loosens, format!("No longer closes {ending}"))]
        );
        assert_eq!(changes(&new, &new), []);
    }

    #[test]
    fn a_rule_that_does_nothing_is_not_called_a_block() {
        let effects = |change: fn(&mut PolicyBundle)| {
            let mut new = policy();
            change(&mut new);
            let found = changes(&policy(), &new);
            found
                .into_iter()
                .map(|(effect, _)| effect)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            effects(|p| p.categories.deny.push("gamblng".to_owned())),
            [Unclear]
        );
        let unknown_list = |p: &mut PolicyBundle| {
            p.keywords
                .search_query_deny_lists
                .push("nothing".to_owned());
        };
        assert_eq!(effects(unknown_list), [Unclear]);
        assert_eq!(
            effects(|p| p.keywords.url_path_deny.push(" ".to_owned())),
            []
        );
        let add_curfew = |p: &mut PolicyBundle, change: fn(&mut AppSchedule)| {
            let mut curfew = p.apps.schedules[0].clone();
            curfew.id = "second".to_owned();
            change(&mut curfew);
            p.apps.schedules.push(curfew);
        };
        let mut new = policy();
        add_curfew(&mut new, |_| {});
        assert_eq!(changes(&policy(), &new)[0].0, Tightens);
        for change in [
            (|c| c.block_start_local = "9pm".to_owned()) as fn(&mut AppSchedule),
            |c| c.days.clear(),
            |c| c.apps.clear(),
            |c| c.apps = vec!["category:socail".to_owned()],
        ] {
            new = policy();
            add_curfew(&mut new, change);
            let found = changes(&policy(), &new);
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].0, Unclear, "{found:?}");
        }
    }

    #[test]
    fn settings_that_this_version_does_not_know_are_named() {
        let mut written = serde_json::to_value(policy()).expect("json");
        // Left out of a policy that is written now, and known all the same.
        written["safesearch"]["block_image_search"] = false.into();
        assert_eq!(unknown_settings(&written, &policy()), [""; 0]);
        written["domains"]["denny"] = serde_json::json!(["a.example"]);
        written["apps"]["limits"][0]["max_minutes"] = 5.into();
        written["later"] = serde_json::json!({ "on": true });
        written["later_off"] = serde_json::json!({ "on": false });
        let found = unknown_settings(&written, &policy());
        assert_eq!(found, ["apps.limits.max_minutes", "domains.denny", "later"]);
    }

    #[test]
    fn a_rule_with_the_id_of_another_is_not_hidden() {
        let mut old = policy();
        let mut second = old.apps.schedules[0].clone();
        second.apps = vec!["org.game".to_owned()];
        old.apps.schedules.push(second);
        let found = changes(&old, &policy());
        assert_eq!(found.len(), 1);
        assert!(found[0].1.starts_with("Removes the curfew"), "{found:?}");
    }

    #[test]
    fn loosening_comes_first_and_names_are_escaped() {
        let mut new = policy();
        new.domains.deny.push("a.example".to_owned());
        new.domains.allow.push("x\u{1b}[2J".to_owned());
        new.device_id = Some("dev_1".to_owned());
        let found = changes(&policy(), &new);
        let effects: Vec<ChangeEffect> = found.iter().map(|(effect, _)| *effect).collect();
        assert_eq!(effects, [Loosens, Unclear, Tightens]);
        assert!(found[0].1.contains("\\u{1b}"), "{found:?}");
    }

    fn listed_policy() -> PolicyBundle {
        let mut policy = policy();
        policy.not_before = 1_797_532_800;
        policy.unlisted_sites = Some(UnlistedSites {
            mode: UnlistedSitesMode::KnownSites,
            list_sha256: "a".repeat(64),
            starts_at: None,
            part_hosts: vec!["img.shop.example".to_owned()],
            step_hosts: vec!["login.example".to_owned()],
        });
        policy
    }

    fn section(policy: &mut PolicyBundle) -> &mut UnlistedSites {
        policy.unlisted_sites.as_mut().expect("section")
    }

    #[test]
    fn each_setting_for_unlisted_sites_has_an_effect() {
        let cases: [Case; 9] = [
            (
                |p| p.unlisted_sites = None,
                Loosens,
                "No longer blocks sites that are neither known nor approved",
            ),
            (
                |p| section(p).mode = UnlistedSitesMode::ApprovedOnly,
                Tightens,
                "Blocks every site that is: not approved, was neither known nor approved",
            ),
            (
                |p| section(p).list_sha256 = "b".repeat(64),
                Unclear,
                "Uses another list of known sites and helper hosts. The entries of the two lists were not compared",
            ),
            (
                |p| section(p).starts_at = Some(p.not_before + 7 * 86_400),
                Loosens,
                "Start of blocking sites that are not listed: 2026-12-24 18:40 UTC, was at once",
            ),
            (
                |p| section(p).part_hosts.push("cdn.example".to_owned()),
                Loosens,
                "Lets other sites load parts from the host \"cdn.example\"",
            ),
            (
                |p| section(p).step_hosts.push("pay.example".to_owned()),
                Loosens,
                "Opens as a step of other sites, such as sign-in, the host \"pay.example\"",
            ),
            (
                |p| section(p).part_hosts.clear(),
                Tightens,
                "No longer lets other sites load parts from the host \"img.shop.example\"",
            ),
            (
                |p| section(p).step_hosts.clear(),
                Tightens,
                "No longer opens as a step of other sites the host \"login.example\"",
            ),
            (
                |p| {
                    let host = section(p).step_hosts.remove(0);
                    section(p).part_hosts.push(host);
                },
                Tightens,
                "No longer opens as a step of other sites the host \"login.example\". Other sites can still load \
                 parts from it",
            ),
        ];
        for (change, effect, text) in cases {
            let (old, mut new) = (listed_policy(), listed_policy());
            change(&mut new);
            assert_eq!(changes(&old, &new), [(effect, text.to_owned())]);
            let back = changes(&new, &old);
            assert_eq!(back.len(), 1, "{text}: {back:?}");
            assert_eq!(back[0].0, effect.opposite(), "{text}: {back:?}");
        }
    }

    fn hiding_policy(list: Option<&str>) -> PolicyBundle {
        let mut policy = policy();
        policy.safesearch.hide_unknown_site_images = true;
        policy.safesearch.known_sites_sha256 = list.map(|digit| digit.repeat(64));
        policy
    }

    #[test]
    fn hiding_pictures_has_an_effect_and_so_does_its_list() {
        let cases = [
            (
                policy(),
                hiding_policy(Some("a")),
                Tightens,
                "Hides pictures on every site that is neither known nor approved",
            ),
            (
                policy(),
                hiding_policy(None),
                Tightens,
                "Hides pictures on every site that is not approved, because the rules name no list of known sites",
            ),
            (
                hiding_policy(None),
                hiding_policy(Some("a")),
                Loosens,
                "Names a list of known sites, so pictures are no longer hidden on the sites on it",
            ),
            (
                hiding_policy(Some("a")),
                hiding_policy(Some("b")),
                Unclear,
                "Uses another list of known sites for hiding pictures. The entries of the two lists were not compared",
            ),
        ];
        for (old, new, effect, text) in cases {
            assert_eq!(changes(&old, &new), [(effect, text.to_owned())]);
            let back = changes(&new, &old);
            assert_eq!(back.len(), 1, "{text}: {back:?}");
            assert_eq!(back[0].0, effect.opposite(), "{text}: {back:?}");
        }
        // With `unlisted_sites`, its list is the one that counts, and a change of it is named once.
        let mut old = listed_policy();
        old.safesearch.hide_unknown_site_images = true;
        let mut new = old.clone();
        section(&mut new).list_sha256 = "b".repeat(64);
        assert_eq!(changes(&old, &new).len(), 1);
        new.unlisted_sites = None;
        new.safesearch.known_sites_sha256 = Some("a".repeat(64));
        let found = changes(&old, &new);
        assert_eq!(found.len(), 1);
        assert!(
            found[0].1.starts_with("No longer blocks sites"),
            "{found:?}"
        );
    }

    #[test]
    fn a_start_counts_from_when_the_new_policy_begins() {
        let begins = listed_policy().not_before;
        let compare = |old_start: Option<u64>, new_start: Option<u64>| {
            let (mut old, mut new) = (listed_policy(), listed_policy());
            old.not_before = begins - 100;
            section(&mut old).starts_at = old_start;
            section(&mut new).starts_at = new_start;
            let found = changes(&old, &new);
            found
                .into_iter()
                .map(|(effect, _)| effect)
                .collect::<Vec<_>>()
        };
        assert_eq!(compare(Some(begins + 50), Some(begins + 50)), []);
        assert_eq!(compare(Some(begins + 50), Some(begins + 90)), [Loosens]);
        assert_eq!(compare(Some(begins + 50), None), [Tightens]);
        assert_eq!(compare(None, Some(begins + 1)), [Loosens]);
        // Both block by the time that the new one begins.
        assert_eq!(compare(Some(begins - 50), None), []);
        assert_eq!(compare(None, Some(begins)), []);
        // A second learning week.
        assert_eq!(compare(Some(begins - 50), Some(begins + 90)), [Loosens]);
    }

    #[test]
    fn turning_it_on_says_when_blocking_starts() {
        let mut old = listed_policy();
        old.unlisted_sites = None;
        let mut new = listed_policy();
        let text = "Blocks every site that is neither known nor approved. Starts: at once";
        assert_eq!(changes(&old, &new), [(Tightens, text.to_owned())]);
        section(&mut new).mode = UnlistedSitesMode::ApprovedOnly;
        section(&mut new).starts_at = Some(1_798_761_540);
        let text = "Blocks every site that is not approved. Starts: 2026-12-31 23:59 UTC";
        assert_eq!(changes(&old, &new), [(Tightens, text.to_owned())]);
    }

    #[test]
    fn a_helper_host_that_is_denied_or_allowed_anyway_is_no_change() {
        let compare = |allow: [&[&str]; 2], deny: &[&str], parts: [&[&str]; 2]| {
            let owned = |names: &[&str]| names.iter().map(|&name| name.to_owned()).collect();
            let [old, new] = [0, 1].map(|which| {
                let mut policy = listed_policy();
                policy.domains.allow = owned(allow[which]);
                policy.domains.deny = owned(deny);
                section(&mut policy).part_hosts = owned(parts[which]);
                policy
            });
            changes(&old, &new)
        };
        let (none, host, all) = (&[][..], &["a.example"][..], &["*.a.example"][..]);
        assert_eq!(compare([none, none], all, [none, host]), []);
        assert_eq!(compare([none, none], all, [host, none]), []);
        assert_eq!(compare([all, all], none, [none, host]), []);
        assert_eq!(compare([all, all], none, [host, none]), []);
        // It opens as a page now, so nothing about it is stricter.
        let opened = compare([none, host], none, [host, none]);
        assert_eq!(opened.len(), 1, "{opened:?}");
        assert_eq!(opened[0].0, Loosens);
        // It opened as a page and is only a helper now. Both are said.
        let closed = compare([host, none], none, [none, host]);
        let effects: Vec<ChangeEffect> = closed.iter().map(|(effect, _)| *effect).collect();
        assert_eq!(effects, [Loosens, Tightens]);
    }

    #[test]
    fn dates_are_right_around_leap_days_and_years() {
        for (secs, text) in [
            (0, "1970-01-01 00:00 UTC"),
            (951_782_400, "2000-02-29 00:00 UTC"),
            (951_868_800, "2000-03-01 00:00 UTC"),
            (1_797_532_800, "2026-12-17 18:40 UTC"),
            (1_798_761_600, "2027-01-01 00:00 UTC"),
            (4_107_542_400, "2100-03-01 00:00 UTC"),
        ] {
            assert_eq!(utc_date_text(secs), text);
        }
        let _ = utc_date_text(u64::MAX);
    }
}
