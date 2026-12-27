//! The section of a policy that blocks every site that is neither known nor approved: its fields, their bounds, and
//! what it decides.
//!
//! Only the Linux daemon enforces it, and the browser extension for pages. A policy that has it is signed under
//! [`POLICY_V2_DOMAIN_PREFIX`](crate::POLICY_V2_DOMAIN_PREFIX), which a client from before the section refuses, so
//! that none can apply the policy and leave the section out.

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize};

use crate::blocklist::Blocklist;
use crate::clock::ClockHealth;
use crate::content::is_host_name;
use crate::policy::{Decision, DecisionReason, PolicyBundle};
use crate::site_request::exact_site;
use crate::starter_sites::is_starter_site;

/// Longest time from the `not_before` of a policy to the start of blocking (14 days).
pub const MAX_LEARNING_SECS: u64 = 14 * 86_400;

/// Most hosts in `part_hosts`, and in `step_hosts`.
pub const MAX_HELPER_HOSTS: usize = 500;

/// Largest signed payload of a policy with the section. The Linux daemon hands the browser extension no policy above
/// 500,000 bytes.
pub const MAX_UNLISTED_SITES_POLICY_BYTES: usize = 400_000;

/// Which sites open without a rule of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnlistedSitesMode {
    /// The sites on the list of known sites, and those in `domains.allow`.
    KnownSites,
    /// Only those in `domains.allow`.
    ApprovedOnly,
}

/// Category in the list of known sites: an ordinary site.
pub const CATEGORY_KNOWN_SITE: &str = "known-site";

/// Category in the list of known sites: a host that only delivers pictures, scripts and the like.
pub const CATEGORY_PAGE_PART: &str = "page-part";

/// Category in the list of known sites: a host for sign-in or payment, which opens as a step of another site.
pub const CATEGORY_PAGE_STEP: &str = "page-step";

/// Category in the list of known sites: what updates and common apps connect to, which is not a site to open.
pub const CATEGORY_SYSTEM: &str = "system";

/// The categories of hosts that open in both modes, and that nobody should open as a page.
const HELPER_CATEGORIES: [&str; 3] = [CATEGORY_PAGE_PART, CATEGORY_PAGE_STEP, CATEGORY_SYSTEM];

/// What a browser may do with a host under a policy with [`UnlistedSites`], if it is the address of a page of its own.
/// What a page loads is up to the DNS filter.
///
/// The daemon sends this to the browser extension, by the names in `snake_case`. The extension blocks what it does not
/// know, so a new variant is safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PageHost {
    /// It opens.
    Site,
    /// It opens only as a step of a site that is open, such as sign-in.
    Step,
    /// It delivers parts of other pages or serves programs, and never opens as a page.
    Part,
    /// A rule for its name or a denied category blocks it.
    Denied,
    /// Nobody listed or approved it.
    NotListed,
    /// It is blocked because a list that the policy names cannot be used.
    ListMissing,
}

/// What happens to a site that no other rule decides. Without this section it is allowed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlistedSites {
    /// Which sites open.
    pub mode: UnlistedSitesMode,
    /// SHA-256 digest of the compiled list of known sites and helper hosts, as 64 hex characters in lowercase.
    pub list_sha256: String,
    /// Unix timestamp (seconds) when blocking starts. Without it, blocking starts at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts_at: Option<u64>,
    /// Hosts that only deliver parts of other sites, such as pictures, and never open as a page.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub part_hosts: Vec<String>,
    /// Hosts that open as a step of another site, such as sign-in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub step_hosts: Vec<String>,
}

/// Why the section is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UnlistedSitesError {
    /// `list_sha256` is not a digest.
    #[error("list_sha256 must be a SHA-256 digest as 64 hex characters in lowercase")]
    ListDigest,
    /// Blocking starts too long after the policy does.
    #[error("starts_at may be at most 14 days after not_before")]
    StartsTooLate,
    /// Too many helper hosts.
    #[error("part_hosts and step_hosts may each hold at most {MAX_HELPER_HOSTS} hosts")]
    TooManyHosts,
    /// An entry is not the plain name of a host.
    #[error(
        "part_hosts and step_hosts take full host names in lowercase, without '*', a port or a path"
    )]
    Host,
    /// An entry is the name of a private network, or a suffix such as `co.uk`.
    #[error("part_hosts and step_hosts take only names that a public website can have")]
    NotPublic,
    /// A host is named twice, so that it is not clear what it may do.
    #[error("a host may be named only once in part_hosts and step_hosts together")]
    DuplicateHost,
    /// The whole policy is too large.
    #[error(
        "a policy with unlisted_sites may take at most {MAX_UNLISTED_SITES_POLICY_BYTES} bytes"
    )]
    PolicyTooLarge,
}

/// Check the section of `policy`, if it has one. `payload_bytes` is the size of the canonical payload.
///
/// This is part of verifying a signed policy. It must never depend on data that a release changes, and never get
/// stricter, because a device would then refuse a policy that it has already applied. What only the one who signs has
/// to keep to is in [`check_policy_limits`](crate::check_policy_limits).
///
/// # Errors
///
/// Returns [`UnlistedSitesError`] for the first value outside the bounds.
pub fn check_unlisted_sites(
    policy: &PolicyBundle,
    payload_bytes: usize,
) -> Result<(), UnlistedSitesError> {
    let Some(section) = &policy.unlisted_sites else {
        return Ok(());
    };
    if payload_bytes > MAX_UNLISTED_SITES_POLICY_BYTES {
        return Err(UnlistedSitesError::PolicyTooLarge);
    }
    let is_lowercase_hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    if section.list_sha256.len() != 64 || !section.list_sha256.bytes().all(is_lowercase_hex) {
        return Err(UnlistedSitesError::ListDigest);
    }
    let latest = policy.not_before.saturating_add(MAX_LEARNING_SECS);
    if section.starts_at.is_some_and(|start| start > latest) {
        return Err(UnlistedSitesError::StartsTooLate);
    }
    let mut named = BTreeSet::new();
    for hosts in [&section.part_hosts, &section.step_hosts] {
        if hosts.len() > MAX_HELPER_HOSTS {
            return Err(UnlistedSitesError::TooManyHosts);
        }
        for host in hosts {
            if !is_host_name(host) {
                return Err(UnlistedSitesError::Host);
            }
            if !named.insert(host) {
                return Err(UnlistedSitesError::DuplicateHost);
            }
        }
    }
    Ok(())
}

/// Check that a public website can have each helper host of `section`. The lists behind this grow, so it is for signing
/// and publishing and not for verifying.
pub(crate) fn check_hosts_are_public(section: &UnlistedSites) -> Result<(), UnlistedSitesError> {
    let mut hosts = section.part_hosts.iter().chain(&section.step_hosts);
    if hosts.all(|host| exact_site(host).is_ok()) {
        Ok(())
    } else {
        Err(UnlistedSitesError::NotPublic)
    }
}

/// Why a normalized name opens that no grant, no rule for a name and no denied category decides, or `None` if nothing
/// opens it. `known_sites` is the list whose digest the section names, or `None` if there is none that can be used.
///
/// A name that is a helper host anywhere is one, also if the list has it as a site: a helper may not open as a page, so
/// that is the stricter answer.
pub(crate) fn why_open(
    section: &UnlistedSites,
    name: &str,
    known_sites: Option<&Blocklist>,
) -> Option<DecisionReason> {
    if is_starter_site(name) {
        return Some(DecisionReason::StarterSite);
    }
    let list = known_sites?.view();
    let found = list.lookup_mask(name);
    let mut helpers = section.part_hosts.iter().chain(&section.step_hosts);
    if found & list.mask_for_categories(HELPER_CATEGORIES) != 0 || helpers.any(|host| host == name)
    {
        return Some(DecisionReason::HelperHost);
    }
    let is_site = found & list.category_bitmask(CATEGORY_KNOWN_SITE) != 0;
    (is_site && section.mode == UnlistedSitesMode::KnownSites).then_some(DecisionReason::KnownSite)
}

/// What a page at `name` may do, which is normalized and which [`why_open`] or `SafeSearch` says is a helper host.
///
/// What the policy says about the host counts before the list, because the ally signed it for this person. If the list
/// has it as a step and as something else, it is a part.
pub(crate) fn helper_page(
    section: &UnlistedSites,
    name: &str,
    known_sites: Option<&Blocklist>,
) -> PageHost {
    let names = |hosts: &[String]| hosts.iter().any(|host| host == name);
    let is_step = if names(&section.part_hosts) {
        false
    } else if names(&section.step_hosts) {
        true
    } else {
        known_sites.is_some_and(|list| {
            let list = list.view();
            let helper = list.lookup_mask(name) & list.mask_for_categories(HELPER_CATEGORIES);
            helper != 0 && helper == list.category_bitmask(CATEGORY_PAGE_STEP)
        })
    };
    if is_step {
        PageHost::Step
    } else {
        PageHost::Part
    }
}

/// Whether the learning week of `section` runs. `not_before` is that of the policy.
pub(crate) fn is_learning(section: &UnlistedSites, not_before: u64, clock: ClockHealth) -> bool {
    // A time before the policy itself is no sign that the learning week still runs.
    !clock.is_tampered()
        && section
            .starts_at
            .is_some_and(|start| (not_before..start).contains(&clock.trusted_now()))
}

/// Decide a name that nothing opens: it is blocked, or allowed as long as the learning week of `section` runs.
/// `not_before` is that of the policy.
pub(crate) fn decide_unopened(
    section: &UnlistedSites,
    not_before: u64,
    list_is_missing: bool,
    clock: ClockHealth,
) -> Decision {
    match (is_learning(section, not_before, clock), list_is_missing) {
        (true, true) => Decision::Allow(DecisionReason::KnownSitesMissing),
        (true, false) => Decision::Allow(DecisionReason::LearningWeek),
        (false, true) => Decision::Deny(DecisionReason::KnownSitesMissing),
        (false, false) => Decision::Deny(DecisionReason::NotListed),
    }
}

/// Reads a section that is there. `null` is an error, so that it cannot pass for a policy without the section.
pub(crate) fn section_that_is_there<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<UnlistedSites>, D::Error> {
    UnlistedSites::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{
        CryptoError, GRANT_DOMAIN_PREFIX, ModeratorKeypair, POLICY_DOMAIN_PREFIX,
        POLICY_V2_DOMAIN_PREFIX, PolicyTarget, PolicyVersionGuard, SignedEnvelope,
        sign_domain_separated, sign_policy, verify_payload_signature, verify_policy,
        verify_policy_with_unlisted_sites,
    };
    use crate::jcs::to_canonical_string;
    use crate::profiles::{StarterProfileKind, build_starter_policy};
    use crate::{PolicyLimitError, check_policy_limits};
    use serde_json::{Value, json};

    const NOW: u64 = 1_797_533_700;
    const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn policy() -> PolicyBundle {
        let kind = StarterProfileKind::Standard;
        let mut policy = build_starter_policy(kind, "pol", "usr", None, NOW, 30);
        policy.unlisted_sites = Some(UnlistedSites {
            mode: UnlistedSitesMode::KnownSites,
            list_sha256: DIGEST.to_owned(),
            starts_at: Some(policy.not_before + MAX_LEARNING_SECS),
            part_hosts: vec!["img.shop-static.example".to_owned()],
            step_hosts: vec!["login.example".to_owned()],
        });
        policy
    }

    /// What the one who signs is told about an edited section, and what a device says about it once it is signed.
    fn judge(edit: impl FnOnce(&mut UnlistedSites)) -> [Result<(), UnlistedSitesError>; 2] {
        let mut policy = policy();
        edit(policy.unlisted_sites.as_mut().expect("section"));
        let limits = check_policy_limits(&policy).map_err(|err| match err {
            PolicyLimitError::UnlistedSites(err) => err,
            other => panic!("{other}"),
        });
        let key = ModeratorKeypair::generate();
        let envelope = sign_policy(&policy, &key).expect("sign");
        let on_device = verify_policy_with_unlisted_sites(&envelope, key.public_key());
        let on_device = on_device.map(|_| ()).map_err(|err| match err {
            CryptoError::UnlistedSites(err) => err,
            other => panic!("{other}"),
        });
        [limits, on_device]
    }

    fn check(edit: impl FnOnce(&mut UnlistedSites)) -> Result<(), UnlistedSitesError> {
        let [limits, on_device] = judge(edit);
        assert_eq!(on_device, limits);
        limits
    }

    fn hosts(count: usize) -> Vec<String> {
        (0..count).map(|i| format!("h{i}.example.com")).collect()
    }

    #[test]
    fn the_section_is_accepted_up_to_its_bounds_and_refused_beyond_them() {
        assert_eq!(check(|_| ()), Ok(()));
        assert_eq!(check(|s| s.starts_at = None), Ok(()));
        assert_eq!(check(|s| s.part_hosts = hosts(MAX_HELPER_HOSTS)), Ok(()));
        for (edit, expected) in [
            (
                (|s| s.list_sha256.clear()) as fn(&mut UnlistedSites),
                UnlistedSitesError::ListDigest,
            ),
            (
                |s| s.list_sha256.replace_range(..1, "g"),
                UnlistedSitesError::ListDigest,
            ),
            (
                |s| s.list_sha256.make_ascii_uppercase(),
                UnlistedSitesError::ListDigest,
            ),
            (|s| s.list_sha256.push(' '), UnlistedSitesError::ListDigest),
            (
                |s| s.starts_at = s.starts_at.map(|start| start + 1),
                UnlistedSitesError::StartsTooLate,
            ),
            (
                |s| s.starts_at = Some(u64::MAX),
                UnlistedSitesError::StartsTooLate,
            ),
            (
                |s| s.part_hosts = hosts(MAX_HELPER_HOSTS + 1),
                UnlistedSitesError::TooManyHosts,
            ),
            (
                |s| s.step_hosts = hosts(MAX_HELPER_HOSTS + 1),
                UnlistedSitesError::TooManyHosts,
            ),
            (
                |s| s.part_hosts.extend(s.part_hosts.clone()),
                UnlistedSitesError::DuplicateHost,
            ),
            (
                |s| s.part_hosts.extend(s.step_hosts.clone()),
                UnlistedSitesError::DuplicateHost,
            ),
        ] {
            assert_eq!(check(edit), Err(expected));
        }
        for bad in [
            "",
            "example",
            "*.cdn.example",
            "CDN.example",
            "cdn.example.",
            " cdn.example",
            "cdn.example/a",
            "cdn.example:443",
            "192.0.2.1",
        ] {
            let found = check(|s| s.step_hosts = vec![bad.to_owned()]);
            assert_eq!(found, Err(UnlistedSitesError::Host), "{bad}");
        }
    }

    #[test]
    fn a_name_that_a_later_release_may_call_private_or_shared_does_not_break_a_signed_policy() {
        for host in ["printer.lan", "co.uk"] {
            let judged = judge(|s| s.part_hosts = vec![host.to_owned()]);
            assert_eq!(
                judged,
                [Err(UnlistedSitesError::NotPublic), Ok(())],
                "{host}"
            );
        }
    }

    #[test]
    fn only_a_policy_with_the_section_has_the_smaller_size() {
        let mut policy = policy();
        policy.unlisted_sites.as_mut().expect("section").starts_at = None;
        let size = |policy: &PolicyBundle| to_canonical_string(policy).expect("canonical").len();
        // One entry more takes its length, two quotes and a comma.
        policy.domains.deny.push(String::new());
        let rest = MAX_UNLISTED_SITES_POLICY_BYTES - size(&policy);
        *policy.domains.deny.last_mut().expect("entry") = "a".repeat(rest);
        assert_eq!(size(&policy), MAX_UNLISTED_SITES_POLICY_BYTES);
        assert_eq!(check_policy_limits(&policy), Ok(()));
        policy.domains.deny.last_mut().expect("entry").push('a');
        let too_large = UnlistedSitesError::PolicyTooLarge;
        assert_eq!(check_policy_limits(&policy), Err(too_large.into()));
        let key = ModeratorKeypair::generate();
        let envelope = sign_policy(&policy, &key).expect("sign");
        assert!(matches!(
            verify_policy_with_unlisted_sites(&envelope, key.public_key()),
            Err(CryptoError::UnlistedSites(
                UnlistedSitesError::PolicyTooLarge
            ))
        ));
        policy.unlisted_sites = None;
        policy
            .domains
            .deny
            .push("a".repeat(MAX_UNLISTED_SITES_POLICY_BYTES));
        assert_eq!(check_policy_limits(&policy), Ok(()));
    }

    #[test]
    fn a_verifier_from_before_the_section_refuses_the_policy_and_the_old_one_stays() {
        let key = ModeratorKeypair::generate();
        let mut old = policy();
        old.unlisted_sites = None;
        let mut new = policy();
        new.policy_version = old.policy_version + 1;
        let old = sign_policy(&old, &key).expect("sign");
        let new = sign_policy(&new, &key).expect("sign");
        // What `verify_policy` did before: one prefix, and then it read the payload.
        let verify_as_before = |envelope: &SignedEnvelope| {
            verify_payload_signature(
                &envelope.payload_jcs,
                &envelope.signature_ed25519,
                b"exokomodo-vigil:policy:v1\n",
                key.public_key(),
            )
        };
        assert!(verify_as_before(&old).is_ok());
        assert!(matches!(
            verify_as_before(&new),
            Err(CryptoError::InvalidSignature)
        ));

        // And what a device of this version does.
        let target = PolicyTarget {
            user_id: Some("usr"),
            device_id: None,
        };
        let mut guard = PolicyVersionGuard::default();
        guard
            .verify_and_apply(&old, key.public_key(), target, Some(NOW))
            .expect("old");
        let before = guard.clone();
        assert!(matches!(
            guard.verify_and_apply(&new, key.public_key(), target, Some(NOW)),
            Err(CryptoError::UnlistedSitesNotEnforced)
        ));
        assert_eq!(guard, before);

        // One that enforces the section takes it, and from then on refuses to go back.
        let mut apply = |envelope| {
            guard.verify_and_apply_with_unlisted_sites(
                envelope,
                key.public_key(),
                target,
                Some(NOW),
            )
        };
        let applied = apply(&new).expect("new");
        assert!(applied.policy.unlisted_sites.is_some());
        assert!(matches!(apply(&old), Err(CryptoError::PolicyRollback(_))));
    }

    // `browser-ext/tests/grants.test.mjs` reads the same file. It has to judge each policy as this
    // side does.
    // To write the file again after adding a case, take what the test below prints when it fails.
    fn shared_examples(ally: &ModeratorKeypair) -> Value {
        let stranger = ModeratorKeypair::from_secret_bytes(&[0x12; 32]);
        let section = |mode: &str| json!({ "list_sha256": DIGEST, "mode": mode });
        let plain = || {
            json!({
                "expires_at": NOW + 3_600, "issued_at": NOW, "not_before": NOW, "policy_id": "pol_01TEST",
                "policy_version": 7, "safesearch": { "block_image_search": true }, "user_id": "usr_01TEST",
            })
        };
        let with = |section: Value| {
            let mut policy = plain();
            policy["unlisted_sites"] = section;
            policy
        };
        let edited = |field: &str, value: Value| {
            let mut section = section("known_sites");
            section[field] = value;
            with(section)
        };
        let envelope = |policy: &Value, prefix: &[u8], key: &ModeratorKeypair| {
            let payload_jcs = to_canonical_string(policy).expect("canonical");
            json!({
                "signature_ed25519": sign_domain_separated(prefix, &payload_jcs, key),
                "payload_jcs": payload_jcs,
                "moderator_key_id": key.key_id(),
            })
        };
        let v1 = |policy: &Value| envelope(policy, POLICY_DOMAIN_PREFIX, ally);
        let v2 = |policy: &Value| envelope(policy, POLICY_V2_DOMAIN_PREFIX, ally);
        let known = with(section("known_sites"));
        let mut changed = v2(&known);
        let text = changed["payload_jcs"].as_str().expect("text");
        changed["payload_jcs"] = json!(text.replace("known_sites", "approved_only"));
        let mut without_list = known.clone();
        without_list["unlisted_sites"]
            .as_object_mut()
            .expect("section")
            .remove("list_sha256");
        let everything = with(json!({
            "list_sha256": DIGEST, "mode": "known_sites", "part_hosts": ["img.shop-static.example"],
            "starts_at": NOW + MAX_LEARNING_SECS, "step_hosts": ["login.example"],
        }));

        json!({
            "ally_public_key": ally.public_key().to_base64url(),
            "device_id": "dev_01TEST",
            "plain": v1(&plain()),
            "readable": {
                "known sites": v2(&known),
                "approved sites only": v2(&with(section("approved_only"))),
                "every field": v2(&everything),
                "hosts that nobody should sign, but whose names are well formed":
                    v2(&edited("part_hosts", json!(["co.uk", "printer.lan"]))),
                "a field that is not known": v2(&edited("added_later", json!(true))),
            },
            "refused": {
                "v1 with the section": v1(&known),
                "v1 with a section that is null": v1(&with(json!(null))),
                "v2 without the section": v2(&plain()),
                "v2 with a section that is null": v2(&with(json!(null))),
                "v2 signed by a stranger": envelope(&known, POLICY_V2_DOMAIN_PREFIX, &stranger),
                "v2 changed after signing": changed,
                "signed as a grant": envelope(&known, GRANT_DOMAIN_PREFIX, ally),
                "signed as a later version": envelope(&known, b"exokomodo-vigil:policy:v3\n", ally),
                "a mode that is not known": v2(&with(section("allow_everything"))),
                "no list": v2(&without_list),
                "a digest that is cut short": v2(&edited("list_sha256", json!("aaaa"))),
                "a digest in uppercase":
                    v2(&edited("list_sha256", json!(DIGEST.to_ascii_uppercase()))),
                "a digest with a space": v2(&edited("list_sha256", json!(format!("{DIGEST} ")))),
                "a start that is too late":
                    v2(&edited("starts_at", json!(NOW + MAX_LEARNING_SECS + 1))),
                "a host with a wildcard": v2(&edited("part_hosts", json!(["*.example.com"]))),
                "too many hosts":
                    v2(&edited("step_hosts", json!(vec!["a.example"; MAX_HELPER_HOSTS + 1]))),
            },
        })
    }

    #[test]
    fn the_examples_shared_with_the_browser_extension_are_judged_the_same_here() {
        let ally = ModeratorKeypair::from_secret_bytes(&[0x11; 32]);
        let examples = shared_examples(&ally);
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/unlisted_sites_kat.json"
        );
        let stored: Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap_or_default())
                .unwrap_or_default();
        assert_eq!(stored["examples"], examples, "{examples}");

        let read = |envelope: &Value| -> SignedEnvelope {
            serde_json::from_value(envelope.clone()).expect("envelope")
        };
        let cases = |kind: &str| examples[kind].as_object().expect("cases").clone();
        let plain = read(&examples["plain"]);
        assert!(verify_policy(&plain, ally.public_key()).is_ok());
        assert!(verify_policy_with_unlisted_sites(&plain, ally.public_key()).is_ok());
        for (name, envelope) in cases("readable") {
            let envelope = read(&envelope);
            let verified = verify_policy_with_unlisted_sites(&envelope, ally.public_key());
            let policy = verified.expect(&name).policy;
            assert!(policy.unlisted_sites.is_some(), "{name}");
            if name != "a field that is not known" {
                let again: PolicyBundle =
                    serde_json::from_str(&sign_policy(&policy, &ally).expect("sign").payload_jcs)
                        .expect("policy");
                assert_eq!(again, policy, "{name}");
            }
            assert!(
                matches!(
                    verify_policy(&envelope, ally.public_key()),
                    Err(CryptoError::UnlistedSitesNotEnforced)
                ),
                "{name}"
            );
        }
        for (name, envelope) in cases("refused") {
            let envelope = read(&envelope);
            let judged = verify_policy_with_unlisted_sites(&envelope, ally.public_key());
            assert!(judged.is_err(), "{name}");
            assert!(
                verify_policy(&envelope, ally.public_key()).is_err(),
                "{name}"
            );
            let mismatch = matches!(judged, Err(CryptoError::PolicyFormatMismatch));
            let is_mixed_up = ["v1 with the section", "v2 without the section"];
            assert_eq!(mismatch, is_mixed_up.contains(&name.as_str()), "{name}");
        }
    }
}

#[cfg(test)]
mod decision_tests {
    use std::sync::Arc;

    use super::*;
    use crate::blocklist::{BlocklistBuilder, BlocklistError};
    use crate::clock::ClockTamperReason;
    use crate::dns::SafeSearchMap;
    use crate::policy::{GrantScope, PolicyEvaluator, SafeSearchLevel, UnlockGrant};
    use crate::profiles::{StarterProfileKind, build_starter_policy};
    use DecisionReason as Why;

    const STARTS_AT: u64 = 1_797_600_000;
    const BEFORE: ClockHealth = ClockHealth::Verified {
        trusted_now: STARTS_AT - 1,
    };
    const AFTER: ClockHealth = ClockHealth::Verified {
        trusted_now: STARTS_AT,
    };
    /// A clock that nobody can trust, which still names a time in the learning week.
    const UNKNOWN: ClockHealth = ClockHealth::Tampered {
        reason: ClockTamperReason::TrustedTimeRegression,
        trusted_now: STARTS_AT - 1,
        detected_wall_ts: 0,
    };

    fn list(rules: &[(&str, &str)]) -> Arc<Blocklist> {
        let mut builder = BlocklistBuilder::new();
        for (name, category) in rules {
            builder.add_rule(name, category).expect("rule");
        }
        Arc::new(Blocklist::parse(builder.build().expect("build")).expect("parse"))
    }

    fn known_sites() -> Arc<Blocklist> {
        list(&[
            ("*.known.test", CATEGORY_KNOWN_SITE),
            ("denied.test", CATEGORY_KNOWN_SITE),
            ("bets.test", CATEGORY_KNOWN_SITE),
            ("part.test", CATEGORY_PAGE_PART),
            ("step.test", CATEGORY_PAGE_STEP),
            ("updates.test", CATEGORY_SYSTEM),
            ("img.known.test", CATEGORY_PAGE_PART),
            ("other.test", "something-else"),
        ])
    }

    fn category_list() -> Arc<Blocklist> {
        list(&[("*.bets.test", "gambling"), ("bets-part.test", "gambling")])
    }

    /// A policy with a rule for each place in the order, and both of its lists.
    fn policy(mode: UnlistedSitesMode, starts_at: Option<u64>) -> PolicyBundle {
        let kind = StarterProfileKind::Standard;
        let mut policy = build_starter_policy(kind, "pol", "usr", None, STARTS_AT - 86_400, 30);
        let names = |names: &[&str]| names.iter().map(|&name| name.to_owned()).collect();
        policy.categories.deny = names(&["gambling"]);
        policy.categories.list_bundle_sha256 = Some(category_list().view().payload_sha256_hex());
        policy.domains.allow = names(&["approved.test", "allowed.bets.test"]);
        policy.domains.deny = names(&["denied.test", "denied-part.test", "time.google.com"]);
        policy.unlisted_sites = Some(UnlistedSites {
            mode,
            list_sha256: known_sites().view().payload_sha256_hex(),
            starts_at,
            part_hosts: names(&["my-part.test", "denied-part.test", "bets-part.test"]),
            step_hosts: names(&["my-step.test"]),
        });
        policy
    }

    fn evaluator(policy: PolicyBundle, known: Option<Arc<Blocklist>>) -> PolicyEvaluator {
        let mut evaluator = PolicyEvaluator::new(policy);
        evaluator.set_known_sites(known).expect("the named list");
        evaluator
    }

    fn decide(evaluator: &PolicyEvaluator, name: &str, clock: ClockHealth) -> Decision {
        let list = category_list();
        evaluator.evaluate_domain_requiring_blocklist(name, &[], Some(&list.view()), clock)
    }

    fn gambling() -> Decision {
        Decision::Deny(Why::CategoryDeny {
            category: "gambling".to_owned(),
        })
    }

    #[test]
    fn each_place_in_the_order_decides_before_the_next() {
        use Decision::{Allow, Deny};
        for mode in [
            UnlistedSitesMode::KnownSites,
            UnlistedSitesMode::ApprovedOnly,
        ] {
            let known_site = match mode {
                UnlistedSitesMode::KnownSites => Allow(Why::KnownSite),
                UnlistedSitesMode::ApprovedOnly => Deny(Why::NotListed),
            };
            let evaluator = evaluator(policy(mode, None), Some(known_sites()));
            for (name, expected) in [
                // A denial by name wins over the starter set, the list and the helper hosts.
                ("time.google.com", Deny(Why::ExplicitDeny)),
                ("denied.test", Deny(Why::ExplicitDeny)),
                ("denied-part.test", Deny(Why::ExplicitDeny)),
                // An approval wins over a denied category.
                ("approved.test", Allow(Why::ExplicitAllow)),
                ("allowed.bets.test", Allow(Why::ExplicitAllow)),
                // A denied category wins over the list and the helper hosts.
                ("bets.test", gambling()),
                ("bets-part.test", gambling()),
                ("deb.debian.org", Allow(Why::StarterSite)),
                ("988lifeline.org", Allow(Why::StarterSite)),
                ("known.test", known_site.clone()),
                ("WWW.Known.test.", known_site),
                ("part.test", Allow(Why::HelperHost)),
                ("step.test", Allow(Why::HelperHost)),
                ("updates.test", Allow(Why::HelperHost)),
                // A host below a known site that only delivers parts is still a helper.
                ("img.known.test", Allow(Why::HelperHost)),
                ("my-part.test", Allow(Why::HelperHost)),
                ("My-Step.test.", Allow(Why::HelperHost)),
                ("www.my-step.test", Deny(Why::NotListed)),
                ("other.test", Deny(Why::NotListed)),
                ("undecided.test", Deny(Why::NotListed)),
                ("", Deny(Why::NotListed)),
            ] {
                assert_eq!(decide(&evaluator, name, AFTER), expected, "{mode:?} {name}");
            }
        }
    }

    #[test]
    fn a_grant_comes_first() {
        let policy = policy(UnlistedSitesMode::ApprovedOnly, None);
        let grant = UnlockGrant {
            grant_id: "grt".to_owned(),
            device_id: "dev".to_owned(),
            issued_by_moderator_id: "mod".to_owned(),
            scope: GrantScope::AllowDomain("undecided.test".to_owned()),
            reason: String::new(),
            not_before: STARTS_AT,
            expires_at: STARTS_AT + 60,
            single_use: false,
        };
        let evaluator = evaluator(policy, None).with_grants(vec![grant]);
        let granted = Decision::Allow(Why::ActiveGrant {
            grant_id: "grt".to_owned(),
        });
        assert_eq!(decide(&evaluator, "undecided.test", AFTER), granted);
        assert!(decide(&evaluator, "another.test", AFTER).is_denied());
        assert!(decide(&evaluator, "undecided.test", UNKNOWN).is_denied());
    }

    #[test]
    fn blocking_starts_on_time_and_at_once_when_the_clock_is_unknown() {
        let policy = policy(UnlistedSitesMode::KnownSites, Some(STARTS_AT));
        let too_early = ClockHealth::Verified {
            trusted_now: policy.not_before - 1,
        };
        let mut trusting = policy.clone();
        trusting.enforcement.fail_closed_on_clock_tamper = false;
        for known in [Some(known_sites()), None] {
            // A missing list is reported in the learning week too.
            let (learning, blocked) = match known {
                Some(_) => (Why::LearningWeek, Why::NotListed),
                None => (Why::KnownSitesMissing, Why::KnownSitesMissing),
            };
            let (learning, blocked) = (Decision::Allow(learning), Decision::Deny(blocked));
            let evaluator = evaluator(policy.clone(), known.clone());
            let name = "undecided.test";
            assert_eq!(decide(&evaluator, name, BEFORE), learning);
            for clock in [AFTER, UNKNOWN, too_early] {
                assert_eq!(decide(&evaluator, name, clock), blocked, "{clock:?}");
            }
            // The switch that lets grants work with a wrong clock does not bring the learning week back.
            let mut trusting = PolicyEvaluator::new(trusting.clone());
            trusting.set_known_sites(known).expect("the named list");
            assert_eq!(decide(&trusting, name, UNKNOWN), blocked);

            // What is blocked by name or category stays blocked in the learning week.
            for name in ["denied.test", "bets.test", "bets-part.test"] {
                assert!(decide(&evaluator, name, BEFORE).is_denied(), "{name}");
            }
        }
        // A name that will stay open is not one to go through after the week.
        let evaluator = evaluator(policy, Some(known_sites()));
        for name in ["known.test", "my-part.test", "deb.debian.org"] {
            let before = decide(&evaluator, name, BEFORE);
            assert_eq!(before, decide(&evaluator, name, AFTER), "{name}");
        }
    }

    #[test]
    fn without_the_list_of_known_sites_only_rules_for_names_and_the_starter_set_open_anything() {
        let missing = Decision::Deny(Why::KnownSitesMissing);
        assert_eq!(
            Why::KnownSitesMissing.tamper_signal(),
            Why::BlocklistMissing.tamper_signal()
        );
        for mode in [
            UnlistedSitesMode::KnownSites,
            UnlistedSitesMode::ApprovedOnly,
        ] {
            let policy = policy(mode, None);
            let mut other_list = PolicyEvaluator::new(policy.clone());
            other_list.set_known_sites(Some(known_sites())).expect("ok");
            assert!(matches!(
                other_list.set_known_sites(Some(category_list())),
                Err(BlocklistError::BundleDigestMismatch { .. })
            ));
            for evaluator in [PolicyEvaluator::new(policy), other_list] {
                for name in ["known.test", "part.test", "my-part.test", "undecided.test"] {
                    assert_eq!(decide(&evaluator, name, AFTER), missing, "{name}");
                }
                for name in ["approved.test", "988lifeline.org", "deb.debian.org"] {
                    assert!(decide(&evaluator, name, AFTER).is_allowed(), "{name}");
                }
                assert_eq!(decide(&evaluator, "bets.test", AFTER), gambling());
            }
        }
    }

    #[test]
    fn without_the_category_list_only_rules_for_names_and_places_to_get_help_open_anything() {
        let evaluator = evaluator(
            policy(UnlistedSitesMode::KnownSites, Some(STARTS_AT)),
            Some(known_sites()),
        );
        let missing = Why::BlocklistMissing;
        for clock in [BEFORE, AFTER, UNKNOWN] {
            for (name, expected) in [
                ("988lifeline.org", Decision::Allow(missing.clone())),
                ("approved.test", Decision::Allow(Why::ExplicitAllow)),
                ("denied.test", Decision::Deny(Why::ExplicitDeny)),
                ("known.test", Decision::Deny(missing.clone())),
                ("my-part.test", Decision::Deny(missing.clone())),
                ("deb.debian.org", Decision::Deny(missing.clone())),
                ("undecided.test", Decision::Deny(missing.clone())),
            ] {
                // Also through the ways to call the evaluator that let a missing list pass in other policies.
                for decision in [
                    evaluator.evaluate_domain(name, &[], clock),
                    evaluator.evaluate_domain_with_blocklist(name, &[], None, clock),
                    evaluator.evaluate_domain_requiring_blocklist(name, &[], None, clock),
                    evaluator.evaluate_alias_requiring_blocklist(name, name, &[], None, clock),
                    evaluator
                        .evaluate_domain_with_blocklist_bytes(name, name, &[], None, clock)
                        .expect("no list to parse"),
                ] {
                    assert_eq!(decision, expected, "{name} {clock:?}");
                }
            }
            let damaged = |name| {
                evaluator.evaluate_domain_with_blocklist_bytes(name, name, &[], Some(b"x"), clock)
            };
            assert_eq!(
                damaged("988lifeline.org").ok(),
                Some(Decision::Allow(missing.clone()))
            );
            assert!(damaged("known.test").is_err());
        }
    }

    #[test]
    fn an_unlisted_name_is_blocked_through_every_way_to_call_the_evaluator() {
        let list = category_list();
        let view = list.view();
        for mode in [
            UnlistedSitesMode::KnownSites,
            UnlistedSitesMode::ApprovedOnly,
        ] {
            for known in [Some(known_sites()), None] {
                let mut policy = policy(mode, None);
                // With no list to wait for, only `unlisted_sites` can block the name.
                policy.categories.deny.clear();
                let evaluator = evaluator(policy, known);
                let name = "undecided.test";
                for list in [Some(&view), None] {
                    for decision in [
                        evaluator.evaluate_domain(name, &[], AFTER),
                        evaluator.evaluate_domain_with_blocklist(name, &[], list, AFTER),
                        evaluator.evaluate_domain_requiring_blocklist(name, &[], list, AFTER),
                        evaluator.evaluate_alias_requiring_blocklist(name, name, &[], list, AFTER),
                    ] {
                        assert!(decision.is_denied(), "{decision:?}");
                    }
                }
                let bytes =
                    evaluator.evaluate_domain_with_blocklist_bytes(name, name, &[], None, AFTER);
                assert!(bytes.expect("no list to parse").is_denied());
            }
        }
    }

    fn page(evaluator: &PolicyEvaluator, name: &str, clock: ClockHealth) -> Option<PageHost> {
        evaluator.page_host(name, &[], Some(&category_list().view()), clock)
    }

    #[test]
    fn a_helper_host_does_not_open_as_a_page_and_a_step_is_told_apart() {
        let known = list(&[
            ("known.test", CATEGORY_KNOWN_SITE),
            ("part.test", CATEGORY_PAGE_PART),
            ("step.test", CATEGORY_PAGE_STEP),
            ("updates.test", CATEGORY_SYSTEM),
            ("both.test", CATEGORY_PAGE_STEP),
            ("both.test", CATEGORY_PAGE_PART),
            ("step-and-site.test", CATEGORY_PAGE_STEP),
            ("step-and-site.test", CATEGORY_KNOWN_SITE),
            ("part-by-list.test", CATEGORY_PAGE_PART),
            ("step-by-list.test", CATEGORY_PAGE_STEP),
        ]);
        let mut policy = policy(UnlistedSitesMode::KnownSites, Some(STARTS_AT));
        policy.safesearch.google = SafeSearchLevel::Strict;
        policy.domains.allow.push("www.google.com".to_owned());
        let section = policy.unlisted_sites.as_mut().expect("section");
        section.list_sha256 = known.view().payload_sha256_hex();
        section.step_hosts.push("part-by-list.test".to_owned());
        section.part_hosts.push("step-by-list.test".to_owned());
        let evaluator = evaluator(policy, Some(known));
        for (name, expected) in [
            ("known.test", PageHost::Site),
            ("approved.test", PageHost::Site),
            ("988lifeline.org", PageHost::Site),
            ("step.test", PageHost::Step),
            ("My-Step.test.", PageHost::Step),
            ("step-and-site.test", PageHost::Step),
            ("part.test", PageHost::Part),
            ("my-part.test", PageHost::Part),
            ("updates.test", PageHost::Part),
            ("both.test", PageHost::Part),
            ("forcesafesearch.google.com", PageHost::Part),
            // The policy counts before the list.
            ("part-by-list.test", PageHost::Step),
            ("step-by-list.test", PageHost::Part),
            ("undecided.test", PageHost::NotListed),
            ("192.0.2.1", PageHost::NotListed),
            ("[2001:db8::1]", PageHost::NotListed),
            ("", PageHost::NotListed),
            ("denied.test", PageHost::Denied),
            ("denied-part.test", PageHost::Denied),
            ("bets.test", PageHost::Denied),
        ] {
            assert_eq!(page(&evaluator, name, AFTER), Some(expected), "{name}");
            assert_eq!(page(&evaluator, name, UNKNOWN), Some(expected), "{name}");
            // In the learning week only denials block.
            let learning = match expected {
                PageHost::Denied => PageHost::Denied,
                _ => PageHost::Site,
            };
            assert_eq!(page(&evaluator, name, BEFORE), Some(learning), "{name}");
        }
    }

    #[test]
    fn a_page_is_blocked_without_a_list_and_nothing_is_said_without_the_section() {
        let mut policy = policy(UnlistedSitesMode::KnownSites, None);
        let without_known = evaluator(policy.clone(), None);
        let without_categories = evaluator(policy.clone(), Some(known_sites()));
        for name in ["known.test", "my-step.test", "undecided.test"] {
            let missing = Some(PageHost::ListMissing);
            assert_eq!(page(&without_known, name, AFTER), missing, "{name}");
            let judged = without_categories.page_host(name, &[], None, AFTER);
            assert_eq!(judged, missing, "{name}");
        }
        assert_eq!(
            page(&without_known, "approved.test", AFTER),
            Some(PageHost::Site)
        );
        policy.unlisted_sites = None;
        let plain = evaluator(policy, None);
        for name in ["known.test", "approved.test", "denied.test"] {
            assert_eq!(page(&plain, name, AFTER), None, "{name}");
        }
    }

    #[test]
    fn the_extension_is_told_the_names_that_it_knows() {
        let names = [
            PageHost::Site,
            PageHost::Step,
            PageHost::Part,
            PageHost::Denied,
            PageHost::NotListed,
            PageHost::ListMissing,
        ]
        .map(|host| serde_json::to_value(host).expect("name"));
        assert_eq!(
            names,
            [
                "site",
                "step",
                "part",
                "denied",
                "not_listed",
                "list_missing"
            ]
        );
    }

    /// The decision about `answer` in both modes, with `safesearch` strict for Google, off for Bing and moderate for
    /// `YouTube`, after `edit`. `sites` are known sites.
    fn answer(name: &str, sites: &[&str], edit: impl Fn(&mut PolicyBundle)) -> [Decision; 2] {
        let rules: Vec<_> = sites.iter().map(|&s| (s, CATEGORY_KNOWN_SITE)).collect();
        let known = list(&rules);
        [
            UnlistedSitesMode::KnownSites,
            UnlistedSitesMode::ApprovedOnly,
        ]
        .map(|mode| {
            let mut policy = policy(mode, None);
            policy.safesearch.google = SafeSearchLevel::Strict;
            policy.safesearch.bing = SafeSearchLevel::Off;
            policy.safesearch.duckduckgo = SafeSearchLevel::Off;
            policy.safesearch.youtube = SafeSearchLevel::Moderate;
            let section = policy.unlisted_sites.as_mut().expect("section");
            section.list_sha256 = known.view().payload_sha256_hex();
            edit(&mut policy);
            decide(&evaluator(policy, Some(known.clone())), name, AFTER)
        })
    }

    #[test]
    fn a_safesearch_answer_opens_only_with_an_open_domain_that_gets_it() {
        const GOOGLE: &str = "forcesafesearch.google.com";
        let (open, closed) = (
            Decision::Allow(Why::HelperHost),
            Decision::Deny(Why::NotListed),
        );
        let both = |decision: &Decision| [decision.clone(), decision.clone()];
        let approve = |site: &'static str| {
            move |policy: &mut PolicyBundle| policy.domains.allow.push(site.to_owned())
        };

        // Nobody opened the search engine.
        assert_eq!(answer(GOOGLE, &["other.test"], |_| {}), both(&closed));
        // A known site counts in the mode that opens known sites, and an approval in both.
        assert_eq!(
            answer(GOOGLE, &["www.google.com"], |_| {}),
            [open.clone(), closed.clone()]
        );
        assert_eq!(
            answer(GOOGLE, &["other.test"], approve("google.de")),
            both(&open)
        );

        // The level has to be the one that gives the name.
        let youtube = approve("www.youtube.com");
        for (name, expected) in [
            ("restrictmoderate.youtube.com", &open),
            ("restrict.youtube.com", &closed),
        ] {
            assert_eq!(
                answer(name, &["other.test"], youtube),
                both(expected),
                "{name}"
            );
        }
        assert_eq!(
            answer("strict.bing.com", &["other.test"], approve("bing.com")),
            both(&closed)
        );
        // Pixabay has no level of its own and follows the search engines.
        let pixabay = "safesearch.pixabay.com";
        assert_eq!(
            answer(pixabay, &["other.test"], approve("pixabay.com")),
            both(&open)
        );
        let all_off = |policy: &mut PolicyBundle| {
            policy.domains.allow.push("pixabay.com".to_owned());
            policy.safesearch.google = SafeSearchLevel::Off;
        };
        assert_eq!(answer(pixabay, &["other.test"], all_off), both(&closed));

        // A denial of the domain closes the name, also if the list covers both.
        let deny = |policy: &mut PolicyBundle| {
            policy
                .domains
                .deny
                .extend(["bing.com", "www.bing.com"].map(str::to_owned));
            policy.safesearch.bing = SafeSearchLevel::Strict;
        };
        assert_eq!(
            answer("strict.bing.com", &["*.bing.com"], deny),
            both(&closed)
        );
        // One that names it wins, and so does an approval that names it.
        let named = |policy: &mut PolicyBundle| {
            approve("google.com")(policy);
            policy.domains.deny.push(GOOGLE.to_owned());
        };
        assert_eq!(
            answer(GOOGLE, &["other.test"], named),
            both(&Decision::Deny(Why::ExplicitDeny))
        );
        assert_eq!(
            answer(GOOGLE, &["other.test"], approve(GOOGLE)),
            both(&Decision::Allow(Why::ExplicitAllow))
        );
    }

    #[test]
    fn a_safesearch_answer_follows_grants_categories_and_missing_lists() {
        const GOOGLE: &str = "forcesafesearch.google.com";
        let mut policy = policy(UnlistedSitesMode::ApprovedOnly, None);
        policy.safesearch.google = SafeSearchLevel::Strict;
        let grant = UnlockGrant {
            grant_id: "grt".to_owned(),
            device_id: "dev".to_owned(),
            issued_by_moderator_id: "mod".to_owned(),
            scope: GrantScope::AllowDomain("www.google.com".to_owned()),
            reason: String::new(),
            not_before: STARTS_AT,
            expires_at: STARTS_AT + 60,
            single_use: false,
        };
        // Neither a grant nor an approval needs the list of known sites.
        for known in [Some(known_sites()), None] {
            let granted = evaluator(policy.clone(), known.clone()).with_grants(vec![grant.clone()]);
            assert_eq!(
                decide(&granted, GOOGLE, AFTER),
                Decision::Allow(Why::HelperHost)
            );
            assert!(decide(&granted, GOOGLE, UNKNOWN).is_denied());
            assert!(decide(&evaluator(policy.clone(), known), GOOGLE, AFTER).is_denied());
        }

        // A category that blocks every domain of the search engine closes the name too.
        let engines: Vec<_> = SafeSearchMap::bundled().providers()["google"]
            .domains
            .iter()
            .map(|domain| (domain.clone(), "gambling"))
            .collect();
        let rules: Vec<_> = engines
            .iter()
            .map(|(name, cat)| (name.as_str(), *cat))
            .collect();
        let denied = list(&rules);
        let known = list(&[("*.google.com", CATEGORY_KNOWN_SITE)]);
        let section = policy.unlisted_sites.as_mut().expect("section");
        section.mode = UnlistedSitesMode::KnownSites;
        section.list_sha256 = known.view().payload_sha256_hex();
        let evaluator = evaluator(policy, Some(known));
        let with = |list: &Blocklist| {
            evaluator.evaluate_domain_requiring_blocklist(GOOGLE, &[], Some(&list.view()), AFTER)
        };
        assert_eq!(with(&denied), Decision::Deny(Why::NotListed));
        assert_eq!(with(&category_list()), Decision::Allow(Why::HelperHost));
    }

    #[test]
    fn an_alias_is_blocked_by_name_and_category_but_not_for_being_unlisted() {
        let list = category_list();
        let view = list.view();
        for known in [Some(known_sites()), None] {
            let evaluator = evaluator(policy(UnlistedSitesMode::ApprovedOnly, None), known);
            let alias = |asked, target, list| {
                evaluator.evaluate_alias_requiring_blocklist(asked, target, &[], list, AFTER)
            };
            let (site, edge) = ("approved.test", "edge.delivery.test");
            assert!(alias(site, edge, Some(&view)).is_allowed());
            assert_eq!(
                alias(site, "denied.test", Some(&view)),
                Decision::Deny(Why::ExplicitDeny)
            );
            assert_eq!(alias(site, "www.bets.test", Some(&view)), gambling());
            assert_eq!(
                alias(site, edge, None),
                Decision::Deny(Why::BlocklistMissing)
            );
            assert_eq!(
                alias("988lifeline.org", edge, None),
                Decision::Allow(Why::BlocklistMissing)
            );
            // The same name in another spelling, or no name at all, does not make it an alias.
            for asked in ["Edge.Delivery.test.", ""] {
                assert!(alias(asked, edge, Some(&view)).is_denied(), "{asked}");
            }
        }
    }

    #[test]
    fn a_policy_without_the_section_allows_what_nothing_decides() {
        let mut policy = policy(UnlistedSitesMode::KnownSites, None);
        policy.unlisted_sites = None;
        let evaluator = evaluator(policy, Some(known_sites()));
        for name in ["undecided.test", "known.test", "deb.debian.org"] {
            for clock in [AFTER, UNKNOWN] {
                assert_eq!(
                    decide(&evaluator, name, clock),
                    Decision::Allow(Why::DefaultAllow)
                );
            }
        }
        assert_eq!(
            evaluator.evaluate_domain("undecided.test", &[], AFTER),
            Decision::Allow(Why::DefaultAllow)
        );
    }

    #[test]
    fn during_the_learning_week_a_page_opens_and_is_known_to_be_blocked_after_it() {
        let policy = policy(UnlistedSitesMode::KnownSites, Some(STARTS_AT));
        let ask = |evaluator: &PolicyEvaluator, host: &str, clock| {
            let list = category_list();
            let list = Some(list.view());
            (
                evaluator.page_host(host, &[], list.as_ref(), clock),
                evaluator.page_host_after_learning(host, &[], list.as_ref(), clock),
            )
        };
        let without_list = evaluator(policy.clone(), None);
        assert_eq!(
            ask(&without_list, "known.test", BEFORE),
            (Some(PageHost::Site), Some(PageHost::ListMissing)),
            "nobody can tell"
        );
        let with_list = evaluator(policy.clone(), Some(known_sites()));
        for (host, now, later) in [
            ("known.test", PageHost::Site, PageHost::Site),
            ("approved.test", PageHost::Site, PageHost::Site),
            ("undecided.test", PageHost::Site, PageHost::NotListed),
            ("part.test", PageHost::Site, PageHost::Part),
            ("my-step.test", PageHost::Site, PageHost::Step),
            ("denied.test", PageHost::Denied, PageHost::Denied),
            ("bets.test", PageHost::Denied, PageHost::Denied),
        ] {
            let during = ask(&with_list, host, BEFORE);
            assert_eq!(during, (Some(now), Some(later)), "{host}");
            for clock in [AFTER, UNKNOWN] {
                assert_eq!(ask(&with_list, host, clock), (Some(later), None), "{host}");
            }
        }
        let without_section = PolicyBundle {
            unlisted_sites: None,
            ..policy
        };
        let without_section = evaluator(without_section, None);
        let answers = ask(&without_section, "undecided.test", BEFORE);
        assert_eq!(answers, (None, None));
    }
}
