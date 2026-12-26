//! The section of a policy that blocks every site that is neither known nor approved: its fields and their bounds.
//!
//! No client enforces it yet. A policy that has it is signed under
//! [`POLICY_V2_DOMAIN_PREFIX`](crate::POLICY_V2_DOMAIN_PREFIX), which a client from before the section refuses, so
//! that none can apply the policy and leave the section out.

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize};

use crate::content::is_host_name;
use crate::policy::PolicyBundle;
use crate::site_request::exact_site;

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
    }

    // `browser-ext/tests/grants.test.mjs` reads the same file. The extension accepts no policy with the section yet, so
    // there each of `readable` and `refused` is refused, and `plain` shows that the key and the device are right.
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
