//! Hiding pictures on sites that are neither known nor approved: which list of known sites a policy names for it, and
//! which sites keep their pictures.
//!
//! The switch blocks no site and opens none, so a policy with it is signed like one without. Only the browser
//! extension follows it, connected to the Linux daemon.

use serde::{Deserialize, Serialize};

use crate::blocklist::{Blocklist, BlocklistRef};
use crate::clock::ClockHealth;
use crate::policy::{Decision, PolicyBundle, PolicyEvaluator, normalize_domain};
use crate::starter_sites::is_starter_site;
use crate::unlisted_sites::{
    CATEGORY_KNOWN_SITE, HELPER_CATEGORIES, PageHost, UnlistedSites, helper_page, is_list_digest,
};

/// Whether the pages of a host keep their pictures. Only [`Self::Known`] and [`Self::Approved`] do.
///
/// A client hides pictures for every answer that it does not know, so a new variant is safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PictureHost {
    /// It is on the list of known sites, or in the built-in starter set, which has places to get help.
    Known,
    /// The ally approved it, in `domains.allow` or with a grant.
    Approved,
    /// Nobody listed or approved it.
    Unknown,
    /// The policy names no list of known sites, or the one that it names cannot be used, so nobody can tell.
    ListMissing,
}

/// Why nobody should sign what a policy says about hiding pictures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HiddenPicturesError {
    /// The digest is not one.
    #[error("known_sites_sha256 must be a SHA-256 digest as 64 hex characters in lowercase")]
    ListDigest,
    /// The policy names a list that nothing uses.
    #[error("known_sites_sha256 does nothing without hide_unknown_site_images")]
    ListWithoutSwitch,
    /// The policy names the list in two places.
    #[error(
        "leave out known_sites_sha256, because the list that unlisted_sites names counts for the pictures too"
    )]
    TwoLists,
}

/// Check what `policy` says about hiding pictures, before it is signed or published.
///
/// A device does not refuse a signed policy for this. It hides pictures if it has no list that it can use.
///
/// # Errors
///
/// Returns [`HiddenPicturesError`] if the policy names a list of known sites that no device can or would use.
pub fn check_hidden_pictures(policy: &PolicyBundle) -> Result<(), HiddenPicturesError> {
    let Some(digest) = &policy.safesearch.known_sites_sha256 else {
        return Ok(());
    };
    if !policy.safesearch.hide_unknown_site_images {
        Err(HiddenPicturesError::ListWithoutSwitch)
    } else if policy.unlisted_sites.is_some() {
        Err(HiddenPicturesError::TwoLists)
    } else if is_list_digest(digest) {
        Ok(())
    } else {
        Err(HiddenPicturesError::ListDigest)
    }
}

impl PolicyBundle {
    /// Digest of the list of known sites that a device needs for this policy, or `None` if it needs none. The one in
    /// `unlisted_sites` counts first. It may be no digest at all, and then no list has it.
    #[must_use]
    pub fn known_sites_list(&self) -> Option<&str> {
        let for_pictures = || {
            let safesearch = &self.safesearch;
            safesearch
                .known_sites_sha256
                .as_deref()
                .filter(|_| safesearch.hide_unknown_site_images)
        };
        self.unlisted_sites
            .as_ref()
            .map(|section| section.list_sha256.as_str())
            .or_else(for_pictures)
    }
}

impl PolicyEvaluator {
    /// Whether the pages of `host` keep their pictures, or `None` if the policy hides none.
    ///
    /// It says nothing about whether a page may open. A host that the policy blocks counts as unknown.
    #[must_use]
    pub fn pictures_at(
        &self,
        host: &str,
        domain_categories: &[&str],
        blocklist: Option<&BlocklistRef<'_>>,
        clock: ClockHealth,
    ) -> Option<PictureHost> {
        if !self.policy().safesearch.hide_unknown_site_images {
            return None;
        }
        let by_rules = self.decide_by_rules(host, domain_categories, blocklist, clock);
        Some(match by_rules {
            Some(Decision::Allow(_)) => PictureHost::Approved,
            Some(Decision::Deny(_)) => PictureHost::Unknown,
            None => {
                let section = self.policy().unlisted_sites.as_ref();
                on_list(section, &normalize_domain(host), self.known_sites())
            }
        })
    }
}

/// What the starter set and the list of known sites say about a normalized name. `section` can name more helper hosts.
fn on_list(
    section: Option<&UnlistedSites>,
    name: &str,
    known_sites: Option<&Blocklist>,
) -> PictureHost {
    if is_starter_site(name) {
        return PictureHost::Known;
    }
    let Some(list) = known_sites else {
        return PictureHost::ListMissing;
    };
    let view = list.view();
    let found = view.lookup_mask(name);
    let is_helper = found & view.mask_for_categories(HELPER_CATEGORIES) != 0
        || section.is_some_and(|section| section.names_helper(name));
    // A sign-in page is chosen by hand. A host for parts of pages is not meant to be opened, and can hold anything.
    let keeps = if is_helper {
        helper_page(section, name, known_sites) == PageHost::Step
    } else {
        found & view.category_bitmask(CATEGORY_KNOWN_SITE) != 0
    };
    if keeps {
        PictureHost::Known
    } else {
        PictureHost::Unknown
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::blocklist::{BlocklistBuilder, BlocklistError};
    use crate::crypto::{
        CryptoError, ModeratorKeypair, POLICY_DOMAIN_PREFIX, SignedEnvelope, sign_policy,
        verify_payload_signature, verify_policy,
    };
    use crate::jcs::to_canonical_string;
    use crate::policy::{DecisionReason, GrantScope, UnlockGrant};
    use crate::profiles::{StarterProfileKind, build_starter_policy};
    use crate::unlisted_sites::{
        CATEGORY_PAGE_PART, CATEGORY_PAGE_STEP, CATEGORY_SYSTEM, UnlistedSitesMode,
    };
    use crate::{PolicyLimitError, check_policy_limits};

    const NOW: u64 = 1_797_533_700;
    const CLOCK: ClockHealth = ClockHealth::Verified { trusted_now: NOW };

    fn policy() -> PolicyBundle {
        let kind = StarterProfileKind::Standard;
        let mut policy = build_starter_policy(kind, "pol", "usr", None, NOW, 30);
        policy.categories.deny = vec!["adult".to_owned()];
        policy.domains.allow = vec!["approved.example".to_owned()];
        policy.domains.deny = vec!["denied.example".to_owned()];
        policy
    }

    fn list() -> Arc<Blocklist> {
        let mut builder = BlocklistBuilder::new();
        for (name, category) in [
            ("known.example", CATEGORY_KNOWN_SITE),
            ("denied.example", CATEGORY_KNOWN_SITE),
            ("part.example", CATEGORY_PAGE_PART),
            ("step.example", CATEGORY_PAGE_STEP),
            ("system.example", CATEGORY_SYSTEM),
            ("both.example", CATEGORY_KNOWN_SITE),
            ("both.example", CATEGORY_PAGE_PART),
        ] {
            builder.add_rule(name, category).expect("name");
        }
        Arc::new(Blocklist::parse(builder.build().expect("list")).expect("list"))
    }

    fn hiding(list: Option<&Blocklist>) -> PolicyBundle {
        let mut policy = policy();
        policy.safesearch.hide_unknown_site_images = true;
        policy.safesearch.known_sites_sha256 = list.map(|list| list.view().payload_sha256_hex());
        policy
    }

    fn pictures(evaluator: &PolicyEvaluator, host: &str) -> Option<PictureHost> {
        evaluator.pictures_at(host, &[], None, CLOCK)
    }

    #[test]
    fn only_known_and_approved_sites_keep_their_pictures() {
        use PictureHost::{Approved, Known, Unknown};

        let list = list();
        let mut evaluator = PolicyEvaluator::new(hiding(Some(&list)));
        evaluator.set_known_sites(Some(list)).expect("the list");
        for (host, expected) in [
            ("known.example", Known),
            ("KNOWN.example.", Known),
            ("step.example", Known),
            ("988lifeline.org", Known),
            ("approved.example", Approved),
            ("denied.example", Unknown),
            ("part.example", Unknown),
            ("system.example", Unknown),
            ("both.example", Unknown),
            ("other.example", Unknown),
            ("192.0.2.1", Unknown),
            ("localhost", Unknown),
            ("", Unknown),
        ] {
            assert_eq!(pictures(&evaluator, host), Some(expected), "{host}");
        }
        // A denied category blocks the page, so nothing about it is known to be fine.
        let adult = evaluator.pictures_at("known.example", &["adult"], None, CLOCK);
        assert_eq!(adult, Some(Unknown));
        // Hiding pictures blocks nothing.
        assert_eq!(
            evaluator.evaluate_domain("other.example", &[], CLOCK),
            Decision::Allow(DecisionReason::DefaultAllow)
        );
        assert_eq!(evaluator.page_host("other.example", &[], None, CLOCK), None);
    }

    #[test]
    fn without_a_list_only_approved_sites_and_places_to_get_help_keep_their_pictures() {
        let list = list();
        let mut other = PolicyEvaluator::new(hiding(Some(&list)));
        other.set_known_sites(Some(list.clone())).expect("list");
        let mut renamed = hiding(None);
        renamed.safesearch.known_sites_sha256 = Some("a".repeat(64));
        let mut renamed = PolicyEvaluator::new(renamed);
        assert!(matches!(
            renamed.set_known_sites(Some(list.clone())),
            Err(BlocklistError::BundleDigestMismatch { .. })
        ));
        let mut no_digest = hiding(None);
        no_digest.safesearch.known_sites_sha256 = Some("no digest".to_owned());
        let mut no_digest = PolicyEvaluator::new(no_digest);
        assert!(no_digest.set_known_sites(Some(list.clone())).is_err());
        let mut unnamed = PolicyEvaluator::new(hiding(None));
        unnamed.set_known_sites(Some(list)).expect("none is named");
        for evaluator in [renamed, no_digest, unnamed] {
            for (host, expected) in [
                ("known.example", PictureHost::ListMissing),
                ("other.example", PictureHost::ListMissing),
                ("approved.example", PictureHost::Approved),
                ("denied.example", PictureHost::Unknown),
                ("988lifeline.org", PictureHost::Known),
            ] {
                assert_eq!(pictures(&evaluator, host), Some(expected), "{host}");
            }
        }
        assert_eq!(pictures(&other, "known.example"), Some(PictureHost::Known));
    }

    #[test]
    fn a_grant_brings_the_pictures_back_while_it_is_in_force() {
        let grant = UnlockGrant {
            grant_id: "grt".to_owned(),
            device_id: "dev".to_owned(),
            issued_by_moderator_id: "mod".to_owned(),
            scope: GrantScope::AllowDomain("other.example".to_owned()),
            reason: String::new(),
            not_before: NOW,
            expires_at: NOW + 60,
            single_use: false,
        };
        let evaluator = PolicyEvaluator::new(hiding(None)).with_grants(vec![grant]);
        assert_eq!(
            pictures(&evaluator, "other.example"),
            Some(PictureHost::Approved)
        );
        let later = ClockHealth::Verified {
            trusted_now: NOW + 61,
        };
        assert_eq!(
            evaluator.pictures_at("other.example", &[], None, later),
            Some(PictureHost::ListMissing)
        );
    }

    #[test]
    fn the_list_of_unlisted_sites_counts_for_the_pictures_too() {
        let list = list();
        let mut policy = hiding(None);
        policy.unlisted_sites = Some(UnlistedSites {
            mode: UnlistedSitesMode::KnownSites,
            list_sha256: list.view().payload_sha256_hex(),
            starts_at: Some(NOW + 60),
            part_hosts: vec!["known.example".to_owned()],
            step_hosts: vec!["part.example".to_owned()],
        });
        assert_eq!(check_policy_limits(&policy), Ok(()));
        // Not signed by anything of ours, and the list of the section still counts.
        policy.safesearch.known_sites_sha256 = Some("a".repeat(64));
        let digest = list.view().payload_sha256_hex();
        assert_eq!(policy.known_sites_list(), Some(digest.as_str()));
        let mut evaluator = PolicyEvaluator::new(policy);
        evaluator.set_known_sites(Some(list)).expect("list");
        for (host, expected) in [
            // Also in the learning week.
            ("other.example", PictureHost::Unknown),
            ("known.example", PictureHost::Unknown),
            ("part.example", PictureHost::Known),
            ("step.example", PictureHost::Known),
        ] {
            assert_eq!(pictures(&evaluator, host), Some(expected), "{host}");
        }
    }

    #[test]
    fn a_policy_without_the_switch_hides_nothing_and_needs_no_list() {
        let mut policy = policy();
        assert_eq!(
            pictures(&PolicyEvaluator::new(policy.clone()), "a.example"),
            None
        );
        policy.safesearch.known_sites_sha256 = Some("a".repeat(64));
        assert_eq!(policy.known_sites_list(), None);
        assert_eq!(pictures(&PolicyEvaluator::new(policy), "a.example"), None);
    }

    #[test]
    fn a_list_that_no_device_would_use_is_not_signed() {
        let digest = Some("a".repeat(64));
        let judge = |edit: &dyn Fn(&mut PolicyBundle)| {
            let mut policy = hiding(None);
            edit(&mut policy);
            match check_policy_limits(&policy) {
                Ok(()) => Ok(()),
                Err(PolicyLimitError::HiddenPictures(problem)) => Err(problem),
                Err(other) => panic!("{other}"),
            }
        };
        assert_eq!(judge(&|_| ()), Ok(()));
        assert_eq!(
            judge(&|p| p.safesearch.known_sites_sha256.clone_from(&digest)),
            Ok(())
        );
        for wrong in [
            String::new(),
            "a".repeat(63),
            "A".repeat(64),
            "g".repeat(64),
        ] {
            assert_eq!(
                judge(&|p| p.safesearch.known_sites_sha256 = Some(wrong.clone())),
                Err(HiddenPicturesError::ListDigest)
            );
        }
        assert_eq!(
            judge(&|p| {
                p.safesearch.hide_unknown_site_images = false;
                p.safesearch.known_sites_sha256.clone_from(&digest);
            }),
            Err(HiddenPicturesError::ListWithoutSwitch)
        );
        assert_eq!(
            judge(&|p| {
                p.safesearch.known_sites_sha256.clone_from(&digest);
                p.unlisted_sites = Some(UnlistedSites {
                    mode: UnlistedSitesMode::KnownSites,
                    list_sha256: "b".repeat(64),
                    starts_at: None,
                    part_hosts: Vec::new(),
                    step_hosts: Vec::new(),
                });
            }),
            Err(HiddenPicturesError::TwoLists)
        );
    }

    #[test]
    fn it_is_signed_like_any_policy_and_an_old_reader_ignores_it() {
        // The section as a build from before the switch reads it.
        #[derive(Deserialize)]
        struct OldSafeSearch {
            block_image_search: bool,
        }
        #[derive(Deserialize)]
        struct OldPolicy {
            safesearch: OldSafeSearch,
        }

        let mut policy = policy();
        policy.safesearch.block_image_search = true;
        let without = to_canonical_string(&policy).expect("canonical");
        assert!(!without.contains("hide_unknown") && !without.contains("known_sites"));

        policy.safesearch.hide_unknown_site_images = true;
        policy.safesearch.known_sites_sha256 = Some("a".repeat(64));
        let keypair = ModeratorKeypair::generate();
        let signed = sign_policy(&policy, &keypair).expect("sign");
        verify_payload_signature(
            &signed.payload_jcs,
            &signed.signature_ed25519,
            POLICY_DOMAIN_PREFIX,
            keypair.public_key(),
        )
        .expect("signed as v1");
        let verified = verify_policy(&signed, keypair.public_key()).expect("verify");
        assert_eq!(verified.policy, policy);
        let old: OldPolicy = serde_json::from_str(&signed.payload_jcs).expect("old reader");
        assert!(old.safesearch.block_image_search);

        for (from, to) in [
            (
                r#""hide_unknown_site_images":true"#,
                r#""hide_unknown_site_images":false"#.to_owned(),
            ),
            (&*"a".repeat(64), "b".repeat(64)),
        ] {
            let payload_jcs = signed.payload_jcs.replace(from, &to);
            assert_ne!(payload_jcs, signed.payload_jcs);
            let tampered = SignedEnvelope {
                payload_jcs,
                ..signed.clone()
            };
            assert!(matches!(
                verify_policy(&tampered, keypair.public_key()),
                Err(CryptoError::InvalidSignature)
            ));
        }
    }

    #[test]
    fn a_later_answer_has_a_name_of_its_own() {
        let names = [
            (PictureHost::Known, "known"),
            (PictureHost::Approved, "approved"),
            (PictureHost::Unknown, "unknown"),
            (PictureHost::ListMissing, "list_missing"),
        ];
        for (answer, name) in names {
            assert_eq!(serde_json::to_value(answer).expect("json"), json!(name));
        }
    }
}
