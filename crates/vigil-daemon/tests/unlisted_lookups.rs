//! What the DNS proxy answers under a policy that blocks every site that nobody listed.

use std::sync::Arc;

use async_trait::async_trait;
use vigil_core::{
    Blocklist, BlocklistBuilder, CATEGORY_KNOWN_SITE, CATEGORY_PAGE_PART, CLASS_IN, ClockHealth,
    ClockTamperReason, DnsMessage, DnsRecord, GrantScope, PageHost, PolicyBundle, RCODE_NXDOMAIN,
    StarterProfileKind, TYPE_A, TYPE_AAAA, TYPE_HTTPS, TelemetryCounters, UnlistedSites,
    UnlistedSitesMode, UnlockGrant, build_query, build_starter_policy, extract_alias_targets,
};
use vigil_daemon::category_list::PolicyLists;
use vigil_daemon::learning_week::{Gap, LearningList, NotedName};
use vigil_daemon::{DnsProxy, DnsProxyError, UpstreamResolver};

const NOW: u64 = 1_797_600_000;
const SERVER: &str = "vigil.family.test";
const SEARCH: &str = "www.google.com";
const SEARCH_ANSWER: &str = "forcesafesearch.google.com";

/// Answers with an alias if the first label of the name says so: `to-cdn` leads to `cdn.test`.
struct Aliases;

#[async_trait]
impl UpstreamResolver for Aliases {
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsProxyError> {
        let mut answer = DnsMessage::parse(query)?;
        answer.header.flags |= 0x8080;
        let question = answer.questions[0].clone();
        let target = question.name.split('.').next().and_then(|label| {
            let to = label.strip_prefix("to-")?;
            Some(format!("{to}.test"))
        });
        let (rtype, rdata) = match (target, question.qtype) {
            (None, _) => (question.qtype, vec![0, 1, 0]),
            (Some(target), TYPE_HTTPS) => (TYPE_HTTPS, [vec![0, 1], wire_name(&target)].concat()),
            (Some(target), _) => (5, wire_name(&target)),
        };
        answer.answers = vec![DnsRecord {
            name: question.name,
            rtype,
            rclass: CLASS_IN,
            ttl: 60,
            rdata,
        }];
        Ok(answer.to_bytes()?)
    }
}

fn wire_name(name: &str) -> Vec<u8> {
    let mut wire = Vec::new();
    for label in name.split('.') {
        wire.push(u8::try_from(label.len()).expect("label"));
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    wire
}

fn list(entries: &[(&str, &str)]) -> Arc<Blocklist> {
    let mut builder = BlocklistBuilder::new();
    for (name, category) in entries {
        builder.add_rule(name, category).expect("rule");
    }
    Arc::new(Blocklist::parse(builder.build().expect("build")).expect("parse"))
}

fn known_sites() -> Arc<Blocklist> {
    list(&[
        ("known.test", CATEGORY_KNOWN_SITE),
        ("adult.test", CATEGORY_KNOWN_SITE),
        ("to-cdn.known.test", CATEGORY_KNOWN_SITE),
        ("to-denied.known.test", CATEGORY_KNOWN_SITE),
        ("to-adult.known.test", CATEGORY_KNOWN_SITE),
        ("img.test", CATEGORY_PAGE_PART),
    ])
}

/// A policy with both lists, and the lists.
fn policy_and_lists() -> (PolicyBundle, PolicyLists) {
    let lists = PolicyLists {
        categories: Some(list(&[("adult.test", "adult")])),
        known_sites: Some(known_sites()),
    };
    let digest = |list: &Option<Arc<Blocklist>>| {
        let list = list.as_ref().expect("list");
        list.view().payload_sha256_hex()
    };
    let mut policy =
        build_starter_policy(StarterProfileKind::Standard, "pol", "usr", None, NOW, 30);
    policy.categories.deny = vec!["adult".to_owned()];
    policy.categories.list_bundle_sha256 = Some(digest(&lists.categories));
    policy.domains.allow = vec![
        "approved.test".to_owned(),
        "to-cdn.approved.test".to_owned(),
    ];
    policy.domains.deny = vec!["denied.test".to_owned()];
    policy.unlisted_sites = Some(UnlistedSites {
        mode: UnlistedSitesMode::KnownSites,
        list_sha256: digest(&lists.known_sites),
        starts_at: None,
        part_hosts: Vec::new(),
        step_hosts: Vec::new(),
    });
    (policy, lists)
}

fn proxy(policy: PolicyBundle, lists: PolicyLists) -> DnsProxy {
    let clock = ClockHealth::Verified {
        trusted_now: NOW + 60,
    };
    let proxy = DnsProxy::new(policy.clone(), clock, Arc::new(Aliases)).with_server_host(SERVER);
    proxy.update_policy(policy, Vec::new(), lists);
    proxy
}

async fn ask(proxy: &DnsProxy, name: &str, qtype: u16) -> DnsMessage {
    let query = build_query(7, name, qtype).expect("query");
    let answer = proxy.handle_query(&query, NOW).await.expect("answer");
    DnsMessage::parse(&answer).expect("parse")
}

async fn opens(proxy: &DnsProxy, name: &str) -> bool {
    ask(proxy, name, TYPE_A).await.header.rcode() != RCODE_NXDOMAIN
}

async fn assert_opens(proxy: &DnsProxy, open: &[&str], blocked: &[&str]) {
    for name in open {
        assert!(opens(proxy, name).await, "{name} is blocked");
    }
    for name in blocked {
        assert!(!opens(proxy, name).await, "{name} opens");
    }
}

fn single_use(domain: &str) -> UnlockGrant {
    UnlockGrant {
        grant_id: "grt_once".to_owned(),
        device_id: "dev".to_owned(),
        issued_by_moderator_id: "mod".to_owned(),
        scope: GrantScope::AllowDomain(domain.to_owned()),
        reason: String::new(),
        not_before: NOW,
        expires_at: NOW + 100_000,
        single_use: true,
    }
}

#[tokio::test]
async fn only_known_and_approved_sites_open_whatever_is_asked_about_them() {
    let (mut policy, lists) = policy_and_lists();
    let proxy_of_known = proxy(policy.clone(), lists.clone());
    assert_opens(
        &proxy_of_known,
        &[
            "known.test",
            "approved.test",
            "img.test",
            "988lifeline.org",
            SERVER,
        ],
        &[
            "unlisted.test",
            "sub.known.test",
            "adult.test",
            "denied.test",
            "sub.vigil.family.test",
        ],
    )
    .await;
    for qtype in [TYPE_AAAA, TYPE_HTTPS, 16, 255] {
        let answer = ask(&proxy_of_known, "unlisted.test", qtype).await;
        assert_eq!(answer.header.rcode(), RCODE_NXDOMAIN, "type {qtype}");
        assert_eq!(answer.answers, []);
    }

    policy.unlisted_sites.as_mut().expect("section").mode = UnlistedSitesMode::ApprovedOnly;
    let proxy_of_approved = proxy(policy, lists);
    assert_opens(
        &proxy_of_approved,
        &["approved.test", "img.test", SERVER],
        &["known.test", "unlisted.test"],
    )
    .await;
}

#[tokio::test]
async fn what_a_browser_is_told_about_a_host_fits_its_lookups_and_leaves_no_trace() {
    let (mut policy, lists) = policy_and_lists();
    let proxy = proxy(policy.clone(), lists.clone());
    let mut lasting = single_use("lasting.test");
    lasting.grant_id = "grt_lasting".to_owned();
    lasting.single_use = false;
    proxy.update_grants(vec![single_use("once.test"), lasting]);
    for (host, expected) in [
        ("known.test", PageHost::Site),
        ("approved.test", PageHost::Site),
        ("lasting.test", PageHost::Site),
        (SERVER, PageHost::Site),
        ("img.test", PageHost::Part),
        ("unlisted.test", PageHost::NotListed),
        ("adult.test", PageHost::Denied),
        // The extension itself begins the use of such a grant.
        ("once.test", PageHost::NotListed),
    ] {
        assert_eq!(proxy.page_host(host), Some(expected), "{host}");
    }
    let uses = proxy.grant_ledger().uses();
    assert_eq!(uses.borrow().ends_at("grt_once"), None);
    let (counters, events) = proxy.drain_telemetry();
    assert_eq!(counters, TelemetryCounters::default());
    assert_eq!(events, []);

    proxy.set_lists(PolicyLists::default());
    assert_eq!(proxy.page_host("known.test"), Some(PageHost::ListMissing));
    assert_eq!(proxy.page_host(SERVER), Some(PageHost::Site));
    policy.domains.deny.push(SERVER.to_owned());
    proxy.update_policy(policy.clone(), Vec::new(), lists.clone());
    assert_eq!(proxy.page_host(SERVER), Some(PageHost::Denied));
    policy.unlisted_sites = None;
    proxy.update_policy(policy, Vec::new(), lists);
    assert_eq!(proxy.page_host("unlisted.test"), None);
}

#[tokio::test]
async fn new_grants_and_a_new_policy_keep_the_list_of_known_sites() {
    let (mut policy, lists) = policy_and_lists();
    let proxy = proxy(policy.clone(), lists.clone());
    let mut lasting = single_use("unlisted.test");
    lasting.single_use = false;
    proxy.update_grants(vec![lasting]);
    assert_opens(&proxy, &["known.test", "unlisted.test"], &["other.test"]).await;
    proxy.update_grants(Vec::new());
    assert_opens(&proxy, &["known.test"], &["unlisted.test"]).await;

    policy.domains.deny = vec!["known.test".to_owned()];
    proxy.update_policy(policy, Vec::new(), lists);
    assert_opens(&proxy, &["img.test"], &["known.test", "unlisted.test"]).await;
}

#[tokio::test]
async fn without_a_usable_list_only_what_needs_none_opens() {
    let (policy, lists) = policy_and_lists();
    let without_known = PolicyLists {
        known_sites: None,
        ..lists.clone()
    };
    let another = PolicyLists {
        known_sites: Some(list(&[("unlisted.test", CATEGORY_KNOWN_SITE)])),
        ..lists.clone()
    };
    for unusable in [without_known, another] {
        let proxy = proxy(policy.clone(), unusable);
        assert_opens(
            &proxy,
            &["approved.test", "988lifeline.org", SERVER],
            &["known.test", "img.test", "unlisted.test", "adult.test"],
        )
        .await;
        proxy.set_lists(lists.clone());
        assert_opens(&proxy, &["known.test"], &["unlisted.test"]).await;
        proxy.set_lists(PolicyLists::default());
        assert_opens(&proxy, &["approved.test", SERVER], &["known.test"]).await;
    }

    // Without the category list, nobody can tell whether a known site is in a denied category.
    let without_categories = PolicyLists {
        categories: None,
        ..lists
    };
    let proxy = proxy(policy, without_categories);
    let blocked = ["known.test", "unlisted.test", "to-cdn.known.test"];
    assert_opens(&proxy, &["approved.test", SERVER], &blocked).await;
}

#[tokio::test]
async fn an_unlisted_alias_does_not_block_an_open_site_and_a_denied_one_does() {
    let (policy, lists) = policy_and_lists();
    let proxy = proxy(policy, lists);
    // CNAME for an address, and the target of the record for HTTPS.
    for qtype in [TYPE_A, TYPE_HTTPS] {
        for name in ["to-cdn.known.test", "to-cdn.approved.test"] {
            let answer = ask(&proxy, name, qtype).await;
            let targets = extract_alias_targets(&answer).expect("targets");
            assert_eq!(targets, ["cdn.test"], "{name}");
        }
        for name in [
            "to-denied.known.test",
            "to-adult.known.test",
            // The name that is asked for comes first, whatever it leads to.
            "to-known.unlisted.test",
        ] {
            let answer = ask(&proxy, name, qtype).await;
            assert_eq!(answer.header.rcode(), RCODE_NXDOMAIN, "{name}");
        }
        // An open site that leads to a name does not open that name.
        let answer = ask(&proxy, "cdn.test", qtype).await;
        assert_eq!(answer.header.rcode(), RCODE_NXDOMAIN);
    }
}

#[tokio::test]
async fn the_answer_of_safesearch_opens_only_with_its_search_engine() {
    let (mut policy, lists) = policy_and_lists();
    let proxy = proxy(policy.clone(), lists.clone());
    assert_opens(&proxy, &[], &[SEARCH, SEARCH_ANSWER]).await;

    // A grant that is used once for another site does not open it, and is not used up by it.
    let other = single_use("unlisted.test");
    proxy.update_grants(vec![other]);
    assert_opens(&proxy, &[], &[SEARCH_ANSWER]).await;
    assert_eq!(
        proxy.grant_ledger().uses().borrow().ends_at("grt_once"),
        None
    );

    proxy.update_grants(vec![single_use(SEARCH)]);
    let answer = ask(&proxy, SEARCH, TYPE_A).await;
    let targets = extract_alias_targets(&answer).expect("targets");
    assert_eq!(targets, [SEARCH_ANSWER]);
    assert_opens(&proxy, &[SEARCH_ANSWER], &["unlisted.test"]).await;

    // It closes when the use is over.
    let ends_at = proxy.grant_ledger().uses().borrow().ends_at("grt_once");
    let later = ClockHealth::Verified {
        trusted_now: ends_at.expect("begun") + 1,
    };
    proxy.set_clock_health(later);
    assert_opens(&proxy, &["known.test"], &[SEARCH, SEARCH_ANSWER]).await;

    // An explicit denial of the answer counts more than the grant for the engine.
    policy.domains.deny = vec![SEARCH_ANSWER.to_owned()];
    let proxy = self::proxy(policy, lists);
    proxy.update_grants(vec![single_use(SEARCH)]);
    assert_opens(&proxy, &[SEARCH], &[SEARCH_ANSWER]).await;
}

#[tokio::test]
async fn the_first_week_ends_at_its_time_and_when_the_clock_is_not_trusted() {
    let (mut policy, lists) = policy_and_lists();
    let start = NOW + 3_600;
    policy.unlisted_sites.as_mut().expect("section").starts_at = Some(start);
    let proxy = proxy(policy, lists.clone());
    let before = ClockHealth::Verified {
        trusted_now: start - 1,
    };
    let never_open = ["denied.test", "adult.test"];
    assert_opens(&proxy, &["unlisted.test", "known.test"], &never_open).await;
    proxy.set_lists(PolicyLists {
        known_sites: None,
        ..lists.clone()
    });
    assert_opens(&proxy, &["unlisted.test"], &never_open).await;
    proxy.set_lists(lists);

    for closed in [
        ClockHealth::Verified { trusted_now: start },
        ClockHealth::Tampered {
            reason: ClockTamperReason::WallClockMovedBackwards,
            trusted_now: start - 1,
            detected_wall_ts: NOW,
        },
    ] {
        proxy.set_clock_health(closed);
        assert_opens(&proxy, &["known.test"], &["unlisted.test"]).await;
        proxy.set_clock_health(before);
        assert!(opens(&proxy, "unlisted.test").await);
    }
}

#[tokio::test]
async fn the_learning_week_notes_only_what_blocking_would_change() {
    let (mut policy, lists) = policy_and_lists();
    policy.unlisted_sites.as_mut().expect("section").starts_at = Some(NOW + 1_000);
    let clock = |trusted_now| ClockHealth::Verified { trusted_now };
    let proxy =
        DnsProxy::new(policy.clone(), clock(NOW + 60), Arc::new(Aliases)).with_server_host(SERVER);
    let start = |lists| {
        proxy.learning().follow_policy(&policy, NOW + 60);
        proxy.update_policy(policy.clone(), Vec::new(), lists);
    };
    start(lists);
    // Known bad sites stay blocked, also behind an alias, and SafeSearch stays on.
    assert_opens(
        &proxy,
        &[
            "looked-up.test",
            "to-cdn.example",
            "known.test",
            "approved.test",
            "img.test",
            SERVER,
        ],
        &[
            "denied.test",
            "adult.test",
            "to-denied.example",
            "dns.google",
        ],
    )
    .await;
    let safe = ask(&proxy, SEARCH, TYPE_A).await;
    assert_eq!(
        extract_alias_targets(&safe).expect("targets"),
        [SEARCH_ANSWER]
    );
    for host in [
        "opened.test",
        "known.test",
        "img.test",
        "denied.test",
        SERVER,
    ] {
        let _ = proxy.page_host(host);
    }

    let list = |proxy: &DnsProxy| LearningList::new(&proxy.learning().week().expect("week"), true);
    let names = |noted: &[NotedName]| {
        noted
            .iter()
            .map(|noted| noted.name.clone())
            .collect::<Vec<_>>()
    };
    let found = list(&proxy);
    // A part can only be opened later if the ally approves it.
    assert_eq!(names(&found.sites), ["img.test", "opened.test"]);
    assert_eq!(
        names(&found.lookups),
        ["looked-up.test", "to-cdn.example", SEARCH]
    );
    assert!(found.complete);

    // Nobody can tell without the list, and a clock that is not trusted ends the week.
    start(PolicyLists {
        known_sites: None,
        ..policy_and_lists().1
    });
    assert_opens(&proxy, &["cannot-tell.test"], &[]).await;
    proxy.set_clock_health(ClockHealth::Tampered {
        trusted_now: NOW + 70,
        detected_wall_ts: NOW,
        reason: ClockTamperReason::WallClockMovedBackwards,
    });
    assert_opens(&proxy, &[], &["cannot-tell.test"]).await;
    // The week is over.
    proxy.set_clock_health(clock(NOW + 1_000));
    assert_opens(&proxy, &[], &["late.test"]).await;
    let _ = proxy.page_host("late.test");
    let after = list(&proxy);
    assert_eq!(
        (&after.sites, &after.lookups),
        (&found.sites, &found.lookups)
    );
    assert_eq!(after.gaps, [Gap::ListMissing, Gap::ClockNotTrusted].into());
}
