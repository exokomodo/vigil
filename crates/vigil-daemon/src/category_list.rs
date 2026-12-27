//! Loads the compiled lists that the signed policy names: the one for its denied categories (`lists.blk`), and the one
//! of known sites if it blocks every other site.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use uuid::Uuid;
use vigil_core::{
    Blocklist, BlocklistError, CategoryReport, DecisionReason, PolicyBundle, TelemetryEvent,
    is_list_digest, validate_sha256_hex,
};

use crate::state::StateStore;

/// Where `vigil-daemon run` looks for the list unless it is told otherwise.
pub const DEFAULT_CATEGORY_LIST_PATH: &str = "/etc/vigil/lists.blk";

/// Why the list that a policy names cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum CategoryListError {
    /// There is no file, or it cannot be read.
    #[error("the list cannot be read: {0}")]
    Unreadable(#[from] io::Error),

    /// The file is not an intact compiled list.
    #[error("the list is damaged: {0}")]
    Damaged(BlocklistError),

    /// The file is a list, but not the one that the moderator signed.
    #[error("the list is not the one that the policy names: {0}")]
    Different(BlocklistError),
}

impl CategoryListError {
    /// Short name of the problem for the event that reports it.
    #[must_use]
    pub fn problem(&self) -> &'static str {
        match self {
            Self::Unreadable(err) if err.kind() == io::ErrorKind::NotFound => "missing",
            Self::Unreadable(_) => "unreadable",
            Self::Damaged(_) => "damaged",
            Self::Different(_) => "different",
        }
    }
}

/// Read the list at `path`, and accept it only if its digest is `expected_sha256`.
///
/// # Errors
///
/// Returns [`CategoryListError`] if the file cannot be read, is damaged or is another list.
pub fn read_category_list(
    path: &Path,
    expected_sha256: &str,
) -> Result<Blocklist, CategoryListError> {
    check_category_list(fs::read(path)?, expected_sha256)
}

fn check_category_list(
    bytes: Vec<u8>,
    expected_sha256: &str,
) -> Result<Blocklist, CategoryListError> {
    let list = Blocklist::parse(bytes).map_err(CategoryListError::Damaged)?;
    list.view()
        .verify_expected_sha256(expected_sha256)
        .map_err(CategoryListError::Different)?;
    Ok(list)
}

/// What a policy names a list for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListKind {
    /// The sites of the denied categories.
    Categories,
    /// The known sites and helper hosts, for `unlisted_sites` or for hiding pictures.
    KnownSites,
}

impl ListKind {
    const ALL: [Self; 2] = [Self::Categories, Self::KnownSites];

    /// The digest of the list that `policy` cannot be enforced without, if it names one.
    fn digest_in(self, policy: &PolicyBundle) -> Option<&str> {
        match self {
            Self::Categories => policy.categories.required_list(),
            Self::KnownSites => policy.known_sites_list(),
        }
    }

    /// The same digest in lowercase, or `None` if it is not one, because no list can ever have it.
    fn digest_to_fetch(self, policy: &PolicyBundle) -> Option<String> {
        match self {
            Self::Categories => policy.categories.list_to_fetch(),
            Self::KnownSites => {
                let digest = self.digest_in(policy)?;
                is_list_digest(digest).then(|| digest.to_owned())
            }
        }
    }

    /// The event that says that the list of this kind which `policy` names cannot be used, and why.
    pub(crate) fn missing_event(
        self,
        policy: &PolicyBundle,
        problem: &str,
        now_ts: u64,
    ) -> Option<TelemetryEvent> {
        let (decision, reason) = match self {
            Self::Categories => (DecisionReason::BlocklistMissing, "blocklist_missing"),
            Self::KnownSites => (DecisionReason::KnownSitesMissing, "known_sites_missing"),
        };
        let (kind, severity) = decision.tamper_signal()?;
        Some(TelemetryEvent {
            event_id: format!("evt_{}", Uuid::new_v4().simple()),
            ts: now_ts,
            severity,
            kind,
            metadata: serde_json::json!({
                "reason": reason,
                "problem": problem,
                "policy_version": policy.policy_version,
            }),
        })
    }
}

/// The lists that a policy is enforced with. `None` stands for one that it does not name or that cannot be used.
#[derive(Debug, Clone, Default)]
pub struct PolicyLists {
    /// The sites of the denied categories.
    pub categories: Option<Arc<Blocklist>>,
    /// The known sites and helper hosts, for `unlisted_sites` or for hiding pictures.
    pub known_sites: Option<Arc<Blocklist>>,
}

impl PolicyLists {
    const fn of(&mut self, kind: ListKind) -> &mut Option<Arc<Blocklist>> {
        match kind {
            ListKind::Categories => &mut self.categories,
            ListKind::KnownSites => &mut self.known_sites,
        }
    }
}

/// The digest that a policy named for one kind of list and the problem with it, when that was last reported.
type Reported = Option<(String, &'static str)>;

/// The lists that this device can use: a category list that somebody installed, and what the server delivered.
#[derive(Debug)]
pub struct ListFiles {
    path: PathBuf,
    /// The lists that the server delivered last, until they are in use. A policy needs two at most.
    delivered: [Option<Arc<Blocklist>>; 2],
    accepted: PolicyLists,
    /// In the order of [`ListKind::ALL`].
    reported: [Reported; 2],
}

impl ListFiles {
    /// With the category list at `path`, which is not read before a policy names one.
    #[must_use]
    pub const fn new(path: PathBuf) -> Self {
        Self {
            path,
            delivered: [None, None],
            accepted: PolicyLists {
                categories: None,
                known_sites: None,
            },
            reported: [None, None],
        }
    }

    /// Take a list that the server delivered, if its digest is `expected_sha256`.
    ///
    /// # Errors
    ///
    /// Returns [`CategoryListError`] if the bytes are damaged or another list.
    pub fn deliver(
        &mut self,
        bytes: Vec<u8>,
        expected_sha256: &str,
    ) -> Result<(), CategoryListError> {
        let list = Arc::new(check_category_list(bytes, expected_sha256)?);
        self.delivered = [Some(list), self.delivered[0].take()];
        Ok(())
    }

    /// The list with the digest `expected`: one in use, the installed file, one just delivered or one that `store`
    /// kept.
    fn find(
        &self,
        kind: ListKind,
        expected: &str,
        store: Option<&StateStore>,
    ) -> Result<Arc<Blocklist>, CategoryListError> {
        let is_expected =
            |list: &&Arc<Blocklist>| list.view().verify_expected_sha256(expected).is_ok();
        let in_use = [&self.accepted.categories, &self.accepted.known_sites];
        let mut in_memory = in_use.into_iter().chain(&self.delivered).flatten();
        if let Some(list) = in_memory.find(is_expected) {
            return Ok(Arc::clone(list));
        }
        // Only a category list is installed by hand.
        let installed = match kind {
            ListKind::Categories => match read_category_list(&self.path, expected) {
                Ok(list) => return Ok(Arc::new(list)),
                Err(err) => err,
            },
            ListKind::KnownSites => io::Error::from(io::ErrorKind::NotFound).into(),
        };
        let kept = store
            .filter(|_| validate_sha256_hex(expected).is_ok())
            .map(|store| read_category_list(&store.category_list_path(expected.trim()), expected));
        match kept {
            Some(Ok(list)) => Ok(Arc::new(list)),
            // Without a file from the server, what is wrong with the installed one is the problem.
            Some(Err(err)) if err.problem() != "missing" => Err(err),
            _ => Err(installed),
        }
    }

    /// The kinds of the lists that `policy` names and that are not on this device.
    fn missing(&self, policy: &PolicyBundle, store: Option<&StateStore>) -> Vec<ListKind> {
        let is_missing = |kind: &ListKind| {
            let digest = kind.digest_in(policy);
            digest.is_some_and(|expected| self.find(*kind, expected, store).is_err())
        };
        ListKind::ALL.into_iter().filter(is_missing).collect()
    }

    /// Whether every list that `policy` names is on this device. True if it names none.
    #[must_use]
    pub fn is_ready_for(&self, policy: &PolicyBundle, store: Option<&StateStore>) -> bool {
        self.missing(policy, store).is_empty()
    }

    /// Whether `policy` names a list that is not on this device, and each such list could still arrive.
    #[must_use]
    pub fn can_wait_for(&self, policy: &PolicyBundle, store: Option<&StateStore>) -> bool {
        let missing = self.missing(policy, store);
        let can_arrive = |kind: &ListKind| kind.digest_to_fetch(policy).is_some();
        !missing.is_empty() && missing.iter().all(can_arrive)
    }

    /// The first list to fetch for `policy`, with its digest.
    #[must_use]
    pub fn next_to_fetch(
        &self,
        policy: &PolicyBundle,
        store: Option<&StateStore>,
    ) -> Option<(ListKind, String)> {
        let mut missing = self.missing(policy, store).into_iter();
        missing.find_map(|kind| Some((kind, kind.digest_to_fetch(policy)?)))
    }

    /// The lists that `policy` names, without those that cannot be used.
    ///
    /// A list that was accepted stays in memory, so a file is read again only for another digest or
    /// after a problem. The events report the problems, each once until it changes or ends.
    pub fn load(
        &mut self,
        policy: &PolicyBundle,
        store: Option<&StateStore>,
        now_ts: u64,
    ) -> (PolicyLists, Vec<TelemetryEvent>) {
        let mut found = PolicyLists::default();
        let mut events = Vec::new();
        for (slot, kind) in ListKind::ALL.into_iter().enumerate() {
            let Some(expected) = kind.digest_in(policy) else {
                self.reported[slot] = None;
                continue;
            };
            match self.find(kind, expected, store) {
                Ok(list) => {
                    let is_same = |used: &Arc<Blocklist>| Arc::ptr_eq(used, &list);
                    if !self.accepted.of(kind).as_ref().is_some_and(is_same) {
                        let entries = list.view().entry_count();
                        tracing::info!(?kind, entries, "loaded a list of the policy");
                    }
                    // A list for a policy that still waits stays.
                    for delivered in &mut self.delivered {
                        drop(delivered.take_if(|delivered| Arc::ptr_eq(delivered, &list)));
                    }
                    self.reported[slot] = None;
                    *found.of(kind) = Some(list);
                }
                Err(err) => events.extend(self.report(slot, policy, expected, &err, now_ts)),
            }
        }
        self.accepted = found.clone();
        (found, events)
    }

    /// Which denied categories of `policy` have no effect with the list that was last accepted for it.
    #[must_use]
    pub fn check_categories(&self, policy: &PolicyBundle) -> CategoryReport {
        let list = self.accepted.categories.as_deref().map(Blocklist::view);
        CategoryReport::new(policy, list.as_ref())
    }

    /// Report the problem `err` with the list in `slot` of [`ListKind::ALL`], unless that was done.
    fn report(
        &mut self,
        slot: usize,
        policy: &PolicyBundle,
        expected: &str,
        err: &CategoryListError,
        now_ts: u64,
    ) -> Option<TelemetryEvent> {
        let kind = ListKind::ALL[slot];
        let problem = (expected.to_owned(), err.problem());
        if self.reported[slot].as_ref() == Some(&problem) {
            return None;
        }
        self.reported[slot] = Some(problem);
        tracing::error!(
            ?kind,
            path = %self.path.display(),
            error = %err,
            "a list of the policy cannot be used; every domain that no other rule decides is blocked"
        );
        kind.missing_event(policy, err.problem(), now_ts)
    }
}

/// The digests of the lists that `policy` names, in lowercase, without what is no digest.
pub(crate) fn digests_of(policy: &PolicyBundle) -> Vec<String> {
    let kinds = ListKind::ALL.into_iter();
    kinds
        .filter_map(|kind| kind.digest_to_fetch(policy))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use vigil_core::{
        BlocklistBuilder, StarterProfileKind, TamperEventKind, TelemetrySeverity, UnlistedSites,
        UnlistedSitesMode, build_starter_policy,
    };

    fn list(domain: &str) -> (Vec<u8>, String) {
        let mut builder = BlocklistBuilder::new();
        builder.add_rule(domain, "adult").expect("rule");
        let bytes = builder.build().expect("build");
        let list = Blocklist::parse(bytes.clone()).expect("parse");
        (bytes, list.view().payload_sha256_hex())
    }

    fn policy(digest: Option<&str>) -> PolicyBundle {
        let mut policy =
            build_starter_policy(StarterProfileKind::Standard, "pol", "usr", None, 0, 30);
        policy.categories.deny = vec!["adult".to_owned()];
        policy.categories.list_bundle_sha256 = digest.map(str::to_owned);
        policy
    }

    /// The category list that is loaded, and the only event.
    fn load(
        files: &mut ListFiles,
        policy: &PolicyBundle,
        now_ts: u64,
    ) -> (Option<Arc<Blocklist>>, Option<TelemetryEvent>) {
        let (lists, mut events) = files.load(policy, None, now_ts);
        assert!(lists.known_sites.is_none() && events.len() < 2);
        (lists.categories, events.pop())
    }

    #[test]
    fn only_the_intact_list_that_the_policy_names_is_accepted() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("lists.blk");
        let (good, digest) = list("*.adult.test");
        let (other, _) = list("weaker.test");
        let mut damaged = good.clone();
        *damaged.last_mut().expect("byte") ^= 1;

        let problem = |path: &Path| {
            read_category_list(path, &digest)
                .expect_err("refuse")
                .problem()
        };
        assert_eq!(problem(&path), "missing");
        assert_eq!(problem(tmp.path()), "unreadable");
        for (bytes, expected) in [
            (&other[..], "different"),
            (&damaged, "damaged"),
            (&good[..good.len() - 1], "damaged"),
            (&good[..10], "damaged"),
            (b"", "damaged"),
        ] {
            fs::write(&path, bytes).expect("write");
            assert_eq!(problem(&path), expected);
        }
        fs::write(&path, &good).expect("write");
        assert!(read_category_list(&path, &digest.to_uppercase()).is_ok());
    }

    #[test]
    fn a_problem_is_reported_once_until_it_changes_or_ends() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("lists.blk");
        let (good, digest) = list("*.adult.test");
        let (other, other_digest) = list("other.test");
        let named = policy(Some(&digest));
        let mut file = ListFiles::new(path.clone());

        let (loaded, event) = load(&mut file, &named, 7);
        assert!(loaded.is_none());
        let event = event.expect("event");
        assert_eq!(event.kind, TamperEventKind::FirewallRuleTamper);
        assert_eq!(event.severity, TelemetrySeverity::HighTamper);
        assert_eq!(event.ts, 7);
        assert_eq!(event.metadata["reason"], "blocklist_missing");
        assert_eq!(event.metadata["problem"], "missing");
        assert!(load(&mut file, &named, 8).1.is_none());

        fs::write(&path, &other).expect("write");
        let (loaded, event) = load(&mut file, &named, 9);
        assert!(loaded.is_none());
        assert_eq!(event.expect("event").metadata["problem"], "different");

        fs::write(&path, &good).expect("write");
        let (loaded, event) = load(&mut file, &named, 10);
        assert!(loaded.is_some() && event.is_none());

        fs::remove_file(&path).expect("remove");
        assert!(load(&mut file, &named, 11).0.is_some());
        let (loaded, event) = load(&mut file, &policy(Some(&other_digest)), 12);
        assert!(loaded.is_none() && event.is_some());
        let (loaded, event) = load(&mut file, &named, 13);
        assert!(loaded.is_none() && event.is_some());
    }

    #[test]
    fn a_policy_that_needs_no_list_loads_and_reports_nothing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("lists.blk");
        let (good, digest) = list("adult.test");
        fs::write(&path, good).expect("write");
        let mut denies_nothing = policy(Some(&digest));
        denies_nothing.categories.deny.clear();
        for policy in [policy(None), denies_nothing] {
            let (loaded, event) = load(&mut ListFiles::new(path.clone()), &policy, 1);
            assert!(loaded.is_none() && event.is_none());
        }
    }

    fn policy_with_both(categories: &str, known_sites: &str) -> PolicyBundle {
        let mut policy = policy(Some(categories));
        policy.unlisted_sites = Some(UnlistedSites {
            mode: UnlistedSitesMode::KnownSites,
            list_sha256: known_sites.to_owned(),
            starts_at: None,
            part_hosts: Vec::new(),
            step_hosts: Vec::new(),
        });
        policy
    }

    #[test]
    fn a_policy_waits_for_both_lists_unless_one_can_never_arrive() {
        let ((adult, adult_digest), (sites, sites_digest)) = (list("adult.test"), list("a.test"));
        let mut files = ListFiles::new(PathBuf::new());
        let named = policy_with_both(&adult_digest, &sites_digest);
        let fetch = |files: &ListFiles, policy| files.next_to_fetch(policy, None);
        assert_eq!(
            fetch(&files, &named),
            Some((ListKind::Categories, adult_digest.clone()))
        );
        assert!(files.can_wait_for(&named, None) && !files.is_ready_for(&named, None));

        let hopeless = policy_with_both("newest", &sites_digest);
        assert!(!files.can_wait_for(&hopeless, None));
        let known_sites = Some((ListKind::KnownSites, sites_digest.clone()));
        assert_eq!(fetch(&files, &hopeless), known_sites);

        // Without a directory to keep them in, both stay in memory, also while another policy is in force.
        files.deliver(adult, &adult_digest).expect("deliver");
        assert_eq!(fetch(&files, &named), known_sites);
        let in_force = policy(Some(&adult_digest));
        assert_eq!(files.load(&in_force, None, 1).1, []);
        files.deliver(sites, &sites_digest).expect("deliver");
        assert_eq!(files.load(&in_force, None, 2).1, []);
        assert!(files.is_ready_for(&named, None));
        assert_eq!(fetch(&files, &named), None);
        let (lists, events) = files.load(&named, None, 3);
        assert!(lists.categories.is_some() && lists.known_sites.is_some());
        assert_eq!(events, []);
    }

    #[test]
    fn a_policy_that_only_hides_pictures_waits_for_its_list_too() {
        let (sites, digest) = list("a.test");
        let mut files = ListFiles::new(PathBuf::new());
        let mut hiding = policy(None);
        hiding.safesearch.known_sites_sha256 = Some(digest.clone());
        assert!(files.is_ready_for(&hiding, None), "nothing uses it");
        hiding.safesearch.hide_unknown_site_images = true;
        let wanted = Some((ListKind::KnownSites, digest.clone()));
        assert_eq!(files.next_to_fetch(&hiding, None), wanted);
        assert!(files.can_wait_for(&hiding, None));
        files.deliver(sites, &digest).expect("deliver");
        let (lists, events) = files.load(&hiding, None, 1);
        assert!(lists.known_sites.is_some() && events.is_empty());

        // Nothing can have this one, so the policy does not wait for it.
        hiding.safesearch.known_sites_sha256 = Some("A".repeat(64));
        assert!(!files.can_wait_for(&hiding, None));
        assert_eq!(files.next_to_fetch(&hiding, None), None);
        let (lists, events) = files.load(&hiding, None, 2);
        assert!(lists.known_sites.is_none());
        assert_eq!(events[0].metadata["reason"], "known_sites_missing");
    }

    #[test]
    fn each_list_is_reported_on_its_own() {
        let ((adult, adult_digest), (_, sites_digest)) = (list("adult.test"), list("a.test"));
        let mut files = ListFiles::new(PathBuf::new());
        let named = policy_with_both(&adult_digest, &sites_digest);
        let reasons = |events: Vec<TelemetryEvent>| {
            let events = events.into_iter();
            Vec::from_iter(events.map(|event| event.metadata["reason"].clone()))
        };
        let reported = reasons(files.load(&named, None, 1).1);
        assert_eq!(reported, ["blocklist_missing", "known_sites_missing"]);
        files.deliver(adult, &adult_digest).expect("deliver");
        assert_eq!(files.load(&named, None, 2).1, []);
        let (_, other_digest) = list("b.test");
        let changed = policy_with_both(&adult_digest, &other_digest);
        let reported = reasons(files.load(&changed, None, 3).1);
        assert_eq!(reported, ["known_sites_missing"]);
    }
}
