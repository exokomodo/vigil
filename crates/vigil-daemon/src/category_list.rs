//! Loads the compiled blocklist (`lists.blk`) that the signed policy names for its denied categories.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use uuid::Uuid;
use vigil_core::{
    Blocklist, BlocklistError, CategoryReport, DecisionReason, PolicyBundle, TelemetryEvent,
    validate_sha256_hex,
};

use crate::state::StateStore;

/// Where `vigil-daemon run` looks for the list unless it is told otherwise.
pub const DEFAULT_CATEGORY_LIST_PATH: &str = "/etc/vigil/lists.blk";

/// Why the list that a policy names cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum CategoryListError {
    /// There is no file, or it cannot be read.
    #[error("the category list cannot be read: {0}")]
    Unreadable(#[from] io::Error),

    /// The file is not an intact compiled list.
    #[error("the category list is damaged: {0}")]
    Damaged(BlocklistError),

    /// The file is a list, but not the one that the moderator signed.
    #[error("the category list is not the one that the policy names: {0}")]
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

/// The lists that this device can use: one that somebody installed, and one that the server delivered.
#[derive(Debug)]
pub struct CategoryListFile {
    path: PathBuf,
    /// The list that the server delivered last, until it is in use.
    delivered: Option<Arc<Blocklist>>,
    accepted: Option<Arc<Blocklist>>,
    /// Digest that the policy named and the problem with the file, when that was last reported.
    reported: Option<(String, &'static str)>,
}

impl CategoryListFile {
    /// The list at `path`, which is not read before a policy names one.
    #[must_use]
    pub const fn new(path: PathBuf) -> Self {
        Self {
            path,
            delivered: None,
            accepted: None,
            reported: None,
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
        self.delivered = Some(Arc::new(check_category_list(bytes, expected_sha256)?));
        Ok(())
    }

    /// The list with the digest `expected`: the one in use, the installed file, the one just delivered or
    /// the one that `store` kept.
    fn find(
        &self,
        expected: &str,
        store: Option<&StateStore>,
    ) -> Result<Arc<Blocklist>, CategoryListError> {
        let is_expected =
            |list: &&Arc<Blocklist>| list.view().verify_expected_sha256(expected).is_ok();
        let in_memory = [&self.accepted, &self.delivered];
        if let Some(list) = in_memory.into_iter().flatten().find(is_expected) {
            return Ok(Arc::clone(list));
        }
        let installed = match read_category_list(&self.path, expected) {
            Ok(list) => return Ok(Arc::new(list)),
            Err(err) => err,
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

    /// Whether the list that `policy` names is on this device. True if it names none.
    #[must_use]
    pub fn is_ready_for(&self, policy: &PolicyBundle, store: Option<&StateStore>) -> bool {
        policy
            .categories
            .required_list()
            .is_none_or(|expected| self.find(expected, store).is_ok())
    }

    /// The list that `policy` names, or `None` if it names none or the file cannot be used.
    ///
    /// A list that was accepted stays in memory, so the file is read again only for another digest or
    /// after a problem. The event reports a problem, once until it changes or ends.
    pub fn load(
        &mut self,
        policy: &PolicyBundle,
        store: Option<&StateStore>,
        now_ts: u64,
    ) -> (Option<Arc<Blocklist>>, Option<TelemetryEvent>) {
        let Some(expected) = policy.categories.required_list() else {
            self.accepted = None;
            self.reported = None;
            return (None, None);
        };
        if let Some(list) = &self.accepted
            && list.view().verify_expected_sha256(expected).is_ok()
        {
            return (Some(Arc::clone(list)), None);
        }
        let found = self.find(expected, store);
        self.accepted = None;
        match found {
            Ok(list) => {
                tracing::info!(
                    entries = list.view().entry_count(),
                    "loaded the category list"
                );
                self.delivered = None;
                self.accepted = Some(Arc::clone(&list));
                self.reported = None;
                (Some(list), None)
            }
            Err(err) => (None, self.report(policy, expected, &err, now_ts)),
        }
    }

    /// Which denied categories of `policy` have no effect with the list that was last accepted for it.
    #[must_use]
    pub fn check_categories(&self, policy: &PolicyBundle) -> CategoryReport {
        let list = self.accepted.as_deref().map(Blocklist::view);
        CategoryReport::new(policy, list.as_ref())
    }

    fn report(
        &mut self,
        policy: &PolicyBundle,
        expected: &str,
        err: &CategoryListError,
        now_ts: u64,
    ) -> Option<TelemetryEvent> {
        let problem = (expected.to_owned(), err.problem());
        if self.reported.as_ref() == Some(&problem) {
            return None;
        }
        self.reported = Some(problem);
        tracing::error!(
            path = %self.path.display(),
            error = %err,
            "no usable category list; every domain that no other rule decides is blocked"
        );
        missing_list_event(policy, err.problem(), now_ts)
    }
}

/// The event that says that the list which `policy` names cannot be used, and why.
pub(crate) fn missing_list_event(
    policy: &PolicyBundle,
    problem: &str,
    now_ts: u64,
) -> Option<TelemetryEvent> {
    let (kind, severity) = DecisionReason::BlocklistMissing.tamper_signal()?;
    Some(TelemetryEvent {
        event_id: format!("evt_{}", Uuid::new_v4().simple()),
        ts: now_ts,
        severity,
        kind,
        metadata: serde_json::json!({
            "reason": "blocklist_missing",
            "problem": problem,
            "policy_version": policy.policy_version,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use vigil_core::{
        BlocklistBuilder, StarterProfileKind, TamperEventKind, TelemetrySeverity,
        build_starter_policy,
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
        let mut file = CategoryListFile::new(path.clone());

        let (loaded, event) = file.load(&named, None, 7);
        assert!(loaded.is_none());
        let event = event.expect("event");
        assert_eq!(event.kind, TamperEventKind::FirewallRuleTamper);
        assert_eq!(event.severity, TelemetrySeverity::HighTamper);
        assert_eq!(event.ts, 7);
        assert_eq!(event.metadata["reason"], "blocklist_missing");
        assert_eq!(event.metadata["problem"], "missing");
        assert!(file.load(&named, None, 8).1.is_none());

        fs::write(&path, &other).expect("write");
        let (loaded, event) = file.load(&named, None, 9);
        assert!(loaded.is_none());
        assert_eq!(event.expect("event").metadata["problem"], "different");

        fs::write(&path, &good).expect("write");
        let (loaded, event) = file.load(&named, None, 10);
        assert!(loaded.is_some() && event.is_none());

        fs::remove_file(&path).expect("remove");
        assert!(file.load(&named, None, 11).0.is_some());
        let (loaded, event) = file.load(&policy(Some(&other_digest)), None, 12);
        assert!(loaded.is_none() && event.is_some());
        let (loaded, event) = file.load(&named, None, 13);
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
            let (loaded, event) = CategoryListFile::new(path.clone()).load(&policy, None, 1);
            assert!(loaded.is_none() && event.is_none());
        }
    }
}
