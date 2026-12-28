//! The compiled blocklist that a policy names, as base64 in a request or in a file, and which denied categories it blocks.

use std::ffi::c_char;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use vigil_core::{
    Blocklist, CategoriesConfig, CategoryReport, PolicyBundle, PolicyEvaluator, TamperEventKind,
    TelemetrySeverity,
};

use crate::{BASE64_STANDARD, FfiError, requests, run_ffi_json};

/// The last list that was read from a file. Reading and checking one takes far longer than a decision.
///
/// This is no state that a caller could notice: a list is used again only for the digest that it was checked
/// against, so the answer is the one that reading the file would have given.
static LAST_READ: Mutex<Option<Arc<Blocklist>>> = Mutex::new(None);

/// Where a request has its list, if anywhere.
#[derive(Clone, Copy)]
pub(crate) struct GivenList<'a> {
    pub b64: Option<&'a str>,
    pub path: Option<&'a Path>,
}

impl GivenList<'_> {
    /// The list for a decision about `asked`. One that cannot be used is an error, unless `asked` stays open
    /// without it.
    pub(crate) fn for_domain(
        self,
        asked: &str,
        evaluator: &PolicyEvaluator,
    ) -> Result<Option<Arc<Blocklist>>, String> {
        match self.load(&evaluator.policy().categories) {
            Err(_) if evaluator.stays_open_without_blocklist(asked) => Ok(None),
            list => list,
        }
    }

    fn load(self, categories: &CategoriesConfig) -> Result<Option<Arc<Blocklist>>, String> {
        if let Some(b64) = self.b64.map(str::trim).filter(|b64| !b64.is_empty()) {
            let bytes = BASE64_STANDARD
                .decode(b64)
                .map_err(|e| format!("invalid base64 lists.blk: {e}"))?;
            let list = Blocklist::parse(bytes).map_err(|e| format!("invalid lists.blk: {e}"))?;
            if let Some(expected) = &categories.list_bundle_sha256 {
                list.view()
                    .verify_expected_sha256(expected)
                    .map_err(|e| e.to_string())?;
            }
            return Ok(Some(Arc::new(list)));
        }
        let (Some(path), Some(expected)) = (self.path, categories.required_list()) else {
            return Ok(None);
        };
        let mut last = LAST_READ.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(list) = last.as_ref()
            && list.view().verify_expected_sha256(expected).is_ok()
        {
            return Ok(Some(Arc::clone(list)));
        }
        match read_list(path, expected) {
            Ok(read) => {
                let read = Arc::new(read);
                *last = Some(Arc::clone(&read));
                Ok(Some(read))
            }
            // Like no list at all: the decision says that it is missing.
            Err(err) if err.code == Some("missing") => Ok(None),
            Err(err) => Err(err.message),
        }
    }
}

/// Read the list at `path`, and accept it only if its digest is `expected_sha256`.
fn read_list(path: &Path, expected_sha256: &str) -> Result<Blocklist, FfiError> {
    let bytes = std::fs::read(path).map_err(|e| {
        let code = if e.kind() == io::ErrorKind::NotFound {
            "missing"
        } else {
            "unreadable"
        };
        FfiError::new(code, &format!("the list cannot be read: {}", e.kind()))
    })?;
    let list = Blocklist::parse(bytes).map_err(|e| FfiError::new("damaged", &e))?;
    list.view()
        .verify_expected_sha256(expected_sha256)
        .map_err(|e| FfiError::new("different", &e))?;
    Ok(list)
}

/// JSON request payload for `vigil_ffi_verify_blocklist_file`. Every field is required.
#[derive(Debug, Deserialize)]
pub(crate) struct VerifyBlocklistFileRequest {
    path: PathBuf,
    /// `list_to_fetch`, as `vigil_ffi_verify_policy` returned it.
    expected_sha256: String,
}

/// JSON response data for `vigil_ffi_verify_blocklist_file`.
#[derive(Debug, Serialize)]
pub(crate) struct VerifyBlocklistFileResponse {
    entry_count: usize,
}

pub(crate) fn handle_verify_blocklist_file(
    req: &VerifyBlocklistFileRequest,
) -> Result<VerifyBlocklistFileResponse, FfiError> {
    let list = read_list(&req.path, &req.expected_sha256)?;
    Ok(VerifyBlocklistFileResponse {
        entry_count: list.view().entry_count(),
    })
}

/// JSON request payload for `vigil_ffi_check_categories`.
#[derive(Debug, Deserialize)]
struct CheckCategoriesRequest {
    /// The policy in force.
    policy: PolicyBundle,
    /// The list that the device uses for it. Left out if there is none.
    #[serde(default)]
    lists_blk_path: Option<PathBuf>,
    /// `tamper_metadata` of the last report, as the device saved it. Left out if there is none.
    #[serde(default)]
    reported: Option<CategoryReport>,
    /// As `vigil_ffi_verify_heartbeat_answer` returned it last.
    reads_category_reports: bool,
}

/// JSON response data for `vigil_ffi_check_categories`. Each is `None` if there is nothing to report now.
#[derive(Debug, Serialize)]
struct CheckCategoriesResponse {
    #[serde(rename = "tamper_kind")]
    kind: Option<TamperEventKind>,
    #[serde(rename = "tamper_severity")]
    severity: Option<TelemetrySeverity>,
    /// To save as `reported` once the event is queued.
    #[serde(rename = "tamper_metadata")]
    metadata: Option<CategoryReport>,
}

requests!(with_policy: CheckCategoriesRequest);

fn handle_check_categories(req: &CheckCategoriesRequest) -> CheckCategoriesResponse {
    let given = GivenList {
        b64: None,
        path: req.lists_blk_path.as_deref(),
    };
    // One that cannot be used is reported as that.
    let list = given.load(&req.policy.categories).ok().flatten();
    let view = list.as_deref().map(Blocklist::view);
    let report = CategoryReport::new(&req.policy, view.as_ref());
    let report = report
        .is_due(req.reported.as_ref(), req.reads_category_reports)
        .then_some(report);
    let kind = report.as_ref().map(CategoryReport::kind);
    CheckCategoriesResponse {
        kind,
        severity: kind.map(|kind| kind.report_rule().min_severity),
        metadata: report,
    }
}

/// Say which denied categories the list of the policy does not block, if that has to be reported now.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `CheckCategoriesRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_check_categories(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| {
        Ok::<_, FfiError>(handle_check_categories(&req))
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use vigil_core::BlocklistBuilder;

    use super::*;
    use crate::tests::call_ffi;

    #[test]
    fn denied_categories_are_reported_once_for_each_policy_and_list() {
        let mut builder = BlocklistBuilder::new();
        builder.add_rule("bets.test", "gambling").expect("rule");
        let bytes = builder.build().expect("build");
        let list = Blocklist::parse(bytes.clone()).expect("parse");
        let digest = list.view().payload_sha256_hex();
        let folder = tempfile::tempdir().expect("folder");
        let path = folder.path().join("list.blk");
        let ask = |digest: Option<&str>, more: Value| {
            let mut request = json!({
                "policy": {
                    "policy_id": "pol_1", "policy_version": 3, "user_id": "usr_1",
                    "issued_at": 1_000, "not_before": 1_000, "expires_at": 9_000,
                    "categories": { "deny": ["adult", "gambling"], "list_bundle_sha256": digest },
                },
                "lists_blk_path": path, "reads_category_reports": true,
            });
            for (name, value) in more.as_object().expect("fields") {
                request[name] = value.clone();
            }
            let answer = call_ffi(vigil_ffi_check_categories, &request);
            assert_eq!(answer["ok"], true);
            answer["data"].clone()
        };
        let nothing =
            json!({ "tamper_kind": null, "tamper_severity": null, "tamper_metadata": null });

        let without = ask(None, json!({}));
        let all = json!(["adult", "gambling"]);
        assert_eq!(without["tamper_kind"], "CATEGORY_NOT_BLOCKED");
        assert_eq!(without["tamper_severity"], "WARN");
        assert_eq!(
            without["tamper_metadata"],
            json!({ "policy_version": 3, "list": "not_named", "not_blocked": all })
        );
        let reported = json!({ "reported": without["tamper_metadata"] });
        assert_eq!(ask(None, reported.clone()), nothing);
        assert_eq!(
            ask(None, json!({ "reads_category_reports": false })),
            nothing
        );

        // No file, and then one that is damaged.
        for is_there in [false, true] {
            if is_there {
                std::fs::write(&path, &bytes[..70]).expect("write");
            }
            let unusable = ask(Some(&digest), reported.clone());
            assert_eq!(unusable["tamper_kind"], "CATEGORIES_CHECKED");
            assert_eq!(unusable["tamper_metadata"]["list"], "unusable");
        }
        std::fs::write(&path, &bytes).expect("write");
        let in_use = ask(Some(&digest), reported);
        assert_eq!(in_use["tamper_kind"], "CATEGORY_NOT_BLOCKED");
        assert_eq!(
            in_use["tamper_metadata"],
            json!({
                "policy_version": 3, "list": "in_use", "not_blocked": ["adult"],
                // It has only a made-up site.
                "incomplete": ["gambling"],
            })
        );
    }

    #[test]
    fn a_request_that_does_not_say_what_the_server_reads_is_refused() {
        let answer = call_ffi(vigil_ffi_check_categories, &json!({ "policy": {} }));
        assert_eq!(answer["ok"], false);
    }
}
