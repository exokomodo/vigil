//! The compiled blocklist that a policy names, as base64 in a request or in a file.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use vigil_core::{Blocklist, CategoriesConfig, PolicyEvaluator};

use crate::{BASE64_STANDARD, FfiError};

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
