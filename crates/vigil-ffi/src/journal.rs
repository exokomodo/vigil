//! The device journal, for a caller that stores its text. The rules are in `vigil_core::kept_journal`.
//!
//! Every function takes the text that the caller saved last and checks all of it. What it returns as `journal`
//! has to be saved in place of that.

use std::ffi::c_char;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use vigil_core::{
    DevicePublicKey, JournalDraft, JournalError, JournalRecord, KeptJournal, KeptJournalError,
    journal_signing_message,
};

use crate::device::{decode_b64, json_b64};
use crate::{BASE64_STANDARD, FfiError, requests, run_ffi_json, unreadable_json};
use base64::Engine as _;

const JOURNAL_PATH: &str = "/api/v1/journal";

impl From<KeptJournalError> for FfiError {
    fn from(err: KeptJournalError) -> Self {
        Self::new("journal_unusable", &err)
    }
}

impl From<JournalError> for FfiError {
    fn from(err: JournalError) -> Self {
        Self::new("entry_refused", &err)
    }
}

/// The journal of a device, in each request.
#[derive(Debug, Deserialize)]
struct Kept {
    /// The text that was saved last. Left out if there never was one.
    #[serde(default)]
    journal: Option<String>,
    device_id: String,
    device_pk_b64: String,
}

impl Kept {
    fn read(&self) -> Result<(KeptJournal, DevicePublicKey), FfiError> {
        let key = DevicePublicKey::from_base64url(&self.device_pk_b64)?;
        let text = match self.journal.as_deref() {
            None => "",
            // A journal always has a first line, so this one was lost.
            Some("") => return Err(KeptJournalError::Header.into()),
            Some(text) => text,
        };
        Ok((KeptJournal::parse(text, &self.device_id, &key)?, key))
    }
}

/// JSON request payload for `vigil_ffi_prepare_journal_entries`.
#[derive(Debug, Deserialize)]
struct PrepareJournalEntriesRequest {
    #[serde(flatten)]
    kept: Kept,
    /// As JSON values, so that an error does not quote them.
    records: Vec<serde_json::Value>,
    /// The wall clock of the device, in seconds.
    ts: u64,
    /// Above this size, usage samples that were never sent are merged.
    max_bytes: u64,
}

/// JSON response data for `vigil_ffi_prepare_journal_entries`.
#[derive(Debug, Serialize)]
struct PrepareJournalEntriesResponse {
    /// To pass on as it is.
    draft_json: String,
    /// What the device key has to sign, one signature for each.
    messages_b64: Vec<String>,
}

/// JSON request payload for `vigil_ffi_finish_journal_entries`.
#[derive(Debug, Deserialize)]
struct FinishJournalEntriesRequest {
    /// The same as for the draft.
    #[serde(flatten)]
    kept: Kept,
    draft_json: String,
    signatures_b64: Vec<String>,
}

/// JSON response data for `vigil_ffi_finish_journal_entries`.
#[derive(Debug, Serialize)]
struct FinishJournalEntriesResponse {
    /// To save before anything is sent.
    journal: String,
}

/// JSON request payload for `vigil_ffi_next_journal_upload`.
#[derive(Debug, Deserialize)]
struct NextJournalUploadRequest {
    #[serde(flatten)]
    kept: Kept,
}

/// JSON response data for `vigil_ffi_next_journal_upload`.
#[derive(Debug, Serialize)]
struct NextJournalUploadResponse {
    /// To save before the body is sent.
    journal: String,
    /// `null` if nothing waits.
    upload: Option<JournalUpload>,
}

#[derive(Debug, Serialize)]
struct JournalUpload {
    path: &'static str,
    body_b64: String,
    last_seq: u64,
}

/// JSON request payload for `vigil_ffi_settle_journal_upload`.
#[derive(Debug, Deserialize)]
struct SettleJournalUploadRequest {
    #[serde(flatten)]
    kept: Kept,
    /// The `last_seq` of the upload.
    last_seq: u64,
    /// The HTTP status of the answer.
    status: u16,
    /// The body of the answer, whatever it is.
    #[serde(default)]
    answer: String,
}

/// JSON response data for `vigil_ffi_settle_journal_upload`.
#[derive(Debug, Serialize)]
struct SettleJournalUploadResponse {
    journal: String,
    /// Whether the server has the whole upload, so that the next one can go out.
    complete: bool,
}

requests!(
    without_policy: PrepareJournalEntriesRequest, FinishJournalEntriesRequest, NextJournalUploadRequest,
        SettleJournalUploadRequest,
);

fn handle_prepare(
    req: PrepareJournalEntriesRequest,
) -> Result<PrepareJournalEntriesResponse, FfiError> {
    let (journal, _) = req.kept.read()?;
    let records = req
        .records
        .into_iter()
        .map(serde_json::from_value)
        .collect::<Result<Vec<JournalRecord>, _>>()
        .map_err(|_| "a record is missing a field or has a wrong value".to_owned())?;
    let draft = journal.draft(records, req.ts, req.max_bytes)?;
    let messages_b64 = draft
        .bodies()
        .iter()
        .map(|body| Ok(BASE64_STANDARD.encode(journal_signing_message(body)?)))
        .collect::<Result<_, FfiError>>()?;
    Ok(PrepareJournalEntriesResponse {
        draft_json: serde_json::to_string(&draft).map_err(|e| e.to_string())?,
        messages_b64,
    })
}

fn handle_finish(
    req: &FinishJournalEntriesRequest,
) -> Result<FinishJournalEntriesResponse, FfiError> {
    let (mut journal, key) = req.kept.read()?;
    let draft: JournalDraft =
        serde_json::from_str(&req.draft_json).map_err(|e| unreadable_json(&e))?;
    let signatures = req
        .signatures_b64
        .iter()
        .map(|signature| Ok(URL_SAFE_NO_PAD.encode(decode_b64("signatures_b64", signature)?)))
        .collect::<Result<Vec<_>, FfiError>>()?;
    journal.accept(draft, &signatures, &key)?;
    Ok(FinishJournalEntriesResponse {
        journal: journal.text()?,
    })
}

fn handle_next_upload(
    req: &NextJournalUploadRequest,
) -> Result<NextJournalUploadResponse, FfiError> {
    let (mut journal, _) = req.kept.read()?;
    let entries = journal.next_upload();
    let upload = match entries.last() {
        None => None,
        Some(last) => Some(JournalUpload {
            path: JOURNAL_PATH,
            body_b64: json_b64(&serde_json::json!({ "entries": entries }))?,
            last_seq: last.body.seq,
        }),
    };
    if let Some(upload) = &upload {
        journal.mark_sent(upload.last_seq);
    }
    Ok(NextJournalUploadResponse {
        journal: journal.text()?,
        upload,
    })
}

fn handle_settle(
    req: &SettleJournalUploadRequest,
) -> Result<SettleJournalUploadResponse, FfiError> {
    let (mut journal, _) = req.kept.read()?;
    let stored = match req.status {
        // A server without the route.
        404 => {
            journal.start_over();
            None
        }
        200..=299 => serde_json::from_str::<serde_json::Value>(&req.answer)
            .ok()
            .and_then(|answer| answer.get("last_seq")?.as_u64()),
        _ => None,
    };
    if let Some(seq) = stored {
        journal.acknowledge(seq);
    }
    Ok(SettleJournalUploadResponse {
        journal: journal.text()?,
        complete: stored.is_some_and(|seq| seq >= req.last_seq),
    })
}

/// Make journal entries of records, and return what the device key has to sign for them.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `PrepareJournalEntriesRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_prepare_journal_entries(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, handle_prepare)
}

/// Check the signatures, and return the journal with the entries.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `FinishJournalEntriesRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_finish_journal_entries(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_finish(&req))
}

/// Return the oldest entries that the server has not acknowledged, as the body of a request.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `NextJournalUploadRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_next_journal_upload(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_next_upload(&req))
}

/// Take the entries that the server acknowledged out of the journal.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `SettleJournalUploadRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_settle_journal_upload(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_settle(&req))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::call_ffi;
    use serde_json::{Value, json};
    use vigil_core::{DeviceKeypair, JournalChain, verify_journal_entry};

    type Function = unsafe extern "C" fn(*const c_char) -> *mut c_char;

    /// A device that saves its journal, as the Android app does.
    struct Device {
        key: DeviceKeypair,
        journal: Option<String>,
    }

    impl Device {
        fn new() -> Self {
            Self {
                key: DeviceKeypair::generate(),
                journal: None,
            }
        }

        fn call(&self, function: Function, fields: Value) -> Value {
            let mut request = fields;
            request["journal"] = json!(self.journal);
            request["device_id"] = json!("dev");
            request["device_pk_b64"] = json!(self.key.public_key().to_base64url());
            call_ffi(function, &request)
        }

        fn save(&mut self, answer: &Value) -> Value {
            assert_eq!(answer["ok"], true, "{answer}");
            self.journal = Some(answer["data"]["journal"].as_str().expect("text").to_owned());
            answer["data"].clone()
        }

        fn draft(&self, records: &Value, max_bytes: u64) -> Value {
            let fields = json!({ "records": records, "ts": 60, "max_bytes": max_bytes });
            let answer = self.call(vigil_ffi_prepare_journal_entries, fields);
            assert_eq!(answer["ok"], true, "{answer}");
            answer["data"].clone()
        }

        fn signed(&self, draft: &Value, key: &DeviceKeypair) -> Value {
            let messages = draft["messages_b64"].as_array().expect("messages");
            let signatures: Vec<_> = messages
                .iter()
                .map(|message| {
                    let message = BASE64_STANDARD.decode(message.as_str().expect("text"));
                    let signature = key.sign_raw(&message.expect("base64"));
                    BASE64_STANDARD.encode(URL_SAFE_NO_PAD.decode(signature).expect("base64"))
                })
                .collect();
            self.call(
                vigil_ffi_finish_journal_entries,
                json!({ "draft_json": draft["draft_json"], "signatures_b64": signatures }),
            )
        }

        fn append(&mut self, records: &Value, max_bytes: u64) {
            let draft = self.draft(records, max_bytes);
            let answer = self.signed(&draft, &self.key.clone());
            self.save(&answer);
        }

        fn upload(&mut self) -> Option<(u64, Vec<Value>)> {
            let answer = self.call(vigil_ffi_next_journal_upload, json!({}));
            let upload = self.save(&answer)["upload"].clone();
            let body = BASE64_STANDARD.decode(upload["body_b64"].as_str()?);
            let body: Value = serde_json::from_slice(&body.expect("base64")).expect("json");
            assert_eq!(upload["path"], "/api/v1/journal");
            let entries = body["entries"].as_array().expect("entries").clone();
            Some((upload["last_seq"].as_u64().expect("seq"), entries))
        }

        fn settle(&mut self, last_seq: u64, status: u16, answer: &str) -> bool {
            let fields = json!({ "last_seq": last_seq, "status": status, "answer": answer });
            let answer = self.call(vigil_ffi_settle_journal_upload, fields);
            self.save(&answer)["complete"] == true
        }
    }

    fn tick(uptime: u64) -> Value {
        json!({ "type": "heartbeat_tick", "monotonic_uptime_sec": uptime })
    }

    fn usage(seconds: u64) -> Value {
        json!({ "type": "usage_sample", "usage": { "records": [
            { "start_unix_ts": 3_600, "utc_offset_min": 0, "foreground_seconds": seconds, "attributes": {} },
        ] } })
    }

    fn tamper() -> Value {
        json!({ "type": "tamper_event", "event": {
            "event_id": "evt_1", "ts": 1, "severity": "WARN", "kind": "BYPASS_DOH_ATTEMPT", "metadata": { "share": 0.5 },
        } })
    }

    #[test]
    fn entries_are_chained_sent_in_order_and_kept_until_the_server_has_them() {
        let mut device = Device::new();
        device.append(&json!([tamper(), usage(5), tick(1)]), 1 << 20);
        device.append(&json!([tick(2)]), 1 << 20);
        let (last_seq, entries) = device.upload().expect("upload");
        assert_eq!(last_seq, 4);
        let mut chain = JournalChain::genesis("dev");
        for entry in &entries {
            let entry = verify_journal_entry(entry, device.key.public_key()).expect("verifies");
            chain.push(&entry).expect("follows");
        }
        assert_eq!(chain.last_seq(), 4);

        for (status, answer) in [(500, ""), (409, ""), (200, "<"), (200, "{}")] {
            assert!(!device.settle(4, status, answer));
            assert_eq!(device.upload().expect("again").1, entries);
        }
        assert!(!device.settle(4, 200, r#"{"last_seq":3}"#));
        device.append(&json!([tick(3)]), 1 << 20);
        let (last_seq, rest) = device.upload().expect("rest");
        assert_eq!(rest[0], entries[3]);
        assert_eq!((last_seq, rest.len()), (5, 2));
        assert!(device.settle(5, 200, r#"{"last_seq":5}"#));
        assert_eq!(device.upload(), None);
    }

    #[test]
    fn unsent_usage_is_merged_above_the_limit_and_nothing_else_is() {
        let mut device = Device::new();
        for seconds in 1..=3 {
            device.append(&json!([tamper(), usage(seconds), tick(seconds)]), 1 << 20);
        }
        device.append(&json!([usage(4)]), 100);
        let (_, entries) = device.upload().expect("upload");
        let kept: Vec<_> = entries.iter().map(|e| e["record"].clone()).collect();
        let bare = |n| [tamper(), tick(n)];
        let mut expected: Vec<_> = (1..=3).flat_map(bare).collect();
        expected.push(kept[6].clone());
        assert_eq!(kept, expected);
        assert_eq!(kept[6]["usage"]["records"][0]["foreground_seconds"], 4);
    }

    #[test]
    fn a_server_without_a_journal_gets_a_new_one_from_the_first_entry() {
        let mut device = Device::new();
        device.append(&json!([tick(1), tick(2)]), 1 << 20);
        device.upload().expect("upload");
        assert!(!device.settle(2, 404, ""));
        assert_eq!(device.upload(), None);
        device.append(&json!([tick(3)]), 1 << 20);
        assert_eq!(device.upload().expect("upload").0, 1);

        // One that acknowledged entries has them, so these stay.
        assert!(device.settle(1, 200, r#"{"last_seq":1}"#));
        device.append(&json!([tick(4)]), 1 << 20);
        let waiting = device.upload();
        assert!(!device.settle(2, 404, ""));
        assert_eq!(device.upload(), waiting);
    }

    #[test]
    fn a_stranger_s_signature_a_changed_journal_and_a_bad_record_are_refused() {
        let mut device = Device::new();
        device.append(&json!([tick(1)]), 1 << 20);
        let draft = device.draft(&json!([tick(2)]), 1 << 20);
        let answer = device.signed(&draft, &DeviceKeypair::generate());
        assert_eq!(
            (&answer["ok"], &answer["code"]),
            (&json!(false), &json!("entry_refused"))
        );
        let mut none = draft.clone();
        none["messages_b64"] = json!([]);
        assert_eq!(device.signed(&none, &device.key)["ok"], false);

        let secret = json!([{ "type": "a secret" }]);
        let fields = json!({ "records": secret, "ts": 1, "max_bytes": 1 });
        let answer = device.call(vigil_ffi_prepare_journal_entries, fields);
        assert_eq!(answer["ok"], false);
        assert!(!answer.to_string().contains("secret"), "{answer}");

        let text = device.journal.clone().expect("journal");
        for damaged in [
            text.replace("\"ts\":60", "\"ts\":61"),
            String::new(),
            "x".to_owned(),
        ] {
            device.journal = Some(damaged);
            for (function, fields) in [
                (
                    vigil_ffi_prepare_journal_entries as Function,
                    json!({ "records": [], "ts": 1, "max_bytes": 1 }),
                ),
                (
                    vigil_ffi_finish_journal_entries,
                    json!({ "draft_json": draft["draft_json"], "signatures_b64": [] }),
                ),
                (vigil_ffi_next_journal_upload, json!({})),
                (
                    vigil_ffi_settle_journal_upload,
                    json!({ "last_seq": 1, "status": 200 }),
                ),
            ] {
                let answer = device.call(function, fields);
                assert_eq!(answer["code"], "journal_unusable", "{answer}");
                assert_eq!(call_ffi(function, &json!({}))["ok"], false);
            }
        }
    }
}
