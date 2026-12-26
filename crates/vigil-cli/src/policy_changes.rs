//! What a policy changes compared with the one it replaces.

use std::cmp::Ordering;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde_json::Value;
use vigil_core::{
    ChangeEffect, PolicyBundle, SignedEnvelope, check_policy_version_step, policy_changes,
    unknown_settings,
};

use crate::parse_policy_file;

/// A policy and the settings in its file that this version does not know.
pub(crate) struct ReadPolicy {
    pub(crate) policy: PolicyBundle,
    unknown: Vec<String>,
}

impl ReadPolicy {
    /// The settings that this version does not know, to print, or `None`.
    pub(crate) fn unknown_names(&self) -> Option<String> {
        (!self.unknown.is_empty()).then(|| self.unknown.join(", ").escape_debug().to_string())
    }
}

/// Read a policy file, or the policy in a signed envelope without checking its signature.
pub(crate) fn read(path: &Path) -> Result<ReadPolicy, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read policy {}: {e}", path.display()))?;
    parse(path, &text)
}

/// Read `text`, the content of the file at `path`.
pub(crate) fn parse(path: &Path, text: &str) -> Result<ReadPolicy, String> {
    let (policy, written) = match serde_json::from_str::<SignedEnvelope>(text) {
        Ok(envelope) => serde_json::from_str(&envelope.payload_jcs)
            .and_then(|policy| Ok((policy, serde_json::from_str(&envelope.payload_jcs)?)))
            .map_err(|e| format!("{} does not hold a signed policy: {e}", path.display()))?,
        Err(_) => (
            parse_policy_file(path, text)?,
            parse_policy_file::<Value>(path, text)?,
        ),
    };
    Ok(ReadPolicy {
        unknown: unknown_settings(&written, &policy),
        policy,
    })
}

/// The changes as text to print, what is loosened first.
pub(crate) fn describe(old: &ReadPolicy, new: &ReadPolicy) -> Result<String, String> {
    let changes = policy_changes(&old.policy, &new.policy).map_err(|e| e.to_string())?;
    let (old_version, new_version) = (old.policy.policy_version, new.policy.policy_version);
    let mut text =
        format!("Compared with version {old_version}, version {new_version} of the policy\n");
    let refused = match new_version.cmp(&old_version) {
        Ordering::Less => true,
        Ordering::Equal => old.policy != new.policy,
        Ordering::Greater => false,
    };
    if refused {
        text.push_str("  has no higher version, so devices with the old one will refuse it\n");
    }
    if let Err(e) = check_policy_version_step(new_version, Some(old_version)) {
        let _ = writeln!(text, "  will not be accepted by the server: {e}");
    }
    for (which, policy) in [("old", old), ("new", new)] {
        if let Some(names) = policy.unknown_names() {
            let _ = writeln!(
                text,
                "  was not compared in full: this vigilctl does not know these settings of the {which} one: {names}"
            );
        }
    }
    for (effect, heading) in [
        (ChangeEffect::Loosens, "loosens"),
        (
            ChangeEffect::Unclear,
            "changes, with an effect that this comparison cannot tell",
        ),
        (ChangeEffect::Tightens, "tightens"),
    ] {
        let mut lines = changes.iter().filter(|c| c.effect == effect).peekable();
        if lines.peek().is_some() {
            let _ = writeln!(text, "  {heading}:");
        }
        for change in lines {
            let _ = writeln!(text, "    - {}", change.text);
        }
    }
    text.push_str(if changes.is_empty() {
        "  changes nothing that this comparison knows of\n"
    } else {
        "  Not every device enforces every setting: see docs/architecture/platforms.md\n"
    });
    Ok(text)
}
