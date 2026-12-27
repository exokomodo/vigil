//! Tells the moderators of a user when a new version of the rules loosens something.
//!
//! It reads the policy back after it was stored and uses the comparison of [`crate::policy_history`], so the alert and
//! the pages agree. This runs in a task of its own, and publishing neither waits for it nor fails with it.

use std::collections::BTreeSet;
use std::sync::Arc;

use vigil_core::{ChangeEffect, TelemetrySeverity};

use crate::AppState;
use crate::db::PolicyRecord;
use crate::notify::{AlertDetails, AlertMessage, NoticeKind, SEVERAL_DEVICES};
use crate::policy_history::{Outcome, PublishedVersion, published_version};

/// What an alert says about a version.
#[derive(Debug, Default, PartialEq, Eq)]
struct Loosened {
    /// How many different changes loosen something.
    count: usize,
    device_ids: Vec<String>,
    /// Devices for which more may be loosened than the server can tell.
    unknown_device_ids: Vec<String>,
}

/// Compare the stored `policy` in the background and send the alert that it calls for, if any.
pub(crate) fn announce_policy(state: &Arc<AppState>, policy: &PolicyRecord, moderator_id: &str) {
    let state = Arc::clone(state);
    let moderator_id = moderator_id.to_owned();
    let (policy_id, user_id) = (policy.id.clone(), policy.user_id.clone());
    let (version, now) = (policy.version, policy.created_at);
    tokio::spawn(async move {
        let compared = {
            let state = Arc::clone(&state);
            let policy_id = policy_id.clone();
            tokio::task::spawn_blocking(move || published_version(&state, &policy_id)).await
        };
        let found = match compared {
            Ok(Ok(published)) => match loosened(&published) {
                Some(found) => found,
                None => return,
            },
            Ok(Err(error)) => {
                tracing::error!(policy_id, %error, "new policy could not be compared for an alert");
                Loosened::default()
            }
            Err(error) => {
                tracing::error!(policy_id, %error, "new policy could not be compared for an alert");
                Loosened::default()
            }
        };
        let alert = alert(found, &user_id, version, moderator_id, now);
        let _ = state
            .dispatcher
            .dispatch_for_user(&state.db, &user_id, &alert)
            .await;
    });
}

/// `None` if nothing was loosened for any device, as far as the server can tell everything about it.
fn loosened(published: &PublishedVersion) -> Option<Loosened> {
    let mut found = Loosened::default();
    let mut texts = BTreeSet::new();
    let on_devices = published.comparisons.iter();
    for comparison in on_devices.filter(|comparison| !comparison.device_ids.is_empty()) {
        let is_unknown = match &comparison.outcome {
            Outcome::Compared {
                changes,
                not_compared,
            } => {
                let has = |effect| changes.iter().any(|change| change.effect == effect);
                if has(ChangeEffect::Loosens) {
                    found.device_ids.extend_from_slice(&comparison.device_ids);
                    let loosens = changes
                        .iter()
                        .filter(|change| change.effect == ChangeEffect::Loosens);
                    texts.extend(loosens.map(|change| change.text.as_str()));
                }
                !not_compared.is_empty() || has(ChangeEffect::Unclear)
            }
            Outcome::Unreadable | Outcome::TooLong => true,
            Outcome::NoEarlierPolicy | Outcome::NotUsed => false,
        };
        if is_unknown {
            found
                .unknown_device_ids
                .extend_from_slice(&comparison.device_ids);
        }
    }
    found.count = texts.len();
    (!found.device_ids.is_empty() || !found.unknown_device_ids.is_empty()).then_some(found)
}

fn alert(
    found: Loosened,
    user_id: &str,
    version: u64,
    moderator_id: String,
    now: u64,
) -> AlertMessage {
    let kind = if found.device_ids.is_empty() {
        NoticeKind::RulesMayBeLoosened
    } else {
        NoticeKind::RulesLoosened
    };
    let devices: BTreeSet<_> = found
        .device_ids
        .iter()
        .chain(&found.unknown_device_ids)
        .collect();
    let device_id = match devices.first() {
        Some(only) if devices.len() == 1 => (*only).clone(),
        Some(_) => SEVERAL_DEVICES.to_owned(),
        None => "unknown".to_owned(),
    };
    let details = AlertDetails::NewRules {
        moderator_id,
        version,
        loosened: found.count,
        loosened_device_ids: found.device_ids,
        unknown_device_ids: found.unknown_device_ids,
    };
    AlertMessage::new(
        TelemetrySeverity::Warn,
        kind,
        device_id,
        user_id,
        now,
        &details,
    )
}
