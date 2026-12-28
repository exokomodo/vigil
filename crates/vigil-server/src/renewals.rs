//! Which rules an ally should sign again: those that end soon or have ended, and once a month those whose list of sites the
//! server has a newer one for.

use std::collections::BTreeSet;

use serde::Serialize;
use vigil_core::PolicyBundle;

use crate::api::ApiError;
use crate::db::{AssignedUserRecord, Database, DeviceRecord, FetchedList, PolicyRecord};

const DAY_SECS: u64 = 86_400;
/// Rules that end sooner than this are to be renewed.
const NEAR_END_SECS: u64 = 30 * DAY_SECS;
/// An ally is not asked again about a newer list before this time since the rules were published.
const ASK_AGAIN_SECS: u64 = 30 * DAY_SECS;

/// Why rules should be signed again. The first that fits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RenewalReason {
    /// This server cannot read when they end.
    Unreadable,
    /// They have ended. Devices keep them, and no new device can join.
    Ended,
    /// They end within 30 days.
    EndsSoon,
    /// They were published 30 days ago or earlier, and the server has made a newer list than the one they name.
    NewerList,
}

/// Rules that a device uses, or that wait for the first one, and that should be signed again.
#[derive(Debug, Serialize)]
pub(crate) struct RulesToRenew {
    user_id: String,
    /// The only device that they are for. `None` for all devices.
    device_id: Option<String>,
    version: u64,
    reason: RenewalReason,
    published_at: u64,
    /// `None` if it cannot be read.
    expires_at: Option<u64>,
    /// When the server made the list that they name. `None` if it did not make it.
    list_made_at: Option<u64>,
    /// When it made the list that would take its place. `None` if there is no newer one.
    newer_list_made_at: Option<u64>,
}

/// The rules to renew of those `users` for whom the ally may act, by when they end.
pub(crate) fn rules_to_renew(
    db: &Database,
    users: &[AssignedUserRecord],
    devices: &[DeviceRecord],
    now: u64,
) -> Result<Vec<RulesToRenew>, ApiError> {
    let lists = db.fetched_lists()?;
    let mut found = Vec::new();
    for user in users.iter().filter(|user| user.role != "viewer") {
        let active: Vec<_> = devices
            .iter()
            .filter(|device| device.user_id == user.id)
            .filter(|device| device.unenrolled_at.is_none() && !device.is_setup_closed())
            .map(|device| Some(device.id.as_str()))
            .collect();
        // Without a device, the rules wait for the first one, which cannot join once they have ended.
        let targets = if active.is_empty() {
            vec![None]
        } else {
            active
        };
        let mut seen = BTreeSet::new();
        for device_id in targets {
            let Some(rules) = db.get_latest_policy(&user.id, device_id)? else {
                continue;
            };
            if seen.insert(rules.id.clone()) {
                found.extend(renewal(rules, &lists, now));
            }
        }
    }
    found.sort_by_key(|rules| rules.expires_at);
    Ok(found)
}

fn renewal(rules: PolicyRecord, lists: &[(FetchedList, bool)], now: u64) -> Option<RulesToRenew> {
    let policy = serde_json::from_str::<PolicyBundle>(&rules.payload_jcs).ok();
    let named = policy
        .as_ref()
        .and_then(|policy| policy.categories.list_to_fetch());
    let list = named.and_then(|digest| lists.iter().find(|(list, _)| list.sha256 == digest));
    let newest = lists.iter().find(|(_, was_replaced)| !was_replaced);
    let newer = newest.filter(|_| list.is_some_and(|(_, was_replaced)| *was_replaced));
    let expires_at = policy.as_ref().map(|policy| policy.expires_at);
    let reason = match expires_at {
        None => RenewalReason::Unreadable,
        Some(end) if end <= now => RenewalReason::Ended,
        Some(end) if end - now < NEAR_END_SECS => RenewalReason::EndsSoon,
        Some(_) if newer.is_some() && now.saturating_sub(rules.created_at) >= ASK_AGAIN_SECS => {
            RenewalReason::NewerList
        }
        Some(_) => return None,
    };
    Some(RulesToRenew {
        user_id: rules.user_id,
        device_id: rules.device_id,
        version: rules.version,
        reason,
        published_at: rules.created_at,
        expires_at,
        list_made_at: list.map(|(list, _)| list.made_at),
        newer_list_made_at: newer.map(|(list, _)| list.made_at),
    })
}
