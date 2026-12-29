//! Repeated alerts of one kind about one device: the first is sent at once, and one message at the end of
//! a fixed window says how many more there were.
//!
//! Only alerts are counted together. Every event is stored, shown and kept in the audit log as it is.

use std::sync::Arc;

use tokio::task::JoinSet;
use vigil_core::{ContentCategory, ContentFinding, TamperEventKind};

use crate::AppState;
use crate::db::{DbError, HeldAlerts, WriteTransaction};
use crate::notify::{AlertDetails, AlertKind, AlertMessage, RepeatedFindings};

/// The kinds that are always counted: one blocked connection each. A program that keeps trying makes many of
/// them without anybody doing anything.
///
/// A content finding is counted too, but only with others of its category and action, and only if it follows
/// the contract. Every other kind says that the protection itself changed, or that a person did something,
/// and is always sent.
pub const GROUPED_KINDS: [TamperEventKind; 4] = [
    TamperEventKind::BypassDohAttempt,
    TamperEventKind::BypassVpnAttempt,
    TamperEventKind::BypassQuicAttempt,
    TamperEventKind::BypassDnsAttempt,
];

/// Count `alert` in the open window of its kind and device, and for a `finding` also of its category and
/// action. Returns whether it is counted, so that it must not be sent. In doubt it is sent.
pub(crate) fn is_counted(
    tx: &WriteTransaction<'_>,
    alert: &AlertMessage,
    finding: Option<&ContentFinding>,
    now: u64,
) -> bool {
    let AlertKind::Event(kind) = alert.kind else {
        return false;
    };
    if finding.is_none() && !GROUPED_KINDS.contains(&kind) {
        return false;
    }
    tx.count_repeated_alert(
        &alert.device_id,
        kind.as_str(),
        finding,
        alert.severity,
        now,
    )
    .unwrap_or_else(|err| {
        tracing::error!(
            device_id = alert.device_id,
            error = %err,
            "an alert could not be counted with others; it is sent on its own"
        );
        false
    })
}

/// Start sending a summary for each window that ended with alerts in it, and again to the channels that an
/// earlier attempt did not reach. The caller need not wait for the tasks.
///
/// # Errors
///
/// Returns [`DbError`] if the windows cannot be read.
pub fn send_summaries(state: &Arc<AppState>) -> Result<JoinSet<()>, DbError> {
    let now = state.clock.now_unix_ts();
    let mut sending = JoinSet::new();
    for held in state.db.claim_alert_summaries(now)? {
        let state = Arc::clone(state);
        sending.spawn(async move {
            if let Err(err) = send_one(&state, &held, now).await {
                tracing::error!(
                    device_id = held.device_id,
                    error = %err,
                    "the result of an alert summary could not be stored; it is sent again"
                );
            }
        });
    }
    Ok(sending)
}

fn details(held: &HeldAlerts) -> AlertDetails {
    let category = held.findings.as_ref().and_then(|findings| {
        let category = ContentCategory::parse(&findings.category);
        if category.is_none() {
            tracing::error!("a count of findings has an unknown category; its message names none");
        }
        category.map(|category| (category, findings))
    });
    match category {
        Some((category, findings)) => AlertDetails::RepeatedFindings(RepeatedFindings {
            category,
            count: held.count,
            from: held.started_at,
            to: held.last_at,
            found_from: findings.found_from,
            found_to: findings.found_to,
        }),
        None => AlertDetails::Repeated {
            count: held.count,
            from: held.started_at,
            to: held.last_at,
        },
    }
}

async fn send_one(state: &AppState, held: &HeldAlerts, now: u64) -> Result<(), DbError> {
    let Some(kind) = GROUPED_KINDS
        .into_iter()
        .chain([TamperEventKind::LocalAiFlagged])
        .find(|k| k.as_str() == held.kind)
    else {
        // Only a newer version can have stored it. The row stays until the attempts are used up.
        tracing::error!(kind = held.kind, "a count of alerts has an unknown kind");
        return Ok(());
    };
    let alert = AlertMessage::new(
        held.severity,
        kind,
        held.device_id.clone(),
        held.user_id.clone(),
        now,
        &details(held),
    );
    let (newly, failed) = state
        .dispatcher
        .deliver_to_user_except(&state.db, &held.user_id, &alert, &held.delivered_to)
        .await;
    let delivered: Vec<String> = held.delivered_to.iter().cloned().chain(newly).collect();
    state.db.record_summary_result(held.id, &delivered, failed)
}
