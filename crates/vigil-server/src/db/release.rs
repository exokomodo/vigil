//! Key holders that devices reported, and the signatures collected for releases and key holder changes.

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use vigil_core::{
    CosignedEnvelope, CosignedKind, KeyHolderChange, KeySignature, ModeratorPublicKey,
    ReleaseError, ReleaseGrant, ReleaseKeyHolders, verify_key_holder_change, verify_release,
};

use super::solo_exits::HAS_LEFT_ALONE;
use super::{
    Database, DbError, ModeratorRecord, QuorumApprovalRecord, QuorumRequestRecord,
    WriteTransaction, from_i64, is_acting_role, list_assignments, map_moderator,
    map_quorum_approval, map_quorum_request, to_i64,
};

/// `quorum_requests.action` of a release.
pub const RELEASE_ACTION: &str = "unenroll";

/// `quorum_requests.action` of a change of the key holders.
pub const KEY_HOLDERS_ACTION: &str = "change_key_holders";

/// The key holders a device last reported (`device_release_holders`). The device decides with its own
/// copy, so this says what it will accept and changes nothing about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportedKeyHolders {
    /// The set.
    pub holders: ReleaseKeyHolders,
    /// When the device last reported it.
    pub reported_at: u64,
}

/// Signatures that count for a request, all over the same payload.
#[derive(Debug, Clone)]
pub struct CollectedSignatures {
    /// The payload with the signatures of moderators who may act for the user now.
    pub envelope: CosignedEnvelope,
    /// Moderators whose signatures are in `envelope`.
    pub counted: Vec<String>,
    /// Moderators who signed and may not act for the user any more.
    pub lapsed: Vec<String>,
}

/// What became of a request that needs several signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyRequestState {
    /// More key holders have to sign it.
    Waiting,
    /// Enough of them signed it for the device to accept it.
    Signed,
    /// Too few of them signed it in time.
    NotSigned,
    /// Enough of them signed the release, and the device was released.
    Released,
    /// Enough of them signed the release, and the device would not accept it any more.
    Lapsed,
}

/// A request to release a device or to change its key holders, without the reason and the signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyRequest {
    /// The device.
    pub device_id: String,
    /// [`RELEASE_ACTION`] or [`KEY_HOLDERS_ACTION`].
    pub action: String,
    /// Name of the moderator who asked.
    pub asked_by: String,
    /// When they asked (Unix seconds).
    pub asked_at: u64,
    /// Until when the others can sign (Unix seconds).
    pub expires_at: u64,
    /// What became of it.
    pub state: KeyRequestState,
}

/// Whether and how the protection of a device ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DeviceEnd {
    Enrolled,
    Released,
    /// The person [left alone](crate::solo_exit).
    LeftAlone,
}

fn key_request_state(
    conn: &Connection,
    request: &QuorumRequestRecord,
    end: DeviceEnd,
    now_ts: u64,
) -> Result<KeyRequestState, DbError> {
    if request.status != "approved" {
        let is_open = request.status == "pending"
            && now_ts <= request.expires_at
            && end == DeviceEnd::Enrolled;
        return Ok(if is_open {
            KeyRequestState::Waiting
        } else {
            KeyRequestState::NotSigned
        });
    }
    if request.action != RELEASE_ACTION {
        return Ok(KeyRequestState::Signed);
    }
    match end {
        DeviceEnd::Released => return Ok(KeyRequestState::Released),
        // These signatures are not why its protection ended.
        DeviceEnd::LeftAlone => return Ok(KeyRequestState::Lapsed),
        DeviceEnd::Enrolled => {}
    }
    let is_valid = match (
        key_holders(conn, &request.device_id)?,
        collected(conn, request)?,
    ) {
        (Some(holders), Some(signed)) => {
            verify_release(&signed.envelope, &holders, &request.device_id, now_ts).is_ok()
        }
        _ => false,
    };
    Ok(if is_valid {
        KeyRequestState::Signed
    } else {
        KeyRequestState::Lapsed
    })
}

fn reported_holders(
    conn: &Connection,
    device_id: &str,
) -> Result<Option<ReportedKeyHolders>, DbError> {
    let row: Option<(String, i64)> = conn
        .query_row(
            "SELECT holders_json, reported_at FROM device_release_holders WHERE device_id = ?1",
            params![device_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    row.map(|(json, reported_at)| {
        Ok(ReportedKeyHolders {
            holders: serde_json::from_str(&json)?,
            reported_at: from_i64(reported_at),
        })
    })
    .transpose()
}

fn acting_moderators(conn: &Connection, user_id: &str) -> Result<Vec<ModeratorRecord>, DbError> {
    let mut moderators = Vec::new();
    for assignment in list_assignments(conn, user_id)? {
        if is_acting_role(&assignment.role) {
            moderators.push(conn.query_row(
                "SELECT id, email, display_name, password_hash, signing_pk_b64, signing_key_id, created_at,
                        organization_id
                 FROM moderators WHERE id = ?1",
                params![assignment.moderator_id],
                map_moderator,
            )?);
        }
    }
    Ok(moderators)
}

/// The key holders whose signatures release the device.
///
/// Usually the ones that the device reported. A device that only Apple's MDM manages runs nothing that
/// could pin keys. For it, the server asks for the signatures of two moderators who may act for the user.
fn key_holders(conn: &Connection, device_id: &str) -> Result<Option<ReleaseKeyHolders>, DbError> {
    if let Some(reported) = reported_holders(conn, device_id)? {
        return Ok(Some(reported.holders));
    }
    let user_id: Option<String> = conn
        .query_row(
            "SELECT d.user_id FROM devices d
             WHERE d.id = ?1 AND EXISTS (SELECT 1 FROM mdm_enrollments e WHERE e.device_id = d.id)",
            params![device_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(user_id) = user_id else {
        return Ok(None);
    };
    let mut keys: Vec<ModeratorPublicKey> = Vec::new();
    for moderator in acting_moderators(conn, &user_id)? {
        if let Ok(key) = ModeratorPublicKey::from_base64url(&moderator.signing_pk_b64)
            && !keys.contains(&key)
        {
            keys.push(key);
        }
    }
    Ok(ReleaseKeyHolders::without_device(keys).ok())
}

fn approvals(conn: &Connection, quorum_id: &str) -> Result<Vec<QuorumApprovalRecord>, DbError> {
    let mut stmt = conn.prepare(
        "SELECT quorum_id, moderator_id, moderator_key_id, grant_payload_jcs, signature_b64, approved_at
         FROM quorum_approvals
         WHERE quorum_id = ?1
         ORDER BY approved_at ASC, moderator_id ASC",
    )?;
    let rows = stmt.query_map(params![quorum_id], map_quorum_approval)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
}

/// Put the signatures for `request` together. `None` if nobody signed, which is so only for a request that
/// an earlier version opened.
fn collected(
    conn: &Connection,
    request: &QuorumRequestRecord,
) -> Result<Option<CollectedSignatures>, DbError> {
    let acting = acting_moderators(conn, &request.user_id)?;
    let mut collected: Option<CollectedSignatures> = None;
    for approval in approvals(conn, &request.id)? {
        let (Some(payload_jcs), Some(signature_ed25519)) =
            (approval.grant_payload_jcs, approval.signature_b64)
        else {
            continue;
        };
        let entry = collected.get_or_insert_with(|| CollectedSignatures {
            envelope: CosignedEnvelope {
                payload_jcs: payload_jcs.clone(),
                signatures: Vec::new(),
            },
            counted: Vec::new(),
            lapsed: Vec::new(),
        });
        let counts = acting.iter().any(|m| {
            m.id == approval.moderator_id && m.signing_key_id == approval.moderator_key_id
        }) && payload_jcs == entry.envelope.payload_jcs;
        if counts {
            entry.envelope.signatures.push(KeySignature {
                moderator_key_id: approval.moderator_key_id,
                signature_ed25519,
            });
            entry.counted.push(approval.moderator_id);
        } else {
            entry.lapsed.push(approval.moderator_id);
        }
    }
    Ok(collected)
}

/// The newest approved request of this kind for which `accept` returns something.
fn newest_approved<T>(
    conn: &Connection,
    device_id: &str,
    action: &str,
    accept: impl Fn(&CosignedEnvelope) -> Option<T>,
) -> Result<Option<(CosignedEnvelope, T)>, DbError> {
    let mut stmt = conn.prepare(
        "SELECT id, device_id, user_id, action, reason, requested_by,
                required_approvals, status, grant_id, created_at, expires_at, resolved_at
         FROM quorum_requests
         WHERE device_id = ?1 AND action = ?2 AND status = 'approved'
         ORDER BY resolved_at DESC, created_at DESC",
    )?;
    let requests = stmt
        .query_map(params![device_id, action], map_quorum_request)?
        .collect::<Result<Vec<_>, _>>()?;
    for request in requests {
        if let Some(CollectedSignatures { envelope, .. }) = collected(conn, &request)?
            && let Some(accepted) = accept(&envelope)
        {
            return Ok(Some((envelope, accepted)));
        }
    }
    Ok(None)
}

/// The release that `device_id` would accept at `now_ts`, if one was approved. With `release_id`, only
/// that one counts.
///
/// Every signature is checked again against the key holders, and counts only while its moderator may act
/// for the user.
pub(super) fn approved_release(
    conn: &Connection,
    device_id: &str,
    release_id: Option<&str>,
    now_ts: u64,
) -> Result<Option<(CosignedEnvelope, ReleaseGrant)>, DbError> {
    let Some(holders) = key_holders(conn, device_id)? else {
        return Ok(None);
    };
    newest_approved(conn, device_id, RELEASE_ACTION, |envelope| {
        verify_release(envelope, &holders, device_id, now_ts)
            .ok()
            .filter(|release| release_id.is_none_or(|id| id == release.release_id))
    })
}

fn approved_key_holder_change(
    conn: &Connection,
    device_id: &str,
    holders: &ReleaseKeyHolders,
    now_ts: u64,
) -> Result<Option<(CosignedEnvelope, ReleaseKeyHolders)>, DbError> {
    newest_approved(conn, device_id, KEY_HOLDERS_ACTION, |envelope| {
        verify_key_holder_change(envelope, holders, device_id, now_ts).ok()
    })
}

/// Which kind of message a stored request collects signatures for.
#[must_use]
pub fn cosigned_kind(action: &str) -> Option<CosignedKind> {
    match action {
        RELEASE_ACTION => Some(CosignedKind::Release),
        KEY_HOLDERS_ACTION => Some(CosignedKind::KeyHolders),
        _ => None,
    }
}

/// Whether the signatures in `envelope` are enough. `Ok(false)` if only signatures are missing.
///
/// # Errors
///
/// Returns [`ReleaseError`] if the device would refuse the message even with more signatures.
pub fn is_complete(
    kind: CosignedKind,
    envelope: &CosignedEnvelope,
    holders: &ReleaseKeyHolders,
    device_id: &str,
    now_ts: u64,
) -> Result<bool, ReleaseError> {
    let result = match kind {
        CosignedKind::Release => verify_release(envelope, holders, device_id, now_ts).map(drop),
        CosignedKind::KeyHolders => {
            verify_key_holder_change(envelope, holders, device_id, now_ts).map(drop)
        }
    };
    match result {
        Ok(()) => Ok(true),
        Err(ReleaseError::NotEnoughSignatures { .. } | ReleaseError::NewHolderDidNotSign(_)) => {
            Ok(false)
        }
        Err(err) => Err(err),
    }
}

impl WriteTransaction<'_> {
    /// The release that `device_id` would accept at `now_ts`, if one was approved. With `release_id`,
    /// only that one counts.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    pub fn approved_release(
        &self,
        device_id: &str,
        release_id: Option<&str>,
        now_ts: u64,
    ) -> Result<Option<(CosignedEnvelope, ReleaseGrant)>, DbError> {
        approved_release(&self.0, device_id, release_id, now_ts)
    }

    /// An approved change that a device which pinned `holders` would accept at `now_ts`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    pub fn approved_key_holder_change(
        &self,
        device_id: &str,
        holders: &ReleaseKeyHolders,
        now_ts: u64,
    ) -> Result<Option<(CosignedEnvelope, ReleaseKeyHolders)>, DbError> {
        approved_key_holder_change(&self.0, device_id, holders, now_ts)
    }

    /// Whether an approved change turns the key holders `before` into `after`. The device may have taken it
    /// over a while ago, so its validity now does not matter.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    pub fn approved_change_leads_to(
        &self,
        device_id: &str,
        before: &ReleaseKeyHolders,
        after: &ReleaseKeyHolders,
    ) -> Result<bool, DbError> {
        let change = newest_approved(&self.0, device_id, KEY_HOLDERS_ACTION, |envelope| {
            let valid_from = KeyHolderChange::read_unverified(envelope).ok()?.not_before;
            verify_key_holder_change(envelope, before, device_id, valid_from)
                .ok()
                .filter(|next| {
                    next.version() == after.version()
                        && next.threshold() == after.threshold()
                        && next.keys() == after.keys()
                        && next.release_not_before() <= after.release_not_before()
                })
        })?;
        Ok(change.is_some())
    }

    /// See [`Database::key_holders`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    pub fn key_holders(&self, device_id: &str) -> Result<Option<ReleaseKeyHolders>, DbError> {
        key_holders(&self.0, device_id)
    }

    /// Replace the key holders that `device_id` reported, and return the ones it reported before.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    pub fn record_reported_holders(
        &self,
        device_id: &str,
        holders: &ReleaseKeyHolders,
        now_ts: u64,
    ) -> Result<Option<ReleaseKeyHolders>, DbError> {
        let before = reported_holders(&self.0, device_id)?;
        self.0.execute(
            "INSERT INTO device_release_holders (device_id, holders_json, reported_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(device_id) DO UPDATE SET holders_json = ?2, reported_at = ?3",
            params![device_id, serde_json::to_string(holders)?, to_i64(now_ts)],
        )?;
        Ok(before.map(|reported| reported.holders))
    }

    /// Note which release `device_id` was just handed, in place of the one before. `None` ends the hand-over.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    pub fn record_release_handover(
        &self,
        device_id: &str,
        release_id: Option<&str>,
        now_ts: u64,
    ) -> Result<(), DbError> {
        match release_id {
            Some(release_id) => self.0.execute(
                "INSERT INTO device_release_handovers (device_id, release_id, handed_over_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(device_id) DO UPDATE SET release_id = ?2, handed_over_at = ?3",
                params![device_id, release_id, to_i64(now_ts)],
            )?,
            None => self.0.execute(
                "DELETE FROM device_release_handovers WHERE device_id = ?1",
                params![device_id],
            )?,
        };
        Ok(())
    }

    /// When `device_id` was handed the release `release_id`, which was valid then. `None` unless it is the last
    /// one it was handed, with no heartbeat since.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    pub fn release_handed_over_at(
        &self,
        device_id: &str,
        release_id: &str,
    ) -> Result<Option<u64>, DbError> {
        let handed_over_at: Option<i64> = self
            .0
            .query_row(
                "SELECT handed_over_at FROM device_release_handovers
                 WHERE device_id = ?1 AND release_id = ?2",
                params![device_id, release_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(handed_over_at.map(from_i64))
    }

    /// See [`Database::create_quorum_request`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn create_quorum_request(&self, request: &QuorumRequestRecord) -> Result<(), DbError> {
        super::insert_quorum_request(&self.0, request)
    }

    /// See [`Database::add_quorum_approval`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if the moderator already approved, or [`DbError::Sqlite`] on failure.
    pub fn add_quorum_approval(
        &self,
        approval: &QuorumApprovalRecord,
    ) -> Result<Vec<QuorumApprovalRecord>, DbError> {
        super::insert_quorum_approval(&self.0, approval)
    }

    /// See [`Database::resolve_quorum_request`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if the request is not pending, or [`DbError::Sqlite`] on failure.
    pub fn resolve_quorum_request(
        &self,
        quorum_id: &str,
        status: &str,
        resolved_at: u64,
    ) -> Result<(), DbError> {
        super::resolve_quorum(&self.0, quorum_id, status, None, resolved_at)
    }

    /// See [`Database::collected_signatures`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    pub fn collected_signatures(
        &self,
        request: &QuorumRequestRecord,
    ) -> Result<Option<CollectedSignatures>, DbError> {
        collected(&self.0, request)
    }
}

impl Database {
    /// Requests since `since` to release a device of the user or to change its key holders, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn key_requests(
        &self,
        user_id: &str,
        since: u64,
        now_ts: u64,
    ) -> Result<Vec<KeyRequest>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(&format!(
            "SELECT q.id, q.device_id, q.user_id, q.action, q.reason, q.requested_by,
                    q.required_approvals, q.status, q.grant_id, q.created_at, q.expires_at, q.resolved_at,
                    m.display_name, d.unenrolled_at IS NOT NULL, {HAS_LEFT_ALONE}
             FROM quorum_requests q
             JOIN moderators m ON m.id = q.requested_by
             JOIN devices d ON d.id = q.device_id
             WHERE q.user_id = ?1 AND q.action IN (?2, ?3) AND q.created_at >= ?4
             ORDER BY q.created_at DESC, q.id"
        ))?;
        let found = stmt
            .query_map(
                params![user_id, RELEASE_ACTION, KEY_HOLDERS_ACTION, to_i64(since)],
                |r| {
                    let end = match (r.get(13)?, r.get(14)?) {
                        (false, _) => DeviceEnd::Enrolled,
                        (true, false) => DeviceEnd::Released,
                        (true, true) => DeviceEnd::LeftAlone,
                    };
                    Ok((map_quorum_request(r)?, r.get(12)?, end))
                },
            )?
            .collect::<Result<Vec<(_, String, DeviceEnd)>, _>>()?;
        found
            .into_iter()
            .map(|(request, asked_by, end)| {
                Ok(KeyRequest {
                    state: key_request_state(&conn, &request, end, now_ts)?,
                    device_id: request.device_id,
                    action: request.action,
                    asked_by,
                    asked_at: request.created_at,
                    expires_at: request.expires_at,
                })
            })
            .collect()
    }

    /// The key holders that `device_id` last reported. `None` if it never did, as with an old client.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn reported_key_holders(
        &self,
        device_id: &str,
    ) -> Result<Option<ReportedKeyHolders>, DbError> {
        reported_holders(&self.conn.lock().expect("db lock"), device_id)
    }

    /// The key holders whose signatures release `device_id`: the reported ones, or for a device that only
    /// Apple's MDM manages, the moderators who may act for the user. `None` if they are not known.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn key_holders(&self, device_id: &str) -> Result<Option<ReleaseKeyHolders>, DbError> {
        key_holders(&self.conn.lock().expect("db lock"), device_id)
    }

    /// Whether enough key holders signed a release that applies to `device_id` at `now_ts`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn has_approved_release(&self, device_id: &str, now_ts: u64) -> Result<bool, DbError> {
        let conn = self.conn.lock().expect("db lock");
        Ok(approved_release(&conn, device_id, None, now_ts)?.is_some())
    }

    /// The signatures collected for `request` so far. `None` if it has none, which is so only for a request
    /// from an earlier version.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn collected_signatures(
        &self,
        request: &QuorumRequestRecord,
    ) -> Result<Option<CollectedSignatures>, DbError> {
        collected(&self.conn.lock().expect("db lock"), request)
    }
}
