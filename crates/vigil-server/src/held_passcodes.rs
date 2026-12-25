//! Who holds a passcode that the user must not know, and since when.
//!
//! The console creates the passcode in the moderator's browser. No route here accepts one: the routes
//! that record and confirm refuse any request body.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::TelemetrySeverity;

use crate::AppState;
use crate::api::{
    ApiError, authenticate_moderator, ensure_moderator_assigned, ensure_moderator_signing_role,
    moderator_may_act, record_view,
};
use crate::db::{
    DbError, DeviceRecord, HeldPasscodeRecord, ModeratorAssignment, RecordKind, WriteTransaction,
    is_acting_role,
};
use crate::notify::{AlertDetails, AlertMessage, NoticeKind};

/// Age at which the holder is asked whether they still have the passcode (180 days).
pub const CHECK_AFTER_SECS: u64 = 180 * 86_400;

/// Time between reminders while nobody confirms (30 days).
pub const REMIND_EVERY_SECS: u64 = 30 * 86_400;

/// A kind of passcode that a moderator can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    ScreenTime,
    Administrator,
}

impl Kind {
    fn parse(text: &str) -> Result<Self, ApiError> {
        match text {
            "screen_time_passcode" => Ok(Self::ScreenTime),
            "administrator_password" => Ok(Self::Administrator),
            _ => Err(ApiError::NotFound("unknown kind of passcode".to_owned())),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::ScreenTime => "screen_time_passcode",
            Self::Administrator => "administrator_password",
        }
    }

    fn exists_on(self, platform: &str) -> bool {
        match self {
            Self::ScreenTime => platform == "ios",
            Self::Administrator => matches!(platform, "windows" | "macos" | "linux"),
        }
    }
}

/// Why a signed-in moderator may not change a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
enum Refusal {
    #[error("nobody holds a passcode of this kind for the device")]
    NoRecord,
    #[error("the device was released")]
    Released,
    #[error("another moderator holds this passcode and has not handed it over to you")]
    HeldByAnother,
    #[error("only the holder can confirm that they still have the passcode")]
    NotHolder,
    #[error("only the holder or a primary moderator can change this record")]
    NotHolderOrPrimary,
}

impl From<Refusal> for ApiError {
    fn from(refusal: Refusal) -> Self {
        let text = refusal.to_string();
        match refusal {
            Refusal::NoRecord => Self::NotFound(text),
            Refusal::Released | Refusal::HeldByAnother => Self::Conflict(text),
            Refusal::NotHolder | Refusal::NotHolderOrPrimary => Self::Forbidden(text),
        }
    }
}

type Changed = Result<Option<HeldPasscodeRecord>, Refusal>;

/// A moderator who is authorized to act for the user of `device`.
struct Caller {
    moderator_id: String,
    is_primary: bool,
    device: DeviceRecord,
    kind: Kind,
    now: u64,
}

impl Caller {
    fn authenticate(
        state: &AppState,
        headers: &HeaderMap,
        device_id: &str,
        kind: &str,
    ) -> Result<Self, ApiError> {
        let moderator = authenticate_moderator(state, headers)?;
        let device = state
            .db
            .get_device(device_id)?
            .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
        ensure_moderator_signing_role(state, &moderator.id, &device.user_id)?;
        let assignment = state
            .db
            .get_moderator_assignment(&moderator.id, &device.user_id)?;
        Ok(Self {
            moderator_id: moderator.id,
            is_primary: assignment.is_some_and(|a| a.role == "primary"),
            device,
            kind: Kind::parse(kind)?,
            now: state.clock.now_unix_ts(),
        })
    }

    fn may_manage(&self, current: &HeldPasscodeRecord) -> bool {
        self.is_primary || current.holder_id == self.moderator_id
    }

    fn audit(
        &self,
        tx: &WriteTransaction<'_>,
        action: &str,
        mut details: serde_json::Value,
    ) -> Result<(), DbError> {
        details["kind"] = self.kind.as_str().into();
        tx.append_audit_log(
            "moderator",
            &self.moderator_id,
            action,
            Some(&self.device.id),
            &details,
            self.now,
        )
    }

    /// Run `change` on the current record in one transaction, and audit a refusal.
    fn change(
        &self,
        state: &AppState,
        change: impl FnOnce(
            &WriteTransaction<'_>,
            Option<HeldPasscodeRecord>,
        ) -> Result<Changed, DbError>,
    ) -> Result<Option<HeldPasscodeRecord>, ApiError> {
        let changed = state.db.in_transaction(|tx| {
            let current = tx.held_passcode(&self.device.id, self.kind.as_str())?;
            let changed = change(tx, current)?;
            if let Err(refusal) = &changed {
                let details = serde_json::json!({ "reason": refusal.to_string() });
                self.audit(tx, "HELD_PASSCODE_CHANGE_REFUSED", details)?;
            }
            Ok::<_, DbError>(changed)
        })?;
        Ok(changed?)
    }
}

/// The routes under `/api/v1/mod` for held passcodes.
pub(crate) fn routes() -> Router<Arc<AppState>> {
    const RECORD: &str = "/api/v1/mod/devices/{id}/held-passcodes/{kind}";
    Router::new()
        .route(
            "/api/v1/mod/users/{user_id}/held-passcodes",
            get(list_held_passcodes),
        )
        .route(RECORD, post(record_held_passcode).delete(end_held_passcode))
        .route(&format!("{RECORD}/confirm"), post(confirm_held_passcode))
        .route(&format!("{RECORD}/handover"), put(hand_over_passcode))
}

fn refuse_body(body: &Bytes) -> Result<(), ApiError> {
    if body.is_empty() {
        return Ok(());
    }
    Err(ApiError::BadRequest(
        "this route takes no body. Never send a passcode to the server".to_owned(),
    ))
}

#[derive(Debug, Serialize)]
struct HeldPasscodeView {
    #[serde(flatten)]
    record: HeldPasscodeRecord,
    holder_name: String,
    /// False when the holder is now a `viewer` or not assigned, so somebody else has to take over.
    holder_may_act: bool,
    /// Whether the caller may hand the record over or end it.
    may_manage: bool,
    check_due: bool,
}

#[derive(Debug, Serialize)]
struct PartnerView {
    moderator_id: String,
    display_name: String,
}

#[derive(Debug, Serialize)]
struct HeldPasscodesResp {
    passcodes: Vec<HeldPasscodeView>,
    /// Who can take over a passcode. Empty for a caller who may only read.
    partners: Vec<PartnerView>,
}

fn display_name(state: &AppState, moderator_id: &str) -> Result<String, ApiError> {
    Ok(state
        .db
        .get_moderator_by_id(moderator_id)?
        .map_or_else(|| moderator_id.to_owned(), |m| m.display_name))
}

async fn list_held_passcodes(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<HeldPasscodesResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_assigned(&state, &moderator.id, &user_id)?;
    let now = state.clock.now_unix_ts();
    let mut assignments = state.db.list_assigned_moderators(&user_id)?;
    assignments.retain(|a| is_acting_role(&a.role));
    let passcodes = state
        .db
        .list_held_passcodes(&user_id)?
        .into_iter()
        .map(|record| view(&state, record, &assignments, &moderator.id, now))
        .collect::<Result<_, _>>()?;
    if !moderator_may_act(&state, &moderator.id, &user_id)? {
        assignments.clear();
    }
    let partners = assignments
        .into_iter()
        .map(|a| {
            Ok(PartnerView {
                display_name: display_name(&state, &a.moderator_id)?,
                moderator_id: a.moderator_id,
            })
        })
        .collect::<Result<_, ApiError>>()?;
    record_view(
        &state,
        &moderator.id,
        Some(&user_id),
        RecordKind::HeldPasscodes,
    )?;
    Ok(Json(HeldPasscodesResp {
        passcodes,
        partners,
    }))
}

fn view(
    state: &AppState,
    record: HeldPasscodeRecord,
    acting: &[ModeratorAssignment],
    caller_id: &str,
    now: u64,
) -> Result<HeldPasscodeView, ApiError> {
    Ok(HeldPasscodeView {
        holder_name: display_name(state, &record.holder_id)?,
        holder_may_act: acting.iter().any(|a| a.moderator_id == record.holder_id),
        may_manage: acting.iter().any(|a| {
            a.moderator_id == caller_id && (a.role == "primary" || record.holder_id == caller_id)
        }),
        check_due: now.saturating_sub(record.confirmed_at) >= CHECK_AFTER_SECS,
        record,
    })
}

async fn record_held_passcode(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((device_id, kind)): Path<(String, String)>,
    body: Bytes,
) -> Result<(StatusCode, Json<Option<HeldPasscodeRecord>>), ApiError> {
    let caller = Caller::authenticate(&state, &headers, &device_id, &kind)?;
    refuse_body(&body)?;
    if !caller.kind.exists_on(&caller.device.platform) {
        return Err(ApiError::BadRequest(
            "devices of this platform have no passcode of this kind".to_owned(),
        ));
    }
    let record = caller.change(&state, |tx, current| {
        if tx.is_device_released(&caller.device.id)? {
            return Ok(Err(Refusal::Released));
        }
        let holds = |c: &HeldPasscodeRecord| c.holder_id == caller.moderator_id;
        let takes_over =
            |c: &HeldPasscodeRecord| c.handover_to.as_deref() == Some(&caller.moderator_id);
        if current
            .as_ref()
            .is_some_and(|c| !holds(c) && !takes_over(c))
        {
            return Ok(Err(Refusal::HeldByAnother));
        }
        let previous_holder = current.as_ref().map(|c| c.holder_id.clone());
        if let Some(current) = &current {
            tx.end_held_passcode(&current.id, caller.now)?;
        }
        let record = HeldPasscodeRecord {
            id: format!("hpc_{}", Uuid::new_v4().simple()),
            device_id: caller.device.id.clone(),
            kind: caller.kind.as_str().to_owned(),
            holder_id: caller.moderator_id.clone(),
            held_since: caller.now,
            confirmed_at: caller.now,
            handover_to: current
                .filter(|c| !takes_over(c))
                .and_then(|c| c.handover_to),
        };
        tx.insert_held_passcode(&record)?;
        caller.audit(
            tx,
            "HELD_PASSCODE_RECORDED",
            serde_json::json!({ "record_id": record.id, "previous_holder_id": previous_holder }),
        )?;
        Ok(Ok(Some(record)))
    })?;
    Ok((StatusCode::CREATED, Json(record)))
}

async fn confirm_held_passcode(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((device_id, kind)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<Option<HeldPasscodeRecord>>, ApiError> {
    let caller = Caller::authenticate(&state, &headers, &device_id, &kind)?;
    refuse_body(&body)?;
    let record = caller.change(&state, |tx, current| {
        let Some(current) = current else {
            return Ok(Err(Refusal::NoRecord));
        };
        if current.holder_id != caller.moderator_id {
            return Ok(Err(Refusal::NotHolder));
        }
        tx.confirm_held_passcode(&current.id, caller.now)?;
        let details = serde_json::json!({ "record_id": current.id });
        caller.audit(tx, "HELD_PASSCODE_CONFIRMED", details)?;
        Ok(Ok(tx.held_passcode(&current.device_id, &current.kind)?))
    })?;
    Ok(Json(record))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HandOverReq {
    /// The moderator who is to set a new passcode. Naming the holder withdraws the handover.
    to_moderator_id: String,
}

async fn hand_over_passcode(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((device_id, kind)): Path<(String, String)>,
    Json(req): Json<HandOverReq>,
) -> Result<Json<Option<HeldPasscodeRecord>>, ApiError> {
    let caller = Caller::authenticate(&state, &headers, &device_id, &kind)?;
    let to_may_act = moderator_may_act(&state, &req.to_moderator_id, &caller.device.user_id)?;
    let record = caller.change(&state, |tx, current| {
        let Some(current) = current else {
            return Ok(Err(Refusal::NoRecord));
        };
        if !caller.may_manage(&current) {
            return Ok(Err(Refusal::NotHolderOrPrimary));
        }
        let withdrawn = req.to_moderator_id == current.holder_id;
        if !withdrawn && !to_may_act {
            return Ok(Ok(None));
        }
        let to = (!withdrawn).then_some(req.to_moderator_id.as_str());
        tx.set_passcode_handover(&current.id, to)?;
        caller.audit(
            tx,
            "HELD_PASSCODE_HANDOVER_SET",
            serde_json::json!({
                "record_id": current.id,
                "holder_id": current.holder_id,
                "handover_to": to,
            }),
        )?;
        Ok(Ok(tx.held_passcode(&current.device_id, &current.kind)?))
    })?;
    if record.is_none() {
        return Err(ApiError::BadRequest(
            "the new holder must be a moderator who may act for this user".to_owned(),
        ));
    }
    Ok(Json(record))
}

async fn end_held_passcode(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((device_id, kind)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let caller = Caller::authenticate(&state, &headers, &device_id, &kind)?;
    caller.change(&state, |tx, current| {
        let Some(current) = current else {
            return Ok(Err(Refusal::NoRecord));
        };
        if !caller.may_manage(&current) {
            return Ok(Err(Refusal::NotHolderOrPrimary));
        }
        tx.end_held_passcode(&current.id, caller.now)?;
        let details =
            serde_json::json!({ "record_id": current.id, "holder_id": current.holder_id });
        caller.audit(tx, "HELD_PASSCODE_ENDED", details)?;
        Ok(Ok(None))
    })?;
    Ok(Json(serde_json::json!({ "ended": true })))
}

/// Send a reminder for each record that nobody confirmed for [`CHECK_AFTER_SECS`], and again every
/// [`REMIND_EVERY_SECS`]. Returns how many were sent.
///
/// # Errors
///
/// Returns [`DbError`] if the records cannot be read or updated. Nothing is sent then.
pub async fn send_reminders(state: &AppState) -> Result<usize, DbError> {
    let now = state.clock.now_unix_ts();
    let overdue = state.db.in_transaction(|tx| {
        let overdue = tx.overdue_held_passcodes(
            now.saturating_sub(CHECK_AFTER_SECS),
            now.saturating_sub(REMIND_EVERY_SECS),
        )?;
        for item in &overdue {
            tx.mark_passcode_reminded(&item.record.id, now)?;
            tx.append_audit_log(
                "system",
                "held-passcodes",
                "HELD_PASSCODE_REMINDER_SENT",
                Some(&item.record.device_id),
                &serde_json::json!({
                    "record_id": item.record.id,
                    "kind": item.record.kind,
                    "holder_id": item.record.holder_id,
                }),
                now,
            )?;
        }
        Ok::<_, DbError>(overdue)
    })?;
    for item in &overdue {
        let alert = AlertMessage::new(
            TelemetrySeverity::Warn,
            NoticeKind::HeldPasscodeCheckDue,
            item.record.device_id.clone(),
            item.user_id.clone(),
            now,
            &AlertDetails::HeldPasscode {
                holder_id: item.record.holder_id.clone(),
                confirmed_at: item.record.confirmed_at,
            },
        );
        let _ = state
            .dispatcher
            .dispatch_for_user(&state.db, &item.user_id, &alert)
            .await;
    }
    Ok(overdue.len())
}
