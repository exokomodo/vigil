//! Holds: while one is on, nothing of a person's record is deleted, neither on schedule nor on request.
//!
//! There are three kinds. A precaution lasts 90 days and can be renewed twice. A hold for a case has no end date. An
//! order is one that nobody may be told about. Only the kind is stored, never a reason.
//!
//! Some holds are hidden: those that the person set, from their allies, and orders, from everybody but the operator. An
//! ally makes the codes that a person signs in with, so an ally could look at the person's own page as well. That is why
//! a hold of the person opens only with a code that was shown once, when it was set.
//!
//! Nothing here ever says that there is no hold. [`LAW_NOTE`] is in every answer, whatever is in the list.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::TelemetrySeverity;

use crate::AppState;
use crate::api::{
    ApiError, authenticate_moderator, authenticate_this_user, enforce_user_rate_limit,
    ensure_may_still_act, ensure_moderator_assigned, ensure_moderator_signing_role,
    generate_random_token, record_view,
};
use crate::db::{Database, DbError, RecordKind, WriteTransaction};
use crate::notify::{AlertDetails, AlertDispatcher, AlertMessage, NoticeKind};
use crate::rate_limit::RateLimit;
use crate::time_use::DIGEST_DEVICE_ID;

const SECS_PER_DAY: u64 = 86_400;

/// How long a precaution lasts, and how much each renewal adds (90 days).
pub const PRECAUTION_SECS: u64 = 90 * SECS_PER_DAY;

/// How often a precaution can be renewed.
pub const MAX_RENEWALS: u32 = 2;

/// Periods of [`PRECAUTION_SECS`] that all allies of a person have together, before a pause of [`PAUSE_SECS`].
pub const ALLY_PERIODS: u32 = MAX_RENEWALS + 1;

/// How long there must be no precaution of an ally before the count of [`ALLY_PERIODS`] starts again (90 days).
pub const PAUSE_SECS: u64 = 90 * SECS_PER_DAY;

/// How long nothing is deleted after the last hold ended (30 days).
pub const HOLD_GRACE_SECS: u64 = 30 * SECS_PER_DAY;

/// How often it is asked whether a hold without an end date is still needed (90 days).
pub const ASK_EVERY_SECS: u64 = 90 * SECS_PER_DAY;

/// Days before the end of a precaution on which a notice is due.
const NOTICE_DAYS: [u64; 2] = [7, 30];

/// In every answer about holds, for everybody and always.
pub const LAW_NOTE: &str = "A law can stop a deletion, and we may not be allowed to tell you. So this list is never a \
                            promise that there is no other hold.";

/// In every answer about holds.
pub const CASE_NOTE: &str = "If there is a court case or an investigation, or you expect one, delete nothing and ask \
                             a lawyer.";

/// In every answer about holds, so that nobody relies on their ally not knowing.
pub const OPERATOR_NOTE: &str = "Whoever runs the server can see every hold, also one that is hidden from allies. That \
                                 person can be one of the allies.";

/// In every answer about a hold of the person. Allies set the person's email address and make their sign-in codes, so no
/// notice could be sent that an ally may not see.
pub const PRIVATE_NOTE: &str = "Your allies are not told of this hold, and it is not in any list. Only its code opens \
                                it, so keep the code where no ally finds it. You get no notice before the hold ends, \
                                so write down the day.";

const USER_READ_LIMIT: RateLimit = RateLimit {
    max_requests: 30,
    window_secs: 60,
};
const USER_SET_LIMIT: RateLimit = RateLimit {
    max_requests: 10,
    window_secs: 3_600,
};

/// Why there is a hold. No details are stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldKind {
    /// Somebody wants to be careful. It ends by itself.
    Precaution,
    /// There is a court case or an investigation, or one is expected.
    Case,
    /// A court or an authority ordered it, and it may not be told.
    Order,
}

impl HoldKind {
    /// The name in the database, the API and the audit log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Precaution => "precaution",
            Self::Case => "case",
            Self::Order => "order",
        }
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        [Self::Precaution, Self::Case, Self::Order]
            .into_iter()
            .find(|kind| kind.as_str() == text)
    }
}

/// Who set a hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldSetter {
    /// The person whom the record is about.
    Person,
    /// One of their allies.
    Ally,
    /// Whoever runs the server, with a command.
    Operator,
}

impl HoldSetter {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::Ally => "ally",
            Self::Operator => "operator",
        }
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        [Self::Person, Self::Ally, Self::Operator]
            .into_iter()
            .find(|setter| setter.as_str() == text)
    }
}

/// A hold on the record of one person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    /// Its ID (`hld_...`).
    pub id: String,
    /// The person.
    pub user_id: String,
    /// Its kind.
    pub kind: HoldKind,
    /// Who set it.
    pub set_by: HoldSetter,
    /// The ally who set it, if one did.
    pub moderator_id: Option<String>,
    /// That ally's name.
    pub moderator_name: Option<String>,
    /// When it was set.
    pub set_at: u64,
    /// When it ends by itself. Only a precaution does.
    pub ends_at: Option<u64>,
    /// How often it was renewed.
    pub renewals: u32,
    /// When somebody last said that it is needed.
    pub confirmed_at: u64,
    /// When somebody ended it.
    pub ended_at: Option<u64>,
    /// The last stage that was made known.
    pub told: String,
}

impl Hold {
    fn new(user_id: &str, kind: HoldKind, set_by: HoldSetter, now: u64) -> Self {
        Self {
            id: format!("hld_{}", Uuid::new_v4().simple()),
            user_id: user_id.to_owned(),
            kind,
            set_by,
            moderator_id: None,
            moderator_name: None,
            set_at: now,
            ends_at: (kind == HoldKind::Precaution).then(|| now.saturating_add(PRECAUTION_SECS)),
            renewals: 0,
            confirmed_at: now,
            ended_at: None,
            told: String::new(),
        }
    }

    /// Whether allies may not know of it.
    #[must_use]
    pub fn is_hidden(&self) -> bool {
        self.set_by == HoldSetter::Person || self.kind == HoldKind::Order
    }

    /// When it ended or will end, or `None` if nobody knows yet.
    #[must_use]
    pub fn end(&self) -> Option<u64> {
        self.ended_at.or(self.ends_at)
    }

    /// Whether it is still on.
    #[must_use]
    pub fn is_on(&self, now: u64) -> bool {
        self.end().is_none_or(|end| end > now)
    }

    /// Whether it has no end date and nobody said for [`ASK_EVERY_SECS`] that it is needed.
    #[must_use]
    pub fn needs_an_answer(&self, now: u64) -> bool {
        self.is_on(now) && self.unanswered(now) > 0
    }

    /// How often it was asked in vain whether a hold without an end date is needed.
    fn unanswered(&self, now: u64) -> u64 {
        if self.kind == HoldKind::Precaution {
            0
        } else {
            now.saturating_sub(self.confirmed_at) / ASK_EVERY_SECS
        }
    }

    fn renew(&mut self, now: u64) {
        self.ends_at = self.ends_at.map(|end| end.saturating_add(PRECAUTION_SECS));
        self.renewals += 1;
        self.confirmed_at = now;
    }
}

/// How many periods the allies used since the last pause. Each hold is one, and each renewal another.
///
/// `holds` has the visible holds of one person, oldest first. A hidden one never counts, because a refusal would tell an
/// ally that it exists.
fn ally_periods_used(holds: &[Hold], now: u64) -> u32 {
    let mut used = 0;
    let mut last_end = 0;
    for hold in holds.iter().filter(|h| h.set_by == HoldSetter::Ally) {
        if hold.set_at >= pause_over(last_end) {
            used = 0;
        }
        used += 1 + hold.renewals;
        last_end = last_end.max(hold.end().unwrap_or(u64::MAX));
    }
    if now >= pause_over(last_end) { 0 } else { used }
}

const fn pause_over(last_end: u64) -> u64 {
    last_end.saturating_add(PAUSE_SECS)
}

fn refuse_if_used_up(holds: &[Hold], now: u64) -> Result<(), DbError> {
    if ally_periods_used(holds, now) < ALLY_PERIODS {
        return Ok(());
    }
    Err(DbError::Conflict(format!(
        "the allies of this person used their {ALLY_PERIODS} periods of 90 days; if there is a court case or an \
         investigation, whoever runs the server can set a hold without an end date"
    )))
}

fn ensure_on(hold: &Hold, now: u64) -> Result<(), DbError> {
    if hold.is_on(now) {
        Ok(())
    } else {
        Err(DbError::Conflict("this hold has ended".to_owned()))
    }
}

/// What happened to a hold, for the audit log.
#[derive(Clone, Copy)]
enum Change {
    Set,
    Renewed,
    Confirmed,
    Ended,
}

/// Write the audit entry of a change. One about a hidden hold has an action that begins with `HIDDEN_`, which no list for
/// allies shows, and the hold as its target.
fn record_change(
    tx: &WriteTransaction<'_>,
    hold: &Hold,
    change: Change,
    actor: (&str, &str),
    now: u64,
) -> Result<(), DbError> {
    let hidden = hold.is_hidden();
    let action = match (change, hidden) {
        (Change::Set, false) => "HOLD_SET",
        (Change::Set, true) => "HIDDEN_HOLD_SET",
        (Change::Renewed, false) => "HOLD_RENEWED",
        (Change::Renewed, true) => "HIDDEN_HOLD_RENEWED",
        (Change::Confirmed, false) => "HOLD_CONFIRMED",
        (Change::Confirmed, true) => "HIDDEN_HOLD_CONFIRMED",
        (Change::Ended, false) => "HOLD_ENDED",
        (Change::Ended, true) => "HIDDEN_HOLD_ENDED",
    };
    tx.append_audit_log(
        actor.0,
        actor.1,
        action,
        Some(if hidden { &hold.id } else { &hold.user_id }),
        &serde_json::json!({
            "hold_id": hold.id,
            "user_id": hold.user_id,
            "kind": hold.kind.as_str(),
            "ends_at": hold.ends_at,
        }),
        now,
    )
}

/// Write that somebody looked for hidden holds, whether or not there is one.
///
/// Allies do not see this entry, but they can see that a number in the log is missing. It is written on every look, so a
/// missing number does not show that there is a hold.
fn record_look(
    tx: &WriteTransaction<'_>,
    actor: (&str, &str),
    user_id: Option<&str>,
    now: u64,
) -> Result<(), DbError> {
    tx.append_audit_log(
        actor.0,
        actor.1,
        "HIDDEN_HOLDS_CHECKED",
        user_id,
        &serde_json::json!({}),
        now,
    )
}

const OPERATOR: (&str, &str) = ("operator", "vigil-server");

/// Set a hold for a case or an order, as whoever runs the server. Only the command calls this.
///
/// # Errors
///
/// Returns [`DbError::NotFound`] if there is no such person, [`DbError::Conflict`] for a precaution, which only an ally
/// or the person sets, or another [`DbError`] on failure.
pub fn set_as_operator(
    db: &Database,
    user_id: &str,
    kind: HoldKind,
    now: u64,
) -> Result<Hold, DbError> {
    if kind == HoldKind::Precaution {
        return Err(DbError::Conflict(
            "a precaution is set by an ally or the person, in the console".to_owned(),
        ));
    }
    if db.get_user(user_id)?.is_none() {
        return Err(DbError::NotFound(format!("no user {user_id}")));
    }
    let hold = Hold::new(user_id, kind, HoldSetter::Operator, now);
    db.in_transaction(|tx| {
        tx.insert_hold(&hold, None)?;
        record_change(tx, &hold, Change::Set, OPERATOR, now)
    })?;
    Ok(hold)
}

/// Every hold, or those of one person, also the hidden ones. Only the command calls this.
///
/// # Errors
///
/// Returns [`DbError`] on failure.
pub fn list_as_operator(
    db: &Database,
    user_id: Option<&str>,
    now: u64,
) -> Result<Vec<Hold>, DbError> {
    db.in_transaction(|tx| {
        record_look(tx, OPERATOR, None, now)?;
        tx.all_holds(user_id)
    })
}

fn find_for_operator(tx: &WriteTransaction<'_>, hold_id: &str) -> Result<Hold, DbError> {
    tx.all_holds(None)?
        .into_iter()
        .find(|hold| hold.id == hold_id)
        .ok_or_else(|| DbError::NotFound(format!("no hold {hold_id}")))
}

/// Answer that a hold without an end date is still needed. Only the command calls this.
///
/// # Errors
///
/// Returns [`DbError::NotFound`] if there is no such hold, [`DbError::Conflict`] if it ended or the operator did not set
/// it, or another [`DbError`] on failure.
pub fn confirm_as_operator(db: &Database, hold_id: &str, now: u64) -> Result<(), DbError> {
    db.in_transaction(|tx| {
        let mut hold = find_for_operator(tx, hold_id)?;
        ensure_on(&hold, now)?;
        if hold.set_by != HoldSetter::Operator {
            return Err(DbError::Conflict(
                "only whoever set a hold can say that it is still needed".to_owned(),
            ));
        }
        hold.confirmed_at = now;
        tx.update_hold(&hold)?;
        record_change(tx, &hold, Change::Confirmed, OPERATOR, now)
    })
}

/// What the operator says when they end a hold that needs more than its ID.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EndStatements {
    /// They read the order, and it no longer applies.
    pub order_has_ended: bool,
    /// The person asked them to end the hold, because they lost its code.
    pub person_lost_code: bool,
}

/// End a hold as whoever runs the server. Only the command calls this.
///
/// # Errors
///
/// Returns [`DbError::NotFound`] if there is no such hold, [`DbError::Conflict`] if it ended, an ally set it or a
/// statement is missing, or another [`DbError`] on failure.
pub fn end_as_operator(
    db: &Database,
    hold_id: &str,
    statements: EndStatements,
    now: u64,
) -> Result<(), DbError> {
    db.in_transaction(|tx| {
        let mut hold = find_for_operator(tx, hold_id)?;
        ensure_on(&hold, now)?;
        let refusal = match (hold.kind, hold.set_by) {
            (HoldKind::Order, _) if !statements.order_has_ended => {
                "this is an order, so nothing was ended. Read the order again and ask a lawyer whether it still \
                 applies. If it does not, run the same command with --order-has-ended"
            }
            (_, HoldSetter::Person) if !statements.person_lost_code => {
                "the person set this hold and can end it with its code, so nothing was ended. If they lost the code and \
                 asked you to end it, run the same command with --person-lost-code. Do not tell their allies"
            }
            (_, HoldSetter::Ally) => {
                "an ally set this hold. Only that ally can end it, and it ends by itself"
            }
            _ => {
                hold.ended_at = Some(now);
                tx.update_hold(&hold)?;
                return record_change(tx, &hold, Change::Ended, OPERATOR, now);
            }
        };
        Err(DbError::Conflict(refusal.to_owned()))
    })
}

/// How far a hold is. Each stage is made known once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// It is on. The number of renewals so far.
    On(u32),
    /// It ends within so many days.
    EndsSoon(u64, u32),
    /// It was asked so often in vain whether it is needed.
    Unanswered(u64),
    /// It is over.
    Ended,
}

impl Stage {
    fn of(hold: &Hold, now: u64) -> Self {
        if !hold.is_on(now) {
            return Self::Ended;
        }
        let days_left = hold.ends_at.map(|end| days_until(end, now));
        let soon = NOTICE_DAYS
            .into_iter()
            .find(|notice| days_left.is_some_and(|days| days <= *notice));
        match (soon, hold.unanswered(now)) {
            (Some(days), _) => Self::EndsSoon(days, hold.renewals),
            (None, 0) => Self::On(hold.renewals),
            (None, times) => Self::Unanswered(times),
        }
    }

    /// The text in the column `told`.
    fn key(self) -> String {
        match self {
            Self::On(renewals) => format!("on:{renewals}"),
            Self::EndsSoon(days, renewals) => format!("ends:{days}:{renewals}"),
            Self::Unanswered(times) => format!("asked:{times}"),
            Self::Ended => "ended".to_owned(),
        }
    }
}

/// Days until `end`, counting one that has begun.
const fn days_until(end: u64, now: u64) -> u64 {
    end.saturating_sub(now).div_ceil(SECS_PER_DAY)
}

/// What the allies are told about a visible hold that reached `stage`, if anything.
fn alert_about(hold: &Hold, stage: Stage, now: u64) -> Option<AlertMessage> {
    let days_left = hold.ends_at.map(|end| days_until(end, now));
    let (kind, details) = match stage {
        Stage::On(0) if hold.told.is_empty() => {
            (NoticeKind::HoldSet, AlertDetails::HoldOn { days_left })
        }
        Stage::On(renewals) if renewals > 0 => {
            (NoticeKind::HoldRenewed, AlertDetails::HoldOn { days_left })
        }
        Stage::EndsSoon(..) => (
            NoticeKind::HoldEndsSoon,
            AlertDetails::HoldEndsSoon {
                days_left: days_left.unwrap_or(0),
            },
        ),
        Stage::Ended => (NoticeKind::HoldEnded, AlertDetails::HoldEnded),
        Stage::On(_) | Stage::Unanswered(_) => return None,
    };
    // Channels take this level unless somebody chose a higher one.
    Some(AlertMessage::new(
        TelemetrySeverity::Warn,
        kind,
        DIGEST_DEVICE_ID,
        &hold.user_id,
        now,
        &details,
    ))
}

/// Make known what happened to holds since the last look: to all allies if the hold is visible, and to the operator, in
/// the log of the server, if a hold ends soon, ended or needs an answer. The operator's line names nobody.
///
/// It never says to an ally that something was left out, and a visible hold is told about in the same words whether or
/// not there is a hidden one.
///
/// # Errors
///
/// Returns [`DbError`] on failure. What was not made known yet is tried again on the next call.
pub async fn tell_about_holds(state: &AppState) -> Result<(), DbError> {
    let now = state.clock.now_unix_ts();
    let holds = state.db.in_transaction(|tx| tx.all_holds(None))?;
    for hold in holds {
        let reached = Stage::of(&hold, now);
        let key = reached.key();
        if key == hold.told {
            continue;
        }
        let alert = if hold.is_hidden() {
            None
        } else {
            alert_about(&hold, reached, now)
        };
        // A list that cannot be read is logged. The alert then goes to the channels that are found when it is sent.
        let channel_ids: Vec<String> = alert.as_ref().map_or_else(Vec::new, |alert| {
            let (channels, _) = AlertDispatcher::user_channels(&state.db, &hold.user_id, alert);
            channels.into_iter().map(|channel| channel.id).collect()
        });
        let marked = state.db.in_transaction(|tx| {
            let alert = alert.as_ref().map(|alert| (alert, channel_ids.as_slice()));
            let marked = tx.mark_hold_told(&hold, &key, alert)?;
            if marked && reached == Stage::Ended && hold.ended_at.is_none() {
                record_change(tx, &hold, Change::Ended, ("system", "holds"), now)?;
            }
            Ok::<_, DbError>(marked)
        })?;
        if !marked {
            continue;
        }
        if !matches!(reached, Stage::On(_)) {
            tracing::warn!(
                "a hold ends soon, has ended or needs an answer; `vigil-server list-holds` says which"
            );
        }
        if let Some(alert) = alert {
            let _ = state
                .dispatcher
                .dispatch_for_user(&state.db, &hold.user_id, &alert)
                .await;
        }
    }
    Ok(())
}

/// Tell at once. If that fails, the next sweep does it, so the request that caused it does not fail.
async fn tell_now(state: &AppState) {
    if let Err(err) = tell_about_holds(state).await {
        tracing::error!(error = %err, "notices about holds wait for the next sweep");
    }
}

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/mod/users/{user_id}/holds",
            get(mod_list_holds).post(mod_set_hold),
        )
        .route(
            "/api/v1/mod/users/{user_id}/holds/{hold_id}/renew",
            post(mod_renew_hold),
        )
        .route(
            "/api/v1/mod/users/{user_id}/holds/{hold_id}/end",
            post(mod_end_hold),
        )
        .route(
            "/api/v1/user/{user_id}/holds",
            get(user_list_holds).post(user_set_hold),
        )
        .route(
            "/api/v1/user/{user_id}/holds/private",
            post(user_private_hold),
        )
}

#[derive(Debug, Serialize)]
struct HoldItem {
    id: String,
    kind: HoldKind,
    set_by: HoldSetter,
    /// Null unless an ally set it.
    moderator_name: Option<String>,
    set_at: u64,
    /// Null if it has no end date.
    ends_at: Option<u64>,
    /// Null while it is on.
    ended_at: Option<u64>,
    /// Because of this hold, nothing is deleted before this time. Null while nobody knows when the hold ends.
    kept_until: Option<u64>,
    /// Null for a hold without an end date.
    renewals_left: Option<u32>,
    /// When somebody last said that a hold without an end date is needed.
    confirmed_at: u64,
    needs_an_answer: bool,
    /// Whether the caller can renew or end it.
    is_own: bool,
}

impl HoldItem {
    fn new(hold: Hold, renewals_left: u32, is_own: bool, now: u64) -> Self {
        Self {
            ended_at: hold.end().filter(|_| !hold.is_on(now)),
            kept_until: hold.end().map(|end| end.saturating_add(HOLD_GRACE_SECS)),
            renewals_left: (hold.kind == HoldKind::Precaution).then_some(renewals_left),
            needs_an_answer: hold.needs_an_answer(now),
            id: hold.id,
            kind: hold.kind,
            set_by: hold.set_by,
            moderator_name: hold.moderator_name,
            set_at: hold.set_at,
            ends_at: hold.ends_at,
            confirmed_at: hold.confirmed_at,
            is_own,
        }
    }
}

#[derive(Debug, Serialize)]
struct HoldsResp {
    /// Always [`LAW_NOTE`].
    note: &'static str,
    /// Always [`CASE_NOTE`].
    case_note: &'static str,
    /// Always [`OPERATOR_NOTE`].
    operator_note: &'static str,
    /// The holds that the caller may know of: those that are on, and those that ended less than 30 days ago.
    holds: Vec<HoldItem>,
}

impl HoldsResp {
    /// `caller` is the ally who asks, if one does.
    fn new(visible: Vec<Hold>, caller: Option<&str>, now: u64) -> Self {
        let left = ALLY_PERIODS.saturating_sub(ally_periods_used(&visible, now));
        let holds = visible
            .into_iter()
            .filter(|hold| {
                hold.end()
                    .is_none_or(|end| end.saturating_add(HOLD_GRACE_SECS) > now)
            })
            .map(|hold| {
                let is_own = caller.is_some() && hold.moderator_id.as_deref() == caller;
                HoldItem::new(hold, left, is_own, now)
            })
            .collect();
        Self {
            note: LAW_NOTE,
            case_note: CASE_NOTE,
            operator_note: OPERATOR_NOTE,
            holds,
        }
    }
}

async fn mod_list_holds(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<HoldsResp>, ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_assigned(&state, &moderator.id, &user_id)?;
    let now = state.clock.now_unix_ts();
    let visible = state.db.in_transaction(|tx| tx.visible_holds(&user_id))?;
    record_view(&state, &moderator.id, Some(&user_id), RecordKind::Overview)?;
    Ok(Json(HoldsResp::new(visible, Some(&moderator.id), now)))
}

async fn mod_set_hold(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<(StatusCode, Json<HoldsResp>), ApiError> {
    let moderator = authenticate_moderator(&state, &headers)?;
    ensure_moderator_signing_role(&state, &moderator.id, &user_id)?;
    let now = state.clock.now_unix_ts();
    let mut hold = Hold::new(&user_id, HoldKind::Precaution, HoldSetter::Ally, now);
    hold.moderator_id = Some(moderator.id.clone());
    let visible = state.db.in_transaction(|tx| {
        ensure_may_still_act(tx, &moderator.id, &user_id)?;
        refuse_if_used_up(&tx.visible_holds(&user_id)?, now)?;
        tx.insert_hold(&hold, None)?;
        record_change(tx, &hold, Change::Set, ("moderator", &moderator.id), now)?;
        Ok::<_, ApiError>(tx.visible_holds(&user_id)?)
    })?;
    tell_now(&state).await;
    Ok((
        StatusCode::CREATED,
        Json(HoldsResp::new(visible, Some(&moderator.id), now)),
    ))
}

async fn mod_renew_hold(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((user_id, hold_id)): Path<(String, String)>,
) -> Result<Json<HoldsResp>, ApiError> {
    change_as_ally(&state, &headers, &user_id, &hold_id, Change::Renewed).await
}

async fn mod_end_hold(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((user_id, hold_id)): Path<(String, String)>,
) -> Result<Json<HoldsResp>, ApiError> {
    change_as_ally(&state, &headers, &user_id, &hold_id, Change::Ended).await
}

async fn change_as_ally(
    state: &AppState,
    headers: &HeaderMap,
    user_id: &str,
    hold_id: &str,
    change: Change,
) -> Result<Json<HoldsResp>, ApiError> {
    let moderator = authenticate_moderator(state, headers)?;
    ensure_moderator_signing_role(state, &moderator.id, user_id)?;
    let now = state.clock.now_unix_ts();
    let visible = state.db.in_transaction(|tx| {
        ensure_may_still_act(tx, &moderator.id, user_id)?;
        let visible = tx.visible_holds(user_id)?;
        // A hidden hold is not in the list, so its ID gets the same answer as one that does not exist.
        let mut hold = visible
            .iter()
            .find(|hold| hold.id == hold_id)
            .cloned()
            .ok_or_else(|| ApiError::NotFound("this person has no such hold".to_owned()))?;
        if hold.moderator_id.as_deref() != Some(&moderator.id) {
            return Err(ApiError::Forbidden(
                "only whoever set a hold can renew or end it".to_owned(),
            ));
        }
        ensure_on(&hold, now)?;
        if matches!(change, Change::Renewed) {
            refuse_if_used_up(&visible, now)?;
            hold.renew(now);
        } else {
            hold.ended_at = Some(now);
        }
        tx.update_hold(&hold)?;
        record_change(tx, &hold, change, ("moderator", &moderator.id), now)?;
        Ok(tx.visible_holds(user_id)?)
    })?;
    tell_now(state).await;
    Ok(Json(HoldsResp::new(visible, Some(&moderator.id), now)))
}

/// Shows the person what their allies see too. It does not say whether they set a hold of their own, because an ally
/// could be the one who signed in.
async fn user_list_holds(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<HoldsResp>, ApiError> {
    authenticate_this_user(&state, &headers, &user_id)?;
    enforce_user_rate_limit(&state, "holds", &user_id, USER_READ_LIMIT)?;
    let now = state.clock.now_unix_ts();
    let visible = state.db.in_transaction(|tx| {
        record_look(tx, ("user", &user_id), Some(&user_id), now)?;
        tx.visible_holds(&user_id)
    })?;
    Ok(Json(HoldsResp::new(visible, None, now)))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetHoldReq {
    kind: HoldKind,
}

/// Not `Debug`, so that the secret it carries cannot be printed.
#[derive(Serialize)]
struct PrivateHoldResp {
    /// Opens the hold. Only in the answer to setting it: the server keeps a hash.
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    /// Always [`PRIVATE_NOTE`].
    private_note: &'static str,
    /// Always [`OPERATOR_NOTE`].
    operator_note: &'static str,
    hold: HoldItem,
}

impl PrivateHoldResp {
    fn new(hold: Hold, code: Option<String>, now: u64) -> Self {
        let left = MAX_RENEWALS.saturating_sub(hold.renewals);
        Self {
            code,
            private_note: PRIVATE_NOTE,
            operator_note: OPERATOR_NOTE,
            hold: HoldItem::new(hold, left, true, now),
        }
    }
}

/// Set a hold that no ally is told of. How many the person has is never a reason to refuse one, because that would tell
/// whoever is signed in.
async fn user_set_hold(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(req): Json<SetHoldReq>,
) -> Result<(StatusCode, Json<PrivateHoldResp>), ApiError> {
    authenticate_this_user(&state, &headers, &user_id)?;
    enforce_user_rate_limit(&state, "set_hold", &user_id, USER_SET_LIMIT)?;
    if req.kind == HoldKind::Order {
        return Err(ApiError::BadRequest(
            "only whoever runs the server can set a hold of this kind".to_owned(),
        ));
    }
    let now = state.clock.now_unix_ts();
    let hold = Hold::new(&user_id, req.kind, HoldSetter::Person, now);
    let code = format!("hold_{}", generate_random_token());
    state.db.in_transaction(|tx| {
        tx.insert_hold(&hold, Some(&code))?;
        record_change(tx, &hold, Change::Set, ("user", &user_id), now)
    })?;
    Ok((
        StatusCode::CREATED,
        Json(PrivateHoldResp::new(hold, Some(code), now)),
    ))
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PrivateAction {
    Show,
    Renew,
    StillNeeded,
    End,
}

/// Not `Debug`, so that the secret it carries cannot be printed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateHoldReq {
    code: String,
    action: PrivateAction,
}

/// Open a hold of the person with its code, and do something with it.
async fn user_private_hold(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(req): Json<PrivateHoldReq>,
) -> Result<Json<PrivateHoldResp>, ApiError> {
    authenticate_this_user(&state, &headers, &user_id)?;
    enforce_user_rate_limit(&state, "private_hold", &user_id, USER_READ_LIMIT)?;
    let now = state.clock.now_unix_ts();
    let actor = ("user", user_id.as_str());
    // A wrong code is an `Ok` of the transaction, so that the look is recorded in the same way.
    let found = state.db.in_transaction(|tx| {
        let Some(mut hold) = tx.hold_with_code(&user_id, req.code.trim())? else {
            record_look(tx, actor, Some(&user_id), now)?;
            return Ok(None);
        };
        let change = match req.action {
            PrivateAction::Show => {
                record_look(tx, actor, Some(&user_id), now)?;
                return Ok(Some(hold));
            }
            PrivateAction::Renew => Change::Renewed,
            PrivateAction::StillNeeded => Change::Confirmed,
            PrivateAction::End => Change::Ended,
        };
        ensure_on(&hold, now)?;
        match (change, hold.kind) {
            (Change::Ended, _) => hold.ended_at = Some(now),
            (Change::Renewed, HoldKind::Precaution) if hold.renewals < MAX_RENEWALS => {
                hold.renew(now);
            }
            (Change::Renewed, HoldKind::Precaution) => {
                return Err(ApiError::Conflict(
                    "this hold was renewed twice; if you still need one, set a hold for a case, which has no end date"
                        .to_owned(),
                ));
            }
            (Change::Confirmed, HoldKind::Case) => hold.confirmed_at = now,
            _ => {
                return Err(ApiError::Conflict(
                    "a hold of this kind cannot be changed like that".to_owned(),
                ));
            }
        }
        tx.update_hold(&hold)?;
        record_change(tx, &hold, change, actor, now)?;
        Ok::<_, ApiError>(Some(hold))
    })?;
    let hold =
        found.ok_or_else(|| ApiError::NotFound("no hold opens with this code".to_owned()))?;
    Ok(Json(PrivateHoldResp::new(hold, None, now)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_797_600_000;
    const DAY: u64 = SECS_PER_DAY;

    fn precaution(set_at: u64, renewals: u32, ended_at: Option<u64>) -> Hold {
        let mut hold = Hold::new("usr_1", HoldKind::Precaution, HoldSetter::Ally, set_at);
        for _ in 0..renewals {
            hold.renew(set_at);
        }
        hold.ended_at = ended_at;
        hold
    }

    #[test]
    fn allies_have_three_periods_together_until_a_pause() {
        let used = |holds: &[Hold], day: u64| ally_periods_used(holds, T0 + day * DAY);
        assert_eq!(used(&[], 0), 0);
        assert_eq!(used(&[precaution(T0, 2, None)], 1), 3);
        // Taking turns does not help, whether the holds overlap or follow each other.
        let turns = [
            precaution(T0, 0, None),
            precaution(T0 + 10 * DAY, 0, Some(T0 + 11 * DAY)),
            precaution(T0 + 95 * DAY, 0, None),
        ];
        assert_eq!(used(&turns, 100), 3);
        // The last one ends on day 185, and the pause is over on day 275.
        assert_eq!(used(&turns, 274), 3);
        assert_eq!(used(&turns, 275), 0);
        let after_pause = [precaution(T0, 2, None), precaution(T0 + 360 * DAY, 0, None)];
        assert_eq!(used(&after_pause, 361), 1);
        let before_pause = [precaution(T0, 2, None), precaution(T0 + 359 * DAY, 0, None)];
        assert_eq!(used(&before_pause, 361), 4);
    }

    #[test]
    fn a_hold_of_somebody_else_never_counts_for_the_allies() {
        let mut hold = precaution(T0, 2, None);
        hold.set_by = HoldSetter::Person;
        assert_eq!(ally_periods_used(&[hold], T0), 0);
    }

    #[test]
    fn the_stages_of_a_precaution() {
        let hold = precaution(T0, 0, None);
        let stage = |at: u64| Stage::of(&hold, at).key();
        assert_eq!(stage(T0), "on:0");
        assert_eq!(stage(T0 + 60 * DAY - 1), "on:0");
        assert_eq!(stage(T0 + 60 * DAY), "ends:30:0");
        assert_eq!(stage(T0 + 83 * DAY - 1), "ends:30:0");
        assert_eq!(stage(T0 + 83 * DAY), "ends:7:0");
        assert_eq!(stage(T0 + 90 * DAY - 1), "ends:7:0");
        assert_eq!(stage(T0 + 90 * DAY), "ended");
    }

    #[test]
    fn a_case_never_ends_by_itself() {
        let hold = Hold::new("usr_1", HoldKind::Case, HoldSetter::Operator, T0);
        assert_eq!(Stage::of(&hold, T0 + 89 * DAY), Stage::On(0));
        assert_eq!(Stage::of(&hold, T0 + 90 * DAY), Stage::Unanswered(1));
        assert_eq!(Stage::of(&hold, T0 + 9_000 * DAY), Stage::Unanswered(100));
        assert!(hold.needs_an_answer(T0 + 90 * DAY));
        assert!(!hold.needs_an_answer(T0 + 89 * DAY));
    }
}
